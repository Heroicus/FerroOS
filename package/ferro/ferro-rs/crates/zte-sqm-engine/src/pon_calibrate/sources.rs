// SPDX-License-Identifier: GPL-2.0-only
//! MTD partition discovery, read-only JFFS2 mounting, calibration lock directory,
//! and OEM source routing (UX3361/UX3360 INI, GN28L97/GN28L95 ASCII, 1028B/1024B binary).

use super::format::{
    find_mtd_in_proc_text, parse_bob_config_text, parse_oem_scalar_int_text, validate_bin_for_mode, CalibCfgMap,
};
use crate::common::{
    atomic_write_file, crc32_ieee, has_mock_root, mount_jffs2_ro, resolve_sys_path, sleep_us,
    umount_dir,
};
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use ferro_sys::libc_ffi;
use ferro_sys::uapi_pon::{
    ZTE_PON_MODE_10GEPON_ASYM, ZTE_PON_MODE_10GEPON_SYM, ZTE_PON_MODE_EPON, ZTE_PON_MODE_GPON,
    ZTE_PON_MODE_XGPON, ZTE_PON_MODE_XGSPON,
};
use ferro_sys::uci::UciPackage;

pub const ZTE_PON_CALIB_LOCK: &str = "/var/lock/zte-pon-calib.lock";
pub const ZTE_PON_CALIB_STATE: &str = "/var/run/zte-pon-calib.state";
pub const ZTE_PON_CALIB_CACHE_DIR: &str = "/tmp/.zte-pon-calib-cache";
pub const ZTE_PON_BOB_OVERRIDE_DIR: &str = "/etc/zte-pon/bob";
pub const ZTE_FTTR_CTRL_PATH: &str = "/sys/devices/platform/soc/19000000.ethernet/zx279201_fttr_ctrl";

/* --- Directory Lock (compatible with zte_is_calib_lock_active) --- */

pub(crate) struct CalibLockGuard {
    lock_dir: Option<PathBuf>,
}

impl CalibLockGuard {
    pub(crate) fn acquire(root_override: Option<&Path>) -> Self {
        let lock_dir = resolve_sys_path(root_override, ZTE_PON_CALIB_LOCK);
        if let Some(parent) = lock_dir.parent() {
            let _ = fs::create_dir_all(parent);
        }
        let pid_path = lock_dir.join("pid");
        for _ in 0..30 {
            if let Ok(md) = fs::symlink_metadata(&lock_dir) {
                if !md.is_dir() {
                    let _ = fs::remove_file(&lock_dir);
                }
            }
            match fs::create_dir(&lock_dir) {
                Ok(()) => {
                    let pid = unsafe { libc_ffi::getpid() };
                    let _ = fs::write(&pid_path, format!("{pid}\n"));
                    return Self {
                        lock_dir: Some(lock_dir),
                    };
                }
                Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {
                    let stale = match fs::read_to_string(&pid_path) {
                        Ok(s) => {
                            let pid = s.trim().parse::<i32>().unwrap_or(0);
                            if pid > 1 {
                                let rc = unsafe { libc_ffi::kill(pid, 0) };
                                let err = io::Error::last_os_error().raw_os_error().unwrap_or(0);
                                !(rc == 0 || err == libc_ffi::EACCES || err == 1 /* EPERM */)
                            } else {
                                true
                            }
                        }
                        Err(_) => true,
                    };
                    if stale {
                        let _ = fs::remove_file(&pid_path);
                        let _ = fs::remove_dir(&lock_dir);
                        continue;
                    }
                    if has_mock_root() {
                        return Self { lock_dir: None };
                    }
                    sleep_us(200_000);
                }
                Err(_) => return Self { lock_dir: None },
            }
        }
        Self { lock_dir: None }
    }
}

impl Drop for CalibLockGuard {
    fn drop(&mut self) {
        if let Some(ref dir) = self.lock_dir {
            let _ = fs::remove_file(dir.join("pid"));
            let _ = fs::remove_dir(dir);
        }
    }
}

/* --- Hardware Discovery Helpers --- */

pub fn find_pon_i2c_bus(root_override: Option<&Path>) -> Option<i32> {
    ferro_sys::pon::optical_i2c_bus(&resolve_sys_path(root_override, "/sys/bus/i2c/devices"))
}

pub fn find_mtd_dev(root_override: Option<&Path>, part_name: &str) -> Option<(String, String)> {
    let mtd_path = resolve_sys_path(root_override, "/proc/mtd");
    let text = fs::read_to_string(mtd_path).ok()?;
    find_mtd_in_proc_text(&text, part_name)
}

pub(crate) fn detect_pon_mode(root_override: Option<&Path>) -> u8 {
    let p = resolve_sys_path(root_override, "/etc/config/pon");
    if let Ok(text) = fs::read_to_string(p) {
        let pkg = UciPackage::parse(&text);
        if let Some(sec) = pkg
            .sections
            .iter()
            .find(|s| s.stype == "pon" && s.name.as_deref() == Some("main"))
        {
            return ferro_sys::pon::parse_mode(sec.get("mode").unwrap_or("xgpon")).unwrap_or(u8::MAX);
        }
    }
    ZTE_PON_MODE_XGPON
}

/* --- Calibration Source Mounts (RAII Unmount Guard) --- */

pub(crate) struct CalibMount {
    pub(crate) dir: PathBuf,
    pub(crate) part_idx: String,
    pub(crate) part_name: String,
    pub(crate) mounted: bool,
}

const CALIB_PART_GROUPS: &[&[&str]] = &[
    &["GN25L95_datas", "GN25L95-datas"],
    &["parameter tags", "parameter_tags", "tagparam"],
    &["usercfg"],
];

const MAX_CACHED_CALIB_FILE_BYTES: u64 = 64 * 1024;

fn is_cacheable_calib_filename(fname: &str) -> bool {
    let lower = fname.to_ascii_lowercase();
    fname == "BOB_CHIP_SELECT"
        || fname.ends_with("_MCU_MODE")
        || lower == "bob.cfg"
        || lower == "config.txt"
        || lower.ends_with(".ini")
        || (lower.starts_with("bob") && lower.ends_with(".bin"))
        || ((lower.starts_with("gn28l") || lower.starts_with("gn25l")) && lower.ends_with(".bin"))
        || ((fname.starts_with("A2_") || fname.starts_with("Table_")) && lower.ends_with(".txt"))
}

fn populate_calib_tmp_cache(root_override: Option<&Path>, mnt_root: &Path, part_idx: &str, part_name: &str) {
    const SUBDIRS: &[&str] = &[
        "",
        "bob",
        "GN28L95_datas",
        "GN28L95_datas_backup",
        "GN28L97_datas",
        "GN28L97_datas_backup",
        "UX3361",
        "UX3360",
        "GN28L95",
        "GN28L97",
    ];
    let cache_root = resolve_sys_path(root_override, ZTE_PON_CALIB_CACHE_DIR);
    let mut copied = 0usize;
    for &sub in SUBDIRS {
        let src_dir = if sub.is_empty() {
            mnt_root.to_path_buf()
        } else {
            mnt_root.join(sub)
        };
        let Ok(entries) = fs::read_dir(&src_dir) else {
            continue;
        };
        for ent in entries.flatten() {
            let fname_os = ent.file_name();
            let Some(fname) = fname_os.to_str() else {
                continue;
            };
            if fname.starts_with('.') || !is_cacheable_calib_filename(fname) {
                continue;
            }
            let path = ent.path();
            let Ok(md) = fs::symlink_metadata(&path) else {
                continue;
            };
            if !md.file_type().is_file() || md.len() == 0 || md.len() > MAX_CACHED_CALIB_FILE_BYTES
            {
                continue;
            }
            let Ok(bytes) = fs::read(&path) else {
                continue;
            };
            let dst_dir = if sub.is_empty() {
                cache_root.clone()
            } else {
                cache_root.join(sub)
            };
            if fs::create_dir_all(&dst_dir).is_ok()
                && fs::write(dst_dir.join(fname), &bytes).is_ok()
            {
                copied += 1;
            }
        }
    }
    if copied > 0 {
        let _ = fs::write(
            cache_root.join(".part_meta"),
            format!("{part_idx}\n{part_name}\n"),
        );
    }
}

pub(crate) struct CalibMountSet {
    pub(crate) mounts: Vec<CalibMount>,
    is_mock: bool,
    next_group_idx: usize,
}

impl CalibMountSet {
    /// Initialize with `/tmp/.zte-pon-calib-cache/` (zero JFFS2 mounts!) if populated by
    /// `S15zte-pon-mac`, mounting real MTD JFFS2 partitions strictly lazily one group at a time
    /// via [`Self::mount_next_group`] so `mtdblock5` (`usercfg`, 8 MiB) is never mounted when
    /// calibration data is found in `mtdblock3` (`parameter tags`).
    pub(crate) fn open_lazy(root_override: Option<&Path>) -> Self {
        let mut mounts = Vec::new();
        if let Ok(mock_dir) = std::env::var("ZTE_CALIB_MOCK_DIR") {
            if !mock_dir.is_empty() {
                mounts.push(CalibMount {
                    dir: PathBuf::from(mock_dir),
                    part_idx: "mock0".to_string(),
                    part_name: "GN25L95_datas".to_string(),
                    mounted: false,
                });
            }
        }
        if let Ok(mock_param) = std::env::var("ZTE_CALIB_MOCK_PARAM_DIR") {
            if !mock_param.is_empty() && mounts.len() < 4 {
                mounts.push(CalibMount {
                    dir: PathBuf::from(mock_param),
                    part_idx: "mock1".to_string(),
                    part_name: "parameter tags".to_string(),
                    mounted: false,
                });
            }
        }
        if !mounts.is_empty() {
            return Self {
                mounts,
                is_mock: true,
                next_group_idx: CALIB_PART_GROUPS.len(),
            };
        }

        let override_dir = resolve_sys_path(root_override, ZTE_PON_BOB_OVERRIDE_DIR);
        let override_has_files = fs::read_dir(&override_dir)
            .ok()
            .is_some_and(|mut rd| rd.any(|e| e.is_ok()));
        if override_has_files {
            mounts.push(CalibMount {
                dir: override_dir,
                part_idx: "override".to_string(),
                part_name: "override".to_string(),
                mounted: false,
            });
        }

        let cache_dir = resolve_sys_path(root_override, ZTE_PON_CALIB_CACHE_DIR);
        let cache_has_files = fs::read_dir(&cache_dir)
            .ok()
            .is_some_and(|mut rd| rd.any(|e| e.is_ok()));
        if cache_has_files {
            let meta_raw = fs::read_to_string(cache_dir.join(".part_meta")).unwrap_or_default();
            let mut lines = meta_raw.lines();
            let part_idx = lines
                .next()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .unwrap_or("mtd3")
                .to_string();
            let part_name = lines
                .next()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .unwrap_or("parameter tags")
                .to_string();
            mounts.push(CalibMount {
                dir: cache_dir,
                part_idx,
                part_name,
                mounted: false,
            });
        }

        Self {
            mounts,
            is_mock: false,
            next_group_idx: 0,
        }
    }

    /// Mount at most ONE next available MTD JFFS2 partition group (`GN25L95_datas` ->
    /// `parameter tags` -> `usercfg`). Returns `true` if a new partition was mounted.
    pub(crate) fn mount_next_group(&mut self, root_override: Option<&Path>) -> bool {
        if self.is_mock {
            return false;
        }
        while self.next_group_idx < CALIB_PART_GROUPS.len() && self.mounts.len() < 4 {
            let group = CALIB_PART_GROUPS[self.next_group_idx];
            self.next_group_idx += 1;

            let mut matched: Option<(&str, String)> = None;
            for &name in group {
                if let Some((_dev, pidx)) = find_mtd_dev(root_override, name) {
                    matched = Some((name, pidx));
                    break;
                }
            }
            let Some((part_name, pidx)) = matched else {
                continue;
            };
            let idx_num = pidx.strip_prefix("mtd").unwrap_or(&pidx);
            let mnt_dir = PathBuf::from(format!("/tmp/.zte-pon-calib-mnt-{}", self.mounts.len()));
            let blk_dev = format!("/dev/mtdblock{idx_num}");
            let _ = fs::create_dir(&mnt_dir);
            if mount_jffs2_ro(&blk_dev, &mnt_dir.to_string_lossy()).is_ok() {
                if is_param_mount_name(part_name) {
                    populate_calib_tmp_cache(root_override, &mnt_dir, &pidx, part_name);
                }
                self.mounts.push(CalibMount {
                    dir: mnt_dir,
                    part_idx: pidx,
                    part_name: part_name.to_string(),
                    mounted: true,
                });
                return true;
            }
            let _ = fs::remove_dir(&mnt_dir);
        }
        false
    }
}

impl Drop for CalibMountSet {
    fn drop(&mut self) {
        for m in &self.mounts {
            if m.mounted {
                umount_dir(&m.dir.to_string_lossy());
                let _ = fs::remove_dir(&m.dir);
            }
        }
    }
}

/* --- Source Discovery & Routing --- */

fn file_nonempty(dir: &Path, rel: &str) -> Option<(PathBuf, u64)> {
    let p = if rel == "." {
        dir.to_path_buf()
    } else {
        dir.join(rel)
    };
    let md = fs::metadata(&p).ok()?;
    if md.is_file() && md.len() > 0 {
        Some((p, md.len()))
    } else {
        None
    }
}

fn dir_exists_at(dir: &Path, rel: &str) -> Option<PathBuf> {
    let p = if rel.is_empty() || rel == "." {
        dir.to_path_buf()
    } else {
        dir.join(rel)
    };
    if fs::metadata(&p).ok().is_some_and(|m| m.is_dir()) {
        Some(p)
    } else {
        None
    }
}

fn is_param_mount_name(name: &str) -> bool {
    name.eq_ignore_ascii_case("parameter tags")
        || name.eq_ignore_ascii_case("parameter_tags")
        || name.eq_ignore_ascii_case("tagparam")
}

pub(crate) fn is_override_mount(m: &CalibMount) -> bool {
    m.part_idx == "override"
        || m.part_name == "override"
        || m.dir == Path::new(ZTE_PON_BOB_OVERRIDE_DIR)
        || m.dir.ends_with("etc/zte-pon/bob")
}

fn scan_oem_bob_config_dir(dir: &Path, mnt_idx: i32, cfg: &mut CalibCfgMap) {
    const CHIP_SEL_PATHS: &[&str] = &[
        "GN28L95_datas_backup/BOB_CHIP_SELECT",
        "GN28L97_datas_backup/BOB_CHIP_SELECT",
        "GN28L95_datas/BOB_CHIP_SELECT",
        "GN28L97_datas/BOB_CHIP_SELECT",
        "BOB_CHIP_SELECT",
    ];
    const MCU_PATHS: &[(&str, u8)] = &[
        ("GN28L97_datas_backup/GN28L97_MCU_MODE", 3),
        ("GN28L97_datas/GN28L97_MCU_MODE", 3),
        ("GN28L97_MCU_MODE", 3),
        ("GN28L95_datas_backup/UX3361_MCU_MODE", 2),
        ("GN28L95_datas/UX3361_MCU_MODE", 2),
        ("UX3361_MCU_MODE", 2),
        ("GN28L95_datas_backup/UX3360_MCU_MODE", 0),
        ("GN28L95_datas/UX3360_MCU_MODE", 0),
        ("UX3360_MCU_MODE", 0),
        ("GN28L95_datas_backup/GN28L95_MCU_MODE", 1),
        ("GN28L95_datas/GN28L95_MCU_MODE", 1),
        ("GN28L95_MCU_MODE", 1),
        ("GN28L95_datas_backup/GN25L95_MCU_MODE", 1),
        ("GN25L95_MCU_MODE", 1),
    ];

    for &rel in CHIP_SEL_PATHS {
        if cfg.chip_sel >= 0 {
            break;
        }
        if let Some((fp, _)) = file_nonempty(dir, rel) {
            if let Ok(text) = fs::read_to_string(&fp) {
                if let Some(v) = parse_oem_scalar_int_text(&text) {
                    cfg.chip_sel = v;
                }
            }
        }
    }

    for &(rel, kind) in MCU_PATHS {
        let already = match kind {
            3 => cfg.gn97_mcu >= 0,
            2 => cfg.ux61_mcu >= 0,
            0 => cfg.ux60_mcu >= 0,
            _ => cfg.gn95_mcu >= 0,
        };
        if already {
            continue;
        }
        if let Some((fp, _)) = file_nonempty(dir, rel) {
            if let Ok(text) = fs::read_to_string(&fp) {
                if let Some(v) = parse_oem_scalar_int_text(&text) {
                    match kind {
                        3 => cfg.gn97_mcu = v,
                        2 => cfg.ux61_mcu = v,
                        0 => cfg.ux60_mcu = v,
                        _ => cfg.gn95_mcu = v,
                    }
                    if cfg.cfg_mnt_idx < 0 {
                        cfg.cfg_mnt_idx = mnt_idx;
                        cfg.cfg_path = fp.to_string_lossy().into_owned();
                    }
                }
            }
        }
    }

    for &cf in &["bob.cfg", "config.txt", "bob/bob.cfg"] {
        if let Some((fp, _)) = file_nonempty(dir, cf) {
            if let Ok(text) = fs::read_to_string(&fp) {
                parse_bob_config_text(&text, cfg, mnt_idx, &fp.to_string_lossy());
            }
        }
    }
}

pub(crate) fn scan_oem_bob_config(mounts: &[CalibMount], cfg: &mut CalibCfgMap) {
    for (i, m) in mounts.iter().enumerate() {
        if is_override_mount(m) {
            continue;
        }
        if is_param_mount_name(&m.part_name) {
            scan_oem_bob_config_dir(&m.dir, i as i32, cfg);
        }
    }
    for (i, m) in mounts.iter().enumerate() {
        if is_override_mount(m) {
            continue;
        }
        if !is_param_mount_name(&m.part_name) {
            scan_oem_bob_config_dir(&m.dir, i as i32, cfg);
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum CalibTargetKind {
    Ux3361Ini,
    Ux3360Ini,
    Gn28l97Ascii,
    Gn28l95Ascii,
    Bin,
}

pub(crate) struct CalibTarget {
    pub(crate) kind: CalibTargetKind,
    pub(crate) mnt_idx: usize,
    pub(crate) src_path: PathBuf,
    pub(crate) used_fallback: bool,
    pub(crate) validation_mode: u8,
    pub(crate) flat_uncalibrated: bool,
}

pub(crate) fn find_ux_ini_in_mounts(mounts: &[CalibMount], is_ux3361: bool) -> Option<CalibTarget> {
    const UX61: &[&str] = &[
        "GN28L95_datas/UX3361.ini",
        "GN28L95_datas_backup/UX3361.ini",
        "UX3361.ini",
        "UX3361/UX3361.ini",
    ];
    const UX60: &[&str] = &[
        "GN28L95_datas/UX3360.ini",
        "GN28L95_datas_backup/UX3360.ini",
        "UX3360.ini",
        "UX3360/UX3360.ini",
    ];
    let cands = if is_ux3361 { UX61 } else { UX60 };
    for (m_idx, m) in mounts.iter().enumerate() {
        for &c in cands {
            if let Some((fp, _)) = file_nonempty(&m.dir, c) {
                return Some(CalibTarget {
                    kind: if is_ux3361 {
                        CalibTargetKind::Ux3361Ini
                    } else {
                        CalibTargetKind::Ux3360Ini
                    },
                    mnt_idx: m_idx,
                    src_path: fp,
                    used_fallback: false,
                    validation_mode: 0,
                    flat_uncalibrated: false,
                });
            }
        }
    }
    None
}

pub(crate) fn find_gn_ascii_in_mounts(mounts: &[CalibMount], is_gn97: bool) -> Option<CalibTarget> {
    const GN97_DIRS: &[&str] = &["GN28L97_datas", "GN28L97_datas_backup", "GN28L97", "."];
    const GN95_DIRS: &[&str] = &["GN28L95_datas", "GN28L95_datas_backup", "GN28L95", "."];
    let dirs = if is_gn97 { GN97_DIRS } else { GN95_DIRS };
    let (req2_a, req2_b) = if is_gn97 {
        ("A2_Table_80.txt", "Table_80.txt")
    } else {
        ("A2_Table_2.txt", "Table_02.txt")
    };
    for (m_idx, m) in mounts.iter().enumerate() {
        for &d in dirs {
            let Some(cand_dir) = dir_exists_at(&m.dir, d) else {
                continue;
            };
            if file_nonempty(&cand_dir, "A2_Lower.txt").is_none() {
                continue;
            }
            if file_nonempty(&cand_dir, req2_a).is_none()
                && file_nonempty(&cand_dir, req2_b).is_none()
            {
                continue;
            }
            return Some(CalibTarget {
                kind: if is_gn97 {
                    CalibTargetKind::Gn28l97Ascii
                } else {
                    CalibTargetKind::Gn28l95Ascii
                },
                mnt_idx: m_idx,
                src_path: cand_dir,
                used_fallback: false,
                validation_mode: 0,
                flat_uncalibrated: false,
            });
        }
    }
    None
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum BobBinChip {
    Unknown,
    Gn28l95,
    Gn25l95,
    Gn28l96,
    Gn28l97,
}

/// Detect the BOSA chip family of a 1024B/1028B binary calibration blob from
/// its A0h+0x28 7-byte Part Number, falling back to the filename.
fn bin_blob_chip_family(path: &Path, data: &[u8]) -> BobBinChip {
    if let Some(tag) = data.get(0x28..0x2f) {
        if tag == b"GN28L96" {
            return BobBinChip::Gn28l96;
        }
        if tag == b"GN28L97" {
            return BobBinChip::Gn28l97;
        }
        if tag == b"GN28L95" {
            return BobBinChip::Gn28l95;
        }
        if tag == b"GN25L95" {
            return BobBinChip::Gn25l95;
        }
    }
    let lower = path
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("")
        .to_ascii_lowercase();
    if lower.contains("gn28l96") {
        BobBinChip::Gn28l96
    } else if lower.contains("gn28l97") {
        BobBinChip::Gn28l97
    } else if lower.contains("gn28l95") {
        BobBinChip::Gn28l95
    } else if lower.contains("gn25l95") {
        BobBinChip::Gn25l95
    } else {
        BobBinChip::Unknown
    }
}

/// Check whether Page 0x83 APD temperature LUT (`blob+0x3c0`, 64 B = 32 big-endian
/// 12-bit DAC entries) is filled with a constant placeholder instead of a factory ramp.
///
/// Real ZTE GN28L96/GN28L97 blobs pack hardware control bits in the upper nibble of
/// the MSB byte (e.g. `0xa0` at `blob+0x3ee` / Page 0x83 reg `0xee`: `0xa04a` in
/// uncalibrated templates, `0xa0f5` in calibrated ramps), so mask `lut[i]` with `0x0f`
/// when comparing the 32 12-bit APD DAC values for flatness.
pub(crate) fn bin_page83_apd_lut_is_flat(data: &[u8]) -> bool {
    let Some(lut) = data.get(0x3c0..0x400) else {
        return false;
    };
    let ref_val = (((lut[0] & 0x0f) as u16) << 8) | (lut[1] as u16);
    lut.chunks_exact(2).skip(1).all(|entry| {
        let val = (((entry[0] & 0x0f) as u16) << 8) | (entry[1] as u16);
        val == ref_val
    })
}

/// Detect ZTE uncalibrated GN28L96/GN28L97 default template blobs (flat 12-bit Page 0x83
/// APD LUT across `blob+0x3c0..0x400`, ignoring upper hardware control bits).
/// GN28L95/GN25L95 blobs are excluded because real OEM GN28L95 blobs store constant
/// `0x2000` in that region.
pub(crate) fn bin_apd_lut_is_flat(path: &Path, data: &[u8]) -> bool {
    matches!(
        bin_blob_chip_family(path, data),
        BobBinChip::Gn28l96 | BobBinChip::Gn28l97
    ) && bin_page83_apd_lut_is_flat(data)
}

fn bin_crc_valid(data: &[u8]) -> bool {
    match data.len() {
        1024 => true,
        1028 => {
            let expected = u32::from_le_bytes([data[1024], data[1025], data[1026], data[1027]]);
            crc32_ieee(&data[..1024]) == expected
        }
        _ => false,
    }
}

fn bin_is_calibrated_l96(path: &Path, data: &[u8]) -> bool {
    data.len() == 1028
        && matches!(
            bin_blob_chip_family(path, data),
            BobBinChip::Gn28l96 | BobBinChip::Gn28l97
        )
        && bin_crc_valid(data)
        && !bin_page83_apd_lut_is_flat(data)
}

fn exact_mode_bin_names(mode: u8, n6: bool) -> Vec<&'static str> {
    let mut names = Vec::new();
    if let Some((file, _)) = ferro_sys::pon::gn28l96_profile(mode) {
        names.push(file);
    }
    if !n6 {
        match mode {
            ZTE_PON_MODE_EPON | ZTE_PON_MODE_10GEPON_ASYM => names.extend([
                "bob_GN28L96_epon.bin",
                "BOB_GN28L96_EPON.bin",
                "bob_GN28L95_epon.bin",
                "bob_GN25L95_epon.bin",
                "bobdefault_epon.bin",
            ]),
            ZTE_PON_MODE_10GEPON_SYM => names.extend([
                "bob_GN28L96_epon.bin",
                "BOB_GN28L96_EPON.bin",
                "bob_GN28L95_epon.bin",
                "bob_GN25L95_epon.bin",
                "bobdefault_epon.bin",
            ]),
            ZTE_PON_MODE_GPON | ZTE_PON_MODE_XGPON => {
                if !names.contains(&"bob_GN28L96_gpon.bin") {
                    names.push("bob_GN28L96_gpon.bin");
                }
                names.extend([
                    "BOB_GN28L96_GPON.bin",
                    "bob_GN28L95_gpon.bin",
                    "bob_GN25L95_gpon.bin",
                    "bobdefault_gpon.bin",
                ]);
            }
            ZTE_PON_MODE_XGSPON => names.extend([
                "bob_GN28L96_gpon.bin",
                "BOB_GN28L96_GPON.bin",
                "bob_GN28L95_gpon.bin",
                "bob_GN25L95_gpon.bin",
                "bobdefault_gpon.bin",
            ]),
            _ => {}
        }
    }
    names
}

const GENERIC_BIN_NAMES: &[&str] = &[
    "bob.bin",
    "GN28L96.bin",
    "gn28l96.bin",
    "GN28L97.bin",
    "gn28l97.bin",
    "GN28L95.bin",
    "gn28l95.bin",
    "GN25L95.bin",
    "gn25l95.bin",
    "bobdefault.bin",
];

fn sibling_modes_for_flat_fallback(mode: u8, n6: bool) -> &'static [u8] {
    if n6 {
        return &[];
    }
    match mode {
        ZTE_PON_MODE_EPON | ZTE_PON_MODE_10GEPON_ASYM => &[ZTE_PON_MODE_XGPON, ZTE_PON_MODE_GPON],
        ZTE_PON_MODE_GPON | ZTE_PON_MODE_XGPON => &[ZTE_PON_MODE_10GEPON_ASYM, ZTE_PON_MODE_EPON],
        ZTE_PON_MODE_10GEPON_SYM => &[ZTE_PON_MODE_XGSPON, ZTE_PON_MODE_XGPON],
        ZTE_PON_MODE_XGSPON => &[ZTE_PON_MODE_10GEPON_SYM, ZTE_PON_MODE_10GEPON_ASYM],
        _ => &[],
    }
}

fn non_n6_mode_label_compatible(data: &[u8], mode: u8) -> bool {
    let Some(a0) = data.get(..256) else {
        return false;
    };
    let want_epon = matches!(
        mode,
        ZTE_PON_MODE_EPON | ZTE_PON_MODE_10GEPON_ASYM | ZTE_PON_MODE_10GEPON_SYM
    );
    let has_epon = a0.windows(5).any(|w| w == b"XEPON") || a0.windows(6).any(|w| w == b"XESPON");
    let has_gpon = a0.windows(5).any(|w| w == b"XGPON") || a0.windows(6).any(|w| w == b"XGSPON");
    if want_epon {
        !has_gpon
    } else {
        !has_epon
    }
}

fn bin_candidate_accepted(
    name: &str,
    path: &Path,
    data: &[u8],
    mode: u8,
    n6: bool,
    check_mode_label: bool,
    require_calibrated_l96: bool,
) -> bool {
    if validate_bin_for_mode(name, data, mode, n6).is_err() {
        return false;
    }
    if !n6 && check_mode_label && !non_n6_mode_label_compatible(data, mode) {
        return false;
    }
    !require_calibrated_l96 || bin_is_calibrated_l96(path, data)
}

fn find_flat_default_trigger_across_mounts(mounts: &[CalibMount], names: &[&str]) -> bool {
    for m in mounts {
        if is_override_mount(m) {
            continue;
        }
        for &name in names {
            for base in [m.dir.clone(), m.dir.join("bob")] {
                let Some((path, 1024 | 1028)) = file_nonempty(&base, name) else {
                    continue;
                };
                let Ok(data) = fs::read(&path) else {
                    continue;
                };
                if !bin_crc_valid(&data) {
                    continue;
                }
                let chip = bin_blob_chip_family(&path, &data);
                if (chip == BobBinChip::Unknown
                    || matches!(chip, BobBinChip::Gn28l96 | BobBinChip::Gn28l97))
                    && bin_page83_apd_lut_is_flat(&data)
                {
                    return true;
                }
            }
        }
    }
    false
}

fn find_bin_in_mount_names(
    dir: &Path,
    names: &[&str],
    mode: u8,
    n6: bool,
    check_mode_label: bool,
    require_calibrated_l96: bool,
) -> Option<(PathBuf, Vec<u8>)> {
    for &name in names {
        for base in [dir.to_path_buf(), dir.join("bob")] {
            let Some((path, 1024 | 1028)) = file_nonempty(&base, name) else {
                continue;
            };
            let Ok(data) = fs::read(&path) else {
                continue;
            };
            if bin_candidate_accepted(
                name,
                &path,
                &data,
                mode,
                n6,
                check_mode_label,
                require_calibrated_l96,
            ) {
                return Some((path, data));
            }
        }
    }
    None
}

fn find_bin_in_mount_dir_scan(
    dir: &Path,
    mode: u8,
    require_calibrated_l96: bool,
) -> Option<(PathBuf, Vec<u8>)> {
    let want_epon = matches!(
        mode,
        ZTE_PON_MODE_EPON | ZTE_PON_MODE_10GEPON_ASYM | ZTE_PON_MODE_10GEPON_SYM
    );
    let pref_tag = if want_epon { "epon" } else { "gpon" };
    let mut fallback: Option<(PathBuf, Vec<u8>)> = None;

    for base in [dir.to_path_buf(), dir.join("bob")] {
        let Ok(rd) = fs::read_dir(&base) else {
            continue;
        };
        let mut names: Vec<String> = rd
            .flatten()
            .filter_map(|e| e.file_name().into_string().ok())
            .filter(|n| !n.starts_with('.') && n.to_ascii_lowercase().ends_with(".bin"))
            .collect();
        names.sort();
        for fname in names {
            let Some((path, 1024 | 1028)) = file_nonempty(&base, &fname) else {
                continue;
            };
            let Ok(data) = fs::read(&path) else {
                continue;
            };
            if !bin_candidate_accepted(
                &fname,
                &path,
                &data,
                mode,
                false,
                false,
                require_calibrated_l96,
            ) {
                continue;
            }
            if fname.to_ascii_lowercase().contains(pref_tag) {
                return Some((path, data));
            }
            if fallback.is_none() {
                fallback = Some((path, data));
            }
        }
    }
    fallback
}

fn find_bin_across_mounts(
    mounts: &[CalibMount],
    names: &[&str],
    mode: u8,
    n6: bool,
    only_override: bool,
    check_mode_label: bool,
    require_calibrated_l96: bool,
) -> Option<(usize, PathBuf, Vec<u8>)> {
    for (mnt_idx, m) in mounts.iter().enumerate() {
        if is_override_mount(m) != only_override {
            continue;
        }
        if let Some((path, data)) = find_bin_in_mount_names(
            &m.dir,
            names,
            mode,
            n6,
            check_mode_label,
            require_calibrated_l96,
        ) {
            return Some((mnt_idx, path, data));
        }
    }
    None
}

pub(crate) fn find_bin_in_mounts(mounts: &[CalibMount], mode: u8, n6: bool) -> Option<CalibTarget> {
    let exact_names = exact_mode_bin_names(mode, n6);

    // 1. Preserve explicit `/etc/zte-pon/bob/` overrides over factory MTD (never flat-fallback
    //    overrides, while still rejecting corrupt CRC blobs).
    if let Some((mnt_idx, src_path, _)) =
        find_bin_across_mounts(mounts, &exact_names, mode, n6, true, true, false)
    {
        return Some(CalibTarget {
            kind: CalibTargetKind::Bin,
            mnt_idx,
            src_path,
            used_fallback: false,
            validation_mode: mode,
            flat_uncalibrated: false,
        });
    }
    if !n6 {
        for &sib_mode in sibling_modes_for_flat_fallback(mode, false) {
            let sib_names = exact_mode_bin_names(sib_mode, false);
            if let Some((mnt_idx, src_path, _)) =
                find_bin_across_mounts(mounts, &sib_names, sib_mode, false, true, true, false)
            {
                return Some(CalibTarget {
                    kind: CalibTargetKind::Bin,
                    mnt_idx,
                    src_path,
                    used_fallback: false,
                    validation_mode: sib_mode,
                    flat_uncalibrated: false,
                });
            }
        }
        if let Some((mnt_idx, src_path, _)) =
            find_bin_across_mounts(mounts, GENERIC_BIN_NAMES, mode, false, true, false, false)
        {
            return Some(CalibTarget {
                kind: CalibTargetKind::Bin,
                mnt_idx,
                src_path,
                used_fallback: false,
                validation_mode: mode,
                flat_uncalibrated: false,
            });
        }
    }

    // 2. Locate the primary factory calibration blob (exact mode first across all factory mounts).
    //    If an unprogrammable 1024B flat unknown-PN template (e.g. bobdefault_{epon,gpon}.bin)
    //    exists without an exact-mode programmable primary, treat it as a flat-template trigger
    //    for Passes 1-3 so we prefer a CRC-valid calibrated GN28L96/97 blob across all mounts.
    let mut factory_found =
        find_bin_across_mounts(mounts, &exact_names, mode, n6, false, true, false)
            .map(|(mnt_idx, path, data)| (mnt_idx, path, data, false, mode));

    if factory_found.is_none()
        && !n6
        && find_flat_default_trigger_across_mounts(mounts, &exact_names)
    {
        if let Some((cal_mnt, cal_path, _)) =
            find_bin_across_mounts(mounts, &exact_names, mode, false, false, true, true)
        {
            return Some(CalibTarget {
                kind: CalibTargetKind::Bin,
                mnt_idx: cal_mnt,
                src_path: cal_path,
                used_fallback: false,
                validation_mode: mode,
                flat_uncalibrated: false,
            });
        }
        for &sib_mode in sibling_modes_for_flat_fallback(mode, false) {
            let sib_names = exact_mode_bin_names(sib_mode, false);
            if let Some((sib_mnt, sib_path, _)) =
                find_bin_across_mounts(mounts, &sib_names, sib_mode, false, false, true, true)
            {
                return Some(CalibTarget {
                    kind: CalibTargetKind::Bin,
                    mnt_idx: sib_mnt,
                    src_path: sib_path,
                    used_fallback: true,
                    validation_mode: sib_mode,
                    flat_uncalibrated: false,
                });
            }
        }
        if let Some((gen_mnt, gen_path, _)) =
            find_bin_across_mounts(mounts, GENERIC_BIN_NAMES, mode, false, false, false, true)
        {
            return Some(CalibTarget {
                kind: CalibTargetKind::Bin,
                mnt_idx: gen_mnt,
                src_path: gen_path,
                used_fallback: true,
                validation_mode: mode,
                flat_uncalibrated: false,
            });
        }
        for (gen_mnt, m) in mounts.iter().enumerate() {
            if is_override_mount(m) {
                continue;
            }
            if let Some((gen_path, _)) = find_bin_in_mount_dir_scan(&m.dir, mode, true) {
                return Some(CalibTarget {
                    kind: CalibTargetKind::Bin,
                    mnt_idx: gen_mnt,
                    src_path: gen_path,
                    used_fallback: true,
                    validation_mode: mode,
                    flat_uncalibrated: false,
                });
            }
        }
    }

    if factory_found.is_none() && !n6 {
        for &sib_mode in sibling_modes_for_flat_fallback(mode, false) {
            let sib_names = exact_mode_bin_names(sib_mode, false);
            if let Some((mnt_idx, path, data)) =
                find_bin_across_mounts(mounts, &sib_names, sib_mode, false, false, true, false)
            {
                factory_found = Some((mnt_idx, path, data, true, sib_mode));
                break;
            }
        }
    }
    if factory_found.is_none() && !n6 {
        if let Some((mnt_idx, path, data)) =
            find_bin_across_mounts(mounts, GENERIC_BIN_NAMES, mode, false, false, false, false)
        {
            factory_found = Some((mnt_idx, path, data, true, mode));
        }
    }
    if factory_found.is_none() && !n6 {
        for (mnt_idx, m) in mounts.iter().enumerate() {
            if is_override_mount(m) {
                continue;
            }
            if let Some((path, data)) = find_bin_in_mount_dir_scan(&m.dir, mode, false) {
                factory_found = Some((mnt_idx, path, data, true, mode));
                break;
            }
        }
    }

    let (mnt_idx, src_path, factory_data, used_fallback, validation_mode) = factory_found?;

    // 3. Some GN28L96/GN28L97 boards ship both bob_GN28L96_gpon.bin and bob_GN28L96_epon.bin
    //    (or a generic unknown-PN bobdefault_{epon,gpon}.bin) in factory MTD, where only one
    //    blob was factory-calibrated while the other is an uncalibrated flat template (flat
    //    12-bit Page 0x83 APD LUT across 0x3c0..0x3ff, ignoring upper control bits like 0xa0
    //    at 0x3ee). Prefer a CRC-valid calibrated GN28L96/GN28L97 blob across three ordered
    //    passes (all factory mounts, including `bob/` subdirs on the same mount):
    //      Pass 1: same mode -> Pass 2: sibling gpon<->epon mode -> Pass 3: generic/untagged.
    //    GN28L95/GN25L95 blobs are excluded.
    let fchip = bin_blob_chip_family(&src_path, &factory_data);
    let maybe_l96_flat = bin_apd_lut_is_flat(&src_path, &factory_data)
        || (fchip == BobBinChip::Unknown && bin_page83_apd_lut_is_flat(&factory_data));

    if !maybe_l96_flat {
        return Some(CalibTarget {
            kind: CalibTargetKind::Bin,
            mnt_idx,
            src_path,
            used_fallback,
            validation_mode,
            flat_uncalibrated: false,
        });
    }

    // Pass 1: CRC-valid calibrated GN28L96/GN28L97 same-mode blob (same mount `bob/` or other mount)
    if let Some((cal_mnt, cal_path, _)) =
        find_bin_across_mounts(mounts, &exact_names, mode, n6, false, true, true)
    {
        return Some(CalibTarget {
            kind: CalibTargetKind::Bin,
            mnt_idx: cal_mnt,
            src_path: cal_path,
            used_fallback: false,
            validation_mode: mode,
            flat_uncalibrated: false,
        });
    }

    if !n6 {
        // Pass 2: CRC-valid calibrated GN28L96/GN28L97 sibling-mode blob
        for &sib_mode in sibling_modes_for_flat_fallback(mode, false) {
            let sib_names = exact_mode_bin_names(sib_mode, false);
            if let Some((sib_mnt, sib_path, _)) =
                find_bin_across_mounts(mounts, &sib_names, sib_mode, false, false, true, true)
            {
                return Some(CalibTarget {
                    kind: CalibTargetKind::Bin,
                    mnt_idx: sib_mnt,
                    src_path: sib_path,
                    used_fallback: true,
                    validation_mode: sib_mode,
                    flat_uncalibrated: false,
                });
            }
        }

        // Pass 3: CRC-valid calibrated GN28L96/GN28L97 generic/untagged blob (bob.bin, GN28L96.bin, etc.)
        if let Some((gen_mnt, gen_path, _)) =
            find_bin_across_mounts(mounts, GENERIC_BIN_NAMES, mode, false, false, false, true)
        {
            return Some(CalibTarget {
                kind: CalibTargetKind::Bin,
                mnt_idx: gen_mnt,
                src_path: gen_path,
                used_fallback: true,
                validation_mode: mode,
                flat_uncalibrated: false,
            });
        }
        for (gen_mnt, m) in mounts.iter().enumerate() {
            if is_override_mount(m) {
                continue;
            }
            if let Some((gen_path, _)) = find_bin_in_mount_dir_scan(&m.dir, mode, true) {
                return Some(CalibTarget {
                    kind: CalibTargetKind::Bin,
                    mnt_idx: gen_mnt,
                    src_path: gen_path,
                    used_fallback: true,
                    validation_mode: mode,
                    flat_uncalibrated: false,
                });
            }
        }
    }

    Some(CalibTarget {
        kind: CalibTargetKind::Bin,
        mnt_idx,
        src_path,
        used_fallback,
        validation_mode,
        flat_uncalibrated: true,
    })
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn write_calib_state_file(
    root_override: Option<&Path>,
    mode: u8,
    status: &str,
    chip: &str,
    fmt: &str,
    part_idx: &str,
    part_name: &str,
    src_path: &str,
    bus: i32,
    wrote: u32,
    apd_head: &[u8; 4],
    a2_60: &[u8; 10],
    echo_stdout: bool,
) {
    let requested_mode = ferro_sys::pon::mode_name(mode);
    let body = format!(
        "calib_requested_mode={requested_mode}\ncalib_status={status}\ncalib_chip={chip}\ncalib_format={fmt}\n\
         calib_part={}\ncalib_part_name={}\ncalib_source={}\n\
         calib_bus={bus}\ncalib_bytes={wrote}\n\
         apd_lut_head=0x{:02x} 0x{:02x} 0x{:02x} 0x{:02x}\n\
         calib_a2_60=0x{:02x} 0x{:02x} 0x{:02x} 0x{:02x} 0x{:02x} 0x{:02x} 0x{:02x} 0x{:02x} 0x{:02x} 0x{:02x}\n",
        if part_idx.is_empty() { "none" } else { part_idx },
        if part_name.is_empty() { "none" } else { part_name },
        if src_path.is_empty() { "none" } else { src_path },
        apd_head[0], apd_head[1], apd_head[2], apd_head[3],
        a2_60[0], a2_60[1], a2_60[2], a2_60[3], a2_60[4],
        a2_60[5], a2_60[6], a2_60[7], a2_60[8], a2_60[9],
    );
    let st_path = resolve_sys_path(root_override, ZTE_PON_CALIB_STATE);
    let _ = atomic_write_file(&st_path, body.as_bytes(), false);
    if echo_stdout {
        print!("{body}");
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU64, Ordering};

    static NEXT_TEST_ID: AtomicU64 = AtomicU64::new(1);

    struct TestDir(PathBuf);

    impl TestDir {
        fn new(tag: &str) -> Self {
            let n = NEXT_TEST_ID.fetch_add(1, Ordering::Relaxed);
            let dir = std::env::temp_dir().join(format!(
                "zte-pon-sources-{tag}-{}-{n}",
                std::process::id()
            ));
            let _ = fs::remove_dir_all(&dir);
            fs::create_dir_all(&dir).unwrap();
            Self(dir)
        }
    }

    impl Drop for TestDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn make_bosa_blob_opts(
        pn: &[u8],
        label: &[u8],
        flat_lut: bool,
        base_dac: u16,
        set_ee_a0: bool,
        add_crc: bool,
    ) -> Vec<u8> {
        let mut bytes = vec![0u8; 1024];
        let pn_len = pn.len().min(7);
        bytes[0x28..0x28 + pn_len].copy_from_slice(&pn[..pn_len]);
        bytes[0x30..0x30 + label.len()].copy_from_slice(label);
        for idx in 0..32usize {
            let v: u16 = if flat_lut {
                base_dac
            } else {
                base_dac.wrapping_add(idx as u16)
            };
            let mut hi = ((v >> 8) & 0x0f) as u8;
            if set_ee_a0 && idx == 23 {
                // Real ZTE GN28L96/GN28L97 hardware control nibble at blob+0x3ee (Page 0x83 reg 0xee)
                hi |= 0xa0;
            }
            bytes[0x3c0 + idx * 2] = hi;
            bytes[0x3c0 + idx * 2 + 1] = (v & 0xff) as u8;
        }
        if add_crc {
            bytes.extend_from_slice(&crc32_ieee(&bytes).to_le_bytes());
        }
        bytes
    }

    fn make_bosa_blob(chip: &[u8; 7], label: &[u8], flat_val: Option<u16>) -> Vec<u8> {
        match flat_val {
            Some(v) => make_bosa_blob_opts(chip, label, true, v, false, true),
            None => make_bosa_blob_opts(chip, label, false, 0x0040, false, true),
        }
    }

    #[test]
    fn flat_apd_lut_detection_matches_gn28l96_and_gn28l97_only() {
        let flat96 = make_bosa_blob(b"GN28L96", b"XEPON", Some(0x004a));
        let cal96 = make_bosa_blob(b"GN28L96", b"XGPON", None);
        let flat97 = make_bosa_blob(b"GN28L97", b"XEPON", Some(0x004a));
        let cal97 = make_bosa_blob(b"GN28L97", b"XGPON", None);
        let flat95 = make_bosa_blob(b"GN28L95", b"", Some(0x004a));

        assert!(bin_apd_lut_is_flat(Path::new("bob_GN28L96_epon.bin"), &flat96));
        assert!(!bin_apd_lut_is_flat(Path::new("bob_GN28L96_gpon.bin"), &cal96));
        assert!(bin_apd_lut_is_flat(Path::new("bob_GN28L97_epon.bin"), &flat97));
        assert!(!bin_apd_lut_is_flat(Path::new("bob_GN28L97_gpon.bin"), &cal97));
        assert!(!bin_apd_lut_is_flat(Path::new("bob_GN28L95_epon.bin"), &flat95));
    }

    #[test]
    fn flat_apd_lut_masks_upper_control_bits_0xa04a_vs_0xa0f5() {
        // Real ZTE GN28L97 uncalibrated template: 0x004a x31 + 0xa04a at blob+0x3ee (idx 23)
        let tpl = make_bosa_blob_opts(b"GN28L97", b"", true, 0x004a, true, true);
        assert_eq!(&tpl[0x3ee..0x3f0], &[0xa0, 0x4a]);
        assert!(bin_apd_lut_is_flat(Path::new("bob_GN28L96_epon.bin"), &tpl));
        assert!(bin_page83_apd_lut_is_flat(&tpl));

        // Real ZTE GN28L97 calibrated ramp: base 0x00de -> idx 23 is 0x00f5 -> 0xa0f5 at 0x3ee
        let ramp = make_bosa_blob_opts(b"GN28L97", b"", false, 0x00de, true, true);
        assert_eq!(&ramp[0x3ee..0x3f0], &[0xa0, 0xf5]);
        assert!(!bin_apd_lut_is_flat(Path::new("bob_GN28L96_gpon.bin"), &ramp));
        assert!(!bin_page83_apd_lut_is_flat(&ramp));

        // GN28L95 / GN25L95 isolation: constant 0x2000 at 0x3c0..0x3ff must NEVER be treated as flat
        let mut l95 = make_bosa_blob_opts(b"GN28L95", b"", true, 0x0000, false, true);
        for chunk in l95[0x3c0..0x400].chunks_exact_mut(2) {
            chunk.copy_from_slice(&0x2000u16.to_be_bytes());
        }
        let crc = crc32_ieee(&l95[..1024]);
        l95[1024..1028].copy_from_slice(&crc.to_le_bytes());
        assert!(!bin_apd_lut_is_flat(Path::new("bob_GN28L95_epon.bin"), &l95));
        let l25 = make_bosa_blob_opts(b"GN25L95", b"", true, 0x004a, true, true);
        assert!(!bin_apd_lut_is_flat(Path::new("bob_GN25L95_epon.bin"), &l25));
    }

    #[test]
    fn gn28l96_97_flat_lut_hardening_shadowing_corrupt_crc_generic_and_cross_mount() {
        let td = TestDir::new("l96-hardening");
        let m0 = td.0.join("m0");
        let m0_bob = m0.join("bob");
        let m1 = td.0.join("m1");
        let ovr = td.0.join("ovr");
        fs::create_dir_all(&m0_bob).unwrap();
        fs::create_dir_all(&m1).unwrap();
        fs::create_dir_all(&ovr).unwrap();

        let make_mount = |dir: &Path, idx: &str, name: &str| CalibMount {
            dir: dir.to_path_buf(),
            part_idx: idx.to_string(),
            part_name: name.to_string(),
            mounted: false,
        };

        let assert_programmable = |tgt: &CalibTarget| {
            let raw = fs::read(&tgt.src_path).unwrap();
            assert!(
                validate_bin_for_mode(
                    &tgt.src_path.to_string_lossy(),
                    &raw,
                    tgt.validation_mode,
                    false
                )
                .is_ok(),
                "target {} (mode {}) must pass validate_bin_for_mode",
                tgt.src_path.display(),
                tgt.validation_mode
            );
        };

        // Case 1: Real ZTE GN28L97 flat template (0x004a + 0xa04a) in epon + calibrated ramp (0xa0f5) in gpon
        let p_epon = m0.join("bob_GN28L96_epon.bin");
        let p_gpon = m0.join("bob_GN28L96_gpon.bin");
        fs::write(&p_epon, make_bosa_blob_opts(b"GN28L97", b"", true, 0x004a, true, true)).unwrap();
        fs::write(&p_gpon, make_bosa_blob_opts(b"GN28L97", b"", false, 0x00de, true, true)).unwrap();
        let mounts_m0 = vec![make_mount(&m0, "mock0", "GN25L95_datas")];
        let tgt = find_bin_in_mounts(&mounts_m0, ZTE_PON_MODE_10GEPON_ASYM, false).unwrap();
        assert_eq!(tgt.src_path, p_gpon);
        assert!(tgt.used_fallback);
        assert!(!tgt.flat_uncalibrated);
        assert_programmable(&tgt);

        // Case 2: Unknown-PN bobdefault_epon.bin (1024B, empty PN, flat 0x004a/0xa04a) falls back to calibrated gpon
        fs::remove_file(&p_epon).unwrap();
        let p_def_epon = m0.join("bobdefault_epon.bin");
        fs::write(&p_def_epon, make_bosa_blob_opts(b"", b"", true, 0x004a, true, false)).unwrap();
        let tgt = find_bin_in_mounts(&mounts_m0, ZTE_PON_MODE_10GEPON_ASYM, false).unwrap();
        assert_eq!(tgt.src_path, p_gpon);
        assert!(tgt.used_fallback);
        assert!(!tgt.flat_uncalibrated);
        assert_programmable(&tgt);

        // Case 3: Cross-mount same-mode preference: m0 has flat bobdefault_epon.bin + cal gpon,
        // m1 has calibrated bob_GN28L96_epon.bin -> must prefer m1 same-mode (used_fallback=false).
        let p_m1_epon = m1.join("bob_GN28L96_epon.bin");
        fs::write(&p_m1_epon, make_bosa_blob_opts(b"GN28L97", b"", false, 0x0120, true, true))
            .unwrap();
        let mounts_m0_m1 = vec![
            make_mount(&m0, "mock0", "GN25L95_datas"),
            make_mount(&m1, "mock1", "parameter tags"),
        ];
        let tgt = find_bin_in_mounts(&mounts_m0_m1, ZTE_PON_MODE_10GEPON_ASYM, false).unwrap();
        assert_eq!(tgt.src_path, p_m1_epon);
        assert_eq!(tgt.mnt_idx, 1);
        assert!(!tgt.used_fallback);
        assert_programmable(&tgt);
        fs::remove_file(&p_m1_epon).unwrap();

        // Case 4: Override preservation (even flat 0xa04a template in override mount wins over factory)
        let p_ovr_epon = ovr.join("bob_GN28L96_epon.bin");
        fs::write(&p_ovr_epon, make_bosa_blob_opts(b"GN28L97", b"", true, 0x004a, true, true))
            .unwrap();
        let mounts_ovr = vec![
            make_mount(&ovr, "override", "override"),
            make_mount(&m0, "mock0", "GN25L95_datas"),
        ];
        let tgt = find_bin_in_mounts(&mounts_ovr, ZTE_PON_MODE_10GEPON_ASYM, false).unwrap();
        assert_eq!(tgt.src_path, p_ovr_epon);
        assert_eq!(tgt.mnt_idx, 0);
        assert!(!tgt.used_fallback);
        assert_programmable(&tgt);
        fs::remove_file(&p_ovr_epon).unwrap();
        fs::remove_file(&p_def_epon).unwrap();
        fs::remove_file(&p_gpon).unwrap();

        // Case 5: GN28L95 isolation: flat GN28L95 epon stays selected, no fallback
        let p_95_epon = m0.join("bob_GN28L95_epon.bin");
        let p_95_gpon = m0.join("bob_GN28L95_gpon.bin");
        fs::write(&p_95_epon, make_bosa_blob_opts(b"GN28L95", b"", true, 0x0000, false, true))
            .unwrap();
        fs::write(&p_95_gpon, make_bosa_blob_opts(b"GN28L95", b"", false, 0x0100, false, true))
            .unwrap();
        let tgt = find_bin_in_mounts(&mounts_m0, ZTE_PON_MODE_10GEPON_ASYM, false).unwrap();
        assert_eq!(tgt.src_path, p_95_epon);
        assert!(!tgt.used_fallback);
        assert!(!tgt.flat_uncalibrated);
        assert_programmable(&tgt);
        fs::remove_file(&p_95_epon).unwrap();
        fs::remove_file(&p_95_gpon).unwrap();

        // Case 6: Single-mount same-mode shadowing: flat top-level epon + calibrated bob/epon +
        // calibrated top-level gpon -> must pick same-mode bob/epon (used_fallback=false).
        let p_bob_epon = m0_bob.join("bob_GN28L96_epon.bin");
        fs::write(&p_epon, make_bosa_blob_opts(b"GN28L97", b"", true, 0x004a, true, true)).unwrap();
        fs::write(&p_gpon, make_bosa_blob_opts(b"GN28L97", b"", false, 0x00dd, true, true)).unwrap();
        fs::write(&p_bob_epon, make_bosa_blob_opts(b"GN28L97", b"", false, 0x0130, true, true))
            .unwrap();
        let tgt = find_bin_in_mounts(&mounts_m0, ZTE_PON_MODE_10GEPON_ASYM, false).unwrap();
        assert_eq!(tgt.src_path, p_bob_epon);
        assert!(!tgt.used_fallback);
        assert!(!tgt.flat_uncalibrated);
        assert_programmable(&tgt);
        fs::remove_file(&p_bob_epon).unwrap();
        fs::remove_file(&p_gpon).unwrap();

        // Case 7: Single-mount sibling-mode shadowing: flat epon + flat bobdefault_gpon.bin +
        // calibrated bob/bob_GN28L96_gpon.bin -> skips flat sibling and picks bob/gpon.
        let p_def_gpon = m0.join("bobdefault_gpon.bin");
        let p_bob_gpon = m0_bob.join("bob_GN28L96_gpon.bin");
        fs::write(&p_def_gpon, make_bosa_blob_opts(b"GN28L97", b"", true, 0x004a, true, false))
            .unwrap();
        fs::write(&p_bob_gpon, make_bosa_blob_opts(b"GN28L97", b"", false, 0x00dd, true, true))
            .unwrap();
        let tgt = find_bin_in_mounts(&mounts_m0, ZTE_PON_MODE_10GEPON_ASYM, false).unwrap();
        assert_eq!(tgt.src_path, p_bob_gpon);
        assert!(tgt.used_fallback);
        assert!(!tgt.flat_uncalibrated);
        assert_programmable(&tgt);
        fs::remove_file(&p_def_gpon).unwrap();

        // Case 8: Cross-mount sibling shadowing: m0 has flat epon + flat gpon, m1 has calibrated gpon
        fs::write(&p_gpon, make_bosa_blob_opts(b"GN28L97", b"", true, 0x004a, true, true)).unwrap();
        let p_m1_gpon = m1.join("bob_GN28L96_gpon.bin");
        fs::write(&p_m1_gpon, make_bosa_blob_opts(b"GN28L97", b"", false, 0x00dd, true, true))
            .unwrap();
        fs::remove_file(&p_bob_gpon).unwrap();
        let tgt = find_bin_in_mounts(&mounts_m0_m1, ZTE_PON_MODE_10GEPON_ASYM, false).unwrap();
        assert_eq!(tgt.src_path, p_m1_gpon);
        assert_eq!(tgt.mnt_idx, 1);
        assert!(tgt.used_fallback);
        assert_programmable(&tgt);
        fs::remove_file(&p_m1_gpon).unwrap();
        fs::remove_file(&p_gpon).unwrap();

        // Case 9: Corrupt-CRC 1028B sibling blob must NOT hijack flat-LUT fallback
        let mut bad_gpon = make_bosa_blob_opts(b"GN28L97", b"", false, 0x00dd, true, true);
        bad_gpon[1027] ^= 0xff;
        fs::write(&p_gpon, &bad_gpon).unwrap();
        fs::write(&p_bob_gpon, make_bosa_blob_opts(b"GN28L97", b"", false, 0x00dd, true, true))
            .unwrap();
        let tgt = find_bin_in_mounts(&mounts_m0, ZTE_PON_MODE_10GEPON_ASYM, false).unwrap();
        assert_eq!(tgt.src_path, p_bob_gpon);
        assert!(tgt.used_fallback);
        assert!(!tgt.flat_uncalibrated);
        assert_programmable(&tgt);
        // Without bob/gpon, corrupt gpon alone must NOT be chosen (keep flat epon)
        fs::remove_file(&p_bob_gpon).unwrap();
        let tgt_no_hijack = find_bin_in_mounts(&mounts_m0, ZTE_PON_MODE_10GEPON_ASYM, false).unwrap();
        assert_eq!(tgt_no_hijack.src_path, p_epon);
        assert!(tgt_no_hijack.flat_uncalibrated);
        assert_programmable(&tgt_no_hijack);
        fs::remove_file(&p_gpon).unwrap();
        fs::remove_file(&p_epon).unwrap();

        // Case 10: Generic untagged calibrated bob.bin fallback when bobdefault_epon.bin is flat (unknown PN)
        fs::write(&p_def_epon, make_bosa_blob_opts(b"", b"", true, 0x004a, true, false)).unwrap();
        let p_generic = m0.join("bob.bin");
        fs::write(&p_generic, make_bosa_blob_opts(b"GN28L97", b"", false, 0x00dd, true, true))
            .unwrap();
        let tgt = find_bin_in_mounts(&mounts_m0, ZTE_PON_MODE_10GEPON_ASYM, false).unwrap();
        assert_eq!(tgt.src_path, p_generic);
        assert!(tgt.used_fallback);
        assert!(!tgt.flat_uncalibrated);
        assert_programmable(&tgt);

        // Case 11: Unprogrammable 1024B non-GN28L95 blob alone must NOT be returned as programmable target
        fs::remove_file(&p_generic).unwrap();
        assert!(find_bin_in_mounts(&mounts_m0, ZTE_PON_MODE_10GEPON_ASYM, false).is_none());
    }

    #[test]
    fn flat_gn28l96_template_falls_back_to_calibrated_sibling() {
        let td = TestDir::new("flat-fallback");
        let factory = td.0.join("mtd3");
        fs::create_dir_all(&factory).unwrap();
        let mounts = vec![CalibMount {
            dir: factory.clone(),
            part_idx: "mtd3".to_string(),
            part_name: "parameter tags".to_string(),
            mounted: false,
        }];

        // G7606V6 10G-EPON: flat epon template (constant 0x004a) + calibrated gpon sibling
        let epon_path = factory.join("bob_GN28L96_epon.bin");
        let gpon_path = factory.join("bob_GN28L96_gpon.bin");
        fs::write(&epon_path, make_bosa_blob(b"GN28L96", b"XEPON", Some(0x004a))).unwrap();
        fs::write(&gpon_path, make_bosa_blob(b"GN28L96", b"XGPON", None)).unwrap();

        let tgt = find_bin_in_mounts(&mounts, ZTE_PON_MODE_10GEPON_ASYM, false).unwrap();
        assert_eq!(tgt.src_path, gpon_path);
        assert!(tgt.used_fallback);
        assert!(!tgt.flat_uncalibrated);
        assert_eq!(tgt.validation_mode, ZTE_PON_MODE_XGPON);
        let sib_data = fs::read(&tgt.src_path).unwrap();
        assert!(validate_bin_for_mode(
            tgt.src_path.to_str().unwrap(),
            &sib_data,
            tgt.validation_mode,
            false
        )
        .is_ok());

        // F7615UV3b XG-PON: flat gpon template (constant 0x004a) + calibrated epon sibling
        fs::write(&gpon_path, make_bosa_blob(b"GN28L96", b"XGPON", Some(0x004a))).unwrap();
        fs::write(&epon_path, make_bosa_blob(b"GN28L96", b"XEPON", None)).unwrap();

        let tgt2 = find_bin_in_mounts(&mounts, ZTE_PON_MODE_XGPON, false).unwrap();
        assert_eq!(tgt2.src_path, epon_path);
        assert!(tgt2.used_fallback);
        assert!(!tgt2.flat_uncalibrated);
        assert_eq!(tgt2.validation_mode, ZTE_PON_MODE_10GEPON_ASYM);

        // If both blobs are flat, keep requested mode blob rather than failing
        fs::write(&epon_path, make_bosa_blob(b"GN28L96", b"XEPON", Some(0x004a))).unwrap();
        let tgt3 = find_bin_in_mounts(&mounts, ZTE_PON_MODE_XGPON, false).unwrap();
        assert_eq!(tgt3.src_path, gpon_path);
        assert!(!tgt3.used_fallback);
        assert!(tgt3.flat_uncalibrated);
        assert_eq!(tgt3.validation_mode, ZTE_PON_MODE_XGPON);
    }

    #[test]
    fn calibrated_gn28l96_blob_is_kept_without_fallback() {
        let td = TestDir::new("cal-kept");
        let factory = td.0.join("mtd3");
        fs::create_dir_all(&factory).unwrap();
        let mounts = vec![CalibMount {
            dir: factory.clone(),
            part_idx: "mtd3".to_string(),
            part_name: "parameter tags".to_string(),
            mounted: false,
        }];

        let epon_path = factory.join("bob_GN28L96_epon.bin");
        let gpon_path = factory.join("bob_GN28L96_gpon.bin");
        fs::write(&epon_path, make_bosa_blob(b"GN28L96", b"XEPON", None)).unwrap();
        fs::write(&gpon_path, make_bosa_blob(b"GN28L96", b"XGPON", None)).unwrap();

        let tgt_epon = find_bin_in_mounts(&mounts, ZTE_PON_MODE_10GEPON_ASYM, false).unwrap();
        assert_eq!(tgt_epon.src_path, epon_path);
        assert!(!tgt_epon.used_fallback);
        assert!(!tgt_epon.flat_uncalibrated);
        assert_eq!(tgt_epon.validation_mode, ZTE_PON_MODE_10GEPON_ASYM);

        let tgt_xgpon = find_bin_in_mounts(&mounts, ZTE_PON_MODE_XGPON, false).unwrap();
        assert_eq!(tgt_xgpon.src_path, gpon_path);
        assert!(!tgt_xgpon.used_fallback);
        assert!(!tgt_xgpon.flat_uncalibrated);
        assert_eq!(tgt_xgpon.validation_mode, ZTE_PON_MODE_XGPON);
    }

    #[test]
    fn etc_zte_pon_bob_override_is_preserved_over_factory_fallback() {
        let td = TestDir::new("override-preserved");
        let ovr_dir = td.0.join("etc/zte-pon/bob");
        let cache_dir = td.0.join("tmp/.zte-pon-calib-cache");
        fs::create_dir_all(&ovr_dir).unwrap();
        fs::create_dir_all(&cache_dir).unwrap();

        // Factory cache has flat epon template + calibrated gpon sibling
        fs::write(cache_dir.join(".part_meta"), "mtd3\nparameter tags\n").unwrap();
        fs::write(
            cache_dir.join("bob_GN28L96_epon.bin"),
            make_bosa_blob(b"GN28L96", b"XEPON", Some(0x004a)),
        )
        .unwrap();
        let factory_gpon = cache_dir.join("bob_GN28L96_gpon.bin");
        fs::write(&factory_gpon, make_bosa_blob(b"GN28L96", b"XGPON", None)).unwrap();

        // Explicit /etc/zte-pon/bob/ override (even with flat LUT) MUST win and never fallback
        let ovr_epon = ovr_dir.join("bob_GN28L96_epon.bin");
        fs::write(&ovr_epon, make_bosa_blob(b"GN28L96", b"XEPON", Some(0x0055))).unwrap();
        // Override dir config files must not hijack OEM factory BOB_CHIP_SELECT
        fs::write(ovr_dir.join("BOB_CHIP_SELECT"), "3\n").unwrap();

        let mset = CalibMountSet::open_lazy(Some(&td.0));
        assert_eq!(mset.mounts.len(), 2);
        assert!(is_override_mount(&mset.mounts[0]));
        assert!(!is_override_mount(&mset.mounts[1]));

        let mut cfg = CalibCfgMap::default();
        scan_oem_bob_config(&mset.mounts, &mut cfg);
        assert_eq!(cfg.chip_sel, -1, "override mount must be excluded from OEM config scan");

        let tgt = find_bin_in_mounts(&mset.mounts, ZTE_PON_MODE_10GEPON_ASYM, false).unwrap();
        assert_eq!(tgt.src_path, ovr_epon);
        assert!(!tgt.used_fallback);
        assert_eq!(tgt.mnt_idx, 0);

        // Remove the epon override (leave unrelated file so override mount still exists):
        // factory flat epon template should now fall back to calibrated factory gpon sibling.
        fs::remove_file(&ovr_epon).unwrap();
        let tgt2 = find_bin_in_mounts(&mset.mounts, ZTE_PON_MODE_10GEPON_ASYM, false).unwrap();
        assert_eq!(tgt2.src_path, factory_gpon);
        assert!(tgt2.used_fallback);
        assert_eq!(tgt2.mnt_idx, 1);
    }
}
