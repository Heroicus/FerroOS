// SPDX-License-Identifier: GPL-2.0-only
//! Sysroot-aware hardware, MTD/UBI geometry, memory, and filesystem helpers.

use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

/// Resolve an absolute Linux path (e.g. `"/etc/config/system"`) against `sysroot`.
pub fn resolve_sysroot(sysroot: &Path, abs_or_rel: &str) -> PathBuf {
    let trimmed = abs_or_rel.trim_start_matches('/');
    if sysroot == Path::new("/") {
        PathBuf::from(format!("/{trimmed}"))
    } else if trimmed.is_empty() {
        sysroot.to_path_buf()
    } else {
        sysroot.join(trimmed)
    }
}

pub fn now_unix_sec() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// Query available bytes for `<sysroot>/tmp` (honoring `<sysroot>/tmp/.ferro_tmp_avail_bytes`
/// strictly in isolated non-root test sysroots; live `/` always queries real `statvfs("/tmp")`).
pub fn tmp_avail_bytes(sysroot: &Path) -> Option<u64> {
    if sysroot != Path::new("/") {
        let mock = sysroot.join("tmp/.ferro_tmp_avail_bytes");
        if let Ok(raw) = fs::read_to_string(&mock) {
            if let Ok(v) = raw.trim().parse::<u64>() {
                return Some(v);
            }
        }
    }
    fs_avail_bytes(&resolve_sysroot(sysroot, "/tmp"))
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

/// Set file mtime/atime in seconds via `utimensat(AT_FDCWD, path, times, 0)`.
#[cfg(unix)]
pub fn set_file_mtime(path: &Path, mtime_sec: u64) {
    use std::ffi::CString;
    use std::os::raw::{c_char, c_int, c_long};
    use std::os::unix::ffi::OsStrExt;

    #[repr(C)]
    struct Timespec {
        tv_sec: c_long,
        tv_nsec: c_long,
    }

    #[cfg(target_os = "macos")]
    const AT_FDCWD: c_int = -2;
    #[cfg(not(target_os = "macos"))]
    const AT_FDCWD: c_int = -100;

    extern "C" {
        fn utimensat(
            dirfd: c_int,
            pathname: *const c_char,
            times: *const Timespec,
            flags: c_int,
        ) -> c_int;
    }

    if mtime_sec == 0 {
        return;
    }
    let Ok(cpath) = CString::new(path.as_os_str().as_bytes()) else {
        return;
    };
    let ts = Timespec {
        tv_sec: mtime_sec as c_long,
        tv_nsec: 0,
    };
    let times = [ts, Timespec { tv_sec: mtime_sec as c_long, tv_nsec: 0 }];
    unsafe {
        let _ = utimensat(AT_FDCWD, cpath.as_ptr(), times.as_ptr(), 0);
    }
}

#[cfg(not(unix))]
pub fn set_file_mtime(_path: &Path, _mtime_sec: u64) {}

#[cfg(unix)]
fn is_ignorable_chown_err(err: &std::io::Error) -> bool {
    // EPERM == 1 on both Linux and macOS (unprivileged host tests or userns)
    err.raw_os_error() == Some(1)
}

/// Set ownership (`fchown`) on an open file descriptor, best-effort ignoring `EPERM`.
#[cfg(unix)]
pub fn set_fd_owner(fd: std::os::unix::io::RawFd, uid: u64, gid: u64) -> std::io::Result<()> {
    use std::os::raw::{c_int, c_uint};
    extern "C" {
        fn fchown(fd: c_int, owner: c_uint, group: c_uint) -> c_int;
    }
    let (Ok(u), Ok(g)) = (u32::try_from(uid), u32::try_from(gid)) else {
        return Ok(());
    };
    if unsafe { fchown(fd, u as c_uint, g as c_uint) } == 0 {
        Ok(())
    } else {
        let err = std::io::Error::last_os_error();
        if is_ignorable_chown_err(&err) {
            Ok(())
        } else {
            Err(err)
        }
    }
}

#[cfg(not(unix))]
pub fn set_fd_owner(_fd: i32, _uid: u64, _gid: u64) -> std::io::Result<()> {
    Ok(())
}

/// Set ownership (`chown` or `lchown`) on a filesystem path, best-effort ignoring `EPERM`.
#[cfg(unix)]
pub fn set_path_owner(
    path: &Path,
    uid: u64,
    gid: u64,
    follow_symlinks: bool,
) -> std::io::Result<()> {
    use std::ffi::CString;
    use std::os::raw::{c_char, c_int, c_uint};
    use std::os::unix::ffi::OsStrExt;
    extern "C" {
        fn chown(path: *const c_char, owner: c_uint, group: c_uint) -> c_int;
        fn lchown(path: *const c_char, owner: c_uint, group: c_uint) -> c_int;
    }
    let (Ok(u), Ok(g)) = (u32::try_from(uid), u32::try_from(gid)) else {
        return Ok(());
    };
    let Ok(cpath) = CString::new(path.as_os_str().as_bytes()) else {
        return Ok(());
    };
    let rc = unsafe {
        if follow_symlinks {
            chown(cpath.as_ptr(), u as c_uint, g as c_uint)
        } else {
            lchown(cpath.as_ptr(), u as c_uint, g as c_uint)
        }
    };
    if rc == 0 {
        Ok(())
    } else {
        let err = std::io::Error::last_os_error();
        if is_ignorable_chown_err(&err) {
            Ok(())
        } else {
            Err(err)
        }
    }
}

#[cfg(not(unix))]
pub fn set_path_owner(
    _path: &Path,
    _uid: u64,
    _gid: u64,
    _follow_symlinks: bool,
) -> std::io::Result<()> {
    Ok(())
}

/// Read `MemAvailable` (falling back to `MemFree + Buffers + Cached`) from `<sysroot>/proc/meminfo`.
pub fn read_mem_available_bytes(sysroot: &Path) -> Option<u64> {
    let text = fs::read_to_string(resolve_sysroot(sysroot, "/proc/meminfo")).ok()?;
    let mut avail_kib: Option<u64> = None;
    let mut free_kib: u64 = 0;
    let mut buffers_kib: u64 = 0;
    let mut cached_kib: u64 = 0;
    let mut any = false;

    for line in text.lines() {
        let Some((k, rest)) = line.split_once(':') else {
            continue;
        };
        let Some(v) = rest.split_whitespace().next().and_then(|s| s.parse::<u64>().ok()) else {
            continue;
        };
        match k.trim() {
            "MemAvailable" => {
                avail_kib = Some(v);
                any = true;
            }
            "MemFree" => {
                free_kib = v;
                any = true;
            }
            "Buffers" => {
                buffers_kib = v;
                any = true;
            }
            "Cached" => {
                cached_kib = v;
                any = true;
            }
            _ => {}
        }
    }
    if !any {
        return None;
    }
    let kib = avail_kib.unwrap_or_else(|| free_kib.saturating_add(buffers_kib).saturating_add(cached_kib));
    Some(kib.saturating_mul(1024))
}

/// Detect currently staged firmware bytes in `<sysroot>/tmp` when `staged_fw_bytes == 0`.
pub fn detect_staged_firmware_bytes(sysroot: &Path) -> u64 {
    let mut total = 0u64;
    for rel in [
        "/tmp/sysupgrade.img",
        "/tmp/zte-ota/firmware.bin",
        "/tmp/ferro-firmware.bin",
    ] {
        if let Ok(meta) = fs::metadata(resolve_sysroot(sysroot, rel)) {
            if meta.is_file() {
                total = total.saturating_add(meta.len());
            }
        }
    }
    total
}

/// Read available UBIFS data bytes from `<sysroot>/sys/class/ubi/ubi*` for packing budget.
///
/// Formula (aligned with `#1208` Sec 3D):
/// `avail_ubi_bytes = (avail_lebs + rootfs_lebs + data_lebs - needed_rootfs_lebs - 24) * leb`
/// where `needed_rootfs_lebs` defaults to current `rootfs_lebs` (giving `(avail_lebs + data_lebs - 24) * leb`).
///
/// On Syzygy dual-UBI (`ubi0` = `rootfs`, `ubi1` = `rootfs_data`), explicitly prefers the UBI
/// device hosting `rootfs_data` so `ubi0`'s zero `rootfs_data` volume never masks `ubi1`.
pub fn read_ubi_data_budget_bytes(sysroot: &Path, reserved_lebs: u64) -> Option<u64> {
    let ubi_root = resolve_sysroot(sysroot, "/sys/class/ubi");
    let entries = fs::read_dir(&ubi_root).ok()?;
    let mut fallback: Option<u64> = None;
    let mut devs: Vec<(String, PathBuf)> = entries
        .flatten()
        .filter_map(|entry| {
            let name = entry.file_name().to_string_lossy().into_owned();
            if name.starts_with("ubi") && !name.contains('_') {
                Some((name, entry.path()))
            } else {
                None
            }
        })
        .collect();
    devs.sort_by(|a, b| a.0.cmp(&b.0));

    for (name, dev_dir) in devs {
        let Some(leb) = read_u64_file(&dev_dir.join("eraseblock_size")) else {
            continue;
        };
        let Some(avail_lebs) = read_u64_file(&dev_dir.join("avail_eraseblocks")) else {
            continue;
        };
        if leb == 0 {
            continue;
        }
        let mut rootfs_lebs = 0u64;
        let mut data_lebs = 0u64;
        let mut has_data_vol = false;
        if let Ok(all_entries) = fs::read_dir(&ubi_root) {
            let prefix = format!("{name}_");
            for vol in all_entries.flatten() {
                let vname = vol.file_name().to_string_lossy().into_owned();
                if !vname.starts_with(&prefix) {
                    continue;
                }
                let vdir = vol.path();
                let Ok(label) = fs::read_to_string(vdir.join("name")) else {
                    continue;
                };
                let ebs = read_u64_file(&vdir.join("reserved_ebs")).unwrap_or(0);
                match label.trim() {
                    "rootfs" => rootfs_lebs = ebs,
                    "rootfs_data" => {
                        data_lebs = ebs;
                        has_data_vol = true;
                    }
                    _ => {}
                }
            }
        }
        if rootfs_lebs == 0 && data_lebs == 0 && avail_lebs == 0 {
            continue;
        }
        let total_lebs = avail_lebs
            .saturating_add(rootfs_lebs)
            .saturating_add(data_lebs);
        let usable_lebs = total_lebs
            .saturating_sub(rootfs_lebs)
            .saturating_sub(reserved_lebs);
        let budget = usable_lebs.saturating_mul(leb);
        if has_data_vol {
            return Some(budget);
        }
        if fallback.is_none() {
            fallback = Some(budget);
        }
    }
    fallback
}

fn read_u64_file(path: &Path) -> Option<u64> {
    fs::read_to_string(path).ok()?.trim().parse::<u64>().ok()
}

pub fn normalize_board(raw: &str) -> String {
    let trimmed = raw.trim().trim_matches('\0').trim();
    if trimmed.is_empty() {
        return String::new();
    }
    match trimmed.to_ascii_lowercase().as_str() {
        "zte,zxen-g100s-17n3" | "zte_zxen-g100s-17n3" | "zte_g100s-17n3" => {
            "zte,g100s-17n3".to_string()
        }
        "zte_g100p-17n3-256m" => "zte,g100p-17n3-256m".to_string(),
        "zte_g100p-17n6" | "zte,zxen-g100p-17n6" | "zte_zxen-g100p-17n6" => {
            "zte,g100p-17n6".to_string()
        }
        "zte,g7715v5"
        | "zte_g7715v5"
        | "zte,zxhn-g7715v5"
        | "zte_zxhn-g7715v5"
        | "zte,zx279133-g7715v5"
        | "zte_zx279133-g7715v5" => "zte,g7715v5".to_string(),
        "zte_f7715tv3" => "zte,f7715tv3".to_string(),
        // Preserve Syzygy brick-prevention guard: never normalize zte,g7615-cmcc or zte,hx5-fm1pro.
        "zte,g7615" | "zte_g7615" | "zte,g7615-cu" | "zte_g7615-cu" | "zte,g7615-ct"
        | "zte_g7615-ct" => "zte,g7615".to_string(),
        "zte,g7615a" | "zte_g7615a" | "zte,zxhn-g7615a" | "zte_zxhn-g7615a" => {
            "zte,g7615a".to_string()
        }
        other => other.to_string(),
    }
}

pub fn detect_board(sysroot: &Path) -> String {
    if let Ok(raw) = fs::read(resolve_sysroot(sysroot, "/proc/device-tree/compatible")) {
        if let Some(first) = raw
            .split(|&b| b == 0)
            .filter_map(|s| std::str::from_utf8(s).ok())
            .map(str::trim)
            .find(|s| !s.is_empty())
        {
            return normalize_board(first);
        }
    }
    if let Ok(text) = fs::read_to_string(resolve_sysroot(sysroot, "/tmp/sysinfo/board_name")) {
        let trimmed = text.trim();
        if !trimmed.is_empty() {
            return normalize_board(trimmed);
        }
    }
    String::new()
}

#[derive(Debug, Clone)]
pub struct MtdPart {
    pub dev: String,
    pub size: u64,
    pub erasesize: u64,
    pub name: String,
}

fn parse_proc_mtd(text: &str) -> Vec<MtdPart> {
    let mut out = Vec::new();
    for line in text.lines() {
        let trimmed = line.trim();
        if !trimmed.starts_with("mtd") {
            continue;
        }
        let Some((dev, rest)) = trimmed.split_once(':') else {
            continue;
        };
        let mut fields = rest.split_whitespace();
        let (Some(size_hex), Some(erase_hex)) = (fields.next(), fields.next()) else {
            continue;
        };
        let (Ok(size), Ok(erasesize)) = (
            u64::from_str_radix(size_hex, 16),
            u64::from_str_radix(erase_hex, 16),
        ) else {
            continue;
        };
        let name = rest.split('"').nth(1).unwrap_or("").trim().to_string();
        out.push(MtdPart {
            dev: dev.trim().to_string(),
            size,
            erasesize,
            name,
        });
    }
    out
}

fn read_mtd_offset(sysroot: &Path, dev: &str) -> Option<u64> {
    let p = resolve_sysroot(sysroot, &format!("/sys/class/mtd/{dev}/offset"));
    let raw = fs::read_to_string(p).ok()?;
    let trimmed = raw.trim();
    if let Some(hex) = trimmed
        .strip_prefix("0x")
        .or_else(|| trimmed.strip_prefix("0X"))
    {
        u64::from_str_radix(hex, 16).ok()
    } else {
        trimmed.parse::<u64>().ok()
    }
}

/// Infer live hardware `compat_version` from `<sysroot>/proc/device-tree/compatible` + `/proc/mtd`
/// (+ `/sys/class/mtd/mtdX/offset` when available), harmonized with `zte-ota/src/board.rs` and
/// `zte-g100-image.sh`.
pub fn detect_hw_compat_version(sysroot: &Path) -> Option<String> {
    let board = detect_board(sysroot);
    if board.is_empty() {
        return None;
    }
    let mtd_text = fs::read_to_string(resolve_sysroot(sysroot, "/proc/mtd")).ok()?;
    let parts = parse_proc_mtd(&mtd_text);
    let k = parts.iter().find(|p| p.name == "kernel")?;
    let rescue = parts.iter().find(|p| p.name == "rescue");

    if matches!(board.as_str(), "zte,g7615" | "zte,g7615a") {
        let r = parts.iter().find(|p| p.name == "rootfs")?;
        let d = parts.iter().find(|p| p.name == "rootfs_data")?;
        let peb_ok =
            k.erasesize == 0x20000 && r.erasesize == 0x20000 && d.erasesize == 0x20000;
        let sizes_ok =
            k.size == 0x00c0_0000 && r.size == 0x0680_0000 && d.size == 0x07d0_0000;
        let offsets_ok = match (
            read_mtd_offset(sysroot, &k.dev),
            read_mtd_offset(sysroot, &r.dev),
            read_mtd_offset(sysroot, &d.dev),
        ) {
            (Some(ko), Some(ro), Some(do_)) => {
                ko == 0x00d0_0000 && ro == 0x01a0_0000 && do_ == 0x0820_0000
            }
            _ => true,
        };
        return (rescue.is_none() && peb_ok && sizes_ok && offsets_ok)
            .then(|| "1.0".to_string());
    }

    let u = parts.iter().find(|p| p.name == "ubi")?;

    if k.size != 0x0100_0000 {
        return None;
    }
    let valid_g100_peb =
        k.erasesize == u.erasesize && matches!(k.erasesize, 0x20000 | 0x40000 | 0x80000);
    let min_256m = if u.erasesize == 0x80000 {
        0x0d10_0000
    } else {
        0x0d50_0000
    };
    let min_512m = if u.erasesize == 0x80000 {
        0x1cc0_0000
    } else {
        0x1d00_0000
    };

    match board.as_str() {
        "zte,g100p-17n6" => {
            if rescue.is_none() && valid_g100_peb && u.size >= min_512m && u.size % u.erasesize == 0
            {
                Some("2.0".to_string())
            } else {
                None
            }
        }
        "zte,g100s-17n3" => {
            if let Some(r) = rescue {
                if valid_g100_peb && r.size == 0x0100_0000 && u.size == 0x1c00_0000 {
                    return Some("3.0".to_string());
                }
                return None;
            }
            let koff = read_mtd_offset(sysroot, &k.dev).unwrap_or_else(|| {
                parts
                    .iter()
                    .take_while(|p| p.name != "kernel")
                    .map(|p| p.size)
                    .sum()
            });
            let valid_span = if koff == 0x01c0_0000 {
                u.size >= min_512m
            } else {
                u.size >= min_256m
            };
            if valid_g100_peb && valid_span && u.size % u.erasesize == 0 {
                Some("2.0".to_string())
            } else {
                None
            }
        }
        "zte,g100p-17n3-256m" | "zte,g7715v5" => {
            if rescue.is_none() && valid_g100_peb && u.size >= min_256m && u.size % u.erasesize == 0
            {
                Some("1.0".to_string())
            } else {
                None
            }
        }
        "zte,f7715tv3" => {
            if rescue.is_none() && u.size == 0x0d50_0000 {
                Some("1.0".to_string())
            } else {
                None
            }
        }
        _ => None,
    }
}

pub fn detect_ferro_version(sysroot: &Path) -> String {
    for rel in ["/etc/zwrt_version", "/rom/etc/zwrt_version"] {
        if let Ok(s) = fs::read_to_string(resolve_sysroot(sysroot, rel)) {
            let trimmed = s.trim();
            if !trimmed.is_empty() {
                return trimmed.to_string();
            }
        }
    }
    String::new()
}

pub fn detect_kernel_release(sysroot: &Path) -> String {
    if let Ok(s) = fs::read_to_string(resolve_sysroot(sysroot, "/proc/sys/kernel/osrelease")) {
        let trimmed = s.trim();
        if !trimmed.is_empty() {
            return trimmed.to_string();
        }
    }
    if let Ok(entries) = fs::read_dir(resolve_sysroot(sysroot, "/lib/modules")) {
        let mut names: Vec<String> = entries
            .flatten()
            .filter_map(|e| e.file_name().into_string().ok())
            .collect();
        names.sort();
        if let Some(first) = names.into_iter().next() {
            return first;
        }
    }
    String::new()
}

/// Extract 32-hex kernel vermagic from APK installed DB (`P:kernel` -> `V:` or `p:kernel=...`).
pub fn detect_kernel_vermagic(sysroot: &Path) -> String {
    for rel in ["/lib/apk/db/installed", "/rom/lib/apk/db/installed"] {
        let Ok(text) = fs::read_to_string(resolve_sysroot(sysroot, rel)) else {
            continue;
        };
        let mut in_kernel = false;
        for line in text.lines() {
            if line.is_empty() {
                in_kernel = false;
                continue;
            }
            if let Some(pkg) = line.strip_prefix("P:") {
                in_kernel = pkg.trim() == "kernel";
                continue;
            }
            if in_kernel {
                if let Some(ver) = line.strip_prefix("V:") {
                    // OpenWrt APK kernel version typically looks like 6.6.x~<32-hex>-r1
                    for part in ver.split(['~', '-', '_', '+']) {
                        if part.len() == 32 && part.bytes().all(|b| b.is_ascii_hexdigit()) {
                            return part.to_ascii_lowercase();
                        }
                    }
                }
            }
        }
    }
    String::new()
}

pub fn detect_boot_id(sysroot: &Path) -> String {
    if let Ok(s) = fs::read_to_string(resolve_sysroot(sysroot, "/proc/sys/kernel/random/boot_id")) {
        let trimmed = s.trim();
        if !trimmed.is_empty() {
            return trimmed.to_string();
        }
    }
    format!("boot-{}", now_unix_sec())
}

/// Read `compat_version` from `<sysroot>/etc/config/system` (fallback to live hardware detection).
pub fn detect_compat_version_for_manifest(sysroot: &Path) -> String {
    if let Ok(pkg) = ferro_common::uci::UciPackage::load(sysroot, "system") {
        if let Some(v) = pkg.get("@system[0]", "compat_version") {
            let trimmed = v.trim();
            if !trimmed.is_empty() {
                return trimmed.to_string();
            }
        }
    }
    detect_hw_compat_version(sysroot).unwrap_or_default()
}

/// Parse ROM package names (`P:`) and virtual provides (`p:`) from `<sysroot>/rom/lib/apk/db/installed`.
pub fn parse_apk_db_names_and_provides(path: &Path) -> (BTreeSet<String>, BTreeSet<String>) {
    let mut names = BTreeSet::new();
    let mut provides = BTreeSet::new();
    let Ok(text) = fs::read_to_string(path) else {
        return (names, provides);
    };
    for line in text.lines() {
        if let Some(p) = line.strip_prefix("P:") {
            let trimmed = p.trim();
            if !trimmed.is_empty() {
                names.insert(trimmed.to_string());
            }
        } else if let Some(prov) = line.strip_prefix("p:") {
            for tok in prov.split_whitespace() {
                let clean = tok
                    .split(['<', '>', '=', '~', '@'])
                    .next()
                    .unwrap_or("")
                    .trim();
                if !clean.is_empty() {
                    provides.insert(clean.to_string());
                }
            }
        }
    }
    (names, provides)
}

fn has_any_rc_start_link(sysroot: &Path, clean_name: &str) -> bool {
    let rc_dir = resolve_sysroot(sysroot, "/etc/rc.d");
    let Ok(entries) = fs::read_dir(&rc_dir) else {
        return false;
    };
    for entry in entries.flatten() {
        let name = entry.file_name();
        let s = name.to_string_lossy();
        if s.starts_with('S') && s.ends_with(clean_name) {
            let digits = &s[1..s.len() - clean_name.len()];
            if !digits.is_empty() && digits.bytes().all(|b| b.is_ascii_digit()) {
                return true;
            }
        }
    }
    false
}

fn read_ferro_app_json_enabled(sysroot: &Path, clean_name: &str) -> Option<bool> {
    let candidates: [&str; 2] = if clean_name == "mihomo" {
        ["/etc/ferro/proxy-mihomo.json", "/etc/ferro/app-mihomo.json"]
    } else {
        return read_single_ferro_json_enabled(sysroot, &format!("/etc/ferro/app-{clean_name}.json"));
    };
    for rel in candidates {
        if let Some(v) = read_single_ferro_json_enabled(sysroot, rel) {
            return Some(v);
        }
    }
    None
}

fn read_single_ferro_json_enabled(sysroot: &Path, abs_rel: &str) -> Option<bool> {
    let raw = fs::read_to_string(resolve_sysroot(sysroot, abs_rel)).ok()?;
    let doc = ferro_common::json::parse(&raw).ok()?;
    match doc.get("enabled")? {
        ferro_common::json::JsonValue::Bool(b) => Some(*b),
        ferro_common::json::JsonValue::Int(n) => Some(*n != 0),
        ferro_common::json::JsonValue::Uint(n) => Some(*n != 0),
        ferro_common::json::JsonValue::Str(s) => match s.trim().to_ascii_lowercase().as_str() {
            "true" | "1" | "yes" | "on" => Some(true),
            "false" | "0" | "no" | "off" => Some(false),
            _ => None,
        },
        _ => None,
    }
}

fn read_uci_lucky_enabled(sysroot: &Path) -> bool {
    let Ok(pkg) = ferro_common::uci::UciPackage::load(sysroot, "lucky") else {
        return false;
    };
    let main_sec = pkg
        .section_by_name("main")
        .or_else(|| pkg.section_by_name("lucky"))
        .or_else(|| pkg.section_by_index("lucky", 0));
    let Some(sec) = main_sec else {
        return false;
    };
    let Some(val) = sec.get("enabled") else {
        return false;
    };
    matches!(
        val.trim().to_ascii_lowercase().as_str(),
        "1" | "true" | "yes" | "on"
    )
}

/// Determine if an OpenWrt `/etc/init.d/<name>` service is enabled without spawning `/bin/sh`.
/// - Presence of any `/etc/rc.d/S[0-9]*<name>` symlink counts as enabled (even if a third-party
///   init script like `lucky` omits `K*` stop symlinks or `START=` metadata, preventing false
///   entries in `/etc/uci-defaults/10_disable_services`).
/// - Also honors explicit `"enabled": true` in `/etc/ferro/app-<name>.json` (or `proxy-mihomo.json`).
/// - For stop-only init scripts (`START=` absent, `STOP=` present), checks `/etc/rc.d/K<STOP><name>`.
pub fn is_init_service_enabled(sysroot: &Path, service_name: &str) -> bool {
    let clean_name = strip_sk_prefix(service_name);
    if has_any_rc_start_link(sysroot, clean_name) {
        return true;
    }
    if read_ferro_app_json_enabled(sysroot, clean_name) == Some(true) {
        return true;
    }
    let init_path = resolve_sysroot(sysroot, &format!("/etc/init.d/{service_name}"));
    let Ok(text) = fs::read_to_string(&init_path) else {
        return false;
    };
    let (start_val, stop_val) = parse_init_start_stop(&text);
    if start_val.is_none() {
        if let Some(ref k) = stop_val {
            let link = resolve_sysroot(sysroot, "/etc/rc.d").join(format!("K{k}{clean_name}"));
            return fs::symlink_metadata(&link).is_ok();
        }
    }
    false
}

/// Combined enablement check for preserved raw binaries (`mihomo`, `lucky`):
/// checks `/etc/rc.d/S*<id>`, `/etc/ferro/{app,proxy}-<id>.json`, and (for `lucky`) UCI `/etc/config/lucky`.
pub fn is_raw_binary_enabled(sysroot: &Path, id: &str) -> bool {
    if is_init_service_enabled(sysroot, id) {
        return true;
    }
    if id == "lucky" && read_uci_lucky_enabled(sysroot) {
        return true;
    }
    false
}

fn strip_sk_prefix(name: &str) -> &str {
    let b = name.as_bytes();
    if b.len() >= 3
        && (b[0] == b'S' || b[0] == b'K')
        && b[1].is_ascii_digit()
        && b[2].is_ascii_digit()
    {
        &name[3..]
    } else {
        name
    }
}

fn parse_init_start_stop(script: &str) -> (Option<String>, Option<String>) {
    let mut start = None;
    let mut stop = None;
    for raw in script.lines() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if let Some(rest) = line.strip_prefix("START=") {
            let val = extract_shell_scalar(rest);
            if !val.is_empty() {
                start = Some(val);
            }
        } else if let Some(rest) = line.strip_prefix("STOP=") {
            let val = extract_shell_scalar(rest);
            if !val.is_empty() {
                stop = Some(val);
            }
        }
    }
    (start, stop)
}

fn extract_shell_scalar(raw: &str) -> String {
    let before_comment = raw.split('#').next().unwrap_or("").trim();
    let token = before_comment.split_whitespace().next().unwrap_or("");
    token.trim_matches(|c| c == '\'' || c == '"').to_string()
}

/// Compare two files byte-for-byte in streaming 32 KiB chunks.
pub fn files_identical(a: &Path, b: &Path) -> bool {
    use std::io::Read;
    let (Ok(mut fa), Ok(mut fb)) = (fs::File::open(a), fs::File::open(b)) else {
        return false;
    };
    let (Ok(ma), Ok(mb)) = (fa.metadata(), fb.metadata()) else {
        return false;
    };
    if !ma.is_file() || !mb.is_file() || ma.len() != mb.len() {
        return false;
    }
    let mut ba = vec![0u8; 32 * 1024];
    let mut bb = vec![0u8; 32 * 1024];
    loop {
        let Ok(na) = fa.read(&mut ba) else {
            return false;
        };
        if na == 0 {
            return true;
        }
        if fb.read_exact(&mut bb[..na]).is_err() {
            return false;
        }
        if ba[..na] != bb[..na] {
            return false;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU64, Ordering};

    static SEQ: AtomicU64 = AtomicU64::new(0);

    #[test]
    fn syzygy_dual_ubi_budget_and_compat_detection() {
        let id = SEQ.fetch_add(1, Ordering::Relaxed);
        let root = std::env::temp_dir().join(format!(
            "ferro-upgrade-syzygy-{}-{id}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(root.join("proc/device-tree")).unwrap();
        fs::create_dir_all(root.join("sys/class/ubi/ubi0")).unwrap();
        fs::create_dir_all(root.join("sys/class/ubi/ubi0_0")).unwrap();
        fs::create_dir_all(root.join("sys/class/ubi/ubi1")).unwrap();
        fs::create_dir_all(root.join("sys/class/ubi/ubi1_0")).unwrap();

        fs::write(
            root.join("proc/device-tree/compatible"),
            b"zte,g7615\0zte,zx279132\0",
        )
        .unwrap();
        fs::write(
            root.join("proc/mtd"),
            "dev:    size   erasesize  name\n\
             mtd4: 00c00000 00020000 \"kernel\"\n\
             mtd6: 06800000 00020000 \"rootfs\"\n\
             mtd7: 07d00000 00020000 \"rootfs_data\"\n",
        )
        .unwrap();
        assert_eq!(detect_hw_compat_version(&root).as_deref(), Some("1.0"));

        // Dual-UBI layout: ubi0 holds rootfs (0 avail), ubi1 holds rootfs_data (900 LEBs)
        fs::write(root.join("sys/class/ubi/ubi0/eraseblock_size"), "126976\n").unwrap();
        fs::write(root.join("sys/class/ubi/ubi0/avail_eraseblocks"), "0\n").unwrap();
        fs::write(root.join("sys/class/ubi/ubi0_0/name"), "rootfs\n").unwrap();
        fs::write(root.join("sys/class/ubi/ubi0_0/reserved_ebs"), "400\n").unwrap();

        fs::write(root.join("sys/class/ubi/ubi1/eraseblock_size"), "126976\n").unwrap();
        fs::write(root.join("sys/class/ubi/ubi1/avail_eraseblocks"), "20\n").unwrap();
        fs::write(root.join("sys/class/ubi/ubi1_0/name"), "rootfs_data\n").unwrap();
        fs::write(root.join("sys/class/ubi/ubi1_0/reserved_ebs"), "900\n").unwrap();

        let budget = read_ubi_data_budget_bytes(&root, 24).expect("dual-ubi budget");
        assert_eq!(budget, (20 + 900 - 24) * 126_976);

        // Syzygy brick-prevention guard: zte,g7615-cmcc never normalizes to zte,g7615
        assert_ne!(normalize_board("zte,g7615-cmcc"), "zte,g7615");
        assert_eq!(normalize_board("zte,g7615-cu"), "zte,g7615");
        assert_eq!(normalize_board("zte,g7615a"), "zte,g7615a");

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn ferro_json_and_uci_lucky_enabled_use_structured_parsers() {
        let id = SEQ.fetch_add(1, Ordering::Relaxed);
        let root = std::env::temp_dir().join(format!(
            "ferro-upgrade-structured-{}-{id}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(root.join("etc/ferro")).unwrap();
        fs::create_dir_all(root.join("etc/config")).unwrap();

        // 1. Nested sub-object `"enabled": true` MUST NOT trick top-level check when top-level is false
        fs::write(
            root.join("etc/ferro/app-lucky.json"),
            r#"{"nested":{"enabled":true},"enabled":false}"#,
        )
        .unwrap();
        assert_eq!(
            read_single_ferro_json_enabled(&root, "/etc/ferro/app-lucky.json"),
            Some(false)
        );

        // Nested only without top-level `"enabled"` -> None (not true)
        fs::write(
            root.join("etc/ferro/app-lucky.json"),
            r#"{"nested":{"enabled":true}}"#,
        )
        .unwrap();
        assert_eq!(
            read_single_ferro_json_enabled(&root, "/etc/ferro/app-lucky.json"),
            None
        );

        // Top-level `"enabled": true` -> Some(true)
        fs::write(
            root.join("etc/ferro/app-lucky.json"),
            r#"{"nested":{"enabled":false},"enabled":true}"#,
        )
        .unwrap();
        assert_eq!(
            read_single_ferro_json_enabled(&root, "/etc/ferro/app-lucky.json"),
            Some(true)
        );

        // 2. UCI lucky: non-main rule section `option enabled '1'` MUST NOT override disabled `main` section
        fs::write(
            root.join("etc/config/lucky"),
            "config lucky 'main'\n\toption enabled '0'\n\nconfig rule 'r1'\n\toption enabled '1'\n",
        )
        .unwrap();
        assert!(!read_uci_lucky_enabled(&root));

        // Main section enabled '1' -> true
        fs::write(
            root.join("etc/config/lucky"),
            "config lucky 'main'\n\toption enabled '1'\n\nconfig rule 'r1'\n\toption enabled '0'\n",
        )
        .unwrap();
        assert!(read_uci_lucky_enabled(&root));

        // Unnamed first `config lucky` section -> true
        fs::write(
            root.join("etc/config/lucky"),
            "config lucky\n\toption enabled '1'\n",
        )
        .unwrap();
        assert!(read_uci_lucky_enabled(&root));

        let _ = fs::remove_dir_all(&root);
    }
}
