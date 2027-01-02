// SPDX-License-Identifier: GPL-2.0-only
//! Linux MTD, sysfs, ephemeral mknod, board/PCI detection, and atomic file write I/O
//! adapter for `zte-wlan-caldata`.

use std::ffi::CString;
use std::fs::{self, File};
use std::io::{self, Read, Write};
use std::os::raw::{c_char, c_int, c_void};
use std::path::{Component, Path, PathBuf};

use ferro_sys::libc_ffi::{self, mode_t, EINTR, O_CLOEXEC, O_CREAT, O_TRUNC, O_WRONLY};
use ferro_sys::sysfs;

use super::eeprom::{parse_sysfs_mac, parse_tagh0201_mac, parse_tagh0201_wifi_macs};
use super::jffs2::extract_jffs2_file;

pub const MAX_WLAN_PART_BYTES: usize = 8 * 1024 * 1024;
const S_IFCHR: mode_t = 0o020000;

extern "C" {
    fn mknod(pathname: *const c_char, mode: mode_t, dev: u64) -> c_int;
    fn unlink(pathname: *const c_char) -> c_int;
    fn rename(oldpath: *const c_char, newpath: *const c_char) -> c_int;
}

#[inline]
fn makedev(maj: u32, min: u32) -> u64 {
    (((maj as u64) & 0xffff_f000) << 32)
        | (((maj as u64) & 0x0000_0fff) << 8)
        | (((min as u64) & 0xffff_ff00) << 12)
        | ((min as u64) & 0x0000_00ff)
}

/// Resolve an absolute target path under an explicit `root` override (or `ZTE_SYSROOT` / `/`).
pub fn resolve_root_path(root: Option<&Path>, abs_path: &str) -> PathBuf {
    match root {
        Some(dir) => dir.join(abs_path.trim_start_matches('/')),
        None => sysfs::resolve_path(abs_path),
    }
}

/// Validate a relative firmware/sysfs subpath against path traversal.
pub fn is_safe_rel_path(rel: &str) -> bool {
    if rel.is_empty() || rel.starts_with('/') || rel.contains('\0') {
        return false;
    }
    Path::new(rel)
        .components()
        .all(|c| matches!(c, Component::Normal(_)))
}

// Read into the final allocation, without a 64 KiB stack buffer and a second copy.
// MTD character devices need a read bound, not a regular-file metadata length.
fn slurp_file_readonly(file: File) -> Option<Vec<u8>> {
    let mut buf = Vec::with_capacity(256 * 1024);
    file.take(MAX_WLAN_PART_BYTES as u64)
        .read_to_end(&mut buf)
        .ok()?;
    Some(buf)
}

pub fn slurp_readonly(path: &str) -> Option<Vec<u8>> {
    slurp_file_readonly(File::open(path).ok()?)
}

pub fn slurp_readonly_path(path: &Path) -> Option<Vec<u8>> {
    slurp_file_readonly(File::open(path).ok()?)
}

fn open_mtd_with_mknod_fallback(root: Option<&Path>, mtd_name: &str) -> Option<File> {
    let dev_path = resolve_root_path(root, &format!("/dev/{mtd_name}"));
    if let Ok(fd) = File::open(&dev_path) {
        return Some(fd);
    }

    // Ephemeral mknod fallback only applies on a live root filesystem.
    if root.is_some() || sysfs::sysroot().is_some() {
        return None;
    }

    let dev_sysfs = format!("/sys/class/mtd/{mtd_name}/dev");
    let text = fs::read_to_string(&dev_sysfs).ok()?;
    let (maj_s, min_s) = text.trim().split_once(':')?;
    let maj: u32 = maj_s.parse().ok()?;
    let min: u32 = min_s.parse().ok()?;
    if maj == 0 {
        return None;
    }

    let pid = unsafe { libc_ffi::getpid() };
    let tmp_node = format!("/tmp/.zte-{mtd_name}.{pid}");
    let c_tmp = CString::new(tmp_node.as_str()).ok()?;
    unsafe {
        unlink(c_tmp.as_ptr());
        if mknod(c_tmp.as_ptr(), S_IFCHR | 0o600, makedev(maj, min)) != 0 {
            return None;
        }
    }
    let fd = File::open(&tmp_node).ok();
    unsafe {
        unlink(c_tmp.as_ptr());
    }
    fd
}

/// Locate an MTD partition by `<root>/sys/class/mtd/mtdX/name` and read it read-only.
/// Returns `(bytes, "/dev/mtdX")`.
pub fn slurp_mtd_by_name_at(root: Option<&Path>, want_name: &str) -> Option<(Vec<u8>, String)> {
    let mtd_dir = resolve_root_path(root, "/sys/class/mtd");
    let entries = fs::read_dir(&mtd_dir).ok()?;
    for entry in entries.flatten() {
        let fname = entry.file_name();
        let Some(name_str) = fname.to_str() else {
            continue;
        };
        if !name_str.starts_with("mtd") || name_str.contains('r') {
            continue;
        }
        let sys_path = mtd_dir.join(name_str).join("name");
        let Ok(raw_name) = fs::read_to_string(&sys_path) else {
            continue;
        };
        let trimmed = raw_name.trim_end_matches(&['\n', '\r'][..]);
        if trimmed != want_name {
            continue;
        }
        let desc = format!("/dev/{name_str}");
        let fd = open_mtd_with_mknod_fallback(root, name_str)?;
        let buf = slurp_file_readonly(fd)?;
        return Some((buf, desc));
    }
    None
}

/// Locate an MTD partition by `/sys/class/mtd/mtdX/name` and read it read-only.
pub fn slurp_mtd_by_name(want_name: &str) -> Option<(Vec<u8>, String)> {
    slurp_mtd_by_name_at(None, want_name)
}

fn paramtag_has_wifi_macs(buf: &[u8]) -> bool {
    let (m0, m1) = parse_tagh0201_wifi_macs(buf);
    m0.is_some() || m1.is_some()
}

/// Attempt external `paramtag` read from `/tagparam/paramtag`, then JFFS2 `paramtag` and
/// `tagparam/paramtag` (plus raw `TAGH0201` fallback) from `mtd:"parameter tags"` /
/// `mtd:"parameter-tags"`.
pub fn read_external_paramtag_at(root: Option<&Path>) -> Option<(Vec<u8>, String)> {
    let ptag_file = resolve_root_path(root, "/tagparam/paramtag");
    if let Some(buf) = slurp_readonly_path(&ptag_file) {
        if paramtag_has_wifi_macs(&buf) {
            return Some((buf, "/tagparam/paramtag".to_string()));
        }
    }

    const PARAM_MTDS: &[&str] = &["parameter tags", "parameter-tags"];
    for part in PARAM_MTDS {
        let Some((pbuf, _)) = slurp_mtd_by_name_at(root, part) else {
            continue;
        };
        if let Some(ptag) = extract_jffs2_file(&pbuf, "paramtag") {
            if paramtag_has_wifi_macs(&ptag) {
                return Some((ptag, format!("mtd:{part}:/paramtag")));
            }
        }
        if let Some(ptag) = extract_jffs2_file(&pbuf, "tagparam/paramtag") {
            if paramtag_has_wifi_macs(&ptag) {
                return Some((ptag, format!("mtd:{part}:/tagparam/paramtag")));
            }
        }
        if paramtag_has_wifi_macs(&pbuf) {
            return Some((pbuf, format!("mtd:{part}")));
        }
    }

    None
}

/// Attempt external `paramtag` read from the active root filesystem.
pub fn read_external_paramtag() -> Option<(Vec<u8>, String)> {
    read_external_paramtag_at(None)
}

/// Read board factory MAC from `/tagparam/paramtag`, `"parameter tags"` / `"parameter-tags"` /
/// `"wlan"` / `"wlan_ext"` (checking raw `TAGH0201` and JFFS2 `paramtag` / `tagparam/paramtag`),
/// falling back to sysfs netdev MACs.
pub fn read_board_factory_mac_at(root: Option<&Path>) -> Option<[u8; 6]> {
    const TAG_MTDS: &[&str] = &["parameter tags", "parameter-tags", "wlan", "wlan_ext"];
    const NETDEV_FALLBACKS: &[&str] = &[
        "/sys/class/net/pon/address",
        "/sys/class/net/eth0/address",
        "/sys/class/net/lan1/address",
        "/sys/class/net/br-lan/address",
    ];

    let ptag_file = resolve_root_path(root, "/tagparam/paramtag");
    if let Some(buf) = slurp_readonly_path(&ptag_file) {
        if let Some(mac) = parse_tagh0201_mac(&buf) {
            return Some(mac);
        }
    }

    for part in TAG_MTDS {
        if let Some((pbuf, _)) = slurp_mtd_by_name_at(root, part) {
            if let Some(mac) = parse_tagh0201_mac(&pbuf) {
                return Some(mac);
            }
            for name in ["paramtag", "tagparam/paramtag"] {
                if let Some(ptag) = extract_jffs2_file(&pbuf, name) {
                    if let Some(mac) = parse_tagh0201_mac(&ptag) {
                        return Some(mac);
                    }
                }
            }
        }
    }

    for path in NETDEV_FALLBACKS {
        let resolved = resolve_root_path(root, path);
        if let Ok(line) = fs::read_to_string(&resolved) {
            if let Some(mac) = parse_sysfs_mac(&line) {
                return Some(mac);
            }
        }
    }

    None
}

/// Read board factory MAC from the active root filesystem.
pub fn read_board_factory_mac() -> Option<[u8; 6]> {
    read_board_factory_mac_at(None)
}

/// Detect board compatible string from `/tmp/sysinfo/board_name` or `/proc/device-tree/compatible`.
pub fn read_board_compatible_at(root: Option<&Path>) -> Option<String> {
    let board_name_path = resolve_root_path(root, "/tmp/sysinfo/board_name");
    if let Ok(raw) = fs::read_to_string(&board_name_path) {
        let trimmed = raw.trim();
        if !trimmed.is_empty() && trimmed != "generic" {
            return Some(trimmed.to_string());
        }
    }

    let compat_path = resolve_root_path(root, "/proc/device-tree/compatible");
    if let Ok(bytes) = fs::read(&compat_path) {
        let first = bytes.split(|&b| b == 0).next().unwrap_or(&[]);
        if let Ok(s) = std::str::from_utf8(first) {
            let trimmed = s.trim();
            if !trimmed.is_empty() {
                return Some(trimmed.to_string());
            }
        }
    }

    None
}

/// Detect MediaTek MT7916 (`0x14c3:0x7906`) and MT7915 (`0x14c3:0x7915`) PCI devices.
pub fn detect_mt791x_pci_devices_at(root: Option<&Path>) -> (bool, bool) {
    let pci_dir = resolve_root_path(root, "/sys/bus/pci/devices");
    let Ok(entries) = fs::read_dir(&pci_dir) else {
        return (false, false);
    };
    let mut has_7906 = false;
    let mut has_7915 = false;
    for entry in entries.flatten() {
        let dev_dir = entry.path();
        let Ok(vendor) = fs::read_to_string(dev_dir.join("vendor")) else {
            continue;
        };
        if !vendor.trim().eq_ignore_ascii_case("0x14c3") {
            continue;
        }
        let Ok(device) = fs::read_to_string(dev_dir.join("device")) else {
            continue;
        };
        match device.trim().to_ascii_lowercase().as_str() {
            "0x7906" => has_7906 = true,
            "0x7915" => has_7915 = true,
            _ => {}
        }
    }
    (has_7906, has_7915)
}

/// Load firmware bytes via kernel sysfs fallback `/sys/$DEVPATH/{loading,data}`.
pub fn sysfs_load_fw_at(root: Option<&Path>, devpath: &str, data: &[u8]) -> io::Result<()> {
    let trimmed = devpath.trim_start_matches('/');
    if !is_safe_rel_path(trimmed) {
        return Err(io::Error::from_raw_os_error(libc_ffi::EINVAL));
    }
    let dir = resolve_root_path(root, &format!("/sys/{trimmed}"));
    if !dir.is_dir() {
        return Err(io::Error::from_raw_os_error(libc_ffi::ENOENT));
    }
    let loading = dir.join("loading");
    let data_file = dir.join("data");

    fs::write(&loading, b"1\n")?;
    let write_res = File::create(&data_file).and_then(|mut f| f.write_all(data));
    match write_res {
        Ok(()) => fs::write(&loading, b"0\n"),
        Err(e) => {
            let _ = fs::write(&loading, b"-1\n");
            Err(e)
        }
    }
}

/// Atomically write `data` to `out_path` via `{out_path}.tmp.{pid}` + `rename()`.
pub fn write_atomic(out_path: &str, data: &[u8]) -> io::Result<()> {
    let pid = unsafe { libc_ffi::getpid() };
    let tmp_path = format!("{out_path}.tmp.{pid}");
    let c_tmp = CString::new(tmp_path.as_str())
        .map_err(|_| io::Error::from_raw_os_error(libc_ffi::EINVAL))?;
    let c_out = CString::new(out_path)
        .map_err(|_| io::Error::from_raw_os_error(libc_ffi::EINVAL))?;

    let fd = unsafe {
        libc_ffi::open(
            c_tmp.as_ptr(),
            O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC,
            0o644,
        )
    };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }

    let mut written = 0usize;
    while written < data.len() {
        let w = unsafe {
            libc_ffi::write(
                fd,
                data[written..].as_ptr() as *const c_void,
                data.len() - written,
            )
        };
        if w < 0 {
            let err = io::Error::last_os_error();
            if err.raw_os_error() == Some(EINTR) {
                continue;
            }
            unsafe {
                libc_ffi::close(fd);
                unlink(c_tmp.as_ptr());
            }
            return Err(err);
        }
        written += w as usize;
    }

    if unsafe { libc_ffi::close(fd) } != 0 {
        let err = io::Error::last_os_error();
        unsafe {
            unlink(c_tmp.as_ptr());
        }
        return Err(err);
    }

    if unsafe { rename(c_tmp.as_ptr(), c_out.as_ptr()) } != 0 {
        let err = io::Error::last_os_error();
        unsafe {
            unlink(c_tmp.as_ptr());
        }
        return Err(err);
    }

    Ok(())
}

/// Create parent directories if needed and atomically write `data` to `out_path`.
pub fn write_atomic_path(out_path: &Path, data: &[u8]) -> io::Result<()> {
    if let Some(parent) = out_path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent)?;
        }
    }
    let out_str = out_path
        .to_str()
        .ok_or_else(|| io::Error::from_raw_os_error(libc_ffi::EINVAL))?;
    write_atomic(out_str, data)
}
