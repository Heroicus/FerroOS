// SPDX-License-Identifier: GPL-2.0-only
//! `zte-wlan-caldata`: Read-only MT7993/MT7916/MT7915/QCN9274 factory calibration
//! extractor supporting raw EEPROM and JFFS2 partitions with CRC32 verification,
//! external `TAGH0201` `paramtag` (`0x0101`/`0x0102`/`0x0104`) fallback, board-aware
//! `preinit` staging, and `hotplug-fw` firmware loading.

pub mod eeprom;
pub mod jffs2;
pub mod sys;
pub mod zlib;

use std::fs;
use std::os::unix::fs::symlink;
use std::path::{Path, PathBuf};

use self::eeprom::{
    apply_paramtag_wifi_macs, apply_paramtag_wifi_macs_from, compute_raw_eeprom_len,
    eeprom_has_factory_macs, is_mtk_eeprom_magic, maybe_patch_placeholder_mac, mt76_eeprom_len,
};
use self::jffs2::{extract_jffs2_file, extract_jffs2_file_exact};
use self::sys::{
    detect_mt791x_pci_devices_at, is_safe_rel_path, read_board_compatible_at,
    read_board_factory_mac, read_board_factory_mac_at, read_external_paramtag,
    read_external_paramtag_at, resolve_root_path, slurp_mtd_by_name_at, slurp_readonly,
    slurp_readonly_path, sysfs_load_fw_at, write_atomic, write_atomic_path,
};

pub const MT7993_FW_17N3: &str = "mediatek/mt7996/g100s-17n3-eeprom.bin";
pub const MT7993_FW_17N6: &str = "mediatek/mt7996/g100p-17n6-eeprom.bin";
pub const MT7993_ROM_FALLBACK: &str = "/lib/firmware/mediatek/mt7996/mt7990_eeprom_2i5i.bin";
pub const MT7993_EEPROM_LEN: usize = 7680;
pub const MT791X_EEPROM_LEN: usize = 4096;

const DEFAULT_MTDS: &[&str] = &["wlan", "wlan_ext", "usercfg"];
const ATH12K_PREFIX: &str = "ath12k/QCN9274/hw2.0/";

#[derive(Debug, Default, PartialEq, Eq)]
pub struct CaldataArgs {
    pub in_path: Option<String>,
    pub out_path: Option<String>,
    pub mt76_eeprom_path: Option<String>,
    pub jffs2_name: String,
}

#[derive(Debug, PartialEq, Eq)]
pub enum CaldataCmd {
    Extract(CaldataArgs),
    Preinit {
        root: Option<PathBuf>,
    },
    HotplugFw {
        firmware: String,
        devpath: Option<String>,
        root: Option<PathBuf>,
        rom_fallback: bool,
    },
}

#[derive(Debug, PartialEq, Eq)]
pub enum ArgError {
    Usage,
    MissingOutput,
}

/// Parse C `getopt(argc, argv, "i:o:e:n:")` style arguments (with `args[0]` = argv[0]).
pub fn parse_args(args: &[String]) -> Result<CaldataArgs, ArgError> {
    let mut parsed = CaldataArgs {
        in_path: None,
        out_path: None,
        mt76_eeprom_path: None,
        jffs2_name: "caldata".to_string(),
    };

    let mut i = 1usize;
    while i < args.len() {
        let a = args[i].as_str();
        if a == "--" {
            break;
        }
        if !a.starts_with('-') || a == "-" {
            // POSIX getopt stops at first non-option (or skips); no positional args are used.
            i += 1;
            continue;
        }
        let bytes = a.as_bytes();
        let opt = bytes[1] as char;
        let val = if bytes.len() > 2 {
            a[2..].to_string()
        } else {
            i += 1;
            if i >= args.len() {
                return Err(ArgError::Usage);
            }
            args[i].clone()
        };
        match opt {
            'i' => parsed.in_path = Some(val),
            'o' => parsed.out_path = Some(val),
            'e' => parsed.mt76_eeprom_path = Some(val),
            'n' => parsed.jffs2_name = val,
            _ => return Err(ArgError::Usage),
        }
        i += 1;
    }

    if parsed.out_path.is_none() && parsed.mt76_eeprom_path.is_none() {
        return Err(ArgError::MissingOutput);
    }

    Ok(parsed)
}

/// Parse full `zte-wlan-caldata` CLI including `preinit`, `hotplug-fw`, and legacy `-i/-n/-o/-e`.
pub fn parse_cmd(args: &[String]) -> Result<CaldataCmd, ArgError> {
    match args.get(1).map(|s| s.as_str()) {
        Some("preinit") => {
            let mut root: Option<PathBuf> = None;
            let mut i = 2usize;
            while i < args.len() {
                let a = args[i].as_str();
                if a == "--root" {
                    i += 1;
                    let dir = args.get(i).ok_or(ArgError::Usage)?;
                    if dir.is_empty() {
                        return Err(ArgError::Usage);
                    }
                    root = Some(PathBuf::from(dir));
                } else if let Some(dir) = a.strip_prefix("--root=") {
                    if dir.is_empty() {
                        return Err(ArgError::Usage);
                    }
                    root = Some(PathBuf::from(dir));
                } else {
                    return Err(ArgError::Usage);
                }
                i += 1;
            }
            Ok(CaldataCmd::Preinit { root })
        }
        Some("hotplug-fw") => {
            let mut firmware: Option<String> = None;
            let mut devpath: Option<String> = None;
            let mut root: Option<PathBuf> = None;
            let mut rom_fallback = true;
            let mut i = 2usize;
            while i < args.len() {
                let a = args[i].as_str();
                if a == "--firmware" {
                    i += 1;
                    let fw = args.get(i).ok_or(ArgError::Usage)?;
                    firmware = Some(fw.clone());
                } else if let Some(fw) = a.strip_prefix("--firmware=") {
                    firmware = Some(fw.to_string());
                } else if a == "--devpath" {
                    i += 1;
                    let dp = args.get(i).ok_or(ArgError::Usage)?;
                    if !dp.is_empty() {
                        devpath = Some(dp.clone());
                    }
                } else if let Some(dp) = a.strip_prefix("--devpath=") {
                    if !dp.is_empty() {
                        devpath = Some(dp.to_string());
                    }
                } else if a == "--root" {
                    i += 1;
                    let dir = args.get(i).ok_or(ArgError::Usage)?;
                    if dir.is_empty() {
                        return Err(ArgError::Usage);
                    }
                    root = Some(PathBuf::from(dir));
                } else if let Some(dir) = a.strip_prefix("--root=") {
                    if dir.is_empty() {
                        return Err(ArgError::Usage);
                    }
                    root = Some(PathBuf::from(dir));
                } else if a == "--no-rom-fallback" {
                    rom_fallback = false;
                } else {
                    return Err(ArgError::Usage);
                }
                i += 1;
            }
            let fw = firmware.filter(|s| !s.is_empty()).ok_or(ArgError::Usage)?;
            Ok(CaldataCmd::HotplugFw {
                firmware: fw,
                devpath,
                root,
                rom_fallback,
            })
        }
        _ => parse_args(args).map(CaldataCmd::Extract),
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExtractKind {
    RawEeprom,
    Jffs2,
}

/// Pure extraction from an in-memory partition buffer (raw EEPROM or JFFS2), with
/// external `paramtag` (`0x0101`/`0x0102`/`0x0104`) fallback before derived LA MACs.
pub fn extract_caldata_from_buffer_with_paramtag<P, F>(
    part_buf: &[u8],
    jffs2_name: &str,
    fetch_external_paramtag: P,
    fetch_base_mac: F,
) -> Option<(Vec<u8>, ExtractKind, Vec<String>)>
where
    P: FnOnce() -> Option<(Vec<u8>, String)>,
    F: FnOnce() -> Option<[u8; 6]>,
{
    if part_buf.len() < 4096 {
        return None;
    }

    // Case 1: Raw MT7916/MT7915 EEPROM image at offset 0.
    if is_mtk_eeprom_magic(part_buf) && !part_buf.starts_with(&[0x93, 0x79]) {
        let cal_len = compute_raw_eeprom_len(part_buf);
        if cal_len < 4096 {
            return None;
        }
        let mut cal_buf = part_buf[..cal_len].to_vec();
        let mut logs = Vec::new();
        if !eeprom_has_factory_macs(&cal_buf) {
            if let Some((ext_ptag, src)) = fetch_external_paramtag() {
                logs.extend(apply_paramtag_wifi_macs_from(&mut cal_buf, &ext_ptag, &src, true));
            }
        }
        logs.extend(maybe_patch_placeholder_mac(&mut cal_buf, fetch_base_mac));
        return Some((cal_buf, ExtractKind::RawEeprom, logs));
    }

    // Case 2: Read-only JFFS2 extraction with CRC32 validation.
    let mut cal_buf = extract_jffs2_file(part_buf, jffs2_name);
    if cal_buf.is_none() && jffs2_name != "MT7916_EEPROM.bin" {
        cal_buf = extract_jffs2_file(part_buf, "MT7916_EEPROM.bin");
    }

    let mut cal_buf = cal_buf?;
    mt76_eeprom_len(&cal_buf)?;

    let mut logs = Vec::new();
    let mut have_wlan_paramtag = false;
    if let Some(ptag_buf) = extract_jffs2_file(part_buf, "paramtag") {
        have_wlan_paramtag = true;
        logs.extend(apply_paramtag_wifi_macs(&mut cal_buf, &ptag_buf));
    }
    if !have_wlan_paramtag || !eeprom_has_factory_macs(&cal_buf) {
        if let Some((ext_ptag, src)) = fetch_external_paramtag() {
            logs.extend(apply_paramtag_wifi_macs_from(
                &mut cal_buf,
                &ext_ptag,
                &src,
                have_wlan_paramtag,
            ));
        }
    }
    logs.extend(maybe_patch_placeholder_mac(&mut cal_buf, fetch_base_mac));
    Some((cal_buf, ExtractKind::Jffs2, logs))
}

/// Pure extraction from an in-memory partition buffer (raw EEPROM or JFFS2).
pub fn extract_caldata_from_buffer<F>(
    part_buf: &[u8],
    jffs2_name: &str,
    fetch_base_mac: F,
) -> Option<(Vec<u8>, ExtractKind, Vec<String>)>
where
    F: FnOnce() -> Option<[u8; 6]>,
{
    extract_caldata_from_buffer_with_paramtag(part_buf, jffs2_name, || None, fetch_base_mac)
}

/// Map a board compatible string to its MT7993 per-board EEPROM firmware path.
pub fn board_mt7993_firmware(board: &str) -> Option<&'static str> {
    match board {
        "zte,g100s-17n3" | "zte,zxen-g100s-17n3" | "zte,g100p-17n3-256m" => Some(MT7993_FW_17N3),
        "zte,g100p-17n6" => Some(MT7993_FW_17N6),
        _ => None,
    }
}

fn is_valid_cached_eeprom(path: &Path, expected_len: usize, magic: [u8; 2]) -> bool {
    let Ok(bytes) = fs::read(path) else {
        return false;
    };
    bytes.len() == expected_len && bytes.starts_with(&magic)
}

fn is_valid_cached_mt791x(path: &Path) -> bool {
    let Ok(bytes) = fs::read(path) else {
        return false;
    };
    bytes.len() == MT791X_EEPROM_LEN
        && is_mtk_eeprom_magic(&bytes)
        && !bytes.starts_with(&[0x93, 0x79])
}

fn extract_from_default_mtds(
    root: Option<&Path>,
    jffs2_name: &str,
) -> Result<(Vec<u8>, ExtractKind, Vec<String>), bool> {
    let mut any_read = false;
    for part_name in DEFAULT_MTDS {
        let Some((part_buf, _desc)) = slurp_mtd_by_name_at(root, part_name) else {
            continue;
        };
        if part_buf.len() < 4096 {
            continue;
        }
        any_read = true;
        if let Some(res) = extract_caldata_from_buffer_with_paramtag(
            &part_buf,
            jffs2_name,
            || read_external_paramtag_at(root),
            || read_board_factory_mac_at(root),
        ) {
            return Ok(res);
        }
    }
    Err(any_read)
}

fn preinit_guards_active(root: Option<&Path>, failsafe: bool, initramfs: bool) -> bool {
    if failsafe || initramfs {
        return true;
    }
    resolve_root_path(root, "/proc/device-tree/chosen/linux,initrd-start").exists()
}

/// Board-aware `preinit` staging with explicit `failsafe`/`initramfs` guard flags.
pub fn cmd_preinit_with_guards(root: Option<&Path>, failsafe: bool, initramfs: bool) -> i32 {
    if let Some(board) = read_board_compatible_at(root) {
        if let Some(fw) = board_mt7993_firmware(&board) {
            if preinit_guards_active(root, failsafe, initramfs) {
                return 0;
            }
            let fw_dst = resolve_root_path(root, &format!("/lib/firmware/{fw}"));
            if is_valid_cached_eeprom(&fw_dst, MT7993_EEPROM_LEN, [0x93, 0x79]) {
                return 0;
            }
            let Ok((cal_buf, _kind, logs)) = extract_from_default_mtds(root, "caldata") else {
                eprintln!("zte-wlan-caldata: preinit failed to extract MT7993 caldata for {board}");
                return 1;
            };
            if mt76_eeprom_len(&cal_buf) != Some(MT7993_EEPROM_LEN)
                || !cal_buf.starts_with(&[0x93, 0x79])
            {
                eprintln!("zte-wlan-caldata: preinit extracted invalid MT7993 EEPROM for {board}");
                return 1;
            }
            for line in logs {
                println!("{line}");
            }
            if let Err(e) = write_atomic_path(&fw_dst, &cal_buf[..MT7993_EEPROM_LEN]) {
                eprintln!("zte-wlan-caldata: preinit failed to stage {}: {e}", fw_dst.display());
                return 1;
            }
            println!(
                "zte-wlan-caldata: preinit staged MT7993 7680-byte EEPROM ({board}) -> {}",
                fw_dst.display()
            );
            return 0;
        }
    }

    let (has_7906, has_7915) = detect_mt791x_pci_devices_at(root);
    if !has_7906 && !has_7915 {
        return 0;
    }

    let mut cached_extract: Option<Vec<u8>> = None;
    let mut rc = 0;

    let mut stage_mt791x = |expected_magic: [u8; 2], targets: &[&str]| {
        let all_valid = targets.iter().all(|fw| {
            let p = resolve_root_path(root, &format!("/lib/firmware/{fw}"));
            is_valid_cached_eeprom(&p, MT791X_EEPROM_LEN, expected_magic)
        });
        if all_valid {
            return;
        }

        if cached_extract.is_none() {
            match extract_from_default_mtds(root, "caldata") {
                Ok((buf, _, logs)) => {
                    for line in logs {
                        println!("{line}");
                    }
                    cached_extract = Some(buf);
                }
                Err(_) => {
                    eprintln!("zte-wlan-caldata: preinit failed to extract MT791x caldata");
                    rc = 1;
                    return;
                }
            }
        }

        let Some(ref buf) = cached_extract else {
            rc = 1;
            return;
        };
        if mt76_eeprom_len(buf) != Some(MT791X_EEPROM_LEN) || !buf.starts_with(&expected_magic) {
            eprintln!(
                "zte-wlan-caldata: preinit EEPROM magic/len mismatch (expected 0x{:02x}{:02x}, 4096 B)",
                expected_magic[1], expected_magic[0]
            );
            rc = 1;
            return;
        }

        for fw in targets {
            let dst = resolve_root_path(root, &format!("/lib/firmware/{fw}"));
            if let Err(e) = write_atomic_path(&dst, &buf[..MT791X_EEPROM_LEN]) {
                eprintln!("zte-wlan-caldata: preinit failed to stage {}: {e}", dst.display());
                rc = 1;
            }
        }
    };

    if has_7906 {
        stage_mt791x([0x16, 0x79], &["mediatek/mt7916_eeprom.bin"]);
    }
    if has_7915 {
        stage_mt791x(
            [0x15, 0x79],
            &[
                "mediatek/mt7915_eeprom.bin",
                "mediatek/mt7915_eeprom_dbdc.bin",
            ],
        );
    }

    rc
}

/// Board-aware `preinit` staging for MT7993 (`7680 B`, `0x93 0x79`) and
/// MT7916/MT7915 (`4096 B`, `0x16/0x15 0x79`).
pub fn cmd_preinit(root: Option<&Path>) -> i32 {
    let failsafe = std::env::var("FAILSAFE").ok().as_deref() == Some("true");
    let initramfs = std::env::var("INITRAMFS").ok().as_deref() == Some("1");
    cmd_preinit_with_guards(root, failsafe, initramfs)
}

fn deliver_firmware(
    root: Option<&Path>,
    fw_dst: &Path,
    devpath: Option<&str>,
    data: &[u8],
) -> Result<&'static str, ()> {
    if write_atomic_path(fw_dst, data).is_ok() {
        return Ok("file");
    }
    if let Some(dp) = devpath {
        if sysfs_load_fw_at(root, dp, data).is_ok() {
            return Ok("sysfs");
        }
    }
    Err(())
}

fn is_qcn9274_cal_target(base: &str) -> Option<&'static str> {
    if (base.starts_with("cal-pci-") && base.ends_with(".bin")) || base == "caldata.bin" {
        Some("caldata")
    } else if base == "board.bin" {
        Some("board")
    } else if base == "regdb.bin" {
        Some("regdb")
    } else {
        None
    }
}

fn handle_hotplug_qcn9274(
    root: Option<&Path>,
    firmware: &str,
    devpath: Option<&str>,
) -> i32 {
    let Some(rel) = firmware.strip_prefix(ATH12K_PREFIX) else {
        return 0;
    };
    let fw_dst = resolve_root_path(root, &format!("/lib/firmware/{firmware}"));
    if fw_dst.metadata().map_or(false, |m| m.len() > 0) {
        return 0;
    }

    let parts: Vec<&str> = rel.split('/').collect();
    if parts.is_empty() || parts.len() > 2 {
        return 0;
    }
    let base = *parts.last().unwrap();

    let Some(kind) = is_qcn9274_cal_target(base) else {
        // Mirror 11-ath12k-caldata: symlink board-variant firmware to shared hw2.0 file if present.
        if parts.len() == 2 {
            let shared_abs = format!("/lib/firmware/{ATH12K_PREFIX}{base}");
            let shared_path = resolve_root_path(root, &shared_abs);
            if shared_path.metadata().map_or(false, |m| m.len() > 0) {
                if let Some(parent) = fw_dst.parent() {
                    let _ = fs::create_dir_all(parent);
                }
                let link_target = if root.is_some() {
                    shared_path
                } else {
                    PathBuf::from(shared_abs)
                };
                let _ = fs::remove_file(&fw_dst);
                if symlink(&link_target, &fw_dst).is_ok() {
                    return 0;
                }
            }
        }
        return 0;
    };

    let candidates: Vec<String> = match kind {
        "caldata" => vec![
            base.to_string(),
            "caldata.bin".to_string(),
            "caldata".to_string(),
            "qcn9224/caldata.bin".to_string(),
            "qcn9224/caldata".to_string(),
            format!("qcn9224/{base}"),
            format!("ath12k/{base}"),
            "wlan/caldata.bin".to_string(),
            "wlan/caldata".to_string(),
        ],
        "board" => vec![
            "board.bin".to_string(),
            "bdwlan.bin".to_string(),
            "bdwlan.b255".to_string(),
            "bdwlan.b0ff".to_string(),
            "caldata".to_string(),
            "qcn9224/board.bin".to_string(),
            "qcn9224/bdwlan.bin".to_string(),
            "qcn9224/bdwlan.b255".to_string(),
            "qcn9224/caldata".to_string(),
            "wlan/board.bin".to_string(),
            "wlan/bdwlan.bin".to_string(),
            "wlan/caldata".to_string(),
        ],
        _ => vec![
            "regdb.bin".to_string(),
            "qcn9224/regdb.bin".to_string(),
            "wlan/regdb.bin".to_string(),
        ],
    };

    let mut extracted: Option<Vec<u8>> = None;
    for part in ["wlan", "wifi"] {
        let Some((pbuf, _)) = slurp_mtd_by_name_at(root, part) else {
            continue;
        };
        // Exact root-first / explicit-path pass so root `caldata` beats nested `wlan/caldata.bin`.
        for cand in &candidates {
            if let Some(bytes) = extract_jffs2_file_exact(&pbuf, cand) {
                if !bytes.is_empty() {
                    extracted = Some(bytes);
                    break;
                }
            }
        }
        if extracted.is_none() {
            for cand in &candidates {
                if let Some(bytes) = extract_jffs2_file(&pbuf, cand) {
                    if !bytes.is_empty() {
                        extracted = Some(bytes);
                        break;
                    }
                }
            }
        }
        if extracted.is_some() {
            break;
        }
    }

    let Some(bytes) = extracted else {
        eprintln!("zte-wlan-caldata: QCN9274 {firmware} not found in mtd:wlan/wifi");
        return 1;
    };

    match deliver_firmware(root, &fw_dst, devpath, &bytes) {
        Ok(mode) => {
            println!(
                "zte-wlan-caldata: loaded QCN9274 {firmware} ({} bytes, {mode})",
                bytes.len()
            );
            0
        }
        Err(()) => {
            eprintln!("zte-wlan-caldata: failed to stage QCN9274 {firmware}");
            1
        }
    }
}

/// Firmware hotplug handler for MT7993, MT7916/MT7915, and QCN9274 (`ath12k`).
pub fn cmd_hotplug_fw(
    firmware: &str,
    devpath: Option<&str>,
    root: Option<&Path>,
    rom_fallback: bool,
) -> i32 {
    if !is_safe_rel_path(firmware) {
        eprintln!("zte-wlan-caldata: unsafe firmware path: {firmware}");
        return 1;
    }

    // 1. MT7993 per-board 7680-byte EEPROM
    if firmware == MT7993_FW_17N3 || firmware == MT7993_FW_17N6 {
        let Some(board) = read_board_compatible_at(root) else {
            return 0;
        };
        if board_mt7993_firmware(&board) != Some(firmware) {
            return 0;
        }

        let fw_dst = resolve_root_path(root, &format!("/lib/firmware/{firmware}"));
        if is_valid_cached_eeprom(&fw_dst, MT7993_EEPROM_LEN, [0x93, 0x79]) {
            return 0;
        }

        if let Ok((cal_buf, _kind, logs)) = extract_from_default_mtds(root, "caldata") {
            if mt76_eeprom_len(&cal_buf) == Some(MT7993_EEPROM_LEN)
                && cal_buf.starts_with(&[0x93, 0x79])
            {
                for line in logs {
                    println!("{line}");
                }
                if let Ok(mode) = deliver_firmware(
                    root,
                    &fw_dst,
                    devpath,
                    &cal_buf[..MT7993_EEPROM_LEN],
                ) {
                    println!(
                        "zte-wlan-caldata: loaded MT7993 factory caldata from mtd:wlan (userspace/{mode})"
                    );
                    return 0;
                }
            }
        }

        eprintln!(
            "zte-wlan-caldata: mtd:wlan caldata unavailable or invalid; falling back to ROM mt7990_eeprom_2i5i.bin"
        );
        if rom_fallback {
            if let Some(dp) = devpath {
                let fallback_path = resolve_root_path(root, MT7993_ROM_FALLBACK);
                if let Some(rom_bytes) = slurp_readonly_path(&fallback_path) {
                    if !rom_bytes.is_empty() && sysfs_load_fw_at(root, dp, &rom_bytes).is_ok() {
                        return 0;
                    }
                }
            }
        }
        return 1;
    }

    // 2. MT7916 / MT7915 4096-byte EEPROM
    if matches!(
        firmware,
        "mediatek/mt7916_eeprom.bin"
            | "mt7916_eeprom.bin"
            | "mediatek/mt7915_eeprom.bin"
            | "mediatek/mt7915_eeprom_dbdc.bin"
    ) {
        let fw_dst = resolve_root_path(root, &format!("/lib/firmware/{firmware}"));
        if is_valid_cached_mt791x(&fw_dst) {
            return 0;
        }
        let Ok((cal_buf, _kind, logs)) = extract_from_default_mtds(root, "caldata") else {
            eprintln!("zte-wlan-caldata: failed to extract MT791x caldata for {firmware}");
            return 1;
        };
        if mt76_eeprom_len(&cal_buf) != Some(MT791X_EEPROM_LEN)
            || cal_buf.starts_with(&[0x93, 0x79])
        {
            eprintln!("zte-wlan-caldata: invalid MT791x EEPROM extracted for {firmware}");
            return 1;
        }
        for line in logs {
            println!("{line}");
        }
        return match deliver_firmware(root, &fw_dst, devpath, &cal_buf[..MT791X_EEPROM_LEN]) {
            Ok(mode) => {
                println!(
                    "zte-wlan-caldata: loaded MT791x 4096-byte EEPROM -> {firmware} ({mode})"
                );
                0
            }
            Err(()) => {
                eprintln!("zte-wlan-caldata: failed to stage {firmware}");
                1
            }
        };
    }

    // 3. QCN9274 / ath12k calibration, board.bin, regdb.bin
    if firmware.starts_with(ATH12K_PREFIX) {
        return handle_hotplug_qcn9274(root, firmware, devpath);
    }

    0
}

fn run_extract(cfg: &CaldataArgs) -> i32 {
    let (cal_buf, kind, logs) = match &cfg.in_path {
        Some(p) => {
            let Some(part_buf) = slurp_readonly(p) else {
                eprintln!("zte-wlan-caldata: failed to read {p}");
                return 1;
            };
            if part_buf.len() < 4096 {
                eprintln!("zte-wlan-caldata: failed to read {p}");
                return 1;
            }
            match extract_caldata_from_buffer_with_paramtag(
                &part_buf,
                &cfg.jffs2_name,
                read_external_paramtag,
                read_board_factory_mac,
            ) {
                Some(res) => res,
                None => {
                    eprintln!("zte-wlan-caldata: no valid MediaTek caldata found in {p}");
                    return 1;
                }
            }
        }
        None => match extract_from_default_mtds(None, &cfg.jffs2_name) {
            Ok(res) => res,
            Err(false) => {
                eprintln!("zte-wlan-caldata: failed to read mtd:wlan/wlan_ext/usercfg");
                return 1;
            }
            Err(true) => {
                eprintln!(
                    "zte-wlan-caldata: no valid MediaTek caldata found in mtd:wlan/wlan_ext/usercfg"
                );
                return 1;
            }
        },
    };

    for line in logs {
        println!("{line}");
    }

    let id_hi = cal_buf[1];
    let id_lo = cal_buf[0];

    if let Some(out_path) = &cfg.out_path {
        if write_atomic(out_path, &cal_buf).is_err() {
            return 1;
        }
        match kind {
            ExtractKind::RawEeprom => {
                println!(
                    "zte-wlan-caldata: extracted raw EEPROM ({} bytes, id=0x{:02x}{:02x}) -> {out_path}",
                    cal_buf.len(),
                    id_hi,
                    id_lo
                );
            }
            ExtractKind::Jffs2 => {
                println!(
                    "zte-wlan-caldata: extracted JFFS2 {} ({} bytes, id=0x{:02x}{:02x}) -> {out_path}",
                    cfg.jffs2_name,
                    cal_buf.len(),
                    id_hi,
                    id_lo
                );
            }
        }
    }

    if let Some(mt76_path) = &cfg.mt76_eeprom_path {
        let Some(len) = mt76_eeprom_len(&cal_buf) else {
            return 1;
        };
        if write_atomic(mt76_path, &cal_buf[..len]).is_err() {
            return 1;
        }
        match kind {
            ExtractKind::RawEeprom => {
                println!(
                    "zte-wlan-caldata: extracted mt76 {len}-byte EEPROM (id=0x{:02x}{:02x}) -> {mt76_path}",
                    id_hi, id_lo
                );
            }
            ExtractKind::Jffs2 => {
                println!(
                    "zte-wlan-caldata: extracted mt76 {len}-byte EEPROM from JFFS2 {} (id=0x{:02x}{:02x}) -> {mt76_path}",
                    cfg.jffs2_name, id_hi, id_lo
                );
            }
        }
    }

    0
}

/// Entry point matching C-style `argv` (`args[0]` = applet name, `args[1..]` = CLI args).
pub fn main_zte_wlan_caldata(args: &[String]) -> i32 {
    let prog = args
        .first()
        .map(|s| s.as_str())
        .unwrap_or("zte-wlan-caldata");

    match parse_cmd(args) {
        Ok(CaldataCmd::Extract(cfg)) => run_extract(&cfg),
        Ok(CaldataCmd::Preinit { root }) => cmd_preinit(root.as_deref()),
        Ok(CaldataCmd::HotplugFw {
            firmware,
            devpath,
            root,
            rom_fallback,
        }) => cmd_hotplug_fw(&firmware, devpath.as_deref(), root.as_deref(), rom_fallback),
        Err(ArgError::Usage) => {
            eprintln!(
                "Usage: {prog} [-i mtd_or_file] [-n jffs2_name] [-o full_caldata] [-e mt76_eeprom]\n\
                 \x20      {prog} preinit [--root <dir>]\n\
                 \x20      {prog} hotplug-fw --firmware <FIRMWARE> [--devpath <DEVPATH>] [--root <dir>]"
            );
            2
        }
        Err(ArgError::MissingOutput) => {
            eprintln!("zte-wlan-caldata: missing -o <full_caldata> or -e <mt76_eeprom>");
            2
        }
    }
}
