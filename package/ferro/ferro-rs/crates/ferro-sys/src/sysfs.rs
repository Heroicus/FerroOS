// SPDX-License-Identifier: GPL-2.0-only
//! Fast zero-fork /proc, /sys, /sys/kernel/debug readers with ZTE_SYSROOT test support.

use std::fs;
use std::path::{Path, PathBuf};

pub fn sysroot() -> Option<String> {
    std::env::var("FERRO_SYSROOT")
        .ok()
        .filter(|s| !s.is_empty())
        .or_else(|| std::env::var("ZTE_SYSROOT").ok().filter(|s| !s.is_empty()))
}

pub fn resolve_path(abs_path: &str) -> PathBuf {
    if let Some(root) = sysroot() {
        let stripped = abs_path.trim_start_matches('/');
        Path::new(&root).join(stripped)
    } else {
        PathBuf::from(abs_path)
    }
}

pub fn read_trimmed(abs_path: &str) -> Option<String> {
    let text = fs::read_to_string(resolve_path(abs_path)).ok()?;
    Some(text.trim().to_string())
}

pub fn read_text(abs_path: &str) -> Option<String> {
    fs::read_to_string(resolve_path(abs_path)).ok()
}

pub fn read_u64(abs_path: &str) -> Option<u64> {
    read_trimmed(abs_path)?.parse::<u64>().ok()
}

pub fn read_i64(abs_path: &str) -> Option<i64> {
    read_trimmed(abs_path)?.parse::<i64>().ok()
}

pub fn write_text(abs_path: &str, data: &str) -> std::io::Result<()> {
    fs::write(resolve_path(abs_path), data)
}

pub fn path_exists(abs_path: &str) -> bool {
    resolve_path(abs_path).exists()
}

/// Strictly parse `vid=<u16>` from `/chosen/bootargs` (U-Boot live board VID).
/// Matches kernel `zx279133-g100-panel.c` and `zx279201.c`: tokens delimited by
/// NUL, ASCII whitespace, or `;`, exact `vid=<digits>` syntax, last valid wins.
pub fn parse_bootargs_vid(bytes: &[u8]) -> Option<u16> {
    let mut last_vid = None;
    for tok in bytes.split(|&b| matches!(b, 0 | b' ' | b'\t' | b'\r' | b'\n' | b';')) {
        if tok.is_empty() {
            continue;
        }
        let Ok(s) = std::str::from_utf8(tok) else {
            continue;
        };
        let Some(rest) = s.strip_prefix("vid=") else {
            continue;
        };
        if !rest.is_empty() && rest.bytes().all(|b| b.is_ascii_digit()) {
            if let Ok(v) = rest.parse::<u16>() {
                last_vid = Some(v);
            }
        }
    }
    last_vid
}

/// Read the live bootloader `vid=<n>` from `/chosen/bootargs` under `sysroot`
/// (or `ZTE_SYSROOT` / live `/` when `sysroot` is `None`).
pub fn read_chosen_bootargs_vid(sysroot: Option<&Path>) -> Option<u16> {
    for abs in [
        "/proc/device-tree/chosen/bootargs",
        "/sys/firmware/devicetree/base/chosen/bootargs",
    ] {
        let path = match sysroot {
            Some(root) => root.join(abs.trim_start_matches('/')),
            None => resolve_path(abs),
        };
        if let Ok(bytes) = fs::read(&path) {
            if let Some(vid) = parse_bootargs_vid(&bytes) {
                return Some(vid);
            }
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_bootargs_vid_handles_strict_tokens_and_edge_cases() {
        assert_eq!(
            parse_bootargs_vid(b"console=ttyS0,115200 vid=14 patch=9ff70000\0"),
            Some(14)
        );
        assert_eq!(
            parse_bootargs_vid(b"root=/dev/mtdblock8;vid=10;mem=512M\0"),
            Some(10)
        );
        assert_eq!(parse_bootargs_vid(b"vid=14 vid=10\0"), Some(10));
        assert_eq!(parse_bootargs_vid(b"vid=10 vid=bad\0"), Some(10));
        assert_eq!(parse_bootargs_vid(b"myvid=10 xvid=14\0"), None);
        assert_eq!(parse_bootargs_vid(b"vid=10x vid= vid=-1 vid=99999\0"), None);
        assert_eq!(parse_bootargs_vid(b""), None);
    }
}
