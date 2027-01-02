// SPDX-License-Identifier: GPL-2.0-only
//! Raw binary (`mihomo`, `lucky`) ELF64 `EM_AARCH64` + SHA-256 verification,
//! init script path repair, `S*`/`K*` enable restoration, and Geo asset accounting.

use std::fs::{self, File};
use std::io::Read;
use std::path::Path;

use ferro_common::atomic_io;
use ferro_common::manifest::{PkgRestoreManifest, PkgRestoreState};
use ferro_common::sha256::{sha256_file, sha256_hex_eq};

use crate::readiness::SystemOps;
use crate::state::resolve_sysroot;

const EM_X86_64: u16 = 62;
const EM_AARCH64: u16 = 183;

pub const LUCKY_BIN_CANDIDATES: &[&str] = &[
    "/usr/bin/lucky",
    "/usr/sbin/lucky",
    "/usr/local/bin/lucky",
    "/usr/local/lucky/lucky",
    "/opt/lucky/lucky",
    "/etc/lucky/lucky",
];

fn strip_matching_quotes(raw: &str) -> &str {
    let t = raw.trim();
    if t.len() >= 2
        && ((t.starts_with('\'') && t.ends_with('\''))
            || (t.starts_with('"') && t.ends_with('"')))
    {
        &t[1..t.len() - 1]
    } else {
        t
    }
}

/// Strict allowlist validation for an absolute `lucky` binary path.
/// Rejects shell metacharacters (`;`, `|`, `&`, `'`, `"`, `$`, `` ` ``, `\`, `>`, `<`, `(`, `)`, `*`, `?`),
/// path traversal, forbidden pseudo/config directories, and the `/etc/lucky` config directory itself.
pub fn is_valid_lucky_bin_abs_path(path: &str) -> bool {
    if !path.starts_with('/') || path.ends_with('/') || path.len() > 256 {
        return false;
    }
    if !path
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'/' | b'.' | b'_' | b'-' | b'+'))
    {
        return false;
    }
    if path[1..]
        .split('/')
        .any(|seg| seg.is_empty() || seg == "." || seg == "..")
    {
        return false;
    }
    if path.rsplit('/').next() != Some("lucky") {
        return false;
    }
    if path == "/etc/lucky"
        || path.starts_with("/etc/init.d/")
        || path.starts_with("/etc/rc.d/")
        || path.starts_with("/etc/config/")
        || path.starts_with("/dev/")
        || path.starts_with("/proc/")
        || path.starts_with("/sys/")
        || path.starts_with("/tmp/")
        || path.starts_with("/run/")
        || path.starts_with("/var/run/")
    {
        return false;
    }
    true
}

fn validate_lucky_token(token: &str) -> Option<String> {
    let t = strip_matching_quotes(token);
    if is_valid_lucky_bin_abs_path(t) {
        Some(t.to_string())
    } else {
        None
    }
}

/// Two-pass extraction of candidate absolute `.../lucky` executable paths from an init script:
/// 1. Explicit execution definitions (`PROG=`, `BIN=`, `LUCKY_BIN=`, `LUCKY_PATH=`, `DAEMON=`,
///    and `procd_set_param command <path>`) across the entire file first.
/// 2. Standalone tokens across the file as fallback.
pub fn extract_lucky_bin_candidates_from_init_script(raw: &str) -> Vec<String> {
    let mut pass1: Vec<String> = Vec::new();
    let mut pass2: Vec<String> = Vec::new();
    let push_unique = |vec: &mut Vec<String>, val: String| {
        if !vec.iter().any(|x| x == &val) {
            vec.push(val);
        }
    };

    for line in raw.lines() {
        let code = line.split('#').next().unwrap_or("").trim();
        if code.is_empty() {
            continue;
        }
        let assign_line = code
            .strip_prefix("export ")
            .or_else(|| code.strip_prefix("local "))
            .map(str::trim_start)
            .unwrap_or(code);
        for prefix in ["PROG=", "BIN=", "LUCKY_BIN=", "LUCKY_PATH=", "DAEMON="] {
            if let Some(rest) = assign_line.strip_prefix(prefix) {
                if let Some(p) = rest.split_whitespace().next().and_then(validate_lucky_token) {
                    push_unique(&mut pass1, p);
                }
            }
        }
        if let Some(idx) = code.find("procd_set_param") {
            let toks: Vec<&str> = code[idx..].split_whitespace().collect();
            if toks.len() >= 3 && toks[1] == "command" {
                if let Some(p) = validate_lucky_token(toks[2]) {
                    push_unique(&mut pass1, p);
                }
            }
        }
        for tok in code.split_whitespace() {
            if let Some(p) = validate_lucky_token(tok) {
                push_unique(&mut pass2, p);
            }
        }
    }

    for cand in pass2 {
        push_unique(&mut pass1, cand);
    }
    pass1
}

/// Extract a custom absolute `.../lucky` executable path from `/etc/init.d/lucky`, if any.
/// Prefers candidates that exist as regular files under `sysroot` and skips directories.
pub fn extract_lucky_bin_from_init(sysroot: &Path) -> Option<String> {
    let raw = fs::read_to_string(resolve_sysroot(sysroot, "/etc/init.d/lucky")).ok()?;
    let candidates = extract_lucky_bin_candidates_from_init_script(&raw);
    for cand in &candidates {
        if resolve_sysroot(sysroot, cand).is_file() {
            return Some(cand.clone());
        }
    }
    candidates
        .into_iter()
        .find(|cand| !resolve_sysroot(sysroot, cand).is_dir())
}

/// Expected ELF `e_machine` for the running target architecture (`EM_X86_64` on x86_64, `EM_AARCH64` on ARM64).
pub const fn native_elf_machine() -> u16 {
    if cfg!(target_arch = "x86_64") {
        EM_X86_64
    } else {
        EM_AARCH64
    }
}

/// Verify that `path` starts with a valid 64-byte ELF64 little-endian header matching `expected_machine`.
pub fn verify_elf64_for_machine(path: &Path, expected_machine: u16) -> Result<(), String> {
    let mut hdr = [0u8; 64];
    File::open(path)
        .and_then(|mut f| f.read_exact(&mut hdr))
        .map_err(|e| format!("failed reading ELF header of {}: {e}", path.display()))?;
    verify_elf64_header_for_machine(&hdr, expected_machine)
}

/// Verify that `path` starts with a valid ELF64 little-endian header for the running host architecture.
pub fn verify_elf64_native(path: &Path) -> Result<(), String> {
    verify_elf64_for_machine(path, native_elf_machine())
}

/// Verify that `path` starts with a valid 64-byte ELF64 little-endian AArch64 (`EM_AARCH64`) header.
pub fn verify_elf64_aarch64(path: &Path) -> Result<(), String> {
    verify_elf64_for_machine(path, EM_AARCH64)
}

/// Pure header validator for any ELF64 little-endian `e_machine`.
pub fn verify_elf64_header_for_machine(hdr: &[u8], expected_machine: u16) -> Result<(), String> {
    if hdr.len() < 20 {
        return Err("file too short for ELF64 header".to_string());
    }
    if &hdr[0..4] != b"\x7fELF" {
        return Err("invalid ELF magic".to_string());
    }
    if hdr[4] != 2 {
        return Err(format!("expected ELFCLASS64 (2), got {}", hdr[4]));
    }
    if hdr[5] != 1 {
        return Err(format!("expected ELFDATA2LSB (1), got {}", hdr[5]));
    }
    let machine = u16::from_le_bytes([hdr[18], hdr[19]]);
    if machine != expected_machine {
        let label = match expected_machine {
            EM_X86_64 => "EM_X86_64",
            EM_AARCH64 => "EM_AARCH64",
            _ => "expected ELF machine",
        };
        return Err(format!("expected {label} ({expected_machine}), got {machine}"));
    }
    Ok(())
}

/// Pure header validator for unit tests and file inspection (`EM_AARCH64`).
pub fn verify_elf64_aarch64_header(hdr: &[u8]) -> Result<(), String> {
    verify_elf64_header_for_machine(hdr, EM_AARCH64)
}

/// Render a clean procd init script for `mihomo` pointing to `bin_path` (`/usr/bin/mihomo` or `/usr/sbin/mihomo`).
pub fn render_mihomo_init_script(bin_path: &str) -> String {
    format!(
        "#!/bin/sh /etc/rc.common\n\
# Managed by FerroOS ferro-pkg-restore\n\
START=99\n\
STOP=10\n\
USE_PROCD=1\n\
\n\
start_service() {{\n\
\t[ -s /etc/mihomo/config.yaml ] || return 0\n\
\t[ -x {bin_path} ] || return 0\n\
\tlocal mem_kb mem_mb limit_mb\n\
\tmem_kb=\"$(awk '/^MemTotal:/{{print $2; exit}}' /proc/meminfo 2>/dev/null)\"\n\
\tmem_mb=$(( ${{mem_kb:-393216}} / 1024 ))\n\
\tlimit_mb=$(( mem_mb / 4 ))\n\
\t[ \"$limit_mb\" -lt 96 ] && limit_mb=96\n\
\t[ \"$limit_mb\" -gt 256 ] && limit_mb=256\n\
\tprocd_open_instance\n\
\tprocd_set_param env QUIC_GO_DISABLE_GSO=1 \"GOMEMLIMIT=${{limit_mb}}MiB\"\n\
\tprocd_set_param command {bin_path} -d /etc/mihomo -f /etc/mihomo/config.yaml\n\
\tprocd_set_param respawn 3600 5 5\n\
\tprocd_set_param stdout 0\n\
\tprocd_set_param stderr 1\n\
\tprocd_close_instance\n\
}}\n"
    )
}

/// Repair `/etc/init.d/mihomo` so it references the actual verified binary path
/// (`/usr/bin/mihomo` or `/usr/sbin/mihomo`). Returns `Ok(true)` if modified/created.
pub fn repair_mihomo_init_script(sysroot: &Path, actual_bin_abs: &str) -> Result<bool, String> {
    let init_path = resolve_sysroot(sysroot, "/etc/init.d/mihomo");
    let other_bin = if actual_bin_abs == "/usr/sbin/mihomo" {
        "/usr/bin/mihomo"
    } else {
        "/usr/sbin/mihomo"
    };

    if !init_path.is_file() {
        atomic_io::write_atomic_str(&init_path, &render_mihomo_init_script(actual_bin_abs), 0o755)
            .map_err(|e| format!("write {}: {e}", init_path.display()))?;
        return Ok(true);
    }

    let raw = fs::read_to_string(&init_path)
        .map_err(|e| format!("read {}: {e}", init_path.display()))?;
    if raw.contains(other_bin) && !raw.contains(actual_bin_abs) {
        let repaired = raw.replace(other_bin, actual_bin_abs);
        atomic_io::write_atomic_str(&init_path, &repaired, 0o755)
            .map_err(|e| format!("repair {}: {e}", init_path.display()))?;
        return Ok(true);
    }
    Ok(false)
}

/// Render a clean procd init script for `lucky` pointing to `bin_path`.
/// Rejects any `bin_path` outside the strict path allowlist and wraps it in single quotes.
pub fn render_lucky_init_script(bin_path: &str) -> Result<String, String> {
    if !is_valid_lucky_bin_abs_path(bin_path) {
        return Err(format!("invalid lucky binary path rejected: {bin_path:?}"));
    }
    Ok(format!(
        "#!/bin/sh /etc/rc.common\n\
# Managed by FerroOS ferro-pkg-restore\n\
START=99\n\
STOP=10\n\
USE_PROCD=1\n\
\n\
start_service() {{\n\
\t[ -x '{bin_path}' ] || return 0\n\
\tlocal cfg_dir=\"/etc/lucky\"\n\
\tif [ ! -f /etc/lucky/lucky.conf ] && [ -d /etc/config/lucky.daji ]; then\n\
\t\tcfg_dir=\"/etc/config/lucky.daji\"\n\
\telse\n\
\t\tmkdir -p /etc/lucky\n\
\tfi\n\
\tprocd_open_instance\n\
\tprocd_set_param command '{bin_path}' -cd \"$cfg_dir\"\n\
\tprocd_set_param respawn 3600 5 5\n\
\tprocd_set_param stdout 0\n\
\tprocd_set_param stderr 1\n\
\tprocd_close_instance\n\
}}\n"
    ))
}

/// Repair or create `/etc/init.d/lucky` so it references the actual verified binary path.
/// Returns `Ok(true)` if modified or created.
pub fn repair_lucky_init_script(sysroot: &Path, actual_bin_abs: &str) -> Result<bool, String> {
    if !is_valid_lucky_bin_abs_path(actual_bin_abs) {
        return Err(format!(
            "invalid lucky binary path rejected: {actual_bin_abs:?}"
        ));
    }
    let init_path = resolve_sysroot(sysroot, "/etc/init.d/lucky");
    if !init_path.is_file() {
        let rendered = render_lucky_init_script(actual_bin_abs)?;
        atomic_io::write_atomic_str(&init_path, &rendered, 0o755)
            .map_err(|e| format!("write {}: {e}", init_path.display()))?;
        return Ok(true);
    }

    let raw = fs::read_to_string(&init_path)
        .map_err(|e| format!("read {}: {e}", init_path.display()))?;
    if raw.contains(actual_bin_abs) {
        return Ok(false);
    }
    let mut repaired = raw.clone();
    let mut changed = false;
    for &cand in LUCKY_BIN_CANDIDATES {
        if cand != actual_bin_abs && repaired.contains(cand) {
            repaired = repaired.replace(cand, actual_bin_abs);
            changed = true;
        }
    }
    if changed {
        atomic_io::write_atomic_str(&init_path, &repaired, 0o755)
            .map_err(|e| format!("repair {}: {e}", init_path.display()))?;
        return Ok(true);
    }
    Ok(false)
}

#[derive(Debug, Default, Clone)]
pub struct RawBinOutcome {
    pub verified_enabled_ids: Vec<String>,
    pub verified_ids: Vec<(String, String)>,
    pub needs_mihomo_recovery: bool,
    pub logs: Vec<String>,
}

/// Verify preserved raw binaries (`mihomo`, `lucky`) and Geo assets against the manifest,
/// repair `/etc/init.d/mihomo` path + `S*`/`K*` enable symlinks, and update `state` for Web UI.
pub fn verify_and_repair_raw_assets(
    sysroot: &Path,
    manifest: &PkgRestoreManifest,
    state: &mut PkgRestoreState,
    ops: &dyn SystemOps,
) -> RawBinOutcome {
    let mut outcome = RawBinOutcome::default();

    if state.raw_binaries.is_empty() && !manifest.raw_binaries.is_empty() {
        state.raw_binaries = manifest.raw_binaries.clone();
    }
    if state.geo_assets.is_empty() && !manifest.geo_assets.is_empty() {
        state.geo_assets = manifest.geo_assets.clone();
    }

    for entry in &mut state.raw_binaries {
        match entry.status.as_str() {
            "skipped" => {
                if entry.id == "lucky" {
                    entry.status = "needs_manual_upload".to_string();
                } else if entry.id == "mihomo" {
                    outcome.needs_mihomo_recovery = true;
                }
                outcome.logs.push(format!(
                    "raw binary '{}' was skipped during upgrade ({})",
                    entry.id,
                    entry.skip_reason.as_deref().unwrap_or("unspecified")
                ));
                continue;
            }
            "excluded_web_backup" | "needs_manual_upload" => {
                if entry.id == "mihomo" {
                    outcome.needs_mihomo_recovery = true;
                }
                continue;
            }
            "missing" => {
                if entry.id == "mihomo" {
                    outcome.needs_mihomo_recovery = true;
                }
                continue;
            }
            _ => {}
        }

        let actual_abs = find_actual_binary_path(sysroot, &entry.id, &entry.path);
        let Some(actual_abs) = actual_abs else {
            entry.status = "missing".to_string();
            entry.skip_reason = Some(format!("binary not found at {}", entry.path));
            if entry.id == "mihomo" {
                outcome.needs_mihomo_recovery = true;
            }
            outcome
                .logs
                .push(format!("raw binary '{}' missing at {}", entry.id, entry.path));
            continue;
        };
        entry.path = actual_abs.clone();
        let disk_path = resolve_sysroot(sysroot, &actual_abs);

        if let Err(e) = verify_elf64_native(&disk_path) {
            entry.status = "corrupted".to_string();
            entry.skip_reason = Some(e.clone());
            outcome
                .logs
                .push(format!("raw binary '{}' failed ELF64 native arch check: {e}", entry.id));
            continue;
        }

        if let Some(ref expected_sha) = entry.sha256 {
            match sha256_file(&disk_path) {
                Ok((actual_sha, _)) => {
                    if !sha256_hex_eq(&actual_sha, expected_sha) {
                        let msg = format!(
                            "sha256 mismatch (expected {expected_sha}, got {actual_sha})"
                        );
                        entry.status = "corrupted".to_string();
                        entry.skip_reason = Some(msg.clone());
                        outcome
                            .logs
                            .push(format!("raw binary '{}' failed integrity check: {msg}", entry.id));
                        continue;
                    }
                }
                Err(e) => {
                    let msg = format!("sha256 read error: {e}");
                    entry.status = "corrupted".to_string();
                    entry.skip_reason = Some(msg.clone());
                    outcome.logs.push(format!("raw binary '{}': {msg}", entry.id));
                    continue;
                }
            }
        }

        // Ensure executable permission on verified binary
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(&disk_path, fs::Permissions::from_mode(0o755));
        }

        entry.status = "verified".to_string();
        entry.skip_reason = None;
        outcome.verified_ids.push((entry.id.clone(), actual_abs.clone()));

        if entry.id == "mihomo" {
            match repair_mihomo_init_script(sysroot, &actual_abs) {
                Ok(true) => outcome.logs.push(format!(
                    "repaired /etc/init.d/mihomo binary path -> {actual_abs}"
                )),
                Ok(false) => {}
                Err(e) => outcome
                    .logs
                    .push(format!("failed repairing /etc/init.d/mihomo: {e}")),
            }
        } else if entry.id == "lucky" {
            match repair_lucky_init_script(sysroot, &actual_abs) {
                Ok(true) => outcome.logs.push(format!(
                    "repaired /etc/init.d/lucky binary path -> {actual_abs}"
                )),
                Ok(false) => {}
                Err(e) => outcome
                    .logs
                    .push(format!("failed repairing /etc/init.d/lucky: {e}")),
            }
        }

        let is_disabled = manifest
            .disabled_services
            .iter()
            .any(|s| s == &entry.id);
        let init_abs = entry
            .init_script
            .clone()
            .unwrap_or_else(|| format!("/etc/init.d/{}", entry.id));
        let init_disk = resolve_sysroot(sysroot, &init_abs);

        if init_disk.is_file() {
            let init_cmd = init_disk.to_string_lossy().into_owned();
            if entry.enabled && !is_disabled {
                // `<init> enable` restores BOTH /etc/rc.d/S* and /etc/rc.d/K* symlinks
                match ops.run_cmd(&init_cmd, &["enable"]) {
                    Ok(out) if out.success() => {
                        outcome.logs.push(format!(
                            "enabled raw binary service '{}' (S*/K* symlinks synced)",
                            entry.id
                        ));
                    }
                    Ok(out) => {
                        outcome.logs.push(format!(
                            "failed enabling raw binary service '{}' (rc={}): {}",
                            entry.id,
                            out.exit_code,
                            out.combined().trim()
                        ));
                    }
                    Err(e) => {
                        outcome.logs.push(format!(
                            "failed invoking {} enable: {e}",
                            init_disk.display()
                        ));
                    }
                }
                outcome.verified_enabled_ids.push(entry.id.clone());
            } else if is_disabled {
                let _ = ops.run_cmd(&init_cmd, &["stop"]);
                let _ = ops.run_cmd(&init_cmd, &["disable"]);
                outcome.logs.push(format!(
                    "disabled raw binary service '{}' per manifest",
                    entry.id
                ));
            }
        } else if entry.enabled && !is_disabled {
            outcome.verified_enabled_ids.push(entry.id.clone());
        }
    }

    for geo in &mut state.geo_assets {
        match geo.status.as_str() {
            "skipped" | "excluded_web_backup" => {
                geo.status = "skipped_geo".to_string();
                outcome.logs.push(format!(
                    "geo asset '{}' skipped ({})",
                    geo.path,
                    geo.skip_reason.as_deref().unwrap_or("unspecified")
                ));
            }
            "skipped_geo" | "missing" | "corrupted" => {}
            _ => {
                let disk_path = resolve_sysroot(sysroot, &geo.path);
                if !disk_path.is_file() {
                    geo.status = "missing".to_string();
                    geo.skip_reason = Some("geo asset file missing on disk".to_string());
                    continue;
                }
                if let Some(ref expected_sha) = geo.sha256 {
                    match sha256_file(&disk_path) {
                        Ok((actual_sha, _)) if sha256_hex_eq(&actual_sha, expected_sha) => {
                            geo.status = "verified".to_string();
                            geo.skip_reason = None;
                        }
                        Ok((actual_sha, _)) => {
                            geo.status = "corrupted".to_string();
                            geo.skip_reason = Some(format!(
                                "sha256 mismatch (expected {expected_sha}, got {actual_sha})"
                            ));
                        }
                        Err(e) => {
                            geo.status = "corrupted".to_string();
                            geo.skip_reason = Some(format!("sha256 read error: {e}"));
                        }
                    }
                } else {
                    geo.status = "verified".to_string();
                    geo.skip_reason = None;
                }
            }
        }
    }

    outcome
}

fn find_actual_binary_path(sysroot: &Path, id: &str, preferred: &str) -> Option<String> {
    if id == "lucky" {
        if is_valid_lucky_bin_abs_path(preferred) && resolve_sysroot(sysroot, preferred).is_file() {
            return Some(preferred.to_string());
        }
        for &cand in LUCKY_BIN_CANDIDATES {
            if cand != preferred && resolve_sysroot(sysroot, cand).is_file() {
                return Some(cand.to_string());
            }
        }
        if let Some(custom) = extract_lucky_bin_from_init(sysroot) {
            if custom != preferred && resolve_sysroot(sysroot, &custom).is_file() {
                return Some(custom);
            }
        }
        return None;
    }
    if resolve_sysroot(sysroot, preferred).is_file() {
        return Some(preferred.to_string());
    }
    for cand in [format!("/usr/bin/{id}"), format!("/usr/sbin/{id}")] {
        if cand != preferred && resolve_sysroot(sysroot, &cand).is_file() {
            return Some(cand);
        }
    }
    None
}
