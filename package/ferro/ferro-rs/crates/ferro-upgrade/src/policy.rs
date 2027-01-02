// SPDX-License-Identifier: GPL-2.0-only
//! Security policy, path canonicalization, and `upgrade` vs `web-config` filtering rules.

use ferro_common::tar::TarEntryKind;

use crate::VerifyMode;

pub const WEB_CONFIG_MAX_COMPRESSED_BYTES: u64 = 8 * 1024 * 1024;
pub const WEB_CONFIG_MAX_UNCOMPRESSED_BYTES: u64 = 32 * 1024 * 1024;
pub const UPGRADE_MAX_UNCOMPRESSED_BYTES: u64 = 160 * 1024 * 1024;
pub const UPGRADE_PER_FILE_MAX_BYTES: u64 = 80 * 1024 * 1024;
pub const UPGRADE_TMPFS_RESERVE_BYTES: u64 = 24 * 1024 * 1024;
pub const UBIFS_RESERVED_LEBS: u64 = 24;

pub const NPU_MCODE_REL_PATH: &str = "etc/firmware/zte/zx279133/mcode_intel.bin";

pub const RAW_BINARY_SPECS: &[(&str, &str, &str)] = &[
    ("mihomo", "usr/bin/mihomo", "/etc/init.d/mihomo"),
    ("mihomo", "usr/sbin/mihomo", "/etc/init.d/mihomo"),
    ("lucky", "usr/bin/lucky", "/etc/init.d/lucky"),
    ("lucky", "usr/sbin/lucky", "/etc/init.d/lucky"),
    ("lucky", "usr/local/bin/lucky", "/etc/init.d/lucky"),
    ("lucky", "usr/local/lucky/lucky", "/etc/init.d/lucky"),
    ("lucky", "opt/lucky/lucky", "/etc/init.d/lucky"),
    ("lucky", "etc/lucky/lucky", "/etc/init.d/lucky"),
];

pub const GEO_ASSET_REL_PATHS: &[&str] = &[
    "etc/mihomo/country.mmdb",
    "etc/mihomo/Country.mmdb",
    "etc/mihomo/geoip.metadb",
    "etc/mihomo/geoip.dat",
    "etc/mihomo/geosite.dat",
    "etc/mihomo/ASN.mmdb",
    "etc/sing-box/geoip.db",
    "etc/sing-box/geosite.db",
    "etc/xray/geoip.dat",
    "etc/xray/geosite.dat",
];

pub const RAW_BINARY_INIT_REL_PATHS: &[&str] = &["etc/init.d/mihomo", "etc/init.d/lucky"];

const WEB_ALLOWED_PREFIXES: &[&str] = &[
    "etc/",
    "var/lib/tailscale/",
    "var/lib/zerotier-one/",
    "root/.ssh/",
];

const WEB_ALLOWED_ANCESTOR_DIRS: &[&str] = &[
    "etc",
    "var",
    "var/lib",
    "var/lib/tailscale",
    "var/lib/zerotier-one",
    "root",
    "root/.ssh",
];

const UPGRADE_FORBIDDEN_PREFIXES: &[&str] = &[
    "dev/", "proc/", "sys/", "tmp/", "run/", "rom/", "overlay/",
];

const UPGRADE_FORBIDDEN_EXACT: &[&str] = &["dev", "proc", "sys", "tmp", "run", "rom", "overlay"];

const UPGRADE_FORBIDDEN_SYMLINK_TARGETS: &[&str] = &[
    "dev", "proc", "sys", "bin", "sbin", "usr/bin", "usr/sbin", "lib", "lib64",
];

/// Normalize an untrusted tar member path. Rejects absolute paths, `..` traversal,
/// backslashes, NUL bytes, and ASCII control characters.
///
/// Returns `Ok(None)` only for the harmless root directory entry `.` / `./`.
pub fn normalize_archive_path(raw: &str) -> Result<Option<String>, String> {
    if raw.is_empty() {
        return Err("empty path in archive".to_string());
    }
    if raw.bytes().any(|b| b == 0 || b < 0x20 || b == 0x7f) {
        return Err(format!("control or NUL byte in archive path '{raw}'"));
    }
    if raw.contains('\\') {
        return Err(format!("backslash not allowed in archive path '{raw}'"));
    }
    if raw.starts_with('/') {
        return Err(format!("absolute path not allowed in archive: '{raw}'"));
    }

    let trimmed = raw.trim_end_matches('/');
    if trimmed == "." {
        return Ok(None);
    }

    let mut parts: Vec<&str> = Vec::new();
    for seg in trimmed.split('/') {
        match seg {
            "" | "." => continue,
            ".." => {
                return Err(format!("path traversal '..' rejected in archive: '{raw}'"));
            }
            s => parts.push(s),
        }
    }

    if parts.is_empty() {
        return Ok(None);
    }
    Ok(Some(parts.join("/")))
}

/// Normalize a host/sysroot relative path (stripping leading `/`, `./`, and collapsing `//`).
pub fn normalize_rel_path(raw: &str) -> Option<String> {
    let trimmed = raw.trim().trim_start_matches('/');
    if trimmed.is_empty() || trimmed.contains('\\') || trimmed.bytes().any(|b| b == 0) {
        return None;
    }
    let mut parts = Vec::new();
    for seg in trimmed.split('/') {
        match seg {
            "" | "." => continue,
            ".." => return None,
            s => parts.push(s),
        }
    }
    if parts.is_empty() {
        None
    } else {
        Some(parts.join("/"))
    }
}

pub fn is_web_allowed_file_path(rel: &str) -> bool {
    WEB_ALLOWED_PREFIXES.iter().any(|p| rel.starts_with(p))
}

pub fn is_web_allowed_dir_path(rel: &str) -> bool {
    WEB_ALLOWED_ANCESTOR_DIRS.contains(&rel) || is_web_allowed_file_path(rel)
}

fn is_upgrade_forbidden_path(rel: &str) -> bool {
    UPGRADE_FORBIDDEN_EXACT.contains(&rel)
        || UPGRADE_FORBIDDEN_PREFIXES
            .iter()
            .any(|p| rel.starts_with(p))
}

/// Logically resolve `link_target` relative to `symlink_rel_path`'s parent directory.
/// Returns `Err` if the symlink escapes `/` (pops an empty component stack) or contains
/// control chars/backslashes.
pub fn resolve_symlink_target(symlink_rel_path: &str, link_target: &str) -> Result<String, String> {
    if link_target.is_empty() {
        return Err(format!("empty symlink target for '{symlink_rel_path}'"));
    }
    if link_target
        .bytes()
        .any(|b| b == 0 || b < 0x20 || b == 0x7f)
    {
        return Err(format!(
            "control or NUL byte in symlink target for '{symlink_rel_path}'"
        ));
    }
    if link_target.contains('\\') {
        return Err(format!(
            "backslash not allowed in symlink target for '{symlink_rel_path}'"
        ));
    }

    let mut stack: Vec<&str> = Vec::new();
    if !link_target.starts_with('/') {
        if let Some((parent, _)) = symlink_rel_path.rsplit_once('/') {
            for seg in parent.split('/') {
                if !seg.is_empty() && seg != "." {
                    stack.push(seg);
                }
            }
        }
    }

    for seg in link_target.split('/') {
        match seg {
            "" | "." => continue,
            ".." => {
                if stack.pop().is_none() {
                    return Err(format!(
                        "symlink '{symlink_rel_path}' -> '{link_target}' escapes root"
                    ));
                }
            }
            s => stack.push(s),
        }
    }

    if stack.is_empty() {
        return Err(format!(
            "symlink '{symlink_rel_path}' -> '{link_target}' resolves to root directory"
        ));
    }
    Ok(stack.join("/"))
}

/// Validate a tar entry against security rules for `verify_mode`.
/// Returns `Ok(Some(normalized_rel_path))` for normal entries, or `Ok(None)` for root `.` dir.
pub fn validate_archive_entry(
    raw_path: &str,
    kind: TarEntryKind,
    mode: u32,
    link_target: Option<&str>,
    verify_mode: VerifyMode,
) -> Result<Option<String>, String> {
    match kind {
        TarEntryKind::File | TarEntryKind::Dir | TarEntryKind::Symlink => {}
        TarEntryKind::Hardlink => {
            return Err(format!("hardlink rejected in archive: '{raw_path}'"));
        }
        TarEntryKind::CharDev | TarEntryKind::BlockDev => {
            return Err(format!("device node rejected in archive: '{raw_path}'"));
        }
        TarEntryKind::Fifo => {
            return Err(format!("FIFO rejected in archive: '{raw_path}'"));
        }
        TarEntryKind::Other(b) => {
            return Err(format!(
                "unsupported tar entry type '{b:#x}' rejected: '{raw_path}'"
            ));
        }
    }

    if (mode & 0o6000) != 0 {
        return Err(format!(
            "setuid/setgid mode {mode:04o} rejected in archive: '{raw_path}'"
        ));
    }

    let Some(norm) = normalize_archive_path(raw_path)? else {
        if kind != TarEntryKind::Dir {
            return Err(format!("non-directory root entry rejected: '{raw_path}'"));
        }
        return Ok(None);
    };

    match verify_mode {
        VerifyMode::WebRestore => match kind {
            TarEntryKind::Dir => {
                if !is_web_allowed_dir_path(&norm) {
                    return Err(format!(
                        "directory outside web-restore allowlist rejected: '{norm}'"
                    ));
                }
            }
            TarEntryKind::File | TarEntryKind::Symlink => {
                if !is_web_allowed_file_path(&norm) {
                    return Err(format!(
                        "path outside web-restore allowlist rejected: '{norm}'"
                    ));
                }
            }
            _ => unreachable!(),
        },
        VerifyMode::Upgrade => {
            if is_upgrade_forbidden_path(&norm) {
                return Err(format!(
                    "forbidden target path rejected in upgrade archive: '{norm}'"
                ));
            }
        }
    }

    if kind == TarEntryKind::Symlink {
        let target = link_target
            .ok_or_else(|| format!("symlink entry missing target: '{norm}'"))?;
        let resolved = resolve_symlink_target(&norm, target)?;
        match verify_mode {
            VerifyMode::WebRestore => {
                if !is_web_allowed_dir_path(&resolved) {
                    return Err(format!(
                        "symlink '{norm}' -> '{target}' (resolves to '{resolved}') escapes allowed config directories"
                    ));
                }
            }
            VerifyMode::Upgrade => {
                let forbidden = UPGRADE_FORBIDDEN_SYMLINK_TARGETS
                    .iter()
                    .any(|p| resolved == *p || resolved.starts_with(&format!("{p}/")));
                if forbidden {
                    return Err(format!(
                        "symlink '{norm}' -> '{target}' targets restricted system path '{resolved}'"
                    ));
                }
            }
        }
    }

    Ok(Some(norm))
}

pub fn is_raw_binary_path(rel: &str) -> bool {
    RAW_BINARY_SPECS.iter().any(|(_, p, _)| *p == rel)
}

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

/// Strict allowlist check for a `lucky` executable path token extracted from an init script.
/// Returns a normalized relative path (e.g. `opt/my/lucky`) if valid, rejecting shell
/// metacharacters (`;`, `|`, `&`, `'`, `"`, `$`, `` ` ``, `\`, `>`, `<`, `(`, `)`, `*`, `?`),
/// traversal, forbidden system directories, and the `/etc/lucky` config directory itself.
pub fn validate_lucky_bin_token(raw: &str) -> Option<String> {
    let tok = strip_matching_quotes(raw);
    if !tok.starts_with('/') || tok.ends_with('/') || tok.len() > 256 {
        return None;
    }
    if !tok
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'/' | b'.' | b'_' | b'-' | b'+'))
    {
        return None;
    }
    if tok[1..].split('/').any(|seg| seg.is_empty() || seg == "." || seg == "..") {
        return None;
    }
    let norm = normalize_rel_path(tok)?;
    if is_upgrade_forbidden_path(&norm) {
        return None;
    }
    let base = norm.rsplit('/').next()?;
    if base != "lucky" {
        return None;
    }
    // Exclude init/rc/config paths and the `/etc/lucky` config directory itself
    // (note: `/etc/lucky/lucky` -> `etc/lucky/lucky` is allowed as a binary path).
    if norm == "etc/lucky"
        || norm.starts_with("etc/init.d/")
        || norm.starts_with("etc/rc.d/")
        || norm.starts_with("etc/config/")
        || norm.starts_with("var/run/")
    {
        return None;
    }
    Some(norm)
}

/// Collect candidate custom executable paths (normalized relative paths, e.g. `opt/my/lucky`)
/// from `/etc/init.d/lucky` in two passes:
/// 1. Explicit execution assignments (`PROG=`, `BIN=`, `LUCKY_BIN=`, `LUCKY_PATH=`, `DAEMON=`,
///    and `procd_set_param command <path>`) across the entire file first.
/// 2. Standalone whitespace tokens across the file only as fallback.
pub fn extract_lucky_bin_candidates_from_init_script(script: &str) -> Vec<String> {
    let mut pass1: Vec<String> = Vec::new();
    let mut pass2: Vec<String> = Vec::new();
    let push_unique = |vec: &mut Vec<String>, val: String| {
        if !vec.iter().any(|x| x == &val) {
            vec.push(val);
        }
    };

    for raw_line in script.lines() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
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
                let first = rest.split_whitespace().next().unwrap_or("");
                if let Some(norm) = validate_lucky_bin_token(first) {
                    push_unique(&mut pass1, norm);
                }
            }
        }
        if let Some(idx) = code.find("procd_set_param") {
            let tail = &code[idx..];
            let tokens: Vec<&str> = tail.split_whitespace().collect();
            if tokens.len() >= 3 && tokens[1] == "command" {
                if let Some(norm) = validate_lucky_bin_token(tokens[2]) {
                    push_unique(&mut pass1, norm);
                }
            }
        }
        for tok in code.split_whitespace() {
            if let Some(norm) = validate_lucky_bin_token(tok) {
                push_unique(&mut pass2, norm);
            }
        }
    }

    for cand in pass2 {
        push_unique(&mut pass1, cand);
    }
    pass1
}

/// Extract a custom executable binary path (normalized relative path, e.g. `opt/my/lucky`)
/// referenced by `/etc/init.d/lucky` using two-pass scanning and strict path allowlisting.
#[cfg(test)]
pub fn extract_lucky_bin_from_init_script(script: &str) -> Option<String> {
    extract_lucky_bin_candidates_from_init_script(script)
        .into_iter()
        .next()
}

/// Sysroot-aware variant of [`extract_lucky_bin_from_init_script`] that prefers an actual
/// regular file on disk over non-existent paths and skips directories completely.
pub fn extract_lucky_bin_from_init_in_sysroot(
    sysroot: &std::path::Path,
    script: &str,
) -> Option<String> {
    let candidates = extract_lucky_bin_candidates_from_init_script(script);
    for rel in &candidates {
        let disk = sysroot.join(rel);
        if disk.is_file() {
            return Some(rel.clone());
        }
    }
    candidates
        .into_iter()
        .find(|rel| !sysroot.join(rel).is_dir())
}

pub fn is_geo_asset_path(rel: &str) -> bool {
    if GEO_ASSET_REL_PATHS.contains(&rel) {
        return true;
    }
    let lower = rel.rsplit('/').next().unwrap_or(rel).to_ascii_lowercase();
    lower.ends_with(".mmdb")
        || lower.ends_with(".metadb")
        || (lower.starts_with("geoip") && (lower.ends_with(".dat") || lower.ends_with(".db")))
        || (lower.starts_with("geosite") && (lower.ends_with(".dat") || lower.ends_with(".db")))
}

pub fn is_bare_binary_init_or_rc(rel: &str) -> bool {
    if RAW_BINARY_INIT_REL_PATHS.contains(&rel) {
        return true;
    }
    if let Some(rest) = rel.strip_prefix("etc/rc.d/") {
        if rest.starts_with('S') || rest.starts_with('K') {
            let suffix = rest[1..].trim_start_matches(|c: char| c.is_ascii_digit());
            return matches!(suffix, "mihomo" | "lucky");
        }
    }
    false
}

fn is_legacy_backup_artifact(base: &str) -> bool {
    if base.ends_with(".full.bak") || base.ends_with(".legacy.bak") {
        return true;
    }
    if let Some(stem) = base.strip_suffix(".bak") {
        if let Some((_, pre_tag)) = stem.rsplit_once(".pre-") {
            if !pre_tag.is_empty() {
                return true;
            }
        }
    }
    if let Some((_, bak_tag)) = base.rsplit_once(".bak-") {
        if !bak_tag.is_empty() {
            return true;
        }
    }
    false
}

/// Files always excluded from base file discovery (volatile, transient, package DBs,
/// legacy `.bak` artifacts, regenerated metadata, and ROM-managed keys).
pub fn is_always_excluded(rel: &str) -> bool {
    let base = rel.rsplit('/').next().unwrap_or(rel);
    if base.ends_with(".tmp")
        || base.ends_with(".part")
        || base.ends_with('~')
        || base.ends_with("-opkg")
        || is_legacy_backup_artifact(base)
    {
        return true;
    }
    if matches!(
        rel,
        "etc/board.json"
            | "etc/zwrt_version"
            | "etc/zwrt_build"
            | "etc/zwrt_sequence"
            | "etc/luci-uploads/.placeholder"
            | "etc/apk/world"
            | "etc/backup/installed_packages.txt"
            | "etc/backup/user_world_packages.txt"
            | "etc/backup/upgrade-preserved-skipped.txt"
            | "etc/backup/ferro-manifest.json"
            | "etc/backup/pkg-restore-manifest.json"
            | "etc/backup/pkg-restore-state.json"
            | "etc/backup/restore-user-packages.done"
            | "etc/backup/restore-user-packages.failed"
            | "etc/uci-defaults/10_disable_services"
            | "run"
    ) {
        return true;
    }
    if rel.starts_with("lib/apk/")
        || rel.starts_with("usr/lib/opkg/")
        || rel.starts_with("run/")
        || rel.starts_with("etc/apk/keys/")
    {
        return true;
    }
    false
}

/// Additional exclusions enforced strictly for `web-config` profile (8 MiB cap).
pub fn is_web_config_excluded(rel: &str) -> bool {
    if !is_web_allowed_file_path(rel) {
        return true;
    }
    if rel == "etc/urandom.seed" {
        return true;
    }
    if is_raw_binary_path(rel) || is_geo_asset_path(rel) || is_bare_binary_init_or_rc(rel) {
        return true;
    }
    if rel.starts_with("etc/mihomo/ui/")
        || rel == "etc/mihomo/cache.db"
        || rel.starts_with("etc/mihomo/cache.db-")
    {
        return true;
    }
    if rel.starts_with("etc/lucky/") && rel.ends_with(".log") {
        return true;
    }
    if is_legacy_backup_artifact(rel.rsplit('/').next().unwrap_or(rel)) {
        return true;
    }
    false
}

/// Returns `true` if the archive entry represents real user configuration (as opposed to
/// synthetic backup metadata, GeoIP/GeoSite databases, or preserved bare binaries).
pub fn is_real_config_entry(rel: &str, kind: TarEntryKind) -> bool {
    if kind == TarEntryKind::Dir {
        return false;
    }
    if matches!(
        rel,
        "etc/uci-defaults/10_disable_services"
            | "etc/backup/installed_packages.txt"
            | "etc/backup/user_world_packages.txt"
            | "etc/backup/upgrade-preserved-skipped.txt"
            | "etc/backup/ferro-manifest.json"
            | "etc/backup/pkg-restore-manifest.json"
            | "etc/backup/pkg-restore-state.json"
    ) {
        return false;
    }
    if rel.starts_with("usr/bin/") || rel.starts_with("usr/sbin/") {
        return false;
    }
    if is_geo_asset_path(rel) || is_bare_binary_init_or_rc(rel) {
        return false;
    }
    true
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::sync::atomic::{AtomicU64, Ordering};

    static SEQ: AtomicU64 = AtomicU64::new(0);

    #[test]
    fn lucky_init_script_extraction_two_pass_and_strict_allowlist() {
        // 1. `mkdir -p /etc/lucky` and `[ -d /etc/lucky ]` before actual binary MUST NOT hijack!
        let script = "#!/bin/sh /etc/rc.common\n\
            START=99\n\
            start_service() {\n\
            \tmkdir -p /etc/lucky\n\
            \t[ -d /etc/lucky ] || exit 1\n\
            \tlocal PROG=\"/opt/my-app/lucky\"\n\
            \tprocd_set_param command /opt/my-app/lucky -cd /etc/lucky\n\
            }\n";
        assert_eq!(
            extract_lucky_bin_from_init_script(script).as_deref(),
            Some("opt/my-app/lucky")
        );

        // 2. Two-pass: standalone token earlier in file loses to explicit `PROG=` later in file
        let two_pass = "#!/bin/sh /etc/rc.common\n\
            echo /var/tmp/lucky\n\
            PROG='/opt/real/lucky'\n";
        assert_eq!(
            extract_lucky_bin_from_init_script(two_pass).as_deref(),
            Some("opt/real/lucky")
        );

        // 3. `/etc/lucky/lucky` binary is valid, while `/etc/lucky` config directory is rejected
        assert_eq!(validate_lucky_bin_token("/etc/lucky"), None);
        assert_eq!(
            validate_lucky_bin_token("/etc/lucky/lucky").as_deref(),
            Some("etc/lucky/lucky")
        );

        // 4. Strict allowlist rejects all shell metacharacters and traversal
        for bad in [
            "/opt/lucky;id",
            "/opt/a|b/lucky",
            "/opt/a&b/lucky",
            "/opt/a'b/lucky",
            "/opt/a\"b/lucky",
            "/opt/$(id)/lucky",
            "/opt/`id`/lucky",
            "/opt/a>b/lucky",
            "/opt/a<b/lucky",
            "/opt/a(b)/lucky",
            "/opt/a\\b/lucky",
            "/opt/a*b/lucky",
            "/opt/a?b/lucky",
            "/opt/../etc/lucky",
            "/etc/init.d/lucky",
            "/etc/config/lucky",
        ] {
            assert_eq!(validate_lucky_bin_token(bad), None, "must reject {bad}");
        }

        // 5. Sysroot-aware helper skips existing directories and picks the real regular file
        let id = SEQ.fetch_add(1, Ordering::Relaxed);
        let root = std::env::temp_dir().join(format!(
            "ferro-upgrade-lucky-init-{}-{id}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(root.join("etc/lucky")).unwrap();
        fs::create_dir_all(root.join("var/lucky")).unwrap();
        fs::create_dir_all(root.join("opt/real")).unwrap();
        fs::write(root.join("opt/real/lucky"), b"bin").unwrap();

        let script_with_dir = "#!/bin/sh\nmkdir -p /etc/lucky /var/lucky\n/opt/real/lucky -cd /etc/lucky\n";
        assert_eq!(
            extract_lucky_bin_from_init_in_sysroot(&root, script_with_dir).as_deref(),
            Some("opt/real/lucky")
        );
        let _ = fs::remove_dir_all(&root);
    }
}
