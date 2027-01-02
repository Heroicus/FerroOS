// SPDX-License-Identifier: GPL-2.0-only
//! Board RAM and non-reusable DT carveouts, separate from Linux MemTotal.

use std::fs;
use std::io::ErrorKind;
use std::path::Path;
use std::sync::OnceLock;

use ferro_sys::json::JsonWriter;

use crate::snapshot::resolve_in_sysroot;

// ZX27913x node names identify the pool, never its size or presence. Do
// not export physical addresses or silently discard unknown reservations.
const POOLS: [&str; 8] = ["bmu", "se_hash", "idm", "ipsec", "woe_ddr", "tcf", "secmon", "other"];

fn pool_index(name: &str) -> usize {
    if name.starts_with("lan-deepq") {
        return 0;
    }
    if name.starts_with("tz@") || name.starts_with("tz-smc") {
        return 6;
    }
    match name {
        "bmu-reserved-memory" | "bmu" => 0,
        "se-hash-reserved-memory" | "se-hash" | "se" => 1,
        "idm-reserved-memory" | "idm" => 2,
        "buffer@8f800000" => 3,
        "buffer@92000000" | "buffer@93000000" => 4,
        "buffer@95000000" => 5,
        "buffer@9ff70000" | "buffer@9ef80000" => 6,
        _ => {
            if name.starts_with("wo-emi")
                || name.starts_with("wo-ilm")
                || name.starts_with("wo-dlm")
                || name.starts_with("wo-data")
                || name.starts_with("wo-boot")
                || name.starts_with("wed")
            {
                4 // woe_ddr / WED offload carveout
            } else if name.starts_with("secmon") {
                6 // secmon
            } else {
                7
            }
        }
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct MemoryLayout {
    pub physical_kb: Option<u64>,
    pub hw_reserved_kb: Option<u64>,
    pool_bytes: [u64; POOLS.len()],
}

impl MemoryLayout {
    pub(crate) fn detect(sysroot: Option<&Path>, visible_kb: u64) -> Self {
        // DT is fixed at boot. Never share the live cache with a fixture.
        static LIVE: OnceLock<MemoryLayout> = OnceLock::new();
        let read = || {
            ["/sys/firmware/devicetree/base", "/proc/device-tree"]
                .iter()
                .find_map(|dir| read_tree(&resolve_in_sysroot(sysroot, dir)))
                .unwrap_or_default()
        };
        let mut layout = if sysroot.is_none() {
            *LIVE.get_or_init(read)
        } else {
            read()
        };
        if let Some(physical) = layout.physical_kb {
            if physical < visible_kb {
                return Self::default();
            }
            layout.hw_reserved_kb = layout
                .hw_reserved_kb
                .filter(|&kb| kb <= physical - visible_kb);
        }
        if layout.hw_reserved_kb.is_none() {
            layout.pool_bytes.fill(0);
        }
        layout
    }

    pub(crate) fn write_json(self, w: &mut JsonWriter) {
        for (key, value) in [
            ("physical_kb", self.physical_kb),
            ("hw_reserved_kb", self.hw_reserved_kb),
        ] {
            match value {
                Some(kb) => w.kv_u64(key, kb),
                None => w.kv_null(key),
            }
        }
        if self.hw_reserved_kb.is_some() {
            w.key_obj("hw_pools_kb");
            for (name, bytes) in POOLS.iter().zip(self.pool_bytes) {
                if bytes >= 1024 {
                    w.kv_u64(name, bytes / 1024);
                }
            }
            w.end_obj();
        }
    }
}

fn number(bytes: &[u8]) -> Option<u64> {
    match bytes.len() {
        4 => Some(u32::from_be_bytes(bytes.try_into().ok()?) as u64),
        8 => Some(u64::from_be_bytes(bytes.try_into().ok()?)),
        _ => None,
    }
}

fn cell_bytes(dir: &Path, key: &str, fallback: usize) -> Option<usize> {
    match fs::read(dir.join(key)) {
        Ok(raw) => match number(&raw)? {
            1 => Some(4),
            2 => Some(8),
            _ => None,
        },
        Err(e) if e.kind() == ErrorKind::NotFound => Some(fallback),
        _ => None,
    }
}

fn read_tree(dt: &Path) -> Option<MemoryLayout> {
    // ZX27913x uses two 32-bit cells for addresses and sizes.
    let addr = cell_bytes(dt, "#address-cells", 8)?;
    let size = cell_bytes(dt, "#size-cells", 8)?;
    let physical = total_kb(dt, addr, size, None)?;
    let mut pool_bytes = [0; POOLS.len()];
    let reserved = dt.join("reserved-memory");
    let hw_reserved_kb = cell_bytes(&reserved, "#address-cells", addr)
        .zip(cell_bytes(&reserved, "#size-cells", size))
        .and_then(|(a, s)| total_kb(&reserved, a, s, Some(&mut pool_bytes)));
    Some(MemoryLayout {
        physical_kb: Some(physical),
        hw_reserved_kb,
        pool_bytes,
    })
}

fn total_kb(
    dir: &Path,
    addr: usize,
    size: usize,
    mut pools: Option<&mut [u64; POOLS.len()]>,
) -> Option<u64> {
    let reserved = pools.is_some();
    let mut total = 0u64;
    for entry in fs::read_dir(dir).ok()? {
        let entry = entry.ok()?;
        if !entry.file_type().ok()?.is_dir() {
            continue;
        }
        let node = entry.path();
        let name = entry.file_name();
        if !reserved && name != "memory" && !name.to_string_lossy().starts_with("memory@") {
            continue;
        }
        if reserved && (node.join("reusable").exists() || node.join("linux,cma-default").exists()) {
            continue;
        }
        match fs::read_to_string(node.join("status")) {
            Ok(s) if !matches!(s.trim_end_matches('\0').trim(), "okay" | "ok") => continue,
            Err(e) if e.kind() != ErrorKind::NotFound => return None,
            _ => {}
        }
        // Fixed allocations use address/length tuples; dynamic pools use size
        // alone. A reg property always wins, even if both are present.
        let before = total;
        match fs::read(node.join("reg")) {
            Ok(reg) if !reg.is_empty() && reg.len() % (addr + size) == 0 => {
                for region in reg.chunks_exact(addr + size) {
                    total = total.checked_add(number(&region[addr..])?)?;
                }
            }
            Err(e) if reserved && e.kind() == ErrorKind::NotFound => {
                let raw = fs::read(node.join("size")).ok()?;
                if raw.len() != size {
                    return None;
                }
                total = total.checked_add(number(&raw)?)?;
            }
            _ => return None,
        }
        if let Some(values) = pools.as_deref_mut() {
            values[pool_index(&name.to_string_lossy())] += total - before;
        }
    }
    (total >= 1024).then_some(total / 1024)
}
