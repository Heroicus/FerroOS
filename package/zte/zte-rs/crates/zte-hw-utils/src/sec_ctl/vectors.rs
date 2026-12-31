// SPDX-License-Identifier: GPL-2.0-only
//! Pure NIST / GB/T / RFC KAT vectors, CLI argument parsing, debugfs stats parser,
//! and volatile key zeroization for `zx-sec-ctl` (zero OS I/O).

use std::sync::atomic::{compiler_fence, Ordering};

/// NIST SP 800-38D Test Case 16 (AES-256-GCM).
pub const GCM_KEY256: [u8; 32] = [
    0xfe, 0xff, 0xe9, 0x92, 0x86, 0x65, 0x73, 0x1c,
    0x6d, 0x6a, 0x8f, 0x94, 0x67, 0x30, 0x83, 0x08,
    0xfe, 0xff, 0xe9, 0x92, 0x86, 0x65, 0x73, 0x1c,
    0x6d, 0x6a, 0x8f, 0x94, 0x67, 0x30, 0x83, 0x08,
];

pub const GCM_IV12: [u8; 12] = [
    0xca, 0xfe, 0xba, 0xbe, 0xfa, 0xce,
    0xdb, 0xad, 0xde, 0xca, 0xf8, 0x88,
];

pub const GCM_AAD20: [u8; 20] = [
    0xfe, 0xed, 0xfa, 0xce, 0xde, 0xad, 0xbe, 0xef,
    0xfe, 0xed, 0xfa, 0xce, 0xde, 0xad, 0xbe, 0xef,
    0xab, 0xad, 0xda, 0xd2,
];

pub const GCM_PT60: [u8; 60] = [
    0xd9, 0x31, 0x32, 0x25, 0xf8, 0x84, 0x06, 0xe5,
    0xa5, 0x59, 0x09, 0xc5, 0xaf, 0xf5, 0x26, 0x9a,
    0x86, 0xa7, 0xa9, 0x53, 0x15, 0x34, 0xf7, 0xda,
    0x2e, 0x4c, 0x30, 0x3d, 0x8a, 0x31, 0x8a, 0x72,
    0x1c, 0x3c, 0x0c, 0x95, 0x95, 0x68, 0x09, 0x53,
    0x2f, 0xcf, 0x0e, 0x24, 0x49, 0xa6, 0xb5, 0x25,
    0xb1, 0x6a, 0xed, 0xf5, 0xaa, 0x0d, 0xe6, 0x57,
    0xba, 0x63, 0x7b, 0x39,
];

pub const GCM256_EXP_CT60: [u8; 60] = [
    0x52, 0x2d, 0xc1, 0xf0, 0x99, 0x56, 0x7d, 0x07,
    0xf4, 0x7f, 0x37, 0xa3, 0x2a, 0x84, 0x42, 0x7d,
    0x64, 0x3a, 0x8c, 0xdc, 0xbf, 0xe5, 0xc0, 0xc9,
    0x75, 0x98, 0xa2, 0xbd, 0x25, 0x55, 0xd1, 0xaa,
    0x8c, 0xb0, 0x8e, 0x48, 0x59, 0x0d, 0xbb, 0x3d,
    0xa7, 0xb0, 0x8b, 0x10, 0x56, 0x82, 0x88, 0x38,
    0xc5, 0xf6, 0x1e, 0x63, 0x93, 0xba, 0x7a, 0x0a,
    0xbc, 0xc9, 0xf6, 0x62,
];

pub const GCM256_EXP_TAG16: [u8; 16] = [
    0x76, 0xfc, 0x6e, 0xce, 0x0f, 0x4e, 0x17, 0x68,
    0xcd, 0xdf, 0x88, 0x53, 0xbb, 0x2d, 0x55, 0x1b,
];

/// GB/T 32907-2016 SM4-128 test vector.
pub const SM4_KEY_PT: [u8; 16] = [
    0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef,
    0xfe, 0xdc, 0xba, 0x98, 0x76, 0x54, 0x32, 0x10,
];

pub const SM4_EXP_CT: [u8; 16] = [
    0x68, 0x1e, 0xdf, 0x34, 0xd2, 0x06, 0x96, 0x5e,
    0x86, 0xb3, 0xe9, 0x4f, 0x53, 0x6e, 0x42, 0x46,
];

/// RFC 4231 Test Case 2 (HMAC-SHA256).
pub const RFC4231_KEY: [u8; 4] = *b"Jefe";
pub const RFC4231_MSG: &[u8; 28] = b"what do ya want for nothing?";

pub const EXP_HMAC_SHA256: [u8; 32] = [
    0x5b, 0xdc, 0xc1, 0x46, 0xbf, 0x60, 0x75, 0x4e,
    0x6a, 0x04, 0x24, 0x26, 0x08, 0x95, 0x75, 0xc7,
    0x5a, 0x00, 0x3f, 0x08, 0x9d, 0x27, 0x39, 0x83,
    0x9d, 0xec, 0x58, 0xb9, 0x64, 0xec, 0x38, 0x43,
];

/// NIST SP 800-38A F.5.3 AES-192-CTR test vector.
pub const CTR192_KEY: [u8; 24] = [
    0x8e, 0x73, 0xb0, 0xf7, 0xda, 0x0e, 0x64, 0x52,
    0xc8, 0x10, 0xf3, 0x2b, 0x80, 0x90, 0x79, 0xe5,
    0x62, 0xf8, 0xea, 0xd2, 0x52, 0x2c, 0x6b, 0x7b,
];

pub const CTR192_IV0: [u8; 16] = [
    0xf0, 0xf1, 0xf2, 0xf3, 0xf4, 0xf5, 0xf6, 0xf7,
    0xf8, 0xf9, 0xfa, 0xfb, 0xfc, 0xfd, 0xfe, 0xff,
];

pub const CTR192_PT16: [u8; 16] = [
    0x6b, 0xc1, 0xbe, 0xe2, 0x2e, 0x40, 0x9f, 0x96,
    0xe9, 0x3d, 0x7e, 0x11, 0x73, 0x93, 0x17, 0x2a,
];

pub const CTR192_EXP_CT16: [u8; 16] = [
    0x1a, 0xbc, 0x93, 0x24, 0x17, 0x52, 0x1c, 0xa2,
    0x4f, 0x2b, 0x04, 0x59, 0xfe, 0x7e, 0x6e, 0x0b,
];

pub const CTR192_EXP_NEXT_IV: [u8; 16] = [
    0xf0, 0xf1, 0xf2, 0xf3, 0xf4, 0xf5, 0xf6, 0xf7,
    0xf8, 0xf9, 0xfa, 0xfb, 0xfc, 0xfd, 0xff, 0x00,
];

/// Fixed 32-byte key used by benchmark routines.
pub const BENCH_KEY32: [u8; 32] = [
    0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88,
    0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff, 0x01,
    0x12, 0x23, 0x34, 0x45, 0x56, 0x67, 0x78, 0x89,
    0x9a, 0xab, 0xbc, 0xcd, 0xde, 0xef, 0xf0, 0x02,
];

/// Upper bound (seconds) for timed `diag` / benchmark CLI arguments.
pub const MAX_DIAG_SEC: f64 = 3600.0;

#[derive(Debug, Clone, Copy, PartialEq)]
pub enum SecCmd {
    Info,
    Diag(f64),
    SecUdpStatus,
    SecUdpDiag(f64),
    Selftest,
    Bench(f64),
    CryptodevSelftest,
    CryptodevBench(f64),
    KtlsBench(f64),
    All(f64),
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub struct ParsedCli {
    pub cmd: SecCmd,
    pub json: bool,
}

/// Clamp a `diag` duration into `[0.0, MAX_DIAG_SEC]`, mapping `NaN`/±`Inf`/negative to `0.0`.
pub fn clamp_diag_sec(v: f64) -> f64 {
    if !v.is_finite() || v <= 0.0 {
        0.0
    } else if v > MAX_DIAG_SEC {
        MAX_DIAG_SEC
    } else {
        v
    }
}

/// Parse C-style `argv` (`args[0]` = prog name) for `zx-sec-ctl`, including `--json` and `sec-udp`.
pub fn parse_cli(args: &[String]) -> Result<ParsedCli, ()> {
    let mut json = false;
    let mut pos: Vec<&str> = Vec::with_capacity(args.len());
    for a in args.iter().skip(1) {
        if a == "--json" {
            json = true;
        } else {
            pos.push(a.as_str());
        }
    }

    let cmd = pos.first().copied().unwrap_or("all");
    let parse_bench_dur = |s: Option<&str>| -> f64 {
        match s.and_then(|t| t.trim().parse::<f64>().ok()) {
            Some(v) if v.is_finite() && v > 0.05 => v.min(MAX_DIAG_SEC),
            _ => 0.5,
        }
    };
    let parse_diag_dur = |s: Option<&str>| -> f64 {
        s.and_then(|t| t.trim().parse::<f64>().ok())
            .map(clamp_diag_sec)
            .unwrap_or(0.0)
    };

    match cmd {
        "info" => {
            if pos.len() > 1 {
                return Err(());
            }
            Ok(ParsedCli {
                cmd: SecCmd::Info,
                json,
            })
        }
        "diag" => {
            if pos.len() > 2 {
                return Err(());
            }
            Ok(ParsedCli {
                cmd: SecCmd::Diag(parse_diag_dur(pos.get(1).copied())),
                json,
            })
        }
        "sec-udp" => match pos.get(1).copied() {
            None | Some("status") => {
                if pos.len() > 2 {
                    return Err(());
                }
                Ok(ParsedCli {
                    cmd: SecCmd::SecUdpStatus,
                    json,
                })
            }
            Some("diag") => {
                if pos.len() > 3 {
                    return Err(());
                }
                Ok(ParsedCli {
                    cmd: SecCmd::SecUdpDiag(parse_diag_dur(pos.get(2).copied())),
                    json,
                })
            }
            Some(_) => Err(()),
        },
        "selftest" => {
            if json || pos.len() > 1 {
                return Err(());
            }
            Ok(ParsedCli {
                cmd: SecCmd::Selftest,
                json: false,
            })
        }
        "bench" => {
            if json || pos.len() > 2 {
                return Err(());
            }
            Ok(ParsedCli {
                cmd: SecCmd::Bench(parse_bench_dur(pos.get(1).copied())),
                json: false,
            })
        }
        "cryptodev-selftest" => {
            if json || pos.len() > 1 {
                return Err(());
            }
            Ok(ParsedCli {
                cmd: SecCmd::CryptodevSelftest,
                json: false,
            })
        }
        "cryptodev-bench" => {
            if json || pos.len() > 2 {
                return Err(());
            }
            Ok(ParsedCli {
                cmd: SecCmd::CryptodevBench(parse_bench_dur(pos.get(1).copied())),
                json: false,
            })
        }
        "ktls-bench" => {
            if json || pos.len() > 2 {
                return Err(());
            }
            Ok(ParsedCli {
                cmd: SecCmd::KtlsBench(parse_bench_dur(pos.get(1).copied())),
                json: false,
            })
        }
        "all" | "verify" => {
            if json || pos.len() > 2 {
                return Err(());
            }
            Ok(ParsedCli {
                cmd: SecCmd::All(parse_bench_dur(pos.get(1).copied())),
                json: false,
            })
        }
        _ => Err(()),
    }
}

/// Parse C-style `argv` (`args[0]` = prog name) for `zx-sec-ctl`.
pub fn parse_args(args: &[String]) -> Result<SecCmd, ()> {
    parse_cli(args).map(|p| p.cmd)
}

/// Parsed snapshot of `/sys/kernel/debug/zx279133-ipsec/stats` (+ sysfs fallback).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct SecDiagSnap {
    pub have_coal: bool,
    pub have_fifo: bool,
    pub have_dma: bool,
    pub have_gcm: bool,
    pub have_rfc4106: bool,
    pub have_direct: bool,
    pub have_pd1: bool,
    pub coal_pkts: u32,
    pub coal_ticks: u32,
    pub spin_us: u32,
    pub pd0_irqs: u64,
    pub pd0_tasklets: u64,
    pub pd0_full: u64,
    pub zc_full: u64,
    pub zc_inpl: u64,
    pub zc_dual: u64,
    pub half_dst: u64,
    pub half_src: u64,
    pub pool: u64,
    pub kmalloc: u64,
    pub gcm_enq: u64,
    pub gcm_cmp: u64,
    pub gcm_bytes: u64,
    pub gcm_err: u64,
    pub gcm_fbk: u64,
    pub rfc4106_enq: u64,
    pub rfc4106_cmp: u64,
    pub rfc4106_bytes: u64,
    pub rfc4106_err: u64,
    pub rfc4106_fbk: u64,
    pub direct_db_batch_ok: bool,
    pub direct_batch_db: u64,
    pub direct_ops: u64,
    pub direct_err: u64,
    pub direct_sa_active: u32,
    pub pd1_registered: bool,
    pub pd1_queue_id: u32,
    pub pd1_open_fds: u32,
    pub pd1_active_sess: u32,
    pub pd1_max_sess: u32,
    pub pd1_slots_free: u32,
    pub pd1_slots_total: u32,
    pub pd1_sw_enc: u32,
    pub pd1_sw_dec: u32,
}

impl SecDiagSnap {
    pub fn has_any(&self) -> bool {
        self.have_coal
            || self.have_fifo
            || self.have_dma
            || self.have_gcm
            || self.have_rfc4106
            || self.have_direct
            || self.have_pd1
    }
}

/// One key slot (`slot0` / `slot1`) from Patch 785 `/sys/kernel/debug/zx279133-sec-udp/status`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct SecUdpSlot {
    pub spi: u32,
    pub lport: u16,
    pub rport: u16,
}

/// Parsed read-only status of Patch 785 `/sys/kernel/debug/zx279133-sec-udp/status`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct SecUdpStatus {
    pub enabled: bool,
    pub active_kid: u8,
    pub direct_avail: bool,
    pub link_ops: bool,
    pub db_batch_ok: bool,
    pub slots: [SecUdpSlot; 2],
    pub tx_pkts: u64,
    pub rx_pkts: u64,
    pub icv_err: u64,
    pub replay_drop: u64,
    pub zc_inplace: u64,
    pub db_batch_submits: u64,
    pub fallback: u64,
}

fn parse_kv_u64(s: &str, key: &str) -> Option<u64> {
    let idx = s.find(key)?;
    let rest = &s[idx + key.len()..];
    let digits: String = rest.chars().take_while(|c| c.is_ascii_digit()).collect();
    if digits.is_empty() {
        None
    } else {
        digits.parse().ok()
    }
}

fn parse_kv_u32_radix(s: &str, key: &str) -> Option<u32> {
    let idx = s.find(key)?;
    let rest = &s[idx + key.len()..];
    let tok = rest.split_whitespace().next()?;
    if let Some(hex) = tok.strip_prefix("0x").or_else(|| tok.strip_prefix("0X")) {
        u32::from_str_radix(hex, 16).ok()
    } else {
        tok.parse::<u32>().ok()
    }
}

fn parse_kv_pair_u32(s: &str, key: &str) -> Option<(u32, u32)> {
    let idx = s.find(key)?;
    let rest = &s[idx + key.len()..];
    let a_len = rest.bytes().take_while(|b| b.is_ascii_digit()).count();
    if a_len == 0 || rest.as_bytes().get(a_len) != Some(&b'/') {
        return None;
    }
    let after = &rest[a_len + 1..];
    let b_len = after.bytes().take_while(|b| b.is_ascii_digit()).count();
    if b_len == 0 {
        return None;
    }
    let a = rest[..a_len].parse::<u32>().ok()?;
    let b = after[..b_len].parse::<u32>().ok()?;
    Some((a, b))
}

/// Parse `/sys/kernel/debug/zx279133-ipsec/stats` text for coalescing, IRQ, DMA path,
/// Patch 268 `direct_fastpath`, `pd1_dev_sec`, and AEAD counters.
pub fn parse_debugfs_diag(text: &str) -> SecDiagSnap {
    let mut out = SecDiagSnap::default();

    for line in text.lines() {
        let trimmed = line.trim();
        if let Some(rest) = trimmed.strip_prefix("coal_pkts/ticks:") {
            let mut toks = rest.split_whitespace();
            let pkts = toks.next().and_then(|s| s.parse::<u32>().ok());
            let slash = toks.next();
            let ticks = toks.next().and_then(|s| s.parse::<u32>().ok());
            if let (Some(p), Some("/"), Some(t)) = (pkts, slash, ticks) {
                out.have_coal = true;
                out.coal_pkts = p;
                out.coal_ticks = t;
                if let Some(sp) = parse_kv_u64(rest, "spin_us=") {
                    out.spin_us = sp.min(u32::MAX as u64) as u32;
                }
            }
            continue;
        }
        if trimmed.starts_with("pd0_hw_fifo") {
            if let (Some(irqs), Some(tasklets), Some(full)) = (
                parse_kv_u64(trimmed, "irqs="),
                parse_kv_u64(trimmed, "tasklets="),
                parse_kv_u64(trimmed, "full="),
            ) {
                out.have_fifo = true;
                out.pd0_irqs = irqs;
                out.pd0_tasklets = tasklets;
                out.pd0_full = full;
            }
            continue;
        }
        if trimmed.starts_with("gcm_dma_paths") {
            if let (
                Some(zc_full),
                Some(zc_inpl),
                Some(zc_dual),
                Some(half_dst),
                Some(half_src),
                Some(pool),
                Some(kmalloc),
            ) = (
                parse_kv_u64(trimmed, "zc_full="),
                parse_kv_u64(trimmed, "zc_inpl="),
                parse_kv_u64(trimmed, "zc_dual="),
                parse_kv_u64(trimmed, "half_dst="),
                parse_kv_u64(trimmed, "half_src="),
                parse_kv_u64(trimmed, "pool="),
                parse_kv_u64(trimmed, "kmalloc="),
            ) {
                out.have_dma = true;
                out.zc_full = zc_full;
                out.zc_inpl = zc_inpl;
                out.zc_dual = zc_dual;
                out.half_dst = half_dst;
                out.half_src = half_src;
                out.pool = pool;
                out.kmalloc = kmalloc;
            }
            continue;
        }
        if trimmed.starts_with("direct_fastpath") {
            if let (Some(db_ok), Some(batch_db), Some(ops), Some(err), Some(sa_active)) = (
                parse_kv_u64(trimmed, "db_batch_ok="),
                parse_kv_u64(trimmed, "batch_db="),
                parse_kv_u64(trimmed, "ops="),
                parse_kv_u64(trimmed, "err="),
                parse_kv_u64(trimmed, "sa_active="),
            ) {
                out.have_direct = true;
                out.direct_db_batch_ok = db_ok != 0;
                out.direct_batch_db = batch_db;
                out.direct_ops = ops;
                out.direct_err = err;
                out.direct_sa_active = sa_active.min(u32::MAX as u64) as u32;
            }
            continue;
        }
        if trimmed.starts_with("pd1_dev_sec") {
            if let Some((_, after_colon)) = trimmed.split_once(':') {
                let dev_tok = after_colon.split_whitespace().next().unwrap_or("");
                let pd_q = parse_kv_u64(after_colon, "[PD");
                let open_fds = parse_kv_u64(after_colon, "open_fds=");
                let active_sess = parse_kv_pair_u32(after_colon, "active_sess=");
                let slots_free = parse_kv_pair_u32(after_colon, "slots_free=");
                let sw = parse_kv_pair_u32(after_colon, "sw=");
                if let (
                    Some(q),
                    Some(fds),
                    Some((asess, msess)),
                    Some((sfree, stot)),
                    Some((swe, swd)),
                ) = (pd_q, open_fds, active_sess, slots_free, sw)
                {
                    out.have_pd1 = true;
                    out.pd1_registered = !dev_tok.is_empty() && dev_tok != "disabled";
                    out.pd1_queue_id = q.min(u32::MAX as u64) as u32;
                    out.pd1_open_fds = fds.min(u32::MAX as u64) as u32;
                    out.pd1_active_sess = asess;
                    out.pd1_max_sess = msess;
                    out.pd1_slots_free = sfree;
                    out.pd1_slots_total = stot;
                    out.pd1_sw_enc = swe;
                    out.pd1_sw_dec = swd;
                }
            }
            continue;
        }

        let mut it = trimmed.split_whitespace();
        let Some(name) = it.next() else {
            continue;
        };
        if name == "gcm(aes)" || name == "rfc4106(gcm(aes))" {
            let (Some(enq), Some(cmp), Some(bytes)) = (
                it.next().and_then(|s| s.parse::<u64>().ok()),
                it.next().and_then(|s| s.parse::<u64>().ok()),
                it.next().and_then(|s| s.parse::<u64>().ok()),
            ) else {
                continue;
            };
            let err = it.next().and_then(|s| s.parse::<u64>().ok()).unwrap_or(0);
            let fbk = it.next().and_then(|s| s.parse::<u64>().ok()).unwrap_or(0);
            if name == "gcm(aes)" {
                out.have_gcm = true;
                out.gcm_enq = enq;
                out.gcm_cmp = cmp;
                out.gcm_bytes = bytes;
                out.gcm_err = err;
                out.gcm_fbk = fbk;
            } else {
                out.have_rfc4106 = true;
                out.rfc4106_enq = enq;
                out.rfc4106_cmp = cmp;
                out.rfc4106_bytes = bytes;
                out.rfc4106_err = err;
                out.rfc4106_fbk = fbk;
            }
        }
    }

    out
}

/// Parse Patch 785 `/sys/kernel/debug/zx279133-sec-udp/status` text.
pub fn parse_sec_udp_status(text: &str) -> Option<SecUdpStatus> {
    let mut st = SecUdpStatus::default();
    let mut have_hdr = false;
    let mut have_cnt = false;

    for line in text.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        if trimmed.starts_with("enabled=") {
            if let (Some(en), Some(kid), Some(dir), Some(lops), Some(db)) = (
                parse_kv_u64(trimmed, "enabled="),
                parse_kv_u64(trimmed, "active_kid="),
                parse_kv_u64(trimmed, "direct_avail="),
                parse_kv_u64(trimmed, "link_ops="),
                parse_kv_u64(trimmed, "db_batch_ok="),
            ) {
                st.enabled = en != 0;
                st.active_kid = (kid & 0xff) as u8;
                st.direct_avail = dir != 0;
                st.link_ops = lops != 0;
                st.db_batch_ok = db != 0;
                have_hdr = true;
            }
            continue;
        }
        if trimmed.starts_with("slot0") || trimmed.starts_with("slot1") {
            let idx = if trimmed.starts_with("slot0") { 0 } else { 1 };
            if let (Some(spi), Some(lport), Some(rport)) = (
                parse_kv_u32_radix(trimmed, "spi="),
                parse_kv_u64(trimmed, "lport="),
                parse_kv_u64(trimmed, "rport="),
            ) {
                st.slots[idx] = SecUdpSlot {
                    spi,
                    lport: lport.min(u16::MAX as u64) as u16,
                    rport: rport.min(u16::MAX as u64) as u16,
                };
            }
            continue;
        }
        if trimmed.starts_with("tx_pkts=") {
            if let (
                Some(tx),
                Some(rx),
                Some(icv),
                Some(rep),
                Some(zc),
                Some(db_sub),
                Some(fbk),
            ) = (
                parse_kv_u64(trimmed, "tx_pkts="),
                parse_kv_u64(trimmed, "rx_pkts="),
                parse_kv_u64(trimmed, "icv_err="),
                parse_kv_u64(trimmed, "replay_drop="),
                parse_kv_u64(trimmed, "zc_inplace="),
                parse_kv_u64(trimmed, "db_batch_submits="),
                parse_kv_u64(trimmed, "fallback="),
            ) {
                st.tx_pkts = tx;
                st.rx_pkts = rx;
                st.icv_err = icv;
                st.replay_drop = rep;
                st.zc_inplace = zc;
                st.db_batch_submits = db_sub;
                st.fallback = fbk;
                have_cnt = true;
            }
        }
    }

    if have_hdr && have_cnt {
        Some(st)
    } else {
        None
    }
}

/// Parse `/sys/kernel/debug/zx279133-ipsec/stats` text for `gcm(aes) <enq> <cmp> <byt>`.
pub fn parse_debugfs_gcm_completed(text: &str) -> Option<(u64, u64)> {
    let diag = parse_debugfs_diag(text);
    if diag.have_gcm {
        Some((diag.gcm_cmp, diag.gcm_bytes))
    } else {
        None
    }
}

/// Volatile zeroization preventing dead-store elimination of key buffers.
pub fn wipe_bytes(buf: &mut [u8]) {
    for b in buf.iter_mut() {
        unsafe {
            std::ptr::write_volatile(b, 0);
        }
    }
    compiler_fence(Ordering::SeqCst);
}

/// Volatile zeroization of any `Copy` POD struct (e.g. kTLS crypto_info).
pub fn wipe_struct<T>(val: &mut T) {
    let ptr = val as *mut T as *mut u8;
    let len = std::mem::size_of::<T>();
    for i in 0..len {
        unsafe {
            std::ptr::write_volatile(ptr.add(i), 0);
        }
    }
    compiler_fence(Ordering::SeqCst);
}
