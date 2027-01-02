// SPDX-License-Identifier: GPL-2.0-only
//! `zx-sec-ctl`: ZTE ZX279133/ZX279132 BTTL SEC (`/dev/zx279133-sec` + `/dev/crypto`)
//! & Native Linux kTLS self-test, zero-copy benchmark, and HW counter verifier.

pub mod abi;
pub mod device;
pub mod vectors;

#[cfg(target_os = "linux")]
use std::io;
#[cfg(target_os = "linux")]
use std::os::raw::c_void;
use std::os::raw::c_int;
use std::path::{Path, PathBuf};
use std::ptr;
use std::time::Duration;

use ferro_sys::json::JsonWriter;
use ferro_sys::libc_ffi::{self, cstr_from_buf, monotonic_ns, OwnedFd, O_CLOEXEC, O_RDWR};
use ferro_sys::sysfs;

use self::abi::{
    crypt_auth_op, crypt_op, session_info_op, session_op, zx_sec_info, zx_sec_op,
    ZxSecAlg, CIOCASYMFEAT,
    CIOCAUTHCRYPT, CIOCCRYPT, CIOCFSESSION, CIOCGSESSINFO, CIOCGSESSION, COP_DECRYPT, COP_ENCRYPT,
    COP_FLAG_FINAL, COP_FLAG_WRITE_IV, CRIOGET, CRYPTO_AES_CBC, CRYPTO_AES_CTR, CRYPTO_AES_GCM,
    CRYPTO_SHA2_256_HMAC, CRYPTO_SM4_CBC, EBADMSG, SIOP_FLAG_KERNEL_DRIVER_ONLY,
    ZX_SEC_DEF_ARENA_SIZE, ZX_SEC_DEV_PATH,
    ZX_SEC_DIR_DECRYPT, ZX_SEC_DIR_ENCRYPT, ZX_SEC_MAX_BATCH,
};
use self::device::{
    _exit, errno_desc, fork, waitpid,
    ZxSecHandle,
};
use self::vectors::{
    clamp_diag_sec, parse_cli, parse_debugfs_diag, SecCmd, SecDiagSnap, BENCH_KEY32,
    CTR192_EXP_CT16, CTR192_EXP_NEXT_IV, CTR192_IV0, CTR192_KEY, CTR192_PT16, EXP_HMAC_SHA256,
    GCM256_EXP_CT60, GCM256_EXP_TAG16, GCM_AAD20, GCM_IV12, GCM_KEY256, GCM_PT60, RFC4231_KEY,
    RFC4231_MSG, SM4_EXP_CT, SM4_KEY_PT,
};

pub use self::vectors::{parse_sec_udp_status, SecUdpSlot, SecUdpStatus};

#[cfg(target_os = "linux")]
use self::vectors::wipe_struct;
#[cfg(target_os = "linux")]
use self::device::{create_loopback_tcp_pair, pipe2, recv, send, splice};
#[cfg(target_os = "linux")]
use self::abi::{
    zx_tls12_crypto_info_aes_gcm_128, zx_tls12_crypto_info_aes_gcm_256, SOL_TCP, SOL_TLS,
    SPLICE_F_MORE, TCP_NODELAY, TCP_ULP, TLS_1_2_VERSION, TLS_1_3_VERSION, TLS_CIPHER_AES_GCM_128,
    TLS_CIPHER_AES_GCM_256, TLS_RX, TLS_TX,
};
#[cfg(target_os = "linux")]
use ferro_sys::libc_ffi::socklen_t;

const DEFAULT_STATS_PATH: &str = "/sys/kernel/debug/zx279133-ipsec/stats";
const DEFAULT_PARAMS_DIR: &str = "/sys/module/zx279133_ipsec/parameters";
pub const DEFAULT_SEC_UDP_STATUS_PATH: &str = "/sys/kernel/debug/zx279133-sec-udp/status";

fn resolve_diag_paths() -> (PathBuf, PathBuf) {
    let stats = std::env::var("ZX_SEC_STATS_PATH")
        .ok()
        .filter(|s| !s.is_empty())
        .map(PathBuf::from)
        .unwrap_or_else(|| sysfs::resolve_path(DEFAULT_STATS_PATH));
    let params = std::env::var("ZX_SEC_PARAMS_DIR")
        .ok()
        .filter(|s| !s.is_empty())
        .map(PathBuf::from)
        .unwrap_or_else(|| sysfs::resolve_path(DEFAULT_PARAMS_DIR));
    (stats, params)
}

fn resolve_sec_udp_status_path() -> PathBuf {
    std::env::var("ZX_SEC_UDP_STATUS_PATH")
        .ok()
        .filter(|s| !s.is_empty())
        .map(PathBuf::from)
        .unwrap_or_else(|| sysfs::resolve_path(DEFAULT_SEC_UDP_STATUS_PATH))
}

fn read_u32_file(path: &Path) -> Option<u32> {
    std::fs::read_to_string(path).ok()?.trim().parse::<u32>().ok()
}

/// Read Patch 785 `/sys/kernel/debug/zx279133-sec-udp/status` from an explicit path.
pub fn read_sec_udp_status_from(path: &Path) -> Option<SecUdpStatus> {
    let text = std::fs::read_to_string(path).ok()?;
    parse_sec_udp_status(&text)
}

/// Read-only library helper for `ferro-ipsec` / `ferro-apid`: reads Patch 785
/// `/sys/kernel/debug/zx279133-sec-udp/status` (honoring `ZX_SEC_UDP_STATUS_PATH` / `ZTE_SYSROOT`).
pub fn read_sec_udp_status() -> Option<SecUdpStatus> {
    read_sec_udp_status_from(&resolve_sec_udp_status_path())
}

/// Read BTTL SEC PD0 coalescing, IRQ, GCM DMA path, Patch 268 direct fastpath, and PD1 diagnostics.
pub fn read_debugfs_diag_from(stats_path: &Path, params_dir: &Path) -> Option<SecDiagSnap> {
    let mut out = match std::fs::read_to_string(stats_path) {
        Ok(text) => parse_debugfs_diag(&text),
        Err(_) => SecDiagSnap::default(),
    };

    if !out.have_coal {
        if let (Some(pkts), Some(ticks)) = (
            read_u32_file(&params_dir.join("coal_pkts")),
            read_u32_file(&params_dir.join("coal_ticks")),
        ) {
            out.have_coal = true;
            out.coal_pkts = pkts;
            out.coal_ticks = ticks;
        }
    }

    if out.has_any() {
        Some(out)
    } else {
        None
    }
}

fn read_debugfs_diag() -> Option<SecDiagSnap> {
    let (stats, params) = resolve_diag_paths();
    read_debugfs_diag_from(&stats, &params)
}

fn write_diag_snapshot_fields(w: &mut JsonWriter, s: &SecDiagSnap) {
    if s.have_coal {
        w.key_obj("coal");
        w.kv_u64("pkts", s.coal_pkts as u64);
        w.kv_u64("ticks", s.coal_ticks as u64);
        w.kv_u64("spin_us", s.spin_us as u64);
        w.end_obj();
    }
    if s.have_fifo {
        w.key_obj("pd0_hw_fifo");
        w.kv_u64("irqs", s.pd0_irqs);
        w.kv_u64("tasklets", s.pd0_tasklets);
        w.kv_u64("full", s.pd0_full);
        w.end_obj();
    }
    if s.have_dma {
        w.key_obj("gcm_dma_paths");
        w.kv_u64("zc_full", s.zc_full);
        w.kv_u64("zc_inpl", s.zc_inpl);
        w.kv_u64("zc_dual", s.zc_dual);
        w.kv_u64("half_dst", s.half_dst);
        w.kv_u64("half_src", s.half_src);
        w.kv_u64("pool", s.pool);
        w.kv_u64("kmalloc", s.kmalloc);
        w.end_obj();
    }
    if s.have_direct {
        w.key_obj("direct_fastpath");
        w.kv_bool("db_batch_ok", s.direct_db_batch_ok);
        w.kv_u64("batch_db", s.direct_batch_db);
        w.kv_u64("ops", s.direct_ops);
        w.kv_u64("err", s.direct_err);
        w.kv_u64("sa_active", s.direct_sa_active as u64);
        w.end_obj();
    }
    if s.have_pd1 {
        w.key_obj("pd1_dev_sec");
        w.kv_bool("registered", s.pd1_registered);
        w.kv_str(
            "device",
            if s.pd1_registered {
                ZX_SEC_DEV_PATH
            } else {
                "disabled"
            },
        );
        w.kv_u64("queue_id", s.pd1_queue_id as u64);
        w.kv_u64("open_fds", s.pd1_open_fds as u64);
        w.kv_u64("active_sess", s.pd1_active_sess as u64);
        w.kv_u64("max_sess", s.pd1_max_sess as u64);
        w.kv_u64("slots_free", s.pd1_slots_free as u64);
        w.kv_u64("slots_total", s.pd1_slots_total as u64);
        w.kv_u64("sw_enc", s.pd1_sw_enc as u64);
        w.kv_u64("sw_dec", s.pd1_sw_dec as u64);
        w.end_obj();
    }
    if s.have_rfc4106 {
        w.key_obj("rfc4106_gcm");
        w.kv_u64("enq", s.rfc4106_enq);
        w.kv_u64("cmp", s.rfc4106_cmp);
        w.kv_u64("bytes", s.rfc4106_bytes);
        w.kv_u64("err", s.rfc4106_err);
        w.kv_u64("fbk", s.rfc4106_fbk);
        w.end_obj();
    }
    if s.have_gcm {
        w.key_obj("gcm_aes");
        w.kv_u64("enq", s.gcm_enq);
        w.kv_u64("cmp", s.gcm_cmp);
        w.kv_u64("bytes", s.gcm_bytes);
        w.kv_u64("err", s.gcm_err);
        w.kv_u64("fbk", s.gcm_fbk);
        w.end_obj();
    }
}

/// Format a `diag` snapshot as RFC 8259 JSON via `JsonWriter`.
pub fn format_diag_snapshot_json(s: &SecDiagSnap) -> String {
    let mut w = JsonWriter::with_capacity(512);
    w.begin_obj();
    w.kv_str("mode", "snapshot");
    write_diag_snapshot_fields(&mut w, s);
    w.end_obj();
    w.into_string()
}

/// Format a `diag` delta measurement as RFC 8259 JSON via `JsonWriter`.
pub fn format_diag_delta_json(a: &SecDiagSnap, b: &SecDiagSnap, sec: f64) -> String {
    let mut w = JsonWriter::with_capacity(768);
    w.begin_obj();
    w.kv_str("mode", "delta");
    w.kv_f64("duration_sec", sec, 3);

    if b.have_coal {
        w.key_obj("coal");
        w.kv_u64("pkts", b.coal_pkts as u64);
        w.kv_u64("ticks", b.coal_ticks as u64);
        w.kv_u64("spin_us", b.spin_us as u64);
        w.end_obj();
    }

    let d_rfc_cmp = if b.have_rfc4106 {
        b.rfc4106_cmp.saturating_sub(a.rfc4106_cmp)
    } else {
        0
    };
    let d_rfc_byt = if b.have_rfc4106 {
        b.rfc4106_bytes.saturating_sub(a.rfc4106_bytes)
    } else {
        0
    };
    let d_gcm_cmp = if b.have_gcm {
        b.gcm_cmp.saturating_sub(a.gcm_cmp)
    } else {
        0
    };
    let d_gcm_byt = if b.have_gcm {
        b.gcm_bytes.saturating_sub(a.gcm_bytes)
    } else {
        0
    };
    let d_dir_ops = if b.have_direct && a.have_direct {
        b.direct_ops.saturating_sub(a.direct_ops)
    } else {
        0
    };
    let d_tot_cmp = d_rfc_cmp
        .saturating_add(d_gcm_cmp)
        .saturating_add(d_dir_ops);

    if b.have_fifo && a.have_fifo {
        let d_irqs = b.pd0_irqs.saturating_sub(a.pd0_irqs);
        let d_task = b.pd0_tasklets.saturating_sub(a.pd0_tasklets);
        let d_full = b.pd0_full.saturating_sub(a.pd0_full);
        let pkts_per_irq = if d_irqs > 0 {
            d_tot_cmp as f64 / d_irqs as f64
        } else {
            0.0
        };
        w.key_obj("pd0_hw_fifo");
        w.kv_u64("irqs", d_irqs);
        w.kv_f64("irqs_per_sec", d_irqs as f64 / sec, 1);
        w.kv_u64("tasklets", d_task);
        w.kv_f64("tasklets_per_sec", d_task as f64 / sec, 1);
        w.kv_u64("full", d_full);
        w.kv_f64("pkts_per_irq", pkts_per_irq, 2);
        w.end_obj();
    }

    if b.have_dma && a.have_dma {
        w.key_obj("gcm_dma_paths");
        w.kv_u64("zc_full", b.zc_full.saturating_sub(a.zc_full));
        w.kv_u64("zc_inpl", b.zc_inpl.saturating_sub(a.zc_inpl));
        w.kv_u64("zc_dual", b.zc_dual.saturating_sub(a.zc_dual));
        w.kv_u64("half_dst", b.half_dst.saturating_sub(a.half_dst));
        w.kv_u64("half_src", b.half_src.saturating_sub(a.half_src));
        w.kv_u64("pool", b.pool.saturating_sub(a.pool));
        w.kv_u64("kmalloc", b.kmalloc.saturating_sub(a.kmalloc));
        w.end_obj();
    }

    if b.have_direct && a.have_direct {
        let d_batch = b.direct_batch_db.saturating_sub(a.direct_batch_db);
        let d_err = b.direct_err.saturating_sub(a.direct_err);
        w.key_obj("direct_fastpath");
        w.kv_bool("db_batch_ok", b.direct_db_batch_ok);
        w.kv_u64("batch_db", d_batch);
        w.kv_f64("batch_db_per_sec", d_batch as f64 / sec, 1);
        w.kv_u64("ops", d_dir_ops);
        w.kv_f64("ops_per_sec", d_dir_ops as f64 / sec, 1);
        w.kv_u64("err", d_err);
        w.kv_u64("sa_active", b.direct_sa_active as u64);
        w.end_obj();
    }

    if b.have_pd1 {
        w.key_obj("pd1_dev_sec");
        w.kv_bool("registered", b.pd1_registered);
        w.kv_str(
            "device",
            if b.pd1_registered {
                ZX_SEC_DEV_PATH
            } else {
                "disabled"
            },
        );
        w.kv_u64("queue_id", b.pd1_queue_id as u64);
        w.kv_u64("open_fds", b.pd1_open_fds as u64);
        w.kv_u64("active_sess", b.pd1_active_sess as u64);
        w.kv_u64("max_sess", b.pd1_max_sess as u64);
        w.kv_u64("slots_free", b.pd1_slots_free as u64);
        w.kv_u64("slots_total", b.pd1_slots_total as u64);
        w.kv_u64("sw_enc", b.pd1_sw_enc as u64);
        w.kv_u64("sw_dec", b.pd1_sw_dec as u64);
        w.end_obj();
    }

    if b.have_rfc4106 {
        w.key_obj("rfc4106_gcm");
        w.kv_u64("cmp", d_rfc_cmp);
        w.kv_f64("pps", d_rfc_cmp as f64 / sec, 1);
        w.kv_u64("bytes", d_rfc_byt);
        w.kv_f64("mbps", (d_rfc_byt as f64 * 8.0) / (sec * 1e6), 2);
        w.kv_u64("err", b.rfc4106_err.saturating_sub(a.rfc4106_err));
        w.kv_u64("fbk", b.rfc4106_fbk.saturating_sub(a.rfc4106_fbk));
        w.end_obj();
    }

    if b.have_gcm {
        w.key_obj("gcm_aes");
        w.kv_u64("cmp", d_gcm_cmp);
        w.kv_f64("pps", d_gcm_cmp as f64 / sec, 1);
        w.kv_u64("bytes", d_gcm_byt);
        w.kv_f64("mbps", (d_gcm_byt as f64 * 8.0) / (sec * 1e6), 2);
        w.kv_u64("err", b.gcm_err.saturating_sub(a.gcm_err));
        w.kv_u64("fbk", b.gcm_fbk.saturating_sub(a.gcm_fbk));
        w.end_obj();
    }

    w.end_obj();
    w.into_string()
}

fn write_sec_udp_slots(w: &mut JsonWriter, slots: &[SecUdpSlot; 2]) {
    w.key_arr("slots");
    for (idx, sl) in slots.iter().enumerate() {
        w.begin_obj();
        w.kv_u64("key_id", idx as u64);
        w.kv_u64("spi", sl.spi as u64);
        w.kv_str("spi_hex", &format!("0x{:08x}", sl.spi));
        w.kv_u64("lport", sl.lport as u64);
        w.kv_u64("rport", sl.rport as u64);
        w.end_obj();
    }
    w.end_arr();
}

fn write_sec_udp_status_fields(w: &mut JsonWriter, s: &SecUdpStatus) {
    w.kv_bool("enabled", s.enabled);
    w.kv_u64("active_kid", s.active_kid as u64);
    w.kv_bool("direct_avail", s.direct_avail);
    w.kv_bool("link_ops", s.link_ops);
    w.kv_bool("db_batch_ok", s.db_batch_ok);
    write_sec_udp_slots(w, &s.slots);
    w.kv_u64("tx_pkts", s.tx_pkts);
    w.kv_u64("rx_pkts", s.rx_pkts);
    w.kv_u64("icv_err", s.icv_err);
    w.kv_u64("replay_drop", s.replay_drop);
    w.kv_u64("zc_inplace", s.zc_inplace);
    w.kv_u64("db_batch_submits", s.db_batch_submits);
    w.kv_u64("fallback", s.fallback);
}

/// Format Patch 785 `sec-udp status` as RFC 8259 JSON via `JsonWriter`.
pub fn format_sec_udp_status_json(s: &SecUdpStatus) -> String {
    let mut w = JsonWriter::with_capacity(512);
    w.begin_obj();
    w.kv_str("mode", "status");
    write_sec_udp_status_fields(&mut w, s);
    w.end_obj();
    w.into_string()
}

/// Format Patch 785 `sec-udp diag` delta measurement as RFC 8259 JSON via `JsonWriter`.
pub fn format_sec_udp_diag_json(a: &SecUdpStatus, b: &SecUdpStatus, sec: f64) -> String {
    let d_tx = b.tx_pkts.saturating_sub(a.tx_pkts);
    let d_rx = b.rx_pkts.saturating_sub(a.rx_pkts);
    let d_icv = b.icv_err.saturating_sub(a.icv_err);
    let d_rep = b.replay_drop.saturating_sub(a.replay_drop);
    let d_zc = b.zc_inplace.saturating_sub(a.zc_inplace);
    let d_db = b.db_batch_submits.saturating_sub(a.db_batch_submits);
    let d_fbk = b.fallback.saturating_sub(a.fallback);

    let mut w = JsonWriter::with_capacity(640);
    w.begin_obj();
    w.kv_str("mode", "delta");
    w.kv_f64("duration_sec", sec, 3);
    w.kv_bool("enabled", b.enabled);
    w.kv_u64("active_kid", b.active_kid as u64);
    w.kv_bool("direct_avail", b.direct_avail);
    w.kv_bool("link_ops", b.link_ops);
    w.kv_bool("db_batch_ok", b.db_batch_ok);
    write_sec_udp_slots(&mut w, &b.slots);
    w.kv_u64("tx_pkts", d_tx);
    w.kv_f64("tx_pps", d_tx as f64 / sec, 1);
    w.kv_u64("rx_pkts", d_rx);
    w.kv_f64("rx_pps", d_rx as f64 / sec, 1);
    w.kv_u64("icv_err", d_icv);
    w.kv_u64("replay_drop", d_rep);
    w.kv_u64("zc_inplace", d_zc);
    w.kv_u64("db_batch_submits", d_db);
    w.kv_f64("db_batch_submits_per_sec", d_db as f64 / sec, 1);
    w.kv_u64("fallback", d_fbk);
    w.end_obj();
    w.into_string()
}

/// Format `zx-sec-ctl info --json` as RFC 8259 JSON via `JsonWriter`.
pub fn format_info_json(
    info: &zx_sec_info,
    cryptodev_online: bool,
    cryptodev_asym_feat: Option<u32>,
    cryptodev_err: Option<&str>,
    diag: Option<&SecDiagSnap>,
    sec_udp: Option<&SecUdpStatus>,
) -> String {
    let slots = if info.slot_size > 0 {
        info.arena_size / info.slot_size
    } else {
        0
    };
    let mut w = JsonWriter::with_capacity(1024);
    w.begin_obj();
    w.kv_str("device", ZX_SEC_DEV_PATH);
    w.kv_u64("abi_version", info.abi_version as u64);
    w.kv_u64("queue_id", info.queue_id as u64);
    w.kv_str(
        "queue_role",
        if info.queue_id != 0 {
            "dedicated userspace ring"
        } else {
            "shared PD0 mux ring"
        },
    );
    w.kv_u64("queue_depth", info.queue_depth as u64);
    w.kv_u64("max_batch", info.max_batch as u64);
    w.kv_u64("arena_size", info.arena_size as u64);
    w.kv_u64("slot_size", info.slot_size as u64);
    w.kv_u64("slots", slots as u64);
    w.kv_u64("max_op_len", info.max_op_len as u64);
    w.kv_u64("max_sessions", info.max_sessions as u64);
    w.key_arr("algorithms");
    for alg in ZxSecAlg::ALL {
        if (info.alg_mask & alg.bit()) != 0 {
            w.val_str(alg.name());
        }
    }
    w.end_arr();

    w.key_obj("cryptodev");
    w.kv_bool("online", cryptodev_online);
    if let Some(asym) = cryptodev_asym_feat {
        w.kv_u64("asym_feat", asym as u64);
    }
    if let Some(err) = cryptodev_err {
        w.kv_str("error", err);
    }
    w.end_obj();

    if let Some(d) = diag {
        w.key_obj("diag");
        write_diag_snapshot_fields(&mut w, d);
        w.end_obj();
    } else {
        w.kv_null("diag");
    }

    if let Some(u) = sec_udp {
        w.key_obj("sec_udp");
        write_sec_udp_status_fields(&mut w, u);
        w.end_obj();
    } else {
        w.kv_null("sec_udp");
    }

    w.end_obj();
    w.into_string()
}

fn print_diag_snapshot(s: &SecDiagSnap) {
    if s.have_coal {
        println!(
            "  coal_pkts/ticks : {} / {} (spin_us={})",
            s.coal_pkts, s.coal_ticks, s.spin_us
        );
    }
    if s.have_fifo {
        println!(
            "  pd0_hw_fifo     : irqs={} tasklets={} full={}",
            s.pd0_irqs, s.pd0_tasklets, s.pd0_full
        );
    }
    if s.have_dma {
        println!(
            "  gcm_dma_paths   : zc_full={} zc_inpl={} zc_dual={} half_dst={} half_src={} pool={} kmalloc={}",
            s.zc_full, s.zc_inpl, s.zc_dual, s.half_dst, s.half_src, s.pool, s.kmalloc
        );
    }
    if s.have_direct {
        println!(
            "  direct_fastpath : db_batch_ok={} batch_db={} ops={} err={} sa_active={}",
            u8::from(s.direct_db_batch_ok),
            s.direct_batch_db,
            s.direct_ops,
            s.direct_err,
            s.direct_sa_active
        );
    }
    if s.have_pd1 {
        println!(
            "  pd1_dev_sec     : {} [PD{}] (open_fds={} active_sess={}/{} slots_free={}/{} sw={}/{})",
            if s.pd1_registered {
                ZX_SEC_DEV_PATH
            } else {
                "disabled"
            },
            s.pd1_queue_id,
            s.pd1_open_fds,
            s.pd1_active_sess,
            s.pd1_max_sess,
            s.pd1_slots_free,
            s.pd1_slots_total,
            s.pd1_sw_enc,
            s.pd1_sw_dec
        );
    }
    if s.have_rfc4106 {
        println!(
            "  rfc4106(gcm)    : enq={} cmp={} bytes={} err={} fbk={}",
            s.rfc4106_enq, s.rfc4106_cmp, s.rfc4106_bytes, s.rfc4106_err, s.rfc4106_fbk
        );
    }
    if s.have_gcm {
        println!(
            "  gcm(aes)        : enq={} cmp={} bytes={} err={} fbk={}",
            s.gcm_enq, s.gcm_cmp, s.gcm_bytes, s.gcm_err, s.gcm_fbk
        );
    }
}

pub fn cmd_diag_with_paths_json(
    dur_sec: f64,
    stats_path: &Path,
    params_dir: &Path,
    json: bool,
) -> i32 {
    let dur = clamp_diag_sec(dur_sec);
    let Some(a) = read_debugfs_diag_from(stats_path, params_dir) else {
        eprintln!(
            "Failed to read BTTL SEC stats (check debugfs {DEFAULT_STATS_PATH})"
        );
        return 1;
    };

    if dur <= 0.0 {
        if json {
            println!("{}", format_diag_snapshot_json(&a));
        } else {
            println!("ZX279133 BTTL SEC PD0 Coalescing & DMA Diagnostics (snapshot):");
            print_diag_snapshot(&a);
        }
        return 0;
    }

    let t0 = monotonic_ns();
    std::thread::sleep(Duration::from_secs_f64(dur));
    let Some(b) = read_debugfs_diag_from(stats_path, params_dir) else {
        eprintln!("Failed to read BTTL SEC post-sample stats");
        return 1;
    };
    let elapsed_ns = monotonic_ns().saturating_sub(t0);
    let sec = if elapsed_ns > 0 {
        elapsed_ns as f64 / 1e9
    } else {
        dur
    };

    if json {
        println!("{}", format_diag_delta_json(&a, &b, sec));
        return 0;
    }

    println!("ZX279133 BTTL SEC PD0 Coalescing & DMA Diagnostics ({sec:.2}s delta):");
    if b.have_coal {
        println!(
            "  coal_pkts/ticks : {} / {} (spin_us={})",
            b.coal_pkts, b.coal_ticks, b.spin_us
        );
    }

    let d_irqs = if b.have_fifo && a.have_fifo {
        b.pd0_irqs.saturating_sub(a.pd0_irqs)
    } else {
        0
    };
    let d_task = if b.have_fifo && a.have_fifo {
        b.pd0_tasklets.saturating_sub(a.pd0_tasklets)
    } else {
        0
    };
    let d_full = if b.have_fifo && a.have_fifo {
        b.pd0_full.saturating_sub(a.pd0_full)
    } else {
        0
    };
    let d_rfc_cmp = if b.have_rfc4106 {
        b.rfc4106_cmp.saturating_sub(a.rfc4106_cmp)
    } else {
        0
    };
    let d_rfc_byt = if b.have_rfc4106 {
        b.rfc4106_bytes.saturating_sub(a.rfc4106_bytes)
    } else {
        0
    };
    let d_gcm_cmp = if b.have_gcm {
        b.gcm_cmp.saturating_sub(a.gcm_cmp)
    } else {
        0
    };
    let d_gcm_byt = if b.have_gcm {
        b.gcm_bytes.saturating_sub(a.gcm_bytes)
    } else {
        0
    };
    let d_dir_ops = if b.have_direct && a.have_direct {
        b.direct_ops.saturating_sub(a.direct_ops)
    } else {
        0
    };
    let d_tot_cmp = d_rfc_cmp
        .saturating_add(d_gcm_cmp)
        .saturating_add(d_dir_ops);

    if b.have_fifo && a.have_fifo {
        let pkts_per_irq = if d_irqs > 0 {
            d_tot_cmp as f64 / d_irqs as f64
        } else {
            0.0
        };
        println!(
            "  pd0_hw_fifo     : irqs=+{d_irqs} ({:.1}/s) tasklets=+{d_task} ({:.1}/s) full=+{d_full} pkts/irq={pkts_per_irq:.2}",
            d_irqs as f64 / sec,
            d_task as f64 / sec
        );
    }
    if b.have_dma && a.have_dma {
        println!(
            "  gcm_dma_paths   : zc_full=+{} zc_inpl=+{} zc_dual=+{} half_dst=+{} half_src=+{} pool=+{} kmalloc=+{}",
            b.zc_full.saturating_sub(a.zc_full),
            b.zc_inpl.saturating_sub(a.zc_inpl),
            b.zc_dual.saturating_sub(a.zc_dual),
            b.half_dst.saturating_sub(a.half_dst),
            b.half_src.saturating_sub(a.half_src),
            b.pool.saturating_sub(a.pool),
            b.kmalloc.saturating_sub(a.kmalloc),
        );
    }
    if b.have_direct && a.have_direct {
        let d_batch = b.direct_batch_db.saturating_sub(a.direct_batch_db);
        let d_err = b.direct_err.saturating_sub(a.direct_err);
        println!(
            "  direct_fastpath : db_batch_ok={} batch_db=+{d_batch} ({:.1}/s) ops=+{d_dir_ops} ({:.1} ops/s) err=+{d_err} sa_active={}",
            u8::from(b.direct_db_batch_ok),
            d_batch as f64 / sec,
            d_dir_ops as f64 / sec,
            b.direct_sa_active
        );
    }
    if b.have_pd1 {
        println!(
            "  pd1_dev_sec     : {} [PD{}] (open_fds={} active_sess={}/{} slots_free={}/{} sw={}/{})",
            if b.pd1_registered {
                ZX_SEC_DEV_PATH
            } else {
                "disabled"
            },
            b.pd1_queue_id,
            b.pd1_open_fds,
            b.pd1_active_sess,
            b.pd1_max_sess,
            b.pd1_slots_free,
            b.pd1_slots_total,
            b.pd1_sw_enc,
            b.pd1_sw_dec
        );
    }
    if b.have_rfc4106 {
        println!(
            "  rfc4106(gcm)    : +{d_rfc_cmp} pkts ({:.1} pps), +{d_rfc_byt} B ({:.2} Mbps), err=+{} fbk=+{}",
            d_rfc_cmp as f64 / sec,
            (d_rfc_byt as f64 * 8.0) / (sec * 1e6),
            b.rfc4106_err.saturating_sub(a.rfc4106_err),
            b.rfc4106_fbk.saturating_sub(a.rfc4106_fbk),
        );
    }
    if b.have_gcm {
        println!(
            "  gcm(aes)        : +{d_gcm_cmp} pkts ({:.1} pps), +{d_gcm_byt} B ({:.2} Mbps), err=+{} fbk=+{}",
            d_gcm_cmp as f64 / sec,
            (d_gcm_byt as f64 * 8.0) / (sec * 1e6),
            b.gcm_err.saturating_sub(a.gcm_err),
            b.gcm_fbk.saturating_sub(a.gcm_fbk),
        );
    }
    0
}

pub fn cmd_diag_with_paths(dur_sec: f64, stats_path: &Path, params_dir: &Path) -> i32 {
    cmd_diag_with_paths_json(dur_sec, stats_path, params_dir, false)
}

pub fn cmd_diag_json(dur_sec: f64, json: bool) -> i32 {
    let (stats, params) = resolve_diag_paths();
    cmd_diag_with_paths_json(dur_sec, &stats, &params, json)
}

pub fn cmd_diag(dur_sec: f64) -> i32 {
    cmd_diag_json(dur_sec, false)
}

fn print_sec_udp_header_and_slots(s: &SecUdpStatus) {
    println!(
        "  state           : enabled={} active_kid={} direct_avail={} link_ops={} db_batch_ok={}",
        u8::from(s.enabled),
        s.active_kid,
        u8::from(s.direct_avail),
        u8::from(s.link_ops),
        u8::from(s.db_batch_ok)
    );
    for (idx, sl) in s.slots.iter().enumerate() {
        println!(
            "  slot{idx}           : spi=0x{:08x} lport={} rport={}",
            sl.spi, sl.lport, sl.rport
        );
    }
}

/// Run Patch 785 `sec-udp [status|diag [sec]] [--json]` against an explicit debugfs status path.
pub fn cmd_sec_udp_with_path(dur_sec: Option<f64>, status_path: &Path, json: bool) -> i32 {
    let Some(a) = read_sec_udp_status_from(status_path) else {
        eprintln!(
            "Failed to read zx279133-sec-udp status (check debugfs {})",
            status_path.display()
        );
        return 1;
    };

    let dur = dur_sec.map(clamp_diag_sec).unwrap_or(0.0);
    if dur <= 0.0 {
        if json {
            println!("{}", format_sec_udp_status_json(&a));
        } else {
            println!("ZX279133 IDM <-> BTTL SEC UDP-GCM Fastpath (status):");
            print_sec_udp_header_and_slots(&a);
            println!(
                "  counters        : tx_pkts={} rx_pkts={} icv_err={} replay_drop={} zc_inplace={} db_batch_submits={} fallback={}",
                a.tx_pkts,
                a.rx_pkts,
                a.icv_err,
                a.replay_drop,
                a.zc_inplace,
                a.db_batch_submits,
                a.fallback
            );
        }
        return 0;
    }

    let t0 = monotonic_ns();
    std::thread::sleep(Duration::from_secs_f64(dur));
    let Some(b) = read_sec_udp_status_from(status_path) else {
        eprintln!("Failed to read zx279133-sec-udp post-sample status");
        return 1;
    };
    let elapsed_ns = monotonic_ns().saturating_sub(t0);
    let sec = if elapsed_ns > 0 {
        elapsed_ns as f64 / 1e9
    } else {
        dur
    };

    if json {
        println!("{}", format_sec_udp_diag_json(&a, &b, sec));
        return 0;
    }

    let d_tx = b.tx_pkts.saturating_sub(a.tx_pkts);
    let d_rx = b.rx_pkts.saturating_sub(a.rx_pkts);
    let d_icv = b.icv_err.saturating_sub(a.icv_err);
    let d_rep = b.replay_drop.saturating_sub(a.replay_drop);
    let d_zc = b.zc_inplace.saturating_sub(a.zc_inplace);
    let d_db = b.db_batch_submits.saturating_sub(a.db_batch_submits);
    let d_fbk = b.fallback.saturating_sub(a.fallback);

    println!("ZX279133 IDM <-> BTTL SEC UDP-GCM Fastpath ({sec:.2}s delta):");
    print_sec_udp_header_and_slots(&b);
    println!(
        "  tx_rx           : tx=+{d_tx} ({:.1} pps) rx=+{d_rx} ({:.1} pps)",
        d_tx as f64 / sec,
        d_rx as f64 / sec
    );
    println!(
        "  offload         : zc_inplace=+{d_zc} db_batch_submits=+{d_db} ({:.1}/s) fallback=+{d_fbk}",
        d_db as f64 / sec
    );
    println!("  errors          : icv_err=+{d_icv} replay_drop=+{d_rep}");
    0
}

pub fn cmd_sec_udp(dur_sec: Option<f64>, json: bool) -> i32 {
    cmd_sec_udp_with_path(dur_sec, &resolve_sec_udp_status_path(), json)
}

pub fn cmd_info_json(json: bool) -> i32 {
    let h = match ZxSecHandle::open(0) {
        Ok(h) => h,
        Err(rc) => {
            eprintln!("Failed to open {ZX_SEC_DEV_PATH}: {} ({rc})", errno_desc(rc));
            return 1;
        }
    };

    let info = h.info();
    let (cryptodev_online, cryptodev_asym, cryptodev_err) =
        match OwnedFd::open("/dev/crypto", O_RDWR | O_CLOEXEC, 0) {
            Ok(cfd) => {
                let mut asym = 0u32;
                let _ = libc_ffi::ioctl_ptr(cfd.raw(), CIOCASYMFEAT, &mut asym);
                (true, Some(asym), None)
            }
            Err(e) => (false, None, Some(e.to_string())),
        };
    let diag = read_debugfs_diag();
    let sec_udp = read_sec_udp_status();

    if json {
        println!(
            "{}",
            format_info_json(
                info,
                cryptodev_online,
                cryptodev_asym,
                cryptodev_err.as_deref(),
                diag.as_ref(),
                sec_udp.as_ref(),
            )
        );
        return 0;
    }

    let slots = if info.slot_size > 0 {
        info.arena_size / info.slot_size
    } else {
        0
    };
    println!("ZX279133/ZX279132 BTTL SEC Userspace Zero-Copy Device ({ZX_SEC_DEV_PATH})");
    println!("  abi_version  : {}", info.abi_version);
    println!(
        "  queue_id     : PD{} ({})",
        info.queue_id,
        if info.queue_id != 0 {
            "dedicated userspace ring"
        } else {
            "shared PD0 mux ring"
        }
    );
    println!("  queue_depth  : {} inflight/dir", info.queue_depth);
    println!("  max_batch    : {} ops/ioctl", info.max_batch);
    println!(
        "  arena_size   : {} KiB (slot_size={} B, slots={})",
        info.arena_size >> 10,
        info.slot_size,
        slots
    );
    println!("  max_op_len   : {} B", info.max_op_len);
    println!(
        "  max_sessions : {} hardware-resident ctxStatic slots",
        info.max_sessions
    );
    print!("  algorithms   :");
    for alg in ZxSecAlg::ALL {
        if (info.alg_mask & alg.bit()) != 0 {
            print!(" {}", alg.name());
        }
    }
    println!();

    if cryptodev_online {
        println!(
            "  /dev/crypto  : ONLINE (OpenSSL devcrypto ABI v1.14, asym_feat=0x{:x})",
            cryptodev_asym.unwrap_or(0)
        );
    } else {
        println!(
            "  /dev/crypto  : UNAVAILABLE ({})",
            cryptodev_err.as_deref().unwrap_or("error")
        );
    }

    if let Some(d) = diag {
        print_diag_snapshot(&d);
    }

    0
}

pub fn cmd_info() -> i32 {
    cmd_info_json(false)
}

pub fn cmd_selftest() -> i32 {
    let mut h = match ZxSecHandle::open(ZX_SEC_DEF_ARENA_SIZE as u32) {
        Ok(h) => h,
        Err(rc) => {
            eprintln!("[FAIL] zx_sec_open: {}", errno_desc(rc));
            return 1;
        }
    };

    let mut fails = 0;

    // 1. AES-256-GCM Encrypt / Decrypt / Tampered-Tag / Batch=16 / Overflow guard
    let sid = match h.sess_alloc(ZxSecAlg::Aes256Gcm, &GCM_KEY256) {
        Ok(s) => s,
        Err(rc) => {
            eprintln!("[FAIL] ALLOC_SESS AES-256-GCM: {rc}");
            return 1;
        }
    };

    {
        let arena = h.arena_mut();
        arena[0..20].copy_from_slice(&GCM_AAD20);
        arena[64..64 + 60].copy_from_slice(&GCM_PT60);
    }

    let mut ops = [zx_sec_op::default(); 16];
    ops[0].sess_id = sid;
    ops[0].dir = ZX_SEC_DIR_ENCRYPT;
    ops[0].tag_len = 16;
    ops[0].aad_len = 20;
    ops[0].aad_off = 0;
    ops[0].data_off = 64;
    ops[0].payload_len = 60;
    ops[0].iv[..12].copy_from_slice(&GCM_IV12);

    let rc = h.submit_batch(&mut ops[..1]);
    if rc.is_err()
        || ops[0].status != 0
        || &h.arena()[64..64 + 60] != &GCM256_EXP_CT60[..]
        || &h.arena()[64 + 60..64 + 76] != &GCM256_EXP_TAG16[..]
    {
        eprintln!(
            "[FAIL] PD AES-256-GCM NIST TC16 encrypt (rc={} st={})",
            rc.err().unwrap_or(0),
            ops[0].status
        );
        fails += 1;
    } else {
        println!("[PASS] /dev/zx279133-sec AES-256-GCM NIST SP800-38D TC16 zero-copy encrypt");
    }

    ops[0].dir = ZX_SEC_DIR_DECRYPT;
    let rc = h.submit_batch(&mut ops[..1]);
    if rc.is_err() || ops[0].status != 0 || &h.arena()[64..64 + 60] != &GCM_PT60[..] {
        eprintln!(
            "[FAIL] PD AES-256-GCM NIST TC16 decrypt (rc={} st={})",
            rc.err().unwrap_or(0),
            ops[0].status
        );
        fails += 1;
    } else {
        println!("[PASS] /dev/zx279133-sec AES-256-GCM NIST SP800-38D TC16 zero-copy decrypt");
    }

    // Tampered tag must return -EBADMSG
    {
        let arena = h.arena_mut();
        arena[64..64 + 60].copy_from_slice(&GCM256_EXP_CT60);
        arena[64 + 60..64 + 76].copy_from_slice(&GCM256_EXP_TAG16);
        arena[64 + 60] ^= 0x01;
    }
    let rc = h.submit_batch(&mut ops[..1]);
    if rc.is_err() || ops[0].status != -EBADMSG {
        eprintln!(
            "[FAIL] PD AES-256-GCM tampered tag expected -EBADMSG, got rc={} st={}",
            rc.err().unwrap_or(0),
            ops[0].status
        );
        fails += 1;
    } else {
        println!("[PASS] /dev/zx279133-sec AES-256-GCM tampered ICV rejected (-EBADMSG)");
    }

    // Batch=16 multi-slot test
    ops.fill(zx_sec_op::default());
    for (i, op) in ops.iter_mut().enumerate() {
        let base = (i as u32) * 4096;
        let b = base as usize;
        {
            let arena = h.arena_mut();
            arena[b..b + 20].copy_from_slice(&GCM_AAD20);
            arena[b + 64..b + 124].copy_from_slice(&GCM_PT60);
        }
        op.sess_id = sid;
        op.dir = ZX_SEC_DIR_ENCRYPT;
        op.tag_len = 16;
        op.aad_len = 20;
        op.aad_off = base;
        op.data_off = base + 64;
        op.payload_len = 60;
        op.iv[..12].copy_from_slice(&GCM_IV12);
    }
    match h.submit_batch(&mut ops) {
        Err(rc) => {
            eprintln!("[FAIL] PD batch=16 submit failed: {rc}");
            fails += 1;
        }
        Ok(_) => {
            let arena = h.arena();
            let all_ok = ops.iter().enumerate().all(|(i, op)| {
                let b = i * 4096 + 64;
                op.status == 0
                    && &arena[b..b + 60] == &GCM256_EXP_CT60[..]
                    && &arena[b + 60..b + 76] == &GCM256_EXP_TAG16[..]
            });
            if !all_ok {
                eprintln!("[FAIL] PD batch=16 output mismatch");
                fails += 1;
            } else {
                println!("[PASS] /dev/zx279133-sec AES-256-GCM batch=16 zero-copy burst");
            }
        }
    }

    // Out-of-bounds overflow check must return -EINVAL
    ops[0] = zx_sec_op::default();
    ops[0].sess_id = sid;
    ops[0].dir = ZX_SEC_DIR_ENCRYPT;
    ops[0].tag_len = 16;
    ops[0].data_off = h.info().arena_size - 32;
    ops[0].payload_len = 64;
    if h.submit_batch(&mut ops[..1]) != Err(-libc_ffi::EINVAL) {
        eprintln!("[FAIL] PD arena overflow guard did not reject out-of-bounds op");
        fails += 1;
    } else {
        println!("[PASS] /dev/zx279133-sec WC arena overflow guard (-EINVAL)");
    }

    let _ = h.sess_free(sid);

    let alg_mask = h.info().alg_mask;

    // 2. AES-192-CTR NIST SP 800-38A F.5.3
    if (alg_mask & ZxSecAlg::Aes192Ctr.bit()) != 0 {
        if let Ok(sid) = h.sess_alloc(ZxSecAlg::Aes192Ctr, &CTR192_KEY) {
            h.arena_mut()[..16].copy_from_slice(&CTR192_PT16);
            ops[0] = zx_sec_op::default();
            ops[0].sess_id = sid;
            ops[0].dir = ZX_SEC_DIR_ENCRYPT;
            ops[0].data_off = 0;
            ops[0].payload_len = 16;
            ops[0].iv.copy_from_slice(&CTR192_IV0);
            let rc = h.submit_batch(&mut ops[..1]);
            if rc.is_err() || ops[0].status != 0 || &h.arena()[..16] != &CTR192_EXP_CT16[..] {
                eprintln!("[FAIL] /dev/zx279133-sec AES-192-CTR NIST F.5.3");
                fails += 1;
            } else {
                println!("[PASS] /dev/zx279133-sec AES-192-CTR NIST SP800-38A F.5.3");
            }
            let _ = h.sess_free(sid);
        }
    }

    // 3. SM4-128-CBC GB/T 32907-2016 roundtrip
    if (alg_mask & ZxSecAlg::Sm4128Cbc.bit()) != 0 {
        if let Ok(sid) = h.sess_alloc(ZxSecAlg::Sm4128Cbc, &SM4_KEY_PT) {
            h.arena_mut()[..16].copy_from_slice(&SM4_KEY_PT);
            ops[0] = zx_sec_op::default();
            ops[0].sess_id = sid;
            ops[0].dir = ZX_SEC_DIR_ENCRYPT;
            ops[0].data_off = 0;
            ops[0].payload_len = 16;
            let rc = h.submit_batch(&mut ops[..1]);
            if rc.is_err() || ops[0].status != 0 || &h.arena()[..16] != &SM4_EXP_CT[..] {
                eprintln!("[FAIL] PD SM4-128-CBC encrypt");
                fails += 1;
            } else {
                ops[0].dir = ZX_SEC_DIR_DECRYPT;
                let rc = h.submit_batch(&mut ops[..1]);
                if rc.is_err() || ops[0].status != 0 || &h.arena()[..16] != &SM4_KEY_PT[..] {
                    eprintln!("[FAIL] PD SM4-128-CBC decrypt");
                    fails += 1;
                } else {
                    println!("[PASS] /dev/zx279133-sec SM4-128-CBC GB/T 32907-2016 roundtrip");
                }
            }
            let _ = h.sess_free(sid);
        }
    }

    // 4. HMAC-SHA256 RFC 4231 Test Case 2
    if (alg_mask & ZxSecAlg::HmacSha256.bit()) != 0 {
        if let Ok(sid) = h.sess_alloc(ZxSecAlg::HmacSha256, &RFC4231_KEY) {
            {
                let arena = h.arena_mut();
                arena[..28].copy_from_slice(RFC4231_MSG);
                arena[28..60].fill(0);
            }
            ops[0] = zx_sec_op::default();
            ops[0].sess_id = sid;
            ops[0].dir = ZX_SEC_DIR_ENCRYPT;
            ops[0].tag_len = 32;
            ops[0].data_off = 0;
            ops[0].payload_len = 28;
            let rc = h.submit_batch(&mut ops[..1]);
            if rc.is_err() || ops[0].status != 0 || &h.arena()[28..60] != &EXP_HMAC_SHA256[..] {
                eprintln!("[FAIL] PD HMAC-SHA256 RFC 4231");
                fails += 1;
            } else {
                println!("[PASS] /dev/zx279133-sec HMAC-SHA256 RFC 4231 Test Case 2");
            }
            let _ = h.sess_free(sid);
        }
    }

    if fails != 0 { 1 } else { 0 }
}

pub fn cmd_cryptodev_selftest() -> i32 {
    let base_fd = match OwnedFd::open("/dev/crypto", O_RDWR | O_CLOEXEC, 0) {
        Ok(fd) => fd,
        Err(e) => {
            eprintln!("[FAIL] open(/dev/crypto): {e}");
            return 1;
        }
    };

    // 1. CRIOGET independent cloned descriptor test
    let mut clone_fd = 0u32;
    if let Err(e) = libc_ffi::ioctl_ptr(base_fd.raw(), CRIOGET, &mut clone_fd) {
        eprintln!("[FAIL] CRIOGET: {e}");
        return 1;
    }
    let cfd = OwnedFd(clone_fd as c_int);
    drop(base_fd);
    println!(
        "[PASS] /dev/crypto CRIOGET anon_inode session clone (fd={})",
        cfd.raw()
    );

    let mut fails = 0;
    let mut unaligned_slab = [0u8; 256];
    let mut tag_buf = [0u8; 16];
    let mut iv_buf = [0u8; 16];

    // 2. CRYPTO_AES_GCM (256-bit NIST TC16) + unaligned user buffer + tampered tag
    let mut sop = session_op {
        cipher: CRYPTO_AES_GCM,
        keylen: GCM_KEY256.len() as u32,
        key: GCM_KEY256.as_ptr() as *mut u8,
        ..Default::default()
    };
    if let Err(e) = libc_ffi::ioctl_ptr(cfd.raw(), CIOCGSESSION, &mut sop) {
        eprintln!("[FAIL] CIOCGSESSION(CRYPTO_AES_GCM): {e}");
        return 1;
    }

    let mut siop = session_info_op {
        ses: sop.ses,
        ..Default::default()
    };
    if libc_ffi::ioctl_ptr(cfd.raw(), CIOCGSESSINFO, &mut siop).is_err()
        || (siop.flags & SIOP_FLAG_KERNEL_DRIVER_ONLY) == 0
    {
        eprintln!("[FAIL] CIOCGSESSINFO(CRYPTO_AES_GCM) missing HW driver flag");
        fails += 1;
    } else {
        println!(
            "[PASS] /dev/crypto CIOCGSESSINFO driver={} (HW-only)",
            cstr_from_buf(&siop.cipher_info.cra_driver_name)
        );
    }

    // Canary bytes around ubuf = unaligned_slab[3..] to verify zero adjacent cacheline corruption
    unaligned_slab.fill(0xa5);
    unaligned_slab[3..3 + 60].copy_from_slice(&GCM_PT60);
    let ubuf_ptr = unsafe { unaligned_slab.as_mut_ptr().add(3) };

    let mut caop = crypt_auth_op {
        ses: sop.ses,
        op: COP_ENCRYPT,
        flags: 0,
        len: 60,
        auth_len: 20,
        auth_src: GCM_AAD20.as_ptr() as *mut u8,
        src: ubuf_ptr,
        dst: ubuf_ptr,
        tag: tag_buf.as_mut_ptr(),
        tag_len: 16,
        iv: GCM_IV12.as_ptr() as *mut u8,
        iv_len: 12,
    };

    if libc_ffi::ioctl_ptr(cfd.raw(), CIOCAUTHCRYPT, &mut caop).is_err()
        || &unaligned_slab[3..3 + 60] != &GCM256_EXP_CT60[..]
        || &tag_buf != &GCM256_EXP_TAG16
        || unaligned_slab[0] != 0xa5
        || unaligned_slab[2] != 0xa5
        || unaligned_slab[3 + 60] != 0xa5
    {
        eprintln!("[FAIL] /dev/crypto CIOCAUTHCRYPT AES-256-GCM encrypt/canary");
        fails += 1;
    } else {
        println!("[PASS] /dev/crypto CIOCAUTHCRYPT AES-256-GCM unaligned encrypt + canary intact");
    }

    // Decrypt with appended tag (tag == NULL ABI used by OpenSSL/cryptodev)
    unaligned_slab[3 + 60..3 + 76].copy_from_slice(&tag_buf);
    caop.op = COP_DECRYPT;
    caop.len = 60 + 16;
    caop.tag = ptr::null_mut();
    if libc_ffi::ioctl_ptr(cfd.raw(), CIOCAUTHCRYPT, &mut caop).is_err()
        || &unaligned_slab[3..3 + 60] != &GCM_PT60[..]
    {
        eprintln!("[FAIL] /dev/crypto CIOCAUTHCRYPT AES-256-GCM appended-tag decrypt");
        fails += 1;
    } else {
        println!("[PASS] /dev/crypto CIOCAUTHCRYPT AES-256-GCM appended-tag decrypt");
    }

    // Tampered tag rejection (-EBADMSG)
    unaligned_slab[3..3 + 60].copy_from_slice(&GCM256_EXP_CT60);
    unaligned_slab[3 + 60..3 + 76].copy_from_slice(&GCM256_EXP_TAG16);
    unaligned_slab[3 + 60] ^= 0x80;
    match libc_ffi::ioctl_ptr(cfd.raw(), CIOCAUTHCRYPT, &mut caop) {
        Err(e) if e.raw_os_error() == Some(EBADMSG) => {
            println!("[PASS] /dev/crypto CIOCAUTHCRYPT tampered ICV rejected (EBADMSG)");
        }
        other => {
            let code = other.err().and_then(|e| e.raw_os_error()).unwrap_or(0);
            eprintln!("[FAIL] /dev/crypto tampered GCM tag expected EBADMSG, got errno={code}");
            fails += 1;
        }
    }
    let _ = libc_ffi::ioctl_ptr(cfd.raw(), CIOCFSESSION, &mut sop.ses);

    // 3. CRYPTO_AES_CBC (256-bit) in-place COP_FLAG_WRITE_IV chaining (N-08) + fork() test (N-04)
    let mut sop = session_op {
        cipher: CRYPTO_AES_CBC,
        keylen: 32,
        key: GCM_KEY256.as_ptr() as *mut u8,
        ..Default::default()
    };
    if let Err(e) = libc_ffi::ioctl_ptr(cfd.raw(), CIOCGSESSION, &mut sop) {
        eprintln!("[FAIL] CIOCGSESSION(CRYPTO_AES_CBC): {e}");
        fails += 1;
    } else {
        let mut orig64 = [0u8; 64];
        for (i, b) in orig64.iter_mut().enumerate() {
            *b = (i.wrapping_mul(7).wrapping_add(3)) as u8;
        }
        let iv0 = [0x33u8; 16];
        iv_buf.copy_from_slice(&iv0);
        let mut work64 = orig64;

        let mut cop = crypt_op {
            ses: sop.ses,
            op: COP_ENCRYPT,
            flags: COP_FLAG_WRITE_IV,
            len: work64.len() as u32,
            src: work64.as_mut_ptr(),
            dst: work64.as_mut_ptr(),
            mac: ptr::null_mut(),
            iv: iv_buf.as_mut_ptr(),
        };

        if libc_ffi::ioctl_ptr(cfd.raw(), CIOCCRYPT, &mut cop).is_err()
            || &iv_buf != &work64[48..64]
        {
            eprintln!("[FAIL] /dev/crypto AES-256-CBC encrypt WRITE_IV mismatch");
            fails += 1;
        } else {
            let mut last_ct16 = [0u8; 16];
            last_ct16.copy_from_slice(&work64[48..64]);
            iv_buf.copy_from_slice(&iv0);
            cop.op = COP_DECRYPT;
            if libc_ffi::ioctl_ptr(cfd.raw(), CIOCCRYPT, &mut cop).is_err()
                || work64 != orig64
                || iv_buf != last_ct16
            {
                eprintln!("[FAIL] /dev/crypto AES-256-CBC in-place decrypt WRITE_IV (N-08)");
                fails += 1;
            } else {
                println!(
                    "[PASS] /dev/crypto AES-256-CBC in-place COP_FLAG_WRITE_IV chaining (N-08)"
                );
            }
        }

        // fork() shared-fd safety check (N-04)
        let pid = unsafe { fork() };
        if pid == 0 {
            let mut cbuf = [0x5au8; 32];
            let mut civ = [0x11u8; 16];
            let mut ccop = crypt_op {
                ses: sop.ses,
                op: COP_ENCRYPT,
                flags: 0,
                len: cbuf.len() as u32,
                src: cbuf.as_mut_ptr(),
                dst: cbuf.as_mut_ptr(),
                mac: ptr::null_mut(),
                iv: civ.as_mut_ptr(),
            };
            let ok = libc_ffi::ioctl_ptr(cfd.raw(), CIOCCRYPT, &mut ccop).is_ok();
            unsafe { _exit(if ok { 0 } else { 2 }) };
        } else if pid > 0 {
            let mut wstatus: c_int = 0;
            unsafe {
                let _ = waitpid(pid, &mut wstatus, 0);
            }
            let exited = (wstatus & 0x7f) == 0;
            let code = (wstatus >> 8) & 0xff;
            if !exited || code != 0 {
                eprintln!("[FAIL] /dev/crypto fork() child CIOCCRYPT failed");
                fails += 1;
            } else {
                println!("[PASS] /dev/crypto fork()-shared descriptor refcount safety (N-04)");
            }
        }

        let _ = libc_ffi::ioctl_ptr(cfd.raw(), CIOCFSESSION, &mut sop.ses);
    }

    // 4. CRYPTO_AES_CTR (192-bit NIST SP 800-38A F.5.3 + counter increment)
    let mut sop = session_op {
        cipher: CRYPTO_AES_CTR,
        keylen: CTR192_KEY.len() as u32,
        key: CTR192_KEY.as_ptr() as *mut u8,
        ..Default::default()
    };
    if let Err(e) = libc_ffi::ioctl_ptr(cfd.raw(), CIOCGSESSION, &mut sop) {
        eprintln!("[FAIL] CIOCGSESSION(CRYPTO_AES_CTR 192b): {e}");
        fails += 1;
    } else {
        unaligned_slab[3..3 + 16].copy_from_slice(&CTR192_PT16);
        iv_buf.copy_from_slice(&CTR192_IV0);
        let ubuf_ptr = unsafe { unaligned_slab.as_mut_ptr().add(3) };
        let mut cop = crypt_op {
            ses: sop.ses,
            op: COP_ENCRYPT,
            flags: COP_FLAG_WRITE_IV,
            len: 16,
            src: ubuf_ptr,
            dst: ubuf_ptr,
            mac: ptr::null_mut(),
            iv: iv_buf.as_mut_ptr(),
        };
        if libc_ffi::ioctl_ptr(cfd.raw(), CIOCCRYPT, &mut cop).is_err()
            || &unaligned_slab[3..3 + 16] != &CTR192_EXP_CT16[..]
            || iv_buf != CTR192_EXP_NEXT_IV
        {
            eprintln!("[FAIL] /dev/crypto AES-192-CTR NIST F.5.3 + WRITE_IV");
            fails += 1;
        } else {
            println!("[PASS] /dev/crypto AES-192-CTR NIST SP800-38A F.5.3 + counter WRITE_IV");
        }
        let _ = libc_ffi::ioctl_ptr(cfd.raw(), CIOCFSESSION, &mut sop.ses);
    }

    // 5. CRYPTO_SM4_CBC (GB/T 32907-2016) & CRYPTO_SHA2_256_HMAC (RFC 4231)
    let mut sop = session_op {
        cipher: CRYPTO_SM4_CBC,
        keylen: 16,
        key: SM4_KEY_PT.as_ptr() as *mut u8,
        ..Default::default()
    };
    if libc_ffi::ioctl_ptr(cfd.raw(), CIOCGSESSION, &mut sop).is_ok() {
        iv_buf.fill(0);
        unaligned_slab[3..3 + 16].copy_from_slice(&SM4_KEY_PT);
        let ubuf_ptr = unsafe { unaligned_slab.as_mut_ptr().add(3) };
        let mut cop = crypt_op {
            ses: sop.ses,
            op: COP_ENCRYPT,
            flags: 0,
            len: 16,
            src: ubuf_ptr,
            dst: ubuf_ptr,
            mac: ptr::null_mut(),
            iv: iv_buf.as_mut_ptr(),
        };
        if libc_ffi::ioctl_ptr(cfd.raw(), CIOCCRYPT, &mut cop).is_err()
            || &unaligned_slab[3..3 + 16] != &SM4_EXP_CT[..]
        {
            eprintln!("[FAIL] /dev/crypto CRYPTO_SM4_CBC");
            fails += 1;
        } else {
            println!("[PASS] /dev/crypto CRYPTO_SM4_CBC GB/T 32907-2016");
        }
        let _ = libc_ffi::ioctl_ptr(cfd.raw(), CIOCFSESSION, &mut sop.ses);
    }

    let mut sop = session_op {
        mac: CRYPTO_SHA2_256_HMAC,
        mackeylen: RFC4231_KEY.len() as u32,
        mackey: RFC4231_KEY.as_ptr() as *mut u8,
        ..Default::default()
    };
    if libc_ffi::ioctl_ptr(cfd.raw(), CIOCGSESSION, &mut sop).is_ok() {
        let mut mac_out = [0u8; 32];
        let mut cop = crypt_op {
            ses: sop.ses,
            op: 0,
            flags: COP_FLAG_FINAL,
            len: 28,
            src: RFC4231_MSG.as_ptr() as *mut u8,
            dst: ptr::null_mut(),
            mac: mac_out.as_mut_ptr(),
            iv: ptr::null_mut(),
        };
        if libc_ffi::ioctl_ptr(cfd.raw(), CIOCCRYPT, &mut cop).is_err()
            || mac_out != EXP_HMAC_SHA256
        {
            eprintln!("[FAIL] /dev/crypto CRYPTO_SHA2_256_HMAC RFC 4231");
            fails += 1;
        } else {
            println!("[PASS] /dev/crypto CRYPTO_SHA2_256_HMAC RFC 4231 TC2");
        }
        let _ = libc_ffi::ioctl_ptr(cfd.raw(), CIOCFSESSION, &mut sop.ses);
    }

    if fails != 0 { 1 } else { 0 }
}

fn bench_cryptodev_one(
    cfd: c_int,
    label: &str,
    cipher: u32,
    key_len: u32,
    is_aead: bool,
    pkt_len: u32,
    dur_sec: f64,
) {
    let mut aad = [0u8; 13];
    let mut iv = [0u8; 16];
    let mut tag = [0u8; 16];

    // 64-byte aligned buffer without unsafe posix_memalign
    let mut raw = vec![0x42u8; (pkt_len as usize) + 128];
    let align_off = (64 - ((raw.as_ptr() as usize) % 64)) % 64;
    let buf_ptr = unsafe { raw.as_mut_ptr().add(align_off) };

    let mut sop = session_op {
        cipher,
        keylen: key_len,
        key: BENCH_KEY32.as_ptr() as *mut u8,
        ..Default::default()
    };
    if libc_ffi::ioctl_ptr(cfd, CIOCGSESSION, &mut sop).is_err() {
        return;
    }

    let start_ns = monotonic_ns();
    let mut end_ns = start_ns;
    let limit_ns = start_ns.saturating_add((dur_sec * 1e9) as u64);
    let mut ops = 0u64;

    loop {
        let ok = if is_aead {
            let mut caop = crypt_auth_op {
                ses: sop.ses,
                op: COP_ENCRYPT,
                flags: 0,
                len: pkt_len,
                auth_len: aad.len() as u32,
                auth_src: aad.as_mut_ptr(),
                src: buf_ptr,
                dst: buf_ptr,
                tag: tag.as_mut_ptr(),
                tag_len: 16,
                iv: iv.as_mut_ptr(),
                iv_len: 12,
            };
            libc_ffi::ioctl_ptr(cfd, CIOCAUTHCRYPT, &mut caop).is_ok()
        } else {
            let mut cop = crypt_op {
                ses: sop.ses,
                op: COP_ENCRYPT,
                flags: 0,
                len: pkt_len,
                src: buf_ptr,
                dst: buf_ptr,
                mac: ptr::null_mut(),
                iv: iv.as_mut_ptr(),
            };
            libc_ffi::ioctl_ptr(cfd, CIOCCRYPT, &mut cop).is_ok()
        };
        if !ok {
            break;
        }
        ops += 1;
        end_ns = monotonic_ns();
        if end_ns >= limit_ns {
            break;
        }
    }

    let _ = libc_ffi::ioctl_ptr(cfd, CIOCFSESSION, &mut sop.ses);

    if ops > 0 && end_ns > start_ns {
        let sec = (end_ns - start_ns) as f64 / 1e9;
        let mbps = ((ops as f64) * (pkt_len as f64) * 8.0) / (sec * 1e6);
        let kpps = (ops as f64) / (sec * 1e3);
        let mode = if pkt_len <= 16384 {
            "WC-bounce"
        } else {
            "SG-direct"
        };
        println!("  {label:<14} {pkt_len:5}B ({mode}): {mbps:7.1} Mbps ({kpps:6.1} kop/s)");
    }
}

pub fn cmd_cryptodev_bench(dur_sec: f64) -> i32 {
    let cfd = match OwnedFd::open("/dev/crypto", O_RDWR | O_CLOEXEC, 0) {
        Ok(fd) => fd,
        Err(e) => {
            eprintln!("Failed to open /dev/crypto: {e}");
            return 1;
        }
    };

    println!(
        "ZX279133/ZX279132 /dev/crypto (OpenSSL devcrypto ABI) Benchmark ({dur_sec:.2}s/case):"
    );
    for &sz in &[1408u32, 16384, 32768] {
        bench_cryptodev_one(cfd.raw(), "aes-256-gcm", CRYPTO_AES_GCM, 32, true, sz, dur_sec);
    }
    bench_cryptodev_one(cfd.raw(), "aes-128-gcm", CRYPTO_AES_GCM, 16, true, 16384, dur_sec);
    bench_cryptodev_one(cfd.raw(), "aes-256-cbc", CRYPTO_AES_CBC, 32, false, 16384, dur_sec);
    bench_cryptodev_one(cfd.raw(), "aes-256-ctr", CRYPTO_AES_CTR, 32, false, 16384, dur_sec);
    bench_cryptodev_one(cfd.raw(), "sm4-128-cbc", CRYPTO_SM4_CBC, 16, false, 16384, dur_sec);
    0
}

#[allow(clippy::too_many_arguments)]
fn bench_one(
    h: &ZxSecHandle,
    alg: ZxSecAlg,
    key_len: usize,
    tag_len: u8,
    aad_len: u16,
    pkt_len: u32,
    batch_sz: u32,
    dur_sec: f64,
) {
    let info = h.info();
    let max_batch = if info.max_batch != 0 {
        info.max_batch
    } else {
        ZX_SEC_MAX_BATCH as u32
    };

    if batch_sz == 0
        || (batch_sz as usize) > ZX_SEC_MAX_BATCH
        || batch_sz > max_batch
        || (info.alg_mask & alg.bit()) == 0
    {
        return;
    }

    if aad_len > 64
        || (info.max_op_len != 0 && pkt_len > info.max_op_len)
        || 64u64 + (pkt_len as u64) + (tag_len as u64) > (info.slot_size as u64)
        || (batch_sz as u64) * (info.slot_size as u64) > (info.arena_size as u64)
    {
        eprintln!(
            "  {:<14} {:5}B (batch={:2}): skipped (arena={} slot={} max_op={})",
            alg.name(),
            pkt_len,
            batch_sz,
            info.arena_size,
            info.slot_size,
            info.max_op_len
        );
        return;
    }

    let sid = match h.sess_alloc(alg, &BENCH_KEY32[..key_len]) {
        Ok(s) => s,
        Err(_) => return,
    };

    let mut ops = vec![zx_sec_op::default(); batch_sz as usize];
    for (i, op) in ops.iter_mut().enumerate() {
        let Some(base) = h.slot_offset(i as u32) else {
            let _ = h.sess_free(sid);
            return;
        };
        op.sess_id = sid;
        op.dir = ZX_SEC_DIR_ENCRYPT;
        op.tag_len = tag_len;
        op.aad_len = aad_len;
        op.aad_off = base;
        op.data_off = base + 64;
        op.payload_len = pkt_len;
        op.iv[11] = i as u8;
    }

    let start_ns = monotonic_ns();
    let mut end_ns = start_ns;
    let limit_ns = start_ns.saturating_add((dur_sec * 1e9) as u64);
    let mut batches = 0u64;
    let mut poll_hits = 0u64;
    let mut total_pkts = 0u64;

    loop {
        match h.submit_batch(&mut ops) {
            Err(rc) => {
                if batches == 0 {
                    eprintln!(
                        "  {:<14} {:5}B (batch={:2}): submit failed: {}",
                        alg.name(),
                        pkt_len,
                        batch_sz,
                        errno_desc(rc)
                    );
                }
                break;
            }
            Ok(poll_hit) => {
                batches += 1;
                if poll_hit {
                    poll_hits += 1;
                }
                total_pkts += batch_sz as u64;
                end_ns = monotonic_ns();
                if end_ns >= limit_ns {
                    break;
                }
            }
        }
    }

    let _ = h.sess_free(sid);

    if batches > 0 && end_ns > start_ns {
        let sec = (end_ns - start_ns) as f64 / 1e9;
        let mbps = ((total_pkts as f64) * (pkt_len as f64) * 8.0) / (sec * 1e6);
        let kpps = (total_pkts as f64) / (sec * 1e3);
        let poll_pct = 100.0 * (poll_hits as f64) / (batches as f64);
        println!(
            "  {:<14} {:5}B (batch={:2}): {:7.1} Mbps ({:6.1} kpps, poll_hit={:5.1}%)",
            alg.name(),
            pkt_len,
            batch_sz,
            mbps,
            kpps,
            poll_pct
        );
    }
}

pub fn cmd_bench(dur_sec: f64) -> i32 {
    // Request 2 MiB arena (32 * 64 KiB slots) so batch=16 has zero slot overlap
    let h = match ZxSecHandle::open(2 * 1024 * 1024) {
        Ok(h) => h,
        Err(rc) => {
            eprintln!("Failed to open {ZX_SEC_DEV_PATH}: {}", errno_desc(rc));
            return 1;
        }
    };

    println!(
        "ZX279133/ZX279132 /dev/zx279133-sec (PD{}) Zero-Copy Benchmark ({dur_sec:.2}s/case):",
        h.info().queue_id
    );
    for &b in &[1u32, 16] {
        for &sz in &[512u32, 1408, 16384] {
            bench_one(&h, ZxSecAlg::Aes256Gcm, 32, 16, 13, sz, b, dur_sec);
        }
    }
    bench_one(&h, ZxSecAlg::Aes128Gcm, 16, 16, 13, 1408, 16, dur_sec);
    bench_one(&h, ZxSecAlg::Aes256Cbc, 32, 0, 0, 1408, 16, dur_sec);
    bench_one(&h, ZxSecAlg::Sm4128Cbc, 16, 0, 0, 1408, 16, dur_sec);
    0
}

#[cfg(target_os = "linux")]
fn run_ktls_pair_test(tls_ver: u16, cipher_type: u16, use_splice: bool, dur_sec: f64) -> i32 {
    const CHUNK: usize = 16384;
    let ver_s = if tls_ver == TLS_1_3_VERSION {
        "TLS1.3"
    } else {
        "TLS1.2"
    };
    let alg_s = if cipher_type == TLS_CIPHER_AES_GCM_128 {
        "AES-128-GCM"
    } else {
        "AES-256-GCM"
    };

    let Some((tx_fd, rx_fd)) = create_loopback_tcp_pair() else {
        return 1;
    };

    let one: c_int = 1;
    let sndrcv: c_int = 512 * 1024;
    unsafe {
        libc_ffi::setsockopt(
            tx_fd.raw(),
            libc_ffi::IPPROTO_TCP,
            TCP_NODELAY,
            &one as *const c_int as *const c_void,
            std::mem::size_of::<c_int>() as socklen_t,
        );
        libc_ffi::setsockopt(
            rx_fd.raw(),
            libc_ffi::IPPROTO_TCP,
            TCP_NODELAY,
            &one as *const c_int as *const c_void,
            std::mem::size_of::<c_int>() as socklen_t,
        );
        libc_ffi::setsockopt(
            tx_fd.raw(),
            libc_ffi::SOL_SOCKET,
            libc_ffi::SO_SNDBUF,
            &sndrcv as *const c_int as *const c_void,
            std::mem::size_of::<c_int>() as socklen_t,
        );
        libc_ffi::setsockopt(
            rx_fd.raw(),
            libc_ffi::SOL_SOCKET,
            libc_ffi::SO_RCVBUF,
            &sndrcv as *const c_int as *const c_void,
            std::mem::size_of::<c_int>() as socklen_t,
        );
    }

    let ulp = b"tls\0";
    let ulp_ok = unsafe {
        libc_ffi::setsockopt(
            tx_fd.raw(),
            SOL_TCP,
            TCP_ULP,
            ulp.as_ptr() as *const c_void,
            ulp.len() as socklen_t,
        ) == 0
            && libc_ffi::setsockopt(
                rx_fd.raw(),
                SOL_TCP,
                TCP_ULP,
                ulp.as_ptr() as *const c_void,
                ulp.len() as socklen_t,
            ) == 0
    };
    if !ulp_ok {
        eprintln!(
            "[FAIL] setsockopt(TCP_ULP, \"tls\"): {}",
            io::Error::last_os_error()
        );
        return 1;
    }

    let mut ci128 = zx_tls12_crypto_info_aes_gcm_128::default();
    let mut ci256 = zx_tls12_crypto_info_aes_gcm_256::default();

    let tls_set_ok = if cipher_type == TLS_CIPHER_AES_GCM_128 {
        ci128.info.version = tls_ver;
        ci128.info.cipher_type = cipher_type;
        ci128.key.fill(0x37);
        ci128.salt.fill(0x11);
        ci128.iv.fill(0x22);
        let len = std::mem::size_of::<zx_tls12_crypto_info_aes_gcm_128>() as socklen_t;
        unsafe {
            libc_ffi::setsockopt(
                tx_fd.raw(),
                SOL_TLS,
                TLS_TX,
                &ci128 as *const _ as *const c_void,
                len,
            ) == 0
                && libc_ffi::setsockopt(
                    rx_fd.raw(),
                    SOL_TLS,
                    TLS_RX,
                    &ci128 as *const _ as *const c_void,
                    len,
                ) == 0
        }
    } else {
        ci256.info.version = tls_ver;
        ci256.info.cipher_type = cipher_type;
        ci256.key.fill(0x42);
        ci256.salt.fill(0x11);
        ci256.iv.fill(0x22);
        let len = std::mem::size_of::<zx_tls12_crypto_info_aes_gcm_256>() as socklen_t;
        unsafe {
            libc_ffi::setsockopt(
                tx_fd.raw(),
                SOL_TLS,
                TLS_TX,
                &ci256 as *const _ as *const c_void,
                len,
            ) == 0
                && libc_ffi::setsockopt(
                    rx_fd.raw(),
                    SOL_TLS,
                    TLS_RX,
                    &ci256 as *const _ as *const c_void,
                    len,
                ) == 0
        }
    };

    let mut rc = 1;
    let mut pipe_fds: Option<(OwnedFd, OwnedFd)> = None;

    'test: {
        if !tls_set_ok {
            eprintln!(
                "[FAIL] setsockopt(SOL_TLS {ver_s} {alg_s}): {}",
                io::Error::last_os_error()
            );
            break 'test;
        }

        if use_splice {
            let mut raw_pfd = [-1 as c_int; 2];
            if unsafe { pipe2(raw_pfd.as_mut_ptr(), O_CLOEXEC) } < 0 {
                break 'test;
            }
            pipe_fds = Some((OwnedFd(raw_pfd[0]), OwnedFd(raw_pfd[1])));
        }

        let mut tx_buf = vec![0u8; CHUNK];
        let mut rx_buf = vec![0u8; CHUNK];
        for (i, b) in tx_buf.iter_mut().enumerate() {
            *b = i.wrapping_mul(131).wrapping_add(17) as u8;
        }

        let dbg_before = read_debugfs_diag();

        if let Some((ref pr, ref pw)) = pipe_fds {
            let w = unsafe { libc_ffi::write(pw.raw(), tx_buf.as_ptr() as *const c_void, CHUNK) };
            let s = unsafe {
                splice(
                    pr.raw(),
                    ptr::null_mut(),
                    tx_fd.raw(),
                    ptr::null_mut(),
                    CHUNK,
                    0,
                )
            };
            if w != CHUNK as isize || s != CHUNK as isize {
                eprintln!("kTLS splice: {}", io::Error::last_os_error());
                break 'test;
            }
        } else {
            let s = unsafe { send(tx_fd.raw(), tx_buf.as_ptr() as *const c_void, CHUNK, 0) };
            if s != CHUNK as isize {
                eprintln!("kTLS send: {}", io::Error::last_os_error());
                break 'test;
            }
        }

        let mut got = 0usize;
        while got < CHUNK {
            let n = unsafe {
                recv(
                    rx_fd.raw(),
                    rx_buf[got..].as_mut_ptr() as *mut c_void,
                    CHUNK - got,
                    0,
                )
            };
            if n <= 0 {
                break 'test;
            }
            got += n as usize;
        }
        if tx_buf != rx_buf {
            eprintln!(
                "[FAIL] kTLS {ver_s} {alg_s} {} verification mismatch",
                if use_splice { "splice" } else { "send" }
            );
            break 'test;
        }
        println!(
            "[PASS] Native Linux kTLS ({ver_s} {alg_s} {}) 16 KiB integrity verified",
            if use_splice {
                "zero-copy splice"
            } else {
                "TX+RX"
            }
        );

        if dur_sec <= 0.0 {
            rc = 0;
            break 'test;
        }

        let start_ns = monotonic_ns();
        let mut end_ns = start_ns;
        let limit_ns = start_ns.saturating_add((dur_sec * 1e9) as u64);
        let mut total_bytes = 0u64;

        loop {
            let s = if let Some((ref pr, ref pw)) = pipe_fds {
                let w =
                    unsafe { libc_ffi::write(pw.raw(), tx_buf.as_ptr() as *const c_void, CHUNK) };
                if w != CHUNK as isize {
                    break;
                }
                unsafe {
                    splice(
                        pr.raw(),
                        ptr::null_mut(),
                        tx_fd.raw(),
                        ptr::null_mut(),
                        CHUNK,
                        SPLICE_F_MORE,
                    )
                }
            } else {
                unsafe { send(tx_fd.raw(), tx_buf.as_ptr() as *const c_void, CHUNK, 0) }
            };
            if s <= 0 {
                break;
            }
            let mut rem = s as usize;
            while rem > 0 {
                let r = unsafe { recv(rx_fd.raw(), rx_buf.as_mut_ptr() as *mut c_void, rem, 0) };
                if r <= 0 {
                    break;
                }
                rem -= r as usize;
            }
            total_bytes += s as u64;
            end_ns = monotonic_ns();
            if end_ns >= limit_ns {
                break;
            }
        }

        let sec = ((end_ns.saturating_sub(start_ns)).max(1)) as f64 / 1e9;
        let mbps = ((total_bytes as f64) * 8.0) / (sec * 1e6);
        let mode = if use_splice { "splice" } else { "send" };
        println!(
            "  kTLS {ver_s} {alg_s:<11} {mode:<6} (16 KiB): {mbps:7.1} Mbps payload ({:7.1} Mbps TX+RX crypto)",
            mbps * 2.0
        );

        if let (Some(diag_before), Some(diag_after)) = (dbg_before, read_debugfs_diag()) {
            if diag_after.have_gcm {
                let d_pkts = diag_after.gcm_cmp.saturating_sub(diag_before.gcm_cmp);
                let d_bytes = diag_after.gcm_bytes.saturating_sub(diag_before.gcm_bytes);
                println!(
                    "  PD0 gcm(aes) HW delta: +{d_pkts} records, +{d_bytes} bytes ({})",
                    if d_pkts > 0 {
                        "HARDWARE OFFLOAD CONFIRMED"
                    } else {
                        "WARNING: 0 HW records"
                    }
                );
                if diag_after.have_fifo && diag_before.have_fifo {
                    let d_irqs = diag_after.pd0_irqs.saturating_sub(diag_before.pd0_irqs);
                    let d_task = diag_after
                        .pd0_tasklets
                        .saturating_sub(diag_before.pd0_tasklets);
                    let rec_per_irq = if d_irqs > 0 {
                        d_pkts as f64 / d_irqs as f64
                    } else {
                        0.0
                    };
                    println!(
                        "  PD0 coal={}/{} irqs=+{d_irqs} tasklets=+{d_task} ({rec_per_irq:.2} rec/irq)",
                        diag_after.coal_pkts, diag_after.coal_ticks
                    );
                }
                if diag_after.have_dma && diag_before.have_dma {
                    println!(
                        "  PD0 gcm_dma_paths delta: zc_full=+{} zc_inpl=+{} zc_dual=+{} half_dst=+{} half_src=+{} pool=+{} kmalloc=+{}",
                        diag_after.zc_full.saturating_sub(diag_before.zc_full),
                        diag_after.zc_inpl.saturating_sub(diag_before.zc_inpl),
                        diag_after.zc_dual.saturating_sub(diag_before.zc_dual),
                        diag_after.half_dst.saturating_sub(diag_before.half_dst),
                        diag_after.half_src.saturating_sub(diag_before.half_src),
                        diag_after.pool.saturating_sub(diag_before.pool),
                        diag_after.kmalloc.saturating_sub(diag_before.kmalloc),
                    );
                }
                rc = if d_pkts > 0 { 0 } else { 1 };
            } else {
                rc = 0;
            }
        } else {
            rc = 0;
        }
    }

    wipe_struct(&mut ci128);
    wipe_struct(&mut ci256);
    rc
}

#[cfg(not(target_os = "linux"))]
pub fn cmd_ktls_bench(_dur_sec: f64) -> i32 {
    eprintln!("zx-sec-ctl: kTLS benchmark requires Linux");
    1
}

#[cfg(target_os = "linux")]
pub fn cmd_ktls_bench(dur_sec: f64) -> i32 {
    let mut rc = 0;
    rc |= run_ktls_pair_test(TLS_1_2_VERSION, TLS_CIPHER_AES_GCM_128, false, 0.0);
    rc |= run_ktls_pair_test(TLS_1_3_VERSION, TLS_CIPHER_AES_GCM_128, true, dur_sec);
    rc |= run_ktls_pair_test(TLS_1_3_VERSION, TLS_CIPHER_AES_GCM_256, false, dur_sec);
    rc
}

/// Entry point matching C-style `argv` (`args[0]` = applet name, `args[1..]` = CLI args).
pub fn main_zx_sec_ctl(args: &[String]) -> i32 {
    let prog = args.first().map(|s| s.as_str()).unwrap_or("zx-sec-ctl");
    match parse_cli(args) {
        Ok(cli) => match cli.cmd {
            SecCmd::Info => cmd_info_json(cli.json),
            SecCmd::Diag(dur) => cmd_diag_json(dur, cli.json),
            SecCmd::SecUdpStatus => cmd_sec_udp(None, cli.json),
            SecCmd::SecUdpDiag(dur) => cmd_sec_udp(Some(dur), cli.json),
            SecCmd::Selftest => cmd_selftest(),
            SecCmd::Bench(dur) => cmd_bench(dur),
            SecCmd::CryptodevSelftest => cmd_cryptodev_selftest(),
            SecCmd::CryptodevBench(dur) => cmd_cryptodev_bench(dur),
            SecCmd::KtlsBench(dur) => cmd_ktls_bench(dur),
            SecCmd::All(dur) => {
                let mut rc = 0;
                rc |= cmd_info();
                rc |= cmd_selftest();
                rc |= cmd_cryptodev_selftest();
                rc |= cmd_bench(dur);
                rc |= cmd_cryptodev_bench(dur);
                rc |= cmd_ktls_bench(dur);
                rc
            }
        },
        Err(()) => {
            eprintln!(
                "Usage: {prog} [info [--json] | diag [sec] [--json] | sec-udp [status|diag [sec]] [--json] | selftest | bench [sec] | cryptodev-selftest | cryptodev-bench [sec] | ktls-bench [sec] | all [sec]]"
            );
            1
        }
    }
}
