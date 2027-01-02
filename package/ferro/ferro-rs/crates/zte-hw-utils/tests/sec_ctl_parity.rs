// SPDX-License-Identifier: GPL-2.0-only
//! Unit tests for `zx-sec-ctl` ABI structs, ioctl encodings, algorithm names,
//! CLI argument parsing, debugfs stats parsing, and volatile key wiping.

use std::fs;
use std::mem::{offset_of, size_of};
use std::time::{SystemTime, UNIX_EPOCH};

use zte_hw_utils::sec_ctl::abi::{
    crypt_auth_op, crypt_op, session_info_op, session_op, zx_sec_arena_req, zx_sec_batch,
    zx_sec_info, zx_sec_op, zx_sec_sess_req, zx_tls12_crypto_info_aes_gcm_128,
    zx_tls12_crypto_info_aes_gcm_256, ZxSecAlg, CIOCASYMFEAT, CIOCAUTHCRYPT, CIOCCRYPT,
    CIOCFSESSION, CIOCGSESSINFO, CIOCGSESSION, CRIOGET, ZX_SEC_IOC_ALLOC_SESS,
    ZX_SEC_IOC_FREE_SESS, ZX_SEC_IOC_GET_INFO, ZX_SEC_IOC_INIT_ARENA, ZX_SEC_IOC_SUBMIT_BATCH,
};
use zte_hw_utils::sec_ctl::vectors::{
    clamp_diag_sec, parse_args, parse_cli, parse_debugfs_diag, parse_debugfs_gcm_completed,
    parse_sec_udp_status, wipe_bytes, wipe_struct, ParsedCli, SecCmd, SecUdpSlot, SecUdpStatus,
    CTR192_EXP_CT16, CTR192_EXP_NEXT_IV, CTR192_IV0, CTR192_KEY, CTR192_PT16, EXP_HMAC_SHA256,
    GCM256_EXP_CT60, GCM256_EXP_TAG16, GCM_AAD20, GCM_IV12, GCM_KEY256, GCM_PT60, MAX_DIAG_SEC,
    RFC4231_KEY, RFC4231_MSG, SM4_EXP_CT, SM4_KEY_PT,
};
use zte_hw_utils::sec_ctl::{
    cmd_diag_with_paths, cmd_diag_with_paths_json, cmd_sec_udp_with_path, format_diag_delta_json,
    format_diag_snapshot_json, format_info_json, format_sec_udp_diag_json,
    format_sec_udp_status_json, main_zx_sec_ctl, read_debugfs_diag_from, read_sec_udp_status_from,
};

#[test]
fn test_sec_and_cryptodev_abi_sizes_offsets_and_ioctls() {
    // Exact aarch64 Linux ABI sizes (verified against GCC + musl headers)
    assert_eq!(size_of::<zx_sec_info>(), 40);
    assert_eq!(size_of::<zx_sec_arena_req>(), 8);
    assert_eq!(size_of::<zx_sec_sess_req>(), 80);
    assert_eq!(size_of::<zx_sec_op>(), 64);
    assert_eq!(size_of::<zx_sec_batch>(), 24);
    assert_eq!(size_of::<session_op>(), 48);
    assert_eq!(size_of::<session_info_op>(), 268);
    assert_eq!(size_of::<crypt_op>(), 48);
    assert_eq!(size_of::<crypt_auth_op>(), 72);
    assert_eq!(size_of::<zx_tls12_crypto_info_aes_gcm_128>(), 40);
    assert_eq!(size_of::<zx_tls12_crypto_info_aes_gcm_256>(), 56);

    // Key field offsets
    assert_eq!(offset_of!(zx_sec_op, iv), 32);
    assert_eq!(offset_of!(zx_sec_op, user_cookie), 48);
    assert_eq!(offset_of!(zx_sec_batch, poll_completed), 16);
    assert_eq!(offset_of!(session_op, key), 16);
    assert_eq!(offset_of!(session_op, ses), 40);
    assert_eq!(offset_of!(crypt_auth_op, tag), 40);
    assert_eq!(offset_of!(crypt_auth_op, iv_len), 64);

    // Exact Linux ioctl command encodings
    assert_eq!(ZX_SEC_IOC_GET_INFO, 0x8028_5a01);
    assert_eq!(ZX_SEC_IOC_INIT_ARENA, 0xc008_5a02);
    assert_eq!(ZX_SEC_IOC_ALLOC_SESS, 0xc050_5a03);
    assert_eq!(ZX_SEC_IOC_FREE_SESS, 0x4004_5a04);
    assert_eq!(ZX_SEC_IOC_SUBMIT_BATCH, 0xc018_5a05);

    assert_eq!(CRIOGET, 0xc004_6365);
    assert_eq!(CIOCGSESSION, 0xc030_6366);
    assert_eq!(CIOCFSESSION, 0x4004_6367);
    assert_eq!(CIOCCRYPT, 0xc030_6368);
    assert_eq!(CIOCASYMFEAT, 0x8004_636a);
    assert_eq!(CIOCGSESSINFO, 0xc10c_636b);
    assert_eq!(CIOCAUTHCRYPT, 0xc048_636d);
}

#[test]
fn test_alg_enum_names_and_bits() {
    assert_eq!(ZxSecAlg::ALL.len(), 20);
    for (idx, alg) in ZxSecAlg::ALL.iter().enumerate() {
        let num = (idx + 1) as u32;
        assert_eq!(*alg as u32, num);
        assert_eq!(alg.bit(), 1u64 << num);
        assert_ne!(alg.name(), "unknown");
    }
    assert_eq!(ZxSecAlg::Aes128Gcm.name(), "aes-128-gcm");
    assert_eq!(ZxSecAlg::Aes256Gcm.name(), "aes-256-gcm");
    assert_eq!(ZxSecAlg::Aes192Ctr.name(), "aes-192-ctr");
    assert_eq!(ZxSecAlg::Sm4128Cbc.name(), "sm4-128-cbc");
    assert_eq!(ZxSecAlg::HmacSha256.name(), "hmac-sha256");
    assert_eq!(ZxSecAlg::Sm4128Ecb.name(), "sm4-128-ecb");
    assert_eq!(ZxSecAlg::None.name(), "unknown");
}

#[test]
fn test_cli_arg_parsing() {
    let s = |v: &[&str]| v.iter().map(|x| x.to_string()).collect::<Vec<_>>();

    assert_eq!(parse_args(&s(&["zx-sec-ctl"])), Ok(SecCmd::All(0.5)));
    assert_eq!(parse_args(&s(&["zx-sec-ctl", "all"])), Ok(SecCmd::All(0.5)));
    assert_eq!(parse_args(&s(&["zx-sec-ctl", "verify", "1.5"])), Ok(SecCmd::All(1.5)));
    assert_eq!(parse_args(&s(&["zx-sec-ctl", "info"])), Ok(SecCmd::Info));
    assert_eq!(parse_args(&s(&["zx-sec-ctl", "diag"])), Ok(SecCmd::Diag(0.0)));
    assert_eq!(parse_args(&s(&["zx-sec-ctl", "diag", "5"])), Ok(SecCmd::Diag(5.0)));
    assert_eq!(parse_args(&s(&["zx-sec-ctl", "diag", "0.25"])), Ok(SecCmd::Diag(0.25)));
    assert_eq!(parse_args(&s(&["zx-sec-ctl", "diag", "-3"])), Ok(SecCmd::Diag(0.0)));
    assert_eq!(parse_args(&s(&["zx-sec-ctl", "diag", "nan"])), Ok(SecCmd::Diag(0.0)));
    assert_eq!(parse_args(&s(&["zx-sec-ctl", "diag", "inf"])), Ok(SecCmd::Diag(0.0)));
    assert_eq!(parse_args(&s(&["zx-sec-ctl", "diag", "-inf"])), Ok(SecCmd::Diag(0.0)));
    assert_eq!(
        parse_args(&s(&["zx-sec-ctl", "diag", "99999"])),
        Ok(SecCmd::Diag(MAX_DIAG_SEC))
    );
    assert_eq!(parse_args(&s(&["zx-sec-ctl", "diag", "bogus"])), Ok(SecCmd::Diag(0.0)));
    assert_eq!(parse_args(&s(&["zx-sec-ctl", "selftest"])), Ok(SecCmd::Selftest));
    assert_eq!(parse_args(&s(&["zx-sec-ctl", "bench"])), Ok(SecCmd::Bench(0.5)));
    assert_eq!(parse_args(&s(&["zx-sec-ctl", "bench", "2.25"])), Ok(SecCmd::Bench(2.25)));
    // <= 0.05 or non-finite clamped back to default 0.5; extreme finite clamped to MAX_DIAG_SEC
    assert_eq!(parse_args(&s(&["zx-sec-ctl", "bench", "0.01"])), Ok(SecCmd::Bench(0.5)));
    assert_eq!(parse_args(&s(&["zx-sec-ctl", "bench", "nan"])), Ok(SecCmd::Bench(0.5)));
    assert_eq!(parse_args(&s(&["zx-sec-ctl", "bench", "inf"])), Ok(SecCmd::Bench(0.5)));
    assert_eq!(
        parse_args(&s(&["zx-sec-ctl", "bench", "1e20"])),
        Ok(SecCmd::Bench(MAX_DIAG_SEC))
    );
    assert_eq!(clamp_diag_sec(f64::NAN), 0.0);
    assert_eq!(clamp_diag_sec(f64::INFINITY), 0.0);
    assert_eq!(clamp_diag_sec(f64::NEG_INFINITY), 0.0);
    assert_eq!(clamp_diag_sec(-1.5), 0.0);
    assert_eq!(clamp_diag_sec(9999.0), MAX_DIAG_SEC);
    assert_eq!(
        parse_args(&s(&["zx-sec-ctl", "cryptodev-selftest"])),
        Ok(SecCmd::CryptodevSelftest)
    );
    assert_eq!(
        parse_args(&s(&["zx-sec-ctl", "cryptodev-bench", "0.8"])),
        Ok(SecCmd::CryptodevBench(0.8))
    );
    assert_eq!(
        parse_args(&s(&["zx-sec-ctl", "ktls-bench", "1.0"])),
        Ok(SecCmd::KtlsBench(1.0))
    );
    assert_eq!(parse_args(&s(&["zx-sec-ctl", "bogus"])), Err(()));

    // Unknown command returns exit code 1 cleanly without touching devices
    assert_eq!(main_zx_sec_ctl(&s(&["zx-sec-ctl", "bogus"])), 1);
}

#[test]
fn test_debugfs_parser_and_key_wipe_and_vectors() {
    let sample = "\
algorithm          enqueued   completed       bytes
cbc(aes)                100         100       65536
gcm(aes)               2048        2045    33505280
hmac(sha256)             10          10         280
";
    assert_eq!(parse_debugfs_gcm_completed(sample), Some((2045, 33_505_280)));
    assert_eq!(parse_debugfs_gcm_completed("cbc(aes) 1 1 16\n"), None);
    assert_eq!(parse_debugfs_gcm_completed("gcm(aes) bad line\n"), None);

    let mut secret = [0x5au8; 32];
    wipe_bytes(&mut secret);
    assert!(secret.iter().all(|&b| b == 0));

    let mut ci = zx_tls12_crypto_info_aes_gcm_256::default();
    ci.key.fill(0x42);
    ci.salt.fill(0x11);
    wipe_struct(&mut ci);
    assert!(ci.key.iter().all(|&b| b == 0));
    assert!(ci.salt.iter().all(|&b| b == 0));

    // Sanity check KAT vector sizes
    assert_eq!(GCM_KEY256.len(), 32);
    assert_eq!(GCM_IV12.len(), 12);
    assert_eq!(GCM_AAD20.len(), 20);
    assert_eq!(GCM_PT60.len(), 60);
    assert_eq!(GCM256_EXP_CT60.len(), 60);
    assert_eq!(GCM256_EXP_TAG16.len(), 16);
    assert_eq!(SM4_KEY_PT.len(), 16);
    assert_eq!(SM4_EXP_CT.len(), 16);
    assert_eq!(RFC4231_KEY.len(), 4);
    assert_eq!(RFC4231_MSG.len(), 28);
    assert_eq!(EXP_HMAC_SHA256.len(), 32);
    assert_eq!(CTR192_KEY.len(), 24);
    assert_eq!(CTR192_IV0.len(), 16);
    assert_eq!(CTR192_PT16.len(), 16);
    assert_eq!(CTR192_EXP_CT16.len(), 16);
    assert_eq!(CTR192_EXP_NEXT_IV.len(), 16);
}

#[test]
fn test_diag_parser_sysfs_fallback_and_cmd_diag() {
    let full_stats = "\
ZTE ZX279133/ZX279132 BTTL SEC Adaptive Multi-Queue + TRNG Accelerator
  coal_pkts/ticks: 64 / 40000 (spin_us=150, arena_kb=1024, force_mux=0)
  pd0_slots_free : 2048 / 2048 (sw_enc=0 sw_dec=0)
  gcm_dma_paths  : zc_full=12 zc_inpl=340 zc_dual=5 half_dst=78 half_src=9012 pool=3 kmalloc=4
  pd0_hw_fifo    : in_cnt=0/0 done=0/0 irqs=145 tasklets=145 full=0
Algorithm                            Enqueued  Completed          Bytes   Errors Fallbacks
gcm(aes)                                  100        100        1638400        0         0
rfc4106(gcm(aes))                        9012       9012       12688896        1         2
";
    let parsed = parse_debugfs_diag(full_stats);
    assert!(parsed.have_coal);
    assert_eq!(parsed.coal_pkts, 64);
    assert_eq!(parsed.coal_ticks, 40000);
    assert_eq!(parsed.spin_us, 150);
    assert!(parsed.have_fifo);
    assert_eq!(parsed.pd0_irqs, 145);
    assert_eq!(parsed.pd0_tasklets, 145);
    assert_eq!(parsed.pd0_full, 0);
    assert!(parsed.have_dma);
    assert_eq!(
        (
            parsed.zc_full,
            parsed.zc_inpl,
            parsed.zc_dual,
            parsed.half_dst,
            parsed.half_src,
            parsed.pool,
            parsed.kmalloc
        ),
        (12, 340, 5, 78, 9012, 3, 4)
    );
    assert!(parsed.have_gcm);
    assert_eq!((parsed.gcm_enq, parsed.gcm_cmp, parsed.gcm_bytes), (100, 100, 1_638_400));
    assert!(parsed.have_rfc4106);
    assert_eq!(
        (
            parsed.rfc4106_enq,
            parsed.rfc4106_cmp,
            parsed.rfc4106_bytes,
            parsed.rfc4106_err,
            parsed.rfc4106_fbk
        ),
        (9012, 9012, 12_688_896, 1, 2)
    );

    let nonce = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!("sec_ctl_diag_test_{}_{}", std::process::id(), nonce));
    let params = dir.join("params");
    fs::create_dir_all(&params).unwrap();

    let stats_file = dir.join("stats");
    fs::write(&stats_file, full_stats).unwrap();
    fs::write(params.join("coal_pkts"), "64\n").unwrap();
    fs::write(params.join("coal_ticks"), "40000\n").unwrap();

    // 1. Full debugfs snapshot & short delta & non-finite safety
    assert_eq!(cmd_diag_with_paths(0.0, &stats_file, &params), 0);
    assert_eq!(cmd_diag_with_paths(f64::NAN, &stats_file, &params), 0);
    assert_eq!(cmd_diag_with_paths(f64::INFINITY, &stats_file, &params), 0);
    assert_eq!(cmd_diag_with_paths(-5.0, &stats_file, &params), 0);
    assert_eq!(cmd_diag_with_paths(0.01, &stats_file, &params), 0);

    // 2. Missing debugfs falls back cleanly to sysfs coal_pkts / coal_ticks
    let missing_stats = dir.join("does_not_exist");
    let fb = read_debugfs_diag_from(&missing_stats, &params).expect("sysfs fallback");
    assert!(fb.have_coal);
    assert!(!fb.have_fifo);
    assert_eq!((fb.coal_pkts, fb.coal_ticks), (64, 40000));
    assert_eq!(cmd_diag_with_paths(0.0, &missing_stats, &params), 0);

    // 3. Missing both debugfs and sysfs returns exit code 1 cleanly
    let empty_params = dir.join("no_params");
    assert!(read_debugfs_diag_from(&missing_stats, &empty_params).is_none());
    assert_eq!(cmd_diag_with_paths(0.0, &missing_stats, &empty_params), 1);

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn test_patch_268_direct_fastpath_pd1_dev_sec_and_diag_json() {
    let stats_a = "\
ZTE ZX279133/ZX279132 BTTL SEC Adaptive Multi-Queue + TRNG Accelerator
  coal_pkts/ticks: 64 / 40000 (spin_us=150, arena_kb=1024, force_mux=0)
  pd0_slots_free : 2048 / 2048 (sw_enc=0 sw_dec=0)
  gcm_dma_paths  : zc_full=10 zc_inpl=500 zc_dual=2 half_dst=20 half_src=300 pool=1 kmalloc=0
  pd0_hw_fifo    : in_cnt=0/0 done=0/0 irqs=200 tasklets=200 full=1
  direct_fastpath: db_batch_ok=1 batch_db=420 ops=12800 err=3 sa_active=2
  pd1_dev_sec    : /dev/zx279133-sec [PD1] (open_fds=1 active_sess=4/256 slots_free=2044/2048 sw=2/1)
Algorithm                            Enqueued  Completed          Bytes   Errors Fallbacks
gcm(aes)                                  100        100        1638400        0         0
rfc4106(gcm(aes))                        1000       1000        1408000        1         2
";
    let stats_b = "\
ZTE ZX279133/ZX279132 BTTL SEC Adaptive Multi-Queue + TRNG Accelerator
  coal_pkts/ticks: 64 / 40000 (spin_us=150, arena_kb=1024, force_mux=0)
  pd0_slots_free : 2048 / 2048 (sw_enc=0 sw_dec=0)
  gcm_dma_paths  : zc_full=10 zc_inpl=1500 zc_dual=2 half_dst=20 half_src=300 pool=1 kmalloc=0
  pd0_hw_fifo    : in_cnt=0/0 done=0/0 irqs=250 tasklets=250 full=1
  direct_fastpath: db_batch_ok=1 batch_db=520 ops=13800 err=4 sa_active=4
  pd1_dev_sec    : disabled [PD0] (open_fds=0 active_sess=0/256 slots_free=2048/2048 sw=0/0)
Algorithm                            Enqueued  Completed          Bytes   Errors Fallbacks
gcm(aes)                                  150        150        2457600        0         0
rfc4106(gcm(aes))                        1200       1200        1689600        1         2
";

    let snap_a = parse_debugfs_diag(stats_a);
    assert!(snap_a.have_direct);
    assert!(snap_a.direct_db_batch_ok);
    assert_eq!(snap_a.direct_batch_db, 420);
    assert_eq!(snap_a.direct_ops, 12_800);
    assert_eq!(snap_a.direct_err, 3);
    assert_eq!(snap_a.direct_sa_active, 2);

    assert!(snap_a.have_pd1);
    assert!(snap_a.pd1_registered);
    assert_eq!(snap_a.pd1_queue_id, 1);
    assert_eq!(snap_a.pd1_open_fds, 1);
    assert_eq!((snap_a.pd1_active_sess, snap_a.pd1_max_sess), (4, 256));
    assert_eq!((snap_a.pd1_slots_free, snap_a.pd1_slots_total), (2044, 2048));
    assert_eq!((snap_a.pd1_sw_enc, snap_a.pd1_sw_dec), (2, 1));

    let snap_b = parse_debugfs_diag(stats_b);
    assert!(snap_b.have_pd1);
    assert!(!snap_b.pd1_registered);
    assert_eq!(snap_b.pd1_queue_id, 0);

    let snap_json = format_diag_snapshot_json(&snap_a);
    assert!(snap_json.starts_with('{') && snap_json.ends_with('}'));
    assert!(snap_json.contains(r#""mode":"snapshot""#));
    assert!(snap_json.contains(
        r#""direct_fastpath":{"db_batch_ok":true,"batch_db":420,"ops":12800,"err":3,"sa_active":2}"#
    ));
    assert!(snap_json.contains(
        r#""pd1_dev_sec":{"registered":true,"device":"/dev/zx279133-sec","queue_id":1,"open_fds":1,"active_sess":4,"max_sess":256,"slots_free":2044,"slots_total":2048,"sw_enc":2,"sw_dec":1}"#
    ));

    // Delta over 2.0s: d_ops=1000 (500.0/s), d_batch=100 (50.0/s), d_err=1;
    // d_tot_cmp = 200 (rfc4106) + 50 (gcm) + 1000 (direct) = 1250; d_irqs = 50 -> pkts_per_irq = 25.00
    let delta_json = format_diag_delta_json(&snap_a, &snap_b, 2.0);
    assert!(delta_json.contains(r#""mode":"delta""#));
    assert!(delta_json.contains(r#""duration_sec":2.000"#));
    assert!(delta_json.contains(r#""pkts_per_irq":25.00"#));
    assert!(delta_json.contains(
        r#""direct_fastpath":{"db_batch_ok":true,"batch_db":100,"batch_db_per_sec":50.0,"ops":1000,"ops_per_sec":500.0,"err":1,"sa_active":4}"#
    ));
    assert!(delta_json.contains(r#""device":"disabled""#));

    // End-to-end file-backed diag with json=true and json=false
    let nonce = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!("sec_ctl_p268_{}_{}", std::process::id(), nonce));
    let params = dir.join("params");
    fs::create_dir_all(&params).unwrap();
    let stats_file = dir.join("stats");
    fs::write(&stats_file, stats_a).unwrap();

    assert_eq!(cmd_diag_with_paths_json(0.0, &stats_file, &params, true), 0);
    assert_eq!(cmd_diag_with_paths_json(0.01, &stats_file, &params, true), 0);
    assert_eq!(cmd_diag_with_paths_json(0.01, &stats_file, &params, false), 0);

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn test_patch_785_sec_udp_parsing_cli_library_api_and_json() {
    let s = |v: &[&str]| v.iter().map(|x| x.to_string()).collect::<Vec<_>>();

    // CLI parsing for sec-udp and --json
    assert_eq!(
        parse_cli(&s(&["zx-sec-ctl", "info", "--json"])),
        Ok(ParsedCli {
            cmd: SecCmd::Info,
            json: true
        })
    );
    assert_eq!(
        parse_cli(&s(&["zx-sec-ctl", "--json", "diag", "2.5"])),
        Ok(ParsedCli {
            cmd: SecCmd::Diag(2.5),
            json: true
        })
    );
    assert_eq!(
        parse_cli(&s(&["zx-sec-ctl", "sec-udp"])),
        Ok(ParsedCli {
            cmd: SecCmd::SecUdpStatus,
            json: false
        })
    );
    assert_eq!(
        parse_cli(&s(&["zx-sec-ctl", "sec-udp", "status", "--json"])),
        Ok(ParsedCli {
            cmd: SecCmd::SecUdpStatus,
            json: true
        })
    );
    assert_eq!(
        parse_cli(&s(&["zx-sec-ctl", "sec-udp", "diag"])),
        Ok(ParsedCli {
            cmd: SecCmd::SecUdpDiag(0.0),
            json: false
        })
    );
    assert_eq!(
        parse_cli(&s(&["zx-sec-ctl", "sec-udp", "diag", "1.5", "--json"])),
        Ok(ParsedCli {
            cmd: SecCmd::SecUdpDiag(1.5),
            json: true
        })
    );
    assert_eq!(parse_cli(&s(&["zx-sec-ctl", "sec-udp", "bogus"])), Err(()));
    assert_eq!(parse_cli(&s(&["zx-sec-ctl", "selftest", "--json"])), Err(()));

    let raw_a = "\
enabled=1 active_kid=1 direct_avail=1 link_ops=1 db_batch_ok=1
slot0 spi=0x11223344 lport=51820 rport=51821
slot1 spi=0xaabbccdd lport=51820 rport=51822
tx_pkts=123456 rx_pkts=654321 icv_err=2 replay_drop=5 zc_inplace=777770 db_batch_submits=24500 fallback=7
";
    let raw_b = "\
enabled=1 active_kid=1 direct_avail=1 link_ops=1 db_batch_ok=1
slot0 spi=0x11223344 lport=51820 rport=51821
slot1 spi=0xaabbccdd lport=51820 rport=51822
tx_pkts=124456 rx_pkts=656321 icv_err=3 replay_drop=5 zc_inplace=780770 db_batch_submits=24700 fallback=8
";

    let st_a = parse_sec_udp_status(raw_a).expect("parse Patch 785 status");
    assert_eq!(
        st_a,
        SecUdpStatus {
            enabled: true,
            active_kid: 1,
            direct_avail: true,
            link_ops: true,
            db_batch_ok: true,
            slots: [
                SecUdpSlot {
                    spi: 0x1122_3344,
                    lport: 51820,
                    rport: 51821,
                },
                SecUdpSlot {
                    spi: 0xaabb_ccdd,
                    lport: 51820,
                    rport: 51822,
                },
            ],
            tx_pkts: 123_456,
            rx_pkts: 654_321,
            icv_err: 2,
            replay_drop: 5,
            zc_inplace: 777_770,
            db_batch_submits: 24_500,
            fallback: 7,
        }
    );
    assert_eq!(parse_sec_udp_status("garbage\n"), None);
    assert_eq!(
        parse_sec_udp_status("enabled=1 active_kid=0 direct_avail=1 link_ops=1 db_batch_ok=0\n"),
        None
    );

    let st_b = parse_sec_udp_status(raw_b).expect("parse post status");
    let status_json = format_sec_udp_status_json(&st_a);
    assert!(status_json.contains(r#""mode":"status""#));
    assert!(status_json.contains(r#""enabled":true,"active_kid":1,"direct_avail":true,"link_ops":true,"db_batch_ok":true"#));
    assert!(status_json.contains(r#"{"key_id":0,"spi":287454020,"spi_hex":"0x11223344","lport":51820,"rport":51821}"#));
    assert!(status_json.contains(r#"{"key_id":1,"spi":2864434397,"spi_hex":"0xaabbccdd","lport":51820,"rport":51822}"#));
    assert!(status_json.contains(r#""tx_pkts":123456,"rx_pkts":654321,"icv_err":2,"replay_drop":5,"zc_inplace":777770,"db_batch_submits":24500,"fallback":7"#));

    let diag_json = format_sec_udp_diag_json(&st_a, &st_b, 2.0);
    assert!(diag_json.contains(r#""mode":"delta","duration_sec":2.000"#));
    assert!(diag_json.contains(r#""tx_pkts":1000,"tx_pps":500.0,"rx_pkts":2000,"rx_pps":1000.0"#));
    assert!(diag_json.contains(r#""icv_err":1,"replay_drop":0,"zc_inplace":3000,"db_batch_submits":200,"db_batch_submits_per_sec":100.0,"fallback":1"#));

    // File-backed read_sec_udp_status_from & cmd_sec_udp_with_path
    let nonce = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!("sec_udp_test_{}_{}", std::process::id(), nonce));
    fs::create_dir_all(&dir).unwrap();
    let status_file = dir.join("status");
    fs::write(&status_file, raw_a).unwrap();

    assert_eq!(read_sec_udp_status_from(&status_file), Some(st_a));
    assert_eq!(cmd_sec_udp_with_path(None, &status_file, false), 0);
    assert_eq!(cmd_sec_udp_with_path(None, &status_file, true), 0);
    assert_eq!(cmd_sec_udp_with_path(Some(0.01), &status_file, false), 0);
    assert_eq!(cmd_sec_udp_with_path(Some(0.01), &status_file, true), 0);
    assert_eq!(cmd_sec_udp_with_path(None, &dir.join("missing"), true), 1);

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn test_format_info_json() {
    let info = zx_sec_info {
        abi_version: 1,
        queue_id: 1,
        queue_depth: 2048,
        max_batch: 64,
        arena_size: 1024 * 1024,
        slot_size: 65536,
        max_op_len: 65472,
        max_sessions: 256,
        alg_mask: ZxSecAlg::Aes128Gcm.bit() | ZxSecAlg::Aes256Gcm.bit(),
    };
    let diag = parse_debugfs_diag(
        "  direct_fastpath: db_batch_ok=1 batch_db=10 ops=200 err=0 sa_active=2\n",
    );
    let sec_udp = parse_sec_udp_status(
        "enabled=1 active_kid=0 direct_avail=1 link_ops=1 db_batch_ok=1\n\
         slot0 spi=0x00000001 lport=4500 rport=4500\n\
         slot1 spi=0x00000000 lport=0 rport=0\n\
         tx_pkts=10 rx_pkts=20 icv_err=0 replay_drop=0 zc_inplace=30 db_batch_submits=5 fallback=0\n",
    )
    .unwrap();

    let json = format_info_json(&info, true, Some(0x10), None, Some(&diag), Some(&sec_udp));
    assert!(json.starts_with('{') && json.ends_with('}'));
    assert!(json.contains(r#""device":"/dev/zx279133-sec""#));
    assert!(json.contains(r#""queue_id":1,"queue_role":"dedicated userspace ring""#));
    assert!(json.contains(r#""slots":16"#));
    assert!(json.contains(r#""algorithms":["aes-128-gcm","aes-256-gcm"]"#));
    assert!(json.contains(r#""cryptodev":{"online":true,"asym_feat":16}"#));
    assert!(json.contains(r#""diag":{"direct_fastpath":{"db_batch_ok":true,"batch_db":10,"ops":200,"err":0,"sa_active":2}}"#));
    assert!(json.contains(r#""sec_udp":{"enabled":true,"active_kid":0"#));

    let json_minimal = format_info_json(&info, false, None, Some("No such file"), None, None);
    assert!(json_minimal.contains(r#""cryptodev":{"online":false,"error":"No such file"}"#));
    assert!(json_minimal.contains(r#""diag":null,"sec_udp":null"#));
}
