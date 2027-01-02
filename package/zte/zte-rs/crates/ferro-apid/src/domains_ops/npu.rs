// SPDX-License-Identifier: GPL-2.0-only
//! On-demand dataplane telemetry and a narrowly scoped IPsec software flowtable switch.
//! No hardware programming or lease creation is exposed by this endpoint.

use std::{fs, path::Path};

use ferro_common::json::JsonValue;
use zte_sys::json::JsonWriter;
use zte_sys::libc_ffi::{ioctl_ptr, OwnedFd, ENOENT, ENOTTY, EOPNOTSUPP, O_CLOEXEC, O_RDONLY};
use zte_sys::uapi_npu::{
    ZteNpuFlowOpReq, ZTE_NPU_CTL_DEV_PATH, ZTE_NPU_CTL_IOC_FLOW_OP, ZTE_NPU_FLOW_API_VERSION,
    ZTE_NPU_FLOW_OP_GET,
};

use super::security::firewall_bundle;
use super::shared::{resolve_tx_target, run_reload_cmds_live};
use crate::domains_net::{build_read_receipt, build_write_receipt, write_board_header};
use crate::http::{HttpRequest, HttpResponse};
use crate::infra::tx::{commit_timed_tx, rollback_tx, TxError};
use crate::infra::tx_schema::validate_firewall_uci;
use crate::infra::uci::{UciDoc, UciDocSection};
use crate::receipt::HwProgrammed;
use crate::snapshot::{resolve_in_sysroot, BoardCapabilities};

const FIREWALL: &str = "/etc/config/firewall";
const XFRM: &str = "flow_offloading_xfrm";
pub(crate) const DEFAULT_SEC_UDP_STATUS_PATH: &str = "/sys/kernel/debug/zx279133-sec-udp/status";

/// Parsed read-only status of Patch 785 `/sys/kernel/debug/zx279133-sec-udp/status`
/// (exact parity with `zte_hw_utils::sec_ctl::SecUdpStatus`, zero subprocess forks).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) struct SecUdpStatus {
    pub enabled: bool,
    pub active_kid: u8,
    pub direct_avail: bool,
    pub link_ops: bool,
    pub db_batch_ok: bool,
    pub tx_pkts: u64,
    pub rx_pkts: u64,
    pub icv_err: u64,
    pub replay_drop: u64,
    pub zc_inplace: u64,
    pub db_batch_submits: u64,
    pub fallback: u64,
}

fn parse_sec_kv_u64(s: &str, key: &str) -> Option<u64> {
    let idx = s.find(key)?;
    let rest = &s[idx + key.len()..];
    let digits: String = rest.chars().take_while(|c| c.is_ascii_digit()).collect();
    if digits.is_empty() {
        None
    } else {
        digits.parse().ok()
    }
}

/// Parse Patch 785 `/sys/kernel/debug/zx279133-sec-udp/status` text in-process.
pub(crate) fn parse_sec_udp_status(text: &str) -> Option<SecUdpStatus> {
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
                parse_sec_kv_u64(trimmed, "enabled="),
                parse_sec_kv_u64(trimmed, "active_kid="),
                parse_sec_kv_u64(trimmed, "direct_avail="),
                parse_sec_kv_u64(trimmed, "link_ops="),
                parse_sec_kv_u64(trimmed, "db_batch_ok="),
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
                parse_sec_kv_u64(trimmed, "tx_pkts="),
                parse_sec_kv_u64(trimmed, "rx_pkts="),
                parse_sec_kv_u64(trimmed, "icv_err="),
                parse_sec_kv_u64(trimmed, "replay_drop="),
                parse_sec_kv_u64(trimmed, "zc_inplace="),
                parse_sec_kv_u64(trimmed, "db_batch_submits="),
                parse_sec_kv_u64(trimmed, "fallback="),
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

    (have_hdr && have_cnt).then_some(st)
}

/// Zero-fork in-process reader for Patch 785 `/sys/kernel/debug/zx279133-sec-udp/status`.
pub(crate) fn read_sec_udp_status(sysroot: Option<&Path>) -> Option<SecUdpStatus> {
    let path = if sysroot.is_none() {
        std::env::var("ZX_SEC_UDP_STATUS_PATH")
            .ok()
            .filter(|s| !s.is_empty())
            .map(std::path::PathBuf::from)
            .unwrap_or_else(|| Path::new(DEFAULT_SEC_UDP_STATUS_PATH).to_path_buf())
    } else {
        resolve_in_sysroot(sysroot, DEFAULT_SEC_UDP_STATUS_PATH)
    };
    let text = fs::read_to_string(path).ok()?;
    parse_sec_udp_status(&text)
}

pub(crate) fn write_sec_udp_json(w: &mut JsonWriter, status: Option<&SecUdpStatus>) {
    match status {
        Some(s) => {
            w.key_obj("sec_udp");
            w.kv_bool("enabled", s.enabled);
            w.kv_u64("active_kid", u64::from(s.active_kid));
            w.kv_bool("direct_avail", s.direct_avail);
            w.kv_bool("link_ops", s.link_ops);
            w.kv_bool("db_batch_ok", s.db_batch_ok);
            w.kv_u64("tx_pkts", s.tx_pkts);
            w.kv_u64("rx_pkts", s.rx_pkts);
            w.kv_u64("icv_err", s.icv_err);
            w.kv_u64("replay_drop", s.replay_drop);
            w.kv_u64("zc_inplace", s.zc_inplace);
            w.kv_u64("db_batch_submits", s.db_batch_submits);
            w.kv_u64("fallback", s.fallback);
            w.end_obj();
        }
        None => w.kv_null("sec_udp"),
    }
}

pub(crate) fn sec_udp_to_json_value(status: Option<&SecUdpStatus>) -> JsonValue {
    match status {
        Some(s) => JsonValue::Object(vec![
            ("enabled".to_string(), JsonValue::Bool(s.enabled)),
            ("active_kid".to_string(), JsonValue::Uint(u64::from(s.active_kid))),
            ("direct_avail".to_string(), JsonValue::Bool(s.direct_avail)),
            ("link_ops".to_string(), JsonValue::Bool(s.link_ops)),
            ("db_batch_ok".to_string(), JsonValue::Bool(s.db_batch_ok)),
            ("tx_pkts".to_string(), JsonValue::Uint(s.tx_pkts)),
            ("rx_pkts".to_string(), JsonValue::Uint(s.rx_pkts)),
            ("icv_err".to_string(), JsonValue::Uint(s.icv_err)),
            ("replay_drop".to_string(), JsonValue::Uint(s.replay_drop)),
            ("zc_inplace".to_string(), JsonValue::Uint(s.zc_inplace)),
            ("db_batch_submits".to_string(), JsonValue::Uint(s.db_batch_submits)),
            ("fallback".to_string(), JsonValue::Uint(s.fallback)),
        ]),
        None => JsonValue::Null,
    }
}

/// Handle 0 is not a lease. ENOENT *from the ioctl* means the driver
/// understood GET; ENOENT opening the character device does not.
fn probe_get(call: impl FnOnce(&mut ZteNpuFlowOpReq) -> std::io::Result<i32>) -> Option<bool> {
    let mut req = ZteNpuFlowOpReq {
        version: ZTE_NPU_FLOW_API_VERSION,
        op: ZTE_NPU_FLOW_OP_GET,
        ..Default::default()
    };
    match call(&mut req) {
        Ok(_) => Some(true),
        Err(e) => match e.raw_os_error() {
            Some(ENOENT) => Some(true),
            Some(ENOTTY | EOPNOTSUPP) => Some(false),
            _ => None,
        },
    }
}

fn flow_op_available(sysroot: Option<&Path>, board: &BoardCapabilities) -> Option<bool> {
    if !board.is_zte() {
        return Some(false);
    }
    if sysroot.is_some() || cfg!(test) || !cfg!(target_os = "linux") {
        return None;
    }
    match OwnedFd::open(ZTE_NPU_CTL_DEV_PATH, O_RDONLY | O_CLOEXEC, 0) {
        Ok(fd) => probe_get(|req| ioctl_ptr(fd.raw(), ZTE_NPU_CTL_IOC_FLOW_OP, req)),
        Err(e) if e.raw_os_error() == Some(ENOENT) => Some(false),
        Err(_) => None,
    }
}

fn enabled(defaults: &UciDocSection, key: &str) -> bool {
    match defaults.get_option(key) {
        Some("1" | "true" | "yes" | "on") => true,
        // fw4 includes kernel tunnel members by default, but never opts in to XFRM.
        None => key == "flow_offloading_tunnels",
        _ => false,
    }
}

pub(crate) fn get(sysroot: Option<&Path>, board: &BoardCapabilities) -> HttpResponse {
    let raw = fs::read_to_string(resolve_in_sysroot(sysroot, FIREWALL)).unwrap_or_default();
    let doc = UciDoc::parse(&raw);
    let defaults = doc.sections.iter().find(|s| s.stype == "defaults");
    let mut w = JsonWriter::with_capacity(960);
    w.begin_obj();
    write_board_header(&mut w, board);
    w.kv_str("npu_backend", board.npu_backend);
    w.kv_bool("has_npu", board.has_npu());
    w.kv_bool("has_hw_offload", board.has_hw_offload());
    w.kv_bool("has_flow_offload", board.has_flow_offload());
    w.kv_bool("has_hw_crypto", board.has_hw_crypto());
    w.kv_bool("configuration_available", defaults.is_some());
    for key in ["flow_offloading", "flow_offloading_tunnels", XFRM] {
        w.kv_bool(key, defaults.is_some_and(|d| enabled(d, key)));
    }
    crate::live_hw::write_npu_summary_for_board(&mut w, sysroot, Some(board.crypto_backend));
    let sec_udp = read_sec_udp_status(sysroot);
    write_sec_udp_json(&mut w, sec_udp.as_ref());
    if board.is_mtk_wed() {
        let mtk = crate::snapshot::read_mtk_wed_stats(sysroot);
        w.key_obj("mtk_wed");
        w.kv_bool("ppe_present", mtk.ppe_present);
        w.kv_u64("ppe_count", mtk.ppe_count as u64);
        w.kv_u64("ppe_bind_entries", mtk.ppe_bind_entries as u64);
        w.kv_bool("wed_present", mtk.wed_present);
        w.kv_bool("wed_enabled", mtk.wed_enabled);
        w.kv_u64("wed_count", mtk.wed_count as u64);
        w.kv_u64("wed_tx_packets", mtk.wed_tx_packets);
        w.kv_u64("wed_rx_packets", mtk.wed_rx_packets);
        w.end_obj();
    }
    match flow_op_available(sysroot, board) {
        Some(supported) => w.kv_bool("flow_op_available", supported),
        None => w.kv_null("flow_op_available"),
    }
    w.key("receipt");
    build_read_receipt(
        board,
        defaults.is_some(),
        HwProgrammed::NotApplicable,
        "IPsec 软件流表配置与硬件计数",
    )
    .write_json(&mut w);
    w.end_obj();
    HttpResponse::json(200, w.into_string())
}

fn requested_xfrm(body: &[u8]) -> Option<bool> {
    if body.len() > 256 {
        return None;
    }
    let JsonValue::Object(fields) = JsonValue::parse(std::str::from_utf8(body).ok()?).ok()? else {
        return None;
    };
    match fields.as_slice() {
        [(key, JsonValue::Bool(value))] if key == XFRM => Some(*value),
        _ => None,
    }
}

pub(crate) fn post(
    req: &HttpRequest,
    tx_state_dir: &Path,
    board: &BoardCapabilities,
    request_id: &str,
) -> HttpResponse {
    let Some(value) = requested_xfrm(&req.body) else {
        return TxError::validation("仅接受布尔值 flow_offloading_xfrm")
            .to_http_response(request_id);
    };
    let target = resolve_tx_target(tx_state_dir);
    let live = target.is_live();
    if !target.is_uci_backed() || (live && !Path::new("/etc/init.d/firewall").is_file()) {
        return HttpResponse::error_json(
            503,
            "FIREWALL_UNAVAILABLE",
            "防火墙服务不可用",
            request_id,
        );
    }
    let sysroot = target.sysroot_opt();
    let path = resolve_in_sysroot(sysroot, FIREWALL);
    let Ok(raw) = fs::read_to_string(&path) else {
        return HttpResponse::error_json(
            503,
            "FIREWALL_UNAVAILABLE",
            "防火墙配置不可读",
            request_id,
        );
    };
    let mut doc = UciDoc::parse(&raw);
    let Some(defaults) = doc.sections.iter_mut().find(|s| s.stype == "defaults") else {
        return TxError::conflict("NO_DEFAULTS", "缺少防火墙默认配置").to_http_response(request_id);
    };
    if value && !enabled(defaults, "flow_offloading") {
        return TxError::conflict("FLOW_OFFLOADING_DISABLED", "请先开启软件流量卸载")
            .to_http_response(request_id);
    }
    if value && !enabled(defaults, "flow_offloading_tunnels") {
        return TxError::conflict("TUNNELS_DISABLED", "防火墙已禁用隧道流表成员")
            .to_http_response(request_id);
    }
    // Collapse duplicate options/lists so a stale later line cannot override this setting.
    defaults.set_list(XFRM, &[]);
    defaults.set_option(XFRM, if value { "1" } else { "0" });
    let bundle = firewall_bundle(doc.render(), 0);
    let tx = match commit_timed_tx(
        sysroot,
        &bundle,
        |files| {
            // Recheck under the transaction lock; never overwrite a concurrent firewall edit.
            if fs::read_to_string(&path).ok().as_deref() != Some(raw.as_str()) {
                return Err(TxError::conflict(
                    "CONFIG_CHANGED",
                    "防火墙配置已变化，请重新读取",
                ));
            }
            validate_firewall_uci(files, sysroot)
        },
        || {
            if live {
                run_reload_cmds_live(&[("/etc/init.d/firewall", &["reload"])])?;
            }
            Ok(())
        },
    ) {
        Ok(tx) => tx,
        Err(err) => return err.to_http_response(request_id),
    };
    if tx.reload_error.is_some() {
        let restored = rollback_tx(sysroot, Some(&tx.tx_id), None)
            .is_ok_and(|result| result.phase == "rolled_back");
        let message = if restored {
            "防火墙重载失败，已回滚"
        } else {
            "防火墙重载失败，请检查配置回滚状态"
        };
        return HttpResponse::error_json(500, "SERVICE_CONTROL_ERROR", message, request_id);
    }

    let mut w = JsonWriter::with_capacity(1024);
    w.begin_obj();
    write_board_header(&mut w, board);
    w.kv_bool("saved", true);
    w.kv_bool("applied_live", live);
    w.kv_bool(XFRM, value);
    tx.to_json_fields(&mut w);
    let mut receipt = build_write_receipt(board, HwProgrammed::NotApplicable, "IPsec 软件流表配置");
    receipt.runtime_applied = live;
    w.key("receipt");
    receipt.write_json(&mut w);
    w.end_obj();
    HttpResponse::json(200, w.into_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::domains_ops::shared::{make_post, resp_body, tmp_dir};
    use std::path::PathBuf;

    const ON: &str = r#"{"flow_offloading_xfrm":true}"#;
    const OFF: &str = r#"{"flow_offloading_xfrm":false}"#;
    const BASE: &str = "# preserved\nconfig defaults\n\toption flow_offloading '1'\n\toption flow_offloading_hw '1'\n\nconfig zone 'lan'\n\toption name 'lan'\n\toption input 'ACCEPT'\n";

    fn fixture(tag: &str) -> PathBuf {
        let root = tmp_dir(tag);
        for dir in ["etc/config", "run/zwrt/tx", "tmp"] {
            fs::create_dir_all(root.join(dir)).unwrap();
        }
        fs::write(root.join("etc/config/firewall"), BASE).unwrap();
        root
    }

    fn read(root: &Path) -> JsonValue {
        let response = get(Some(root), &BoardCapabilities::g100s_17n3());
        assert_eq!(response.status, 200);
        JsonValue::parse(&resp_body(&response)).unwrap()
    }

    fn set(root: &Path, body: &str) -> HttpResponse {
        post(
            &make_post("/api/traffic/npu", body),
            &root.join("run/zwrt/tx"),
            &BoardCapabilities::g100s_17n3(),
            "xfrm",
        )
    }

    #[test]
    fn flow_op_probe_uses_only_a_read_only_get_and_distinguishes_unknown() {
        for (errno, expected) in [
            (ENOENT, Some(true)),
            (ENOTTY, Some(false)),
            (EOPNOTSUPP, Some(false)),
            (zte_sys::libc_ffi::EIO, None),
        ] {
            let result = probe_get(|req| {
                assert_eq!(req.version, ZTE_NPU_FLOW_API_VERSION);
                assert_eq!(req.op, ZTE_NPU_FLOW_OP_GET);
                assert_eq!((req.flags, req.handle, req.lease_ms), (0, 0, 0));
                Err(std::io::Error::from_raw_os_error(errno))
            });
            assert_eq!(result, expected);
        }
        assert_eq!(probe_get(|_| Ok(0)), Some(true));
    }

    #[test]
    fn npu_summary_keeps_missing_sources_distinct_from_real_zeroes() {
        let root = fixture("npu_summary");
        let status = read(&root);
        assert_eq!(status.get_bool(XFRM), Some(false));
        assert_eq!(status.get_bool("flow_offloading_tunnels"), Some(true));
        assert_eq!(status.get_bool("flowtable_present"), Some(false));
        for key in [
            "zcam_ready",
            "zcam_used",
            "zcam_capacity",
            "flow_op_available",
            "bttl_hw_packets",
            "bttl_hw_errors",
        ] {
            assert_eq!(status.get(key), Some(&JsonValue::Null), "{key}");
        }
        for (path, text) in [
            ("sys/devices/platform/19000000.ethernet/offload_summary",
                "version=1 ready=1 zcam_used=49 zcam_capacity=5120\n"),
            ("proc/net/nf_flowtable_summary", "version=1 status=ok connections=12 hw=9 sw=3\n"),
            ("sys/kernel/debug/zx279133-ipsec/stats",
                "Algorithm Enqueued Completed Bytes Errors Fallbacks\nrfc4106(gcm(aes)) 50 50 800 1 0\ngcm(aes) 4 4 120 0 0\ncdev_crypto : ops=6 bytes=80 err=2\n"),
        ] {
            let p = root.join(path);
            fs::create_dir_all(p.parent().unwrap()).unwrap();
            fs::write(p, text).unwrap();
        }
        let status = read(&root);
        assert_eq!(status.get_bool("zcam_ready"), Some(true));
        assert_eq!(status.get_u64("zcam_used"), Some(49));
        assert_eq!(status.get_u64("zcam_capacity"), Some(5120));
        assert_eq!(status.get_u64("flowtable_total"), Some(12));
        assert_eq!(status.get_u64("flowtable_hw"), Some(9));
        assert_eq!(status.get_u64("flowtable_hw_pct"), Some(75));
        assert_eq!(status.get_bool("bttl_active"), Some(true));
        assert_eq!(status.get_u64("bttl_hw_packets"), Some(60));
        assert_eq!(status.get_u64("bttl_hw_errors"), Some(3));
        let stats = root.join("sys/kernel/debug/zx279133-ipsec/stats");
        fs::write(&stats, "cdev_crypto : ops=0 bytes=0 err=0\n").unwrap();
        assert_eq!(read(&root).get_u64("bttl_hw_packets"), Some(0));
        fs::write(&stats, "no counters\n").unwrap();
        assert_eq!(read(&root).get("bttl_hw_packets"), Some(&JsonValue::Null));
        assert_eq!(read(&root).get("sec_udp"), Some(&JsonValue::Null));

        // Patch 785 zx279133-sec-udp debugfs telemetry parsed in-process (zero fork)
        let sec_udp_path = root.join("sys/kernel/debug/zx279133-sec-udp/status");
        fs::create_dir_all(sec_udp_path.parent().unwrap()).unwrap();
        fs::write(
            &sec_udp_path,
            "enabled=1 active_kid=1 direct_avail=1 link_ops=1 db_batch_ok=1\n\
             slot0 spi=0x11223344 lport=4500 rport=4500\n\
             slot1 spi=0x55667788 lport=4501 rport=4501\n\
             tx_pkts=12000 rx_pkts=34000 icv_err=0 replay_drop=2 zc_inplace=11800 db_batch_submits=900 fallback=3\n",
        )
        .unwrap();
        let with_sec_udp = read(&root);
        let su = with_sec_udp.get("sec_udp").expect("sec_udp object");
        assert_eq!(su.get_bool("enabled"), Some(true));
        assert_eq!(su.get_u64("active_kid"), Some(1));
        assert_eq!(su.get_bool("direct_avail"), Some(true));
        assert_eq!(su.get_bool("db_batch_ok"), Some(true));
        assert_eq!(su.get_u64("tx_pkts"), Some(12_000));
        assert_eq!(su.get_u64("rx_pkts"), Some(34_000));
        assert_eq!(su.get_u64("icv_err"), Some(0));
        assert_eq!(su.get_u64("replay_drop"), Some(2));
        assert_eq!(su.get_u64("zc_inplace"), Some(11_800));
        assert_eq!(su.get_u64("fallback"), Some(3));

        assert!(!root.join("tmp/ferro-net-tx").exists());
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn xfrm_rejects_malformed_or_unrelated_writes_before_commit() {
        let root = fixture("npu_reject");
        for invalid in [
            "",
            "{}",
            "[]",
            "null",
            r#"{"flow_offloading_xfrm":0}"#,
            r#"{"flow_offloading_xfrm":"true"}"#,
            r#"{"flow_offloading_xfrm":null}"#,
            r#"{"flow_offloading_xfrm":true,"flow_offloading_xfrm":false}"#,
            r#"{"flow_offloading_xfrm":true,"input":"ACCEPT"}"#,
            r#"{"flow_offloading_xfrm":true,"zcam_used":0}"#,
            r#"{"nested":{"flow_offloading_xfrm":true}}"#,
            r#"{"flow_offloading_xfrm":true}trailing"#,
        ] {
            assert_eq!(set(&root, invalid).status, 400, "{invalid}");
        }
        assert_eq!(requested_xfrm(&[0xff]), None);
        assert_eq!(requested_xfrm(&[b' '; 257]), None);
        let path = root.join("etc/config/firewall");
        assert_eq!(fs::read_to_string(&path).unwrap(), BASE);
        for (raw, expected) in [
            (
                BASE.replace("flow_offloading '1'", "flow_offloading '0'"),
                409,
            ),
            (
                BASE.replace(
                    "config defaults",
                    "config defaults\n\toption flow_offloading_tunnels '0'",
                ),
                409,
            ),
            (BASE.replace("config defaults", "config rule"), 409),
            (BASE.replace("option name 'lan'", "option name 'wan'"), 400),
        ] {
            fs::write(&path, &raw).unwrap();
            assert_eq!(set(&root, ON).status, expected);
            assert_eq!(fs::read_to_string(&path).unwrap(), raw);
        }
        assert!(!root.join("tmp/ferro-net-tx/manifest.json").exists());
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn xfrm_changes_only_defaults_and_uses_timed_firewall_rollback() {
        let root = fixture("npu_xfrm");
        let path = root.join("etc/config/firewall");
        let result = set(&root, ON);
        assert_eq!(result.status, 200, "{}", resp_body(&result));
        let body = JsonValue::parse(&resp_body(&result)).unwrap();
        assert_eq!(body.get_bool("applied_live"), Some(false));
        assert_eq!(body.get_bool("confirm_required"), Some(true));
        assert_eq!(
            body.get("tx").unwrap().get_str("domain"),
            Some("firewall_core")
        );
        assert_eq!(
            body.get("receipt").unwrap().get_str("hw_programmed"),
            Some("not_applicable")
        );
        assert_eq!(read(&root).get_bool(XFRM), Some(true));
        let rendered = fs::read_to_string(&path).unwrap();
        assert_eq!(
            rendered.replace("\toption flow_offloading_xfrm '1'\n", ""),
            BASE
        );
        let rollback = rollback_tx(Some(&root), body.get_str("tx_id"), None).unwrap();
        assert_eq!(rollback.phase, "rolled_back");
        assert_eq!(fs::read_to_string(&path).unwrap(), BASE);
        assert_eq!(read(&root).get_bool(XFRM), Some(false));
        // Disabling must still work when software offloading is disabled separately.
        let disabled = BASE.replace(
            "flow_offloading '1'",
            "flow_offloading '0'\n\toption flow_offloading_xfrm '1'",
        );
        fs::write(&path, &disabled).unwrap();
        assert_eq!(set(&root, OFF).status, 200);
        assert_eq!(read(&root).get_bool(XFRM), Some(false));
        assert_eq!(read(&root).get_bool("flow_offloading"), Some(false));
        rollback_tx(Some(&root), None, None).unwrap();
        assert_eq!(fs::read_to_string(&path).unwrap(), disabled);
        fs::remove_dir_all(root).unwrap();
    }
}
