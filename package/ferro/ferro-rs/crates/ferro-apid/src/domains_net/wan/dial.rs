// SPDX-License-Identifier: GPL-2.0-only
//! Dial parameter validation, log redaction, firewall zone binding, redial execution, and dial logs.

use std::fs;
use std::path::Path;
use std::thread;
use std::time::Duration;

use ferro_sys::json::JsonWriter;
use ferro_sys::libc_ffi::monotonic_ms;

use crate::http::{HttpRequest, HttpResponse};
use crate::platform_zte::{
    npu_ctl_dev_present, wan_resolve_and_flush, wan_resolve_binding, WanBindResolveErr,
    WanFlushHwProg,
};
use crate::receipt::HwProgrammed;
use crate::snapshot::BoardCapabilities;

use super::super::shared::{
    build_read_receipt, build_write_receipt, is_live_openwrt_host, is_valid_uci_section,
    is_valid_uci_value, write_board_header,
};
use super::ubus::{fetch_live_ubus_interface_status, UbusIfaceStatus};

pub(super) fn is_valid_ip_token(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 64
        && s.bytes()
            .all(|b| b.is_ascii_hexdigit() || matches!(b, b'.' | b':' | b'/'))
}

const FORBIDDEN_PPPD_DANGEROUS_OPTS: &[&str] = &[
    "plugin",
    "pty",
    "connect",
    "disconnect",
    "init",
    "welcome",
    "file",
    "call",
    "record",
    "logfile",
    "socket",
    "extra-options",
    "show-password",
    "password",
    "user",
    "name",
    "remotename",
    "linkname",
    "ipparam",
];

const ALLOWED_PPPD_FLAG_OPTS: &[&str] = &[
    "debug",
    "nodetach",
    "dump",
    "dryrun",
    "silent",
    "passive",
    "updetach",
    "noaccomp",
    "nopcomp",
    "novj",
    "novjccomp",
    "nobsdcomp",
    "nodeflate",
    "noccp",
    "noproxyarp",
    "proxyarp",
    "default-asyncmap",
    "receive-all",
    "sync",
    "defaultroute",
    "nodefaultroute",
    "replacedefaultroute",
    "usepeerdns",
    "noipdefault",
    "ipcp-accept-local",
    "ipcp-accept-remote",
    "ipcp-no-address",
    "ipcp-no-addresses",
    "noip",
    "ipv6",
    "noipv6",
    "+ipv6",
    "-ipv6",
    "ipv6cp-use-ipaddr",
    "ipv6cp-use-persistent",
    "ipv6cp-accept-local",
    "persist",
    "nopersist",
    "demand",
    "lcp-echo-adaptive",
    "ktune",
    "noktune",
    "nomagic",
    "noauth",
    "auth",
    "refuse-pap",
    "refuse-chap",
    "refuse-mschap",
    "refuse-mschap-v2",
    "refuse-eap",
    "require-pap",
    "require-chap",
    "require-mschap",
    "require-mschap-v2",
    "require-eap",
    "hide-password",
    "nomtu",
    "nomru",
    "default-mru",
    "allow-ip",
    "nopredictor1",
];

fn pppd_uint_opt_range(opt: &str) -> Option<(u32, u32)> {
    match opt {
        "kdebug" => Some((0, 7)),
        "lcp-echo-interval" => Some((0, 3600)),
        "lcp-echo-failure" => Some((0, 1000)),
        "lcp-max-configure"
        | "lcp-max-failure"
        | "lcp-max-terminate"
        | "ipcp-max-configure"
        | "ipcp-max-failure"
        | "ipcp-max-terminate"
        | "ipv6cp-max-configure"
        | "ipv6cp-max-failure"
        | "ipv6cp-max-terminate" => Some((1, 100)),
        "lcp-restart" | "ipcp-restart" | "ipv6cp-restart" => Some((1, 60)),
        "pap-max-authreq"
        | "pap-restart"
        | "pap-timeout"
        | "chap-interval"
        | "chap-max-challenge"
        | "chap-restart" => Some((0, 3600)),
        "mtu" | "mru" => Some((576, 9000)),
        "maxfail" => Some((0, 1000)),
        "holdoff" => Some((0, 3600)),
        "idle" => Some((0, 86400)),
        "maxconnect" => Some((0, 864000)),
        "connect-delay" => Some((0, 60000)),
        "rp_pppoe_verbose" => Some((0, 1)),
        "unit" => Some((0, 255)),
        _ => None,
    }
}

fn is_valid_ipv6_iid_pair(tok: &str) -> bool {
    let Some((lhs, rhs)) = tok.split_once(',') else {
        return false;
    };
    if rhs.contains(',') {
        return false;
    }
    let valid_part = |p: &str| {
        p.is_empty()
            || (p.len() <= 39 && p.bytes().all(|b| b.is_ascii_hexdigit() || b == b':'))
    };
    valid_part(lhs) && valid_part(rhs)
}

/// Strictly validate OpenWrt pppd 2.5.x `pppd_options` against a safe allowlist.
/// Rejects shell metacharacters, path traversal, dangerous exec/file-loading options
/// (`plugin`, `pty`, `connect`, `disconnect`, `init`, `file`, `call`, ...), and
/// unsupported options such as `norelease` that cause `pppd` to exit with `OPTION_ERROR`.
pub(crate) fn validate_pppd_options(s: &str) -> Result<(), String> {
    if !is_valid_uci_value(s) {
        return Err("pppd_options 包含非法控制字符或超过长度限制".to_string());
    }
    if s.bytes().any(|b| {
        matches!(
            b,
            b';' | b'|'
                | b'&'
                | b'$'
                | b'`'
                | b'<'
                | b'>'
                | b'('
                | b')'
                | b'{'
                | b'}'
                | b'['
                | b']'
                | b'\''
                | b'"'
                | b'\\'
                | b'*'
                | b'?'
                | b'~'
                | b'!'
                | b'#'
        )
    }) {
        return Err("pppd_options 包含禁止的 Shell 元字符或引号，已拒绝保存".to_string());
    }
    let trimmed = s.trim();
    if trimmed.is_empty() {
        return Ok(());
    }
    let tokens: Vec<&str> = trimmed.split_ascii_whitespace().collect();
    let mut i = 0usize;
    while i < tokens.len() {
        let tok = tokens[i];
        if tok.contains('/') || tok.contains("..") {
            return Err(format!(
                "pppd_options 包含路径分隔符或路径穿越片段 '{tok}'，已拒绝保存"
            ));
        }
        let lc = tok.to_ascii_lowercase();
        if FORBIDDEN_PPPD_DANGEROUS_OPTS.contains(&lc.as_str()) {
            return Err(format!(
                "pppd_options 禁止使用高危/外部执行或凭据覆盖选项 '{tok}'"
            ));
        }
        if let Some((min, max)) = pppd_uint_opt_range(&lc) {
            let Some(val_tok) = tokens.get(i + 1) else {
                return Err(format!(
                    "pppd_options 选项 '{tok}' 缺少数值参数（允许范围 {min}..={max}）"
                ));
            };
            let Ok(num) = val_tok.parse::<u32>() else {
                return Err(format!(
                    "pppd_options 选项 '{tok}' 参数 '{val_tok}' 不是合法整数（允许范围 {min}..={max}）"
                ));
            };
            if !(min..=max).contains(&num) {
                return Err(format!(
                    "pppd_options 选项 '{tok}' 参数 {num} 超出允许范围 {min}..={max}"
                ));
            }
            i += 2;
            continue;
        }
        if lc == "ms-dns" {
            let Some(ip_tok) = tokens.get(i + 1) else {
                return Err("pppd_options 选项 'ms-dns' 缺少有效 IPv4 地址".to_string());
            };
            if ip_tok.parse::<std::net::Ipv4Addr>().is_err() {
                return Err(format!(
                    "pppd_options 选项 'ms-dns' 参数 '{ip_tok}' 不是合法 IPv4 地址"
                ));
            }
            i += 2;
            continue;
        }
        if lc == "host-uniq" {
            let Some(hex_tok) = tokens.get(i + 1) else {
                return Err("pppd_options 选项 'host-uniq' 缺少十六进制参数".to_string());
            };
            if hex_tok.is_empty()
                || hex_tok.len() > 64
                || !hex_tok.bytes().all(|b| b.is_ascii_hexdigit())
            {
                return Err(format!(
                    "pppd_options 选项 'host-uniq' 参数 '{hex_tok}' 必须为 1..=64 位十六进制字符串"
                ));
            }
            i += 2;
            continue;
        }
        if lc == "ipv6" {
            if let Some(next_tok) = tokens.get(i + 1) {
                if is_valid_ipv6_iid_pair(next_tok) {
                    i += 2;
                    continue;
                }
            }
            i += 1;
            continue;
        }
        if ALLOWED_PPPD_FLAG_OPTS.contains(&lc.as_str()) {
            i += 1;
            continue;
        }
        return Err(format!(
            "pppd_options 包含当前 pppd 2.5.x 不支持或未列入安全白名单的选项 '{tok}'（会导致 PPPoE 拨号失败 OPTION_ERROR）"
        ));
    }
    Ok(())
}

#[cfg(test)]
pub(super) fn is_valid_pppd_options(s: &str) -> bool {
    validate_pppd_options(s).is_ok()
}

pub(super) fn is_iface_disabled_in_doc(doc: &crate::wan_mode::UciDocument, name: &str) -> bool {
    doc.sections.iter().any(|s| {
        s.stype == "interface"
            && s.name.as_deref() == Some(name)
            && matches!(
                s.get_option("disabled").map(str::trim),
                Some("1" | "true" | "yes" | "on")
            )
    })
}

pub(super) fn iface_exists_in_doc(doc: &crate::wan_mode::UciDocument, name: &str) -> bool {
    doc.sections
        .iter()
        .any(|s| s.stype == "interface" && s.name.as_deref() == Some(name))
}

/// Reject `start`/`redial`/`restart` on a `disabled='1'` interface BEFORE calling ubus so
/// callers receive an actionable 409 `INTERFACE_DISABLED` instead of a raw 502 `ubus Not found`.
pub(super) fn check_interface_not_disabled(
    sysroot: Option<&Path>,
    live: bool,
    name: &str,
    action: &str,
    request_id: &str,
) -> Result<(), HttpResponse> {
    if !(live || sysroot.is_some()) {
        return Ok(());
    }
    let net_path = crate::wan_mode::network_uci_path(sysroot);
    let Ok(raw) = fs::read_to_string(&net_path) else {
        return Ok(());
    };
    let doc = crate::wan_mode::UciDocument::parse(&raw);
    if is_iface_disabled_in_doc(&doc, name) {
        let verb = match action {
            "redial" => "重拨",
            "restart" => "重启",
            "stop" => "停止",
            _ => "启动拨号",
        };
        return Err(HttpResponse::error_json(
            409,
            "INTERFACE_DISABLED",
            &format!(
                "接口 '{name}' 当前已停用（disabled=1），netifd 未加载该接口对象；请先取消停用并保存后再{verb}"
            ),
            request_id,
        ));
    }
    Ok(())
}

/// Translate `ubus call network.interface.<name> <method>` failures — especially exit 4
/// `Command failed: Not found` — into clear 404/409 business diagnostics instead of raw 502.
#[allow(clippy::too_many_arguments)]
pub(super) fn classify_ubus_iface_error(
    sysroot: Option<&Path>,
    live: bool,
    name: &str,
    obj: &str,
    method: &str,
    err_code_fallback: &str,
    exit_code: i32,
    stderr: &str,
    request_id: &str,
) -> HttpResponse {
    let err = stderr.trim();
    let is_not_found = exit_code == 4 || err.to_ascii_lowercase().contains("not found");
    if is_not_found {
        let net_path = crate::wan_mode::network_uci_path(sysroot);
        if let Ok(raw) = fs::read_to_string(&net_path) {
            let doc = crate::wan_mode::UciDocument::parse(&raw);
            if is_iface_disabled_in_doc(&doc, name) {
                return HttpResponse::error_json(
                    409,
                    "INTERFACE_DISABLED",
                    &format!(
                        "接口 '{name}' 当前已停用（disabled=1），netifd 未加载该接口对象；请先取消停用并保存后再操作"
                    ),
                    request_id,
                );
            }
            if !iface_exists_in_doc(&doc, name) {
                return HttpResponse::error_json(
                    404,
                    "INTERFACE_NOT_FOUND",
                    &format!("逻辑接口 '{name}' 不存在于 /etc/config/network 中"),
                    request_id,
                );
            }
            return HttpResponse::error_json(
                409,
                "INTERFACE_NOT_LOADED",
                &format!(
                    "接口 '{name}' 尚未被 netifd 加载（ubus Not found），请确认未处于停用状态、绑定的底层设备有效，并保存/重载网络后再试"
                ),
                request_id,
            );
        }
        if live {
            return HttpResponse::error_json(
                409,
                "INTERFACE_NOT_LOADED",
                &format!(
                    "接口 '{name}' 尚未被 netifd 加载（ubus Not found），请先启用并保存该接口后再试"
                ),
                request_id,
            );
        }
    }
    HttpResponse::error_json(
        502,
        err_code_fallback,
        &if err.is_empty() {
            format!("ubus call {obj} {method} exited {exit_code}")
        } else {
            format!("ubus call {obj} {method} failed (exit {exit_code}): {err}")
        },
        request_id,
    )
}

pub(super) fn is_valid_keepalive(s: &str) -> bool {
    let trimmed = s.trim();
    if trimmed.is_empty() {
        return true;
    }
    let toks: Vec<&str> = trimmed
        .split(|c: char| c.is_ascii_whitespace() || c == ',')
        .filter(|t| !t.is_empty())
        .collect();
    if !(1..=2).contains(&toks.len()) {
        return false;
    }
    toks.iter().all(|t| t.parse::<u32>().is_ok())
}

fn redact_dial_log_line(line: &str) -> String {
    let lower = line.to_ascii_lowercase();
    let has_sensitive = lower.contains("password")
        || lower.contains("passwd")
        || lower.contains("secret")
        || lower.contains("auth_key");
    if !has_sensitive {
        return line.to_string();
    }
    let mut out = String::with_capacity(line.len());
    let mut first = true;
    let mut redact_next = false;
    for tok in line.split_ascii_whitespace() {
        if !first {
            out.push(' ');
        }
        first = false;
        if redact_next {
            out.push_str("[REDACTED]");
            redact_next = false;
            continue;
        }
        let tl = tok.to_ascii_lowercase();
        if let Some(eq_idx) = tok.find('=') {
            let k = &tl[..eq_idx];
            if k.contains("password") || k.contains("passwd") || k.contains("secret") {
                out.push_str(&tok[..=eq_idx]);
                out.push_str("[REDACTED]");
                continue;
            }
        }
        if let Some(colon_idx) = tok.find(':') {
            let k = &tl[..colon_idx];
            if (k.contains("password") || k.contains("passwd") || k.contains("secret"))
                && colon_idx + 1 < tok.len()
            {
                out.push_str(&tok[..=colon_idx]);
                out.push_str("[REDACTED]");
                continue;
            }
        }
        let stripped = tl.trim_matches(|c: char| matches!(c, '"' | '\'' | ':' | ',' | ';'));
        if matches!(stripped, "password" | "passwd" | "secret") {
            out.push_str(tok);
            redact_next = true;
            continue;
        }
        out.push_str(tok);
    }
    out
}

/// Execute real synchronous WAN redial sequence:
/// `ubus down` -> wait for netifd/pppd release (~800ms..1.2s) -> Patch 749 NPU flowtable flush -> `ubus up`.
/// Never swallows errors and never forks live `ubus` when `sysroot.is_some()` or outside OpenWrt.
pub(crate) fn execute_wan_redial(
    name: &str,
    opt_sid: Option<u16>,
    sysroot: Option<&Path>,
    tx_state_dir: &Path,
    board: &BoardCapabilities,
    action: &str,
    request_id: &str,
) -> HttpResponse {
    if !is_valid_uci_section(name) {
        return HttpResponse::error_json(
            400,
            "VALIDATION_ERROR",
            "missing or invalid interface name",
            request_id,
        );
    }
    if opt_sid == Some(0xffff) {
        return HttpResponse::error_json(
            400,
            "VALIDATION_ERROR",
            "pppoe_sid 0xffff is forbidden by Patch 749",
            request_id,
        );
    }

    let live = sysroot.is_none() && is_live_openwrt_host(tx_state_dir);
    if let Err(resp) = check_interface_not_disabled(sysroot, live, name, action, request_id) {
        return resp;
    }
    let mut steps: Vec<&'static str> = Vec::with_capacity(4);
    let mut wait_ms: u64 = 0;
    let flush_convergence: String;
    let mut flush_wanid_mask: u32 = 0;
    let mut flush_matched: u32 = 0;
    let mut flush_flushed: u32 = 0;
    let mut flush_ifindex: u32 = 0;
    let mut flush_vlan_id: u16 = 0;
    let mut flush_pppoe_sid: u16 = opt_sid.unwrap_or(0);
    let mut flush_hw_prog = HwProgrammed::NotApplicable;
    let mut post_status: Option<UbusIfaceStatus> = None;

    if live {
        let obj = format!("network.interface.{name}");

        // Step 1: Tear down interface via netifd (`ubus call network.interface.<name> down`)
        match crate::live_hw::run_cmd_capture_timeout("ubus", &["call", &obj, "down"], 5000) {
            Ok((0, _, _)) => steps.push("ubus_down"),
            Ok((code, _, stderr)) => {
                return classify_ubus_iface_error(
                    sysroot,
                    live,
                    name,
                    &obj,
                    "down",
                    "REDIAL_DOWN_FAILED",
                    code,
                    &stderr,
                    request_id,
                );
            }
            Err(e) => {
                return HttpResponse::error_json(
                    502,
                    "REDIAL_DOWN_FAILED",
                    &format!("ubus down failed: {e}"),
                    request_id,
                );
            }
        }

        // Step 2: Wait for pppd/netifd teardown (poll ubus status up to 1200ms + min 600ms PADT settle)
        let wait_start = monotonic_ms();
        let mut saw_down = false;
        while monotonic_ms().saturating_sub(wait_start) < 1200 {
            if let Some(st) = fetch_live_ubus_interface_status(name) {
                if !st.up && !st.pending {
                    saw_down = true;
                    break;
                }
            }
            thread::sleep(Duration::from_millis(120));
        }
        let elapsed = monotonic_ms().saturating_sub(wait_start);
        if saw_down && elapsed < 600 {
            thread::sleep(Duration::from_millis(600 - elapsed));
        } else if !saw_down && elapsed < 800 {
            thread::sleep(Duration::from_millis(800 - elapsed));
        }
        wait_ms = monotonic_ms().saturating_sub(wait_start);
        steps.push("wait_release");

        // Step 3: Patch 749 NPU hardware flowtable flush for this WAN binding (ZTE ZX27913x only)
        if !board.is_zte() || !npu_ctl_dev_present() {
            flush_convergence = "not_applicable".to_string();
            flush_hw_prog = HwProgrammed::NotApplicable;
        } else {
            match wan_resolve_and_flush(None, name, &board.board_id, opt_sid) {
                Ok((binding, flush_res)) => {
                    flush_ifindex = binding.ifindex;
                    flush_vlan_id = binding.vlan_id;
                    flush_pppoe_sid = binding.pppoe_sid;
                    match flush_res {
                        Ok(outcome) => {
                            flush_convergence = outcome.convergence_str;
                            flush_wanid_mask = outcome.wanid_mask;
                            flush_matched = outcome.matched;
                            flush_flushed = outcome.flushed;
                            flush_hw_prog = match outcome.hw_prog {
                                WanFlushHwProg::True => HwProgrammed::True,
                                WanFlushHwProg::False => HwProgrammed::False,
                                WanFlushHwProg::Unknown => HwProgrammed::Unknown,
                                WanFlushHwProg::NotApplicable => HwProgrammed::NotApplicable,
                            };
                        }
                        Err(_) => {
                            flush_convergence = "failed".to_string();
                            flush_hw_prog = HwProgrammed::Unknown;
                        }
                    }
                }
                Err(WanBindResolveErr::AmbiguousSharedBindingNeedsSid { .. }) => {
                    flush_convergence = "ambiguous_binding_skipped".to_string();
                    flush_hw_prog = HwProgrammed::Unknown;
                }
                Err(_) => {
                    flush_convergence = "skipped_no_binding".to_string();
                    flush_hw_prog = HwProgrammed::NotApplicable;
                }
            }
        }
        steps.push("npu_flush");

        // Step 4: Bring interface back up via netifd (`ubus call network.interface.<name> up`)
        match crate::live_hw::run_cmd_capture_timeout("ubus", &["call", &obj, "up"], 5000) {
            Ok((0, _, _)) => steps.push("ubus_up"),
            Ok((code, _, stderr)) => {
                return classify_ubus_iface_error(
                    sysroot,
                    live,
                    name,
                    &obj,
                    "up",
                    "REDIAL_UP_FAILED",
                    code,
                    &stderr,
                    request_id,
                );
            }
            Err(e) => {
                return HttpResponse::error_json(
                    502,
                    "REDIAL_UP_FAILED",
                    &format!("ubus up failed: {e}"),
                    request_id,
                );
            }
        }

        // Step 5: Invalidate network caches and observe post-trigger netifd status
        crate::live_hw::invalidate_live_caches_for_pkg("network");
        thread::sleep(Duration::from_millis(150));
        post_status = fetch_live_ubus_interface_status(name);
    } else {
        steps.push("staged_offline");
        if let Some(root) = sysroot {
            match wan_resolve_binding(Some(root), name, opt_sid) {
                Ok(b) => {
                    flush_ifindex = b.ifindex;
                    flush_vlan_id = b.vlan_id;
                    flush_pppoe_sid = b.pppoe_sid;
                    flush_convergence = "staged_offline".to_string();
                }
                Err(WanBindResolveErr::AmbiguousSharedBindingNeedsSid { .. }) => {
                    flush_convergence = "ambiguous_binding_skipped".to_string();
                }
                Err(_) => {
                    flush_convergence = "skipped_no_binding".to_string();
                }
            }
        } else {
            flush_convergence = "staged_offline".to_string();
        }
    }

    let receipt = build_write_receipt(
        board,
        flush_hw_prog,
        if live {
            format!(
                "interface '{name}' {action} completed (ubus down -> wait {wait_ms}ms -> flush {flush_convergence} -> ubus up)"
            )
        } else {
            format!("interface '{name}' {action} staged (offline test host)")
        },
    );

    let mut w = JsonWriter::with_capacity(1024);
    w.begin_obj();
    write_board_header(&mut w, board);
    w.kv_bool("ok", true);
    w.kv_bool("redial_ok", true);
    w.kv_bool("redialed", live);
    w.kv_bool("applied_live", live);
    w.kv_str("logical_wan", name);
    w.kv_str("logical_wan_id", name);
    w.kv_str("name", name);
    w.kv_str("action", action);
    w.kv_u64("wait_ms", wait_ms);
    w.key_arr("steps");
    for s in &steps {
        w.val_str(s);
    }
    w.end_arr();
    w.kv_bool("up", post_status.as_ref().map(|s| s.up).unwrap_or(false));
    w.kv_bool(
        "pending",
        post_status.as_ref().map(|s| s.pending).unwrap_or(live),
    );
    w.key_arr("errors");
    if let Some(ref st) = post_status {
        for err in &st.errors {
            w.begin_obj();
            w.kv_str("subsystem", &err.subsystem);
            w.kv_str("code", &err.code);
            w.end_obj();
        }
    }
    w.end_arr();
    w.key_obj("flush");
    w.kv_str("convergence", &flush_convergence);
    w.kv_u64("wanid_mask", flush_wanid_mask as u64);
    w.kv_u64("matched", flush_matched as u64);
    w.kv_u64("flushed", flush_flushed as u64);
    w.kv_u64("ifindex", flush_ifindex as u64);
    w.kv_u64("vlan_id", flush_vlan_id as u64);
    w.kv_u64("pppoe_sid", flush_pppoe_sid as u64);
    w.end_obj();
    w.key("receipt");
    receipt.write_json(&mut w);
    w.end_obj();
    HttpResponse::json(200, w.into_string())
}

/// Token-boundary match so `?interface=wan` matches `'wan'` / `pppoe-wan` / `wan:` without matching `wan2` or `wan6`.
fn log_line_matches_iface(lc_line: &str, iface_lc: &str) -> bool {
    let bytes = lc_line.as_bytes();
    let needle = iface_lc.as_bytes();
    if needle.is_empty() || bytes.len() < needle.len() {
        return false;
    }
    let is_ident = |b: u8| b.is_ascii_alphanumeric() || b == b'_';
    let mut start = 0usize;
    while let Some(rel) = lc_line[start..].find(iface_lc) {
        let pos = start + rel;
        let end = pos + needle.len();
        let prev_ok = pos == 0 || !is_ident(bytes[pos - 1]);
        let next_ok = end == bytes.len() || !is_ident(bytes[end]);
        if prev_ok && next_ok {
            return true;
        }
        start = pos + 1;
    }
    false
}

/// `GET /api/wan/dial-log` — return filtered, credential-redacted PPPoE/netifd/DHCP dial log lines.
pub fn handle_wan_dial_log(
    req: &HttpRequest,
    sysroot: Option<&Path>,
    board: &BoardCapabilities,
) -> HttpResponse {
    let limit = req
        .query_param("lines")
        .and_then(|v| v.parse::<usize>().ok())
        .unwrap_or(80)
        .clamp(1, 200);
    let iface_filter = req
        .query_param("interface")
        .or_else(|| req.query_param("name"))
        .filter(|s| is_valid_uci_section(s))
        .map(|s| s.to_ascii_lowercase());

    let raw_log = if let Some(root) = sysroot {
        let cand1 = root.join("var/log/messages");
        let cand2 = root.join("tmp/logread.txt");
        fs::read_to_string(&cand1)
            .or_else(|_| fs::read_to_string(&cand2))
            .unwrap_or_default()
    } else {
        let bin = if Path::new("/sbin/logread").exists() {
            "/sbin/logread"
        } else {
            "logread"
        };
        crate::live_hw::run_cmd_capture_timeout(bin, &["-l", "400"], 3000)
            .ok()
            .filter(|(code, _, _)| *code == 0)
            .map(|(_, stdout, _)| stdout)
            .unwrap_or_default()
    };

    let mut matched: Vec<String> = Vec::new();
    for line in raw_log.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let lc = trimmed.to_ascii_lowercase();
        let is_dial = lc.contains("pppd")
            || lc.contains("pppoe")
            || lc.contains("netifd")
            || lc.contains("lcp")
            || lc.contains("pap ")
            || lc.contains("pap:")
            || lc.contains("chap")
            || lc.contains("padi")
            || lc.contains("pado")
            || lc.contains("padr")
            || lc.contains("pads")
            || lc.contains("padt")
            || lc.contains("udhcpc")
            || lc.contains("odhcp6c");
        if !is_dial {
            continue;
        }
        if let Some(ref iface) = iface_filter {
            if !log_line_matches_iface(&lc, iface.as_str()) {
                continue;
            }
        }
        matched.push(redact_dial_log_line(trimmed));
    }

    if matched.len() > limit {
        let start = matched.len() - limit;
        matched.drain(..start);
    }
    let joined = matched.join("\n");
    let receipt = build_read_receipt(
        board,
        !raw_log.is_empty(),
        HwProgrammed::NotApplicable,
        format!(
            "collected {} redacted WAN dial log lines{}",
            matched.len(),
            iface_filter
                .as_deref()
                .map(|i| format!(" (interface={i})"))
                .unwrap_or_default()
        ),
    );

    let mut w = JsonWriter::with_capacity(2048);
    w.begin_obj();
    write_board_header(&mut w, board);
    w.kv_str("interface", iface_filter.as_deref().unwrap_or(""));
    w.kv_u64("count", matched.len() as u64);
    w.key_arr("lines");
    for line in &matched {
        w.val_str(line);
    }
    w.end_arr();
    w.kv_str("log", &joined);
    w.kv_str("output", &joined);
    w.key("receipt");
    receipt.write_json(&mut w);
    w.end_obj();
    HttpResponse::json(200, w.into_string())
}
