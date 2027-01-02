// SPDX-License-Identifier: GPL-2.0-only
//! FerroOS zero-CPU NPU hardware VPS tunnel API (`GET/POST /api/security/npu-proxy`).
//!
//! Coexists cleanly with Mihomo/Sing-box/Xray TPROXY & TUN (Clash Split-Brain mode)
//! with ZERO `409 CONFLICT` mutual exclusion, zero shell spawns, atomic `0600` UCI
//! persistence, and zero plaintext PSK exposure in JSON responses.

use std::path::Path;
use std::sync::{Mutex, MutexGuard};

use ferro_common::json::JsonValue;
use ferro_common::locks::{acquire, acquire_under, FERRO_NPU_PROXY_LOCK};
use ferro_npu_proxy::config::{
    CarrierMode, DEFAULT_CLASH_VPS_GROUP, DEFAULT_CN_DNS, DEFAULT_CTRL_PORT,
    DEFAULT_MIHOMO_DNS_PORT, DEFAULT_TUNNEL_V4, DEFAULT_UDP_PORT, DEFAULT_VPS_DNS,
};

use crate::http::{HttpRequest, HttpResponse};
use crate::snapshot::BoardCapabilities;

static NPU_PROXY_LOCK: Mutex<()> = Mutex::new(());

struct NpuProxyLockGuard {
    _flock: Option<ferro_common::flock::FileLock>,
    _mutex: MutexGuard<'static, ()>,
}

fn lock_npu_proxy(sysroot: Option<&Path>) -> NpuProxyLockGuard {
    let mutex = NPU_PROXY_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let flock = match sysroot {
        Some(root) => acquire_under(root, FERRO_NPU_PROXY_LOCK).ok(),
        None => acquire(FERRO_NPU_PROXY_LOCK).ok(),
    };
    NpuProxyLockGuard {
        _flock: flock,
        _mutex: mutex,
    }
}

fn root_path(sysroot: Option<&Path>) -> &Path {
    sysroot.unwrap_or_else(|| Path::new("/"))
}

fn json_bool_flex(v: &JsonValue) -> Option<bool> {
    if let Some(b) = v.as_bool() {
        return Some(b);
    }
    if let Some(s) = v.as_str() {
        return match s.trim().to_ascii_lowercase().as_str() {
            "1" | "true" | "yes" | "on" => Some(true),
            "0" | "false" | "no" | "off" => Some(false),
            _ => None,
        };
    }
    v.as_u64().map(|n| n != 0)
}

fn json_u64_flex(v: &JsonValue) -> Option<u64> {
    if let Some(n) = v.as_u64() {
        return Some(n);
    }
    if let Some(s) = v.as_str() {
        let t = s.trim();
        if let Some(hex) = t.strip_prefix("0x").or_else(|| t.strip_prefix("0X")) {
            return u64::from_str_radix(hex, 16).ok();
        }
        return t.parse::<u64>().ok();
    }
    None
}

fn collect_npu_proxy_json(
    sysroot: Option<&Path>,
    board: &BoardCapabilities,
    action: Option<&str>,
    applied_live: Option<bool>,
    message: Option<&str>,
    extra_pairs: Vec<(String, JsonValue)>,
) -> String {
    let root = root_path(sysroot);
    let mut pairs = vec![
        ("ok".to_string(), JsonValue::Bool(true)),
        ("board_id".to_string(), JsonValue::Str(board.board_id.clone())),
        (
            "compatible".to_string(),
            JsonValue::Str(board.compatible.clone()),
        ),
    ];
    if let Ok(JsonValue::Object(st_pairs)) = ferro_npu_proxy::cmd_status_json(root) {
        pairs.extend(st_pairs);
    }
    let alerts = crate::ipsec_gw::collect_network_alerts(sysroot);
    pairs.push(("network_alerts".to_string(), JsonValue::Array(alerts)));
    if let Some(act) = action {
        pairs.push(("action".to_string(), JsonValue::Str(act.to_string())));
    }
    if let Some(live) = applied_live {
        pairs.push(("applied_live".to_string(), JsonValue::Bool(live)));
    }
    if let Some(msg) = message {
        pairs.push(("message".to_string(), JsonValue::Str(msg.to_string())));
    }
    pairs.extend(extra_pairs);
    JsonValue::Object(pairs).to_json_string()
}

/// `GET /api/security/npu-proxy` — live zero-CPU NPU tunnel state, Clash Split-Brain counts & HW flow telemetry.
pub fn handle_security_npu_proxy_get(
    sysroot: Option<&Path>,
    board: &BoardCapabilities,
) -> HttpResponse {
    HttpResponse::json(
        200,
        collect_npu_proxy_json(sysroot, board, None, None, None, Vec::new()),
    )
}

/// `POST /api/security/npu-proxy` — control (`up`/`down`/`restart`/`set_mode`/`sync_clash`/
/// `heartbeat`/`import_uri`/`export_uri`/`save`) without conflicting with Mihomo TPROXY.
pub fn handle_security_npu_proxy_post(
    req: &HttpRequest,
    sysroot: Option<&Path>,
    board: &BoardCapabilities,
    request_id: &str,
) -> HttpResponse {
    let body = String::from_utf8_lossy(&req.body);
    let parsed = match JsonValue::parse(&body) {
        Ok(v) if v.as_obj().is_some() => v,
        _ => {
            return HttpResponse::error_json(
                400,
                "VALIDATION_ERROR",
                "request body must be a valid JSON object",
                request_id,
            );
        }
    };

    let action = parsed
        .get_str("action")
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "save".to_string());

    let _guard = lock_npu_proxy(sysroot);
    let root = root_path(sysroot);
    let is_live = sysroot.is_none();

    match action.as_str() {
        "up" => match ferro_npu_proxy::cmd_up_locked(root) {
            Ok(_) => HttpResponse::json(
                200,
                collect_npu_proxy_json(
                    sysroot,
                    board,
                    Some("up"),
                    Some(is_live),
                    Some("NPU 硬件加速隧道已开启（零 CPU 转发）"),
                    Vec::new(),
                ),
            ),
            Err(e) if e.starts_with("CONFLICT:") => {
                HttpResponse::error_json(409, "IPSEC_GW_CONFLICT", &e, request_id)
            }
            Err(e) => HttpResponse::error_json(400, "NPU_PROXY_ERROR", &e, request_id),
        },
        "down" => match ferro_npu_proxy::cmd_down_locked(root) {
            Ok(_) => HttpResponse::json(
                200,
                collect_npu_proxy_json(
                    sysroot,
                    board,
                    Some("down"),
                    Some(is_live),
                    Some("NPU 硬件加速隧道已关闭"),
                    Vec::new(),
                ),
            ),
            Err(e) => HttpResponse::error_json(500, "NPU_PROXY_ERROR", &e, request_id),
        },
        "restart" => match ferro_npu_proxy::cmd_restart_locked(root) {
            Ok(_) => HttpResponse::json(
                200,
                collect_npu_proxy_json(
                    sysroot,
                    board,
                    Some("restart"),
                    Some(is_live),
                    Some("NPU 硬件加速隧道已重连"),
                    Vec::new(),
                ),
            ),
            Err(e) if e.starts_with("CONFLICT:") => {
                HttpResponse::error_json(409, "IPSEC_GW_CONFLICT", &e, request_id)
            }
            Err(e) => HttpResponse::error_json(400, "NPU_PROXY_ERROR", &e, request_id),
        },
        "sync_clash" => match ferro_npu_proxy::cmd_sync_clash_locked(root) {
            Ok(detail) => HttpResponse::json(
                200,
                collect_npu_proxy_json(
                    sysroot,
                    board,
                    Some("sync_clash"),
                    Some(is_live),
                    Some(&format!("Clash 大脑分流规则已同步（{detail}）")),
                    Vec::new(),
                ),
            ),
            Err(e) => HttpResponse::error_json(500, "CLASH_SYNC_ERROR", &e, request_id),
        },
        "heartbeat" => {
            if !is_live {
                return HttpResponse::json(
                    200,
                    collect_npu_proxy_json(
                        sysroot,
                        board,
                        Some("heartbeat"),
                        Some(false),
                        Some("离线模式跳过实时 UDP 心跳"),
                        Vec::new(),
                    ),
                );
            }
            match ferro_npu_proxy::cmd_heartbeat_locked(root, true) {
                Ok(ack) => HttpResponse::json(
                    200,
                    collect_npu_proxy_json(
                        sysroot,
                        board,
                        Some("heartbeat"),
                        Some(true),
                        Some(&format!("VPS 心跳正常（{} ms）", ack.rtt_ms)),
                        vec![("rtt_ms".to_string(), JsonValue::Uint(ack.rtt_ms))],
                    ),
                ),
                Err(e) => HttpResponse::error_json(502, "HEARTBEAT_ERROR", &e, request_id),
            }
        }
        "import_uri" => {
            let Some(raw_uri) = parsed.get_str("uri").map(str::trim).filter(|s| !s.is_empty())
            else {
                return HttpResponse::error_json(
                    400,
                    "VALIDATION_ERROR",
                    "请粘贴 ferro-npu:// 节点导入链接",
                    request_id,
                );
            };
            let base = match ferro_npu_proxy::load_config(root) {
                Ok(c) => c,
                Err(e) => return HttpResponse::error_json(500, "UCI_READ_ERROR", &e, request_id),
            };
            let next = match ferro_npu_proxy::apply_import_uri(&base, raw_uri) {
                Ok(c) => c,
                Err(e) => return HttpResponse::error_json(400, "VALIDATION_ERROR", &e, request_id),
            };
            if let Err(e) = ferro_npu_proxy::save_config_locked(root, &next) {
                return HttpResponse::error_json(500, "UCI_WRITE_ERROR", &e, request_id);
            }
            HttpResponse::json(
                200,
                collect_npu_proxy_json(
                    sysroot,
                    board,
                    Some("import_uri"),
                    Some(false),
                    Some("已成功解析并导入 VPS NPU 节点配置"),
                    Vec::new(),
                ),
            )
        }
        "export_uri" => {
            let cfg = match ferro_npu_proxy::load_config(root) {
                Ok(c) => c,
                Err(e) => return HttpResponse::error_json(500, "UCI_READ_ERROR", &e, request_id),
            };
            match ferro_npu_proxy::encode_import_uri(&cfg) {
                Ok(uri) => HttpResponse::json(
                    200,
                    collect_npu_proxy_json(
                        sysroot,
                        board,
                        Some("export_uri"),
                        Some(false),
                        Some("已生成节点导入链接"),
                        vec![("uri".to_string(), JsonValue::Str(uri))],
                    ),
                ),
                Err(e) => HttpResponse::error_json(400, "VALIDATION_ERROR", &e, request_id),
            }
        }
        "set_mode" => {
            let mode = parsed
                .get_str("route_mode")
                .map(|s| s.trim().to_ascii_lowercase())
                .unwrap_or_default();
            if !matches!(mode.as_str(), "split" | "global") {
                return HttpResponse::error_json(
                    400,
                    "VALIDATION_ERROR",
                    "route_mode must be 'split' or 'global'",
                    request_id,
                );
            }
            let mut cfg = match ferro_npu_proxy::load_config(root) {
                Ok(c) => c,
                Err(e) => return HttpResponse::error_json(500, "UCI_READ_ERROR", &e, request_id),
            };
            cfg.route_mode = mode.clone();
            if let Err(e) = ferro_npu_proxy::save_config_locked(root, &cfg) {
                return HttpResponse::error_json(400, "VALIDATION_ERROR", &e, request_id);
            }
            let _ = ferro_npu_proxy::cmd_sync_clash_locked(root);
            let msg = if mode == "global" {
                "已切换为全局 NPU 硬件转发模式"
            } else {
                "已切换为国内直连 / 海外 NPU 硬件分流模式"
            };
            HttpResponse::json(
                200,
                collect_npu_proxy_json(
                    sysroot,
                    board,
                    Some("set_mode"),
                    Some(is_live),
                    Some(msg),
                    Vec::new(),
                ),
            )
        }
        "save" => {
            let mut cfg = match ferro_npu_proxy::load_config(root) {
                Ok(c) => c,
                Err(e) => return HttpResponse::error_json(500, "UCI_READ_ERROR", &e, request_id),
            };
            let prev_cfg = cfg.clone();
            let prev_carrier = cfg.carrier;
            if let Some(v) = parsed.get("name").and_then(|v| v.as_str()) {
                cfg.name = v.trim().to_string();
            }
            if let Some(v) = parsed.get("carrier").and_then(|v| v.as_str()) {
                let Some(c) = CarrierMode::parse(v) else {
                    return HttpResponse::error_json(
                        400,
                        "VALIDATION_ERROR",
                        "carrier must be 'fou', 'gue', or 'ip6tnl'",
                        request_id,
                    );
                };
                cfg.carrier = c;
            }
            if let Some(v) = parsed.get("server_v4") {
                cfg.server_v4 = v
                    .as_str()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(str::to_string);
            }
            if let Some(v) = parsed.get("server_v6") {
                cfg.server_v6 = v
                    .as_str()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(str::to_string);
            }
            if let Some(v) = parsed.get("udp_port") {
                let Some(n) = json_u64_flex(v).filter(|&p| (1..=65535).contains(&p)) else {
                    return HttpResponse::error_json(
                        400,
                        "VALIDATION_ERROR",
                        "udp_port must be 1..=65535",
                        request_id,
                    );
                };
                cfg.udp_port = n as u16;
                if parsed.get("local_udp_port").is_none() {
                    cfg.local_udp_port = n as u16;
                }
            }
            if let Some(v) = parsed.get("local_udp_port") {
                let Some(n) = json_u64_flex(v).filter(|&p| (1..=65535).contains(&p)) else {
                    return HttpResponse::error_json(
                        400,
                        "VALIDATION_ERROR",
                        "local_udp_port must be 1..=65535",
                        request_id,
                    );
                };
                cfg.local_udp_port = n as u16;
            }
            if let Some(v) = parsed.get("ctrl_port") {
                let Some(n) = json_u64_flex(v).filter(|&p| (1..=65535).contains(&p)) else {
                    return HttpResponse::error_json(
                        400,
                        "VALIDATION_ERROR",
                        "ctrl_port must be 1..=65535",
                        request_id,
                    );
                };
                cfg.ctrl_port = n as u16;
            }
            if parsed
                .get("clear_psk")
                .and_then(json_bool_flex)
                .unwrap_or(false)
            {
                cfg.psk.clear();
            } else if let Some(s) = parsed.get_str("psk") {
                if !s.trim().is_empty() {
                    cfg.psk = s.trim().to_string();
                }
            }
            if let Some(v) = parsed.get("tunnel_id") {
                if let Some(n) = json_u64_flex(v) {
                    cfg.tunnel_id = n as u32;
                }
            }
            if let Some(v) = parsed.get("tunnel_v4").and_then(|v| v.as_str()) {
                cfg.tunnel_v4 = if v.trim().is_empty() {
                    DEFAULT_TUNNEL_V4.to_string()
                } else {
                    v.trim().to_string()
                };
            }
            if let Some(v) = parsed.get("route_mode").and_then(|v| v.as_str()) {
                cfg.route_mode = v.trim().to_ascii_lowercase();
            }
            if let Some(v) = parsed.get("clash_split_brain").and_then(json_bool_flex) {
                cfg.clash_split_brain = v;
            }
            if let Some(v) = parsed.get("clash_vps_group").and_then(|v| v.as_str()) {
                cfg.clash_vps_group = if v.trim().is_empty() {
                    DEFAULT_CLASH_VPS_GROUP.to_string()
                } else {
                    v.trim().to_string()
                };
            }
            if let Some(v) = parsed.get("mihomo_dns_port").and_then(json_u64_flex) {
                if (1..=65535).contains(&v) {
                    cfg.mihomo_dns_port = v as u16;
                }
            } else if cfg.mihomo_dns_port == 0 {
                cfg.mihomo_dns_port = DEFAULT_MIHOMO_DNS_PORT;
            }
            if let Some(v) = parsed.get("cn_dns") {
                if v.is_null() {
                    cfg.cn_dns = DEFAULT_CN_DNS.iter().map(|s| (*s).to_string()).collect();
                } else if let Some(s) = v.as_str() {
                    let trimmed = s.trim();
                    if trimmed.is_empty() {
                        cfg.cn_dns = DEFAULT_CN_DNS.iter().map(|s| (*s).to_string()).collect();
                    } else {
                        match ferro_ipsec::parse_and_validate_ip_list(trimmed) {
                            Ok(ips) => cfg.cn_dns = ips.into_iter().map(|ip| ip.to_string()).collect(),
                            Err(e) => {
                                return HttpResponse::error_json(
                                    400,
                                    "VALIDATION_ERROR",
                                    &e,
                                    request_id,
                                );
                            }
                        }
                    }
                } else if let Some(arr) = v.as_array() {
                    let mut joined = Vec::with_capacity(arr.len());
                    for item in arr {
                        let Some(s) = item.as_str() else {
                            return HttpResponse::error_json(
                                400,
                                "VALIDATION_ERROR",
                                "invalid cn_dns entry",
                                request_id,
                            );
                        };
                        joined.push(s.trim());
                    }
                    let raw_list = joined.join(" ");
                    if raw_list.trim().is_empty() {
                        cfg.cn_dns = DEFAULT_CN_DNS.iter().map(|s| (*s).to_string()).collect();
                    } else {
                        match ferro_ipsec::parse_and_validate_ip_list(&raw_list) {
                            Ok(ips) => cfg.cn_dns = ips.into_iter().map(|ip| ip.to_string()).collect(),
                            Err(e) => {
                                return HttpResponse::error_json(
                                    400,
                                    "VALIDATION_ERROR",
                                    &e,
                                    request_id,
                                );
                            }
                        }
                    }
                } else {
                    return HttpResponse::error_json(
                        400,
                        "VALIDATION_ERROR",
                        "invalid cn_dns value",
                        request_id,
                    );
                }
            }
            if let Some(v) = parsed.get("vps_dns").and_then(|v| v.as_str()) {
                cfg.vps_dns = if v.trim().is_empty() {
                    DEFAULT_VPS_DNS.to_string()
                } else {
                    v.trim().to_string()
                };
            }
            if let Some(v) = parsed.get("force_overseas_ipv4").and_then(json_bool_flex) {
                cfg.force_overseas_ipv4 = v;
            }
            if let Some(v) = parsed.get("block_dot").and_then(json_bool_flex) {
                cfg.block_dot = v;
            }
            if let Some(v) = parsed.get("fallback_mode").and_then(|v| v.as_str()) {
                cfg.fallback_mode = v.trim().to_ascii_lowercase();
            }
            if let Some(arr) = parsed.get_array("extra_vps_domains") {
                cfg.extra_vps_domains = arr
                    .iter()
                    .filter_map(|i| i.as_str().map(|s| s.trim().to_ascii_lowercase()))
                    .filter(|s| !s.is_empty())
                    .collect();
            }
            if let Some(arr) = parsed.get_array("extra_airport_domains") {
                cfg.extra_airport_domains = arr
                    .iter()
                    .filter_map(|i| i.as_str().map(|s| s.trim().to_ascii_lowercase()))
                    .filter(|s| !s.is_empty())
                    .collect();
            }
            if cfg.carrier != prev_carrier && parsed.get("mtu").is_none() {
                let (m, s) = cfg.carrier.default_mtu_mss();
                cfg.mtu = m;
                cfg.mss = s;
            }
            if let Some(n) = parsed.get("mtu").and_then(json_u64_flex) {
                cfg.mtu = n as u16;
            }
            if let Some(n) = parsed.get("mss").and_then(json_u64_flex) {
                cfg.mss = n as u16;
            }
            if cfg.udp_port == 0 {
                cfg.udp_port = DEFAULT_UDP_PORT;
            }
            if cfg.ctrl_port == 0 {
                cfg.ctrl_port = DEFAULT_CTRL_PORT;
            }

            let is_enabled = ferro_npu_proxy::sys::resolve_root(
                root,
                ferro_npu_proxy::status::ENABLED_FLAG,
            )
            .exists();
            let tunnel_changed = cfg.carrier != prev_cfg.carrier
                || cfg.server_v4 != prev_cfg.server_v4
                || cfg.server_v6 != prev_cfg.server_v6
                || cfg.udp_port != prev_cfg.udp_port
                || cfg.local_udp_port != prev_cfg.local_udp_port
                || cfg.tunnel_v4 != prev_cfg.tunnel_v4
                || cfg.mtu != prev_cfg.mtu
                || cfg.mss != prev_cfg.mss;
            if is_enabled && tunnel_changed {
                if let Err(e) = ferro_npu_proxy::validate_for_bringup(&cfg) {
                    return HttpResponse::error_json(400, "VALIDATION_ERROR", &e, request_id);
                }
            }

            if let Err(e) = ferro_npu_proxy::save_config_locked(root, &cfg) {
                return HttpResponse::error_json(400, "VALIDATION_ERROR", &e, request_id);
            }
            if is_enabled {
                if tunnel_changed {
                    if let Err(e) = ferro_npu_proxy::cmd_restart_locked(root) {
                        let _ = ferro_npu_proxy::save_config_locked(root, &prev_cfg);
                        return HttpResponse::error_json(
                            500,
                            "NPU_PROXY_RECONCILE_ERROR",
                            &format!("载体或端点热切换失败（已回退配置）：{e}"),
                            request_id,
                        );
                    }
                } else {
                    let _ = ferro_npu_proxy::cmd_sync_clash_locked(root);
                }
            }
            HttpResponse::json(
                200,
                collect_npu_proxy_json(
                    sysroot,
                    board,
                    Some("save"),
                    Some(is_live),
                    Some(if is_enabled && tunnel_changed {
                        "NPU 硬件隧道载体/参数已保存并完成热切换"
                    } else {
                        "NPU 硬件隧道配置已保存"
                    }),
                    Vec::new(),
                ),
            )
        }
        _ => HttpResponse::error_json(
            400,
            "VALIDATION_ERROR",
            "action must be up, down, restart, set_mode, sync_clash, heartbeat, import_uri, export_uri, or save",
            request_id,
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;
    use std::fs;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicU64, Ordering};

    static TEST_SEQ: AtomicU64 = AtomicU64::new(1);

    fn make_sysroot(tag: &str) -> PathBuf {
        let id = TEST_SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "ferro-apid-{tag}-{}-{id}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn make_post(body: &str) -> HttpRequest {
        HttpRequest {
            method: "POST".to_string(),
            target: "/api/security/npu-proxy".to_string(),
            path: "/api/security/npu-proxy".to_string(),
            query: String::new(),
            headers: BTreeMap::new(),
            body: body.as_bytes().to_vec(),
        }
    }

    #[test]
    fn api_import_save_up_down_and_coexist_with_tproxy_without_409() {
        let dir = make_sysroot("npu_proxy_api");
        let board = BoardCapabilities::g100s_17n3();
        fs::create_dir_all(dir.join("etc/config")).unwrap();
        fs::create_dir_all(dir.join("var/run")).unwrap();
        fs::write(
            dir.join("etc/config/firewall"),
            "config zone 'wan'\n\toption name 'wan'\n",
        )
        .unwrap();
        fs::write(
            dir.join("etc/config/dhcp"),
            "config dnsmasq\n\toption noresolv '0'\n",
        )
        .unwrap();
        // Active Mihomo TPROXY must NOT cause 409 CONFLICT!
        fs::write(dir.join("var/run/ferro-tproxy-owner"), "mihomo\n").unwrap();

        let mut sample = ferro_npu_proxy::NpuProxyConfig::default();
        sample.name = "SG-ZeroCPU".to_string();
        sample.carrier = CarrierMode::Fou;
        sample.server_v4 = Some("203.0.113.55".to_string());
        sample.psk = "my-secret-token-xyz".to_string();
        let uri = ferro_npu_proxy::encode_import_uri(&sample).unwrap();

        // 1. Import URI
        let imp = handle_security_npu_proxy_post(
            &make_post(&format!(r#"{{"action":"import_uri","uri":"{uri}"}}"#)),
            Some(&dir),
            &board,
            "npu-imp",
        );
        assert_eq!(imp.status, 200, "{}", String::from_utf8_lossy(&imp.body));
        let imp_body = String::from_utf8_lossy(&imp.body);
        assert!(imp_body.contains("\"server_v4\":\"203.0.113.55\""));
        assert!(imp_body.contains("\"has_psk\":true"));
        assert!(!imp_body.contains("my-secret-token-xyz"), "must never leak PSK");

        // 2. Bring up alongside active TPROXY (200 OK, zero 409!)
        let up = handle_security_npu_proxy_post(
            &make_post(r#"{"action":"up"}"#),
            Some(&dir),
            &board,
            "npu-up",
        );
        assert_eq!(up.status, 200, "{}", String::from_utf8_lossy(&up.body));
        let up_body = String::from_utf8_lossy(&up.body);
        assert!(up_body.contains("\"enabled\":true"));
        assert!(up_body.contains("\"tproxy_coexist\":true"));

        // 3. GET reflects state + carrier + fwmark 0x0300
        let get = handle_security_npu_proxy_get(Some(&dir), &board);
        assert_eq!(get.status, 200);
        let get_body = String::from_utf8_lossy(&get.body);
        assert!(get_body.contains("\"fwmark\":\"0x0300\""));
        assert!(get_body.contains("\"carrier\":\"fou\""));

        // 3b. Live carrier switch without required server_v6 MUST fail 400 and preserve existing carrier!
        let bad_sw = handle_security_npu_proxy_post(
            &make_post(r#"{"action":"save","carrier":"ip6tnl"}"#),
            Some(&dir),
            &board,
            "npu-bad-sw",
        );
        assert_eq!(bad_sw.status, 400, "{}", String::from_utf8_lossy(&bad_sw.body));
        let get_after_bad = handle_security_npu_proxy_get(Some(&dir), &board);
        assert!(String::from_utf8_lossy(&get_after_bad.body).contains("\"carrier\":\"fou\""));

        // 4. Down cleanly tears down
        let down = handle_security_npu_proxy_post(
            &make_post(r#"{"action":"down"}"#),
            Some(&dir),
            &board,
            "npu-down",
        );
        assert_eq!(down.status, 200);
        assert!(String::from_utf8_lossy(&down.body).contains("\"enabled\":false"));

        // 5. Mutual exclusion with ferro-ipsec-gw returns 409 CONFLICT
        fs::create_dir_all(dir.join("etc/ipsec-gw")).unwrap();
        fs::write(dir.join("etc/ipsec-gw/enabled"), "").unwrap();
        let conflict = handle_security_npu_proxy_post(
            &make_post(r#"{"action":"up"}"#),
            Some(&dir),
            &board,
            "npu-ipsec-conflict",
        );
        assert_eq!(conflict.status, 409, "{}", String::from_utf8_lossy(&conflict.body));

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn pr23_npu_proxy_api_multi_ip_cn_dns_string_array_empty_and_rejection() {
        let dir = make_sysroot("pr23_npu_cndns_api");
        let board = BoardCapabilities::g100s_17n3();
        fs::create_dir_all(dir.join("etc/config")).unwrap();

        // 1. Comma/space-separated IPv4 + IPv6 string
        let r1 = handle_security_npu_proxy_post(
            &make_post(r#"{"action":"save","cn_dns":"223.5.5.5, 119.29.29.29 2400:3200::1"}"#),
            Some(&dir),
            &board,
            "npu-pr23-1",
        );
        assert_eq!(r1.status, 200, "{}", String::from_utf8_lossy(&r1.body));
        assert!(String::from_utf8_lossy(&r1.body)
            .contains("\"cn_dns\":\"223.5.5.5 119.29.29.29 2400:3200::1\""));

        // 2. JSON array input
        let r2 = handle_security_npu_proxy_post(
            &make_post(r#"{"action":"save","cn_dns":["223.6.6.6","2400:3200:baba::1"]}"#),
            Some(&dir),
            &board,
            "npu-pr23-2",
        );
        assert_eq!(r2.status, 200, "{}", String::from_utf8_lossy(&r2.body));
        assert!(String::from_utf8_lossy(&r2.body)
            .contains("\"cn_dns\":\"223.6.6.6 2400:3200:baba::1\""));

        // 3. Empty array / null / whitespace reset cleanly to DEFAULT_CN_DNS
        for reset_body in [
            r#"{"action":"save","cn_dns":[]}"#,
            r#"{"action":"save","cn_dns":null}"#,
            r#"{"action":"save","cn_dns":"   "}"#,
        ] {
            let rr = handle_security_npu_proxy_post(&make_post(reset_body), Some(&dir), &board, "npu-pr23-rst");
            assert_eq!(rr.status, 200, "{}", String::from_utf8_lossy(&rr.body));
            assert!(String::from_utf8_lossy(&rr.body).contains("\"cn_dns\":\"223.5.5.5\""));
        }

        // 4. Reject invalid types, injection, unspecified, and >8 IPs
        for bad_body in [
            r#"{"action":"save","cn_dns":[42]}"#,
            r#"{"action":"save","cn_dns":true}"#,
            r#"{"action":"save","cn_dns":"223.5.5.5\ndhcp-script=/tmp/x"}"#,
            r#"{"action":"save","cn_dns":"0.0.0.0"}"#,
            r#"{"action":"save","cn_dns":"1.1.1.1 1.1.1.2 1.1.1.3 1.1.1.4 1.1.1.5 1.1.1.6 1.1.1.7 1.1.1.8 1.1.1.9"}"#,
        ] {
            let rb = handle_security_npu_proxy_post(&make_post(bad_body), Some(&dir), &board, "npu-pr23-bad");
            assert_eq!(rb.status, 400, "expected 400 for {bad_body}, got: {}", String::from_utf8_lossy(&rb.body));
        }

        let _ = fs::remove_dir_all(&dir);
    }
}
