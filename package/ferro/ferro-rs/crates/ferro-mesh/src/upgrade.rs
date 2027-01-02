// SPDX-License-Identifier: GPL-2.0-only
//! Streaming ZMesh Node Firmware Upgrade Helper (`zmesh-upgrade`).
//!
//! 100% HTTP/80 & CLI parity with `zmesh_upgrade_main.c`:
//! - `tp       <node_id> <ip> <fw_path> <state_json> [pass_file]`
//! - `tp-check <node_id> <ip> <state_json> [pass_file]`
//! - `serve    <bind_ip> <port> <token> <fw_path> <timeout_sec>`
//! - `-h` / `--help`

use std::fs::{self, File};
use std::io::{self, Read, Write};
use std::net::{IpAddr, Ipv4Addr, SocketAddr, TcpListener, TcpStream};
use std::os::unix::io::AsRawFd;
use std::path::Path;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use ferro_common::atomic_io;
use ferro_sys::json::JsonWriter;
use ferro_sys::libc_ffi::{poll, pollfd, signal, POLLIN, SIGPIPE, SIG_IGN};

use crate::crypto::zeroize_slice;

pub const TP_DEFAULT_ENC_PWD: &str = "0wL8r6hc9TefbwK";
pub const TP_ORG_KEY: &str = "RDpbLfCPsJZ7fiv";
pub const TP_ORG_DICT: &str = concat!(
    "yLwVl0zKqws7LgKPRQ84Mdt708T1qQ3Ha7xv3H7NyU84p21BriUWBU43odz3iP4r",
    "BL3cD02KZciXTysVXiV8ngg6vL48rPJyAUw0HurW20xqxv9aYb4M9wK1Ae0wlro5",
    "10qXeU07kV57fQMc8L6aLgMLwygtc0F10a0Dg70TOoouyFhdysuRMO51yY5ZlOZZ",
    "LEal1h0t9YQW0Ko7oBwmCAHoic4HYbUyVeU3sfQ1xtXcPcf1aT303wAQhv66qzW"
);

const UPGRADE_BOUNDARY: &str = "---------------------------7e01a52b3c4d59";
const IO_CHUNK_SZ: usize = 32_768;
const MAX_HTTP_RESP: usize = 8_192;

const UPGRADE_USAGE: &str = "\
Usage:
  zmesh-upgrade tp       <node_id> <ip> <fw_path> <state_json> [pass_file]
  zmesh-upgrade tp-check <node_id> <ip> <state_json> [pass_file]
  zmesh-upgrade serve    <bind_ip> <port> <token> <fw_path> <timeout_sec>
";

/// Computes TP-Link `orgAuthPwd` obfuscated management password.
pub fn tp_org_auth_pwd(plain: &str) -> String {
    let a = plain.as_bytes();
    let b = TP_ORG_KEY.as_bytes();
    let dict = TP_ORG_DICT.as_bytes();
    let n = a.len().max(b.len());
    let mut out = String::with_capacity(n);
    for i in 0..n {
        let k = if i < a.len() { a[i] as usize } else { 187 };
        let l = if i < b.len() { b[i] as usize } else { 187 };
        out.push(dict[(k ^ l) % dict.len()] as char);
    }
    out
}

fn unix_now_secs() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

#[allow(clippy::too_many_arguments)]
fn write_state(
    state_path: &str,
    node_id: &str,
    proto: &str,
    stage: &str,
    active: bool,
    ok: bool,
    progress: i32,
    sent_bytes: u64,
    total_bytes: u64,
    wait_time: i32,
    msg: &str,
    err: &str,
) {
    if state_path.is_empty() {
        return;
    }
    let mut w = JsonWriter::with_capacity(384);
    w.begin_obj();
    w.kv_str("node_id", node_id);
    w.kv_str("proto", proto);
    w.kv_str("stage", stage);
    w.kv_bool("active", active);
    w.kv_bool("ok", ok);
    w.kv_i64("progress", progress as i64);
    w.kv_u64("sent_bytes", sent_bytes);
    w.kv_u64("total_bytes", total_bytes);
    w.kv_i64("wait_time", wait_time as i64);
    w.kv_str("message", msg);
    w.kv_str("error", err);
    w.kv_i64("ts", unix_now_secs());
    w.end_obj();
    let mut s = w.into_string();
    s.push('\n');
    let _ = atomic_io::write_atomic(Path::new(state_path), s.as_bytes(), 0o644);
}

fn parse_ip_port(spec: &str) -> Result<(Ipv4Addr, u16, String), io::Error> {
    if let Some((h, p)) = spec.rsplit_once(':') {
        if let (Ok(ip), Ok(port)) = (h.parse::<Ipv4Addr>(), p.parse::<u16>()) {
            return Ok((ip, port, spec.to_string()));
        }
    }
    let ip = spec
        .parse::<Ipv4Addr>()
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "invalid IPv4 address"))?;
    Ok((ip, 80, spec.to_string()))
}

fn tcp_connect_timeout(ip: Ipv4Addr, port: u16, timeout_secs: u64) -> io::Result<TcpStream> {
    let addr = SocketAddr::new(IpAddr::V4(ip), port);
    let dur = Duration::from_secs(timeout_secs);
    let stream = TcpStream::connect_timeout(&addr, dur)?;
    let _ = stream.set_read_timeout(Some(dur));
    let _ = stream.set_write_timeout(Some(dur));
    Ok(stream)
}

fn find_subslice(hay: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || hay.len() < needle.len() {
        return None;
    }
    hay.windows(needle.len()).position(|w| w == needle)
}

fn find_header_content_length(hdrs: &str) -> Option<usize> {
    for line in hdrs.split("\r\n") {
        if let Some((k, v)) = line.split_once(':') {
            if k.trim().eq_ignore_ascii_case("Content-Length") {
                if let Ok(cl) = v.trim().parse::<usize>() {
                    return Some(cl);
                }
            }
        }
    }
    None
}

fn parse_http_status(hdrs: &str) -> i32 {
    let first = hdrs.split("\r\n").next().unwrap_or("");
    let mut parts = first.split_whitespace();
    let _proto = parts.next();
    parts
        .next()
        .and_then(|s| s.parse::<i32>().ok())
        .unwrap_or(0)
}

fn recv_http_response(stream: &mut TcpStream) -> io::Result<(i32, String)> {
    let mut buf = Vec::with_capacity(1024);
    let mut tmp = [0u8; 2048];
    let mut hdr_end: Option<usize> = None;
    let mut content_len: Option<usize> = None;
    let mut status = 0i32;

    while buf.len() < MAX_HTTP_RESP {
        let want = (MAX_HTTP_RESP - buf.len()).min(tmp.len());
        match stream.read(&mut tmp[..want]) {
            Ok(0) => break,
            Ok(n) => {
                buf.extend_from_slice(&tmp[..n]);
                if hdr_end.is_none() {
                    if let Some(pos) = find_subslice(&buf, b"\r\n\r\n") {
                        hdr_end = Some(pos + 4);
                        let hdr_str = String::from_utf8_lossy(&buf[..pos]);
                        status = parse_http_status(&hdr_str);
                        content_len = find_header_content_length(&hdr_str);
                    }
                }
                if let (Some(he), Some(cl)) = (hdr_end, content_len) {
                    if buf.len().saturating_sub(he) >= cl {
                        break;
                    }
                }
            }
            Err(ref e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => {
                if !buf.is_empty() && hdr_end.is_some() {
                    break;
                }
                return Err(e);
            }
        }
    }

    let body = match hdr_end {
        Some(he) if he <= buf.len() => String::from_utf8_lossy(&buf[he..]).into_owned(),
        _ => String::from_utf8_lossy(&buf).into_owned(),
    };
    Ok((status, body))
}

fn tp_http_post_json(
    ip: Ipv4Addr,
    port: u16,
    host_hdr: &str,
    path: &str,
    body: &str,
) -> io::Result<(i32, String)> {
    let mut stream = tcp_connect_timeout(ip, port, 10)?;
    let req = format!(
        "POST {path} HTTP/1.1\r\n\
         Host: {host_hdr}\r\n\
         Content-Type: application/json; charset=UTF-8\r\n\
         Content-Length: {}\r\n\
         Connection: close\r\n\r\n\
         {body}",
        body.len()
    );
    stream.write_all(req.as_bytes())?;
    recv_http_response(&mut stream)
}

/// Loose key extractor matching `zmesh_upgrade_main.c`'s `json_get_int` (handles quoted or numeric ints).
fn loose_json_get_int(js: &str, key: &str) -> Option<i32> {
    let pat = format!("\"{key}\"");
    let pos = js.find(&pat)?;
    let rest = &js[pos + pat.len()..];
    let rest = rest.trim_start_matches([' ', '\t', ':']);
    let rest = rest.strip_prefix('"').unwrap_or(rest);
    let mut end = 0usize;
    let bytes = rest.as_bytes();
    if end < bytes.len() && (bytes[end] == b'-' || bytes[end] == b'+') {
        end += 1;
    }
    while end < bytes.len() && bytes[end].is_ascii_digit() {
        end += 1;
    }
    if end == 0 {
        return None;
    }
    rest[..end].parse::<i32>().ok()
}

/// Loose string extractor matching `zmesh_upgrade_main.c`'s `json_get_str` (unescapes `\/`, `\"`, `\\`).
fn loose_json_get_str(js: &str, key: &str) -> Option<String> {
    let pat = format!("\"{key}\"");
    let pos = js.find(&pat)?;
    let rest = &js[pos + pat.len()..];
    let rest = rest.trim_start_matches([' ', '\t', ':']);
    let rest = rest.strip_prefix('"')?;
    let mut out = String::new();
    let mut chars = rest.chars();
    while let Some(c) = chars.next() {
        if c == '"' {
            break;
        }
        if c == '\\' {
            if let Some(esc) = chars.next() {
                if esc == '/' || esc == '"' || esc == '\\' {
                    out.push(esc);
                }
            }
        } else {
            out.push(c);
        }
    }
    if out.is_empty() {
        None
    } else {
        Some(out)
    }
}

fn tp_upgrade_err_desc(code: i32) -> &'static str {
    match code {
        0 => "固件校验通过，节点正在刷写并重启",
        -40202 | -40203 | -40210 => "固件文件格式无效或参数错误",
        -50105..=-50101 => "固件校验失败（机型不匹配、文件损坏或非官方固件）",
        -40401 => "节点登录会话失效，请重试",
        _ => "节点拒绝该固件包（请核对固件型号与硬件版本）",
    }
}

fn read_and_unlink_pass(pass_file: Option<&str>) -> Vec<u8> {
    let mut raw = Vec::new();
    if let Some(pf) = pass_file.filter(|s| !s.is_empty()) {
        if let Ok(mut f) = File::open(pf) {
            let mut buf = [0u8; 128];
            if let Ok(n) = f.read(&mut buf) {
                raw.extend_from_slice(&buf[..n]);
                zeroize_slice(&mut buf);
                while matches!(raw.last(), Some(b'\n' | b'\r')) {
                    raw.pop();
                }
            }
        }
        let _ = fs::remove_file(pf);
    }
    raw
}

fn cleanup_fw(dry_run: bool, fw_path: Option<&str>) {
    if !dry_run {
        if let Some(p) = fw_path {
            let _ = fs::remove_file(p);
        }
    }
}

pub fn run_tp_upgrade(
    node_id: &str,
    ip_spec: &str,
    fw_path: Option<&str>,
    state_path: &str,
    pass_file: Option<&str>,
    dry_run: bool,
) -> i32 {
    let mut plain_pwd = read_and_unlink_pass(pass_file);
    let mut enc_pwd_bytes = if !plain_pwd.is_empty() {
        let s = String::from_utf8_lossy(&plain_pwd);
        tp_org_auth_pwd(&s).into_bytes()
    } else {
        TP_DEFAULT_ENC_PWD.as_bytes().to_vec()
    };

    let ret = run_tp_upgrade_inner(
        node_id,
        ip_spec,
        fw_path,
        state_path,
        !plain_pwd.is_empty(),
        &enc_pwd_bytes,
        dry_run,
    );

    zeroize_slice(&mut plain_pwd);
    zeroize_slice(&mut enc_pwd_bytes);
    ret
}

fn run_tp_upgrade_inner(
    node_id: &str,
    ip_spec: &str,
    fw_path: Option<&str>,
    state_path: &str,
    has_plain_pwd: bool,
    enc_pwd_bytes: &[u8],
    dry_run: bool,
) -> i32 {
    let total_bytes: u64 = if !dry_run {
        let meta = fw_path.and_then(|p| fs::metadata(p).ok());
        match meta {
            Some(m) if m.is_file() && m.len() >= 65_536 => m.len(),
            _ => {
                write_state(
                    state_path,
                    node_id,
                    "tplink-easymesh",
                    "error",
                    false,
                    false,
                    0,
                    0,
                    0,
                    0,
                    "",
                    "上传的固件文件不存在或体积过小",
                );
                cleanup_fw(dry_run, fw_path);
                return 1;
            }
        }
    } else {
        0
    };

    let Ok((ip, port, host_hdr)) = parse_ip_port(ip_spec) else {
        write_state(
            state_path,
            node_id,
            "tplink-easymesh",
            "error",
            false,
            false,
            0,
            0,
            total_bytes,
            0,
            "",
            "无法连接 TP-Link 节点 HTTP(80) 接口，请检查节点是否在线",
        );
        cleanup_fw(dry_run, fw_path);
        return 1;
    };

    write_state(
        state_path,
        node_id,
        "tplink-easymesh",
        "auth",
        true,
        false,
        5,
        0,
        total_bytes,
        0,
        "正在连接节点并认证升级通道...",
        "",
    );

    let enc_pwd = String::from_utf8_lossy(enc_pwd_bytes);
    let login_body = format!("{{\"method\":\"do\",\"login\":{{\"password\":\"{enc_pwd}\"}}}}");
    let Ok((mut http_status, mut body)) = tp_http_post_json(ip, port, &host_hdr, "/", &login_body)
    else {
        write_state(
            state_path,
            node_id,
            "tplink-easymesh",
            "error",
            false,
            false,
            0,
            0,
            total_bytes,
            0,
            "",
            "无法连接 TP-Link 节点 HTTP(80) 接口，请检查节点是否在线",
        );
        cleanup_fw(dry_run, fw_path);
        return 1;
    };

    let mut stok = loose_json_get_str(&body, "stok");
    if stok.is_none()
        && !has_plain_pwd
        && loose_json_get_int(&body, "code") == Some(-40405)
    {
        let set_body = format!(
            "{{\"method\":\"do\",\"set_password\":{{\"password\":\"{TP_DEFAULT_ENC_PWD}\"}}}}"
        );
        if let Ok((st2, b2)) = tp_http_post_json(ip, port, &host_hdr, "/", &set_body) {
            http_status = st2;
            body = b2;
            stok = loose_json_get_str(&body, "stok");
        }
    }

    let Some(stok) = stok else {
        let msg = if has_plain_pwd {
            format!("TP-Link 节点管理密码认证失败（HTTP {http_status}），请核对密码")
        } else {
            format!(
                "节点已设置独立管理密码（HTTP {http_status}），请在弹窗中填写管理密码后重试"
            )
        };
        write_state(
            state_path,
            node_id,
            "tplink-easymesh",
            "error",
            false,
            false,
            0,
            0,
            total_bytes,
            0,
            "",
            &msg,
        );
        cleanup_fw(dry_run, fw_path);
        return 1;
    };

    write_state(
        state_path,
        node_id,
        "tplink-easymesh",
        "request_url",
        true,
        false,
        12,
        0,
        total_bytes,
        0,
        "认证通过，正在申请节点固件上传通道...",
        "",
    );

    let ds_path = format!("/stok={stok}/ds");
    let ds_body = "{\"system\":{\"firmware_upgrade\":{\"type\":\"0\"}},\"method\":\"do\"}";
    let Ok((_st, ds_resp)) = tp_http_post_json(ip, port, &host_hdr, &ds_path, ds_body) else {
        write_state(
            state_path,
            node_id,
            "tplink-easymesh",
            "error",
            false,
            false,
            0,
            0,
            total_bytes,
            0,
            "",
            "申请节点固件上传通道失败（连接中断）",
        );
        cleanup_fw(dry_run, fw_path);
        return 1;
    };

    let err_code = loose_json_get_int(&ds_resp, "error_code").unwrap_or(-1);
    let upg_url = loose_json_get_str(&ds_resp, "url");
    let Some(upg_url) = upg_url.filter(|u| err_code == 0 && u.starts_with('/')) else {
        let msg = format!("节点拒绝开启固件上传通道 (error_code={err_code})");
        write_state(
            state_path,
            node_id,
            "tplink-easymesh",
            "error",
            false,
            false,
            0,
            0,
            total_bytes,
            0,
            "",
            &msg,
        );
        cleanup_fw(dry_run, fw_path);
        return 1;
    };

    if dry_run {
        let msg = format!("探针校验通过：已获取上传通道 {upg_url}（未刷写）");
        write_state(
            state_path,
            node_id,
            "tplink-easymesh",
            "done",
            false,
            true,
            100,
            0,
            0,
            0,
            &msg,
            "",
        );
        return 0;
    }

    let fw_path = fw_path.unwrap_or("");
    let part_hdr = format!(
        "--{UPGRADE_BOUNDARY}\r\n\
         Content-Disposition: form-data; name=\"fileName\"; filename=\"firmware.bin\"\r\n\
         Content-Type: application/octet-stream\r\n\r\n"
    );
    let part_ftr = format!("\r\n--{UPGRADE_BOUNDARY}--\r\n");
    let content_len = part_hdr.len() as u64 + total_bytes + part_ftr.len() as u64;
    let http_hdr = format!(
        "POST /stok={stok}{upg_url} HTTP/1.1\r\n\
         Host: {host_hdr}\r\n\
         Content-Type: multipart/form-data; boundary={UPGRADE_BOUNDARY}\r\n\
         Content-Length: {content_len}\r\n\
         Connection: close\r\n\r\n"
    );

    let Ok(mut stream) = tcp_connect_timeout(ip, port, 15) else {
        write_state(
            state_path,
            node_id,
            "tplink-easymesh",
            "error",
            false,
            false,
            0,
            0,
            total_bytes,
            0,
            "",
            "建立固件上传连接失败",
        );
        let _ = fs::remove_file(fw_path);
        return 1;
    };
    let long_to = Some(Duration::from_secs(90));
    let _ = stream.set_write_timeout(long_to);
    let _ = stream.set_read_timeout(long_to);

    let Ok(mut fp) = File::open(fw_path) else {
        write_state(
            state_path,
            node_id,
            "tplink-easymesh",
            "error",
            false,
            false,
            0,
            0,
            total_bytes,
            0,
            "",
            "打开暂存固件文件失败",
        );
        let _ = fs::remove_file(fw_path);
        return 1;
    };

    write_state(
        state_path,
        node_id,
        "tplink-easymesh",
        "uploading",
        true,
        false,
        15,
        0,
        total_bytes,
        0,
        "正在向节点传输固件...",
        "",
    );

    let mut io_ok = stream.write_all(http_hdr.as_bytes()).is_ok()
        && stream.write_all(part_hdr.as_bytes()).is_ok();
    let mut buf = vec![0u8; IO_CHUNK_SZ];
    let mut sent: u64 = 0;
    let mut last_pct: i32 = 15;

    while io_ok && sent < total_bytes {
        let want = (total_bytes - sent).min(IO_CHUNK_SZ as u64) as usize;
        match fp.read(&mut buf[..want]) {
            Ok(0) => break,
            Ok(nr) => {
                if stream.write_all(&buf[..nr]).is_err() {
                    io_ok = false;
                    break;
                }
                sent += nr as u64;
                let pct = (15 + ((sent * 75) / total_bytes.max(1)) as i32).min(90);
                if pct >= last_pct + 2 || sent == total_bytes {
                    last_pct = pct;
                    write_state(
                        state_path,
                        node_id,
                        "tplink-easymesh",
                        "uploading",
                        true,
                        false,
                        pct,
                        sent,
                        total_bytes,
                        0,
                        "正在向节点传输固件...",
                        "",
                    );
                }
            }
            Err(_) => {
                io_ok = false;
                break;
            }
        }
    }
    drop(fp);
    let _ = fs::remove_file(fw_path);

    if io_ok && stream.write_all(part_ftr.as_bytes()).is_err() {
        io_ok = false;
    }
    if !io_ok {
        write_state(
            state_path,
            node_id,
            "tplink-easymesh",
            "error",
            false,
            false,
            last_pct,
            sent,
            total_bytes,
            0,
            "",
            "向节点传输固件中断，请重试",
        );
        return 1;
    }

    write_state(
        state_path,
        node_id,
        "tplink-easymesh",
        "verifying",
        true,
        false,
        94,
        total_bytes,
        total_bytes,
        0,
        "固件已传完，等待节点校验包头与签名...",
        "",
    );

    let Ok((final_status, final_body)) = recv_http_response(&mut stream) else {
        write_state(
            state_path,
            node_id,
            "tplink-easymesh",
            "error",
            false,
            false,
            94,
            total_bytes,
            total_bytes,
            0,
            "",
            "等待节点校验响应超时",
        );
        return 1;
    };

    let final_err = loose_json_get_int(&final_body, "error_code");
    let mut wait_time = loose_json_get_int(&final_body, "wait_time").unwrap_or(120);
    if !(30..=600).contains(&wait_time) {
        wait_time = 120;
    }

    if final_err == Some(0) {
        let msg = format!(
            "节点已校验通过并开始写入固件，预计约 {wait_time} 秒后重启上线，请勿断电"
        );
        write_state(
            state_path,
            node_id,
            "tplink-easymesh",
            "flashing",
            false,
            true,
            100,
            total_bytes,
            total_bytes,
            wait_time,
            &msg,
            "",
        );
        return 0;
    }

    let err_msg = match final_err {
        Some(ec) => format!("{} (error_code={ec})", tp_upgrade_err_desc(ec)),
        None => format!("节点返回未知响应 (HTTP {final_status})"),
    };
    write_state(
        state_path,
        node_id,
        "tplink-easymesh",
        "error",
        false,
        false,
        94,
        total_bytes,
        total_bytes,
        0,
        "",
        &err_msg,
    );
    1
}

/// Ephemeral one-shot HTTP/1.1 file server for ZMesh Agent sysupgrade pull.
pub fn run_serve_once(
    bind_ip: &str,
    port: u16,
    token: &str,
    fw_path: &str,
    timeout_sec: i32,
) -> i32 {
    let Ok(meta) = fs::metadata(fw_path) else {
        return 1;
    };
    if !meta.is_file() {
        return 1;
    }
    let file_len = meta.len();

    let ip = if bind_ip.is_empty() || bind_ip == "0.0.0.0" {
        Ipv4Addr::UNSPECIFIED
    } else {
        bind_ip.parse::<Ipv4Addr>().unwrap_or(Ipv4Addr::UNSPECIFIED)
    };
    let Ok(listener) = TcpListener::bind(SocketAddr::new(IpAddr::V4(ip), port)) else {
        return 1;
    };
    let _ = listener.set_nonblocking(true);

    let expect_prefix = format!("GET /fw/{token} ");
    let ttl = if (1..=300).contains(&timeout_sec) {
        timeout_sec as u64
    } else {
        90
    };
    let deadline = Instant::now() + Duration::from_secs(ttl);
    let mut served = false;
    let mut req_buf = [0u8; 1024];

    while !served {
        let now = Instant::now();
        if now >= deadline {
            break;
        }
        let rem_ms = deadline
            .saturating_duration_since(now)
            .as_millis()
            .min(i32::MAX as u128) as i32;
        let mut pfd = pollfd {
            fd: listener.as_raw_fd(),
            events: POLLIN,
            revents: 0,
        };
        let rc = unsafe { poll(&mut pfd, 1, rem_ms.max(1)) };
        if rc <= 0 {
            if rc < 0 && io::Error::last_os_error().raw_os_error() == Some(libc_eintr()) {
                continue;
            }
            break;
        }

        let Ok((mut stream, _)) = listener.accept() else {
            continue;
        };
        let _ = stream.set_nonblocking(false);
        let cto = Some(Duration::from_secs(30));
        let _ = stream.set_read_timeout(cto);
        let _ = stream.set_write_timeout(cto);

        if let Ok(nr) = stream.read(&mut req_buf) {
            if nr > 0 {
                let req = String::from_utf8_lossy(&req_buf[..nr]);
                if req.starts_with(&expect_prefix) {
                    if let Ok(mut fp) = File::open(fw_path) {
                        let hdr = format!(
                            "HTTP/1.1 200 OK\r\n\
                             Content-Type: application/octet-stream\r\n\
                             Content-Length: {file_len}\r\n\
                             Connection: close\r\n\r\n"
                        );
                        if stream.write_all(hdr.as_bytes()).is_ok() {
                            let mut chunk = vec![0u8; IO_CHUNK_SZ];
                            let mut send_ok = true;
                            loop {
                                match fp.read(&mut chunk) {
                                    Ok(0) => break,
                                    Ok(r) => {
                                        if stream.write_all(&chunk[..r]).is_err() {
                                            send_ok = false;
                                            break;
                                        }
                                    }
                                    Err(_) => {
                                        send_ok = false;
                                        break;
                                    }
                                }
                            }
                            if send_ok {
                                served = true;
                            }
                        }
                    }
                } else {
                    let _ = stream.write_all(
                        b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                    );
                }
            }
        }
    }

    drop(listener);
    let _ = fs::remove_file(fw_path);
    if served {
        0
    } else {
        1
    }
}

fn libc_eintr() -> i32 {
    4
}

/// Entrypoint for `zmesh-upgrade` multicall applet.
pub fn run_upgrade(args: &[String]) -> i32 {
    unsafe {
        signal(SIGPIPE, SIG_IGN);
    }
    if args.len() < 2 {
        eprint!("{UPGRADE_USAGE}");
        return 2;
    }
    match args[1].as_str() {
        "-h" | "--help" => {
            print!("{UPGRADE_USAGE}");
            0
        }
        "tp" if args.len() >= 6 => {
            let pass_file = args.get(6).map(String::as_str);
            run_tp_upgrade(&args[2], &args[3], Some(&args[4]), &args[5], pass_file, false)
        }
        "tp-check" if args.len() >= 5 => {
            let pass_file = args.get(5).map(String::as_str);
            run_tp_upgrade(&args[2], &args[3], None, &args[4], pass_file, true)
        }
        "serve" if args.len() >= 7 => {
            let port = args[3].parse::<u16>().unwrap_or(0);
            let timeout = args[6].parse::<i32>().unwrap_or(90);
            run_serve_once(&args[2], port, &args[4], &args[5], timeout)
        }
        _ => {
            eprint!("{UPGRADE_USAGE}");
            2
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::thread;

    use ferro_common::json::JsonValue;

    fn sv(xs: &[&str]) -> Vec<String> {
        xs.iter().map(|s| (*s).to_string()).collect()
    }

    #[test]
    fn upgrade_help_and_invalid_args() {
        assert_eq!(run_upgrade(&sv(&["zmesh-upgrade", "--help"])), 0);
        assert_eq!(run_upgrade(&sv(&["zmesh-upgrade", "-h"])), 0);
        assert_eq!(run_upgrade(&sv(&["zmesh-upgrade"])), 2);
        assert_eq!(run_upgrade(&sv(&["zmesh-upgrade", "bogus"])), 2);
    }

    #[test]
    fn tp_org_auth_pwd_matches_dictionary_and_default_vector() {
        assert_eq!(TP_ORG_DICT.len(), 255);
        // Factory default empty/short password obfuscation check:
        // "123456" -> deterministic 15-char TP-Link orgAuthPwd
        let enc = tp_org_auth_pwd("123456");
        assert_eq!(enc.len(), TP_ORG_KEY.len());
        // Verify exact formula byte-by-byte
        let a = b"123456";
        let b = TP_ORG_KEY.as_bytes();
        let d = TP_ORG_DICT.as_bytes();
        for i in 0..b.len() {
            let k = if i < a.len() { a[i] as usize } else { 187 };
            let l = b[i] as usize;
            assert_eq!(enc.as_bytes()[i], d[(k ^ l) % 255]);
        }
        // Known TP-Link default admin password "admin" produces 15-char string
        assert_eq!(tp_org_auth_pwd("admin").len(), 15);
    }

    fn read_http_req(stream: &mut TcpStream) -> (String, Vec<u8>) {
        let mut data = Vec::new();
        let mut tmp = [0u8; 4096];
        let mut hdr_end: Option<usize> = None;
        let mut cl: usize = 0;
        loop {
            let n = stream.read(&mut tmp).unwrap_or(0);
            if n == 0 {
                break;
            }
            data.extend_from_slice(&tmp[..n]);
            if hdr_end.is_none() {
                if let Some(pos) = find_subslice(&data, b"\r\n\r\n") {
                    hdr_end = Some(pos + 4);
                    let hdr = String::from_utf8_lossy(&data[..pos]);
                    cl = find_header_content_length(&hdr).unwrap_or(0);
                }
            }
            if let Some(he) = hdr_end {
                if data.len().saturating_sub(he) >= cl {
                    break;
                }
            }
        }
        let he = hdr_end.unwrap_or(data.len());
        let hdr = String::from_utf8_lossy(&data[..he]).into_owned();
        let body = data[he..].to_vec();
        (hdr, body)
    }

    #[test]
    fn tp_upgrade_full_flow_with_40405_set_password_and_multipart_stream() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();

        let dir = std::env::temp_dir().join(format!(
            "ferro-mesh-upg-tp-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();

        let fw_path = dir.join("fw.bin");
        let state_path = dir.join("state.json");
        let fw_bytes = vec![0x5Au8; 70_000]; // >= 65536 bytes
        fs::write(&fw_path, &fw_bytes).unwrap();

        let srv = thread::spawn(move || {
            // 1. login -> -40405 (unset password)
            let (mut s1, _) = listener.accept().unwrap();
            let (_h1, b1) = read_http_req(&mut s1);
            assert!(String::from_utf8_lossy(&b1).contains(TP_DEFAULT_ENC_PWD));
            let r1 = "{\"error_code\":-40401,\"data\":{\"code\":-40405}}";
            let _ = write!(
                s1,
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{r1}",
                r1.len()
            );

            // 2. set_password -> stok
            let (mut s2, _) = listener.accept().unwrap();
            let (_h2, b2) = read_http_req(&mut s2);
            assert!(String::from_utf8_lossy(&b2).contains("set_password"));
            let r2 = "{\"error_code\":0,\"stok\":\"abc123stok\"}";
            let _ = write!(
                s2,
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{r2}",
                r2.len()
            );

            // 3. /stok=abc123stok/ds -> firmware_upgrade url
            let (mut s3, _) = listener.accept().unwrap();
            let (h3, _b3) = read_http_req(&mut s3);
            assert!(h3.starts_with("POST /stok=abc123stok/ds HTTP/1.1"));
            let r3 = "{\"error_code\":0,\"url\":\"\\/upload\\/fw\"}";
            let _ = write!(
                s3,
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{r3}",
                r3.len()
            );

            // 4. multipart upload to /stok=abc123stok/upload/fw
            let (mut s4, _) = listener.accept().unwrap();
            let (h4, b4) = read_http_req(&mut s4);
            assert!(h4.starts_with("POST /stok=abc123stok/upload/fw HTTP/1.1"));
            assert!(b4.len() > 70_000);
            let r4 = "{\"error_code\":0,\"wait_time\":95}";
            let _ = write!(
                s4,
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{r4}",
                r4.len()
            );
        });

        let ip_port = format!("127.0.0.1:{port}");
        let rc = run_upgrade(&sv(&[
            "zmesh-upgrade",
            "tp",
            "node-tp-1",
            &ip_port,
            &fw_path.display().to_string(),
            &state_path.display().to_string(),
        ]));
        assert_eq!(rc, 0);
        srv.join().unwrap();

        // Firmware temp file must be unlinked after upload
        assert!(!fw_path.exists());
        let st_str = fs::read_to_string(&state_path).unwrap();
        let st = JsonValue::parse(st_str.trim()).unwrap();
        assert_eq!(st.get_str("node_id"), Some("node-tp-1"));
        assert_eq!(st.get_str("stage"), Some("flashing"));
        assert_eq!(st.get_bool("ok"), Some(true));
        assert_eq!(st.get_i64("progress"), Some(100));
        assert_eq!(st.get_i64("wait_time"), Some(95));
        assert_eq!(st.get_i64("sent_bytes"), Some(70_000));

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn serve_once_rejects_bad_token_serves_valid_token_and_unlinks() {
        // Reserve an ephemeral port then hand it to `serve`
        let probe = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = probe.local_addr().unwrap().port();
        drop(probe);

        let dir = std::env::temp_dir().join(format!(
            "ferro-mesh-upg-serve-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let fw_path = dir.join("sysupgrade.bin");
        let payload = b"FERRO_TEST_FIRMWARE_IMAGE_BYTES";
        fs::write(&fw_path, payload).unwrap();

        let fw_str = fw_path.display().to_string();
        let srv = thread::spawn(move || {
            run_serve_once("127.0.0.1", port, "tok999", &fw_str, 5)
        });

        // Wait briefly for listener bind
        let mut s_bad = None;
        for _ in 0..50 {
            if let Ok(s) = TcpStream::connect(("127.0.0.1", port)) {
                s_bad = Some(s);
                break;
            }
            thread::sleep(Duration::from_millis(10));
        }
        let mut s_bad = s_bad.expect("server should bind");
        s_bad
            .write_all(b"GET /fw/wrong HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n")
            .unwrap();
        let (st_bad, _) = recv_http_response(&mut s_bad).unwrap();
        assert_eq!(st_bad, 403);

        let mut s_ok = TcpStream::connect(("127.0.0.1", port)).unwrap();
        s_ok.write_all(b"GET /fw/tok999 HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n")
            .unwrap();
        let (st_ok, body_ok) = recv_http_response(&mut s_ok).unwrap();
        assert_eq!(st_ok, 200);
        assert_eq!(body_ok.as_bytes(), payload);

        assert_eq!(srv.join().unwrap(), 0);
        assert!(!fw_path.exists());
        let _ = fs::remove_dir_all(&dir);
    }
}
