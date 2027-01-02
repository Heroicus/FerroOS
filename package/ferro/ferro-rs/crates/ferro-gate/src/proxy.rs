// SPDX-License-Identifier: GPL-2.0-only
//! Bounded HTTP/1.1 + WebSocket reverse proxy, static root confinement & backend health probes.

use std::fs::{self, File};
use std::io::{self, Read, Write};
use std::net::{Shutdown, SocketAddr, TcpStream, ToSocketAddrs};
use std::path::Path;
use std::sync::{mpsc, Arc};
use std::time::{Duration, Instant};

use ferro_sys::libc_ffi::monotonic_ms;

use crate::config::{DefaultAction, GateConfig, ListenerConfig, SiteConfig, SiteMode};
use crate::metrics::MetricsHub;
use crate::sni_mux::relay_bidirectional;
use crate::tls_dyn::TlsStream;
use crate::waf::{WafDecision, WafEngine};

const MAX_HEADER_BYTES: usize = 16 * 1024;
const MAX_HEADERS_COUNT: usize = 100;
const MAX_KEEPALIVE_REQS: usize = 64;
const MAX_CHUNK_SIZE: u64 = 64 * 1024 * 1024;
const COPY_BUF_LEN: usize = 8192;
const UPSTREAM_CONNECT_TIMEOUT: Duration = Duration::from_secs(3);
const UPSTREAM_IO_TIMEOUT: Duration = Duration::from_secs(30);
const HEALTH_PROBE_TIMEOUT: Duration = Duration::from_secs(2);
const CLIENT_KEEPALIVE_TIMEOUT: Duration = Duration::from_secs(15);
const HEADER_TOTAL_DEADLINE_MS: u64 = 15_000;
const WEBSOCKET_IDLE_TIMEOUT: Duration = Duration::from_secs(120);

/// Unified client stream abstraction implemented by both plain `TcpStream` and `TlsStream`.
pub trait ProxyStream: Read + Write {
    fn is_tls(&self) -> bool;
    fn set_read_timeout(&self, dur: Option<Duration>) -> io::Result<()>;
    fn set_write_timeout(&self, dur: Option<Duration>) -> io::Result<()>;
    fn shutdown_write(&mut self);
    fn relay_upgrade(
        &mut self,
        upstream: TcpStream,
        initial_to_client: &[u8],
        on_bytes: Arc<dyn Fn(u64, u64) + Send + Sync>,
    ) -> io::Result<(u64, u64)>;
}

impl ProxyStream for TcpStream {
    fn is_tls(&self) -> bool {
        false
    }

    fn set_read_timeout(&self, dur: Option<Duration>) -> io::Result<()> {
        TcpStream::set_read_timeout(self, dur)
    }

    fn set_write_timeout(&self, dur: Option<Duration>) -> io::Result<()> {
        TcpStream::set_write_timeout(self, dur)
    }

    fn shutdown_write(&mut self) {
        let _ = self.shutdown(Shutdown::Write);
    }

    fn relay_upgrade(
        &mut self,
        upstream: TcpStream,
        initial_to_client: &[u8],
        on_bytes: Arc<dyn Fn(u64, u64) + Send + Sync>,
    ) -> io::Result<(u64, u64)> {
        let mut init_tx = 0u64;
        if !initial_to_client.is_empty() {
            self.write_all(initial_to_client)?;
            init_tx = initial_to_client.len() as u64;
            on_bytes(0, init_tx);
        }
        let client_dup = self.try_clone()?;
        let cb = on_bytes.clone();
        let (rx, tx) = relay_bidirectional(client_dup, upstream, move |r, t| cb(r, t))?;
        Ok((rx, tx.saturating_add(init_tx)))
    }
}

impl ProxyStream for TlsStream {
    fn is_tls(&self) -> bool {
        true
    }

    fn set_read_timeout(&self, dur: Option<Duration>) -> io::Result<()> {
        TlsStream::set_read_timeout(self, dur)
    }

    fn set_write_timeout(&self, dur: Option<Duration>) -> io::Result<()> {
        TlsStream::set_write_timeout(self, dur)
    }

    fn shutdown_write(&mut self) {
        TlsStream::shutdown_write(self);
    }

    fn relay_upgrade(
        &mut self,
        upstream: TcpStream,
        initial_to_client: &[u8],
        on_bytes: Arc<dyn Fn(u64, u64) + Send + Sync>,
    ) -> io::Result<(u64, u64)> {
        self.relay_with_tcp(
            upstream,
            initial_to_client,
            WEBSOCKET_IDLE_TIMEOUT,
            &|r, t| on_bytes(r, t),
        )
    }
}

/// Normalize an HTTP `Host` header or SNI value: strip `:port`, lowercase, strip trailing dot.
pub fn normalize_host(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return String::new();
    }
    let host_only = if let Some(rest) = trimmed.strip_prefix('[') {
        // Bracketed IPv6 literal, e.g. `[::1]:8443` or `[::1]`
        if let Some((ip, _)) = rest.split_once(']') {
            ip
        } else {
            trimmed
        }
    } else if let Some((h, port_s)) = trimmed.rsplit_once(':') {
        // Strip `:port` only if suffix is all digits and host doesn't contain `:` (bare IPv6).
        if !h.contains(':') && !port_s.is_empty() && port_s.bytes().all(|b| b.is_ascii_digit()) {
            h
        } else {
            trimmed
        }
    } else {
        trimmed
    };
    host_only.trim_end_matches('.').to_ascii_lowercase()
}

/// Host matching rank:
/// - `Some((3, host.len()))`: exact domain match
/// - `Some((2, suffix.len()))`: wildcard `*.domain` match (longer suffix wins)
/// - `Some((1, 0))`: catch-all `*`
/// - `None`: no match
fn match_domain_list(domains: &[String], norm_host: &str) -> Option<(u8, usize)> {
    let mut best: Option<(u8, usize)> = None;
    for raw in domains {
        let pat = raw.trim().trim_end_matches('.').to_ascii_lowercase();
        if pat.is_empty() {
            continue;
        }
        let candidate = if pat == "*" {
            Some((1u8, 0usize))
        } else if let Some(base) = pat.strip_prefix("*.") {
            let dot_base = format!(".{base}");
            if !norm_host.is_empty()
                && norm_host.len() > dot_base.len()
                && norm_host.ends_with(&dot_base)
            {
                Some((2u8, dot_base.len()))
            } else {
                None
            }
        } else if !norm_host.is_empty() && norm_host == pat {
            Some((3u8, pat.len()))
        } else {
            None
        };
        if let Some(c) = candidate {
            if best.map(|b| c > b).unwrap_or(true) {
                best = Some(c);
            }
        }
    }
    best
}

/// Match `path` against `path_prefix` respecting `/` segment boundaries.
/// Returns matched prefix length on hit.
fn match_path_prefix(path: &str, path_prefix: &str) -> Option<usize> {
    let req_path = path.split('?').next().unwrap_or(path);
    let pfx = path_prefix.trim();
    if pfx.is_empty() || pfx == "/" {
        return if req_path.starts_with('/') {
            Some(1)
        } else {
            None
        };
    }
    let clean = pfx.trim_end_matches('/');
    if req_path == clean {
        return Some(clean.len());
    }
    if req_path.starts_with(clean) && req_path.as_bytes().get(clean.len()) == Some(&b'/') {
        return Some(clean.len());
    }
    None
}

/// Route an HTTP request to the highest-precedence enabled non-passthrough `SiteConfig`.
/// Precedence: exact domain > longest `*.wildcard` > `*`, then longest `path_prefix` (segment boundary).
pub fn match_site<'a>(
    sites: &'a [SiteConfig],
    listener_id: &str,
    host: &str,
    path: &str,
) -> Option<&'a SiteConfig> {
    let norm_host = normalize_host(host);
    let mut best_site: Option<&'a SiteConfig> = None;
    let mut best_score: (u8, usize, usize) = (0, 0, 0);

    for s in sites {
        if !s.enabled || s.mode == SiteMode::TlsPassthrough {
            continue;
        }
        if !s.listener_id.is_empty() && s.listener_id != listener_id {
            continue;
        }
        let Some((host_rank, host_len)) = match_domain_list(&s.domains, &norm_host) else {
            continue;
        };
        let Some(prefix_len) = match_path_prefix(path, &s.path_prefix) else {
            continue;
        };
        let score = (host_rank, host_len, prefix_len);
        if best_site.is_none() || score > best_score {
            best_score = score;
            best_site = Some(s);
        }
    }
    best_site
}

/// Match a `SiteMode::TlsPassthrough` rule for a peeked TLS SNI on `listener_id`.
pub fn match_tls_passthrough_site<'a>(
    sites: &'a [SiteConfig],
    listener_id: &str,
    sni: &str,
) -> Option<&'a SiteConfig> {
    let norm_host = normalize_host(sni);
    let mut best_site: Option<&'a SiteConfig> = None;
    let mut best_score: (u8, usize) = (0, 0);

    for s in sites {
        if !s.enabled || s.mode != SiteMode::TlsPassthrough {
            continue;
        }
        if !s.listener_id.is_empty() && s.listener_id != listener_id {
            continue;
        }
        let Some(score) = match_domain_list(&s.domains, &norm_host) else {
            continue;
        };
        if best_site.is_none() || score > best_score {
            best_score = score;
            best_site = Some(s);
        }
    }
    best_site
}

#[derive(Debug, Clone)]
pub struct ParsedUpstream {
    pub is_https: bool,
    pub host: String,
    pub port: u16,
    pub host_header: String,
    pub base_path: String,
}

impl ParsedUpstream {
    pub fn socket_target(&self) -> String {
        if self.host.contains(':') && !self.host.starts_with('[') {
            format!("[{}]:{}", self.host, self.port)
        } else {
            format!("{}:{}", self.host, self.port)
        }
    }
}

pub fn parse_upstream_url(url: &str) -> Option<ParsedUpstream> {
    let t = url.trim();
    let (is_https, default_port, rest) = if let Some(r) = t.strip_prefix("http://") {
        (false, 80u16, r)
    } else if let Some(r) = t.strip_prefix("https://") {
        (true, 443u16, r)
    } else if let Some(r) = t.strip_prefix("tcp://") {
        (false, 80u16, r)
    } else if let Some(r) = t.strip_prefix("tls://") {
        (true, 443u16, r)
    } else {
        (false, 80u16, t)
    };

    let (authority, base_path) = match rest.find('/') {
        Some(idx) => (&rest[..idx], rest[idx..].trim_end_matches('/').to_string()),
        None => (rest, String::new()),
    };
    if authority.is_empty() {
        return None;
    }

    let (host, port) = if let Some(v6) = authority.strip_prefix('[') {
        let (ip, after) = v6.split_once(']')?;
        let port = if let Some(p) = after.strip_prefix(':') {
            p.parse::<u16>().ok()?
        } else if after.is_empty() {
            default_port
        } else {
            return None;
        };
        (ip.to_string(), port)
    } else if let Some((h, p)) = authority.rsplit_once(':') {
        if h.contains(':') {
            (authority.to_string(), default_port)
        } else {
            (h.to_string(), p.parse::<u16>().ok()?)
        }
    } else {
        (authority.to_string(), default_port)
    };

    if host.is_empty() || port == 0 {
        return None;
    }

    let host_header = if (is_https && port == 443) || (!is_https && port == 80) {
        if host.contains(':') {
            format!("[{host}]")
        } else {
            host.clone()
        }
    } else if host.contains(':') {
        format!("[{host}]:{port}")
    } else {
        format!("{host}:{port}")
    };

    Some(ParsedUpstream {
        is_https,
        host,
        port,
        host_header,
        base_path,
    })
}

fn resolve_socket_addrs_with_deadline(
    target: &str,
    deadline: Instant,
) -> io::Result<Vec<SocketAddr>> {
    if let Ok(sa) = target.parse::<SocketAddr>() {
        return Ok(vec![sa]);
    }
    let rem = deadline.saturating_duration_since(Instant::now());
    if rem.is_zero() {
        return Err(io::Error::new(
            io::ErrorKind::TimedOut,
            format!("timed out resolving {target}"),
        ));
    }
    let target_owned = target.to_string();
    let (tx, rx) = mpsc::sync_channel(1);
    std::thread::Builder::new()
        .name("fg-dns".to_string())
        .stack_size(64 * 1024)
        .spawn(move || {
            let res = target_owned
                .to_socket_addrs()
                .map(|it| it.collect::<Vec<_>>());
            let _ = tx.send(res);
        })
        .map_err(|e| {
            io::Error::new(
                io::ErrorKind::Other,
                format!("failed spawning DNS resolver for {target}: {e}"),
            )
        })?;
    match rx.recv_timeout(rem) {
        Ok(res) => res,
        Err(mpsc::RecvTimeoutError::Timeout) => Err(io::Error::new(
            io::ErrorKind::TimedOut,
            format!("DNS resolution timed out for {target}"),
        )),
        Err(mpsc::RecvTimeoutError::Disconnected) => Err(io::Error::new(
            io::ErrorKind::AddrNotAvailable,
            format!("DNS resolver aborted for {target}"),
        )),
    }
}

pub fn connect_tcp_timeout(target: &str, timeout: Duration) -> io::Result<TcpStream> {
    let deadline = Instant::now() + timeout.max(Duration::from_millis(1));
    let addrs = resolve_socket_addrs_with_deadline(target, deadline)?;
    if addrs.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::AddrNotAvailable,
            format!("no resolved address for {target}"),
        ));
    }
    let mut last_err = io::Error::new(io::ErrorKind::ConnectionRefused, "connect failed");
    for addr in addrs {
        let rem = deadline.saturating_duration_since(Instant::now());
        if rem.is_zero() {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                format!("connect timed out for {target}"),
            ));
        }
        match TcpStream::connect_timeout(&addr, rem) {
            Ok(s) => {
                let _ = s.set_nodelay(true);
                return Ok(s);
            }
            Err(e) => last_err = e,
        }
    }
    Err(last_err)
}

/// Ordered failover candidate list: healthy primaries -> healthy backups -> remaining primaries -> remaining backups.
pub fn ordered_upstream_candidates<'a>(
    site: &'a SiteConfig,
    metrics: &MetricsHub,
) -> Vec<&'a String> {
    let mut out = Vec::with_capacity(site.upstreams.len() + site.backup_upstreams.len());
    for u in &site.upstreams {
        if metrics.is_upstream_healthy(&site.id, u) {
            out.push(u);
        }
    }
    for u in &site.backup_upstreams {
        if metrics.is_upstream_healthy(&site.id, u) {
            out.push(u);
        }
    }
    for u in &site.upstreams {
        if !metrics.is_upstream_healthy(&site.id, u) {
            out.push(u);
        }
    }
    for u in &site.backup_upstreams {
        if !metrics.is_upstream_healthy(&site.id, u) {
            out.push(u);
        }
    }
    out
}

/// Connect to the first reachable TCP/TLS-passthrough upstream with primary -> backup failover.
pub fn connect_passthrough_upstream(
    site: &SiteConfig,
    metrics: &MetricsHub,
) -> io::Result<(TcpStream, String)> {
    let candidates = ordered_upstream_candidates(site, metrics);
    let mut last_err = io::Error::new(io::ErrorKind::ConnectionRefused, "no upstreams configured");
    for u in candidates {
        let Some(parsed) = parse_upstream_url(u) else {
            continue;
        };
        let target = parsed.socket_target();
        match connect_tcp_timeout(&target, UPSTREAM_CONNECT_TIMEOUT) {
            Ok(stream) => {
                metrics.set_upstream_health(&site.id, u, true);
                return Ok((stream, u.clone()));
            }
            Err(e) => {
                metrics.set_upstream_health(&site.id, u, false);
                last_err = e;
            }
        }
    }
    Err(last_err)
}

/// Active TCP / HTTP backend health probe.
pub fn probe_upstream_health(url: &str, health_path: &str) -> bool {
    let Some(parsed) = parse_upstream_url(url) else {
        return false;
    };
    let Ok(mut stream) = connect_tcp_timeout(&parsed.socket_target(), HEALTH_PROBE_TIMEOUT) else {
        return false;
    };
    let hp = health_path.trim();
    if hp.is_empty() || parsed.is_https || url.starts_with("tcp://") || url.starts_with("tls://") {
        return true;
    }

    let _ = stream.set_read_timeout(Some(HEALTH_PROBE_TIMEOUT));
    let _ = stream.set_write_timeout(Some(HEALTH_PROBE_TIMEOUT));
    let path = if hp.starts_with('/') {
        hp.to_string()
    } else {
        format!("/{hp}")
    };
    let req = format!(
        "GET {path} HTTP/1.1\r\nHost: {}\r\nConnection: close\r\nUser-Agent: FerroGate-Health/1.0\r\n\r\n",
        parsed.host_header
    );
    if stream.write_all(req.as_bytes()).is_err() {
        return false;
    }
    let mut buf = [0u8; 256];
    let n = match stream.read(&mut buf) {
        Ok(n) if n > 0 => n,
        _ => return false,
    };
    let line = String::from_utf8_lossy(&buf[..n]);
    let first = line.lines().next().unwrap_or("");
    let status = first
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse::<u16>().ok())
        .unwrap_or(0);
    (200..=399).contains(&status)
}

#[derive(Debug)]
struct ParsedRequest {
    method: String,
    target: String,
    version: String,
    headers: Vec<(String, String)>,
    host: String,
    user_agent: Option<String>,
    content_length: Option<u64>,
    is_chunked: bool,
    wants_close: bool,
    upgrade_protocol: Option<String>,
    connection_tokens: Vec<String>,
    raw_header_len: usize,
}

enum HeadReadResult {
    Eof,
    Ok(ParsedRequest, Vec<u8>),
    TooLarge,
    BadRequest,
    IoErr,
}

fn find_header_end(buf: &[u8]) -> Option<usize> {
    buf.windows(4).position(|w| w == b"\r\n\r\n").map(|i| i + 4)
}

fn read_http_request_head<S: ProxyStream>(
    stream: &mut S,
    leftover: &mut Vec<u8>,
    total_deadline_ms: u64,
) -> HeadReadResult {
    let mut buf = std::mem::take(leftover);
    let mut tmp = [0u8; 4096];
    let deadline = monotonic_ms().saturating_add(total_deadline_ms.max(1));

    loop {
        if let Some(end) = find_header_end(&buf) {
            let head_bytes = &buf[..end];
            let rem = buf[end..].to_vec();
            return match parse_request_head(head_bytes) {
                Ok(req) => HeadReadResult::Ok(req, rem),
                Err(_) => HeadReadResult::BadRequest,
            };
        }
        if buf.len() >= MAX_HEADER_BYTES {
            return HeadReadResult::TooLarge;
        }
        let now = monotonic_ms();
        if now >= deadline {
            return HeadReadResult::IoErr;
        }
        let rem_ms = deadline.saturating_sub(now).max(1);
        let _ = stream.set_read_timeout(Some(Duration::from_millis(rem_ms)));

        let max_read = (MAX_HEADER_BYTES - buf.len()).min(tmp.len());
        match stream.read(&mut tmp[..max_read]) {
            Ok(0) => {
                if buf.is_empty() {
                    return HeadReadResult::Eof;
                }
                return HeadReadResult::BadRequest;
            }
            Ok(n) => buf.extend_from_slice(&tmp[..n]),
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(_) => return HeadReadResult::IoErr,
        }
    }
}

/// Strict RFC 9110 `Content-Length` parser: ASCII digits ONLY (rejects `+45`, whitespace, signs).
fn parse_strict_content_length(val: &str) -> Result<u64, ()> {
    if val.is_empty() || !val.bytes().all(|b| b.is_ascii_digit()) {
        return Err(());
    }
    val.parse::<u64>().map_err(|_| ())
}

fn parse_request_head(raw: &[u8]) -> Result<ParsedRequest, ()> {
    let text = std::str::from_utf8(raw).map_err(|_| ())?;
    let body = text.strip_suffix("\r\n\r\n").ok_or(())?;
    let mut lines = body.split("\r\n");
    let req_line = lines.next().ok_or(())?;
    if req_line.contains('\r') || req_line.contains('\n') {
        return Err(());
    }
    let mut parts = req_line.split(' ');
    let method = parts.next().ok_or(())?;
    let target = parts.next().ok_or(())?;
    let version = parts.next().ok_or(())?;
    if parts.next().is_some() {
        return Err(());
    }
    if method.is_empty()
        || method.len() > 16
        || !method.bytes().all(|b| b.is_ascii_uppercase())
    {
        return Err(());
    }
    if target.is_empty() || target.bytes().any(|b| b < 0x21 || b == 0x7f) {
        return Err(());
    }
    if version != "HTTP/1.1" && version != "HTTP/1.0" {
        return Err(());
    }

    let mut headers = Vec::with_capacity(16);
    let mut host = String::new();
    let mut user_agent: Option<String> = None;
    let mut content_length: Option<u64> = None;
    let mut is_chunked = false;
    let mut wants_close = version == "HTTP/1.0";
    let mut upgrade_protocol: Option<String> = None;
    let mut connection_tokens: Vec<String> = Vec::new();
    let mut has_upgrade_conn = false;

    for line in lines {
        if line.is_empty() {
            continue;
        }
        if headers.len() >= MAX_HEADERS_COUNT {
            return Err(());
        }
        if line.contains('\r') || line.contains('\n') {
            return Err(());
        }
        let (name_raw, val_raw) = line.split_once(':').ok_or(())?;
        if name_raw.is_empty() || !is_valid_header_name(name_raw) {
            return Err(());
        }
        let val = val_raw.trim();
        let name_lower = name_raw.to_ascii_lowercase();
        match name_lower.as_str() {
            "host" => {
                if !host.is_empty() {
                    return Err(());
                }
                host = val.to_string();
            }
            "user-agent" => {
                user_agent = Some(val.to_string());
            }
            "content-length" => {
                let parsed = parse_strict_content_length(val)?;
                if let Some(prev) = content_length {
                    if prev != parsed {
                        return Err(());
                    }
                }
                content_length = Some(parsed);
            }
            "transfer-encoding" => {
                if val.to_ascii_lowercase().contains("chunked") {
                    is_chunked = true;
                } else {
                    return Err(());
                }
            }
            "connection" => {
                for tok in val.split(',') {
                    let t = tok.trim().to_ascii_lowercase();
                    if t.is_empty() {
                        continue;
                    }
                    if t == "close" {
                        wants_close = true;
                    } else if t == "keep-alive" && version == "HTTP/1.0" {
                        wants_close = false;
                    } else if t == "upgrade" {
                        has_upgrade_conn = true;
                    }
                    connection_tokens.push(t);
                }
            }
            "upgrade" => {
                if !val.is_empty() {
                    upgrade_protocol = Some(val.to_string());
                }
            }
            _ => {}
        }
        headers.push((name_raw.to_string(), val.to_string()));
    }

    // RFC 9112 smuggling defense: never allow both Transfer-Encoding and Content-Length.
    if is_chunked && content_length.is_some() {
        return Err(());
    }
    if !has_upgrade_conn {
        upgrade_protocol = None;
    }

    Ok(ParsedRequest {
        method: method.to_string(),
        target: target.to_string(),
        version: version.to_string(),
        headers,
        host,
        user_agent,
        content_length,
        is_chunked,
        wants_close,
        upgrade_protocol,
        connection_tokens,
        raw_header_len: raw.len(),
    })
}

fn is_valid_header_name(name: &str) -> bool {
    name.bytes().all(|b| {
        b.is_ascii_alphanumeric()
            || matches!(
                b,
                b'!' | b'#' | b'$' | b'%' | b'&' | b'\'' | b'*' | b'+' | b'-' | b'.' | b'^'
                    | b'_' | b'`' | b'|' | b'~'
            )
    })
}

fn is_hop_by_hop(name_lower: &str, connection_tokens: &[String]) -> bool {
    // RFC 9110/9112 smuggling defense: NEVER let `Connection:` strip end-to-end framing or host headers.
    if matches!(name_lower, "content-length" | "host") {
        return false;
    }
    matches!(
        name_lower,
        "connection"
            | "keep-alive"
            | "proxy-authenticate"
            | "proxy-authorization"
            | "te"
            | "trailers"
            | "transfer-encoding"
            | "upgrade"
    ) || connection_tokens.iter().any(|t| t == name_lower)
}

fn reason_phrase(status: u16) -> &'static str {
    match status {
        101 => "Switching Protocols",
        200 => "OK",
        201 => "Created",
        204 => "No Content",
        301 => "Moved Permanently",
        302 => "Found",
        304 => "Not Modified",
        307 => "Temporary Redirect",
        308 => "Permanent Redirect",
        400 => "Bad Request",
        403 => "Forbidden",
        404 => "Not Found",
        405 => "Method Not Allowed",
        429 => "Too Many Requests",
        431 => "Request Header Fields Too Large",
        500 => "Internal Server Error",
        502 => "Bad Gateway",
        503 => "Service Unavailable",
        504 => "Gateway Timeout",
        _ => "OK",
    }
}

fn write_simple_response<S: Write>(
    stream: &mut S,
    status: u16,
    content_type: &str,
    extra_headers: &str,
    body: &[u8],
    keep_alive: bool,
    head_only: bool,
) -> io::Result<u64> {
    let conn = if keep_alive { "keep-alive" } else { "close" };
    let head = format!(
        "HTTP/1.1 {status} {}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nConnection: {conn}\r\n{extra_headers}\r\n",
        reason_phrase(status),
        body.len()
    );
    stream.write_all(head.as_bytes())?;
    let mut written = head.len() as u64;
    if !head_only && !body.is_empty() {
        stream.write_all(body)?;
        written = written.saturating_add(body.len() as u64);
    }
    let _ = stream.flush();
    Ok(written)
}

/// Handle an HTTP/1.1 (and WebSocket upgrade) connection over `TcpStream` or `TlsStream`.
pub fn handle_http_connection<S: ProxyStream>(
    mut stream: S,
    listener: &ListenerConfig,
    cfg: &GateConfig,
    waf: &WafEngine,
    metrics: &Arc<MetricsHub>,
    peer_ip: &str,
) {
    let _ = stream.set_read_timeout(Some(UPSTREAM_IO_TIMEOUT));
    let _ = stream.set_write_timeout(Some(UPSTREAM_IO_TIMEOUT));
    let mut leftover: Vec<u8> = Vec::new();

    for req_idx in 0..MAX_KEEPALIVE_REQS {
        let header_deadline_ms = if req_idx > 0 {
            CLIENT_KEEPALIVE_TIMEOUT.as_millis() as u64
        } else {
            HEADER_TOTAL_DEADLINE_MS
        };
        let (req, mut body_rem) =
            match read_http_request_head(&mut stream, &mut leftover, header_deadline_ms) {
            HeadReadResult::Eof | HeadReadResult::IoErr => break,
            HeadReadResult::TooLarge => {
                let tx = write_simple_response(
                    &mut stream,
                    431,
                    "text/plain; charset=utf-8",
                    "",
                    b"431 Request Header Fields Too Large\n",
                    false,
                    false,
                )
                .unwrap_or(0);
                metrics.record_request(&listener.id, None, peer_ip, 431, false);
                metrics.record_bytes(&listener.id, None, peer_ip, MAX_HEADER_BYTES as u64, tx);
                break;
            }
            HeadReadResult::BadRequest => {
                let tx = write_simple_response(
                    &mut stream,
                    400,
                    "text/plain; charset=utf-8",
                    "",
                    b"400 Bad Request\n",
                    false,
                    false,
                )
                .unwrap_or(0);
                metrics.record_request(&listener.id, None, peer_ip, 400, false);
                metrics.record_bytes(&listener.id, None, peer_ip, 0, tx);
                break;
            }
            HeadReadResult::Ok(r, rem) => (r, rem),
        };

        let _ = stream.set_read_timeout(Some(UPSTREAM_IO_TIMEOUT));
        metrics.record_bytes(&listener.id, None, peer_ip, req.raw_header_len as u64, 0);

        // 1. WAF enforcement
        if listener.waf_enabled {
            match waf.check_request(peer_ip, &req.target, req.user_agent.as_deref(), listener) {
                WafDecision::Allow => {}
                WafDecision::RateLimited => {
                    if listener.waf_escalate_ips && cfg.sec.ips_enabled {
                        let _ = crate::nft_sec::ban_ip(peer_ip, cfg.sec.ban_ttl_sec, None);
                    }
                    let tx = write_simple_response(
                        &mut stream,
                        429,
                        "text/plain; charset=utf-8",
                        "Retry-After: 1\r\n",
                        b"429 Too Many Requests\n",
                        false,
                        req.method == "HEAD",
                    )
                    .unwrap_or(0);
                    metrics.record_request(&listener.id, None, peer_ip, 429, true);
                    metrics.record_bytes(&listener.id, None, peer_ip, 0, tx);
                    break;
                }
                WafDecision::BlockedPath | WafDecision::BlockedClient => {
                    if listener.waf_escalate_ips && cfg.sec.ips_enabled {
                        let _ = crate::nft_sec::ban_ip(peer_ip, cfg.sec.ban_ttl_sec, None);
                    }
                    let tx = write_simple_response(
                        &mut stream,
                        403,
                        "text/plain; charset=utf-8",
                        "",
                        b"403 Forbidden\n",
                        false,
                        req.method == "HEAD",
                    )
                    .unwrap_or(0);
                    metrics.record_request(&listener.id, None, peer_ip, 403, true);
                    metrics.record_bytes(&listener.id, None, peer_ip, 0, tx);
                    break;
                }
            }
        }

        // 2. Site matching
        let Some(site) = match_site(&cfg.sites, &listener.id, &req.host, &req.target) else {
            match listener.default_action {
                DefaultAction::Drop444 => {
                    // Close silently without sending a single byte.
                    metrics.record_request(&listener.id, None, peer_ip, 444, false);
                    break;
                }
                DefaultAction::RedirectHttps => {
                    let safe_host = sanitize_header_val(&req.host);
                    if safe_host.is_empty() {
                        metrics.record_request(&listener.id, None, peer_ip, 444, false);
                        break;
                    }
                    let host_no_port = normalize_host(&safe_host);
                    let raw_target = sanitize_header_val(&req.target);
                    let safe_target =
                        if raw_target.starts_with('/') && !raw_target.starts_with("//") {
                            raw_target.as_str()
                        } else {
                            "/"
                        };
                    let loc = format!("Location: https://{host_no_port}{safe_target}\r\n");
                    let tx = write_simple_response(
                        &mut stream,
                        301,
                        "text/plain; charset=utf-8",
                        &loc,
                        b"",
                        false,
                        req.method == "HEAD",
                    )
                    .unwrap_or(0);
                    metrics.record_request(&listener.id, None, peer_ip, 301, false);
                    metrics.record_bytes(&listener.id, None, peer_ip, 0, tx);
                    break;
                }
                DefaultAction::Fixed200 => {
                    let keep = !req.wants_close && req.content_length.unwrap_or(0) == 0 && !req.is_chunked;
                    let tx = write_simple_response(
                        &mut stream,
                        200,
                        "text/plain; charset=utf-8",
                        "",
                        b"OK\n",
                        keep,
                        req.method == "HEAD",
                    )
                    .unwrap_or(0);
                    metrics.record_request(&listener.id, None, peer_ip, 200, false);
                    metrics.record_bytes(&listener.id, None, peer_ip, 0, tx);
                    if keep {
                        leftover = body_rem;
                        continue;
                    }
                    break;
                }
            }
        };

        // Track site in-flight counter safely with RAII guard.
        struct SiteGuard<'a> {
            metrics: &'a MetricsHub,
            site_id: &'a str,
        }
        impl Drop for SiteGuard<'_> {
            fn drop(&mut self) {
                self.metrics.on_site_close(self.site_id);
            }
        }
        metrics.on_site_open(&site.id);
        let _sg = SiteGuard {
            metrics,
            site_id: &site.id,
        };

        let keep_alive =
            !req.wants_close && req.content_length.unwrap_or(0) == 0 && !req.is_chunked;
        let head_only = req.method == "HEAD";

        match site.mode {
            SiteMode::Redirect => {
                let loc_val = sanitize_header_val(&site.redirect_url);
                let loc = format!("Location: {loc_val}\r\n");
                let tx = write_simple_response(
                    &mut stream,
                    302,
                    "text/plain; charset=utf-8",
                    &loc,
                    b"",
                    keep_alive,
                    head_only,
                )
                .unwrap_or(0);
                metrics.record_request(&listener.id, Some(&site.id), peer_ip, 302, false);
                metrics.record_bytes(&listener.id, Some(&site.id), peer_ip, 0, tx);
                if keep_alive {
                    leftover = body_rem;
                    continue;
                }
                break;
            }
            SiteMode::Fixed => {
                let st = site.fixed_status.clamp(100, 599);
                let tx = write_simple_response(
                    &mut stream,
                    st,
                    "text/plain; charset=utf-8",
                    "",
                    site.fixed_body.as_bytes(),
                    keep_alive,
                    head_only,
                )
                .unwrap_or(0);
                metrics.record_request(&listener.id, Some(&site.id), peer_ip, st, false);
                metrics.record_bytes(&listener.id, Some(&site.id), peer_ip, 0, tx);
                if keep_alive {
                    leftover = body_rem;
                    continue;
                }
                break;
            }
            SiteMode::Static => {
                let (status, tx) =
                    serve_static(&mut stream, &req, site, keep_alive).unwrap_or((500, 0));
                metrics.record_request(&listener.id, Some(&site.id), peer_ip, status, false);
                metrics.record_bytes(&listener.id, Some(&site.id), peer_ip, 0, tx);
                if keep_alive && status < 500 {
                    leftover = body_rem;
                    continue;
                }
                break;
            }
            SiteMode::Proxy => {
                let cont = handle_proxy_request(
                    &mut stream,
                    &req,
                    &mut body_rem,
                    listener,
                    site,
                    metrics,
                    peer_ip,
                );
                if cont {
                    leftover = body_rem;
                    continue;
                }
                break;
            }
            SiteMode::TlsPassthrough => {
                break;
            }
        }
    }
}

fn sanitize_header_val(s: &str) -> String {
    s.chars()
        .filter(|&c| c != '\r' && c != '\n' && c != '\0')
        .collect()
}

fn apply_strip_prefix(target: &str, site: &SiteConfig) -> String {
    if !site.strip_prefix {
        return target.to_string();
    }
    let pfx = site.path_prefix.trim().trim_end_matches('/');
    if pfx.is_empty() || pfx == "/" {
        return target.to_string();
    }
    let (path, query) = match target.split_once('?') {
        Some((p, q)) => (p, Some(q)),
        None => (target, None),
    };
    let stripped = if path == pfx {
        "/"
    } else if let Some(rest) = path.strip_prefix(pfx) {
        if rest.starts_with('/') {
            rest
        } else {
            path
        }
    } else {
        path
    };
    match query {
        Some(q) => format!("{stripped}?{q}"),
        None => stripped.to_string(),
    }
}

fn serve_static<S: Write>(
    stream: &mut S,
    req: &ParsedRequest,
    site: &SiteConfig,
    keep_alive: bool,
) -> io::Result<(u16, u64)> {
    let head_only = match req.method.as_str() {
        "GET" => false,
        "HEAD" => true,
        _ => {
            let tx = write_simple_response(
                stream,
                405,
                "text/plain; charset=utf-8",
                "Allow: GET, HEAD\r\n",
                b"405 Method Not Allowed\n",
                keep_alive,
                false,
            )?;
            return Ok((405, tx));
        }
    };

    let effective_target = apply_strip_prefix(&req.target, site);
    let raw_path = effective_target
        .split('?')
        .next()
        .unwrap_or(&effective_target);

    // Independent traversal & dotfile check (even when listener WAF is disabled).
    let Some(decoded) = percent_decode_strict(raw_path) else {
        let tx = write_simple_response(
            stream,
            400,
            "text/plain; charset=utf-8",
            "",
            b"400 Bad Request\n",
            false,
            head_only,
        )?;
        return Ok((400, tx));
    };
    if decoded.contains('\0') || decoded.contains('\\') {
        let tx = write_simple_response(
            stream,
            403,
            "text/plain; charset=utf-8",
            "",
            b"403 Forbidden\n",
            keep_alive,
            head_only,
        )?;
        return Ok((403, tx));
    }

    let mut rel_parts: Vec<&str> = Vec::new();
    for seg in decoded.split('/') {
        if seg.is_empty() || seg == "." {
            continue;
        }
        // Reject parent traversal (`..`) and any dotfile/dotdir (`.env`, `.git`, `.htaccess`).
        if seg == ".." || seg.starts_with('.') {
            let tx = write_simple_response(
                stream,
                403,
                "text/plain; charset=utf-8",
                "",
                b"403 Forbidden\n",
                keep_alive,
                head_only,
            )?;
            return Ok((403, tx));
        }
        rel_parts.push(seg);
    }

    let Ok(canon_root) = fs::canonicalize(&site.static_root) else {
        let tx = write_simple_response(
            stream,
            404,
            "text/plain; charset=utf-8",
            "",
            b"404 Not Found\n",
            keep_alive,
            head_only,
        )?;
        return Ok((404, tx));
    };

    let mut candidate = canon_root.clone();
    for seg in &rel_parts {
        candidate.push(seg);
    }
    if candidate.is_dir() {
        candidate.push("index.html");
    }

    let canon_target = match fs::canonicalize(&candidate) {
        Ok(p) => p,
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            let tx = write_simple_response(
                stream,
                404,
                "text/plain; charset=utf-8",
                "",
                b"404 Not Found\n",
                keep_alive,
                head_only,
            )?;
            return Ok((404, tx));
        }
        Err(_) => {
            let tx = write_simple_response(
                stream,
                403,
                "text/plain; charset=utf-8",
                "",
                b"403 Forbidden\n",
                keep_alive,
                head_only,
            )?;
            return Ok((403, tx));
        }
    };

    // Strict canonical confinement: reject any symlink escaping `canon_root` or pointing at dotfiles.
    if !canon_target.starts_with(&canon_root) {
        let tx = write_simple_response(
            stream,
            403,
            "text/plain; charset=utf-8",
            "",
            b"403 Forbidden\n",
            keep_alive,
            head_only,
        )?;
        return Ok((403, tx));
    }
    if let Ok(rel_canon) = canon_target.strip_prefix(&canon_root) {
        for comp in rel_canon.components() {
            if comp.as_os_str().to_string_lossy().starts_with('.') {
                let tx = write_simple_response(
                    stream,
                    403,
                    "text/plain; charset=utf-8",
                    "",
                    b"403 Forbidden\n",
                    keep_alive,
                    head_only,
                )?;
                return Ok((403, tx));
            }
        }
    }

    let Ok(mut file) = File::open(&canon_target) else {
        let tx = write_simple_response(
            stream,
            404,
            "text/plain; charset=utf-8",
            "",
            b"404 Not Found\n",
            keep_alive,
            head_only,
        )?;
        return Ok((404, tx));
    };
    let Ok(meta) = file.metadata() else {
        let tx = write_simple_response(
            stream,
            404,
            "text/plain; charset=utf-8",
            "",
            b"404 Not Found\n",
            keep_alive,
            head_only,
        )?;
        return Ok((404, tx));
    };
    if !meta.is_file() {
        let tx = write_simple_response(
            stream,
            404,
            "text/plain; charset=utf-8",
            "",
            b"404 Not Found\n",
            keep_alive,
            head_only,
        )?;
        return Ok((404, tx));
    }

    let len = meta.len();
    let mime = guess_mime(&canon_target);
    let conn = if keep_alive { "keep-alive" } else { "close" };
    let head = format!(
        "HTTP/1.1 200 OK\r\nContent-Type: {mime}\r\nContent-Length: {len}\r\nX-Content-Type-Options: nosniff\r\nConnection: {conn}\r\n\r\n"
    );
    stream.write_all(head.as_bytes())?;
    let mut tx = head.len() as u64;

    if !head_only {
        let mut buf = [0u8; COPY_BUF_LEN];
        loop {
            let n = file.read(&mut buf)?;
            if n == 0 {
                break;
            }
            stream.write_all(&buf[..n])?;
            tx = tx.saturating_add(n as u64);
        }
    }
    let _ = stream.flush();
    Ok((200, tx))
}

fn percent_decode_strict(input: &str) -> Option<String> {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            if i + 2 >= bytes.len() {
                return None;
            }
            let hi = hex_nibble(bytes[i + 1])?;
            let lo = hex_nibble(bytes[i + 2])?;
            out.push((hi << 4) | lo);
            i += 3;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8(out).ok()
}

fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn guess_mime(path: &Path) -> &'static str {
    let ext = path
        .extension()
        .and_then(|e| e.to_str())
        .map(|s| s.to_ascii_lowercase());
    match ext.as_deref() {
        Some("html" | "htm") => "text/html; charset=utf-8",
        Some("css") => "text/css; charset=utf-8",
        Some("js" | "mjs") => "application/javascript; charset=utf-8",
        Some("json") => "application/json; charset=utf-8",
        Some("txt") => "text/plain; charset=utf-8",
        Some("xml") => "application/xml; charset=utf-8",
        Some("svg") => "image/svg+xml",
        Some("png") => "image/png",
        Some("jpg" | "jpeg") => "image/jpeg",
        Some("gif") => "image/gif",
        Some("webp") => "image/webp",
        Some("ico") => "image/x-icon",
        Some("wasm") => "application/wasm",
        Some("woff2") => "font/woff2",
        _ => "application/octet-stream",
    }
}

/// Forward a matched `SiteMode::Proxy` HTTP/1.1 or WebSocket request to a healthy primary/backup upstream.
/// Returns `true` if the client connection may be reused for HTTP keep-alive.
fn handle_proxy_request<S: ProxyStream>(
    client: &mut S,
    req: &ParsedRequest,
    body_rem: &mut Vec<u8>,
    listener: &ListenerConfig,
    site: &SiteConfig,
    metrics: &Arc<MetricsHub>,
    peer_ip: &str,
) -> bool {
    let candidates = ordered_upstream_candidates(site, metrics);
    let mut connected: Option<(TcpStream, ParsedUpstream)> = None;

    for u in candidates {
        let Some(parsed) = parse_upstream_url(u) else {
            continue;
        };
        if parsed.is_https {
            // Plain HTTP backend proxy; TLS backend upstream is not negotiated here.
            continue;
        }
        match connect_tcp_timeout(&parsed.socket_target(), UPSTREAM_CONNECT_TIMEOUT) {
            Ok(up) => {
                metrics.set_upstream_health(&site.id, u, true);
                connected = Some((up, parsed));
                break;
            }
            Err(_) => {
                metrics.set_upstream_health(&site.id, u, false);
            }
        }
    }

    let Some((mut upstream, parsed_up)) = connected else {
        let tx = write_simple_response(
            client,
            502,
            "text/plain; charset=utf-8",
            "",
            b"502 Bad Gateway\n",
            false,
            req.method == "HEAD",
        )
        .unwrap_or(0);
        metrics.record_request(&listener.id, Some(&site.id), peer_ip, 502, false);
        metrics.record_bytes(&listener.id, Some(&site.id), peer_ip, 0, tx);
        return false;
    };

    let _ = upstream.set_read_timeout(Some(UPSTREAM_IO_TIMEOUT));
    let _ = upstream.set_write_timeout(Some(UPSTREAM_IO_TIMEOUT));

    // Build upstream target path.
    let stripped = apply_strip_prefix(&req.target, site);
    let up_target = if parsed_up.base_path.is_empty() {
        stripped
    } else if stripped.starts_with('/') {
        format!("{}{}", parsed_up.base_path, stripped)
    } else {
        format!("{}/{}", parsed_up.base_path, stripped)
    };

    let is_upgrade = req.upgrade_protocol.is_some();
    let mut req_buf = String::with_capacity(512);
    req_buf.push_str(&req.method);
    req_buf.push(' ');
    req_buf.push_str(&up_target);
    req_buf.push_str(" HTTP/1.1\r\n");

    // Host header
    let host_val = if site.preserve_host && !req.host.is_empty() {
        sanitize_header_val(&req.host)
    } else {
        parsed_up.host_header.clone()
    };
    req_buf.push_str("Host: ");
    req_buf.push_str(&host_val);
    req_buf.push_str("\r\n");

    // Forward non-hop-by-hop headers and accumulate X-Forwarded-For.
    // Skip raw `content-length` here so we emit at most ONE canonical `Content-Length` below.
    let mut existing_xff: Option<String> = None;
    for (k, v) in &req.headers {
        let kl = k.to_ascii_lowercase();
        if kl == "host"
            || kl == "content-length"
            || kl == "x-forwarded-proto"
            || kl == "x-real-ip"
        {
            continue;
        }
        if kl == "x-forwarded-for" {
            let sv = sanitize_header_val(v);
            if !sv.is_empty() {
                existing_xff = Some(match existing_xff {
                    Some(prev) => format!("{prev}, {sv}"),
                    None => sv,
                });
            }
            continue;
        }
        if is_hop_by_hop(&kl, &req.connection_tokens) {
            continue;
        }
        req_buf.push_str(k);
        req_buf.push_str(": ");
        req_buf.push_str(&sanitize_header_val(v));
        req_buf.push_str("\r\n");
    }

    // Re-inject X-Forwarded-For / X-Forwarded-Proto / X-Real-IP
    let xff = match existing_xff {
        Some(prev) if !peer_ip.is_empty() => format!("{prev}, {peer_ip}"),
        Some(prev) => prev,
        None => peer_ip.to_string(),
    };
    if !xff.is_empty() {
        req_buf.push_str("X-Forwarded-For: ");
        req_buf.push_str(&xff);
        req_buf.push_str("\r\n");
        req_buf.push_str("X-Real-IP: ");
        req_buf.push_str(peer_ip);
        req_buf.push_str("\r\n");
    }
    req_buf.push_str("X-Forwarded-Proto: ");
    req_buf.push_str(if client.is_tls() { "https" } else { "http" });
    req_buf.push_str("\r\n");

    if req.is_chunked {
        req_buf.push_str("Transfer-Encoding: chunked\r\n");
    } else if let Some(cl) = req.content_length {
        req_buf.push_str(&format!("Content-Length: {cl}\r\n"));
    }
    if let Some(ref up_proto) = req.upgrade_protocol {
        req_buf.push_str("Connection: Upgrade\r\n");
        req_buf.push_str("Upgrade: ");
        req_buf.push_str(&sanitize_header_val(up_proto));
        req_buf.push_str("\r\n");
    } else {
        req_buf.push_str("Connection: close\r\n");
    }
    req_buf.push_str("\r\n");

    if upstream.write_all(req_buf.as_bytes()).is_err() {
        let tx = write_simple_response(
            client,
            502,
            "text/plain; charset=utf-8",
            "",
            b"502 Bad Gateway\n",
            false,
            req.method == "HEAD",
        )
        .unwrap_or(0);
        metrics.record_request(&listener.id, Some(&site.id), peer_ip, 502, false);
        metrics.record_bytes(&listener.id, Some(&site.id), peer_ip, 0, tx);
        return false;
    }

    // Forward request body (if any).
    let mut rx_body = 0u64;
    if req.is_chunked {
        match relay_chunked(client, body_rem, &mut upstream) {
            Ok(n) => rx_body = n,
            Err(_) => {
                metrics.record_request(&listener.id, Some(&site.id), peer_ip, 400, false);
                return false;
            }
        }
    } else if let Some(cl) = req.content_length {
        if cl > 0 {
            match copy_exact_with_prefix(client, body_rem, &mut upstream, cl) {
                Ok(n) => rx_body = n,
                Err(_) => {
                    metrics.record_request(&listener.id, Some(&site.id), peer_ip, 400, false);
                    return false;
                }
            }
        }
    }
    let _ = upstream.flush();
    if rx_body > 0 {
        metrics.record_bytes(&listener.id, Some(&site.id), peer_ip, rx_body, 0);
    }

    // Read upstream response headers (bounded 16 KiB + strict monotonic total deadline).
    let mut resp_buf = Vec::with_capacity(1024);
    let mut tmp = [0u8; 4096];
    let resp_deadline = monotonic_ms().saturating_add(UPSTREAM_IO_TIMEOUT.as_millis() as u64);
    let resp_head_end = loop {
        if let Some(end) = find_header_end(&resp_buf) {
            break end;
        }
        if resp_buf.len() >= MAX_HEADER_BYTES {
            let tx = write_simple_response(
                client,
                502,
                "text/plain; charset=utf-8",
                "",
                b"502 Bad Gateway\n",
                false,
                req.method == "HEAD",
            )
            .unwrap_or(0);
            metrics.record_request(&listener.id, Some(&site.id), peer_ip, 502, false);
            metrics.record_bytes(&listener.id, Some(&site.id), peer_ip, 0, tx);
            return false;
        }
        let now = monotonic_ms();
        if now >= resp_deadline {
            let tx = write_simple_response(
                client,
                504,
                "text/plain; charset=utf-8",
                "",
                b"504 Gateway Timeout\n",
                false,
                req.method == "HEAD",
            )
            .unwrap_or(0);
            metrics.record_request(&listener.id, Some(&site.id), peer_ip, 504, false);
            metrics.record_bytes(&listener.id, Some(&site.id), peer_ip, 0, tx);
            return false;
        }
        let rem_ms = resp_deadline.saturating_sub(now).max(1);
        let _ = upstream.set_read_timeout(Some(Duration::from_millis(rem_ms)));
        let max_read = (MAX_HEADER_BYTES - resp_buf.len()).min(tmp.len());
        match upstream.read(&mut tmp[..max_read]) {
            Ok(0) => {
                let tx = write_simple_response(
                    client,
                    502,
                    "text/plain; charset=utf-8",
                    "",
                    b"502 Bad Gateway\n",
                    false,
                    req.method == "HEAD",
                )
                .unwrap_or(0);
                metrics.record_request(&listener.id, Some(&site.id), peer_ip, 502, false);
                metrics.record_bytes(&listener.id, Some(&site.id), peer_ip, 0, tx);
                return false;
            }
            Ok(n) => resp_buf.extend_from_slice(&tmp[..n]),
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(_) => {
                let tx = write_simple_response(
                    client,
                    504,
                    "text/plain; charset=utf-8",
                    "",
                    b"504 Gateway Timeout\n",
                    false,
                    req.method == "HEAD",
                )
                .unwrap_or(0);
                metrics.record_request(&listener.id, Some(&site.id), peer_ip, 504, false);
                metrics.record_bytes(&listener.id, Some(&site.id), peer_ip, 0, tx);
                return false;
            }
        }
    };

    let Ok(parsed_resp) = parse_response_head(&resp_buf[..resp_head_end]) else {
        let tx = write_simple_response(
            client,
            502,
            "text/plain; charset=utf-8",
            "",
            b"502 Bad Gateway\n",
            false,
            req.method == "HEAD",
        )
        .unwrap_or(0);
        metrics.record_request(&listener.id, Some(&site.id), peer_ip, 502, false);
        metrics.record_bytes(&listener.id, Some(&site.id), peer_ip, 0, tx);
        return false;
    };
    let mut resp_rem = resp_buf[resp_head_end..].to_vec();

    // 101 Switching Protocols -> full-duplex WebSocket / Upgrade tunnel!
    if is_upgrade && parsed_resp.status == 101 {
        let mut out_head = format!("{}\r\n", parsed_resp.status_line);
        for (k, v) in &parsed_resp.headers {
            out_head.push_str(k);
            out_head.push_str(": ");
            out_head.push_str(v);
            out_head.push_str("\r\n");
        }
        out_head.push_str("\r\n");
        if client.write_all(out_head.as_bytes()).is_err() {
            return false;
        }
        let _ = client.flush();
        metrics.record_request(&listener.id, Some(&site.id), peer_ip, 101, false);
        metrics.record_bytes(
            &listener.id,
            Some(&site.id),
            peer_ip,
            0,
            out_head.len() as u64,
        );

        // If the client already sent early WebSocket frames in `body_rem`, flush them upstream first.
        if !body_rem.is_empty() {
            if upstream.write_all(body_rem).is_err() {
                return false;
            }
            metrics.record_bytes(&listener.id, Some(&site.id), peer_ip, body_rem.len() as u64, 0);
            body_rem.clear();
        }

        let m_cb = metrics.clone();
        let lid = listener.id.clone();
        let sid = site.id.clone();
        let ip_owned = peer_ip.to_string();
        let on_bytes: Arc<dyn Fn(u64, u64) + Send + Sync> = Arc::new(move |r, t| {
            m_cb.record_bytes(&lid, Some(&sid), &ip_owned, r, t);
        });
        let _ = client.relay_upgrade(upstream, &resp_rem, on_bytes);
        return false;
    }

    let no_body = req.method == "HEAD"
        || (100..=199).contains(&parsed_resp.status)
        || parsed_resp.status == 204
        || parsed_resp.status == 304;
    let client_keep_alive = !req.wants_close
        && req.version == "HTTP/1.1"
        && (no_body || parsed_resp.content_length.is_some() || parsed_resp.is_chunked);

    let mut out_head = format!("{}\r\n", parsed_resp.status_line);
    for (k, v) in &parsed_resp.headers {
        let kl = k.to_ascii_lowercase();
        if kl == "content-length" || is_hop_by_hop(&kl, &parsed_resp.connection_tokens) {
            continue;
        }
        out_head.push_str(k);
        out_head.push_str(": ");
        out_head.push_str(&sanitize_header_val(v));
        out_head.push_str("\r\n");
    }
    if parsed_resp.is_chunked && !no_body {
        out_head.push_str("Transfer-Encoding: chunked\r\n");
    } else if let Some(cl) = parsed_resp.content_length {
        if !(parsed_resp.status == 204
            || parsed_resp.status == 304
            || (100..=199).contains(&parsed_resp.status))
        {
            out_head.push_str(&format!("Content-Length: {cl}\r\n"));
        }
    }
    out_head.push_str(if client_keep_alive {
        "Connection: keep-alive\r\n\r\n"
    } else {
        "Connection: close\r\n\r\n"
    });

    if client.write_all(out_head.as_bytes()).is_err() {
        return false;
    }
    let mut tx_total = out_head.len() as u64;

    let body_ok = if no_body {
        true
    } else if parsed_resp.is_chunked {
        match relay_chunked(&mut upstream, &mut resp_rem, client) {
            Ok(n) => {
                tx_total = tx_total.saturating_add(n);
                true
            }
            Err(_) => false,
        }
    } else if let Some(cl) = parsed_resp.content_length {
        match copy_exact_with_prefix(&mut upstream, &mut resp_rem, client, cl) {
            Ok(n) => {
                tx_total = tx_total.saturating_add(n);
                true
            }
            Err(_) => false,
        }
    } else {
        match copy_until_eof_with_prefix(&mut upstream, &resp_rem, client) {
            Ok(n) => {
                tx_total = tx_total.saturating_add(n);
                true
            }
            Err(_) => false,
        }
    };
    let _ = client.flush();

    metrics.record_request(&listener.id, Some(&site.id), peer_ip, parsed_resp.status, false);
    metrics.record_bytes(&listener.id, Some(&site.id), peer_ip, 0, tx_total);

    client_keep_alive && body_ok
}

struct ParsedResponse {
    status_line: String,
    status: u16,
    headers: Vec<(String, String)>,
    content_length: Option<u64>,
    is_chunked: bool,
    connection_tokens: Vec<String>,
}

fn parse_response_head(raw: &[u8]) -> Result<ParsedResponse, ()> {
    let text = std::str::from_utf8(raw).map_err(|_| ())?;
    let body = text.strip_suffix("\r\n\r\n").ok_or(())?;
    let mut lines = body.split("\r\n");
    let status_line = lines.next().ok_or(())?;
    if status_line.contains('\r') || status_line.contains('\n') || status_line.contains('\0') {
        return Err(());
    }
    let mut parts = status_line.split_whitespace();
    let ver = parts.next().ok_or(())?;
    if !ver.starts_with("HTTP/1.") {
        return Err(());
    }
    let status: u16 = parts.next().ok_or(())?.parse().map_err(|_| ())?;
    if !(100..=599).contains(&status) {
        return Err(());
    }

    let mut headers = Vec::with_capacity(16);
    let mut content_length: Option<u64> = None;
    let mut is_chunked = false;
    let mut connection_tokens = Vec::new();

    for line in lines {
        if line.is_empty() {
            continue;
        }
        if headers.len() >= MAX_HEADERS_COUNT {
            return Err(());
        }
        if line.contains('\r') || line.contains('\n') || line.contains('\0') {
            return Err(());
        }
        let (k, v) = line.split_once(':').ok_or(())?;
        if k.is_empty() || !is_valid_header_name(k) {
            return Err(());
        }
        let val = v.trim();
        let kl = k.to_ascii_lowercase();
        match kl.as_str() {
            "content-length" => {
                let parsed = parse_strict_content_length(val)?;
                if let Some(prev) = content_length {
                    if prev != parsed {
                        return Err(());
                    }
                }
                content_length = Some(parsed);
            }
            "transfer-encoding" => {
                if val.to_ascii_lowercase().contains("chunked") {
                    is_chunked = true;
                }
            }
            "connection" => {
                for tok in val.split(',') {
                    let t = tok.trim().to_ascii_lowercase();
                    if !t.is_empty() {
                        connection_tokens.push(t);
                    }
                }
            }
            _ => {}
        }
        headers.push((k.to_string(), val.to_string()));
    }

    if is_chunked {
        content_length = None;
    }

    Ok(ParsedResponse {
        status_line: status_line.to_string(),
        status,
        headers,
        content_length,
        is_chunked,
        connection_tokens,
    })
}

fn copy_exact_with_prefix<R: Read, W: Write>(
    reader: &mut R,
    prefix: &mut Vec<u8>,
    writer: &mut W,
    mut remaining: u64,
) -> io::Result<u64> {
    let mut total = 0u64;
    if !prefix.is_empty() && remaining > 0 {
        let take = (prefix.len() as u64).min(remaining) as usize;
        writer.write_all(&prefix[..take])?;
        prefix.drain(..take);
        remaining -= take as u64;
        total += take as u64;
    }
    let mut buf = [0u8; COPY_BUF_LEN];
    while remaining > 0 {
        let want = (buf.len() as u64).min(remaining) as usize;
        match reader.read(&mut buf[..want]) {
            Ok(0) => {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "truncated HTTP body",
                ));
            }
            Ok(n) => {
                writer.write_all(&buf[..n])?;
                remaining -= n as u64;
                total += n as u64;
            }
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        }
    }
    Ok(total)
}

fn copy_until_eof_with_prefix<R: Read, W: Write>(
    reader: &mut R,
    prefix: &[u8],
    writer: &mut W,
) -> io::Result<u64> {
    let mut total = 0u64;
    if !prefix.is_empty() {
        writer.write_all(prefix)?;
        total += prefix.len() as u64;
    }
    let mut buf = [0u8; COPY_BUF_LEN];
    loop {
        match reader.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => {
                writer.write_all(&buf[..n])?;
                total += n as u64;
            }
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        }
    }
    Ok(total)
}

fn read_crlf_line<R: Read>(
    reader: &mut R,
    prefix: &mut Vec<u8>,
    max_len: usize,
) -> io::Result<Vec<u8>> {
    let mut tmp = [0u8; 512];
    loop {
        if let Some(pos) = prefix.windows(2).position(|w| w == b"\r\n") {
            let line = prefix[..pos].to_vec();
            prefix.drain(..pos + 2);
            return Ok(line);
        }
        if prefix.len() >= max_len {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "chunk line too long",
            ));
        }
        let want = (max_len - prefix.len()).min(tmp.len());
        match reader.read(&mut tmp[..want]) {
            Ok(0) => {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "unexpected EOF in chunked stream",
                ));
            }
            Ok(n) => prefix.extend_from_slice(&tmp[..n]),
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        }
    }
}

fn relay_chunked<R: Read, W: Write>(
    reader: &mut R,
    prefix: &mut Vec<u8>,
    writer: &mut W,
) -> io::Result<u64> {
    let mut total = 0u64;
    loop {
        let line = read_crlf_line(reader, prefix, 4096)?;
        let line_str = std::str::from_utf8(&line)
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "non-UTF8 chunk size"))?;
        let hex_part = line_str.split(';').next().unwrap_or("").trim();
        let size = u64::from_str_radix(hex_part, 16)
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "bad chunk size"))?;
        if size > MAX_CHUNK_SIZE {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "chunk exceeds safety ceiling",
            ));
        }

        let header = format!("{size:x}\r\n");
        writer.write_all(header.as_bytes())?;
        total = total.saturating_add(header.len() as u64);

        if size == 0 {
            // Drain any trailer headers until empty CRLF line.
            let mut trailer_bytes = 0usize;
            loop {
                let tline = read_crlf_line(reader, prefix, 4096)?;
                if tline.is_empty() {
                    writer.write_all(b"\r\n")?;
                    total = total.saturating_add(2);
                    return Ok(total);
                }
                trailer_bytes = trailer_bytes.saturating_add(tline.len() + 2);
                if trailer_bytes > MAX_HEADER_BYTES {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "chunk trailers too large",
                    ));
                }
                writer.write_all(&tline)?;
                writer.write_all(b"\r\n")?;
                total = total.saturating_add((tline.len() + 2) as u64);
            }
        }

        let copied = copy_exact_with_prefix(reader, prefix, writer, size)?;
        total = total.saturating_add(copied);

        // Consume trailing CRLF after chunk payload.
        let mut crlf = [0u8; 2];
        let mut got = 0;
        if !prefix.is_empty() {
            let take = prefix.len().min(2);
            crlf[..take].copy_from_slice(&prefix[..take]);
            prefix.drain(..take);
            got = take;
        }
        while got < 2 {
            match reader.read(&mut crlf[got..]) {
                Ok(0) => {
                    return Err(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "truncated chunk CRLF",
                    ));
                }
                Ok(n) => got += n,
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(e) => return Err(e),
            }
        }
        if &crlf != b"\r\n" {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "invalid chunk terminator",
            ));
        }
        writer.write_all(b"\r\n")?;
        total = total.saturating_add(2);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::TcpListener;
    use std::path::PathBuf;
    use std::thread;
    use ferro_sys::libc_ffi::monotonic_ms;

    #[test]
    fn match_site_enforces_domain_and_segment_prefix_precedence() {
        let sites = vec![
            SiteConfig {
                id: "catchall".to_string(),
                listener_id: "l1".to_string(),
                domains: vec!["*".to_string()],
                path_prefix: "/".to_string(),
                ..SiteConfig::default()
            },
            SiteConfig {
                id: "wild".to_string(),
                listener_id: "l1".to_string(),
                domains: vec!["*.example.com".to_string()],
                path_prefix: "/".to_string(),
                ..SiteConfig::default()
            },
            SiteConfig {
                id: "exact_root".to_string(),
                listener_id: "l1".to_string(),
                domains: vec!["app.example.com".to_string()],
                path_prefix: "/".to_string(),
                ..SiteConfig::default()
            },
            SiteConfig {
                id: "exact_api".to_string(),
                listener_id: "l1".to_string(),
                domains: vec!["app.example.com".to_string()],
                path_prefix: "/api".to_string(),
                ..SiteConfig::default()
            },
        ];

        // Exact + longest prefix wins, stripping :port from Host.
        assert_eq!(
            match_site(&sites, "l1", "app.example.com:8443", "/api/v1").map(|s| s.id.as_str()),
            Some("exact_api")
        );
        // Segment boundary respected: `/apiv2` must NOT match `/api`.
        assert_eq!(
            match_site(&sites, "l1", "app.example.com", "/apiv2").map(|s| s.id.as_str()),
            Some("exact_root")
        );
        // Wildcard wins over catchall `*`.
        assert_eq!(
            match_site(&sites, "l1", "foo.example.com:443", "/").map(|s| s.id.as_str()),
            Some("wild")
        );
        // Catchall matches unrelated hosts.
        assert_eq!(
            match_site(&sites, "l1", "other.org", "/").map(|s| s.id.as_str()),
            Some("catchall")
        );
        // Different listener doesn't match `l1` sites.
        assert!(match_site(&sites, "l2", "app.example.com", "/").is_none());
    }

    fn send_raw_http(addr: std::net::SocketAddr, req: &str) -> String {
        let mut s = TcpStream::connect(addr).unwrap();
        s.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
        s.write_all(req.as_bytes()).unwrap();
        let mut out = Vec::new();
        let _ = s.read_to_end(&mut out);
        String::from_utf8_lossy(&out).into_owned()
    }

    #[test]
    fn loopback_proxy_modes_static_confinement_failover_and_drop444() {
        // 1. Start a backup HTTP backend that echoes X-Forwarded-For and path.
        let backup_srv = TcpListener::bind("127.0.0.1:0").unwrap();
        let backup_port = backup_srv.local_addr().unwrap().port();
        let backup_th = thread::spawn(move || {
            // Serve health probe + 2 proxy requests.
            for _ in 0..3 {
                let Ok((mut s, _)) = backup_srv.accept() else {
                    break;
                };
                let mut buf = [0u8; 2048];
                let n = s.read(&mut buf).unwrap_or(0);
                let txt = String::from_utf8_lossy(&buf[..n]);
                let first = txt.lines().next().unwrap_or("");
                let has_xff = txt.to_ascii_lowercase().contains("x-forwarded-for:");
                let body = format!("BACKUP:{first}:xff={has_xff}");
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = s.write_all(resp.as_bytes());
            }
        });

        // Verify health probe against live backup and dead port.
        let dead_srv = TcpListener::bind("127.0.0.1:0").unwrap();
        let dead_port = dead_srv.local_addr().unwrap().port();
        drop(dead_srv);

        assert!(probe_upstream_health(
            &format!("http://127.0.0.1:{backup_port}"),
            "/healthz"
        ));
        assert!(!probe_upstream_health(
            &format!("http://127.0.0.1:{dead_port}"),
            "/healthz"
        ));

        // 2. Create static root + outside secret + escaping symlink + dotfile.
        let root_base = PathBuf::from(format!(
            "/tmp/fg-static-{}-{}",
            std::process::id(),
            monotonic_ms()
        ));
        let web_root = root_base.join("www");
        fs::create_dir_all(&web_root).unwrap();
        fs::write(web_root.join("index.html"), "<h1>FerroGate</h1>").unwrap();
        fs::write(web_root.join(".secret"), "TOP_SECRET").unwrap();
        fs::write(root_base.join("outside.txt"), "OUTSIDE_SECRET").unwrap();
        let _ = std::os::unix::fs::symlink(
            root_base.join("outside.txt"),
            web_root.join("escape.txt"),
        );

        let listener_cfg = ListenerConfig {
            id: "http_test".to_string(),
            default_action: DefaultAction::Drop444,
            waf_enabled: false, // Test static confinement directly even with WAF off!
            ..ListenerConfig::default()
        };

        let mut cfg = GateConfig::default();
        cfg.sites = vec![
            SiteConfig {
                id: "proxy_failover".to_string(),
                listener_id: "http_test".to_string(),
                domains: vec!["proxy.local".to_string()],
                mode: SiteMode::Proxy,
                upstreams: vec![format!("http://127.0.0.1:{dead_port}")],
                backup_upstreams: vec![format!("http://127.0.0.1:{backup_port}")],
                ..SiteConfig::default()
            },
            SiteConfig {
                id: "redir_site".to_string(),
                listener_id: "http_test".to_string(),
                domains: vec!["go.local".to_string()],
                mode: SiteMode::Redirect,
                redirect_url: "https://target.example.com/ok".to_string(),
                ..SiteConfig::default()
            },
            SiteConfig {
                id: "static_site".to_string(),
                listener_id: "http_test".to_string(),
                domains: vec!["static.local".to_string()],
                mode: SiteMode::Static,
                static_root: web_root.to_string_lossy().into_owned(),
                ..SiteConfig::default()
            },
            SiteConfig {
                id: "fixed_site".to_string(),
                listener_id: "http_test".to_string(),
                domains: vec!["fixed.local".to_string()],
                mode: SiteMode::Fixed,
                fixed_status: 201,
                fixed_body: "CREATED_OK".to_string(),
                ..SiteConfig::default()
            },
        ];

        let proxy_srv = TcpListener::bind("127.0.0.1:0").unwrap();
        let proxy_addr = proxy_srv.local_addr().unwrap();
        let metrics = Arc::new(MetricsHub::new());
        metrics.sync_config(&cfg);
        let waf = Arc::new(WafEngine::new());

        let m_bg = metrics.clone();
        let l_bg = listener_cfg.clone();
        let c_bg = cfg.clone();
        let w_bg = waf.clone();
        let srv_th = thread::spawn(move || {
            for _ in 0..8 {
                let (sock, _) = proxy_srv.accept().unwrap();
                handle_http_connection(sock, &l_bg, &c_bg, &w_bg, &m_bg, "127.0.0.1");
            }
        });

        // A. Primary -> backup failover + X-Forwarded-For injection
        let r_proxy = send_raw_http(
            proxy_addr,
            "GET /hello HTTP/1.1\r\nHost: proxy.local\r\nConnection: close\r\n\r\n",
        );
        assert!(r_proxy.starts_with("HTTP/1.1 200 OK"), "got: {r_proxy}");
        assert!(r_proxy.contains("BACKUP:GET /hello HTTP/1.1:xff=true"));
        assert!(!metrics.is_upstream_healthy(
            "proxy_failover",
            &format!("http://127.0.0.1:{dead_port}")
        ));

        // B. Second request hits healthy backup directly
        let r_proxy2 = send_raw_http(
            proxy_addr,
            "GET /second HTTP/1.1\r\nHost: proxy.local\r\nConnection: close\r\n\r\n",
        );
        assert!(r_proxy2.contains("BACKUP:GET /second HTTP/1.1:xff=true"));

        // C. Redirect 302
        let r_redir = send_raw_http(
            proxy_addr,
            "GET / HTTP/1.1\r\nHost: go.local\r\nConnection: close\r\n\r\n",
        );
        assert!(r_redir.starts_with("HTTP/1.1 302 Found"));
        assert!(r_redir.contains("Location: https://target.example.com/ok\r\n"));

        // D. Fixed 201
        let r_fixed = send_raw_http(
            proxy_addr,
            "GET / HTTP/1.1\r\nHost: fixed.local\r\nConnection: close\r\n\r\n",
        );
        assert!(r_fixed.starts_with("HTTP/1.1 201 Created"));
        assert!(r_fixed.ends_with("CREATED_OK"));

        // E. Static index.html
        let r_static = send_raw_http(
            proxy_addr,
            "GET / HTTP/1.1\r\nHost: static.local\r\nConnection: close\r\n\r\n",
        );
        assert!(r_static.starts_with("HTTP/1.1 200 OK"));
        assert!(r_static.contains("text/html"));
        assert!(r_static.contains("<h1>FerroGate</h1>"));

        // F. Static `../` traversal rejected with 403
        let r_trav = send_raw_http(
            proxy_addr,
            "GET /../outside.txt HTTP/1.1\r\nHost: static.local\r\nConnection: close\r\n\r\n",
        );
        assert!(r_trav.starts_with("HTTP/1.1 403 Forbidden"));
        assert!(!r_trav.contains("OUTSIDE_SECRET"));

        // G. Static symlink escape rejected with 403
        let r_sym = send_raw_http(
            proxy_addr,
            "GET /escape.txt HTTP/1.1\r\nHost: static.local\r\nConnection: close\r\n\r\n",
        );
        assert!(r_sym.starts_with("HTTP/1.1 403 Forbidden"));
        assert!(!r_sym.contains("OUTSIDE_SECRET"));

        // H. Unmatched host -> Drop444 closes silently with 0 bytes!
        let r_drop = send_raw_http(
            proxy_addr,
            "GET / HTTP/1.1\r\nHost: unknown.invalid\r\nConnection: close\r\n\r\n",
        );
        assert!(r_drop.is_empty(), "Drop444 must send 0 bytes, got: {r_drop}");

        srv_th.join().unwrap();
        backup_th.join().unwrap();
        let _ = fs::remove_dir_all(&root_base);
    }

    #[test]
    fn loopback_websocket_upgrade_bidirectional_relay() {
        let ws_srv = TcpListener::bind("127.0.0.1:0").unwrap();
        let ws_port = ws_srv.local_addr().unwrap().port();
        let ws_th = thread::spawn(move || {
            let (mut s, _) = ws_srv.accept().unwrap();
            let mut head = [0u8; 1024];
            let n = s.read(&mut head).unwrap();
            let req_s = String::from_utf8_lossy(&head[..n]);
            assert!(req_s.to_ascii_lowercase().contains("upgrade: websocket"));
            s.write_all(
                b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n",
            )
            .unwrap();
            let mut frame = [0u8; 11];
            s.read_exact(&mut frame).unwrap();
            assert_eq!(&frame, b"WS_PING_123");
            s.write_all(b"WS_PONG_456").unwrap();
        });

        let listener_cfg = ListenerConfig {
            id: "ws_l".to_string(),
            waf_enabled: false,
            ..ListenerConfig::default()
        };
        let mut cfg = GateConfig::default();
        cfg.sites.push(SiteConfig {
            id: "ws_site".to_string(),
            listener_id: "ws_l".to_string(),
            domains: vec!["ws.local".to_string()],
            mode: SiteMode::Proxy,
            upstreams: vec![format!("http://127.0.0.1:{ws_port}")],
            ..SiteConfig::default()
        });

        let proxy_srv = TcpListener::bind("127.0.0.1:0").unwrap();
        let proxy_addr = proxy_srv.local_addr().unwrap();
        let metrics = Arc::new(MetricsHub::new());
        let waf = Arc::new(WafEngine::new());
        let p_th = thread::spawn(move || {
            let (sock, _) = proxy_srv.accept().unwrap();
            handle_http_connection(sock, &listener_cfg, &cfg, &waf, &metrics, "127.0.0.1");
        });

        let mut cli = TcpStream::connect(proxy_addr).unwrap();
        cli.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
        cli.write_all(
            b"GET /ws HTTP/1.1\r\nHost: ws.local\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n",
        )
        .unwrap();
        let mut resp_head = Vec::new();
        let mut b = [0u8; 1];
        while !resp_head.ends_with(b"\r\n\r\n") {
            cli.read_exact(&mut b).unwrap();
            resp_head.push(b[0]);
        }
        assert!(String::from_utf8_lossy(&resp_head).starts_with("HTTP/1.1 101"));
        cli.write_all(b"WS_PING_123").unwrap();
        let mut pong = [0u8; 11];
        cli.read_exact(&mut pong).unwrap();
        assert_eq!(&pong, b"WS_PONG_456");
        let _ = cli.shutdown(Shutdown::Both);
        drop(cli);

        p_th.join().unwrap();
        ws_th.join().unwrap();
    }

    #[test]
    fn loopback_chunked_post_strip_prefix_and_security_guards() {
        let up_srv = TcpListener::bind("127.0.0.1:0").unwrap();
        let up_port = up_srv.local_addr().unwrap().port();
        let up_th = thread::spawn(move || {
            let (mut s, _) = up_srv.accept().unwrap();
            s.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
            let mut raw = Vec::new();
            let mut buf = [0u8; 2048];
            loop {
                match s.read(&mut buf) {
                    Ok(0) => break,
                    Ok(n) => {
                        raw.extend_from_slice(&buf[..n]);
                        if raw.windows(5).any(|w| w == b"0\r\n\r\n") {
                            break;
                        }
                    }
                    Err(_) => break,
                }
            }
            let txt = String::from_utf8_lossy(&raw);
            assert!(
                txt.starts_with("POST /submit?x=1 HTTP/1.1\r\n"),
                "strip_prefix failed: {txt}"
            );
            assert!(txt.contains("5\r\nhello\r\n6\r\n world\r\n0\r\n\r\n"));
            assert!(
                txt.contains(&format!("Host: 127.0.0.1:{up_port}\r\n")),
                "preserve_host=false failed: {txt}"
            );
            let resp = "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n4\r\nDONE\r\n0\r\n\r\n";
            s.write_all(resp.as_bytes()).unwrap();
        });

        let listener_cfg = ListenerConfig {
            id: "http_sec".to_string(),
            default_action: DefaultAction::RedirectHttps,
            waf_enabled: false,
            ..ListenerConfig::default()
        };
        let mut cfg = GateConfig::default();
        cfg.sites.push(SiteConfig {
            id: "api_strip".to_string(),
            listener_id: "http_sec".to_string(),
            domains: vec!["api.local".to_string()],
            path_prefix: "/v1".to_string(),
            mode: SiteMode::Proxy,
            upstreams: vec![format!("http://127.0.0.1:{up_port}")],
            strip_prefix: true,
            preserve_host: false,
            ..SiteConfig::default()
        });

        let proxy_srv = TcpListener::bind("127.0.0.1:0").unwrap();
        let proxy_addr = proxy_srv.local_addr().unwrap();
        let metrics = Arc::new(MetricsHub::new());
        let waf = Arc::new(WafEngine::new());
        let m_bg = metrics.clone();
        let l_bg = listener_cfg.clone();
        let c_bg = cfg.clone();
        let w_bg = waf.clone();
        let srv_th = thread::spawn(move || {
            for _ in 0..4 {
                let (sock, _) = proxy_srv.accept().unwrap();
                handle_http_connection(sock, &l_bg, &c_bg, &w_bg, &m_bg, "127.0.0.1");
            }
        });

        // 1. Chunked POST + strip_prefix + preserve_host=false + chunked response
        let r_chunk = send_raw_http(
            proxy_addr,
            "POST /v1/submit?x=1 HTTP/1.1\r\nHost: api.local\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n5\r\nhello\r\n6\r\n world\r\n0\r\n\r\n",
        );
        assert!(r_chunk.starts_with("HTTP/1.1 200 OK"), "got: {r_chunk}");
        assert!(r_chunk.contains("4\r\nDONE\r\n0\r\n\r\n"));

        // 2. Request smuggling (both Transfer-Encoding and Content-Length) -> 400
        let r_smug = send_raw_http(
            proxy_addr,
            "POST /v1/x HTTP/1.1\r\nHost: api.local\r\nContent-Length: 5\r\nTransfer-Encoding: chunked\r\n\r\n",
        );
        assert!(r_smug.starts_with("HTTP/1.1 400 Bad Request"));

        // 3. Oversized headers (> 16 KiB) -> 431
        let huge = format!(
            "GET / HTTP/1.1\r\nHost: api.local\r\nX-Pad: {}\r\n\r\n",
            "A".repeat(17 * 1024)
        );
        let r_431 = send_raw_http(proxy_addr, &huge);
        assert!(r_431.starts_with("HTTP/1.1 431 Request Header Fields Too Large"));

        // 4. Unmatched host -> DefaultAction::RedirectHttps (301)
        let r_301 = send_raw_http(
            proxy_addr,
            "GET /login?a=1 HTTP/1.1\r\nHost: plain.example.com:8080\r\nConnection: close\r\n\r\n",
        );
        assert!(r_301.starts_with("HTTP/1.1 301 Moved Permanently"));
        assert!(r_301.contains("Location: https://plain.example.com/login?a=1\r\n"));

        srv_th.join().unwrap();
        up_th.join().unwrap();
    }

    #[test]
    fn smuggling_connection_content_length_plus_sign_and_redirect_sanitization() {
        // 1. Upstream asserts Content-Length is preserved cleanly (exactly once) even when client
        //    sends `Connection: Upgrade, Content-Length` attempting hop-by-hop stripping!
        let up_srv = TcpListener::bind("127.0.0.1:0").unwrap();
        let up_port = up_srv.local_addr().unwrap().port();
        let smuggled_body = "GET /admin HTTP/1.1\r\nHost: internal\r\n\r\nXXXXXX";
        assert_eq!(smuggled_body.len(), 45);
        let expected_body = smuggled_body.to_string();

        let up_th = thread::spawn(move || {
            let (mut s, _) = up_srv.accept().unwrap();
            s.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
            let mut raw = Vec::new();
            let mut buf = [0u8; 2048];
            loop {
                match s.read(&mut buf) {
                    Ok(0) => break,
                    Ok(n) => {
                        raw.extend_from_slice(&buf[..n]);
                        if let Some(end) = find_header_end(&raw) {
                            if raw.len() >= end + 45 {
                                break;
                            }
                        }
                    }
                    Err(_) => break,
                }
            }
            let end = find_header_end(&raw).expect("upstream must receive full headers");
            let head_str = String::from_utf8_lossy(&raw[..end]);
            let body_str = String::from_utf8_lossy(&raw[end..]);
            // Verify Content-Length: 45 was NOT stripped and appears exactly once!
            let cl_lines: Vec<&str> = head_str
                .lines()
                .filter(|l| l.to_ascii_lowercase().starts_with("content-length:"))
                .collect();
            assert_eq!(cl_lines, vec!["Content-Length: 45"]);
            assert_eq!(body_str, expected_body);

            // Also respond with `Connection: Content-Length` + `Content-Length: 4` to prove
            // response forwarding never strips Content-Length either!
            let resp = "HTTP/1.1 200 OK\r\nConnection: Content-Length\r\nContent-Length: 4\r\n\r\nSAFE";
            s.write_all(resp.as_bytes()).unwrap();
        });

        let listener_cfg = ListenerConfig {
            id: "smug_l".to_string(),
            default_action: DefaultAction::RedirectHttps,
            waf_enabled: false,
            ..ListenerConfig::default()
        };
        let mut cfg = GateConfig::default();
        cfg.sites.push(SiteConfig {
            id: "smug_site".to_string(),
            listener_id: "smug_l".to_string(),
            domains: vec!["smug.local".to_string()],
            mode: SiteMode::Proxy,
            upstreams: vec![format!("http://127.0.0.1:{up_port}")],
            ..SiteConfig::default()
        });

        let proxy_srv = TcpListener::bind("127.0.0.1:0").unwrap();
        let proxy_addr = proxy_srv.local_addr().unwrap();
        let metrics = Arc::new(MetricsHub::new());
        let waf = Arc::new(WafEngine::new());
        let m_bg = metrics.clone();
        let l_bg = listener_cfg.clone();
        let c_bg = cfg.clone();
        let w_bg = waf.clone();
        let srv_th = thread::spawn(move || {
            for _ in 0..4 {
                let (sock, _) = proxy_srv.accept().unwrap();
                handle_http_connection(sock, &l_bg, &c_bg, &w_bg, &m_bg, "127.0.0.1");
            }
        });

        // A. `Connection: Upgrade, Content-Length` + `Content-Length: 45` cannot strip CL or smuggle.
        let req_a = format!(
            "POST /upload HTTP/1.1\r\nHost: smug.local\r\nConnection: Upgrade, Content-Length\r\nContent-Length: 45\r\n\r\n{smuggled_body}"
        );
        let resp_a = send_raw_http(proxy_addr, &req_a);
        assert!(resp_a.starts_with("HTTP/1.1 200 OK"), "got: {resp_a}");
        assert!(
            resp_a.contains("Content-Length: 4\r\n"),
            "response Content-Length must not be stripped: {resp_a}"
        );
        assert!(resp_a.ends_with("SAFE"));

        // B. `Content-Length: +45` MUST be rejected with 400 Bad Request!
        let resp_plus = send_raw_http(
            proxy_addr,
            "POST /upload HTTP/1.1\r\nHost: smug.local\r\nContent-Length: +45\r\n\r\n",
        );
        assert!(
            resp_plus.starts_with("HTTP/1.1 400 Bad Request"),
            "expected 400 for +45, got: {resp_plus}"
        );

        // C. Conflicting duplicate Content-Length MUST be rejected with 400!
        let resp_dup = send_raw_http(
            proxy_addr,
            "POST /upload HTTP/1.1\r\nHost: smug.local\r\nContent-Length: 4\r\nContent-Length: 5\r\n\r\n",
        );
        assert!(resp_dup.starts_with("HTTP/1.1 400 Bad Request"));

        // D. `DefaultAction::RedirectHttps` sanitizes `//evil.com` to `/`!
        let resp_redir = send_raw_http(
            proxy_addr,
            "GET //evil.com/phish HTTP/1.1\r\nHost: other.example.com\r\nConnection: close\r\n\r\n",
        );
        assert!(resp_redir.starts_with("HTTP/1.1 301 Moved Permanently"));
        assert!(
            resp_redir.contains("Location: https://other.example.com/\r\n"),
            "protocol-relative open redirect must be sanitized: {resp_redir}"
        );

        srv_th.join().unwrap();
        up_th.join().unwrap();
    }

    #[test]
    fn slowloris_header_drip_hits_monotonic_total_deadline() {
        let srv = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = srv.local_addr().unwrap();

        let cli_th = thread::spawn(move || {
            let mut c = TcpStream::connect(addr).unwrap();
            // Drip 1 byte every 60ms without ever terminating headers; total deadline is 220ms.
            for _ in 0..8 {
                if c.write_all(b"G").is_err() {
                    break;
                }
                thread::sleep(Duration::from_millis(60));
            }
        });

        let (mut accepted, _) = srv.accept().unwrap();
        let mut leftover = Vec::new();
        let start = monotonic_ms();
        let res = read_http_request_head(&mut accepted, &mut leftover, 220);
        let elapsed = monotonic_ms().saturating_sub(start);
        assert!(matches!(res, HeadReadResult::IoErr));
        assert!(
            elapsed < 1000,
            "slowloris header read must abort near total deadline, took {elapsed}ms"
        );
        cli_th.join().unwrap();
    }

    #[test]
    fn connect_tcp_timeout_enforces_shared_deadline() {
        // Test expired deadline returns TimedOut immediately without blocking
        let err = resolve_socket_addrs_with_deadline(
            "nonexistent.invalid:80",
            Instant::now(),
        )
        .unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::TimedOut);

        // Multi-address localhost attempt connects cleanly to listening address within shared timeout
        let srv = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = srv.local_addr().unwrap().port();
        let accept_th = thread::spawn(move || srv.accept().is_ok());
        let s = connect_tcp_timeout(&format!("127.0.0.1:{port}"), Duration::from_secs(1)).unwrap();
        drop(s);
        assert!(accept_th.join().unwrap());
    }
}
