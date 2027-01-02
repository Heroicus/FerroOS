// SPDX-License-Identifier: GPL-2.0-only
//! Zero-dependency HTTP/1.1 parser and canonical `openapi.yaml` response/error formatter
//! for HTTP-over-UDS.
//!
//! Hardened against HTTP request smuggling:
//! - Accepts single-layer `Transfer-Encoding: chunked` ONLY when `Content-Length` is absent;
//!   rejects `Content-Length` + `Transfer-Encoding` combinations and duplicate `Transfer-Encoding`
//!   headers with `400 Bad Request`, and rejects non-`chunked` / multi-layer `Transfer-Encoding`
//!   with `501 Not Implemented`.
//! - Rejects duplicate or malformed `Content-Length` headers with `400 Bad Request`.
//! - Enforces strict `MAX_HEADER_BYTES` (16 KiB) and per-route `max_body_bytes` (default 1 MiB)
//!   limits before allocating memory for fixed-length or chunked bodies.

use std::collections::BTreeMap;
use std::io::{self, Read, Write};
use std::sync::atomic::{AtomicU64, Ordering};

use ferro_sys::json::JsonWriter;

pub const MAX_HEADER_BYTES: usize = 16 * 1024;
pub const MAX_BODY_BYTES: usize = 1024 * 1024;
/// Maximum raw binary chunk size accepted exclusively on `POST /api/system/ota/upload`.
pub const MAX_OTA_UPLOAD_CHUNK_BYTES: usize = 2 * 1024 * 1024;
/// Maximum `.tar.gz` config archive size accepted exclusively on `POST /api/system/backup/restore`.
pub const MAX_BACKUP_RESTORE_BYTES: usize = 8 * 1024 * 1024;
/// Maximum encrypted `.ferro` vault payload size accepted on `POST /api/system/vault/{preview,import}`.
pub const MAX_VAULT_UPLOAD_BYTES: usize = 4 * 1024 * 1024;
/// Maximum raw file size accepted exclusively on `POST /api/services/filetransfer`.
pub const MAX_FILETRANSFER_BYTES: usize = 16 * 1024 * 1024;
/// Maximum `.apk` package archive size accepted exclusively on `POST /api/system/packages/upload`.
pub const MAX_PKG_UPLOAD_BYTES: usize = 64 * 1024 * 1024;

/// Normalize legacy `/api/v2/...` paths transparently to canonical `/api/...`.
pub fn normalize_api_path(path: &str) -> String {
    if path == "/api/v2" {
        "/api".to_string()
    } else if let Some(rest) = path.strip_prefix("/api/v2/") {
        format!("/api/{rest}")
    } else {
        path.to_string()
    }
}

static REQUEST_SEQ: AtomicU64 = AtomicU64::new(1);

/// Generate a monotonic request ID for `ApiError` envelopes and audit correlation.
pub fn next_request_id() -> String {
    let seq = REQUEST_SEQ.fetch_add(1, Ordering::Relaxed);
    format!("req-{seq:08x}")
}

/// Sanitize an optional client-supplied `X-Request-Id` header or allocate a fresh one.
pub fn resolve_request_id(header_val: Option<&str>) -> String {
    if let Some(raw) = header_val {
        let trimmed = raw.trim();
        if !trimmed.is_empty()
            && trimmed.len() <= 64
            && trimmed
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
        {
            return trimmed.to_string();
        }
    }
    next_request_id()
}

#[derive(Clone, Debug)]
pub struct HttpRequest {
    pub method: String,
    pub target: String,
    pub path: String,
    pub query: String,
    pub headers: BTreeMap<String, String>,
    pub body: Vec<u8>,
}

impl HttpRequest {
    pub fn header(&self, lower_name: &str) -> Option<&str> {
        self.headers.get(lower_name).map(|s| s.as_str())
    }

    pub fn effective_host(&self) -> Option<&str> {
        self.header("x-forwarded-host").or_else(|| self.header("host"))
    }

    pub fn is_forwarded_https(&self) -> bool {
        self.header("x-forwarded-proto")
            .map(|p| p.eq_ignore_ascii_case("https"))
            .unwrap_or(false)
    }

    pub fn request_id(&self) -> String {
        resolve_request_id(self.header("x-request-id"))
    }

    pub fn query_param(&self, key: &str) -> Option<&str> {
        if self.query.is_empty() {
            return None;
        }
        for pair in self.query.split('&') {
            if let Some((k, v)) = pair.split_once('=') {
                if k == key {
                    return Some(v);
                }
            }
        }
        None
    }

    pub fn query_param_decoded(&self, key: &str) -> Option<String> {
        self.query_param(key).map(percent_decode)
    }
}

fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

/// Full RFC 3986 percent-decoding (rejects NUL `%00`, preserves invalid sequences verbatim).
pub fn percent_decode(s: &str) -> String {
    if !s.contains('%') {
        return s.to_string();
    }
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let (Some(hi), Some(lo)) = (hex_val(bytes[i + 1]), hex_val(bytes[i + 2])) {
                let decoded = (hi << 4) | lo;
                if decoded != 0 {
                    out.push(decoded);
                    i += 3;
                    continue;
                }
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8(out).unwrap_or_else(|_| s.to_string())
}

/// Decode an `application/x-www-form-urlencoded` field (`+` -> space, `%XX` -> UTF-8 bytes)
/// in a single pass so `%2B` stays `+` while bare `+` becomes space. Rejects NUL (`%00`)
/// and invalid UTF-8 sequences.
pub fn form_url_decode(s: &str) -> Option<String> {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0usize;
    while i < bytes.len() {
        match bytes[i] {
            b'+' => {
                out.push(b' ');
                i += 1;
            }
            b'%' if i + 2 < bytes.len() => {
                let Some(hi) = hex_val(bytes[i + 1]) else {
                    out.push(b'%');
                    i += 1;
                    continue;
                };
                let Some(lo) = hex_val(bytes[i + 2]) else {
                    out.push(b'%');
                    i += 1;
                    continue;
                };
                let decoded = (hi << 4) | lo;
                if decoded == 0 {
                    return None;
                }
                out.push(decoded);
                i += 3;
            }
            0 => return None,
            b => {
                out.push(b);
                i += 1;
            }
        }
    }
    String::from_utf8(out).ok()
}

/// Parse an `application/x-www-form-urlencoded` request body into decoded key/value pairs.
pub fn parse_form_urlencoded(body: &[u8]) -> Option<BTreeMap<String, String>> {
    let raw = std::str::from_utf8(body).ok()?;
    let mut map = BTreeMap::new();
    for pair in raw.split('&') {
        if pair.is_empty() {
            continue;
        }
        let (k_raw, v_raw) = pair.split_once('=').unwrap_or((pair, ""));
        let k = form_url_decode(k_raw)?;
        let v = form_url_decode(v_raw)?;
        map.insert(k, v);
    }
    Some(map)
}

/// Decode percent-encoded URL path characters safely without unescaping path-traversal
/// or delimiter characters (`%00`, `%2F`, `%5C`, `%2E`). Fixes `encodeURIComponent(mac)` (`%3A` -> `:`).
fn percent_decode_path_safe(s: &str) -> String {
    if !s.contains('%') {
        return s.to_string();
    }
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let (Some(hi), Some(lo)) = (hex_val(bytes[i + 1]), hex_val(bytes[i + 2])) {
                let decoded = (hi << 4) | lo;
                if decoded != 0 && !matches!(decoded, b'/' | b'\\' | b'.') {
                    out.push(decoded);
                    i += 3;
                    continue;
                }
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8(out).unwrap_or_else(|_| s.to_string())
}

/// Decode safe non-delimiter escapes in query strings (notably `%3A` -> `:` for MACs)
/// while preserving `%26` (`&`) and `%3D` (`=`) so query splitting remains exact.
fn percent_decode_query_safe(s: &str) -> String {
    if !s.contains('%') {
        return s.to_string();
    }
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let (Some(hi), Some(lo)) = (hex_val(bytes[i + 1]), hex_val(bytes[i + 2])) {
                let decoded = (hi << 4) | lo;
                if decoded != 0 && !matches!(decoded, b'&' | b'=' | b'#' | b'?') {
                    out.push(decoded);
                    i += 3;
                    continue;
                }
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8(out).unwrap_or_else(|_| s.to_string())
}

#[derive(Clone, Debug)]
pub struct HttpResponse {
    pub status: u16,
    pub reason: &'static str,
    pub content_type: &'static str,
    pub extra_headers: Vec<(String, String)>,
    pub body: Vec<u8>,
}

impl HttpResponse {
    pub fn json(status: u16, body: String) -> Self {
        Self {
            status,
            reason: status_reason(status),
            content_type: "application/json; charset=utf-8",
            extra_headers: Vec::new(),
            body: body.into_bytes(),
        }
    }

    /// Canonical `openapi.yaml#ApiError` response: `{code, message, request_id, details}`.
    pub fn error_json(status: u16, code: &str, message: &str, request_id: &str) -> Self {
        let mut w = JsonWriter::with_capacity(256);
        w.begin_obj();
        w.kv_str("code", code);
        w.kv_str("message", message);
        w.kv_str("request_id", request_id);
        w.key_obj("details");
        w.end_obj();
        w.end_obj();
        Self::json(status, w.into_string()).with_header("X-Request-Id", request_id)
    }

    /// Canonical `openapi.yaml#ApiError` response with structured `details` JSON object.
    pub fn error_json_with_details(
        status: u16,
        code: &str,
        message: &str,
        request_id: &str,
        details_json: &str,
    ) -> Self {
        let mut w = JsonWriter::with_capacity(256 + details_json.len());
        w.begin_obj();
        w.kv_str("code", code);
        w.kv_str("message", message);
        w.kv_str("request_id", request_id);
        w.kv_raw("details", details_json);
        w.end_obj();
        Self::json(status, w.into_string()).with_header("X-Request-Id", request_id)
    }

    /// Canonical `openapi.yaml#ApiError` response carrying a single string reason in `details`.
    pub fn error_json_reason(
        status: u16,
        code: &str,
        message: &str,
        request_id: &str,
        reason: &str,
    ) -> Self {
        let mut d = JsonWriter::with_capacity(96);
        d.begin_obj();
        d.kv_str("reason", reason);
        d.end_obj();
        Self::error_json_with_details(status, code, message, request_id, &d.into_string())
    }

    pub fn binary(status: u16, body: Vec<u8>) -> Self {
        Self::binary_with_type(status, "application/octet-stream", body)
    }

    pub fn binary_with_type(status: u16, content_type: &'static str, body: Vec<u8>) -> Self {
        Self {
            status,
            reason: status_reason(status),
            content_type,
            extra_headers: Vec::new(),
            body,
        }
    }

    pub fn redirect(status: u16, location: &str) -> Self {
        Self {
            status,
            reason: status_reason(status),
            content_type: "text/plain; charset=utf-8",
            extra_headers: vec![("Location".to_string(), location.to_string())],
            body: Vec::new(),
        }
    }

    pub fn with_header(mut self, name: impl Into<String>, value: impl Into<String>) -> Self {
        self.extra_headers.push((name.into(), value.into()));
        self
    }

    pub fn write_to<W: Write>(&self, out: &mut W) -> io::Result<()> {
        self.write_with_body_mode(out, true)
    }

    pub fn write_head_to<W: Write>(&self, out: &mut W) -> io::Result<()> {
        self.write_with_body_mode(out, false)
    }

    fn write_with_body_mode<W: Write>(&self, out: &mut W, include_body: bool) -> io::Result<()> {
        let has_cache_ctrl = self
            .extra_headers
            .iter()
            .any(|(k, _)| k.eq_ignore_ascii_case("cache-control"));
        let suppress_body_and_cl = matches!(self.status, 100..=199 | 204 | 304);
        if suppress_body_and_cl {
            write!(
                out,
                "HTTP/1.1 {} {}\r\nContent-Type: {}\r\n",
                self.status,
                self.reason,
                self.content_type
            )?;
        } else {
            write!(
                out,
                "HTTP/1.1 {} {}\r\nContent-Type: {}\r\nContent-Length: {}\r\n",
                self.status,
                self.reason,
                self.content_type,
                self.body.len()
            )?;
        }
        if !has_cache_ctrl {
            out.write_all(b"Cache-Control: no-store\r\n")?;
        }
        out.write_all(b"Connection: close\r\n")?;
        for (k, v) in &self.extra_headers {
            write!(out, "{k}: {v}\r\n")?;
        }
        out.write_all(b"\r\n")?;
        if include_body && !suppress_body_and_cl && !self.body.is_empty() {
            out.write_all(&self.body)?;
        }
        out.flush()
    }
}

pub const fn status_reason(code: u16) -> &'static str {
    match code {
        200 => "OK",
        201 => "Created",
        202 => "Accepted",
        204 => "No Content",
        302 => "Found",
        304 => "Not Modified",
        400 => "Bad Request",
        401 => "Unauthorized",
        403 => "Forbidden",
        404 => "Not Found",
        405 => "Method Not Allowed",
        409 => "Conflict",
        413 => "Payload Too Large",
        422 => "Unprocessable Content",
        429 => "Too Many Requests",
        431 => "Request Header Fields Too Large",
        500 => "Internal Server Error",
        501 => "Not Implemented",
        502 => "Bad Gateway",
        503 => "Service Unavailable",
        507 => "Insufficient Storage",
        _ => "Error",
    }
}

#[derive(Debug)]
pub enum ReadHttpError {
    Io(io::Error),
    Http(u16, &'static str, &'static str),
}

/// Read one complete HTTP/1.1 request from `stream` with strict header, body, and smuggling guards.
pub fn read_http_request<R: Read>(stream: &mut R) -> Result<HttpRequest, ReadHttpError> {
    read_http_request_with_continue(stream, &mut || Ok(()))
}

/// Read one complete HTTP/1.1 request from a bidirectional stream, emitting `100 Continue`
/// for `HTTP/1.1` `Expect: 100-continue` uploads once headers and body limits pass validation.
pub fn read_http_request_rw<S: Read + Write>(stream: &mut S) -> Result<HttpRequest, ReadHttpError> {
    let mut raw = Vec::with_capacity(1024);
    let mut chunk = [0u8; 1024];

    let header_end = loop {
        if let Some(pos) = find_crlf_crlf(&raw) {
            break pos;
        }
        if raw.len() > MAX_HEADER_BYTES {
            return Err(ReadHttpError::Http(
                431,
                "VALIDATION_ERROR",
                "request headers exceed 16 KiB",
            ));
        }
        let n = stream.read(&mut chunk).map_err(ReadHttpError::Io)?;
        if n == 0 {
            return Err(ReadHttpError::Http(
                400,
                "VALIDATION_ERROR",
                "unexpected EOF before headers",
            ));
        }
        raw.extend_from_slice(&chunk[..n]);
    };

    read_http_request_from_head(stream, raw, header_end, true)
}

fn read_http_request_with_continue<R: Read>(
    stream: &mut R,
    _noop: &mut dyn FnMut() -> io::Result<()>,
) -> Result<HttpRequest, ReadHttpError> {
    let mut raw = Vec::with_capacity(1024);
    let mut chunk = [0u8; 1024];

    let header_end = loop {
        if let Some(pos) = find_crlf_crlf(&raw) {
            break pos;
        }
        if raw.len() > MAX_HEADER_BYTES {
            return Err(ReadHttpError::Http(
                431,
                "VALIDATION_ERROR",
                "request headers exceed 16 KiB",
            ));
        }
        let n = stream.read(&mut chunk).map_err(ReadHttpError::Io)?;
        if n == 0 {
            return Err(ReadHttpError::Http(
                400,
                "VALIDATION_ERROR",
                "unexpected EOF before headers",
            ));
        }
        raw.extend_from_slice(&chunk[..n]);
    };

    if header_end > MAX_HEADER_BYTES {
        return Err(ReadHttpError::Http(
            431,
            "VALIDATION_ERROR",
            "request headers exceed 16 KiB",
        ));
    }

    let (method, target, path, query, headers, is_chunked, content_length, _send_100) =
        parse_http_head(&raw[..header_end - 4], &raw[header_end..])?;

    let extra = &raw[header_end..];
    read_http_body(
        stream,
        extra,
        method,
        target,
        path,
        query,
        headers,
        is_chunked,
        content_length,
    )
}

fn read_http_request_from_head<S: Read + Write>(
    stream: &mut S,
    raw: Vec<u8>,
    header_end: usize,
    allow_100_continue: bool,
) -> Result<HttpRequest, ReadHttpError> {
    if header_end > MAX_HEADER_BYTES {
        return Err(ReadHttpError::Http(
            431,
            "VALIDATION_ERROR",
            "request headers exceed 16 KiB",
        ));
    }

    let (method, target, path, query, headers, is_chunked, content_length, send_100) =
        parse_http_head(&raw[..header_end - 4], &raw[header_end..])?;

    if allow_100_continue && send_100 {
        stream
            .write_all(b"HTTP/1.1 100 Continue\r\n\r\n")
            .map_err(ReadHttpError::Io)?;
        stream.flush().map_err(ReadHttpError::Io)?;
    }

    let extra = &raw[header_end..];
    read_http_body(
        stream,
        extra,
        method,
        target,
        path,
        query,
        headers,
        is_chunked,
        content_length,
    )
}

#[allow(clippy::type_complexity)]
fn parse_http_head(
    head_bytes: &[u8],
    extra: &[u8],
) -> Result<
    (
        String,
        String,
        String,
        String,
        BTreeMap<String, String>,
        bool,
        usize,
        bool,
    ),
    ReadHttpError,
> {
    let head_str = std::str::from_utf8(head_bytes).map_err(|_| {
        ReadHttpError::Http(400, "VALIDATION_ERROR", "invalid UTF-8 in headers")
    })?;
    let mut lines = head_str.split("\r\n");
    let req_line = lines.next().ok_or(ReadHttpError::Http(
        400,
        "VALIDATION_ERROR",
        "empty request line",
    ))?;
    let mut parts = req_line.split_ascii_whitespace();
    let method = parts
        .next()
        .ok_or(ReadHttpError::Http(
            400,
            "VALIDATION_ERROR",
            "missing HTTP method",
        ))?
        .to_string();
    let target = parts
        .next()
        .ok_or(ReadHttpError::Http(
            400,
            "VALIDATION_ERROR",
            "missing HTTP target",
        ))?
        .to_string();
    let version = parts.next().ok_or(ReadHttpError::Http(
        400,
        "VALIDATION_ERROR",
        "missing HTTP version",
    ))?;
    if !version.starts_with("HTTP/1.") {
        return Err(ReadHttpError::Http(
            400,
            "VALIDATION_ERROR",
            "unsupported HTTP version",
        ));
    }

    let (path, query) = match target.split_once('?') {
        Some((p, q)) => (percent_decode_path_safe(p), percent_decode_query_safe(q)),
        None => (percent_decode_path_safe(&target), String::new()),
    };

    let mut headers = BTreeMap::new();
    let mut content_length: usize = 0;
    let mut seen_content_length = false;
    let mut seen_transfer_encoding = false;
    let mut is_chunked = false;
    let mut expect_100_continue = false;
    let norm_path = normalize_api_path(&path);
    let is_ota_upload = method == "POST" && norm_path == "/api/system/ota/upload";
    let is_backup_restore = method == "POST" && norm_path == "/api/system/backup/restore";
    let is_vault_upload = method == "POST"
        && matches!(
            norm_path.as_str(),
            "/api/system/vault/preview" | "/api/system/vault/import"
        );
    let is_filetransfer = method == "POST" && norm_path == "/api/services/filetransfer";
    let is_pkg_upload = method == "POST" && norm_path == "/api/system/packages/upload";
    let (max_body_bytes, too_large_msg) = if is_pkg_upload {
        (MAX_PKG_UPLOAD_BYTES, "package archive exceeds 64 MiB")
    } else if is_filetransfer {
        (MAX_FILETRANSFER_BYTES, "file upload exceeds 16 MiB")
    } else if is_backup_restore {
        (MAX_BACKUP_RESTORE_BYTES, "backup archive exceeds 8 MiB")
    } else if is_vault_upload {
        (MAX_VAULT_UPLOAD_BYTES, "encrypted vault payload exceeds 4 MiB")
    } else if is_ota_upload {
        (MAX_OTA_UPLOAD_CHUNK_BYTES, "firmware upload chunk exceeds 2 MiB")
    } else {
        (MAX_BODY_BYTES, "request body exceeds 1 MiB")
    };

    for line in lines {
        if line.is_empty() {
            continue;
        }
        let Some((k, v)) = line.split_once(':') else {
            return Err(ReadHttpError::Http(
                400,
                "VALIDATION_ERROR",
                "malformed HTTP header",
            ));
        };
        // RFC 9112 §5.1 smuggling defense: reject empty or whitespace-containing header names
        // (e.g. `Transfer-Encoding : chunked` or `Content-Length : 5`).
        if k.is_empty() || k.bytes().any(|b| b.is_ascii_whitespace()) {
            return Err(ReadHttpError::Http(
                400,
                "VALIDATION_ERROR",
                "malformed HTTP header name",
            ));
        }
        let key = k.to_ascii_lowercase();
        let val = v.trim().to_string();

        // Smuggling defense (RFC 9112 §6.1 / §6.3):
        // 1. Accept ONLY single-layer `Transfer-Encoding: chunked` on HTTP/1.1 (and only when
        //    `Content-Length` is absent). Reject HTTP/1.0 TE and duplicate TE headers with 400,
        //    and any non-`chunked` / multi-layer TE value with 501.
        if key == "transfer-encoding" {
            if version != "HTTP/1.1" {
                return Err(ReadHttpError::Http(
                    400,
                    "VALIDATION_ERROR",
                    "Transfer-Encoding requires HTTP/1.1",
                ));
            }
            if seen_transfer_encoding {
                return Err(ReadHttpError::Http(
                    400,
                    "VALIDATION_ERROR",
                    "duplicate Transfer-Encoding header rejected",
                ));
            }
            seen_transfer_encoding = true;
            if val.eq_ignore_ascii_case("chunked") {
                is_chunked = true;
            } else {
                return Err(ReadHttpError::Http(
                    501,
                    "VALIDATION_ERROR",
                    "only single-layer Transfer-Encoding: chunked is supported",
                ));
            }
        }

        // 2. Reject duplicate, comma-separated, or non-numeric Content-Length headers.
        if key == "content-length" {
            if seen_content_length {
                return Err(ReadHttpError::Http(
                    400,
                    "VALIDATION_ERROR",
                    "duplicate Content-Length header rejected",
                ));
            }
            if val.is_empty() || !val.bytes().all(|b| b.is_ascii_digit()) {
                return Err(ReadHttpError::Http(
                    400,
                    "VALIDATION_ERROR",
                    "invalid Content-Length value",
                ));
            }
            content_length = val.parse::<usize>().map_err(|_| {
                ReadHttpError::Http(400, "VALIDATION_ERROR", "invalid Content-Length")
            })?;
            if content_length > max_body_bytes {
                return Err(ReadHttpError::Http(
                    413,
                    "VALIDATION_ERROR",
                    too_large_msg,
                ));
            }
            seen_content_length = true;
        }

        if key == "expect" && val.eq_ignore_ascii_case("100-continue") {
            expect_100_continue = true;
        }

        if key == "cookie" {
            headers
                .entry(key)
                .and_modify(|existing: &mut String| {
                    existing.push_str("; ");
                    existing.push_str(&val);
                })
                .or_insert(val);
        } else {
            headers.insert(key, val);
        }
    }

    // Smuggling defense (RFC 9112 §6.3): NEVER accept both Content-Length and Transfer-Encoding.
    if seen_transfer_encoding && seen_content_length {
        return Err(ReadHttpError::Http(
            400,
            "VALIDATION_ERROR",
            "conflicting Content-Length and Transfer-Encoding headers rejected",
        ));
    }

    let send_100 =
        version == "HTTP/1.1" && expect_100_continue && (is_chunked || content_length > 0) && extra.is_empty();
    Ok((
        method,
        target,
        path,
        query,
        headers,
        is_chunked,
        content_length,
        send_100,
    ))
}

#[allow(clippy::too_many_arguments)]
fn read_http_body<R: Read>(
    stream: &mut R,
    extra: &[u8],
    method: String,
    target: String,
    path: String,
    query: String,
    headers: BTreeMap<String, String>,
    is_chunked: bool,
    content_length: usize,
) -> Result<HttpRequest, ReadHttpError> {
    let norm_path = normalize_api_path(&path);
    let is_ota_upload = method == "POST" && norm_path == "/api/system/ota/upload";
    let is_backup_restore = method == "POST" && norm_path == "/api/system/backup/restore";
    let is_vault_upload = method == "POST"
        && matches!(
            norm_path.as_str(),
            "/api/system/vault/preview" | "/api/system/vault/import"
        );
    let is_filetransfer = method == "POST" && norm_path == "/api/services/filetransfer";
    let is_pkg_upload = method == "POST" && norm_path == "/api/system/packages/upload";
    let (max_body_bytes, too_large_msg) = if is_pkg_upload {
        (MAX_PKG_UPLOAD_BYTES, "package archive exceeds 64 MiB")
    } else if is_filetransfer {
        (MAX_FILETRANSFER_BYTES, "file upload exceeds 16 MiB")
    } else if is_backup_restore {
        (MAX_BACKUP_RESTORE_BYTES, "backup archive exceeds 8 MiB")
    } else if is_vault_upload {
        (MAX_VAULT_UPLOAD_BYTES, "encrypted vault payload exceeds 4 MiB")
    } else if is_ota_upload {
        (MAX_OTA_UPLOAD_CHUNK_BYTES, "firmware upload chunk exceeds 2 MiB")
    } else {
        (MAX_BODY_BYTES, "request body exceeds 1 MiB")
    };
    let body = if is_chunked {
        read_chunked_body(extra, stream, max_body_bytes, too_large_msg)?
    } else {
        let mut body = Vec::with_capacity(content_length.min(1024 * 1024));
        if !extra.is_empty() {
            let take = extra.len().min(content_length);
            body.extend_from_slice(&extra[..take]);
        }
        let mut body_buf = [0u8; 16 * 1024];
        while body.len() < content_length {
            let want = (content_length - body.len()).min(body_buf.len());
            let n = stream.read(&mut body_buf[..want]).map_err(ReadHttpError::Io)?;
            if n == 0 {
                return Err(ReadHttpError::Http(
                    400,
                    "VALIDATION_ERROR",
                    "unexpected EOF in request body",
                ));
            }
            body.extend_from_slice(&body_buf[..n]);
        }
        body
    };

    Ok(HttpRequest {
        method,
        target,
        path,
        query,
        headers,
        body,
    })
}

const MAX_CHUNK_LINE_BYTES: usize = 4096;

struct ChunkReader<'a, R: Read> {
    buf: Vec<u8>,
    pos: usize,
    stream: &'a mut R,
}

impl<'a, R: Read> ChunkReader<'a, R> {
    fn new(initial: &[u8], stream: &'a mut R) -> Self {
        Self {
            buf: initial.to_vec(),
            pos: 0,
            stream,
        }
    }

    fn compact_if_needed(&mut self) {
        if self.pos > 0 && (self.pos == self.buf.len() || self.pos >= 4096) {
            self.buf.drain(..self.pos);
            self.pos = 0;
        }
    }

    fn fill(&mut self) -> Result<usize, ReadHttpError> {
        self.compact_if_needed();
        let mut tmp = [0u8; 4096];
        loop {
            match self.stream.read(&mut tmp) {
                Ok(n) => {
                    if n > 0 {
                        self.buf.extend_from_slice(&tmp[..n]);
                    }
                    return Ok(n);
                }
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(e) => return Err(ReadHttpError::Io(e)),
            }
        }
    }

    fn read_crlf_line(
        &mut self,
        max_len: usize,
        too_long_status: u16,
        too_long_msg: &'static str,
    ) -> Result<Vec<u8>, ReadHttpError> {
        let mut scan_offset = 0usize;
        loop {
            let avail = &self.buf[self.pos..];
            let limit = avail.len().min(max_len.saturating_add(2));
            while scan_offset < limit {
                if avail[scan_offset] == b'\n' {
                    if scan_offset == 0 || avail[scan_offset - 1] != b'\r' {
                        return Err(ReadHttpError::Http(
                            400,
                            "VALIDATION_ERROR",
                            "malformed chunked line terminator",
                        ));
                    }
                    let line_len = scan_offset - 1;
                    if line_len > max_len {
                        return Err(ReadHttpError::Http(
                            too_long_status,
                            "VALIDATION_ERROR",
                            too_long_msg,
                        ));
                    }
                    let line = avail[..line_len].to_vec();
                    if line.contains(&b'\r') {
                        return Err(ReadHttpError::Http(
                            400,
                            "VALIDATION_ERROR",
                            "bare CR in chunked framing rejected",
                        ));
                    }
                    self.pos += scan_offset + 1;
                    return Ok(line);
                }
                scan_offset += 1;
            }
            if avail.len() > max_len.saturating_add(1) {
                return Err(ReadHttpError::Http(
                    too_long_status,
                    "VALIDATION_ERROR",
                    too_long_msg,
                ));
            }
            let n = self.fill()?;
            if n == 0 {
                return Err(ReadHttpError::Http(
                    400,
                    "VALIDATION_ERROR",
                    "unexpected EOF in chunked body",
                ));
            }
        }
    }

    fn read_exact_into(&mut self, dst: &mut Vec<u8>, mut count: usize) -> Result<(), ReadHttpError> {
        while count > 0 {
            let avail = self.buf.len() - self.pos;
            if avail > 0 {
                let take = avail.min(count);
                dst.extend_from_slice(&self.buf[self.pos..self.pos + take]);
                self.pos += take;
                count -= take;
                continue;
            }
            self.buf.clear();
            self.pos = 0;
            let mut tmp = [0u8; 16 * 1024];
            let want = count.min(tmp.len());
            let n = loop {
                match self.stream.read(&mut tmp[..want]) {
                    Ok(n) => break n,
                    Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                    Err(e) => return Err(ReadHttpError::Io(e)),
                }
            };
            if n == 0 {
                return Err(ReadHttpError::Http(
                    400,
                    "VALIDATION_ERROR",
                    "unexpected EOF in chunked body",
                ));
            }
            dst.extend_from_slice(&tmp[..n]);
            count -= n;
        }
        Ok(())
    }

    fn consume_crlf(&mut self) -> Result<(), ReadHttpError> {
        let mut crlf = Vec::with_capacity(2);
        self.read_exact_into(&mut crlf, 2)?;
        if crlf != b"\r\n" {
            return Err(ReadHttpError::Http(
                400,
                "VALIDATION_ERROR",
                "malformed chunk terminator",
            ));
        }
        Ok(())
    }
}

/// Decode a strict RFC 9112 §7.1 single-layer `Transfer-Encoding: chunked` body
/// while enforcing `max_body_bytes` BEFORE allocating or reading each chunk.
fn read_chunked_body<R: Read>(
    extra: &[u8],
    stream: &mut R,
    max_body_bytes: usize,
    too_large_msg: &'static str,
) -> Result<Vec<u8>, ReadHttpError> {
    let mut reader = ChunkReader::new(extra, stream);
    let mut body = Vec::new();

    loop {
        let raw_line = reader.read_crlf_line(
            MAX_CHUNK_LINE_BYTES,
            400,
            "chunk size line exceeds limit",
        )?;
        let line = std::str::from_utf8(&raw_line).map_err(|_| {
            ReadHttpError::Http(400, "VALIDATION_ERROR", "invalid UTF-8 in chunk size")
        })?;
        let size_hex = match line.split_once(';') {
            Some((sz, _ext)) => sz.trim_end_matches([' ', '\t']),
            None => line,
        };
        if size_hex.is_empty()
            || size_hex.len() > 16
            || !size_hex.bytes().all(|b| b.is_ascii_hexdigit())
        {
            return Err(ReadHttpError::Http(
                400,
                "VALIDATION_ERROR",
                "invalid chunk size",
            ));
        }
        let chunk_size = usize::from_str_radix(size_hex, 16).map_err(|_| {
            ReadHttpError::Http(400, "VALIDATION_ERROR", "invalid chunk size")
        })?;

        if chunk_size == 0 {
            // Consume optional trailer section terminated by an empty CRLF line.
            let mut trailer_bytes = 0usize;
            loop {
                let remaining = MAX_HEADER_BYTES.saturating_sub(trailer_bytes);
                let trailer = reader.read_crlf_line(
                    remaining,
                    431,
                    "chunked trailers exceed 16 KiB",
                )?;
                if trailer.is_empty() {
                    break;
                }
                trailer_bytes = trailer_bytes.saturating_add(trailer.len() + 2);
                if trailer_bytes > MAX_HEADER_BYTES {
                    return Err(ReadHttpError::Http(
                        431,
                        "VALIDATION_ERROR",
                        "chunked trailers exceed 16 KiB",
                    ));
                }
            }
            return Ok(body);
        }

        let Some(next_total) = body.len().checked_add(chunk_size) else {
            return Err(ReadHttpError::Http(413, "VALIDATION_ERROR", too_large_msg));
        };
        if next_total > max_body_bytes {
            return Err(ReadHttpError::Http(413, "VALIDATION_ERROR", too_large_msg));
        }

        reader.read_exact_into(&mut body, chunk_size)?;
        reader.consume_crlf()?;
    }
}

fn find_crlf_crlf(buf: &[u8]) -> Option<usize> {
    if buf.len() < 4 {
        return None;
    }
    for i in 3..buf.len() {
        if buf[i - 3] == b'\r' && buf[i - 2] == b'\n' && buf[i - 1] == b'\r' && buf[i] == b'\n' {
            return Some(i + 1);
        }
    }
    None
}

/// Find the JSON value slice immediately following `"key" :` (skipping whitespace).
fn find_json_value_start<'a>(json: &'a str, key: &str) -> Option<&'a str> {
    let needle = format!("\"{key}\"");
    let mut rest = json;
    while let Some(pos) = rest.find(&needle) {
        let after_key = rest[pos + needle.len()..].trim_start();
        let Some(after_colon) = after_key.strip_prefix(':') else {
            rest = &rest[pos + needle.len()..];
            continue;
        };
        return Some(after_colon.trim_start());
    }
    None
}

/// Extract a flat string value `"key": "value"` from a JSON object payload.
pub fn extract_json_string(json: &str, key: &str) -> Option<String> {
    let after_colon = find_json_value_start(json, key)?;
    let mut chars = after_colon.strip_prefix('"')?.chars();
    let mut out = String::new();
    while let Some(ch) = chars.next() {
        match ch {
            '"' => return Some(out),
            '\\' => match chars.next()? {
                '"' => out.push('"'),
                '\\' => out.push('\\'),
                '/' => out.push('/'),
                'n' => out.push('\n'),
                'r' => out.push('\r'),
                't' => out.push('\t'),
                other => out.push(other),
            },
            c => out.push(c),
        }
    }
    None
}

/// Extract a flat unsigned integer `"key": 12345` (or quoted `"12345"`) from a JSON object payload.
pub fn extract_json_u64(json: &str, key: &str) -> Option<u64> {
    let after_colon = find_json_value_start(json, key)?;
    if let Some(quoted) = after_colon.strip_prefix('"') {
        let end = quoted.bytes().take_while(|b| b.is_ascii_digit()).count();
        if end > 0 && quoted.as_bytes().get(end) == Some(&b'"') {
            return quoted[..end].parse::<u64>().ok();
        }
        return None;
    }
    let end = after_colon
        .bytes()
        .take_while(|b| b.is_ascii_digit())
        .count();
    if end == 0 {
        return None;
    }
    after_colon[..end].parse::<u64>().ok()
}

/// Extract a flat boolean `"key": true|false` from a JSON object payload.
pub fn extract_json_bool(json: &str, key: &str) -> Option<bool> {
    let after_colon = find_json_value_start(json, key)?;
    if after_colon.starts_with("true") {
        Some(true)
    } else if after_colon.starts_with("false") {
        Some(false)
    } else {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn percent_decode_handles_mac_in_path_and_query_safely() {
        assert_eq!(
            percent_decode_path_safe("/api/clients/aa%3Abb%3Acc%3Add%3Aee%3Aff/action"),
            "/api/clients/aa:bb:cc:dd:ee:ff/action"
        );
        // Traversal bytes stay encoded
        assert_eq!(percent_decode_path_safe("/api/%2e%2e%2fetc"), "/api/%2e%2e%2fetc");
        // Query decodes %3A without breaking & or =
        assert_eq!(
            percent_decode_query_safe("mac=AA%3ABB%3ACC%3ADD%3AEE%3AFF&note=a%26b%3Dc"),
            "mac=AA:BB:CC:DD:EE:FF&note=a%26b%3Dc"
        );
        assert_eq!(percent_decode("a%26b%3Dc"), "a&b=c");
        assert_eq!(normalize_api_path("/api/v2/overview"), "/api/overview");
        assert_eq!(normalize_api_path("/api/overview"), "/api/overview");
    }

    #[test]
    fn extract_json_u64_accepts_number_and_quoted_digits() {
        assert_eq!(extract_json_u64(r#"{"cachesize":8000}"#, "cachesize"), Some(8000));
        assert_eq!(extract_json_u64(r#"{"cachesize":"8000"}"#, "cachesize"), Some(8000));
        assert_eq!(extract_json_u64(r#"{"cachesize":"8000ms"}"#, "cachesize"), None);
    }

    #[test]
    fn mihomo_upload_keeps_one_mib_body_limit_even_on_v2() {
        for prefix in ["/api", "/api/v2"] {
            let raw = format!(
                "POST {prefix}/system/app-config/mihomo-upload?offset=0 HTTP/1.1\r\nHost: localhost\r\nContent-Length: {}\r\n\r\n",
                MAX_BODY_BYTES + 1
            );
            assert!(matches!(read_http_request(&mut raw.as_bytes()), Err(ReadHttpError::Http(413, _, _))));
        }
    }

    #[test]
    fn ota_upload_route_allows_2mib_chunk_while_other_routes_enforce_1mib() {
        let ok_len = 1_572_864usize; // 1.5 MiB
        let mut raw_ok = format!(
            "POST /api/system/ota/upload?offset=0&total={ok_len}&filename=fw.bin&final=1 HTTP/1.1\r\nHost: localhost\r\nContent-Length: {ok_len}\r\n\r\n"
        )
        .into_bytes();
        raw_ok.extend(std::iter::repeat_n(0x5Au8, ok_len));
        let mut cur = std::io::Cursor::new(raw_ok);
        let parsed = read_http_request(&mut cur).expect("1.5 MiB OTA upload chunk must succeed");
        assert_eq!(parsed.body.len(), ok_len);

        // > 2 MiB on OTA upload MUST be rejected with 413
        let over_2m = MAX_OTA_UPLOAD_CHUNK_BYTES + 1;
        let raw_over = format!(
            "POST /api/system/ota/upload?offset=0&total={over_2m}&filename=fw.bin&final=0 HTTP/1.1\r\nHost: localhost\r\nContent-Length: {over_2m}\r\n\r\n"
        );
        let mut cur2 = std::io::Cursor::new(raw_over.into_bytes());
        match read_http_request(&mut cur2) {
            Err(ReadHttpError::Http(413, _, _)) => {}
            other => panic!("expected 413 for >2MiB OTA chunk, got {other:?}"),
        }

        // > 1 MiB on non-upload route MUST still be rejected with 413
        let over_1m = MAX_BODY_BYTES + 1;
        let raw_other = format!(
            "POST /api/system/general HTTP/1.1\r\nHost: localhost\r\nContent-Length: {over_1m}\r\n\r\n"
        );
        let mut cur3 = std::io::Cursor::new(raw_other.into_bytes());
        match read_http_request(&mut cur3) {
            Err(ReadHttpError::Http(413, _, msg)) => assert_eq!(msg, "request body exceeds 1 MiB"),
            other => panic!("expected 413 for >1MiB regular route, got {other:?}"),
        }

        // POST /api/system/backup/restore allows up to 8 MiB and rejects > 8 MiB with 413
        let ok_bak = 2_621_440usize; // 2.5 MiB
        let mut raw_bak = format!(
            "POST /api/system/backup/restore HTTP/1.1\r\nHost: localhost\r\nContent-Length: {ok_bak}\r\n\r\n"
        )
        .into_bytes();
        raw_bak.extend(std::iter::repeat_n(0x1Fu8, ok_bak));
        let mut cur4 = std::io::Cursor::new(raw_bak);
        let parsed_bak =
            read_http_request(&mut cur4).expect("2.5 MiB backup archive restore must succeed");
        assert_eq!(parsed_bak.body.len(), ok_bak);

        let over_8m = MAX_BACKUP_RESTORE_BYTES + 1;
        let raw_bak_over = format!(
            "POST /api/system/backup/restore HTTP/1.1\r\nHost: localhost\r\nContent-Length: {over_8m}\r\n\r\n"
        );
        let mut cur5 = std::io::Cursor::new(raw_bak_over.into_bytes());
        match read_http_request(&mut cur5) {
            Err(ReadHttpError::Http(413, _, msg)) => assert_eq!(msg, "backup archive exceeds 8 MiB"),
            other => panic!("expected 413 for >8MiB backup restore, got {other:?}"),
        }

        // POST /api/services/filetransfer (and legacy /api/v2/services/filetransfer) allows up to 16 MiB
        let ok_ft = 9 * 1024 * 1024usize;
        let mut raw_ft = format!(
            "POST /api/services/filetransfer?filename=pkg.apk HTTP/1.1\r\nHost: localhost\r\nContent-Length: {ok_ft}\r\n\r\n"
        )
        .into_bytes();
        raw_ft.extend(std::iter::repeat_n(0x41u8, ok_ft));
        let mut cur6 = std::io::Cursor::new(raw_ft);
        let parsed_ft =
            read_http_request(&mut cur6).expect("9 MiB filetransfer upload must succeed");
        assert_eq!(parsed_ft.body.len(), ok_ft);

        let over_16m = MAX_FILETRANSFER_BYTES + 1;
        let raw_ft_over = format!(
            "POST /api/v2/services/filetransfer?filename=big.bin HTTP/1.1\r\nHost: localhost\r\nContent-Length: {over_16m}\r\n\r\n"
        );
        let mut cur7 = std::io::Cursor::new(raw_ft_over.into_bytes());
        match read_http_request(&mut cur7) {
            Err(ReadHttpError::Http(413, _, msg)) => assert_eq!(msg, "file upload exceeds 16 MiB"),
            other => panic!("expected 413 for >16MiB filetransfer, got {other:?}"),
        }
    }

    #[test]
    fn chunked_transfer_encoding_parses_valid_json_and_blocks_smuggling_and_oversize() {
        // 1. Valid multi-chunk JSON body (with chunk-ext and trailer) decoded cleanly
        let raw = concat!(
            "POST /cgi-bin/luci/admin/ubus HTTP/1.1\r\n",
            "Host: 192.168.10.1\r\n",
            "Content-Type: application/json\r\n",
            "Transfer-Encoding: Chunked\r\n",
            "\r\n",
            "a;ext=1\r\n",
            "{\"jsonrpc\"\r\n",
            "11\r\n",
            ":\"2.0\",\"id\":1,\"m\"\r\n",
            "6\r\n",
            ":true}\r\n",
            "0\r\n",
            "X-Trailer: ok\r\n",
            "\r\n"
        );
        let parsed = read_http_request(&mut raw.as_bytes()).expect("valid chunked JSON must parse");
        assert_eq!(parsed.path, "/cgi-bin/luci/admin/ubus");
        assert_eq!(
            std::str::from_utf8(&parsed.body).unwrap(),
            r#"{"jsonrpc":"2.0","id":1,"m":true}"#
        );

        // 2. Fragmented 1-byte-at-a-time streaming chunked input also parses cleanly
        struct OneByteReader<'a>(&'a [u8]);
        impl Read for OneByteReader<'_> {
            fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
                if self.0.is_empty() || buf.is_empty() {
                    return Ok(0);
                }
                buf[0] = self.0[0];
                self.0 = &self.0[1..];
                Ok(1)
            }
        }
        let mut slow = OneByteReader(raw.as_bytes());
        let parsed_slow = read_http_request(&mut slow).expect("1-byte chunked stream must parse");
        assert_eq!(parsed_slow.body, parsed.body);

        // 3. CL + TE smuggling (both header orders), duplicate TE, obs-whitespace before colon,
        //    and HTTP/1.0 Transfer-Encoding -> strictly 400
        for smuggling in [
            "POST /ubus HTTP/1.1\r\nHost: 192.168.10.1\r\nContent-Length: 5\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n",
            "POST /ubus HTTP/1.1\r\nHost: 192.168.10.1\r\nTransfer-Encoding: chunked\r\nContent-Length: 5\r\n\r\n0\r\n\r\n",
            "POST /ubus HTTP/1.1\r\nHost: 192.168.10.1\r\nTransfer-Encoding: chunked\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n",
            "POST /ubus HTTP/1.1\r\nHost: 192.168.10.1\r\nTransfer-Encoding : chunked\r\n\r\n0\r\n\r\n",
            "POST /ubus HTTP/1.0\r\nHost: 192.168.10.1\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n",
        ] {
            match read_http_request(&mut smuggling.as_bytes()) {
                Err(ReadHttpError::Http(400, "VALIDATION_ERROR", _)) => {}
                other => panic!("expected 400 smuggling rejection, got {other:?}"),
            }
        }

        // 4. Non-chunked / multi-layer Transfer-Encoding -> strictly 501
        for bad_te in [
            "POST /ubus HTTP/1.1\r\nHost: 192.168.10.1\r\nTransfer-Encoding: gzip\r\n\r\n",
            "POST /ubus HTTP/1.1\r\nHost: 192.168.10.1\r\nTransfer-Encoding: gzip, chunked\r\n\r\n0\r\n\r\n",
            "POST /ubus HTTP/1.1\r\nHost: 192.168.10.1\r\nTransfer-Encoding: chunked, chunked\r\n\r\n0\r\n\r\n",
        ] {
            match read_http_request(&mut bad_te.as_bytes()) {
                Err(ReadHttpError::Http(501, "VALIDATION_ERROR", _)) => {}
                other => panic!("expected 501 for unsupported TE, got {other:?}"),
            }
        }

        // 5. Oversized chunked body rejected with 413 BEFORE allocating (zero OOM on huge hex)
        let huge_hex = "POST /ubus HTTP/1.1\r\nHost: 192.168.10.1\r\nTransfer-Encoding: chunked\r\n\r\n7fffffff\r\n";
        match read_http_request(&mut huge_hex.as_bytes()) {
            Err(ReadHttpError::Http(413, "VALIDATION_ERROR", _)) => {}
            other => panic!("expected 413 for huge chunk size, got {other:?}"),
        }

        let mut cum_over = b"POST /ubus HTTP/1.1\r\nHost: 192.168.10.1\r\nTransfer-Encoding: chunked\r\n\r\n".to_vec();
        let half = MAX_BODY_BYTES / 2 + 16;
        cum_over.extend_from_slice(format!("{half:x}\r\n").as_bytes());
        cum_over.extend(std::iter::repeat_n(b'a', half));
        cum_over.extend_from_slice(b"\r\n");
        cum_over.extend_from_slice(format!("{half:x}\r\n").as_bytes());
        match read_http_request(&mut cum_over.as_slice()) {
            Err(ReadHttpError::Http(413, "VALIDATION_ERROR", _)) => {}
            other => panic!("expected 413 for cumulative >1MiB chunked body, got {other:?}"),
        }

        // 6. Malformed chunk framing / truncated chunk -> 400
        for malformed in [
            "POST /ubus HTTP/1.1\r\nHost: 192.168.10.1\r\nTransfer-Encoding: chunked\r\n\r\nzz\r\n",
            "POST /ubus HTTP/1.1\r\nHost: 192.168.10.1\r\nTransfer-Encoding: chunked\r\n\r\n4\r\nabcdXX0\r\n\r\n",
            "POST /ubus HTTP/1.1\r\nHost: 192.168.10.1\r\nTransfer-Encoding: chunked\r\n\r\n4\r\nab",
        ] {
            match read_http_request(&mut malformed.as_bytes()) {
                Err(ReadHttpError::Http(400, "VALIDATION_ERROR", _)) => {}
                other => panic!("expected 400 for malformed chunked body, got {other:?}"),
            }
        }
    }

    #[test]
    fn form_urlencoded_decodes_plus_percent_special_chars_and_utf8_safely() {
        let form = parse_form_urlencoded(
            b"luci_username=root&luci_password=a%2Bb+c%231%252%263%3D4%E5%AF%86",
        )
        .expect("valid form body");
        assert_eq!(form.get("luci_username").map(String::as_str), Some("root"));
        assert_eq!(
            form.get("luci_password").map(String::as_str),
            Some("a+b c#1%2&3=4密")
        );
        // NUL byte injection rejected
        assert!(parse_form_urlencoded(b"luci_password=abc%00def").is_none());
    }

    #[test]
    fn expect_100_continue_emits_interim_response_and_204_304_omit_content_length() {
        use std::io::Write;
        use std::net::{TcpListener, TcpStream};

        let mut buf204 = Vec::new();
        HttpResponse::binary_with_type(204, "text/plain; charset=utf-8", Vec::new())
            .write_to(&mut buf204)
            .unwrap();
        let s204 = std::str::from_utf8(&buf204).unwrap();
        assert!(s204.starts_with("HTTP/1.1 204 No Content\r\n"), "{s204}");
        assert!(!s204.to_ascii_lowercase().contains("content-length:"), "{s204}");

        let mut buf304 = Vec::new();
        HttpResponse::binary_with_type(304, "application/javascript", Vec::new())
            .write_to(&mut buf304)
            .unwrap();
        let s304 = std::str::from_utf8(&buf304).unwrap();
        assert!(s304.starts_with("HTTP/1.1 304 Not Modified\r\n"), "{s304}");
        assert!(!s304.to_ascii_lowercase().contains("content-length:"), "{s304}");

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let srv = std::thread::spawn(move || {
            let (mut conn, _) = listener.accept().unwrap();
            let req = read_http_request_rw(&mut conn).expect("Expect: 100-continue upload");
            assert_eq!(req.body, b"hello-upload");
            HttpResponse::json(200, r#"{"ok":true}"#.to_string())
                .write_to(&mut conn)
                .unwrap();
        });

        let mut cli = TcpStream::connect(addr).unwrap();
        cli.set_read_timeout(Some(std::time::Duration::from_secs(2))).unwrap();
        cli.write_all(
            b"POST /api/services/filetransfer?path=/tmp/x HTTP/1.1\r\nHost: 127.0.0.1\r\nExpect: 100-continue\r\nContent-Length: 12\r\n\r\n",
        )
        .unwrap();
        cli.flush().unwrap();

        let mut interim = [0u8; 64];
        let n = cli.read(&mut interim).unwrap();
        let interim_s = std::str::from_utf8(&interim[..n]).unwrap();
        assert!(interim_s.starts_with("HTTP/1.1 100 Continue\r\n\r\n"), "{interim_s}");

        cli.write_all(b"hello-upload").unwrap();
        cli.flush().unwrap();
        let mut final_resp = String::new();
        cli.read_to_string(&mut final_resp).unwrap();
        assert!(final_resp.contains(r#"{"ok":true}"#), "{final_resp}");
        srv.join().unwrap();
    }
}
