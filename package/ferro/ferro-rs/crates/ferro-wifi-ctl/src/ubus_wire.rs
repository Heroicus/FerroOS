// SPDX-License-Identifier: GPL-2.0-only
//! Pure-Rust OpenWrt `ubus` binary wire protocol (`/var/run/ubus/ubus.sock`) and
//! `libubox` big-endian `blob_attr` / `blobmsg_hdr` codec (zero `libubus`/`libubox` C libraries).
//!
//! Supports BOTH calling existing objects (e.g. `hostapd.*`, `network`, `zte.fttr`, `usteer`)
//! AND registering/serving objects (`UBUS_MSG_ADD_OBJECT`, `UBUS_MSG_INVOKE` dispatch,
//! `UBUS_MSG_SUBSCRIBE`, `UBUS_MSG_NOTIFY`).

use std::collections::VecDeque;
use std::io::{self, Read, Write};
use std::os::unix::io::{AsRawFd, RawFd};
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::time::Duration;

use ferro_common::json::JsonValue;

pub const DEFAULT_UBUS_SOCK: &str = "/var/run/ubus/ubus.sock";
pub const UBUS_MSGHDR_VERSION: u8 = 0;
pub const MAX_UBUS_MSG_BYTES: usize = 1024 * 1024;

// `enum ubus_msg_type` (openwrt/ubus ubusmsg.h)
pub const UBUS_MSG_HELLO: u8 = 0;
pub const UBUS_MSG_STATUS: u8 = 1;
pub const UBUS_MSG_DATA: u8 = 2;
pub const UBUS_MSG_PING: u8 = 3;
pub const UBUS_MSG_LOOKUP: u8 = 4;
pub const UBUS_MSG_INVOKE: u8 = 5;
pub const UBUS_MSG_ADD_OBJECT: u8 = 6;
pub const UBUS_MSG_REMOVE_OBJECT: u8 = 7;
pub const UBUS_MSG_SUBSCRIBE: u8 = 8;
pub const UBUS_MSG_UNSUBSCRIBE: u8 = 9;
pub const UBUS_MSG_NOTIFY: u8 = 10;
pub const UBUS_MSG_MONITOR: u8 = 11;

// `enum ubus_msg_attr` (openwrt/ubus ubusmsg.h)
pub const UBUS_ATTR_UNSPEC: u8 = 0;
pub const UBUS_ATTR_STATUS: u8 = 1;
pub const UBUS_ATTR_OBJPATH: u8 = 2;
pub const UBUS_ATTR_OBJID: u8 = 3;
pub const UBUS_ATTR_METHOD: u8 = 4;
pub const UBUS_ATTR_OBJTYPE: u8 = 5;
pub const UBUS_ATTR_SIGNATURE: u8 = 6;
pub const UBUS_ATTR_DATA: u8 = 7;
pub const UBUS_ATTR_TARGET: u8 = 8;
pub const UBUS_ATTR_ACTIVE: u8 = 9;
pub const UBUS_ATTR_NO_REPLY: u8 = 10;
pub const UBUS_ATTR_SUBSCRIBERS: u8 = 11;
pub const UBUS_ATTR_USER: u8 = 12;
pub const UBUS_ATTR_GROUP: u8 = 13;

// `enum ubus_msg_status` (openwrt/ubus ubusmsg.h)
pub const UBUS_STATUS_OK: u32 = 0;
pub const UBUS_STATUS_INVALID_COMMAND: u32 = 1;
pub const UBUS_STATUS_INVALID_ARGUMENT: u32 = 2;
pub const UBUS_STATUS_METHOD_NOT_FOUND: u32 = 3;
pub const UBUS_STATUS_NOT_FOUND: u32 = 4;
pub const UBUS_STATUS_NO_DATA: u32 = 5;
pub const UBUS_STATUS_PERMISSION_DENIED: u32 = 6;
pub const UBUS_STATUS_TIMEOUT: u32 = 7;
pub const UBUS_STATUS_NOT_SUPPORTED: u32 = 8;
pub const UBUS_STATUS_UNKNOWN_ERROR: u32 = 9;
pub const UBUS_STATUS_CONNECTION_FAILED: u32 = 10;
pub const UBUS_STATUS_NO_MEMORY: u32 = 11;
pub const UBUS_STATUS_PARSE_ERROR: u32 = 12;
pub const UBUS_STATUS_SYSTEM_ERROR: u32 = 13;

// `libubox/blob.h` flags & masks
pub const BLOB_ATTR_EXTENDED: u32 = 0x8000_0000;
pub const BLOB_ATTR_ID_MASK: u32 = 0x7f00_0000;
pub const BLOB_ATTR_ID_SHIFT: u32 = 24;
pub const BLOB_ATTR_LEN_MASK: u32 = 0x00ff_ffff;

// `enum blobmsg_type` (libubox/blobmsg.h)
pub const BLOBMSG_TYPE_UNSPEC: u8 = 0;
pub const BLOBMSG_TYPE_ARRAY: u8 = 1;
pub const BLOBMSG_TYPE_TABLE: u8 = 2;
pub const BLOBMSG_TYPE_STRING: u8 = 3;
pub const BLOBMSG_TYPE_INT64: u8 = 4;
pub const BLOBMSG_TYPE_INT32: u8 = 5;
pub const BLOBMSG_TYPE_INT16: u8 = 6;
pub const BLOBMSG_TYPE_INT8: u8 = 7;
pub const BLOBMSG_TYPE_BOOL: u8 = BLOBMSG_TYPE_INT8;
pub const BLOBMSG_TYPE_DOUBLE: u8 = 8;

#[inline]
pub const fn blob_pad4(len: usize) -> usize {
    (len + 3) & !3
}

pub fn ubus_strerror(code: u32) -> &'static str {
    match code {
        UBUS_STATUS_OK => "Success",
        UBUS_STATUS_INVALID_COMMAND => "Invalid command",
        UBUS_STATUS_INVALID_ARGUMENT => "Invalid argument",
        UBUS_STATUS_METHOD_NOT_FOUND => "Method not found",
        UBUS_STATUS_NOT_FOUND => "Not found",
        UBUS_STATUS_NO_DATA => "No response",
        UBUS_STATUS_PERMISSION_DENIED => "Permission denied",
        UBUS_STATUS_TIMEOUT => "Request timed out",
        UBUS_STATUS_NOT_SUPPORTED => "Operation not supported",
        UBUS_STATUS_UNKNOWN_ERROR => "Unknown error",
        UBUS_STATUS_CONNECTION_FAILED => "Connection failed",
        UBUS_STATUS_NO_MEMORY => "Out of memory",
        UBUS_STATUS_PARSE_ERROR => "Parsing message data failed",
        UBUS_STATUS_SYSTEM_ERROR => "System error",
        _ => "Unknown ubus status",
    }
}

// ============================================================================
// Big-Endian `blob_attr` & `blobmsg_hdr` Codec
// ============================================================================

/// Zero-copy decoded `blob_attr` element.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BlobAttr<'a> {
    pub id: u8,
    pub extended: bool,
    pub data: &'a [u8],
}

impl<'a> BlobAttr<'a> {
    pub fn as_u8(&self) -> Option<u8> {
        self.data.first().copied()
    }

    pub fn as_u16(&self) -> Option<u16> {
        (self.data.len() >= 2).then(|| u16::from_be_bytes([self.data[0], self.data[1]]))
    }

    pub fn as_u32(&self) -> Option<u32> {
        (self.data.len() >= 4)
            .then(|| u32::from_be_bytes([self.data[0], self.data[1], self.data[2], self.data[3]]))
    }

    pub fn as_i32(&self) -> Option<i32> {
        self.as_u32().map(|v| v as i32)
    }

    pub fn as_u64(&self) -> Option<u64> {
        (self.data.len() >= 8).then(|| {
            u64::from_be_bytes([
                self.data[0],
                self.data[1],
                self.data[2],
                self.data[3],
                self.data[4],
                self.data[5],
                self.data[6],
                self.data[7],
            ])
        })
    }

    pub fn as_str(&self) -> Option<&'a str> {
        let end = self
            .data
            .iter()
            .position(|&b| b == 0)
            .unwrap_or(self.data.len());
        std::str::from_utf8(&self.data[..end]).ok()
    }
}

/// Iterator over packed 4-byte-aligned `struct blob_attr` TLVs.
pub struct BlobAttrIter<'a> {
    buf: &'a [u8],
    offset: usize,
}

impl<'a> BlobAttrIter<'a> {
    pub fn new(buf: &'a [u8]) -> Self {
        Self { buf, offset: 0 }
    }
}

impl<'a> Iterator for BlobAttrIter<'a> {
    type Item = BlobAttr<'a>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.offset + 4 > self.buf.len() {
            return None;
        }
        let id_len = u32::from_be_bytes([
            self.buf[self.offset],
            self.buf[self.offset + 1],
            self.buf[self.offset + 2],
            self.buf[self.offset + 3],
        ]);
        let extended = (id_len & BLOB_ATTR_EXTENDED) != 0;
        let id = ((id_len & BLOB_ATTR_ID_MASK) >> BLOB_ATTR_ID_SHIFT) as u8;
        let total_len = (id_len & BLOB_ATTR_LEN_MASK) as usize;
        if total_len < 4 || self.offset + total_len > self.buf.len() {
            self.offset = self.buf.len();
            return None;
        }
        let data = &self.buf[self.offset + 4..self.offset + total_len];
        let step = blob_pad4(total_len);
        self.offset = self.offset.saturating_add(step).min(self.buf.len());
        Some(BlobAttr { id, extended, data })
    }
}

/// Encoder for `libubox` `blob_attr` and `blobmsg` buffers.
#[derive(Clone, Debug, Default)]
pub struct BlobBuf {
    buf: Vec<u8>,
}

impl BlobBuf {
    pub fn new() -> Self {
        Self {
            buf: Vec::with_capacity(128),
        }
    }

    pub fn as_bytes(&self) -> &[u8] {
        &self.buf
    }

    pub fn into_bytes(self) -> Vec<u8> {
        self.buf
    }

    fn pad4(&mut self) {
        let rem = self.buf.len() & 3;
        if rem != 0 {
            self.buf.resize(self.buf.len() + (4 - rem), 0);
        }
    }

    /// Append a raw (non-extended) `blob_attr` TLV.
    pub fn put_raw(&mut self, id: u8, payload: &[u8]) {
        let total_len = (4 + payload.len()) as u32;
        let id_len = (((id as u32) << BLOB_ATTR_ID_SHIFT) & BLOB_ATTR_ID_MASK)
            | (total_len & BLOB_ATTR_LEN_MASK);
        self.buf.extend_from_slice(&id_len.to_be_bytes());
        self.buf.extend_from_slice(payload);
        self.pad4();
    }

    pub fn put_u8(&mut self, id: u8, val: u8) {
        self.put_raw(id, &[val]);
    }

    pub fn put_u32(&mut self, id: u8, val: u32) {
        self.put_raw(id, &val.to_be_bytes());
    }

    pub fn put_str(&mut self, id: u8, s: &str) {
        let mut payload = Vec::with_capacity(s.len() + 1);
        payload.extend_from_slice(s.as_bytes());
        payload.push(0);
        self.put_raw(id, &payload);
    }

    /// Append a `blobmsg` extended TLV (`BLOB_ATTR_EXTENDED` set, big-endian `blobmsg_hdr`).
    pub fn put_blobmsg(&mut self, btype: u8, name: &str, value_bytes: &[u8]) {
        let name_bytes = name.as_bytes();
        let namelen = name_bytes.len().min(u16::MAX as usize);
        let hdr_len = blob_pad4(2 + namelen + 1);
        let total_len = (4 + hdr_len + value_bytes.len()) as u32;
        let id_len = BLOB_ATTR_EXTENDED
            | (((btype as u32) << BLOB_ATTR_ID_SHIFT) & BLOB_ATTR_ID_MASK)
            | (total_len & BLOB_ATTR_LEN_MASK);
        self.buf.extend_from_slice(&id_len.to_be_bytes());
        self.buf.extend_from_slice(&(namelen as u16).to_be_bytes());
        self.buf.extend_from_slice(&name_bytes[..namelen]);
        self.buf.push(0);
        let pad_hdr = hdr_len - (2 + namelen + 1);
        if pad_hdr > 0 {
            self.buf.resize(self.buf.len() + pad_hdr, 0);
        }
        self.buf.extend_from_slice(value_bytes);
        self.pad4();
    }

    pub fn put_blobmsg_str(&mut self, name: &str, s: &str) {
        let mut val = Vec::with_capacity(s.len() + 1);
        val.extend_from_slice(s.as_bytes());
        val.push(0);
        self.put_blobmsg(BLOBMSG_TYPE_STRING, name, &val);
    }

    pub fn put_blobmsg_bool(&mut self, name: &str, v: bool) {
        self.put_blobmsg(BLOBMSG_TYPE_BOOL, name, &[u8::from(v)]);
    }

    pub fn put_blobmsg_i32(&mut self, name: &str, v: i32) {
        self.put_blobmsg(BLOBMSG_TYPE_INT32, name, &v.to_be_bytes());
    }

    pub fn put_blobmsg_i64(&mut self, name: &str, v: i64) {
        self.put_blobmsg(BLOBMSG_TYPE_INT64, name, &v.to_be_bytes());
    }

    pub fn put_blobmsg_f64(&mut self, name: &str, v: f64) {
        self.put_blobmsg(BLOBMSG_TYPE_DOUBLE, name, &v.to_bits().to_be_bytes());
    }

    pub fn put_blobmsg_table(&mut self, name: &str, inner: &BlobBuf) {
        self.put_blobmsg(BLOBMSG_TYPE_TABLE, name, inner.as_bytes());
    }

    pub fn put_blobmsg_array(&mut self, name: &str, inner: &BlobBuf) {
        self.put_blobmsg(BLOBMSG_TYPE_ARRAY, name, inner.as_bytes());
    }
}

/// Encode a single named (or empty-named for array element) [`JsonValue`] into a [`BlobBuf`].
fn encode_json_field(dst: &mut BlobBuf, name: &str, val: &JsonValue) {
    match val {
        JsonValue::Null => {}
        JsonValue::Bool(b) => dst.put_blobmsg_bool(name, *b),
        JsonValue::Int(n) => {
            if let Ok(v32) = i32::try_from(*n) {
                dst.put_blobmsg_i32(name, v32);
            } else {
                dst.put_blobmsg_i64(name, *n);
            }
        }
        JsonValue::Uint(n) => {
            if let Ok(v32) = i32::try_from(*n) {
                dst.put_blobmsg_i32(name, v32);
            } else {
                dst.put_blobmsg_i64(name, *n as i64);
            }
        }
        JsonValue::Float(f) => dst.put_blobmsg_f64(name, *f),
        JsonValue::Str(s) => dst.put_blobmsg_str(name, s),
        JsonValue::Array(items) => {
            let mut inner = BlobBuf::new();
            for item in items {
                encode_json_field(&mut inner, "", item);
            }
            dst.put_blobmsg_array(name, &inner);
        }
        JsonValue::Object(pairs) => {
            let mut inner = BlobBuf::new();
            for (k, v) in pairs {
                encode_json_field(&mut inner, k, v);
            }
            dst.put_blobmsg_table(name, &inner);
        }
    }
}

/// Encode a top-level [`JsonValue::Object`] into `UBUS_ATTR_DATA` `blobmsg` payload bytes.
pub fn encode_blobmsg_from_json(val: &JsonValue) -> Vec<u8> {
    let mut dst = BlobBuf::new();
    if let JsonValue::Object(pairs) = val {
        for (k, v) in pairs {
            encode_json_field(&mut dst, k, v);
        }
    }
    dst.into_bytes()
}

fn split_blobmsg_attr<'a>(attr: BlobAttr<'a>) -> Result<(String, &'a [u8]), String> {
    if !attr.extended {
        return Ok((String::new(), attr.data));
    }
    if attr.data.len() < 4 {
        return Err("truncated blobmsg_hdr".to_string());
    }
    let namelen = u16::from_be_bytes([attr.data[0], attr.data[1]]) as usize;
    let hdr_len = blob_pad4(2 + namelen + 1);
    if hdr_len > attr.data.len() {
        return Err(format!(
            "blobmsg name length {namelen} exceeds payload {}",
            attr.data.len()
        ));
    }
    let name = std::str::from_utf8(&attr.data[2..2 + namelen])
        .map_err(|_| "invalid UTF-8 in blobmsg name".to_string())?
        .to_string();
    Ok((name, &attr.data[hdr_len..]))
}

fn decode_blobmsg_value(btype: u8, payload: &[u8], depth: usize) -> Result<JsonValue, String> {
    if depth > 32 {
        return Err("blobmsg nesting depth exceeded".to_string());
    }
    match btype {
        BLOBMSG_TYPE_UNSPEC => Ok(JsonValue::Null),
        BLOBMSG_TYPE_BOOL => {
            let b = payload.first().copied().unwrap_or(0);
            Ok(JsonValue::Bool(b != 0))
        }
        BLOBMSG_TYPE_INT16 => {
            if payload.len() < 2 {
                return Err("truncated blobmsg INT16".to_string());
            }
            Ok(JsonValue::Int(
                i16::from_be_bytes([payload[0], payload[1]]) as i64,
            ))
        }
        BLOBMSG_TYPE_INT32 => {
            if payload.len() < 4 {
                return Err("truncated blobmsg INT32".to_string());
            }
            Ok(JsonValue::Int(i32::from_be_bytes([
                payload[0], payload[1], payload[2], payload[3],
            ]) as i64))
        }
        BLOBMSG_TYPE_INT64 => {
            if payload.len() < 8 {
                return Err("truncated blobmsg INT64".to_string());
            }
            Ok(JsonValue::Int(i64::from_be_bytes([
                payload[0], payload[1], payload[2], payload[3], payload[4], payload[5],
                payload[6], payload[7],
            ])))
        }
        BLOBMSG_TYPE_DOUBLE => {
            if payload.len() < 8 {
                return Err("truncated blobmsg DOUBLE".to_string());
            }
            let bits = u64::from_be_bytes([
                payload[0], payload[1], payload[2], payload[3], payload[4], payload[5],
                payload[6], payload[7],
            ]);
            Ok(JsonValue::Float(f64::from_bits(bits)))
        }
        BLOBMSG_TYPE_STRING => {
            let end = payload.iter().position(|&b| b == 0).unwrap_or(payload.len());
            let s = std::str::from_utf8(&payload[..end])
                .map_err(|_| "invalid UTF-8 in blobmsg string".to_string())?;
            Ok(JsonValue::Str(s.to_string()))
        }
        BLOBMSG_TYPE_ARRAY => {
            let mut items = Vec::new();
            for child in BlobAttrIter::new(payload) {
                let (_name, child_val) = split_blobmsg_attr(child)?;
                items.push(decode_blobmsg_value(child.id, child_val, depth + 1)?);
            }
            Ok(JsonValue::Array(items))
        }
        BLOBMSG_TYPE_TABLE => {
            let mut pairs = Vec::new();
            for child in BlobAttrIter::new(payload) {
                let (name, child_val) = split_blobmsg_attr(child)?;
                let val = decode_blobmsg_value(child.id, child_val, depth + 1)?;
                pairs.push((name, val));
            }
            Ok(JsonValue::Object(pairs))
        }
        other => Err(format!("unsupported blobmsg type {other}")),
    }
}

/// Decode a sequence of top-level `blobmsg` entries (e.g. inside `UBUS_ATTR_DATA`) into [`JsonValue::Object`].
pub fn decode_blobmsg_to_json(data: &[u8]) -> Result<JsonValue, String> {
    let mut pairs = Vec::new();
    for attr in BlobAttrIter::new(data) {
        let (name, val_bytes) = split_blobmsg_attr(attr)?;
        let val = decode_blobmsg_value(attr.id, val_bytes, 0)?;
        pairs.push((name, val));
    }
    Ok(JsonValue::Object(pairs))
}

// ============================================================================
// `ubus_msghdr` & Wire Framing
// ============================================================================

/// 8-byte wire header (`struct ubus_msghdr`, big-endian `seq` and `peer`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct UbusMsgHdr {
    pub version: u8,
    pub msg_type: u8,
    pub seq: u16,
    pub peer: u32,
}

impl UbusMsgHdr {
    pub fn new(msg_type: u8, seq: u16, peer: u32) -> Self {
        Self {
            version: UBUS_MSGHDR_VERSION,
            msg_type,
            seq,
            peer,
        }
    }

    pub fn encode(&self) -> [u8; 8] {
        let mut out = [0u8; 8];
        out[0] = self.version;
        out[1] = self.msg_type;
        out[2..4].copy_from_slice(&self.seq.to_be_bytes());
        out[4..8].copy_from_slice(&self.peer.to_be_bytes());
        out
    }

    pub fn decode(bytes: &[u8; 8]) -> Self {
        Self {
            version: bytes[0],
            msg_type: bytes[1],
            seq: u16::from_be_bytes([bytes[2], bytes[3]]),
            peer: u32::from_be_bytes([bytes[4], bytes[5], bytes[6], bytes[7]]),
        }
    }
}

/// Complete framed ubus message (`ubus_msghdr` + outer `blob_attr` payload).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UbusFrame {
    pub hdr: UbusMsgHdr,
    /// Inner `blob_attr` stream carried inside the outer `BLOB_ATTR_UNSPEC` container.
    pub attrs: Vec<u8>,
}

impl UbusFrame {
    pub fn new(msg_type: u8, seq: u16, peer: u32, attrs: Vec<u8>) -> Self {
        Self {
            hdr: UbusMsgHdr::new(msg_type, seq, peer),
            attrs,
        }
    }

    pub fn write_to<W: Write>(&self, w: &mut W) -> io::Result<()> {
        let hdr_bytes = self.hdr.encode();
        let total_len = 4usize.checked_add(self.attrs.len()).ok_or_else(|| {
            io::Error::new(io::ErrorKind::InvalidInput, "ubus frame length overflow")
        })?;
        if total_len > MAX_UBUS_MSG_BYTES {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "ubus frame exceeds maximum size",
            ));
        }
        let pad_len = blob_pad4(total_len);
        let id_len = (total_len as u32) & BLOB_ATTR_LEN_MASK;
        let mut wire = Vec::with_capacity(8 + pad_len);
        wire.extend_from_slice(&hdr_bytes);
        wire.extend_from_slice(&id_len.to_be_bytes());
        wire.extend_from_slice(&self.attrs);
        wire.resize(8 + pad_len, 0);
        w.write_all(&wire)
    }

    pub fn read_from<R: Read>(r: &mut R) -> io::Result<Self> {
        let mut hdr_buf = [0u8; 8];
        r.read_exact(&mut hdr_buf)?;
        let hdr = UbusMsgHdr::decode(&hdr_buf);
        let mut len_buf = [0u8; 4];
        r.read_exact(&mut len_buf)?;
        let id_len = u32::from_be_bytes(len_buf);
        let total_len = (id_len & BLOB_ATTR_LEN_MASK) as usize;
        if total_len < 4 || total_len > MAX_UBUS_MSG_BYTES {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("invalid ubus blob length {total_len}"),
            ));
        }
        let pad_payload = blob_pad4(total_len) - 4;
        let mut body = vec![0u8; pad_payload];
        if pad_payload > 0 {
            r.read_exact(&mut body)?;
        }
        body.truncate(total_len - 4);
        Ok(Self { hdr, attrs: body })
    }

    pub fn find_attr(&self, id: u8) -> Option<BlobAttr<'_>> {
        BlobAttrIter::new(&self.attrs).find(|a| !a.extended && a.id == id)
    }
}

// ============================================================================
// Object Registration, Lookup & RPC Types
// ============================================================================

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UbusArgSpec {
    pub name: String,
    pub blobmsg_type: u8,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UbusMethodSpec {
    pub name: String,
    pub args: Vec<UbusArgSpec>,
}

impl UbusMethodSpec {
    pub fn new(name: impl Into<String>, args: Vec<(&str, u8)>) -> Self {
        Self {
            name: name.into(),
            args: args
                .into_iter()
                .map(|(n, ty)| UbusArgSpec {
                    name: n.to_string(),
                    blobmsg_type: ty,
                })
                .collect(),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UbusObjectSpec {
    pub path: String,
    pub methods: Vec<UbusMethodSpec>,
}

impl UbusObjectSpec {
    pub fn encode_signature(&self) -> Vec<u8> {
        let mut sig = BlobBuf::new();
        for m in &self.methods {
            let mut m_tbl = BlobBuf::new();
            for a in &m.args {
                m_tbl.put_blobmsg_i32(&a.name, a.blobmsg_type as i32);
            }
            sig.put_blobmsg_table(&m.name, &m_tbl);
        }
        sig.into_bytes()
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct UbusLookupEntry {
    pub path: String,
    pub obj_id: u32,
    pub obj_type: u32,
    pub signature: JsonValue,
}

#[derive(Clone, Debug, PartialEq)]
pub struct UbusIncomingInvoke {
    pub peer: u32,
    pub seq: u16,
    pub obj_id: u32,
    pub method: String,
    pub data: JsonValue,
    pub no_reply: bool,
}

#[derive(Clone, Debug, PartialEq)]
pub enum UbusEvent {
    Invoke(UbusIncomingInvoke),
    Notify {
        obj_id: u32,
        method: String,
        data: JsonValue,
    },
    Subscribers {
        obj_id: u32,
        active: bool,
    },
    Other(UbusFrame),
}

// ============================================================================
// Pure-Rust `UbusClient` (Client Calls + Server Object Registration)
// ============================================================================

pub struct UbusClient {
    stream: UnixStream,
    local_id: u32,
    seq: u16,
    pending_events: VecDeque<UbusFrame>,
}

impl UbusClient {
    pub fn connect_default() -> io::Result<Self> {
        Self::connect(Path::new(DEFAULT_UBUS_SOCK))
    }

    pub fn connect(path: &Path) -> io::Result<Self> {
        let mut stream = UnixStream::connect(path)?;
        stream.set_read_timeout(Some(Duration::from_millis(2000)))?;
        stream.set_write_timeout(Some(Duration::from_millis(2000)))?;
        let hello = UbusFrame::read_from(&mut stream)?;
        if hello.hdr.msg_type != UBUS_MSG_HELLO {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("expected UBUS_MSG_HELLO (0), got {}", hello.hdr.msg_type),
            ));
        }
        Ok(Self {
            stream,
            local_id: hello.hdr.peer,
            seq: 1,
            pending_events: VecDeque::new(),
        })
    }

    pub fn local_id(&self) -> u32 {
        self.local_id
    }

    pub fn set_timeout(&self, timeout: Option<Duration>) -> io::Result<()> {
        self.stream.set_read_timeout(timeout)?;
        self.stream.set_write_timeout(timeout)
    }

    pub fn set_nonblocking(&self, nonblocking: bool) -> io::Result<()> {
        self.stream.set_nonblocking(nonblocking)
    }

    fn next_seq(&mut self) -> u16 {
        let s = self.seq;
        self.seq = self.seq.wrapping_add(1).max(1);
        s
    }

    fn wait_reply(&mut self, expected_seq: u16) -> io::Result<(u32, Vec<UbusFrame>)> {
        let mut data_frames = Vec::new();
        loop {
            let frame = UbusFrame::read_from(&mut self.stream)?;
            let is_reply = matches!(frame.hdr.msg_type, UBUS_MSG_DATA | UBUS_MSG_STATUS)
                && frame.hdr.seq == expected_seq;
            if !is_reply {
                self.pending_events.push_back(frame);
                continue;
            }
            if frame.hdr.msg_type == UBUS_MSG_DATA {
                data_frames.push(frame);
                continue;
            }
            let status = frame
                .find_attr(UBUS_ATTR_STATUS)
                .and_then(|a| a.as_u32())
                .unwrap_or(UBUS_STATUS_UNKNOWN_ERROR);
            return Ok((status, data_frames));
        }
    }

    pub fn ping(&mut self) -> io::Result<()> {
        let seq = self.next_seq();
        let req = UbusFrame::new(UBUS_MSG_PING, seq, 0, Vec::new());
        req.write_to(&mut self.stream)?;
        let (status, _) = self.wait_reply(seq)?;
        if status == UBUS_STATUS_OK {
            Ok(())
        } else {
            Err(io::Error::other(format!(
                "ubus ping failed: {} ({status})",
                ubus_strerror(status)
            )))
        }
    }

    pub fn lookup(&mut self, pattern: Option<&str>) -> io::Result<Vec<UbusLookupEntry>> {
        let seq = self.next_seq();
        let mut bb = BlobBuf::new();
        if let Some(p) = pattern {
            bb.put_str(UBUS_ATTR_OBJPATH, p);
        }
        let req = UbusFrame::new(UBUS_MSG_LOOKUP, seq, 0, bb.into_bytes());
        req.write_to(&mut self.stream)?;
        let (status, frames) = self.wait_reply(seq)?;
        if status != UBUS_STATUS_OK && status != UBUS_STATUS_NOT_FOUND {
            return Err(io::Error::other(format!(
                "ubus lookup failed: {} ({status})",
                ubus_strerror(status)
            )));
        }
        let mut out = Vec::with_capacity(frames.len());
        for f in frames {
            let path = f
                .find_attr(UBUS_ATTR_OBJPATH)
                .and_then(|a| a.as_str())
                .unwrap_or("")
                .to_string();
            let obj_id = f
                .find_attr(UBUS_ATTR_OBJID)
                .and_then(|a| a.as_u32())
                .unwrap_or(0);
            let obj_type = f
                .find_attr(UBUS_ATTR_OBJTYPE)
                .and_then(|a| a.as_u32())
                .unwrap_or(0);
            let signature = f
                .find_attr(UBUS_ATTR_SIGNATURE)
                .and_then(|a| decode_blobmsg_to_json(a.data).ok())
                .unwrap_or_else(|| JsonValue::Object(Vec::new()));
            if obj_id != 0 || !path.is_empty() {
                out.push(UbusLookupEntry {
                    path,
                    obj_id,
                    obj_type,
                    signature,
                });
            }
        }
        Ok(out)
    }

    pub fn invoke_id(
        &mut self,
        obj_id: u32,
        method: &str,
        args: &JsonValue,
    ) -> io::Result<Vec<JsonValue>> {
        let seq = self.next_seq();
        let mut bb = BlobBuf::new();
        bb.put_u32(UBUS_ATTR_OBJID, obj_id);
        bb.put_str(UBUS_ATTR_METHOD, method);
        let data_bytes = encode_blobmsg_from_json(args);
        bb.put_raw(UBUS_ATTR_DATA, &data_bytes);
        let req = UbusFrame::new(UBUS_MSG_INVOKE, seq, 0, bb.into_bytes());
        req.write_to(&mut self.stream)?;
        let (status, frames) = self.wait_reply(seq)?;
        if status != UBUS_STATUS_OK {
            return Err(io::Error::other(format!(
                "ubus invoke '{method}' failed: {} ({status})",
                ubus_strerror(status)
            )));
        }
        let mut out = Vec::with_capacity(frames.len());
        for f in frames {
            if let Some(d) = f.find_attr(UBUS_ATTR_DATA) {
                let parsed = decode_blobmsg_to_json(d.data)
                    .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
                out.push(parsed);
            }
        }
        Ok(out)
    }

    /// Look up `object` by exact path and invoke `method` with JSON `args`, returning the
    /// decoded response object (or an empty JSON object when the method succeeds with no data).
    pub fn call(&mut self, object: &str, method: &str, args: &JsonValue) -> io::Result<JsonValue> {
        let entries = self.lookup(Some(object))?;
        let obj = entries
            .iter()
            .find(|e| e.path == object)
            .or_else(|| entries.first())
            .ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::NotFound,
                    format!("ubus object '{object}' not found"),
                )
            })?;
        let mut replies = self.invoke_id(obj.obj_id, method, args)?;
        Ok(replies
            .pop()
            .unwrap_or_else(|| JsonValue::Object(Vec::new())))
    }

    fn add_object_raw(&mut self, attrs: Vec<u8>, label: &str) -> io::Result<(u32, u32)> {
        let seq = self.next_seq();
        let req = UbusFrame::new(UBUS_MSG_ADD_OBJECT, seq, 0, attrs);
        req.write_to(&mut self.stream)?;
        let (status, frames) = self.wait_reply(seq)?;
        if status != UBUS_STATUS_OK {
            return Err(io::Error::other(format!(
                "ubus add_object '{label}' failed: {} ({status})",
                ubus_strerror(status)
            )));
        }
        let mut obj_id = 0u32;
        let mut obj_type = 0u32;
        for f in frames {
            if let Some(id) = f.find_attr(UBUS_ATTR_OBJID).and_then(|a| a.as_u32()) {
                obj_id = id;
            }
            if let Some(ty) = f.find_attr(UBUS_ATTR_OBJTYPE).and_then(|a| a.as_u32()) {
                obj_type = ty;
            }
        }
        if obj_id == 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "ubus add_object returned missing OBJID",
            ));
        }
        Ok((obj_id, obj_type))
    }

    /// Register an anonymous subscriber object (`ubus_register_subscriber` equivalent)
    /// for receiving subscribed object notifications delivered by `ubusd` as `UBUS_MSG_INVOKE`.
    pub fn add_subscriber_object(&mut self) -> io::Result<u32> {
        let (obj_id, _) = self.add_object_raw(Vec::new(), "<subscriber>")?;
        Ok(obj_id)
    }

    /// Register a service object (e.g. `"usteer"` or `"zte.fttr"`) on `ubusd`.
    /// Returns `(obj_id, obj_type)`.
    pub fn add_object(&mut self, spec: &UbusObjectSpec) -> io::Result<(u32, u32)> {
        let mut bb = BlobBuf::new();
        bb.put_str(UBUS_ATTR_OBJPATH, &spec.path);
        let sig = spec.encode_signature();
        bb.put_raw(UBUS_ATTR_SIGNATURE, &sig);
        self.add_object_raw(bb.into_bytes(), &spec.path)
    }

    pub fn remove_object(&mut self, obj_id: u32) -> io::Result<()> {
        let seq = self.next_seq();
        let mut bb = BlobBuf::new();
        bb.put_u32(UBUS_ATTR_OBJID, obj_id);
        let req = UbusFrame::new(UBUS_MSG_REMOVE_OBJECT, seq, 0, bb.into_bytes());
        req.write_to(&mut self.stream)?;
        let (status, _) = self.wait_reply(seq)?;
        if status == UBUS_STATUS_OK {
            Ok(())
        } else {
            Err(io::Error::other(format!(
                "ubus remove_object failed: {} ({status})",
                ubus_strerror(status)
            )))
        }
    }

    pub fn subscribe(&mut self, target_obj_id: u32, subscriber_obj_id: u32) -> io::Result<()> {
        let seq = self.next_seq();
        let mut bb = BlobBuf::new();
        bb.put_u32(UBUS_ATTR_OBJID, subscriber_obj_id);
        bb.put_u32(UBUS_ATTR_TARGET, target_obj_id);
        let req = UbusFrame::new(UBUS_MSG_SUBSCRIBE, seq, 0, bb.into_bytes());
        req.write_to(&mut self.stream)?;
        let (status, _) = self.wait_reply(seq)?;
        if status == UBUS_STATUS_OK {
            Ok(())
        } else {
            Err(io::Error::other(format!(
                "ubus subscribe failed: {} ({status})",
                ubus_strerror(status)
            )))
        }
    }

    pub fn unsubscribe(&mut self, target_obj_id: u32, subscriber_obj_id: u32) -> io::Result<()> {
        let seq = self.next_seq();
        let mut bb = BlobBuf::new();
        bb.put_u32(UBUS_ATTR_OBJID, subscriber_obj_id);
        bb.put_u32(UBUS_ATTR_TARGET, target_obj_id);
        let req = UbusFrame::new(UBUS_MSG_UNSUBSCRIBE, seq, 0, bb.into_bytes());
        req.write_to(&mut self.stream)?;
        let (status, _) = self.wait_reply(seq)?;
        if status == UBUS_STATUS_OK {
            Ok(())
        } else {
            Err(io::Error::other(format!(
                "ubus unsubscribe failed: {} ({status})",
                ubus_strerror(status)
            )))
        }
    }

    pub fn notify(
        &mut self,
        obj_id: u32,
        method: &str,
        data: &JsonValue,
        no_reply: bool,
    ) -> io::Result<()> {
        let seq = self.next_seq();
        let mut bb = BlobBuf::new();
        bb.put_u32(UBUS_ATTR_OBJID, obj_id);
        bb.put_str(UBUS_ATTR_METHOD, method);
        bb.put_raw(UBUS_ATTR_DATA, &encode_blobmsg_from_json(data));
        if no_reply {
            bb.put_u8(UBUS_ATTR_NO_REPLY, 1);
        }
        let req = UbusFrame::new(UBUS_MSG_NOTIFY, seq, 0, bb.into_bytes());
        req.write_to(&mut self.stream)?;
        if no_reply {
            Ok(())
        } else {
            let (status, _) = self.wait_reply(seq)?;
            if status == UBUS_STATUS_OK {
                Ok(())
            } else {
                Err(io::Error::other(format!(
                    "ubus notify failed: {} ({status})",
                    ubus_strerror(status)
                )))
            }
        }
    }

    /// Decode the next queued or incoming asynchronous server/subscription event.
    pub fn read_event(&mut self) -> io::Result<UbusEvent> {
        let frame = match self.pending_events.pop_front() {
            Some(f) => f,
            None => UbusFrame::read_from(&mut self.stream)?,
        };
        Ok(Self::decode_event(frame))
    }

    /// Pop an already-buffered event without blocking on the socket.
    pub fn pop_pending_event(&mut self) -> Option<UbusEvent> {
        self.pending_events.pop_front().map(Self::decode_event)
    }

    fn decode_event(frame: UbusFrame) -> UbusEvent {
        match frame.hdr.msg_type {
            UBUS_MSG_INVOKE => {
                let obj_id = frame
                    .find_attr(UBUS_ATTR_OBJID)
                    .and_then(|a| a.as_u32())
                    .unwrap_or(0);
                let method = frame
                    .find_attr(UBUS_ATTR_METHOD)
                    .and_then(|a| a.as_str())
                    .unwrap_or("")
                    .to_string();
                let data = frame
                    .find_attr(UBUS_ATTR_DATA)
                    .and_then(|a| decode_blobmsg_to_json(a.data).ok())
                    .unwrap_or_else(|| JsonValue::Object(Vec::new()));
                let no_reply = frame
                    .find_attr(UBUS_ATTR_NO_REPLY)
                    .and_then(|a| a.as_u8())
                    .unwrap_or(0)
                    != 0;
                UbusEvent::Invoke(UbusIncomingInvoke {
                    peer: frame.hdr.peer,
                    seq: frame.hdr.seq,
                    obj_id,
                    method,
                    data,
                    no_reply,
                })
            }
            UBUS_MSG_NOTIFY => {
                let obj_id = frame
                    .find_attr(UBUS_ATTR_OBJID)
                    .and_then(|a| a.as_u32())
                    .unwrap_or(0);
                let method = frame
                    .find_attr(UBUS_ATTR_METHOD)
                    .and_then(|a| a.as_str())
                    .unwrap_or("")
                    .to_string();
                let data = frame
                    .find_attr(UBUS_ATTR_DATA)
                    .and_then(|a| decode_blobmsg_to_json(a.data).ok())
                    .unwrap_or_else(|| JsonValue::Object(Vec::new()));
                UbusEvent::Notify {
                    obj_id,
                    method,
                    data,
                }
            }
            UBUS_MSG_SUBSCRIBE | UBUS_MSG_UNSUBSCRIBE => {
                let obj_id = frame
                    .find_attr(UBUS_ATTR_OBJID)
                    .and_then(|a| a.as_u32())
                    .unwrap_or(0);
                let active = frame
                    .find_attr(UBUS_ATTR_ACTIVE)
                    .and_then(|a| a.as_u8())
                    .unwrap_or(u8::from(frame.hdr.msg_type == UBUS_MSG_SUBSCRIBE))
                    != 0;
                UbusEvent::Subscribers { obj_id, active }
            }
            _ => UbusEvent::Other(frame),
        }
    }

    pub fn send_reply_data(
        &mut self,
        peer: u32,
        seq: u16,
        obj_id: u32,
        data: &JsonValue,
    ) -> io::Result<()> {
        let mut bb = BlobBuf::new();
        bb.put_u32(UBUS_ATTR_OBJID, obj_id);
        bb.put_raw(UBUS_ATTR_DATA, &encode_blobmsg_from_json(data));
        let frame = UbusFrame::new(UBUS_MSG_DATA, seq, peer, bb.into_bytes());
        frame.write_to(&mut self.stream)
    }

    pub fn send_reply_status(
        &mut self,
        peer: u32,
        seq: u16,
        obj_id: u32,
        status: u32,
    ) -> io::Result<()> {
        let mut bb = BlobBuf::new();
        bb.put_u32(UBUS_ATTR_STATUS, status);
        bb.put_u32(UBUS_ATTR_OBJID, obj_id);
        let frame = UbusFrame::new(UBUS_MSG_STATUS, seq, peer, bb.into_bytes());
        frame.write_to(&mut self.stream)
    }

    /// Reply to an incoming `UBUS_MSG_INVOKE` (sending optional `UBUS_MSG_DATA` followed by `UBUS_MSG_STATUS`).
    pub fn reply_invoke(
        &mut self,
        req: &UbusIncomingInvoke,
        result: Result<Option<&JsonValue>, u32>,
    ) -> io::Result<()> {
        if req.no_reply {
            return Ok(());
        }
        match result {
            Ok(Some(payload)) => {
                self.send_reply_data(req.peer, req.seq, req.obj_id, payload)?;
                self.send_reply_status(req.peer, req.seq, req.obj_id, UBUS_STATUS_OK)
            }
            Ok(None) => self.send_reply_status(req.peer, req.seq, req.obj_id, UBUS_STATUS_OK),
            Err(code) => self.send_reply_status(req.peer, req.seq, req.obj_id, code),
        }
    }
}

impl AsRawFd for UbusClient {
    fn as_raw_fd(&self) -> RawFd {
        self.stream.as_raw_fd()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::net::UnixListener;
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::thread;

    static SEQ: AtomicU64 = AtomicU64::new(0);

    #[test]
    fn ubus_msghdr_and_blobmsg_roundtrip_all_types() {
        let hdr = UbusMsgHdr::new(UBUS_MSG_INVOKE, 0x1234, 0xdead_beef);
        let raw = hdr.encode();
        assert_eq!(raw, [0, UBUS_MSG_INVOKE, 0x12, 0x34, 0xde, 0xad, 0xbe, 0xef]);
        assert_eq!(UbusMsgHdr::decode(&raw), hdr);

        let obj = JsonValue::Object(vec![
            ("str".into(), JsonValue::Str("FerroOS Wi-Fi 7 中文".into())),
            ("empty".into(), JsonValue::Str(String::new())),
            ("flag_t".into(), JsonValue::Bool(true)),
            ("flag_f".into(), JsonValue::Bool(false)),
            ("i32".into(), JsonValue::Int(-62)),
            ("i64".into(), JsonValue::Int(9_000_000_000)),
            ("dbl".into(), JsonValue::Float(2882.3)),
            (
                "arr".into(),
                JsonValue::Array(vec![
                    JsonValue::Str("radio0".into()),
                    JsonValue::Str("radio1".into()),
                    JsonValue::Int(160),
                ]),
            ),
            (
                "nested".into(),
                JsonValue::Object(vec![
                    ("bssid".into(), JsonValue::Str("02:11:22:33:44:55".into())),
                    ("freq".into(), JsonValue::Int(5180)),
                ]),
            ),
        ]);

        let wire = encode_blobmsg_from_json(&obj);
        assert_eq!(wire.len() % 4, 0);
        let decoded = decode_blobmsg_to_json(&wire).expect("decode blobmsg");
        assert_eq!(decoded, obj);
    }

    #[test]
    fn mock_ubusd_client_and_server_object_lifecycle() {
        let id = SEQ.fetch_add(1, Ordering::Relaxed);
        let sock_path = std::env::temp_dir().join(format!(
            "ferro-ubus-wire-{}-{id}.sock",
            std::process::id()
        ));
        let _ = std::fs::remove_file(&sock_path);
        let listener = UnixListener::bind(&sock_path).expect("bind mock ubusd");

        let server = thread::spawn(move || {
            let (mut conn, _) = listener.accept().expect("accept client");
            // 1. Send HELLO with assigned peer id 0x0010_0001
            UbusFrame::new(UBUS_MSG_HELLO, 0, 0x0010_0001, Vec::new())
                .write_to(&mut conn)
                .unwrap();

            let mut registered_id = 0x55aa_0001u32;
            loop {
                let Ok(frame) = UbusFrame::read_from(&mut conn) else {
                    break;
                };
                match frame.hdr.msg_type {
                    UBUS_MSG_PING => {
                        let mut bb = BlobBuf::new();
                        bb.put_u32(UBUS_ATTR_STATUS, UBUS_STATUS_OK);
                        UbusFrame::new(UBUS_MSG_STATUS, frame.hdr.seq, 0, bb.into_bytes())
                            .write_to(&mut conn)
                            .unwrap();
                    }
                    UBUS_MSG_ADD_OBJECT => {
                        let path = frame
                            .find_attr(UBUS_ATTR_OBJPATH)
                            .and_then(|a| a.as_str())
                            .unwrap_or("");
                        assert!(path.is_empty() || path == "usteer" || path == "zte.fttr");
                        let oid = registered_id;
                        registered_id += 1;
                        let mut d = BlobBuf::new();
                        d.put_u32(UBUS_ATTR_OBJID, oid);
                        d.put_u32(UBUS_ATTR_OBJTYPE, 0x2222);
                        UbusFrame::new(UBUS_MSG_DATA, frame.hdr.seq, 0, d.into_bytes())
                            .write_to(&mut conn)
                            .unwrap();
                        let mut s = BlobBuf::new();
                        s.put_u32(UBUS_ATTR_STATUS, UBUS_STATUS_OK);
                        UbusFrame::new(UBUS_MSG_STATUS, frame.hdr.seq, 0, s.into_bytes())
                            .write_to(&mut conn)
                            .unwrap();
                    }
                    UBUS_MSG_LOOKUP => {
                        let pat = frame
                            .find_attr(UBUS_ATTR_OBJPATH)
                            .and_then(|a| a.as_str())
                            .unwrap_or("");
                        if pat == "hostapd.phy0.1-ap0" || pat.is_empty() {
                            let mut d = BlobBuf::new();
                            d.put_str(UBUS_ATTR_OBJPATH, "hostapd.phy0.1-ap0");
                            d.put_u32(UBUS_ATTR_OBJID, 0x7777);
                            d.put_u32(UBUS_ATTR_OBJTYPE, 0x8888);
                            UbusFrame::new(UBUS_MSG_DATA, frame.hdr.seq, 0, d.into_bytes())
                                .write_to(&mut conn)
                                .unwrap();
                        }
                        let mut s = BlobBuf::new();
                        s.put_u32(UBUS_ATTR_STATUS, UBUS_STATUS_OK);
                        UbusFrame::new(UBUS_MSG_STATUS, frame.hdr.seq, 0, s.into_bytes())
                            .write_to(&mut conn)
                            .unwrap();
                    }
                    UBUS_MSG_INVOKE => {
                        let method = frame
                            .find_attr(UBUS_ATTR_METHOD)
                            .and_then(|a| a.as_str())
                            .unwrap_or("");
                        assert_eq!(method, "get_status");
                        let resp = JsonValue::Object(vec![
                            ("status".into(), JsonValue::Str("ENABLED".into())),
                            ("freq".into(), JsonValue::Int(5180)),
                        ]);
                        let mut d = BlobBuf::new();
                        d.put_u32(UBUS_ATTR_OBJID, 0x7777);
                        d.put_raw(UBUS_ATTR_DATA, &encode_blobmsg_from_json(&resp));
                        UbusFrame::new(UBUS_MSG_DATA, frame.hdr.seq, 0, d.into_bytes())
                            .write_to(&mut conn)
                            .unwrap();
                        let mut s = BlobBuf::new();
                        s.put_u32(UBUS_ATTR_STATUS, UBUS_STATUS_OK);
                        UbusFrame::new(UBUS_MSG_STATUS, frame.hdr.seq, 0, s.into_bytes())
                            .write_to(&mut conn)
                            .unwrap();

                        // Also inject an incoming INVOKE to the client's registered `"usteer"` object!
                        let call_args = JsonValue::Object(vec![(
                            "mac".into(),
                            JsonValue::Str("a6:b0:4d:f6:ae:e0".into()),
                        )]);
                        let mut inv = BlobBuf::new();
                        inv.put_u32(UBUS_ATTR_OBJID, 0x55aa_0001);
                        inv.put_str(UBUS_ATTR_METHOD, "local_info");
                        inv.put_raw(UBUS_ATTR_DATA, &encode_blobmsg_from_json(&call_args));
                        UbusFrame::new(UBUS_MSG_INVOKE, 99, 0x0020_0002, inv.into_bytes())
                            .write_to(&mut conn)
                            .unwrap();
                        // Expect client's DATA + STATUS reply
                        let r_data = UbusFrame::read_from(&mut conn).unwrap();
                        assert_eq!(r_data.hdr.msg_type, UBUS_MSG_DATA);
                        assert_eq!(r_data.hdr.peer, 0x0020_0002);
                        assert_eq!(r_data.hdr.seq, 99);
                        let r_stat = UbusFrame::read_from(&mut conn).unwrap();
                        assert_eq!(r_stat.hdr.msg_type, UBUS_MSG_STATUS);
                        assert_eq!(
                            r_stat.find_attr(UBUS_ATTR_STATUS).unwrap().as_u32(),
                            Some(UBUS_STATUS_OK)
                        );
                    }
                    UBUS_MSG_SUBSCRIBE | UBUS_MSG_NOTIFY | UBUS_MSG_REMOVE_OBJECT => {
                        let mut s = BlobBuf::new();
                        s.put_u32(UBUS_ATTR_STATUS, UBUS_STATUS_OK);
                        UbusFrame::new(UBUS_MSG_STATUS, frame.hdr.seq, 0, s.into_bytes())
                            .write_to(&mut conn)
                            .unwrap();
                    }
                    _ => break,
                }
            }
        });

        let mut cli = UbusClient::connect(&sock_path).expect("connect mock ubusd");
        assert_eq!(cli.local_id(), 0x0010_0001);
        cli.ping().expect("ping");

        // Register `"usteer"` object
        let spec = UbusObjectSpec {
            path: "usteer".into(),
            methods: vec![UbusMethodSpec::new(
                "local_info",
                vec![("mac", BLOBMSG_TYPE_STRING)],
            )],
        };
        let (oid, otype) = cli.add_object(&spec).expect("add_object");
        assert_eq!(oid, 0x55aa_0001);
        assert_eq!(otype, 0x2222);

        // Call `hostapd.phy0.1-ap0` `get_status`
        let res = cli
            .call(
                "hostapd.phy0.1-ap0",
                "get_status",
                &JsonValue::Object(Vec::new()),
            )
            .expect("call hostapd");
        assert_eq!(res.get_str("status"), Some("ENABLED"));
        assert_eq!(res.get_i64("freq"), Some(5180));

        // Receive & reply to server-forwarded INVOKE for our `"usteer"` object
        let ev = cli.read_event().expect("read invoke event");
        match ev {
            UbusEvent::Invoke(req) => {
                assert_eq!(req.obj_id, oid);
                assert_eq!(req.method, "local_info");
                assert_eq!(req.data.get_str("mac"), Some("a6:b0:4d:f6:ae:e0"));
                let reply = JsonValue::Object(vec![("ok".into(), JsonValue::Bool(true))]);
                cli.reply_invoke(&req, Ok(Some(&reply)))
                    .expect("reply_invoke");
            }
            other => panic!("expected Invoke event, got {other:?}"),
        }

        // Subscribe, notify, remove_object, and anonymous subscriber object
        let sub_id = cli.add_subscriber_object().expect("add_subscriber_object");
        assert_ne!(sub_id, 0);
        cli.subscribe(0x7777, sub_id).expect("subscribe");
        cli.remove_object(sub_id).expect("remove subscriber");
        cli.notify(
            oid,
            "station_update",
            &JsonValue::Object(vec![("signal".into(), JsonValue::Int(-55))]),
            false,
        )
        .expect("notify");
        cli.remove_object(oid).expect("remove_object");

        drop(cli);
        server.join().expect("server thread");
        let _ = std::fs::remove_file(&sock_path);
    }
}
