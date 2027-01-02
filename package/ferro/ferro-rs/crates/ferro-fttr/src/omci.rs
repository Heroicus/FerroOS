// SPDX-License-Identifier: GPL-2.0-only
//! ITU-T G.988 OMCI OLT Engine over raw `AF_PACKET` (`mini-olt`, TPID `0x0701`),
//! non-blocking 250 ms resend FSM, MIB upload capture (4096 entries + 3-pass 512 RPC),
//! 16-slot stop-and-wait control queue, lazy per-UNI PMHD, alarms & asset probes.

use std::collections::VecDeque;
use std::fs;
use std::os::unix::io::RawFd;
use std::sync::Mutex;

use ferro_common::atomic_io;
use ferro_sys::json::JsonWriter;

use crate::types::{
    err, log_err, log_info, FttrContext, MibEntry, OmciAlarm, OmciCmd, OmciProvPhase, OnuEntry,
    OnuState, PmState, FTTR_MAX_ALARMS, FTTR_MAX_ONUS, FTTR_MAX_RATE_KBPS, FTTR_MAX_UNIS,
    FTTR_MIB_MAX_ENTRIES, FTTR_MIB_UBUS_MAX, FTTR_OLT_EQUIPMENT_ID, FTTR_OMCI_CTRL_Q_SIZE,
    FTTR_OMCI_MAX_TRIES, FTTR_OMCI_MAX_UNIS,
};
use crate::zx201;

// ============================================================================
// Wire Frame Constants & Codec (Exact 108-byte `zx201_omci_frame`)
// ============================================================================

pub const OMCI_WIRE_LEN: usize = 108;
pub const OMCI_TPID: u16 = 0x0701;
pub const OMCI_ETYPE: u16 = 0x88b5;
pub const OMCI_DEV_ID_BASELINE: u8 = 0x0a;
pub const OMCI_TRAILER_LEN: u32 = 0x0000_0028;

// ITU-T G.988 Table 11.2.2-1 Baseline OMCI actions (AR=0x40 set on requests)
pub const OMCI_ACT_CREATE: u8 = 0x44;
pub const OMCI_ACT_DELETE: u8 = 0x46;
pub const OMCI_ACT_SET: u8 = 0x48;
pub const OMCI_ACT_GET: u8 = 0x49;
pub const OMCI_ACT_GET_ALL_ALARMS: u8 = 0x4b;
pub const OMCI_ACT_GET_ALL_ALARMS_NEXT: u8 = 0x4c;
pub const OMCI_ACT_MIB_UPLOAD: u8 = 0x4d;
pub const OMCI_ACT_MIB_UPLOAD_NEXT: u8 = 0x4e;
pub const OMCI_ACT_MIB_RESET: u8 = 0x4f;
pub const OMCI_ACT_REBOOT: u8 = 0x59;
pub const OMCI_ACT_GET_CURRENT_DATA: u8 = 0x5c;

pub const OMCI_TIMEOUT_MS: i64 = 1000;
pub const OMCI_TIMEOUT_SLOW_MS: i64 = 3000;
pub const OMCI_ALARM_TIMEOUT_MS: i64 = 5000;
pub const OMCI_RESENDS: u8 = 3;

const OMCI_BRIDGE: u16 = 1;
const OMCI_DEF_TCONT: u16 = 0x8001;
const OMCI_DEF_ANIG: u16 = 0x8001;
const OMCI_BP_ANI: u16 = 0x0101;
pub const OMCI_BP_UNI: u16 = 0x2101;
const OMCI_BP_VEIP: u16 = 0xa101;
const OMCI_TD_US: u16 = 0x0001;
const OMCI_TD_DS: u16 = 0x0002;

const PEER_MAC: [u8; 6] = [0x02, 0x00, 0x5a, 0x54, 0x45, 0x01];

/// Decoded 108-byte `zx201_omci_frame`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OmciWireFrame {
    pub da: [u8; 6],
    pub sa: [u8; 6],
    pub tpid: u16,
    pub gem: u16,
    pub etype: u16,
    pub tc_id: u16,
    pub msg_type: u8,
    pub dev_id: u8,
    pub me_class: u16,
    pub me_inst: u16,
    pub content: [u8; 32],
    pub trailer_len: u32,
}

impl OmciWireFrame {
    pub fn encode(&self) -> [u8; OMCI_WIRE_LEN] {
        let mut buf = [0u8; OMCI_WIRE_LEN];
        buf[0..6].copy_from_slice(&self.da);
        buf[6..12].copy_from_slice(&self.sa);
        buf[12..14].copy_from_slice(&self.tpid.to_be_bytes());
        buf[14..16].copy_from_slice(&self.gem.to_be_bytes());
        buf[16..18].copy_from_slice(&self.etype.to_be_bytes());
        // buf[18..64] = 46 bytes zero padding
        buf[64..66].copy_from_slice(&self.tc_id.to_be_bytes());
        buf[66] = self.msg_type;
        buf[67] = self.dev_id;
        buf[68..70].copy_from_slice(&self.me_class.to_be_bytes());
        buf[70..72].copy_from_slice(&self.me_inst.to_be_bytes());
        buf[72..104].copy_from_slice(&self.content);
        buf[104..108].copy_from_slice(&self.trailer_len.to_be_bytes());
        buf
    }

    pub fn decode(buf: &[u8]) -> Option<Self> {
        if buf.len() < OMCI_WIRE_LEN {
            return None;
        }
        let mut da = [0u8; 6];
        let mut sa = [0u8; 6];
        let mut content = [0u8; 32];
        da.copy_from_slice(&buf[0..6]);
        sa.copy_from_slice(&buf[6..12]);
        content.copy_from_slice(&buf[72..104]);
        Some(Self {
            da,
            sa,
            tpid: u16::from_be_bytes([buf[12], buf[13]]),
            gem: u16::from_be_bytes([buf[14], buf[15]]),
            etype: u16::from_be_bytes([buf[16], buf[17]]),
            tc_id: u16::from_be_bytes([buf[64], buf[65]]),
            msg_type: buf[66],
            dev_id: buf[67],
            me_class: u16::from_be_bytes([buf[68], buf[69]]),
            me_inst: u16::from_be_bytes([buf[70], buf[71]]),
            content,
            trailer_len: u32::from_be_bytes([buf[104], buf[105], buf[106], buf[107]]),
        })
    }
}

// ============================================================================
// Raw `AF_PACKET` (`mini-olt`) Transport Trait + Real & Mock Implementations
// ============================================================================

/// Outcome of a single non-blocking RX attempt on `mini-olt`.
#[derive(Debug)]
pub enum OmciRecvOutcome {
    Frame(Vec<u8>),
    WouldBlock,
    Interrupted,
    Error(i32),
}

pub trait OmciTransport: Send + Sync {
    fn send_raw(&self, frame: &[u8; OMCI_WIRE_LEN]) -> Result<(), i32>;
    fn recv_raw(&self) -> OmciRecvOutcome;
    fn raw_fd(&self) -> Option<RawFd>;
    fn host_mac(&self) -> [u8; 6];
}

#[cfg(target_os = "linux")]
pub struct LinuxPacketOmciTransport {
    fd: RawFd,
    host_mac: [u8; 6],
}

#[cfg(target_os = "linux")]
impl LinuxPacketOmciTransport {
    pub fn open(iface: &str) -> Result<Self, i32> {
        use std::os::raw::{c_char, c_int, c_short, c_ulong, c_void};
        use ferro_sys::libc_ffi::{
            bind, close, ioctl, sockaddr_ll, socket, AF_PACKET, ETH_P_ALL, SOCK_CLOEXEC,
            SOCK_NONBLOCK, SOCK_RAW,
        };

        const SIOCGIFFLAGS: c_ulong = 0x8913;
        const SIOCSIFFLAGS: c_ulong = 0x8914;
        const SIOCGIFHWADDR: c_ulong = 0x8927;
        const SIOCGIFINDEX: c_ulong = 0x8933;
        const IFF_UP: c_short = 0x1;

        #[repr(C, align(8))]
        union IfreqData {
            ifru_flags: c_short,
            ifru_ivalue: c_int,
            ifru_hwaddr: [u8; 24],
        }

        #[repr(C)]
        struct Ifreq {
            ifr_name: [c_char; 16],
            ifr_data: IfreqData,
        }
        const _: () = assert!(std::mem::size_of::<Ifreq>() == 40);

        let fd = unsafe {
            socket(
                AF_PACKET,
                SOCK_RAW | SOCK_NONBLOCK | SOCK_CLOEXEC,
                (ETH_P_ALL.to_be()) as c_int,
            )
        };
        if fd < 0 {
            return Err(std::io::Error::last_os_error()
                .raw_os_error()
                .unwrap_or(err::EIO));
        }

        let mut ifr = Ifreq {
            ifr_name: [0; 16],
            ifr_data: IfreqData {
                ifru_hwaddr: [0; 24],
            },
        };
        for (dst, &b) in ifr.ifr_name.iter_mut().zip(iface.as_bytes().iter().take(15)) {
            *dst = b as c_char;
        }

        if unsafe { ioctl(fd, SIOCGIFINDEX, &mut ifr as *mut Ifreq) } < 0 {
            unsafe {
                close(fd);
            }
            return Err(err::ENODEV);
        }
        let ifindex = unsafe { ifr.ifr_data.ifru_ivalue };

        let mut host_mac = [0x02, 0x00, 0x5a, 0x54, 0x45, 0x00];
        if unsafe { ioctl(fd, SIOCGIFHWADDR, &mut ifr as *mut Ifreq) } == 0 {
            let hw = unsafe { ifr.ifr_data.ifru_hwaddr };
            host_mac.copy_from_slice(&hw[2..8]);
        }

        if unsafe { ioctl(fd, SIOCGIFFLAGS, &mut ifr as *mut Ifreq) } == 0 {
            let flags = unsafe { ifr.ifr_data.ifru_flags };
            if (flags & IFF_UP) == 0 {
                ifr.ifr_data.ifru_flags = flags | IFF_UP;
                let _ = unsafe { ioctl(fd, SIOCSIFFLAGS, &mut ifr as *mut Ifreq) };
            }
        }

        let sll = sockaddr_ll {
            sll_family: AF_PACKET as u16,
            sll_protocol: ETH_P_ALL.to_be(),
            sll_ifindex: ifindex,
            ..Default::default()
        };
        if unsafe {
            bind(
                fd,
                &sll as *const sockaddr_ll as *const c_void,
                std::mem::size_of::<sockaddr_ll>() as u32,
            )
        } < 0
        {
            let e = std::io::Error::last_os_error()
                .raw_os_error()
                .unwrap_or(err::EIO);
            unsafe {
                close(fd);
            }
            return Err(e);
        }

        Ok(Self { fd, host_mac })
    }
}

#[cfg(target_os = "linux")]
impl Drop for LinuxPacketOmciTransport {
    fn drop(&mut self) {
        if self.fd >= 0 {
            unsafe {
                ferro_sys::libc_ffi::close(self.fd);
            }
        }
    }
}

#[cfg(target_os = "linux")]
impl OmciTransport for LinuxPacketOmciTransport {
    fn send_raw(&self, frame: &[u8; OMCI_WIRE_LEN]) -> Result<(), i32> {
        use std::os::raw::c_void;
        let n = unsafe {
            ferro_sys::libc_ffi::sendto(
                self.fd,
                frame.as_ptr() as *const c_void,
                frame.len(),
                0,
                std::ptr::null(),
                0,
            )
        };
        if n < 0 {
            return Err(std::io::Error::last_os_error()
                .raw_os_error()
                .unwrap_or(err::EIO));
        }
        if n as usize == frame.len() {
            Ok(())
        } else {
            Err(err::EIO)
        }
    }

    fn recv_raw(&self) -> OmciRecvOutcome {
        use std::os::raw::c_void;
        let mut buf = [0u8; OMCI_WIRE_LEN];
        let n = unsafe {
            ferro_sys::libc_ffi::recvfrom(
                self.fd,
                buf.as_mut_ptr() as *mut c_void,
                buf.len(),
                0,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
            )
        };
        if n < 0 {
            let e = std::io::Error::last_os_error()
                .raw_os_error()
                .unwrap_or(err::EIO);
            if e == ferro_sys::libc_ffi::EINTR {
                return OmciRecvOutcome::Interrupted;
            }
            if e == ferro_sys::libc_ffi::EAGAIN || e == ferro_sys::libc_ffi::EWOULDBLOCK {
                return OmciRecvOutcome::WouldBlock;
            }
            return OmciRecvOutcome::Error(e);
        }
        OmciRecvOutcome::Frame(buf[..n as usize].to_vec())
    }

    fn raw_fd(&self) -> Option<RawFd> {
        Some(self.fd)
    }

    fn host_mac(&self) -> [u8; 6] {
        self.host_mac
    }
}

/// Deterministic in-memory OMCI transport for host unit & parity tests.
#[derive(Default)]
pub struct MockOmciTransport {
    pub tx_log: Mutex<Vec<OmciWireFrame>>,
    pub rx_queue: Mutex<VecDeque<OmciRecvOutcome>>,
    pub tx_fail_errno: Mutex<Option<i32>>,
    pub host_mac: [u8; 6],
}

impl MockOmciTransport {
    pub fn new() -> Self {
        Self {
            tx_log: Mutex::new(Vec::new()),
            rx_queue: Mutex::new(VecDeque::new()),
            tx_fail_errno: Mutex::new(None),
            host_mac: [0x02, 0x00, 0x5a, 0x54, 0x45, 0x00],
        }
    }

    pub fn push_rx_frame(&self, frame: OmciWireFrame) {
        self.rx_queue
            .lock()
            .unwrap()
            .push_back(OmciRecvOutcome::Frame(frame.encode().to_vec()));
    }

    pub fn push_rx_raw(&self, outcome: OmciRecvOutcome) {
        self.rx_queue.lock().unwrap().push_back(outcome);
    }

    pub fn drain_tx(&self) -> Vec<OmciWireFrame> {
        std::mem::take(&mut *self.tx_log.lock().unwrap())
    }
}

impl OmciTransport for MockOmciTransport {
    fn send_raw(&self, frame: &[u8; OMCI_WIRE_LEN]) -> Result<(), i32> {
        if let Some(e) = *self.tx_fail_errno.lock().unwrap() {
            return Err(e);
        }
        if let Some(decoded) = OmciWireFrame::decode(frame) {
            self.tx_log.lock().unwrap().push(decoded);
        }
        Ok(())
    }

    fn recv_raw(&self) -> OmciRecvOutcome {
        self.rx_queue
            .lock()
            .unwrap()
            .pop_front()
            .unwrap_or(OmciRecvOutcome::WouldBlock)
    }

    fn raw_fd(&self) -> Option<RawFd> {
        None
    }

    fn host_mac(&self) -> [u8; 6] {
        self.host_mac
    }
}

pub fn omci_open(ctx: &mut FttrContext) -> Result<(), i32> {
    #[cfg(target_os = "linux")]
    {
        use std::sync::Arc;
        let transport = LinuxPacketOmciTransport::open("mini-olt")?;
        ctx.host_mac = transport.host_mac();
        ctx.omci = Some(Arc::new(transport));
        Ok(())
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = ctx;
        Err(err::ENODEV)
    }
}

pub fn omci_close(ctx: &mut FttrContext) {
    ctx.omci = None;
}

// ============================================================================
// Pure Helpers & PDU Builders
// ============================================================================

#[inline]
fn put16(dst: &mut [u8], off: usize, v: u16) {
    dst[off..off + 2].copy_from_slice(&v.to_be_bytes());
}

#[inline]
fn put32(dst: &mut [u8], off: usize, v: u32) {
    dst[off..off + 4].copy_from_slice(&v.to_be_bytes());
}

#[inline]
fn get16(src: &[u8], off: usize) -> u16 {
    u16::from_be_bytes([src[off], src[off + 1]])
}

#[inline]
fn get32(src: &[u8], off: usize) -> u32 {
    u32::from_be_bytes([src[off], src[off + 1], src[off + 2], src[off + 3]])
}

fn extract_ascii(src: &[u8], max_len: usize) -> String {
    let take_len = src.len().min(max_len);
    let mut s = String::with_capacity(take_len);
    for &ch in &src[..take_len] {
        if ch == 0 {
            break;
        }
        if (0x20..=0x7e).contains(&ch) {
            s.push(ch as char);
        }
    }
    s.trim().to_string()
}

pub fn send_pdu(
    ctx: &mut FttrContext,
    gem: u16,
    msg_type: u8,
    me_class: u16,
    me_inst: u16,
    content: &[u8; 32],
) -> Result<(), i32> {
    // Always reserve a fresh TID even on EBADF so retries cannot collide with stale replies
    ctx.omci_tid_seq = ctx.omci_tid_seq.wrapping_add(1);
    let tid = ctx.omci_tid_seq | 0x8000;

    let Some(ref transport) = ctx.omci else {
        return Err(err::EBADF);
    };

    let frame = OmciWireFrame {
        da: PEER_MAC,
        sa: ctx.host_mac,
        tpid: OMCI_TPID,
        gem,
        etype: OMCI_ETYPE,
        tc_id: tid,
        msg_type,
        dev_id: OMCI_DEV_ID_BASELINE,
        me_class,
        me_inst,
        content: *content,
        trailer_len: OMCI_TRAILER_LEN,
    };
    transport.send_raw(&frame.encode())
}

// ============================================================================
// MIB Capture, 3-Pass Priority Selection & Atomic JSON Snapshot
// ============================================================================

pub const fn mib_is_priority_std(me_class: u16) -> bool {
    matches!(
        me_class,
        2 | 5
            | 6
            | 7
            | 11
            | 24
            | 45
            | 47
            | 84
            | 131
            | 171
            | 256
            | 257
            | 262
            | 263
            | 266
            | 268
            | 272
            | 277
            | 280
            | 281
            | 296
            | 309
            | 310
            | 321
            | 322
            | 329
            | 334
            | 349
    )
}

/// 3-pass priority selection for RPC `mib_dump` when `entries.len() > 512`:
/// Pass 0: vendor MEs (`>= 65280`), Pass 1: priority standard MEs, Pass 2: remaining standard MEs.
pub fn select_mib_entries_for_rpc(entries: &[MibEntry]) -> (Vec<&MibEntry>, bool) {
    if entries.len() <= FTTR_MIB_UBUS_MAX {
        return (entries.iter().collect(), false);
    }
    let mut out = Vec::with_capacity(FTTR_MIB_UBUS_MAX);
    for pass in 0..3u8 {
        for e in entries {
            if out.len() >= FTTR_MIB_UBUS_MAX {
                return (out, true);
            }
            let bucket = if e.me_class >= 65280 {
                0
            } else if mib_is_priority_std(e.me_class) {
                1
            } else {
                2
            };
            if bucket == pass {
                out.push(e);
            }
        }
    }
    (out, true)
}

fn mib_reset(onu: &mut OnuEntry, hint_cap: usize) {
    let cap = hint_cap.min(FTTR_MIB_MAX_ENTRIES);
    onu.mib_entries.clear();
    onu.mib_vendor_count = 0;
    if cap > onu.mib_entries.capacity() {
        onu.mib_entries.reserve(cap - onu.mib_entries.capacity());
    }
}

fn mib_record(onu: &mut OnuEntry, c: &[u8; 32]) {
    if onu.mib_entries.len() >= FTTR_MIB_MAX_ENTRIES {
        return;
    }
    let me_class = get16(c, 0);
    let me_inst = get16(c, 2);
    let attr_mask = get16(c, 4);
    let mut data = [0u8; 26];
    data.copy_from_slice(&c[6..32]);
    onu.mib_entries.push(MibEntry {
        me_class,
        me_inst,
        attr_mask,
        data,
    });
    if me_class >= 65280 {
        onu.mib_vendor_count = onu.mib_vendor_count.saturating_add(1);
    }
}

pub fn encode_hex_lower(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

fn mib_write_snapshot(ctx: &mut FttrContext, slot: usize) {
    let onu_id = ctx.onus[slot].onu_id;
    let logical_path = format!("/tmp/fttr-mib-onu{onu_id}.json");
    let fs_path = ctx.resolve_path(&logical_path);
    if let Some(parent) = fs_path.parent() {
        let _ = fs::create_dir_all(parent);
    }
    let o = &ctx.onus[slot];
    let mut w = JsonWriter::with_capacity(256 + o.mib_entries.len() * 120);
    w.begin_obj();
    w.kv_u64("onu_id", onu_id as u64);
    w.kv_str("sn", &o.sn);
    w.kv_str("model", &o.model);
    w.kv_u64("total_entries", o.mib_entries.len() as u64);
    w.kv_u64("vendor_count", o.mib_vendor_count as u64);
    w.key_arr("entries");
    for e in &o.mib_entries {
        w.begin_obj();
        w.kv_u64("me_class", e.me_class as u64);
        w.kv_u64("me_inst", e.me_inst as u64);
        w.kv_str("attr_mask", &format!("0x{:04x}", e.attr_mask));
        w.kv_str("data_hex", &encode_hex_lower(&e.data));
        w.kv_bool("vendor", e.me_class >= 65280);
        w.end_obj();
    }
    w.end_arr();
    w.end_obj();
    let mut payload = w.into_string();
    payload.push('\n');
    if atomic_io::write_atomic_str(&fs_path, &payload, 0o644).is_ok() {
        ctx.onus[slot].mib_snapshot_path = logical_path;
    }
}

// ============================================================================
// Pure ITU-T G.988 Control PDU Builders
// ============================================================================

fn speed_mode_to_code(mode: &str) -> Option<u8> {
    match mode {
        "auto" => Some(0x00),
        "1000f" => Some(0x03),
        "100f" => Some(0x02),
        "100h" => Some(0x12),
        "10f" => Some(0x01),
        "10h" => Some(0x11),
        _ => None,
    }
}

fn code_to_speed_mode(code: u8) -> &'static str {
    match code {
        0x01 => "10f",
        0x02 => "100f",
        0x03 => "1000f",
        0x11 => "10h",
        0x12 => "100h",
        _ => "auto",
    }
}

fn build_reboot() -> OmciCmd {
    OmciCmd {
        msg_type: OMCI_ACT_REBOOT,
        me_class: 256,
        me_inst: 0,
        content: [0; 32],
        silent_err: false,
    }
}

fn build_uni_admin(uni_inst: u16, enable: bool) -> OmciCmd {
    let mut c = [0u8; 32];
    put16(&mut c, 0, 0x0800);
    c[2] = if enable { 0x00 } else { 0x01 };
    OmciCmd {
        msg_type: OMCI_ACT_SET,
        me_class: 11,
        me_inst: uni_inst,
        content: c,
        silent_err: false,
    }
}

fn build_uni_speed_mode(uni_inst: u16, code: u8) -> OmciCmd {
    let mut c = [0u8; 32];
    put16(&mut c, 0, 0x2000);
    c[2] = code;
    OmciCmd {
        msg_type: OMCI_ACT_SET,
        me_class: 11,
        me_inst: uni_inst,
        content: c,
        silent_err: false,
    }
}

fn build_uni_poe_power(uni_inst: u16, enable: bool) -> OmciCmd {
    let mut c = [0u8; 32];
    put16(&mut c, 0, 0x0002);
    c[2] = if enable { 0x01 } else { 0x00 };
    OmciCmd {
        msg_type: OMCI_ACT_SET,
        me_class: 11,
        me_inst: uni_inst,
        content: c,
        silent_err: false,
    }
}

fn build_poe_me349_oper(poe_inst: u16, enable: bool) -> OmciCmd {
    let mut c = [0u8; 32];
    put16(&mut c, 0, 0x2000);
    c[2] = if enable { 0x00 } else { 0x01 };
    OmciCmd {
        msg_type: OMCI_ACT_SET,
        me_class: 349,
        me_inst: poe_inst,
        content: c,
        silent_err: true,
    }
}

fn build_poe_me349_priority(poe_inst: u16, priority: u8) -> OmciCmd {
    let mut c = [0u8; 32];
    put16(&mut c, 0, 0x0400);
    c[2] = priority;
    OmciCmd {
        msg_type: OMCI_ACT_SET,
        me_class: 349,
        me_inst: poe_inst,
        content: c,
        silent_err: true,
    }
}

fn build_vendor_led_set(me_class: u16, me_inst: u16, enable: bool) -> OmciCmd {
    let mut c = [0u8; 32];
    put16(&mut c, 0, 0x8000);
    c[2] = if enable { 0x01 } else { 0x00 };
    OmciCmd {
        msg_type: OMCI_ACT_SET,
        me_class,
        me_inst,
        content: c,
        silent_err: false,
    }
}

fn mib_find_me(onu: &OnuEntry, me_class: u16, want_inst: i32, port_hint: u8) -> Option<u16> {
    if onu.mib_entries.is_empty() {
        return None;
    }
    if want_inst >= 0 {
        let target = want_inst as u16;
        return onu
            .mib_entries
            .iter()
            .find(|e| e.me_class == me_class && e.me_inst == target)
            .map(|_| target);
    }
    let mut match_idx = 0u8;
    for e in &onu.mib_entries {
        if e.me_class != me_class {
            continue;
        }
        match_idx = match_idx.saturating_add(1);
        if port_hint == 0 || (e.me_inst & 0x00ff) as u8 == port_hint || match_idx == port_hint {
            return Some(e.me_inst);
        }
    }
    None
}

fn build_vlan_filter_create(bp_inst: u16, vlan_id: u16) -> OmciCmd {
    let mut c = [0u8; 32];
    put16(&mut c, 0, vlan_id & 0x0fff);
    c[24] = 0x10;
    c[25] = 0x01;
    OmciCmd {
        msg_type: OMCI_ACT_CREATE,
        me_class: 84,
        me_inst: bp_inst,
        content: c,
        silent_err: false,
    }
}

fn build_vlan_filter_set(bp_inst: u16, vlan_id: u16) -> OmciCmd {
    let mut c = [0u8; 32];
    put16(&mut c, 0, 0xe000);
    put16(&mut c, 2, vlan_id & 0x0fff);
    c[26] = 0x10;
    c[27] = 0x01;
    OmciCmd {
        msg_type: OMCI_ACT_SET,
        me_class: 84,
        me_inst: bp_inst,
        content: c,
        silent_err: false,
    }
}

fn build_vlan_filter_delete(bp_inst: u16) -> OmciCmd {
    OmciCmd {
        msg_type: OMCI_ACT_DELETE,
        me_class: 84,
        me_inst: bp_inst,
        content: [0; 32],
        silent_err: false,
    }
}

fn td_burst_bytes(bps: u32) -> u32 {
    (bps / 8).clamp(16_384, 262_144)
}

fn build_td_create(td_inst: u16, rate_kbps: u32) -> OmciCmd {
    let bps = rate_kbps.saturating_mul(125);
    let burst = td_burst_bytes(bps);
    let mut c = [0u8; 32];
    put32(&mut c, 0, bps);
    put32(&mut c, 4, bps);
    put32(&mut c, 8, burst);
    put32(&mut c, 12, burst);
    OmciCmd {
        msg_type: OMCI_ACT_CREATE,
        me_class: 280,
        me_inst: td_inst,
        content: c,
        silent_err: false,
    }
}

fn build_td_set(td_inst: u16, rate_kbps: u32) -> OmciCmd {
    let bps = rate_kbps.saturating_mul(125);
    let burst = td_burst_bytes(bps);
    let mut c = [0u8; 32];
    put16(&mut c, 0, 0xf000);
    put32(&mut c, 2, bps);
    put32(&mut c, 6, bps);
    put32(&mut c, 10, burst);
    put32(&mut c, 14, burst);
    OmciCmd {
        msg_type: OMCI_ACT_SET,
        me_class: 280,
        me_inst: td_inst,
        content: c,
        silent_err: false,
    }
}

fn build_td_delete(td_inst: u16) -> OmciCmd {
    OmciCmd {
        msg_type: OMCI_ACT_DELETE,
        me_class: 280,
        me_inst: td_inst,
        content: [0; 32],
        silent_err: false,
    }
}

fn build_gem_td_attach(gem_inst: u16, downstream: bool, td_inst: u16) -> OmciCmd {
    let mut c = [0u8; 32];
    put16(&mut c, 0, if downstream { 0x0080 } else { 0x0800 });
    put16(&mut c, 2, td_inst);
    OmciCmd {
        msg_type: OMCI_ACT_SET,
        me_class: 268,
        me_inst: gem_inst,
        content: c,
        silent_err: false,
    }
}

fn build_get_all_alarms() -> OmciCmd {
    OmciCmd {
        msg_type: OMCI_ACT_GET_ALL_ALARMS,
        me_class: 2,
        me_inst: 0,
        content: [0; 32],
        silent_err: false,
    }
}

fn build_get_all_alarms_next(seq: u16) -> OmciCmd {
    let mut c = [0u8; 32];
    put16(&mut c, 0, seq);
    OmciCmd {
        msg_type: OMCI_ACT_GET_ALL_ALARMS_NEXT,
        me_class: 2,
        me_inst: 0,
        content: c,
        silent_err: false,
    }
}

// ============================================================================
// ITU-T G.988 Attribute Parsers
// ============================================================================

fn parse_onu_g(onu: &mut OnuEntry, mask: u16, attr: &[u8]) {
    let mut off = 0usize;
    if (mask & 0x8000) != 0 {
        if off + 4 > attr.len() {
            return;
        }
        onu.vendor_id = extract_ascii(&attr[off..], 4);
        off += 4;
    }
    if (mask & 0x4000) != 0 {
        if off + 14 > attr.len() {
            return;
        }
        onu.hw_ver = extract_ascii(&attr[off..], 14);
    }
    if (mask & 0xc000) == 0xc000 || (!onu.vendor_id.is_empty() && !onu.hw_ver.is_empty()) {
        onu.got_onu_g = true;
    }
}

fn parse_onu2_g(onu: &mut OnuEntry, mask: u16, attr: &[u8]) {
    let mut off = 0usize;
    if (mask & 0x8000) != 0 {
        if off + 20 > attr.len() {
            return;
        }
        let eq = extract_ascii(&attr[off..], 20);
        if !eq.is_empty() {
            onu.model = eq;
        }
        off += 20;
    }
    if (mask & 0x4000) != 0 {
        if off + 1 > attr.len() {
            return;
        }
        onu.omcc_ver = attr[off];
    }
    if (mask & 0xc000) == 0xc000 || (!onu.model.is_empty() && onu.omcc_ver != 0) {
        onu.got_onu2_g = true;
    }
}

fn refresh_sw_summary(onu: &mut OnuEntry) {
    let (act, stby) = if onu.sw_active[0] {
        (onu.sw_ver[0].clone(), onu.sw_ver[1].clone())
    } else if onu.sw_active[1] {
        (onu.sw_ver[1].clone(), onu.sw_ver[0].clone())
    } else if onu.sw_committed[0] {
        (onu.sw_ver[0].clone(), onu.sw_ver[1].clone())
    } else if onu.sw_committed[1] {
        (onu.sw_ver[1].clone(), onu.sw_ver[0].clone())
    } else if onu.sw_seen[0] {
        (onu.sw_ver[0].clone(), onu.sw_ver[1].clone())
    } else if onu.sw_seen[1] {
        (onu.sw_ver[1].clone(), onu.sw_ver[0].clone())
    } else {
        (String::new(), String::new())
    };
    onu.fw_ver_active = act.clone();
    onu.fw_ver_standby = stby;
    onu.fw_ver = act;
}

fn parse_sw_image(onu: &mut OnuEntry, inst: u16, mask: u16, attr: &[u8]) {
    if inst > 1 {
        return;
    }
    let idx = inst as usize;
    let mut off = 0usize;
    if (mask & 0x8000) != 0 {
        if off + 14 > attr.len() {
            return;
        }
        onu.sw_ver[idx] = extract_ascii(&attr[off..], 14);
        off += 14;
    }
    if (mask & 0x4000) != 0 {
        if off + 1 > attr.len() {
            return;
        }
        onu.sw_committed[idx] = attr[off] != 0;
        off += 1;
    }
    if (mask & 0x2000) != 0 {
        if off + 1 > attr.len() {
            return;
        }
        onu.sw_active[idx] = attr[off] != 0;
    }
    if (mask & 0xe000) != 0 {
        onu.sw_seen[idx] = true;
        refresh_sw_summary(onu);
    }
}

fn parse_pptp_uni(onu: &mut OnuEntry, inst: u16, mask: u16, attr: &[u8]) {
    let ucnt = (onu.omci_uni_cnt as usize).min(FTTR_MAX_UNIS);
    let Some(p) = (0..ucnt).find(|&i| onu.omci_uni[i] == inst) else {
        return;
    };

    let mut off = 0usize;
    let (mut sensed, mut auto_det, mut admin, mut oper, mut cfg) = (None, None, None, None, None);

    if (mask & 0x8000) != 0 {
        if off + 1 > attr.len() { return; }
        off += 1;
    }
    if (mask & 0x4000) != 0 {
        if off + 1 > attr.len() { return; }
        sensed = Some(attr[off]);
        off += 1;
    }
    if (mask & 0x2000) != 0 {
        if off + 1 > attr.len() { return; }
        auto_det = Some(attr[off]);
        off += 1;
    }
    if (mask & 0x1000) != 0 {
        if off + 1 > attr.len() { return; }
        off += 1;
    }
    if (mask & 0x0800) != 0 {
        if off + 1 > attr.len() { return; }
        admin = Some(attr[off]);
        off += 1;
    }
    if (mask & 0x0400) != 0 {
        if off + 1 > attr.len() { return; }
        oper = Some(attr[off]);
        off += 1;
    }
    if (mask & 0x0200) != 0 {
        if off + 1 > attr.len() { return; }
        cfg = Some(attr[off]);
    }

    let u = &mut onu.unis[p];
    u.me_inst = inst;
    if let Some(a) = admin {
        u.admin_locked = a != 0;
    }
    if let Some(ad) = auto_det {
        u.speed_mode = code_to_speed_mode(ad).to_string();
    }

    let (link_spd, duplex_str) = if let Some(c) = cfg {
        match c {
            0x01 => (10, "full"),
            0x02 => (100, "full"),
            0x03 => (1000, "full"),
            0x04 => (10000, "full"),
            0x05 => (2500, "full"),
            0x06 => (5000, "full"),
            0x11 => (10, "half"),
            0x12 => (100, "half"),
            0x13 => (1000, "half"),
            _ => (0, ""),
        }
    } else {
        (u.speed_mbps, "")
    };

    if let Some(s) = sensed {
        let mut max_spd = match s {
            0x18 => 100,
            0x2f => 1000,
            0x31 => 10000,
            0x32 => 2500,
            0x33 => 5000,
            0x35 => link_spd.max(2500),
            _ => 1000,
        };
        if link_spd > max_spd {
            max_spd = link_spd;
        }
        u.max_speed_mbps = max_spd;
    }

    if let Some(op) = oper {
        u.link_up = op == 0;
    }
    if oper.is_some() || cfg.is_some() {
        if u.link_up {
            u.speed_mbps = link_spd;
            if cfg.is_some() {
                u.duplex = duplex_str.to_string();
            }
        } else {
            u.speed_mbps = 0;
            u.duplex.clear();
        }
    }
    if (p as u8 + 1) > onu.uni_count {
        onu.uni_count = p as u8 + 1;
    }
}

fn parse_eth_pm24(onu: &mut OnuEntry, p: usize, mask: u16, attr: &[u8]) {
    let mut off = 0usize;
    let mut ovf = 0u64;
    let mut has_ovf = false;

    if (mask & 0x8000) != 0 {
        if off + 1 > attr.len() { return; }
        off += 1;
    }
    if (mask & 0x4000) != 0 {
        if off + 2 > attr.len() { return; }
        off += 2;
    }
    if (mask & 0x2000) != 0 {
        if off + 4 > attr.len() { return; }
        onu.unis[p].crc_errors = get32(attr, off) as u64;
        off += 4;
    }
    for bit in 3..6u32 {
        if (mask & (0x8000 >> bit)) != 0 {
            if off + 4 > attr.len() { return; }
            off += 4;
        }
    }
    if (mask & 0x0200) != 0 {
        if off + 4 > attr.len() { return; }
        ovf += get32(attr, off) as u64;
        has_ovf = true;
        off += 4;
    }
    if (mask & 0x0100) != 0 {
        if off + 4 > attr.len() { return; }
        ovf += get32(attr, off) as u64;
        has_ovf = true;
    }
    if has_ovf
        && onu.pm296_state[p] != PmState::Supported
        && onu.pm322_state[p] != PmState::Supported
    {
        onu.unis[p].drop_events = ovf;
    }
}

fn parse_eth_pm296(onu: &mut OnuEntry, p: usize, mask: u16, attr: &[u8]) {
    let mut off = 0usize;
    if (mask & 0x8000) != 0 {
        if off + 1 > attr.len() { return; }
        off += 1;
    }
    if (mask & 0x4000) != 0 {
        if off + 2 > attr.len() { return; }
        off += 2;
    }
    if (mask & 0x2000) != 0 {
        if off + 4 > attr.len() { return; }
        onu.unis[p].drop_events = get32(attr, off) as u64;
        off += 4;
    }
    if (mask & 0x1000) != 0 {
        if off + 4 > attr.len() { return; }
        if onu.pm322_state[p] != PmState::Supported {
            onu.unis[p].rx_bytes = get32(attr, off) as u64;
        }
        off += 4;
    }
    if (mask & 0x0800) != 0 {
        if off + 4 > attr.len() { return; }
        if onu.pm322_state[p] != PmState::Supported {
            onu.unis[p].rx_packets = get32(attr, off) as u64;
        }
    }
}

fn parse_eth_pm321_322(onu: &mut OnuEntry, p: usize, is_us: bool, mask: u16, attr: &[u8]) {
    let mut off = 0usize;
    if (mask & 0x8000) != 0 {
        if off + 1 > attr.len() { return; }
        off += 1;
    }
    if (mask & 0x4000) != 0 {
        if off + 2 > attr.len() { return; }
        off += 2;
    }
    if (mask & 0x2000) != 0 {
        if off + 4 > attr.len() { return; }
        if is_us {
            onu.unis[p].drop_events = get32(attr, off) as u64;
        }
        off += 4;
    }
    if (mask & 0x1000) != 0 {
        if off + 4 > attr.len() { return; }
        if is_us {
            onu.unis[p].rx_bytes = get32(attr, off) as u64;
        } else {
            onu.unis[p].tx_bytes = get32(attr, off) as u64;
        }
        off += 4;
    }
    if (mask & 0x0800) != 0 {
        if off + 4 > attr.len() { return; }
        if is_us {
            onu.unis[p].rx_packets = get32(attr, off) as u64;
        } else {
            onu.unis[p].tx_packets = get32(attr, off) as u64;
        }
        off += 4;
    }
    for bit in 5..14u32 {
        if (mask & (0x8000 >> bit)) != 0 {
            if off + 4 > attr.len() { return; }
            off += 4;
        }
    }
    if (mask & 0x0002) != 0 {
        if off + 4 > attr.len() { return; }
        if is_us && onu.pm24_state[p] != PmState::Supported {
            onu.unis[p].crc_errors = get32(attr, off) as u64;
        }
    }
}

// ============================================================================
// 16-Slot Stop-and-Wait OMCI Control Command Queue
// ============================================================================

fn ctrl_kick(ctx: &mut FttrContext, slot: usize) {
    let (gem, cmd) = {
        let o = &ctx.onus[slot];
        if o.prov_phase != OmciProvPhase::Idle
            || o.ctrl_inflight
            || o.ctrl_count == 0
            || !o.present
            || !o.online
        {
            return;
        }
        (o.omci_gem, o.ctrl_q[o.ctrl_head as usize])
    };
    if send_pdu(ctx, gem, cmd.msg_type, cmd.me_class, cmd.me_inst, &cmd.content).is_ok() {
        let tid = ctx.omci_tid_seq | 0x8000;
        let now_ms = ctx.mono_ms();
        let o = &mut ctx.onus[slot];
        o.ctrl_tid = tid;
        o.ctrl_sent_ms = now_ms;
        o.ctrl_resends = 0;
        o.ctrl_inflight = true;
        ctx.arm_prov_timer();
    }
}

fn ctrl_resend(ctx: &mut FttrContext, slot: usize) {
    let (gem, cmd, ctrl_tid) = {
        let o = &ctx.onus[slot];
        (o.omci_gem, o.ctrl_q[o.ctrl_head as usize], o.ctrl_tid)
    };
    let saved_seq = ctx.omci_tid_seq;
    ctx.omci_tid_seq = ctrl_tid.wrapping_sub(1);
    let _ = send_pdu(ctx, gem, cmd.msg_type, cmd.me_class, cmd.me_inst, &cmd.content);
    ctx.omci_tid_seq = saved_seq;
    ctx.onus[slot].ctrl_sent_ms = ctx.mono_ms();
}

fn ctrl_enqueue(ctx: &mut FttrContext, slot: usize, cmd: OmciCmd) -> Result<(), i32> {
    if ctx.omci.is_none() {
        return Err(err::EBADF);
    }
    let o = &mut ctx.onus[slot];
    if (o.ctrl_count as usize) >= FTTR_OMCI_CTRL_Q_SIZE {
        return Err(err::ENOSPC);
    }
    let tail = ((o.ctrl_head as usize) + (o.ctrl_count as usize)) % FTTR_OMCI_CTRL_Q_SIZE;
    o.ctrl_q[tail] = cmd;
    o.ctrl_count += 1;
    ctrl_kick(ctx, slot);
    Ok(())
}

fn ctrl_handle_reply(ctx: &mut FttrContext, slot: usize, f: &OmciWireFrame) {
    let head = {
        let o = &ctx.onus[slot];
        if !o.ctrl_inflight || o.ctrl_count == 0 || f.tc_id != o.ctrl_tid {
            return;
        }
        let cmd = o.ctrl_q[o.ctrl_head as usize];
        if ((f.msg_type ^ cmd.msg_type) & 0x1f) != 0
            || f.me_class != cmd.me_class
            || f.me_inst != cmd.me_inst
        {
            return;
        }
        o.ctrl_head as usize
    };

    let res = f.content[0];
    let cmd = ctx.onus[slot].ctrl_q[head];

    // Idempotent Create -> Set fallback when ME 84 / ME 280 already exists (result=7)
    if cmd.msg_type == OMCI_ACT_CREATE && res == 7 {
        if cmd.me_class == 84 {
            let mut next = cmd;
            let orig = cmd.content;
            next.msg_type = OMCI_ACT_SET;
            next.content = [0; 32];
            put16(&mut next.content, 0, 0xe000);
            next.content[2..28].copy_from_slice(&orig[0..26]);
            ctx.onus[slot].ctrl_q[head] = next;
            ctx.onus[slot].ctrl_inflight = false;
            ctrl_kick(ctx, slot);
            return;
        }
        if cmd.me_class == 280 {
            let mut next = cmd;
            let orig = cmd.content;
            next.msg_type = OMCI_ACT_SET;
            next.content = [0; 32];
            put16(&mut next.content, 0, 0xf000);
            next.content[2..18].copy_from_slice(&orig[0..16]);
            ctx.onus[slot].ctrl_q[head] = next;
            ctx.onus[slot].ctrl_inflight = false;
            ctrl_kick(ctx, slot);
            return;
        }
    }

    let ok = res == 0 || res == 7 || (cmd.msg_type == OMCI_ACT_DELETE && res == 5);
    let o = &mut ctx.onus[slot];
    if cmd.me_class == 84
        && cmd.me_inst >= OMCI_BP_UNI
        && cmd.me_inst < OMCI_BP_UNI + (FTTR_MAX_UNIS as u16)
    {
        let p = (cmd.me_inst - OMCI_BP_UNI) as usize;
        if cmd.msg_type == OMCI_ACT_DELETE && ok {
            o.unis[p].omci_vlan_created = false;
        } else if (cmd.msg_type == OMCI_ACT_CREATE || cmd.msg_type == OMCI_ACT_SET) && ok {
            o.unis[p].omci_vlan_created = true;
        }
    } else if cmd.me_class == 280 && ok {
        if cmd.me_inst == OMCI_TD_US {
            o.omci_td_us_created = cmd.msg_type != OMCI_ACT_DELETE;
        } else if cmd.me_inst == OMCI_TD_DS {
            o.omci_td_ds_created = cmd.msg_type != OMCI_ACT_DELETE;
        }
    } else if cmd.msg_type == OMCI_ACT_CREATE
        && matches!(cmd.me_class, 24 | 296 | 321 | 322)
    {
        let next_st = if ok {
            PmState::Supported
        } else {
            PmState::Unsupported
        };
        if matches!(cmd.me_class, 24 | 296) {
            let ucnt = (o.omci_uni_cnt as usize).min(FTTR_MAX_UNIS);
            for p in 0..ucnt {
                if o.omci_uni[p] == cmd.me_inst {
                    if cmd.me_class == 24 {
                        o.pm24_state[p] = next_st;
                    } else {
                        o.pm296_state[p] = next_st;
                    }
                    break;
                }
            }
        } else if cmd.me_inst >= OMCI_BP_UNI
            && cmd.me_inst < OMCI_BP_UNI + (FTTR_MAX_UNIS as u16)
        {
            let p = (cmd.me_inst - OMCI_BP_UNI) as usize;
            if cmd.me_class == 321 {
                o.pm321_state[p] = next_st;
            } else {
                o.pm322_state[p] = next_st;
            }
        }
    }

    if !ok && !cmd.silent_err {
        log_err(&format!(
            "onu={} OMCI ctrl ME {} inst 0x{:x} action 0x{:02x} failed: result {res}",
            o.onu_id,
            cmd.me_class,
            cmd.me_inst,
            cmd.msg_type & 0x1f
        ));
    }

    o.ctrl_head = ((o.ctrl_head as usize + 1) % FTTR_OMCI_CTRL_Q_SIZE) as u8;
    o.ctrl_count = o.ctrl_count.saturating_sub(1);
    o.ctrl_inflight = false;
    ctrl_kick(ctx, slot);
}

// ============================================================================
// Provisioning & Read-Only MIB Upload FSM
// ============================================================================

#[derive(Debug, Clone, Copy)]
struct OmciReq {
    msg_type: u8,
    me_class: u16,
    me_inst: u16,
    c: [u8; 32],
    must: bool,
}

fn bridge_port_req(inst: u16, port: u8, tp_type: u8, tp_ptr: u16) -> OmciReq {
    let mut c = [0u8; 32];
    put16(&mut c, 0, OMCI_BRIDGE);
    c[2] = port;
    c[3] = tp_type;
    put16(&mut c, 4, tp_ptr);
    put16(&mut c, 8, 1);
    c[10] = 1;
    c[11] = 1;
    OmciReq {
        msg_type: OMCI_ACT_CREATE,
        me_class: 47,
        me_inst: inst,
        c,
        must: false,
    }
}

fn cfg_step(onu: &OnuEntry, step: u16) -> Option<OmciReq> {
    const SHARED_GEM: [u16; 2] = [0x0ffe, 0x0ffd];
    let mut n = 0u16;

    // OLT-G (ME 131): Vendor "ZTEG" + Equipment ID "ZWRT-FTTR"
    if step == n {
        let mut c = [0u8; 32];
        c[0] = 0xc0;
        c[2..6].copy_from_slice(b"ZTEG");
        c[6..26].fill(b' ');
        let eq = FTTR_OLT_EQUIPMENT_ID.as_bytes();
        c[6..6 + eq.len()].copy_from_slice(eq);
        return Some(OmciReq {
            msg_type: OMCI_ACT_SET,
            me_class: 131,
            me_inst: 0,
            c,
            must: false,
        });
    }
    n += 1;

    // MAC Bridge Service Profile (ME 45)
    if step == n {
        let mut c = [0u8; 32];
        c[0] = 1;
        c[1] = 1;
        c[2] = 1;
        put16(&mut c, 3, 0xffff);
        put16(&mut c, 5, 15 * 256);
        put16(&mut c, 7, 5 * 256);
        put16(&mut c, 9, 15 * 256);
        put16(&mut c, 15, 300);
        return Some(OmciReq {
            msg_type: OMCI_ACT_CREATE,
            me_class: 45,
            me_inst: OMCI_BRIDGE,
            c,
            must: false,
        });
    }
    n += 1;

    for i in 0..onu.omci_uni_cnt {
        if step == n {
            return Some(bridge_port_req(
                OMCI_BP_UNI + i as u16,
                i + 1,
                1,
                onu.omci_uni[i as usize],
            ));
        }
        n += 1;
        if step == n {
            let mut c = [0u8; 32];
            c[0] = 0x08;
            return Some(OmciReq {
                msg_type: OMCI_ACT_SET,
                me_class: 11,
                me_inst: onu.omci_uni[i as usize],
                c,
                must: false,
            });
        }
        n += 1;
    }

    if onu.omci_has_veip {
        if step == n {
            return Some(bridge_port_req(OMCI_BP_VEIP, 0x20, 11, onu.omci_veip));
        }
        n += 1;
        if step == n {
            let mut c = [0u8; 32];
            c[0] = 0x80;
            return Some(OmciReq {
                msg_type: OMCI_ACT_SET,
                me_class: 329,
                me_inst: onu.omci_veip,
                c,
                must: false,
            });
        }
        n += 1;
    }

    // T-CONT (ME 262)
    if step == n {
        let mut c = [0u8; 32];
        c[0] = 0x80;
        put16(&mut c, 2, onu.alloc_id);
        return Some(OmciReq {
            msg_type: OMCI_ACT_SET,
            me_class: 262,
            me_inst: onu.omci_tcont,
            c,
            must: true,
        });
    }
    n += 1;

    // GAL Ethernet Profile (ME 272)
    if step == n {
        let mut c = [0u8; 32];
        put16(&mut c, 0, 1600);
        return Some(OmciReq {
            msg_type: OMCI_ACT_CREATE,
            me_class: 272,
            me_inst: OMCI_BRIDGE,
            c,
            must: false,
        });
    }
    n += 1;

    // Unicast GEM CTP (ME 268) -> IWTP (ME 266) -> Bridge Port (ME 47)
    if step == n {
        let mut c = [0u8; 32];
        put16(&mut c, 0, onu.data_gem);
        put16(&mut c, 2, onu.omci_tcont);
        c[4] = 3;
        put16(&mut c, 5, onu.omci_us_queue);
        put16(&mut c, 9, onu.omci_ds_queue);
        return Some(OmciReq {
            msg_type: OMCI_ACT_CREATE,
            me_class: 268,
            me_inst: onu.data_gem,
            c,
            must: true,
        });
    }
    n += 1;

    if step == n {
        let mut c = [0u8; 32];
        put16(&mut c, 0, onu.data_gem);
        c[2] = 1;
        put16(&mut c, 3, OMCI_BRIDGE);
        put16(&mut c, 7, OMCI_BRIDGE);
        return Some(OmciReq {
            msg_type: OMCI_ACT_CREATE,
            me_class: 266,
            me_inst: onu.data_gem,
            c,
            must: true,
        });
    }
    n += 1;

    if step == n {
        return Some(bridge_port_req(OMCI_BP_ANI, 0x40, 5, onu.data_gem));
    }
    n += 1;

    // Shared Broadcast (0x0ffe) & Multicast (0x0ffd) GEMs
    for (i, &gem) in SHARED_GEM.iter().enumerate() {
        if step == n {
            let mut c = [0u8; 32];
            put16(&mut c, 0, gem);
            c[4] = 2;
            put16(&mut c, 9, onu.omci_ds_queue);
            return Some(OmciReq {
                msg_type: OMCI_ACT_CREATE,
                me_class: 268,
                me_inst: gem,
                c,
                must: true,
            });
        }
        n += 1;
        if step == n {
            let mut c = [0u8; 32];
            put16(&mut c, 0, gem);
            c[2] = 1;
            put16(&mut c, 3, OMCI_BRIDGE);
            put16(&mut c, 7, OMCI_BRIDGE);
            return Some(OmciReq {
                msg_type: OMCI_ACT_CREATE,
                me_class: 281,
                me_inst: gem,
                c,
                must: true,
            });
        }
        n += 1;
        if step == n {
            return Some(bridge_port_req(
                OMCI_BP_ANI + 1 + i as u16,
                0x41 + i as u8,
                6,
                gem,
            ));
        }
        n += 1;
    }
    None
}

fn prov_req(onu: &OnuEntry) -> Option<OmciReq> {
    match onu.prov_phase {
        OmciProvPhase::Reset => Some(OmciReq {
            msg_type: OMCI_ACT_MIB_RESET,
            me_class: 2,
            me_inst: 0,
            c: [0; 32],
            must: false,
        }),
        OmciProvPhase::Upload | OmciProvPhase::RoUpload => Some(OmciReq {
            msg_type: OMCI_ACT_MIB_UPLOAD,
            me_class: 2,
            me_inst: 0,
            c: [0; 32],
            must: false,
        }),
        OmciProvPhase::UploadNext | OmciProvPhase::RoUploadNext => {
            let mut c = [0u8; 32];
            put16(&mut c, 0, onu.prov_step);
            Some(OmciReq {
                msg_type: OMCI_ACT_MIB_UPLOAD_NEXT,
                me_class: 2,
                me_inst: 0,
                c,
                must: false,
            })
        }
        OmciProvPhase::Config => cfg_step(onu, onu.prov_step),
        OmciProvPhase::Idle => None,
    }
}

fn prov_send(ctx: &mut FttrContext, slot: usize, resend: bool) {
    let Some(r) = prov_req(&ctx.onus[slot]) else {
        let ok = ctx.onus[slot].prov_phase == OmciProvPhase::Config && !ctx.onus[slot].prov_failed;
        ctx.onus[slot].prov_phase = OmciProvPhase::Idle;
        ctx.onus[slot].omci_timeouts = 0;
        if ok && ctx.onus[slot].state == OnuState::O5Operation {
            ctx.onus[slot].state = OnuState::OmciSynced;
            ctx.onus[slot].omci_relocks = 0;
            ctx.relocks_since_sync = 0;
            ctx.relock_cap_logged = false;
            ctx.relight_fail_streak = 0;
            ctx.lease_recover_streak = 0;
            let o = &ctx.onus[slot];
            log_info(&format!(
                "onu={} SN={} provisioned over OMCI (uni={} veip={} tcont=0x{:x} mib={} vendor={})",
                o.onu_id,
                o.sn,
                o.omci_uni_cnt,
                if o.omci_has_veip { 1 } else { 0 },
                o.omci_tcont,
                o.mib_entries.len(),
                o.mib_vendor_count
            ));
        }
        ctrl_kick(ctx, slot);
        return;
    };

    let saved_seq = ctx.omci_tid_seq;
    let gem = ctx.onus[slot].omci_gem;
    if resend {
        ctx.omci_tid_seq = ctx.onus[slot].prov_tid.wrapping_sub(1);
        ctx.onus[slot].prov_resends = ctx.onus[slot].prov_resends.saturating_add(1);
    } else {
        ctx.onus[slot].prov_resends = 0;
        ctx.onus[slot].prov_sent = 0;
    }

    let rc = send_pdu(ctx, gem, r.msg_type, r.me_class, r.me_inst, &r.c);
    ctx.omci_tx.provision_attempts = ctx.omci_tx.provision_attempts.wrapping_add(1);
    match rc {
        Ok(()) => {
            ctx.onus[slot].prov_sent = ctx.onus[slot].prov_sent.saturating_add(1);
        }
        Err(e) => {
            ctx.omci_tx.provision_errors = ctx.omci_tx.provision_errors.wrapping_add(1);
            ctx.omci_tx.last_errno = e as u32;
        }
    }

    if resend {
        ctx.omci_tid_seq = saved_seq;
    } else {
        ctx.onus[slot].prov_tid = ctx.omci_tid_seq | 0x8000;
    }
    ctx.onus[slot].prov_sent_ms = ctx.mono_ms();
    ctx.onus[slot].provision_mono = ctx.mono_sec();
    ctx.arm_prov_timer();
}

fn prov_enter(ctx: &mut FttrContext, slot: usize, phase: OmciProvPhase) {
    ctx.onus[slot].prov_phase = phase;
    ctx.onus[slot].prov_step = 0;
    prov_send(ctx, slot, false);
}

pub fn provision_onu(ctx: &mut FttrContext, slot: usize) -> Result<(), i32> {
    let had_rate_limit = ctx.onus[slot].rate_limit_us_kbps > 0;
    {
        let o = &mut ctx.onus[slot];
        o.prov_tries = o.prov_tries.saturating_add(1);
        o.prov_failed = false;
        o.prov_sent = 0;
        o.prov_resends = 0;
        o.sync_unanswered = 0;
        o.mib_counts = false;
        o.mib_check = false;
        o.telemetry_turn = 0;
        o.omci_uni_cnt = 0;
        o.omci_has_veip = false;
        o.omci_tcont = OMCI_DEF_TCONT;
        o.omci_tcont_seen = false;
        o.omci_anig = OMCI_DEF_ANIG;
        o.omci_anig_seen = false;
        o.omci_us_queue = 0;
        o.omci_ds_queue = 0;
        o.got_onu_g = false;
        o.got_onu2_g = false;
        o.asset_probes = 0;
        o.sw_seen = [false; 2];
        o.rate_limit_us_kbps = 0;
        o.rate_limit_ds_kbps = 0;
        o.omci_td_us_created = false;
        o.omci_td_ds_created = false;
        o.ctrl_head = 0;
        o.ctrl_count = 0;
        o.ctrl_inflight = false;
        o.alarm_fetching = false;
        o.alarms_polled = false;
        o.alarms_dirty = false;
        o.alarms.clear();
        o.pm24_state = [PmState::Unknown; FTTR_MAX_UNIS];
        o.pm296_state = [PmState::Unknown; FTTR_MAX_UNIS];
        o.pm321_state = [PmState::Unknown; FTTR_MAX_UNIS];
        o.pm322_state = [PmState::Unknown; FTTR_MAX_UNIS];
        o.pm24_probes = [0; FTTR_MAX_UNIS];
        o.pm296_probes = [0; FTTR_MAX_UNIS];
        o.pm321_probes = [0; FTTR_MAX_UNIS];
        o.pm322_probes = [0; FTTR_MAX_UNIS];
        o.pm24_created_mask = 0;
        o.pm296_created_mask = 0;
        o.pm321_created_mask = 0;
        o.pm322_created_mask = 0;
        o.pm_use_get = false;
        o.pm_cursor = 0;
        o.uni_count = 0;
        for u in &mut o.unis {
            *u = Default::default();
        }
    }
    if had_rate_limit {
        zx201::olt_refresh_dba(ctx);
    }
    prov_enter(ctx, slot, OmciProvPhase::Reset);
    Ok(())
}

pub fn mib_upload_ro(ctx: &mut FttrContext, slot: usize) -> Result<(), i32> {
    if slot >= FTTR_MAX_ONUS || !ctx.onus[slot].present || !ctx.onus[slot].online {
        return Err(err::ENOLINK);
    }
    if ctx.omci.is_none() {
        return Err(err::EBADF);
    }
    if ctx.onus[slot].prov_phase != OmciProvPhase::Idle {
        return Err(err::EBUSY);
    }
    log_info(&format!(
        "onu={} SN={} starting read-only MIB upload",
        ctx.onus[slot].onu_id, ctx.onus[slot].sn
    ));
    prov_enter(ctx, slot, OmciProvPhase::RoUpload);
    Ok(())
}

fn init_unis_from_mib(ctx: &mut FttrContext, slot: usize) {
    let iptv_vlan = ctx.cfg.iptv_vlan;
    let o = &mut ctx.onus[slot];
    let mut cnt = (o.omci_uni_cnt as usize).min(FTTR_MAX_UNIS);
    if cnt == 0 {
        cnt = 2;
    }
    o.uni_count = cnt as u8;
    for p in 0..cnt {
        o.unis[p] = crate::types::UniPort {
            me_inst: if p < o.omci_uni_cnt as usize {
                o.omci_uni[p]
            } else {
                0
            },
            link_up: false,
            admin_locked: false,
            omci_vlan_created: false,
            speed_mbps: 0,
            max_speed_mbps: 1000,
            vlan_id: if p == 3 && iptv_vlan > 0 { iptv_vlan } else { 0 },
            duplex: String::new(),
            speed_mode: "auto".to_string(),
            rx_bytes: 0,
            tx_bytes: 0,
            rx_packets: 0,
            tx_packets: 0,
            crc_errors: 0,
            drop_events: 0,
        };
    }
}

fn learn_passive_attrs(onu: &mut OnuEntry, c: &[u8; 32]) {
    let me_class = get16(c, 0);
    let inst = get16(c, 2);
    let mask = get16(c, 4);
    match me_class {
        256 => parse_onu_g(onu, mask, &c[6..32]),
        257 => parse_onu2_g(onu, mask, &c[6..32]),
        7 => parse_sw_image(onu, inst, mask, &c[6..32]),
        _ => {}
    }
}

fn prov_learn(onu: &mut OnuEntry, c: &[u8; 32]) {
    let me_class = get16(c, 0);
    let inst = get16(c, 2);
    let mask = get16(c, 4);

    learn_passive_attrs(onu, c);

    match me_class {
        11 => {
            let cnt = onu.omci_uni_cnt as usize;
            if onu.omci_uni[..cnt].contains(&inst) {
                return;
            }
            if cnt < FTTR_OMCI_MAX_UNIS {
                onu.omci_uni[cnt] = inst;
                onu.omci_uni_cnt += 1;
            }
        }
        329 => {
            if !onu.omci_has_veip || inst < onu.omci_veip {
                onu.omci_veip = inst;
            }
            onu.omci_has_veip = true;
        }
        262 => {
            if !onu.omci_tcont_seen || inst < onu.omci_tcont {
                onu.omci_tcont = inst;
            }
            onu.omci_tcont_seen = true;
        }
        263 => {
            if !onu.omci_anig_seen || inst < onu.omci_anig {
                onu.omci_anig = inst;
            }
            onu.omci_anig_seen = true;
        }
        277 => {
            const LEN: [usize; 5] = [1, 2, 2, 2, 2];
            if (inst & 0x8000) == 0 {
                if onu.omci_ds_queue == 0 {
                    onu.omci_ds_queue = inst;
                }
                return;
            }
            if (mask & 0x0400) == 0 {
                return;
            }
            let mut off = 6usize;
            for (a, &l) in LEN.iter().enumerate() {
                if (mask & (0x8000 >> a)) != 0 {
                    off += l;
                }
            }
            if off + 2 > 32 {
                return;
            }
            let tcont_ptr = get16(c, off);
            if onu.omci_us_queue == 0 || tcont_ptr < onu.omci_usq_tcont {
                onu.omci_us_queue = inst;
                onu.omci_usq_tcont = tcont_ptr;
            }
        }
        _ => {}
    }
}

fn prov_reply(ctx: &mut FttrContext, slot: usize, f: &OmciWireFrame) {
    let r = {
        let o = &ctx.onus[slot];
        if o.prov_phase == OmciProvPhase::Idle || o.prov_sent == 0 || f.tc_id != o.prov_tid {
            return;
        }
        let Some(r) = prov_req(o) else {
            return;
        };
        if ((f.msg_type ^ r.msg_type) & 0x1f) != 0
            || f.me_class != r.me_class
            || f.me_inst != r.me_inst
        {
            return;
        }
        r
    };

    ctx.omci_rx.provision_matches = ctx.omci_rx.provision_matches.wrapping_add(1);
    let lost = ctx.onus[slot].prov_sent.saturating_sub(1);
    ctx.onus[slot].record_omci_answered(lost);

    match ctx.onus[slot].prov_phase {
        OmciProvPhase::Reset => {
            if f.content[0] != 0 {
                log_err(&format!(
                    "onu={} MIB reset result {}",
                    ctx.onus[slot].onu_id, f.content[0]
                ));
            }
            prov_enter(ctx, slot, OmciProvPhase::Upload);
            return;
        }
        OmciProvPhase::Upload => {
            let total = get16(&f.content, 0).min(FTTR_MIB_MAX_ENTRIES as u16);
            ctx.onus[slot].prov_total = total;
            mib_reset(&mut ctx.onus[slot], total as usize);
            if total == 0 {
                mib_write_snapshot(ctx, slot);
                init_unis_from_mib(ctx, slot);
                prov_enter(ctx, slot, OmciProvPhase::Config);
            } else {
                prov_enter(ctx, slot, OmciProvPhase::UploadNext);
            }
            return;
        }
        OmciProvPhase::UploadNext => {
            mib_record(&mut ctx.onus[slot], &f.content);
            prov_learn(&mut ctx.onus[slot], &f.content);
            if ctx.onus[slot].prov_step + 1 >= ctx.onus[slot].prov_total {
                mib_write_snapshot(ctx, slot);
                init_unis_from_mib(ctx, slot);
                prov_enter(ctx, slot, OmciProvPhase::Config);
                return;
            }
        }
        OmciProvPhase::RoUpload => {
            let total = get16(&f.content, 0).min(FTTR_MIB_MAX_ENTRIES as u16);
            ctx.onus[slot].prov_total = total;
            mib_reset(&mut ctx.onus[slot], total as usize);
            if total == 0 {
                mib_write_snapshot(ctx, slot);
                log_info(&format!(
                    "onu={} read-only MIB upload complete (entries=0 vendor=0)",
                    ctx.onus[slot].onu_id
                ));
                ctx.onus[slot].prov_phase = OmciProvPhase::Idle;
                ctrl_kick(ctx, slot);
            } else {
                prov_enter(ctx, slot, OmciProvPhase::RoUploadNext);
            }
            return;
        }
        OmciProvPhase::RoUploadNext => {
            mib_record(&mut ctx.onus[slot], &f.content);
            learn_passive_attrs(&mut ctx.onus[slot], &f.content);
            if ctx.onus[slot].prov_step + 1 >= ctx.onus[slot].prov_total {
                mib_write_snapshot(ctx, slot);
                let o = &ctx.onus[slot];
                log_info(&format!(
                    "onu={} read-only MIB upload complete (entries={} vendor={} path={})",
                    o.onu_id,
                    o.mib_entries.len(),
                    o.mib_vendor_count,
                    o.mib_snapshot_path
                ));
                ctx.onus[slot].prov_phase = OmciProvPhase::Idle;
                ctrl_kick(ctx, slot);
                return;
            }
        }
        OmciProvPhase::Config => {
            if f.content[0] != 0 && f.content[0] != 7 {
                log_err(&format!(
                    "onu={} rejected ME {} inst 0x{:x}: result {}{}",
                    ctx.onus[slot].onu_id,
                    r.me_class,
                    r.me_inst,
                    f.content[0],
                    if r.must { "" } else { " (optional)" }
                ));
                if r.must {
                    ctx.onus[slot].prov_failed = true;
                }
            }
        }
        OmciProvPhase::Idle => return,
    }
    ctx.onus[slot].prov_step = ctx.onus[slot].prov_step.saturating_add(1);
    prov_send(ctx, slot, false);
}

pub fn provision_tick(ctx: &mut FttrContext) -> bool {
    let now = ctx.mono_ms();
    let mut pending = false;

    for i in 0..FTTR_MAX_ONUS {
        if !ctx.onus[i].present || !ctx.onus[i].online {
            let o = &mut ctx.onus[i];
            o.prov_phase = OmciProvPhase::Idle;
            o.ctrl_head = 0;
            o.ctrl_count = 0;
            o.ctrl_inflight = false;
            o.alarm_fetching = false;
            continue;
        }

        // 1. Provisioning / MIB Upload FSM
        if ctx.onus[i].prov_phase != OmciProvPhase::Idle {
            let phase = ctx.onus[i].prov_phase;
            let slow = matches!(
                phase,
                OmciProvPhase::Reset | OmciProvPhase::Upload | OmciProvPhase::RoUpload
            );
            let timeout = if slow {
                OMCI_TIMEOUT_SLOW_MS
            } else {
                OMCI_TIMEOUT_MS
            };
            if now.saturating_sub(ctx.onus[i].prov_sent_ms) < timeout {
                pending = true;
                continue;
            }
            if ctx.onus[i].prov_resends < OMCI_RESENDS {
                prov_send(ctx, i, true);
                pending = true;
                continue;
            }
            if ctx.onus[i].prov_sent == 0 {
                log_err(&format!(
                    "onu={} all {} OMCI send attempts failed locally (phase {} step {})",
                    ctx.onus[i].onu_id,
                    1 + ctx.onus[i].prov_resends,
                    phase as u8,
                    ctx.onus[i].prov_step
                ));
            }
            if matches!(phase, OmciProvPhase::RoUpload | OmciProvPhase::RoUploadNext) {
                if ctx.onus[i].prov_sent != 0 {
                    log_err(&format!(
                        "onu={} read-only MIB upload stopped at {}/{}",
                        ctx.onus[i].onu_id, ctx.onus[i].prov_step, ctx.onus[i].prov_total
                    ));
                }
                if !ctx.onus[i].mib_entries.is_empty() {
                    mib_write_snapshot(ctx, i);
                }
                ctx.onus[i].prov_phase = OmciProvPhase::Idle;
                ctrl_kick(ctx, i);
                if ctx.onus[i].ctrl_inflight {
                    pending = true;
                }
                continue;
            }
            if matches!(phase, OmciProvPhase::Upload | OmciProvPhase::UploadNext) {
                if ctx.onus[i].prov_sent != 0 {
                    log_err(&format!(
                        "onu={} MIB upload stopped at {}/{}",
                        ctx.onus[i].onu_id, ctx.onus[i].prov_step, ctx.onus[i].prov_total
                    ));
                }
                if !ctx.onus[i].mib_entries.is_empty() {
                    mib_write_snapshot(ctx, i);
                }
                init_unis_from_mib(ctx, i);
                prov_enter(ctx, i, OmciProvPhase::Config);
                pending = true;
                continue;
            }
            if ctx.onus[i].prov_sent != 0 {
                log_err(&format!(
                    "onu={} SN={} OMCI timeout in phase {} step {}",
                    ctx.onus[i].onu_id, ctx.onus[i].sn, phase as u8, ctx.onus[i].prov_step
                ));
                ctx.onus[i].omci_timeouts = ctx.onus[i].omci_timeouts.saturating_add(1);
            }
            ctx.onus[i].prov_phase = OmciProvPhase::Idle;
            ctrl_kick(ctx, i);
        }

        // 2. Stop-and-wait OMCI control command queue
        if ctx.onus[i].ctrl_inflight {
            if now.saturating_sub(ctx.onus[i].ctrl_sent_ms) < OMCI_TIMEOUT_MS {
                pending = true;
            } else if ctx.onus[i].ctrl_resends < OMCI_RESENDS {
                ctx.onus[i].ctrl_resends += 1;
                ctrl_resend(ctx, i);
                pending = true;
            } else {
                let head = ctx.onus[i].ctrl_head as usize;
                let cmd = ctx.onus[i].ctrl_q[head];
                if !cmd.silent_err {
                    log_err(&format!(
                        "onu={} OMCI ctrl timeout ME {} inst 0x{:x} action 0x{:02x}",
                        ctx.onus[i].onu_id,
                        cmd.me_class,
                        cmd.me_inst,
                        cmd.msg_type & 0x1f
                    ));
                }
                ctx.onus[i].ctrl_head = ((head + 1) % FTTR_OMCI_CTRL_Q_SIZE) as u8;
                ctx.onus[i].ctrl_count = ctx.onus[i].ctrl_count.saturating_sub(1);
                ctx.onus[i].ctrl_inflight = false;
                ctrl_kick(ctx, i);
                if ctx.onus[i].ctrl_inflight {
                    pending = true;
                }
            }
        } else if ctx.onus[i].ctrl_count > 0 {
            ctrl_kick(ctx, i);
            if ctx.onus[i].ctrl_inflight {
                pending = true;
            }
        }

        // 3. Alarm fetch watchdog
        if ctx.onus[i].alarm_fetching {
            if now.saturating_sub(ctx.onus[i].alarm_sent_ms) >= OMCI_ALARM_TIMEOUT_MS {
                ctx.onus[i].alarm_fetching = false;
            } else {
                pending = true;
            }
        }
    }
    ctx.prov_timer_armed = pending;
    pending
}

// ============================================================================
// Public OMCI Control Actions (All 16 IPC Commands Supported)
// ============================================================================

pub fn reboot_onu(ctx: &mut FttrContext, slot: usize) -> Result<(), i32> {
    if slot >= FTTR_MAX_ONUS || !ctx.onus[slot].present || !ctx.onus[slot].online {
        return Err(err::ENOLINK);
    }
    if ctx.omci.is_none() {
        return Err(err::EBADF);
    }
    let cmd = build_reboot();
    let gem = ctx.onus[slot].omci_gem;
    send_pdu(ctx, gem, cmd.msg_type, cmd.me_class, cmd.me_inst, &cmd.content)?;
    log_info(&format!(
        "onu={} SN={} sent OMCI Reboot (ME 256)",
        ctx.onus[slot].onu_id, ctx.onus[slot].sn
    ));
    Ok(())
}

pub fn set_uni_admin(ctx: &mut FttrContext, slot: usize, port: u8, enable: bool) -> Result<(), i32> {
    if slot >= FTTR_MAX_ONUS || !ctx.onus[slot].present || !ctx.onus[slot].online {
        return Err(err::ENOLINK);
    }
    if ctx.omci.is_none() {
        return Err(err::EBADF);
    }
    if port < 1 || (port as usize) > FTTR_MAX_UNIS || port > ctx.onus[slot].omci_uni_cnt {
        return Err(err::EINVAL);
    }
    let p = (port - 1) as usize;
    let inst = ctx.onus[slot].omci_uni[p];
    let cmd = build_uni_admin(inst, enable);
    ctrl_enqueue(ctx, slot, cmd)?;
    let u = &mut ctx.onus[slot].unis[p];
    u.admin_locked = !enable;
    if !enable {
        u.link_up = false;
        u.speed_mbps = 0;
        u.duplex.clear();
    }
    log_info(&format!(
        "onu={} port={port} (ME 11 inst=0x{inst:04x}) admin {}",
        ctx.onus[slot].onu_id,
        if enable { "unlock" } else { "lock" }
    ));
    Ok(())
}

pub fn config_uni(
    ctx: &mut FttrContext,
    slot: usize,
    port: u8,
    speed_mode: Option<&str>,
    vlan_id: Option<i32>,
) -> Result<(), i32> {
    if slot >= FTTR_MAX_ONUS || !ctx.onus[slot].present || !ctx.onus[slot].online {
        return Err(err::ENOLINK);
    }
    if ctx.omci.is_none() {
        return Err(err::EBADF);
    }
    if port < 1 || (port as usize) > FTTR_MAX_UNIS || port > ctx.onus[slot].omci_uni_cnt {
        return Err(err::EINVAL);
    }
    if speed_mode.is_none() && vlan_id.is_none() {
        return Err(err::EINVAL);
    }
    let mut need = 0usize;
    let spd_code = if let Some(sm) = speed_mode {
        need += 1;
        Some(speed_mode_to_code(sm).ok_or(err::EINVAL)?)
    } else {
        None
    };
    if let Some(vid) = vlan_id {
        if !(0..=4094).contains(&vid) {
            return Err(err::EINVAL);
        }
        need += 1;
    }
    if (ctx.onus[slot].ctrl_count as usize) + need > FTTR_OMCI_CTRL_Q_SIZE {
        return Err(err::ENOSPC);
    }

    let p = (port - 1) as usize;
    if let (Some(sm), Some(code)) = (speed_mode, spd_code) {
        let inst = ctx.onus[slot].omci_uni[p];
        ctrl_enqueue(ctx, slot, build_uni_speed_mode(inst, code))?;
        ctx.onus[slot].unis[p].speed_mode = sm.to_string();
    }
    if let Some(vid) = vlan_id {
        let bp_inst = OMCI_BP_UNI + (p as u16);
        let cmd = if vid == 0 {
            build_vlan_filter_delete(bp_inst)
        } else if ctx.onus[slot].unis[p].omci_vlan_created {
            build_vlan_filter_set(bp_inst, vid as u16)
        } else {
            build_vlan_filter_create(bp_inst, vid as u16)
        };
        ctrl_enqueue(ctx, slot, cmd)?;
        ctx.onus[slot].unis[p].vlan_id = vid as u16;
    }
    log_info(&format!(
        "onu={} port={port} uni_config speed={} vlan={}",
        ctx.onus[slot].onu_id,
        speed_mode.unwrap_or("(keep)"),
        vlan_id.unwrap_or(-1)
    ));
    Ok(())
}

pub fn set_rate_limit(
    ctx: &mut FttrContext,
    slot: usize,
    rate_us_kbps: Option<i32>,
    rate_ds_kbps: Option<i32>,
) -> Result<(), i32> {
    if slot >= FTTR_MAX_ONUS || !ctx.onus[slot].present || !ctx.onus[slot].online {
        return Err(err::ENOLINK);
    }
    if ctx.omci.is_none() {
        return Err(err::EBADF);
    }
    if rate_us_kbps.is_none() && rate_ds_kbps.is_none() {
        return Err(err::EINVAL);
    }
    let mut need = 0usize;
    if let Some(us) = rate_us_kbps {
        if us < 0 || us > FTTR_MAX_RATE_KBPS as i32 {
            return Err(err::EINVAL);
        }
        need += 2;
    }
    if let Some(ds) = rate_ds_kbps {
        if ds < 0 || ds > FTTR_MAX_RATE_KBPS as i32 {
            return Err(err::EINVAL);
        }
        need += 2;
    }
    if (ctx.onus[slot].ctrl_count as usize) + need > FTTR_OMCI_CTRL_Q_SIZE {
        return Err(err::ENOSPC);
    }

    let data_gem = ctx.onus[slot].data_gem;
    if let Some(us) = rate_us_kbps {
        if us > 0 {
            let c_td = if ctx.onus[slot].omci_td_us_created {
                build_td_set(OMCI_TD_US, us as u32)
            } else {
                build_td_create(OMCI_TD_US, us as u32)
            };
            let _ = ctrl_enqueue(ctx, slot, c_td);
            let _ = ctrl_enqueue(ctx, slot, build_gem_td_attach(data_gem, false, OMCI_TD_US));
        } else {
            let _ = ctrl_enqueue(ctx, slot, build_gem_td_attach(data_gem, false, 0));
            if ctx.onus[slot].omci_td_us_created {
                let _ = ctrl_enqueue(ctx, slot, build_td_delete(OMCI_TD_US));
            }
        }
        ctx.onus[slot].rate_limit_us_kbps = us as u32;
        zx201::olt_refresh_dba(ctx);
    }

    if let Some(ds) = rate_ds_kbps {
        if ds > 0 {
            let c_td = if ctx.onus[slot].omci_td_ds_created {
                build_td_set(OMCI_TD_DS, ds as u32)
            } else {
                build_td_create(OMCI_TD_DS, ds as u32)
            };
            let _ = ctrl_enqueue(ctx, slot, c_td);
            let _ = ctrl_enqueue(ctx, slot, build_gem_td_attach(data_gem, true, OMCI_TD_DS));
        } else {
            let _ = ctrl_enqueue(ctx, slot, build_gem_td_attach(data_gem, true, 0));
            if ctx.onus[slot].omci_td_ds_created {
                let _ = ctrl_enqueue(ctx, slot, build_td_delete(OMCI_TD_DS));
            }
        }
        ctx.onus[slot].rate_limit_ds_kbps = ds as u32;
    }

    log_info(&format!(
        "onu={} rate_limit us={} kbps ds={} kbps",
        ctx.onus[slot].onu_id,
        ctx.onus[slot].rate_limit_us_kbps,
        ctx.onus[slot].rate_limit_ds_kbps
    ));
    Ok(())
}

pub fn set_poe_control(
    ctx: &mut FttrContext,
    slot: usize,
    port: u8,
    enable: bool,
    me_inst: i32,
    max_power_mw: i32,
) -> Result<(), i32> {
    if slot >= FTTR_MAX_ONUS || !ctx.onus[slot].present || !ctx.onus[slot].online {
        return Err(err::ENOLINK);
    }
    if ctx.omci.is_none() {
        return Err(err::EBADF);
    }
    if port < 1 || (port as usize) > FTTR_MAX_UNIS {
        return Err(err::EINVAL);
    }
    if !(-1..=0xffff).contains(&me_inst) {
        return Err(err::EINVAL);
    }
    if max_power_mw != -1 && !(1000..=90_000).contains(&max_power_mw) {
        return Err(err::EINVAL);
    }
    let Some(poe_inst) = mib_find_me(&ctx.onus[slot], 349, me_inst, port) else {
        return Err(err::EOPNOTSUPP);
    };
    let need = if max_power_mw > 0 { 3usize } else { 2usize };
    if (ctx.onus[slot].ctrl_count as usize) + need > FTTR_OMCI_CTRL_Q_SIZE {
        return Err(err::ENOSPC);
    }
    let uni_inst = if port <= ctx.onus[slot].omci_uni_cnt
        && ctx.onus[slot].omci_uni[(port - 1) as usize] != 0
    {
        ctx.onus[slot].omci_uni[(port - 1) as usize]
    } else {
        poe_inst
    };
    ctrl_enqueue(ctx, slot, build_uni_poe_power(uni_inst, enable))?;
    ctrl_enqueue(ctx, slot, build_poe_me349_oper(poe_inst, enable))?;
    if max_power_mw > 0 {
        let prio = if max_power_mw >= 25_000 {
            1
        } else if max_power_mw >= 15_000 {
            2
        } else {
            3
        };
        ctrl_enqueue(ctx, slot, build_poe_me349_priority(poe_inst, prio))?;
    }
    log_info(&format!(
        "onu={} port={port} poe_control {} (ME 11=0x{uni_inst:04x}, ME 349=0x{poe_inst:04x}, max_mw={max_power_mw})",
        ctx.onus[slot].onu_id,
        if enable { "enable" } else { "disable" }
    ));
    Ok(())
}

pub fn set_led_control(
    ctx: &mut FttrContext,
    slot: usize,
    enable: bool,
    me_class: i32,
    me_inst: i32,
) -> Result<(), i32> {
    if slot >= FTTR_MAX_ONUS || !ctx.onus[slot].present || !ctx.onus[slot].online {
        return Err(err::ENOLINK);
    }
    if ctx.omci.is_none() {
        return Err(err::EBADF);
    }
    let target_class = if me_class < 0 {
        65322u16
    } else if (65280..=65535).contains(&me_class) {
        me_class as u16
    } else {
        return Err(err::EINVAL);
    };
    if !(-1..=0xffff).contains(&me_inst) {
        return Err(err::EINVAL);
    }
    let Some(target_inst) = mib_find_me(&ctx.onus[slot], target_class, me_inst, 0) else {
        return Err(err::EOPNOTSUPP);
    };
    if (ctx.onus[slot].ctrl_count as usize) + 1 > FTTR_OMCI_CTRL_Q_SIZE {
        return Err(err::ENOSPC);
    }
    ctrl_enqueue(
        ctx,
        slot,
        build_vendor_led_set(target_class, target_inst, enable),
    )?;
    log_info(&format!(
        "onu={} led_control {} (ME {target_class} inst=0x{target_inst:04x})",
        ctx.onus[slot].onu_id,
        if enable { "on" } else { "off" }
    ));
    Ok(())
}

pub fn refresh_alarms(ctx: &mut FttrContext, slot: usize) -> Result<(), i32> {
    if slot >= FTTR_MAX_ONUS || !ctx.onus[slot].present || !ctx.onus[slot].online {
        return Err(err::ENOLINK);
    }
    if ctx.omci.is_none() {
        return Err(err::EBADF);
    }
    if ctx.onus[slot].prov_phase != OmciProvPhase::Idle {
        return Err(err::EBUSY);
    }
    let cmd = build_get_all_alarms();
    let gem = ctx.onus[slot].omci_gem;
    send_pdu(ctx, gem, cmd.msg_type, cmd.me_class, cmd.me_inst, &cmd.content)?;
    let now_ms = ctx.mono_ms();
    let o = &mut ctx.onus[slot];
    o.alarm_fetching = true;
    o.alarms_dirty = false;
    o.alarm_seq = 0;
    o.alarm_total = 0;
    o.alarm_stage.clear();
    o.alarm_sent_ms = now_ms;
    ctx.arm_prov_timer();
    Ok(())
}

// ============================================================================
// Periodic Telemetry, Asset Probes, MIB Audit & Lazy PMHD Polling
// ============================================================================

fn poll_next_pm(ctx: &mut FttrContext, slot: usize) -> Result<(), i32> {
    let ucnt = (ctx.onus[slot].omci_uni_cnt as usize).min(FTTR_MAX_UNIS);
    if ucnt == 0 || ctx.onus[slot].state != OnuState::OmciSynced {
        return Err(err::ENOENT);
    }
    let act = if ctx.onus[slot].pm_use_get {
        OMCI_ACT_GET
    } else {
        OMCI_ACT_GET_CURRENT_DATA
    };
    let gem = ctx.onus[slot].omci_gem;
    let total_slots = (ucnt * 4) as u8;

    for step in 0..total_slots {
        let cur = ctx.onus[slot].pm_cursor.wrapping_add(step) % total_slots;
        let p = (cur / 4) as usize;
        let kind = cur % 4;
        let mut c = [0u8; 32];

        match kind {
            0 => {
                if ctx.onus[slot].pm24_state[p] == PmState::Unsupported {
                    continue;
                }
                if ctx.onus[slot].pm24_state[p] == PmState::Unknown {
                    ctx.onus[slot].pm24_probes[p] += 1;
                    if ctx.onus[slot].pm24_probes[p] > 3 {
                        ctx.onus[slot].pm24_state[p] = PmState::Unsupported;
                        continue;
                    }
                }
                ctx.onus[slot].pm_cursor = (cur + 1) % total_slots;
                let inst = ctx.onus[slot].omci_uni[p];
                put16(&mut c, 0, 0x2300);
                return send_pdu(ctx, gem, act, 24, inst, &c);
            }
            1 => {
                if ctx.onus[slot].pm296_state[p] == PmState::Unsupported {
                    continue;
                }
                if ctx.onus[slot].pm296_state[p] == PmState::Unknown {
                    ctx.onus[slot].pm296_probes[p] += 1;
                    if ctx.onus[slot].pm296_probes[p] > 3 {
                        ctx.onus[slot].pm296_state[p] = PmState::Unsupported;
                        continue;
                    }
                }
                ctx.onus[slot].pm_cursor = (cur + 1) % total_slots;
                let inst = ctx.onus[slot].omci_uni[p];
                put16(&mut c, 0, 0x3800);
                return send_pdu(ctx, gem, act, 296, inst, &c);
            }
            2 => {
                if ctx.onus[slot].pm322_state[p] == PmState::Unsupported {
                    continue;
                }
                if ctx.onus[slot].pm322_state[p] == PmState::Unknown {
                    ctx.onus[slot].pm322_probes[p] += 1;
                    if ctx.onus[slot].pm322_probes[p] > 3 {
                        ctx.onus[slot].pm322_state[p] = PmState::Unsupported;
                        continue;
                    }
                }
                ctx.onus[slot].pm_cursor = (cur + 1) % total_slots;
                put16(&mut c, 0, 0x3802);
                return send_pdu(ctx, gem, act, 322, OMCI_BP_UNI + p as u16, &c);
            }
            _ => {
                if ctx.onus[slot].pm321_state[p] == PmState::Unsupported {
                    continue;
                }
                if ctx.onus[slot].pm321_state[p] == PmState::Unknown {
                    ctx.onus[slot].pm321_probes[p] += 1;
                    if ctx.onus[slot].pm321_probes[p] > 3 {
                        ctx.onus[slot].pm321_state[p] = PmState::Unsupported;
                        continue;
                    }
                }
                ctx.onus[slot].pm_cursor = (cur + 1) % total_slots;
                put16(&mut c, 0, 0x3800);
                return send_pdu(ctx, gem, act, 321, OMCI_BP_UNI + p as u16, &c);
            }
        }
    }
    Err(err::ENOENT)
}

pub fn poll_onu_telemetry(ctx: &mut FttrContext, slot: usize) -> Result<(), i32> {
    {
        let o = &ctx.onus[slot];
        if o.prov_phase != OmciProvPhase::Idle
            || o.ctrl_inflight
            || o.ctrl_count > 0
            || o.alarm_fetching
        {
            return Err(err::EAGAIN);
        }
    }
    let turn = ctx.onus[slot].telemetry_turn;
    ctx.onus[slot].telemetry_turn = turn.wrapping_add(1);
    let gem = ctx.onus[slot].omci_gem;
    let mut c = [0u8; 32];

    if (turn & 3) == 3 {
        c[0] = 0x80;
        let rc = send_pdu(ctx, gem, OMCI_ACT_GET, 2, 0, &c);
        if rc.is_ok() {
            ctx.onus[slot].sync_unanswered = ctx.onus[slot].sync_unanswered.saturating_add(1);
        }
        return rc;
    }

    if ctx.onus[slot].alarms_dirty
        || (ctx.onus[slot].state == OnuState::OmciSynced
            && !ctx.onus[slot].alarms_polled
            && turn >= 4)
    {
        return refresh_alarms(ctx, slot);
    }

    if ctx.onus[slot].asset_probes < 12 {
        if !ctx.onus[slot].got_onu_g {
            ctx.onus[slot].asset_probes += 1;
            put16(&mut c, 0, 0xc000);
            return send_pdu(ctx, gem, OMCI_ACT_GET, 256, 0, &c);
        }
        if !ctx.onus[slot].got_onu2_g {
            ctx.onus[slot].asset_probes += 1;
            put16(&mut c, 0, 0xc000);
            return send_pdu(ctx, gem, OMCI_ACT_GET, 257, 0, &c);
        }
        if !ctx.onus[slot].sw_seen[0] {
            ctx.onus[slot].asset_probes += 1;
            put16(&mut c, 0, 0xe000);
            return send_pdu(ctx, gem, OMCI_ACT_GET, 7, 0, &c);
        }
        if !ctx.onus[slot].sw_seen[1] {
            ctx.onus[slot].asset_probes += 1;
            put16(&mut c, 0, 0xe000);
            return send_pdu(ctx, gem, OMCI_ACT_GET, 7, 1, &c);
        }
    }

    match turn & 0x3f {
        0 => {
            put16(&mut c, 0, 0xc000);
            return send_pdu(ctx, gem, OMCI_ACT_GET, 256, 0, &c);
        }
        16 => {
            put16(&mut c, 0, 0xc000);
            return send_pdu(ctx, gem, OMCI_ACT_GET, 257, 0, &c);
        }
        32 => {
            put16(&mut c, 0, 0xe000);
            return send_pdu(ctx, gem, OMCI_ACT_GET, 7, 0, &c);
        }
        36 => {
            put16(&mut c, 0, 0xe000);
            return send_pdu(ctx, gem, OMCI_ACT_GET, 7, 1, &c);
        }
        48 => return refresh_alarms(ctx, slot),
        _ => {}
    }

    let slot_turn = turn & 3;
    if slot_turn == 0 && ctx.onus[slot].omci_uni_cnt > 0 {
        let ucnt = (ctx.onus[slot].omci_uni_cnt as usize).min(FTTR_MAX_UNIS);
        let uidx = ((turn >> 2) as usize) % ucnt;
        let inst = ctx.onus[slot].omci_uni[uidx];
        put16(&mut c, 0, 0x6e00);
        return send_pdu(ctx, gem, OMCI_ACT_GET, 11, inst, &c);
    }
    if slot_turn == 1 && ctx.onus[slot].omci_uni_cnt > 0 && poll_next_pm(ctx, slot).is_ok() {
        return Ok(());
    }

    let anig = if ctx.onus[slot].omci_anig != 0 {
        ctx.onus[slot].omci_anig
    } else {
        OMCI_DEF_ANIG
    };
    put16(&mut c, 0, 0x0044);
    send_pdu(ctx, gem, OMCI_ACT_GET, 263, anig, &c)
}

fn mib_lost(ctx: &mut FttrContext, slot: usize) {
    log_err(&format!(
        "onu={} SN={} lost its MIB, provisioning again",
        ctx.onus[slot].onu_id, ctx.onus[slot].sn
    ));
    ctx.onus[slot].state = OnuState::O5Operation;
    let _ = provision_onu(ctx, slot);
}

fn audit_mib_sync(ctx: &mut FttrContext, slot: usize, sync: u8) {
    if ctx.onus[slot].sync_unanswered != 0 {
        let lost = ctx.onus[slot].sync_unanswered - 1;
        ctx.onus[slot].record_omci_answered(lost);
        ctx.onus[slot].sync_unanswered = 0;
    }
    if ctx.onus[slot].prov_phase != OmciProvPhase::Idle
        || ctx.onus[slot].state != OnuState::OmciSynced
    {
        return;
    }
    if sync != 0 {
        ctx.onus[slot].mib_counts = true;
        return;
    }
    if ctx.onus[slot].mib_counts {
        ctx.onus[slot].prov_tries = 0;
        mib_lost(ctx, slot);
        return;
    }
    let mut c = [0u8; 32];
    c[0] = 0x80;
    let gem = ctx.onus[slot].omci_gem;
    let data_gem = ctx.onus[slot].data_gem;
    ctx.onus[slot].mib_check = send_pdu(ctx, gem, OMCI_ACT_GET, 268, data_gem, &c).is_ok();
}

fn audit_gem_reply(ctx: &mut FttrContext, slot: usize, result: u8) {
    if !ctx.onus[slot].mib_check {
        return;
    }
    ctx.onus[slot].mib_check = false;
    if ctx.onus[slot].prov_phase != OmciProvPhase::Idle
        || ctx.onus[slot].state != OnuState::OmciSynced
    {
        return;
    }
    if result == 4 || result == 5 {
        if ctx.onus[slot].prov_tries < FTTR_OMCI_MAX_TRIES {
            mib_lost(ctx, slot);
        }
        return;
    }
    if result == 0 {
        ctx.onus[slot].prov_tries = 0;
    }
    if !ctx.onus[slot].mib_zero_logged {
        ctx.onus[slot].mib_zero_logged = true;
        log_info(&format!(
            "onu={} SN={} keeps MIB data sync at 0, GEM port 0x{:x} asked: {} (result {result})",
            ctx.onus[slot].onu_id,
            ctx.onus[slot].sn,
            ctx.onus[slot].data_gem,
            if result != 0 {
                "no usable answer, left alone"
            } else {
                "still there"
            }
        ));
    }
}

fn handle_pm_reply(
    ctx: &mut FttrContext,
    slot: usize,
    action: u8,
    me_class: u16,
    inst: u16,
    content: &[u8; 32],
) {
    let res = content[0];
    let mask = get16(content, 1);
    let p_opt = {
        let o = &ctx.onus[slot];
        let ucnt = (o.omci_uni_cnt as usize).min(FTTR_MAX_UNIS);
        if matches!(me_class, 24 | 296) {
            (0..ucnt).find(|&i| o.omci_uni[i] == inst)
        } else if inst >= OMCI_BP_UNI && inst < OMCI_BP_UNI + (FTTR_MAX_UNIS as u16) {
            Some((inst - OMCI_BP_UNI) as usize)
        } else {
            None
        }
    };
    let Some(p) = p_opt else {
        return;
    };

    if res == 0 || res == 9 {
        let o = &mut ctx.onus[slot];
        match me_class {
            24 => {
                o.pm24_state[p] = PmState::Supported;
                parse_eth_pm24(o, p, mask, &content[3..28]);
            }
            296 => {
                o.pm296_state[p] = PmState::Supported;
                parse_eth_pm296(o, p, mask, &content[3..28]);
            }
            321 => {
                o.pm321_state[p] = PmState::Supported;
                parse_eth_pm321_322(o, p, false, mask, &content[3..28]);
            }
            322 => {
                o.pm322_state[p] = PmState::Supported;
                parse_eth_pm321_322(o, p, true, mask, &content[3..28]);
            }
            _ => {}
        }
        return;
    }

    if res == 3 && action == 28 && !ctx.onus[slot].pm_use_get {
        ctx.onus[slot].pm_use_get = true;
        return;
    }

    let created_already = {
        let o = &mut ctx.onus[slot];
        let mask_ref = match me_class {
            24 => &mut o.pm24_created_mask,
            296 => &mut o.pm296_created_mask,
            321 => &mut o.pm321_created_mask,
            _ => &mut o.pm322_created_mask,
        };
        let bit = 1u8 << p;
        let had = (*mask_ref & bit) != 0;
        if res == 5 && !had {
            *mask_ref |= bit;
        }
        had
    };

    if res == 5 && !created_already {
        let cmd = OmciCmd {
            msg_type: OMCI_ACT_CREATE,
            me_class,
            me_inst: inst,
            content: [0; 32],
            silent_err: true,
        };
        let _ = ctrl_enqueue(ctx, slot, cmd);
        return;
    }

    let o = &mut ctx.onus[slot];
    match me_class {
        24 => o.pm24_state[p] = PmState::Unsupported,
        296 => o.pm296_state[p] = PmState::Unsupported,
        321 => o.pm321_state[p] = PmState::Unsupported,
        322 => o.pm322_state[p] = PmState::Unsupported,
        _ => {}
    }
}

fn handle_alarm_reply(ctx: &mut FttrContext, slot: usize, action: u8, content: &[u8; 32]) {
    let gem = ctx.onus[slot].omci_gem;
    if action == 0x0b {
        let total = get16(content, 0).min(FTTR_MAX_ALARMS as u16);
        ctx.onus[slot].alarms_polled = true;
        if total == 0 {
            ctx.onus[slot].alarms.clear();
            ctx.onus[slot].alarm_fetching = false;
            return;
        }
        let now_ms = ctx.mono_ms();
        {
            let o = &mut ctx.onus[slot];
            o.alarm_total = total;
            o.alarm_seq = 0;
            o.alarm_stage.clear();
            o.alarm_fetching = true;
            o.alarm_sent_ms = now_ms;
        }
        let cmd = build_get_all_alarms_next(0);
        let _ = send_pdu(ctx, gem, cmd.msg_type, cmd.me_class, cmd.me_inst, &cmd.content);
        return;
    }

    if action == 0x0c && ctx.onus[slot].alarm_fetching {
        let mc = get16(content, 0);
        let mi = get16(content, 2);
        if mc != 0 && ctx.onus[slot].alarm_stage.len() < FTTR_MAX_ALARMS {
            let mut bitmap = [0u8; 28];
            bitmap.copy_from_slice(&content[4..32]);
            ctx.onus[slot].alarm_stage.push(OmciAlarm {
                me_class: mc,
                me_inst: mi,
                bitmap,
            });
        }
        ctx.onus[slot].alarm_seq = ctx.onus[slot].alarm_seq.saturating_add(1);
        let seq = ctx.onus[slot].alarm_seq;
        if seq < ctx.onus[slot].alarm_total {
            ctx.onus[slot].alarm_sent_ms = ctx.mono_ms();
            let cmd = build_get_all_alarms_next(seq);
            let _ = send_pdu(ctx, gem, cmd.msg_type, cmd.me_class, cmd.me_inst, &cmd.content);
        } else {
            let staged = std::mem::take(&mut ctx.onus[slot].alarm_stage);
            ctx.onus[slot].alarms = staged;
            ctx.onus[slot].alarm_fetching = false;
        }
    }
}

// ============================================================================
// Non-Blocking Socket Drain Loop (6 Exclusive RX Classes + Unsolicited Alarms)
// ============================================================================

pub fn handle_rx(ctx: &mut FttrContext) {
    let mono_now = ctx.mono_sec();
    loop {
        let Some(transport) = ctx.omci.clone() else {
            break;
        };
        let raw = match transport.recv_raw() {
            OmciRecvOutcome::Interrupted => continue,
            OmciRecvOutcome::WouldBlock => break,
            OmciRecvOutcome::Error(_) => {
                ctx.omci_rx.socket_errors = ctx.omci_rx.socket_errors.wrapping_add(1);
                break;
            }
            OmciRecvOutcome::Frame(v) => v,
        };

        ctx.omci_rx.socket_frames = ctx.omci_rx.socket_frames.wrapping_add(1);
        let Some(f) = OmciWireFrame::decode(&raw) else {
            ctx.omci_rx.short_frames = ctx.omci_rx.short_frames.wrapping_add(1);
            continue;
        };
        if f.tpid != OMCI_TPID {
            ctx.omci_rx.other_tpid = ctx.omci_rx.other_tpid.wrapping_add(1);
            continue;
        }
        if f.dev_id != OMCI_DEV_ID_BASELINE || f.trailer_len != OMCI_TRAILER_LEN {
            ctx.omci_rx.bad_format = ctx.omci_rx.bad_format.wrapping_add(1);
            continue;
        }

        let flags = f.msg_type & 0x60;
        let action = f.msg_type & 0x1f;
        let gem = f.gem as usize;

        if flags != 0x20 {
            ctx.omci_rx.non_response = ctx.omci_rx.non_response.wrapping_add(1);
            if flags == 0x00 && action == 0x10 && gem < FTTR_MAX_ONUS && ctx.onus[gem].present {
                ctx.onus[gem].last_seen_mono = mono_now;
                ctx.onus[gem].alarms_dirty = true;
            }
            continue;
        }
        if gem >= FTTR_MAX_ONUS || !ctx.onus[gem].present {
            ctx.omci_rx.unknown_gem = ctx.omci_rx.unknown_gem.wrapping_add(1);
            continue;
        }

        ctx.omci_rx.responses = ctx.omci_rx.responses.wrapping_add(1);
        ctx.onus[gem].last_seen_mono = mono_now;
        ctx.idle_ticks = 0;

        if action == 9 && (f.content[0] == 0 || f.content[0] == 9) {
            let mask = get16(&f.content, 1);
            match f.me_class {
                256 => parse_onu_g(&mut ctx.onus[gem], mask, &f.content[3..28]),
                257 => parse_onu2_g(&mut ctx.onus[gem], mask, &f.content[3..28]),
                7 => parse_sw_image(&mut ctx.onus[gem], f.me_inst, mask, &f.content[3..28]),
                11 => parse_pptp_uni(&mut ctx.onus[gem], f.me_inst, mask, &f.content[3..28]),
                263 if f.content[0] == 0 && mask == 0x0044 => {
                    let rx_raw = get16(&f.content, 3) as i16;
                    let tx_raw = get16(&f.content, 5) as i16;
                    ctx.onus[gem].onu_rx_dbm = (rx_raw as f64) * 0.002;
                    ctx.onus[gem].onu_tx_dbm = (tx_raw as f64) * 0.002;
                }
                _ => {}
            }
        }

        if (action == 9 || action == 28) && matches!(f.me_class, 24 | 296 | 321 | 322) {
            handle_pm_reply(ctx, gem, action, f.me_class, f.me_inst, &f.content);
        } else if (action == 0x0b || action == 0x0c) && f.me_class == 2 && f.me_inst == 0 {
            handle_alarm_reply(ctx, gem, action, &f.content);
        }

        prov_reply(ctx, gem, &f);
        ctrl_handle_reply(ctx, gem, &f);

        if action == 9 && f.me_class == 2 && f.content[0] == 0 {
            audit_mib_sync(ctx, gem, f.content[3]);
        } else if action == 9 && f.me_class == 268 && f.me_inst == ctx.onus[gem].data_gem {
            audit_gem_reply(ctx, gem, f.content[0]);
        }
    }
}

pub fn cleanup_all(ctx: &mut FttrContext) {
    for o in &mut ctx.onus {
        o.free_mib();
    }
}
