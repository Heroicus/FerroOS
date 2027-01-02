// SPDX-License-Identifier: GPL-2.0-only
//! Pure-Rust Linux RTNETLINK (`AF_NETLINK` / `NETLINK_ROUTE`) encoder/decoder
//! and socket `ioctl` helpers for `zwrt-netd` (zero external crates).

#![allow(dead_code)]

use std::ffi::CString;
use std::io;
use std::net::{Ipv4Addr, Ipv6Addr};
use std::os::raw::{c_char, c_int, c_uint, c_ulong, c_void};
use ferro_sys::libc_ffi::{
    bind, close, copy_str_to_buf, cstr_from_buf, if_nametoindex, ioctl, recvfrom, sendto,
    setsockopt, socket, socklen_t, AF_INET, AF_INET6, AF_NETLINK, EINTR, EINVAL, SOCK_CLOEXEC,
    SOCK_DGRAM, SOCK_RAW, SOL_SOCKET, SO_RCVBUF, SO_RCVTIMEO, SO_SNDBUF,
};

// Netlink protocol & message constants
pub const NETLINK_ROUTE: c_int = 0;
pub const NETLINK_GENERIC: c_int = 16;

pub const NLMSG_NOOP: u16 = 1;
pub const NLMSG_ERROR: u16 = 2;
pub const NLMSG_DONE: u16 = 3;
pub const NLMSG_OVERRUN: u16 = 4;

pub const NLM_F_REQUEST: u16 = 0x0001;
pub const NLM_F_MULTI: u16 = 0x0002;
pub const NLM_F_ACK: u16 = 0x0004;
pub const NLM_F_DUMP_INTR: u16 = 0x0010;
pub const NLM_F_ROOT: u16 = 0x0100;
pub const NLM_F_MATCH: u16 = 0x0200;
pub const NLM_F_DUMP: u16 = NLM_F_ROOT | NLM_F_MATCH;
pub const NLM_F_REPLACE: u16 = 0x0100;
pub const NLM_F_EXCL: u16 = 0x0200;
pub const NLM_F_CREATE: u16 = 0x0400;
pub const NLM_F_APPEND: u16 = 0x0800;

// RTNETLINK message types
pub const RTM_NEWLINK: u16 = 16;
pub const RTM_DELLINK: u16 = 17;
pub const RTM_GETLINK: u16 = 18;
pub const RTM_SETLINK: u16 = 19;

pub const RTM_NEWADDR: u16 = 20;
pub const RTM_DELADDR: u16 = 21;
pub const RTM_GETADDR: u16 = 22;

pub const RTM_NEWROUTE: u16 = 24;
pub const RTM_DELROUTE: u16 = 25;
pub const RTM_GETROUTE: u16 = 26;

pub const RTM_NEWNEIGH: u16 = 28;
pub const RTM_DELNEIGH: u16 = 29;
pub const RTM_GETNEIGH: u16 = 30;

pub const RTM_NEWRULE: u16 = 32;
pub const RTM_DELRULE: u16 = 33;
pub const RTM_GETRULE: u16 = 34;

pub const AF_UNSPEC: u8 = 0;
pub const AF_BRIDGE: u8 = 7;

// Interface flags (linux/if.h)
pub const IFF_UP: u32 = 0x0001;
pub const IFF_BROADCAST: u32 = 0x0002;
pub const IFF_LOOPBACK: u32 = 0x0008;
pub const IFF_POINTOPOINT: u32 = 0x0010;
pub const IFF_RUNNING: u32 = 0x0040;
pub const IFF_NOARP: u32 = 0x0080;
pub const IFF_PROMISC: u32 = 0x0100;
pub const IFF_MULTICAST: u32 = 0x1000;
pub const IFF_LOWER_UP: u32 = 0x10000;

// NLA flags
pub const NLA_F_NESTED: u16 = 1 << 15;
pub const NLA_TYPE_MASK: u16 = !(NLA_F_NESTED | (1 << 14));

// IFLA attributes
pub const IFLA_ADDRESS: u16 = 1;
pub const IFLA_BROADCAST: u16 = 2;
pub const IFLA_IFNAME: u16 = 3;
pub const IFLA_MTU: u16 = 4;
pub const IFLA_LINK: u16 = 5;
pub const IFLA_MASTER: u16 = 10;
pub const IFLA_OPERSTATE: u16 = 16;
pub const IFLA_LINKINFO: u16 = 18;

pub const IFLA_INFO_KIND: u16 = 1;
pub const IFLA_INFO_DATA: u16 = 2;

pub const IFLA_VLAN_ID: u16 = 1;
pub const IFLA_BR_STP_STATE: u16 = 14;
pub const IFLA_BR_FORWARD_DELAY: u16 = 1;

// IFA attributes
pub const IFA_ADDRESS: u16 = 1;
pub const IFA_LOCAL: u16 = 2;
pub const IFA_LABEL: u16 = 3;
pub const IFA_BROADCAST: u16 = 4;

// Route attributes & constants
pub const RTA_DST: u16 = 1;
pub const RTA_SRC: u16 = 2;
pub const RTA_IIF: u16 = 3;
pub const RTA_OIF: u16 = 4;
pub const RTA_GATEWAY: u16 = 5;
pub const RTA_PRIORITY: u16 = 6;
pub const RTA_PREFSRC: u16 = 7;
pub const RTA_MULTIPATH: u16 = 9;
pub const RTA_TABLE: u16 = 15;
pub const RTA_MARK: u16 = 16;

pub const RT_TABLE_UNSPEC: u32 = 0;
pub const RT_TABLE_DEFAULT: u32 = 253;
pub const RT_TABLE_MAIN: u32 = 254;
pub const RT_TABLE_LOCAL: u32 = 255;

pub const RTPROT_KERNEL: u8 = 2;
pub const RTPROT_BOOT: u8 = 3;
pub const RTPROT_STATIC: u8 = 4;

pub const RT_SCOPE_UNIVERSE: u8 = 0;
pub const RT_SCOPE_SITE: u8 = 200;
pub const RT_SCOPE_LINK: u8 = 253;
pub const RT_SCOPE_HOST: u8 = 254;

pub const RTN_UNICAST: u8 = 1;
pub const FR_ACT_TO_TBL: u8 = 1;

// FIB rule attributes (linux/fib_rules.h)
pub const FRA_DST: u16 = 1;
pub const FRA_SRC: u16 = 2;
pub const FRA_IIFNAME: u16 = 3;
pub const FRA_PRIORITY: u16 = 6;
pub const FRA_FWMARK: u16 = 10;
pub const FRA_TABLE: u16 = 15;
pub const FRA_FWMASK: u16 = 16;
pub const FRA_OIFNAME: u16 = 17;

// Neighbor / FDB attributes (linux/neighbour.h)
pub const NDA_DST: u16 = 1;
pub const NDA_LLADDR: u16 = 2;
pub const NDA_VLAN: u16 = 5;
pub const NDA_MASTER: u16 = 9;

pub const NUD_INCOMPLETE: u16 = 0x01;
pub const NUD_REACHABLE: u16 = 0x02;
pub const NUD_STALE: u16 = 0x04;
pub const NUD_DELAY: u16 = 0x08;
pub const NUD_PROBE: u16 = 0x10;
pub const NUD_FAILED: u16 = 0x20;
pub const NUD_NOARP: u16 = 0x40;
pub const NUD_PERMANENT: u16 = 0x80;

// Neighbor / FDB entry flags (linux/neighbour.h)
pub const NTF_SELF: u8 = 0x02;
pub const NTF_MASTER: u8 = 0x04;

// Generic Netlink & nl80211 constants (linux/genetlink.h & linux/nl80211.h)
pub const GENL_ID_CTRL: u16 = 0x0010;
pub const CTRL_CMD_GETFAMILY: u8 = 3;
pub const CTRL_ATTR_FAMILY_ID: u16 = 1;
pub const CTRL_ATTR_FAMILY_NAME: u16 = 2;

pub const NL80211_CMD_GET_WIPHY: u8 = 1;
pub const NL80211_CMD_NEW_WIPHY: u8 = 3;
pub const NL80211_CMD_GET_INTERFACE: u8 = 5;
pub const NL80211_CMD_NEW_INTERFACE: u8 = 7;
pub const NL80211_CMD_GET_STATION: u8 = 17;
pub const NL80211_CMD_NEW_STATION: u8 = 19;
pub const NL80211_CMD_GET_SURVEY: u8 = 50;
pub const NL80211_CMD_NEW_SURVEY_RESULTS: u8 = 51;

pub const NL80211_ATTR_WIPHY: u16 = 1;
pub const NL80211_ATTR_WIPHY_NAME: u16 = 2;
pub const NL80211_ATTR_IFINDEX: u16 = 3;
pub const NL80211_ATTR_IFNAME: u16 = 4;
pub const NL80211_ATTR_IFTYPE: u16 = 5;
pub const NL80211_ATTR_MAC: u16 = 6;
pub const NL80211_ATTR_STA_INFO: u16 = 21;
pub const NL80211_ATTR_WIPHY_BANDS: u16 = 22;
pub const NL80211_ATTR_WIPHY_FREQ: u16 = 38;
pub const NL80211_ATTR_SSID: u16 = 52;
pub const NL80211_ATTR_SURVEY_INFO: u16 = 84;
pub const NL80211_ATTR_CHANNEL_WIDTH: u16 = 159;
pub const NL80211_ATTR_CENTER_FREQ1: u16 = 160;
pub const NL80211_ATTR_CENTER_FREQ2: u16 = 161;
pub const NL80211_ATTR_SPLIT_WIPHY_DUMP: u16 = 174;
pub const NL80211_ATTR_MLO_LINKS: u16 = 312;
pub const NL80211_ATTR_MLO_LINK_ID: u16 = 313;
pub const NL80211_ATTR_MLD_ADDR: u16 = 314;

pub const NL80211_IFTYPE_STATION: u32 = 2;
pub const NL80211_IFTYPE_AP: u32 = 3;
pub const NL80211_IFTYPE_MESH_POINT: u32 = 7;

pub const NL80211_STA_INFO_INACTIVE_TIME: u16 = 1;
pub const NL80211_STA_INFO_RX_BYTES: u16 = 2;
pub const NL80211_STA_INFO_TX_BYTES: u16 = 3;
pub const NL80211_STA_INFO_SIGNAL: u16 = 7;
pub const NL80211_STA_INFO_TX_BITRATE: u16 = 8;
pub const NL80211_STA_INFO_RX_PACKETS: u16 = 9;
pub const NL80211_STA_INFO_TX_PACKETS: u16 = 10;
pub const NL80211_STA_INFO_TX_RETRIES: u16 = 11;
pub const NL80211_STA_INFO_TX_FAILED: u16 = 12;
pub const NL80211_STA_INFO_SIGNAL_AVG: u16 = 13;
pub const NL80211_STA_INFO_RX_BITRATE: u16 = 14;
pub const NL80211_STA_INFO_CONNECTED_TIME: u16 = 16;
pub const NL80211_STA_INFO_RX_BYTES64: u16 = 23;
pub const NL80211_STA_INFO_TX_BYTES64: u16 = 24;
pub const NL80211_STA_INFO_ACK_SIGNAL: u16 = 34;
pub const NL80211_STA_INFO_ACK_SIGNAL_AVG: u16 = 35;

pub const NL80211_RATE_INFO_BITRATE: u16 = 1;
pub const NL80211_RATE_INFO_MCS: u16 = 2;
pub const NL80211_RATE_INFO_BITRATE32: u16 = 5;
pub const NL80211_RATE_INFO_VHT_MCS: u16 = 6;
pub const NL80211_RATE_INFO_HE_MCS: u16 = 13;
pub const NL80211_RATE_INFO_EHT_MCS: u16 = 19;

pub const NL80211_SURVEY_INFO_FREQUENCY: u16 = 1;
pub const NL80211_SURVEY_INFO_NOISE: u16 = 2;
pub const NL80211_SURVEY_INFO_IN_USE: u16 = 3;
pub const NL80211_SURVEY_INFO_TIME: u16 = 4;
pub const NL80211_SURVEY_INFO_TIME_BUSY: u16 = 5;
pub const NL80211_SURVEY_INFO_TIME_EXT_BUSY: u16 = 6;
pub const NL80211_SURVEY_INFO_TIME_RX: u16 = 7;
pub const NL80211_SURVEY_INFO_TIME_TX: u16 = 8;

pub const NL80211_BAND_ATTR_FREQS: u16 = 1;
pub const NL80211_FREQUENCY_ATTR_FREQ: u16 = 1;
pub const NL80211_FREQUENCY_ATTR_DISABLED: u16 = 2;
pub const NL80211_FREQUENCY_ATTR_NO_IR: u16 = 3;
pub const NL80211_FREQUENCY_ATTR_RADAR: u16 = 5;
pub const NL80211_FREQUENCY_ATTR_MAX_TX_POWER: u16 = 6;

pub const NL80211_CHAN_WIDTH_20_NOHT: u32 = 0;
pub const NL80211_CHAN_WIDTH_20: u32 = 1;
pub const NL80211_CHAN_WIDTH_40: u32 = 2;
pub const NL80211_CHAN_WIDTH_80: u32 = 3;
pub const NL80211_CHAN_WIDTH_80P80: u32 = 4;
pub const NL80211_CHAN_WIDTH_160: u32 = 5;
pub const NL80211_CHAN_WIDTH_320: u32 = 13;

// Socket ioctl numbers (linux/sockios.h)
pub const SIOCGIFFLAGS: c_ulong = 0x8913;
pub const SIOCSIFFLAGS: c_ulong = 0x8914;
pub const SIOCGIFMTU: c_ulong = 0x8921;
pub const SIOCSIFMTU: c_ulong = 0x8922;
pub const SIOCGIFHWADDR: c_ulong = 0x8927;
pub const SIOCGIFINDEX: c_ulong = 0x8933;
pub const SIOCBRADDIF: c_ulong = 0x89a2;
pub const SIOCBRDELIF: c_ulong = 0x89a3;

#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct SockAddrNl {
    pub nl_family: u16,
    pub nl_pad: u16,
    pub nl_pid: u32,
    pub nl_groups: u32,
}

#[repr(C)]
#[derive(Clone, Copy, Default, Debug, PartialEq, Eq)]
pub struct NlMsgHdr {
    pub nlmsg_len: u32,
    pub nlmsg_type: u16,
    pub nlmsg_flags: u16,
    pub nlmsg_seq: u32,
    pub nlmsg_pid: u32,
}

#[repr(C)]
#[derive(Clone, Copy, Default, Debug)]
pub struct IfInfoMsg {
    pub ifi_family: u8,
    pub ifi_pad: u8,
    pub ifi_type: u16,
    pub ifi_index: i32,
    pub ifi_flags: u32,
    pub ifi_change: u32,
}

#[repr(C)]
#[derive(Clone, Copy, Default, Debug)]
pub struct IfAddrMsg {
    pub ifa_family: u8,
    pub ifa_prefixlen: u8,
    pub ifa_flags: u8,
    pub ifa_scope: u8,
    pub ifa_index: u32,
}

#[repr(C)]
#[derive(Clone, Copy, Default, Debug)]
pub struct RtMsg {
    pub rtm_family: u8,
    pub rtm_dst_len: u8,
    pub rtm_src_len: u8,
    pub rtm_tos: u8,
    pub rtm_table: u8,
    pub rtm_protocol: u8,
    pub rtm_scope: u8,
    pub rtm_type: u8,
    pub rtm_flags: u32,
}

#[repr(C)]
#[derive(Clone, Copy, Default, Debug)]
pub struct FibRuleHdr {
    pub family: u8,
    pub dst_len: u8,
    pub src_len: u8,
    pub tos: u8,
    pub table: u8,
    pub res1: u8,
    pub res2: u8,
    pub action: u8,
    pub flags: u32,
}

#[repr(C)]
#[derive(Clone, Copy, Default, Debug)]
pub struct NdMsg {
    pub ndm_family: u8,
    pub ndm_pad1: u8,
    pub ndm_pad2: u16,
    pub ndm_ifindex: i32,
    pub ndm_state: u16,
    pub ndm_flags: u8,
    pub ndm_type: u8,
}

#[repr(C)]
#[derive(Clone, Copy, Default, Debug)]
pub struct RtNexthop {
    pub rtnh_len: u16,
    pub rtnh_flags: u8,
    pub rtnh_hops: u8,
    pub rtnh_ifindex: i32,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct IfReqFlags {
    ifr_name: [u8; 16],
    ifr_flags: i16,
    _pad: [u8; 22],
}

#[repr(C)]
#[derive(Clone, Copy)]
struct IfReqInt {
    ifr_name: [u8; 16],
    ifr_val: c_int,
    _pad: [u8; 20],
}

#[repr(C)]
#[derive(Clone, Copy)]
struct IfReqSockAddr {
    ifr_name: [u8; 16],
    sa_family: u16,
    sa_data: [u8; 14],
    _pad: [u8; 8],
}

#[inline]
pub const fn nlmsg_align(len: usize) -> usize {
    (len + 3) & !3
}

#[inline]
pub const fn nla_align(len: usize) -> usize {
    (len + 3) & !3
}

/// Safe aligned RTNETLINK message encoder with nested attribute support.
pub struct NlMsgBuilder {
    buf: Vec<u8>,
}

impl NlMsgBuilder {
    pub fn new(msg_type: u16, flags: u16, seq: u32) -> Self {
        let mut buf = Vec::with_capacity(128);
        buf.extend_from_slice(&0u32.to_ne_bytes()); // nlmsg_len patched on finish
        buf.extend_from_slice(&msg_type.to_ne_bytes());
        buf.extend_from_slice(&flags.to_ne_bytes());
        buf.extend_from_slice(&seq.to_ne_bytes());
        buf.extend_from_slice(&0u32.to_ne_bytes()); // nlmsg_pid = 0 (kernel assigns)
        Self { buf }
    }

    pub fn push_struct<T: Copy>(&mut self, val: &T) {
        let bytes = unsafe {
            std::slice::from_raw_parts(val as *const T as *const u8, std::mem::size_of::<T>())
        };
        self.buf.extend_from_slice(bytes);
        self.pad_to_4();
    }

    fn pad_to_4(&mut self) {
        let rem = self.buf.len() & 3;
        if rem != 0 {
            self.buf.resize(self.buf.len() + (4 - rem), 0);
        }
    }

    pub fn put_attr(&mut self, attr_type: u16, payload: &[u8]) {
        let len = (4 + payload.len()) as u16;
        self.buf.extend_from_slice(&len.to_ne_bytes());
        self.buf.extend_from_slice(&attr_type.to_ne_bytes());
        self.buf.extend_from_slice(payload);
        self.pad_to_4();
    }

    pub fn put_attr_u16(&mut self, attr_type: u16, val: u16) {
        self.put_attr(attr_type, &val.to_ne_bytes());
    }

    pub fn put_attr_u32(&mut self, attr_type: u16, val: u32) {
        self.put_attr(attr_type, &val.to_ne_bytes());
    }

    pub fn put_attr_i32(&mut self, attr_type: u16, val: i32) {
        self.put_attr(attr_type, &val.to_ne_bytes());
    }

    pub fn put_attr_str(&mut self, attr_type: u16, s: &str) {
        let mut bytes = Vec::with_capacity(s.len() + 1);
        bytes.extend_from_slice(s.as_bytes());
        bytes.push(0);
        self.put_attr(attr_type, &bytes);
    }

    pub fn begin_nested(&mut self, attr_type: u16) -> usize {
        let offset = self.buf.len();
        self.buf.extend_from_slice(&0u16.to_ne_bytes());
        self.buf
            .extend_from_slice(&(attr_type | NLA_F_NESTED).to_ne_bytes());
        offset
    }

    pub fn end_nested(&mut self, offset: usize) {
        let len = (self.buf.len() - offset) as u16;
        self.buf[offset..offset + 2].copy_from_slice(&len.to_ne_bytes());
        self.pad_to_4();
    }

    pub fn finish(mut self) -> Vec<u8> {
        self.pad_to_4();
        let total = self.buf.len() as u32;
        self.buf[0..4].copy_from_slice(&total.to_ne_bytes());
        self.buf
    }
}

/// Iterator over aligned `nlattr` TLVs inside a byte slice.
pub struct NlAttrIter<'a> {
    data: &'a [u8],
    offset: usize,
}

impl<'a> NlAttrIter<'a> {
    pub fn new(data: &'a [u8]) -> Self {
        Self { data, offset: 0 }
    }
}

impl<'a> Iterator for NlAttrIter<'a> {
    type Item = (u16, &'a [u8]);

    fn next(&mut self) -> Option<Self::Item> {
        if self.offset + 4 > self.data.len() {
            return None;
        }
        let len = u16::from_ne_bytes([self.data[self.offset], self.data[self.offset + 1]]) as usize;
        let ty = u16::from_ne_bytes([self.data[self.offset + 2], self.data[self.offset + 3]]);
        if len < 4 || self.offset + len > self.data.len() {
            self.offset = self.data.len();
            return None;
        }
        let payload = &self.data[self.offset + 4..self.offset + len];
        let step = nla_align(len);
        self.offset = self.offset.saturating_add(step);
        Some((ty & NLA_TYPE_MASK, payload))
    }
}

/// Iterator over top-level Netlink messages in a receive buffer.
pub struct NlMsgIter<'a> {
    data: &'a [u8],
    offset: usize,
}

impl<'a> NlMsgIter<'a> {
    pub fn new(data: &'a [u8]) -> Self {
        Self { data, offset: 0 }
    }
}

impl<'a> Iterator for NlMsgIter<'a> {
    type Item = (NlMsgHdr, &'a [u8]);

    fn next(&mut self) -> Option<Self::Item> {
        if self.offset + 16 > self.data.len() {
            return None;
        }
        let s = &self.data[self.offset..];
        let hdr = NlMsgHdr {
            nlmsg_len: u32::from_ne_bytes([s[0], s[1], s[2], s[3]]),
            nlmsg_type: u16::from_ne_bytes([s[4], s[5]]),
            nlmsg_flags: u16::from_ne_bytes([s[6], s[7]]),
            nlmsg_seq: u32::from_ne_bytes([s[8], s[9], s[10], s[11]]),
            nlmsg_pid: u32::from_ne_bytes([s[12], s[13], s[14], s[15]]),
        };
        let len = hdr.nlmsg_len as usize;
        if len < 16 || self.offset + len > self.data.len() {
            self.offset = self.data.len();
            return None;
        }
        let payload = &self.data[self.offset + 16..self.offset + len];
        self.offset = self.offset.saturating_add(nlmsg_align(len));
        Some((hdr, payload))
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LinkInfo {
    pub ifindex: i32,
    pub name: String,
    pub mtu: u32,
    pub flags: u32,
    pub up: bool,
    pub running: bool,
    pub lower_up: bool,
    pub mac: Option<[u8; 6]>,
    pub master_ifindex: Option<i32>,
    pub operstate: u8,
    pub kind: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum IpAddrKind {
    V4(Ipv4Addr),
    V6(Ipv6Addr),
}

impl IpAddrKind {
    pub fn to_string_repr(&self) -> String {
        match self {
            IpAddrKind::V4(v4) => v4.to_string(),
            IpAddrKind::V6(v6) => v6.to_string(),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AddrInfo {
    pub ifindex: u32,
    pub family: u8,
    pub prefix_len: u8,
    pub addr: IpAddrKind,
    pub label: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RouteInfo {
    pub family: u8,
    pub table: u32,
    pub dst_len: u8,
    pub protocol: u8,
    pub dst: Option<IpAddrKind>,
    pub gateway: Option<IpAddrKind>,
    pub oif: Option<u32>,
    pub priority: Option<u32>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NeighborInfo {
    pub ifindex: i32,
    pub family: u8,
    pub state: u16,
    pub dst: Option<IpAddrKind>,
    pub lladdr: Option<[u8; 6]>,
    pub vlan: Option<u16>,
    pub master: Option<i32>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EcmpNextHop {
    pub gateway: Option<Ipv4Addr>,
    pub oif: u32,
    pub weight: u8, // 1..=255 (encoded as rtnh_hops = weight - 1)
}

pub fn format_mac(mac: &[u8; 6]) -> String {
    format!(
        "{:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}",
        mac[0], mac[1], mac[2], mac[3], mac[4], mac[5]
    )
}

pub fn parse_mac(s: &str) -> Option<[u8; 6]> {
    let parts: Vec<&str> = s.split(':').collect();
    if parts.len() != 6 {
        return None;
    }
    let mut out = [0u8; 6];
    for (i, p) in parts.iter().enumerate() {
        out[i] = u8::from_str_radix(p, 16).ok()?;
    }
    Some(out)
}

// ============================================================================
// Pure RTNETLINK Message Builders (testable without root / kernel sockets)
// ============================================================================

pub fn build_create_bridge(seq: u32, name: &str, stp_enabled: bool) -> Vec<u8> {
    let mut b = NlMsgBuilder::new(
        RTM_NEWLINK,
        NLM_F_REQUEST | NLM_F_ACK | NLM_F_CREATE | NLM_F_EXCL,
        seq,
    );
    b.push_struct(&IfInfoMsg::default());
    b.put_attr_str(IFLA_IFNAME, name);
    let li = b.begin_nested(IFLA_LINKINFO);
    b.put_attr_str(IFLA_INFO_KIND, "bridge");
    let data = b.begin_nested(IFLA_INFO_DATA);
    b.put_attr_u32(IFLA_BR_STP_STATE, u32::from(stp_enabled));
    b.end_nested(data);
    b.end_nested(li);
    b.finish()
}

pub fn build_enslave_port(seq: u32, port_ifindex: i32, master_ifindex: i32) -> Vec<u8> {
    let mut b = NlMsgBuilder::new(RTM_SETLINK, NLM_F_REQUEST | NLM_F_ACK, seq);
    b.push_struct(&IfInfoMsg {
        ifi_index: port_ifindex,
        ..Default::default()
    });
    b.put_attr_i32(IFLA_MASTER, master_ifindex);
    b.finish()
}

/// Build an `RTM_SETLINK` message with `IFLA_MASTER = 0` to detach `port_ifindex` from its bridge.
pub fn build_unslave_port(seq: u32, port_ifindex: i32) -> Vec<u8> {
    build_enslave_port(seq, port_ifindex, 0)
}

pub fn build_create_vlan(seq: u32, name: &str, parent_ifindex: i32, vlan_id: u16) -> Vec<u8> {
    let mut b = NlMsgBuilder::new(
        RTM_NEWLINK,
        NLM_F_REQUEST | NLM_F_ACK | NLM_F_CREATE | NLM_F_EXCL,
        seq,
    );
    b.push_struct(&IfInfoMsg::default());
    b.put_attr_i32(IFLA_LINK, parent_ifindex);
    b.put_attr_str(IFLA_IFNAME, name);
    let li = b.begin_nested(IFLA_LINKINFO);
    b.put_attr_str(IFLA_INFO_KIND, "vlan");
    let data = b.begin_nested(IFLA_INFO_DATA);
    b.put_attr_u16(IFLA_VLAN_ID, vlan_id);
    b.end_nested(data);
    b.end_nested(li);
    b.finish()
}

pub fn build_del_link(seq: u32, ifindex: i32) -> Vec<u8> {
    let mut b = NlMsgBuilder::new(RTM_DELLINK, NLM_F_REQUEST | NLM_F_ACK, seq);
    b.push_struct(&IfInfoMsg {
        ifi_index: ifindex,
        ..Default::default()
    });
    b.finish()
}

pub fn build_set_link(
    seq: u32,
    ifindex: i32,
    up: Option<bool>,
    mtu: Option<u32>,
    mac: Option<[u8; 6]>,
) -> Vec<u8> {
    let mut b = NlMsgBuilder::new(RTM_SETLINK, NLM_F_REQUEST | NLM_F_ACK, seq);
    let (ifi_flags, ifi_change) = match up {
        Some(true) => (IFF_UP, IFF_UP),
        Some(false) => (0, IFF_UP),
        None => (0, 0),
    };
    b.push_struct(&IfInfoMsg {
        ifi_index: ifindex,
        ifi_flags,
        ifi_change,
        ..Default::default()
    });
    if let Some(m) = mtu {
        b.put_attr_u32(IFLA_MTU, m);
    }
    if let Some(hw) = mac {
        b.put_attr(IFLA_ADDRESS, &hw);
    }
    b.finish()
}

pub fn build_addr_v4(
    seq: u32,
    add: bool,
    ifindex: u32,
    ip: Ipv4Addr,
    prefix_len: u8,
    broadcast: Option<Ipv4Addr>,
) -> Vec<u8> {
    let (mtype, flags) = if add {
        (RTM_NEWADDR, NLM_F_REQUEST | NLM_F_ACK | NLM_F_CREATE | NLM_F_REPLACE)
    } else {
        (RTM_DELADDR, NLM_F_REQUEST | NLM_F_ACK)
    };
    let mut b = NlMsgBuilder::new(mtype, flags, seq);
    b.push_struct(&IfAddrMsg {
        ifa_family: AF_INET as u8,
        ifa_prefixlen: prefix_len,
        ifa_flags: 0,
        ifa_scope: RT_SCOPE_UNIVERSE,
        ifa_index: ifindex,
    });
    let octets = ip.octets();
    b.put_attr(IFA_LOCAL, &octets);
    b.put_attr(IFA_ADDRESS, &octets);
    if let Some(bcast) = broadcast {
        b.put_attr(IFA_BROADCAST, &bcast.octets());
    }
    b.finish()
}

pub fn build_addr_v6(seq: u32, add: bool, ifindex: u32, ip: Ipv6Addr, prefix_len: u8) -> Vec<u8> {
    let (mtype, flags) = if add {
        (RTM_NEWADDR, NLM_F_REQUEST | NLM_F_ACK | NLM_F_CREATE | NLM_F_REPLACE)
    } else {
        (RTM_DELADDR, NLM_F_REQUEST | NLM_F_ACK)
    };
    let mut b = NlMsgBuilder::new(mtype, flags, seq);
    b.push_struct(&IfAddrMsg {
        ifa_family: AF_INET6 as u8,
        ifa_prefixlen: prefix_len,
        ifa_flags: 0,
        ifa_scope: RT_SCOPE_UNIVERSE,
        ifa_index: ifindex,
    });
    b.put_attr(IFA_LOCAL, &ip.octets());
    b.put_attr(IFA_ADDRESS, &ip.octets());
    b.finish()
}

#[allow(clippy::too_many_arguments)]
pub fn build_route_v4(
    seq: u32,
    add: bool,
    dst: Option<(Ipv4Addr, u8)>,
    gateway: Option<Ipv4Addr>,
    oif: Option<u32>,
    table: u32,
    metric: Option<u32>,
    prefsrc: Option<Ipv4Addr>,
) -> Vec<u8> {
    let (mtype, flags) = if add {
        (RTM_NEWROUTE, NLM_F_REQUEST | NLM_F_ACK | NLM_F_CREATE | NLM_F_REPLACE)
    } else {
        (RTM_DELROUTE, NLM_F_REQUEST | NLM_F_ACK)
    };
    let dst_len = dst.map(|(_, p)| p).unwrap_or(0);
    let rtm_table = if table <= 255 { table as u8 } else { 0 };
    let scope = if gateway.is_some() {
        RT_SCOPE_UNIVERSE
    } else {
        RT_SCOPE_LINK
    };
    let mut b = NlMsgBuilder::new(mtype, flags, seq);
    b.push_struct(&RtMsg {
        rtm_family: AF_INET as u8,
        rtm_dst_len: dst_len,
        rtm_src_len: 0,
        rtm_tos: 0,
        rtm_table,
        rtm_protocol: RTPROT_STATIC,
        rtm_scope: scope,
        rtm_type: RTN_UNICAST,
        rtm_flags: 0,
    });
    if let Some((ip, p)) = dst {
        if p > 0 {
            b.put_attr(RTA_DST, &ip.octets());
        }
    }
    if let Some(gw) = gateway {
        b.put_attr(RTA_GATEWAY, &gw.octets());
    }
    if let Some(idx) = oif {
        b.put_attr_u32(RTA_OIF, idx);
    }
    if let Some(m) = metric {
        b.put_attr_u32(RTA_PRIORITY, m);
    }
    if let Some(src) = prefsrc {
        b.put_attr(RTA_PREFSRC, &src.octets());
    }
    if table > 255 || table != RT_TABLE_MAIN {
        b.put_attr_u32(RTA_TABLE, table);
    }
    b.finish()
}

pub fn build_ecmp_default_route_v4(
    seq: u32,
    table: u32,
    metric: Option<u32>,
    nexthops: &[EcmpNextHop],
) -> Vec<u8> {
    let mut b = NlMsgBuilder::new(
        RTM_NEWROUTE,
        NLM_F_REQUEST | NLM_F_ACK | NLM_F_CREATE | NLM_F_REPLACE,
        seq,
    );
    let rtm_table = if table <= 255 { table as u8 } else { 0 };
    b.push_struct(&RtMsg {
        rtm_family: AF_INET as u8,
        rtm_dst_len: 0,
        rtm_src_len: 0,
        rtm_tos: 0,
        rtm_table,
        rtm_protocol: RTPROT_STATIC,
        rtm_scope: RT_SCOPE_UNIVERSE,
        rtm_type: RTN_UNICAST,
        rtm_flags: 0,
    });
    if let Some(m) = metric {
        b.put_attr_u32(RTA_PRIORITY, m);
    }
    if table > 255 || table != RT_TABLE_MAIN {
        b.put_attr_u32(RTA_TABLE, table);
    }
    let mut mp = Vec::with_capacity(nexthops.len() * 16);
    for nh in nexthops {
        let start = mp.len();
        let nh_hdr = RtNexthop {
            rtnh_len: 0,
            rtnh_flags: 0,
            rtnh_hops: nh.weight.saturating_sub(1),
            rtnh_ifindex: nh.oif as i32,
        };
        let hdr_bytes = unsafe {
            std::slice::from_raw_parts(
                &nh_hdr as *const RtNexthop as *const u8,
                std::mem::size_of::<RtNexthop>(),
            )
        };
        mp.extend_from_slice(hdr_bytes);
        if let Some(gw) = nh.gateway {
            let attr_len: u16 = 8;
            mp.extend_from_slice(&attr_len.to_ne_bytes());
            mp.extend_from_slice(&RTA_GATEWAY.to_ne_bytes());
            mp.extend_from_slice(&gw.octets());
        }
        let rem = mp.len() & 3;
        if rem != 0 {
            mp.resize(mp.len() + (4 - rem), 0);
        }
        let total = (mp.len() - start) as u16;
        mp[start..start + 2].copy_from_slice(&total.to_ne_bytes());
    }
    b.put_attr(RTA_MULTIPATH, &mp);
    b.finish()
}

pub fn build_route_v6(
    seq: u32,
    add: bool,
    dst: Option<(Ipv6Addr, u8)>,
    gateway: Option<Ipv6Addr>,
    oif: Option<u32>,
    table: u32,
    metric: Option<u32>,
) -> Vec<u8> {
    let (mtype, flags) = if add {
        (RTM_NEWROUTE, NLM_F_REQUEST | NLM_F_ACK | NLM_F_CREATE | NLM_F_REPLACE)
    } else {
        (RTM_DELROUTE, NLM_F_REQUEST | NLM_F_ACK)
    };
    let dst_len = dst.map(|(_, p)| p).unwrap_or(0);
    let rtm_table = if table <= 255 { table as u8 } else { 0 };
    let mut b = NlMsgBuilder::new(mtype, flags, seq);
    b.push_struct(&RtMsg {
        rtm_family: AF_INET6 as u8,
        rtm_dst_len: dst_len,
        rtm_src_len: 0,
        rtm_tos: 0,
        rtm_table,
        rtm_protocol: RTPROT_STATIC,
        rtm_scope: RT_SCOPE_UNIVERSE,
        rtm_type: RTN_UNICAST,
        rtm_flags: 0,
    });
    if let Some((ip, p)) = dst {
        if p > 0 {
            b.put_attr(RTA_DST, &ip.octets());
        }
    }
    if let Some(gw) = gateway {
        b.put_attr(RTA_GATEWAY, &gw.octets());
    }
    if let Some(idx) = oif {
        b.put_attr_u32(RTA_OIF, idx);
    }
    if let Some(m) = metric {
        b.put_attr_u32(RTA_PRIORITY, m);
    }
    if table > 255 || table != RT_TABLE_MAIN {
        b.put_attr_u32(RTA_TABLE, table);
    }
    b.finish()
}

#[allow(clippy::too_many_arguments)]
pub fn build_rule_v4(
    seq: u32,
    add: bool,
    table: u32,
    priority: u32,
    src: Option<(Ipv4Addr, u8)>,
    fwmark: Option<u32>,
    fwmask: Option<u32>,
    iifname: Option<&str>,
    oifname: Option<&str>,
) -> Vec<u8> {
    let (mtype, flags) = if add {
        (RTM_NEWRULE, NLM_F_REQUEST | NLM_F_ACK | NLM_F_CREATE | NLM_F_EXCL)
    } else {
        (RTM_DELRULE, NLM_F_REQUEST | NLM_F_ACK)
    };
    let mut b = NlMsgBuilder::new(mtype, flags, seq);
    b.push_struct(&FibRuleHdr {
        family: AF_INET as u8,
        dst_len: 0,
        src_len: src.map(|(_, p)| p).unwrap_or(0),
        tos: 0,
        table: if table <= 255 { table as u8 } else { 0 },
        res1: 0,
        res2: 0,
        action: FR_ACT_TO_TBL,
        flags: 0,
    });
    b.put_attr_u32(FRA_PRIORITY, priority);
    b.put_attr_u32(FRA_TABLE, table);
    if let Some((ip, _)) = src {
        b.put_attr(FRA_SRC, &ip.octets());
    }
    if let Some(mark) = fwmark {
        b.put_attr_u32(FRA_FWMARK, mark);
    }
    if let Some(mask) = fwmask {
        b.put_attr_u32(FRA_FWMASK, mask);
    }
    if let Some(iif) = iifname {
        b.put_attr_str(FRA_IIFNAME, iif);
    }
    if let Some(oif) = oifname {
        b.put_attr_str(FRA_OIFNAME, oif);
    }
    b.finish()
}

pub fn build_dump_links(seq: u32) -> Vec<u8> {
    let mut b = NlMsgBuilder::new(RTM_GETLINK, NLM_F_REQUEST | NLM_F_DUMP, seq);
    b.push_struct(&IfInfoMsg {
        ifi_family: AF_UNSPEC,
        ..Default::default()
    });
    b.finish()
}

pub fn build_dump_addrs(seq: u32, family: u8) -> Vec<u8> {
    let mut b = NlMsgBuilder::new(RTM_GETADDR, NLM_F_REQUEST | NLM_F_DUMP, seq);
    b.push_struct(&IfAddrMsg {
        ifa_family: family,
        ..Default::default()
    });
    b.finish()
}

pub fn build_dump_routes(seq: u32, family: u8) -> Vec<u8> {
    let mut b = NlMsgBuilder::new(RTM_GETROUTE, NLM_F_REQUEST | NLM_F_DUMP, seq);
    b.push_struct(&RtMsg {
        rtm_family: family,
        ..Default::default()
    });
    b.finish()
}

pub fn build_dump_neigh(seq: u32, family: u8) -> Vec<u8> {
    let mut b = NlMsgBuilder::new(RTM_GETNEIGH, NLM_F_REQUEST | NLM_F_DUMP, seq);
    b.push_struct(&NdMsg {
        ndm_family: family,
        ..Default::default()
    });
    b.finish()
}

// ============================================================================
// Pure RTNETLINK Parsers
// ============================================================================

pub fn parse_ack(buf: &[u8], expected_seq: u32) -> Result<bool, i32> {
    for (hdr, payload) in NlMsgIter::new(buf) {
        if hdr.nlmsg_seq != expected_seq && expected_seq != 0 {
            continue;
        }
        if hdr.nlmsg_type == NLMSG_ERROR && payload.len() >= 4 {
            let err = i32::from_ne_bytes([payload[0], payload[1], payload[2], payload[3]]);
            if err == 0 {
                return Ok(true);
            }
            return Err(-err);
        }
        if hdr.nlmsg_type == NLMSG_DONE {
            return Ok(true);
        }
    }
    Ok(false)
}

pub fn parse_links(buf: &[u8]) -> (Vec<LinkInfo>, bool) {
    let mut out = Vec::new();
    let mut done = false;
    for (hdr, payload) in NlMsgIter::new(buf) {
        if hdr.nlmsg_type == NLMSG_DONE {
            done = true;
            break;
        }
        if hdr.nlmsg_type != RTM_NEWLINK || payload.len() < std::mem::size_of::<IfInfoMsg>() {
            continue;
        }
        let ifi: IfInfoMsg =
            unsafe { std::ptr::read_unaligned(payload.as_ptr() as *const IfInfoMsg) };
        let attrs = &payload[std::mem::size_of::<IfInfoMsg>()..];
        let mut info = LinkInfo {
            ifindex: ifi.ifi_index,
            name: String::new(),
            mtu: 0,
            flags: ifi.ifi_flags,
            up: (ifi.ifi_flags & IFF_UP) != 0,
            running: (ifi.ifi_flags & IFF_RUNNING) != 0,
            lower_up: (ifi.ifi_flags & IFF_LOWER_UP) != 0,
            mac: None,
            master_ifindex: None,
            operstate: 0,
            kind: None,
        };
        for (ty, val) in NlAttrIter::new(attrs) {
            match ty {
                IFLA_IFNAME => info.name = cstr_from_buf(val).to_string(),
                IFLA_MTU if val.len() >= 4 => {
                    info.mtu = u32::from_ne_bytes([val[0], val[1], val[2], val[3]]);
                }
                IFLA_ADDRESS if val.len() == 6 => {
                    let mut m = [0u8; 6];
                    m.copy_from_slice(val);
                    info.mac = Some(m);
                }
                IFLA_MASTER if val.len() >= 4 => {
                    info.master_ifindex = Some(i32::from_ne_bytes([val[0], val[1], val[2], val[3]]));
                }
                IFLA_OPERSTATE if !val.is_empty() => info.operstate = val[0],
                IFLA_LINKINFO => {
                    for (sub_ty, sub_val) in NlAttrIter::new(val) {
                        if sub_ty == IFLA_INFO_KIND {
                            info.kind = Some(cstr_from_buf(sub_val).to_string());
                        }
                    }
                }
                _ => {}
            }
        }
        if !info.name.is_empty() {
            out.push(info);
        }
    }
    (out, done)
}

pub fn parse_addrs(buf: &[u8]) -> (Vec<AddrInfo>, bool) {
    let mut out = Vec::new();
    let mut done = false;
    for (hdr, payload) in NlMsgIter::new(buf) {
        if hdr.nlmsg_type == NLMSG_DONE {
            done = true;
            break;
        }
        if hdr.nlmsg_type != RTM_NEWADDR || payload.len() < std::mem::size_of::<IfAddrMsg>() {
            continue;
        }
        let ifa: IfAddrMsg =
            unsafe { std::ptr::read_unaligned(payload.as_ptr() as *const IfAddrMsg) };
        let attrs = &payload[std::mem::size_of::<IfAddrMsg>()..];
        let mut local: Option<IpAddrKind> = None;
        let mut address: Option<IpAddrKind> = None;
        let mut label: Option<String> = None;
        for (ty, val) in NlAttrIter::new(attrs) {
            match ty {
                IFA_LOCAL => local = decode_ip(ifa.ifa_family, val),
                IFA_ADDRESS => address = decode_ip(ifa.ifa_family, val),
                IFA_LABEL => label = Some(cstr_from_buf(val).to_string()),
                _ => {}
            }
        }
        if let Some(addr) = local.or(address) {
            out.push(AddrInfo {
                ifindex: ifa.ifa_index,
                family: ifa.ifa_family,
                prefix_len: ifa.ifa_prefixlen,
                addr,
                label,
            });
        }
    }
    (out, done)
}

pub fn parse_routes(buf: &[u8]) -> (Vec<RouteInfo>, bool) {
    let mut out = Vec::new();
    let mut done = false;
    for (hdr, payload) in NlMsgIter::new(buf) {
        if hdr.nlmsg_type == NLMSG_DONE {
            done = true;
            break;
        }
        if hdr.nlmsg_type != RTM_NEWROUTE || payload.len() < std::mem::size_of::<RtMsg>() {
            continue;
        }
        let rtm: RtMsg = unsafe { std::ptr::read_unaligned(payload.as_ptr() as *const RtMsg) };
        let attrs = &payload[std::mem::size_of::<RtMsg>()..];
        let mut info = RouteInfo {
            family: rtm.rtm_family,
            table: rtm.rtm_table as u32,
            dst_len: rtm.rtm_dst_len,
            protocol: rtm.rtm_protocol,
            dst: None,
            gateway: None,
            oif: None,
            priority: None,
        };
        for (ty, val) in NlAttrIter::new(attrs) {
            match ty {
                RTA_DST => info.dst = decode_ip(rtm.rtm_family, val),
                RTA_GATEWAY => info.gateway = decode_ip(rtm.rtm_family, val),
                RTA_OIF if val.len() >= 4 => {
                    info.oif = Some(u32::from_ne_bytes([val[0], val[1], val[2], val[3]]));
                }
                RTA_PRIORITY if val.len() >= 4 => {
                    info.priority = Some(u32::from_ne_bytes([val[0], val[1], val[2], val[3]]));
                }
                RTA_TABLE if val.len() >= 4 => {
                    info.table = u32::from_ne_bytes([val[0], val[1], val[2], val[3]]);
                }
                _ => {}
            }
        }
        out.push(info);
    }
    (out, done)
}

pub fn parse_neighbors(buf: &[u8]) -> (Vec<NeighborInfo>, bool) {
    let mut out = Vec::new();
    let mut done = false;
    for (hdr, payload) in NlMsgIter::new(buf) {
        if hdr.nlmsg_type == NLMSG_DONE {
            done = true;
            break;
        }
        if hdr.nlmsg_type != RTM_NEWNEIGH || payload.len() < std::mem::size_of::<NdMsg>() {
            continue;
        }
        let ndm: NdMsg = unsafe { std::ptr::read_unaligned(payload.as_ptr() as *const NdMsg) };
        let attrs = &payload[std::mem::size_of::<NdMsg>()..];
        let mut info = NeighborInfo {
            ifindex: ndm.ndm_ifindex,
            family: ndm.ndm_family,
            state: ndm.ndm_state,
            dst: None,
            lladdr: None,
            vlan: None,
            master: None,
        };
        for (ty, val) in NlAttrIter::new(attrs) {
            match ty {
                NDA_DST => info.dst = decode_ip(ndm.ndm_family, val),
                NDA_LLADDR if val.len() == 6 => {
                    let mut m = [0u8; 6];
                    m.copy_from_slice(val);
                    info.lladdr = Some(m);
                }
                NDA_VLAN if val.len() >= 2 => {
                    info.vlan = Some(u16::from_ne_bytes([val[0], val[1]]));
                }
                NDA_MASTER if val.len() >= 4 => {
                    info.master = Some(i32::from_ne_bytes([val[0], val[1], val[2], val[3]]));
                }
                _ => {}
            }
        }
        out.push(info);
    }
    (out, done)
}

fn decode_ip(family: u8, bytes: &[u8]) -> Option<IpAddrKind> {
    if family == AF_INET as u8 && bytes.len() == 4 {
        Some(IpAddrKind::V4(Ipv4Addr::new(
            bytes[0], bytes[1], bytes[2], bytes[3],
        )))
    } else if family == AF_INET6 as u8 && bytes.len() == 16 {
        let mut b = [0u8; 16];
        b.copy_from_slice(bytes);
        Some(IpAddrKind::V6(Ipv6Addr::from(b)))
    } else {
        None
    }
}

// ============================================================================
// Live RTNETLINK Socket Wrapper
// ============================================================================

pub struct RtNetlinkSocket {
    fd: c_int,
    seq: u32,
}

impl RtNetlinkSocket {
    pub fn open() -> io::Result<Self> {
        let fd = unsafe { socket(AF_NETLINK, SOCK_RAW | SOCK_CLOEXEC, NETLINK_ROUTE) };
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        let buf_sz: c_int = 256 * 1024;
        unsafe {
            setsockopt(
                fd,
                SOL_SOCKET,
                SO_RCVBUF,
                &buf_sz as *const c_int as *const c_void,
                std::mem::size_of::<c_int>() as socklen_t,
            );
            setsockopt(
                fd,
                SOL_SOCKET,
                SO_SNDBUF,
                &buf_sz as *const c_int as *const c_void,
                std::mem::size_of::<c_int>() as socklen_t,
            );
            let tv = ferro_sys::libc_ffi::timeval {
                tv_sec: 2,
                tv_usec: 0,
            };
            setsockopt(
                fd,
                SOL_SOCKET,
                SO_RCVTIMEO,
                &tv as *const _ as *const c_void,
                std::mem::size_of::<ferro_sys::libc_ffi::timeval>() as socklen_t,
            );
        }

        let sa = SockAddrNl {
            nl_family: AF_NETLINK as u16,
            nl_pad: 0,
            nl_pid: 0, // Let kernel auto-assign unique port ID (safe for concurrent sockets)
            nl_groups: 0,
        };
        let rc = unsafe {
            bind(
                fd,
                &sa as *const SockAddrNl as *const c_void,
                std::mem::size_of::<SockAddrNl>() as socklen_t,
            )
        };
        if rc < 0 {
            let err = io::Error::last_os_error();
            unsafe { close(fd) };
            return Err(err);
        }
        Ok(Self { fd, seq: 1 })
    }

    fn next_seq(&mut self) -> u32 {
        let s = self.seq;
        self.seq = self.seq.wrapping_add(1).max(1);
        s
    }

    fn send_msg(&self, msg: &[u8]) -> io::Result<()> {
        let dst = SockAddrNl {
            nl_family: AF_NETLINK as u16,
            nl_pad: 0,
            nl_pid: 0,
            nl_groups: 0,
        };
        let n = unsafe {
            sendto(
                self.fd,
                msg.as_ptr() as *const c_void,
                msg.len(),
                0,
                &dst as *const SockAddrNl as *const c_void,
                std::mem::size_of::<SockAddrNl>() as socklen_t,
            )
        };
        if n < 0 {
            Err(io::Error::last_os_error())
        } else {
            Ok(())
        }
    }

    fn recv_chunk(&self, buf: &mut [u8]) -> io::Result<usize> {
        loop {
            let n = unsafe {
                recvfrom(
                    self.fd,
                    buf.as_mut_ptr() as *mut c_void,
                    buf.len(),
                    0,
                    std::ptr::null_mut(),
                    std::ptr::null_mut(),
                )
            };
            if n < 0 {
                let err = io::Error::last_os_error();
                if err.raw_os_error() == Some(EINTR) {
                    continue;
                }
                return Err(err);
            }
            return Ok(n as usize);
        }
    }

    pub fn send_and_ack(&self, msg: &[u8], expected_seq: u32) -> io::Result<()> {
        self.send_msg(msg)?;
        let mut buf = vec![0u8; 8192];
        loop {
            let n = self.recv_chunk(&mut buf)?;
            if n == 0 {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "netlink socket closed",
                ));
            }
            match parse_ack(&buf[..n], expected_seq) {
                Ok(true) => return Ok(()),
                Ok(false) => continue,
                Err(errno) => return Err(io::Error::from_raw_os_error(errno)),
            }
        }
    }

    pub fn create_bridge(&mut self, name: &str, stp_enabled: bool) -> io::Result<()> {
        let seq = self.next_seq();
        let msg = build_create_bridge(seq, name, stp_enabled);
        match self.send_and_ack(&msg, seq) {
            Ok(()) => Ok(()),
            Err(e) if e.raw_os_error() == Some(ferro_sys::libc_ffi::EEXIST) => Ok(()),
            Err(e) => Err(e),
        }
    }

    pub fn enslave_port(&mut self, port_ifindex: i32, master_ifindex: i32) -> io::Result<()> {
        let seq = self.next_seq();
        let msg = build_enslave_port(seq, port_ifindex, master_ifindex);
        self.send_and_ack(&msg, seq)
    }

    /// Detach `port_ifindex` from its current bridge/master via RTNETLINK `IFLA_MASTER = 0`.
    pub fn unslave_port(&mut self, port_ifindex: i32) -> io::Result<()> {
        let seq = self.next_seq();
        let msg = build_unslave_port(seq, port_ifindex);
        self.send_and_ack(&msg, seq)
    }

    pub fn create_vlan(&mut self, name: &str, parent_ifindex: i32, vlan_id: u16) -> io::Result<()> {
        let seq = self.next_seq();
        let msg = build_create_vlan(seq, name, parent_ifindex, vlan_id);
        match self.send_and_ack(&msg, seq) {
            Ok(()) => Ok(()),
            Err(e) if e.raw_os_error() == Some(ferro_sys::libc_ffi::EEXIST) => Ok(()),
            Err(e) => Err(e),
        }
    }

    pub fn set_link(
        &mut self,
        ifindex: i32,
        up: Option<bool>,
        mtu: Option<u32>,
        mac: Option<[u8; 6]>,
    ) -> io::Result<()> {
        let seq = self.next_seq();
        let msg = build_set_link(seq, ifindex, up, mtu, mac);
        self.send_and_ack(&msg, seq)
    }

    pub fn add_addr_v4(
        &mut self,
        ifindex: u32,
        ip: Ipv4Addr,
        prefix_len: u8,
        broadcast: Option<Ipv4Addr>,
    ) -> io::Result<()> {
        let seq = self.next_seq();
        let msg = build_addr_v4(seq, true, ifindex, ip, prefix_len, broadcast);
        match self.send_and_ack(&msg, seq) {
            Ok(()) => Ok(()),
            Err(e) if e.raw_os_error() == Some(ferro_sys::libc_ffi::EEXIST) => Ok(()),
            Err(e) => Err(e),
        }
    }

    pub fn add_addr_v6(&mut self, ifindex: u32, ip: Ipv6Addr, prefix_len: u8) -> io::Result<()> {
        let seq = self.next_seq();
        let msg = build_addr_v6(seq, true, ifindex, ip, prefix_len);
        match self.send_and_ack(&msg, seq) {
            Ok(()) => Ok(()),
            Err(e) if e.raw_os_error() == Some(ferro_sys::libc_ffi::EEXIST) => Ok(()),
            Err(e) => Err(e),
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub fn replace_route_v4(
        &mut self,
        dst: Option<(Ipv4Addr, u8)>,
        gateway: Option<Ipv4Addr>,
        oif: Option<u32>,
        table: u32,
        metric: Option<u32>,
        prefsrc: Option<Ipv4Addr>,
    ) -> io::Result<()> {
        let seq = self.next_seq();
        let msg = build_route_v4(seq, true, dst, gateway, oif, table, metric, prefsrc);
        self.send_and_ack(&msg, seq)
    }

    pub fn replace_ecmp_default_v4(
        &mut self,
        table: u32,
        metric: Option<u32>,
        nexthops: &[EcmpNextHop],
    ) -> io::Result<()> {
        let seq = self.next_seq();
        let msg = build_ecmp_default_route_v4(seq, table, metric, nexthops);
        self.send_and_ack(&msg, seq)
    }

    #[allow(clippy::too_many_arguments)]
    pub fn add_rule_v4(
        &mut self,
        table: u32,
        priority: u32,
        src: Option<(Ipv4Addr, u8)>,
        fwmark: Option<u32>,
        fwmask: Option<u32>,
        iifname: Option<&str>,
        oifname: Option<&str>,
    ) -> io::Result<()> {
        let seq = self.next_seq();
        let msg = build_rule_v4(seq, true, table, priority, src, fwmark, fwmask, iifname, oifname);
        match self.send_and_ack(&msg, seq) {
            Ok(()) => Ok(()),
            Err(e) if e.raw_os_error() == Some(ferro_sys::libc_ffi::EEXIST) => Ok(()),
            Err(e) => Err(e),
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub fn del_rule_v4(
        &mut self,
        table: u32,
        priority: u32,
        src: Option<(Ipv4Addr, u8)>,
        fwmark: Option<u32>,
        fwmask: Option<u32>,
        iifname: Option<&str>,
        oifname: Option<&str>,
    ) -> io::Result<()> {
        let seq = self.next_seq();
        let msg = build_rule_v4(seq, false, table, priority, src, fwmark, fwmask, iifname, oifname);
        match self.send_and_ack(&msg, seq) {
            Ok(()) => Ok(()),
            Err(e) if e.raw_os_error() == Some(ferro_sys::libc_ffi::ENOENT) => Ok(()),
            Err(e) => Err(e),
        }
    }

    pub fn dump_links(&mut self) -> io::Result<Vec<LinkInfo>> {
        let seq = self.next_seq();
        self.send_msg(&build_dump_links(seq))?;
        let mut out = Vec::new();
        let mut buf = vec![0u8; 32768];
        loop {
            let n = self.recv_chunk(&mut buf)?;
            if n == 0 {
                break;
            }
            let (mut chunk, done) = parse_links(&buf[..n]);
            out.append(&mut chunk);
            if done {
                break;
            }
        }
        Ok(out)
    }

    pub fn dump_addrs(&mut self, family: u8) -> io::Result<Vec<AddrInfo>> {
        let seq = self.next_seq();
        self.send_msg(&build_dump_addrs(seq, family))?;
        let mut out = Vec::new();
        let mut buf = vec![0u8; 32768];
        loop {
            let n = self.recv_chunk(&mut buf)?;
            if n == 0 {
                break;
            }
            let (mut chunk, done) = parse_addrs(&buf[..n]);
            out.append(&mut chunk);
            if done {
                break;
            }
        }
        Ok(out)
    }

    pub fn dump_routes(&mut self, family: u8) -> io::Result<Vec<RouteInfo>> {
        let seq = self.next_seq();
        self.send_msg(&build_dump_routes(seq, family))?;
        let mut out = Vec::new();
        let mut buf = vec![0u8; 32768];
        loop {
            let n = self.recv_chunk(&mut buf)?;
            if n == 0 {
                break;
            }
            let (mut chunk, done) = parse_routes(&buf[..n]);
            out.append(&mut chunk);
            if done {
                break;
            }
        }
        Ok(out)
    }

    pub fn dump_neighbors(&mut self, family: u8) -> io::Result<Vec<NeighborInfo>> {
        let seq = self.next_seq();
        self.send_msg(&build_dump_neigh(seq, family))?;
        let mut out = Vec::new();
        let mut buf = vec![0u8; 32768];
        loop {
            let n = self.recv_chunk(&mut buf)?;
            if n == 0 {
                break;
            }
            let (mut chunk, done) = parse_neighbors(&buf[..n]);
            out.append(&mut chunk);
            if done {
                break;
            }
        }
        Ok(out)
    }

    pub fn dump_fdb(&mut self) -> io::Result<Vec<NeighborInfo>> {
        self.dump_neighbors(AF_BRIDGE)
    }

    /// Delete a stale bridge FDB entry in-process (`RTM_DELNEIGH`, `AF_BRIDGE`, `NTF_MASTER | NTF_SELF`).
    /// Falls back to `NTF_MASTER` if the lower device does not support `NTF_SELF`, and treats `ENOENT`
    /// as already absent (`Ok(())`).
    pub fn del_fdb_entry(
        &mut self,
        port_ifindex: i32,
        mac: [u8; 6],
        vlan: Option<u16>,
    ) -> io::Result<()> {
        let seq = self.next_seq();
        let msg = build_del_fdb_entry(seq, port_ifindex, mac, vlan, NTF_MASTER | NTF_SELF);
        match self.send_and_ack(&msg, seq) {
            Ok(()) => Ok(()),
            Err(e) if e.raw_os_error() == Some(ferro_sys::libc_ffi::ENOENT) => Ok(()),
            Err(e)
                if matches!(
                    e.raw_os_error(),
                    Some(ferro_sys::libc_ffi::EINVAL) | Some(ferro_sys::libc_ffi::EOPNOTSUPP)
                ) =>
            {
                let seq2 = self.next_seq();
                let msg2 = build_del_fdb_entry(seq2, port_ifindex, mac, vlan, NTF_MASTER);
                match self.send_and_ack(&msg2, seq2) {
                    Ok(()) => Ok(()),
                    Err(e2) if e2.raw_os_error() == Some(ferro_sys::libc_ffi::ENOENT) => Ok(()),
                    Err(e2) => Err(e2),
                }
            }
            Err(e) => Err(e),
        }
    }
}

impl Drop for RtNetlinkSocket {
    fn drop(&mut self) {
        if self.fd >= 0 {
            unsafe { close(self.fd) };
        }
    }
}

// ============================================================================
// Socket ioctl helpers
// ============================================================================

fn open_inet_dgram() -> io::Result<c_int> {
    let fd = unsafe { socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0) };
    if fd < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(fd)
    }
}

pub fn ioctl_ifindex(ifname: &str) -> io::Result<u32> {
    let c = CString::new(ifname).map_err(|_| io::Error::from_raw_os_error(EINVAL))?;
    let idx = unsafe { if_nametoindex(c.as_ptr() as *const c_char) };
    if idx != 0 {
        return Ok(idx);
    }
    let fd = open_inet_dgram()?;
    let mut req = IfReqInt {
        ifr_name: [0; 16],
        ifr_val: 0,
        _pad: [0; 20],
    };
    copy_str_to_buf(&mut req.ifr_name, ifname);
    let rc = unsafe { ioctl(fd, SIOCGIFINDEX, &mut req as *mut _ as *mut c_void) };
    let err = io::Error::last_os_error();
    unsafe { close(fd) };
    if rc < 0 {
        Err(err)
    } else {
        Ok(req.ifr_val as c_uint)
    }
}

pub fn ioctl_get_flags(ifname: &str) -> io::Result<u32> {
    let fd = open_inet_dgram()?;
    let mut req = IfReqFlags {
        ifr_name: [0; 16],
        ifr_flags: 0,
        _pad: [0; 22],
    };
    copy_str_to_buf(&mut req.ifr_name, ifname);
    let rc = unsafe { ioctl(fd, SIOCGIFFLAGS, &mut req as *mut _ as *mut c_void) };
    let err = io::Error::last_os_error();
    unsafe { close(fd) };
    if rc < 0 {
        Err(err)
    } else {
        Ok((req.ifr_flags as u16) as u32)
    }
}

pub fn ioctl_set_flags(ifname: &str, flags: u32) -> io::Result<()> {
    let fd = open_inet_dgram()?;
    let mut req = IfReqFlags {
        ifr_name: [0; 16],
        ifr_flags: (flags & 0xffff) as i16,
        _pad: [0; 22],
    };
    copy_str_to_buf(&mut req.ifr_name, ifname);
    let rc = unsafe { ioctl(fd, SIOCSIFFLAGS, &mut req as *mut _ as *mut c_void) };
    let err = io::Error::last_os_error();
    unsafe { close(fd) };
    if rc < 0 {
        Err(err)
    } else {
        Ok(())
    }
}

pub fn ioctl_get_mtu(ifname: &str) -> io::Result<u32> {
    let fd = open_inet_dgram()?;
    let mut req = IfReqInt {
        ifr_name: [0; 16],
        ifr_val: 0,
        _pad: [0; 20],
    };
    copy_str_to_buf(&mut req.ifr_name, ifname);
    let rc = unsafe { ioctl(fd, SIOCGIFMTU, &mut req as *mut _ as *mut c_void) };
    let err = io::Error::last_os_error();
    unsafe { close(fd) };
    if rc < 0 {
        Err(err)
    } else {
        Ok(req.ifr_val.max(0) as u32)
    }
}

pub fn ioctl_set_mtu(ifname: &str, mtu: u32) -> io::Result<()> {
    let fd = open_inet_dgram()?;
    let mut req = IfReqInt {
        ifr_name: [0; 16],
        ifr_val: mtu as c_int,
        _pad: [0; 20],
    };
    copy_str_to_buf(&mut req.ifr_name, ifname);
    let rc = unsafe { ioctl(fd, SIOCSIFMTU, &mut req as *mut _ as *mut c_void) };
    let err = io::Error::last_os_error();
    unsafe { close(fd) };
    if rc < 0 {
        Err(err)
    } else {
        Ok(())
    }
}

pub fn ioctl_get_mac(ifname: &str) -> io::Result<[u8; 6]> {
    let fd = open_inet_dgram()?;
    let mut req = IfReqSockAddr {
        ifr_name: [0; 16],
        sa_family: 0,
        sa_data: [0; 14],
        _pad: [0; 8],
    };
    copy_str_to_buf(&mut req.ifr_name, ifname);
    let rc = unsafe { ioctl(fd, SIOCGIFHWADDR, &mut req as *mut _ as *mut c_void) };
    let err = io::Error::last_os_error();
    unsafe { close(fd) };
    if rc < 0 {
        Err(err)
    } else {
        let mut mac = [0u8; 6];
        mac.copy_from_slice(&req.sa_data[..6]);
        Ok(mac)
    }
}

/// Remove `port` from `bridge` via legacy `SIOCBRDELIF` ioctl (fallback for RTNETLINK `IFLA_MASTER=0`).
pub fn ioctl_bridge_del_if(bridge: &str, port: &str) -> io::Result<()> {
    let port_idx = ioctl_ifindex(port)?;
    let fd = open_inet_dgram()?;
    let mut req = IfReqInt {
        ifr_name: [0; 16],
        ifr_val: port_idx as c_int,
        _pad: [0; 20],
    };
    copy_str_to_buf(&mut req.ifr_name, bridge);
    let rc = unsafe { ioctl(fd, SIOCBRDELIF, &mut req as *mut _ as *mut c_void) };
    let err = io::Error::last_os_error();
    unsafe { close(fd) };
    if rc < 0 {
        Err(err)
    } else {
        Ok(())
    }
}

/// Compute IPv4 broadcast address from IP and prefix length.
pub fn ipv4_broadcast(ip: Ipv4Addr, prefix_len: u8) -> Ipv4Addr {
    if prefix_len >= 32 {
        return ip;
    }
    let ip_u = u32::from(ip);
    let host_mask = if prefix_len == 0 {
        u32::MAX
    } else {
        u32::MAX >> prefix_len
    };
    Ipv4Addr::from(ip_u | host_mask)
}

// ============================================================================
// Bridge FDB Zero-Fork Helpers (`RTM_DELNEIGH` + `/sys/class/net/<br>/brforward`)
// ============================================================================

/// Build an `AF_BRIDGE` `RTM_DELNEIGH` message targeting a bridge port FDB entry.
pub fn build_del_fdb_entry(
    seq: u32,
    port_ifindex: i32,
    mac: [u8; 6],
    vlan: Option<u16>,
    ndm_flags: u8,
) -> Vec<u8> {
    let mut b = NlMsgBuilder::new(RTM_DELNEIGH, NLM_F_REQUEST | NLM_F_ACK, seq);
    b.push_struct(&NdMsg {
        ndm_family: AF_BRIDGE,
        ndm_pad1: 0,
        ndm_pad2: 0,
        ndm_ifindex: port_ifindex,
        ndm_state: 0,
        ndm_flags,
        ndm_type: 0,
    });
    b.put_attr(NDA_LLADDR, &mac);
    if let Some(vid) = vlan {
        b.put_attr_u16(NDA_VLAN, vid);
    }
    b.finish()
}

/// Convenience helper: open an RTNETLINK socket and flush one bridge FDB entry by interface name.
pub fn del_bridge_fdb_by_name(
    port_ifname: &str,
    mac: [u8; 6],
    vlan: Option<u16>,
) -> io::Result<()> {
    let ifindex = ioctl_ifindex(port_ifname)? as i32;
    let mut nl = RtNetlinkSocket::open()?;
    nl.del_fdb_entry(ifindex, mac, vlan)
}

/// Exact 16-byte Linux kernel `struct __fdb_entry` layout (`linux/if_bridge.h`) exposed via
/// `/sys/class/net/<bridge>/brforward`.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct RawBrFdbEntry {
    pub mac_addr: [u8; 6],
    pub port_no: u8,
    pub is_local: u8,
    pub ageing_timer_value: u32,
    pub port_hi: u8,
    pub pad0: u8,
    pub unused: u16,
}

/// Decoded bridge forwarding database entry parsed from `/sys/class/net/<bridge>/brforward`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BrFdbEntry {
    pub mac: [u8; 6],
    pub port_no: u16,
    pub is_local: bool,
    pub ageing_timer_value: u32,
}

/// Parse raw binary bytes from `/sys/class/net/<bridge>/brforward` into [`BrFdbEntry`] records.
/// Trailing partial chunks shorter than 16 bytes are safely ignored.
pub fn parse_brforward_bytes(bytes: &[u8]) -> Vec<BrFdbEntry> {
    let mut out = Vec::with_capacity(bytes.len() / 16);
    for chunk in bytes.chunks_exact(16) {
        let mut mac = [0u8; 6];
        mac.copy_from_slice(&chunk[0..6]);
        let port_lo = chunk[6] as u16;
        let is_local = chunk[7] != 0;
        let ageing_timer_value = u32::from_ne_bytes([chunk[8], chunk[9], chunk[10], chunk[11]]);
        let port_hi = chunk[12] as u16;
        out.push(BrFdbEntry {
            mac,
            port_no: port_lo | (port_hi << 8),
            is_local,
            ageing_timer_value,
        });
    }
    out
}

/// Read and parse a `brforward` binary file from an explicit filesystem path.
pub fn read_brforward_file(path: &std::path::Path) -> io::Result<Vec<BrFdbEntry>> {
    let bytes = std::fs::read(path)?;
    Ok(parse_brforward_bytes(&bytes))
}

/// Zero-fork read of `/sys/class/net/<bridge>/brforward`.
pub fn read_bridge_fdb(bridge: &str) -> io::Result<Vec<BrFdbEntry>> {
    let path = std::path::PathBuf::from(format!("/sys/class/net/{bridge}/brforward"));
    read_brforward_file(&path)
}

// ============================================================================
// Generic Netlink (`NETLINK_GENERIC`) & `nl80211` Encoders/Decoders/Client
// ============================================================================

#[repr(C)]
#[derive(Clone, Copy, Default, Debug, PartialEq, Eq)]
pub struct GenlMsgHdr {
    pub cmd: u8,
    pub version: u8,
    pub reserved: u16,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Nl80211WiphyFreq {
    pub freq_mhz: u32,
    pub disabled: bool,
    pub no_ir: bool,
    pub radar: bool,
    pub max_tx_power_mbm: u32,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Nl80211WiphyInfo {
    pub wiphy_idx: u32,
    pub name: String,
    pub freqs: Vec<Nl80211WiphyFreq>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Nl80211MloLink {
    pub link_id: u8,
    pub mac: Option<[u8; 6]>,
    pub freq_mhz: Option<u32>,
    pub width_mhz: Option<u32>,
    pub center_freq1: Option<u32>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Nl80211Interface {
    pub ifindex: u32,
    pub wiphy: u32,
    pub name: String,
    pub iftype: u32,
    pub mac: Option<[u8; 6]>,
    pub ssid: Option<String>,
    pub freq_mhz: Option<u32>,
    pub width_mhz: Option<u32>,
    pub center_freq1: Option<u32>,
    pub mlo_links: Vec<Nl80211MloLink>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Nl80211RateInfo {
    pub bitrate_100kbps: u32,
    pub standard: Option<&'static str>,
}

impl Nl80211RateInfo {
    pub fn bitrate_mbps(&self) -> f64 {
        self.bitrate_100kbps as f64 / 10.0
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Nl80211StaLinkInfo {
    pub link_id: u8,
    pub bssid: Option<[u8; 6]>,
    pub signal_dbm: Option<i8>,
    pub signal_avg_dbm: Option<i8>,
    pub ack_signal_dbm: Option<i8>,
    pub ack_signal_avg_dbm: Option<i8>,
    pub inactive_time_ms: Option<u32>,
    pub connected_time_sec: Option<u32>,
    pub rx_bitrate: Option<Nl80211RateInfo>,
    pub tx_bitrate: Option<Nl80211RateInfo>,
    pub rx_packets: Option<u32>,
    pub tx_packets: Option<u32>,
    pub tx_retries: Option<u32>,
    pub tx_failed: Option<u32>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Nl80211Station {
    pub ifindex: u32,
    pub mac: [u8; 6],
    pub mld_addr: Option<[u8; 6]>,
    pub mlo_link_id: Option<u8>,
    pub signal_dbm: Option<i8>,
    pub signal_avg_dbm: Option<i8>,
    pub ack_signal_dbm: Option<i8>,
    pub ack_signal_avg_dbm: Option<i8>,
    pub inactive_time_ms: Option<u32>,
    pub connected_time_sec: Option<u32>,
    pub rx_bitrate: Option<Nl80211RateInfo>,
    pub tx_bitrate: Option<Nl80211RateInfo>,
    pub rx_bytes: Option<u64>,
    pub tx_bytes: Option<u64>,
    pub rx_packets: Option<u32>,
    pub tx_packets: Option<u32>,
    pub tx_retries: Option<u32>,
    pub tx_failed: Option<u32>,
    pub mlo_links: Vec<Nl80211StaLinkInfo>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Nl80211Survey {
    pub ifindex: u32,
    pub freq_mhz: u32,
    pub in_use: bool,
    pub noise_dbm: Option<i8>,
    pub time_ms: Option<u64>,
    pub time_busy_ms: Option<u64>,
    pub time_rx_ms: Option<u64>,
    pub time_tx_ms: Option<u64>,
    pub busy_pct: Option<u8>,
}

pub fn nl80211_chan_width_mhz(w: u32) -> u32 {
    match w {
        NL80211_CHAN_WIDTH_20_NOHT | NL80211_CHAN_WIDTH_20 => 20,
        NL80211_CHAN_WIDTH_40 => 40,
        NL80211_CHAN_WIDTH_80 => 80,
        NL80211_CHAN_WIDTH_80P80 | NL80211_CHAN_WIDTH_160 => 160,
        NL80211_CHAN_WIDTH_320 => 320,
        _ => 0,
    }
}

pub fn build_genl_get_family(seq: u32, family_name: &str) -> Vec<u8> {
    let mut b = NlMsgBuilder::new(GENL_ID_CTRL, NLM_F_REQUEST, seq);
    b.push_struct(&GenlMsgHdr {
        cmd: CTRL_CMD_GETFAMILY,
        version: 1,
        reserved: 0,
    });
    b.put_attr_str(CTRL_ATTR_FAMILY_NAME, family_name);
    b.finish()
}

pub fn build_nl80211_get_wiphy(family_id: u16, seq: u32, wiphy_idx: Option<u32>) -> Vec<u8> {
    let flags = if wiphy_idx.is_some() {
        NLM_F_REQUEST
    } else {
        NLM_F_REQUEST | NLM_F_DUMP
    };
    let mut b = NlMsgBuilder::new(family_id, flags, seq);
    b.push_struct(&GenlMsgHdr {
        cmd: NL80211_CMD_GET_WIPHY,
        version: 1,
        reserved: 0,
    });
    if let Some(idx) = wiphy_idx {
        b.put_attr_u32(NL80211_ATTR_WIPHY, idx);
    }
    b.put_attr(NL80211_ATTR_SPLIT_WIPHY_DUMP, &[]);
    b.finish()
}

pub fn build_nl80211_get_interface(family_id: u16, seq: u32, ifindex: Option<u32>) -> Vec<u8> {
    let flags = if ifindex.is_some() {
        NLM_F_REQUEST
    } else {
        NLM_F_REQUEST | NLM_F_DUMP
    };
    let mut b = NlMsgBuilder::new(family_id, flags, seq);
    b.push_struct(&GenlMsgHdr {
        cmd: NL80211_CMD_GET_INTERFACE,
        version: 1,
        reserved: 0,
    });
    if let Some(idx) = ifindex {
        b.put_attr_u32(NL80211_ATTR_IFINDEX, idx);
    }
    b.finish()
}

pub fn build_nl80211_get_station(
    family_id: u16,
    seq: u32,
    ifindex: u32,
    mac: Option<[u8; 6]>,
) -> Vec<u8> {
    let flags = if mac.is_some() {
        NLM_F_REQUEST
    } else {
        NLM_F_REQUEST | NLM_F_DUMP
    };
    let mut b = NlMsgBuilder::new(family_id, flags, seq);
    b.push_struct(&GenlMsgHdr {
        cmd: NL80211_CMD_GET_STATION,
        version: 1,
        reserved: 0,
    });
    b.put_attr_u32(NL80211_ATTR_IFINDEX, ifindex);
    if let Some(m) = mac {
        b.put_attr(NL80211_ATTR_MAC, &m);
    }
    b.finish()
}

pub fn build_nl80211_get_survey(family_id: u16, seq: u32, ifindex: u32) -> Vec<u8> {
    let mut b = NlMsgBuilder::new(family_id, NLM_F_REQUEST | NLM_F_DUMP, seq);
    b.push_struct(&GenlMsgHdr {
        cmd: NL80211_CMD_GET_SURVEY,
        version: 1,
        reserved: 0,
    });
    b.put_attr_u32(NL80211_ATTR_IFINDEX, ifindex);
    b.finish()
}

pub fn parse_genl_family_id(buf: &[u8], expected_seq: u32) -> Option<u16> {
    for (hdr, payload) in NlMsgIter::new(buf) {
        if expected_seq != 0 && hdr.nlmsg_seq != expected_seq {
            continue;
        }
        if hdr.nlmsg_type == NLMSG_ERROR || hdr.nlmsg_type == NLMSG_DONE || payload.len() < 4 {
            continue;
        }
        for (ty, val) in NlAttrIter::new(&payload[4..]) {
            if ty == CTRL_ATTR_FAMILY_ID && val.len() >= 2 {
                return Some(u16::from_ne_bytes([val[0], val[1]]));
            }
        }
    }
    None
}

fn merge_wiphy_info(out: &mut Vec<Nl80211WiphyInfo>, incoming: Nl80211WiphyInfo) {
    if let Some(existing) = out.iter_mut().find(|w| w.wiphy_idx == incoming.wiphy_idx) {
        if existing.name.is_empty() && !incoming.name.is_empty() {
            existing.name = incoming.name;
        }
        for f in incoming.freqs {
            if !existing.freqs.iter().any(|e| e.freq_mhz == f.freq_mhz) {
                existing.freqs.push(f);
            }
        }
    } else {
        out.push(incoming);
    }
}

pub fn parse_nl80211_wiphys(buf: &[u8]) -> (Vec<Nl80211WiphyInfo>, bool) {
    let mut out = Vec::new();
    let mut done = false;
    for (hdr, payload) in NlMsgIter::new(buf) {
        if hdr.nlmsg_type == NLMSG_DONE {
            done = true;
            break;
        }
        if hdr.nlmsg_type == NLMSG_ERROR {
            if payload.len() >= 4
                && i32::from_ne_bytes([payload[0], payload[1], payload[2], payload[3]]) != 0
            {
                done = true;
                break;
            }
            continue;
        }
        if payload.len() < 4 || payload[0] != NL80211_CMD_NEW_WIPHY {
            continue;
        }
        let mut info = Nl80211WiphyInfo::default();
        let mut has_idx = false;
        for (ty, val) in NlAttrIter::new(&payload[4..]) {
            match ty {
                NL80211_ATTR_WIPHY if val.len() >= 4 => {
                    info.wiphy_idx = u32::from_ne_bytes([val[0], val[1], val[2], val[3]]);
                    has_idx = true;
                }
                NL80211_ATTR_WIPHY_NAME => {
                    info.name = cstr_from_buf(val).to_string();
                }
                NL80211_ATTR_WIPHY_BANDS => {
                    for (_band_idx, band_data) in NlAttrIter::new(val) {
                        for (bty, bval) in NlAttrIter::new(band_data) {
                            if bty != NL80211_BAND_ATTR_FREQS {
                                continue;
                            }
                            for (_f_idx, f_data) in NlAttrIter::new(bval) {
                                let mut wf = Nl80211WiphyFreq::default();
                                for (fty, fval) in NlAttrIter::new(f_data) {
                                    match fty {
                                        NL80211_FREQUENCY_ATTR_FREQ if fval.len() >= 4 => {
                                            wf.freq_mhz = u32::from_ne_bytes([
                                                fval[0], fval[1], fval[2], fval[3],
                                            ]);
                                        }
                                        NL80211_FREQUENCY_ATTR_DISABLED => wf.disabled = true,
                                        NL80211_FREQUENCY_ATTR_NO_IR => wf.no_ir = true,
                                        NL80211_FREQUENCY_ATTR_RADAR => wf.radar = true,
                                        NL80211_FREQUENCY_ATTR_MAX_TX_POWER if fval.len() >= 4 => {
                                            wf.max_tx_power_mbm = u32::from_ne_bytes([
                                                fval[0], fval[1], fval[2], fval[3],
                                            ]);
                                        }
                                        _ => {}
                                    }
                                }
                                if wf.freq_mhz > 0 {
                                    info.freqs.push(wf);
                                }
                            }
                        }
                    }
                }
                _ => {}
            }
        }
        if has_idx || !info.name.is_empty() {
            merge_wiphy_info(&mut out, info);
        }
    }
    (out, done)
}

pub fn parse_nl80211_interfaces(buf: &[u8]) -> (Vec<Nl80211Interface>, bool) {
    let mut out = Vec::new();
    let mut done = false;
    for (hdr, payload) in NlMsgIter::new(buf) {
        if hdr.nlmsg_type == NLMSG_DONE {
            done = true;
            break;
        }
        if hdr.nlmsg_type == NLMSG_ERROR {
            if payload.len() >= 4
                && i32::from_ne_bytes([payload[0], payload[1], payload[2], payload[3]]) != 0
            {
                done = true;
                break;
            }
            continue;
        }
        if payload.len() < 4 || payload[0] != NL80211_CMD_NEW_INTERFACE {
            continue;
        }
        let mut iface = Nl80211Interface::default();
        for (ty, val) in NlAttrIter::new(&payload[4..]) {
            match ty {
                NL80211_ATTR_IFINDEX if val.len() >= 4 => {
                    iface.ifindex = u32::from_ne_bytes([val[0], val[1], val[2], val[3]]);
                }
                NL80211_ATTR_WIPHY if val.len() >= 4 => {
                    iface.wiphy = u32::from_ne_bytes([val[0], val[1], val[2], val[3]]);
                }
                NL80211_ATTR_IFNAME => {
                    iface.name = cstr_from_buf(val).to_string();
                }
                NL80211_ATTR_IFTYPE if val.len() >= 4 => {
                    iface.iftype = u32::from_ne_bytes([val[0], val[1], val[2], val[3]]);
                }
                NL80211_ATTR_MAC if val.len() == 6 => {
                    let mut m = [0u8; 6];
                    m.copy_from_slice(val);
                    iface.mac = Some(m);
                }
                NL80211_ATTR_SSID => {
                    let s = std::str::from_utf8(val)
                        .unwrap_or("")
                        .trim_end_matches('\0');
                    if !s.is_empty() {
                        iface.ssid = Some(s.to_string());
                    }
                }
                NL80211_ATTR_WIPHY_FREQ if val.len() >= 4 => {
                    iface.freq_mhz = Some(u32::from_ne_bytes([val[0], val[1], val[2], val[3]]));
                }
                NL80211_ATTR_CHANNEL_WIDTH if val.len() >= 4 => {
                    let w = u32::from_ne_bytes([val[0], val[1], val[2], val[3]]);
                    let mhz = nl80211_chan_width_mhz(w);
                    if mhz > 0 {
                        iface.width_mhz = Some(mhz);
                    }
                }
                NL80211_ATTR_CENTER_FREQ1 if val.len() >= 4 => {
                    iface.center_freq1 =
                        Some(u32::from_ne_bytes([val[0], val[1], val[2], val[3]]));
                }
                NL80211_ATTR_MLO_LINKS => {
                    for (_idx, link_data) in NlAttrIter::new(val) {
                        let mut link = Nl80211MloLink::default();
                        let mut has_id = false;
                        for (lty, lval) in NlAttrIter::new(link_data) {
                            match lty {
                                NL80211_ATTR_MLO_LINK_ID if !lval.is_empty() => {
                                    link.link_id = lval[0];
                                    has_id = true;
                                }
                                NL80211_ATTR_MAC if lval.len() == 6 => {
                                    let mut m = [0u8; 6];
                                    m.copy_from_slice(lval);
                                    link.mac = Some(m);
                                }
                                NL80211_ATTR_WIPHY_FREQ if lval.len() >= 4 => {
                                    link.freq_mhz = Some(u32::from_ne_bytes([
                                        lval[0], lval[1], lval[2], lval[3],
                                    ]));
                                }
                                NL80211_ATTR_CHANNEL_WIDTH if lval.len() >= 4 => {
                                    let w =
                                        u32::from_ne_bytes([lval[0], lval[1], lval[2], lval[3]]);
                                    let mhz = nl80211_chan_width_mhz(w);
                                    if mhz > 0 {
                                        link.width_mhz = Some(mhz);
                                    }
                                }
                                NL80211_ATTR_CENTER_FREQ1 if lval.len() >= 4 => {
                                    link.center_freq1 = Some(u32::from_ne_bytes([
                                        lval[0], lval[1], lval[2], lval[3],
                                    ]));
                                }
                                _ => {}
                            }
                        }
                        if has_id {
                            iface.mlo_links.push(link);
                        }
                    }
                    iface.mlo_links.sort_by_key(|l| l.link_id);
                }
                _ => {}
            }
        }
        if iface.ifindex > 0 || !iface.name.is_empty() {
            out.push(iface);
        }
    }
    (out, done)
}

pub fn parse_nl80211_rate_info(data: &[u8]) -> Option<Nl80211RateInfo> {
    let mut rate16: Option<u32> = None;
    let mut rate32: Option<u32> = None;
    let mut std_rank = 0u8;
    let mut standard: Option<&'static str> = None;
    for (ty, val) in NlAttrIter::new(data) {
        match ty {
            NL80211_RATE_INFO_BITRATE32 if val.len() >= 4 => {
                let raw = u32::from_ne_bytes([val[0], val[1], val[2], val[3]]);
                if raw > 0 {
                    rate32 = Some(raw);
                }
            }
            NL80211_RATE_INFO_BITRATE if val.len() >= 2 => {
                let raw = u16::from_ne_bytes([val[0], val[1]]) as u32;
                if raw > 0 {
                    rate16 = Some(raw);
                }
            }
            NL80211_RATE_INFO_EHT_MCS if std_rank < 4 => {
                std_rank = 4;
                standard = Some("Wi-Fi 7");
            }
            NL80211_RATE_INFO_HE_MCS if std_rank < 3 => {
                std_rank = 3;
                standard = Some("Wi-Fi 6");
            }
            NL80211_RATE_INFO_VHT_MCS if std_rank < 2 => {
                std_rank = 2;
                standard = Some("Wi-Fi 5");
            }
            NL80211_RATE_INFO_MCS if std_rank < 1 => {
                std_rank = 1;
                standard = Some("Wi-Fi 4");
            }
            _ => {}
        }
    }
    let bitrate_100kbps = rate32.or(rate16)?;
    Some(Nl80211RateInfo {
        bitrate_100kbps,
        standard,
    })
}

fn parse_sta_info_block(sta_info: &[u8], dst: &mut Nl80211Station) {
    for (ty, val) in NlAttrIter::new(sta_info) {
        match ty {
            NL80211_STA_INFO_INACTIVE_TIME if val.len() >= 4 => {
                dst.inactive_time_ms = Some(u32::from_ne_bytes([val[0], val[1], val[2], val[3]]));
            }
            NL80211_STA_INFO_CONNECTED_TIME if val.len() >= 4 => {
                dst.connected_time_sec = Some(u32::from_ne_bytes([val[0], val[1], val[2], val[3]]));
            }
            NL80211_STA_INFO_SIGNAL if !val.is_empty() => {
                dst.signal_dbm = Some(val[0] as i8);
            }
            NL80211_STA_INFO_SIGNAL_AVG if !val.is_empty() => {
                dst.signal_avg_dbm = Some(val[0] as i8);
            }
            NL80211_STA_INFO_ACK_SIGNAL if !val.is_empty() => {
                dst.ack_signal_dbm = Some(val[0] as i8);
            }
            NL80211_STA_INFO_ACK_SIGNAL_AVG if !val.is_empty() => {
                dst.ack_signal_avg_dbm = Some(val[0] as i8);
            }
            NL80211_STA_INFO_RX_BITRATE => {
                if let Some(r) = parse_nl80211_rate_info(val) {
                    dst.rx_bitrate = Some(r);
                }
            }
            NL80211_STA_INFO_TX_BITRATE => {
                if let Some(r) = parse_nl80211_rate_info(val) {
                    dst.tx_bitrate = Some(r);
                }
            }
            NL80211_STA_INFO_RX_BYTES if val.len() >= 4 && dst.rx_bytes.is_none() => {
                dst.rx_bytes = Some(u32::from_ne_bytes([val[0], val[1], val[2], val[3]]) as u64);
            }
            NL80211_STA_INFO_TX_BYTES if val.len() >= 4 && dst.tx_bytes.is_none() => {
                dst.tx_bytes = Some(u32::from_ne_bytes([val[0], val[1], val[2], val[3]]) as u64);
            }
            NL80211_STA_INFO_RX_BYTES64 if val.len() >= 8 => {
                dst.rx_bytes = Some(u64::from_ne_bytes([
                    val[0], val[1], val[2], val[3], val[4], val[5], val[6], val[7],
                ]));
            }
            NL80211_STA_INFO_TX_BYTES64 if val.len() >= 8 => {
                dst.tx_bytes = Some(u64::from_ne_bytes([
                    val[0], val[1], val[2], val[3], val[4], val[5], val[6], val[7],
                ]));
            }
            NL80211_STA_INFO_RX_PACKETS if val.len() >= 4 => {
                dst.rx_packets = Some(u32::from_ne_bytes([val[0], val[1], val[2], val[3]]));
            }
            NL80211_STA_INFO_TX_PACKETS if val.len() >= 4 => {
                dst.tx_packets = Some(u32::from_ne_bytes([val[0], val[1], val[2], val[3]]));
            }
            NL80211_STA_INFO_TX_RETRIES if val.len() >= 4 => {
                dst.tx_retries = Some(u32::from_ne_bytes([val[0], val[1], val[2], val[3]]));
            }
            NL80211_STA_INFO_TX_FAILED if val.len() >= 4 => {
                dst.tx_failed = Some(u32::from_ne_bytes([val[0], val[1], val[2], val[3]]));
            }
            _ => {}
        }
    }
}

fn parse_sta_link_info_block(sta_info: &[u8], dst: &mut Nl80211StaLinkInfo) {
    for (ty, val) in NlAttrIter::new(sta_info) {
        match ty {
            NL80211_STA_INFO_INACTIVE_TIME if val.len() >= 4 => {
                dst.inactive_time_ms = Some(u32::from_ne_bytes([val[0], val[1], val[2], val[3]]));
            }
            NL80211_STA_INFO_CONNECTED_TIME if val.len() >= 4 => {
                dst.connected_time_sec = Some(u32::from_ne_bytes([val[0], val[1], val[2], val[3]]));
            }
            NL80211_STA_INFO_SIGNAL if !val.is_empty() => {
                dst.signal_dbm = Some(val[0] as i8);
            }
            NL80211_STA_INFO_SIGNAL_AVG if !val.is_empty() => {
                dst.signal_avg_dbm = Some(val[0] as i8);
            }
            NL80211_STA_INFO_ACK_SIGNAL if !val.is_empty() => {
                dst.ack_signal_dbm = Some(val[0] as i8);
            }
            NL80211_STA_INFO_ACK_SIGNAL_AVG if !val.is_empty() => {
                dst.ack_signal_avg_dbm = Some(val[0] as i8);
            }
            NL80211_STA_INFO_RX_BITRATE => {
                if let Some(r) = parse_nl80211_rate_info(val) {
                    dst.rx_bitrate = Some(r);
                }
            }
            NL80211_STA_INFO_TX_BITRATE => {
                if let Some(r) = parse_nl80211_rate_info(val) {
                    dst.tx_bitrate = Some(r);
                }
            }
            NL80211_STA_INFO_RX_PACKETS if val.len() >= 4 => {
                dst.rx_packets = Some(u32::from_ne_bytes([val[0], val[1], val[2], val[3]]));
            }
            NL80211_STA_INFO_TX_PACKETS if val.len() >= 4 => {
                dst.tx_packets = Some(u32::from_ne_bytes([val[0], val[1], val[2], val[3]]));
            }
            NL80211_STA_INFO_TX_RETRIES if val.len() >= 4 => {
                dst.tx_retries = Some(u32::from_ne_bytes([val[0], val[1], val[2], val[3]]));
            }
            NL80211_STA_INFO_TX_FAILED if val.len() >= 4 => {
                dst.tx_failed = Some(u32::from_ne_bytes([val[0], val[1], val[2], val[3]]));
            }
            _ => {}
        }
    }
}

pub fn parse_nl80211_stations(buf: &[u8]) -> (Vec<Nl80211Station>, bool) {
    let mut out = Vec::new();
    let mut done = false;
    for (hdr, payload) in NlMsgIter::new(buf) {
        if hdr.nlmsg_type == NLMSG_DONE {
            done = true;
            break;
        }
        if hdr.nlmsg_type == NLMSG_ERROR {
            if payload.len() >= 4
                && i32::from_ne_bytes([payload[0], payload[1], payload[2], payload[3]]) != 0
            {
                done = true;
                break;
            }
            continue;
        }
        if payload.len() < 4 || payload[0] != NL80211_CMD_NEW_STATION {
            continue;
        }
        let mut sta = Nl80211Station::default();
        let mut has_mac = false;
        for (ty, val) in NlAttrIter::new(&payload[4..]) {
            match ty {
                NL80211_ATTR_IFINDEX if val.len() >= 4 => {
                    sta.ifindex = u32::from_ne_bytes([val[0], val[1], val[2], val[3]]);
                }
                NL80211_ATTR_MAC if val.len() == 6 => {
                    sta.mac.copy_from_slice(val);
                    has_mac = true;
                }
                NL80211_ATTR_MLD_ADDR if val.len() == 6 => {
                    let mut m = [0u8; 6];
                    m.copy_from_slice(val);
                    sta.mld_addr = Some(m);
                }
                NL80211_ATTR_MLO_LINK_ID if !val.is_empty() => {
                    sta.mlo_link_id = Some(val[0]);
                }
                NL80211_ATTR_STA_INFO => parse_sta_info_block(val, &mut sta),
                NL80211_ATTR_MLO_LINKS => {
                    for (_idx, link_data) in NlAttrIter::new(val) {
                        let mut li = Nl80211StaLinkInfo::default();
                        let mut has_id = false;
                        for (lty, lval) in NlAttrIter::new(link_data) {
                            match lty {
                                NL80211_ATTR_MLO_LINK_ID if !lval.is_empty() => {
                                    li.link_id = lval[0];
                                    has_id = true;
                                }
                                NL80211_ATTR_MAC if lval.len() == 6 => {
                                    let mut m = [0u8; 6];
                                    m.copy_from_slice(lval);
                                    li.bssid = Some(m);
                                }
                                NL80211_ATTR_STA_INFO => parse_sta_link_info_block(lval, &mut li),
                                _ => {}
                            }
                        }
                        if has_id {
                            sta.mlo_links.push(li);
                        }
                    }
                    sta.mlo_links.sort_by_key(|l| l.link_id);
                }
                _ => {}
            }
        }
        if has_mac {
            out.push(sta);
        }
    }
    (out, done)
}

pub fn parse_nl80211_surveys(buf: &[u8]) -> (Vec<Nl80211Survey>, bool) {
    let mut out = Vec::new();
    let mut done = false;
    for (hdr, payload) in NlMsgIter::new(buf) {
        if hdr.nlmsg_type == NLMSG_DONE {
            done = true;
            break;
        }
        if hdr.nlmsg_type == NLMSG_ERROR {
            if payload.len() >= 4
                && i32::from_ne_bytes([payload[0], payload[1], payload[2], payload[3]]) != 0
            {
                done = true;
                break;
            }
            continue;
        }
        if (hdr.nlmsg_flags & NLM_F_DUMP_INTR) != 0 {
            continue;
        }
        if payload.len() < 4 || payload[0] != NL80211_CMD_NEW_SURVEY_RESULTS {
            continue;
        }
        let mut ifindex = 0u32;
        let mut survey_val: Option<&[u8]> = None;
        for (ty, val) in NlAttrIter::new(&payload[4..]) {
            match ty {
                NL80211_ATTR_IFINDEX if val.len() >= 4 => {
                    ifindex = u32::from_ne_bytes([val[0], val[1], val[2], val[3]]);
                }
                NL80211_ATTR_SURVEY_INFO => survey_val = Some(val),
                _ => {}
            }
        }
        let Some(sdata) = survey_val else {
            continue;
        };
        let mut s = Nl80211Survey {
            ifindex,
            ..Default::default()
        };
        for (sty, sval) in NlAttrIter::new(sdata) {
            match sty {
                NL80211_SURVEY_INFO_FREQUENCY if sval.len() >= 4 => {
                    s.freq_mhz = u32::from_ne_bytes([sval[0], sval[1], sval[2], sval[3]]);
                }
                NL80211_SURVEY_INFO_NOISE if !sval.is_empty() => {
                    let n = sval[0] as i8;
                    if (-120..=-30).contains(&n) {
                        s.noise_dbm = Some(n);
                    }
                }
                NL80211_SURVEY_INFO_IN_USE => s.in_use = true,
                NL80211_SURVEY_INFO_TIME if sval.len() >= 8 => {
                    s.time_ms = Some(u64::from_ne_bytes([
                        sval[0], sval[1], sval[2], sval[3], sval[4], sval[5], sval[6], sval[7],
                    ]));
                }
                NL80211_SURVEY_INFO_TIME_BUSY if sval.len() >= 8 => {
                    s.time_busy_ms = Some(u64::from_ne_bytes([
                        sval[0], sval[1], sval[2], sval[3], sval[4], sval[5], sval[6], sval[7],
                    ]));
                }
                NL80211_SURVEY_INFO_TIME_RX if sval.len() >= 8 => {
                    s.time_rx_ms = Some(u64::from_ne_bytes([
                        sval[0], sval[1], sval[2], sval[3], sval[4], sval[5], sval[6], sval[7],
                    ]));
                }
                NL80211_SURVEY_INFO_TIME_TX if sval.len() >= 8 => {
                    s.time_tx_ms = Some(u64::from_ne_bytes([
                        sval[0], sval[1], sval[2], sval[3], sval[4], sval[5], sval[6], sval[7],
                    ]));
                }
                _ => {}
            }
        }
        if let (Some(act), Some(busy)) = (s.time_ms, s.time_busy_ms) {
            if act > 0 {
                let pct = ((busy.saturating_mul(100).saturating_add(act / 2)) / act).min(100);
                s.busy_pct = Some(pct as u8);
            }
        }
        if s.freq_mhz > 0 || s.noise_dbm.is_some() || s.busy_pct.is_some() {
            out.push(s);
        }
    }
    (out, done)
}

/// Live Generic Netlink (`NETLINK_GENERIC`) client for `nl80211` queries.
pub struct GenlSocket {
    fd: c_int,
    seq: u32,
}

impl GenlSocket {
    pub fn open() -> io::Result<Self> {
        #[cfg(not(target_os = "linux"))]
        {
            Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "NETLINK_GENERIC is only available on Linux",
            ))
        }
        #[cfg(target_os = "linux")]
        {
            let fd = unsafe { socket(AF_NETLINK, SOCK_RAW | SOCK_CLOEXEC, NETLINK_GENERIC) };
            if fd < 0 {
                return Err(io::Error::last_os_error());
            }
            let buf_sz: c_int = 256 * 1024;
            unsafe {
                setsockopt(
                    fd,
                    SOL_SOCKET,
                    SO_RCVBUF,
                    &buf_sz as *const c_int as *const c_void,
                    std::mem::size_of::<c_int>() as socklen_t,
                );
                let tv = ferro_sys::libc_ffi::timeval {
                    tv_sec: 1,
                    tv_usec: 500_000,
                };
                setsockopt(
                    fd,
                    SOL_SOCKET,
                    SO_RCVTIMEO,
                    &tv as *const _ as *const c_void,
                    std::mem::size_of::<ferro_sys::libc_ffi::timeval>() as socklen_t,
                );
            }
            let sa = SockAddrNl {
                nl_family: AF_NETLINK as u16,
                nl_pad: 0,
                nl_pid: 0,
                nl_groups: 0,
            };
            let rc = unsafe {
                bind(
                    fd,
                    &sa as *const SockAddrNl as *const c_void,
                    std::mem::size_of::<SockAddrNl>() as socklen_t,
                )
            };
            if rc < 0 {
                let err = io::Error::last_os_error();
                unsafe { close(fd) };
                return Err(err);
            }
            Ok(Self { fd, seq: 1 })
        }
    }

    pub fn open_nl80211() -> io::Result<(Self, u16)> {
        let mut sock = Self::open()?;
        let fam = sock.resolve_family("nl80211")?;
        Ok((sock, fam))
    }

    fn next_seq(&mut self) -> u32 {
        let s = self.seq;
        self.seq = self.seq.wrapping_add(1).max(1);
        s
    }

    fn send_msg(&self, msg: &[u8]) -> io::Result<()> {
        let dst = SockAddrNl {
            nl_family: AF_NETLINK as u16,
            nl_pad: 0,
            nl_pid: 0,
            nl_groups: 0,
        };
        let n = unsafe {
            sendto(
                self.fd,
                msg.as_ptr() as *const c_void,
                msg.len(),
                0,
                &dst as *const SockAddrNl as *const c_void,
                std::mem::size_of::<SockAddrNl>() as socklen_t,
            )
        };
        if n < 0 {
            Err(io::Error::last_os_error())
        } else {
            Ok(())
        }
    }

    fn recv_chunk(&self, buf: &mut [u8]) -> io::Result<usize> {
        loop {
            let n = unsafe {
                recvfrom(
                    self.fd,
                    buf.as_mut_ptr() as *mut c_void,
                    buf.len(),
                    0,
                    std::ptr::null_mut(),
                    std::ptr::null_mut(),
                )
            };
            if n < 0 {
                let err = io::Error::last_os_error();
                if err.raw_os_error() == Some(EINTR) {
                    continue;
                }
                return Err(err);
            }
            return Ok(n as usize);
        }
    }

    pub fn resolve_family(&mut self, name: &str) -> io::Result<u16> {
        let seq = self.next_seq();
        let req = build_genl_get_family(seq, name);
        self.send_msg(&req)?;
        let mut buf = vec![0u8; 8192];
        let n = self.recv_chunk(&mut buf)?;
        parse_genl_family_id(&buf[..n], seq).ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::NotFound,
                format!("genl family '{name}' not found"),
            )
        })
    }

    pub fn dump_wiphys(&mut self, family_id: u16) -> io::Result<Vec<Nl80211WiphyInfo>> {
        let seq = self.next_seq();
        self.send_msg(&build_nl80211_get_wiphy(family_id, seq, None))?;
        let mut out = Vec::new();
        let mut buf = vec![0u8; 32768];
        for _ in 0..128 {
            let n = self.recv_chunk(&mut buf)?;
            if n == 0 {
                break;
            }
            let (chunk, done) = parse_nl80211_wiphys(&buf[..n]);
            for w in chunk {
                merge_wiphy_info(&mut out, w);
            }
            if done {
                break;
            }
        }
        Ok(out)
    }

    pub fn dump_interfaces(&mut self, family_id: u16) -> io::Result<Vec<Nl80211Interface>> {
        let seq = self.next_seq();
        self.send_msg(&build_nl80211_get_interface(family_id, seq, None))?;
        let mut out = Vec::new();
        let mut buf = vec![0u8; 32768];
        for _ in 0..64 {
            let n = self.recv_chunk(&mut buf)?;
            if n == 0 {
                break;
            }
            let (mut chunk, done) = parse_nl80211_interfaces(&buf[..n]);
            out.append(&mut chunk);
            if done {
                break;
            }
        }
        Ok(out)
    }

    pub fn dump_stations(
        &mut self,
        family_id: u16,
        ifindex: u32,
    ) -> io::Result<Vec<Nl80211Station>> {
        let seq = self.next_seq();
        self.send_msg(&build_nl80211_get_station(family_id, seq, ifindex, None))?;
        let mut out = Vec::new();
        let mut buf = vec![0u8; 32768];
        for _ in 0..64 {
            let n = self.recv_chunk(&mut buf)?;
            if n == 0 {
                break;
            }
            let (mut chunk, done) = parse_nl80211_stations(&buf[..n]);
            out.append(&mut chunk);
            if done {
                break;
            }
        }
        Ok(out)
    }

    pub fn dump_surveys(&mut self, family_id: u16, ifindex: u32) -> io::Result<Vec<Nl80211Survey>> {
        let seq = self.next_seq();
        self.send_msg(&build_nl80211_get_survey(family_id, seq, ifindex))?;
        let mut out = Vec::new();
        let mut buf = vec![0u8; 32768];
        for _ in 0..64 {
            let n = self.recv_chunk(&mut buf)?;
            if n == 0 {
                break;
            }
            let (mut chunk, done) = parse_nl80211_surveys(&buf[..n]);
            out.append(&mut chunk);
            if done {
                break;
            }
        }
        Ok(out)
    }
}

impl Drop for GenlSocket {
    fn drop(&mut self) {
        if self.fd >= 0 {
            unsafe { close(self.fd) };
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn del_fdb_entry_wire_layout_and_flags() {
        let mac = [0xa6, 0xb0, 0x4d, 0xf6, 0xae, 0xe0];
        let msg = build_del_fdb_entry(42, 7, mac, Some(100), NTF_MASTER | NTF_SELF);
        let msgs: Vec<_> = NlMsgIter::new(&msg).collect();
        assert_eq!(msgs.len(), 1);
        let (hdr, payload) = msgs[0];
        assert_eq!(hdr.nlmsg_type, RTM_DELNEIGH);
        assert_eq!(hdr.nlmsg_seq, 42);
        assert_eq!(hdr.nlmsg_flags, NLM_F_REQUEST | NLM_F_ACK);
        let ndm: NdMsg = unsafe { std::ptr::read_unaligned(payload.as_ptr() as *const NdMsg) };
        assert_eq!(ndm.ndm_family, AF_BRIDGE);
        assert_eq!(ndm.ndm_ifindex, 7);
        assert_eq!(ndm.ndm_flags, NTF_MASTER | NTF_SELF);
        let attrs: Vec<_> = NlAttrIter::new(&payload[std::mem::size_of::<NdMsg>()..]).collect();
        assert_eq!(attrs.len(), 2);
        assert_eq!(attrs[0], (NDA_LLADDR, &mac[..]));
        assert_eq!(attrs[1], (NDA_VLAN, &100u16.to_ne_bytes()[..]));
    }

    #[test]
    fn brforward_binary_parser_matches_kernel_16b_layout() {
        assert_eq!(std::mem::size_of::<RawBrFdbEntry>(), 16);
        let mut raw = Vec::new();
        // Entry 1: port 5 (lo=5, hi=0), local=1, ageing=1234
        let e1 = RawBrFdbEntry {
            mac_addr: [0x00, 0x11, 0x22, 0x33, 0x44, 0x55],
            port_no: 5,
            is_local: 1,
            ageing_timer_value: 1234,
            port_hi: 0,
            pad0: 0,
            unused: 0,
        };
        // Entry 2: extended port 0x0203 = 515 (lo=3, hi=2), local=0, ageing=42
        let e2 = RawBrFdbEntry {
            mac_addr: [0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff],
            port_no: 0x03,
            is_local: 0,
            ageing_timer_value: 42,
            port_hi: 0x02,
            pad0: 0,
            unused: 0,
        };
        for e in [&e1, &e2] {
            let bytes =
                unsafe { std::slice::from_raw_parts(e as *const _ as *const u8, 16) };
            raw.extend_from_slice(bytes);
        }
        // Trailing partial garbage must be ignored safely
        raw.extend_from_slice(&[0xde, 0xad, 0xbe]);

        let parsed = parse_brforward_bytes(&raw);
        assert_eq!(parsed.len(), 2);
        assert_eq!(parsed[0].mac, e1.mac_addr);
        assert_eq!(parsed[0].port_no, 5);
        assert!(parsed[0].is_local);
        assert_eq!(parsed[0].ageing_timer_value, 1234);
        assert_eq!(parsed[1].mac, e2.mac_addr);
        assert_eq!(parsed[1].port_no, 515);
        assert!(!parsed[1].is_local);
        assert_eq!(parsed[1].ageing_timer_value, 42);
    }

    #[test]
    fn genl_family_and_nl80211_parsers_roundtrip() {
        // 1. CTRL_CMD_GETFAMILY reply
        let mut fb = NlMsgBuilder::new(GENL_ID_CTRL, 0, 9);
        fb.push_struct(&GenlMsgHdr {
            cmd: 1,
            version: 2,
            reserved: 0,
        });
        fb.put_attr_u16(CTRL_ATTR_FAMILY_ID, 27);
        fb.put_attr_str(CTRL_ATTR_FAMILY_NAME, "nl80211");
        assert_eq!(parse_genl_family_id(&fb.finish(), 9), Some(27));

        // 2. Split GET_WIPHY reply across two chunks for phy0
        let mut w1 = NlMsgBuilder::new(27, NLM_F_MULTI, 10);
        w1.push_struct(&GenlMsgHdr {
            cmd: NL80211_CMD_NEW_WIPHY,
            version: 1,
            reserved: 0,
        });
        w1.put_attr_u32(NL80211_ATTR_WIPHY, 0);
        w1.put_attr_str(NL80211_ATTR_WIPHY_NAME, "phy0");
        let b1 = w1.begin_nested(NL80211_ATTR_WIPHY_BANDS);
        let band0 = w1.begin_nested(0);
        let freqs = w1.begin_nested(NL80211_BAND_ATTR_FREQS);
        let f0 = w1.begin_nested(0);
        w1.put_attr_u32(NL80211_FREQUENCY_ATTR_FREQ, 2437);
        w1.put_attr_u32(NL80211_FREQUENCY_ATTR_MAX_TX_POWER, 2000);
        w1.end_nested(f0);
        w1.end_nested(freqs);
        w1.end_nested(band0);
        w1.end_nested(b1);

        let mut w2 = NlMsgBuilder::new(27, NLM_F_MULTI, 10);
        w2.push_struct(&GenlMsgHdr {
            cmd: NL80211_CMD_NEW_WIPHY,
            version: 1,
            reserved: 0,
        });
        w2.put_attr_u32(NL80211_ATTR_WIPHY, 0);
        let b2 = w2.begin_nested(NL80211_ATTR_WIPHY_BANDS);
        let band1 = w2.begin_nested(1);
        let freqs2 = w2.begin_nested(NL80211_BAND_ATTR_FREQS);
        let f1 = w2.begin_nested(0);
        w2.put_attr_u32(NL80211_FREQUENCY_ATTR_FREQ, 5180);
        w2.put_attr(NL80211_FREQUENCY_ATTR_RADAR, &[]);
        w2.put_attr_u32(NL80211_FREQUENCY_ATTR_MAX_TX_POWER, 2300);
        w2.end_nested(f1);
        w2.end_nested(freqs2);
        w2.end_nested(band1);
        w2.end_nested(b2);

        let mut wbuf = w1.finish();
        wbuf.extend_from_slice(&w2.finish());
        wbuf.extend_from_slice(&NlMsgBuilder::new(NLMSG_DONE, 0, 10).finish());
        let (wiphys, done) = parse_nl80211_wiphys(&wbuf);
        assert!(done);
        assert_eq!(wiphys.len(), 1);
        assert_eq!(wiphys[0].name, "phy0");
        assert_eq!(wiphys[0].freqs.len(), 2);
        assert_eq!(wiphys[0].freqs[0].freq_mhz, 2437);
        assert_eq!(wiphys[0].freqs[1].freq_mhz, 5180);
        assert!(wiphys[0].freqs[1].radar);

        // 3. GET_INTERFACE with MLO_LINKS
        let mut ib = NlMsgBuilder::new(27, 0, 11);
        ib.push_struct(&GenlMsgHdr {
            cmd: NL80211_CMD_NEW_INTERFACE,
            version: 1,
            reserved: 0,
        });
        ib.put_attr_u32(NL80211_ATTR_IFINDEX, 12);
        ib.put_attr_u32(NL80211_ATTR_WIPHY, 0);
        ib.put_attr_str(NL80211_ATTR_IFNAME, "zte-mld0");
        ib.put_attr_u32(NL80211_ATTR_IFTYPE, NL80211_IFTYPE_AP);
        ib.put_attr(NL80211_ATTR_SSID, b"Ferro7");
        let ml = ib.begin_nested(NL80211_ATTR_MLO_LINKS);
        let l0 = ib.begin_nested(0);
        ib.put_attr(NL80211_ATTR_MLO_LINK_ID, &[0]);
        ib.put_attr(NL80211_ATTR_MAC, &[0x02, 0, 0, 0, 0, 1]);
        ib.put_attr_u32(NL80211_ATTR_WIPHY_FREQ, 2437);
        ib.put_attr_u32(NL80211_ATTR_CHANNEL_WIDTH, NL80211_CHAN_WIDTH_20);
        ib.end_nested(l0);
        let l1 = ib.begin_nested(1);
        ib.put_attr(NL80211_ATTR_MLO_LINK_ID, &[1]);
        ib.put_attr(NL80211_ATTR_MAC, &[0x02, 0, 0, 0, 0, 2]);
        ib.put_attr_u32(NL80211_ATTR_WIPHY_FREQ, 5180);
        ib.put_attr_u32(NL80211_ATTR_CHANNEL_WIDTH, NL80211_CHAN_WIDTH_160);
        ib.end_nested(l1);
        ib.end_nested(ml);
        let (ifaces, _) = parse_nl80211_interfaces(&ib.finish());
        assert_eq!(ifaces.len(), 1);
        assert_eq!(ifaces[0].name, "zte-mld0");
        assert_eq!(ifaces[0].ssid.as_deref(), Some("Ferro7"));
        assert_eq!(ifaces[0].mlo_links.len(), 2);
        assert_eq!(ifaces[0].mlo_links[1].width_mhz, Some(160));

        // 4. GET_STATION with MLD_ADDR + MLO_LINK_ID + rates + timers
        let mut sb = NlMsgBuilder::new(27, 0, 12);
        sb.push_struct(&GenlMsgHdr {
            cmd: NL80211_CMD_NEW_STATION,
            version: 1,
            reserved: 0,
        });
        sb.put_attr_u32(NL80211_ATTR_IFINDEX, 12);
        sb.put_attr(NL80211_ATTR_MAC, &[0xa6, 0xb0, 0x4d, 0xf6, 0xae, 0xe0]);
        sb.put_attr(NL80211_ATTR_MLD_ADDR, &[0xa6, 0xb0, 0x4d, 0xf6, 0xae, 0xe0]);
        sb.put_attr(NL80211_ATTR_MLO_LINK_ID, &[1]);
        let si = sb.begin_nested(NL80211_ATTR_STA_INFO);
        sb.put_attr(NL80211_STA_INFO_SIGNAL, &[(-52i8) as u8]);
        sb.put_attr(NL80211_STA_INFO_SIGNAL_AVG, &[(-54i8) as u8]);
        sb.put_attr_u32(NL80211_STA_INFO_INACTIVE_TIME, 120);
        sb.put_attr_u32(NL80211_STA_INFO_CONNECTED_TIME, 3600);
        let txr = sb.begin_nested(NL80211_STA_INFO_TX_BITRATE);
        sb.put_attr_u32(NL80211_RATE_INFO_BITRATE32, 28823);
        sb.put_attr(NL80211_RATE_INFO_EHT_MCS, &[13]);
        sb.end_nested(txr);
        let rxr = sb.begin_nested(NL80211_STA_INFO_RX_BITRATE);
        sb.put_attr_u32(NL80211_RATE_INFO_BITRATE32, 24019);
        sb.put_attr(NL80211_RATE_INFO_EHT_MCS, &[11]);
        sb.end_nested(rxr);
        sb.end_nested(si);
        let (stas, _) = parse_nl80211_stations(&sb.finish());
        assert_eq!(stas.len(), 1);
        assert_eq!(stas[0].signal_dbm, Some(-52));
        assert_eq!(stas[0].signal_avg_dbm, Some(-54));
        assert_eq!(stas[0].inactive_time_ms, Some(120));
        assert_eq!(stas[0].connected_time_sec, Some(3600));
        assert_eq!(stas[0].mlo_link_id, Some(1));
        assert_eq!(stas[0].mld_addr, Some([0xa6, 0xb0, 0x4d, 0xf6, 0xae, 0xe0]));
        assert_eq!(stas[0].tx_bitrate.as_ref().unwrap().standard, Some("Wi-Fi 7"));
        assert!((stas[0].tx_bitrate.as_ref().unwrap().bitrate_mbps() - 2882.3).abs() < 0.01);

        // 5. GET_SURVEY
        let mut sv = NlMsgBuilder::new(27, 0, 13);
        sv.push_struct(&GenlMsgHdr {
            cmd: NL80211_CMD_NEW_SURVEY_RESULTS,
            version: 1,
            reserved: 0,
        });
        sv.put_attr_u32(NL80211_ATTR_IFINDEX, 12);
        let sinfo = sv.begin_nested(NL80211_ATTR_SURVEY_INFO);
        sv.put_attr_u32(NL80211_SURVEY_INFO_FREQUENCY, 5180);
        sv.put_attr(NL80211_SURVEY_INFO_NOISE, &[(-92i8) as u8]);
        sv.put_attr(NL80211_SURVEY_INFO_IN_USE, &[]);
        sv.put_attr(NL80211_SURVEY_INFO_TIME, &1000u64.to_ne_bytes());
        sv.put_attr(NL80211_SURVEY_INFO_TIME_BUSY, &184u64.to_ne_bytes());
        sv.end_nested(sinfo);
        let (surveys, _) = parse_nl80211_surveys(&sv.finish());
        assert_eq!(surveys.len(), 1);
        assert_eq!(surveys[0].freq_mhz, 5180);
        assert!(surveys[0].in_use);
        assert_eq!(surveys[0].noise_dbm, Some(-92));
        assert_eq!(surveys[0].busy_pct, Some(18));
    }
}
