// SPDX-License-Identifier: GPL-2.0-only
//! UDP port `16720` LAN peer discovery & `libubox` big-endian `blob_attr` `APMSG` sync.
//!
//! Wire-compatible with OpenWrt `usteer` peers including `APMSG_STA_CONNECTED_AGE`
//! from `101-fttr-intelligent-roaming.patch`.

use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, UdpSocket};
use std::os::unix::io::{AsRawFd, RawFd};
use std::sync::atomic::{AtomicU32, Ordering};
#[cfg(target_os = "linux")]
use std::{ffi::CString, os::raw::c_void};

use ferro_common::json::JsonValue;
use ferro_wifi_ctl::ubus_wire::{
    blob_pad4, decode_blobmsg_to_json, encode_blobmsg_from_json, BlobAttrIter, BlobBuf,
    BLOB_ATTR_LEN_MASK,
};
use ferro_sys::libc_ffi::ifname_to_index;
#[cfg(target_os = "linux")]
use ferro_sys::libc_ffi::{
    setsockopt, socklen_t, AF_INET, IPPROTO_IPV6, IPV6_MULTICAST_IF, IP_MULTICAST_IF, SOL_SOCKET,
    SO_BINDTODEVICE,
};
use ferro_netd::netlink::{AddrInfo, IpAddrKind, LinkInfo};
#[cfg(target_os = "linux")]
use ferro_netd::netlink::RtNetlinkSocket;

use crate::core::{
    LocalNode, NodeCommon, RemoteNode, RoamEngine, RrmNeighborReport, StaConnState,
};

/// Standard OpenWrt `usteer` UDP sync port (`APMGR_PORT`).
pub const USTEER_PEER_PORT: u16 = 16720;

/// Link-local / broadcast target addresses for peer updates.
pub const USTEER_BCAST_V4: Ipv4Addr = Ipv4Addr::BROADCAST;
pub const USTEER_MCAST_V4: Ipv4Addr = Ipv4Addr::new(224, 0, 0, 1);
pub const USTEER_MCAST_V6: Ipv6Addr = Ipv6Addr::new(0xff02, 0, 0, 0, 0, 0, 0, 1);

// Top-level APMSG attribute IDs (`remote.h`)
pub const APMSG_ID: u8 = 0;
pub const APMSG_SEQ: u8 = 1;
pub const APMSG_NODES: u8 = 2;
pub const APMSG_HOST_INFO: u8 = 3;

// APMSG_NODE attribute IDs (`remote.h`)
pub const APMSG_NODE_NAME: u8 = 0;
pub const APMSG_NODE_BSSID: u8 = 1;
pub const APMSG_NODE_FREQ: u8 = 2;
pub const APMSG_NODE_N_ASSOC: u8 = 3;
pub const APMSG_NODE_NOISE: u8 = 4;
pub const APMSG_NODE_LOAD: u8 = 5;
pub const APMSG_NODE_MAX_ASSOC: u8 = 6;
pub const APMSG_NODE_STAS: u8 = 7;
pub const APMSG_NODE_RRM_NR: u8 = 8;
pub const APMSG_NODE_NODE_INFO: u8 = 9;
pub const APMSG_NODE_CHANNEL: u8 = 10;
pub const APMSG_NODE_OP_CLASS: u8 = 11;
pub const APMSG_NODE_SSID: u8 = 12;

// APMSG_STA attribute IDs (`remote.h` + Patch 101 `APMSG_STA_CONNECTED_AGE`)
pub const APMSG_STA_ADDR: u8 = 0;
pub const APMSG_STA_SIGNAL: u8 = 1;
pub const APMSG_STA_TIMEOUT: u8 = 2;
pub const APMSG_STA_SEEN: u8 = 3;
pub const APMSG_STA_CONNECTED: u8 = 4;
pub const APMSG_STA_LAST_CONNECTED: u8 = 5;
pub const APMSG_STA_CONNECTED_AGE: u8 = 6;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ApMsgSta {
    pub addr: [u8; 6],
    pub signal: i32,
    pub timeout: i32,
    pub seen: i32,
    pub connected: bool,
    pub last_connected: i32,
    pub connected_age: u32,
    pub has_connected_age: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ApMsgNode {
    pub name: String,
    pub ssid: String,
    pub bssid: [u8; 6],
    pub freq: u32,
    pub channel: u32,
    pub op_class: u32,
    pub n_assoc: u32,
    pub max_assoc: u32,
    pub noise: i32,
    pub load: u32,
    pub rrm_nr: Option<RrmNeighborReport>,
    pub stas: Vec<ApMsgSta>,
}

#[derive(Clone, Debug, PartialEq)]
pub struct ApMsg {
    pub host_id: u32,
    pub seq: u32,
    pub nodes: Vec<ApMsgNode>,
    pub host_info: Option<JsonValue>,
}

/// Encode an [`ApMsg`] into an OpenWrt `usteer`-compatible outer `blob_attr` UDP datagram.
pub fn encode_apmsg(msg: &ApMsg) -> Vec<u8> {
    let mut inner = BlobBuf::new();
    inner.put_u32(APMSG_ID, msg.host_id);
    inner.put_u32(APMSG_SEQ, msg.seq);

    let mut nodes_buf = BlobBuf::new();
    for node in &msg.nodes {
        let mut nb = BlobBuf::new();
        nb.put_str(APMSG_NODE_NAME, &node.name);
        nb.put_raw(APMSG_NODE_BSSID, &node.bssid);
        nb.put_u32(APMSG_NODE_FREQ, node.freq);
        nb.put_u32(APMSG_NODE_N_ASSOC, node.n_assoc);
        nb.put_u32(APMSG_NODE_NOISE, node.noise as u32);
        nb.put_u32(APMSG_NODE_LOAD, node.load);
        nb.put_u32(APMSG_NODE_MAX_ASSOC, node.max_assoc);
        nb.put_u32(APMSG_NODE_CHANNEL, node.channel);
        nb.put_u32(APMSG_NODE_OP_CLASS, node.op_class);
        if !node.ssid.is_empty() {
            nb.put_str(APMSG_NODE_SSID, &node.ssid);
        }
        if let Some(ref nr) = node.rrm_nr {
            let mut nr_arr = BlobBuf::new();
            nr_arr.put_blobmsg_str("", &nr.bssid_str);
            nr_arr.put_blobmsg_str("", &nr.ssid);
            nr_arr.put_blobmsg_str("", &nr.nr_hex);
            nb.put_raw(APMSG_NODE_RRM_NR, nr_arr.as_bytes());
        }

        let mut stas_buf = BlobBuf::new();
        for s in &node.stas {
            let mut sb = BlobBuf::new();
            sb.put_raw(APMSG_STA_ADDR, &s.addr);
            sb.put_u32(APMSG_STA_SIGNAL, s.signal as u32);
            sb.put_u32(APMSG_STA_TIMEOUT, s.timeout as u32);
            sb.put_u32(APMSG_STA_SEEN, s.seen as u32);
            sb.put_u8(APMSG_STA_CONNECTED, u8::from(s.connected));
            sb.put_u32(APMSG_STA_LAST_CONNECTED, s.last_connected as u32);
            if s.has_connected_age {
                let capped = s.connected_age.min(i32::MAX as u32);
                sb.put_u32(APMSG_STA_CONNECTED_AGE, capped);
            }
            stas_buf.put_raw(0, sb.as_bytes());
        }
        nb.put_raw(APMSG_NODE_STAS, stas_buf.as_bytes());
        nodes_buf.put_raw(0, nb.as_bytes());
    }
    inner.put_raw(APMSG_NODES, nodes_buf.as_bytes());

    if let Some(ref hi) = msg.host_info {
        let hi_bytes = encode_blobmsg_from_json(hi);
        if !hi_bytes.is_empty() {
            inner.put_raw(APMSG_HOST_INFO, &hi_bytes);
        }
    }

    // Wrap inside outer `struct blob_attr` (id=0, total length in bytes)
    let payload = inner.into_bytes();
    let total_len = (4 + payload.len()) as u32;
    let pad_len = blob_pad4(total_len as usize);
    let mut wire = Vec::with_capacity(pad_len);
    wire.extend_from_slice(&(total_len & BLOB_ATTR_LEN_MASK).to_be_bytes());
    wire.extend_from_slice(&payload);
    wire.resize(pad_len, 0);
    wire
}

/// Decode an OpenWrt `usteer`-compatible `APMSG` UDP datagram.
pub fn decode_apmsg(pkt: &[u8]) -> Result<ApMsg, String> {
    if pkt.len() < 4 {
        return Err("truncated APMSG header".to_string());
    }
    let id_len = u32::from_be_bytes([pkt[0], pkt[1], pkt[2], pkt[3]]);
    let total_len = (id_len & BLOB_ATTR_LEN_MASK) as usize;
    if total_len < 4 || total_len > pkt.len() {
        return Err(format!(
            "invalid APMSG blob length {total_len} (pkt {})",
            pkt.len()
        ));
    }
    let inner = &pkt[4..total_len];

    let mut host_id: Option<u32> = None;
    let mut seq: Option<u32> = None;
    let mut nodes = Vec::new();
    let mut host_info = None;

    for attr in BlobAttrIter::new(inner) {
        if attr.extended {
            continue;
        }
        match attr.id {
            APMSG_ID => host_id = attr.as_u32(),
            APMSG_SEQ => seq = attr.as_u32(),
            APMSG_NODES => {
                for node_attr in BlobAttrIter::new(attr.data) {
                    if let Some(parsed) = decode_apmsg_node(node_attr.data) {
                        nodes.push(parsed);
                    }
                }
            }
            APMSG_HOST_INFO => {
                if let Ok(v) = decode_blobmsg_to_json(attr.data) {
                    host_info = Some(v);
                }
            }
            _ => {}
        }
    }

    let Some(host_id) = host_id else {
        return Err("APMSG missing APMSG_ID".to_string());
    };
    let Some(seq) = seq else {
        return Err("APMSG missing APMSG_SEQ".to_string());
    };
    Ok(ApMsg {
        host_id,
        seq,
        nodes,
        host_info,
    })
}

fn decode_apmsg_node(data: &[u8]) -> Option<ApMsgNode> {
    let mut name: Option<String> = None;
    let mut ssid = String::new();
    let mut bssid: Option<[u8; 6]> = None;
    let mut freq = 0u32;
    let mut channel = 0u32;
    let mut op_class = 0u32;
    let mut n_assoc = 0u32;
    let mut max_assoc = 0u32;
    let mut noise = 0i32;
    let mut load = 0u32;
    let mut rrm_nr = None;
    let mut stas = Vec::new();

    for attr in BlobAttrIter::new(data) {
        if attr.extended {
            continue;
        }
        match attr.id {
            APMSG_NODE_NAME => {
                name = attr.as_str().map(str::to_string);
            }
            APMSG_NODE_BSSID if attr.data.len() == 6 => {
                let mut m = [0u8; 6];
                m.copy_from_slice(attr.data);
                bssid = Some(m);
            }
            APMSG_NODE_FREQ => freq = attr.as_u32().unwrap_or(0),
            APMSG_NODE_N_ASSOC => n_assoc = attr.as_u32().unwrap_or(0),
            APMSG_NODE_NOISE => noise = attr.as_i32().unwrap_or(0),
            APMSG_NODE_LOAD => load = attr.as_u32().unwrap_or(0),
            APMSG_NODE_MAX_ASSOC => max_assoc = attr.as_u32().unwrap_or(0),
            APMSG_NODE_CHANNEL => channel = attr.as_u32().unwrap_or(0),
            APMSG_NODE_OP_CLASS => op_class = attr.as_u32().unwrap_or(0),
            APMSG_NODE_SSID => {
                if let Some(s) = attr.as_str() {
                    ssid = s.to_string();
                }
            }
            APMSG_NODE_RRM_NR => {
                if let Ok(JsonValue::Object(pairs)) = decode_blobmsg_to_json(attr.data) {
                    let strs: Vec<String> = pairs
                        .into_iter()
                        .filter_map(|(_, v)| v.as_str().map(str::to_string))
                        .collect();
                    if strs.len() >= 3 {
                        if ssid.is_empty() {
                            ssid = strs[1].clone();
                        }
                        rrm_nr = Some(RrmNeighborReport {
                            bssid_str: strs[0].clone(),
                            ssid: strs[1].clone(),
                            nr_hex: strs[2].clone(),
                        });
                    }
                }
            }
            APMSG_NODE_STAS => {
                for sa in BlobAttrIter::new(attr.data) {
                    if let Some(sta) = decode_apmsg_sta(sa.data) {
                        stas.push(sta);
                    }
                }
            }
            _ => {}
        }
    }

    Some(ApMsgNode {
        name: name?,
        ssid,
        bssid: bssid?,
        freq,
        channel,
        op_class,
        n_assoc,
        max_assoc,
        noise,
        load,
        rrm_nr,
        stas,
    })
}

fn decode_apmsg_sta(data: &[u8]) -> Option<ApMsgSta> {
    let mut addr: Option<[u8; 6]> = None;
    let mut signal: Option<i32> = None;
    let mut timeout: Option<i32> = None;
    let mut seen: Option<i32> = None;
    let mut connected: Option<bool> = None;
    let mut last_connected: Option<i32> = None;
    let mut connected_age = 0u32;
    let mut has_connected_age = false;

    for attr in BlobAttrIter::new(data) {
        if attr.extended {
            continue;
        }
        match attr.id {
            APMSG_STA_ADDR if attr.data.len() == 6 => {
                let mut m = [0u8; 6];
                m.copy_from_slice(attr.data);
                addr = Some(m);
            }
            APMSG_STA_SIGNAL => signal = attr.as_i32(),
            APMSG_STA_TIMEOUT => timeout = attr.as_i32(),
            APMSG_STA_SEEN => seen = attr.as_i32(),
            APMSG_STA_CONNECTED => connected = attr.as_u8().map(|b| b != 0),
            APMSG_STA_LAST_CONNECTED => last_connected = attr.as_i32(),
            APMSG_STA_CONNECTED_AGE => {
                if let Some(v) = attr.as_i32() {
                    if v >= 0 {
                        connected_age = v as u32;
                        has_connected_age = true;
                    }
                }
            }
            _ => {}
        }
    }

    Some(ApMsgSta {
        addr: addr?,
        signal: signal?,
        timeout: timeout?,
        seen: seen?,
        connected: connected?,
        last_connected: last_connected?,
        connected_age,
        has_connected_age,
    })
}

/// Build an outbound [`ApMsg`] snapshot from all enabled and usable local nodes in [`RoamEngine`].
pub fn build_local_apmsg(engine: &RoamEngine, host_id: u32, seq: u32, now_ms: u64) -> ApMsg {
    build_local_apmsg_with(engine, host_id, seq, now_ms, &|iface| {
        engine
            .local_nodes
            .values()
            .find(|n| n.iface == iface && n.ifindex > 0)
            .map(|n| n.ifindex as u32)
            .unwrap_or(0)
    })
}

/// Build an outbound [`ApMsg`] snapshot verifying [`LocalNode::link_usable`] against `live_ifindex_fn`.
pub fn build_local_apmsg_with<F>(
    engine: &RoamEngine,
    host_id: u32,
    seq: u32,
    now_ms: u64,
    live_ifindex_fn: &F,
) -> ApMsg
where
    F: Fn(&str) -> u32,
{
    let mut nodes = Vec::new();
    for (name, ln) in &engine.local_nodes {
        if ln.node.disabled
            || !ln.link_usable(
                now_ms,
                engine.config.local_sta_update,
                live_ifindex_fn(&ln.iface),
            )
        {
            continue;
        }
        let mut stas = Vec::new();
        for (mac, sta) in &engine.stas {
            let Some(si) = sta.nodes.get(name) else {
                continue;
            };
            let seen_ms = now_ms.saturating_sub(si.seen).min(i32::MAX as u64) as i32;
            let timeout = (engine.config.local_sta_timeout as i32).saturating_sub(seen_ms);
            let last_conn = now_ms
                .saturating_sub(si.last_connected)
                .min(i32::MAX as u64) as i32;
            let connected = si.connected == StaConnState::Connected;
            let (has_age, age) = if connected && si.connected_since > 0 && now_ms >= si.connected_since {
                let delta = (now_ms - si.connected_since).min(i32::MAX as u64) as u32;
                (true, delta)
            } else {
                (false, 0)
            };
            stas.push(ApMsgSta {
                addr: *mac,
                signal: si.signal,
                timeout,
                seen: seen_ms,
                connected,
                last_connected: last_conn,
                connected_age: age,
                has_connected_age: has_age,
            });
        }
        nodes.push(ApMsgNode {
            name: name.clone(),
            ssid: ln.node.ssid.clone(),
            bssid: ln.node.bssid,
            freq: ln.node.freq,
            channel: ln.node.channel,
            op_class: ln.node.op_class,
            n_assoc: ln.node.n_assoc,
            max_assoc: ln.node.max_assoc,
            noise: ln.node.noise,
            load: ln.node.load.max(0) as u32,
            rrm_nr: ln.node.rrm_nr.clone(),
            stas,
        });
    }

    let host_info = if engine.host_info.is_empty() {
        None
    } else {
        Some(JsonValue::Object(
            engine
                .host_info
                .iter()
                .map(|(k, v)| (k.clone(), v.clone()))
                .collect(),
        ))
    };

    ApMsg {
        host_id,
        seq,
        nodes,
        host_info,
    }
}

/// Event returned for each newly connected remote STA eligible for 3-factor FDB stale eviction.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RemoteEvictCandidate {
    pub sta_mac: [u8; 6],
    pub remote_ssid: String,
    pub remote_bssid: [u8; 6],
    pub remote_connected_age: u32,
}

/// Ingest a decoded peer [`ApMsg`] into [`RoamEngine`], returning any remote STA events
/// eligible for 3-factor stale-STA FDB eviction (`connected && has_connected_age && age < 15_000`).
pub fn ingest_remote_apmsg(
    engine: &mut RoamEngine,
    src_addr: IpAddr,
    local_host_id: u32,
    msg: &ApMsg,
    now_ms: u64,
) -> Vec<RemoteEvictCandidate> {
    if msg.host_id == local_host_id {
        return Vec::new();
    }
    let host_str = src_addr.to_string();
    let mut evict_cands = Vec::new();

    for rn_msg in &msg.nodes {
        let key = format!("{host_str}#{}", rn_msg.name);
        let rn = engine
            .remote_nodes
            .entry(key.clone())
            .or_insert_with(|| RemoteNode {
                host_addr: host_str.clone(),
                host_id: msg.host_id,
                last_seen_ms: now_ms,
                node: NodeCommon {
                    name: key.clone(),
                    ..Default::default()
                },
            });
        rn.host_id = msg.host_id;
        rn.last_seen_ms = now_ms;
        rn.node.ssid = rn_msg.ssid.clone();
        rn.node.bssid = rn_msg.bssid;
        rn.node.freq = rn_msg.freq;
        rn.node.channel = rn_msg.channel;
        rn.node.op_class = rn_msg.op_class;
        rn.node.n_assoc = rn_msg.n_assoc;
        rn.node.max_assoc = rn_msg.max_assoc;
        rn.node.noise = rn_msg.noise;
        rn.node.load = rn_msg.load as i32;
        rn.node.rrm_nr = rn_msg.rrm_nr.clone();

        for s in &rn_msg.stas {
            let si = engine.sta_info_mut(s.addr, &key, false);
            si.signal = s.signal;
            si.seen = now_ms.saturating_sub(s.seen.max(0) as u64);
            si.last_connected = now_ms.saturating_sub(s.last_connected.max(0) as u64);
            si.connected = if s.connected {
                StaConnState::Connected
            } else {
                StaConnState::NotConnected
            };
            si.remote_connected_age = s.connected_age;
            si.has_remote_connected_age = s.has_connected_age;

            if engine.config.fdb_evict_enabled
                && s.connected
                && s.has_connected_age
                && s.connected_age < 15_000
            {
                evict_cands.push(RemoteEvictCandidate {
                    sta_mac: s.addr,
                    remote_ssid: rn_msg.ssid.clone(),
                    remote_bssid: rn_msg.bssid,
                    remote_connected_age: s.connected_age,
                });
            }
        }
    }

    evict_cands
}

/// Prune remote nodes that have exceeded `remote_node_timeout * remote_update_interval`.
pub fn prune_expired_remote_nodes(engine: &mut RoamEngine, now_ms: u64) -> usize {
    let ttl_ms = (engine.config.remote_node_timeout.max(1) as u64)
        .saturating_mul(engine.config.remote_update_interval.max(1000) as u64);
    let before = engine.remote_nodes.len();
    let expired: Vec<String> = engine
        .remote_nodes
        .iter()
        .filter(|(_, rn)| now_ms.saturating_sub(rn.last_seen_ms) > ttl_ms)
        .map(|(k, _)| k.clone())
        .collect();
    for k in &expired {
        engine.remote_nodes.remove(k);
        for sta in engine.stas.values_mut() {
            sta.nodes.remove(k);
            sta.measurements.remove(k);
        }
    }
    before - engine.remote_nodes.len()
}

/// Compute directed IPv4 broadcast address for an interface address and prefix length.
pub fn compute_directed_broadcast_v4(addr: Ipv4Addr, prefix_len: u8) -> Option<Ipv4Addr> {
    if prefix_len >= 31 {
        return None;
    }
    let mask = if prefix_len == 0 {
        0u32
    } else {
        !0u32 << (32 - prefix_len)
    };
    Some(Ipv4Addr::from(u32::from(addr) | !mask))
}

/// Resolve `(local_ipv4, directed_broadcast_ipv4)` for `ifname` from netlink link & addr dumps.
pub fn resolve_iface_ipv4_subnet(
    ifname: &str,
    links: &[LinkInfo],
    addrs: &[AddrInfo],
) -> Option<(Ipv4Addr, Ipv4Addr)> {
    let ifidx = links.iter().find(|l| l.name == ifname)?.ifindex as u32;
    for a in addrs {
        if a.ifindex != ifidx || a.family != 2 {
            continue;
        }
        if let IpAddrKind::V4(v4) = a.addr {
            if v4.is_loopback() || v4.is_link_local() {
                continue;
            }
            if let Some(bcast) = compute_directed_broadcast_v4(v4, a.prefix_len) {
                return Some((v4, bcast));
            }
        }
    }
    None
}

#[cfg(target_os = "linux")]
fn probe_iface_ipv4_subnet(ifname: &str) -> Option<(Ipv4Addr, Ipv4Addr)> {
    let mut nl = RtNetlinkSocket::open().ok()?;
    let links = nl.dump_links().ok()?;
    let addrs = nl.dump_addrs(AF_INET as u8).ok()?;
    resolve_iface_ipv4_subnet(ifname, &links, &addrs)
}

#[cfg(target_os = "linux")]
fn bind_socket_to_iface(fd: RawFd, dev: &str) -> io::Result<()> {
    if dev.is_empty() || dev.len() >= 16 || dev.contains('\0') {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("invalid peer_sync interface '{dev}'"),
        ));
    }
    let c = CString::new(dev).map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, dev))?;
    let rc = unsafe {
        setsockopt(
            fd,
            SOL_SOCKET,
            SO_BINDTODEVICE,
            c.as_ptr() as *const c_void,
            (dev.len() + 1) as socklen_t,
        )
    };
    if rc != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// Refresh interval for cached LAN bridge IPv4 directed broadcast address.
const V4_SUBNET_REFRESH_MS: u64 = 15_000;

/// Non-blocking UDP port `16720` LAN peer sync socket.
pub struct PeerSyncSocket {
    sock: UdpSocket,
    host_id: u32,
    seq: u32,
    ipv6: bool,
    iface: Option<String>,
    local_v4: Option<Ipv4Addr>,
    bcast_v4: Option<Ipv4Addr>,
    last_v4_probe_ms: Option<u64>,
}

static PEER_HOST_NONCE: AtomicU32 = AtomicU32::new(1);

impl PeerSyncSocket {
    pub fn bind(ipv6: bool, port: u16) -> io::Result<Self> {
        Self::bind_on_iface(ipv6, port, None)
    }

    pub fn bind_on_iface(ipv6: bool, port: u16, iface: Option<&str>) -> io::Result<Self> {
        let bind_addr = if ipv6 {
            SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), port)
        } else {
            SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), port)
        };
        let sock = UdpSocket::bind(bind_addr)?;
        sock.set_nonblocking(true)?;

        #[cfg_attr(not(target_os = "linux"), allow(unused_mut))]
        let mut local_v4 = None;
        #[cfg_attr(not(target_os = "linux"), allow(unused_mut))]
        let mut bcast_v4 = None;
        let bound_iface = iface.filter(|s| !s.is_empty()).map(str::to_string);

        #[cfg(target_os = "linux")]
        if let Some(ref dev) = bound_iface {
            bind_socket_to_iface(sock.as_raw_fd(), dev)?;
            if ipv6 {
                let idx = ifname_to_index(dev);
                if idx > 0 {
                    let idx_val = idx as std::os::raw::c_int;
                    unsafe {
                        let _ = setsockopt(
                            sock.as_raw_fd(),
                            IPPROTO_IPV6,
                            IPV6_MULTICAST_IF,
                            &idx_val as *const _ as *const c_void,
                            std::mem::size_of::<std::os::raw::c_int>() as socklen_t,
                        );
                    }
                }
            } else {
                let _ = sock.set_broadcast(true);
                if let Some((local_ip, bcast)) = probe_iface_ipv4_subnet(dev) {
                    local_v4 = Some(local_ip);
                    bcast_v4 = Some(bcast);
                    let _ = sock.join_multicast_v4(&USTEER_MCAST_V4, &local_ip);
                    let octets = local_ip.octets();
                    unsafe {
                        let _ = setsockopt(
                            sock.as_raw_fd(),
                            0, // IPPROTO_IP
                            IP_MULTICAST_IF,
                            octets.as_ptr() as *const c_void,
                            octets.len() as socklen_t,
                        );
                    }
                }
            }
        }

        if bound_iface.is_none() && !ipv6 {
            let _ = sock.set_broadcast(true);
            let _ = sock.join_multicast_v4(&USTEER_MCAST_V4, &Ipv4Addr::UNSPECIFIED);
        } else if !ipv6 && !cfg!(target_os = "linux") {
            let _ = sock.set_broadcast(true);
        }

        let pid = std::process::id();
        let nonce = PEER_HOST_NONCE.fetch_add(1, Ordering::Relaxed);
        let host_id = (pid ^ (ferro_sys::libc_ffi::monotonic_ms() as u32) ^ nonce.wrapping_mul(0x9e37_79b9)).max(1);
        Ok(Self {
            sock,
            host_id,
            seq: 1,
            ipv6,
            iface: bound_iface,
            local_v4,
            bcast_v4,
            last_v4_probe_ms: None,
        })
    }

    pub fn host_id(&self) -> u32 {
        self.host_id
    }

    pub fn local_addr(&self) -> io::Result<SocketAddr> {
        self.sock.local_addr()
    }

    pub fn broadcast_target_v4(&self) -> Ipv4Addr {
        self.bcast_v4.unwrap_or(USTEER_BCAST_V4)
    }

    pub fn bound_iface(&self) -> Option<&str> {
        self.iface.as_deref()
    }

    pub fn refresh_v4_subnet_with<F>(&mut self, now_ms: u64, force: bool, probe_fn: F) -> bool
    where
        F: FnOnce(&str) -> Option<(Ipv4Addr, Ipv4Addr)>,
    {
        if self.ipv6 {
            return false;
        }
        let Some(ref dev) = self.iface else {
            return false;
        };
        let due = force
            || self.bcast_v4.is_none()
            || self.last_v4_probe_ms.map_or(true, |t| {
                now_ms.saturating_sub(t) >= V4_SUBNET_REFRESH_MS
            });
        if !due {
            return false;
        }
        self.last_v4_probe_ms = Some(now_ms);
        let probed = probe_fn(dev);
        match probed {
            Some((local_ip, bcast)) => {
                let changed = self.local_v4 != Some(local_ip) || self.bcast_v4 != Some(bcast);
                if changed {
                    #[cfg(target_os = "linux")]
                    {
                        if let Some(old_ip) = self.local_v4 {
                            if old_ip != local_ip {
                                let _ = self.sock.leave_multicast_v4(&USTEER_MCAST_V4, &old_ip);
                            }
                        }
                        let _ = self.sock.join_multicast_v4(&USTEER_MCAST_V4, &local_ip);
                        let octets = local_ip.octets();
                        unsafe {
                            let _ = setsockopt(
                                self.sock.as_raw_fd(),
                                0,
                                IP_MULTICAST_IF,
                                octets.as_ptr() as *const c_void,
                                octets.len() as socklen_t,
                            );
                        }
                    }
                    self.local_v4 = Some(local_ip);
                    self.bcast_v4 = Some(bcast);
                }
                changed
            }
            None => {
                let changed = self.local_v4.is_some() || self.bcast_v4.is_some();
                if changed {
                    #[cfg(target_os = "linux")]
                    if let Some(old_ip) = self.local_v4 {
                        let _ = self.sock.leave_multicast_v4(&USTEER_MCAST_V4, &old_ip);
                    }
                    self.local_v4 = None;
                    self.bcast_v4 = None;
                }
                changed
            }
        }
    }

    pub fn broadcast_local(&mut self, engine: &RoamEngine, now_ms: u64) -> io::Result<usize> {
        let seq = self.seq;
        self.seq = self.seq.wrapping_add(1).max(1);
        let msg = build_local_apmsg_with(engine, self.host_id, seq, now_ms, &ifname_to_index);
        let wire = encode_apmsg(&msg);
        #[cfg(target_os = "linux")]
        {
            self.refresh_v4_subnet_with(now_ms, false, probe_iface_ipv4_subnet);
        }
        let dst = if self.ipv6 {
            SocketAddr::new(IpAddr::V6(USTEER_MCAST_V6), USTEER_PEER_PORT)
        } else {
            SocketAddr::new(IpAddr::V4(self.broadcast_target_v4()), USTEER_PEER_PORT)
        };
        let res = self.sock.send_to(&wire, dst);
        #[cfg(target_os = "linux")]
        if res.is_err() && !self.ipv6 && self.iface.is_some() {
            if self.refresh_v4_subnet_with(now_ms, true, probe_iface_ipv4_subnet) {
                let retry_dst =
                    SocketAddr::new(IpAddr::V4(self.broadcast_target_v4()), USTEER_PEER_PORT);
                return self.sock.send_to(&wire, retry_dst);
            }
        }
        res
    }

    pub fn send_to(&mut self, engine: &RoamEngine, dst: SocketAddr, now_ms: u64) -> io::Result<usize> {
        let seq = self.seq;
        self.seq = self.seq.wrapping_add(1).max(1);
        let msg = build_local_apmsg(engine, self.host_id, seq, now_ms);
        let wire = encode_apmsg(&msg);
        self.sock.send_to(&wire, dst)
    }

    /// Drain all currently buffered UDP datagrams from peers without blocking.
    pub fn drain_incoming(&self) -> Vec<(SocketAddr, ApMsg)> {
        let mut out = Vec::new();
        let mut buf = [0u8; 8192];
        loop {
            match self.sock.recv_from(&mut buf) {
                Ok((n, src)) if n >= 4 => {
                    if let Ok(msg) = decode_apmsg(&buf[..n]) {
                        if msg.host_id != self.host_id {
                            out.push((src, msg));
                        }
                    }
                }
                Ok(_) => break,
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
                Err(_) => break,
            }
        }
        out
    }
}

impl AsRawFd for PeerSyncSocket {
    fn as_raw_fd(&self) -> RawFd {
        self.sock.as_raw_fd()
    }
}

#[allow(dead_code)]
pub fn local_node_ifindexes(engine: &RoamEngine) -> Vec<i32> {
    engine
        .local_nodes
        .values()
        .filter_map(|ln: &LocalNode| (ln.ifindex > 0).then_some(ln.ifindex))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn peer_sync_socket_refreshes_directed_broadcast_on_ip_or_prefix_change() {
        let mut ps = PeerSyncSocket::bind(false, 0).unwrap();
        ps.iface = Some("br-lan".to_string());
        assert_eq!(ps.broadcast_target_v4(), USTEER_BCAST_V4);

        // 1. Initial probe binds 192.168.1.1/24 -> 192.168.1.255
        let changed1 = ps.refresh_v4_subnet_with(1_000, false, |dev| {
            assert_eq!(dev, "br-lan");
            Some((Ipv4Addr::new(192, 168, 1, 1), Ipv4Addr::new(192, 168, 1, 255)))
        });
        assert!(changed1);
        assert_eq!(ps.broadcast_target_v4(), Ipv4Addr::new(192, 168, 1, 255));

        // 2. Before refresh interval elapses (without force), probe is throttled
        let changed_early = ps.refresh_v4_subnet_with(10_000, false, |_| {
            panic!("should not re-probe before V4_SUBNET_REFRESH_MS");
        });
        assert!(!changed_early);
        assert_eq!(ps.broadcast_target_v4(), Ipv4Addr::new(192, 168, 1, 255));

        // 3. After refresh interval elapses and bridge IP/prefix changes (10.0.0.1/16 -> 10.0.255.255),
        //    bcast_v4 MUST update instead of staying frozen forever!
        let changed2 = ps.refresh_v4_subnet_with(20_000, false, |_| {
            Some((Ipv4Addr::new(10, 0, 0, 1), Ipv4Addr::new(10, 0, 255, 255)))
        });
        assert!(changed2);
        assert_eq!(ps.broadcast_target_v4(), Ipv4Addr::new(10, 0, 255, 255));

        // 4. Prefix-only change on same IP (10.0.0.1/24 -> 10.0.0.255) also updates on periodic refresh
        let changed3 = ps.refresh_v4_subnet_with(40_000, false, |_| {
            Some((Ipv4Addr::new(10, 0, 0, 1), Ipv4Addr::new(10, 0, 0, 255)))
        });
        assert!(changed3);
        assert_eq!(ps.broadcast_target_v4(), Ipv4Addr::new(10, 0, 0, 255));

        // 5. Force refresh when IP is temporarily removed falls back to 255.255.255.255
        let changed4 = ps.refresh_v4_subnet_with(41_000, true, |_| None);
        assert!(changed4);
        assert_eq!(ps.broadcast_target_v4(), USTEER_BCAST_V4);
    }
}
