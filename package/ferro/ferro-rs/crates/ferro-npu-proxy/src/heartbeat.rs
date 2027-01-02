// SPDX-License-Identifier: GPL-2.0-only
//! Authenticated 80-byte UDP control-plane heartbeat (`"FNPU"` v1) between
//! `ferro-npu-proxy` (router) and `ferro-vps-agent` (VPS) for zero-downtime
//! PPPoE / CGNAT endpoint roaming and bidirectional health probing.
//!
//! Wire format (80 bytes, network byte order / big-endian):
//! - `[0..4]`   magic `"FNPU"` (`0x464e5055`)
//! - `[4]`      version = `1`
//! - `[5]`      op: `1` = UPDATE, `2` = PING, `0x81` = ACK_OK, `0x82` = ACK_ERR
//! - `[6]`      carrier: `1` = FOU, `2` = GUE, `3` = IP6TNL
//! - `[7]`      flags: bit 0 = `client_ip` holds IPv6, bit 1 = `client_ip` holds IPv4-mapped
//! - `[8..12]`  `tunnel_id` (u32)
//! - `[12..14]` `data_port` (u16; router local FOU/GUE UDP sport, 0 = auto-observed)
//! - `[14..16]` reserved (0)
//! - `[16..24]` `timestamp_sec` (u64 Unix epoch seconds, anti-replay ±60s)
//! - `[24..32]` `nonce` (u64 random per request, echoed in ACK)
//! - `[32..48]` `client_ip` (16B: IPv6 octets if bit0, `::ffff:a.b.c.d` if bit1, else zeros)
//! - `[48..80]` `HMAC-SHA256(psk, packet[0..48])` (32B)

use std::fs::File;
use std::io::Read;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, UdpSocket};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use ferro_common::sha256::Sha256;

use crate::config::{sec_udp_uses_ipv6_outer, CarrierMode, NpuProxyConfig};

pub const WIRE_MAGIC: [u8; 4] = *b"FNPU";
pub const WIRE_VERSION: u8 = 1;
pub const WIRE_LEN: usize = 80;
pub const SIGNED_PREFIX_LEN: usize = 48;

pub const OP_UPDATE: u8 = 1;
pub const OP_PING: u8 = 2;
pub const OP_ACK_OK: u8 = 0x81;
pub const OP_ACK_ERR: u8 = 0x82;

pub const FLAG_CLIENT_V6: u8 = 1 << 0;
pub const FLAG_CLIENT_V4: u8 = 1 << 1;
/// Instructs `ferro-vps-agent` to use the NAT/CGNAT-observed UDP source port (`obs_port`)
/// as `encap-dport` (set when heartbeat is transmitted directly from `local_udp_port`).
pub const FLAG_USE_OBS_PORT: u8 = 1 << 2;

pub const ANTI_REPLAY_WINDOW_SEC: u64 = 60;

/// Compute RFC 2104 HMAC-SHA256 using `ferro_common::sha256::Sha256`.
pub fn hmac_sha256(key: &[u8], msg: &[u8]) -> [u8; 32] {
    let mut k_block = [0u8; 64];
    if key.len() > 64 {
        let mut h = Sha256::new();
        h.update(key);
        k_block[..32].copy_from_slice(&h.finalize());
    } else {
        k_block[..key.len()].copy_from_slice(key);
    }

    let mut ipad = [0x36u8; 64];
    let mut opad = [0x5cu8; 64];
    for i in 0..64 {
        ipad[i] ^= k_block[i];
        opad[i] ^= k_block[i];
    }

    let mut inner = Sha256::new();
    inner.update(&ipad);
    inner.update(msg);
    let inner_digest = inner.finalize();

    let mut outer = Sha256::new();
    outer.update(&opad);
    outer.update(&inner_digest);
    outer.finalize()
}

/// Constant-time 32-byte equality check.
pub fn ct_eq_32(a: &[u8; 32], b: &[u8; 32]) -> bool {
    let mut diff = 0u8;
    for i in 0..32 {
        diff |= a[i] ^ b[i];
    }
    diff == 0
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HeartbeatPacket {
    pub op: u8,
    pub carrier: CarrierMode,
    pub flags: u8,
    pub tunnel_id: u32,
    pub data_port: u16,
    pub timestamp_sec: u64,
    pub nonce: u64,
    pub client_ip: Option<IpAddr>,
}

impl HeartbeatPacket {
    /// Encode and HMAC-SHA256 sign into a fixed 80-byte datagram.
    pub fn encode_signed(&self, psk: &[u8]) -> [u8; WIRE_LEN] {
        let mut buf = [0u8; WIRE_LEN];
        buf[0..4].copy_from_slice(&WIRE_MAGIC);
        buf[4] = WIRE_VERSION;
        buf[5] = self.op;
        buf[6] = self.carrier.wire_code();
        let mut flags = self.flags & !(FLAG_CLIENT_V6 | FLAG_CLIENT_V4);
        match self.client_ip {
            Some(IpAddr::V6(v6)) => {
                flags |= FLAG_CLIENT_V6;
                buf[32..48].copy_from_slice(&v6.octets());
            }
            Some(IpAddr::V4(v4)) => {
                flags |= FLAG_CLIENT_V4;
                buf[42] = 0xff;
                buf[43] = 0xff;
                buf[44..48].copy_from_slice(&v4.octets());
            }
            None => {}
        }
        buf[7] = flags;
        buf[8..12].copy_from_slice(&self.tunnel_id.to_be_bytes());
        buf[12..14].copy_from_slice(&self.data_port.to_be_bytes());
        buf[16..24].copy_from_slice(&self.timestamp_sec.to_be_bytes());
        buf[24..32].copy_from_slice(&self.nonce.to_be_bytes());
        let mac = hmac_sha256(psk, &buf[0..SIGNED_PREFIX_LEN]);
        buf[48..80].copy_from_slice(&mac);
        buf
    }

    /// Decode and authenticate an 80-byte datagram with HMAC + timestamp skew check.
    pub fn decode_verified(
        raw: &[u8],
        psk: &[u8],
        now_sec: u64,
        max_skew_sec: u64,
    ) -> Result<Self, String> {
        if raw.len() != WIRE_LEN {
            return Err(format!("invalid heartbeat length {}", raw.len()));
        }
        if raw[0..4] != WIRE_MAGIC {
            return Err("bad heartbeat magic".to_string());
        }
        if raw[4] != WIRE_VERSION {
            return Err(format!("unsupported heartbeat version {}", raw[4]));
        }
        let expected_mac = hmac_sha256(psk, &raw[0..SIGNED_PREFIX_LEN]);
        let mut got_mac = [0u8; 32];
        got_mac.copy_from_slice(&raw[48..80]);
        if !ct_eq_32(&expected_mac, &got_mac) {
            return Err("heartbeat HMAC verification failed".to_string());
        }

        let op = raw[5];
        let carrier = CarrierMode::from_wire_code(raw[6])
            .ok_or_else(|| format!("unknown carrier code {}", raw[6]))?;
        let flags = raw[7];
        let tunnel_id = u32::from_be_bytes([raw[8], raw[9], raw[10], raw[11]]);
        let data_port = u16::from_be_bytes([raw[12], raw[13]]);
        let timestamp_sec = u64::from_be_bytes([
            raw[16], raw[17], raw[18], raw[19], raw[20], raw[21], raw[22], raw[23],
        ]);
        let nonce = u64::from_be_bytes([
            raw[24], raw[25], raw[26], raw[27], raw[28], raw[29], raw[30], raw[31],
        ]);

        if max_skew_sec > 0 {
            let delta = now_sec.abs_diff(timestamp_sec);
            if delta > max_skew_sec {
                return Err(format!(
                    "heartbeat timestamp outside ±{max_skew_sec}s window (delta={delta}s)"
                ));
            }
        }

        let client_ip = if (flags & FLAG_CLIENT_V6) != 0 {
            let mut octs = [0u8; 16];
            octs.copy_from_slice(&raw[32..48]);
            Some(IpAddr::V6(Ipv6Addr::from(octs)))
        } else if (flags & FLAG_CLIENT_V4) != 0 {
            Some(IpAddr::V4(Ipv4Addr::new(
                raw[44], raw[45], raw[46], raw[47],
            )))
        } else {
            None
        };

        Ok(Self {
            op,
            carrier,
            flags,
            tunnel_id,
            data_port,
            timestamp_sec,
            nonce,
            client_ip,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HeartbeatAck {
    pub rtt_ms: u64,
    pub observed_ip: Option<IpAddr>,
    pub observed_port: u16,
    pub timestamp_sec: u64,
}

pub fn unix_now_sec() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn random_nonce() -> u64 {
    let mut b = [0u8; 8];
    if let Ok(mut f) = File::open("/dev/urandom") {
        if f.read_exact(&mut b).is_ok() {
            return u64::from_be_bytes(b);
        }
    }
    ferro_sys::libc_ffi::monotonic_ns() ^ (unix_now_sec().wrapping_mul(0x9e37_79b9_7f4a_7c15))
}

/// Resolve the target VPS control-plane `SocketAddr` for `cfg`.
pub fn resolve_ctrl_target(cfg: &NpuProxyConfig) -> Result<SocketAddr, String> {
    match cfg.carrier {
        CarrierMode::Ip6Tnl => {
            if let Some(v6_s) = cfg.server_v6.as_deref().filter(|s| !s.trim().is_empty()) {
                let ip: Ipv6Addr = v6_s
                    .trim()
                    .parse()
                    .map_err(|_| format!("invalid server_v6 '{v6_s}'"))?;
                return Ok(SocketAddr::new(IpAddr::V6(ip), cfg.ctrl_port));
            }
            if let Some(v4_s) = cfg.server_v4.as_deref().filter(|s| !s.trim().is_empty()) {
                let ip: Ipv4Addr = v4_s
                    .trim()
                    .parse()
                    .map_err(|_| format!("invalid server_v4 '{v4_s}'"))?;
                return Ok(SocketAddr::new(IpAddr::V4(ip), cfg.ctrl_port));
            }
        }
        CarrierMode::Fou | CarrierMode::Gue => {
            if let Some(v4_s) = cfg.server_v4.as_deref().filter(|s| !s.trim().is_empty()) {
                let ip: Ipv4Addr = v4_s
                    .trim()
                    .parse()
                    .map_err(|_| format!("invalid server_v4 '{v4_s}'"))?;
                return Ok(SocketAddr::new(IpAddr::V4(ip), cfg.ctrl_port));
            }
            if let Some(v6_s) = cfg.server_v6.as_deref().filter(|s| !s.trim().is_empty()) {
                let ip: Ipv6Addr = v6_s
                    .trim()
                    .parse()
                    .map_err(|_| format!("invalid server_v6 '{v6_s}'"))?;
                return Ok(SocketAddr::new(IpAddr::V6(ip), cfg.ctrl_port));
            }
        }
        CarrierMode::SecUdp => {
            if sec_udp_uses_ipv6_outer(cfg) {
                if let Some(v6_s) = cfg.server_v6.as_deref().filter(|s| !s.trim().is_empty()) {
                    let ip: Ipv6Addr = v6_s
                        .trim()
                        .parse()
                        .map_err(|_| format!("invalid server_v6 '{v6_s}'"))?;
                    return Ok(SocketAddr::new(IpAddr::V6(ip), cfg.ctrl_port));
                }
            }
            if let Some(v4_s) = cfg.server_v4.as_deref().filter(|s| !s.trim().is_empty()) {
                let ip: Ipv4Addr = v4_s
                    .trim()
                    .parse()
                    .map_err(|_| format!("invalid server_v4 '{v4_s}'"))?;
                return Ok(SocketAddr::new(IpAddr::V4(ip), cfg.ctrl_port));
            }
            if let Some(v6_s) = cfg.server_v6.as_deref().filter(|s| !s.trim().is_empty()) {
                let ip: Ipv6Addr = v6_s
                    .trim()
                    .parse()
                    .map_err(|_| format!("invalid server_v6 '{v6_s}'"))?;
                return Ok(SocketAddr::new(IpAddr::V6(ip), cfg.ctrl_port));
            }
        }
    }
    Err("no VPS server address configured for control heartbeat".to_string())
}

/// Send one HMAC-SHA256 authenticated UDP heartbeat (`OP_UPDATE` or `OP_PING`) to `ferro-vps-agent`
/// and verify the signed `OP_ACK_OK` reply + matching nonce.
///
/// CGNAT port-remapping support:
/// - For `Fou`/`Gue`, first tries binding `local_udp_port` directly (succeeds before `ip fou add`
///   or whenever the local data port is free); if bound, sends `data_port = 0` + `FLAG_USE_OBS_PORT`
///   so `ferro-vps-agent` learns the exact CGNAT-translated external UDP port `P_ext`.
/// - If `local_udp_port` is already held by kernel `fou` (`EADDRINUSE`), binds ephemeral port `0`
///   and sends `cached_nat_port` (if previously learned) or `cfg.local_udp_port`.
pub fn send_heartbeat_udp(
    cfg: &NpuProxyConfig,
    op: u8,
    local_ip: Option<IpAddr>,
    timeout_ms: u64,
) -> Result<HeartbeatAck, String> {
    send_heartbeat_udp_with_nat_port(cfg, op, local_ip, None, timeout_ms)
}

pub fn send_heartbeat_udp_with_nat_port(
    cfg: &NpuProxyConfig,
    op: u8,
    local_ip: Option<IpAddr>,
    cached_nat_port: Option<u16>,
    timeout_ms: u64,
) -> Result<HeartbeatAck, String> {
    if cfg.psk.is_empty() {
        return Err("PSK is required for authenticated VPS heartbeat".to_string());
    }
    let target = resolve_ctrl_target(cfg)?;
    let mut bound_is_data_port = false;
    let sock = match (cfg.carrier, target) {
        (CarrierMode::Fou | CarrierMode::Gue | CarrierMode::SecUdp, SocketAddr::V4(_)) => {
            let bind_ip = match local_ip {
                Some(IpAddr::V4(v4)) => v4,
                _ => Ipv4Addr::UNSPECIFIED,
            };
            let data_bind = SocketAddr::new(IpAddr::V4(bind_ip), cfg.local_udp_port);
            match UdpSocket::bind(data_bind) {
                Ok(s) => {
                    bound_is_data_port = true;
                    s
                }
                Err(_) => UdpSocket::bind(SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0))
                    .map_err(|e| format!("failed binding UDP heartbeat socket: {e}"))?,
            }
        }
        (_, SocketAddr::V4(_)) => {
            UdpSocket::bind(SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0))
                .map_err(|e| format!("failed binding UDP heartbeat socket: {e}"))?
        }
        (_, SocketAddr::V6(_)) => {
            UdpSocket::bind(SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0))
                .map_err(|e| format!("failed binding UDP heartbeat socket: {e}"))?
        }
    };
    sock.set_read_timeout(Some(Duration::from_millis(timeout_ms.max(200))))
        .map_err(|e| format!("failed setting UDP read timeout: {e}"))?;
    sock.set_write_timeout(Some(Duration::from_millis(timeout_ms.max(200))))
        .map_err(|e| format!("failed setting UDP write timeout: {e}"))?;

    let now_sec = unix_now_sec();
    let nonce = random_nonce();
    let (data_port, extra_flags) = match cfg.carrier {
        CarrierMode::Fou | CarrierMode::Gue | CarrierMode::SecUdp => {
            if bound_is_data_port {
                (0u16, FLAG_USE_OBS_PORT)
            } else {
                let p = cached_nat_port
                    .filter(|&p| p > 0)
                    .unwrap_or(cfg.local_udp_port);
                (p, 0u8)
            }
        }
        CarrierMode::Ip6Tnl => (0u16, 0u8),
    };
    let pkt = HeartbeatPacket {
        op,
        carrier: cfg.carrier,
        flags: extra_flags,
        tunnel_id: cfg.tunnel_id,
        data_port,
        timestamp_sec: now_sec,
        nonce,
        client_ip: local_ip,
    };
    let wire = pkt.encode_signed(cfg.psk.as_bytes());
    let start = Instant::now();
    sock.send_to(&wire, target)
        .map_err(|e| format!("failed sending UDP heartbeat to {target}: {e}"))?;

    let mut resp = [0u8; 128];
    let (n, _peer) = sock
        .recv_from(&mut resp)
        .map_err(|e| format!("VPS heartbeat timeout/error from {target}: {e}"))?;
    let rtt_ms = start.elapsed().as_millis() as u64;

    let ack = HeartbeatPacket::decode_verified(
        &resp[..n],
        cfg.psk.as_bytes(),
        unix_now_sec(),
        ANTI_REPLAY_WINDOW_SEC,
    )?;
    if ack.nonce != nonce {
        return Err("VPS heartbeat ACK nonce mismatch".to_string());
    }
    if ack.op != OP_ACK_OK {
        return Err(format!("VPS agent rejected heartbeat (op=0x{:02x})", ack.op));
    }
    let observed_port = if bound_is_data_port {
        ack.data_port
    } else {
        cached_nat_port
            .filter(|&p| p > 0)
            .unwrap_or(cfg.local_udp_port)
    };
    Ok(HeartbeatAck {
        rtt_ms,
        observed_ip: ack.client_ip,
        observed_port,
        timestamp_sec: ack.timestamp_sec,
    })
}
