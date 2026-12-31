// SPDX-License-Identifier: GPL-2.0-only
//! Flow 5-tuple normalization (IPv4 & IPv6), hardware VID key packing,
//! reply-key derivation, 9-port control-UDP exclusion (Patch 988), and
//! PON ingress VLAN rewrite admission (Patch 986).

use super::errno::{EAGAIN, EINVAL, EOPNOTSUPP, OK};
use super::hash_prim::crc32_fwd_be;

/// ZX279133 hardware fast-flow lookup key width in bytes.
pub const FAST_KEY_SIZE: usize = 16;

/// 12-bit 802.1Q VLAN identifier mask (`0..=4095`; valid VIDs `1..=4094`).
pub const VLAN_VID_MASK: u16 = 0x0fff;

/// Standard IP protocol numbers supported by NPPT fast-flow offload.
pub const IPPROTO_TCP: u8 = 6;
pub const IPPROTO_UDP: u8 = 17;

/// GPON/XGPON ONU operational state O5 (ready for OMCI flow lookup).
pub const PON_ONU_STATE_O5: u8 = 5;

/// Exact 9 control-plane UDP ports excluded from NPPT hardware offload (Patch 988):
/// DNS (53), DHCPv4 (67/68), NTP (123), DHCPv6 (546/547), SSDP (1900),
/// SIP (5060), and mDNS (5353). Explicitly preserves STUN (UDP/3478) and PPPoE.
pub const CTRL_UDP_EXCLUDED_PORTS: [u16; 9] = [
    53,   // DNS
    67,   // DHCPv4 server
    68,   // DHCPv4 client
    123,  // NTP
    546,  // DHCPv6 client
    547,  // DHCPv6 server
    1900, // SSDP
    5060, // SIP
    5353, // mDNS
];

/// Hardware flow port domain (`enum zx279133_flow_port`).
#[repr(u8)]
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum FlowPort {
    None = 0,
    Lan = 1,
    Wan = 2,
}

/// Hardware VLAN edit action (`enum zx_vlan_edit`).
#[repr(u8)]
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum FlowVlanEdit {
    None = 0,
    Pop = 1,
    Push = 2,
    Replace = 3,
}

/// VLAN match and rewrite descriptor attached to a flow direction.
#[repr(C)]
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct FlowVlanSpec {
    pub tagged: bool,
    pub edit: FlowVlanEdit,
    pub vid: u16,
    pub edit_tci: u16,
    pub _pad: u16,
}

impl FlowVlanSpec {
    pub const UNTAGGED: Self = Self {
        tagged: false,
        edit: FlowVlanEdit::None,
        vid: 0,
        edit_tci: 0,
        _pad: 0,
    };

    /// Computes the egress outer VID after applying VLAN edit actions,
    /// mirroring `zx279133_vlan_egress_vid()` (Patch 380).
    #[inline]
    pub const fn egress_vid(&self) -> u16 {
        match self.edit {
            FlowVlanEdit::Pop => 0,
            FlowVlanEdit::Push | FlowVlanEdit::Replace => self.edit_tci & VLAN_VID_MASK,
            FlowVlanEdit::None => {
                if self.tagged {
                    self.vid & VLAN_VID_MASK
                } else {
                    0
                }
            }
        }
    }

    /// Ingress VID as seen on the wire (`0` when untagged).
    #[inline]
    pub const fn ingress_vid(&self) -> u16 {
        if self.tagged {
            self.vid & VLAN_VID_MASK
        } else {
            0
        }
    }
}

/// Verifies symmetric wire-domain VLAN peering between upstream and downstream
/// flow callbacks (`zx279133_flow_vlan_peer_matches()`, Patch 380).
#[inline]
pub const fn flow_vlan_peer_matches(
    a: &FlowVlanSpec,
    b: &FlowVlanSpec,
    wan_vid_key: bool,
) -> bool {
    a.egress_vid() == b.ingress_vid() && (!wan_vid_key || b.egress_vid() == a.ingress_vid())
}

/// Normalized IPv4 5-tuple (IPs in network byte order; ports in host order).
#[repr(C)]
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct FlowTupleV4 {
    pub src_ip: [u8; 4],
    pub dst_ip: [u8; 4],
    pub src_port: u16,
    pub dst_port: u16,
    pub ip_proto: u8,
    pub _pad: [u8; 3],
}

/// Normalized IPv6 5-tuple (IPs in network byte order; ports in host order).
#[repr(C)]
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct FlowTupleV6 {
    pub src_ip: [u8; 16],
    pub dst_ip: [u8; 16],
    pub src_port: u16,
    pub dst_port: u16,
    pub ip_proto: u8,
    pub _pad: [u8; 3],
}

/// Unified normalized 5-tuple + ingress VID representation (`#[repr(C)]`).
/// For IPv4 (`!is_ipv6`), only `src_ip[0..4]` and `dst_ip[0..4]` are used
/// (bytes `4..16` are canonically zeroed by [`normalize_v4`]).
#[repr(C)]
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct NormalizedFlowTuple {
    pub src_ip: [u8; 16],
    pub dst_ip: [u8; 16],
    pub src_port: u16,
    pub dst_port: u16,
    pub vid: u16,
    pub ip_proto: u8,
    pub is_ipv6: bool,
    pub vlan_tagged: bool,
    pub _pad: [u8; 3],
}

#[inline]
const fn is_ipv4_invalid_unicast(ip: [u8; 4]) -> bool {
    // Reject 0.0.0.0/8 (zeronet), 127.0.0.0/8 (loopback), 224.0.0.0/4 (mcast),
    // and 255.255.255.255 (limited broadcast).
    ip[0] == 0
        || ip[0] == 127
        || (ip[0] & 0xf0) == 0xe0
        || (ip[0] == 255 && ip[1] == 255 && ip[2] == 255 && ip[3] == 255)
}

#[inline]
fn is_ipv6_invalid_unicast(ip: &[u8; 16]) -> bool {
    // Multicast ff00::/8
    if ip[0] == 0xff {
        return true;
    }
    // Unspecified :: or loopback ::1
    let mut prefix_zero = true;
    let mut i = 0;
    while i < 15 {
        if ip[i] != 0 {
            prefix_zero = false;
            break;
        }
        i += 1;
    }
    prefix_zero && (ip[15] == 0 || ip[15] == 1)
}

/// Validates and normalizes an IPv4 5-tuple + optional ingress VLAN tag.
pub fn normalize_v4(
    tuple: &FlowTupleV4,
    vlan_tagged: bool,
    vid: u16,
) -> Result<NormalizedFlowTuple, i32> {
    if tuple.ip_proto != IPPROTO_TCP && tuple.ip_proto != IPPROTO_UDP {
        return Err(EOPNOTSUPP);
    }
    if is_ipv4_invalid_unicast(tuple.src_ip) || is_ipv4_invalid_unicast(tuple.dst_ip) {
        return Err(EINVAL);
    }
    if is_flow_udp_excluded(tuple.ip_proto, tuple.src_port, tuple.dst_port) {
        return Err(EOPNOTSUPP);
    }
    let clean_vid = if vlan_tagged {
        let v = vid & VLAN_VID_MASK;
        if v == 0 || v == VLAN_VID_MASK {
            return Err(EINVAL);
        }
        v
    } else {
        0
    };
    let mut src_ip = [0u8; 16];
    let mut dst_ip = [0u8; 16];
    src_ip[0..4].copy_from_slice(&tuple.src_ip);
    dst_ip[0..4].copy_from_slice(&tuple.dst_ip);
    Ok(NormalizedFlowTuple {
        src_ip,
        dst_ip,
        src_port: tuple.src_port,
        dst_port: tuple.dst_port,
        vid: clean_vid,
        ip_proto: tuple.ip_proto,
        is_ipv6: false,
        vlan_tagged,
        _pad: [0; 3],
    })
}

/// Validates and normalizes an IPv6 5-tuple + optional ingress VLAN tag.
pub fn normalize_v6(
    tuple: &FlowTupleV6,
    vlan_tagged: bool,
    vid: u16,
) -> Result<NormalizedFlowTuple, i32> {
    if tuple.ip_proto != IPPROTO_TCP && tuple.ip_proto != IPPROTO_UDP {
        return Err(EOPNOTSUPP);
    }
    if is_ipv6_invalid_unicast(&tuple.src_ip) || is_ipv6_invalid_unicast(&tuple.dst_ip) {
        return Err(EINVAL);
    }
    if is_flow_udp_excluded(tuple.ip_proto, tuple.src_port, tuple.dst_port) {
        return Err(EOPNOTSUPP);
    }
    let clean_vid = if vlan_tagged {
        let v = vid & VLAN_VID_MASK;
        if v == 0 || v == VLAN_VID_MASK {
            return Err(EINVAL);
        }
        v
    } else {
        0
    };
    Ok(NormalizedFlowTuple {
        src_ip: tuple.src_ip,
        dst_ip: tuple.dst_ip,
        src_port: tuple.src_port,
        dst_port: tuple.dst_port,
        vid: clean_vid,
        ip_proto: tuple.ip_proto,
        is_ipv6: true,
        vlan_tagged,
        _pad: [0; 3],
    })
}

/// Packs a 12-bit VLAN ID into bytes `[0..2]` of a 16-byte fast-flow key
/// (`zx279133_fast_key_vid()`, Patch 380): R16 query tail `00:VIDhi:VIDlo`
/// corresponds to Linux key bytes `VIDlo:VIDhi:00`.
#[inline]
pub fn pack_fast_key_vid(key: &mut [u8; FAST_KEY_SIZE], vid: u16) {
    let le = (vid & VLAN_VID_MASK).to_le_bytes();
    key[0] = le[0];
    key[1] = le[1];
    key[2] = 0;
}

/// Extracts the 12-bit VLAN ID packed into bytes `[0..2]` of a 16-byte key.
#[inline]
pub const fn unpack_fast_key_vid(key: &[u8; FAST_KEY_SIZE]) -> u16 {
    u16::from_le_bytes([key[0], key[1]]) & VLAN_VID_MASK
}

/// Builds the 16-byte hardware fast-flow lookup key for an IPv4 5-tuple,
/// bit-exact with `zx279133_fast_key_build()` + `zx279133_fast_key_vid()` (Patch 380).
pub fn build_fast_key_v4(tuple: &FlowTupleV4, vid: Option<u16>) -> [u8; FAST_KEY_SIZE] {
    let mut key = [0u8; FAST_KEY_SIZE];
    key[3..5].copy_from_slice(&tuple.dst_port.to_le_bytes());
    key[5..7].copy_from_slice(&tuple.src_port.to_le_bytes());
    let dst_host = u32::from_be_bytes(tuple.dst_ip);
    let src_host = u32::from_be_bytes(tuple.src_ip);
    key[7..11].copy_from_slice(&dst_host.to_le_bytes());
    key[11..15].copy_from_slice(&src_host.to_le_bytes());
    key[15] = tuple.ip_proto;
    if let Some(v) = vid {
        pack_fast_key_vid(&mut key, v);
    }
    key
}

/// Computes SPA full-tuple 32-bit CRC fold over two 16-byte IPv6 addresses
/// (`zx279133_ipv6_crc32()` in Patch 380).
#[inline]
pub fn ipv6_addr_pair_crc32(first: &[u8; 16], second: &[u8; 16]) -> u32 {
    let c = crc32_fwd_be(0, first);
    crc32_fwd_be(c, second)
}

/// Builds the 16-byte hardware fast-flow lookup key for an IPv6 5-tuple,
/// bit-exact with `zx279133_fast_key_build_v6()` + `zx279133_fast_key_vid()` (Patch 380/406).
pub fn build_fast_key_v6(tuple: &FlowTupleV6, vid: Option<u16>) -> [u8; FAST_KEY_SIZE] {
    let mut key = [0u8; FAST_KEY_SIZE];
    key[3..5].copy_from_slice(&tuple.dst_port.to_le_bytes());
    key[5..7].copy_from_slice(&tuple.src_port.to_le_bytes());
    // DIP32 = CRC32(dst || src), SIP32 = CRC32(src || dst)
    let dip32 = ipv6_addr_pair_crc32(&tuple.dst_ip, &tuple.src_ip);
    let sip32 = ipv6_addr_pair_crc32(&tuple.src_ip, &tuple.dst_ip);
    key[7..11].copy_from_slice(&dip32.to_le_bytes());
    key[11..15].copy_from_slice(&sip32.to_le_bytes());
    key[15] = tuple.ip_proto;
    if let Some(v) = vid {
        pack_fast_key_vid(&mut key, v);
    }
    key
}

/// Builds the 16-byte fast-flow lookup key from a [`NormalizedFlowTuple`].
pub fn build_fast_key(norm: &NormalizedFlowTuple) -> [u8; FAST_KEY_SIZE] {
    let vid = if norm.vlan_tagged { Some(norm.vid) } else { None };
    if norm.is_ipv6 {
        let t = FlowTupleV6 {
            src_ip: norm.src_ip,
            dst_ip: norm.dst_ip,
            src_port: norm.src_port,
            dst_port: norm.dst_port,
            ip_proto: norm.ip_proto,
            _pad: [0; 3],
        };
        build_fast_key_v6(&t, vid)
    } else {
        let t = FlowTupleV4 {
            src_ip: [norm.src_ip[0], norm.src_ip[1], norm.src_ip[2], norm.src_ip[3]],
            dst_ip: [norm.dst_ip[0], norm.dst_ip[1], norm.dst_ip[2], norm.dst_ip[3]],
            src_port: norm.src_port,
            dst_port: norm.dst_port,
            ip_proto: norm.ip_proto,
            _pad: [0; 3],
        };
        build_fast_key_v4(&t, vid)
    }
}

/// Derives the IPv4 reply lookup key from the translated upstream 5-tuple by
/// swapping source/destination endpoints and packing `reply_vid`
/// (`zx279133_fast_reply_key_build()`, Patch 380/406).
pub fn derive_reply_key_v4(xlate: &FlowTupleV4, reply_vid: u16) -> [u8; FAST_KEY_SIZE] {
    let reply = FlowTupleV4 {
        src_ip: xlate.dst_ip,
        dst_ip: xlate.src_ip,
        src_port: xlate.dst_port,
        dst_port: xlate.src_port,
        ip_proto: xlate.ip_proto,
        _pad: [0; 3],
    };
    build_fast_key_v4(&reply, Some(reply_vid))
}

/// Derives the IPv6 reply lookup key from the translated upstream 5-tuple by
/// swapping source/destination endpoints and packing `reply_vid`
/// (`zx279133_fast_reply_key_build()`, Patch 406 — packs VID for both v4 & v6).
pub fn derive_reply_key_v6(xlate: &FlowTupleV6, reply_vid: u16) -> [u8; FAST_KEY_SIZE] {
    let reply = FlowTupleV6 {
        src_ip: xlate.dst_ip,
        dst_ip: xlate.src_ip,
        src_port: xlate.dst_port,
        dst_port: xlate.src_port,
        ip_proto: xlate.ip_proto,
        _pad: [0; 3],
    };
    build_fast_key_v6(&reply, Some(reply_vid))
}

/// Returns `true` if `port` (host byte order) is one of the exact 9
/// control-plane UDP ports excluded from NPPT hardware offload (Patch 988).
#[inline]
pub const fn is_ctrl_udp_port(port: u16) -> bool {
    matches!(port, 53 | 67 | 68 | 123 | 546 | 547 | 1900 | 5060 | 5353)
}

/// Returns `true` when the flow is UDP and either `src_port` or `dst_port`
/// matches one of the 9 excluded control-UDP ports (Patch 988).
/// Explicitly returns `false` for STUN (`UDP/3478`), all TCP flows, and all
/// other UDP data ports.
#[inline]
pub const fn is_flow_udp_excluded(ip_proto: u8, src_port: u16, dst_port: u16) -> bool {
    ip_proto == IPPROTO_UDP && (is_ctrl_udp_port(src_port) || is_ctrl_udp_port(dst_port))
}

/// Transport-layer admission check mirroring `zx279133_flow_parse()` (Patch 988):
/// - Requires exact 16-bit port masks (`0xffff`).
/// - Rejects the 9 control-UDP ports on either `src_port` or `dst_port` (`-EOPNOTSUPP`).
/// - Explicitly preserves STUN (`UDP/3478`) and leaves PPPoE sessions untouched.
#[inline]
pub const fn check_transport_admission(
    ip_proto: u8,
    src_port: u16,
    dst_port: u16,
    src_port_mask: u16,
    dst_port_mask: u16,
    pppoe_sid: u16,
) -> i32 {
    let _ = pppoe_sid; // Patch 988: leave all PPPoE match keys and paths untouched.
    if ip_proto != IPPROTO_TCP && ip_proto != IPPROTO_UDP {
        return EOPNOTSUPP;
    }
    if src_port_mask != 0xffff || dst_port_mask != 0xffff {
        return EOPNOTSUPP;
    }
    if is_flow_udp_excluded(ip_proto, src_port, dst_port) {
        return EOPNOTSUPP;
    }
    OK
}

/// OMCI PON VLAN rewrite action (`enum zte_pon_vlan_act`, Patch 420 / 986).
#[repr(u8)]
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum PonVlanAction {
    /// Standard wire-exact `pon.<ani_vid>` or transparent flow (`wire_vid = 0`).
    None = 0,
    /// `ZTE_PON_VLAN_TRANSLATE`: 1:1 C-tag VID rewrite `uni_vid <-> ani_vid`.
    Translate = 1,
    /// `ZTE_PON_VLAN_PUSH_ANI`: untagged host `<->` tagged `ani_vid` on GEM.
    PushAni = 2,
}

/// Input parameters for PON ingress VLAN rewrite admission (Patch 986 + 737).
#[repr(C)]
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct PonIngressVlanCheck {
    pub ingress_port: FlowPort,
    pub vlan_act: PonVlanAction,
    pub pon_onu_state: u8,
    pub is_ipv6: bool,
    pub pon_is_epon: bool,
    pub host_consumes_ani_vid: bool,
    pub vlan_enabled: bool,
    pub wan_vlan_enabled: bool,
    pub v6_vlan_ok: bool,
    pub _pad: u8,
    /// Host-side VLAN ID (`0` when untagged).
    pub host_vid: u16,
    /// Optical GEM port ID resolved by OMCI path lookup (`0` if unresolved).
    pub gem_id: u16,
    /// Optical ANI wire VID from OMCI rewrite rule (`0` if wire-exact).
    pub ani_vid: u16,
    /// Propagated lookup return code from `zte_nppt_dev_in_vlan_port_pon_vid()`
    /// (e.g. `EAGAIN` while PON OMCI mappings are not yet ready).
    pub pon_lookup_rc: i32,
}

/// Admission verdict returned by [`check_pon_ingress_vlan_rewrite`].
#[repr(C)]
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct PonIngressVlanDecision {
    /// `OK` (0), `EAGAIN` (-11), or `EOPNOTSUPP` (-95).
    pub rc: i32,
    /// Optical wire VID that downstream reply matching must key/rewrite (`0` if wire-exact).
    pub resolved_wire_vid: u16,
    /// `true` when reply-flow VLAN pop/replace registration is required (`push_ani`/`translate`).
    pub requires_reply_rewrite: bool,
    pub _pad: u8,
}

/// Evaluates PON ingress VLAN rewrite admission (Patch 986 & Patch 737):
/// 1. Propagates `-EAGAIN` when PON OMCI flow mappings are not yet ready
///    (`pon_lookup_rc == EAGAIN` or ONU not in O5 on a PON WAN ingress).
/// 2. Rejects `FlowPort::None` with `-EOPNOTSUPP`.
/// 3. Validates `ZTE_PON_VLAN_PUSH_ANI` (untagged host -> tagged `ani_vid`) and
///    `ZTE_PON_VLAN_TRANSLATE` (tagged `host_vid` -> tagged `ani_vid`): rejects
///    EPON, missing `gem_id`, invalid `ani_vid` (`0` or `>= 4095`), or ANI VID
///    collision with another host VLAN interface.
/// 4. Enforces the active VID key capability gate (`vlan_enabled &&
///    wan_vlan_enabled && (!is_ipv6 || v6_vlan_ok)`) whenever
///    `ingress_port == Wan && resolved_wire_vid != 0`.
/// 5. Standard wire-exact `pon.<ani_vid>` (`PonVlanAction::None`) returns
///    `resolved_wire_vid = 0` with zero behavior change.
pub const fn check_pon_ingress_vlan_rewrite(req: &PonIngressVlanCheck) -> PonIngressVlanDecision {
    // Patch 986: propagate -EAGAIN before generic "unsupported ingress device".
    if req.ingress_port as u8 == FlowPort::None as u8 {
        let rc = if req.pon_lookup_rc == EAGAIN {
            EAGAIN
        } else {
            EOPNOTSUPP
        };
        return PonIngressVlanDecision {
            rc,
            resolved_wire_vid: 0,
            requires_reply_rewrite: false,
            _pad: 0,
        };
    }

    if req.ingress_port as u8 != FlowPort::Wan as u8 {
        return PonIngressVlanDecision {
            rc: OK,
            resolved_wire_vid: 0,
            requires_reply_rewrite: false,
            _pad: 0,
        };
    }

    if req.pon_lookup_rc == EAGAIN {
        return PonIngressVlanDecision {
            rc: EAGAIN,
            resolved_wire_vid: 0,
            requires_reply_rewrite: false,
            _pad: 0,
        };
    }

    let wire_vid = match req.vlan_act {
        PonVlanAction::None => 0u16,
        PonVlanAction::PushAni => {
            if req.pon_onu_state != PON_ONU_STATE_O5 {
                return PonIngressVlanDecision {
                    rc: EAGAIN,
                    resolved_wire_vid: 0,
                    requires_reply_rewrite: false,
                    _pad: 0,
                };
            }
            if req.host_vid != 0
                || req.pon_is_epon
                || req.gem_id == 0
                || req.ani_vid < 1
                || req.ani_vid >= VLAN_VID_MASK
                || req.host_consumes_ani_vid
            {
                return PonIngressVlanDecision {
                    rc: EOPNOTSUPP,
                    resolved_wire_vid: 0,
                    requires_reply_rewrite: false,
                    _pad: 0,
                };
            }
            req.ani_vid
        }
        PonVlanAction::Translate => {
            if req.pon_onu_state != PON_ONU_STATE_O5 {
                return PonIngressVlanDecision {
                    rc: EAGAIN,
                    resolved_wire_vid: 0,
                    requires_reply_rewrite: false,
                    _pad: 0,
                };
            }
            if req.host_vid < 1
                || req.host_vid >= VLAN_VID_MASK
                || req.pon_is_epon
                || req.gem_id == 0
                || req.ani_vid < 1
                || req.ani_vid >= VLAN_VID_MASK
                || req.host_consumes_ani_vid
            {
                return PonIngressVlanDecision {
                    rc: EOPNOTSUPP,
                    resolved_wire_vid: 0,
                    requires_reply_rewrite: false,
                    _pad: 0,
                };
            }
            req.ani_vid
        }
    };

    if wire_vid != 0 {
        if !req.vlan_enabled || !req.wan_vlan_enabled || (req.is_ipv6 && !req.v6_vlan_ok) {
            return PonIngressVlanDecision {
                rc: EOPNOTSUPP,
                resolved_wire_vid: 0,
                requires_reply_rewrite: false,
                _pad: 0,
            };
        }
    }

    PonIngressVlanDecision {
        rc: OK,
        resolved_wire_vid: wire_vid,
        requires_reply_rewrite: wire_vid != 0,
        _pad: 0,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ctrl_udp_9_ports_excluded_while_stun_3478_and_pppoe_pass() {
        for &port in &CTRL_UDP_EXCLUDED_PORTS {
            assert!(is_ctrl_udp_port(port));
            // Excluded when dst_port matches
            assert_eq!(
                check_transport_admission(IPPROTO_UDP, 51234, port, 0xffff, 0xffff, 0),
                EOPNOTSUPP
            );
            // Excluded when src_port matches
            assert_eq!(
                check_transport_admission(IPPROTO_UDP, port, 51234, 0xffff, 0xffff, 0x1234),
                EOPNOTSUPP
            );
            // TCP on the same port (e.g. TCP/53 DNS-over-TCP) MUST NOT be excluded
            assert_eq!(
                check_transport_admission(IPPROTO_TCP, 51234, port, 0xffff, 0xffff, 0x1234),
                OK
            );
        }

        // STUN UDP/3478 explicitly preserved (both directions + PPPoE session ID)
        assert!(!is_ctrl_udp_port(3478));
        assert_eq!(
            check_transport_admission(IPPROTO_UDP, 54321, 3478, 0xffff, 0xffff, 0),
            OK
        );
        assert_eq!(
            check_transport_admission(IPPROTO_UDP, 3478, 54321, 0xffff, 0xffff, 0x0042),
            OK
        );
        // QUIC UDP/443 over PPPoE passes
        assert_eq!(
            check_transport_admission(IPPROTO_UDP, 49152, 443, 0xffff, 0xffff, 0x0101),
            OK
        );
        // Non-exact port masks rejected
        assert_eq!(
            check_transport_admission(IPPROTO_UDP, 49152, 3478, 0xff00, 0xffff, 0),
            EOPNOTSUPP
        );
    }

    #[test]
    fn ipv4_key_packing_vid_and_reply_derivation() {
        let orig = FlowTupleV4 {
            src_ip: [192, 168, 10, 42],
            dst_ip: [1, 1, 1, 1],
            src_port: 54321,
            dst_port: 3478,
            ip_proto: IPPROTO_UDP,
            _pad: [0; 3],
        };
        let norm = normalize_v4(&orig, true, 41).unwrap();
        let k = build_fast_key(&norm);
        assert_eq!(unpack_fast_key_vid(&k), 41);
        assert_eq!(k[2], 0);
        assert_eq!(u16::from_le_bytes([k[3], k[4]]), 3478);
        assert_eq!(u16::from_le_bytes([k[5], k[6]]), 54321);
        assert_eq!(
            u32::from_le_bytes([k[7], k[8], k[9], k[10]]),
            u32::from_be_bytes([1, 1, 1, 1])
        );
        assert_eq!(
            u32::from_le_bytes([k[11], k[12], k[13], k[14]]),
            u32::from_be_bytes([192, 168, 10, 42])
        );
        assert_eq!(k[15], IPPROTO_UDP);

        // SNAT upstream translation -> reply key must match downstream ingress key
        let xlate = FlowTupleV4 {
            src_ip: [100, 64, 1, 9],
            dst_ip: [1, 1, 1, 1],
            src_port: 40001,
            dst_port: 3478,
            ip_proto: IPPROTO_UDP,
            _pad: [0; 3],
        };
        let reply_key = derive_reply_key_v4(&xlate, 100);
        let downstream_ingress = FlowTupleV4 {
            src_ip: [1, 1, 1, 1],
            dst_ip: [100, 64, 1, 9],
            src_port: 3478,
            dst_port: 40001,
            ip_proto: IPPROTO_UDP,
            _pad: [0; 3],
        };
        assert_eq!(reply_key, build_fast_key_v4(&downstream_ingress, Some(100)));
    }

    #[test]
    fn ipv6_key_and_reply_key_preserve_vid_and_swap_crc32() {
        let orig = FlowTupleV6 {
            src_ip: [0x24, 0x0e, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x10],
            dst_ip: [0x26, 0x06, 0x47, 0, 0x47, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x11, 0x11],
            src_port: 60000,
            dst_port: 443,
            ip_proto: IPPROTO_TCP,
            _pad: [0; 3],
        };
        let k_up = build_fast_key(&normalize_v6(&orig, true, 10).unwrap());
        let k_reply = derive_reply_key_v6(&orig, 41);

        // Reply swaps DIP32 and SIP32 (since CRC32(dst||src) and CRC32(src||dst) swap!)
        assert_eq!(&k_up[7..11], &k_reply[11..15]);
        assert_eq!(&k_up[11..15], &k_reply[7..11]);
        assert_eq!(unpack_fast_key_vid(&k_up), 10);
        assert_eq!(unpack_fast_key_vid(&k_reply), 41);
        assert_eq!(u16::from_le_bytes([k_reply[3], k_reply[4]]), 60000);
        assert_eq!(u16::from_le_bytes([k_reply[5], k_reply[6]]), 443);

        // Control UDP port on IPv6 (DHCPv6 546/547) rejected during normalize_v6
        let dhcp6 = FlowTupleV6 {
            src_port: 546,
            dst_port: 547,
            ip_proto: IPPROTO_UDP,
            ..orig
        };
        assert_eq!(normalize_v6(&dhcp6, false, 0), Err(EOPNOTSUPP));
    }

    #[test]
    fn pon_ingress_vlan_rewrite_push_ani_and_translate_checks() {
        let base = PonIngressVlanCheck {
            ingress_port: FlowPort::Wan,
            vlan_act: PonVlanAction::PushAni,
            pon_onu_state: PON_ONU_STATE_O5,
            is_ipv6: false,
            pon_is_epon: false,
            host_consumes_ani_vid: false,
            vlan_enabled: true,
            wan_vlan_enabled: true,
            v6_vlan_ok: true,
            _pad: 0,
            host_vid: 0,
            gem_id: 256,
            ani_vid: 41,
            pon_lookup_rc: OK,
        };

        // 1. Untagged host -> PUSH_ANI 41 succeeds
        let d = check_pon_ingress_vlan_rewrite(&base);
        assert_eq!(d.rc, OK);
        assert_eq!(d.resolved_wire_vid, 41);
        assert!(d.requires_reply_rewrite);

        // 2. PON not ready propagates -EAGAIN even if ingress resolved to None
        let mut not_ready = base;
        not_ready.ingress_port = FlowPort::None;
        not_ready.pon_lookup_rc = EAGAIN;
        assert_eq!(check_pon_ingress_vlan_rewrite(&not_ready).rc, EAGAIN);

        // 3. ONU state != O5 returns -EAGAIN
        let mut o4 = base;
        o4.pon_onu_state = 4;
        assert_eq!(check_pon_ingress_vlan_rewrite(&o4).rc, EAGAIN);

        // 4. TRANSLATE pon.100 -> ani_vid 41 succeeds
        let mut xlate = base;
        xlate.vlan_act = PonVlanAction::Translate;
        xlate.host_vid = 100;
        let d = check_pon_ingress_vlan_rewrite(&xlate);
        assert_eq!(d.rc, OK);
        assert_eq!(d.resolved_wire_vid, 41);
        assert!(d.requires_reply_rewrite);

        // 5. Missing active VID key capability on IPv6 rejects with -EOPNOTSUPP
        let mut no_v6_vid = xlate;
        no_v6_vid.is_ipv6 = true;
        no_v6_vid.v6_vlan_ok = false;
        assert_eq!(check_pon_ingress_vlan_rewrite(&no_v6_vid).rc, EOPNOTSUPP);

        // 6. Missing WAN VLAN capability rejects with -EOPNOTSUPP
        let mut no_wan_vid = base;
        no_wan_vid.wan_vlan_enabled = false;
        assert_eq!(check_pon_ingress_vlan_rewrite(&no_wan_vid).rc, EOPNOTSUPP);

        // 7. Host interface already consumes ani_vid -> -EOPNOTSUPP
        let mut conflict = xlate;
        conflict.host_consumes_ani_vid = true;
        assert_eq!(check_pon_ingress_vlan_rewrite(&conflict).rc, EOPNOTSUPP);

        // 8. Standard wire-exact pon.<ani_vid> returns wire_vid = 0 without requiring VID key rewrite
        let mut exact = base;
        exact.vlan_act = PonVlanAction::None;
        exact.host_vid = 41;
        exact.wan_vlan_enabled = false;
        let d = check_pon_ingress_vlan_rewrite(&exact);
        assert_eq!(d.rc, OK);
        assert_eq!(d.resolved_wire_vid, 0);
        assert!(!d.requires_reply_rewrite);

        // 9. Symmetric VLAN peer check
        let up = FlowVlanSpec {
            tagged: true,
            edit: FlowVlanEdit::Replace,
            vid: 10,
            edit_tci: 41,
            _pad: 0,
        };
        let dn = FlowVlanSpec {
            tagged: true,
            edit: FlowVlanEdit::Replace,
            vid: 41,
            edit_tci: 10,
            _pad: 0,
        };
        assert!(flow_vlan_peer_matches(&up, &dn, true));
    }
}
