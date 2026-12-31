// SPDX-License-Identifier: GPL-2.0-only
//! Bit-exact WANID & Tunnel ERAM codecs:
//! - SDT `0x02` WANID (`zx279133_wanid_write`, `340`, `773`, `786`)
//! - SDT `0x14`/`0x15` NAT66 `<=/64` RFC 6296 prefix rewrite (`zx279133_nat66_encode`, `380`)
//! - SDT `0x19` 4in6 DS-Lite / MAP-E / IPIP6 header words (`340`, `380`)
//! - SDT `0x29`/`0x2a` Zone-G FOU/GUE/IPIP/6in4/GREv4 encap, decap, and peer tables (`773`, `786`)

use crate::hash::ipv4_tun_base_csum;

pub const EINVAL: i32 = -22;
pub const EOPNOTSUPP: i32 = -95;

/// Total WANID slots (`0..15` upstream, `16..31` downstream).
pub const WANID_COUNT: usize = 32;
pub const WANID_DOWNSTREAM: u8 = 16;
pub const WANID_L3_MTU_DEFAULT: u16 = 1996;

/// SE ERAM base block indices (`340`).
pub const WANID_BASE_BLOCK: u32 = 16386;
pub const NAT66_SIP_BASE_BLOCK: u32 = 16418;
pub const NAT66_DIP_BASE_BLOCK: u32 = 16450;
pub const DSLITE_HL_BASE_BLOCK: u32 = 16482;

/// SDT `0x02` PPPoE / 4in6 / UDP-tunnel mode values.
pub const WANID_PPPOE_NONE: u8 = 0;
pub const WANID_PPPOE_PUSH: u8 = 1;
pub const WANID_PPPOE_POP: u8 = 2;

pub const WANID_4IN6_NONE: u8 = 0;
pub const WANID_4IN6_ENCAP: u8 = 1;
pub const WANID_4IN6_DECAP: u8 = 2;

pub const WANID_UDP_TUN_MODE_BITS: u32 = 3;
pub const WANID_UDP_TUN_NONE: u8 = 0;
pub const WANID_UDP_TUN_ENCAP: u8 = 1;
pub const WANID_UDP_TUN_DECAP: u8 = 2;

/// Zone-G tunnel flags (`include/linux/zte_nppt_offload.h` `773`/`786`).
pub const WANID_UDP_F_GUE: u8 = 1 << 0;
pub const WANID_UDP_F_SPORT: u8 = 1 << 1;
pub const WANID_UDP_F_IPV6_IN: u8 = 1 << 2;
pub const WANID_UDP_F_GRE: u8 = 1 << 3;
pub const WANID_UDP_F_RAW_IP: u8 = 1 << 4;

/// WANID NAT / tunnel user bitmask (`340`, `773`).
pub const WANID_USER_SNAT: u8 = 1 << 0;
pub const WANID_USER_SNAT6: u8 = 1 << 1;
pub const WANID_USER_DNAT6: u8 = 1 << 2;
pub const WANID_USER_4IN6: u8 = 1 << 3;
pub const WANID_USER_UDP_TUN: u8 = 1 << 4;
pub const WANID_NAT_MASK: u8 =
    WANID_USER_SNAT | WANID_USER_SNAT6 | WANID_USER_DNAT6 | WANID_USER_4IN6 | WANID_USER_UDP_TUN;

/// IPv4 protocol numbers & EtherTypes used by Zone-G.
pub const IPPROTO_IPIP: u8 = 4;
pub const IPPROTO_UDP: u8 = 17;
pub const IPPROTO_IPV6: u8 = 41;
pub const IPPROTO_GRE: u8 = 47;
pub const ETH_P_IP: u32 = 0x0800;
pub const ETH_P_IPV6: u32 = 0x86dd;

pub const ZONEG_MAX_PEERS_LEGACY: usize = 4;
pub const ZONEG_MAX_PEERS_EXT: usize = 8;
pub const ZONEG_PEER_BASE_IDX: u32 = 16;

/// Hardware WANID profile (`struct zx279133_wanid_profile`).
#[repr(C)]
#[derive(Copy, Clone, Debug, Default, Eq, PartialEq)]
pub struct WanidProfile {
    pub mac: [u8; 6],
    pub mtu: u16,
    pub sid: u16,
    /// Host-order IPv4 SNAT address (`0` if unused).
    pub sip: u32,
    pub pppoe: u8,
    pub tun_4in6: u8,
    pub tun_udp: u8,
    pub nat_users: u8,
}

/// Encodes SDT `0x02` WANID 128-bit row (`zx279133_wanid_write` in `340`/`773`).
///
/// Preserves untouched bits of `base[3]` (`[28]` and `[23:16]`), matching hardware RMW.
pub fn wanid_encode(profile: &WanidProfile, base: [u32; 4]) -> Result<[u32; 4], i32> {
    if profile.pppoe > 3
        || profile.tun_4in6 > WANID_4IN6_DECAP
        || profile.tun_udp > WANID_UDP_TUN_DECAP
        || (profile.tun_4in6 != 0 && profile.tun_udp != 0)
    {
        return Err(EINVAL);
    }
    let nat = profile.nat_users | if profile.sip != 0 { WANID_USER_SNAT } else { 0 };
    if (nat & !WANID_NAT_MASK) != 0 {
        return Err(EINVAL);
    }

    let mtu = if profile.mtu != 0 {
        profile.mtu
    } else {
        WANID_L3_MTU_DEFAULT
    };

    let mut data = base;
    data[0] = ((profile.sid as u32) << 16) | (mtu as u32);
    data[1] = if (nat & WANID_USER_SNAT) != 0 {
        profile.sip
    } else {
        0
    };
    data[2] = u32::from_be_bytes([
        profile.mac[2],
        profile.mac[3],
        profile.mac[4],
        profile.mac[5],
    ]);

    const W3_CLEAR_MASK: u32 =
        (0x3u32 << 30) | (1u32 << 29) | (0x3u32 << 26) | (0x3u32 << 24) | 0xffff;
    data[3] &= !W3_CLEAR_MASK;
    if profile.tun_udp != 0 {
        data[3] |= WANID_UDP_TUN_MODE_BITS << 30;
        if profile.tun_udp == WANID_UDP_TUN_DECAP {
            data[3] |= 1u32 << 29;
        }
    } else {
        data[3] |= ((profile.tun_4in6 & 0x3) as u32) << 30;
    }
    data[3] |= ((profile.pppoe & 0x3) as u32) << 26;
    data[3] |= u16::from_be_bytes([profile.mac[0], profile.mac[1]]) as u32;

    Ok(data)
}

/// Validates direction and mutual-exclusion invariants for `WanidProfile`
/// (`zx279133_wanid_get` in `340`/`773`).
pub fn wanid_validate_direction(profile: &WanidProfile, downstream: bool) -> Result<(), i32> {
    let nat = profile.nat_users | if profile.sip != 0 { WANID_USER_SNAT } else { 0 };
    if profile.pppoe > 3
        || profile.tun_4in6 > WANID_4IN6_DECAP
        || profile.tun_udp > WANID_UDP_TUN_DECAP
        || (profile.tun_4in6 != 0 && profile.tun_udp != 0)
        || (nat & !WANID_NAT_MASK) != 0
        || ((nat & WANID_USER_SNAT) != 0 && (profile.sip == 0 || downstream))
        || ((profile.tun_4in6 != 0) != ((nat & WANID_USER_4IN6) != 0))
        || ((profile.tun_udp != 0) != ((nat & WANID_USER_UDP_TUN) != 0))
        || ((nat & (WANID_USER_4IN6 | WANID_USER_UDP_TUN)) != 0
            && (nat & (WANID_USER_SNAT6 | WANID_USER_DNAT6)) != 0)
        || (profile.tun_4in6 == WANID_4IN6_ENCAP && downstream)
        || (profile.tun_4in6 == WANID_4IN6_DECAP && !downstream)
        || (profile.tun_udp == WANID_UDP_TUN_ENCAP && downstream)
        || (profile.tun_udp == WANID_UDP_TUN_DECAP && !downstream)
    {
        return Err(EINVAL);
    }
    Ok(())
}

/// Computes the 16-bit one's-complement sum of an IPv6 address (RFC 6296 /
/// `zx279133_ipv6_sum16`), normalizing `0xffff` to `0`.
pub fn ipv6_sum16(addr: &[u8; 16]) -> u16 {
    let mut sum: u32 = 0;
    let mut i = 0;
    while i < 8 {
        sum += u16::from_be_bytes([addr[2 * i], addr[2 * i + 1]]) as u32;
        i += 1;
    }
    sum = (sum & 0xffff) + (sum >> 16);
    sum = (sum & 0xffff) + (sum >> 16);
    if sum == 0xffff {
        0
    } else {
        sum as u16
    }
}

/// Encoded SDT `0x14` (SNAT6) / SDT `0x15` (DNAT6) NAT66 `<=/64` entry.
#[repr(C)]
#[derive(Copy, Clone, Debug, Default, Eq, PartialEq)]
pub struct Nat66Encoded {
    /// `[mask_lo, mask_hi, pfx_lo, pfx_hi]` written to SDT `0x14`/`0x15`.
    pub words: [u32; 4],
    /// `prefoffset | (adj_word << 16)` written to `fast[4..8]`.
    pub dip_adj: u32,
}

/// Encodes an RFC 6296 `<=/64` NAT66 rewrite (`zx279133_nat66_encode` in `380`).
///
/// Rejects arbitrary 128-bit IID rewrites (`> 1` changed IID halfword),
/// non-checksum-neutral rewrites (when `require_csum_neutral` is true), and
/// `0xffff` adjustment words with `-EOPNOTSUPP`.
pub fn nat66_encode(
    orig: &[u8; 16],
    xlate: &[u8; 16],
    require_csum_neutral: bool,
) -> Result<Nat66Encoded, i32> {
    let mut diff_idx: i32 = -1;
    let mut i = 4;
    while i < 8 {
        let o = u16::from_be_bytes([orig[2 * i], orig[2 * i + 1]]);
        let x = u16::from_be_bytes([xlate[2 * i], xlate[2 * i + 1]]);
        if o != x {
            if diff_idx >= 0 {
                return Err(EOPNOTSUPP);
            }
            diff_idx = i as i32;
        }
        i += 1;
    }

    if require_csum_neutral && ipv6_sum16(orig) != ipv6_sum16(xlate) {
        return Err(EOPNOTSUPP);
    }

    let pfx_hi = u32::from_be_bytes([xlate[0], xlate[1], xlate[2], xlate[3]]);
    let mut pfx_lo = u32::from_be_bytes([xlate[4], xlate[5], xlate[6], xlate[7]]);
    let mask_hi = u32::MAX;

    let (mask_lo, prefoffset, adj_word) = if diff_idx >= 0 {
        let di = diff_idx as usize;
        let adj = u16::from_be_bytes([xlate[2 * di], xlate[2 * di + 1]]);
        if adj == 0xffff {
            return Err(EOPNOTSUPP);
        }
        (u32::MAX, (2 * di) as u16, adj)
    } else {
        let w3 = u16::from_be_bytes([xlate[6], xlate[7]]);
        if w3 != 0xffff {
            let mlo = 0xffff_0000u32;
            pfx_lo &= mlo;
            (mlo, 6u16, w3)
        } else {
            let mut found_off = 0u16;
            let mut found_adj = 0xffffu16;
            let mut j = 4;
            while j < 8 {
                let cand = u16::from_be_bytes([xlate[2 * j], xlate[2 * j + 1]]);
                if cand != 0xffff {
                    found_off = (2 * j) as u16;
                    found_adj = cand;
                    break;
                }
                j += 1;
            }
            if found_adj == 0xffff {
                return Err(EOPNOTSUPP);
            }
            (u32::MAX, found_off, found_adj)
        }
    };

    Ok(Nat66Encoded {
        words: [mask_lo, mask_hi, pfx_lo, pfx_hi],
        dip_adj: (prefoffset as u32) | ((adj_word as u32) << 16),
    })
}

/// Encodes an IPv6 address into the reversed 4-word DS-Lite / 4in6 SDT `0x14`/`0x15`
/// ERAM layout (`zx279133_encode_ipv6_words` in `380`).
#[inline]
pub fn dslite_ipv6_words(addr: &[u8; 16]) -> [u32; 4] {
    [
        u32::from_be_bytes([addr[12], addr[13], addr[14], addr[15]]),
        u32::from_be_bytes([addr[8], addr[9], addr[10], addr[11]]),
        u32::from_be_bytes([addr[4], addr[5], addr[6], addr[7]]),
        u32::from_be_bytes([addr[0], addr[1], addr[2], addr[3]]),
    ]
}

/// Encodes the 2-word SDT `0x19` 4in6 HopLimit / TrafficClass / FlowLabel entry
/// (`zx279133_encode_dslite_hl` in `380`).
#[inline]
pub const fn dslite_hl_encode(hoplimit: u8, tclass: u8, flowlabel: u32) -> [u32; 2] {
    let hl0 = (hoplimit as u32) << 24;
    let hl1 = ((flowlabel & 0x000f_ffff) << 12) | ((tclass as u32) << 4);
    [hl0, hl1]
}

/// Merges a 2-word SDT `0x19` 4in6 HL entry into its even/odd half of the
/// 128-bit ERAM block at `DSLITE_HL_BASE_BLOCK + (wanid >> 1)` (`zx279133_wanid_hl_write`).
#[inline]
pub const fn dslite_hl_merge_block(mut row: [u32; 4], wanid: u8, hl: [u32; 2]) -> [u32; 4] {
    if (wanid & 1) == 0 {
        row[0] = hl[0];
        row[1] = hl[1];
    } else {
        row[2] = hl[0];
        row[3] = hl[1];
    }
    row
}

/// Extracts a 2-word SDT `0x19` 4in6 HL entry from its 128-bit ERAM block.
#[inline]
pub const fn dslite_hl_extract_block(row: [u32; 4], wanid: u8) -> [u32; 2] {
    if (wanid & 1) == 0 {
        [row[0], row[1]]
    } else {
        [row[2], row[3]]
    }
}

/// Zone-G tunnel parameters for SDT `0x29`/`0x2a` (`773`, `786`).
#[repr(C)]
#[derive(Copy, Clone, Debug, Default, Eq, PartialEq)]
pub struct ZoneGTunSpec {
    /// Host-order outer IPv4 source address.
    pub sip: u32,
    /// Host-order outer IPv4 destination address.
    pub dip: u32,
    /// Optional 4-byte GUE header word (e.g. `0x00040000` / `0x00290000`) or
    /// 4-byte stateless GRE header (`0x00000800` / `0x000086dd`).
    pub hdr: u32,
    pub sport: u16,
    pub dport: u16,
    pub hlen: u8,
    pub ttl: u8,
    pub tos: u8,
    pub flags: u8,
    /// Explicit outer IPv4 protocol (`0` derives from `flags`).
    pub proto: u8,
    pub _pad: [u8; 3],
}

/// Resolves the outer IPv4 protocol for a Zone-G tunnel spec
/// (`zx279133_udp_tun_outer_proto` in `786`).
#[inline]
pub const fn zoneg_outer_proto(spec: &ZoneGTunSpec) -> u8 {
    if spec.proto != 0 {
        return spec.proto;
    }
    if (spec.flags & WANID_UDP_F_GRE) != 0 {
        return IPPROTO_GRE;
    }
    if (spec.flags & WANID_UDP_F_RAW_IP) != 0 {
        return if (spec.flags & WANID_UDP_F_IPV6_IN) != 0 {
            IPPROTO_IPV6
        } else {
            IPPROTO_IPIP
        };
    }
    IPPROTO_UDP
}

/// Validates a Zone-G tunnel spec against the `773`/`786` hardware contract.
pub const fn zoneg_validate(spec: &ZoneGTunSpec, ext_active: bool) -> Result<u8, i32> {
    let proto = zoneg_outer_proto(spec);
    let v6_in = (spec.flags & WANID_UDP_F_IPV6_IN) != 0;
    let need_ext = proto != IPPROTO_UDP || v6_in;
    if need_ext && !ext_active {
        return Err(EOPNOTSUPP);
    }
    match proto {
        IPPROTO_IPIP => {
            if v6_in || spec.hlen != 20 {
                return Err(EINVAL);
            }
        }
        IPPROTO_IPV6 => {
            if !v6_in || spec.hlen != 20 {
                return Err(EINVAL);
            }
        }
        IPPROTO_GRE => {
            let expected_hdr = if v6_in { ETH_P_IPV6 } else { ETH_P_IP };
            if (spec.flags & WANID_UDP_F_GRE) == 0 || spec.hlen != 24 || spec.hdr != expected_hdr {
                return Err(EINVAL);
            }
        }
        IPPROTO_UDP => {
            if spec.hlen != 28 && spec.hlen != 32 {
                return Err(EINVAL);
            }
        }
        _ => return Err(EINVAL),
    }
    Ok(proto)
}

/// Encoded Zone-G encap ERAM rows for SDT `0x2a` (outer IPv4 template) and
/// SDT `0x29` (ports + GRE/GUE word + lengths + flags).
#[repr(C)]
#[derive(Copy, Clone, Debug, Default, Eq, PartialEq)]
pub struct ZoneGEncapEncoded {
    /// SDT `0x2a[wanid]` (`r48..r51` = `hdr_w[3..0]`).
    pub sdt2a_hdr: [u32; 4],
    /// SDT `0x29[wanid]` (`r48..r51` = `meta_w[3..0]`).
    pub sdt29_meta: [u32; 4],
}

/// Encodes Zone-G encap SDT `0x2a` and SDT `0x29` ERAM rows (`773`/`786`).
pub fn zoneg_encap_encode(
    spec: &ZoneGTunSpec,
    ext_active: bool,
) -> Result<ZoneGEncapEncoded, i32> {
    let proto = zoneg_validate(spec, ext_active)?;
    let ttl = if spec.ttl != 0 { spec.ttl } else { 64 };
    let base_csum = ipv4_tun_base_csum(spec.tos, ttl, proto, spec.sip, spec.dip);
    let udp_extra: u16 = if proto == IPPROTO_UDP {
        (spec.hlen as u16).saturating_sub(20)
    } else {
        0
    };

    let encap_flags: u32 = if ext_active {
        let mut f = 0u32;
        if proto == IPPROTO_UDP {
            f |= 1u32 << 0;
            if (spec.flags & WANID_UDP_F_GUE) != 0 {
                f |= 1u32 << 1;
            }
        } else if proto == IPPROTO_GRE {
            f |= 1u32 << 2;
        }
        if (spec.flags & WANID_UDP_F_IPV6_IN) != 0 {
            f |= 1u32 << 3;
        }
        f
    } else if (spec.flags & WANID_UDP_F_GUE) != 0 {
        1
    } else {
        0
    };

    let sdt2a_hdr = [
        spec.dip,
        spec.sip,
        ((ttl as u32) << 24) | ((proto as u32) << 16) | (base_csum as u32),
        (0x4500u32 | (spec.tos as u32)) << 16,
    ];
    let sdt29_meta = [
        encap_flags,
        ((udp_extra as u32) << 16) | (spec.hlen as u32),
        spec.hdr,
        if proto == IPPROTO_UDP {
            ((spec.sport as u32) << 16) | (spec.dport as u32)
        } else {
            0
        },
    ];

    Ok(ZoneGEncapEncoded {
        sdt2a_hdr,
        sdt29_meta,
    })
}

/// Encodes Zone-G decap SDT `0x29[wanid]` metadata row (`773`/`786`).
pub fn zoneg_decap_meta_encode(spec: &ZoneGTunSpec, ext_active: bool) -> Result<[u32; 4], i32> {
    let _proto = zoneg_validate(spec, ext_active)?;
    let v6_bit = if (spec.flags & WANID_UDP_F_IPV6_IN) != 0 {
        1u32
    } else {
        0u32
    };
    Ok([v6_bit, 0, 0, spec.hlen as u32])
}

/// Encodes one active Zone-G WAN-ingress peer entry in SDT `0x2a[16..23]`
/// (`zx279133_udp_tun_peers_sync_locked` in `773`/`786`).
///
/// `has_more` sets `BIT(30)` when another active peer follows in the compact list.
pub fn zoneg_peer_encode(
    spec: &ZoneGTunSpec,
    has_more: bool,
    ext_active: bool,
) -> Result<[u32; 4], i32> {
    let proto = zoneg_validate(spec, ext_active)?;
    let mut flags = (1u32 << 31) | ((spec.hlen as u32) << 8);
    if has_more {
        flags |= 1u32 << 30;
    }
    if ext_active {
        flags |= (proto as u32) << 16;
        if proto == IPPROTO_UDP {
            flags |= 1u32 << 4;
            if (spec.flags & WANID_UDP_F_GUE) != 0 {
                flags |= 1u32 << 1;
            }
            if (spec.flags & WANID_UDP_F_SPORT) != 0 {
                flags |= 1u32 << 0;
            }
        } else if proto == IPPROTO_GRE {
            flags |= 1u32 << 3;
        }
        if (spec.flags & WANID_UDP_F_IPV6_IN) != 0 {
            flags |= 1u32 << 2;
        }
    } else {
        if (spec.flags & WANID_UDP_F_GUE) != 0 {
            flags |= 1u32 << 1;
        }
        if (spec.flags & WANID_UDP_F_SPORT) != 0 {
            flags |= 1u32 << 0;
        }
    }

    let w2 = if proto == IPPROTO_UDP {
        ((spec.sport as u32) << 16) | (spec.dport as u32)
    } else {
        0
    };
    Ok([flags, spec.hdr, w2, spec.sip])
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wanid_sdt02_encoding_and_preservation() {
        let base = [0xffff_ffff, 0xdead_beef, 0x1111_1111, 0x10ab_0000];
        let prof = WanidProfile {
            mac: [0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff],
            mtu: 1492,
            sid: 0x1234,
            sip: 0xc633_6401,
            pppoe: WANID_PPPOE_PUSH,
            tun_4in6: 0,
            tun_udp: WANID_UDP_TUN_ENCAP,
            nat_users: WANID_USER_SNAT | WANID_USER_UDP_TUN,
        };
        assert_eq!(wanid_validate_direction(&prof, false), Ok(()));
        assert_eq!(wanid_validate_direction(&prof, true), Err(EINVAL));

        let w = wanid_encode(&prof, base).unwrap();
        assert_eq!(w[0], (0x1234u32 << 16) | 1492);
        assert_eq!(w[1], 0xc633_6401);
        assert_eq!(w[2], 0xccdd_eeff);
        // Preserved bits from base[3]: bit 28 (0x1000_0000) and bits 23:16 (0x00ab_0000).
        // Set bits: 4in6_mode=3 (0xc000_0000), decap_b=0, pppoe=1 (0x0400_0000), mac[0..2]=0xaabb.
        assert_eq!(w[3], 0xd4ab_aabb);

        // Decap sets BIT(29) in word 3.
        let mut decap = prof;
        decap.sip = 0;
        decap.tun_udp = WANID_UDP_TUN_DECAP;
        decap.nat_users = WANID_USER_UDP_TUN;
        assert_eq!(wanid_validate_direction(&decap, true), Ok(()));
        let wd = wanid_encode(&decap, base).unwrap();
        assert_eq!(wd[1], 0);
        assert_eq!(wd[3], 0xf4ab_aabb);
    }

    #[test]
    fn nat66_rfc6296_and_dslite_sdt19() {
        // Checksum-neutral /48 rewrite with adjustment in word 3 (offset 6, 4th 16-bit word).
        let orig: [u8; 16] = [
            0xfd, 0x00, 0x00, 0x01, 0x00, 0x02, 0x00, 0x03, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x10,
        ];
        // Delta in prefix: fd00->2001, 0001->0db8, 0002->0002; adjust word 3 to keep sum16 equal.
        let mut xlate = orig;
        xlate[0..4].copy_from_slice(&[0x20, 0x01, 0x0d, 0xb8]);
        // Pick xlate[6..8] so ipv6_sum16(xlate) == ipv6_sum16(orig).
        let orig_s = ipv6_sum16(&orig);
        let cur_s = ipv6_sum16(&xlate);
        let old_w3 = u16::from_be_bytes([xlate[6], xlate[7]]);
        let mut diff = (orig_s as u32) + 0xffff - (cur_s as u32) + (old_w3 as u32);
        diff = (diff & 0xffff) + (diff >> 16);
        diff = (diff & 0xffff) + (diff >> 16);
        let new_w3 = if diff == 0xffff { 0 } else { diff as u16 };
        xlate[6..8].copy_from_slice(&new_w3.to_be_bytes());
        assert_eq!(ipv6_sum16(&orig), ipv6_sum16(&xlate));

        let enc = nat66_encode(&orig, &xlate, true).unwrap();
        assert_eq!(enc.words[0], 0xffff_0000);
        assert_eq!(enc.words[1], 0xffff_ffff);
        assert_eq!(enc.words[2], 0x0002_0000);
        assert_eq!(enc.words[3], 0x2001_0db8);
        assert_eq!(enc.dip_adj, 6u32 | ((new_w3 as u32) << 16));

        // Non-checksum-neutral rejected when required.
        let mut bad_csum = xlate;
        bad_csum[7] ^= 0x01;
        assert_eq!(nat66_encode(&orig, &bad_csum, true), Err(EOPNOTSUPP));
        assert!(nat66_encode(&orig, &bad_csum, false).is_ok());

        // >1 changed IID halfword rejected.
        let mut bad_iid = orig;
        bad_iid[9] ^= 1;
        bad_iid[15] ^= 1;
        assert_eq!(nat66_encode(&orig, &bad_iid, false), Err(EOPNOTSUPP));

        // DS-Lite IPv6 reverse-word layout and SDT 0x19 half-block merge.
        let w6 = dslite_ipv6_words(&orig);
        assert_eq!(w6, [0x0000_0010, 0x0000_0000, 0x0002_0003, 0xfd00_0001]);
        let hl = dslite_hl_encode(64, 0x28, 0xabcde);
        assert_eq!(hl, [64u32 << 24, (0xabcde << 12) | (0x28 << 4)]);
        let blk0 = dslite_hl_merge_block([1, 2, 3, 4], 2, hl);
        assert_eq!(dslite_hl_extract_block(blk0, 2), hl);
        assert_eq!(dslite_hl_extract_block(blk0, 3), [3, 4]);
        let blk1 = dslite_hl_merge_block([1, 2, 3, 4], 3, hl);
        assert_eq!(dslite_hl_extract_block(blk1, 3), hl);
        assert_eq!(dslite_hl_extract_block(blk1, 2), [1, 2]);
    }

    #[test]
    fn zoneg_fou_gue_ipip_6in4_gre_encoders() {
        // 1. GUEv6 over IPv4 (32B, ext_active=true).
        let gue6 = ZoneGTunSpec {
            sip: 0xc000_0201,
            dip: 0xc633_6402,
            hdr: 0x0029_0000,
            sport: 5555,
            dport: 6080,
            hlen: 32,
            ttl: 64,
            tos: 0x10,
            flags: WANID_UDP_F_GUE | WANID_UDP_F_SPORT | WANID_UDP_F_IPV6_IN,
            proto: 0,
            _pad: [0; 3],
        };
        // Rejected without ext_active.
        assert_eq!(zoneg_encap_encode(&gue6, false), Err(EOPNOTSUPP));
        let enc = zoneg_encap_encode(&gue6, true).unwrap();
        assert_eq!(enc.sdt2a_hdr[3], 0x4510_0000);
        assert_eq!(enc.sdt2a_hdr[1], 0xc000_0201);
        assert_eq!(enc.sdt2a_hdr[0], 0xc633_6402);
        assert_eq!((enc.sdt2a_hdr[2] >> 16), (64 << 8) | 17);
        assert_eq!(enc.sdt29_meta[3], (5555u32 << 16) | 6080);
        assert_eq!(enc.sdt29_meta[2], 0x0029_0000);
        assert_eq!(enc.sdt29_meta[1], (12u32 << 16) | 32);
        // ext_active flags: UDP(bit0) | GUE(bit1) | IPV6_IN(bit3) = 0x0b.
        assert_eq!(enc.sdt29_meta[0], 0x0b);

        let decap = zoneg_decap_meta_encode(&gue6, true).unwrap();
        assert_eq!(decap, [1, 0, 0, 32]);

        let peer = zoneg_peer_encode(&gue6, true, true).unwrap();
        assert_eq!(peer[3], 0xc000_0201);
        assert_eq!(peer[2], (5555u32 << 16) | 6080);
        assert_eq!(peer[1], 0x0029_0000);
        assert_eq!(
            peer[0],
            (1u32 << 31) | (1u32 << 30) | (17u32 << 16) | (32u32 << 8) | (1 << 4) | (1 << 2) | (1 << 1) | 1
        );

        // 2. Stateless GREv4 (24B, inner IPv4).
        let gre4 = ZoneGTunSpec {
            sip: 0x0a00_0001,
            dip: 0x0a00_0002,
            hdr: ETH_P_IP,
            sport: 0,
            dport: 0,
            hlen: 24,
            ttl: 0, // defaults to 64
            tos: 0,
            flags: WANID_UDP_F_GRE,
            proto: 0,
            _pad: [0; 3],
        };
        let gre_enc = zoneg_encap_encode(&gre4, true).unwrap();
        assert_eq!((gre_enc.sdt2a_hdr[2] >> 16), (64 << 8) | 47);
        assert_eq!(gre_enc.sdt29_meta[3], 0);
        assert_eq!(gre_enc.sdt29_meta[2], 0x0800);
        assert_eq!(gre_enc.sdt29_meta[1], 24);
        assert_eq!(gre_enc.sdt29_meta[0], 1 << 2);

        // 3. 6in4 (20B proto 41) & IPIP (20B proto 4).
        let sit = ZoneGTunSpec {
            sip: 0x0a01_0001,
            dip: 0x0a01_0002,
            hdr: 0,
            sport: 0,
            dport: 0,
            hlen: 20,
            ttl: 64,
            tos: 0,
            flags: WANID_UDP_F_RAW_IP | WANID_UDP_F_IPV6_IN,
            proto: 0,
            _pad: [0; 3],
        };
        assert_eq!(zoneg_outer_proto(&sit), IPPROTO_IPV6);
        let sit_enc = zoneg_encap_encode(&sit, true).unwrap();
        assert_eq!(sit_enc.sdt29_meta[0], 1 << 3);

        let mut bad_ipip = sit;
        bad_ipip.flags = WANID_UDP_F_RAW_IP;
        bad_ipip.hlen = 24;
        assert_eq!(zoneg_encap_encode(&bad_ipip, true), Err(EINVAL));
    }
}
