// SPDX-License-Identifier: GPL-2.0-only
//! ZX279133 / ZX279132 NPU Flow Offload Core (`#![no_std]`, `core`-only).
//!
//! Covers:
//! - [`key`]: 5-tuple normalization (IPv4/IPv6), VID packing, reply-key
//!   derivation, 9-port control-UDP exclusion (`988`), and PON ingress VLAN
//!   rewrite admission (`986`).
//! - [`table`]: Caller-owned 4-bulk DDR cuckoo allocator with 1-hop
//!   Make-Before-Break relocation (`741`), ZCAM 4x5 victim CAM bitmap with
//!   monotonic occupied accounting (`741`/`749`), IKEY bitmap, refcounted age
//!   allocator, and cropped Bank0 age sweep planner (`779`).
//! - [`churn`]: Lockless CPS flow-churn soft-park FSM (`784`), mice-flow
//!   admission gate with 3-pkt SQM fast-track, lockless empty-bucket precheck,
//!   and tiered HW retry backoff (`987`).
//! - [`tunnel`]: Zone-G tunnel peer table refcounting & compaction (`773`/`786`),
//!   32-slot WANID profile sharing, 4-zone PPU IRAM budget guard, and
//!   `zx_sec_udp` (`785`) RFC 6479 1024-bit anti-replay + outer frame parser.
//! - [`dual_wan`]: Multi-WAN role/link transition selective-flush planner (`749`).
//! - [`mcast`]: 256-entry bridge MDB filter, incremental diff planner, and
//!   refcounted SDT 0x0d ACL allocator (`740`/`768`).

pub mod churn;
pub mod dual_wan;
pub mod key;
pub mod mcast;
pub mod table;
pub mod tunnel;

/// Linux negative `-errno` constants (`asm-generic/errno*.h`) shared across
/// the flow offload modules.
pub mod errno {
    pub const OK: i32 = 0;
    pub const EPERM: i32 = -1;
    pub const ENOENT: i32 = -2;
    pub const EIO: i32 = -5;
    pub const EAGAIN: i32 = -11;
    pub const ENOMEM: i32 = -12;
    pub const EBUSY: i32 = -16;
    pub const EEXIST: i32 = -17;
    pub const ENODEV: i32 = -19;
    pub const EINVAL: i32 = -22;
    pub const ENOSPC: i32 = -28;
    pub const EOPNOTSUPP: i32 = -95;
    pub const ESTALE: i32 = -116;
}

/// Bit-exact ZX279133 / ZX279132 hardware CRC & obfuscation primitives used by
/// the flow-engine submodules.
pub(crate) mod hash_prim {
    /// 4-way DDR hash CRC32 polynomials (ZX279133 Bulk 0, ZX279132/133 Bulks 2/3/4).
    pub const DDR_WAY_POLYS: [u32; 4] = [
        0x04c1_1db7,
        0xf4ac_fb13,
        0x2004_4009,
        0x0021_0801,
    ];

    const fn build_crc32_nib_table(poly: u32) -> [u32; 16] {
        let mut tbl = [0u32; 16];
        let mut i: usize = 0;
        while i < 16 {
            let mut crc = (i as u32) << 28;
            let mut bit = 0;
            while bit < 4 {
                if (crc & 0x8000_0000) != 0 {
                    crc = (crc << 1) ^ poly;
                } else {
                    crc <<= 1;
                }
                bit += 1;
            }
            tbl[i] = crc;
            i += 1;
        }
        tbl
    }

    const DDR_CRC32_NIB: [[u32; 16]; 4] = [
        build_crc32_nib_table(DDR_WAY_POLYS[0]),
        build_crc32_nib_table(DDR_WAY_POLYS[1]),
        build_crc32_nib_table(DDR_WAY_POLYS[2]),
        build_crc32_nib_table(DDR_WAY_POLYS[3]),
    ];

    /// Bit-exact `zx279133_crc16()` (reverse byte order, MSB-first, init 0).
    /// Used with `0x1021` (even ZCAM blocks) and `0x8005` (odd ZCAM blocks).
    pub fn crc16_rev(poly: u16, data: &[u8]) -> u16 {
        let mut crc: u16 = 0;
        let mut idx = data.len();
        while idx > 0 {
            idx -= 1;
            if let Some(&b) = data.get(idx) {
                crc ^= (b as u16) << 8;
                let mut bit = 0;
                while bit < 8 {
                    if (crc & 0x8000) != 0 {
                        crc = (crc << 1) ^ poly;
                    } else {
                        crc <<= 1;
                    }
                    bit += 1;
                }
            }
        }
        crc
    }

    /// Bit-exact `zx279133_crc32_nib_calc()` (reverse byte order, MSB-first, init 0)
    /// for DDR way `0..4`. Falls back to way 0 if `way >= 4`.
    pub fn crc32_rev_way(way: u8, data: &[u8]) -> u32 {
        let nib = match DDR_CRC32_NIB.get(way as usize) {
            Some(t) => t,
            None => &DDR_CRC32_NIB[0],
        };
        let mut crc: u32 = 0;
        let mut idx = data.len();
        while idx > 0 {
            idx -= 1;
            if let Some(&b) = data.get(idx) {
                let hi = ((crc >> 28) ^ ((b >> 4) as u32)) as usize & 0x0f;
                crc = (crc << 4) ^ nib[hi];
                let lo = ((crc >> 28) ^ ((b & 0x0f) as u32)) as usize & 0x0f;
                crc = (crc << 4) ^ nib[lo];
            }
        }
        crc
    }

    /// Bit-exact `zx279133_ipv6_crc32()` (forward byte order, MSB-first,
    /// polynomial `0x04c11db7`, carry-in `crc`).
    pub fn crc32_fwd_be(mut crc: u32, data: &[u8]) -> u32 {
        let nib = &DDR_CRC32_NIB[0];
        for &b in data {
            let hi = ((crc >> 28) ^ ((b >> 4) as u32)) as usize & 0x0f;
            crc = (crc << 4) ^ nib[hi];
            let lo = ((crc >> 28) ^ ((b & 0x0f) as u32)) as usize & 0x0f;
            crc = (crc << 4) ^ nib[lo];
        }
        crc
    }

    #[inline]
    fn chacha_qr(a: &mut u32, b: &mut u32, c: &mut u32, d: &mut u32) {
        *a = a.wrapping_add(*b);
        *d ^= *a;
        *d = d.rotate_left(16);
        *c = c.wrapping_add(*d);
        *b ^= *c;
        *b = b.rotate_left(12);
        *a = a.wrapping_add(*b);
        *d ^= *a;
        *d = d.rotate_left(8);
        *c = c.wrapping_add(*d);
        *b ^= *c;
        *b = b.rotate_left(7);
    }

    /// Bit-exact `zx_sec_udp_hdr_mask16()` (Patch 785): 4 ChaCha quarter-round
    /// double-rounds with feed-forward, deriving a 16-byte obfuscation mask
    /// from `(hdr_mask_key[16], icv[16])`.
    pub fn chacha_qr_mask16(key: &[u8; 16], icv: &[u8; 16]) -> [u8; 16] {
        let k0 = u32::from_le_bytes([key[0], key[1], key[2], key[3]]);
        let k1 = u32::from_le_bytes([key[4], key[5], key[6], key[7]]);
        let k2 = u32::from_le_bytes([key[8], key[9], key[10], key[11]]);
        let k3 = u32::from_le_bytes([key[12], key[13], key[14], key[15]]);

        let mut x0 = u32::from_le_bytes([icv[0], icv[1], icv[2], icv[3]]) ^ k0 ^ 0x4653_4543;
        let mut x1 = u32::from_le_bytes([icv[4], icv[5], icv[6], icv[7]]) ^ k1 ^ 0x6170_7865;
        let mut x2 = u32::from_le_bytes([icv[8], icv[9], icv[10], icv[11]]) ^ k2 ^ 0x3320_646e;
        let mut x3 = u32::from_le_bytes([icv[12], icv[13], icv[14], icv[15]]) ^ k3 ^ 0x7962_2d32;

        let (s0, s1, s2, s3) = (x0, x1, x2, x3);
        let mut r = 0;
        while r < 4 {
            chacha_qr(&mut x0, &mut x1, &mut x2, &mut x3);
            chacha_qr(&mut x1, &mut x2, &mut x3, &mut x0);
            r += 1;
        }

        let mut out = [0u8; 16];
        let o0 = x0.wrapping_add(s0) ^ k0;
        let o1 = x1.wrapping_add(s1) ^ k1;
        let o2 = x2.wrapping_add(s2) ^ k2;
        let o3 = x3.wrapping_add(s3) ^ k3;
        out[0..4].copy_from_slice(&o0.to_le_bytes());
        out[4..8].copy_from_slice(&o1.to_le_bytes());
        out[8..12].copy_from_slice(&o2.to_le_bytes());
        out[12..16].copy_from_slice(&o3.to_le_bytes());
        out
    }
}

#[cfg(test)]
mod tests {
    use super::hash_prim::*;

    fn crc32_rev_bitwise(poly: u32, data: &[u8]) -> u32 {
        let mut crc: u32 = 0;
        for &b in data.iter().rev() {
            crc ^= (b as u32) << 24;
            for _ in 0..8 {
                if (crc & 0x8000_0000) != 0 {
                    crc = (crc << 1) ^ poly;
                } else {
                    crc <<= 1;
                }
            }
        }
        crc
    }

    fn crc32_fwd_bitwise(poly: u32, init: u32, data: &[u8]) -> u32 {
        let mut crc = init;
        for &b in data {
            crc ^= (b as u32) << 24;
            for _ in 0..8 {
                if (crc & 0x8000_0000) != 0 {
                    crc = (crc << 1) ^ poly;
                } else {
                    crc <<= 1;
                }
            }
        }
        crc
    }

    #[test]
    fn nibble_crc32_matches_bitwise_for_all_4_ways() {
        let mut input = [0u8; 49];
        for (i, b) in input.iter_mut().enumerate() {
            *b = (i as u8).wrapping_mul(37).wrapping_add(13);
        }
        for way in 0..4u8 {
            let fast = crc32_rev_way(way, &input);
            let slow = crc32_rev_bitwise(DDR_WAY_POLYS[way as usize], &input);
            assert_eq!(fast, slow, "way {way} reverse CRC32 mismatch");
        }
        let fwd_fast = crc32_fwd_be(0x1234_5678, &input);
        let fwd_slow = crc32_fwd_bitwise(DDR_WAY_POLYS[0], 0x1234_5678, &input);
        assert_eq!(fwd_fast, fwd_slow);
    }
}
