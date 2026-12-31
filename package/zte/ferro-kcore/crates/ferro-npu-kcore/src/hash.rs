// SPDX-License-Identifier: GPL-2.0-only
//! Bit-exact ZX279133 / ZX279132 hardware hashing, checksum, and obfuscation
//! primitives (`#![no_std]`, `core`-only, zero floats, panic-free).
//!
//! Covers:
//! - ZCAM reverse-byte CRC16 (`0x1021` for even blocks 0/2, `0x8005` for odd blocks 1/3)
//! - 4-way DDR reverse-byte CRC32 (`0x04c11db7`, `0xf4acfb13`, `0x20044009`, `0x00210801`)
//! - IPv6 big-endian forward-byte CRC32 (`0x04c11db7`) for SPA full-tuple DIP32/SIP32
//! - RFC 1624 incremental IPv4 header checksum updater and Zone-G outer IPv4 base checksum
//! - ChaCha-QR 16-byte Ferro-SEC UDP header obfuscation mask (`785`)

/// ZCAM CRC16 polynomial for even blocks (`0`, `2`).
pub const ZCAM_CRC16_POLY_EVEN: u16 = 0x1021;
/// ZCAM CRC16 polynomial for odd blocks (`1`, `3`).
pub const ZCAM_CRC16_POLY_ODD: u16 = 0x8005;

/// Number of independent DDR hash ways on 4-Bulk DDR (ZX279133 / ZX279132).
pub const DDR_WAYS_MAX: usize = 4;
/// Total 64-byte buckets in 16 MiB SE DDR (`0x0100_0000 >> 6`).
pub const DDR_BUCKETS: u32 = 0x0100_0000 >> 6;
/// Buckets per way in 4-way DDR (`262144 / 4 = 65536`).
pub const DDR_WAY_BUCKETS: u32 = DDR_BUCKETS / (DDR_WAYS_MAX as u32);

/// Way-0 / primary SE DDR CRC32 polynomial (`SDT 0x0e`, Bulk 0).
pub const DDR_CRC32_POLY0: u32 = 0x04c1_1db7;
/// Way-1 SE DDR CRC32 polynomial (`SDT 0x47`, Bulk 2).
pub const DDR_CRC32_POLY1: u32 = 0xf4ac_fb13;
/// Way-2 SE DDR CRC32 polynomial (`SDT 0x48`, Bulk 3).
pub const DDR_CRC32_POLY2: u32 = 0x2004_4009;
/// Way-3 SE DDR CRC32 polynomial (`SDT 0x49`, Bulk 4).
pub const DDR_CRC32_POLY3: u32 = 0x0021_0801;

/// All four SE DDR CRC32 polynomials indexed by way `0..4`.
pub const DDR_CRC32_POLYS: [u32; DDR_WAYS_MAX] = [
    DDR_CRC32_POLY0,
    DDR_CRC32_POLY1,
    DDR_CRC32_POLY2,
    DDR_CRC32_POLY3,
];

/// SE DDR hash selector bytes for ways `0..4` (`hash_input[0]`).
pub const DDR_WAY_SELECTORS: [u8; DDR_WAYS_MAX] = [0x00, 0x08, 0x0c, 0x10];

/// SE DDR 512-bit entry footer bytes (`bytes[63]`) for ways `0..4`.
pub const DDR_WAY_FOOTERS: [u8; DDR_WAYS_MAX] = [0xe0, 0xe8, 0xec, 0xf0];

/// Builds a 16-entry MSB-first nibble lookup table for `poly` at compile time.
pub const fn make_crc32_nib_table(poly: u32) -> [u32; 16] {
    let mut table = [0u32; 16];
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
        table[i] = crc;
        i += 1;
    }
    table
}

/// Precomputed MSB-first 4-bit lookup tables for all four DDR CRC32 ways.
pub const DDR_CRC32_NIB_TABLES: [[u32; 16]; DDR_WAYS_MAX] = [
    make_crc32_nib_table(DDR_CRC32_POLY0),
    make_crc32_nib_table(DDR_CRC32_POLY1),
    make_crc32_nib_table(DDR_CRC32_POLY2),
    make_crc32_nib_table(DDR_CRC32_POLY3),
];

/// ZCAM reverse-byte MSB-first CRC16 (`zx279133_crc16` in `zx279133-host.c`).
///
/// Processes `data` from the last byte down to byte `0` with initial value `0`.
#[inline]
pub fn crc16_rev(poly: u16, data: &[u8]) -> u16 {
    let mut crc: u16 = 0;
    let mut idx = data.len();
    while idx > 0 {
        idx -= 1;
        let b = match data.get(idx) {
            Some(&v) => v,
            None => break,
        };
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
    crc
}

/// Selects the ZCAM CRC16 polynomial for `block` (`0x1021` even, `0x8005` odd)
/// and hashes `data` in hardware reverse-byte order.
#[inline]
pub fn zcam_crc16(block: u8, data: &[u8]) -> u16 {
    let poly = if (block & 1) != 0 {
        ZCAM_CRC16_POLY_ODD
    } else {
        ZCAM_CRC16_POLY_EVEN
    };
    crc16_rev(poly, data)
}

/// Builds the 49-byte ZCAM hash input (`[selector, key..., 0...]`) and computes
/// the ZCAM CRC16 for `block` (`0..4`). Returns `None` if `key` is empty or
/// exceeds 48 bytes or `block >= 4`.
pub fn zcam_hash_key(selector: u8, key: &[u8], block: u8) -> Option<u16> {
    if key.is_empty() || key.len() > 48 || block >= 4 {
        return None;
    }
    let mut hash_input = [0u8; 49];
    hash_input[0] = selector;
    let mut i = 0;
    while i < key.len() {
        if let (Some(dst), Some(&src)) = (hash_input.get_mut(1 + i), key.get(i)) {
            *dst = src;
        }
        i += 1;
    }
    Some(zcam_crc16(block, &hash_input))
}

/// Branchless nibble-table reverse-byte MSB-first CRC32 (`zx279133_crc32_nib_calc`).
#[inline]
pub fn crc32_rev_nib(nib: &[u32; 16], data: &[u8]) -> u32 {
    let mut crc: u32 = 0;
    let mut idx = data.len();
    while idx > 0 {
        idx -= 1;
        let b = match data.get(idx) {
            Some(&v) => v,
            None => break,
        };
        let hi = (((crc >> 28) ^ ((b >> 4) as u32)) & 0x0f) as usize;
        crc = (crc << 4) ^ nib[hi];
        let lo = (((crc >> 28) ^ ((b & 0x0f) as u32)) & 0x0f) as usize;
        crc = (crc << 4) ^ nib[lo];
    }
    crc
}

/// Reverse-byte MSB-first CRC32 (`zx279133_crc32` in `zx279133-offload.c`).
///
/// Uses the precomputed nibble table for any of the four DDR polynomials and
/// falls back to the exact bit-by-bit MSB-first loop for arbitrary polynomials.
pub fn crc32_rev(poly: u32, data: &[u8]) -> u32 {
    match poly {
        DDR_CRC32_POLY0 => crc32_rev_nib(&DDR_CRC32_NIB_TABLES[0], data),
        DDR_CRC32_POLY1 => crc32_rev_nib(&DDR_CRC32_NIB_TABLES[1], data),
        DDR_CRC32_POLY2 => crc32_rev_nib(&DDR_CRC32_NIB_TABLES[2], data),
        DDR_CRC32_POLY3 => crc32_rev_nib(&DDR_CRC32_NIB_TABLES[3], data),
        _ => {
            let mut crc: u32 = 0;
            let mut idx = data.len();
            while idx > 0 {
                idx -= 1;
                let b = match data.get(idx) {
                    Some(&v) => v,
                    None => break,
                };
                crc ^= (b as u32) << 24;
                let mut bit = 0;
                while bit < 8 {
                    if (crc & 0x8000_0000) != 0 {
                        crc = (crc << 1) ^ poly;
                    } else {
                        crc <<= 1;
                    }
                    bit += 1;
                }
            }
            crc
        }
    }
}

/// Computes the reverse-byte CRC32 for DDR `way` (`0..4`).
#[inline]
pub fn crc32_rev_way(way: u8, data: &[u8]) -> Option<u32> {
    let table = DDR_CRC32_NIB_TABLES.get(way as usize)?;
    Some(crc32_rev_nib(table, data))
}

/// Computes the 1-way SE DDR bucket index (`0..DDR_BUCKETS`) for `selector`
/// and a 16-byte fast-flow key (`zx279133_ddr_alloc` single-way path).
pub fn ddr_bucket_1way(selector: u8, key: &[u8; 16]) -> u32 {
    let mut hash_input = [0u8; 49];
    hash_input[0] = selector;
    let mut i = 0;
    while i < 16 {
        hash_input[1 + i] = key[i];
        i += 1;
    }
    let crc = crc32_rev_nib(&DDR_CRC32_NIB_TABLES[0], &hash_input);
    crc & (DDR_BUCKETS - 1)
}

/// Computes the 4-way SE DDR bucket index (`zx279132_ddr_way_bucket`) for `way`
/// in `0..4`, returning `way * 65536 + (crc & 0xffff)`.
pub fn ddr_way_bucket(key: &[u8; 16], way: u8) -> Option<u32> {
    let w = way as usize;
    let &selector = DDR_WAY_SELECTORS.get(w)?;
    let table = DDR_CRC32_NIB_TABLES.get(w)?;
    let mut hash_input = [0u8; 49];
    hash_input[0] = selector;
    let mut i = 0;
    while i < 16 {
        hash_input[1 + i] = key[i];
        i += 1;
    }
    let crc = crc32_rev_nib(table, &hash_input);
    Some(((way as u32) * DDR_WAY_BUCKETS) + (crc & (DDR_WAY_BUCKETS - 1)))
}

/// Forward-byte big-endian MSB-first CRC32 (`0x04c11db7`), matching
/// `zx279133_ipv6_crc32()` used by SPA IPv6 full-tuple hashing.
#[inline]
pub fn ipv6_crc32(mut crc: u32, data: &[u8]) -> u32 {
    let nib = &DDR_CRC32_NIB_TABLES[0];
    let mut i = 0;
    while i < data.len() {
        let b = match data.get(i) {
            Some(&v) => v,
            None => break,
        };
        let hi = (((crc >> 28) ^ ((b >> 4) as u32)) & 0x0f) as usize;
        crc = (crc << 4) ^ nib[hi];
        let lo = (((crc >> 28) ^ ((b & 0x0f) as u32)) & 0x0f) as usize;
        crc = (crc << 4) ^ nib[lo];
        i += 1;
    }
    crc
}

/// Computes the SPA IPv6 full-tuple `(dip32, sip32)` pair:
/// - `dip32 = ipv6_crc32(dst || src)`
/// - `sip32 = ipv6_crc32(src || dst)`
#[inline]
pub fn ipv6_tuple_crc32_pair(src_v6: &[u8; 16], dst_v6: &[u8; 16]) -> (u32, u32) {
    let dip32 = ipv6_crc32(ipv6_crc32(0, dst_v6), src_v6);
    let sip32 = ipv6_crc32(ipv6_crc32(0, src_v6), dst_v6);
    (dip32, sip32)
}

/// Folds a 32-bit one's-complement sum into 16 bits.
#[inline]
const fn fold_csum16(mut sum: u32) -> u16 {
    while (sum >> 16) != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    sum as u16
}

/// Computes the Zone-G outer IPv4 template base checksum
/// (`zx279133_udp_tun_ip4_base_csum` in `773`/`786`), covering all constant
/// header words (`ver/ihl=0x45`, `tos`, `ttl`, `proto`, `sip`, `dip`) with
/// `tot_len = 0`, `id = 0`, `frag_off = 0`.
///
/// `sip_host` and `dip_host` are host-order `u32` (i.e. `u32::from_be_bytes`).
#[inline]
pub const fn ipv4_tun_base_csum(
    tos: u8,
    ttl: u8,
    proto: u8,
    sip_host: u32,
    dip_host: u32,
) -> u16 {
    let sum = (0x4500u32 | (tos as u32))
        + (((ttl as u32) << 8) | (proto as u32))
        + (sip_host >> 16)
        + (sip_host & 0xffff)
        + (dip_host >> 16)
        + (dip_host & 0xffff);
    !fold_csum16(sum)
}

/// Computes the full RFC 791 one's-complement IPv4 header checksum over a
/// 20-byte IPv4 header (ignoring bytes `10..12`, the checksum field itself).
pub fn ipv4_header_csum(hdr: &[u8; 20]) -> u16 {
    let mut sum: u32 = 0;
    let mut i = 0;
    while i < 20 {
        if i != 10 {
            let word = ((hdr[i] as u32) << 8) | (hdr[i + 1] as u32);
            sum += word;
        }
        i += 2;
    }
    !fold_csum16(sum)
}

/// RFC 1624 Eq. 3 incremental IPv4 checksum update for a single 16-bit header
/// field change (`old_val -> new_val`, both in host-order `u16` matching the
/// big-endian 16-bit word value in the packet).
///
/// Formula: `HC' = ~(~HC + ~m + m')` (using 1's-complement arithmetic).
#[inline]
pub const fn rfc1624_update_u16(old_csum: u16, old_val: u16, new_val: u16) -> u16 {
    let sum = ((!old_csum) as u32) + ((!old_val) as u32) + (new_val as u32);
    !fold_csum16(sum)
}

/// RFC 1624 incremental IPv4 checksum update for a 32-bit header field change
/// (e.g. IPv4 source or destination address in host-order `u32`).
#[inline]
pub const fn rfc1624_update_u32(old_csum: u16, old_val: u32, new_val: u32) -> u16 {
    let c1 = rfc1624_update_u16(old_csum, (old_val >> 16) as u16, (new_val >> 16) as u16);
    rfc1624_update_u16(c1, (old_val & 0xffff) as u16, (new_val & 0xffff) as u16)
}

/// Single ChaCha quarter-round (`zx_sec_udp_chacha_qr` in `785`).
#[inline]
pub fn chacha_qr(a: &mut u32, b: &mut u32, c: &mut u32, d: &mut u32) {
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

/// Derives the 16-byte Ferro-SEC UDP header obfuscation mask from
/// `(hdr_mask_key[16], icv[16])` using 4 ChaCha quarter-round double-rounds
/// with feed-forward (`zx_sec_udp_hdr_mask16` in `785`).
pub fn sec_udp_hdr_mask16(key: &[u8; 16], icv: &[u8; 16]) -> [u8; 16] {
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

    let o0 = (x0.wrapping_add(s0) ^ k0).to_le_bytes();
    let o1 = (x1.wrapping_add(s1) ^ k1).to_le_bytes();
    let o2 = (x2.wrapping_add(s2) ^ k2).to_le_bytes();
    let o3 = (x3.wrapping_add(s3) ^ k3).to_le_bytes();

    [
        o0[0], o0[1], o0[2], o0[3], o1[0], o1[1], o1[2], o1[3], o2[0], o2[1], o2[2], o2[3],
        o3[0], o3[1], o3[2], o3[3],
    ]
}

/// Applies symmetric 16-byte XOR obfuscation (`zx_sec_udp_hdr_xor16`).
#[inline]
pub fn sec_udp_hdr_xor16(src: &[u8; 16], mask: &[u8; 16]) -> [u8; 16] {
    let mut out = [0u8; 16];
    let mut i = 0;
    while i < 16 {
        out[i] = src[i] ^ mask[i];
        i += 1;
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn crc32_rev_bit_ref(poly: u32, data: &[u8]) -> u32 {
        let mut crc: u32 = 0;
        for &b in data.iter().rev() {
            crc ^= (b as u32) << 24;
            for _ in 0..8 {
                crc = if (crc & 0x8000_0000) != 0 {
                    (crc << 1) ^ poly
                } else {
                    crc << 1
                };
            }
        }
        crc
    }

    fn ipv6_crc32_bit_ref(mut crc: u32, data: &[u8]) -> u32 {
        for &b in data {
            crc ^= (b as u32) << 24;
            for _ in 0..8 {
                crc = if (crc & 0x8000_0000) != 0 {
                    (crc << 1) ^ DDR_CRC32_POLY0
                } else {
                    crc << 1
                };
            }
        }
        crc
    }

    #[test]
    fn crc16_rev_golden_vectors() {
        // Single-byte MSB-first step check: 0x80 << 8 = 0x8000 -> after 1 shift = poly, etc.
        let zero49 = [0u8; 49];
        assert_eq!(crc16_rev(ZCAM_CRC16_POLY_EVEN, &zero49), 0);
        assert_eq!(crc16_rev(ZCAM_CRC16_POLY_ODD, &zero49), 0);

        // Input [0x01] -> crc = 0x0100; 8 shifts -> 0x1021 / 0x8005
        assert_eq!(crc16_rev(ZCAM_CRC16_POLY_EVEN, &[0x01]), 0x1021);
        assert_eq!(crc16_rev(ZCAM_CRC16_POLY_ODD, &[0x01]), 0x8005);

        // Verify reverse-byte ordering: [0x39, ..., 0x31] reversed is ASCII "123456789".
        // Standard XMODEM CRC-16/CCITT (init=0, poly=0x1021) of "123456789" == 0x31c3.
        let rev_123456789 = *b"987654321";
        assert_eq!(crc16_rev(ZCAM_CRC16_POLY_EVEN, &rev_123456789), 0x31c3);
        // CRC-16/BUYPASS (init=0, poly=0x8005) of "123456789" == 0xfee8.
        assert_eq!(crc16_rev(ZCAM_CRC16_POLY_ODD, &rev_123456789), 0xfee8);

        // Block parity selection & key length checks.
        assert_eq!(zcam_crc16(0, &rev_123456789), 0x31c3);
        assert_eq!(zcam_crc16(1, &rev_123456789), 0xfee8);
        assert_eq!(zcam_crc16(2, &rev_123456789), 0x31c3);
        assert_eq!(zcam_crc16(3, &rev_123456789), 0xfee8);

        assert!(zcam_hash_key(0x00, &[], 0).is_none());
        assert!(zcam_hash_key(0x00, &[0u8; 49], 0).is_none());
        assert!(zcam_hash_key(0x00, &[1u8; 16], 4).is_none());

        let key16 = [
            0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e,
            0x0f, 0x10,
        ];
        let mut raw = [0u8; 49];
        raw[0] = 0x01;
        raw[1..17].copy_from_slice(&key16);
        assert_eq!(zcam_hash_key(0x01, &key16, 0), Some(crc16_rev(0x1021, &raw)));
        assert_eq!(zcam_hash_key(0x01, &key16, 1), Some(crc16_rev(0x8005, &raw)));
    }

    #[test]
    fn ddr_4way_crc32_nibble_matches_bit_reference() {
        // Verify exact nibble table against bit-by-bit reference for all 4 DDR polys.
        let mut sample = [0u8; 49];
        for (i, b) in sample.iter_mut().enumerate() {
            *b = ((i as u8).wrapping_mul(37)).wrapping_add(0xa5);
        }
        for way in 0..4u8 {
            let poly = DDR_CRC32_POLYS[way as usize];
            let expected = crc32_rev_bit_ref(poly, &sample);
            assert_eq!(crc32_rev(poly, &sample), expected);
            assert_eq!(crc32_rev_way(way, &sample), Some(expected));
        }
        assert!(crc32_rev_way(4, &sample).is_none());

        // Verify known standard CRC-32/CKSUM (init=0, poly=0x04c11db7, no xorout)
        // on "123456789" (fed reversed): 0x89a1897f.
        let rev_123456789 = *b"987654321";
        assert_eq!(crc32_rev(DDR_CRC32_POLY0, &rev_123456789), 0x89a1_897f);

        // Verify 4-way bucket math stays within each way's 65536-slot partition.
        let key = [
            0x00, 0x00, 0x00, 0xbb, 0x01, 0x39, 0x30, 0x08, 0x08, 0x08, 0x08, 0x01, 0x0a, 0xa8,
            0xc0, 0x06,
        ];
        for way in 0..4u8 {
            let bkt = ddr_way_bucket(&key, way).unwrap();
            let lo = (way as u32) * DDR_WAY_BUCKETS;
            let hi = lo + DDR_WAY_BUCKETS;
            assert!(bkt >= lo && bkt < hi);
        }
        assert!(ddr_way_bucket(&key, 4).is_none());
        // 1-way bucket with selector 0 matches way-0 CRC masked to 18 bits.
        let b1 = ddr_bucket_1way(0x00, &key);
        let b0 = ddr_way_bucket(&key, 0).unwrap();
        assert_eq!(b1 & 0xffff, b0);
    }

    #[test]
    fn ipv6_be_crc32_golden_and_differential() {
        assert_eq!(ipv6_crc32(0, b"123456789"), 0x89a1_897f);

        let src: [u8; 16] = [
            0x20, 0x01, 0x0d, 0xb8, 0x00, 0x01, 0x00, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x0a,
        ];
        let dst: [u8; 16] = [
            0x24, 0x0e, 0x03, 0xb7, 0x12, 0x34, 0x56, 0x78, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff,
            0x00, 0x01,
        ];
        let (dip32, sip32) = ipv6_tuple_crc32_pair(&src, &dst);
        let mut ds = [0u8; 32];
        ds[..16].copy_from_slice(&dst);
        ds[16..].copy_from_slice(&src);
        let mut sd = [0u8; 32];
        sd[..16].copy_from_slice(&src);
        sd[16..].copy_from_slice(&dst);
        assert_eq!(dip32, ipv6_crc32_bit_ref(0, &ds));
        assert_eq!(sip32, ipv6_crc32_bit_ref(0, &sd));
        assert_ne!(dip32, sip32);
    }

    #[test]
    fn rfc1624_incremental_csum_matches_full_recompute() {
        // Construct a real 20-byte IPv4 header and verify incremental updates
        // across tot_len, TTL, and SIP/DIP rewrites, including 0x0000 / 0xffff boundaries.
        let mut hdr = [
            0x45, 0x00, 0x00, 0x54, // ver/ihl, tos=0, tot_len=84
            0x12, 0x34, 0x40, 0x00, // id, DF
            0x40, 0x11, 0x00, 0x00, // ttl=64, proto=UDP(17), csum placeholder
            0xc0, 0xa8, 0x0a, 0x01, // 192.168.10.1
            0xcb, 0x00, 0x71, 0x02, // 203.0.113.2
        ];
        let orig_csum = ipv4_header_csum(&hdr);

        // Verify Zone-G base csum + RFC 1624 update for tot_len + id + frag == full header csum.
        let base = ipv4_tun_base_csum(0x00, 64, 17, 0xc0a8_0a01, 0xcb00_7102);
        let c1 = rfc1624_update_u16(base, 0x0000, 0x0054);
        let c2 = rfc1624_update_u16(c1, 0x0000, 0x1234);
        let c3 = rfc1624_update_u16(c2, 0x0000, 0x4000);
        assert_eq!(c3, orig_csum);

        // Change TTL 64 -> 63 (word [8..10]: 0x4011 -> 0x3f11).
        hdr[8] = 63;
        let inc_ttl = rfc1624_update_u16(orig_csum, 0x4011, 0x3f11);
        assert_eq!(inc_ttl, ipv4_header_csum(&hdr));

        // Change SIP 192.168.10.1 -> 198.51.100.77.
        hdr[12..16].copy_from_slice(&[198, 51, 100, 77]);
        let inc_sip = rfc1624_update_u32(inc_ttl, 0xc0a8_0a01, 0xc633_644d);
        assert_eq!(inc_sip, ipv4_header_csum(&hdr));

        // RFC 1624 Section 5 corner case: 0x0000 -> 0xffff transition (no -0 corruption).
        let corner = rfc1624_update_u16(0xdd2f, 0x5555, 0x3285);
        assert_eq!(corner, 0x0000);
        // Updating 0x3285 back to 0x5555 must recover 0xdd2f.
        assert_eq!(rfc1624_update_u16(corner, 0x3285, 0x5555), 0xdd2f);
    }

    #[test]
    fn chacha_qr_and_sec_udp_mask16_golden() {
        // RFC 8439 Section 2.1.1 ChaCha quarter-round test vector.
        let (mut a, mut b, mut c, mut d) =
            (0x1111_1111u32, 0x0102_0304u32, 0x9b8d_6f43u32, 0x0123_4567u32);
        chacha_qr(&mut a, &mut b, &mut c, &mut d);
        assert_eq!(a, 0xea2a_92f4);
        assert_eq!(b, 0xcb1c_f8ce);
        assert_eq!(c, 0x4581_472e);
        assert_eq!(d, 0x5881_c4bb);

        // Verify exact C parity and involution (encrypt == decrypt) for mask16.
        let key: [u8; 16] = [
            0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d,
            0x0e, 0x0f,
        ];
        let icv: [u8; 16] = [
            0xf0, 0xe1, 0xd2, 0xc3, 0xb4, 0xa5, 0x96, 0x87, 0x78, 0x69, 0x5a, 0x4b, 0x3c, 0x2d,
            0x1e, 0x0f,
        ];
        let m1 = sec_udp_hdr_mask16(&key, &icv);
        let m2 = sec_udp_hdr_mask16(&key, &icv);
        assert_eq!(m1, m2);
        assert_ne!(m1, [0u8; 16]);

        // Changing 1 bit of ICV produces a completely different mask (avalanche).
        let mut icv2 = icv;
        icv2[0] ^= 0x01;
        let m3 = sec_udp_hdr_mask16(&key, &icv2);
        assert_ne!(m1, m3);

        // Symmetric XOR round-trip.
        let hdr: [u8; 16] = [
            0x11, 0x00, 0x00, 0x04, 0xde, 0xad, 0xbe, 0xef, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x42,
        ];
        let enc = sec_udp_hdr_xor16(&hdr, &m1);
        assert_ne!(enc, hdr);
        assert_eq!(sec_udp_hdr_xor16(&enc, &m1), hdr);

        // C-verified differential golden vector (verbatim zx_sec_udp_hdr_mask16 + CRC16/CRC32).
        let mut dkey = [0u8; 16];
        let mut dicv = [0u8; 16];
        for i in 0..16 {
            dkey[i] = (i as u8).wrapping_mul(17).wrapping_add(3);
            dicv[i] = 0xf0u8.wrapping_sub((i as u8).wrapping_mul(7));
        }
        assert_eq!(
            sec_udp_hdr_mask16(&dkey, &dicv),
            [
                0xc9, 0xbb, 0x28, 0x81, 0x8b, 0xc7, 0x8f, 0x69, 0x18, 0x91, 0x86, 0x97, 0x51,
                0x43, 0x5b, 0xe8,
            ]
        );
        let mut h49 = [0u8; 49];
        h49[0] = 0x0c;
        h49[1..17].copy_from_slice(&dkey);
        assert_eq!(zcam_crc16(0, &h49), 0x8d2a);
        assert_eq!(zcam_crc16(1, &h49), 0x8cb1);
        assert_eq!(crc32_rev_way(0, &h49), Some(0xc101_e5be));
        assert_eq!(crc32_rev_way(1, &h49), Some(0x37c7_d464));
        assert_eq!(crc32_rev_way(2, &h49), Some(0xbd55_0594));
        assert_eq!(crc32_rev_way(3, &h49), Some(0xae86_0be3));
    }
}
