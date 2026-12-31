// SPDX-License-Identifier: GPL-2.0-only
//! Bit-exact native L2 bridge multicast hardware codecs (`740`):
//! - SDT `0x0a` IPv4 MCAST (256-bit / 8 words, `(*,G)` tid=2 / `(S,G)` tid=3)
//! - SDT `0x0b` IPv6 MCAST (512-bit / 16 words, `(*,G)` tid=1 / `(S,G)` tid=2)
//! - SDT `0x03` Group replication table (`16384 × 32b` at post-QMG `17170`, 16 ports/group)
//! - SDT `0x0d` ACL VLAN translation (512-bit / 16 words, opcodes `0/1/3/5`, footer `0xe3`)

pub const EINVAL: i32 = -22;

/// Multicast table capacity and SDT `0x03` bank constants (`zx279133-mcast.h`, `740`).
pub const MCAST_MAX_GROUPS: usize = 64;
pub const MCAST_MAX_PORTS: usize = 16;
pub const MCAST_GROUP_BASE: u16 = 1024;
pub const MCAST_GROUP_STRIDE: u16 = 16;
pub const MCAST_GROUP_LIMIT: u32 = 16384;
pub const MCAST_SDT3_POST_QMG_BASE: u32 = 17170;
pub const MCAST_MAX_ACLS: usize = 128;

/// SE multi-hash table IDs (`740`).
pub const MCAST_TID_V4_STAR: u8 = 2;
pub const MCAST_TID_V4_SG: u8 = 3;
pub const MCAST_TID_V6_STAR: u8 = 1;
pub const MCAST_TID_V6_SG: u8 = 2;
pub const MCAST_TID_ACL: u8 = 3;

/// SDT `0x0d` ACL VLAN edit opcodes (`r40[15:12]`, `740`).
#[repr(u8)]
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub enum McastAclVlanOp {
    /// Transparent: `in_vid == out_vid`.
    Keep = 0,
    /// Push outer 802.1Q tag: `in_vid == 0 && out_vid != 0`.
    Push = 1,
    /// Replace outer 802.1Q VID (also sets `r40[20]`): `in_vid != 0 && out_vid != 0 && in_vid != out_vid`.
    Replace = 3,
    /// Strip outer 802.1Q tag: `in_vid != 0 && out_vid == 0`.
    Strip = 5,
}

/// Returns `true` if IPv4 multicast destination `dip` (network byte order) is
/// eligible for hardware offload (rejects `224.0.0.0/24` link-local control
/// and `239.255.255.250` SSDP, matching `zx279133_mcast_v4_allowed`).
#[inline]
pub const fn mcast_v4_allowed(dip: [u8; 4]) -> bool {
    // 224.0.0.0/4: top nibble == 0xe
    if (dip[0] & 0xf0) != 0xe0 {
        return false;
    }
    // Reject 224.0.0.0/24
    if dip[0] == 224 && dip[1] == 0 && dip[2] == 0 {
        return false;
    }
    // Reject 239.255.255.250 (SSDP)
    if dip[0] == 239 && dip[1] == 255 && dip[2] == 255 && dip[3] == 250 {
        return false;
    }
    true
}

/// Returns `true` if IPv6 multicast destination `dip` is eligible for hardware
/// offload (rejects interface-local `ff01::`, link-local `ff02::`, and
/// site-local SSDP `ff05::c`, matching `zx279133_mcast_v6_allowed`).
pub const fn mcast_v6_allowed(dip: &[u8; 16]) -> bool {
    if dip[0] != 0xff {
        return false;
    }
    let scope = dip[1] & 0x0f;
    if scope <= 0x02 {
        return false;
    }
    if dip[1] == 0x05 && dip[15] == 0x0c {
        let mut all_zero = true;
        let mut i = 2;
        while i < 15 {
            if dip[i] != 0 {
                all_zero = false;
                break;
            }
            i += 1;
        }
        if all_zero {
            return false;
        }
    }
    true
}

/// Computes the double-buffered SDT `0x03` group-ID start for `(slot, bank)`
/// (`zx279133_mcast_bank_gid` in `740`).
#[inline]
pub const fn mcast_bank_gid(slot: usize, bank: u8) -> Result<u16, i32> {
    if slot >= MCAST_MAX_GROUPS {
        return Err(EINVAL);
    }
    Ok(MCAST_GROUP_BASE + (((slot * 2) + ((bank & 1) as usize)) as u16) * MCAST_GROUP_STRIDE)
}

/// Builds the 16-byte ZCAM hash key for SDT `0x0a` IPv4 multicast (`740`).
///
/// `dst` and `src` are network-byte-order IPv4 addresses.
pub fn mcast_key_v4(in_vid: u16, dst: [u8; 4], src: Option<[u8; 4]>) -> [u8; 16] {
    let mut key = [0u8; 16];
    let dip_le = u32::from_be_bytes(dst).to_le_bytes();
    key[6] = dip_le[0];
    key[7] = dip_le[1];
    key[8] = dip_le[2];
    key[9] = dip_le[3];
    if let Some(s) = src {
        let sip_le = u32::from_be_bytes(s).to_le_bytes();
        key[10] = sip_le[0];
        key[11] = sip_le[1];
        key[12] = sip_le[2];
        key[13] = sip_le[3];
    }
    let vid_le = (in_vid & 0x0fff).to_le_bytes();
    key[14] = vid_le[0];
    key[15] = vid_le[1];
    key
}

/// Builds the 48-byte ZCAM hash key for SDT `0x0b` IPv6 multicast (`740`).
pub fn mcast_key_v6(in_vid: u16, dst: &[u8; 16], src: Option<&[u8; 16]>) -> [u8; 48] {
    let mut key = [0u8; 48];
    let mut i = 0;
    while i < 16 {
        key[14 + i] = dst[15 - i];
        i += 1;
    }
    if let Some(s) = src {
        let mut j = 0;
        while j < 16 {
            key[30 + j] = s[15 - j];
            j += 1;
        }
    }
    let vid_le = (in_vid & 0x0fff).to_le_bytes();
    key[46] = vid_le[0];
    key[47] = vid_le[1];
    key
}

/// Encodes a 256-bit (8-word) SDT `0x0a` IPv4 multicast ZCAM entry (`740`).
pub fn mcast_v4_zcam_encode(
    in_vid: u16,
    dst: [u8; 4],
    src: Option<[u8; 4]>,
    port_count: u16,
    group_id_start: u16,
) -> Result<[u32; 8], i32> {
    if port_count == 0 || (port_count as usize) > MCAST_MAX_PORTS || in_vid > 0x0fff {
        return Err(EINVAL);
    }
    let is_sg = src.is_some();
    let r37 = ((port_count & 0x3ff) as u32) << 22;
    let r36 = ((if is_sg { 1u32 } else { 0u32 }) << 26) | ((group_id_start as u32) << 9);
    let key16 = mcast_key_v4(in_vid, dst, src);

    let mut bytes = [0u8; 32];
    let r37_le = r37.to_le_bytes();
    let r36_le = r36.to_le_bytes();
    bytes[7] = r37_le[0];
    bytes[8] = r37_le[1];
    bytes[9] = r37_le[2];
    bytes[10] = r37_le[3];
    bytes[11] = r36_le[0];
    bytes[12] = r36_le[1];
    bytes[13] = r36_le[2];
    bytes[14] = r36_le[3];
    let mut i = 0;
    while i < 16 {
        bytes[15 + i] = key16[i];
        i += 1;
    }
    bytes[31] = 0x80 | (2 << 5) | if is_sg { MCAST_TID_V4_SG } else { MCAST_TID_V4_STAR };

    Ok(bytes32_to_words(&bytes))
}

/// Encodes a 512-bit (16-word) SDT `0x0b` IPv6 multicast ZCAM entry (`740`).
pub fn mcast_v6_zcam_encode(
    in_vid: u16,
    dst: &[u8; 16],
    src: Option<&[u8; 16]>,
    port_count: u16,
    group_id_start: u16,
) -> Result<[u32; 16], i32> {
    if port_count == 0 || (port_count as usize) > MCAST_MAX_PORTS || in_vid > 0x0fff {
        return Err(EINVAL);
    }
    let is_sg = src.is_some();
    let r37 = ((port_count & 0x3ff) as u32) << 22;
    let r36 = ((if is_sg { 1u32 } else { 0u32 }) << 26) | ((group_id_start as u32) << 9);
    let key48 = mcast_key_v6(in_vid, dst, src);

    let mut bytes = [0u8; 64];
    let r37_le = r37.to_le_bytes();
    let r36_le = r36.to_le_bytes();
    bytes[7] = r37_le[0];
    bytes[8] = r37_le[1];
    bytes[9] = r37_le[2];
    bytes[10] = r37_le[3];
    bytes[11] = r36_le[0];
    bytes[12] = r36_le[1];
    bytes[13] = r36_le[2];
    bytes[14] = r36_le[3];
    let mut i = 0;
    while i < 48 {
        bytes[15 + i] = key48[i];
        i += 1;
    }
    bytes[63] = 0x80 | (3 << 5) | if is_sg { MCAST_TID_V6_SG } else { MCAST_TID_V6_STAR };

    Ok(bytes64_to_words(&bytes))
}

/// Encodes an SDT `0x03` (`SDT_NO_GROUPID`) multicast replication group into
/// its 4 contiguous 128-bit ERAM blocks (`zx279133_np_mcast_group_write`, `740`).
///
/// Validates 4-entry alignment and `[1024 .. 16384]` bounds; unused trailing
/// slots are zeroed.
pub fn mcast_sdt3_group_encode(
    group_id_start: u16,
    ports: &[u8],
) -> Result<[[u32; 4]; 4], i32> {
    if (group_id_start & 3) != 0
        || group_id_start < MCAST_GROUP_BASE
        || (group_id_start as u32) + (MCAST_GROUP_STRIDE as u32) > MCAST_GROUP_LIMIT
        || ports.len() > MCAST_MAX_PORTS
    {
        return Err(EINVAL);
    }
    let mut blocks = [[0u32; 4]; 4];
    let mut b = 0;
    while b < 4 {
        let mut j = 0;
        while j < 4 {
            let idx = b * 4 + j;
            if let Some(&p) = ports.get(idx) {
                blocks[b][j] = p as u32;
            }
            j += 1;
        }
        b += 1;
    }
    Ok(blocks)
}

/// Computes the SDT `0x03` ERAM block offset relative to `MCAST_SDT3_POST_QMG_BASE`
/// (`group_id_start >> 2`).
#[inline]
pub const fn mcast_sdt3_block_offset(group_id_start: u16) -> u32 {
    (group_id_start >> 2) as u32
}

/// Classifies the SDT `0x0d` ACL VLAN translation opcode (`0 / 1 / 3 / 5`)
/// for `(in_vid, out_vid)`.
#[inline]
pub const fn mcast_acl_vlan_op(in_vid: u16, out_vid: u16) -> McastAclVlanOp {
    let iv = in_vid & 0x0fff;
    let ov = out_vid & 0x0fff;
    if iv == ov {
        McastAclVlanOp::Keep
    } else if iv != 0 && ov == 0 {
        McastAclVlanOp::Strip
    } else if iv != 0 && ov != 0 {
        McastAclVlanOp::Replace
    } else {
        McastAclVlanOp::Push
    }
}

/// Builds the 32-byte ZCAM hash key for SDT `0x0d` multicast ACL (`740`).
pub fn mcast_acl_key(out_port: u8, in_vid: u16) -> [u8; 32] {
    let mut key32 = [0u8; 32];
    let vid_le = (in_vid & 0x0fff).to_le_bytes();
    key32[12] = vid_le[0];
    key32[13] = vid_le[1];
    key32[29] = out_port & 0x3f;
    key32
}

/// Encodes a 512-bit (16-word) SDT `0x0d` multicast ACL ZCAM entry
/// (`zx279133_mcast_acl_write_hw` in `740`).
pub fn mcast_acl_zcam_encode(out_port: u8, in_vid: u16, out_vid: u16) -> Result<[u32; 16], i32> {
    if out_port > 0x3f || in_vid > 0x0fff || out_vid > 0x0fff {
        return Err(EINVAL);
    }
    let key32 = mcast_acl_key(out_port, in_vid);
    let op = mcast_acl_vlan_op(in_vid, out_vid);
    let (r40, r41): (u32, u32) = match op {
        McastAclVlanOp::Keep => (0, 0),
        McastAclVlanOp::Strip => (5u32 << 12, 0),
        McastAclVlanOp::Replace => (
            (1u32 << 20) | (3u32 << 12),
            (0x8100u32 << 16) | ((out_vid & 0x0fff) as u32),
        ),
        McastAclVlanOp::Push => (
            1u32 << 12,
            (0x8100u32 << 16) | ((out_vid & 0x0fff) as u32),
        ),
    };

    let mut bytes = [0u8; 64];
    let r41_le = r41.to_le_bytes();
    let r40_le = r40.to_le_bytes();
    bytes[23] = r41_le[0];
    bytes[24] = r41_le[1];
    bytes[25] = r41_le[2];
    bytes[26] = r41_le[3];
    bytes[27] = r40_le[0];
    bytes[28] = r40_le[1];
    bytes[29] = r40_le[2];
    bytes[30] = r40_le[3];
    let mut i = 0;
    while i < 32 {
        bytes[31 + i] = key32[i];
        i += 1;
    }
    bytes[63] = 0x80 | (3 << 5) | MCAST_TID_ACL; // 0xe3

    Ok(bytes64_to_words(&bytes))
}

#[inline]
fn bytes32_to_words(b: &[u8; 32]) -> [u32; 8] {
    let mut w = [0u32; 8];
    let mut i = 0;
    while i < 8 {
        let o = i * 4;
        w[i] = u32::from_le_bytes([b[o], b[o + 1], b[o + 2], b[o + 3]]);
        i += 1;
    }
    w
}

#[inline]
fn bytes64_to_words(b: &[u8; 64]) -> [u32; 16] {
    let mut w = [0u32; 16];
    let mut i = 0;
    while i < 16 {
        let o = i * 4;
        w[i] = u32::from_le_bytes([b[o], b[o + 1], b[o + 2], b[o + 3]]);
        i += 1;
    }
    w
}

#[cfg(test)]
mod tests {
    use super::*;

    fn to_bytes<const N: usize, const B: usize>(w: &[u32; N]) -> [u8; B] {
        let mut out = [0u8; B];
        for (i, &word) in w.iter().enumerate() {
            out[i * 4..i * 4 + 4].copy_from_slice(&word.to_le_bytes());
        }
        out
    }

    #[test]
    fn mcast_address_filters() {
        assert!(!mcast_v4_allowed([224, 0, 0, 1])); // IGMP
        assert!(!mcast_v4_allowed([224, 0, 0, 251])); // mDNS
        assert!(!mcast_v4_allowed([239, 255, 255, 250])); // SSDP
        assert!(!mcast_v4_allowed([192, 168, 1, 1])); // unicast
        assert!(mcast_v4_allowed([239, 1, 1, 10])); // IPTV

        let ff02 = [0xff, 0x02, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];
        let ff05_ssdp = [0xff, 0x05, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x0c];
        let ff0e_iptv = [0xff, 0x0e, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x12, 0x34];
        assert!(!mcast_v6_allowed(&ff02));
        assert!(!mcast_v6_allowed(&ff05_ssdp));
        assert!(mcast_v6_allowed(&ff0e_iptv));
    }

    #[test]
    fn mcast_sdt0a_sdt0b_and_sdt03_byte_exact() {
        let gid = mcast_bank_gid(3, 1).unwrap();
        assert_eq!(gid, 1024 + (3 * 2 + 1) * 16);

        // IPv4 (S,G) SDT 0x0a: footer = 0x80 | 0x40 | 3 = 0xc3.
        let v4 = mcast_v4_zcam_encode(85, [239, 1, 2, 3], Some([10, 20, 30, 40]), 3, gid).unwrap();
        let b4: [u8; 32] = to_bytes(&v4);
        assert_eq!(b4[31], 0xc3);
        let r37 = u32::from_le_bytes([b4[7], b4[8], b4[9], b4[10]]);
        let r36 = u32::from_le_bytes([b4[11], b4[12], b4[13], b4[14]]);
        assert_eq!(r37, 3u32 << 22);
        assert_eq!(r36, (1u32 << 26) | ((gid as u32) << 9));
        assert_eq!(u32::from_le_bytes([b4[21], b4[22], b4[23], b4[24]]), 0xef01_0203);
        assert_eq!(u32::from_le_bytes([b4[25], b4[26], b4[27], b4[28]]), 0x0a14_1e28);
        assert_eq!(u16::from_le_bytes([b4[29], b4[30]]), 85);

        // IPv6 (*,G) SDT 0x0b: footer = 0x80 | 0x60 | 1 = 0xe1.
        let dst6 = [0xff, 0x0e, 0, 1, 0, 2, 0, 3, 0, 4, 0, 5, 0, 6, 0xab, 0xcd];
        let v6 = mcast_v6_zcam_encode(43, &dst6, None, 2, gid).unwrap();
        let b6: [u8; 64] = to_bytes(&v6);
        assert_eq!(b6[63], 0xe1);
        assert_eq!(b6[29], 0xcd); // bytes[15 + 14] == dst6[15]
        assert_eq!(b6[44], 0xff); // bytes[15 + 29] == dst6[0]
        assert_eq!(u16::from_le_bytes([b6[61], b6[62]]), 43);

        // SDT 0x03 group blocks.
        let blocks = mcast_sdt3_group_encode(gid, &[59, 60, 61, 62, 57]).unwrap();
        assert_eq!(blocks[0], [59, 60, 61, 62]);
        assert_eq!(blocks[1], [57, 0, 0, 0]);
        assert_eq!(blocks[2], [0; 4]);
        assert_eq!(blocks[3], [0; 4]);
        assert_eq!(mcast_sdt3_group_encode(1025, &[59]), Err(EINVAL)); // unaligned
    }

    #[test]
    fn mcast_sdt0d_acl_all_four_vlan_opcodes() {
        // Opcode 0: Keep (85 -> 85).
        let keep = mcast_acl_zcam_encode(59, 85, 85).unwrap();
        let bk: [u8; 64] = to_bytes(&keep);
        assert_eq!(bk[63], 0xe3);
        assert_eq!(u32::from_le_bytes([bk[27], bk[28], bk[29], bk[30]]), 0);
        assert_eq!(u32::from_le_bytes([bk[23], bk[24], bk[25], bk[26]]), 0);
        assert_eq!(u16::from_le_bytes([bk[43], bk[44]]), 85);
        assert_eq!(bk[60], 59);

        // Opcode 1: Push (0 -> 43).
        let push = mcast_acl_zcam_encode(60, 0, 43).unwrap();
        let bp: [u8; 64] = to_bytes(&push);
        assert_eq!(u32::from_le_bytes([bp[27], bp[28], bp[29], bp[30]]), 1u32 << 12);
        assert_eq!(u32::from_le_bytes([bp[23], bp[24], bp[25], bp[26]]), 0x8100_002b);

        // Opcode 3: Replace (85 -> 43) sets BIT(20) | (3 << 12).
        let repl = mcast_acl_zcam_encode(61, 85, 43).unwrap();
        let br: [u8; 64] = to_bytes(&repl);
        assert_eq!(
            u32::from_le_bytes([br[27], br[28], br[29], br[30]]),
            (1u32 << 20) | (3u32 << 12)
        );
        assert_eq!(u32::from_le_bytes([br[23], br[24], br[25], br[26]]), 0x8100_002b);

        // Opcode 5: Strip (85 -> 0).
        let strip = mcast_acl_zcam_encode(62, 85, 0).unwrap();
        let bs: [u8; 64] = to_bytes(&strip);
        assert_eq!(u32::from_le_bytes([bs[27], bs[28], bs[29], bs[30]]), 5u32 << 12);
        assert_eq!(u32::from_le_bytes([bs[23], bs[24], bs[25], bs[26]]), 0);
    }
}
