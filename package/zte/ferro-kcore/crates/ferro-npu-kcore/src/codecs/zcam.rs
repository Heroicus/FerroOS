// SPDX-License-Identifier: GPL-2.0-only
//! Bit-exact ZCAM 4×5 slot math and SE Hash entry codecs:
//! - ZCAM 4 blocks × 5 cells × 256 addrs = 5120 slots (`350`, `740`)
//! - SDT `0x09` L2 Host entry (128-bit / 4 words, `350`)
//! - SDT `0x0e` Fast Multi (256-bit / 8 words) & Fast Full (512-bit / 16 words, `380`, `741`)
//! - SDT `0x6e` Wi-Fi STAID (256-bit / 8 words, `428`)
//! - SDT `0x6f` Wi-Fi MUL MC-to-UC (128-bit / 4 words, `428`)

use crate::hash::{ipv6_tuple_crc32_pair, zcam_crc16};

pub const ZCAM_BLOCKS: u8 = 4;
pub const ZCAM_CELLS: u8 = 5;
pub const ZCAM_ADDRS: usize = 256;
pub const ZCAM_SLOTS: usize = (ZCAM_BLOCKS as usize) * (ZCAM_CELLS as usize) * ZCAM_ADDRS;
pub const ZCAM_CANDIDATES: usize = (ZCAM_BLOCKS as usize) * (ZCAM_CELLS as usize);

pub const FAST_KEY_SIZE: usize = 16;
pub const FAST_DATA_SIZE: usize = 32;

/// SDT `0x09` Host ZCAM selector and fixed response flags (`350`).
pub const HOST_SELECTOR: u8 = 0x00;
pub const HOST_FLAGS: u32 = 0xa000_0000;
pub const HOST_MAX_LIMIT_SLOT: u8 = 31;

/// SDT `0x0e` Fast Multi & Fast Full selectors and footers (`380`).
pub const FAST_MULTI_SELECTOR: u8 = 0x01;
pub const FAST_MULTI_FOOTER: u8 = 0xc1;
pub const FAST_FULL_SELECTOR: u8 = 0x00;
pub const FAST_FULL_FOOTER: u8 = 0xe0;

/// SDT `0x6e` Wi-Fi STAID selector and footer (`428`).
pub const WLTBL_STAID_SELECTOR: u8 = 0x00;
pub const WLTBL_STAID_FOOTER: u8 = 0xc0;

/// SDT `0x6f` Wi-Fi MUL selector and footer (`428`).
pub const WLTBL_MUL_SELECTOR: u8 = 0x07;
pub const WLTBL_MUL_FOOTER: u8 = 0xa7;

/// VLAN edit opcodes for `fast[30][7:6]` (`zx279133-policy.h`).
#[repr(u8)]
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub enum FastVlanEdit {
    Keep = 0,
    Push = 1,
    Pop = 2,
    Replace = 3,
}

/// Physical ZCAM coordinate `(block: 0..4, cell: 0..5, addr: 0..256)`.
#[repr(C)]
#[derive(Copy, Clone, Debug, Default, Eq, PartialEq)]
pub struct ZcamSlot {
    pub block: u8,
    pub cell: u8,
    pub addr: u8,
    pub _pad: u8,
}

/// Converts `(block, cell, addr)` into a linear slot index in `0..5120`.
/// Returns `None` if `block >= 4` or `cell >= 5`.
#[inline]
pub const fn zcam_slot_index(block: u8, cell: u8, addr: u8) -> Option<usize> {
    if block >= ZCAM_BLOCKS || cell >= ZCAM_CELLS {
        return None;
    }
    Some(((block as usize) * (ZCAM_CELLS as usize) + (cell as usize)) * ZCAM_ADDRS + (addr as usize))
}

/// Decodes a linear ZCAM slot index in `0..5120` back into `(block, cell, addr)`.
#[inline]
pub const fn zcam_slot_from_index(slot: usize) -> Option<ZcamSlot> {
    if slot >= ZCAM_SLOTS {
        return None;
    }
    let addr = (slot % ZCAM_ADDRS) as u8;
    let bc = slot / ZCAM_ADDRS;
    let cell = (bc % (ZCAM_CELLS as usize)) as u8;
    let block = (bc / (ZCAM_CELLS as usize)) as u8;
    Some(ZcamSlot {
        block,
        cell,
        addr,
        _pad: 0,
    })
}

/// Computes all 20 (`4 blocks × 5 cells`) ZCAM candidate slots for `(selector, key)`
/// in exact hardware probe order (`zx279133_hosts_zcam_alloc_key_raw` in `350`/`740`).
///
/// `key` must have `1 <= key.len() <= 48`.
pub fn zcam_candidates(selector: u8, key: &[u8]) -> Option<[ZcamSlot; ZCAM_CANDIDATES]> {
    if key.is_empty() || key.len() > 48 {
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

    let mut out = [ZcamSlot {
        block: 0,
        cell: 0,
        addr: 0,
        _pad: 0,
    }; ZCAM_CANDIDATES];
    let mut pos: usize = 0;
    let mut block: u8 = 0;
    while block < ZCAM_BLOCKS {
        let crc = zcam_crc16(block, &hash_input);
        let mut cell: u8 = 0;
        while cell < ZCAM_CELLS {
            if let Some(dst) = out.get_mut(pos) {
                *dst = ZcamSlot {
                    block,
                    cell,
                    addr: (crc >> cell) as u8,
                    _pad: 0,
                };
            }
            pos += 1;
            cell += 1;
        }
        block += 1;
    }
    Some(out)
}

/// Builds the 16-byte ZCAM hash key for an SDT `0x09` L2 Host entry
/// (MAC reversed LSB-first in bytes `0..6`, zero-padded to 16 bytes).
#[inline]
pub const fn host_zcam_key(mac: &[u8; 6]) -> [u8; FAST_KEY_SIZE] {
    [
        mac[5], mac[4], mac[3], mac[2], mac[1], mac[0], 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    ]
}

/// Encodes a 128-bit (4-word) SDT `0x09` L2 Host ZCAM entry (`zx279133_host_entry_build`).
#[inline]
pub const fn host_entry_encode(mac: &[u8; 6], port: u16) -> [u32; 4] {
    let w0 = ((port & 0x0f) as u32) << 28;
    let w1 = (((port >> 4) & 0x03) as u32) | ((mac[5] as u32) << 24);
    let w2 = (mac[4] as u32)
        | ((mac[3] as u32) << 8)
        | ((mac[2] as u32) << 16)
        | ((mac[1] as u32) << 24);
    let w3 = (mac[0] as u32) | HOST_FLAGS;
    [w0, w1, w2, w3]
}

/// Encodes an SDT `0x09` Host ZCAM entry with optional per-MAC PLCR rate-limit
/// slot (`slot < 32`, `upload` at bit 5, `download` at bit 4, `slot` at bits `10:6`),
/// matching `zx279133_host_limit()`.
#[inline]
pub const fn host_entry_encode_with_limit(
    mac: &[u8; 6],
    port: u16,
    slot: u8,
    upload: bool,
    download: bool,
) -> Option<[u32; 4]> {
    if slot > HOST_MAX_LIMIT_SLOT {
        return None;
    }
    let mut w = host_entry_encode(mac, port);
    w[0] |= ((slot as u32) << 6)
        | (if upload { 1u32 << 5 } else { 0 })
        | (if download { 1u32 << 4 } else { 0 });
    Some(w)
}

/// Builds the 16-byte SDT `0x0e` IPv4 fast-flow lookup key
/// (`zx279133_fast_key_build` + `zx279133_fast_key_vid`).
///
/// `src_ip` / `dst_ip` are network byte order (`[a, b, c, d]`); `src_port` /
/// `dst_port` are host byte order; `vid` is the 12-bit VLAN ID (`0` = untagged).
pub fn fast_key_v4(
    src_ip: [u8; 4],
    dst_ip: [u8; 4],
    src_port: u16,
    dst_port: u16,
    ip_proto: u8,
    vid: u16,
) -> [u8; FAST_KEY_SIZE] {
    let mut key = [0u8; FAST_KEY_SIZE];
    let vid_le = vid.to_le_bytes();
    key[0] = vid_le[0];
    key[1] = vid_le[1];

    let dp_le = dst_port.to_le_bytes();
    key[3] = dp_le[0];
    key[4] = dp_le[1];

    let sp_le = src_port.to_le_bytes();
    key[5] = sp_le[0];
    key[6] = sp_le[1];

    // be32_to_cpu(addr) stored little-endian == reversed network bytes.
    let dst_le = u32::from_be_bytes(dst_ip).to_le_bytes();
    key[7] = dst_le[0];
    key[8] = dst_le[1];
    key[9] = dst_le[2];
    key[10] = dst_le[3];

    let src_le = u32::from_be_bytes(src_ip).to_le_bytes();
    key[11] = src_le[0];
    key[12] = src_le[1];
    key[13] = src_le[2];
    key[14] = src_le[3];

    key[15] = ip_proto;
    key
}

/// Builds the 16-byte SDT `0x0e` IPv6 fast-flow lookup key
/// (`zx279133_fast_key_build_v6`), hashing `(dst || src)` into `key[7..11]` and
/// `(src || dst)` into `key[11..15]` via big-endian CRC32 (`0x04c11db7`).
pub fn fast_key_v6(
    src_v6: &[u8; 16],
    dst_v6: &[u8; 16],
    src_port: u16,
    dst_port: u16,
    ip_proto: u8,
) -> [u8; FAST_KEY_SIZE] {
    let mut key = [0u8; FAST_KEY_SIZE];
    let dp_le = dst_port.to_le_bytes();
    key[3] = dp_le[0];
    key[4] = dp_le[1];

    let sp_le = src_port.to_le_bytes();
    key[5] = sp_le[0];
    key[6] = sp_le[1];

    let (dip32, sip32) = ipv6_tuple_crc32_pair(src_v6, dst_v6);
    let dip_le = dip32.to_le_bytes();
    key[7] = dip_le[0];
    key[8] = dip_le[1];
    key[9] = dip_le[2];
    key[10] = dip_le[3];

    let sip_le = sip32.to_le_bytes();
    key[11] = sip_le[0];
    key[12] = sip_le[1];
    key[13] = sip_le[2];
    key[14] = sip_le[3];

    key[15] = ip_proto;
    key
}

/// Applies OEM VLAN response edit fields (`zx279133_vlan_response`) onto a
/// 32-byte Fast response buffer.
#[inline]
pub fn fast_response_apply_vlan(fast: &mut [u8; FAST_DATA_SIZE], edit: FastVlanEdit, tci: u16) {
    let op = edit as u8;
    if op == 0 {
        return;
    }
    fast[30] = (fast[30] & 0x3f) | (op << 6);
    fast[24] = (tci & 0xff) as u8;
    fast[25] = (tci >> 8) as u8;
    let delta: u8 = if op == (FastVlanEdit::Replace as u8) {
        0
    } else {
        2
    };
    fast[16] = fast[16].wrapping_add(delta);
    fast[17] = 0;
    fast[18] = 0;
    fast[19] = 0;
}

/// Applies D-07 PLCR-4K meter response fields (`zx279133_meter_response_ext`)
/// onto a 32-byte Fast response buffer:
/// - Legacy buckets `0..32` (`plcr_id < 2048`): `fast[19][7]=0`, `fast[19][6:2]=bucket`
/// - Extended buckets `>= 96` (`plcr_id 2100..=4095`): `off11 = plcr_id - 2048`,
///   `fast[19][7]=1`, `fast[19][6:2]=off11[4:0]`, `fast[3][7:2]=off11[10:5]`
///   (preserving `fast[3][1:0] = stat[9:8]`).
#[inline]
pub fn fast_response_apply_meter(fast: &mut [u8; FAST_DATA_SIZE], bucket: u16, plcr_id: u16) {
    if bucket < 32 || plcr_id < 2048 {
        fast[19] = (fast[19] & !0xfc) | (((bucket & 31) as u8) << 2);
        fast[3] &= 0x03;
    } else {
        let off11 = (plcr_id - 2048) & 0x7ff;
        fast[19] = (fast[19] & !0xfc) | 0x80 | (((off11 & 0x1f) as u8) << 2);
        fast[3] = (fast[3] & 0x03) | ((((off11 >> 5) & 0x3f) as u8) << 2);
    }
    fast[29] |= 0x20;
}

/// Encodes a 256-bit (8-word) SDT `0x0e` Fast Multi ZCAM entry
/// (`zx279133_fast_multi_table_build` in `zx279133-offload.c`).
pub fn fast_multi_encode(
    fast: &[u8; FAST_DATA_SIZE],
    key: &[u8; FAST_KEY_SIZE],
    age: u32,
) -> [u32; 8] {
    let mut packed = [0u8; 18];
    let mut i = 0;
    while i < 14 {
        let b = fast[17 + i];
        packed[i] |= (b & 0x03) << 6;
        packed[i + 1] |= b >> 2;
        i += 1;
    }
    let f31 = fast[31] as u32;
    let tail = (age << 8) | ((f31 & 0x03) << 6) | ((f31 & !0x03) << 24);
    packed[14] |= (tail & 0xff) as u8;
    packed[15] = ((tail >> 8) & 0xff) as u8;
    packed[16] = ((tail >> 16) & 0xff) as u8;
    packed[17] = ((tail >> 24) & 0xff) as u8;

    let mut bytes = [0u8; 32];
    let mut j = 0;
    while j < 15 {
        bytes[j] = packed[3 + j];
        j += 1;
    }
    let mut k = 0;
    while k < FAST_KEY_SIZE {
        bytes[15 + k] = key[k];
        k += 1;
    }
    bytes[31] = FAST_MULTI_FOOTER;

    bytes32_to_u32_le(&bytes)
}

/// Encodes a 512-bit (16-word) SDT `0x0e` (or DDR Way 1..3 SDT `0x47..0x49`)
/// Fast Full entry (`zx279133_fast_full_table_build` in `zx279133-offload.c`).
///
/// Pass `FAST_FULL_FOOTER` (`0xe0`) for ZCAM / DDR Way 0, or `DDR_WAY_FOOTERS[way]`
/// (`0xe0`, `0xe8`, `0xec`, `0xf0`) for 4-way DDR.
pub fn fast_full_encode(
    fast: &[u8; FAST_DATA_SIZE],
    key: &[u8; FAST_KEY_SIZE],
    age: u32,
    footer: u8,
) -> [u32; 16] {
    let mut resp = *fast;
    // swap(response[0], response[4]) on 32-bit LE words == swap bytes 0..4 with 16..20.
    let mut s = 0;
    while s < 4 {
        let tmp = resp[s];
        resp[s] = resp[16 + s];
        resp[16 + s] = tmp;
        s += 1;
    }
    resp[26] = 0;
    resp[27] &= 0xe0;

    let mut packed = [0u8; FAST_DATA_SIZE + 3];
    let mut i = 0;
    while i < FAST_DATA_SIZE - 1 {
        let b = resp[i];
        packed[i] |= (b & 0x03) << 6;
        packed[i + 1] |= b >> 2;
        i += 1;
    }
    let tail = ((age & 0x3_ffff) << 13) | (((resp[31] & 0x7f) as u32) << 6);
    let mut t = 0;
    while t < 4 {
        packed[31 + t] = packed[31 + t].wrapping_add(((tail >> (8 * t)) & 0xff) as u8);
        t += 1;
    }

    let mut bytes = [0u8; 64];
    let mut j = 0;
    while j < FAST_DATA_SIZE {
        bytes[15 + j] = packed[3 + j];
        j += 1;
    }
    let mut k = 0;
    while k < FAST_KEY_SIZE {
        bytes[47 + k] = key[k];
        k += 1;
    }
    bytes[63] = footer;

    bytes64_to_u32_le(&bytes)
}

/// Builds the 6-byte LSB-first ZCAM hash key for SDT `0x6e` Wi-Fi STAID.
#[inline]
pub const fn staid_zcam_key(mac: &[u8; 6]) -> [u8; 6] {
    [mac[5], mac[4], mac[3], mac[2], mac[1], mac[0]]
}

/// Encodes a 256-bit (8-word) SE Hash SDT `0x6e` Wi-Fi STAID ZCAM entry
/// (`zx279133_wifi_staid_zcam_build` in `428`/`767`, packing `bss_idx` at
/// `r45[15:8]` matching `zx279133-wifi.c`).
pub fn staid_entry_encode(
    mac: &[u8; 6],
    wcid: u16,
    vport: u8,
    tid_addr: u16,
    bss_idx: u8,
    dl_plcr_en: bool,
    dl_plcr_bucket: u8,
) -> [u32; 8] {
    let mut r44 = (((wcid & 0x7ff) as u32) << 8) | (((vport & 0x3f) as u32) << 2);
    if dl_plcr_en {
        r44 |= (1u32 << 26) | (((dl_plcr_bucket & 0x7f) as u32) << 19);
    }
    let r45 = ((tid_addr as u32) << 16) | ((bss_idx as u32) << 8);

    let mut bytes = [0u8; 32];
    bytes[31] = WLTBL_STAID_FOOTER;
    bytes[30] = mac[0];
    bytes[29] = mac[1];
    bytes[28] = mac[2];
    bytes[27] = mac[3];
    bytes[26] = mac[4];
    bytes[25] = mac[5];

    let r44_le = r44.to_le_bytes();
    bytes[21] = r44_le[0];
    bytes[22] = r44_le[1];
    bytes[23] = r44_le[2];
    bytes[24] = r44_le[3];

    let r45_le = r45.to_le_bytes();
    bytes[17] = r45_le[0];
    bytes[18] = r45_le[1];
    bytes[19] = r45_le[2];
    bytes[20] = r45_le[3];

    bytes32_to_u32_le(&bytes)
}

/// Builds the 4-byte ZCAM hash key for SDT `0x6f` Wi-Fi MUL (`tm_wifi_mul`).
#[inline]
pub const fn mul_zcam_key(wcid: u16, vport: u8) -> [u8; 4] {
    let mp = (((wcid & 0x7ff) as u32) << 8) | ((vport & 0x3f) as u32);
    [
        (mp & 0xff) as u8,
        ((mp >> 8) & 0xff) as u8,
        ((mp >> 16) & 0xff) as u8,
        ((mp >> 24) & 0xff) as u8,
    ]
}

/// Encodes a 128-bit (4-word) SE Hash SDT `0x6f` Wi-Fi MUL (`tm_wifi_mul`)
/// ZCAM entry (`zx279133_wifi_mul_zcam_build` in `428`).
pub fn mul_entry_encode(mac: &[u8; 6], wcid: u16, vport: u8) -> [u32; 4] {
    let mp = (((wcid & 0x7ff) as u32) << 8) | ((vport & 0x3f) as u32);
    let r40 = (((vport & 0x3f) as u32) << 18) | ((mac[0] as u32) << 8) | (mac[1] as u32);
    let r41 = u32::from_be_bytes([mac[2], mac[3], mac[4], mac[5]]);

    let mut bytes = [0u8; 16];
    bytes[15] = WLTBL_MUL_FOOTER;
    bytes[14] = ((mp >> 24) & 0xff) as u8;
    bytes[13] = ((mp >> 16) & 0xff) as u8;
    bytes[12] = ((mp >> 8) & 0xff) as u8;
    bytes[11] = (mp & 0xff) as u8;

    let r40_le = r40.to_le_bytes();
    bytes[7] = r40_le[0];
    bytes[8] = r40_le[1];
    bytes[9] = r40_le[2];
    bytes[10] = r40_le[3];

    let r41_le = r41.to_le_bytes();
    bytes[3] = r41_le[0];
    bytes[4] = r41_le[1];
    bytes[5] = r41_le[2];
    bytes[6] = r41_le[3];

    bytes16_to_u32_le(&bytes)
}

#[inline]
fn bytes16_to_u32_le(b: &[u8; 16]) -> [u32; 4] {
    let mut w = [0u32; 4];
    let mut i = 0;
    while i < 4 {
        let o = i * 4;
        w[i] = u32::from_le_bytes([b[o], b[o + 1], b[o + 2], b[o + 3]]);
        i += 1;
    }
    w
}

#[inline]
fn bytes32_to_u32_le(b: &[u8; 32]) -> [u32; 8] {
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
fn bytes64_to_u32_le(b: &[u8; 64]) -> [u32; 16] {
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
    use crate::hash::{DDR_WAY_FOOTERS, zcam_hash_key};

    fn words_to_bytes<const N: usize, const B: usize>(words: &[u32; N]) -> [u8; B] {
        let mut out = [0u8; B];
        for (i, &w) in words.iter().enumerate() {
            out[i * 4..i * 4 + 4].copy_from_slice(&w.to_le_bytes());
        }
        out
    }

    #[test]
    fn zcam_slot_math_and_candidates() {
        assert_eq!(ZCAM_SLOTS, 5120);
        assert_eq!(zcam_slot_index(0, 0, 0), Some(0));
        assert_eq!(zcam_slot_index(3, 4, 255), Some(5119));
        assert_eq!(zcam_slot_index(4, 0, 0), None);
        assert_eq!(zcam_slot_index(0, 5, 0), None);

        for slot in [0usize, 1, 255, 256, 1279, 1280, 5119] {
            let z = zcam_slot_from_index(slot).unwrap();
            assert_eq!(zcam_slot_index(z.block, z.cell, z.addr), Some(slot));
        }
        assert!(zcam_slot_from_index(5120).is_none());

        let key = host_zcam_key(&[0xa6, 0xb0, 0x4d, 0xf6, 0xae, 0xe0]);
        let cands = zcam_candidates(HOST_SELECTOR, &key).unwrap();
        for block in 0..4u8 {
            let crc = zcam_hash_key(HOST_SELECTOR, &key, block).unwrap();
            for cell in 0..5u8 {
                let c = cands[(block as usize) * 5 + (cell as usize)];
                assert_eq!(c.block, block);
                assert_eq!(c.cell, cell);
                assert_eq!(c.addr, (crc >> cell) as u8);
            }
        }
        assert!(zcam_candidates(0, &[]).is_none());
        assert!(zcam_candidates(0, &[0u8; 49]).is_none());
    }

    #[test]
    fn host_sdt09_bit_exact() {
        let mac = [0xa6, 0xb0, 0x4d, 0xf6, 0xae, 0xe0];
        let port = 61u16; // 0x3d: low nibble 0xd, high 2 bits 0x3
        let w = host_entry_encode(&mac, port);
        assert_eq!(w[0], 0xd000_0000);
        assert_eq!(w[1], 0xe000_0003);
        assert_eq!(w[2], 0xb04d_f6ae);
        assert_eq!(w[3], 0xa000_00a6);

        let wl = host_entry_encode_with_limit(&mac, port, 17, true, true).unwrap();
        assert_eq!(wl[0], 0xd000_0000 | (17u32 << 6) | (1u32 << 5) | (1u32 << 4));
        assert_eq!(wl[1..], w[1..]);
        assert!(host_entry_encode_with_limit(&mac, port, 32, true, false).is_none());
    }

    #[test]
    fn fast_multi_and_fast_full_byte_exact() {
        let key = fast_key_v4([192, 168, 10, 20], [1, 1, 1, 1], 54321, 443, 6, 100);
        assert_eq!(u16::from_le_bytes([key[0], key[1]]), 100);
        assert_eq!(u16::from_le_bytes([key[3], key[4]]), 443);
        assert_eq!(u16::from_le_bytes([key[5], key[6]]), 54321);
        assert_eq!(u32::from_le_bytes([key[7], key[8], key[9], key[10]]), 0x0101_0101);
        assert_eq!(u32::from_le_bytes([key[11], key[12], key[13], key[14]]), 0xc0a8_0a14);
        assert_eq!(key[15], 6);

        let mut fast = [0u8; 32];
        for (i, b) in fast.iter_mut().enumerate() {
            *b = ((i as u8).wrapping_mul(13)).wrapping_add(5);
        }
        // Apply VLAN push + extended PLCR 4095 and verify exact bit positions.
        fast[3] = 0x02; // stat[9:8] = 2
        fast[16] = 4; // half_delta = 4 (PPPoE)
        fast[29] = 0x02;
        fast[30] = 0x38;
        fast_response_apply_vlan(&mut fast, FastVlanEdit::Push, 0x0123);
        assert_eq!(fast[30] >> 6, 1);
        assert_eq!(fast[24], 0x23);
        assert_eq!(fast[25], 0x01);
        assert_eq!(fast[16], 6);
        fast_response_apply_meter(&mut fast, 2091, 4095);
        // off11 = 4095 - 2048 = 2047 = 0x7ff -> lo5=0x1f, hi6=0x3f
        assert_eq!(fast[19] & 0xfc, 0x80 | (0x1f << 2));
        assert_eq!(fast[3], 0x02 | (0x3f << 2));
        assert_ne!(fast[29] & 0x20, 0);

        let age = 0x1_2345u32;
        let multi = fast_multi_encode(&fast, &key, age);
        let mb: [u8; 32] = words_to_bytes(&multi);
        assert_eq!(&mb[15..31], &key);
        assert_eq!(mb[31], FAST_MULTI_FOOTER);
        // Verify packed[3..18] == mb[0..15]:
        // packed[3] holds (fast[19]>>2) | ((fast[20]&3)<<6)
        assert_eq!(mb[0], (fast[19] >> 2) | ((fast[20] & 0x03) << 6));
        // packed[15] (mb[12]) holds age[7:0], packed[16] (mb[13]) holds age[15:8]
        assert_eq!(mb[12], (age & 0xff) as u8);
        assert_eq!(mb[13], ((age >> 8) & 0xff) as u8);

        let full = fast_full_encode(&fast, &key, age, DDR_WAY_FOOTERS[2]);
        let fb: [u8; 64] = words_to_bytes(&full);
        assert_eq!(&fb[47..63], &key);
        assert_eq!(fb[63], 0xec);
        // Verify word 0 <-> word 4 swap occurred before bit-shifting:
        // resp[2] == fast[18] == 0, resp[3] == fast[19] == 0xfc, resp[4] == fast[4]
        // => packed[3] (fb[15]) == (resp[2]>>2) | ((resp[3]&3)<<6) == 0
        // => packed[4] (fb[16]) == (resp[3]>>2) | ((resp[4]&3)<<6) == 127
        assert_eq!(fb[15], (fast[18] >> 2) | ((fast[19] & 0x03) << 6));
        assert_eq!(fb[16], (fast[19] >> 2) | ((fast[4] & 0x03) << 6));
        // Verify age[17:0] << 13 in tail (packed[31..35] -> fb[43..47]):
        let tail_got = u32::from_le_bytes([fb[43], fb[44], fb[45], fb[46]]);
        assert_eq!((tail_got >> 13) & 0x3_ffff, age & 0x3_ffff);

        // C-verified bit-exact differential golden vectors for Fast Multi & Fast Full.
        let mut dkey = [0u8; 16];
        let mut dfast = [0u8; 32];
        for i in 0..16 {
            dkey[i] = (i as u8).wrapping_mul(17).wrapping_add(3);
        }
        for i in 0..32 {
            dfast[i] = (i as u8).wrapping_mul(29).wrapping_add(11);
        }
        assert_eq!(
            fast_multi_encode(&dfast, &dkey, 0x2_abcd),
            [
                0xa25b_13cc,
                0xbf78_30e9,
                0x9c55_0dc6,
                0x038e_abcd,
                0x4736_2514,
                0x8b7a_6958,
                0xcfbe_ad9c,
                0xc102_f1e0,
            ]
        );
        assert_eq!(
            fast_full_encode(&dfast, &dkey, 0x2_abcd, DDR_WAY_FOOTERS[2]),
            [
                0x0000_0000,
                0x0000_0000,
                0x0000_0000,
                0x8500_0000,
                0xae67_1fcc,
                0x8b44_3cf5,
                0xa861_19d2,
                0x914a_02ef,
                0xa25b_13d8,
                0x0038_30e9,
                0x9c55_0dc0,
                0x0355_79a3,
                0x4736_2514,
                0x8b7a_6958,
                0xcfbe_ad9c,
                0xec02_f1e0,
            ]
        );
    }

    #[test]
    fn staid_sdt6e_and_mul_sdt6f_byte_exact() {
        let mac = [0x10, 0x22, 0x33, 0x44, 0x55, 0x66];
        let staid = staid_entry_encode(&mac, 0x123, 21, 0x0048, 3, true, 0x55);
        let sb: [u8; 32] = words_to_bytes(&staid);
        assert_eq!(sb[31], 0xc0);
        assert_eq!(&sb[25..31], &[0x66, 0x55, 0x44, 0x33, 0x22, 0x10]);
        let r44 = u32::from_le_bytes([sb[21], sb[22], sb[23], sb[24]]);
        let r45 = u32::from_le_bytes([sb[17], sb[18], sb[19], sb[20]]);
        assert_eq!(
            r44,
            (1u32 << 26) | (0x55u32 << 19) | (0x123u32 << 8) | (21u32 << 2)
        );
        assert_eq!(r45, (0x0048u32 << 16) | (3u32 << 8));
        assert_eq!(sb[17], 0x00);
        assert_eq!(sb[18], 3);
        assert_eq!(sb[19], 0x48);
        assert_eq!(sb[20], 0x00);
        assert_eq!(&sb[0..17], &[0u8; 17]);

        let mul = mul_entry_encode(&mac, 0x123, 21);
        let mb: [u8; 16] = words_to_bytes(&mul);
        assert_eq!(mb[15], 0xa7);
        let mp = (0x123u32 << 8) | 21u32;
        assert_eq!(mb[14], ((mp >> 24) & 0xff) as u8);
        assert_eq!(mb[13], ((mp >> 16) & 0xff) as u8);
        assert_eq!(mb[12], ((mp >> 8) & 0xff) as u8);
        assert_eq!(mb[11], (mp & 0xff) as u8);
        let r40 = u32::from_le_bytes([mb[7], mb[8], mb[9], mb[10]]);
        let r41 = u32::from_le_bytes([mb[3], mb[4], mb[5], mb[6]]);
        assert_eq!(r40, (21u32 << 18) | 0x1022);
        assert_eq!(r41, 0x3344_5566);
        assert_eq!(&mb[0..3], &[0u8; 3]);
    }
}
