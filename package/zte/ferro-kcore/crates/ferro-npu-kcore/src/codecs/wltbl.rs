// SPDX-License-Identifier: GPL-2.0-only
//! Bit-exact Wi-Fi WLTBL SE ERAM codecs & readback verifiers (`428`, `745`, `746`, `775`):
//! - SDT `0x64` Global (`27378`, MTU `1600`/`2048`, D-17b WMM QoS, D-17c MC2UC)
//! - SDT `0x65` BSSID (`27379`, incl. `r36[29]` IDM PS fence bit + policy flags)
//! - SDT `0x66` BAID (`27412`, 32b × 64, roaming-safe ownership check)
//! - SDT `0x67` TID (`27428`, 64b × 1200, `r41[21:13]` QID routing + `r40[7]` valid check)
//! - SDT `0x68` SSID (`28028`, 32b × 64)

pub const EINVAL: i32 = -22;

/// WLTBL post-QMG SE ERAM base block indices (`428`).
pub const WLTBL_GLOBAL_BASE_BLK: u32 = 27378;
pub const WLTBL_BSSID_BASE_BLK: u32 = 27379;
pub const WLTBL_BAID_BASE_BLK: u32 = 27412;
pub const WLTBL_TID_BASE_BLK: u32 = 27428;
pub const WLTBL_SSID_BASE_BLK: u32 = 28028;

/// Wi-Fi logical port and table dimension invariants (`428`).
pub const WIFI_VPORT_BASE: u8 = 16;
pub const WIFI_VPORT_MAX: u8 = 47;
pub const WIFI_IDM_PUNT_Q: u32 = 11;
pub const WIFI_MAX_STA_SLOTS: u16 = 148;
pub const WIFI_TOTAL_TID_SLOTS: u16 = 1200;
pub const WIFI_MAX_BAIDS: u8 = 64;
pub const WIFI_STAID_NUM: u32 = 150;

/// SDT `0x64` Global (`r32 = gnode[1]`) flags (`428`).
pub const WIFI_GLOBAL_F_EXIST: u32 = 1 << 31;
pub const WIFI_GLOBAL_F_MUL_TO_UNI_DIS: u32 = 1 << 30;
pub const WIFI_GLOBAL_F_WMM_QOS: u32 = 1 << 28;

/// OEM G100S 48 MiB WOE TX slot MTU (`775`) and default fallback MTU (`428`).
pub const WIFI_MTU_G100S_48M: u16 = 1600;
pub const WIFI_MTU_DEFAULT: u16 = 2048;
pub const WIFI_MTU_MIN: u16 = 1500;
pub const WIFI_MTU_MAX: u16 = 2048;

/// SDT `0x65` BSSID (`r36 = bnode[3]`) flags (`428`, `745`).
pub const WIFI_VPORT_F_VALID: u32 = 1 << 31;
pub const WIFI_VPORT_F_WOE1: u32 = 1 << 30;
/// MLD PS IDM fence bit (`r36[29]`): diverts D-16 unicast to PC 4934 -> trap `0x64` IDM Q11.
pub const WIFI_VPORT_F_IDM: u32 = 1 << 29;
pub const WIFI_VPORT_F_VALID_WCID: u32 = 1 << 27;
pub const WIFI_VPORT_F_QOS_DSCP: u32 = 1 << 25;
pub const WIFI_VPORT_F_ISOLATE: u32 = 1 << 24;
pub const WIFI_VPORT_F_HAIRPIN_CPU: u32 = 1 << 23;
pub const WIFI_VPORT_F_MC2UC: u32 = 1 << 22;

/// Allowed per-VAP policy flags (excluding `WIFI_VPORT_F_IDM`).
pub const WIFI_VPORT_POLICY_MASK: u32 =
    WIFI_VPORT_F_ISOLATE | WIFI_VPORT_F_HAIRPIN_CPU | WIFI_VPORT_F_MC2UC;

/// SDT `0x67` TID bitmasks (`428`, `746`).
pub const TID_R40_VALID_BIT: u32 = 1 << 7;
pub const TID_R41_QID_MASK: u32 = 0x003f_e000; // GENMASK(21, 13)
pub const TID_EXT_WOE_QID_BAND0: u32 = 0x1b1;
pub const TID_EXT_WOE_QID_BAND1: u32 = 0x1b3;

/// Multicast reserved TID slot index (`148` for band 0, `149` for band 1).
#[inline]
pub const fn wifi_mc_tid_slot(band_idx: u8) -> u16 {
    148 + ((band_idx & 1) as u16)
}

/// Normalizes WOE `tx_buf_size` into a valid SDT `0x64` `wifi_mtu` (`775`):
/// values in `1500..=2048` (e.g. `1600` on G100S 48 MiB) are preserved;
/// all other values (including `> u16::MAX`) fall back to `2048`.
#[inline]
pub const fn normalize_wifi_mtu(tx_buf_size: u32) -> u16 {
    if tx_buf_size >= WIFI_MTU_MIN as u32 && tx_buf_size <= WIFI_MTU_MAX as u32 {
        tx_buf_size as u16
    } else {
        WIFI_MTU_DEFAULT
    }
}

/// Encodes SDT `0x64` Global 128-bit ERAM block (`zx279133_np_wltbl_init_locked`, `428`/`775`).
///
/// `gnode[1] -> r32`, `gnode[0] -> r33` (`wifi_mtu << 16`).
pub const fn global_encode(
    woe_hw_active: bool,
    wmm_qos_en: bool,
    mul_to_uni_en: bool,
    d17_loaded: bool,
    tx_buf_size: u32,
) -> [u32; 4] {
    if !woe_hw_active {
        return [0; 4];
    }
    let mtu = normalize_wifi_mtu(tx_buf_size);
    let mut r32 = WIFI_GLOBAL_F_EXIST | (WIFI_IDM_PUNT_Q << 9) | WIFI_STAID_NUM;
    if !(mul_to_uni_en && d17_loaded) {
        r32 |= WIFI_GLOBAL_F_MUL_TO_UNI_DIS;
    }
    if wmm_qos_en && d17_loaded {
        r32 |= WIFI_GLOBAL_F_WMM_QOS;
    }
    [(mtu as u32) << 16, r32, 0, 0]
}

/// Verifies an SDT `0x64` Global readback block against expected words.
#[inline]
pub const fn verify_global(readback: [u32; 4], expected: [u32; 4]) -> bool {
    readback[0] == expected[0]
        && readback[1] == expected[1]
        && readback[2] == expected[2]
        && readback[3] == expected[3]
}

/// Encodes SDT `0x65` BSSID 128-bit ERAM block (`bnode[3..0] -> r36..r39`,
/// `zx279133_np_wltbl_bssid_write_locked` in `428` + `r36[29]` IDM fence in `745`).
pub fn bssid_encode(
    vport: u8,
    bssid: Option<&[u8; 6]>,
    band_idx: u8,
    bss_idx: u8,
    extra_flags: u32,
    valid: bool,
) -> Result<[u32; 4], i32> {
    if vport < WIFI_VPORT_BASE || vport > WIFI_VPORT_MAX || band_idx > 1 {
        return Err(EINVAL);
    }
    if !valid {
        return Ok([0; 4]);
    }
    let woe_qid_132: u32 = if band_idx != 0 { 0x192 } else { 0x191 };
    let woe_port: u32 = if band_idx != 0 { 0x32 } else { 0x31 };
    let mc_tid_addr = (wifi_mc_tid_slot(band_idx) as u32) * 8;
    let flags = extra_flags & (WIFI_VPORT_POLICY_MASK | WIFI_VPORT_F_IDM);

    let r36 = WIFI_VPORT_F_VALID
        | ((band_idx as u32) << 30)
        | WIFI_VPORT_F_VALID_WCID
        | WIFI_VPORT_F_QOS_DSCP
        | flags
        | (bss_idx as u32);
    let r37 = (0x3ffu32 << 21) | (woe_qid_132 << 12) | (woe_port << 6) | (WIFI_IDM_PUNT_Q << 1);
    let mut r38 = mc_tid_addr << 16;
    let mut r39 = 0u32;
    if let Some(mac) = bssid {
        r38 |= ((mac[0] as u32) << 8) | (mac[1] as u32);
        r39 = u32::from_be_bytes([mac[2], mac[3], mac[4], mac[5]]);
    }

    Ok([r39, r38, r37, r36])
}

/// Sets or clears the `r36[29]` IDM PS fence bit (`WIFI_VPORT_F_IDM`) on an
/// encoded SDT `0x65` BSSID block (`zx279133_np_mld_ps_locked` in `745`).
#[inline]
pub const fn bssid_set_idm_fence(mut bnode: [u32; 4], asleep: bool) -> [u32; 4] {
    if asleep {
        bnode[3] |= WIFI_VPORT_F_IDM;
    } else {
        bnode[3] &= !WIFI_VPORT_F_IDM;
    }
    bnode
}

/// Returns `true` if `r36[29]` (`WIFI_VPORT_F_IDM`) is set in an SDT `0x65` block.
#[inline]
pub const fn bssid_idm_fence_is_set(bnode: [u32; 4]) -> bool {
    (bnode[3] & WIFI_VPORT_F_IDM) != 0
}

/// Verifies an SDT `0x65` BSSID readback block (`zx279133_np_mld_read_locked` /
/// `zx279133_np_mld_verify_locked` in `745`).
///
/// When `check_idm_bit` is `false`, `r36[29]` is masked out (pre-toggle sanity check);
/// when `true`, `r36[29]` must also match `expected[3]`.
#[inline]
pub const fn verify_bssid(readback: [u32; 4], expected: [u32; 4], check_idm_bit: bool) -> bool {
    let w3_mask = if check_idm_bit {
        u32::MAX
    } else {
        !WIFI_VPORT_F_IDM
    };
    ((readback[3] ^ expected[3]) & w3_mask) == 0
        && readback[2] == expected[2]
        && readback[1] == expected[1]
        && readback[0] == expected[0]
}

/// Encodes one 32-bit SDT `0x66` BAID lane (`zx279133_np_wltbl_baid_update_locked`).
#[inline]
pub const fn baid_word_encode(wcid: u16, vport: u8, tid: u8) -> u32 {
    (1u32 << 31)
        | (((vport & 0x3f) as u32) << 16)
        | (((tid & 0x0f) as u32) << 12)
        | ((wcid & 0x3ff) as u32)
}

/// Computes `(block_offset, lane)` for `baid` (`0..64`) within SDT `0x66`.
#[inline]
pub const fn baid_location(baid: u8) -> Result<(u32, usize), i32> {
    if baid >= WIFI_MAX_BAIDS {
        return Err(EINVAL);
    }
    Ok(((baid / 4) as u32, (baid & 3) as usize))
}

/// Returns `true` if the existing SDT `0x66` lane `cur` is owned by `(wcid, vport)`
/// and therefore safe to clear without clobbering a roamed session (`428`).
#[inline]
pub const fn baid_owned_by(cur: u32, wcid: u16, vport: u8) -> bool {
    (cur & (1u32 << 31)) != 0
        && (cur & 0x3ff) == ((wcid & 0x3ff) as u32)
        && ((cur >> 16) & 0x3f) == ((vport & 0x3f) as u32)
}

/// Applies a roaming-safe SDT `0x66` BAID RMW update to a 4-word ERAM block.
///
/// Returns `Ok((updated_block, modified))`. When `valid == false` and the lane
/// is invalid or reassigned to another `(wcid, vport)`, leaves the block untouched
/// and returns `Ok((block, false))`.
pub fn baid_apply_rmw(
    mut block: [u32; 4],
    baid: u8,
    wcid: u16,
    vport: u8,
    tid: u8,
    valid: bool,
) -> Result<([u32; 4], bool), i32> {
    let (_blk_off, lane) = baid_location(baid)?;
    let cur = block[lane];
    if !valid {
        if !baid_owned_by(cur, wcid, vport) {
            return Ok((block, false));
        }
        block[lane] = 0;
        return Ok((block, true));
    }
    let next = baid_word_encode(wcid, vport, tid);
    block[lane] = next;
    Ok((block, next != cur))
}

/// Verifies an SDT `0x66` BAID lane readback.
#[inline]
pub const fn verify_baid(block: [u32; 4], baid: u8, expected: u32) -> bool {
    if baid >= WIFI_MAX_BAIDS {
        return false;
    }
    block[(baid & 3) as usize] == expected
}

/// Encoded 64-bit SDT `0x67` TID pair `(r40, r41)`.
#[repr(C)]
#[derive(Copy, Clone, Debug, Default, Eq, PartialEq)]
pub struct TidWords {
    pub r40: u32,
    pub r41: u32,
}

/// Encodes SDT `0x67` TID `(r40, r41)` (`zx279133_np_wltbl_tid_write_locked` in `428`/`746`).
///
/// - When `tcf_qid` is `Some(qid)`, `r41[21:13]` encodes `qid` (TCF private or MC QID `24..=191`).
/// - When `tcf_qid` is `None`, `r41[21:13]` uses EXT default (`0x1b1` band 0, `0x1b3` band 1).
/// - On ZX279132 (`is_zx279132 == true`), `r40` sets `BIT(9)` instead of `BIT(8)` and `r41 = 0`.
pub fn tid_encode(
    band_idx: u8,
    baid: u8,
    baid_valid: bool,
    valid: bool,
    is_zx279132: bool,
    tcf_qid: Option<u16>,
) -> Result<TidWords, i32> {
    if band_idx > 1 {
        return Err(EINVAL);
    }
    if !valid {
        return Ok(TidWords { r40: 0, r41: 0 });
    }
    let mut r40 = TID_R40_VALID_BIT
        | (if is_zx279132 { 1u32 << 9 } else { 1u32 << 8 })
        | (WIFI_IDM_PUNT_Q << 19);
    if baid_valid {
        if baid >= WIFI_MAX_BAIDS {
            return Err(EINVAL);
        }
        r40 |= (1u32 << 18) | (((baid & 0x3f) as u32) << 24);
    }
    let r41 = if is_zx279132 {
        0
    } else {
        let woe_qid = match tcf_qid {
            Some(q) => {
                if q > 0x1ff {
                    return Err(EINVAL);
                }
                q as u32
            }
            None => {
                if band_idx != 0 {
                    TID_EXT_WOE_QID_BAND1
                } else {
                    TID_EXT_WOE_QID_BAND0
                }
            }
        };
        (0x300u32 << 22) | ((woe_qid & 0x1ff) << 13)
    };
    Ok(TidWords { r40, r41 })
}

/// Merges a 64-bit TID entry into its even/odd half of the 128-bit SDT `0x67`
/// ERAM block at `WLTBL_TID_BASE_BLK + (tid_idx >> 1)`:
/// - Even `tid_idx`: `node[1] = r40`, `node[0] = r41`
/// - Odd `tid_idx`:  `node[3] = r40`, `node[2] = r41`
pub fn tid_merge_block(mut node: [u32; 4], tid_idx: u16, tid: TidWords) -> Result<[u32; 4], i32> {
    if tid_idx >= WIFI_TOTAL_TID_SLOTS {
        return Err(EINVAL);
    }
    if (tid_idx & 1) != 0 {
        node[3] = tid.r40;
        node[2] = tid.r41;
    } else {
        node[1] = tid.r40;
        node[0] = tid.r41;
    }
    Ok(node)
}

/// Verifies an SDT `0x67` TID readback block (`746`): checks ONLY the QID
/// routing field `r41[21:13]` and the valid bit `r40[7]`, ignoring mutable HW
/// Block-Ack statistics bits.
#[inline]
pub const fn verify_tid_readback(node: [u32; 4], tid_idx: u16, expected: TidWords) -> bool {
    if tid_idx >= WIFI_TOTAL_TID_SLOTS {
        return false;
    }
    let idx = ((tid_idx & 1) as usize) * 2;
    let got_r41 = node[idx];
    let got_r40 = node[idx + 1];
    ((got_r41 ^ expected.r41) & TID_R41_QID_MASK) == 0
        && ((got_r40 ^ expected.r40) & TID_R40_VALID_BIT) == 0
}

/// Encodes one 32-bit SDT `0x68` SSID lane (`428`, `745`).
pub const fn ssid_word_encode(vport: u8, band_idx: u8, valid: bool) -> Result<u32, i32> {
    if vport < WIFI_VPORT_BASE || vport > WIFI_VPORT_MAX || band_idx > 1 {
        return Err(EINVAL);
    }
    if !valid {
        return Ok(0);
    }
    Ok((1u32 << 31) | (((band_idx & 1) as u32) << 24) | (vport as u32))
}

/// Applies an SDT `0x68` SSID lane update into its 4-word ERAM block at
/// `WLTBL_SSID_BASE_BLK + ((vport - 16) / 4)`.
pub fn ssid_merge_block(
    mut snode: [u32; 4],
    vport: u8,
    band_idx: u8,
    valid: bool,
) -> Result<[u32; 4], i32> {
    let word = ssid_word_encode(vport, band_idx, valid)?;
    let idx = (vport - WIFI_VPORT_BASE) as usize;
    snode[idx & 3] = word;
    Ok(snode)
}

/// Verifies an SDT `0x68` SSID readback lane (`zx279133_np_mld_read_locked` in `745`).
#[inline]
pub const fn verify_ssid(snode: [u32; 4], vport: u8, band_idx: u8, valid: bool) -> bool {
    if vport < WIFI_VPORT_BASE || vport > WIFI_VPORT_MAX || band_idx > 1 {
        return false;
    }
    let idx = (vport - WIFI_VPORT_BASE) as usize;
    let expected = if valid {
        (1u32 << 31) | (((band_idx & 1) as u32) << 24) | (vport as u32)
    } else {
        0
    };
    snode[idx & 3] == expected
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn global_sdt64_mtu_1600_and_2048() {
        // Inactive zeroes all 4 words.
        assert_eq!(global_encode(false, true, true, true, 1600), [0; 4]);

        // G100S 48 MiB OEM alignment: MTU 1600 -> 0x0640_0000.
        let g1600 = global_encode(true, true, false, true, 1600);
        assert_eq!(g1600[0], 0x0640_0000);
        assert_eq!(
            g1600[1],
            WIFI_GLOBAL_F_EXIST
                | WIFI_GLOBAL_F_MUL_TO_UNI_DIS
                | WIFI_GLOBAL_F_WMM_QOS
                | (11 << 9)
                | 150
        );
        assert!(verify_global(g1600, g1600));

        // Out-of-range tx_buf_size (including > u16::MAX) falls back to 2048 (0x0800_0000).
        let g2048 = global_encode(true, true, true, true, 0);
        assert_eq!(g2048[0], 2048u32 << 16);
        assert_eq!(g2048[1] & WIFI_GLOBAL_F_MUL_TO_UNI_DIS, 0);
        assert_ne!(g2048[1] & WIFI_GLOBAL_F_WMM_QOS, 0);
        assert_eq!(normalize_wifi_mtu(65_536 + 1_600), 2048);
        assert_eq!(
            global_encode(true, true, true, true, 65_536 + 1_600)[0],
            2048u32 << 16
        );

        // Without d17_loaded, mul_to_uni_dis stays forced ON and wmm_qos stays OFF.
        let g_nod17 = global_encode(true, true, true, false, 2048);
        assert_ne!(g_nod17[1] & WIFI_GLOBAL_F_MUL_TO_UNI_DIS, 0);
        assert_eq!(g_nod17[1] & WIFI_GLOBAL_F_WMM_QOS, 0);
    }

    #[test]
    fn bssid_sdt65_r36_bit29_idm_fence_and_verify() {
        let mac = [0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0x01];
        let b = bssid_encode(
            20,
            Some(&mac),
            1,
            3,
            WIFI_VPORT_F_ISOLATE | WIFI_VPORT_F_MC2UC,
            true,
        )
        .unwrap();
        // Band 1: woe1=1, qid132=0x192, woe_port=0x32, mc_tid=149*8=1192.
        assert_eq!(
            b[3],
            WIFI_VPORT_F_VALID
                | WIFI_VPORT_F_WOE1
                | WIFI_VPORT_F_VALID_WCID
                | WIFI_VPORT_F_QOS_DSCP
                | WIFI_VPORT_F_ISOLATE
                | WIFI_VPORT_F_MC2UC
                | 3
        );
        assert_eq!(b[2], (0x3ff << 21) | (0x192 << 12) | (0x32 << 6) | (11 << 1));
        assert_eq!(b[1], (1192u32 << 16) | 0xaabb);
        assert_eq!(b[0], 0xccddee01);
        assert!(!bssid_idm_fence_is_set(b));

        let fenced = bssid_set_idm_fence(b, true);
        assert!(bssid_idm_fence_is_set(fenced));
        assert_eq!(fenced[3] ^ b[3], 1u32 << 29);
        assert!(verify_bssid(fenced, b, false));
        assert!(!verify_bssid(fenced, b, true));
        assert!(verify_bssid(fenced, fenced, true));
        assert_eq!(bssid_set_idm_fence(fenced, false), b);

        assert_eq!(bssid_encode(15, Some(&mac), 0, 0, 0, true), Err(EINVAL));
        assert_eq!(bssid_encode(48, Some(&mac), 0, 0, 0, true), Err(EINVAL));
    }

    #[test]
    fn baid_sdt66_roaming_safe_clear() {
        let blk = [0u32; 4];
        let (blk1, mod1) = baid_apply_rmw(blk, 13, 0x055, 19, 4, true).unwrap();
        assert!(mod1);
        let expected = (1u32 << 31) | (19u32 << 16) | (4u32 << 12) | 0x055;
        assert!(verify_baid(blk1, 13, expected));

        // Foreign (wcid, vport) clear MUST NOT wipe the reassigned slot.
        let (blk2, mod2) = baid_apply_rmw(blk1, 13, 0x056, 19, 4, false).unwrap();
        assert!(!mod2);
        assert_eq!(blk2, blk1);

        // Matching owner clears cleanly.
        let (blk3, mod3) = baid_apply_rmw(blk1, 13, 0x055, 19, 4, false).unwrap();
        assert!(mod3);
        assert!(verify_baid(blk3, 13, 0));
    }

    #[test]
    fn tid_sdt67_r41_qid_routing_and_r40_bit7_check() {
        let t = tid_encode(1, 7, true, true, false, Some(65)).unwrap();
        assert_eq!(t.r40, (1 << 7) | (1 << 8) | (11 << 19) | (1 << 18) | (7 << 24));
        assert_eq!(t.r41, (0x300 << 22) | (65 << 13));

        // Odd tid_idx -> node[3]=r40, node[2]=r41.
        let mut node = tid_merge_block([0xaaaa, 0xbbbb, 0, 0], 17, t).unwrap();
        assert_eq!(node[0], 0xaaaa);
        assert_eq!(node[1], 0xbbbb);
        assert_eq!(node[2], t.r41);
        assert_eq!(node[3], t.r40);
        assert!(verify_tid_readback(node, 17, t));

        // Mutating non-QID/non-valid HW stats bits still passes readback check.
        node[2] ^= 0x0000_00ff;
        node[3] ^= 0x0000_000f;
        assert!(verify_tid_readback(node, 17, t));

        // Mutating r41[21:13] QID fails verification.
        let mut bad_qid = node;
        bad_qid[2] ^= 1 << 13;
        assert!(!verify_tid_readback(bad_qid, 17, t));

        // Mutating r40[7] valid bit fails verification.
        let mut bad_valid = node;
        bad_valid[3] ^= 1 << 7;
        assert!(!verify_tid_readback(bad_valid, 17, t));

        // SSID SDT 0x68 round-trip.
        let s = ssid_merge_block([0; 4], 21, 1, true).unwrap();
        assert!(verify_ssid(s, 21, 1, true));
        assert!(!verify_ssid(s, 21, 0, true));
    }
}
