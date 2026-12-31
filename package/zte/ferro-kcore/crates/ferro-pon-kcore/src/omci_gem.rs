// SPDX-License-Identifier: GPL-2.0-only
//! ITU-T G.988 OMCI CRC-32 (`0x04c11db7` / `738`), GEM Port (`0..4095`) <->
//! T-CONT (`0..63`) <-> Alloc-ID mapping table with collision detection, and
//! `986` PON ingress VLAN rewrite offload validator.
//!
//! Pure `core`-only, zero heap, zero floating-point, zero panicking indexing,
//! in-place pointer APIs keeping stack frames well under 512 bytes.

use crate::ploam_fsm::FPK_ONU_O5_OPERATION;
use crate::{EAGAIN, EBADMSG, EBUSY, EEXIST, EINVAL, ENOENT, ENOSPC, EOPNOTSUPP, OK};

// ---------------------------------------------------------------------------
// ITU-T G.988 OMCI CRC-32 Constants & Compile-Time Table (`738`)
// ---------------------------------------------------------------------------

/// Non-reflected ITU-T G.988 / I.363.5 / MPEG-2 polynomial (`0x04c11db7`).
pub const FPK_OMCI_CRC32_POLY: u32 = 0x04c1_1db7;

pub const FPK_OMCI_DEV_BASELINE: u8 = 0x0a;
pub const FPK_OMCI_DEV_EXTENDED: u8 = 0x0b;
pub const FPK_OMCI_BASELINE_LEN: usize = 48; // 44 B PDU + 4 B CRC32
pub const FPK_OMCI_EXTENDED_MIN_LEN: usize = 14; // 10 B hdr + 0 B content + 4 B CRC32
pub const FPK_OMCI_MAX_PDU: usize = 1980;

const fn make_omci_crc32_table() -> [u32; 256] {
    let mut tbl = [0u32; 256];
    let mut i = 0usize;
    while i < 256 {
        let mut c = (i as u32) << 24;
        let mut b = 0;
        while b < 8 {
            if (c & 0x8000_0000) != 0 {
                c = (c << 1) ^ FPK_OMCI_CRC32_POLY;
            } else {
                c <<= 1;
            }
            b += 1;
        }
        tbl[i] = c;
        i += 1;
    }
    tbl
}

static OMCI_CRC32_TABLE: [u32; 256] = make_omci_crc32_table();

/// Bit-exact ITU-T G.988 OMCI CRC-32 (`~crc32_be(~0U, pdu, len)` from `738`).
///
/// Golden vector: `omci_crc32(b"123456789") == 0xFC89_1918`.
pub fn omci_crc32(data: &[u8]) -> u32 {
    let mut crc = 0xffff_ffffu32;
    for &b in data {
        let idx = (((crc >> 24) as u8) ^ b) as usize;
        crc = (crc << 8) ^ OMCI_CRC32_TABLE[idx];
    }
    !crc
}

/// Validates OMCI baseline (`0x0a`, 48B) or extended (`0x0b`, `14..=1980`B) framing
/// and returns the PDU length (`frame.len() - 4`).
#[inline]
fn omci_validate_framing(frame: &[u8]) -> Result<usize, i32> {
    let len = frame.len();
    if len < FPK_OMCI_EXTENDED_MIN_LEN || len > FPK_OMCI_MAX_PDU {
        return Err(EINVAL);
    }
    let dev_id = match frame.get(3) {
        Some(&v) => v,
        None => return Err(EINVAL),
    };
    match dev_id {
        FPK_OMCI_DEV_BASELINE => {
            if len != FPK_OMCI_BASELINE_LEN {
                return Err(EINVAL);
            }
            Ok(FPK_OMCI_BASELINE_LEN - 4)
        }
        FPK_OMCI_DEV_EXTENDED => {
            let hi = frame.get(8).copied().unwrap_or(0) as usize;
            let lo = frame.get(9).copied().unwrap_or(0) as usize;
            let content_len = (hi << 8) | lo;
            if 10usize.saturating_add(content_len).saturating_add(4) != len {
                return Err(EINVAL);
            }
            Ok(len - 4)
        }
        _ => Err(EINVAL),
    }
}

/// Computes and writes the trailing big-endian ITU-T G.988 OMCI CRC-32 in-place.
pub fn omci_frame_sign(frame: &mut [u8]) -> i32 {
    let pdu_len = match omci_validate_framing(frame) {
        Ok(n) => n,
        Err(rc) => return rc,
    };
    let pdu = match frame.get(..pdu_len) {
        Some(s) => s,
        None => return EINVAL,
    };
    let crc = omci_crc32(pdu).to_be_bytes();
    if let Some(tail) = frame.get_mut(pdu_len..pdu_len + 4) {
        tail[0] = crc[0];
        tail[1] = crc[1];
        tail[2] = crc[2];
        tail[3] = crc[3];
        OK
    } else {
        EINVAL
    }
}

/// Verifies framing and trailing big-endian ITU-T G.988 OMCI CRC-32.
pub fn omci_frame_verify(frame: &[u8]) -> i32 {
    let pdu_len = match omci_validate_framing(frame) {
        Ok(n) => n,
        Err(rc) => return rc,
    };
    let pdu = match frame.get(..pdu_len) {
        Some(s) => s,
        None => return EINVAL,
    };
    let tail = match frame.get(pdu_len..pdu_len + 4) {
        Some(s) => s,
        None => return EINVAL,
    };
    let rx_crc = u32::from_be_bytes([tail[0], tail[1], tail[2], tail[3]]);
    let exp_crc = omci_crc32(pdu);
    if rx_crc == exp_crc {
        OK
    } else {
        EBADMSG
    }
}

// ---------------------------------------------------------------------------
// GEM Port (0..4095) <-> T-CONT (0..63) <-> Alloc-ID Table & Collision Checks
// ---------------------------------------------------------------------------

pub const FPK_GEM_ID_MAX: u16 = 4095;
pub const FPK_TCONT_COUNT: usize = 64; // T-CONT indices 0..=63
pub const FPK_GEM_TABLE_CAP: usize = 64;
pub const FPK_ALLOC_ID_MAX_GPON: u16 = 0x0fef; // 0..=4079 (0xff0..0xfff reserved)
pub const FPK_ALLOC_ID_MAX_XGPON: u16 = 0x3ffe; // 14-bit Alloc-ID (0x3fff unassigned)
pub const FPK_TCONT_NONE: u8 = 0xff;

// Exact match to `include/uapi/linux/zte_pon.h` VLAN constants
pub const FPK_VLAN_PASS: u8 = 0;
pub const FPK_VLAN_TRANSLATE: u8 = 1;
pub const FPK_VLAN_PUSH_ANI: u8 = 2;
pub const FPK_VLAN_UNSPEC: u16 = 0xffff;
pub const FPK_VLAN_UNTAGGED: u16 = 0xfffe;
pub const FPK_VLAN_VID_MAX: u16 = 4094;

/// One T-CONT (`0..63`) -> Alloc-ID binding.
#[repr(C)]
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub struct FpkTcontEntry {
    pub alloc_id: u16,
    pub active: u8,
    pub is_omcc: u8,
}

/// One GEM Port (`0..4095`) <-> T-CONT (`0..63`) <-> Alloc-ID + VLAN rule entry.
#[repr(C)]
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub struct FpkGemEntry {
    pub gem_id: u16,
    pub alloc_id: u16,
    pub uni_vid: u16,
    pub ani_vid: u16,
    pub tcont_idx: u8,
    pub vlan_act: u8,
    pub pbit_mask: u8,
    pub multicast: u8,
    pub aes_enable: u8,
    pub active: u8,
    pub _pad: [u8; 2],
}

/// Caller-allocated GEM / T-CONT / Alloc-ID mapping table (passed by pointer only).
#[repr(C)]
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub struct FpkGemTable {
    pub tconts: [FpkTcontEntry; FPK_TCONT_COUNT],
    pub gems: [FpkGemEntry; FPK_GEM_TABLE_CAP],
    pub tcont_count: u8,
    pub gem_count: u8,
    pub _pad: [u8; 2],
}

/// Input for `986` PON ingress VLAN rewrite offload validation.
#[repr(C)]
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub struct FpkVlanIngressInput {
    pub ingress_vid: u16,
    pub epon_llid: u16,
    pub ingress_tagged: u8,
    pub pcp: u8,
    pub onu_state: u8,
    pub service_ready: u8,
    pub is_epon: u8,
    pub epon_tx_ready: u8,
    pub np_vlan_enabled: u8,
    pub np_wan_vlan_enabled: u8,
    pub is_ipv6: u8,
    pub v6_vlan_ok: u8,
    pub host_consumes_wire_vid: u8,
    pub _pad: u8,
}

/// Output of `986` PON ingress VLAN rewrite offload validation.
#[repr(C)]
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub struct FpkVlanIngressDecision {
    pub reason_rc: i32,
    pub gem_id: u16,
    pub alloc_id: u16,
    pub wire_vid: u16,
    pub allowed: u8,
    pub vlan_act: u8,
    pub tcont_idx: u8,
    pub need_reply_rewrite: u8,
    pub _pad: [u8; 2],
}

#[inline]
const fn valid_8021q_vid(vid: u16) -> bool {
    vid >= 1 && vid <= FPK_VLAN_VID_MAX
}

/// Initializes a caller-allocated [`FpkGemTable`] strictly in-place (zero stack copy).
pub fn gem_table_init(tbl: &mut FpkGemTable) -> i32 {
    let mut i = 0usize;
    while i < FPK_TCONT_COUNT {
        tbl.tconts[i].alloc_id = 0;
        tbl.tconts[i].active = 0;
        tbl.tconts[i].is_omcc = 0;
        i += 1;
    }
    let mut j = 0usize;
    while j < FPK_GEM_TABLE_CAP {
        tbl.gems[j].gem_id = 0;
        tbl.gems[j].alloc_id = 0;
        tbl.gems[j].uni_vid = FPK_VLAN_UNSPEC;
        tbl.gems[j].ani_vid = FPK_VLAN_UNSPEC;
        tbl.gems[j].tcont_idx = FPK_TCONT_NONE;
        tbl.gems[j].vlan_act = FPK_VLAN_PASS;
        tbl.gems[j].pbit_mask = 0;
        tbl.gems[j].multicast = 0;
        tbl.gems[j].aes_enable = 0;
        tbl.gems[j].active = 0;
        tbl.gems[j]._pad = [0; 2];
        j += 1;
    }
    tbl.tcont_count = 0;
    tbl.gem_count = 0;
    tbl._pad = [0; 2];
    OK
}

/// Binds T-CONT (`0..63`) to `alloc_id` with full Alloc-ID / slot collision detection.
pub fn gem_bind_tcont(
    tbl: &mut FpkGemTable,
    tcont_idx: u8,
    alloc_id: u16,
    is_omcc: bool,
    is_gpon: bool,
) -> i32 {
    let idx = tcont_idx as usize;
    if idx >= FPK_TCONT_COUNT {
        return EINVAL;
    }
    let max_alloc = if is_gpon {
        FPK_ALLOC_ID_MAX_GPON
    } else {
        FPK_ALLOC_ID_MAX_XGPON
    };
    // OMCC T-CONT 0 may use alloc_id == onu_id (including 0); data T-CONTs require non-zero alloc_id
    if alloc_id > max_alloc || (!is_omcc && alloc_id == 0) {
        return EINVAL;
    }

    // Check slot collision
    let cur = &tbl.tconts[idx];
    if cur.active != 0 {
        if cur.alloc_id == alloc_id {
            return OK; // Idempotent re-bind
        }
        return EBUSY;
    }

    // Check Alloc-ID collision across all other active T-CONT slots
    let mut i = 0usize;
    while i < FPK_TCONT_COUNT {
        if i != idx && tbl.tconts[i].active != 0 && tbl.tconts[i].alloc_id == alloc_id {
            return EEXIST;
        }
        i += 1;
    }

    tbl.tconts[idx].alloc_id = alloc_id;
    tbl.tconts[idx].active = 1;
    tbl.tconts[idx].is_omcc = if is_omcc { 1 } else { 0 };
    tbl.tcont_count = tbl.tcont_count.saturating_add(1);
    OK
}

/// Unbinds T-CONT (`0..63`). Rejects with `-EBUSY` if active unicast GEMs still
/// reference it unless `force == true` (which cascade-removes dependent GEMs).
pub fn gem_unbind_tcont(tbl: &mut FpkGemTable, tcont_idx: u8, force: bool) -> i32 {
    let idx = tcont_idx as usize;
    if idx >= FPK_TCONT_COUNT {
        return EINVAL;
    }
    if tbl.tconts[idx].active == 0 {
        return ENOENT;
    }

    let mut i = 0usize;
    while i < FPK_GEM_TABLE_CAP {
        if tbl.gems[i].active != 0 && tbl.gems[i].multicast == 0 && tbl.gems[i].tcont_idx == tcont_idx
        {
            if !force {
                return EBUSY;
            }
            tbl.gems[i].active = 0;
            tbl.gem_count = tbl.gem_count.saturating_sub(1);
        }
        i += 1;
    }

    tbl.tconts[idx].active = 0;
    tbl.tconts[idx].alloc_id = 0;
    tbl.tconts[idx].is_omcc = 0;
    tbl.tcont_count = tbl.tcont_count.saturating_sub(1);
    OK
}

fn validate_gem_vlan_fields(entry: &FpkGemEntry) -> i32 {
    match entry.vlan_act {
        FPK_VLAN_PASS => {
            if entry.uni_vid != FPK_VLAN_UNSPEC
                && entry.uni_vid != FPK_VLAN_UNTAGGED
                && !valid_8021q_vid(entry.uni_vid)
            {
                return EINVAL;
            }
            if entry.ani_vid != FPK_VLAN_UNSPEC
                && entry.ani_vid != FPK_VLAN_UNTAGGED
                && !valid_8021q_vid(entry.ani_vid)
            {
                return EINVAL;
            }
            OK
        }
        FPK_VLAN_TRANSLATE => {
            if !valid_8021q_vid(entry.uni_vid) || !valid_8021q_vid(entry.ani_vid) {
                return EINVAL;
            }
            OK
        }
        FPK_VLAN_PUSH_ANI => {
            if entry.uni_vid != FPK_VLAN_UNTAGGED && entry.uni_vid != 0 {
                return EINVAL;
            }
            if !valid_8021q_vid(entry.ani_vid) {
                return EINVAL;
            }
            OK
        }
        _ => EINVAL,
    }
}

/// Inserts a GEM Port (`0..4095`) <-> T-CONT (`0..63`) <-> Alloc-ID mapping
/// with full GEM collision, T-CONT consistency, and `PUSH_ANI` conflict detection.
pub fn gem_add(tbl: &mut FpkGemTable, entry: &FpkGemEntry) -> i32 {
    if entry.gem_id > FPK_GEM_ID_MAX {
        return EINVAL;
    }
    let vlan_rc = validate_gem_vlan_fields(entry);
    if vlan_rc < 0 {
        return vlan_rc;
    }

    let resolved_alloc: u16;
    let resolved_tcont: u8;

    if entry.multicast != 0 {
        resolved_tcont = FPK_TCONT_NONE;
        resolved_alloc = 0;
    } else {
        let tidx = entry.tcont_idx as usize;
        if tidx >= FPK_TCONT_COUNT {
            return EINVAL;
        }
        let tc = &tbl.tconts[tidx];
        if tc.active == 0 {
            return ENOENT;
        }
        if entry.alloc_id != 0 && entry.alloc_id != tc.alloc_id {
            return EINVAL;
        }
        resolved_tcont = entry.tcont_idx;
        resolved_alloc = tc.alloc_id;
    }

    let eff_pbit = if entry.pbit_mask == 0 {
        0xffu8
    } else {
        entry.pbit_mask
    };
    let eff_uni_vid = if entry.vlan_act == FPK_VLAN_PUSH_ANI && entry.uni_vid == 0 {
        FPK_VLAN_UNTAGGED
    } else {
        entry.uni_vid
    };

    // Scan existing entries for collisions and locate a free slot
    let mut free_slot: usize = FPK_GEM_TABLE_CAP;
    let mut i = 0usize;
    while i < FPK_GEM_TABLE_CAP {
        let cur = &tbl.gems[i];
        if cur.active == 0 {
            if free_slot == FPK_GEM_TABLE_CAP {
                free_slot = i;
            }
        } else {
            // 1. Same GEM port ID collision check
            if cur.gem_id == entry.gem_id {
                let same_binding = cur.multicast == entry.multicast
                    && cur.tcont_idx == resolved_tcont
                    && cur.alloc_id == resolved_alloc
                    && cur.uni_vid == eff_uni_vid
                    && cur.ani_vid == entry.ani_vid
                    && cur.vlan_act == entry.vlan_act;
                if same_binding {
                    return OK; // Idempotent
                }
                return EEXIST;
            }

            // 2. Conflicting PUSH_ANI wire VID on untagged host UNI (`420` push_conflict)
            if entry.multicast == 0
                && cur.multicast == 0
                && entry.vlan_act == FPK_VLAN_PUSH_ANI
                && cur.vlan_act == FPK_VLAN_PUSH_ANI
                && cur.ani_vid != entry.ani_vid
                && (cur.pbit_mask & eff_pbit) != 0
            {
                return EEXIST;
            }
        }
        i += 1;
    }

    if free_slot >= FPK_GEM_TABLE_CAP {
        return ENOSPC;
    }

    tbl.gems[free_slot] = FpkGemEntry {
        gem_id: entry.gem_id,
        alloc_id: resolved_alloc,
        uni_vid: eff_uni_vid,
        ani_vid: entry.ani_vid,
        tcont_idx: resolved_tcont,
        vlan_act: entry.vlan_act,
        pbit_mask: eff_pbit,
        multicast: if entry.multicast != 0 { 1 } else { 0 },
        aes_enable: if entry.aes_enable != 0 { 1 } else { 0 },
        active: 1,
        _pad: [0; 2],
    };
    tbl.gem_count = tbl.gem_count.saturating_add(1);
    OK
}

/// Removes an active GEM port mapping by `gem_id`.
pub fn gem_remove(tbl: &mut FpkGemTable, gem_id: u16) -> i32 {
    if gem_id > FPK_GEM_ID_MAX {
        return EINVAL;
    }
    let mut i = 0usize;
    while i < FPK_GEM_TABLE_CAP {
        if tbl.gems[i].active != 0 && tbl.gems[i].gem_id == gem_id {
            tbl.gems[i].active = 0;
            tbl.gem_count = tbl.gem_count.saturating_sub(1);
            return OK;
        }
        i += 1;
    }
    ENOENT
}

/// Looks up an active GEM port entry by `gem_id`.
pub fn gem_lookup(tbl: &FpkGemTable, gem_id: u16, out: &mut FpkGemEntry) -> i32 {
    if gem_id > FPK_GEM_ID_MAX {
        return EINVAL;
    }
    let mut i = 0usize;
    while i < FPK_GEM_TABLE_CAP {
        if tbl.gems[i].active != 0 && tbl.gems[i].gem_id == gem_id {
            *out = tbl.gems[i];
            return OK;
        }
        i += 1;
    }
    ENOENT
}

// ---------------------------------------------------------------------------
// `986` PON Ingress VLAN Rewrite Offload Validator
// ---------------------------------------------------------------------------

/// Validates PON ingress VLAN classification and hardware rewrite offload
/// (`986-net-zx279133-pon-ingress-vlan-rewrite-offload.patch` + `420`).
///
/// Rules enforced:
/// - Propagates `-EAGAIN` when ONU is not in O5, `service_ready == 0`, or EPON TX not ready.
/// - Wire-exact `pon.<ani_vid>` returns `wire_vid = 0`, `vlan_act = FPK_VLAN_PASS` with zero
///   capability gate overhead.
/// - `FPK_VLAN_PUSH_ANI` (untagged host -> tagged optical `ani_vid`) and `FPK_VLAN_TRANSLATE`
///   (`uni_vid != ani_vid`) return `wire_vid = ani_vid`, `need_reply_rewrite = 1`, and strictly
///   enforce the `986` active VID key capability gate (`np_vlan_enabled && np_wan_vlan_enabled &&
///   (!is_ipv6 || v6_vlan_ok)`) plus host VID collision check (`!host_consumes_wire_vid`).
pub fn validate_ingress_vlan(
    tbl: &FpkGemTable,
    inp: &FpkVlanIngressInput,
    out: &mut FpkVlanIngressDecision,
) -> i32 {
    *out = FpkVlanIngressDecision {
        reason_rc: OK,
        gem_id: 0,
        alloc_id: 0,
        wire_vid: 0,
        allowed: 0,
        vlan_act: FPK_VLAN_PASS,
        tcont_idx: 0,
        need_reply_rewrite: 0,
        _pad: [0; 2],
    };

    // Gate 1: PON link / OMCI datapath convergence (`986` -EAGAIN propagation)
    if inp.onu_state != FPK_ONU_O5_OPERATION || inp.service_ready == 0 {
        out.reason_rc = EAGAIN;
        return EAGAIN;
    }
    if inp.is_epon != 0 && inp.epon_tx_ready == 0 {
        out.reason_rc = EAGAIN;
        return EAGAIN;
    }

    let vid = if inp.ingress_tagged != 0 {
        if !valid_8021q_vid(inp.ingress_vid) {
            out.reason_rc = EOPNOTSUPP;
            return EOPNOTSUPP;
        }
        inp.ingress_vid
    } else {
        0u16
    };

    let pbit_bit = 1u8 << (inp.pcp & 7);
    let mut best_score: i32 = -1;
    let mut best_gem: u16 = 0;
    let mut best_alloc: u16 = 0;
    let mut best_tcont: u8 = 0;
    let mut best_act: u8 = FPK_VLAN_PASS;
    let mut best_wire_vid: u16 = 0;
    let mut push_seen_vid: u16 = 0;
    let mut push_conflict = false;
    let mut fallback_gem: u16 = 0;
    let mut fallback_alloc: u16 = 0;
    let mut fallback_tcont: u8 = 0;

    let mut i = 0usize;
    while i < FPK_GEM_TABLE_CAP {
        let f = &tbl.gems[i];
        i += 1;
        if f.active == 0 || f.multicast != 0 {
            continue;
        }
        if inp.is_epon == 0 && (f.tcont_idx >= (FPK_TCONT_COUNT as u8) || f.gem_id > FPK_GEM_ID_MAX)
        {
            continue;
        }
        if inp.is_epon == 0 && fallback_gem == 0 && f.gem_id != 0 {
            fallback_gem = f.gem_id;
            fallback_alloc = f.alloc_id;
            fallback_tcont = f.tcont_idx;
        }

        let pbit_ok = (f.pbit_mask & pbit_bit) != 0;
        let mut score: i32 = 0;
        let mut cand_act = FPK_VLAN_PASS;
        let mut cand_wire_vid: u16 = 0;

        if vid != 0 {
            if f.ani_vid == vid {
                // Wire-exact ANI VID match has top priority -> wire_vid=0, PASS
                score = if pbit_ok { 6 } else { 5 };
                cand_act = FPK_VLAN_PASS;
                cand_wire_vid = 0;
            } else if f.uni_vid == vid {
                score = if pbit_ok { 4 } else { 3 };
                if f.vlan_act == FPK_VLAN_TRANSLATE && f.ani_vid != vid {
                    if !valid_8021q_vid(f.ani_vid) {
                        continue;
                    }
                    cand_act = FPK_VLAN_TRANSLATE;
                    cand_wire_vid = f.ani_vid;
                } else {
                    cand_act = FPK_VLAN_PASS;
                    cand_wire_vid = 0;
                }
            } else if f.uni_vid == FPK_VLAN_UNSPEC || f.ani_vid == FPK_VLAN_UNSPEC {
                score = if pbit_ok { 2 } else { 1 };
                cand_act = FPK_VLAN_PASS;
                cand_wire_vid = 0;
            }
        } else {
            // Untagged host ingress
            if f.uni_vid == FPK_VLAN_UNTAGGED {
                if f.vlan_act == FPK_VLAN_PUSH_ANI && valid_8021q_vid(f.ani_vid) {
                    if push_seen_vid != 0 && push_seen_vid != f.ani_vid {
                        push_conflict = true;
                    }
                    push_seen_vid = f.ani_vid;
                    score = if pbit_ok { 4 } else { 3 };
                    cand_act = FPK_VLAN_PUSH_ANI;
                    cand_wire_vid = f.ani_vid;
                } else {
                    score = if pbit_ok { 6 } else { 5 };
                    cand_act = FPK_VLAN_PASS;
                    cand_wire_vid = 0;
                }
            } else if f.uni_vid == FPK_VLAN_UNSPEC {
                score = if pbit_ok { 2 } else { 1 };
                cand_act = FPK_VLAN_PASS;
                cand_wire_vid = 0;
            }
        }

        if score > best_score {
            best_score = score;
            best_gem = f.gem_id;
            best_alloc = f.alloc_id;
            best_tcont = f.tcont_idx;
            best_act = cand_act;
            best_wire_vid = cand_wire_vid;
        }
    }

    if vid == 0 && push_conflict {
        out.reason_rc = EOPNOTSUPP;
        return EOPNOTSUPP;
    }

    if inp.is_epon != 0 {
        if inp.epon_llid >= 8 {
            out.reason_rc = EAGAIN;
            return EAGAIN;
        }
        best_gem = inp.epon_llid;
        best_tcont = ((inp.epon_llid << 1) & 0x3f) as u8;
        best_alloc = inp.epon_llid;
        if best_score <= 0 {
            best_act = FPK_VLAN_PASS;
            best_wire_vid = 0;
        }
    } else if best_score <= 0 {
        if vid != 0 && fallback_gem != 0 {
            best_gem = fallback_gem;
            best_alloc = fallback_alloc;
            best_tcont = fallback_tcont;
            best_act = FPK_VLAN_PASS;
            best_wire_vid = 0;
        } else {
            out.reason_rc = EAGAIN;
            return EAGAIN;
        }
    }

    // Gate 2 (`986`): Active VID key capability & host VID collision check when rewriting
    if best_wire_vid != 0 {
        if inp.np_vlan_enabled == 0
            || inp.np_wan_vlan_enabled == 0
            || (inp.is_ipv6 != 0 && inp.v6_vlan_ok == 0)
            || inp.host_consumes_wire_vid != 0
        {
            out.vlan_act = best_act;
            out.wire_vid = best_wire_vid;
            out.reason_rc = EOPNOTSUPP;
            return EOPNOTSUPP;
        }
    }

    out.allowed = 1;
    out.gem_id = best_gem;
    out.alloc_id = best_alloc;
    out.tcont_idx = best_tcont;
    out.vlan_act = best_act;
    out.wire_vid = best_wire_vid;
    out.need_reply_rewrite = if best_wire_vid != 0 { 1 } else { 0 };
    out.reason_rc = OK;
    OK
}
