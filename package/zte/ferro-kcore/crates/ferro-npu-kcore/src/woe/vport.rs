// SPDX-License-Identifier: GPL-2.0-only
//! Dynamic MLD child vport allocator (`16..=46`, USB WAN reserved on `47`),
//! monotonic per-slot generation fence, per-slot draining/quarantine mask
//! (eradicating Race 1B global MLD lockout), fixed-size 1024-entry STA table
//! with O(1) chained 256-bucket MAC hash index (zero pointer UB), and
//! 128-entry Link-MAC TA alias table (`772`).
//!
//! Strictly `#![no_std]`, zero heap allocation, zero panicking indexing,
//! and caller-owned in-place initialization (`<= 512 B` stack frames).

use ferro_kcore_abi::errno::{EBUSY, EINVAL, ENOENT, ENOSPC, ESTALE};

use super::stats::FnkRetireStage;
use super::{ECANCELED, EEXIST};

/// First hardware Wi-Fi logical vport.
pub const WIFI_VPORT_BASE: u8 = 16;
/// Last dynamic Wi-Fi / MLD child vport (`16..=46`, 31 slots).
pub const WIFI_DYN_VPORT_MAX: u8 = 46;
/// Reserved USB WAN vport (`47`, never allocated to Wi-Fi VAP or MLD).
pub const WIFI_USB_WAN_VPORT: u8 = 47;
/// Highest logical vport (`47`).
pub const WIFI_VPORT_MAX: u8 = 47;
/// Total logical Wi-Fi/USB vport slots (`32`).
pub const WIFI_VPORT_COUNT: usize = 32;
/// Dynamic Wi-Fi/MLD vport slots (`31`, indices `0..31` -> vports `16..=46`).
pub const WIFI_DYN_VPORT_COUNT: usize = 31;

/// Max dynamic slots reserved for MLD child vports (`23` of `31`, keeping
/// `>= 8` slots for ordinary VAP interfaces, per Patch `760`).
pub const MLD_MAX_RESERVED_SLOTS: usize = 23;
/// Max active 2.4 GHz (`band_idx == 0`) MLD child vports (`8`), guaranteeing
/// `>= 15` slots stay free for 5 GHz / MLO peers even under dense 2.4 GHz IoT.
pub const MLD_MAX_ACTIVE_2G: usize = 8;

/// Maximum STA WCID entries (`0..1024`).
pub const WIFI_MAX_WCIDS: usize = 1024;
/// Maximum unicast SDT 0x67 STA slots (`0..148`; `148..=149` are MC/BC).
pub const WIFI_MAX_STA_SLOTS: usize = 148;
/// Band 0 / Band 1 reserved multicast TID slots (`148`, `149`).
pub const WIFI_MC_TID_SLOT_BAND0: u16 = 148;
pub const WIFI_MC_TID_SLOT_BAND1: u16 = 149;
/// Maximum MLO Link-MAC (TA) SDT 0x6e ZCAM aliases (`772`).
pub const WIFI_MAX_TA_ALIASES: usize = 128;

/// Number of O(1) chained MAC hash buckets (`256`, matching `DECLARE_HASHTABLE(..., 8)`).
pub const STA_HASH_BUCKETS: usize = 256;
/// Sentinel index for empty intrusive index chain link.
pub const HASH_NONE: u16 = 0xffff;

/// Number of `u64` words in the 148-bit `sta_slot_used` bitmap.
const STA_SLOT_BITMAP_WORDS: usize = 3; // 192 bits >= 148
/// Number of `u64` words in the 1024-bit WCID bitmaps.
const WCID_BITMAP_WORDS: usize = 16; // 1024 bits

/// Policy bits carried in SDT 0x65 `r36` (`428`/`745`).
pub const VPORT_F_IDM: u32 = 1u32 << 29;
pub const VPORT_F_ISOLATE: u32 = 1u32 << 24;
pub const VPORT_F_HAIRPIN_CPU: u32 = 1u32 << 23;
pub const VPORT_F_MC2UC: u32 = 1u32 << 22;
pub const VPORT_POLICY_MASK: u32 = VPORT_F_ISOLATE | VPORT_F_HAIRPIN_CPU | VPORT_F_MC2UC;

/// Per-STA status flags (`FnkStaEntry::flags`).
pub const STA_F_VALID: u8 = 1 << 0;
pub const STA_F_DIRTY: u8 = 1 << 1;
pub const STA_F_HW_PROGRAMMED: u8 = 1 << 2;
pub const STA_F_ZCAM_VALID: u8 = 1 << 3;
pub const STA_F_MUL_ZCAM_VALID: u8 = 1 << 4;
pub const STA_F_MLD5: u8 = 1 << 5;
pub const STA_F_MLD_PS: u8 = 1 << 6;
pub const STA_F_TCF_WAIT: u8 = 1 << 7;

/// Per-slot status flags (`FnkWifiSlot::flags`).
pub const SLOT_F_USED: u8 = 1 << 0;
pub const SLOT_F_UP: u8 = 1 << 1;
pub const SLOT_F_IS_USB: u8 = 1 << 2;
pub const SLOT_F_IS_WAN: u8 = 1 << 3;
pub const SLOT_F_MLD5_RESERVED: u8 = 1 << 4;
pub const SLOT_F_MLD5_PINNED: u8 = 1 << 5;
pub const SLOT_F_HW_PROGRAMMED: u8 = 1 << 6;
pub const SLOT_F_MLD_PS_ACTIVE: u8 = 1 << 7;

/// Per-TA-alias flags (`FnkTaAliasEntry::flags`).
pub const TA_F_VALID: u8 = 1 << 0;
pub const TA_F_ZCAM_VALID: u8 = 1 << 1;
pub const TA_F_DIRTY: u8 = 1 << 2;
pub const TA_F_DL_PLCR_EN: u8 = 1 << 3;

/// Returns `true` for a valid unicast, non-zero Ethernet MAC address
/// (mirrors Linux `is_valid_ether_addr()`).
#[inline]
pub const fn is_valid_unicast_mac(mac: &[u8; 6]) -> bool {
    let multicast = (mac[0] & 0x01) != 0;
    let all_zero = (mac[0] | mac[1] | mac[2] | mac[3] | mac[4] | mac[5]) == 0;
    !multicast && !all_zero
}

/// Deterministic 256-bucket MAC hash matching Linux `hash_32(get_unaligned_be32(mac + 2), 8)`.
#[inline]
pub const fn mac_hash_bucket(mac: &[u8; 6]) -> usize {
    let key = ((mac[2] as u32) << 24)
        | ((mac[3] as u32) << 16)
        | ((mac[4] as u32) << 8)
        | (mac[5] as u32);
    // Linux GOLDEN_RATIO_32 = 0x61C88647
    (key.wrapping_mul(0x61c8_8647) >> 24) as usize
}

/// Immutable retirement handoff record (`746`).
#[repr(C)]
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub struct FnkMldRetireRecord {
    pub error: i32,
    pub gen: u32,
    pub wcid: u16,
    pub vport: u8,
    pub band_idx: u8,
    pub stage: FnkRetireStage,
    pub _pad: [u8; 3],
}

impl FnkMldRetireRecord {
    pub const EMPTY: Self = Self {
        error: 0,
        gen: 0,
        wcid: 0,
        vport: 0,
        band_idx: 0,
        stage: FnkRetireStage::None,
        _pad: [0; 3],
    };
}

/// Hardware logical Wi-Fi/MLD/USB vport slot (`16..=47`).
#[repr(C)]
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub struct FnkWifiSlot {
    pub ifindex: u32,
    pub policy_flags: u32,
    pub mld5_policy: u32,
    pub mld_gen: u32,
    pub mld_last: FnkMldRetireRecord,
    pub mld5_wcid: u16,
    pub vport: u8,
    pub mld5_parent: u8,
    pub band_idx: u8,
    pub bss_idx: u8,
    pub flags: u8,
    pub mld5_draining: u8,
    pub quarantined: u8,
    pub mld5_bssid: [u8; 6],
    pub _pad: u8,
}

impl FnkWifiSlot {
    #[inline]
    pub fn reset(&mut self) {
        self.ifindex = 0;
        self.policy_flags = 0;
        self.mld5_policy = 0;
        self.mld_gen = 0;
        self.mld_last = FnkMldRetireRecord::EMPTY;
        self.mld5_wcid = 0;
        self.vport = 0;
        self.mld5_parent = 0;
        self.band_idx = 0;
        self.bss_idx = 0;
        self.flags = 0;
        self.mld5_draining = 0;
        self.quarantined = 0;
        self.mld5_bssid = [0; 6];
        self._pad = 0;
    }

    #[inline]
    pub const fn has_flag(&self, bit: u8) -> bool {
        (self.flags & bit) != 0
    }

    #[inline]
    pub const fn has_all_flags(&self, mask: u8) -> bool {
        (self.flags & mask) == mask
    }
}

/// Fixed-size STA table entry indexed by WCID (`0..1024`).
#[repr(C)]
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub struct FnkStaEntry {
    pub last_hw_active_us: u64,
    pub mac: [u8; 6],
    pub wcid: u16,
    pub sta_slot: u16,
    pub vport: u8,
    pub mld5_parent: u8,
    pub band_idx: u8,
    pub bss_idx: u8,
    pub flags: u8,
    pub sync_retries: u8,
    pub dl_plcr_bucket: u8,
    pub dl_plcr_en: u8,
    pub _pad: [u8; 6],
}

impl FnkStaEntry {
    #[inline]
    pub fn reset(&mut self) {
        self.last_hw_active_us = 0;
        self.mac = [0; 6];
        self.wcid = 0;
        self.sta_slot = WIFI_MAX_STA_SLOTS as u16;
        self.vport = 0;
        self.mld5_parent = 0;
        self.band_idx = 0;
        self.bss_idx = 0;
        self.flags = 0;
        self.sync_retries = 0;
        self.dl_plcr_bucket = 0;
        self.dl_plcr_en = 0;
        self._pad = [0; 6];
    }

    #[inline]
    pub const fn has_flag(&self, bit: u8) -> bool {
        (self.flags & bit) != 0
    }

    #[inline]
    pub const fn has_all_flags(&self, mask: u8) -> bool {
        (self.flags & mask) == mask
    }

    /// True only when PPU can forward directly (`valid && hw_programmed && zcam_valid && !dirty`).
    #[inline]
    pub const fn is_ready(&self) -> bool {
        let need = STA_F_VALID | STA_F_HW_PROGRAMMED | STA_F_ZCAM_VALID;
        (self.flags & (need | STA_F_DIRTY)) == need
    }

    /// True when any hardware or allocator state is still pending retirement.
    #[inline]
    pub const fn is_pending(&self) -> bool {
        (self.flags
            & (STA_F_DIRTY | STA_F_HW_PROGRAMMED | STA_F_ZCAM_VALID | STA_F_MUL_ZCAM_VALID))
            != 0
            || (self.sta_slot as usize) < WIFI_MAX_STA_SLOTS
    }
}

/// 128-entry MLO Link-MAC (TA) -> SDT 0x6e ZCAM alias entry (`772`).
#[repr(C)]
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub struct FnkTaAliasEntry {
    pub ta_mac: [u8; 6],
    pub mld_mac: [u8; 6],
    pub zcam_mac: [u8; 6],
    pub wcid: u16,
    pub sta_slot: u16,
    pub vport: u8,
    pub bss_idx: u8,
    pub dl_plcr_bucket: u8,
    pub zblock: u8,
    pub zcell: u8,
    pub zaddr: u8,
    pub sync_retries: u8,
    pub flags: u8,
    pub _pad: [u8; 2],
}

impl FnkTaAliasEntry {
    #[inline]
    pub fn reset(&mut self) {
        self.ta_mac = [0; 6];
        self.mld_mac = [0; 6];
        self.zcam_mac = [0; 6];
        self.wcid = 0;
        self.sta_slot = WIFI_MAX_STA_SLOTS as u16;
        self.vport = 0;
        self.bss_idx = 0;
        self.dl_plcr_bucket = 0;
        self.zblock = 0;
        self.zcell = 0;
        self.zaddr = 0;
        self.sync_retries = 0;
        self.flags = 0;
        self._pad = [0; 2];
    }

    #[inline]
    pub const fn has_flag(&self, bit: u8) -> bool {
        (self.flags & bit) != 0
    }

    #[inline]
    pub const fn has_all_flags(&self, mask: u8) -> bool {
        (self.flags & mask) == mask
    }
}

/// Request parameters for MLD child vport admission.
#[repr(C)]
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub struct FnkMldAdmitReq {
    pub parent_vport: u8,
    pub band_idx: u8,
    pub bss_idx: u8,
    pub direct: u8,
    pub start_ps: u8,
    pub _pad: u8,
    pub wcid: u16,
    pub bssid: [u8; 6],
    pub mac: [u8; 6],
    pub now_us: u64,
}

/// Admission result containing allocated dynamic child vport, slot, and
/// monotonic generation fence (`gen != 0` when `direct != 0`).
#[repr(C)]
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub struct FnkMldAdmitRes {
    pub vport: u8,
    pub band_idx: u8,
    pub sta_slot: u16,
    pub generation: u32,
}

/// Snapshot returned by ownership verification for PS / TCF transitions.
#[repr(C)]
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub struct FnkOwnerCheck {
    pub wcid: u16,
    pub sta_slot: u16,
    pub vport: u8,
    pub parent_vport: u8,
    pub band_idx: u8,
    pub bss_idx: u8,
    pub generation: u32,
    pub dirty: u8,
    pub ready: u8,
    pub hw_programmed: u8,
    pub mld_ps: u8,
    pub mld_ps_active: u8,
    pub _pad: [u8; 3],
}

/// Caller-owned vport, 1024-STA O(1) hash, and 128-TA alias table.
///
/// **Race 1B Fix**: `slot_draining_mask` and `slot_quarantine_mask` are
/// strictly per-slot bitmasks (`bit i` -> `vport 16 + i`, `0..31`). One
/// draining or `-EUCLEAN`-quarantined slot ONLY fences itself and NEVER blocks
/// admission of the remaining 22 MLD child vports!
#[repr(C)]
pub struct FnkVportTable {
    /// Per-slot draining fence bitmask (`bit idx` -> `vport 16 + idx`, `idx < 31`).
    pub slot_draining_mask: u32,
    /// Per-slot `-EUCLEAN` quarantine fence bitmask (`bit idx` -> `vport 16 + idx`).
    pub slot_quarantine_mask: u32,
    pub slots: [FnkWifiSlot; WIFI_VPORT_COUNT],
    pub stas: [FnkStaEntry; WIFI_MAX_WCIDS],
    pub sta_slot_used: [u64; STA_SLOT_BITMAP_WORDS],
    pub wcid_valid: [u64; WCID_BITMAP_WORDS],
    /// O(1) 256-bucket intrusive index hash table (zero raw pointers!).
    pub mac_hash_heads: [u16; STA_HASH_BUCKETS],
    pub mac_hash_next: [u16; WIFI_MAX_WCIDS],
    pub mac_hash_prev: [u16; WIFI_MAX_WCIDS],
    pub mac_hash_linked: [u64; WCID_BITMAP_WORDS],
    pub ta_aliases: [FnkTaAliasEntry; WIFI_MAX_TA_ALIASES],
}

impl FnkVportTable {
    /// Initializes the entire vport/STA/hash/TA arena in place (`<= 128 B` stack).
    pub fn init(&mut self) {
        self.slot_draining_mask = 0;
        self.slot_quarantine_mask = 0;
        for slot in self.slots.iter_mut() {
            slot.reset();
        }
        for sta in self.stas.iter_mut() {
            sta.reset();
        }
        for w in self.sta_slot_used.iter_mut() {
            *w = 0;
        }
        for w in self.wcid_valid.iter_mut() {
            *w = 0;
        }
        for h in self.mac_hash_heads.iter_mut() {
            *h = HASH_NONE;
        }
        for n in self.mac_hash_next.iter_mut() {
            *n = HASH_NONE;
        }
        for p in self.mac_hash_prev.iter_mut() {
            *p = HASH_NONE;
        }
        for w in self.mac_hash_linked.iter_mut() {
            *w = 0;
        }
        for alias in self.ta_aliases.iter_mut() {
            alias.reset();
        }
    }

    #[inline]
    fn dyn_slot_idx(vport: u8) -> Option<usize> {
        if (WIFI_VPORT_BASE..=WIFI_DYN_VPORT_MAX).contains(&vport) {
            Some((vport - WIFI_VPORT_BASE) as usize)
        } else {
            None
        }
    }

    #[inline]
    fn slot_bit(idx: usize) -> u32 {
        if idx < WIFI_DYN_VPORT_COUNT {
            1u32 << (idx as u32)
        } else {
            0
        }
    }

    #[inline]
    fn bitmap_test(words: &[u64], bit: usize) -> bool {
        let word_idx = bit >> 6;
        let bit_idx = bit & 63;
        match words.get(word_idx) {
            Some(&w) => (w & (1u64 << bit_idx)) != 0,
            None => false,
        }
    }

    #[inline]
    fn bitmap_set(words: &mut [u64], bit: usize) {
        let word_idx = bit >> 6;
        let bit_idx = bit & 63;
        if let Some(w) = words.get_mut(word_idx) {
            *w |= 1u64 << bit_idx;
        }
    }

    #[inline]
    fn bitmap_clear(words: &mut [u64], bit: usize) {
        let word_idx = bit >> 6;
        let bit_idx = bit & 63;
        if let Some(w) = words.get_mut(word_idx) {
            *w &= !(1u64 << bit_idx);
        }
    }

    fn alloc_sta_slot(&mut self) -> Option<u16> {
        for slot in 0..WIFI_MAX_STA_SLOTS {
            if !Self::bitmap_test(&self.sta_slot_used, slot) {
                Self::bitmap_set(&mut self.sta_slot_used, slot);
                return Some(slot as u16);
            }
        }
        None
    }

    #[inline]
    pub fn release_sta_slot(&mut self, sta_slot: u16) {
        let idx = sta_slot as usize;
        if idx < WIFI_MAX_STA_SLOTS {
            Self::bitmap_clear(&mut self.sta_slot_used, idx);
        }
    }

    /// Unlinks `wcid` from the O(1) 256-bucket intrusive index chain (zero pointers!).
    pub fn sta_hash_unlink(&mut self, wcid: u16) {
        let idx = wcid as usize;
        if idx >= WIFI_MAX_WCIDS || !Self::bitmap_test(&self.mac_hash_linked, idx) {
            return;
        }
        let mac = match self.stas.get(idx) {
            Some(s) => s.mac,
            None => return,
        };
        let bucket = mac_hash_bucket(&mac);
        let prev = self.mac_hash_prev.get(idx).copied().unwrap_or(HASH_NONE);
        let next = self.mac_hash_next.get(idx).copied().unwrap_or(HASH_NONE);

        if prev == HASH_NONE {
            if let Some(head) = self.mac_hash_heads.get_mut(bucket) {
                if *head == wcid {
                    *head = next;
                }
            }
        } else if let Some(prev_next) = self.mac_hash_next.get_mut(prev as usize) {
            *prev_next = next;
        }

        if next != HASH_NONE {
            if let Some(next_prev) = self.mac_hash_prev.get_mut(next as usize) {
                *next_prev = prev;
            }
        }

        if let Some(p) = self.mac_hash_prev.get_mut(idx) {
            *p = HASH_NONE;
        }
        if let Some(n) = self.mac_hash_next.get_mut(idx) {
            *n = HASH_NONE;
        }
        Self::bitmap_clear(&mut self.mac_hash_linked, idx);
    }

    /// Links `wcid` into the O(1) 256-bucket intrusive index chain using `stas[wcid].mac`.
    pub fn sta_hash_link(&mut self, wcid: u16) {
        let idx = wcid as usize;
        if idx >= WIFI_MAX_WCIDS {
            return;
        }
        self.sta_hash_unlink(wcid);
        let (valid, mac) = match self.stas.get(idx) {
            Some(s) => (s.has_flag(STA_F_VALID), s.mac),
            None => return,
        };
        if !valid || !is_valid_unicast_mac(&mac) {
            return;
        }
        let bucket = mac_hash_bucket(&mac);
        let old_head = self.mac_hash_heads.get(bucket).copied().unwrap_or(HASH_NONE);
        if let Some(p) = self.mac_hash_prev.get_mut(idx) {
            *p = HASH_NONE;
        }
        if let Some(n) = self.mac_hash_next.get_mut(idx) {
            *n = old_head;
        }
        if old_head != HASH_NONE {
            if let Some(hp) = self.mac_hash_prev.get_mut(old_head as usize) {
                *hp = wcid;
            }
        }
        if let Some(head) = self.mac_hash_heads.get_mut(bucket) {
            *head = wcid;
        }
        Self::bitmap_set(&mut self.mac_hash_linked, idx);
    }

    /// O(1) average lookup of an active STA by MAC address (`None` if absent).
    pub fn sta_find_by_mac(&self, mac: &[u8; 6]) -> Option<u16> {
        if !is_valid_unicast_mac(mac) {
            return None;
        }
        let bucket = mac_hash_bucket(mac);
        let mut cur = self.mac_hash_heads.get(bucket).copied().unwrap_or(HASH_NONE);
        let mut guard = 0usize;
        while cur != HASH_NONE && guard < WIFI_MAX_WCIDS {
            let idx = cur as usize;
            let sta = self.stas.get(idx)?;
            if sta.has_flag(STA_F_VALID) && sta.mac == *mac {
                return Some(cur);
            }
            cur = self.mac_hash_next.get(idx).copied().unwrap_or(HASH_NONE);
            guard += 1;
        }
        None
    }

    /// Reserves vport `47` exclusively for USB WAN (`428`/`745`).
    pub fn reserve_usb_wan(&mut self, ifindex: u32) -> Result<u8, i32> {
        let idx = (WIFI_USB_WAN_VPORT - WIFI_VPORT_BASE) as usize;
        let slot = self.slots.get_mut(idx).ok_or(EINVAL)?;
        if slot.has_flag(SLOT_F_USED) && slot.ifindex != ifindex {
            return Err(EBUSY);
        }
        slot.ifindex = ifindex;
        slot.vport = WIFI_USB_WAN_VPORT;
        slot.flags = SLOT_F_USED | SLOT_F_UP | SLOT_F_IS_USB | SLOT_F_IS_WAN;
        Ok(WIFI_USB_WAN_VPORT)
    }

    /// Binds a normal Wi-Fi VAP parent interface to a dynamic vport (`16..=46`),
    /// preferring band parity `(idx & 1) == (band_idx & 1)` and never touching
    /// vport `47` or MLD-reserved/draining/quarantined slots.
    pub fn bind_vap(
        &mut self,
        ifindex: u32,
        bssid: [u8; 6],
        band_idx: u8,
        bss_idx: u8,
        policy_flags: u32,
    ) -> Result<u8, i32> {
        if ifindex == 0 || band_idx > 1 || !is_valid_unicast_mac(&bssid) {
            return Err(EINVAL);
        }
        if (policy_flags & !VPORT_POLICY_MASK) != 0 {
            return Err(EINVAL);
        }

        // Reuse existing binding if already present.
        for idx in 0..WIFI_DYN_VPORT_COUNT {
            if let Some(s) = self.slots.get_mut(idx) {
                if s.has_flag(SLOT_F_USED) && s.ifindex == ifindex {
                    if s.has_flag(SLOT_F_IS_USB | SLOT_F_MLD5_PINNED) {
                        return Err(EBUSY);
                    }
                    s.band_idx = band_idx;
                    s.bss_idx = bss_idx;
                    s.policy_flags = policy_flags;
                    s.mld5_bssid = bssid;
                    s.flags |= SLOT_F_UP;
                    return Ok(s.vport);
                }
            }
        }

        let want_parity = (band_idx & 1) as usize;
        let blocked_mask = self.slot_draining_mask | self.slot_quarantine_mask;
        let mut chosen: Option<usize> = None;

        for pass in 0..2 {
            for idx in 0..WIFI_DYN_VPORT_COUNT {
                if pass == 0 && (idx & 1) != want_parity {
                    continue;
                }
                if (blocked_mask & Self::slot_bit(idx)) != 0 {
                    continue;
                }
                if let Some(s) = self.slots.get(idx) {
                    if !s.has_flag(SLOT_F_USED | SLOT_F_MLD5_RESERVED | SLOT_F_MLD5_PINNED) {
                        chosen = Some(idx);
                        break;
                    }
                }
            }
            if chosen.is_some() {
                break;
            }
        }

        let idx = chosen.ok_or(ENOSPC)?;
        let vport = WIFI_VPORT_BASE + (idx as u8);
        if let Some(s) = self.slots.get_mut(idx) {
            s.ifindex = ifindex;
            s.vport = vport;
            s.band_idx = band_idx;
            s.bss_idx = bss_idx;
            s.policy_flags = policy_flags;
            s.mld5_bssid = bssid;
            s.flags = SLOT_F_USED | SLOT_F_UP;
        }
        Ok(vport)
    }

    /// Admits an MLD child vport (`16..=46`) with monotonic per-slot generation
    /// fence, enforcing max 23 reserved MLD slots and max 8 active 2.4 GHz slots.
    ///
    /// **Fixes Race 1B**: skips ONLY slots whose bit is set in
    /// `slot_draining_mask | slot_quarantine_mask`. One quarantined or draining
    /// slot NEVER blocks admission of the other 22 MLD child vports!
    pub fn mld_admit(&mut self, req: &FnkMldAdmitReq) -> Result<FnkMldAdmitRes, i32> {
        if req.band_idx > 1
            || (req.wcid as usize) >= WIFI_MAX_WCIDS
            || !is_valid_unicast_mac(&req.bssid)
            || !is_valid_unicast_mac(&req.mac)
            || req.mac == req.bssid
        {
            return Err(EINVAL);
        }

        let parent_idx = Self::dyn_slot_idx(req.parent_vport).ok_or(EINVAL)?;
        let parent_policy = {
            let parent = self.slots.get(parent_idx).ok_or(EINVAL)?;
            if !parent.has_flag(SLOT_F_USED)
                || !parent.has_flag(SLOT_F_UP)
                || parent.has_flag(SLOT_F_IS_USB | SLOT_F_IS_WAN | SLOT_F_MLD5_RESERVED)
                || (parent.policy_flags & VPORT_F_ISOLATE) != 0
            {
                return Err(EINVAL);
            }
            parent.policy_flags & VPORT_POLICY_MASK
        };

        // Reject WCID/MAC collision or inconsistent per-band BSSID on the same parent.
        if let Some(existing) = self.stas.get(req.wcid as usize) {
            if existing.has_flag(STA_F_MLD5 | STA_F_VALID) || existing.is_pending() {
                return Err(EBUSY);
            }
        }
        if self.sta_find_by_mac(&req.mac).is_some() {
            return Err(EBUSY);
        }
        for sta in self.stas.iter() {
            if !(sta.has_flag(STA_F_MLD5 | STA_F_VALID) || sta.is_pending()) {
                continue;
            }
            if sta.mac == req.mac || sta.vport == req.parent_vport {
                return Err(EBUSY);
            }
            if sta.has_flag(STA_F_MLD5) && sta.mld5_parent == req.parent_vport {
                let other_idx = Self::dyn_slot_idx(sta.vport).ok_or(EBUSY)?;
                let other = self.slots.get(other_idx).ok_or(EBUSY)?;
                let same_bssid = other.mld5_bssid == req.bssid;
                if sta.band_idx == req.band_idx {
                    if sta.bss_idx != req.bss_idx || !same_bssid {
                        return Err(EBUSY);
                    }
                } else if same_bssid {
                    return Err(EBUSY);
                }
            }
        }

        // Count reserved MLD slots (<= 23) and active 2.4 GHz slots (<= 8).
        let mut reserved = 0usize;
        let mut active_2g = 0usize;
        for idx in 0..WIFI_DYN_VPORT_COUNT {
            if let Some(s) = self.slots.get(idx) {
                if s.has_flag(SLOT_F_MLD5_RESERVED) {
                    reserved += 1;
                    if s.has_flag(SLOT_F_MLD5_PINNED)
                        && s.mld5_draining == 0
                        && s.quarantined == 0
                        && s.band_idx == 0
                    {
                        active_2g += 1;
                    }
                }
            }
        }
        if req.band_idx == 0 && active_2g >= MLD_MAX_ACTIVE_2G {
            return Err(ENOSPC);
        }

        // Race 1B Fix: per-slot fence mask; never reject globally when another slot drains!
        let fenced_mask = self.slot_draining_mask | self.slot_quarantine_mask;
        let mut chosen_idx: Option<usize> = None;
        for idx in 0..WIFI_DYN_VPORT_COUNT {
            if (fenced_mask & Self::slot_bit(idx)) != 0 {
                continue;
            }
            if let Some(child) = self.slots.get(idx) {
                if !child.has_flag(SLOT_F_MLD5_RESERVED) && reserved >= MLD_MAX_RESERVED_SLOTS {
                    continue;
                }
                if !child.has_flag(SLOT_F_USED | SLOT_F_MLD5_PINNED | SLOT_F_IS_USB | SLOT_F_IS_WAN)
                    && child.vport == 0
                    && child.mld5_draining == 0
                    && child.quarantined == 0
                {
                    chosen_idx = Some(idx);
                    break;
                }
            }
        }
        let child_idx = chosen_idx.ok_or(ENOSPC)?;
        let child_vport = WIFI_VPORT_BASE + (child_idx as u8);

        if req.direct == 0 {
            // Eligibility-only dry run: verify STA slot availability without mutating state.
            let mut free_sta_slot = None;
            for s in 0..WIFI_MAX_STA_SLOTS {
                if !Self::bitmap_test(&self.sta_slot_used, s) {
                    free_sta_slot = Some(s as u16);
                    break;
                }
            }
            let sta_slot = free_sta_slot.ok_or(ENOSPC)?;
            return Ok(FnkMldAdmitRes {
                vport: child_vport,
                band_idx: req.band_idx,
                sta_slot,
                generation: 0,
            });
        }

        let sta_slot = self.alloc_sta_slot().ok_or(ENOSPC)?;

        // Bump per-slot monotonic non-zero generation fence.
        let new_gen = {
            let child = self.slots.get_mut(child_idx).ok_or(EINVAL)?;
            let mut g = child.mld_gen.wrapping_add(1);
            if g == 0 {
                g = 1;
            }
            child.mld_gen = g;
            child.mld5_parent = req.parent_vport;
            child.mld5_wcid = req.wcid;
            child.band_idx = req.band_idx;
            child.bss_idx = req.bss_idx;
            child.mld5_bssid = req.bssid;
            child.mld5_draining = 0;
            child.quarantined = 0;
            child.flags = SLOT_F_MLD5_RESERVED | SLOT_F_MLD5_PINNED;
            g
        };

        if let Some(parent) = self.slots.get_mut(parent_idx) {
            parent.mld5_policy = parent_policy;
            parent.flags |= SLOT_F_MLD5_PINNED;
        }

        if let Some(sta) = self.stas.get_mut(req.wcid as usize) {
            sta.reset();
            sta.wcid = req.wcid;
            sta.vport = child_vport;
            sta.mld5_parent = req.parent_vport;
            sta.sta_slot = sta_slot;
            sta.band_idx = req.band_idx;
            sta.bss_idx = req.bss_idx;
            sta.mac = req.mac;
            sta.last_hw_active_us = req.now_us;
            let mut f = STA_F_VALID | STA_F_DIRTY | STA_F_MLD5;
            if req.start_ps != 0 {
                f |= STA_F_MLD_PS;
            }
            sta.flags = f;
        }
        Self::bitmap_set(&mut self.wcid_valid, req.wcid as usize);
        self.sta_hash_link(req.wcid);

        Ok(FnkMldAdmitRes {
            vport: child_vport,
            band_idx: req.band_idx,
            sta_slot,
            generation: new_gen,
        })
    }

    /// Marks an MLD STA as hardware-programmed (ZCAM + TIDs + ERAM BSSID ready).
    pub fn mark_mld_programmed(&mut self, wcid: u16, vport: u8, ps_active: bool) -> Result<(), i32> {
        let child_idx = Self::dyn_slot_idx(vport).ok_or(EINVAL)?;
        let sta = self.stas.get_mut(wcid as usize).ok_or(EINVAL)?;
        if !sta.has_all_flags(STA_F_VALID | STA_F_MLD5) || sta.vport != vport {
            return Err(ESTALE);
        }
        sta.flags = (sta.flags | STA_F_HW_PROGRAMMED | STA_F_ZCAM_VALID) & !STA_F_DIRTY;
        if let Some(child) = self.slots.get_mut(child_idx) {
            child.flags |= SLOT_F_HW_PROGRAMMED;
            if ps_active {
                child.flags |= SLOT_F_MLD_PS_ACTIVE;
            } else {
                child.flags &= !SLOT_F_MLD_PS_ACTIVE;
            }
        }
        Ok(())
    }

    /// Validates ownership and monotonic generation fence (`746`/`778`) before PS or TCF mutation.
    pub fn verify_mld_owner(
        &self,
        wcid: u16,
        vport: u8,
        mac: &[u8; 6],
        gen: u32,
    ) -> Result<FnkOwnerCheck, i32> {
        if !is_valid_unicast_mac(mac) || (wcid as usize) >= WIFI_MAX_WCIDS {
            return Err(EINVAL);
        }
        let child_idx = Self::dyn_slot_idx(vport).ok_or(EINVAL)?;
        let child = self.slots.get(child_idx).ok_or(EINVAL)?;
        let sta = self.stas.get(wcid as usize).ok_or(EINVAL)?;

        if gen != 0 && child.mld_gen != gen {
            return Err(ESTALE);
        }
        if child.mld5_draining != 0
            || child.quarantined != 0
            || ((self.slot_draining_mask | self.slot_quarantine_mask) & Self::slot_bit(child_idx))
                != 0
        {
            return Err(ESTALE);
        }
        if !sta.has_flag(STA_F_VALID)
            || !sta.has_flag(STA_F_MLD5)
            || sta.wcid != wcid
            || sta.vport != vport
            || (sta.sta_slot as usize) >= WIFI_MAX_STA_SLOTS
            || sta.mac != *mac
            || !child.has_flag(SLOT_F_MLD5_PINNED)
            || !child.has_flag(SLOT_F_MLD5_RESERVED)
            || child.has_flag(SLOT_F_USED | SLOT_F_IS_USB | SLOT_F_IS_WAN)
            || child.mld5_wcid != wcid
            || child.mld5_parent == vport
            || child.mld5_parent != sta.mld5_parent
            || child.band_idx != sta.band_idx
            || child.bss_idx != sta.bss_idx
        {
            return Err(ESTALE);
        }
        let parent_idx = Self::dyn_slot_idx(sta.mld5_parent).ok_or(ESTALE)?;
        let parent = self.slots.get(parent_idx).ok_or(ESTALE)?;
        if !parent.has_flag(SLOT_F_MLD5_PINNED)
            || parent.vport != sta.mld5_parent
            || !parent.has_flag(SLOT_F_USED)
            || parent.has_flag(SLOT_F_MLD5_RESERVED | SLOT_F_IS_USB | SLOT_F_IS_WAN)
        {
            return Err(ESTALE);
        }

        Ok(FnkOwnerCheck {
            wcid,
            sta_slot: sta.sta_slot,
            vport,
            parent_vport: sta.mld5_parent,
            band_idx: sta.band_idx,
            bss_idx: sta.bss_idx,
            generation: child.mld_gen,
            dirty: if sta.has_flag(STA_F_DIRTY) { 1 } else { 0 },
            ready: if sta.is_ready() { 1 } else { 0 },
            hw_programmed: if child.has_flag(SLOT_F_HW_PROGRAMMED) {
                1
            } else {
                0
            },
            mld_ps: if sta.has_flag(STA_F_MLD_PS) { 1 } else { 0 },
            mld_ps_active: if child.has_flag(SLOT_F_MLD_PS_ACTIVE) {
                1
            } else {
                0
            },
            _pad: [0; 3],
        })
    }

    /// Retires an MLD STA, records first withdrawal cause, unlinks from O(1)
    /// MAC hash, and invalidates all associated TA aliases (`746`/`772`).
    pub fn retire_mld_sta(
        &mut self,
        wcid: u16,
        stage: FnkRetireStage,
        errno: i32,
    ) -> Result<u8, i32> {
        let idx = wcid as usize;
        if idx >= WIFI_MAX_WCIDS {
            return Err(EINVAL);
        }
        let (was_valid, is_mld5, vport, parent_vp, sta_slot, band_idx, mac) = {
            let sta = self.stas.get(idx).ok_or(EINVAL)?;
            (
                sta.has_flag(STA_F_VALID),
                sta.has_flag(STA_F_MLD5),
                sta.vport,
                sta.mld5_parent,
                sta.sta_slot,
                sta.band_idx,
                sta.mac,
            )
        };

        if was_valid && is_mld5 {
            if let Some(cidx) = Self::dyn_slot_idx(vport) {
                if let Some(child) = self.slots.get_mut(cidx) {
                    if child.mld5_wcid == wcid
                        && child.mld5_parent == parent_vp
                        && child.mld_last.gen != child.mld_gen
                    {
                        child.mld_last = FnkMldRetireRecord {
                            error: errno,
                            gen: child.mld_gen,
                            wcid,
                            vport,
                            band_idx,
                            stage,
                            _pad: [0; 3],
                        };
                    }
                    child.flags &= !SLOT_F_HW_PROGRAMMED;
                }
            }
        }

        self.sta_hash_unlink(wcid);
        Self::bitmap_clear(&mut self.wcid_valid, idx);
        if let Some(sta) = self.stas.get_mut(idx) {
            sta.flags = (sta.flags & !STA_F_VALID) | STA_F_DIRTY;
            sta.sync_retries = 0;
        }
        let _ = self.ta_alias_invalidate_for_sta(sta_slot, Some(&mac));
        Ok(vport)
    }

    /// Marks ONLY `vport` as draining (`slot_draining_mask` bit set).
    /// Other MLD vports remain completely unaffected (Race 1B fix!).
    pub fn mark_slot_draining(&mut self, vport: u8) -> Result<(), i32> {
        let idx = Self::dyn_slot_idx(vport).ok_or(EINVAL)?;
        let parent_vp = {
            let child = self.slots.get_mut(idx).ok_or(EINVAL)?;
            child.mld5_draining = 1;
            child.flags &= !(SLOT_F_HW_PROGRAMMED | SLOT_F_MLD_PS_ACTIVE);
            child.mld5_parent
        };
        self.slot_draining_mask |= Self::slot_bit(idx);

        // Unpin parent if no other non-draining children remain.
        if let Some(pidx) = Self::dyn_slot_idx(parent_vp) {
            let mut any_live = false;
            for i in 0..WIFI_DYN_VPORT_COUNT {
                if let Some(other) = self.slots.get(i) {
                    if other.mld5_parent == parent_vp
                        && other.has_flag(SLOT_F_MLD5_PINNED)
                        && other.mld5_draining == 0
                        && other.quarantined == 0
                    {
                        any_live = true;
                        break;
                    }
                }
            }
            if !any_live {
                if let Some(parent) = self.slots.get_mut(pidx) {
                    parent.flags &= !SLOT_F_MLD5_PINNED;
                }
            }
        }
        Ok(())
    }

    /// Quarantines ONLY `vport` on an `-EUCLEAN` hardware/TCF failure.
    /// Sets ONLY this slot's bit in `slot_quarantine_mask` & `slot_draining_mask`,
    /// leaving the other 22 MLD child vports open for admission (Race 1B fix!).
    pub fn quarantine_slot(&mut self, vport: u8, errno: i32) -> Result<(), i32> {
        let idx = Self::dyn_slot_idx(vport).ok_or(EINVAL)?;
        let wcid = {
            let child = self.slots.get_mut(idx).ok_or(EINVAL)?;
            child.quarantined = 1;
            child.mld5_draining = 1;
            child.flags &= !(SLOT_F_HW_PROGRAMMED | SLOT_F_MLD_PS_ACTIVE);
            if child.mld_last.gen != child.mld_gen {
                child.mld_last = FnkMldRetireRecord {
                    error: errno,
                    gen: child.mld_gen,
                    wcid: child.mld5_wcid,
                    vport,
                    band_idx: child.band_idx,
                    stage: FnkRetireStage::Quarantine,
                    _pad: [0; 3],
                };
            }
            child.mld5_wcid
        };
        let bit = Self::slot_bit(idx);
        self.slot_quarantine_mask |= bit;
        self.slot_draining_mask |= bit;
        if (wcid as usize) < WIFI_MAX_WCIDS {
            let _ = self.retire_mld_sta(wcid, FnkRetireStage::Quarantine, errno);
        }
        Ok(())
    }

    /// Completes per-slot drain after topology invalidation + TCF reap.
    /// Refuses to release a quarantined slot until explicitly cleared by SER/restore.
    pub fn complete_slot_drain(&mut self, vport: u8) -> Result<FnkMldRetireRecord, i32> {
        let idx = Self::dyn_slot_idx(vport).ok_or(EINVAL)?;
        let bit = Self::slot_bit(idx);
        if (self.slot_quarantine_mask & bit) != 0 {
            return Err(EBUSY);
        }
        let child = self.slots.get_mut(idx).ok_or(EINVAL)?;
        if child.mld5_draining == 0 || child.has_flag(SLOT_F_USED) {
            return Err(ENOENT);
        }
        if child.mld_last.gen != child.mld_gen {
            child.mld_last = FnkMldRetireRecord {
                error: ECANCELED,
                gen: child.mld_gen,
                wcid: child.mld5_wcid,
                vport,
                band_idx: child.band_idx,
                stage: FnkRetireStage::Withdraw,
                _pad: [0; 3],
            };
        }
        let rec = child.mld_last;
        child.mld5_parent = 0;
        child.mld5_draining = 0;
        child.flags &= !SLOT_F_MLD5_PINNED;
        self.slot_draining_mask &= !bit;
        Ok(rec)
    }

    /// Clears a slot's quarantine fence after verified HW restore or L1 SER.
    pub fn clear_slot_quarantine(&mut self, vport: u8) -> Result<(), i32> {
        let idx = Self::dyn_slot_idx(vport).ok_or(EINVAL)?;
        let bit = Self::slot_bit(idx);
        if let Some(child) = self.slots.get_mut(idx) {
            child.quarantined = 0;
            child.mld5_draining = 0;
            child.mld5_parent = 0;
            child.flags &= !SLOT_F_MLD5_PINNED;
        }
        self.slot_quarantine_mask &= !bit;
        self.slot_draining_mask &= !bit;
        Ok(())
    }

    /// Finalizes STA erasure after ZCAM/TID/TCF teardown completes (frees `sta_slot`
    /// only when no live TA alias references it, preserving `772`).
    pub fn finish_sta_erase(&mut self, wcid: u16) -> Result<(), i32> {
        let idx = wcid as usize;
        let sta_slot = {
            let sta = self.stas.get(idx).ok_or(EINVAL)?;
            if sta.has_flag(STA_F_VALID) {
                return Err(EBUSY);
            }
            sta.sta_slot
        };
        if (sta_slot as usize) < WIFI_MAX_STA_SLOTS && self.has_live_ta_alias_for_slot(sta_slot) {
            return Err(EBUSY);
        }
        self.release_sta_slot(sta_slot);
        if let Some(sta) = self.stas.get_mut(idx) {
            sta.reset();
        }
        Ok(())
    }

    /// Resolves parent/child peer port for `mac` using O(1) MAC hash (`745`/`760`).
    pub fn peer_port_lookup(&self, input_vport: u8, mac: &[u8; 6]) -> Result<u8, i32> {
        if !is_valid_unicast_mac(mac) {
            return Err(EINVAL);
        }
        let in_idx = match Self::dyn_slot_idx(input_vport) {
            Some(i) => i,
            None => return Ok(input_vport),
        };
        let input = self.slots.get(in_idx).ok_or(EINVAL)?;
        if !input.has_flag(SLOT_F_MLD5_PINNED) {
            return if input.has_flag(SLOT_F_MLD5_RESERVED) {
                Err(ferro_kcore_abi::errno::EAGAIN)
            } else {
                Ok(input_vport)
            };
        }
        if input.mld5_draining != 0 || input.quarantined != 0 {
            return Err(ferro_kcore_abi::errno::EAGAIN);
        }

        let wcid = match self.sta_find_by_mac(mac) {
            Some(w) => w,
            None => {
                return if input.has_flag(SLOT_F_MLD5_RESERVED) {
                    Err(ferro_kcore_abi::errno::EAGAIN)
                } else {
                    Ok(input_vport)
                };
            }
        };
        let sta = self
            .stas
            .get(wcid as usize)
            .ok_or(ferro_kcore_abi::errno::EAGAIN)?;
        if !sta.has_flag(STA_F_MLD5) || !sta.is_ready() {
            return Err(ferro_kcore_abi::errno::EAGAIN);
        }
        let reverse = input.has_flag(SLOT_F_MLD5_RESERVED);
        if reverse {
            if sta.vport != input_vport {
                return Err(ferro_kcore_abi::errno::EAGAIN);
            }
        } else if sta.mld5_parent != input_vport {
            return Ok(input_vport);
        }

        let cidx = Self::dyn_slot_idx(sta.vport).ok_or(ferro_kcore_abi::errno::EAGAIN)?;
        let child = self
            .slots
            .get(cidx)
            .ok_or(ferro_kcore_abi::errno::EAGAIN)?;
        if !child.has_all_flags(SLOT_F_MLD5_PINNED | SLOT_F_MLD5_RESERVED | SLOT_F_HW_PROGRAMMED)
            || child.mld5_draining != 0
            || child.quarantined != 0
            || child.mld5_wcid != wcid
        {
            return Err(ferro_kcore_abi::errno::EAGAIN);
        }
        Ok(sta.vport)
    }

    // -------------------------------------------------------------------------
    // 128-entry Link-MAC TA Alias Table (Patch 772)
    // -------------------------------------------------------------------------

    /// Registers or refreshes a Link-MAC (TA) alias pointing to the primary MLD STA (`772`).
    pub fn ta_alias_add(&mut self, ta_mac: [u8; 6], mld_mac: [u8; 6]) -> Result<u16, i32> {
        if !is_valid_unicast_mac(&ta_mac) || !is_valid_unicast_mac(&mld_mac) {
            return Err(EINVAL);
        }
        if ta_mac == mld_mac {
            return Ok(HASH_NONE);
        }
        let primary_wcid = self.sta_find_by_mac(&mld_mac).ok_or(ENOENT)?;
        if self.sta_find_by_mac(&ta_mac).is_some() {
            return Err(EEXIST);
        }

        let (wcid, vport, sta_slot, bss_idx, dl_plcr_en, dl_plcr_bucket) = {
            let sta = self.stas.get(primary_wcid as usize).ok_or(ENOENT)?;
            (
                sta.wcid,
                sta.vport,
                sta.sta_slot,
                sta.bss_idx,
                sta.dl_plcr_en,
                sta.dl_plcr_bucket,
            )
        };

        let mut match_idx: Option<usize> = None;
        let mut free_idx: Option<usize> = None;
        for (i, a) in self.ta_aliases.iter().enumerate() {
            if (a.has_flag(TA_F_VALID) && a.ta_mac == ta_mac)
                || (a.has_flag(TA_F_ZCAM_VALID) && a.zcam_mac == ta_mac)
            {
                match_idx = Some(i);
                break;
            }
            if free_idx.is_none() && !a.has_flag(TA_F_VALID | TA_F_ZCAM_VALID | TA_F_DIRTY) {
                free_idx = Some(i);
            }
        }
        let slot_idx = match_idx.or(free_idx).ok_or(ENOSPC)?;
        if let Some(a) = self.ta_aliases.get_mut(slot_idx) {
            // Fast no-op if already identically programmed in ZCAM.
            if a.has_all_flags(TA_F_VALID | TA_F_ZCAM_VALID)
                && !a.has_flag(TA_F_DIRTY)
                && a.ta_mac == ta_mac
                && a.mld_mac == mld_mac
                && a.wcid == wcid
                && a.vport == vport
                && a.sta_slot == sta_slot
                && a.bss_idx == bss_idx
                && a.has_flag(TA_F_DL_PLCR_EN) == (dl_plcr_en != 0)
                && a.dl_plcr_bucket == dl_plcr_bucket
            {
                return Ok(slot_idx as u16);
            }
            a.ta_mac = ta_mac;
            a.mld_mac = mld_mac;
            a.wcid = wcid;
            a.vport = vport;
            a.sta_slot = sta_slot;
            a.bss_idx = bss_idx;
            a.dl_plcr_bucket = dl_plcr_bucket;
            a.sync_retries = 0;
            a.flags = (a.flags & TA_F_ZCAM_VALID) | TA_F_VALID | TA_F_DIRTY;
            if dl_plcr_en != 0 {
                a.flags |= TA_F_DL_PLCR_EN;
            } else {
                a.flags &= !TA_F_DL_PLCR_EN;
            }
        }
        Ok(slot_idx as u16)
    }

    /// Marks matching TA alias entry(s) for ZCAM erasure (`772`).
    pub fn ta_alias_del(&mut self, ta_mac: &[u8; 6]) -> u32 {
        if !is_valid_unicast_mac(ta_mac) {
            return 0;
        }
        let mut invalidated = 0u32;
        for a in self.ta_aliases.iter_mut() {
            if (a.has_flag(TA_F_VALID) && a.ta_mac == *ta_mac)
                || (a.has_flag(TA_F_ZCAM_VALID) && a.zcam_mac == *ta_mac)
            {
                a.flags = (a.flags & !TA_F_VALID) | TA_F_DIRTY;
                a.sync_retries = 0;
                invalidated += 1;
            }
        }
        invalidated
    }

    /// Invalidates all TA aliases bound to a retiring STA slot or MLD MAC (`772`).
    pub fn ta_alias_invalidate_for_sta(&mut self, sta_slot: u16, mld_mac: Option<&[u8; 6]>) -> u32 {
        let mut invalidated = 0u32;
        for a in self.ta_aliases.iter_mut() {
            if !a.has_flag(TA_F_VALID | TA_F_ZCAM_VALID) {
                continue;
            }
            let mac_match = match mld_mac {
                Some(m) => a.mld_mac == *m,
                None => false,
            };
            let slot_match =
                (sta_slot as usize) < WIFI_MAX_STA_SLOTS && a.sta_slot == sta_slot;
            if mac_match || slot_match {
                a.flags = (a.flags & !TA_F_VALID) | TA_F_DIRTY;
                a.sync_retries = 0;
                invalidated += 1;
            }
        }
        invalidated
    }

    /// Returns `true` if any live ZCAM TA alias still points to `sta_slot` (`772`).
    pub fn has_live_ta_alias_for_slot(&self, sta_slot: u16) -> bool {
        if (sta_slot as usize) >= WIFI_MAX_STA_SLOTS {
            return false;
        }
        for a in self.ta_aliases.iter() {
            if a.has_flag(TA_F_ZCAM_VALID) && a.sta_slot == sta_slot {
                return true;
            }
        }
        false
    }

    /// Commits ZCAM program result for a TA alias slot.
    pub fn ta_alias_commit_zcam(
        &mut self,
        alias_idx: u16,
        zblock: u8,
        zcell: u8,
        zaddr: u8,
        programmed: bool,
    ) -> Result<(), i32> {
        let a = self.ta_aliases.get_mut(alias_idx as usize).ok_or(EINVAL)?;
        if programmed {
            a.zblock = zblock;
            a.zcell = zcell;
            a.zaddr = zaddr;
            a.zcam_mac = a.ta_mac;
            a.flags = (a.flags | TA_F_ZCAM_VALID) & !TA_F_DIRTY;
            a.sync_retries = 0;
        } else {
            a.flags &= !(TA_F_ZCAM_VALID | TA_F_DIRTY);
            a.zcam_mac = [0; 6];
            a.sync_retries = 0;
            if !a.has_flag(TA_F_VALID) {
                a.reset();
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ferro_kcore_abi::errno::EUCLEAN;
    use std::boxed::Box;

    fn make_table() -> Box<FnkVportTable> {
        let mut tbl: Box<FnkVportTable> = unsafe { Box::new_zeroed().assume_init() };
        tbl.init();
        tbl
    }

    fn mac_n(prefix: u8, n: u16) -> [u8; 6] {
        [0x02, prefix, 0x00, 0x11, (n >> 8) as u8, (n & 0xff) as u8]
    }

    /// Race 1B Proof: Quarantining 1 slot with `-EUCLEAN` fences ONLY that
    /// slot (`slot_draining_mask` / `slot_quarantine_mask`) while the
    /// remaining 22 MLD child vports continue admitting cleanly!
    #[test]
    fn race_1b_quarantine_one_slot_never_blocks_other_22_mld_vports() {
        let mut tbl = make_table();
        let usb = tbl.reserve_usb_wan(99).expect("usb wan on 47");
        assert_eq!(usb, WIFI_USB_WAN_VPORT);

        let parent_vp = tbl
            .bind_vap(10, [0x02, 0xaa, 0xbb, 0xcc, 0xdd, 0x01], 1, 0, 0)
            .expect("parent vap");

        // Admit first MLD peer and quarantine its slot with -EUCLEAN.
        let r0 = tbl
            .mld_admit(&FnkMldAdmitReq {
                parent_vport: parent_vp,
                band_idx: 1,
                bss_idx: 0,
                direct: 1,
                start_ps: 0,
                _pad: 0,
                wcid: 10,
                bssid: [0x02, 0xaa, 0xbb, 0xcc, 0xdd, 0x10],
                mac: mac_n(0x50, 0),
                now_us: 1000,
            })
            .expect("first mld admit");
        assert_eq!(r0.generation, 1);

        tbl.quarantine_slot(r0.vport, EUCLEAN)
            .expect("quarantine single slot");
        let q_bit = 1u32 << ((r0.vport - WIFI_VPORT_BASE) as u32);
        assert_eq!(tbl.slot_draining_mask, q_bit);
        assert_eq!(tbl.slot_quarantine_mask, q_bit);

        // Ownership check on quarantined slot must fail with ESTALE.
        assert_eq!(
            tbl.verify_mld_owner(10, r0.vport, &mac_n(0x50, 0), r0.generation),
            Err(ESTALE)
        );
        // Normal drain completion cannot prematurely clear a quarantined slot.
        assert_eq!(tbl.complete_slot_drain(r0.vport), Err(EBUSY));

        // All remaining 22 MLD child vports MUST admit cleanly!
        let mut admitted_vports = [0u8; 22];
        for i in 0..22u16 {
            let res = tbl
                .mld_admit(&FnkMldAdmitReq {
                    parent_vport: parent_vp,
                    band_idx: 1,
                    bss_idx: 0,
                    direct: 1,
                    start_ps: 0,
                    _pad: 0,
                    wcid: 20 + i,
                    bssid: [0x02, 0xaa, 0xbb, 0xcc, 0xdd, 0x10],
                    mac: mac_n(0x51, i + 1),
                    now_us: 2000 + (i as u64),
                })
                .expect("remaining 22 MLD slots must admit despite 1 quarantined slot");
            assert_ne!(res.vport, r0.vport);
            assert_ne!(res.vport, WIFI_USB_WAN_VPORT);
            assert!(res.vport >= WIFI_VPORT_BASE && res.vport <= WIFI_DYN_VPORT_MAX);
            assert_eq!(res.generation, 1);
            admitted_vports[i as usize] = res.vport;
        }

        // 24th MLD slot (1 quarantined + 22 active = 23 reserved) must hit ENOSPC.
        let overflow = tbl.mld_admit(&FnkMldAdmitReq {
            parent_vport: parent_vp,
            band_idx: 1,
            bss_idx: 0,
            direct: 1,
            start_ps: 0,
            _pad: 0,
            wcid: 99,
            bssid: [0x02, 0xaa, 0xbb, 0xcc, 0xdd, 0x10],
            mac: mac_n(0x51, 99),
            now_us: 5000,
        });
        assert_eq!(overflow, Err(ENOSPC));

        // After SER clears quarantine on r0.vport, it recycles cleanly with bumped gen=2!
        tbl.finish_sta_erase(10).expect("erase retired sta");
        tbl.clear_slot_quarantine(r0.vport)
            .expect("clear quarantine");
        assert_eq!(tbl.slot_draining_mask, 0);
        assert_eq!(tbl.slot_quarantine_mask, 0);

        let r_reused = tbl
            .mld_admit(&FnkMldAdmitReq {
                parent_vport: parent_vp,
                band_idx: 1,
                bss_idx: 0,
                direct: 1,
                start_ps: 0,
                _pad: 0,
                wcid: 100,
                bssid: [0x02, 0xaa, 0xbb, 0xcc, 0xdd, 0x10],
                mac: mac_n(0x52, 1),
                now_us: 6000,
            })
            .expect("quarantined slot recovered");
        assert_eq!(r_reused.vport, r0.vport);
        assert_eq!(r_reused.generation, 2);
        assert_ne!(admitted_vports[0], r_reused.vport);
    }

    #[test]
    fn enforces_2g_quota_8_preserving_15_slots_for_5g_and_o1_hash_ta_aliases() {
        let mut tbl = make_table();
        let parent_vp = tbl
            .bind_vap(11, [0x02, 0x10, 0x20, 0x30, 0x40, 0x01], 0, 0, 0)
            .expect("parent vap");

        // Admit 8 active 2.4 GHz MLD bindings
        for i in 0..8u16 {
            let res = tbl
                .mld_admit(&FnkMldAdmitReq {
                    parent_vport: parent_vp,
                    band_idx: 0,
                    bss_idx: 1,
                    direct: 1,
                    start_ps: 0,
                    _pad: 0,
                    wcid: 10 + i,
                    bssid: [0x02, 0x10, 0x20, 0x30, 0x40, 0x20],
                    mac: mac_n(0x24, i + 1),
                    now_us: 100,
                })
                .expect("2.4g admit");
            assert_eq!(tbl.sta_find_by_mac(&mac_n(0x24, i + 1)), Some(10 + i));
            tbl.mark_mld_programmed(10 + i, res.vport, false)
                .expect("mark programmed");
            assert_eq!(
                tbl.peer_port_lookup(parent_vp, &mac_n(0x24, i + 1)),
                Ok(res.vport)
            );
        }

        // 9th 2.4 GHz MLD admission MUST be rejected with ENOSPC
        assert_eq!(
            tbl.mld_admit(&FnkMldAdmitReq {
                parent_vport: parent_vp,
                band_idx: 0,
                bss_idx: 1,
                direct: 1,
                start_ps: 0,
                _pad: 0,
                wcid: 50,
                bssid: [0x02, 0x10, 0x20, 0x30, 0x40, 0x20],
                mac: mac_n(0x24, 99),
                now_us: 100,
            }),
            Err(ENOSPC)
        );

        // 15 5 GHz MLD slots MUST still succeed (8 + 15 = 23)
        for i in 0..15u16 {
            let res = tbl
                .mld_admit(&FnkMldAdmitReq {
                    parent_vport: parent_vp,
                    band_idx: 1,
                    bss_idx: 0,
                    direct: 1,
                    start_ps: 0,
                    _pad: 0,
                    wcid: 100 + i,
                    bssid: [0x02, 0x10, 0x20, 0x30, 0x40, 0x50],
                    mac: mac_n(0x50, i + 1),
                    now_us: 200,
                })
                .expect("5g slot reserved");
            assert_eq!(res.band_idx, 1);
        }

        // Test 128-entry Link-MAC TA alias lifecycle & sta_slot teardown fence (772)
        let primary_mac = mac_n(0x24, 1);
        let ta_mac = mac_n(0x77, 1);
        let aidx = tbl
            .ta_alias_add(ta_mac, primary_mac)
            .expect("ta alias add");
        tbl.ta_alias_commit_zcam(aidx, 1, 2, 3, true)
            .expect("zcam programmed");

        let slot = tbl.stas[10].sta_slot;
        assert!(tbl.has_live_ta_alias_for_slot(slot));
        let _ = tbl.retire_mld_sta(10, FnkRetireStage::Withdraw, ECANCELED);
        // Must NOT free sta_slot while TA alias is still live in ZCAM!
        assert_eq!(tbl.finish_sta_erase(10), Err(EBUSY));
        // After erasing TA alias ZCAM, sta_slot frees cleanly.
        tbl.ta_alias_commit_zcam(aidx, 0, 0, 0, false)
            .expect("zcam erased");
        assert!(!tbl.has_live_ta_alias_for_slot(slot));
        assert_eq!(tbl.finish_sta_erase(10), Ok(()));
    }
}
