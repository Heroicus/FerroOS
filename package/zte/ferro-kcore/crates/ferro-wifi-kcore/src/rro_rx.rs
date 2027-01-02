// SPDX-License-Identifier: GPL-2.0-only
//! HW RRO 3.1 & WOE RX Engine (`ferro-wifi-kcore`).
//!
//! Replaces the 64-entry MLO TA->MLD alias table, 16-byte `mt76_zte_woe_rx_tag`
//! validator (with EAPOL `0x888e` offload blacklist), `rxdmad_c` LE32 4-word
//! parser & drop filters, `r24` frame classifier, EMI `last_didx`/`cidx` wrap
//! calculator, multi-fragment trap reassembly state validator, and RRO BA
//! session ID tracking (`35872` RX tokens) from `zte_woe.c`, Patch `271`,
//! and Patch `274`.
//!
//! Strict `#![no_std]` kernel module: `core` only, zero heap allocation,
//! zero floating-point, zero panicking indexing, stack frames <= 512 B.

/// Capacity of the MLO TA -> MLD MAC alias table (`zte_woe.c:290`).
pub const TA_ALIAS_CAPACITY: usize = 64;

/// Magic value stamped into `mt76_zte_woe_rx_tag.magic` (`"WOER"`, `274:137`).
pub const MT76_ZTE_WOE_RX_TAG_MAGIC: u32 = 0x574f_4552;

/// IEEE 802.1X EAPOL EtherType (MUST NEVER be RX-offloaded).
pub const ETH_P_PAE: u16 = 0x888e;

/// ARM64 Cortex-A53 L1 cache line size / WOE RX tag headroom (`L1_CACHE_BYTES`).
pub const L1_CACHE_BYTES: u32 = 64;

/// MT7990/MT7993 HW RRO 3.1 RX token pool size (`MT7990_RX_TOKEN_SIZE`, `271:622`).
pub const MT7990_RX_TOKEN_SIZE: u32 = 35_872;

/// Default Linux `MAX_SKB_FRAGS` limit for multi-fragment trap reassembly.
pub const TRAP_MAX_SKB_FRAGS: u8 = 17;

/// Required PPU D-16c NP1 trap type for raw 16B `rxdmad_c` (`zte_woe.c:2996`).
pub const WOE_RX_TRAP_TYPE_RXDMAD_C: u8 = 0x62;

/// Trap reason triggering `r24` RXD classification (`zte_woe.c:2877`).
pub const WOE_RX_TRAP_REASON_R24: u8 = 0x24;

/// `rxdmad_c` descriptor bitmasks (`dma.h:126-140`, `271:56-75`).
pub const RRO_RXDMAD_DATA1_LS_MASK: u32 = 1u32 << 30;
pub const RRO_RXDMAD_DATA1_SDL0_MASK: u32 = 0x3fff_0000;
pub const RRO_RXDMAD_DATA1_SDL0_SHIFT: u32 = 16;
pub const MT_DMA_CTL_PN_CHK_FAIL: u32 = 1u32 << 13;

pub const RRO_RXDMAD_DATA2_RX_TOKEN_ID_MASK: u32 = 0xffff_0000;
pub const RRO_RXDMAD_DATA2_RX_TOKEN_ID_SHIFT: u32 = 16;
pub const RRO_RXDMAD_DATA2_IND_REASON_MASK: u32 = 0x0000_f000;
pub const RRO_RXDMAD_DATA2_IND_REASON_SHIFT: u32 = 12;
pub const MT_DMA_CTL_SDP0_H_MASK: u32 = 0x0000_000f;

pub const RRO_RXDMAD_DATA3_MAGIC_CNT_MASK: u32 = 0xf000_0000;
pub const RRO_RXDMAD_DATA3_MAGIC_CNT_SHIFT: u32 = 28;
pub const MT_DMA_MAGIC_CNT: u8 = 16;

/// `enum mt76_dma_wed_ind_reason` (`dma.h:165-169` + `271:74`).
pub const MT_DMA_WED_IND_REASON_NORMAL: u8 = 0;
pub const MT_DMA_WED_IND_REASON_REPEAT: u8 = 1;
pub const MT_DMA_WED_IND_REASON_OLDPKT: u8 = 2;
pub const MT_DMA_WED_IND_REASON_PN_CHK_FAIL: u8 = 13;

/// Connac3 RXD bitmasks for `r24` classification (`mt76_connac3_mac.h`).
pub const MT_RXD0_PKT_TYPE_MASK: u32 = 0xf800_0000;
pub const MT_RXD0_PKT_TYPE_SHIFT: u32 = 27;
pub const PKT_TYPE_NORMAL: u8 = 2;

pub const MT_RXD2_NORMAL_HDR_TRANS: u32 = 1u32 << 7;
pub const MT_RXD2_NORMAL_NULL_FRAME: u32 = 1u32 << 28;
pub const MT_RXD2_NORMAL_NDATA: u32 = 1u32 << 29;

pub const MT_RXD3_NORMAL_ADDR_TYPE_MASK: u32 = 0x0003_0000;
pub const MT_RXD3_NORMAL_ADDR_TYPE_SHIFT: u32 = 16;
pub const MT_RXD3_NORMAL_U2M: u32 = 1;

/// `UNI_WED_RRO_*` MCU event/command tags (`mt7996/mcu.h:290-294`, `971-979`).
pub const UNI_WED_RRO_BA_SESSION_STATUS: u16 = 0;
pub const UNI_WED_RRO_BA_SESSION_TBL: u16 = 1;
pub const UNI_WED_RRO_BA_SESSION_DELETE: u16 = 2;
pub const UNI_RRO_DEL_BA_SESSION: u16 = 6;

/// Capacity of the fixed zero-heap RRO BA session tracking table.
pub const RRO_BA_SESSION_CAPACITY: usize = 128;

const EINVAL: i32 = -22;
const ENOSPC: i32 = -28;

// ---------------------------------------------------------------------------
// 1. 64-entry MLO TA -> MLD Alias Table
// ---------------------------------------------------------------------------

/// Mirrors Linux `is_valid_ether_addr()`: non-multicast and non-zero.
#[inline]
pub const fn is_valid_ether_addr(mac: &[u8; 6]) -> bool {
    if (mac[0] & 0x01) != 0 {
        return false;
    }
    (mac[0] | mac[1] | mac[2] | mac[3] | mac[4] | mac[5]) != 0
}

/// One slot in the 64-entry MLO TA -> MLD MAC alias table (`zte_woe.c:285-290`).
#[repr(C)]
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct TaAliasEntry {
    pub ta_mac: [u8; 6],
    pub mld_mac: [u8; 6],
    pub used: bool,
    pub _pad: u8,
}

impl TaAliasEntry {
    pub const EMPTY: Self = Self {
        ta_mac: [0; 6],
        mld_mac: [0; 6],
        used: false,
        _pad: 0,
    };
}

/// Zero-heap 64-entry MLO link-TA to MLD-MAC alias table (`zte_woe.c:2417-2505`).
#[repr(C)]
pub struct TaAliasTable {
    entries: [TaAliasEntry; TA_ALIAS_CAPACITY],
    count: u16,
    _pad: u16,
}

impl TaAliasTable {
    /// Zero-initialized constant for static or in-place placement.
    pub const ZERO: Self = Self {
        entries: [TaAliasEntry::EMPTY; TA_ALIAS_CAPACITY],
        count: 0,
        _pad: 0,
    };

    /// Resets all 64 slots in-place with minimal stack footprint.
    pub fn reset(&mut self) {
        for slot in self.entries.iter_mut() {
            *slot = TaAliasEntry::EMPTY;
        }
        self.count = 0;
    }

    /// Number of active alias entries (`0..=64`).
    #[inline]
    pub const fn len(&self) -> usize {
        self.count as usize
    }

    #[inline]
    pub const fn is_empty(&self) -> bool {
        self.count == 0
    }

    /// Inserts or updates a `ta_mac -> mld_mac` mapping.
    ///
    /// Rejects invalid MACs or identity aliases (`ta_mac == mld_mac`) with `-EINVAL`.
    /// Returns `-ENOSPC` if all 64 entries are occupied by other TAs.
    pub fn insert(&mut self, ta_mac: [u8; 6], mld_mac: [u8; 6]) -> Result<usize, i32> {
        if !is_valid_ether_addr(&ta_mac) || !is_valid_ether_addr(&mld_mac) || ta_mac == mld_mac {
            return Err(EINVAL);
        }

        let mut free_slot: Option<usize> = None;
        for (i, entry) in self.entries.iter().enumerate() {
            if entry.used && entry.ta_mac == ta_mac {
                if let Some(target) = self.entries.get_mut(i) {
                    target.mld_mac = mld_mac;
                }
                return Ok(i);
            }
            if !entry.used && free_slot.is_none() {
                free_slot = Some(i);
            }
        }

        let Some(slot_idx) = free_slot else {
            return Err(ENOSPC);
        };
        if let Some(target) = self.entries.get_mut(slot_idx) {
            target.ta_mac = ta_mac;
            target.mld_mac = mld_mac;
            target.used = true;
            self.count = self.count.saturating_add(1);
            Ok(slot_idx)
        } else {
            Err(ENOSPC)
        }
    }

    /// Looks up the MLD MAC associated with a link TA MAC.
    pub fn lookup(&self, ta_mac: &[u8; 6]) -> Option<[u8; 6]> {
        for entry in self.entries.iter() {
            if entry.used && &entry.ta_mac == ta_mac {
                return Some(entry.mld_mac);
            }
        }
        None
    }

    /// Deletes a single entry by link TA MAC. Returns `true` if removed.
    pub fn delete_by_ta(&mut self, ta_mac: &[u8; 6]) -> bool {
        for entry in self.entries.iter_mut() {
            if entry.used && &entry.ta_mac == ta_mac {
                *entry = TaAliasEntry::EMPTY;
                self.count = self.count.saturating_sub(1);
                return true;
            }
        }
        false
    }

    /// Deletes all aliases associated with `mld_mac` (`mt7996_zte_woe_del_ta_aliases`).
    /// Returns the number of entries removed.
    pub fn delete_by_mld(&mut self, mld_mac: &[u8; 6]) -> usize {
        let mut removed = 0usize;
        for entry in self.entries.iter_mut() {
            if entry.used && &entry.mld_mac == mld_mac {
                *entry = TaAliasEntry::EMPTY;
                self.count = self.count.saturating_sub(1);
                removed += 1;
            }
        }
        removed
    }

    /// Replaces all aliases for `mld_mac` with the deduplicated valid link TAs
    /// (`mt7996_zte_woe_add_ta_aliases`, `zte_woe.c:2435-2492`).
    pub fn sync_sta_aliases(&mut self, mld_mac: [u8; 6], link_tas: &[[u8; 6]]) -> Result<usize, i32> {
        if !is_valid_ether_addr(&mld_mac) {
            return Err(EINVAL);
        }
        self.delete_by_mld(&mld_mac);
        let mut inserted = 0usize;
        for ta in link_tas.iter() {
            if !is_valid_ether_addr(ta) || *ta == mld_mac {
                continue;
            }
            match self.insert(*ta, mld_mac) {
                Ok(_) => inserted += 1,
                Err(ENOSPC) => break,
                Err(e) => return Err(e),
            }
        }
        Ok(inserted)
    }
}

// ---------------------------------------------------------------------------
// 2. 16-Byte `mt76_zte_woe_rx_tag` Validator & EAPOL Blacklist
// ---------------------------------------------------------------------------

/// Exact 16-byte `struct mt76_zte_woe_rx_tag` placed at page-pool buffer start
/// before `L1_CACHE_BYTES` headroom (`274:137-143`).
#[repr(C)]
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct WoeRxTag {
    pub magic: u32,
    pub rx_token_id: u16,
    pub qid: u8,
    pub flags: u8,
    pub pad: u64,
}

const _: () = assert!(core::mem::size_of::<WoeRxTag>() == 16);

impl WoeRxTag {
    /// Stamps a fresh RX tag for a newly posted RRO data buffer (`274:12-23`).
    #[inline]
    pub const fn new(rx_token_id: u16, qid: u8) -> Self {
        Self {
            magic: MT76_ZTE_WOE_RX_TAG_MAGIC,
            rx_token_id,
            qid,
            flags: 0,
            pad: 0,
        }
    }

    /// Clears `magic` to `0` upon token reclaim to prevent stale double-recycle.
    #[inline]
    pub fn invalidate(&mut self) {
        self.magic = 0;
    }

    #[inline]
    pub const fn has_valid_magic(&self) -> bool {
        self.magic == MT76_ZTE_WOE_RX_TAG_MAGIC
    }
}

/// Reason an RX tag or RX frame offload check failed.
#[repr(u8)]
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum RxTagError {
    /// `sdp0_pa` is below `L1_CACHE_BYTES` or exceeds 32-bit WOE DMA address space.
    InvalidPa = 1,
    /// `tag.magic != MT76_ZTE_WOE_RX_TAG_MAGIC` (`0x574f4552`).
    BadMagic = 2,
    /// `rx_token_id >= MT7990_RX_TOKEN_SIZE` (`35872`).
    InvalidToken = 3,
    /// Released token entry does not match `(buf_addr, sdp0_pa)`.
    TokenPaMismatch = 4,
    /// Frame carries EAPOL (`0x888e`) and MUST NEVER be RX-offloaded.
    EapolBlacklisted = 5,
}

/// Returns `true` if `rx_token_id` is within the MT7993 HW RRO 3.1 pool (`0..35872`).
#[inline]
pub const fn is_valid_rx_token(rx_token_id: u16) -> bool {
    (rx_token_id as u32) < MT7990_RX_TOKEN_SIZE
}

/// Returns `true` if the EtherType is blacklisted from WOE RX offload (EAPOL `0x888e`).
#[inline]
pub const fn is_rx_offload_blacklisted(ethertype: u16) -> bool {
    ethertype == ETH_P_PAE
}

/// Validates a WOE RX page-pool recycle tag and token/PA consistency (`zte_woe.c:2704-2757`).
pub const fn validate_rx_tag_recycle(
    tag: &WoeRxTag,
    sdp0_pa: u64,
    expected_buf_addr: usize,
    actual_buf_addr: usize,
    expected_dma_addr: u64,
) -> Result<u16, RxTagError> {
    if sdp0_pa < (L1_CACHE_BYTES as u64)
        || (sdp0_pa & ((L1_CACHE_BYTES as u64) - 1)) != 0
        || (sdp0_pa >> 32) != 0
    {
        return Err(RxTagError::InvalidPa);
    }
    if !tag.has_valid_magic() {
        return Err(RxTagError::BadMagic);
    }
    if !is_valid_rx_token(tag.rx_token_id) {
        return Err(RxTagError::InvalidToken);
    }
    if expected_buf_addr == 0 || expected_buf_addr != actual_buf_addr || expected_dma_addr != sdp0_pa
    {
        return Err(RxTagError::TokenPaMismatch);
    }
    Ok(tag.rx_token_id)
}

/// Full RX offload gate combining tag/PA consistency with the EAPOL `0x888e` blacklist.
pub const fn validate_rx_offload_candidate(
    tag: &WoeRxTag,
    sdp0_pa: u64,
    expected_buf_addr: usize,
    actual_buf_addr: usize,
    expected_dma_addr: u64,
    ethertype: u16,
) -> Result<u16, RxTagError> {
    if is_rx_offload_blacklisted(ethertype) {
        return Err(RxTagError::EapolBlacklisted);
    }
    validate_rx_tag_recycle(
        tag,
        sdp0_pa,
        expected_buf_addr,
        actual_buf_addr,
        expected_dma_addr,
    )
}

// ---------------------------------------------------------------------------
// 3. `rxdmad_c` LE32 4-Word Parser & Drop Filters
// ---------------------------------------------------------------------------

/// Drop classification for `rxdmad_c` (`zte_woe.c:2849-2863`, `271:51-60`).
#[repr(u8)]
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum RxdmadDropReason {
    Repeat = 1,
    OldPkt = 2,
    PnChkFail = 3,
}

/// Parsed fields from a 16-byte LE32 `struct mt76_rro_rxdmad_c`.
#[repr(C)]
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct ParsedRxdmadC {
    pub sdp0_pa: u64,
    pub rx_token_id: u16,
    pub sdl0: u16,
    pub ind_reason: u8,
    pub magic_cnt: u8,
    pub more: bool,
    pub pn_chk_fail_bit: bool,
}

impl ParsedRxdmadC {
    /// Parses 4 little-endian `u32` words `[data0, data1, data2, data3]`
    /// (already converted to host byte order).
    #[inline]
    pub const fn from_host_words(words: [u32; 4]) -> Self {
        let data0 = words[0];
        let data1 = words[1];
        let data2 = words[2];
        let data3 = words[3];

        let sdp0_h = (data2 & MT_DMA_CTL_SDP0_H_MASK) as u64;
        let sdp0_pa = (data0 as u64) | (sdp0_h << 32);
        let rx_token_id =
            ((data2 & RRO_RXDMAD_DATA2_RX_TOKEN_ID_MASK) >> RRO_RXDMAD_DATA2_RX_TOKEN_ID_SHIFT)
                as u16;
        let ind_reason = ((data2 & RRO_RXDMAD_DATA2_IND_REASON_MASK)
            >> RRO_RXDMAD_DATA2_IND_REASON_SHIFT) as u8;
        let sdl0 = ((data1 & RRO_RXDMAD_DATA1_SDL0_MASK) >> RRO_RXDMAD_DATA1_SDL0_SHIFT) as u16;
        let ls = (data1 & RRO_RXDMAD_DATA1_LS_MASK) != 0;
        let pn_chk_fail_bit = (data1 & MT_DMA_CTL_PN_CHK_FAIL) != 0;
        let magic_cnt = ((data3 & RRO_RXDMAD_DATA3_MAGIC_CNT_MASK)
            >> RRO_RXDMAD_DATA3_MAGIC_CNT_SHIFT) as u8;

        Self {
            sdp0_pa,
            rx_token_id,
            sdl0,
            ind_reason,
            magic_cnt,
            more: !ls,
            pn_chk_fail_bit,
        }
    }

    /// Parses a raw 16-byte little-endian `rxdmad_c` buffer.
    #[inline]
    pub const fn from_le_bytes(raw: &[u8; 16]) -> Self {
        let d0 = u32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]);
        let d1 = u32::from_le_bytes([raw[4], raw[5], raw[6], raw[7]]);
        let d2 = u32::from_le_bytes([raw[8], raw[9], raw[10], raw[11]]);
        let d3 = u32::from_le_bytes([raw[12], raw[13], raw[14], raw[15]]);
        Self::from_host_words([d0, d1, d2, d3])
    }

    /// Evaluates `repeat` / `oldpkt` / `pn` drop filters (`zte_woe.c:2849-2863`).
    #[inline]
    pub const fn drop_reason(&self) -> Option<RxdmadDropReason> {
        if self.ind_reason == MT_DMA_WED_IND_REASON_REPEAT {
            Some(RxdmadDropReason::Repeat)
        } else if self.ind_reason == MT_DMA_WED_IND_REASON_OLDPKT {
            Some(RxdmadDropReason::OldPkt)
        } else if self.ind_reason == MT_DMA_WED_IND_REASON_PN_CHK_FAIL || self.pn_chk_fail_bit {
            Some(RxdmadDropReason::PnChkFail)
        } else {
            None
        }
    }
}

/// Validates PPU D-16c NP1 trap metadata before parsing `rxdmad_c` (`zte_woe.c:2996, 3032`).
#[inline]
pub const fn validate_trap_header(
    trap_type: u8,
    reorder_flag: bool,
    low_power_flag: bool,
    payload_len: usize,
) -> bool {
    trap_type == WOE_RX_TRAP_TYPE_RXDMAD_C
        && !reorder_flag
        && !low_power_flag
        && payload_len >= 16
}

// ---------------------------------------------------------------------------
// 4. `r24` Frame Classifier (`zte_woe.c:2759-2779`)
// ---------------------------------------------------------------------------

/// Classification buckets for `trap_reason == 0x24` frames (`zte_woe.c:2767-2778`).
#[repr(u8)]
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum R24FrameClass {
    /// `MT_RXD0_PKT_TYPE != PKT_TYPE_NORMAL` (`r24_non_data`).
    NonNormalPkt = 0,
    /// Normal RXD with `MT_RXD2_NORMAL_NULL_FRAME` or `MT_RXD2_NORMAL_NDATA` (mgmt/ctrl/null -> `r24_null_ndata`).
    NullOrMgmtNdata = 1,
    /// Multicast / broadcast (`MT_RXD3_NORMAL_ADDR_TYPE != MT_RXD3_NORMAL_U2M` -> `r24_mc_bc`).
    McBc = 2,
    /// Unicast normal data without hardware header translation (`r24_non_hdrt`).
    NonHdrt = 3,
    /// Unicast normal data with hardware header translation (`r24_uc_hdrt`).
    UcHdrt = 4,
}

/// Classifies a `trap_reason == 0x24` frame from its first 4 LE32 RXD words
/// (`mt7996_zte_woe_rx_classify_r24`, `zte_woe.c:2759-2779`).
#[inline]
pub const fn classify_r24_rxd(rxd0_le: u32, rxd2_le: u32, rxd3_le: u32) -> R24FrameClass {
    let rxd0 = u32::from_le(rxd0_le);
    let rxd2 = u32::from_le(rxd2_le);
    let rxd3 = u32::from_le(rxd3_le);

    let pkt_type = ((rxd0 & MT_RXD0_PKT_TYPE_MASK) >> MT_RXD0_PKT_TYPE_SHIFT) as u8;
    if pkt_type != PKT_TYPE_NORMAL {
        return R24FrameClass::NonNormalPkt;
    }
    if (rxd2 & (MT_RXD2_NORMAL_NULL_FRAME | MT_RXD2_NORMAL_NDATA)) != 0 {
        return R24FrameClass::NullOrMgmtNdata;
    }
    let addr_type = (rxd3 & MT_RXD3_NORMAL_ADDR_TYPE_MASK) >> MT_RXD3_NORMAL_ADDR_TYPE_SHIFT;
    if addr_type != MT_RXD3_NORMAL_U2M {
        return R24FrameClass::McBc;
    }
    if (rxd2 & MT_RXD2_NORMAL_HDR_TRANS) == 0 {
        return R24FrameClass::NonHdrt;
    }
    R24FrameClass::UcHdrt
}

/// Distinguishes management/control (`NDATA`) vs null data frame within `NullOrMgmtNdata`.
#[inline]
pub const fn r24_is_mgmt_or_ctrl(rxd0_le: u32, rxd2_le: u32) -> bool {
    let rxd0 = u32::from_le(rxd0_le);
    let rxd2 = u32::from_le(rxd2_le);
    let pkt_type = ((rxd0 & MT_RXD0_PKT_TYPE_MASK) >> MT_RXD0_PKT_TYPE_SHIFT) as u8;
    pkt_type == PKT_TYPE_NORMAL && (rxd2 & MT_RXD2_NORMAL_NDATA) != 0
}

/// Cumulative `r24` classification counters mirroring `woe_rx` debugfs.
#[repr(C)]
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct R24Counters {
    pub non_data: u64,
    pub null_ndata: u64,
    pub mc_bc: u64,
    pub non_hdrt: u64,
    pub uc_hdrt: u64,
}

impl R24Counters {
    pub const ZERO: Self = Self {
        non_data: 0,
        null_ndata: 0,
        mc_bc: 0,
        non_hdrt: 0,
        uc_hdrt: 0,
    };

    #[inline]
    pub fn record(&mut self, cls: R24FrameClass) {
        match cls {
            R24FrameClass::NonNormalPkt => self.non_data = self.non_data.saturating_add(1),
            R24FrameClass::NullOrMgmtNdata => self.null_ndata = self.null_ndata.saturating_add(1),
            R24FrameClass::McBc => self.mc_bc = self.mc_bc.saturating_add(1),
            R24FrameClass::NonHdrt => self.non_hdrt = self.non_hdrt.saturating_add(1),
            R24FrameClass::UcHdrt => self.uc_hdrt = self.uc_hdrt.saturating_add(1),
        }
    }
}

// ---------------------------------------------------------------------------
// 5. EMI `last_didx` / `cidx` Wrap Calculator (`zte_woe.c:2670-2698, 3077-3130`)
// ---------------------------------------------------------------------------

/// Computes EMI `cidx` from WOE RX read pointer `rd_idx` (`zte_woe.c:2691`).
///
/// Wraps `rd_idx == 0` -> `ndesc - 1`; rejects `ndesc == 0 || rd_idx >= ndesc`.
#[inline]
pub const fn emi_cidx_from_rd_idx(rd_idx: u16, ndesc: u16) -> Option<u16> {
    if ndesc == 0 || rd_idx >= ndesc {
        return None;
    }
    if rd_idx == 0 {
        Some(ndesc - 1)
    } else {
        Some(rd_idx - 1)
    }
}

/// Computes forward modular distance from `prev_didx` to `new_didx` in a ring of `ndesc`.
#[inline]
pub const fn emi_ring_delta(prev_didx: u16, new_didx: u16, ndesc: u16) -> Option<u16> {
    if ndesc == 0 || prev_didx >= ndesc || new_didx >= ndesc {
        return None;
    }
    if new_didx >= prev_didx {
        Some(new_didx - prev_didx)
    } else {
        Some((ndesc - prev_didx) + new_didx)
    }
}

/// Advances the 4-bit RRO `magic_cnt` when `tail` wraps past `ndesc - 1` (`271:67`).
#[inline]
pub const fn advance_rro_magic_cnt(tail: u16, ndesc: u16, magic_cnt: u8) -> u8 {
    if ndesc > 0 && tail == ndesc - 1 {
        magic_cnt.wrapping_add(1) % MT_DMA_MAGIC_CNT
    } else {
        magic_cnt
    }
}

/// EMI DIDX advance report.
#[repr(C)]
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct EmiDidxAdvance {
    pub new_didx: u16,
    pub delta: u16,
}

/// Tracks EMI `last_didx` and `last_cidx` for `MT_RXQ_RRO_RXDMAD_C`.
#[repr(C)]
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct EmiRingTracker {
    pub ndesc: u16,
    pub last_didx: u16,
    pub last_cidx: u16,
    pub _pad: u16,
    pub didx_pushes: u64,
    pub cidx_updates: u64,
}

impl EmiRingTracker {
    #[inline]
    pub const fn new(ndesc: u16) -> Self {
        Self {
            ndesc,
            last_didx: 0,
            last_cidx: 0,
            _pad: 0,
            didx_pushes: 0,
            cidx_updates: 0,
        }
    }

    /// Resets indices (e.g. on RX start or SER part2, `zte_woe.c:3186, 3255`).
    #[inline]
    pub fn reset_indices(&mut self) {
        self.last_didx = 0;
        self.last_cidx = 0;
    }

    /// Handles a WOE RX RD callback, returning the new EMI `cidx` (`zte_woe.c:2691`).
    pub fn on_rd_idx(&mut self, rd_idx: u16) -> Option<u16> {
        let cidx = emi_cidx_from_rd_idx(rd_idx, self.ndesc)?;
        self.last_cidx = cidx;
        self.cidx_updates = self.cidx_updates.saturating_add(1);
        Some(cidx)
    }

    /// Polls EMI `didx` and returns `Some(EmiDidxAdvance)` when it moved forward.
    pub fn poll_didx(&mut self, emi_didx: u16) -> Option<EmiDidxAdvance> {
        if self.ndesc == 0 || emi_didx >= self.ndesc || emi_didx == self.last_didx {
            return None;
        }
        let delta = emi_ring_delta(self.last_didx, emi_didx, self.ndesc)?;
        self.last_didx = emi_didx;
        self.didx_pushes = self.didx_pushes.saturating_add(1);
        Some(EmiDidxAdvance {
            new_didx: emi_didx,
            delta,
        })
    }

    /// Returns `true` when hardware MMIO `dma_idx` is still ahead of `last_didx`
    /// (`zte_woe.c:3117-3121`).
    #[inline]
    pub const fn hw_has_more(&self, hw_didx: u16) -> bool {
        self.ndesc > 0 && hw_didx < self.ndesc && hw_didx != self.last_didx
    }
}

// ---------------------------------------------------------------------------
// 6. Multi-Fragment Trap Reassembly State Validator (`zte_woe.c:2867-2970`)
// ---------------------------------------------------------------------------

/// Decision returned by `TrapReassemblyState::push_segment()`.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum TrapReassemblyAction {
    /// Lock-free single-segment frame ready to build SKB and deliver.
    SingleComplete { sdl0: u16 },
    /// Standalone single-segment frame (`more == false`) after preempting a stale head from another band.
    SingleCompleteDropStale { sdl0: u16 },
    /// First segment of a multi-fragment chain (`more == true`).
    StartMultiFrag { drop_stale_head: bool, sdl0: u16 },
    /// Continuation fragment appended to active `trap_head` (`more == true`).
    AppendFrag {
        frag_idx: u8,
        drop_this_buf_overflow: bool,
    },
    /// Final fragment (`more == false`): deliver reassembled `trap_head`.
    ReassembledComplete { total_len: u32, nr_frags: u8 },
    /// Invalid `sdl0` length: drop current buffer (and stale head if `drop_stale_head`).
    DropLen { drop_stale_head: bool },
    /// Exceeded `max_frags`: free `trap_head` and drop frame.
    DropFragOverflow,
}

/// Validates multi-fragment trap reassembly transitions (`zte_woe.c:2867-2970`).
#[repr(C)]
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct TrapReassemblyState {
    pub active: bool,
    pub head_qid: u8,
    pub nr_frags: u8,
    pub max_frags: u8,
    pub overflowed: bool,
    pub _pad: [u8; 3],
    pub total_len: u32,
}

impl TrapReassemblyState {
    #[inline]
    pub const fn new(max_frags: u8) -> Self {
        Self {
            active: false,
            head_qid: 0,
            nr_frags: 0,
            max_frags,
            overflowed: false,
            _pad: [0; 3],
            total_len: 0,
        }
    }

    /// Drops any in-progress `trap_head` (called on dup token, repeat/oldpkt/PN drop, SER).
    /// Returns `true` if a pending head existed and must be freed by the caller.
    #[inline]
    pub fn drop_head(&mut self) -> bool {
        let had = self.active;
        self.active = false;
        self.head_qid = 0;
        self.nr_frags = 0;
        self.overflowed = false;
        self.total_len = 0;
        had
    }

    /// Advances multi-fragment reassembly for one trap segment.
    ///
    /// - `buf_size`: page-pool buffer size (`q->buf_size`).
    /// - `skb_head_max`: `SKB_WITH_OVERHEAD(q->buf_size)` for head SKB capacity.
    /// - `buf_offset`: headroom offset (`q->buf_offset`, typically `64`).
    pub fn push_segment(
        &mut self,
        qid: u8,
        sdl0: u16,
        more: bool,
        buf_size: u32,
        skb_head_max: u32,
        buf_offset: u32,
    ) -> TrapReassemblyAction {
        // Lock-free single-segment fastpath when no active head exists.
        if !more && !self.active {
            let max_len = skb_head_max.saturating_sub(buf_offset);
            if sdl0 == 0 || (sdl0 as u32) > max_len {
                return TrapReassemblyAction::DropLen {
                    drop_stale_head: false,
                };
            }
            return TrapReassemblyAction::SingleComplete { sdl0 };
        }

        let mut drop_stale_head = false;
        if self.active && self.head_qid != qid {
            self.drop_head();
            drop_stale_head = true;
        }

        let data_len = if self.active { buf_size } else { skb_head_max };
        let max_len = data_len.saturating_sub(buf_offset);
        if sdl0 == 0 || (sdl0 as u32) > max_len {
            let had_head = self.drop_head() || drop_stale_head;
            return TrapReassemblyAction::DropLen {
                drop_stale_head: had_head,
            };
        }

        if self.active {
            let frag_idx = self.nr_frags;
            let drop_this_buf_overflow = if frag_idx < self.max_frags {
                self.nr_frags = self.nr_frags.saturating_add(1);
                self.total_len = self.total_len.saturating_add(sdl0 as u32);
                false
            } else {
                self.overflowed = true;
                true
            };

            if more {
                return TrapReassemblyAction::AppendFrag {
                    frag_idx,
                    drop_this_buf_overflow,
                };
            }

            let overflowed = self.overflowed;
            let total_len = self.total_len;
            let nr_frags = self.nr_frags;
            self.drop_head();
            if overflowed {
                return TrapReassemblyAction::DropFragOverflow;
            }
            return TrapReassemblyAction::ReassembledComplete {
                total_len,
                nr_frags,
            };
        }

        if !more {
            return if drop_stale_head {
                TrapReassemblyAction::SingleCompleteDropStale { sdl0 }
            } else {
                TrapReassemblyAction::SingleComplete { sdl0 }
            };
        }

        // Starting a new multi-fragment chain (`!self.active && more`).
        self.active = true;
        self.head_qid = qid;
        self.nr_frags = 0;
        self.overflowed = false;
        self.total_len = sdl0 as u32;
        TrapReassemblyAction::StartMultiFrag {
            drop_stale_head,
            sdl0,
        }
    }
}

// ---------------------------------------------------------------------------
// 7. RRO BA Session ID Tracking & MCU Event/Command Codecs (`271:450-610`)
// ---------------------------------------------------------------------------

/// Parsed `UNI_WED_RRO_BA_SESSION_STATUS` TLV (16 bytes, `mt7996/mcu.h:270-280`).
#[repr(C)]
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct RroBaStatusEvent {
    pub wlan_id: u16,
    pub tid: u8,
    pub _pad: u8,
    pub status: u32,
    pub session_id: u16,
    pub _pad2: u16,
}

/// Parsed `UNI_WED_RRO_BA_SESSION_DELETE` TLV (12 bytes, `271:505-520`).
#[repr(C)]
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct RroBaDeleteEvent {
    pub session_id: u16,
}

/// Parses a single 16-byte `UNI_WED_RRO_BA_SESSION_STATUS` TLV slice.
pub fn parse_rro_ba_status_tlv(buf: &[u8]) -> Option<RroBaStatusEvent> {
    if buf.len() < 16 {
        return None;
    }
    let tag = u16::from_le_bytes([*buf.first()?, *buf.get(1)?]);
    let len = u16::from_le_bytes([*buf.get(2)?, *buf.get(3)?]);
    if tag != UNI_WED_RRO_BA_SESSION_STATUS || len < 16 {
        return None;
    }
    let wlan_id = u16::from_le_bytes([*buf.get(4)?, *buf.get(5)?]);
    let tid = *buf.get(6)?;
    let status = u32::from_le_bytes([*buf.get(8)?, *buf.get(9)?, *buf.get(10)?, *buf.get(11)?]);
    let session_id = u16::from_le_bytes([*buf.get(12)?, *buf.get(13)?]);
    Some(RroBaStatusEvent {
        wlan_id,
        tid,
        _pad: 0,
        status,
        session_id,
        _pad2: 0,
    })
}

/// Parses a single 12-byte `UNI_WED_RRO_BA_SESSION_DELETE` TLV slice (`271:508`).
pub fn parse_rro_ba_delete_tlv(buf: &[u8]) -> Option<RroBaDeleteEvent> {
    if buf.len() < 12 {
        return None;
    }
    let tag = u16::from_le_bytes([*buf.first()?, *buf.get(1)?]);
    let len = u16::from_le_bytes([*buf.get(2)?, *buf.get(3)?]);
    if tag != UNI_WED_RRO_BA_SESSION_DELETE || len < 12 {
        return None;
    }
    let session_id = u16::from_le_bytes([*buf.get(4)?, *buf.get(5)?]);
    Some(RroBaDeleteEvent { session_id })
}

/// Builds the exact 12-byte `UNI_RRO_DEL_BA_SESSION` MCU command (`271:598-610`).
#[inline]
pub const fn build_rro_del_ba_session_cmd(session_id: u16) -> [u8; 12] {
    let tag = UNI_RRO_DEL_BA_SESSION.to_le_bytes();
    let len = 8u16.to_le_bytes();
    let sid = session_id.to_le_bytes();
    [0, 0, 0, 0, tag[0], tag[1], len[0], len[1], sid[0], sid[1], 0, 0]
}

/// Active RRO BA session entry mapping `(primary_wcid, tid) <-> session_id`.
#[repr(C)]
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct RroBaSessionEntry {
    pub primary_wcid: u16,
    pub session_id: u16,
    pub tid: u8,
    pub active: bool,
    pub _pad: [u8; 2],
}

impl RroBaSessionEntry {
    pub const EMPTY: Self = Self {
        primary_wcid: 0,
        session_id: 0,
        tid: 0,
        active: false,
        _pad: [0; 2],
    };
}

/// Fixed-capacity zero-heap RRO BA session ID tracker (`35872` RX tokens).
#[repr(C)]
pub struct RroBaSessionTable {
    entries: [RroBaSessionEntry; RRO_BA_SESSION_CAPACITY],
    count: u16,
    _pad: u16,
    pub rx_token_capacity: u32,
}

impl RroBaSessionTable {
    pub const ZERO: Self = Self {
        entries: [RroBaSessionEntry::EMPTY; RRO_BA_SESSION_CAPACITY],
        count: 0,
        _pad: 0,
        rx_token_capacity: MT7990_RX_TOKEN_SIZE,
    };

    /// Resets all RRO BA sessions in-place.
    pub fn reset(&mut self) {
        for e in self.entries.iter_mut() {
            *e = RroBaSessionEntry::EMPTY;
        }
        self.count = 0;
        self.rx_token_capacity = MT7990_RX_TOKEN_SIZE;
    }

    #[inline]
    pub const fn len(&self) -> usize {
        self.count as usize
    }

    #[inline]
    pub const fn is_empty(&self) -> bool {
        self.count == 0
    }

    /// Binds `(primary_wcid, tid)` to `session_id` (updates existing pair in-place).
    pub fn bind_session(
        &mut self,
        primary_wcid: u16,
        tid: u8,
        session_id: u16,
    ) -> Result<usize, i32> {
        if tid >= 8 {
            return Err(EINVAL);
        }
        let mut free_idx: Option<usize> = None;
        for (i, e) in self.entries.iter().enumerate() {
            if e.active && e.primary_wcid == primary_wcid && e.tid == tid {
                if let Some(slot) = self.entries.get_mut(i) {
                    slot.session_id = session_id;
                }
                return Ok(i);
            }
            if !e.active && free_idx.is_none() {
                free_idx = Some(i);
            }
        }
        let Some(idx) = free_idx else {
            return Err(ENOSPC);
        };
        if let Some(slot) = self.entries.get_mut(idx) {
            slot.primary_wcid = primary_wcid;
            slot.tid = tid;
            slot.session_id = session_id;
            slot.active = true;
            self.count = self.count.saturating_add(1);
            Ok(idx)
        } else {
            Err(ENOSPC)
        }
    }

    /// Looks up the RRO `session_id` for `(primary_wcid, tid)`.
    pub fn lookup_session_id(&self, primary_wcid: u16, tid: u8) -> Option<u16> {
        for e in self.entries.iter() {
            if e.active && e.primary_wcid == primary_wcid && e.tid == tid {
                return Some(e.session_id);
            }
        }
        None
    }

    /// Deletes an entry by `session_id` (on `UNI_WED_RRO_BA_SESSION_DELETE`).
    /// Returns the freed `(primary_wcid, tid)` if found.
    pub fn delete_by_session_id(&mut self, session_id: u16) -> Option<(u16, u8)> {
        for e in self.entries.iter_mut() {
            if e.active && e.session_id == session_id {
                let pair = (e.primary_wcid, e.tid);
                *e = RroBaSessionEntry::EMPTY;
                self.count = self.count.saturating_sub(1);
                return Some(pair);
            }
        }
        None
    }

    /// Removes all BA sessions belonging to `primary_wcid`.
    pub fn delete_by_wcid(&mut self, primary_wcid: u16) -> usize {
        let mut removed = 0usize;
        for e in self.entries.iter_mut() {
            if e.active && e.primary_wcid == primary_wcid {
                *e = RroBaSessionEntry::EMPTY;
                self.count = self.count.saturating_sub(1);
                removed += 1;
            }
        }
        removed
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cross_band_single_segment_drops_stale_multi_frag_head() {
        let mut reasm = TrapReassemblyState::new(16);

        // Start a multi-fragment head on BAND0 (qid=4, more=true).
        assert_eq!(
            reasm.push_segment(4, 800, true, 2048, 1728, 64),
            TrapReassemblyAction::StartMultiFrag {
                drop_stale_head: false,
                sdl0: 800,
            }
        );
        assert!(reasm.active);
        assert_eq!(reasm.head_qid, 4);

        // Standalone single-segment frame arrives on BAND1 (qid=5, more=false):
        // must drop stale BAND0 head AND complete standalone frame without leaving active=true.
        assert_eq!(
            reasm.push_segment(5, 96, false, 2048, 1728, 64),
            TrapReassemblyAction::SingleCompleteDropStale { sdl0: 96 }
        );
        assert!(!reasm.active);
        assert_eq!(reasm.total_len, 0);
        assert_eq!(reasm.nr_frags, 0);

        // Next standalone frame on BAND1 hits normal single-segment fastpath.
        assert_eq!(
            reasm.push_segment(5, 120, false, 2048, 1728, 64),
            TrapReassemblyAction::SingleComplete { sdl0: 120 }
        );
        assert!(!reasm.active);

        // Cross-band invalid-length single-segment frame still drops the stale head.
        assert_eq!(
            reasm.push_segment(4, 800, true, 2048, 1728, 64),
            TrapReassemblyAction::StartMultiFrag {
                drop_stale_head: false,
                sdl0: 800,
            }
        );
        assert_eq!(
            reasm.push_segment(5, 0, false, 2048, 1728, 64),
            TrapReassemblyAction::DropLen {
                drop_stale_head: true,
            }
        );
        assert!(!reasm.active);
    }
}
