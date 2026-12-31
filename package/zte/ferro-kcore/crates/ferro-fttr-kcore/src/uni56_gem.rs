// SPDX-License-Identifier: GPL-2.0-only
//! FTTR UNI56 datapath (`739` / `744` / `757`), 32-ONU active bitmask & GEM
//! (`0x0100 + idx`) admission, bidirectional hairpin/client/bridge isolation
//! policy (`test_fttr_isolate.py` invariants), companion `0x0702` tag framing &
//! Width-1 SDT `0x0c` ZCAM encoder, and `751` L4 GEM RX fault detection &
//! bounded non-destructive recovery FSM.

use crate::errno::{E2BIG, EINVAL, OK};
use crate::time::elapsed_u64;

/// Companion UNI port & L2BR slot constants (`739` / `757`).
pub const ZX279133_ZX201_FTTR_UNI_PORT: u8 = 56;
pub const ZX279133_ZX201_UNI_PORT: u8 = 57;
pub const ZX279133_ZX201_RJ45_RX_PORT: u8 = 58;
pub const ZX279133_L2BR_FTTR_SLOT_BIT: u8 = 7;

/// Companion tag TPIDs & framing lengths (`739`).
pub const ZX279133_ZX201_OMCI_TPID: u16 = 0x0701;
pub const ZX279133_ZX201_FTTR_TPID: u16 = 0x0702;
pub const ZX279133_ZX201_LAN_TPID: u16 = 0x0703;
pub const ZX279133_ZX201_TAG_LEN: u8 = 4;

/// Ethernet/VLAN protocol constants.
pub const ETH_HLEN: u16 = 14;
pub const VLAN_ETH_HLEN: u16 = 18;
pub const ETH_ZLEN: u16 = 60;
pub const FTTR_TAGGED_MIN_LEN: u16 = 64;
pub const ETH_P_IP: u16 = 0x0800;
pub const ETH_P_IPV6: u16 = 0x86dd;
pub const ETH_P_8021Q: u16 = 0x8100;
pub const ETH_P_8021AD: u16 = 0x88a8;

/// FTTR GEM port ranges & special broadcast/multicast GEMs (`739` / `744`).
pub const ZX279133_FTTR_GEM_UNI_MIN: u16 = 0x0100;
pub const ZX279133_FTTR_GEM_UNI_MAX: u16 = 0x0ffc;
pub const ZX279133_ZX201_FTTR_MC_GEM: u16 = 0x0ffd;
pub const ZX279133_ZX201_FTTR_BC_GEM: u16 = 0x0ffe;
pub const ZX279133_FTTR_GEM_LIST_MIN: u16 = 1;
pub const ZX279133_FTTR_GEM_LIST_MAX: u16 = 4095;
pub const ZX279133_FTTR_MAX_GEMS: usize = 100;
pub const ZX279133_FTTR_MAX_ONUS: usize = 32;

/// `skb->cb` tail-word ingress magic guard (`739`).
pub const ZX279133_FTTR_CB_MAGIC_MASK: u32 = 0xffff_f000;
pub const ZX279133_FTTR_CB_MAGIC: u32 = 0x702f_5000;

/// SDT `0x0c` Width-1 ZCAM & SDT `0x34` HW offload invariants (`739` / `757`).
pub const ZX279133_FTTR_SSCH_QID: u8 = 4;
pub const ZX279133_FTTR_ZCAM_WORDS: usize = 4;
pub const ZX279133_SDT34_TAG_MAP1_UNI56: u32 = 0x8039_8038;

/// RX tag framing classification kinds.
pub const FERRO_FTTR_RX_KIND_NOT_FTTR: u8 = 0;
pub const FERRO_FTTR_RX_KIND_TAGGED_0702: u8 = 1;
pub const FERRO_FTTR_RX_KIND_HW_STRIPPED_UNI56: u8 = 2;
pub const FERRO_FTTR_RX_KIND_OMCI_0701: u8 = 3;
pub const FERRO_FTTR_RX_KIND_LAN_0703: u8 = 4;

/// RX isolation policy outcomes (`test_fttr_isolate.py`).
pub const FERRO_FTTR_RX_ISO_ALLOW: u8 = 0;
pub const FERRO_FTTR_RX_ISO_DROP_SHORT: u8 = 1;
pub const FERRO_FTTR_RX_ISO_DROP_INVALID_SA: u8 = 2;
pub const FERRO_FTTR_RX_ISO_DROP_SPOOFED_LOCAL_SA: u8 = 3;
pub const FERRO_FTTR_RX_ISO_DROP_LATERAL_UNICAST: u8 = 4;
pub const FERRO_FTTR_RX_ISO_DROP_GEM_DISALLOWED: u8 = 5;

/// TX isolation & hairpin policy outcomes (`739` / `test_fttr_isolate.py`).
pub const FERRO_FTTR_TX_DROP_DISABLED_OR_SHORT: u8 = 0;
pub const FERRO_FTTR_TX_DROP_ISOLATED: u8 = 1;
pub const FERRO_FTTR_TX_DROP_HAIRPIN_DISABLED: u8 = 2;
pub const FERRO_FTTR_TX_DROP_SAME_GEM_REFLECT: u8 = 3;
pub const FERRO_FTTR_TX_DROP_NO_HAIRPIN_PEERS: u8 = 4;
pub const FERRO_FTTR_TX_FORWARD_SINGLE_GEM: u8 = 5;
pub const FERRO_FTTR_TX_REPLICATE_SPLIT_HORIZON: u8 = 6;

/// `751` L4 GEM RX recovery FSM states.
pub const FERRO_FTTR_L4_STATE_HEALTHY: u8 = 0;
pub const FERRO_FTTR_L4_STATE_RECOVERING: u8 = 1;
pub const FERRO_FTTR_L4_STATE_COOLDOWN: u8 = 2;
pub const FERRO_FTTR_L4_STATE_ESCALATED: u8 = 3;

/// `751` L4 GEM RX recovery per-frame actions.
pub const FERRO_FTTR_L4_ACT_DELIVER_DIRECT: u8 = 0;
pub const FERRO_FTTR_L4_ACT_RECOVERED_SA_FDB: u8 = 1;
pub const FERRO_FTTR_L4_ACT_RECOVERED_SINGLE_ONU: u8 = 2;
pub const FERRO_FTTR_L4_ACT_FALLBACK_ETH0: u8 = 3;
pub const FERRO_FTTR_L4_ACT_DROP_DISALLOWED_GEM: u8 = 4;

/// Default bounded L4 GEM recovery FSM parameters.
pub const FERRO_FTTR_L4_DEFAULT_BURST_THRESHOLD: u32 = 16;
pub const FERRO_FTTR_L4_DEFAULT_COOLDOWN_MS: u32 = 5_000;
pub const FERRO_FTTR_L4_MIN_COOLDOWN_MS: u32 = 500;
pub const FERRO_FTTR_L4_MAX_COOLDOWN_MS: u32 = 60_000;
pub const FERRO_FTTR_L4_DEFAULT_MAX_ESCALATIONS: u32 = 4;
pub const FERRO_FTTR_L4_DEFAULT_HEALTHY_STREAK: u32 = 32;

/// 32-ONU active bitmask & allowed GEM admission table (`#[repr(C)]`, 276 B).
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FerroFttrOnuTable {
    pub reg_mask: u32,
    pub fdb_mask: u32,
    pub allowed_gem_count: u16,
    pub _pad: u16,
    pub onu_gem: [u16; ZX279133_FTTR_MAX_ONUS],
    pub allowed_gems: [u16; ZX279133_FTTR_MAX_GEMS],
}

/// Companion `0x0702` / UNI56 RX framing input (`#[repr(C)]`, 36 B).
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FerroFttrRxTagInput {
    pub meta0: u32,
    pub pkt_len: u16,
    pub hdr_len: u8,
    pub source_port: u8,
    pub primary_hw_port: u8,
    pub zx201_tagging: u8,
    pub companion_fttr: u8,
    pub _pad0: u8,
    pub hdr: [u8; 22],
    pub _pad1: [u8; 2],
}

/// Companion `0x0702` / UNI56 RX framing classification (`#[repr(C)]`, 12 B).
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FerroFttrRxTagResult {
    pub in_gem: u16,
    pub vlan_id: u16,
    pub inner_eth_proto: u16,
    pub frame_kind: u8,
    pub strip_len: u8,
    pub l4_recovery_candidate: u8,
    pub has_vlan: u8,
    pub gem_valid_unicast: u8,
    pub _pad: u8,
}

/// RX isolation + GEM admission input (`#[repr(C)]`, 20 B).
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FerroFttrRxIsolateInput {
    pub da: [u8; 6],
    pub sa: [u8; 6],
    pub pkt_len: u16,
    pub in_gem: u16,
    pub client_isolate: u8,
    pub sa_is_local_mac: u8,
    pub da_is_local_mac: u8,
    pub da_in_fttr_fdb: u8,
}

/// RX isolation + GEM admission decision (`#[repr(C)]`, 4 B).
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FerroFttrRxIsolateDecision {
    pub action: u8,
    pub drop: u8,
    pub count_isolate_rx_drop: u8,
    pub allow_learn: u8,
}

/// TX isolation & hairpin policy input (`#[repr(C)]`, 24 B).
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FerroFttrTxPolicyInput {
    pub da: [u8; 6],
    pub sa: [u8; 6],
    pub pkt_len: u16,
    pub in_gem: u16,
    pub fdb_dst_gem: u16,
    pub fttr_enabled: u8,
    pub conduit_running: u8,
    pub client_isolate: u8,
    pub hairpin_en: u8,
    pub sa_in_fttr_fdb: u8,
    pub _pad: u8,
}

/// TX isolation & hairpin policy decision (`#[repr(C)]`, 12 B).
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FerroFttrTxPolicyDecision {
    pub replicate_onu_mask: u32,
    pub dst_gem: u16,
    pub min_tagged_len: u16,
    pub action: u8,
    pub drop: u8,
    pub count_isolate_tx_drop: u8,
    pub need_pad: u8,
}

/// `751` L4 GEM RX fault detection & bounded non-destructive recovery FSM (`#[repr(C)]`, 88 B).
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FerroFttrL4GemFsm {
    pub last_escalation_ms: u64,
    pub fault_count: u64,
    pub recovered_sa_count: u64,
    pub recovered_single_onu_count: u64,
    pub fallback_eth0_count: u64,
    pub healthy_rx_count: u64,
    pub consecutive_faults: u32,
    pub healthy_streak: u32,
    pub escalation_count: u32,
    pub max_escalations: u32,
    pub fault_burst_threshold: u32,
    pub cooldown_ms: u32,
    pub healthy_reset_streak: u32,
    pub affected_onu_mask: u32,
    pub state: u8,
    pub _pad: [u8; 7],
}

/// Input to one `751` L4 GEM RX recovery step (`#[repr(C)]`, 24 B).
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FerroFttrL4GemInput {
    pub now_ms: u64,
    pub sa: [u8; 6],
    pub eth_proto: u16,
    pub hw_gem: u16,
    pub sa_fdb_gem: u16,
    pub sa_fdb_fresh: u8,
    pub da_is_fttr_or_bridge_local: u8,
    pub da_is_unicast: u8,
    pub _pad: u8,
}

/// Decision emitted by one `751` L4 GEM RX recovery step (`#[repr(C)]`, 16 B).
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FerroFttrL4GemDecision {
    pub resolved_gem: u16,
    pub action: u8,
    pub fsm_state: u8,
    pub request_hook_resync: u8,
    pub cooldown_active: u8,
    pub drop_healthy_onus: u8,
    pub _pad: u8,
    pub escalation_count: u32,
    pub affected_onu_mask: u32,
}

/// Returns `true` if `mac` is a multicast (including broadcast) Ethernet address.
#[inline]
pub const fn is_multicast_mac(mac: &[u8; 6]) -> bool {
    (mac[0] & 0x01) != 0
}

/// Returns `true` if `mac` is the Ethernet broadcast address `ff:ff:ff:ff:ff:ff`.
#[inline]
pub const fn is_broadcast_mac(mac: &[u8; 6]) -> bool {
    mac[0] == 0xff
        && mac[1] == 0xff
        && mac[2] == 0xff
        && mac[3] == 0xff
        && mac[4] == 0xff
        && mac[5] == 0xff
}

/// Returns `true` if `mac` is a valid unicast non-zero Ethernet address.
#[inline]
pub const fn is_valid_ether_addr(mac: &[u8; 6]) -> bool {
    !is_multicast_mac(mac)
        && (mac[0] | mac[1] | mac[2] | mac[3] | mac[4] | mac[5]) != 0
}

/// Returns `true` if `gem` is a valid subscriber unicast GEM (`0x0100..=0x0ffc`).
#[inline]
pub const fn is_valid_unicast_gem(gem: u16) -> bool {
    gem >= ZX279133_FTTR_GEM_UNI_MIN && gem <= ZX279133_FTTR_GEM_UNI_MAX
}

/// Maps a unicast subscriber GEM to its 0..31 ONU slot (`(gem - 0x0100) & 0x1f`).
#[inline]
pub const fn gem_to_onu_idx(gem: u16) -> Option<u8> {
    if is_valid_unicast_gem(gem) {
        Some(((gem - ZX279133_FTTR_GEM_UNI_MIN) & 0x1f) as u8)
    } else {
        None
    }
}

/// Maps an ONU slot `0..31` to its default GEM (`0x0100 + idx`).
#[inline]
pub const fn onu_idx_to_default_gem(idx: u8) -> Option<u16> {
    if (idx as usize) < ZX279133_FTTR_MAX_ONUS {
        Some(ZX279133_FTTR_GEM_UNI_MIN + idx as u16)
    } else {
        None
    }
}

/// Encodes the `skb->cb` tail-word ingress GEM mark (`739`).
#[inline]
pub const fn encode_cb_ingress_mark(gemport: u16) -> u32 {
    if is_valid_unicast_gem(gemport) {
        ZX279133_FTTR_CB_MAGIC | ((gemport & 0x0fff) as u32)
    } else {
        0
    }
}

/// Decodes the `skb->cb` tail-word ingress GEM mark (`739`); returns `0` if
/// magic mismatches or GEM is out of unicast range.
#[inline]
pub const fn decode_cb_ingress_mark(word: u32) -> u16 {
    if (word & ZX279133_FTTR_CB_MAGIC_MASK) != ZX279133_FTTR_CB_MAGIC {
        return 0;
    }
    let gem = (word & 0x0fff) as u16;
    if is_valid_unicast_gem(gem) {
        gem
    } else {
        0
    }
}

#[inline]
const fn is_vlan_tpid(proto: u16) -> bool {
    proto == ETH_P_8021Q || proto == ETH_P_8021AD
}

#[inline]
const fn read_be16_hdr(hdr: &[u8; 22], off: usize) -> u16 {
    // Callers ensure `off + 1 < 22`; clamp defensively so LLVM never emits panic.
    let i0 = if off < 21 { off } else { 20 };
    u16::from_be_bytes([hdr[i0], hdr[i0 + 1]])
}

impl FerroFttrOnuTable {
    /// Initializes the 32-ONU mask & GEM admission table in-place without stack temporaries.
    pub fn init_in_place(&mut self) {
        self.reg_mask = 0;
        self.fdb_mask = 0;
        self.allowed_gem_count = 0;
        self._pad = 0;
        for slot in self.onu_gem.iter_mut() {
            *slot = 0;
        }
        for slot in self.allowed_gems.iter_mut() {
            *slot = 0;
        }
    }

    /// Returns the combined 32-ONU active bitmask (`reg_mask | fdb_mask`).
    #[inline]
    pub const fn effective_mask(&self) -> u32 {
        self.reg_mask | self.fdb_mask
    }

    /// Records a learned subscriber GEM into `fdb_mask` and `onu_gem[onu_idx]`.
    pub fn learn_gem(&mut self, gemport: u16) -> i32 {
        let onu = match gem_to_onu_idx(gemport) {
            Some(idx) => idx as usize,
            None => return EINVAL,
        };
        if let Some(slot) = self.onu_gem.get_mut(onu) {
            self.fdb_mask |= 1u32 << (onu as u32);
            *slot = gemport;
        }
        OK
    }

    /// Targeted per-ONU flush (`#136`): `onu_id == 0xff` clears all FDB ONUs;
    /// `0..31` clears ONLY that single ONU without disturbing healthy ONUs.
    pub fn flush_onu(&mut self, onu_id: u8) -> i32 {
        if onu_id == 0xff {
            self.fdb_mask = 0;
            for slot in self.onu_gem.iter_mut() {
                *slot = 0;
            }
            return OK;
        }
        if let Some(slot) = self.onu_gem.get_mut(onu_id as usize) {
            self.fdb_mask &= !(1u32 << (onu_id as u32));
            *slot = 0;
            OK
        } else {
            EINVAL
        }
    }

    /// Replaces `fttr_gem_list` (`744`), validating `1..=4095`, deduplicating,
    /// and enforcing `ZX279133_FTTR_MAX_GEMS` (`-E2BIG`) atomically (leaves
    /// the prior list untouched on any error).
    pub fn set_allowed_gem_list(&mut self, gems: &[u16]) -> i32 {
        // Pass 1 (read-only, panic-free): validate every entry and deduplicated count.
        let mut unique_cnt = 0usize;
        for (i, &g) in gems.iter().enumerate() {
            if g < ZX279133_FTTR_GEM_LIST_MIN || g > ZX279133_FTTR_GEM_LIST_MAX {
                return EINVAL;
            }
            let mut dup = false;
            if let Some(prev) = gems.get(..i) {
                for &p in prev {
                    if p == g {
                        dup = true;
                        break;
                    }
                }
            }
            if !dup {
                if unique_cnt >= ZX279133_FTTR_MAX_GEMS {
                    return E2BIG;
                }
                unique_cnt += 1;
            }
        }

        // Pass 2 (panic-free): commit validated deduplicated entries in-place.
        let mut count = 0usize;
        for &g in gems {
            let mut dup = false;
            if let Some(committed) = self.allowed_gems.get(..count) {
                for &c in committed {
                    if c == g {
                        dup = true;
                        break;
                    }
                }
            }
            if !dup {
                if let Some(dst) = self.allowed_gems.get_mut(count) {
                    *dst = g;
                    count += 1;
                }
            }
        }
        if let Some(tail) = self.allowed_gems.get_mut(count..) {
            for slot in tail {
                *slot = 0;
            }
        }
        self.allowed_gem_count = count as u16;
        OK
    }

    /// Exact mirror of `zx279133_fttr_gem_allowed()` (`744` / `fttr_native.c`):
    /// - Non-unicast / control / MC / BC GEMs (`< 0x0100` or `>= 0x0ffd`) are always allowed.
    /// - Empty `fttr_gem_list` allows all unicast GEMs.
    /// - Non-empty `fttr_gem_list` admits only listed GEMs.
    pub fn gem_allowed(&self, gemport: u16) -> bool {
        if !is_valid_unicast_gem(gemport) {
            return true;
        }
        let n = (self.allowed_gem_count as usize).min(ZX279133_FTTR_MAX_GEMS);
        if n == 0 {
            return true;
        }
        if let Some(list) = self.allowed_gems.get(..n) {
            for &g in list {
                if g == gemport {
                    return true;
                }
            }
        }
        false
    }

    /// Returns the GEM port configured for `onu_idx`, falling back to `0x0100 + idx`.
    #[inline]
    pub fn onu_effective_gem(&self, onu_idx: u8) -> u16 {
        let g = match self.onu_gem.get(onu_idx as usize) {
            Some(&val) => val,
            None => return 0,
        };
        if g != 0 {
            g
        } else {
            ZX279133_FTTR_GEM_UNI_MIN | (onu_idx as u16)
        }
    }

    /// Computes the split-horizon per-ONU unicast GEM replication bitmask (`739`),
    /// excluding `src_onu` and any peer whose effective GEM equals `in_gem`.
    pub fn split_horizon_peer_mask(&self, in_gem: u16) -> u32 {
        let src_onu = match gem_to_onu_idx(in_gem) {
            Some(idx) => idx,
            None => 0xff,
        };
        let raw_peers = self.effective_mask();
        let mut peers = 0u32;
        let mut b = 0u8;
        while (b as usize) < ZX279133_FTTR_MAX_ONUS {
            let bit = 1u32 << (b as u32);
            if (raw_peers & bit) != 0 && b != src_onu {
                let pgem = self.onu_effective_gem(b);
                if pgem != in_gem && self.gem_allowed(pgem) {
                    peers |= bit;
                }
            }
            b += 1;
        }
        peers
    }

    /// If exactly one active subscriber traffic GEM exists (either via
    /// `fttr_gem_list` unicast entries or via single-bit `effective_mask()`),
    /// returns that sole active GEM (`751` single-ONU recovery fallback).
    pub fn sole_active_unicast_gem(&self) -> Option<u16> {
        let n = (self.allowed_gem_count as usize).min(ZX279133_FTTR_MAX_GEMS);
        if n > 0 {
            let mut found = 0u16;
            let mut hits = 0u32;
            if let Some(list) = self.allowed_gems.get(..n) {
                for &g in list {
                    if is_valid_unicast_gem(g) {
                        found = g;
                        hits += 1;
                        if hits > 1 {
                            return None;
                        }
                    }
                }
            }
            if hits == 1 {
                return Some(found);
            }
            return None;
        }

        let mask = self.effective_mask();
        if mask.count_ones() == 1 {
            let idx = mask.trailing_zeros() as u8;
            let g = self.onu_effective_gem(idx);
            if is_valid_unicast_gem(g) {
                return Some(g);
            }
        }
        None
    }
}

/// Validates and parses companion `0x0702` / UNI56 RX framing (`739` / `751` / `757`).
///
/// Enforces:
/// - Never steals OMCI (`0x0701`), companion RJ45 (`0x0703` / UNI57), or 9132
///   peer-link port 58 (`ZX279133_ZX201_RJ45_RX_PORT`).
/// - Extracts inline `[0x0702][gem]` when present, or hardware-stripped GEM
///   from `(meta0 >> 16) & 0x0fff` on `UNI56` (`757` PC 2214 hook).
/// - Flags `l4_recovery_candidate = 1` when an FTTR UNI56 IPv4/IPv6 frame lost
///   its metadata GEM due to PPU L4 parsing (`751`).
pub fn parse_rx_tag(inp: &FerroFttrRxTagInput, out: &mut FerroFttrRxTagResult) -> i32 {
    *out = FerroFttrRxTagResult {
        in_gem: 0,
        vlan_id: 0,
        inner_eth_proto: 0,
        frame_kind: FERRO_FTTR_RX_KIND_NOT_FTTR,
        strip_len: 0,
        l4_recovery_candidate: 0,
        has_vlan: 0,
        gem_valid_unicast: 0,
        _pad: 0,
    };

    if inp.pkt_len < ETH_HLEN || (inp.hdr_len as u16) < ETH_HLEN || inp.hdr_len > 22 {
        return EINVAL;
    }

    let tpid12 = read_be16_hdr(&inp.hdr, 12);

    // Never steal OMCI (0x0701) or RJ45 (0x0703 / port 57 / port 58).
    if inp.pkt_len >= VLAN_ETH_HLEN && tpid12 == ZX279133_ZX201_OMCI_TPID {
        out.frame_kind = FERRO_FTTR_RX_KIND_OMCI_0701;
        out.inner_eth_proto = tpid12;
        return OK;
    }
    if inp.source_port == ZX279133_ZX201_RJ45_RX_PORT
        || inp.source_port == ZX279133_ZX201_UNI_PORT
        || (inp.pkt_len >= VLAN_ETH_HLEN && tpid12 == ZX279133_ZX201_LAN_TPID)
    {
        out.frame_kind = FERRO_FTTR_RX_KIND_LAN_0703;
        out.inner_eth_proto = tpid12;
        return OK;
    }

    let has_inline_0702 =
        inp.pkt_len >= VLAN_ETH_HLEN && inp.hdr_len >= 18 && tpid12 == ZX279133_ZX201_FTTR_TPID;
    let is_uni56 = inp.source_port == ZX279133_ZX201_FTTR_UNI_PORT;
    let is_primary_tagged = inp.zx201_tagging != 0
        && inp.companion_fttr != 0
        && inp.source_port == inp.primary_hw_port
        && has_inline_0702;

    if !is_uni56 && !is_primary_tagged {
        out.inner_eth_proto = tpid12;
        return OK;
    }

    let inner_off: usize;
    if has_inline_0702 {
        let raw_gem = read_be16_hdr(&inp.hdr, 14) & 0x0fff;
        out.in_gem = raw_gem;
        out.frame_kind = FERRO_FTTR_RX_KIND_TAGGED_0702;
        out.strip_len = ZX279133_ZX201_TAG_LEN;
        inner_off = 16;
    } else {
        // Hardware PPU stripped 0x0702 via SDT 0x34=0x80398038 and PC 2214
        // copied the preserved 2-byte GEM into desc->metadata[0][31:16] (757).
        let mgem = ((inp.meta0 >> 16) & 0x0fff) as u16;
        out.in_gem = if is_valid_unicast_gem(mgem) { mgem } else { 0 };
        out.frame_kind = FERRO_FTTR_RX_KIND_HW_STRIPPED_UNI56;
        out.strip_len = 0;
        inner_off = 12;
    }

    out.gem_valid_unicast = if is_valid_unicast_gem(out.in_gem) { 1 } else { 0 };

    if (inp.hdr_len as usize) >= inner_off + 2 {
        let p0 = read_be16_hdr(&inp.hdr, inner_off);
        if is_vlan_tpid(p0) && (inp.hdr_len as usize) >= inner_off + 4 {
            out.has_vlan = 1;
            out.vlan_id = read_be16_hdr(&inp.hdr, inner_off + 2) & 0x0fff;
            if (inp.hdr_len as usize) >= inner_off + 6 {
                out.inner_eth_proto = read_be16_hdr(&inp.hdr, inner_off + 4);
            } else {
                out.inner_eth_proto = p0;
            }
        } else {
            out.inner_eth_proto = p0;
        }
    }

    // Patch 751: missing/overwritten GEM on IPv4/IPv6 frame triggers L4 recovery.
    if out.in_gem == 0 && (out.inner_eth_proto == ETH_P_IP || out.inner_eth_proto == ETH_P_IPV6) {
        out.l4_recovery_candidate = 1;
    }

    OK
}

/// Evaluates RX bidirectional client isolation and `fttr_gem_list` admission
/// (`739` / `744` / `test_fttr_isolate.py`).
///
/// Strictly enforces `test_fttr_isolate.py` ordering:
/// 1. Isolation check (`short` / invalid SA / spoofed local SA / lateral unicast)
/// 2. `fttr_gem_list` admission BEFORE FDB learning (`allow_learn = 0` on reject)
pub fn eval_rx_isolate(
    tbl: &FerroFttrOnuTable,
    inp: &FerroFttrRxIsolateInput,
    out: &mut FerroFttrRxIsolateDecision,
) {
    if inp.client_isolate != 0 {
        if inp.pkt_len < ETH_HLEN {
            *out = FerroFttrRxIsolateDecision {
                action: FERRO_FTTR_RX_ISO_DROP_SHORT,
                drop: 1,
                count_isolate_rx_drop: 1,
                allow_learn: 0,
            };
            return;
        }
        if !is_valid_ether_addr(&inp.sa) {
            *out = FerroFttrRxIsolateDecision {
                action: FERRO_FTTR_RX_ISO_DROP_INVALID_SA,
                drop: 1,
                count_isolate_rx_drop: 1,
                allow_learn: 0,
            };
            return;
        }
        if inp.sa_is_local_mac != 0 {
            *out = FerroFttrRxIsolateDecision {
                action: FERRO_FTTR_RX_ISO_DROP_SPOOFED_LOCAL_SA,
                drop: 1,
                count_isolate_rx_drop: 1,
                allow_learn: 0,
            };
            return;
        }
        if !is_multicast_mac(&inp.da)
            && inp.da_is_local_mac == 0
            && inp.da_in_fttr_fdb != 0
        {
            *out = FerroFttrRxIsolateDecision {
                action: FERRO_FTTR_RX_ISO_DROP_LATERAL_UNICAST,
                drop: 1,
                count_isolate_rx_drop: 1,
                allow_learn: 0,
            };
            return;
        }
    }

    // Patch 744 & test_fttr_isolate.py: gem_allowed MUST gate before FDB learning.
    if inp.in_gem != 0 && !tbl.gem_allowed(inp.in_gem) {
        *out = FerroFttrRxIsolateDecision {
            action: FERRO_FTTR_RX_ISO_DROP_GEM_DISALLOWED,
            drop: 1,
            count_isolate_rx_drop: 0,
            allow_learn: 0,
        };
        return;
    }

    let can_learn = inp.in_gem != 0
        && is_valid_unicast_gem(inp.in_gem)
        && is_valid_ether_addr(&inp.sa)
        && !(inp.client_isolate != 0 && inp.sa_is_local_mac != 0);

    *out = FerroFttrRxIsolateDecision {
        action: FERRO_FTTR_RX_ISO_ALLOW,
        drop: 0,
        count_isolate_rx_drop: 0,
        allow_learn: if can_learn { 1 } else { 0 },
    };
}

/// Evaluates TX client isolation, hairpin forwarding, and split-horizon per-ONU
/// BC/MC replication (`739` / `test_fttr_isolate.py`).
///
/// Strictly enforces `test_fttr_isolate.py` invariant: `client_isolate` is
/// evaluated BEFORE `lookup_gem` and overrides `hairpin_en = 1`.
pub fn eval_tx_policy(
    tbl: &FerroFttrOnuTable,
    inp: &FerroFttrTxPolicyInput,
    out: &mut FerroFttrTxPolicyDecision,
) {
    let tagged_len = inp.pkt_len.saturating_add(ZX279133_ZX201_TAG_LEN as u16);
    let need_pad = if tagged_len < FTTR_TAGGED_MIN_LEN { 1 } else { 0 };

    if inp.fttr_enabled == 0 || inp.conduit_running == 0 || inp.pkt_len < ETH_HLEN {
        *out = FerroFttrTxPolicyDecision {
            replicate_onu_mask: 0,
            dst_gem: 0,
            min_tagged_len: FTTR_TAGGED_MIN_LEN,
            action: FERRO_FTTR_TX_DROP_DISABLED_OR_SHORT,
            drop: 1,
            count_isolate_tx_drop: 0,
            need_pad,
        };
        return;
    }

    // Client isolation checked FIRST, before destination GEM lookup or hairpin.
    if inp.client_isolate != 0
        && (!is_valid_ether_addr(&inp.sa) || inp.in_gem != 0 || inp.sa_in_fttr_fdb != 0)
    {
        *out = FerroFttrTxPolicyDecision {
            replicate_onu_mask: 0,
            dst_gem: 0,
            min_tagged_len: FTTR_TAGGED_MIN_LEN,
            action: FERRO_FTTR_TX_DROP_ISOLATED,
            drop: 1,
            count_isolate_tx_drop: 1,
            need_pad,
        };
        return;
    }

    // Resolve destination GEM (`zx279133_fttr_lookup_gem`).
    let dst_gem = if is_broadcast_mac(&inp.da) {
        ZX279133_ZX201_FTTR_BC_GEM
    } else if is_multicast_mac(&inp.da) {
        ZX279133_ZX201_FTTR_MC_GEM
    } else if is_valid_unicast_gem(inp.fdb_dst_gem) {
        inp.fdb_dst_gem
    } else {
        ZX279133_ZX201_FTTR_BC_GEM
    };

    if inp.in_gem != 0 {
        if inp.hairpin_en == 0 {
            *out = FerroFttrTxPolicyDecision {
                replicate_onu_mask: 0,
                dst_gem,
                min_tagged_len: FTTR_TAGGED_MIN_LEN,
                action: FERRO_FTTR_TX_DROP_HAIRPIN_DISABLED,
                drop: 1,
                count_isolate_tx_drop: 0,
                need_pad,
            };
            return;
        }
        if inp.in_gem == dst_gem {
            *out = FerroFttrTxPolicyDecision {
                replicate_onu_mask: 0,
                dst_gem,
                min_tagged_len: FTTR_TAGGED_MIN_LEN,
                action: FERRO_FTTR_TX_DROP_SAME_GEM_REFLECT,
                drop: 1,
                count_isolate_tx_drop: 0,
                need_pad,
            };
            return;
        }
        if dst_gem == ZX279133_ZX201_FTTR_BC_GEM || dst_gem == ZX279133_ZX201_FTTR_MC_GEM {
            let peers = tbl.split_horizon_peer_mask(inp.in_gem);
            if peers == 0 {
                *out = FerroFttrTxPolicyDecision {
                    replicate_onu_mask: 0,
                    dst_gem,
                    min_tagged_len: FTTR_TAGGED_MIN_LEN,
                    action: FERRO_FTTR_TX_DROP_NO_HAIRPIN_PEERS,
                    drop: 1,
                    count_isolate_tx_drop: 0,
                    need_pad,
                };
                return;
            }
            *out = FerroFttrTxPolicyDecision {
                replicate_onu_mask: peers,
                dst_gem,
                min_tagged_len: FTTR_TAGGED_MIN_LEN,
                action: FERRO_FTTR_TX_REPLICATE_SPLIT_HORIZON,
                drop: 0,
                count_isolate_tx_drop: 0,
                need_pad,
            };
            return;
        }
    }

    *out = FerroFttrTxPolicyDecision {
        replicate_onu_mask: 0,
        dst_gem,
        min_tagged_len: FTTR_TAGGED_MIN_LEN,
        action: FERRO_FTTR_TX_FORWARD_SINGLE_GEM,
        drop: 0,
        count_isolate_tx_drop: 0,
        need_pad,
    };
}

/// Encodes a 4-word (16-byte) Width-1 SDT `0x0c` (`tf=0x45`, `as_rsp=1`,
/// `age=0`) ZCAM row matching `739`/`757` and `test_fttr_isolate.py`.
///
/// Rejects `vid != 0` (`zfp-fttr` looks up VID 0 only), invalid MACs, or
/// out-of-range unicast GEMs. Keeps `r56[31] == 0` so SE hardware treats the
/// row as a HIT (not MISS).
pub fn encode_zcam_row(
    mac: &[u8; 6],
    vid: u16,
    gemport: u16,
    primary_hw_port: u8,
    table_id: u8,
    out_words4: &mut [u32; ZX279133_FTTR_ZCAM_WORDS],
) -> i32 {
    if vid != 0 || !is_valid_ether_addr(mac) || !is_valid_unicast_gem(gemport) {
        return EINVAL;
    }

    let r56: u32 = (((ZX279133_FTTR_SSCH_QID as u32) & 0x7) << 22)
        | (((primary_hw_port as u32) & 0x3f) << 16)
        | (ZX279133_ZX201_FTTR_TPID as u32);
    let gem_le = (gemport & 0x0fff).to_le_bytes();
    let r56_le = r56.to_le_bytes();

    let mut bytes = [0u8; 16];
    bytes[0] = (ZX279133_ZX201_FTTR_UNI_PORT & 0x3f) << 2;
    bytes[1] = gem_le[0];
    bytes[2] = gem_le[1];
    bytes[3] = r56_le[0];
    bytes[4] = r56_le[1];
    bytes[5] = r56_le[2];
    bytes[6] = r56_le[3];
    // 8-byte key at bytes[7..15]: reversed 6-byte MAC + 2-byte VID (0).
    bytes[7] = mac[5];
    bytes[8] = mac[4];
    bytes[9] = mac[3];
    bytes[10] = mac[2];
    bytes[11] = mac[1];
    bytes[12] = mac[0];
    bytes[13] = 0;
    bytes[14] = 0;
    // Header at byte 15: valid BIT(7) | width(4/4=1)<<5 | table_id[4:0].
    bytes[15] = 0x80 | (1u8 << 5) | (table_id & 0x1f);

    out_words4[0] = u32::from_ne_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]);
    out_words4[1] = u32::from_ne_bytes([bytes[4], bytes[5], bytes[6], bytes[7]]);
    out_words4[2] = u32::from_ne_bytes([bytes[8], bytes[9], bytes[10], bytes[11]]);
    out_words4[3] = u32::from_ne_bytes([bytes[12], bytes[13], bytes[14], bytes[15]]);
    OK
}

impl FerroFttrL4GemFsm {
    /// Initializes the `751` L4 GEM RX recovery FSM in-place with bounded
    /// cooldown & escalation parameters (`0` selects calibrated defaults).
    pub fn init_in_place(
        &mut self,
        fault_burst_threshold: u32,
        cooldown_ms: u32,
        max_escalations: u32,
    ) {
        self.last_escalation_ms = 0;
        self.fault_count = 0;
        self.recovered_sa_count = 0;
        self.recovered_single_onu_count = 0;
        self.fallback_eth0_count = 0;
        self.healthy_rx_count = 0;
        self.consecutive_faults = 0;
        self.healthy_streak = 0;
        self.escalation_count = 0;
        self.max_escalations = if max_escalations == 0 {
            FERRO_FTTR_L4_DEFAULT_MAX_ESCALATIONS
        } else {
            max_escalations
        };
        self.fault_burst_threshold = if fault_burst_threshold == 0 {
            FERRO_FTTR_L4_DEFAULT_BURST_THRESHOLD
        } else {
            fault_burst_threshold
        };
        self.cooldown_ms = if cooldown_ms == 0 {
            FERRO_FTTR_L4_DEFAULT_COOLDOWN_MS
        } else if cooldown_ms < FERRO_FTTR_L4_MIN_COOLDOWN_MS {
            FERRO_FTTR_L4_MIN_COOLDOWN_MS
        } else if cooldown_ms > FERRO_FTTR_L4_MAX_COOLDOWN_MS {
            FERRO_FTTR_L4_MAX_COOLDOWN_MS
        } else {
            cooldown_ms
        };
        self.healthy_reset_streak = FERRO_FTTR_L4_DEFAULT_HEALTHY_STREAK;
        self.affected_onu_mask = 0;
        self.state = FERRO_FTTR_L4_STATE_HEALTHY;
        self._pad = [0; 7];
    }

    /// Resets transient escalation/cooldown counters while preserving config.
    pub fn reset(&mut self) {
        self.last_escalation_ms = 0;
        self.consecutive_faults = 0;
        self.healthy_streak = 0;
        self.escalation_count = 0;
        self.affected_onu_mask = 0;
        self.state = FERRO_FTTR_L4_STATE_HEALTHY;
    }

    /// Executes one `751` L4 GEM RX recovery & fault-escalation step.
    ///
    /// Guarantees:
    /// - Healthy ONUs arriving with a valid HW GEM (`0x0100..=0x0ffc`) ALWAYS
    ///   get `DeliverDirect` immediately (unless blocked by `fttr_gem_list`)
    ///   with `drop_healthy_onus == 0` regardless of FSM state!
    /// - L4-overwritten IPv4/IPv6 frames recover via fresh SA->GEM FDB first,
    ///   or sole-active-ONU fallback for unlearned SA addressed to fttr0/bridge.
    /// - Unrecoverable frames fall back non-destructively to `eth0`.
    /// - Escalation requests (`request_hook_resync = 1`) are rate-limited by
    ///   wrap-safe `cooldown_ms` and capped at `max_escalations`.
    pub fn step(
        &mut self,
        tbl: &FerroFttrOnuTable,
        inp: &FerroFttrL4GemInput,
        out: &mut FerroFttrL4GemDecision,
    ) {
        let mut cooldown_active = false;
        if self.escalation_count > 0 {
            let since = elapsed_u64(inp.now_ms, self.last_escalation_ms);
            if since < self.cooldown_ms as u64 {
                cooldown_active = true;
            } else if self.state == FERRO_FTTR_L4_STATE_COOLDOWN {
                self.state = FERRO_FTTR_L4_STATE_RECOVERING;
            }
        }

        // Fast path: hardware GEM intact -> healthy ONU, NEVER dropped by recovery FSM!
        if is_valid_unicast_gem(inp.hw_gem) {
            self.healthy_rx_count = self.healthy_rx_count.saturating_add(1);
            self.consecutive_faults = 0;
            self.healthy_streak = self.healthy_streak.saturating_add(1);
            if self.healthy_streak >= self.healthy_reset_streak {
                self.state = FERRO_FTTR_L4_STATE_HEALTHY;
                self.affected_onu_mask = 0;
            }

            if !tbl.gem_allowed(inp.hw_gem) {
                *out = FerroFttrL4GemDecision {
                    resolved_gem: 0,
                    action: FERRO_FTTR_L4_ACT_DROP_DISALLOWED_GEM,
                    fsm_state: self.state,
                    request_hook_resync: 0,
                    cooldown_active: if cooldown_active { 1 } else { 0 },
                    drop_healthy_onus: 0,
                    _pad: 0,
                    escalation_count: self.escalation_count,
                    affected_onu_mask: self.affected_onu_mask,
                };
                return;
            }

            *out = FerroFttrL4GemDecision {
                resolved_gem: inp.hw_gem,
                action: FERRO_FTTR_L4_ACT_DELIVER_DIRECT,
                fsm_state: self.state,
                request_hook_resync: 0,
                cooldown_active: if cooldown_active { 1 } else { 0 },
                drop_healthy_onus: 0,
                _pad: 0,
                escalation_count: self.escalation_count,
                affected_onu_mask: self.affected_onu_mask,
            };
            return;
        }

        // Non-IPv4/IPv6 frame without HW GEM: leave on normal eth0 path without faulting.
        let is_l3_ip = inp.eth_proto == ETH_P_IP || inp.eth_proto == ETH_P_IPV6;
        if !is_l3_ip || !is_valid_ether_addr(&inp.sa) {
            self.fallback_eth0_count = self.fallback_eth0_count.saturating_add(1);
            *out = FerroFttrL4GemDecision {
                resolved_gem: 0,
                action: FERRO_FTTR_L4_ACT_FALLBACK_ETH0,
                fsm_state: self.state,
                request_hook_resync: 0,
                cooldown_active: if cooldown_active { 1 } else { 0 },
                drop_healthy_onus: 0,
                _pad: 0,
                escalation_count: self.escalation_count,
                affected_onu_mask: self.affected_onu_mask,
            };
            return;
        }

        // L4-parsed IPv4/IPv6 frame with overwritten/missing metadata GEM (`751`).
        let mut recovered_gem = 0u16;
        let mut action = FERRO_FTTR_L4_ACT_FALLBACK_ETH0;

        if inp.sa_fdb_fresh != 0 && is_valid_unicast_gem(inp.sa_fdb_gem) {
            recovered_gem = inp.sa_fdb_gem;
            action = FERRO_FTTR_L4_ACT_RECOVERED_SA_FDB;
        } else if inp.da_is_unicast != 0 && inp.da_is_fttr_or_bridge_local != 0 {
            if let Some(sole_gem) = tbl.sole_active_unicast_gem() {
                recovered_gem = sole_gem;
                action = FERRO_FTTR_L4_ACT_RECOVERED_SINGLE_ONU;
            }
        }

        // Only count as an FTTR L4 GEM fault when we actually matched a subscriber
        // path; ordinary WAN frames (unknown SA, DA = eth0) pass cleanly to eth0.
        if recovered_gem == 0 {
            self.fallback_eth0_count = self.fallback_eth0_count.saturating_add(1);
            *out = FerroFttrL4GemDecision {
                resolved_gem: 0,
                action: FERRO_FTTR_L4_ACT_FALLBACK_ETH0,
                fsm_state: self.state,
                request_hook_resync: 0,
                cooldown_active: if cooldown_active { 1 } else { 0 },
                drop_healthy_onus: 0,
                _pad: 0,
                escalation_count: self.escalation_count,
                affected_onu_mask: self.affected_onu_mask,
            };
            return;
        }

        if !tbl.gem_allowed(recovered_gem) {
            *out = FerroFttrL4GemDecision {
                resolved_gem: 0,
                action: FERRO_FTTR_L4_ACT_DROP_DISALLOWED_GEM,
                fsm_state: self.state,
                request_hook_resync: 0,
                cooldown_active: if cooldown_active { 1 } else { 0 },
                drop_healthy_onus: 0,
                _pad: 0,
                escalation_count: self.escalation_count,
                affected_onu_mask: self.affected_onu_mask,
            };
            return;
        }

        // Fault observed on a valid subscriber ONU -> track bounded non-destructive FSM.
        self.fault_count = self.fault_count.saturating_add(1);
        self.healthy_streak = 0;
        self.consecutive_faults = self.consecutive_faults.saturating_add(1);
        if let Some(onu_idx) = gem_to_onu_idx(recovered_gem) {
            self.affected_onu_mask |= 1u32 << (onu_idx as u32);
        }
        if action == FERRO_FTTR_L4_ACT_RECOVERED_SA_FDB {
            self.recovered_sa_count = self.recovered_sa_count.saturating_add(1);
        } else {
            self.recovered_single_onu_count = self.recovered_single_onu_count.saturating_add(1);
        }

        if self.state == FERRO_FTTR_L4_STATE_HEALTHY {
            self.state = FERRO_FTTR_L4_STATE_RECOVERING;
        }

        let mut request_hook_resync = 0u8;
        if self.consecutive_faults >= self.fault_burst_threshold {
            if !cooldown_active && self.escalation_count < self.max_escalations {
                self.escalation_count = self.escalation_count.saturating_add(1);
                self.last_escalation_ms = inp.now_ms;
                self.consecutive_faults = 0;
                cooldown_active = true;
                request_hook_resync = 1;
                self.state = if self.escalation_count >= self.max_escalations {
                    FERRO_FTTR_L4_STATE_ESCALATED
                } else {
                    FERRO_FTTR_L4_STATE_COOLDOWN
                };
            } else if cooldown_active && self.state != FERRO_FTTR_L4_STATE_ESCALATED {
                self.state = FERRO_FTTR_L4_STATE_COOLDOWN;
            }
        }

        *out = FerroFttrL4GemDecision {
            resolved_gem: recovered_gem,
            action,
            fsm_state: self.state,
            request_hook_resync,
            cooldown_active: if cooldown_active { 1 } else { 0 },
            drop_healthy_onus: 0,
            _pad: 0,
            escalation_count: self.escalation_count,
            affected_onu_mask: self.affected_onu_mask,
        };
    }
}
