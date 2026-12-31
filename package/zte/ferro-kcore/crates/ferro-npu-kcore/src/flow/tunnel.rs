// SPDX-License-Identifier: GPL-2.0-only
//! Zone-G hardware tunnel peer table & compaction (Patches 773/786), 32-slot
//! WANID profile sharing, 4-zone PPU IRAM address budget guard (Patch 737/741/786),
//! and `zx_sec_udp` (Patch 785) RFC 6479 1024-bit sliding anti-replay window +
//! outer L2/VLAN/PPPoE/UDP truncated-length parser.

use super::errno::{EINVAL, ENOENT, ENOSPC, EOPNOTSUPP, OK};
use super::hash_prim::chacha_qr_mask16;

// ==================== Protocol & WANID Constants ====================

pub const IPPROTO_IPIP: u8 = 4;
pub const IPPROTO_UDP: u8 = 17;
pub const IPPROTO_IPV6: u8 = 41;
pub const IPPROTO_GRE: u8 = 47;

pub const ETH_P_IP: u16 = 0x0800;
pub const ETH_P_8021Q: u16 = 0x8100;
pub const ETH_P_IPV6: u16 = 0x86dd;
pub const ETH_P_PPP_SES: u16 = 0x8864;
pub const ETH_P_8021AD: u16 = 0x88a8;

pub const PPP_IP: u16 = 0x0021;
pub const PPP_IPV6: u16 = 0x0057;

pub const WANID_COUNT: usize = 32;
pub const WANID_DOWNSTREAM_BASE: usize = 16;
pub const WANID_L3_MTU_DEFAULT: u16 = 1500;

pub const WANID_PPPOE_NONE: u8 = 0;
pub const WANID_PPPOE_PUSH: u8 = 1;
pub const WANID_PPPOE_POP: u8 = 2;

pub const WANID_4IN6_NONE: u8 = 0;
pub const WANID_4IN6_ENCAP: u8 = 1;
pub const WANID_4IN6_DECAP: u8 = 2;

pub const WANID_UDP_TUN_NONE: u8 = 0;
pub const WANID_UDP_TUN_ENCAP: u8 = 1;
pub const WANID_UDP_TUN_DECAP: u8 = 2;

pub const WANID_UDP_F_GUE: u8 = 1 << 0;
pub const WANID_UDP_F_SPORT: u8 = 1 << 1;
pub const WANID_UDP_F_IPV6_IN: u8 = 1 << 2;
pub const WANID_UDP_F_GRE: u8 = 1 << 3;
pub const WANID_UDP_F_RAW_IP: u8 = 1 << 4;

pub const WANID_USER_SNAT: u8 = 1 << 0;
pub const WANID_USER_SNAT6: u8 = 1 << 1;
pub const WANID_USER_DNAT6: u8 = 1 << 2;
pub const WANID_USER_4IN6: u8 = 1 << 3;
pub const WANID_USER_UDP_TUN: u8 = 1 << 4;
pub const WANID_NAT_MASK: u8 = WANID_USER_SNAT
    | WANID_USER_SNAT6
    | WANID_USER_DNAT6
    | WANID_USER_4IN6
    | WANID_USER_UDP_TUN;

pub const UDP_TUN_MAX_PEERS_BASE: usize = 4;
pub const UDP_TUN_MAX_PEERS_EXT: usize = 8;
pub const UDP_TUN_PEER_BASE_IDX: u32 = 16;

// ==================== 4-Zone PPU IRAM Address Budget Guard ====================

/// Zone G (`5272..8192`): `< 8192` CBR-reachable extension space (Patches 737/773/786).
pub const PPU_ZONE_G_START: u32 = 5_272;
pub const PPU_CBR_TARGET_LIMIT: u32 = 8_192;
/// Zone E1 (`8192..10800`): common `>= 8192` zero-self-CBR extension modules.
pub const PPU_ZONE_E1_START: u32 = 8_192;
pub const PPU_ZONE_E1_END: u32 = 10_800;
/// Zone E2a (`10800..11800`): SQM / FTTR / RSS body modules.
pub const PPU_ZONE_E2A_START: u32 = 10_800;
pub const PPU_ZONE_E2A_END: u32 = 11_800;
/// Zone E2b (`11800..12208`): tunnel classification / dport modules before OEM tail.
pub const PPU_ZONE_E2B_START: u32 = 11_800;
pub const PPU_ZONE_E2B_END: u32 = 12_208;

/// Verified Zone-G PC placements from Patches 773 & 786.
pub const PPU_UDP_TUN_PC: u32 = 5_748;
pub const PPU_UDP_TUN_WORDS: u32 = 160;
pub const PPU_EXT_TUN_PC: u32 = 5_908;
pub const PPU_EXT_TUN_WORDS: u32 = 224;
pub const PPU_GOLDEN_RESERVE_PC: u32 = 6_132;

#[repr(u8)]
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum PpuIramZone {
    ZoneG = 0,
    ZoneE1 = 1,
    ZoneE2a = 2,
    ZoneE2b = 3,
}

impl PpuIramZone {
    #[inline]
    pub const fn bounds(self) -> (u32, u32) {
        match self {
            Self::ZoneG => (PPU_ZONE_G_START, PPU_CBR_TARGET_LIMIT),
            Self::ZoneE1 => (PPU_ZONE_E1_START, PPU_ZONE_E1_END),
            Self::ZoneE2a => (PPU_ZONE_E2A_START, PPU_ZONE_E2A_END),
            Self::ZoneE2b => (PPU_ZONE_E2B_START, PPU_ZONE_E2B_END),
        }
    }
}

/// 4-zone PPU IRAM address budget guard enforcing 4-word hash-block alignment,
/// strict non-overlap, and Zone-G `< 8192` CBR target reachability.
#[repr(C)]
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct PpuIramBudget {
    cursors: [u32; 4],
}

impl PpuIramBudget {
    pub const fn new() -> Self {
        Self {
            cursors: [
                PPU_ZONE_G_START,
                PPU_ZONE_E1_START,
                PPU_ZONE_E2A_START,
                PPU_ZONE_E2B_START,
            ],
        }
    }

    #[inline]
    pub const fn cursor(&self, zone: PpuIramZone) -> u32 {
        self.cursors[zone as usize]
    }

    #[inline]
    pub const fn remaining(&self, zone: PpuIramZone) -> u32 {
        let (_, end) = zone.bounds();
        end.saturating_sub(self.cursors[zone as usize])
    }

    /// Validates that `[pc, pc + words)` is 4-word aligned, non-empty,
    /// overflow-free, and fits strictly inside `zone` (and `< 8192` for Zone G).
    pub const fn validate_region(zone: PpuIramZone, pc: u32, words: u32) -> i32 {
        if words == 0 || (pc & 3) != 0 || (words & 3) != 0 {
            return EINVAL;
        }
        let Some(end_pc) = pc.checked_add(words) else {
            return EINVAL;
        };
        let (start, limit) = zone.bounds();
        if pc < start || end_pc > limit {
            return ENOSPC;
        }
        if (zone as u8) == (PpuIramZone::ZoneG as u8) && end_pc > PPU_CBR_TARGET_LIMIT {
            return ENOSPC;
        }
        OK
    }

    /// Reserves `words` sequentially from `zone`'s bump cursor, returning the
    /// assigned 4-word-aligned base PC.
    pub fn alloc(&mut self, zone: PpuIramZone, words: u32) -> Result<u32, i32> {
        let pc = self.cursors[zone as usize];
        let rc = Self::validate_region(zone, pc, words);
        if rc != OK {
            return Err(rc);
        }
        self.cursors[zone as usize] = pc + words;
        Ok(pc)
    }

    /// Reserves an explicit `[pc, pc + words)` range if it does not overlap
    /// already-allocated space (`pc >= cursor`), advancing the zone cursor.
    pub fn reserve_at(&mut self, zone: PpuIramZone, pc: u32, words: u32) -> i32 {
        let rc = Self::validate_region(zone, pc, words);
        if rc != OK {
            return rc;
        }
        let idx = zone as usize;
        if pc < self.cursors[idx] {
            return ENOSPC;
        }
        self.cursors[idx] = pc + words;
        OK
    }
}

// ==================== Zone-G Tunnel Peer Table & Compaction (Patches 773/786) ====================

/// Supported Zone-G and 4in6 hardware tunnel kinds.
#[repr(u8)]
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum ZoneGTunnelKind {
    None = 0,
    FourInSix = 1,
    FouV4 = 2,
    GueV4 = 3,
    IpIp = 4,
    SixInFour = 5,
    GreV4 = 6,
    FouV6 = 7,
    GueV6 = 8,
}

/// Identifies one decap peer in SDT 0x2a[16..23].
#[repr(C)]
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct ZoneGPeerKey {
    pub sip: u32,
    pub hdr: u32,
    pub sport: u16,
    pub dport: u16,
    pub hlen: u8,
    pub flags: u8,
    pub proto: u8,
    pub _pad: u8,
}

/// One refcounted Zone-G decap peer slot.
#[repr(C)]
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct ZoneGPeerEntry {
    pub key: ZoneGPeerKey,
    pub users: u32,
}

impl ZoneGPeerEntry {
    pub const EMPTY: Self = Self {
        key: ZoneGPeerKey {
            sip: 0,
            hdr: 0,
            sport: 0,
            dport: 0,
            hlen: 0,
            flags: 0,
            proto: 0,
            _pad: 0,
        },
        users: 0,
    };
}

/// Zone-G decap peer table managing 4 slots (`zfp_udp_tun`, Patch 773) or
/// 8 slots (`zfp_ext_tun`, Patch 786) with refcounting and contiguous
/// compaction for SDT `0x2a[16..16+max_peers]`.
#[repr(C)]
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct ZoneGPeerTable {
    entries: [ZoneGPeerEntry; UDP_TUN_MAX_PEERS_EXT],
    ext_active: bool,
    _pad: [u8; 3],
    active_peers: u32,
}

impl ZoneGPeerTable {
    pub const fn new(ext_active: bool) -> Self {
        Self {
            entries: [ZoneGPeerEntry::EMPTY; UDP_TUN_MAX_PEERS_EXT],
            ext_active,
            _pad: [0; 3],
            active_peers: 0,
        }
    }

    #[inline]
    pub const fn max_peers(&self) -> usize {
        if self.ext_active {
            UDP_TUN_MAX_PEERS_EXT
        } else {
            UDP_TUN_MAX_PEERS_BASE
        }
    }

    #[inline]
    pub const fn ext_active(&self) -> bool {
        self.ext_active
    }

    #[inline]
    pub const fn active_peers(&self) -> u32 {
        self.active_peers
    }

    #[inline]
    pub fn entry(&self, idx: usize) -> Option<&ZoneGPeerEntry> {
        if idx >= self.max_peers() {
            return None;
        }
        self.entries.get(idx)
    }

    /// Acquires (increments refcount or allocates) a Zone-G decap peer slot.
    /// Returns `Ok((slot_idx, needs_hw_sync))`.
    pub fn get_peer(&mut self, key: &ZoneGPeerKey) -> Result<(u8, bool), i32> {
        let max = self.max_peers();
        let mut free_idx = max;
        let mut i = 0usize;
        while i < max {
            if let Some(e) = self.entries.get_mut(i) {
                if e.users == 0 {
                    if free_idx == max {
                        free_idx = i;
                    }
                } else if e.key == *key {
                    e.users = e.users.saturating_add(1);
                    return Ok((i as u8, false));
                }
            }
            i += 1;
        }
        if free_idx == max {
            return Err(ENOSPC);
        }
        if let Some(e) = self.entries.get_mut(free_idx) {
            e.key = *key;
            e.users = 1;
            self.active_peers = self.active_peers.saturating_add(1);
            return Ok((free_idx as u8, true));
        }
        Err(EINVAL)
    }

    /// Releases a reference to `key`. Returns `Ok(true)` when refcount drops
    /// to zero and SDT 0x2a compaction sync is required, `Ok(false)` when
    /// still referenced, or `Err(ENOENT)` if unknown/already freed.
    pub fn put_peer(&mut self, key: &ZoneGPeerKey) -> Result<bool, i32> {
        let max = self.max_peers();
        let mut i = 0usize;
        while i < max {
            if let Some(e) = self.entries.get_mut(i) {
                if e.users > 0 && e.key == *key {
                    e.users -= 1;
                    if e.users == 0 {
                        *e = ZoneGPeerEntry::EMPTY;
                        self.active_peers = self.active_peers.saturating_sub(1);
                        return Ok(true);
                    }
                    return Ok(false);
                }
            }
            i += 1;
        }
        Err(ENOENT)
    }

    /// Compacts all active peers contiguously into `out_rows[0..active]` and
    /// zeroes `out_rows[active..max_peers]`, setting `BIT(31)` (valid) and
    /// `BIT(30)` (continuation flag while `slot + 1 < active`), bit-exact with
    /// `zx279133_udp_tun_peers_sync_locked()` (Patches 773 & 786).
    ///
    /// Returns the number of active compacted rows.
    pub fn encode_compacted_sdt2a(&self, out_rows: &mut [[u32; 4]; UDP_TUN_MAX_PEERS_EXT]) -> u32 {
        let max = self.max_peers();
        let mut active = 0u32;
        let mut i = 0usize;
        while i < max {
            if let Some(e) = self.entries.get(i) {
                if e.users > 0 {
                    active += 1;
                }
            }
            i += 1;
        }

        let mut slot = 0u32;
        let mut i = 0usize;
        while i < max {
            if let Some(e) = self.entries.get(i) {
                if e.users > 0 {
                    let k = &e.key;
                    let mut flags: u32 = if self.ext_active {
                        (1u32 << 31) | ((k.proto as u32) << 16) | ((k.hlen as u32) << 8)
                    } else {
                        (1u32 << 31) | ((k.hlen as u32) << 8)
                    };
                    if slot + 1 < active {
                        flags |= 1u32 << 30;
                    }
                    if self.ext_active {
                        if k.proto == IPPROTO_UDP {
                            flags |= 1u32 << 4;
                            if (k.flags & WANID_UDP_F_GUE) != 0 {
                                flags |= 1u32 << 1;
                            }
                            if (k.flags & WANID_UDP_F_SPORT) != 0 {
                                flags |= 1u32 << 0;
                            }
                        } else if k.proto == IPPROTO_GRE {
                            flags |= 1u32 << 3;
                        }
                        if (k.flags & WANID_UDP_F_IPV6_IN) != 0 {
                            flags |= 1u32 << 2;
                        }
                    } else {
                        if (k.flags & WANID_UDP_F_GUE) != 0 {
                            flags |= 1u32 << 1;
                        }
                        if (k.flags & WANID_UDP_F_SPORT) != 0 {
                            flags |= 1u32 << 0;
                        }
                    }

                    // SMMU0 words[3..0] map to PPU r48..r51 on se_dir002 SDT 0x2a.
                    let row = [
                        flags,
                        k.hdr,
                        if k.proto == IPPROTO_UDP {
                            ((k.sport as u32) << 16) | (k.dport as u32)
                        } else {
                            0
                        },
                        k.sip,
                    ];
                    if let Some(dst) = out_rows.get_mut(slot as usize) {
                        *dst = row;
                    }
                    slot += 1;
                }
            }
            i += 1;
        }

        while (slot as usize) < max {
            if let Some(dst) = out_rows.get_mut(slot as usize) {
                *dst = [0; 4];
            }
            slot += 1;
        }
        active
    }
}

/// Computes single-cycle RFC 1624 outer IPv4 header base checksum
/// (`zx279133_udp_tun_ip4_base_csum()`, Patches 773 & 786).
#[inline]
pub const fn ip4_outer_base_csum(tos: u8, ttl: u8, proto: u8, sip: u32, dip: u32) -> u16 {
    let mut sum: u32 = (0x4500u32 | (tos as u32))
        + (((ttl as u32) << 8) | (proto as u32))
        + (sip >> 16)
        + (sip & 0xffff)
        + (dip >> 16)
        + (dip & 0xffff);
    while (sum >> 16) != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    (!sum & 0xffff) as u16
}

// ==================== WANID 32-Slot Profile Sharing (Patches 773/786) ====================

/// WANID sharing profile (`struct zx279133_wanid_profile`, Patches 773 & 786).
#[repr(C)]
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct WanidProfile {
    pub mac: [u8; 6],
    pub mtu: u16,
    pub sid: u16,
    pub tun_udp_sport: u16,
    pub tun_udp_dport: u16,
    pub pppoe: u8,
    pub tun_4in6: u8,
    pub tun_udp: u8,
    pub tun_udp_hlen: u8,
    pub tun_udp_ttl: u8,
    pub tun_udp_tos: u8,
    pub tun_udp_flags: u8,
    pub tun_udp_proto: u8,
    pub nat_users: u8,
    pub _pad: u8,
    pub sip: u32,
    pub tun_udp_sip: u32,
    pub tun_udp_dip: u32,
    pub tun_udp_hdr: u32,
    pub snat6: [u32; 4],
    pub dnat6: [u32; 4],
    pub sipv6: [u32; 4],
    pub dipv6: [u32; 4],
    pub hl_words: [u32; 2],
}

impl WanidProfile {
    pub const EMPTY: Self = Self {
        mac: [0; 6],
        mtu: 0,
        sid: 0,
        tun_udp_sport: 0,
        tun_udp_dport: 0,
        pppoe: 0,
        tun_4in6: 0,
        tun_udp: 0,
        tun_udp_hlen: 0,
        tun_udp_ttl: 0,
        tun_udp_tos: 0,
        tun_udp_flags: 0,
        tun_udp_proto: 0,
        nat_users: 0,
        _pad: 0,
        sip: 0,
        tun_udp_sip: 0,
        tun_udp_dip: 0,
        tun_udp_hdr: 0,
        snat6: [0; 4],
        dnat6: [0; 4],
        sipv6: [0; 4],
        dipv6: [0; 4],
        hl_words: [0; 2],
    };

    /// Resolves effective outer IPv4 protocol (`zx279133_udp_tun_outer_proto()`, Patch 786).
    #[inline]
    pub const fn resolved_outer_proto(&self) -> u8 {
        if self.tun_udp_proto != 0 {
            return self.tun_udp_proto;
        }
        if (self.tun_udp_flags & WANID_UDP_F_GRE) != 0 {
            return IPPROTO_GRE;
        }
        if (self.tun_udp_flags & WANID_UDP_F_RAW_IP) != 0 {
            return if (self.tun_udp_flags & WANID_UDP_F_IPV6_IN) != 0 {
                IPPROTO_IPV6
            } else {
                IPPROTO_IPIP
            };
        }
        IPPROTO_UDP
    }

    /// Effective NAT feature mask including implicit SNAT when `sip != 0`.
    #[inline]
    pub const fn effective_nat_mask(&self) -> u8 {
        self.nat_users | if self.sip != 0 { WANID_USER_SNAT } else { 0 }
    }

    /// Derives the decap peer key for Zone-G SDT 0x2a lookup.
    #[inline]
    pub const fn to_zoneg_peer_key(&self) -> ZoneGPeerKey {
        ZoneGPeerKey {
            sip: self.tun_udp_sip,
            hdr: self.tun_udp_hdr,
            sport: self.tun_udp_sport,
            dport: self.tun_udp_dport,
            hlen: self.tun_udp_hlen,
            flags: self.tun_udp_flags,
            proto: self.resolved_outer_proto(),
            _pad: 0,
        }
    }
}

/// Validates a [`WanidProfile`] against Patch 773/786 silicon constraints
/// (direction, protocol/hlen pairing, stateless-only GRE, mutual exclusions).
pub const fn validate_wanid_profile(
    p: &WanidProfile,
    downstream: bool,
    ext_tun_active: bool,
) -> i32 {
    let nat = p.effective_nat_mask();
    if p.pppoe > 3
        || p.tun_4in6 > WANID_4IN6_DECAP
        || p.tun_udp > WANID_UDP_TUN_DECAP
        || (p.tun_4in6 != 0 && p.tun_udp != 0)
        || (nat & !WANID_NAT_MASK) != 0
        || ((nat & WANID_USER_SNAT) != 0 && (p.sip == 0 || downstream))
        || ((p.tun_4in6 != 0) != ((nat & WANID_USER_4IN6) != 0))
        || ((p.tun_udp != 0) != ((nat & WANID_USER_UDP_TUN) != 0))
        || ((nat & (WANID_USER_4IN6 | WANID_USER_UDP_TUN)) != 0
            && (nat & (WANID_USER_SNAT6 | WANID_USER_DNAT6)) != 0)
        || (p.tun_4in6 == WANID_4IN6_ENCAP && downstream)
        || (p.tun_4in6 == WANID_4IN6_DECAP && !downstream)
        || (p.tun_udp == WANID_UDP_TUN_ENCAP && downstream)
        || (p.tun_udp == WANID_UDP_TUN_DECAP && !downstream)
    {
        return EINVAL;
    }

    if p.tun_udp != 0 {
        let proto = p.resolved_outer_proto();
        let v6_in = (p.tun_udp_flags & WANID_UDP_F_IPV6_IN) != 0;
        let need_ext = proto != IPPROTO_UDP || v6_in;
        if need_ext && !ext_tun_active {
            return EOPNOTSUPP;
        }
        match proto {
            IPPROTO_IPIP => {
                if v6_in || p.tun_udp_hlen != 20 {
                    return EINVAL;
                }
            }
            IPPROTO_IPV6 => {
                if !v6_in || p.tun_udp_hlen != 20 {
                    return EINVAL;
                }
            }
            IPPROTO_GRE => {
                let want_hdr = if v6_in {
                    ETH_P_IPV6 as u32
                } else {
                    ETH_P_IP as u32
                };
                if (p.tun_udp_flags & WANID_UDP_F_GRE) == 0
                    || p.tun_udp_hlen != 24
                    || p.tun_udp_hdr != want_hdr
                {
                    return EINVAL;
                }
            }
            IPPROTO_UDP => {
                if p.tun_udp_hlen != 28 && p.tun_udp_hlen != 32 {
                    return EINVAL;
                }
                if p.tun_udp_sport == 0 || p.tun_udp_dport == 0 {
                    return EINVAL;
                }
            }
            _ => return EINVAL,
        }
    }

    OK
}

/// Caller-owned WANID hardware slot state (32 slots total: `0..16` upstream,
/// `16..32` downstream).
#[repr(C)]
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct WanidSlot {
    pub profile: WanidProfile,
    pub users: u32,
    pub snat_users: u32,
    pub snat6_users: u32,
    pub dnat6_users: u32,
    pub tun4in6_users: u32,
    pub tun_udp_users: u32,
    pub udp_peer_held: bool,
    pub _pad: [u8; 3],
}

impl WanidSlot {
    pub const EMPTY: Self = Self {
        profile: WanidProfile::EMPTY,
        users: 0,
        snat_users: 0,
        snat6_users: 0,
        dnat6_users: 0,
        tun4in6_users: 0,
        tun_udp_users: 0,
        udp_peer_held: false,
        _pad: [0; 3],
    };

    fn compatible_with(&self, p: &WanidProfile, nat: u8) -> bool {
        if (nat & WANID_USER_SNAT6) != 0 && self.snat6_users > 0 && self.profile.snat6 != p.snat6 {
            return false;
        }
        if (nat & WANID_USER_DNAT6) != 0 && self.dnat6_users > 0 && self.profile.dnat6 != p.dnat6 {
            return false;
        }
        if (nat & WANID_USER_4IN6) != 0
            && (self.snat6_users > 0
                || self.dnat6_users > 0
                || (self.tun4in6_users > 0
                    && (self.profile.tun_4in6 != p.tun_4in6
                        || self.profile.sipv6 != p.sipv6
                        || self.profile.dipv6 != p.dipv6
                        || self.profile.hl_words != p.hl_words)))
        {
            return false;
        }
        if (nat & WANID_USER_UDP_TUN) != 0
            && (self.tun4in6_users > 0
                || self.snat6_users > 0
                || self.dnat6_users > 0
                || (self.tun_udp_users > 0
                    && (self.profile.tun_udp != p.tun_udp
                        || self.profile.tun_udp_hlen != p.tun_udp_hlen
                        || self.profile.tun_udp_sip != p.tun_udp_sip
                        || self.profile.tun_udp_dip != p.tun_udp_dip
                        || self.profile.tun_udp_sport != p.tun_udp_sport
                        || self.profile.tun_udp_dport != p.tun_udp_dport
                        || self.profile.tun_udp_ttl != p.tun_udp_ttl
                        || self.profile.tun_udp_tos != p.tun_udp_tos
                        || self.profile.tun_udp_hdr != p.tun_udp_hdr
                        || self.profile.tun_udp_flags != p.tun_udp_flags
                        || self.profile.resolved_outer_proto() != p.resolved_outer_proto())))
        {
            return false;
        }
        if (nat & (WANID_USER_4IN6 | WANID_USER_SNAT6 | WANID_USER_DNAT6)) != 0
            && self.tun_udp_users > 0
        {
            return false;
        }

        let slot_mtu = if self.profile.mtu != 0 {
            self.profile.mtu
        } else {
            WANID_L3_MTU_DEFAULT
        };
        let req_mtu = if p.mtu != 0 {
            p.mtu
        } else {
            WANID_L3_MTU_DEFAULT
        };

        self.profile.mac == p.mac
            && slot_mtu == req_mtu
            && self.profile.pppoe == p.pppoe
            && self.profile.tun_4in6 == p.tun_4in6
            && self.profile.tun_udp == p.tun_udp
            && self.profile.sid == p.sid
            && (((nat & WANID_USER_SNAT) != 0) == (self.snat_users > 0))
            && ((nat & WANID_USER_SNAT) == 0 || self.profile.sip == p.sip)
    }
}

/// Caller-owned 32-slot WANID allocator supporting flow profile sharing and
/// per-feature refcounting (`0..16` upstream, `16..32` downstream).
pub struct WanidTable<'a> {
    slots: &'a mut [WanidSlot],
}

impl<'a> WanidTable<'a> {
    pub fn new(slots: &'a mut [WanidSlot]) -> Result<Self, i32> {
        if slots.len() < WANID_COUNT {
            return Err(EINVAL);
        }
        Ok(Self { slots })
    }

    pub fn slot(&self, wanid: u8) -> Option<&WanidSlot> {
        if (wanid as usize) >= WANID_COUNT {
            return None;
        }
        self.slots.get(wanid as usize)
    }

    /// Acquires or shares a WANID slot. Returns `Ok((wanid, is_newly_allocated))`.
    pub fn acquire(
        &mut self,
        profile: &WanidProfile,
        downstream: bool,
        ext_tun_active: bool,
    ) -> Result<(u8, bool), i32> {
        let rc = validate_wanid_profile(profile, downstream, ext_tun_active);
        if rc != OK {
            return Err(rc);
        }

        let nat = profile.effective_nat_mask();
        let first = if downstream { WANID_DOWNSTREAM_BASE } else { 0 };
        let end = first + WANID_DOWNSTREAM_BASE;

        let mut free_idx = end;
        let mut i = first;
        while i < end {
            if let Some(slot) = self.slots.get_mut(i) {
                if slot.users == 0 {
                    if free_idx == end {
                        free_idx = i;
                    }
                } else if slot.compatible_with(profile, nat) {
                    slot.users = slot.users.saturating_add(1);
                    if (nat & WANID_USER_SNAT) != 0 {
                        slot.snat_users = slot.snat_users.saturating_add(1);
                    }
                    if (nat & WANID_USER_SNAT6) != 0 {
                        slot.snat6_users = slot.snat6_users.saturating_add(1);
                    }
                    if (nat & WANID_USER_DNAT6) != 0 {
                        slot.dnat6_users = slot.dnat6_users.saturating_add(1);
                    }
                    if (nat & WANID_USER_4IN6) != 0 {
                        slot.tun4in6_users = slot.tun4in6_users.saturating_add(1);
                    }
                    if (nat & WANID_USER_UDP_TUN) != 0 {
                        slot.tun_udp_users = slot.tun_udp_users.saturating_add(1);
                    }
                    slot.profile.nat_users |= nat;
                    return Ok((i as u8, false));
                }
            }
            i += 1;
        }

        if free_idx == end {
            return Err(ENOSPC);
        }

        if let Some(slot) = self.slots.get_mut(free_idx) {
            slot.profile = *profile;
            slot.profile.nat_users = nat;
            slot.users = 1;
            slot.snat_users = if (nat & WANID_USER_SNAT) != 0 { 1 } else { 0 };
            slot.snat6_users = if (nat & WANID_USER_SNAT6) != 0 { 1 } else { 0 };
            slot.dnat6_users = if (nat & WANID_USER_DNAT6) != 0 { 1 } else { 0 };
            slot.tun4in6_users = if (nat & WANID_USER_4IN6) != 0 { 1 } else { 0 };
            slot.tun_udp_users = if (nat & WANID_USER_UDP_TUN) != 0 { 1 } else { 0 };
            slot.udp_peer_held = profile.tun_udp == WANID_UDP_TUN_DECAP;
            slot._pad = [0; 3];
            return Ok((free_idx as u8, true));
        }

        Err(EINVAL)
    }

    /// Releases one flow reference from `wanid`. Returns `Ok(true)` when the
    /// slot's last user left and hardware SDT 0x02/0x29/0x2a restore is due,
    /// `Ok(false)` when still shared, or `Err(ENOENT)`/`Err(EINVAL)` on error.
    pub fn release(&mut self, wanid: u8, nat_users: u8) -> Result<bool, i32> {
        if (wanid as usize) >= WANID_COUNT {
            return Err(EINVAL);
        }
        let Some(slot) = self.slots.get_mut(wanid as usize) else {
            return Err(EINVAL);
        };
        if slot.users == 0 {
            return Err(ENOENT);
        }
        if ((nat_users & WANID_USER_SNAT) != 0 && slot.snat_users == 0)
            || ((nat_users & WANID_USER_SNAT6) != 0 && slot.snat6_users == 0)
            || ((nat_users & WANID_USER_DNAT6) != 0 && slot.dnat6_users == 0)
            || ((nat_users & WANID_USER_4IN6) != 0 && slot.tun4in6_users == 0)
            || ((nat_users & WANID_USER_UDP_TUN) != 0 && slot.tun_udp_users == 0)
        {
            return Err(EINVAL);
        }

        if (nat_users & WANID_USER_SNAT) != 0 {
            slot.snat_users -= 1;
            if slot.snat_users == 0 {
                slot.profile.nat_users &= !WANID_USER_SNAT;
            }
        }
        if (nat_users & WANID_USER_SNAT6) != 0 {
            slot.snat6_users -= 1;
            if slot.snat6_users == 0 {
                slot.profile.nat_users &= !WANID_USER_SNAT6;
            }
        }
        if (nat_users & WANID_USER_DNAT6) != 0 {
            slot.dnat6_users -= 1;
            if slot.dnat6_users == 0 {
                slot.profile.nat_users &= !WANID_USER_DNAT6;
            }
        }
        if (nat_users & WANID_USER_4IN6) != 0 {
            slot.tun4in6_users -= 1;
            if slot.tun4in6_users == 0 {
                slot.profile.nat_users &= !WANID_USER_4IN6;
            }
        }
        if (nat_users & WANID_USER_UDP_TUN) != 0 {
            slot.tun_udp_users -= 1;
            if slot.tun_udp_users == 0 {
                slot.profile.nat_users &= !WANID_USER_UDP_TUN;
            }
        }

        slot.users -= 1;
        if slot.users == 0 {
            *slot = WanidSlot::EMPTY;
            return Ok(true);
        }
        Ok(false)
    }
}

// ==================== zx_sec_udp RFC 6479 1024-Bit Anti-Replay & Parser (Patch 785) ====================

pub const SEC_UDP_HDR_LEN: usize = 16;
pub const SEC_UDP_ICV_LEN: usize = 16;
pub const SEC_UDP_VER: u8 = 1;
pub const SEC_UDP_FLAG_OBFS: u8 = 1 << 0;
pub const SEC_UDP_FLAG_CTRL: u8 = 1 << 1;
pub const SEC_UDP_MAX_PAD: u8 = 63;
pub const SEC_UDP_PROTO_IPV4: u8 = 4;
pub const SEC_UDP_PROTO_IPV6: u8 = 41;
pub const SEC_UDP_PPPOE_HDR_LEN: usize = 8;

pub const SEC_UDP_PAYLOAD_OFF: u32 = 0x100;
pub const SEC_UDP_PAYLOAD_MAX: u32 = 0x600;
pub const SEC_UDP_TAIL_GUARD_OFF: u32 = 0x700;
pub const SEC_UDP_TAIL_GUARD_LEN: u32 = 0x040;
pub const SEC_UDP_DMA_ALIGN: u32 = 64;

pub const SEC_UDP_REPLAY_WIN: u64 = 1024;
const SEC_UDP_REPLAY_WORDS: usize = 16; // 16 * 64 = 1024 bits

/// RFC 6479 1024-bit sliding anti-replay window (`struct zx_sec_udp_replay`,
/// Patch 785).
///
/// Invariant:
/// - Bit `0` represents `seq_max`; bit `d` (`0..=1023`) represents `seq_max - d`.
/// - Call [`Self::check`] BEFORE BTTL SEC ICV verification (strictly read-only:
///   forged packets NEVER shift `seq_max` or set bits).
/// - Call [`Self::commit`] ONLY AFTER `ZX_PD_STATUS_OK` (ICV verified).
#[repr(C)]
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct SecUdpReplayWindow {
    seq_max: u64,
    bitmap: [u64; SEC_UDP_REPLAY_WORDS],
}

impl SecUdpReplayWindow {
    pub const fn new() -> Self {
        Self {
            seq_max: 0,
            bitmap: [0u64; SEC_UDP_REPLAY_WORDS],
        }
    }

    #[inline]
    pub fn reset(&mut self) {
        self.seq_max = 0;
        self.bitmap = [0u64; SEC_UDP_REPLAY_WORDS];
    }

    #[inline]
    pub const fn seq_max(&self) -> u64 {
        self.seq_max
    }

    /// Read-only pre-check executed BEFORE GCM ICV authentication.
    /// Rejects `seq == 0`, duplicates, and anything older than `seq_max - 1023`.
    #[inline]
    pub fn check(&self, seq: u64) -> bool {
        if seq == 0 {
            return false;
        }
        if seq > self.seq_max {
            return true;
        }
        let diff = self.seq_max - seq;
        if diff >= SEC_UDP_REPLAY_WIN {
            return false;
        }
        let w = (diff >> 6) as usize;
        let b = (diff & 63) as u32;
        match self.bitmap.get(w) {
            Some(&word) => ((word >> b) & 1) == 0,
            None => false,
        }
    }

    /// Shifts the 1024-bit bitmap left by `shift` bits (`1..1024`), dropping
    /// bits shifted past bit 1023.
    fn shift_left_bitmap(&mut self, shift: usize) {
        let word_shift = shift >> 6;
        let bit_shift = (shift & 63) as u32;

        if word_shift >= SEC_UDP_REPLAY_WORDS {
            self.bitmap = [0u64; SEC_UDP_REPLAY_WORDS];
            return;
        }

        let mut i = SEC_UDP_REPLAY_WORDS;
        while i > 0 {
            i -= 1;
            let val = if i >= word_shift {
                let src_hi = self.bitmap[i - word_shift];
                if bit_shift == 0 {
                    src_hi
                } else {
                    let lo_part = if i > word_shift {
                        self.bitmap[i - word_shift - 1] >> (64 - bit_shift)
                    } else {
                        0
                    };
                    (src_hi << bit_shift) | lo_part
                }
            } else {
                0
            };
            self.bitmap[i] = val;
        }
    }

    /// Commits `seq` into the 1024-bit window ONLY AFTER ICV authentication
    /// succeeds. Handles `> 1024` forward jumps cleanly without shifting UB.
    pub fn commit(&mut self, seq: u64) -> bool {
        if seq == 0 {
            return false;
        }
        if seq > self.seq_max {
            let shift = seq - self.seq_max;
            if self.seq_max == 0 || shift >= SEC_UDP_REPLAY_WIN {
                self.bitmap = [0u64; SEC_UDP_REPLAY_WORDS];
            } else {
                self.shift_left_bitmap(shift as usize);
            }
            self.bitmap[0] |= 1u64;
            self.seq_max = seq;
            return true;
        }

        let diff = self.seq_max - seq;
        if diff >= SEC_UDP_REPLAY_WIN {
            return false;
        }
        let w = (diff >> 6) as usize;
        let mask = 1u64 << ((diff & 63) as u32);
        let Some(word) = self.bitmap.get_mut(w) else {
            return false;
        };
        if (*word & mask) != 0 {
            return false;
        }
        *word |= mask;
        true
    }
}

/// Decoded 16-byte Ferro-SEC wire header (`struct zx_sec_udp_hdr_fields`, Patch 785).
#[repr(C)]
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct SecUdpHdrFields {
    pub ver: u8,
    pub flags: u8,
    pub key_id: u8,
    pub pad_len: u8,
    pub inner_proto: u8,
    pub _pad: [u8; 3],
    pub spi: u32,
    pub _pad2: u32,
    pub seq64: u64,
}

impl SecUdpHdrFields {
    pub fn encode(&self) -> [u8; SEC_UDP_HDR_LEN] {
        let mut out = [0u8; SEC_UDP_HDR_LEN];
        let w0: u32 = (((self.ver & 0x0f) as u32) << 28)
            | (((self.flags & 0x0f) as u32) << 24)
            | ((self.key_id as u32) << 16)
            | ((self.pad_len as u32) << 8)
            | (self.inner_proto as u32);
        out[0..4].copy_from_slice(&w0.to_be_bytes());
        out[4..8].copy_from_slice(&self.spi.to_be_bytes());
        out[8..16].copy_from_slice(&self.seq64.to_be_bytes());
        out
    }

    pub fn decode(raw: &[u8; SEC_UDP_HDR_LEN]) -> Self {
        let w0 = u32::from_be_bytes([raw[0], raw[1], raw[2], raw[3]]);
        let spi = u32::from_be_bytes([raw[4], raw[5], raw[6], raw[7]]);
        let seq64 = u64::from_be_bytes([
            raw[8], raw[9], raw[10], raw[11], raw[12], raw[13], raw[14], raw[15],
        ]);
        Self {
            ver: ((w0 >> 28) & 0x0f) as u8,
            flags: ((w0 >> 24) & 0x0f) as u8,
            key_id: ((w0 >> 16) & 0xff) as u8,
            pad_len: ((w0 >> 8) & 0xff) as u8,
            inner_proto: (w0 & 0xff) as u8,
            _pad: [0; 3],
            spi,
            _pad2: 0,
            seq64,
        }
    }
}

/// Obfuscates (or deobfuscates — XOR is symmetric) a 16-byte Ferro-SEC wire
/// header using `chacha_qr_mask16(hdr_mask_key, icv)` (Patch 785).
pub fn sec_udp_xor_hdr(
    hdr_mask_key: &[u8; 16],
    icv: &[u8; SEC_UDP_ICV_LEN],
    hdr_in: &[u8; SEC_UDP_HDR_LEN],
) -> [u8; SEC_UDP_HDR_LEN] {
    let mask = chacha_qr_mask16(hdr_mask_key, icv);
    let mut out = [0u8; SEC_UDP_HDR_LEN];
    let mut i = 0usize;
    while i < SEC_UDP_HDR_LEN {
        out[i] = hdr_in[i] ^ mask[i];
        i += 1;
    }
    out
}

/// Deobfuscates and validates wire header fields against expected `(key_id, spi)`.
pub fn sec_udp_try_deobfuscate(
    hdr_mask_key: &[u8; 16],
    expected_key_id: u8,
    expected_spi: u32,
    wire_hdr: &[u8; SEC_UDP_HDR_LEN],
    icv: &[u8; SEC_UDP_ICV_LEN],
) -> Option<([u8; SEC_UDP_HDR_LEN], SecUdpHdrFields)> {
    let plain = sec_udp_xor_hdr(hdr_mask_key, icv, wire_hdr);
    let hf = SecUdpHdrFields::decode(&plain);
    if hf.ver != SEC_UDP_VER
        || hf.key_id != expected_key_id
        || hf.spi != expected_spi
        || hf.pad_len > SEC_UDP_MAX_PAD
    {
        return None;
    }
    if (hf.flags & SEC_UDP_FLAG_CTRL) == 0
        && hf.inner_proto != SEC_UDP_PROTO_IPV4
        && hf.inner_proto != SEC_UDP_PROTO_IPV6
    {
        return None;
    }
    Some((plain, hf))
}

/// Validates the 64B-aligned IDM page_pool DMA span & tail-guard invariant
/// (`zx_sec_udp_dma_span_safe()`, Patch 785).
pub const fn sec_udp_dma_span_safe(
    pay_off: u32,
    pay_span_len: u32,
    page_size: u32,
) -> Option<(u32, u32)> {
    if pay_off < SEC_UDP_PAYLOAD_OFF
        || pay_span_len == 0
        || pay_span_len > SEC_UDP_PAYLOAD_MAX
        || page_size < 4096
    {
        return None;
    }
    let sync_off = pay_off & !(SEC_UDP_DMA_ALIGN - 1);
    let raw_span = match (pay_off - sync_off).checked_add(pay_span_len) {
        Some(v) => v,
        None => return None,
    };
    let dma_span = match raw_span.checked_add(SEC_UDP_DMA_ALIGN - 1) {
        Some(v) => v & !(SEC_UDP_DMA_ALIGN - 1),
        None => return None,
    };
    let end = match sync_off.checked_add(dma_span) {
        Some(v) => v,
        None => return None,
    };
    if sync_off < SEC_UDP_PAYLOAD_OFF
        || end > (SEC_UDP_TAIL_GUARD_OFF + SEC_UDP_TAIL_GUARD_LEN)
        || end > (page_size - 512)
    {
        return None;
    }
    Some((sync_off, dma_span))
}

/// Parsed outer L2 / VLAN / PPPoE / IPv4 / IPv6 / UDP framing metadata
/// (`struct zx_sec_udp_outer_info`, Patch 785).
#[repr(C)]
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct SecUdpOuterInfo {
    pub is_v6: bool,
    pub vlan_tags: u8,
    pub has_pppoe: bool,
    pub _pad: u8,
    pub sport: u16,
    pub dport: u16,
    pub udp_pay_len: u16,
    pub ct_icv_len: u16,
    pub src_ip_off: u32,
    pub wire_hdr_off: u32,
    pub pay_off: u32,
}

#[inline]
fn read_u8(buf: &[u8], off: usize) -> Option<u8> {
    buf.get(off).copied()
}

#[inline]
fn read_be16(buf: &[u8], off: usize) -> Option<u16> {
    let b0 = *buf.get(off)?;
    let b1 = *buf.get(off.checked_add(1)?)?;
    Some(u16::from_be_bytes([b0, b1]))
}

/// Panic-free endian-safe outer L2 (+ single/double 802.1Q/802.1AD VLAN +
/// PPPoE session) + IPv4/IPv6 + UDP truncated-length parser mirroring
/// `zx_sec_udp_parse_outer()` (Patch 785).
///
/// Strictly enforces:
/// - Minimum complete frame length (`14 + 20 + 8 + 16 + 1 + 16 = 75` bytes).
/// - IPv4 `ver == 4 && ihl == 5`, non-fragmented (`frag_off & 0x3fff == 0`),
///   `ip_tot >= 28` and `off + ip_tot <= frame.len()`.
/// - IPv6 `ver == 6 && nexthdr == UDP`, `v6_pay >= 8` and
///   `off + 40 + v6_pay <= frame.len()`.
/// - `udp_len >= 8 + 16 + 1 + 16` (`41`), `udp_len <= ip_pay_len` (defeats
///   padded-Ethernet length spoofing), and `off + udp_len <= frame.len()`.
pub fn parse_sec_udp_outer(frame: &[u8]) -> Option<SecUdpOuterInfo> {
    const ETH_HLEN: usize = 14;
    const VLAN_HLEN: usize = 4;
    const MIN_FRAME: usize = ETH_HLEN + 20 + 8 + SEC_UDP_HDR_LEN + 1 + SEC_UDP_ICV_LEN;
    const MIN_UDP_LEN: usize = 8 + SEC_UDP_HDR_LEN + 1 + SEC_UDP_ICV_LEN;

    let len = frame.len();
    if len < MIN_FRAME {
        return None;
    }

    let mut off = ETH_HLEN;
    let mut proto = read_be16(frame, 12)?;
    let mut vlan_tags = 0u8;

    if proto == ETH_P_8021Q || proto == ETH_P_8021AD {
        if len < off + VLAN_HLEN {
            return None;
        }
        proto = read_be16(frame, off + 2)?;
        off += VLAN_HLEN;
        vlan_tags = 1;
        if proto == ETH_P_8021Q {
            if len < off + VLAN_HLEN {
                return None;
            }
            proto = read_be16(frame, off + 2)?;
            off += VLAN_HLEN;
            vlan_tags = 2;
        }
    }

    let mut has_pppoe = false;
    if proto == ETH_P_PPP_SES {
        if len < off + SEC_UDP_PPPOE_HDR_LEN {
            return None;
        }
        let ppp_proto = read_be16(frame, off + 6)?;
        off += SEC_UDP_PPPOE_HDR_LEN;
        has_pppoe = true;
        proto = match ppp_proto {
            PPP_IP => ETH_P_IP,
            PPP_IPV6 => ETH_P_IPV6,
            _ => return None,
        };
    }

    let is_v6: bool;
    let ip_pay_len: usize;
    let src_ip_off: usize;

    if proto == ETH_P_IP {
        if len < off + 20 + 8 {
            return None;
        }
        let ver_ihl = read_u8(frame, off)?;
        if (ver_ihl >> 4) != 4 || (ver_ihl & 0x0f) != 5 {
            return None;
        }
        if read_u8(frame, off + 9)? != IPPROTO_UDP {
            return None;
        }
        let frag_off = read_be16(frame, off + 6)?;
        // Reject IP_MF (0x2000) or non-zero IP_OFFSET (0x1fff)
        if (frag_off & 0x3fff) != 0 {
            return None;
        }
        let ip_tot = read_be16(frame, off + 2)? as usize;
        if ip_tot < 20 + 8 || off.checked_add(ip_tot)? > len {
            return None;
        }
        ip_pay_len = ip_tot - 20;
        src_ip_off = off + 12;
        off += 20;
        is_v6 = false;
    } else if proto == ETH_P_IPV6 {
        if len < off + 40 + 8 {
            return None;
        }
        let ver = read_u8(frame, off)? >> 4;
        if ver != 6 || read_u8(frame, off + 6)? != IPPROTO_UDP {
            return None;
        }
        let v6_pay = read_be16(frame, off + 4)? as usize;
        if v6_pay < 8 || off.checked_add(40)?.checked_add(v6_pay)? > len {
            return None;
        }
        ip_pay_len = v6_pay;
        src_ip_off = off + 8;
        off += 40;
        is_v6 = true;
    } else {
        return None;
    }

    let sport = read_be16(frame, off)?;
    let dport = read_be16(frame, off + 2)?;
    let udp_len = read_be16(frame, off + 4)? as usize;
    if udp_len < MIN_UDP_LEN || udp_len > ip_pay_len || off.checked_add(udp_len)? > len {
        return None;
    }

    let udp_pay_len = (udp_len - 8) as u16;
    let ct_icv_len = udp_pay_len - (SEC_UDP_HDR_LEN as u16);
    let wire_hdr_off = (off + 8) as u32;
    let pay_off = SEC_UDP_PAYLOAD_OFF + wire_hdr_off + (SEC_UDP_HDR_LEN as u32);

    Some(SecUdpOuterInfo {
        is_v6,
        vlan_tags,
        has_pppoe,
        _pad: 0,
        sport,
        dport,
        udp_pay_len,
        ct_icv_len,
        src_ip_off: src_ip_off as u32,
        wire_hdr_off,
        pay_off,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::vec;
    use std::vec::Vec;

    #[test]
    fn zone_g_peer_refcount_and_compaction_4_and_8_slots() {
        // Base 4-slot mode (Patch 773)
        let mut base_tbl = ZoneGPeerTable::new(false);
        assert_eq!(base_tbl.max_peers(), 4);
        let mk_peer = |id: u32, proto: u8, hlen: u8, flags: u8| ZoneGPeerKey {
            sip: 0x0a00_0001 + id,
            hdr: if proto == IPPROTO_GRE {
                ETH_P_IP as u32
            } else {
                0
            },
            sport: if proto == IPPROTO_UDP { 5000 + id as u16 } else { 0 },
            dport: if proto == IPPROTO_UDP { 6000 + id as u16 } else { 0 },
            hlen,
            flags,
            proto,
            _pad: 0,
        };

        let p0 = mk_peer(0, IPPROTO_UDP, 28, WANID_UDP_F_SPORT);
        let p1 = mk_peer(1, IPPROTO_UDP, 32, WANID_UDP_F_GUE | WANID_UDP_F_SPORT);
        let p2 = mk_peer(2, IPPROTO_UDP, 28, WANID_UDP_F_SPORT);
        let p3 = mk_peer(3, IPPROTO_UDP, 28, WANID_UDP_F_SPORT);
        let p4 = mk_peer(4, IPPROTO_UDP, 28, WANID_UDP_F_SPORT);

        assert_eq!(base_tbl.get_peer(&p0), Ok((0, true)));
        assert_eq!(base_tbl.get_peer(&p0), Ok((0, false))); // refcount -> 2
        assert_eq!(base_tbl.get_peer(&p1), Ok((1, true)));
        assert_eq!(base_tbl.get_peer(&p2), Ok((2, true)));
        assert_eq!(base_tbl.get_peer(&p3), Ok((3, true)));
        assert_eq!(base_tbl.get_peer(&p4), Err(ENOSPC)); // 4-slot cap reached

        // Put p1 (hole in middle) -> must compact contiguously with BIT(30) continuation
        assert_eq!(base_tbl.put_peer(&p1), Ok(true));
        assert_eq!(base_tbl.put_peer(&p1), Err(ENOENT)); // double-put rejected
        assert_eq!(base_tbl.put_peer(&p0), Ok(false)); // refcount 2 -> 1 (still active)

        let mut rows = [[0u32; 4]; 8];
        let active = base_tbl.encode_compacted_sdt2a(&mut rows);
        assert_eq!(active, 3);
        assert_eq!(rows[0][3], p0.sip);
        assert_eq!(rows[1][3], p2.sip);
        assert_eq!(rows[2][3], p3.sip);
        assert_eq!(rows[3], [0; 4]); // trailing slot zeroed
        // BIT(31) valid on 0..3; BIT(30) continuation on 0 and 1, CLEAR on last active row 2!
        assert_ne!(rows[0][0] & (1 << 30), 0);
        assert_ne!(rows[1][0] & (1 << 30), 0);
        assert_eq!(rows[2][0] & (1 << 30), 0);

        // Extended 8-slot mode (Patch 786): FOU, GUE, IPIP, 6in4, GREv4, FOUv6, GUEv6
        let mut ext_tbl = ZoneGPeerTable::new(true);
        assert_eq!(ext_tbl.max_peers(), 8);
        let ipip = mk_peer(10, IPPROTO_IPIP, 20, WANID_UDP_F_RAW_IP);
        let sit = mk_peer(11, IPPROTO_IPV6, 20, WANID_UDP_F_RAW_IP | WANID_UDP_F_IPV6_IN);
        let gre = mk_peer(12, IPPROTO_GRE, 24, WANID_UDP_F_GRE);
        assert_eq!(ext_tbl.get_peer(&ipip), Ok((0, true)));
        assert_eq!(ext_tbl.get_peer(&sit), Ok((1, true)));
        assert_eq!(ext_tbl.get_peer(&gre), Ok((2, true)));
        let active_ext = ext_tbl.encode_compacted_sdt2a(&mut rows);
        assert_eq!(active_ext, 3);
        // Verify proto byte [23:16] and GRE BIT(3) / IPV6_IN BIT(2)
        assert_eq!((rows[0][0] >> 16) & 0xff, IPPROTO_IPIP as u32);
        assert_eq!((rows[1][0] >> 16) & 0xff, IPPROTO_IPV6 as u32);
        assert_ne!(rows[1][0] & (1 << 2), 0);
        assert_eq!((rows[2][0] >> 16) & 0xff, IPPROTO_GRE as u32);
        assert_ne!(rows[2][0] & (1 << 3), 0);
    }

    #[test]
    fn wanid_32_slot_sharing_and_ppu_4zone_budget_guard() {
        let mut slots = vec![WanidSlot::EMPTY; WANID_COUNT];
        let mut wt = WanidTable::new(&mut slots).unwrap();

        let mut p_encap = WanidProfile::EMPTY;
        p_encap.mac = [0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0x01];
        p_encap.tun_udp = WANID_UDP_TUN_ENCAP;
        p_encap.tun_udp_proto = IPPROTO_GRE;
        p_encap.tun_udp_hlen = 24;
        p_encap.tun_udp_hdr = ETH_P_IP as u32;
        p_encap.tun_udp_flags = WANID_UDP_F_GRE;
        p_encap.tun_udp_sip = 0xc000_0201;
        p_encap.tun_udp_dip = 0xc633_6401;
        p_encap.nat_users = WANID_USER_UDP_TUN;

        // GREv4 rejected when ext_tun_active == false
        assert_eq!(wt.acquire(&p_encap, false, false), Err(EOPNOTSUPP));
        // Encap rejected on downstream
        assert_eq!(wt.acquire(&p_encap, true, true), Err(EINVAL));
        // Encap succeeds on upstream slot 0 and shares on second identical flow
        assert_eq!(wt.acquire(&p_encap, false, true), Ok((0, true)));
        assert_eq!(wt.acquire(&p_encap, false, true), Ok((0, false)));
        assert_eq!(wt.slot(0).unwrap().users, 2);

        // Stateful/keyed GRE (wrong tun_udp_hdr) rejected
        let mut bad_gre = p_encap;
        bad_gre.tun_udp_hdr = 0x2000_0800; // K bit set
        assert_eq!(wt.acquire(&bad_gre, false, true), Err(EINVAL));

        // 4in6 encap gets slot 1 (incompatible with tun_udp slot 0)
        let mut p_4in6 = WanidProfile::EMPTY;
        p_4in6.mac = p_encap.mac;
        p_4in6.tun_4in6 = WANID_4IN6_ENCAP;
        p_4in6.nat_users = WANID_USER_4IN6;
        assert_eq!(wt.acquire(&p_4in6, false, true), Ok((1, true)));

        // Release refcount 2 -> 1 -> 0
        assert_eq!(wt.release(0, WANID_USER_UDP_TUN), Ok(false));
        assert_eq!(wt.release(0, WANID_USER_UDP_TUN), Ok(true));
        assert_eq!(wt.release(0, WANID_USER_UDP_TUN), Err(ENOENT));

        // 4-zone PPU IRAM address budget guard
        let mut budget = PpuIramBudget::new();
        assert_eq!(
            budget.reserve_at(PpuIramZone::ZoneG, PPU_UDP_TUN_PC, PPU_UDP_TUN_WORDS),
            OK
        );
        assert_eq!(
            budget.reserve_at(PpuIramZone::ZoneG, PPU_EXT_TUN_PC, PPU_EXT_TUN_WORDS),
            OK
        );
        assert_eq!(budget.cursor(PpuIramZone::ZoneG), PPU_GOLDEN_RESERVE_PC);
        // Overlap rejected
        assert_eq!(budget.reserve_at(PpuIramZone::ZoneG, PPU_EXT_TUN_PC, 4), ENOSPC);
        // Misaligned rejected
        assert_eq!(budget.alloc(PpuIramZone::ZoneG, 3), Err(EINVAL));
        // Exceeding Zone G < 8192 CBR target limit rejected
        let rem = budget.remaining(PpuIramZone::ZoneG);
        assert_eq!(budget.alloc(PpuIramZone::ZoneG, rem + 4), Err(ENOSPC));
        assert_eq!(budget.alloc(PpuIramZone::ZoneG, rem), Ok(PPU_GOLDEN_RESERVE_PC));
        assert_eq!(budget.remaining(PpuIramZone::ZoneG), 0);
        // E1 / E2a / E2b independent budgets remain intact
        assert_eq!(budget.alloc(PpuIramZone::ZoneE1, 16), Ok(PPU_ZONE_E1_START));
        assert_eq!(budget.alloc(PpuIramZone::ZoneE2a, 16), Ok(PPU_ZONE_E2A_START));
        assert_eq!(budget.alloc(PpuIramZone::ZoneE2b, 16), Ok(PPU_ZONE_E2B_START));
    }

    #[test]
    fn sec_udp_rfc6479_1024bit_replay_edge_cases_and_commit_after_icv() {
        let mut win = SecUdpReplayWindow::new();

        // 1. seq == 0 MUST always be rejected
        assert!(!win.check(0));
        assert!(!win.commit(0));

        // 2. Spoofed high seq fails ICV: check() is strictly read-only, MUST NOT shift seq_max!
        assert!(win.check(50_000));
        assert_eq!(win.seq_max(), 0);
        // Legitimate seq 1 still accepted because spoofed 50_000 was NOT committed!
        assert!(win.check(1));
        assert!(win.commit(1));
        assert_eq!(win.seq_max(), 1);

        // 3. Duplicate rejected
        assert!(!win.check(1));
        assert!(!win.commit(1));

        // 4. Advance to seq 2000 -> window covers [977..=2000] (1024 slots: max - 1023 = 977)
        assert!(win.commit(2000));
        assert_eq!(win.seq_max(), 2000);

        // Exact lower edge (max - 1023 = 977) MUST be accepted, then rejected as duplicate
        assert!(win.check(977));
        assert!(win.commit(977));
        assert!(!win.check(977));
        assert!(!win.commit(977));

        // Just below lower edge (max - 1024 = 976) MUST be rejected
        assert!(!win.check(976));
        assert!(!win.commit(976));

        // Word-boundary offsets (63, 64, 65, 512, 1022)
        for &s in &[2000 - 63, 2000 - 64, 2000 - 65, 2000 - 512, 2000 - 1022] {
            assert!(win.check(s), "seq {s} should be valid");
            assert!(win.commit(s), "seq {s} commit should succeed");
            assert!(!win.check(s), "seq {s} duplicate should fail");
        }

        // 5. Small shift across word boundary (+65 -> max = 2065):
        // previously committed 2000 (diff 65) and 2000-64=1936 (diff 129) MUST stay marked!
        assert!(win.commit(2065));
        assert!(!win.check(2000));
        assert!(!win.check(1936));
        // Previously uncommitted 2064 MUST still be open
        assert!(win.check(2064));
        assert!(win.commit(2064));

        // 6. Jump > 1024 (2065 -> 5000, shift = 2935 > 1024): clears old bitmap cleanly!
        assert!(win.check(5000));
        assert!(win.commit(5000));
        assert_eq!(win.seq_max(), 5000);
        // Window is now [3977..=5000]; 3976 rejected, 3977 accepted, 5000 duplicate rejected
        assert!(!win.check(5000));
        assert!(!win.check(3976));
        assert!(win.check(3977));
        assert!(win.commit(3977));
        assert!(!win.check(3977));
    }

    #[test]
    fn sec_udp_outer_parser_vlan_pppoe_v4_v6_and_truncated_fuzz() {
        // Helper to build a valid Ethernet + optional QinQ + optional PPPoE + IPv4/v6 + UDP + Ferro-SEC frame
        fn build_frame(vlan_count: usize, pppoe: bool, is_v6: bool, pay_bytes: usize) -> Vec<u8> {
            let mut f = Vec::new();
            f.extend_from_slice(&[0x00, 0x11, 0x22, 0x33, 0x44, 0x55]); // DMAC
            f.extend_from_slice(&[0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb]); // SMAC
            if vlan_count == 2 {
                f.extend_from_slice(&ETH_P_8021AD.to_be_bytes());
                f.extend_from_slice(&100u16.to_be_bytes());
                f.extend_from_slice(&ETH_P_8021Q.to_be_bytes());
                f.extend_from_slice(&41u16.to_be_bytes());
            } else if vlan_count == 1 {
                f.extend_from_slice(&ETH_P_8021Q.to_be_bytes());
                f.extend_from_slice(&41u16.to_be_bytes());
            }
            let udp_len = (8 + SEC_UDP_HDR_LEN + pay_bytes + SEC_UDP_ICV_LEN) as u16;
            if pppoe {
                f.extend_from_slice(&ETH_P_PPP_SES.to_be_bytes());
                let ip_len = if is_v6 { 40 + udp_len } else { 20 + udp_len };
                f.extend_from_slice(&[0x11, 0x00, 0x00, 0x42]); // ver/type/code/sid
                f.extend_from_slice(&(ip_len + 2).to_be_bytes());
                f.extend_from_slice(&(if is_v6 { PPP_IPV6 } else { PPP_IP }).to_be_bytes());
            } else {
                f.extend_from_slice(&(if is_v6 { ETH_P_IPV6 } else { ETH_P_IP }).to_be_bytes());
            }

            if is_v6 {
                f.extend_from_slice(&[0x60, 0, 0, 0]);
                f.extend_from_slice(&udp_len.to_be_bytes());
                f.push(IPPROTO_UDP);
                f.push(64);
                f.extend_from_slice(&[0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]);
                f.extend_from_slice(&[0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2]);
            } else {
                let ip_tot = 20 + udp_len;
                f.extend_from_slice(&[0x45, 0x00]);
                f.extend_from_slice(&ip_tot.to_be_bytes());
                f.extend_from_slice(&[0x00, 0x00, 0x40, 0x00]); // id, DF
                f.extend_from_slice(&[64, IPPROTO_UDP, 0x00, 0x00]);
                f.extend_from_slice(&[198, 51, 100, 1]);
                f.extend_from_slice(&[203, 0, 113, 2]);
            }

            f.extend_from_slice(&51820u16.to_be_bytes());
            f.extend_from_slice(&4433u16.to_be_bytes());
            f.extend_from_slice(&udp_len.to_be_bytes());
            f.extend_from_slice(&0u16.to_be_bytes()); // UDP csum = 0
            f.resize(f.len() + SEC_UDP_HDR_LEN + pay_bytes + SEC_UDP_ICV_LEN, 0x5a);
            f
        }

        // Valid stacked combinations: plain v4, VLAN+PPPoE v4, QinQ+PPPoE v6
        for &(vlans, pppoe, is_v6) in &[
            (0, false, false),
            (1, true, false),
            (2, true, true),
            (1, false, true),
        ] {
            let valid = build_frame(vlans, pppoe, is_v6, 64);
            let info = parse_sec_udp_outer(&valid).expect("valid frame must parse");
            assert_eq!(info.is_v6, is_v6);
            assert_eq!(info.vlan_tags as usize, vlans);
            assert_eq!(info.has_pppoe, pppoe);
            assert_eq!(info.sport, 51820);
            assert_eq!(info.dport, 4433);
            assert_eq!(info.ct_icv_len, (64 + SEC_UDP_ICV_LEN) as u16);

            // Truncated-length fuzz: EVERY prefix shorter than full frame MUST return None without panic!
            for trunc_len in 0..valid.len() {
                assert!(
                    parse_sec_udp_outer(&valid[..trunc_len]).is_none(),
                    "truncated len {trunc_len} (vlans={vlans}, pppoe={pppoe}, v6={is_v6}) must fail"
                );
            }
        }

        // Spoofed UDP length > ip_pay_len inside a padded Ethernet frame MUST be rejected
        let mut padded = build_frame(0, false, false, 32);
        padded.extend_from_slice(&[0u8; 32]); // extra L2 padding
        // Inflate UDP len by +16 past ip_pay_len (offset 14+20+4 = 38)
        let bad_udp_len = u16::from_be_bytes([padded[38], padded[39]]) + 16;
        padded[38..40].copy_from_slice(&bad_udp_len.to_be_bytes());
        assert!(parse_sec_udp_outer(&padded).is_none());

        // Header obfuscation round-trip + validation
        let key = [0x11u8; 16];
        let icv = [0x22u8; 16];
        let hf = SecUdpHdrFields {
            ver: SEC_UDP_VER,
            flags: SEC_UDP_FLAG_OBFS,
            key_id: 1,
            pad_len: 8,
            inner_proto: SEC_UDP_PROTO_IPV4,
            _pad: [0; 3],
            spi: 0xdead_beef,
            _pad2: 0,
            seq64: 123_456,
        };
        let wire = sec_udp_xor_hdr(&key, &icv, &hf.encode());
        let (_, dec) = sec_udp_try_deobfuscate(&key, 1, 0xdead_beef, &wire, &icv).unwrap();
        assert_eq!(dec, hf);
        // Wrong SPI rejected
        assert!(sec_udp_try_deobfuscate(&key, 1, 0xbad0_0001, &wire, &icv).is_none());
        // DMA span guard
        assert!(sec_udp_dma_span_safe(0x100, 1500, 4096).is_some());
        assert!(sec_udp_dma_span_safe(0x0c0, 64, 4096).is_none());
        assert!(sec_udp_dma_span_safe(0x100, 1600, 4096).is_none());
    }
}
