// SPDX-License-Identifier: GPL-2.0-only
//! Native L2 bridge multicast hardware offload engine (Patches 740 & 768):
//! - 256-entry MDB snapshot pre-filter (samples 256 MDB entries BEFORE
//!   filtering link-local/ctrl/host groups without enlarging 64-group HW tables).
//! - Incremental reconciliation diff planner (Phase 2a Remove -> Phase 2b
//!   double-buffered SDT 0x03 Update / Install).
//! - Refcounted SDT 0x0d VLAN-edit ACL allocator (`128` slots) + Stage 1/2
//!   ZCAM key & opcode builders.

use super::errno::{EEXIST, EINVAL, ENOENT, ENOSPC, OK};
use super::key::VLAN_VID_MASK;

/// Snapshot capacity before filtering link-local / host groups (Patch 768).
pub const MCAST_MDB_ENTRIES: usize = 256;

/// Hardware Stage-1 group table limit (SDT 0x0a/0x0b + SDT 0x03 double banks).
pub const MCAST_MAX_GROUPS: usize = 64;

/// Maximum wired hardware replication ports per multicast group.
pub const MCAST_MAX_PORTS: usize = 16;

/// Maximum SDT 0x0d Stage-2 VLAN-edit ACL entries.
pub const MCAST_MAX_ACLS: usize = 128;

/// SDT 0x03 (`SDT_NO_GROUPID`) base index and per-bank stride (Patch 740).
pub const MCAST_GROUP_BASE: u16 = 1024;
pub const MCAST_GROUP_STRIDE: u16 = MCAST_MAX_PORTS as u16;

/// ZCAM multi-hash table IDs (Patch 740).
pub const MCAST_TID_V4_STAR: u8 = 2;
pub const MCAST_TID_V4_SG: u8 = 3;
pub const MCAST_TID_V6_STAR: u8 = 1;
pub const MCAST_TID_V6_SG: u8 = 2;
pub const MCAST_TID_ACL: u8 = 3;

/// Stage-1 multicast group match key `(is_ipv6, is_sg, in_vid, dst, src)`.
/// For IPv4 (`!is_ipv6`), bytes `[0..4]` store the network-order IPv4 address
/// and `[4..16]` are zeroed.
#[repr(C)]
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct McastKey {
    pub is_ipv6: bool,
    pub is_sg: bool,
    pub in_vid: u16,
    pub dst: [u8; 16],
    pub src: [u8; 16],
}

impl McastKey {
    pub const EMPTY: Self = Self {
        is_ipv6: false,
        is_sg: false,
        in_vid: 0,
        dst: [0; 16],
        src: [0; 16],
    };

    pub const fn v4_star(dip: [u8; 4], in_vid: u16) -> Self {
        Self {
            is_ipv6: false,
            is_sg: false,
            in_vid: in_vid & VLAN_VID_MASK,
            dst: [dip[0], dip[1], dip[2], dip[3], 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
            src: [0; 16],
        }
    }

    pub const fn v4_sg(sip: [u8; 4], dip: [u8; 4], in_vid: u16) -> Self {
        Self {
            is_ipv6: false,
            is_sg: true,
            in_vid: in_vid & VLAN_VID_MASK,
            dst: [dip[0], dip[1], dip[2], dip[3], 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
            src: [sip[0], sip[1], sip[2], sip[3], 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
        }
    }

    pub const fn v6_star(dip: [u8; 16], in_vid: u16) -> Self {
        Self {
            is_ipv6: true,
            is_sg: false,
            in_vid: in_vid & VLAN_VID_MASK,
            dst: dip,
            src: [0; 16],
        }
    }

    pub const fn v6_sg(sip: [u8; 16], dip: [u8; 16], in_vid: u16) -> Self {
        Self {
            is_ipv6: true,
            is_sg: true,
            in_vid: in_vid & VLAN_VID_MASK,
            dst: dip,
            src: sip,
        }
    }

    #[inline]
    pub fn matches(&self, other: &Self) -> bool {
        if self.is_ipv6 != other.is_ipv6
            || self.is_sg != other.is_sg
            || self.in_vid != other.in_vid
        {
            return false;
        }
        if !self.is_ipv6 {
            self.dst[0..4] == other.dst[0..4]
                && (!self.is_sg || self.src[0..4] == other.src[0..4])
        } else {
            self.dst == other.dst && (!self.is_sg || self.src == other.src)
        }
    }
}

/// Hardware egress replication target `(hw_port, out_vid)`.
#[repr(C)]
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct McastTarget {
    pub hw_port: u8,
    pub _pad: u8,
    pub out_vid: u16,
}

impl McastTarget {
    pub const EMPTY: Self = Self {
        hw_port: 0,
        _pad: 0,
        out_vid: 0,
    };

    #[inline]
    pub const fn lt(&self, other: &Self) -> bool {
        if self.hw_port != other.hw_port {
            self.hw_port < other.hw_port
        } else {
            self.out_vid < other.out_vid
        }
    }
}

/// Filtered, deduplicated, sorted desired hardware multicast group.
#[repr(C)]
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct McastDesired {
    pub key: McastKey,
    pub port_count: u8,
    pub _pad: [u8; 3],
    pub targets: [McastTarget; MCAST_MAX_PORTS],
}

impl McastDesired {
    pub const EMPTY: Self = Self {
        key: McastKey::EMPTY,
        port_count: 0,
        _pad: [0; 3],
        targets: [McastTarget::EMPTY; MCAST_MAX_PORTS],
    };
}

/// Raw bridge MDB snapshot entry fed into the 256-entry pre-filter (Patch 768).
#[repr(C)]
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct McastMdbRawEntry {
    pub key: McastKey,
    pub host_joined: bool,
    pub dev_has_mc: bool,
    pub has_src_filter: bool,
    pub port_overflow: bool,
    pub has_deliverable_mrouter: bool,
    pub has_unsupported_port: bool,
    pub port_count: u8,
    pub _pad: u8,
    pub targets: [McastTarget; MCAST_MAX_PORTS],
}

/// Filter summary counters mirroring `zx279133_mcast_manager` skip counters.
#[repr(C)]
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct McastFilterStats {
    pub accepted: u32,
    pub skipped_ctrl: u32,
    pub skipped_host: u32,
    pub skipped_topo: u32,
}

/// Returns `true` if IPv4 `dip` is eligible for hardware multicast offload
/// (`zx279133_mcast_v4_allowed()`, Patch 740):
/// - Must be multicast `224.0.0.0/4`.
/// - Excludes `224.0.0.0/24` link-local (IGMP/OSPF/VRRP/mDNS) and
///   `239.255.255.250` (SSDP).
#[inline]
pub const fn is_v4_mcast_allowed(dip: [u8; 4]) -> bool {
    if (dip[0] & 0xf0) != 0xe0 {
        return false;
    }
    // 224.0.0.0/24 link-local multicast
    if dip[0] == 224 && dip[1] == 0 && dip[2] == 0 {
        return false;
    }
    // 239.255.255.250 SSDP
    if dip[0] == 239 && dip[1] == 255 && dip[2] == 255 && dip[3] == 250 {
        return false;
    }
    true
}

/// Returns `true` if IPv6 `dip` is eligible for hardware multicast offload
/// (`zx279133_mcast_v6_allowed()`, Patch 740):
/// - Must be multicast `ff00::/8`.
/// - Excludes interface-local (`ff01::`) and link-local (`ff02::` MLD/NDP/mDNS).
/// - Excludes site-local SSDP (`ff05::c`).
pub fn is_v6_mcast_allowed(dip: &[u8; 16]) -> bool {
    if dip[0] != 0xff {
        return false;
    }
    let scope = dip[1] & 0x0f;
    if scope <= 0x02 {
        return false;
    }
    // Site-local SSDP ff05::c
    if dip[1] == 0x05 && dip[15] == 0x0c {
        let mut mid_zero = true;
        let mut i = 2usize;
        while i < 15 {
            if dip[i] != 0 {
                mid_zero = false;
                break;
            }
            i += 1;
        }
        if mid_zero {
            return false;
        }
    }
    true
}

/// Checks if `(out_port, in_vid) -> out_vid` conflicts with any already
/// accepted group in `accepted[0..count]` (`zx279133_mcast_acl_conflicts_desired()`).
fn acl_conflicts_desired(
    accepted: &[McastDesired],
    count: usize,
    out_port: u8,
    in_vid: u16,
    out_vid: u16,
) -> bool {
    let mut i = 0usize;
    while i < count {
        if let Some(d) = accepted.get(i) {
            if d.key.in_vid == in_vid {
                let pc = (d.port_count as usize).min(MCAST_MAX_PORTS);
                let mut j = 0usize;
                while j < pc {
                    if let Some(t) = d.targets.get(j) {
                        if t.hw_port == out_port && t.out_vid != out_vid {
                            return true;
                        }
                    }
                    j += 1;
                }
            }
        }
        i += 1;
    }
    false
}

/// In-place insertion sort on `targets[0..count]` (zero heap, <= 16 items).
fn sort_targets(targets: &mut [McastTarget; MCAST_MAX_PORTS], count: usize) {
    let n = count.min(MCAST_MAX_PORTS);
    let mut i = 1usize;
    while i < n {
        let key = targets[i];
        let mut j = i;
        while j > 0 && key.lt(&targets[j - 1]) {
            targets[j] = targets[j - 1];
            j -= 1;
        }
        targets[j] = key;
        i += 1;
    }
}

/// Filters up to `MCAST_MDB_ENTRIES` (`256`) raw bridge MDB snapshot entries
/// into caller-owned `desired_out` (capped at `MCAST_MAX_GROUPS = 64`),
/// enforcing control/link-local exclusion, local host coexistence, topology
/// safety, per-group target deduplication, cross-group ACL conflict checking,
/// and deterministic target sorting (Patches 740 & 768).
pub fn filter_mdb_snapshot(
    raw: &[McastMdbRawEntry],
    desired_out: &mut [McastDesired],
) -> McastFilterStats {
    let max_raw = raw.len().min(MCAST_MDB_ENTRIES);
    let max_out = desired_out.len().min(MCAST_MAX_GROUPS);
    let mut stats = McastFilterStats {
        accepted: 0,
        skipped_ctrl: 0,
        skipped_host: 0,
        skipped_topo: 0,
    };

    let mut idx = 0usize;
    while idx < max_raw && (stats.accepted as usize) < max_out {
        let Some(e) = raw.get(idx) else { break };
        idx += 1;

        let addr_ok = if e.key.is_ipv6 {
            is_v6_mcast_allowed(&e.key.dst)
        } else {
            is_v4_mcast_allowed([e.key.dst[0], e.key.dst[1], e.key.dst[2], e.key.dst[3]])
        };
        if !addr_ok {
            stats.skipped_ctrl += 1;
            continue;
        }
        if e.has_deliverable_mrouter {
            stats.skipped_topo += 1;
            continue;
        }
        if e.host_joined || e.dev_has_mc {
            stats.skipped_host += 1;
            continue;
        }
        if e.has_src_filter || e.port_overflow || e.has_unsupported_port || e.port_count == 0 {
            stats.skipped_topo += 1;
            continue;
        }

        let acc_cnt = stats.accepted as usize;
        // Reject duplicate group key
        let mut dup_key = false;
        let mut j = 0usize;
        while j < acc_cnt {
            if let Some(prev) = desired_out.get(j) {
                if prev.key.matches(&e.key) {
                    dup_key = true;
                    break;
                }
            }
            j += 1;
        }
        if dup_key {
            stats.skipped_topo += 1;
            continue;
        }

        // Validate, deduplicate, and check ACL conflicts directly inside
        // `desired_out[acc_cnt]` via `split_at_mut` (zero large stack buffers!).
        let (prev_accepted, rest) = desired_out.split_at_mut(acc_cnt);
        let Some(dst_slot) = rest.first_mut() else {
            break;
        };

        let in_vid = e.key.in_vid & VLAN_VID_MASK;
        let raw_ports = (e.port_count as usize).min(MCAST_MAX_PORTS);
        let mut clean_cnt = 0usize;
        let mut bad = false;

        let mut p = 0usize;
        while p < raw_ports {
            let Some(t) = e.targets.get(p) else {
                bad = true;
                break;
            };
            let out_vid = t.out_vid & VLAN_VID_MASK;
            let mut dup_port = false;
            let mut k = 0usize;
            while k < clean_cnt {
                if dst_slot.targets[k].hw_port == t.hw_port {
                    if dst_slot.targets[k].out_vid != out_vid {
                        bad = true;
                    }
                    dup_port = true;
                    break;
                }
                k += 1;
            }
            if bad {
                break;
            }
            if dup_port {
                p += 1;
                continue;
            }
            if acl_conflicts_desired(prev_accepted, acc_cnt, t.hw_port, in_vid, out_vid) {
                bad = true;
                break;
            }
            if clean_cnt >= MCAST_MAX_PORTS {
                bad = true;
                break;
            }
            dst_slot.targets[clean_cnt] = McastTarget {
                hw_port: t.hw_port,
                _pad: 0,
                out_vid,
            };
            clean_cnt += 1;
            p += 1;
        }

        if bad || clean_cnt == 0 {
            stats.skipped_topo += 1;
            continue;
        }

        // Zero trailing unused target slots for deterministic equality comparison.
        let mut z = clean_cnt;
        while z < MCAST_MAX_PORTS {
            dst_slot.targets[z] = McastTarget::EMPTY;
            z += 1;
        }
        sort_targets(&mut dst_slot.targets, clean_cnt);
        dst_slot.key = e.key;
        dst_slot.key.in_vid = in_vid;
        dst_slot.port_count = clean_cnt as u8;
        dst_slot._pad = [0; 3];
        stats.accepted += 1;
    }

    stats
}

// ==================== Incremental Diff Planner (Double-Buffered SDT 0x03) ====================

/// Currently programmed hardware multicast group state.
#[repr(C)]
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct McastHwGroup {
    pub active: bool,
    pub bank: u8,
    pub port_count: u8,
    pub zblock: u8,
    pub zcell: u8,
    pub zaddr: u8,
    pub group_id_start: u16,
    pub key: McastKey,
    pub targets: [McastTarget; MCAST_MAX_PORTS],
}

impl McastHwGroup {
    pub const EMPTY: Self = Self {
        active: false,
        bank: 0,
        port_count: 0,
        zblock: 0,
        zcell: 0,
        zaddr: 0,
        group_id_start: 0,
        key: McastKey::EMPTY,
        targets: [McastTarget::EMPTY; MCAST_MAX_PORTS],
    };

    #[inline]
    pub fn targets_equal(&self, desired: &McastDesired) -> bool {
        if self.port_count != desired.port_count {
            return false;
        }
        let n = (self.port_count as usize).min(MCAST_MAX_PORTS);
        let mut i = 0usize;
        while i < n {
            if self.targets[i] != desired.targets[i] {
                return false;
            }
            i += 1;
        }
        true
    }
}

/// Computes double-buffered SDT 0x03 `group_id_start` (`zx279133_mcast_bank_gid()`).
#[inline]
pub const fn mcast_bank_gid(slot: u8, bank: u8) -> u16 {
    MCAST_GROUP_BASE + (((slot as u16) * 2 + ((bank & 1) as u16)) * MCAST_GROUP_STRIDE)
}

#[repr(u8)]
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum McastDiffOpKind {
    /// Phase 2a: remove obsolete group FIRST to free ZCAM + ACL slots.
    Remove = 0,
    /// Phase 2b: double-buffered SDT 0x03 bank swap for changed member ports.
    Update = 1,
    /// Phase 2b: install new group into a free slot (including slots freed in 2a).
    Install = 2,
}

#[repr(C)]
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct McastDiffOp {
    pub kind: McastDiffOpKind,
    pub hw_slot: u8,
    pub desired_idx: u8,
    pub next_bank: u8,
    pub old_gid_start: u16,
    pub new_gid_start: u16,
}

impl McastDiffOp {
    pub const EMPTY: Self = Self {
        kind: McastDiffOpKind::Remove,
        hw_slot: 0,
        desired_idx: 0,
        next_bank: 0,
        old_gid_start: 0,
        new_gid_start: 0,
    };
}

#[repr(C)]
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct McastDiffSummary {
    pub ops_written: u32,
    pub removes: u32,
    pub updates: u32,
    pub installs: u32,
    pub skipped_no_slot: u32,
    pub truncated: u32,
}

/// Plans incremental multicast reconciliation mirroring `zx279133_mcast_sync_work()`
/// (Patch 740):
/// 1. Phase 2a emits `Remove` for all obsolete groups first so their ZCAM and
///    ACL slots are freed before new allocations.
/// 2. Phase 2b emits glitch-free double-buffered `Update` (`bank ^ 1`) for
///    groups whose member targets changed, and `Install` into free slots
///    (tracked via a single 64-bit occupancy bitmask) for new groups.
pub fn plan_mcast_diff(
    hw_groups: &[McastHwGroup],
    desired: &[McastDesired],
    ops_out: &mut [McastDiffOp],
) -> McastDiffSummary {
    let hw_len = hw_groups.len().min(MCAST_MAX_GROUPS);
    let des_len = desired.len().min(MCAST_MAX_GROUPS);
    let mut sum = McastDiffSummary {
        ops_written: 0,
        removes: 0,
        updates: 0,
        installs: 0,
        skipped_no_slot: 0,
        truncated: 0,
    };

    // Bitmask of HW slots occupied AFTER Phase 2a removals (64 groups fit in 1 u64).
    let mut live_mask: u64 = 0;

    // Phase 2a: Remove obsolete groups first
    let mut i = 0usize;
    while i < hw_len {
        if let Some(g) = hw_groups.get(i) {
            if g.active {
                let mut keep = false;
                let mut j = 0usize;
                while j < des_len {
                    if let Some(d) = desired.get(j) {
                        if g.key.matches(&d.key) {
                            keep = true;
                            break;
                        }
                    }
                    j += 1;
                }
                if keep {
                    live_mask |= 1u64 << (i as u32);
                } else {
                    sum.removes += 1;
                    let w = sum.ops_written as usize;
                    if let Some(dst) = ops_out.get_mut(w) {
                        *dst = McastDiffOp {
                            kind: McastDiffOpKind::Remove,
                            hw_slot: i as u8,
                            desired_idx: 0,
                            next_bank: 0,
                            old_gid_start: g.group_id_start,
                            new_gid_start: 0,
                        };
                        sum.ops_written += 1;
                    } else {
                        sum.truncated += 1;
                    }
                }
            }
        }
        i += 1;
    }

    // Phase 2b: Update changed groups and install new groups
    let mut j = 0usize;
    while j < des_len {
        let Some(d) = desired.get(j) else { break };
        let mut match_slot: Option<usize> = None;
        let mut i = 0usize;
        while i < hw_len {
            if ((live_mask >> (i as u32)) & 1) != 0 {
                if let Some(g) = hw_groups.get(i) {
                    if g.key.matches(&d.key) {
                        match_slot = Some(i);
                        break;
                    }
                }
            }
            i += 1;
        }

        if let Some(slot) = match_slot {
            if let Some(g) = hw_groups.get(slot) {
                if !g.targets_equal(d) {
                    let next_bank = g.bank ^ 1;
                    sum.updates += 1;
                    let w = sum.ops_written as usize;
                    if let Some(dst) = ops_out.get_mut(w) {
                        *dst = McastDiffOp {
                            kind: McastDiffOpKind::Update,
                            hw_slot: slot as u8,
                            desired_idx: j as u8,
                            next_bank,
                            old_gid_start: g.group_id_start,
                            new_gid_start: mcast_bank_gid(slot as u8, next_bank),
                        };
                        sum.ops_written += 1;
                    } else {
                        sum.truncated += 1;
                    }
                }
            }
        } else {
            // Find lowest clear bit < hw_len
            let inv = !live_mask;
            let free = inv.trailing_zeros() as usize;
            if free < hw_len {
                live_mask |= 1u64 << (free as u32);
                sum.installs += 1;
                let w = sum.ops_written as usize;
                if let Some(dst) = ops_out.get_mut(w) {
                    *dst = McastDiffOp {
                        kind: McastDiffOpKind::Install,
                        hw_slot: free as u8,
                        desired_idx: j as u8,
                        next_bank: 0,
                        old_gid_start: 0,
                        new_gid_start: mcast_bank_gid(free as u8, 0),
                    };
                    sum.ops_written += 1;
                } else {
                    sum.truncated += 1;
                }
            } else {
                sum.skipped_no_slot += 1;
            }
        }
        j += 1;
    }

    sum
}

// ==================== SDT 0x0d Refcounted ACL Allocator (Patch 740) ====================

/// Stage-2 SDT 0x0d VLAN-edit ACL entry (`struct zx279133_mcast_acl_entry`).
#[repr(C)]
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct McastAclEntry {
    pub active: bool,
    pub out_port: u8,
    pub in_vid: u16,
    pub out_vid: u16,
    pub _pad: u16,
    pub refcnt: u32,
    pub zblock: u8,
    pub zcell: u8,
    pub zaddr: u8,
    pub _pad2: u8,
}

impl McastAclEntry {
    pub const EMPTY: Self = Self {
        active: false,
        out_port: 0,
        in_vid: 0,
        out_vid: 0,
        _pad: 0,
        refcnt: 0,
        zblock: 0,
        zcell: 0,
        zaddr: 0,
        _pad2: 0,
    };
}

/// Encodes SDT 0x0d Stage-2 `(r40, r41)` VLAN edit register words, bit-exact
/// with `zx279133_mcast_acl_write_hw()` (Patch 740):
/// - `in == out`: transparent (`r40 = 0, r41 = 0`)
/// - `in != 0 && out == 0`: strip outer (`r40 = 5 << 12`)
/// - `in != 0 && out != 0`: replace outer (`r40 = (1 << 20) | (3 << 12)`)
/// - `in == 0 && out != 0`: push outer (`r40 = 1 << 12`)
#[inline]
pub const fn encode_mcast_acl_r40_r41(in_vid: u16, out_vid: u16) -> (u32, u32) {
    let iv = in_vid & VLAN_VID_MASK;
    let ov = out_vid & VLAN_VID_MASK;
    if iv == ov {
        (0, 0)
    } else if iv != 0 && ov == 0 {
        (5u32 << 12, 0)
    } else if iv != 0 {
        ((1u32 << 20) | (3u32 << 12), (0x8100u32 << 16) | (ov as u32))
    } else {
        (1u32 << 12, (0x8100u32 << 16) | (ov as u32))
    }
}

/// Builds the 32-byte SDT 0x0d ACL ZCAM lookup key `(out_port, in_vid)`.
pub fn build_mcast_acl_key32(out_port: u8, in_vid: u16) -> [u8; 32] {
    let mut k = [0u8; 32];
    let iv = (in_vid & VLAN_VID_MASK).to_le_bytes();
    k[12] = iv[0];
    k[13] = iv[1];
    k[29] = out_port & 0x3f;
    k
}

/// Builds the 16-byte Stage-1 IPv4 multicast ZCAM key (`zx279133_mcast_build_key_v4()`).
pub fn build_mcast_key_v4(key: &McastKey) -> [u8; 16] {
    let mut out = [0u8; 16];
    let dip = u32::from_be_bytes([key.dst[0], key.dst[1], key.dst[2], key.dst[3]]);
    out[6..10].copy_from_slice(&dip.to_le_bytes());
    if key.is_sg {
        let sip = u32::from_be_bytes([key.src[0], key.src[1], key.src[2], key.src[3]]);
        out[10..14].copy_from_slice(&sip.to_le_bytes());
    }
    let iv = (key.in_vid & VLAN_VID_MASK).to_le_bytes();
    out[14] = iv[0];
    out[15] = iv[1];
    out
}

/// Builds the 48-byte Stage-1 IPv6 multicast ZCAM key (`zx279133_mcast_build_key_v6()`).
pub fn build_mcast_key_v6(key: &McastKey) -> [u8; 48] {
    let mut out = [0u8; 48];
    let mut i = 0usize;
    while i < 16 {
        out[14 + i] = key.dst[15 - i];
        i += 1;
    }
    if key.is_sg {
        let mut i = 0usize;
        while i < 16 {
            out[30 + i] = key.src[15 - i];
            i += 1;
        }
    }
    let iv = (key.in_vid & VLAN_VID_MASK).to_le_bytes();
    out[46] = iv[0];
    out[47] = iv[1];
    out
}

/// Caller-owned refcounted SDT 0x0d multicast ACL allocator (`MCAST_MAX_ACLS = 128`).
pub struct McastAclTable<'a> {
    entries: &'a mut [McastAclEntry],
    active_acls: u32,
}

impl<'a> McastAclTable<'a> {
    pub fn new(entries: &'a mut [McastAclEntry]) -> Result<Self, i32> {
        if entries.is_empty() || entries.len() > MCAST_MAX_ACLS {
            return Err(EINVAL);
        }
        let mut active = 0u32;
        for e in entries.iter() {
            if e.active {
                active += 1;
            }
        }
        Ok(Self {
            entries,
            active_acls: active,
        })
    }

    #[inline]
    pub const fn active_acls(&self) -> u32 {
        self.active_acls
    }

    #[inline]
    pub fn entry(&self, idx: usize) -> Option<&McastAclEntry> {
        self.entries.get(idx)
    }

    /// Acquires (increments refcount or reserves a free slot for) an SDT 0x0d
    /// ACL mapping `(out_port, in_vid) -> out_vid`.
    ///
    /// - Returns `Ok((slot_idx, true))` when newly created (caller must install
    ///   in ZCAM; call [`Self::rollback_new`] if ZCAM alloc/write fails).
    /// - Returns `Ok((slot_idx, false))` when sharing an identical existing ACL
    ///   (`refcnt` incremented).
    /// - Returns `Err(EEXIST)` if `(out_port, in_vid)` is already mapped to a
    ///   conflicting `out_vid`.
    /// - Returns `Err(ENOSPC)` when all slots are full.
    pub fn acquire(&mut self, out_port: u8, in_vid: u16, out_vid: u16) -> Result<(usize, bool), i32> {
        let iv = in_vid & VLAN_VID_MASK;
        let ov = out_vid & VLAN_VID_MASK;
        let len = self.entries.len();
        let mut free_idx = len;

        let mut i = 0usize;
        while i < len {
            if let Some(a) = self.entries.get_mut(i) {
                if !a.active {
                    if free_idx == len {
                        free_idx = i;
                    }
                } else if a.out_port == out_port && a.in_vid == iv {
                    if a.out_vid != ov {
                        return Err(EEXIST);
                    }
                    if a.refcnt == u32::MAX {
                        return Err(ENOSPC);
                    }
                    a.refcnt += 1;
                    return Ok((i, false));
                }
            }
            i += 1;
        }

        if free_idx == len {
            return Err(ENOSPC);
        }
        if let Some(a) = self.entries.get_mut(free_idx) {
            *a = McastAclEntry {
                active: true,
                out_port,
                in_vid: iv,
                out_vid: ov,
                _pad: 0,
                refcnt: 1,
                zblock: 0,
                zcell: 0,
                zaddr: 0,
                _pad2: 0,
            };
            self.active_acls = self.active_acls.saturating_add(1);
            return Ok((free_idx, true));
        }
        Err(EINVAL)
    }

    /// Records hardware ZCAM coordinates on a newly acquired ACL slot.
    pub fn bind_zcam(&mut self, slot_idx: usize, zblock: u8, zcell: u8, zaddr: u8) -> i32 {
        let Some(a) = self.entries.get_mut(slot_idx) else {
            return EINVAL;
        };
        if !a.active {
            return ENOENT;
        }
        a.zblock = zblock;
        a.zcell = zcell;
        a.zaddr = zaddr;
        OK
    }

    /// Rolls back a newly acquired (`refcnt == 1`) ACL slot on HW install failure.
    pub fn rollback_new(&mut self, slot_idx: usize) -> i32 {
        let Some(a) = self.entries.get_mut(slot_idx) else {
            return EINVAL;
        };
        if !a.active || a.refcnt != 1 {
            return ENOENT;
        }
        *a = McastAclEntry::EMPTY;
        self.active_acls = self.active_acls.saturating_sub(1);
        OK
    }

    /// Releases one reference to `(out_port, in_vid)`.
    /// Returns `Ok((slot_idx, true))` when refcount hit 0 and HW clear + ZCAM
    /// release is needed, `Ok((slot_idx, false))` when still referenced, or
    /// `Err(ENOENT)` on double-release / missing entry.
    pub fn release(&mut self, out_port: u8, in_vid: u16) -> Result<(usize, bool), i32> {
        let iv = in_vid & VLAN_VID_MASK;
        let len = self.entries.len();
        let mut i = 0usize;
        while i < len {
            if let Some(a) = self.entries.get_mut(i) {
                if a.active && a.out_port == out_port && a.in_vid == iv {
                    if a.refcnt > 1 {
                        a.refcnt -= 1;
                        return Ok((i, false));
                    }
                    *a = McastAclEntry::EMPTY;
                    self.active_acls = self.active_acls.saturating_sub(1);
                    return Ok((i, true));
                }
            }
            i += 1;
        }
        Err(ENOENT)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::vec;
    use std::vec::Vec;

    fn make_raw_v4(dip: [u8; 4], in_vid: u16, ports: &[(u8, u16)]) -> McastMdbRawEntry {
        let mut targets = [McastTarget::EMPTY; MCAST_MAX_PORTS];
        for (i, &(p, ov)) in ports.iter().take(MCAST_MAX_PORTS).enumerate() {
            targets[i] = McastTarget {
                hw_port: p,
                _pad: 0,
                out_vid: ov,
            };
        }
        McastMdbRawEntry {
            key: McastKey::v4_star(dip, in_vid),
            host_joined: false,
            dev_has_mc: false,
            has_src_filter: false,
            port_overflow: false,
            has_deliverable_mrouter: false,
            has_unsupported_port: false,
            port_count: ports.len() as u8,
            _pad: 0,
            targets,
        }
    }

    #[test]
    fn mdb_256_entry_prefilter_rejects_ctrl_host_conflicts_and_keeps_valid_groups() {
        let mut raw: Vec<McastMdbRawEntry> = Vec::with_capacity(MCAST_MDB_ENTRIES);

        // First 192 entries: link-local 224.0.0.x (mDNS/IGMP) and SSDP 239.255.255.250
        for i in 0..190u8 {
            raw.push(make_raw_v4([224, 0, 0, (i % 250) + 1], 45, &[(1, 0)]));
        }
        raw.push(make_raw_v4([239, 255, 255, 250], 45, &[(1, 0)])); // IPv4 SSDP
        let mut v6_ssdp = make_raw_v4([0; 4], 45, &[(1, 0)]);
        v6_ssdp.key = McastKey::v6_star(
            [0xff, 0x05, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x0c],
            45,
        );
        raw.push(v6_ssdp); // IPv6 site-local SSDP

        // 1 local host-joined IPTV group (udpxy / zte-iptv-msd coexistence -> skip!)
        let mut host_g = make_raw_v4([239, 1, 1, 1], 45, &[(1, 0)]);
        host_g.host_joined = true;
        raw.push(host_g);

        // 1 source-filtered IGMPv3 group -> skip_topo
        let mut sf_g = make_raw_v4([239, 1, 1, 2], 45, &[(1, 0)]);
        sf_g.has_src_filter = true;
        raw.push(sf_g);

        // Valid IPTV groups sitting PAST entry 192 (proving 256-entry pre-filter, Patch 768!)
        // Provide unsorted targets [(3, 0), (1, 0), (3, 0)] to verify dedup & sorting!
        raw.push(make_raw_v4([239, 2, 1, 1], 45, &[(3, 0), (1, 0), (3, 0)]));
        // Second group with conflicting ACL on (port=1, in_vid=45 -> out_vid=99 != 0) MUST be skipped
        raw.push(make_raw_v4([239, 2, 1, 2], 45, &[(1, 99)]));
        // Valid IPv6 global multicast group ff0e::1234
        let mut v6_ok = make_raw_v4([0; 4], 45, &[(2, 45), (1, 0)]);
        v6_ok.key = McastKey::v6_star(
            [0xff, 0x0e, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x12, 0x34],
            45,
        );
        raw.push(v6_ok);

        assert!(raw.len() <= MCAST_MDB_ENTRIES);
        let mut desired = vec![McastDesired::EMPTY; MCAST_MAX_GROUPS];
        let stats = filter_mdb_snapshot(&raw, &mut desired);

        assert_eq!(stats.skipped_ctrl, 192);
        assert_eq!(stats.skipped_host, 1);
        assert_eq!(stats.skipped_topo, 2); // sf_g + ACL conflict
        assert_eq!(stats.accepted, 2);

        // Verify targets sorted & deduped: (1, 0), (3, 0)
        assert_eq!(desired[0].port_count, 2);
        assert_eq!(desired[0].targets[0].hw_port, 1);
        assert_eq!(desired[0].targets[1].hw_port, 3);
        assert!(desired[1].key.is_ipv6);
        assert_eq!(desired[1].targets[0].hw_port, 1);
        assert_eq!(desired[1].targets[1].hw_port, 2);
    }

    #[test]
    fn incremental_diff_planner_remove_before_install_and_double_buffered_update() {
        let mut hw = vec![McastHwGroup::EMPTY; MCAST_MAX_GROUPS];
        let g0_key = McastKey::v4_star([239, 10, 0, 1], 45);
        let g1_key = McastKey::v4_star([239, 10, 0, 2], 45);
        let g2_key = McastKey::v4_star([239, 10, 0, 3], 45);

        // Slot 0: obsolete (will be removed in Phase 2a and reused by g2 in Phase 2b!)
        hw[0].active = true;
        hw[0].key = g0_key;
        hw[0].bank = 0;
        hw[0].group_id_start = mcast_bank_gid(0, 0);
        hw[0].port_count = 1;
        hw[0].targets[0] = McastTarget { hw_port: 1, _pad: 0, out_vid: 0 };

        // Slot 1: stays active, ports will change (1 -> 1, 2) -> double-buffered bank 0 -> 1!
        hw[1].active = true;
        hw[1].key = g1_key;
        hw[1].bank = 0;
        hw[1].group_id_start = mcast_bank_gid(1, 0);
        hw[1].port_count = 1;
        hw[1].targets[0] = McastTarget { hw_port: 1, _pad: 0, out_vid: 0 };

        let mut d1 = McastDesired::EMPTY;
        d1.key = g1_key;
        d1.port_count = 2;
        d1.targets[0] = McastTarget { hw_port: 1, _pad: 0, out_vid: 0 };
        d1.targets[1] = McastTarget { hw_port: 2, _pad: 0, out_vid: 0 };

        let mut d2 = McastDesired::EMPTY;
        d2.key = g2_key;
        d2.port_count = 1;
        d2.targets[0] = McastTarget { hw_port: 3, _pad: 0, out_vid: 45 };

        let desired = [d1, d2];
        let mut ops = [McastDiffOp::EMPTY; 8];
        let sum = plan_mcast_diff(&hw, &desired, &mut ops);

        assert_eq!(sum.removes, 1);
        assert_eq!(sum.updates, 1);
        assert_eq!(sum.installs, 1);
        assert_eq!(sum.ops_written, 3);

        // Op 0 MUST be Remove of slot 0
        assert_eq!(ops[0].kind, McastDiffOpKind::Remove);
        assert_eq!(ops[0].hw_slot, 0);
        assert_eq!(ops[0].old_gid_start, mcast_bank_gid(0, 0));

        // Op 1 MUST be double-buffered Update of slot 1 (bank 0 -> 1)
        assert_eq!(ops[1].kind, McastDiffOpKind::Update);
        assert_eq!(ops[1].hw_slot, 1);
        assert_eq!(ops[1].next_bank, 1);
        assert_eq!(ops[1].old_gid_start, mcast_bank_gid(1, 0));
        assert_eq!(ops[1].new_gid_start, mcast_bank_gid(1, 1));

        // Op 2 MUST reuse freshly-freed slot 0 for Install of g2!
        assert_eq!(ops[2].kind, McastDiffOpKind::Install);
        assert_eq!(ops[2].hw_slot, 0);
        assert_eq!(ops[2].desired_idx, 1);
        assert_eq!(ops[2].new_gid_start, mcast_bank_gid(0, 0));
    }

    #[test]
    fn acl_refcount_allocator_conflict_detection_and_vlan_opcodes() {
        let mut entries = vec![McastAclEntry::EMPTY; MCAST_MAX_ACLS];
        let mut tbl = McastAclTable::new(&mut entries).unwrap();

        // First acquire creates slot 0 with refcnt=1
        assert_eq!(tbl.acquire(1, 45, 0), Ok((0, true)));
        assert_eq!(tbl.bind_zcam(0, 2, 4, 0x3a), OK);
        assert_eq!(tbl.active_acls(), 1);

        // Second identical acquire shares slot 0 -> refcnt=2
        assert_eq!(tbl.acquire(1, 45, 0), Ok((0, false)));
        assert_eq!(tbl.entry(0).unwrap().refcnt, 2);

        // Conflicting out_vid for same (port=1, in_vid=45) -> EEXIST
        assert_eq!(tbl.acquire(1, 45, 100), Err(EEXIST));

        // First release decrements refcnt 2 -> 1 (no HW clear yet)
        assert_eq!(tbl.release(1, 45), Ok((0, false)));
        assert_eq!(tbl.active_acls(), 1);

        // Second release hits 0 -> signals HW clear & frees slot
        assert_eq!(tbl.release(1, 45), Ok((0, true)));
        assert_eq!(tbl.active_acls(), 0);

        // Double-release rejected with ENOENT
        assert_eq!(tbl.release(1, 45), Err(ENOENT));

        // Verify all 4 SDT 0x0d VLAN opcodes
        assert_eq!(encode_mcast_acl_r40_r41(45, 45), (0, 0)); // transparent
        assert_eq!(encode_mcast_acl_r40_r41(45, 0), (5 << 12, 0)); // strip outer
        assert_eq!(
            encode_mcast_acl_r40_r41(45, 100),
            ((1 << 20) | (3 << 12), (0x8100 << 16) | 100)
        ); // replace outer
        assert_eq!(
            encode_mcast_acl_r40_r41(0, 100),
            (1 << 12, (0x8100 << 16) | 100)
        ); // push outer

        // Verify Stage-1 IPv4/IPv6 key builders
        let k4 = build_mcast_key_v4(&McastKey::v4_sg([10, 0, 0, 1], [239, 1, 2, 3], 45));
        assert_eq!(u32::from_le_bytes([k4[6], k4[7], k4[8], k4[9]]), 0xef01_0203);
        assert_eq!(u32::from_le_bytes([k4[10], k4[11], k4[12], k4[13]]), 0x0a00_0001);
        assert_eq!(u16::from_le_bytes([k4[14], k4[15]]), 45);
    }
}
