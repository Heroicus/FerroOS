// SPDX-License-Identifier: GPL-2.0-only
//! Multi-WAN role & link transition selective-flush planner (Patch 749).
//!
//! Decides the minimal selective flush (`wanid`, `ifindex`, or `port_mask`)
//! versus a global reset across PON/Ethernet WAN link transitions, role mask
//! reconfigurations, and `/dev/zx279133-ctl` `ZTE_NPU_CTL_IOC_WAN_BINDING`
//! queries while preserving offloaded flows on unaffected WANs.

use super::errno::{EINVAL, OK};
use super::key::VLAN_VID_MASK;
use super::tunnel::WANID_COUNT;

/// Sentinel indicating no active global WAN hardware port (`ZX279133_WAN_PORT_NONE`).
pub const WAN_PORT_NONE: u8 = 0xff;

/// Valid hardware port bitmask covering ports `0..=6`.
pub const HW_PORT_MASK_VALID: u32 = 0x7f;

/// Ethernet WAN priority scan order (`zx279133_multi_active_wan_for_mask()`, Patch 406/749).
pub const ETH_WAN_PRIORITY_ORDER: [u8; 6] = [6, 5, 4, 3, 2, 1];

/// `ZTE_NPU_WAN_BIND_F_FLUSH` flag for `ZTE_NPU_CTL_IOC_WAN_BINDING` (Patch 749).
pub const WAN_BIND_F_FLUSH: u32 = 1 << 0;

/// Hardware multi-WAN topology snapshot passed into the transition planner.
#[repr(C)]
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct DualWanTopology {
    pub has_pon_port: bool,
    pub pon_hw_port: u8,
    pub pon_link_up: bool,
    pub hardware_prepared: bool,
    pub active_global_wan_port: u8,
    pub _pad: [u8; 3],
    /// Number of active pure-L2 PON bridges (keeps PON primary when `> 0`).
    pub l2br_pon_active_count: u32,
    /// Bitmask of hardware ports (`0..=6`) currently configured with WAN role.
    pub multi_wan_mask: u32,
    /// Bitmask of physically present hardware ports (`0..=6`).
    pub hw_present_mask: u32,
    /// Bitmask of Ethernet hardware ports (`0..=6`) whose PHY link is currently up.
    pub eth_link_up_mask: u32,
}

/// Minimal invalidation action chosen by the Dual-WAN planner.
#[repr(u8)]
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum FlushKind {
    /// No flows need to be invalidated (unaffected concurrent WANs preserved).
    None = 0,
    /// Selective flush of flows bound to the hardware ports in `flush_port_mask`.
    PortMask = 1,
    /// Selective flush of flows whose ingress or egress base ifindex equals `flush_ifindex`.
    Ifindex = 2,
    /// Selective flush of one WANID slot (`0..31`) plus exact matching reply peer.
    Wanid = 3,
    /// Global flowtable reset required (e.g. PON <-> Ethernet global WAN transition).
    FullReset = 4,
}

/// Complete transition plan returned to the NPU datapath controller.
#[repr(C)]
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct WanTransitionPlan {
    pub flush_kind: FlushKind,
    pub old_active_wan: u8,
    pub next_active_wan: u8,
    pub sync_port_modes: bool,
    pub set_global_wan_port: bool,
    pub _pad: [u8; 3],
    pub flush_port_mask: u32,
    pub flush_ifindex: i32,
    pub flush_wanid: i16,
    pub _pad2: u16,
}

#[inline]
const fn port_bit(hw_port: u8) -> u32 {
    if hw_port < 32 {
        1u32 << (hw_port as u32)
    } else {
        0
    }
}

/// Returns `true` if `hw_port` is the board's PON hardware port.
#[inline]
pub const fn is_pon_hw_port(topo: &DualWanTopology, hw_port: u8) -> bool {
    topo.has_pon_port && hw_port == topo.pon_hw_port
}

/// Returns `true` when switching between two distinct non-PON Ethernet WAN
/// ports (`zx279133_multi_eth_to_eth_switch()`, Patch 749).
#[inline]
pub const fn is_eth_to_eth_switch(topo: &DualWanTopology, old_wan: u8, new_wan: u8) -> bool {
    old_wan != WAN_PORT_NONE
        && new_wan != WAN_PORT_NONE
        && !is_pon_hw_port(topo, old_wan)
        && !is_pon_hw_port(topo, new_wan)
}

/// Selects the active global WAN hardware port for `wan_mask`, bit-exact with
/// `zx279133_multi_active_wan_for_mask()` (Patches 406 & 749).
pub const fn select_active_wan_for_mask(topo: &DualWanTopology, wan_mask: u32) -> u8 {
    let pon = topo.pon_hw_port;
    let pon_bit = port_bit(pon);

    if topo.has_pon_port {
        if topo.l2br_pon_active_count > 0
            || (wan_mask & !pon_bit) == 0
            || ((wan_mask & pon_bit) != 0 && topo.pon_link_up)
        {
            return pon;
        }
    }

    // First pass: highest-priority present Ethernet WAN with link UP.
    let mut i = 0usize;
    while i < ETH_WAN_PRIORITY_ORDER.len() {
        let p = ETH_WAN_PRIORITY_ORDER[i];
        let b = port_bit(p);
        if !(topo.has_pon_port && p == pon)
            && (wan_mask & b) != 0
            && (topo.hw_present_mask & b) != 0
            && (topo.eth_link_up_mask & b) != 0
        {
            return p;
        }
        i += 1;
    }

    if topo.has_pon_port && (wan_mask & pon_bit) != 0 {
        return pon;
    }

    // Second pass: highest-priority present Ethernet WAN even if link is down.
    let mut i = 0usize;
    while i < ETH_WAN_PRIORITY_ORDER.len() {
        let p = ETH_WAN_PRIORITY_ORDER[i];
        let b = port_bit(p);
        if !(topo.has_pon_port && p == pon)
            && (wan_mask & b) != 0
            && (topo.hw_present_mask & b) != 0
        {
            return p;
        }
        i += 1;
    }

    if topo.has_pon_port {
        pon
    } else {
        WAN_PORT_NONE
    }
}

/// Plans flow invalidation and global WAN switching on a PHY/carrier link
/// transition (`zx279133-main.c` / `zx279133-offload-api.c`, Patch 749).
///
/// - Unchanged global WAN port -> `FlushKind::None`.
/// - Live Ethernet-to-Ethernet switch where `old_wan` link is still UP ->
///   `FlushKind::None` (zero flows dropped!).
/// - Ethernet-to-Ethernet failover where `old_wan` link went DOWN ->
///   `FlushKind::PortMask` covering ONLY `BIT(old_wan)`.
/// - PON `<->` Ethernet or `NONE <-> active` switch -> `FlushKind::FullReset`.
pub const fn plan_link_transition(topo: &DualWanTopology) -> WanTransitionPlan {
    let old_wan = topo.active_global_wan_port;
    let target = select_active_wan_for_mask(topo, topo.multi_wan_mask);

    if !topo.hardware_prepared || target == old_wan {
        return WanTransitionPlan {
            flush_kind: FlushKind::None,
            old_active_wan: old_wan,
            next_active_wan: target,
            sync_port_modes: false,
            set_global_wan_port: false,
            _pad: [0; 3],
            flush_port_mask: 0,
            flush_ifindex: 0,
            flush_wanid: -1,
            _pad2: 0,
        };
    }

    let (flush_kind, flush_port_mask) = if is_eth_to_eth_switch(topo, old_wan, target) {
        let old_bit = port_bit(old_wan);
        if (topo.eth_link_up_mask & old_bit) == 0 {
            (FlushKind::PortMask, old_bit)
        } else {
            (FlushKind::None, 0)
        }
    } else {
        (FlushKind::FullReset, 0)
    };

    WanTransitionPlan {
        flush_kind,
        old_active_wan: old_wan,
        next_active_wan: target,
        sync_port_modes: true,
        set_global_wan_port: true,
        _pad: [0; 3],
        flush_port_mask,
        flush_ifindex: 0,
        flush_wanid: -1,
        _pad2: 0,
    }
}

/// Plans flow invalidation when `multi_wan_mask` changes (LAN `<->` WAN role
/// flip, `zx279133_multi_port_wan_sync_mask()`, Patch 749).
///
/// - When `changed == 0`, delegates to [`plan_link_transition`].
/// - Forces `FlushKind::FullReset` only if PON's role bit flipped OR the
///   global WAN switched outside an Ethernet-to-Ethernet SSCH transition.
/// - Otherwise flushes ONLY `changed` ports (`FlushKind::PortMask`), keeping
///   all offloaded flows on unaffected WANs intact.
pub const fn plan_role_change(topo: &DualWanTopology, new_wan_mask: u32) -> WanTransitionPlan {
    let old_mask = topo.multi_wan_mask;
    let changed = old_mask ^ new_wan_mask;
    if changed == 0 {
        return plan_link_transition(topo);
    }

    let old_wan = topo.active_global_wan_port;
    let next_wan = select_active_wan_for_mask(topo, new_wan_mask);
    let pon_changed = topo.has_pon_port && (changed & port_bit(topo.pon_hw_port)) != 0;
    let full_reset = pon_changed
        || (topo.hardware_prepared
            && next_wan != old_wan
            && !is_eth_to_eth_switch(topo, old_wan, next_wan));

    let (flush_kind, flush_port_mask) = if full_reset {
        (FlushKind::FullReset, 0)
    } else {
        (FlushKind::PortMask, changed & HW_PORT_MASK_VALID)
    };

    WanTransitionPlan {
        flush_kind,
        old_active_wan: old_wan,
        next_active_wan: next_wan,
        sync_port_modes: topo.hardware_prepared,
        set_global_wan_port: topo.hardware_prepared && next_wan != old_wan,
        _pad: [0; 3],
        flush_port_mask,
        flush_ifindex: 0,
        flush_wanid: -1,
        _pad2: 0,
    }
}

/// Validates and builds an explicit selective-flush plan by WANID (`-1` = all,
/// `0..31` = single WANID slot, Patch 749 `flush_wanid`).
pub const fn plan_explicit_wanid_flush(wanid: i32) -> Result<WanTransitionPlan, i32> {
    if wanid < -1 || wanid >= (WANID_COUNT as i32) {
        return Err(EINVAL);
    }
    let kind = if wanid < 0 {
        FlushKind::FullReset
    } else {
        FlushKind::Wanid
    };
    Ok(WanTransitionPlan {
        flush_kind: kind,
        old_active_wan: WAN_PORT_NONE,
        next_active_wan: WAN_PORT_NONE,
        sync_port_modes: false,
        set_global_wan_port: false,
        _pad: [0; 3],
        flush_port_mask: 0,
        flush_ifindex: 0,
        flush_wanid: wanid as i16,
        _pad2: 0,
    })
}

/// Validates and builds an explicit selective-flush plan by base `ifindex`.
pub const fn plan_explicit_ifindex_flush(ifindex: i32) -> Result<WanTransitionPlan, i32> {
    if ifindex <= 0 {
        return Err(EINVAL);
    }
    Ok(WanTransitionPlan {
        flush_kind: FlushKind::Ifindex,
        old_active_wan: WAN_PORT_NONE,
        next_active_wan: WAN_PORT_NONE,
        sync_port_modes: false,
        set_global_wan_port: false,
        _pad: [0; 3],
        flush_port_mask: 0,
        flush_ifindex: ifindex,
        flush_wanid: -1,
        _pad2: 0,
    })
}

/// Validates and builds an explicit selective-flush plan by hardware `port_mask`.
pub const fn plan_explicit_port_mask_flush(port_mask: u32) -> Result<WanTransitionPlan, i32> {
    if port_mask == 0 || (port_mask & !HW_PORT_MASK_VALID) != 0 {
        return Err(EINVAL);
    }
    Ok(WanTransitionPlan {
        flush_kind: FlushKind::PortMask,
        old_active_wan: WAN_PORT_NONE,
        next_active_wan: WAN_PORT_NONE,
        sync_port_modes: false,
        set_global_wan_port: false,
        _pad: [0; 3],
        flush_port_mask: port_mask,
        flush_ifindex: 0,
        flush_wanid: -1,
        _pad2: 0,
    })
}

/// Per-flow WAN binding identity used for selective `flush_wanid` peer follow
/// and `ZTE_NPU_CTL_IOC_WAN_BINDING` matching (Patch 749).
#[repr(C)]
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct FlowWanBinding {
    pub upstream: bool,
    pub wanid: u8,
    pub binding_vid: u16,
    pub wan_sid: u16,
    pub _pad: u16,
    pub binding_ifindex: i32,
    pub fblock_id: u64,
}

/// Validates whether a downstream `peer` looked up via `entry.reply_key`
/// should be retired alongside an upstream `entry` during `flush_wanid(wanid)`
/// (Patch 749). Prevents over-flushing a shared downstream WANID slot that
/// serves multiple concurrent WANs.
#[inline]
pub const fn wanid_flush_should_retire_peer(
    upstream_entry: &FlowWanBinding,
    peer: &FlowWanBinding,
    target_wanid: u8,
) -> bool {
    upstream_entry.upstream
        && upstream_entry.wanid == target_wanid
        && !peer.upstream
        && peer.wanid != target_wanid
        && peer.fblock_id == upstream_entry.fblock_id
        && peer.wan_sid == upstream_entry.wan_sid
        && peer.binding_ifindex == upstream_entry.binding_ifindex
        && peer.binding_vid == upstream_entry.binding_vid
}

/// Validates `struct zte_npu_wan_binding_req` fields (Patch 749).
#[inline]
pub const fn validate_wan_binding_req(
    version: u32,
    expected_version: u32,
    flags: u32,
    ifindex: u32,
    vlan_id: u16,
    pppoe_sid: u16,
    reserved: u32,
) -> i32 {
    if version != expected_version
        || reserved != 0
        || (flags & !WAN_BIND_F_FLUSH) != 0
        || ifindex == 0
        || ifindex > (i32::MAX as u32)
        || vlan_id >= VLAN_VID_MASK
        || pppoe_sid == 0xffff
    {
        return EINVAL;
    }
    OK
}

/// Matches a flow entry against a `ZTE_NPU_CTL_IOC_WAN_BINDING` selector
/// (`pppoe_sid == 0` selects the entire L2 `(ifindex, vlan_id)` binding).
#[inline]
pub const fn wan_binding_matches_entry(
    entry: &FlowWanBinding,
    req_ifindex: i32,
    req_vlan_id: u16,
    req_pppoe_sid: u16,
) -> bool {
    entry.binding_ifindex == req_ifindex
        && entry.binding_vid == req_vlan_id
        && (req_pppoe_sid == 0 || entry.wan_sid == req_pppoe_sid)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn base_dual_eth_topo() -> DualWanTopology {
        // Board without PON (or PON unused): Eth WAN on ports 5 and 6
        DualWanTopology {
            has_pon_port: false,
            pon_hw_port: 0,
            pon_link_up: false,
            hardware_prepared: true,
            active_global_wan_port: 6,
            _pad: [0; 3],
            l2br_pon_active_count: 0,
            multi_wan_mask: (1 << 5) | (1 << 6),
            hw_present_mask: (1 << 1) | (1 << 2) | (1 << 3) | (1 << 4) | (1 << 5) | (1 << 6),
            eth_link_up_mask: (1 << 5) | (1 << 6),
        }
    }

    #[test]
    fn eth_to_eth_link_down_uses_selective_port_mask_not_full_reset() {
        let mut topo = base_dual_eth_topo();
        // Port 6 (active WAN) link drops while port 5 stays UP
        topo.eth_link_up_mask = 1 << 5;
        let plan = plan_link_transition(&topo);
        assert_eq!(plan.flush_kind, FlushKind::PortMask);
        assert_eq!(plan.flush_port_mask, 1 << 6);
        assert_eq!(plan.old_active_wan, 6);
        assert_eq!(plan.next_active_wan, 5);
        assert!(plan.sync_port_modes);
        assert!(plan.set_global_wan_port);

        // Live concurrent Eth-to-Eth promotion (port 6 comes back UP while port 5 is active & UP):
        // ZERO flows flushed!
        let mut promo = base_dual_eth_topo();
        promo.active_global_wan_port = 5;
        promo.eth_link_up_mask = (1 << 5) | (1 << 6);
        let plan2 = plan_link_transition(&promo);
        assert_eq!(plan2.flush_kind, FlushKind::None);
        assert_eq!(plan2.next_active_wan, 6);
        assert!(plan2.set_global_wan_port);
    }

    #[test]
    fn pon_to_eth_transition_forces_full_reset_while_secondary_eth_role_flip_is_selective() {
        let mut topo = DualWanTopology {
            has_pon_port: true,
            pon_hw_port: 0,
            pon_link_up: true,
            hardware_prepared: true,
            active_global_wan_port: 0, // PON is active
            _pad: [0; 3],
            l2br_pon_active_count: 0,
            multi_wan_mask: (1 << 0) | (1 << 5), // PON + Eth5 concurrent dual-WAN
            hw_present_mask: (1 << 0) | (1 << 4) | (1 << 5) | (1 << 6),
            eth_link_up_mask: (1 << 4) | (1 << 5),
        };

        // Adding Eth4 as a third WAN while PON remains primary -> selective flush ONLY port 4!
        let add_p4 = plan_role_change(&topo, (1 << 0) | (1 << 4) | (1 << 5));
        assert_eq!(add_p4.flush_kind, FlushKind::PortMask);
        assert_eq!(add_p4.flush_port_mask, 1 << 4);
        assert_eq!(add_p4.next_active_wan, 0);

        // Removing Eth5 back to LAN while PON remains primary -> selective flush ONLY port 5!
        let rm_p5 = plan_role_change(&topo, 1 << 0);
        assert_eq!(rm_p5.flush_kind, FlushKind::PortMask);
        assert_eq!(rm_p5.flush_port_mask, 1 << 5);

        // Dropping PON link -> switches global WAN from PON(0) to Eth(5) -> MUST FullReset!
        topo.pon_link_up = false;
        let failover = plan_link_transition(&topo);
        assert_eq!(failover.flush_kind, FlushKind::FullReset);
        assert_eq!(failover.next_active_wan, 5);

        // Flipping PON role bit off -> MUST FullReset!
        topo.pon_link_up = true;
        let drop_pon = plan_role_change(&topo, 1 << 5);
        assert_eq!(drop_pon.flush_kind, FlushKind::FullReset);
        assert_eq!(drop_pon.next_active_wan, 5);
    }

    #[test]
    fn explicit_flushes_and_shared_downstream_wanid_peer_safety() {
        assert_eq!(plan_explicit_wanid_flush(-1).unwrap().flush_kind, FlushKind::FullReset);
        assert_eq!(plan_explicit_wanid_flush(3).unwrap().flush_kind, FlushKind::Wanid);
        assert_eq!(plan_explicit_wanid_flush(32), Err(EINVAL));
        assert_eq!(plan_explicit_ifindex_flush(0), Err(EINVAL));
        assert_eq!(plan_explicit_ifindex_flush(7).unwrap().flush_ifindex, 7);
        assert_eq!(plan_explicit_port_mask_flush(0), Err(EINVAL));
        assert_eq!(plan_explicit_port_mask_flush(1 << 7), Err(EINVAL));
        assert_eq!(plan_explicit_port_mask_flush(1 << 6).unwrap().flush_port_mask, 1 << 6);

        let up = FlowWanBinding {
            upstream: true,
            wanid: 2,
            binding_vid: 41,
            wan_sid: 0x0042,
            _pad: 0,
            binding_ifindex: 9,
            fblock_id: 1,
        };
        let matching_dn = FlowWanBinding {
            upstream: false,
            wanid: 16, // shared downstream slot
            ..up
        };
        let other_wan_dn = FlowWanBinding {
            upstream: false,
            wanid: 16,
            binding_ifindex: 10, // different WAN sharing downstream slot 16
            ..up
        };
        assert!(wanid_flush_should_retire_peer(&up, &matching_dn, 2));
        assert!(!wanid_flush_should_retire_peer(&up, &other_wan_dn, 2));

        assert_eq!(validate_wan_binding_req(1, 1, WAN_BIND_F_FLUSH, 9, 41, 0x42, 0), OK);
        assert_eq!(validate_wan_binding_req(1, 1, 2, 9, 41, 0, 0), EINVAL);
        assert_eq!(validate_wan_binding_req(1, 1, 0, 9, 4095, 0, 0), EINVAL);
        assert_eq!(validate_wan_binding_req(1, 1, 0, 9, 41, 0xffff, 0), EINVAL);
        assert!(wan_binding_matches_entry(&up, 9, 41, 0));
        assert!(wan_binding_matches_entry(&up, 9, 41, 0x0042));
        assert!(!wan_binding_matches_entry(&up, 9, 41, 0x0043));
    }
}
