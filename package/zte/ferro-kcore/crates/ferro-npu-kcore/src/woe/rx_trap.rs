// SPDX-License-Identifier: GPL-2.0-only
//! Stateless NAPI/SoftIRQ IDM RX descriptor classifier for ZX279133 Wi-Fi WOE.
//!
//! Implements exact bit-level demuxing for:
//! - `meta3` `'WF'` (`0x57468000 | vport`, Patch `745` D-15a egress steering)
//! - `RAW_TRAP62` zero-SKB fastpath (Patch `781` HW RRO 3.1 `trap_type == 0x62`)
//! - `SKB_TRAP62_63` (fallback `0x62`, legacy `0x63` reorder, `word1 BIT(29)`,
//!   and Queue 15 13-byte low-power `RX_DMAD`)
//! - `TRAP64_TX_PUNT` (`trap_type == 0x64` downlink Wi-Fi TX trap, Patch `428`)
//! - Short-trap drop (`len < 12`, or `len < 14` outside valid short Wi-Fi traps)
//!
//! Strictly `#![no_std]`, stateless, zero panics, tiny stack frame (`<= 64 B`).

/// Standard Ethernet header length (`ETH_HLEN`).
pub const ETH_HLEN: u16 = 14;
/// Minimum valid short Wi-Fi WOE trap descriptor length (`428`/`772`).
pub const IDM_RX_SHORT_TRAP_MIN: u16 = 12;
/// Queue 15 low-power 13-byte RX_DMAD queue number (`428`).
pub const IDM_LOW_POWER_QUEUE: u8 = 15;
/// Queue 15 low-power RX_DMAD payload length (`428`).
pub const IDM_LOW_POWER_LEN: u16 = 13;
/// Base queue index for dedicated Wi-Fi RX queues (`16..=23`).
pub const IDM_WIFI_RX_QUEUE_BASE: u8 = 16;

/// Hardware Wi-Fi logical vport range (`16..=47`).
pub const WIFI_VPORT_BASE: u8 = 16;
pub const WIFI_VPORT_MAX: u8 = 47;

/// WOE hardware source port range (`49` = WOE0/Band0 .. `54`).
pub const WOE_SRC_PORT_MIN: u8 = 49;
pub const WOE_SRC_PORT_MAX: u8 = 54;

/// PPU `metadata[3]` `'WF'` egress steering mask & magic (`745`).
pub const PPU_META3_WIFI_MASK: u32 = 0xffff_ffc0;
pub const PPU_META3_WIFI_MAGIC: u32 = 0x5746_8000;

/// PPU trap type codes (`428`/`772`/`781`).
pub const PPU_TRAP_WIFI_RX_ERR: u8 = 0x62;
pub const PPU_TRAP_WIFI_RX_NOBA: u8 = 0x63;
pub const PPU_TRAP_WIFI_TX: u8 = 0x64;
pub const PPU_TRAP_WIFI_RX: u8 = 0x65;

/// `word1` BIT(29): HW BA Reorder flag.
pub const IDM_WORD1_REORDER_BIT: u32 = 1u32 << 29;

/// Input capability/state flags for [`FnkRxTrapInput::flags`].
pub const RX_TRAP_F_WOE_ACTIVE: u8 = 1 << 0;
pub const RX_TRAP_F_RAW_CB_READY: u8 = 1 << 1;
pub const RX_TRAP_F_WOE_EXT_DESC_32B: u8 = 1 << 2;
pub const RX_TRAP_F_IS_XSK: u8 = 1 << 3;
pub const RX_TRAP_F_IS_USB: u8 = 1 << 4;

/// C-ABI input descriptor words and NAPI context flags for classification.
#[repr(C)]
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub struct FnkRxTrapInput {
    /// `le32_to_cpu(desc->metadata[0])`.
    pub meta0: u32,
    /// `le32_to_cpu(desc->metadata[3])`.
    pub meta3: u32,
    /// `le32_to_cpu(desc->length_flags)` (`word1`).
    pub word1: u32,
    /// Frame payload length in bytes.
    pub len: u16,
    /// IDM RX queue index (`0..=23`).
    pub queue: u8,
    /// Bitmask of `RX_TRAP_F_*` runtime flags.
    pub flags: u8,
}

/// Classification outcome emitted by [`fnk_rx_trap_classify`].
#[repr(u8)]
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
#[allow(non_camel_case_types)]
pub enum FnkRxTrapAction {
    /// Not a Wi-Fi WOE trap; continue normal Linux Ethernet/IP NAPI RX.
    NormalStack = 0,
    /// `meta3 == 0x57468000 | vport` (`'WF'`): steer to `target_vport` egress.
    Meta3WifiEgress = 1,
    /// Patch `781` zero-SKB, zero-page-alloc raw `0x62` trap fastpath.
    RAW_TRAP62 = 2,
    /// SKB-backed `0x62` / `0x63` / `BIT(29)` reorder / Q15 13B low-power trap.
    SKB_TRAP62_63 = 3,
    /// Patch `428` downlink Wi-Fi TX punt (`0x64`): MUST egress via `dev_queue_xmit`,
    /// NEVER `netif_receive_skb`.
    TRAP64_TX_PUNT = 4,
    /// Malformed short frame/trap (`len < 12` or non-trap `len < 14`): drop & reuse.
    DropShortTrap = 5,
}

/// C-ABI classification verdict emitted by [`fnk_rx_trap_classify`].
#[repr(C)]
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub struct FnkRxTrapDecision {
    pub action: FnkRxTrapAction,
    pub trap_type: u8,
    pub trap_reason: u8,
    pub source_port: u8,
    /// Target egress vport for `Meta3WifiEgress` and `TRAP64_TX_PUNT` (`0` otherwise).
    pub target_vport: u8,
    /// `1` if `word1 BIT(29)` (reorder flag) is set.
    pub reorder_flag: u8,
    /// `1` if Queue 15 13-byte low-power `RX_DMAD` trap.
    pub low_power_flag: u8,
    /// `1` if `12 <= len < 14` valid short Wi-Fi trap.
    pub is_short_wifi_trap: u8,
    /// `1` if arrived on dedicated Wi-Fi queue `16..=23`.
    pub is_q16_23: u8,
    pub _pad: [u8; 3],
}

#[inline]
const fn is_wifi_vport(port: u8) -> bool {
    port >= WIFI_VPORT_BASE && port <= WIFI_VPORT_MAX
}

/// Stateless NAPI/SoftIRQ IDM RX descriptor classifier (`428`/`745`/`772`/`781`).
///
/// Precedence strictly matches the verified kernel hotpath:
/// 1. Short-length validation (`< 12` always dropped; `12..14` allowed ONLY for
///    valid WOE RX traps when `!woe_ext_desc_32b && woe_active`).
/// 2. Patch `781` `RAW_TRAP62` interception BEFORE page_pool/SKB allocation
///    (requires `!xsk && !usb && !woe_ext_desc_32b && raw_cb && woe_active &&
///    trap_type == 0x62 && !reorder_flag && !meta3_wf`).
/// 3. USB frames fall through to `NormalStack`.
/// 4. Patch `745` D-15a `meta3` `'WF'` (`0x57468000 | vport`) egress steering
///    using `vport` carried in `meta3[5:0]` (`16..=47`).
/// 5. Patch `428` `TRAP64_TX_PUNT` (`0x64 && !reorder_flag`) with 3-tier target
///    vport fallback: `meta0[21:16] -> word1[28:23] -> source_port`.
/// 6. `SKB_TRAP62_63` (`0x62`, `0x63`, `reorder_flag`, or Q15 13B `low_power_flag`).
/// 7. `NormalStack`.
#[inline]
pub const fn fnk_rx_trap_classify(inp: &FnkRxTrapInput) -> FnkRxTrapDecision {
    let trap_type = (inp.meta0 & 0xff) as u8;
    let trap_reason = ((inp.meta0 >> 8) & 0xff) as u8;
    let source_port = ((inp.word1 >> 16) & 0x3f) as u8;
    let reorder_flag = (inp.word1 & IDM_WORD1_REORDER_BIT) != 0;

    let woe_active = (inp.flags & RX_TRAP_F_WOE_ACTIVE) != 0;
    let raw_cb_ready = (inp.flags & RX_TRAP_F_RAW_CB_READY) != 0;
    let ext_desc_32b = (inp.flags & RX_TRAP_F_WOE_EXT_DESC_32B) != 0;
    let is_xsk = (inp.flags & RX_TRAP_F_IS_XSK) != 0;
    let is_usb = (inp.flags & RX_TRAP_F_IS_USB) != 0;

    let meta3_magic_ok = (inp.meta3 & PPU_META3_WIFI_MASK) == PPU_META3_WIFI_MAGIC;
    let meta3_vport = (inp.meta3 & 0x3f) as u8;
    let meta3_wf_valid = meta3_magic_ok && is_wifi_vport(meta3_vport);

    let low_power_flag = inp.queue == IDM_LOW_POWER_QUEUE
        && !reorder_flag
        && trap_type != PPU_TRAP_WIFI_RX_ERR
        && trap_type != PPU_TRAP_WIFI_RX_NOBA
        && trap_type != PPU_TRAP_WIFI_TX
        && trap_type != PPU_TRAP_WIFI_RX
        && source_port >= WOE_SRC_PORT_MIN
        && source_port <= WOE_SRC_PORT_MAX
        && inp.len == IDM_LOW_POWER_LEN;

    let is_short_wifi_trap = inp.len >= IDM_RX_SHORT_TRAP_MIN
        && inp.len < ETH_HLEN
        && !ext_desc_32b
        && woe_active
        && (trap_type == PPU_TRAP_WIFI_RX_ERR
            || trap_type == PPU_TRAP_WIFI_RX_NOBA
            || reorder_flag
            || low_power_flag);

    let is_q16_23 = if inp.queue >= IDM_WIFI_RX_QUEUE_BASE {
        1u8
    } else {
        0u8
    };

    let mut out = FnkRxTrapDecision {
        action: FnkRxTrapAction::NormalStack,
        trap_type,
        trap_reason,
        source_port,
        target_vport: 0,
        reorder_flag: if reorder_flag { 1 } else { 0 },
        low_power_flag: if low_power_flag { 1 } else { 0 },
        is_short_wifi_trap: if is_short_wifi_trap { 1 } else { 0 },
        is_q16_23,
        _pad: [0; 3],
    };

    // 1. Drop short frames that are not legitimate short WOE traps.
    if inp.len < IDM_RX_SHORT_TRAP_MIN || (!is_short_wifi_trap && inp.len < ETH_HLEN) {
        out.action = FnkRxTrapAction::DropShortTrap;
        return out;
    }

    // 2. Patch 781 zero-SKB RAW_TRAP62 fastpath (checked before SKB allocation).
    // Note: in Patch 781, any `meta3` carrying `'WF'` magic excludes RAW_TRAP62.
    if !is_xsk
        && !is_usb
        && !ext_desc_32b
        && raw_cb_ready
        && woe_active
        && trap_type == PPU_TRAP_WIFI_RX_ERR
        && !reorder_flag
        && !meta3_magic_ok
    {
        out.action = FnkRxTrapAction::RAW_TRAP62;
        return out;
    }

    // 3. USB frames are never steered via Wi-Fi WOE trap handlers.
    if is_usb {
        return out;
    }

    // 4. Patch 745 D-15a meta3 'WF' (0x57468000 | da_port) egress steering.
    if meta3_wf_valid {
        out.action = FnkRxTrapAction::Meta3WifiEgress;
        out.target_vport = meta3_vport;
        return out;
    }

    // 5. Patch 428 P0 Guardrail #4: trap 0x64 downlink Wi-Fi TX punt.
    if woe_active && trap_type == PPU_TRAP_WIFI_TX && !reorder_flag {
        let meta0_port = ((inp.meta0 >> 16) & 0x3f) as u8;
        let word1_dst_port = ((inp.word1 >> 23) & 0x3f) as u8;
        let dst_port = if is_wifi_vport(meta0_port) {
            meta0_port
        } else if is_wifi_vport(word1_dst_port) {
            word1_dst_port
        } else {
            source_port
        };
        out.action = FnkRxTrapAction::TRAP64_TX_PUNT;
        out.target_vport = dst_port;
        return out;
    }

    // 6. SKB-backed 0x62/0x63 / reorder / Q15 13B low-power RX traps.
    if woe_active
        && (reorder_flag
            || low_power_flag
            || trap_type == PPU_TRAP_WIFI_RX_ERR
            || trap_type == PPU_TRAP_WIFI_RX_NOBA)
    {
        out.action = FnkRxTrapAction::SKB_TRAP62_63;
        return out;
    }

    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn classifies_trap62_raw_vs_skb_and_reasons() {
        // Patch 781 RAW_TRAP62 fastpath when raw CB is registered
        let raw_inp = FnkRxTrapInput {
            meta0: 0x0000_1462, // reason=0x14, trap=0x62
            meta3: 0,
            word1: 49u32 << 16, // source_port=49 (WOE0)
            len: 16,            // 16B rxdmad_c
            queue: 11,
            flags: RX_TRAP_F_WOE_ACTIVE | RX_TRAP_F_RAW_CB_READY,
        };
        let dec = fnk_rx_trap_classify(&raw_inp);
        assert_eq!(dec.action, FnkRxTrapAction::RAW_TRAP62);
        assert_eq!(dec.trap_type, 0x62);
        assert_eq!(dec.trap_reason, 0x14);
        assert_eq!(dec.source_port, 49);
        assert_eq!(dec.reorder_flag, 0);
        assert_eq!(dec.low_power_flag, 0);

        // Without raw CB -> falls back to SKB_TRAP62_63
        let mut skb_inp = raw_inp;
        skb_inp.flags = RX_TRAP_F_WOE_ACTIVE;
        assert_eq!(
            fnk_rx_trap_classify(&skb_inp).action,
            FnkRxTrapAction::SKB_TRAP62_63
        );

        // Under XSK or 32B ext desc -> bypasses RAW_TRAP62 to SKB_TRAP62_63
        let mut xsk_inp = raw_inp;
        xsk_inp.flags = RX_TRAP_F_WOE_ACTIVE | RX_TRAP_F_RAW_CB_READY | RX_TRAP_F_IS_XSK;
        assert_eq!(
            fnk_rx_trap_classify(&xsk_inp).action,
            FnkRxTrapAction::SKB_TRAP62_63
        );

        // Reorder bit set on 0x62 -> SKB_TRAP62_63 (never RAW_TRAP62)
        let mut reo_inp = raw_inp;
        reo_inp.word1 |= IDM_WORD1_REORDER_BIT;
        let rdec = fnk_rx_trap_classify(&reo_inp);
        assert_eq!(rdec.action, FnkRxTrapAction::SKB_TRAP62_63);
        assert_eq!(rdec.reorder_flag, 1);
    }

    #[test]
    fn classifies_trap63_trap64_meta3_short_and_q15_low_power() {
        // Legacy trap 0x63 reorder -> SKB_TRAP62_63
        let t63 = FnkRxTrapInput {
            meta0: 0x0000_0263,
            meta3: 0,
            word1: 51u32 << 16,
            len: 48,
            queue: 16,
            flags: RX_TRAP_F_WOE_ACTIVE | RX_TRAP_F_RAW_CB_READY,
        };
        let d63 = fnk_rx_trap_classify(&t63);
        assert_eq!(d63.action, FnkRxTrapAction::SKB_TRAP62_63);
        assert_eq!(d63.trap_type, 0x63);
        assert_eq!(d63.is_q16_23, 1);

        // Trap 0x64 downlink TX punt: prefers meta0[21:16], then word1[28:23], then source_port
        let t64_meta0 = FnkRxTrapInput {
            meta0: (22u32 << 16) | 0x64,
            meta3: 0,
            word1: (25u32 << 23) | (16u32 << 16),
            len: 128,
            queue: 11,
            flags: RX_TRAP_F_WOE_ACTIVE,
        };
        let d64a = fnk_rx_trap_classify(&t64_meta0);
        assert_eq!(d64a.action, FnkRxTrapAction::TRAP64_TX_PUNT);
        assert_eq!(d64a.target_vport, 22);

        let t64_word1 = FnkRxTrapInput {
            meta0: 0x64, // meta0 port=0 (invalid)
            meta3: 0,
            word1: (25u32 << 23) | (16u32 << 16),
            len: 128,
            queue: 11,
            flags: RX_TRAP_F_WOE_ACTIVE,
        };
        assert_eq!(fnk_rx_trap_classify(&t64_word1).target_vport, 25);

        let t64_src = FnkRxTrapInput {
            meta0: 0x64,
            meta3: 0,
            word1: 19u32 << 16,
            len: 128,
            queue: 11,
            flags: RX_TRAP_F_WOE_ACTIVE,
        };
        assert_eq!(fnk_rx_trap_classify(&t64_src).target_vport, 19);

        // Patch 745 meta3 'WF' (0x57468000 | vport) steers even when source_port is PON (0)
        let wf = FnkRxTrapInput {
            meta0: 0x62, // even if meta0 happens to have 0x62, 'WF' magic wins over RAW_TRAP62!
            meta3: PPU_META3_WIFI_MAGIC | 27,
            word1: 0, // ingress port 0 (PON/WAN)
            len: 1500,
            queue: 11,
            flags: RX_TRAP_F_WOE_ACTIVE | RX_TRAP_F_RAW_CB_READY,
        };
        let dwf = fnk_rx_trap_classify(&wf);
        assert_eq!(dwf.action, FnkRxTrapAction::Meta3WifiEgress);
        assert_eq!(dwf.target_vport, 27);

        // Short traps: < 12 always dropped; 12..14 dropped for normal frames; 13B Q15 accepted!
        let too_short = FnkRxTrapInput {
            meta0: 0x62,
            meta3: 0,
            word1: 49u32 << 16,
            len: 11,
            queue: 11,
            flags: RX_TRAP_F_WOE_ACTIVE | RX_TRAP_F_RAW_CB_READY,
        };
        assert_eq!(
            fnk_rx_trap_classify(&too_short).action,
            FnkRxTrapAction::DropShortTrap
        );

        let short_normal = FnkRxTrapInput {
            meta0: 0x00,
            meta3: 0,
            word1: 0,
            len: 13,
            queue: 11,
            flags: RX_TRAP_F_WOE_ACTIVE,
        };
        assert_eq!(
            fnk_rx_trap_classify(&short_normal).action,
            FnkRxTrapAction::DropShortTrap
        );

        let q15_lp = FnkRxTrapInput {
            meta0: 0x00,
            meta3: 0,
            word1: 50u32 << 16,
            len: 13,
            queue: 15,
            flags: RX_TRAP_F_WOE_ACTIVE,
        };
        let dlp = fnk_rx_trap_classify(&q15_lp);
        assert_eq!(dlp.action, FnkRxTrapAction::SKB_TRAP62_63);
        assert_eq!(dlp.low_power_flag, 1);
        assert_eq!(dlp.is_short_wifi_trap, 1);

        // Normal Ethernet packet with woe_active=0 -> NormalStack
        let eth = FnkRxTrapInput {
            meta0: 0x62,
            meta3: 0,
            word1: 0,
            len: 64,
            queue: 0,
            flags: 0,
        };
        assert_eq!(
            fnk_rx_trap_classify(&eth).action,
            FnkRxTrapAction::NormalStack
        );
    }
}
