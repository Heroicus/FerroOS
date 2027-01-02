// SPDX-License-Identifier: GPL-2.0-only
//! Downlink flow-offload PLCR 4095 binding, Wi-Fi WMM AC mapping, and cascaded
//! leaf PLCR policy for ZX279133 NPU SQM.
//!
//! Fixes three live downlink regressions:
//! 1. **Q0-Q2 Hard Bypass of `PLCR 4095`**: `Q0` (ctrl/ICMP/DNS/NTP), `Q1`
//!    (gaming/VoIP), and `Q2` (interactive/ACK/speedtest probes) NEVER bind
//!    `PLCR 4095`; ONLY `Q3..=Q7` bind `PLCR 4095` with `fast[23]` `YELLOW_ECN`.
//! 2. **Decouple `Q6` from Wi-Fi `AC_BK`**: `Q6` elephant downloads map to
//!    `AC_BE` (`DSCP 0x00`, keeping 6 ms TXOP & 5000 us AQL); ONLY explicit `Q7`
//!    BT/P2P maps to `AC_BK` (`DSCP 0x08`).
//! 3. **Drop Redundant Cascaded Leaf PLCR**: forbids cascading `0x53510002`
//!    `ds_bulk` leaf PLCR on `Q6` whenever `PLCR 4095` is active; only permits
//!    `0x53510001` `ds_bt` leaf PLCR on explicit `Q7` BT/P2P when `ds_bt_mode == Police`,
//!    anchored to nominal base bandwidth (zero compounding with autorate).

use super::plcr_math::{
    fnk_sqm_plcr4095_calc, FnkPlcr4095Input, FnkPlcr4095Profile, FnkWanEncap,
    FNK_SQM_MAX_RATE_KBPS, FNK_WAN_DL_PLCR_ALT_ID, FNK_WAN_DL_PLCR_PRIMARY_ID,
};
use super::{clamp_u32, min_u32, FnkDlShaperMode, ERR_EINVAL, ERR_OK};

/// `fast[23]` hardware PPU SQM control flags (`zx279133-policy.h` in patch `737`).
pub const FNK_FAST23_SQM_CASCADE_4095: u8 = 0x20;
pub const FNK_FAST23_SQM_PRE_YELLOW: u8 = 0x40;
pub const FNK_FAST23_SQM_YELLOW_ECN: u8 = 0x80;

/// Shared downstream leaf PLCR `hw_index` magic and bucket IDs (`317`).
pub const FNK_SQM_LEAF_PLCR_MAGIC: u32 = 0x5351_0000;
pub const FNK_SQM_LEAF_DS_BT_BUCKET: u32 = 1;
pub const FNK_SQM_LEAF_DS_BULK_BUCKET: u32 = 2;

/// MT7993 / `zfp-wmm` ECN-preserving DSCP values (6-bit DSCP field in `r25[5:0]`).
pub const FNK_WMM_DSCP_AC_VO: u8 = 0x30; // CS6 -> AC_VO
pub const FNK_WMM_DSCP_AC_VI: u8 = 0x20; // CS4 -> AC_VI
pub const FNK_WMM_DSCP_AC_BE: u8 = 0x00; // CS0 -> AC_BE
pub const FNK_WMM_DSCP_AC_BK: u8 = 0x08; // CS1 -> AC_BK

/// Downstream BT/P2P policing mode (`enum nf_sqm_ds_mode` in `317`).
#[repr(u8)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FnkDsBtMode {
    Off = 0,
    Police = 1,
    Software = 2,
    Auto = 3,
}

impl FnkDsBtMode {
    #[inline]
    pub const fn from_u8(v: u8) -> Option<Self> {
        match v {
            0 => Some(Self::Off),
            1 => Some(Self::Police),
            2 => Some(Self::Software),
            3 => Some(Self::Auto),
            _ => None,
        }
    }
}

/// Wi-Fi 802.11e WMM Access Category target.
#[repr(u8)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FnkWifiWmmAc {
    AcVo = 0,
    AcVi = 1,
    AcBe = 2,
    AcBk = 3,
}

/// Permitted leaf PLCR classification for a downlink flow.
#[repr(u8)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FnkLeafPlcrKind {
    None = 0,
    PerFlowCap = 1,
    DsBtQ7 = 2,
}

/// Input tuple for `fnk_sqm_offload_bind()`.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FnkOffloadBindInput {
    /// Hardware egress queue (`0..=7`).
    pub egress_queue: u8,
    /// Active downlink shaping mode (`0 = HybridEcn`, `1 = EgressTm`, `2 = PlcrOnly`).
    pub dl_shaper_mode: u8,
    /// Configured `ds_bt_mode` (`0 = Off`, `1 = Police`, `2 = Software`, `3 = Auto`).
    pub ds_bt_mode: u8,
    /// Active ping-pong WAN-DL PLCR flow ID (`4095` or `4094`; `0` defaults to `4095`).
    pub active_plcr_id: u16,
    /// Non-zero if flow is WAN ingress -> LAN/Wi-Fi egress.
    pub is_wan_dl: u8,
    /// Non-zero if WAN-DL PLCR 4095 pipe is armed and `sqm_dscp6_active` is enabled.
    pub wan_dl_pipe_enabled: u8,
    /// Non-zero if ECN CE marking on yellow tokens is enabled.
    pub ecn_ce_mark: u8,
    /// Non-zero if packet is NOT 4in6 decap (ECN mark requires accessible outer IP header).
    pub not_decap: u8,
    /// Non-zero if flow matched an explicit OAF/MAC/DSCP/elephant rule (`prio_explicit`).
    pub prio_explicit: u8,
    /// Non-zero if flow is `NF_SQM_F_EXEMPT` (whitelisted).
    pub is_exempt: u8,
    /// Non-zero if flow already has an explicit per-flow/group/PCQ cap (`0x5352`/`0x5354`).
    pub has_per_flow_cap: u8,
    /// Non-zero if egress is multi-port L3 Wi-Fi WOE (`gemport in 16..=46 && split`).
    pub is_wifi_egress: u8,
}

/// Offload binding decision emitted by `fnk_sqm_offload_bind()`.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FnkOffloadBindDecision {
    /// `true` iff flow binds WAN-DL `PLCR 4095` (NEVER true for `Q0..=Q2`).
    pub bind_plcr4095: bool,
    /// `true` iff `fast[23]` `YELLOW_ECN` (`0x80`) must be set.
    pub fast23_yellow_ecn: bool,
    /// `true` iff `fast[23]` `CASCADE_4095` (`0x20`) must be set (leaf PLCR + PLCR 4095).
    pub fast23_cascade_4095: bool,
    /// `true` iff `zfp-wmm` Wi-Fi DSCP rewrite marker (`SPR[16][24]`) should be armed.
    pub wifi_sqm_qos_rewrite: bool,
    /// `true` iff a shared downstream leaf PLCR (`ds_bt` `0x53510001`) is permitted.
    /// Always `false` for `Q6` `ds_bulk` (`0x53510002`) when `PLCR 4095` is active.
    pub allow_leaf_ds_plcr: bool,
    /// Hardware `fast[23]` SQM flag byte (`CASCADE_4095 | PRE_YELLOW | YELLOW_ECN`).
    pub fast23_flags: u8,
    /// Target Wi-Fi WMM Access Category (`Q6 -> AcBe`, ONLY `Q7 -> AcBk`).
    pub wifi_wmm_ac: FnkWifiWmmAc,
    /// Target 6-bit ECN-preserving DSCP value for `zfp-wmm`.
    pub wifi_wmm_dscp: u8,
    /// Selected leaf PLCR class (`None`, `PerFlowCap`, or `DsBtQ7`).
    pub leaf_plcr_kind: FnkLeafPlcrKind,
    pub _pad: u8,
    /// Programmed WAN-DL PLCR flow ID (`4095`/`4094` when bound, `0` when bypassed).
    pub plcr_flow_id: u16,
    /// Programmed WAN-DL meter bucket index (`2091`/`2090` when bound, `0` when bypassed).
    pub plcr_bucket: u16,
}

/// Converts a WAN-DL extended PLCR flow ID (`2100..=4095`) into its meter bucket index
/// (`32 + 64 + (flow_id - 2100)` from `340-net-zx279133-npu-tables.patch`).
#[inline]
pub const fn fnk_sqm_plcr_flow_to_bucket(flow_id: u16) -> u16 {
    if flow_id < 2100 || flow_id > 4095 {
        0
    } else {
        96 + (flow_id - 2100)
    }
}

/// Maps SQM hardware queue `0..=7` to Wi-Fi WMM AC and 6-bit DSCP (`zfp-wmm`).
///
/// Decouples `Q6` (regular elephant downloads) from `AC_BK`:
/// - `Q0, Q1 -> AC_VO` (`0x30`, CS6)
/// - `Q2     -> AC_VI` (`0x20`, CS4)
/// - `Q3..Q6 -> AC_BE` (`0x00`, CS0 — retains 6 ms TXOP & 5000 us AQL!)
/// - `Q7     -> AC_BK` (`0x08`, CS1 — ONLY explicit BT/P2P!)
#[inline]
pub const fn fnk_sqm_wifi_wmm_map(egress_queue: u8) -> (FnkWifiWmmAc, u8) {
    match egress_queue & 7 {
        0 | 1 => (FnkWifiWmmAc::AcVo, FNK_WMM_DSCP_AC_VO),
        2 => (FnkWifiWmmAc::AcVi, FNK_WMM_DSCP_AC_VI),
        7 => (FnkWifiWmmAc::AcBk, FNK_WMM_DSCP_AC_BK),
        _ => (FnkWifiWmmAc::AcBe, FNK_WMM_DSCP_AC_BE),
    }
}

/// Evaluates downlink PLCR 4095 binding, `fast[23]` flags, Wi-Fi WMM mapping,
/// and cascaded leaf PLCR admission for a hardware-offloaded flow.
pub const fn fnk_sqm_offload_bind(
    input: &FnkOffloadBindInput,
) -> Result<FnkOffloadBindDecision, i32> {
    let dl_shaper_mode = match FnkDlShaperMode::from_u8(input.dl_shaper_mode) {
        Some(m) => m,
        None => return Err(ERR_EINVAL),
    };
    let ds_bt_mode = match FnkDsBtMode::from_u8(input.ds_bt_mode) {
        Some(m) => m,
        None => return Err(ERR_EINVAL),
    };

    let q = input.egress_queue & 7;
    let (wifi_wmm_ac, wifi_wmm_dscp) = fnk_sqm_wifi_wmm_map(q);
    // Preserve patch 747 explicit-only gate for Wi-Fi WMM DSCP rewrite.
    let wifi_sqm_qos_rewrite = input.is_wifi_egress != 0 && input.prio_explicit != 0;

    let plcr4095_mode_active =
        input.wan_dl_pipe_enabled != 0 && !matches!(dl_shaper_mode, FnkDlShaperMode::EgressTm);
    let is_wan_dl = input.is_wan_dl != 0;

    // Hard Q0-Q2 bypass: control/ICMP/DNS/NTP (Q0), gaming/VoIP (Q1), and
    // interactive/ACK/speedtest probes (Q2) NEVER bind PLCR 4095.
    let bind_plcr4095 = is_wan_dl && plcr4095_mode_active && q >= 3;

    let plcr_flow_id = if bind_plcr4095 {
        if input.active_plcr_id == FNK_WAN_DL_PLCR_ALT_ID {
            FNK_WAN_DL_PLCR_ALT_ID
        } else {
            FNK_WAN_DL_PLCR_PRIMARY_ID
        }
    } else {
        0
    };
    let plcr_bucket = if bind_plcr4095 {
        fnk_sqm_plcr_flow_to_bucket(plcr_flow_id)
    } else {
        0
    };

    // Leaf PLCR policy:
    // - Explicit per-flow/group/PCQ cap (`0x5352`/`0x5354`) stays honored.
    // - When PLCR 4095 is active, NEVER cascade `0x53510002` `ds_bulk` on Q6.
    // - ONLY permit `0x53510001` `ds_bt` leaf PLCR on explicit Q7 BT/P2P when
    //   `ds_bt_mode == Police` (and non-exempt, no per-flow cap).
    let allow_leaf_ds_plcr = is_wan_dl
        && input.prio_explicit != 0
        && input.is_exempt == 0
        && input.has_per_flow_cap == 0
        && q == 7
        && matches!(ds_bt_mode, FnkDsBtMode::Police);

    let leaf_plcr_kind = if input.has_per_flow_cap != 0 {
        FnkLeafPlcrKind::PerFlowCap
    } else if allow_leaf_ds_plcr {
        FnkLeafPlcrKind::DsBtQ7
    } else {
        FnkLeafPlcrKind::None
    };

    let has_leaf = !matches!(leaf_plcr_kind, FnkLeafPlcrKind::None);
    let fast23_cascade_4095 = bind_plcr4095 && has_leaf;

    let ecn_effective = matches!(dl_shaper_mode, FnkDlShaperMode::HybridEcn)
        && input.ecn_ce_mark != 0
        && input.not_decap != 0;
    let fast23_yellow_ecn = bind_plcr4095 && ecn_effective;

    let mut fast23_flags = 0u8;
    if fast23_cascade_4095 {
        fast23_flags |= FNK_FAST23_SQM_CASCADE_4095;
    }
    if fast23_yellow_ecn {
        fast23_flags |= FNK_FAST23_SQM_YELLOW_ECN;
    }

    Ok(FnkOffloadBindDecision {
        bind_plcr4095,
        fast23_yellow_ecn,
        fast23_cascade_4095,
        wifi_sqm_qos_rewrite,
        allow_leaf_ds_plcr,
        fast23_flags,
        wifi_wmm_ac,
        wifi_wmm_dscp,
        leaf_plcr_kind,
        _pad: 0,
        plcr_flow_id,
        plcr_bucket,
    })
}

/// Returns `true` if a flowtable `FLOW_ACTION_POLICE` `hw_index` represents a
/// forbidden redundant cascaded leaf PLCR that must be dropped.
///
/// Specifically:
/// - `0x5351_xxx2` (`ds_bulk`, bucket 2): ALWAYS rejected when `plcr4095_active`
///   is `true` (or on any queue `!= 7`).
/// - `0x5351_xxx1` (`ds_bt`, bucket 1): rejected unless `egress_queue == 7` AND
///   `ds_bt_mode == FnkDsBtMode::Police` (when `plcr4095_active`).
#[inline]
pub const fn fnk_sqm_reject_cascaded_leaf(
    hw_index: u32,
    egress_queue: u8,
    plcr4095_active: bool,
    ds_bt_mode: FnkDsBtMode,
) -> bool {
    if !plcr4095_active {
        return false;
    }
    if (hw_index & 0xffff_0000) != FNK_SQM_LEAF_PLCR_MAGIC {
        return false;
    }
    let bucket = hw_index & 0x3;
    let q = egress_queue & 7;
    if bucket == FNK_SQM_LEAF_DS_BULK_BUCKET {
        // Never cascade `0x53510002` `ds_bulk` leaf PLCR when PLCR 4095 is active.
        true
    } else if bucket == FNK_SQM_LEAF_DS_BT_BUCKET {
        // Only permit `0x53510001` `ds_bt` on explicit Q7 in Police mode.
        !(q == 7 && matches!(ds_bt_mode, FnkDsBtMode::Police))
    } else {
        true
    }
}

/// Computes the tightened non-compounding leaf PLCR profile for explicit `Q7`
/// BT/P2P policing (`ds_bt_mode == Police`).
///
/// Anchored to **nominal `base_down_kbps`** (NEVER multiplied against the
/// autorate-reduced downlink ceiling -> zero `0.85 * 0.85` compounding!),
/// using unified `encap` overhead and BDP-tightened `15 ms` CBS (never `11.56 MB`).
pub fn fnk_sqm_leaf_bt_plcr_calc(
    base_down_kbps: u32,
    bt_pct: u32,
    encap: FnkWanEncap,
    unit_bps: u32,
) -> Result<FnkPlcr4095Profile, i32> {
    if base_down_kbps == 0 || bt_pct == 0 || bt_pct > 100 {
        return Err(ERR_EINVAL);
    }
    let clamped_base = clamp_u32(base_down_kbps, 1, FNK_SQM_MAX_RATE_KBPS);
    let nominal_bt_kbps = ((clamped_base as u64) * (bt_pct as u64)) / 100;
    let floor = min_u32(128, clamped_base);
    let rate_kbps = clamp_u32(nominal_bt_kbps as u32, floor, clamped_base);
    let inp = FnkPlcr4095Input {
        rate_kbps,
        unit_bps,
        ecn_cir_pct: 100,
        prev_cbs: 0,
        encap: encap as u8,
        ecn_ce_mark: 0,
        _pad: [0; 2],
    };
    fnk_sqm_plcr4095_calc(&inp)
}

/// C-ABI export: evaluate downlink PLCR 4095 binding and Wi-Fi WMM policy.
#[no_mangle]
pub extern "C" fn ferro_npu_sqm_offload_bind(
    input: *const FnkOffloadBindInput,
    out: *mut FnkOffloadBindDecision,
) -> i32 {
    if input.is_null() || out.is_null() {
        return ERR_EINVAL;
    }
    let inp = unsafe { &*input };
    match fnk_sqm_offload_bind(inp) {
        Ok(dec) => {
            unsafe {
                *out = dec;
            }
            ERR_OK
        }
        Err(rc) => rc,
    }
}

/// C-ABI export: map SQM queue `0..=7` to `zfp-wmm` 6-bit DSCP (`Q6 -> 0x00 AC_BE`, ONLY `Q7 -> 0x08 AC_BK`).
#[no_mangle]
pub extern "C" fn ferro_npu_sqm_wifi_wmm_dscp(egress_queue: u8) -> u8 {
    fnk_sqm_wifi_wmm_map(egress_queue).1
}

/// C-ABI export: return `1` if leaf PLCR `hw_index` must be rejected under active PLCR 4095.
#[no_mangle]
pub extern "C" fn ferro_npu_sqm_reject_cascaded_leaf(
    hw_index: u32,
    egress_queue: u8,
    plcr4095_active: u8,
    ds_bt_mode: u8,
) -> u8 {
    let mode = match FnkDsBtMode::from_u8(ds_bt_mode) {
        Some(m) => m,
        None => FnkDsBtMode::Off,
    };
    if fnk_sqm_reject_cascaded_leaf(hw_index, egress_queue, plcr4095_active != 0, mode) {
        1
    } else {
        0
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn base_dl_input(q: u8) -> FnkOffloadBindInput {
        FnkOffloadBindInput {
            egress_queue: q,
            dl_shaper_mode: FnkDlShaperMode::HybridEcn as u8,
            ds_bt_mode: FnkDsBtMode::Auto as u8,
            active_plcr_id: FNK_WAN_DL_PLCR_PRIMARY_ID,
            is_wan_dl: 1,
            wan_dl_pipe_enabled: 1,
            ecn_ce_mark: 1,
            not_decap: 1,
            prio_explicit: 1,
            is_exempt: 0,
            has_per_flow_cap: 0,
            is_wifi_egress: 1,
        }
    }

    #[test]
    fn q0_q1_q2_always_bypass_plcr4095_and_q3_to_q7_bind_with_yellow_ecn() {
        for q in 0..=2u8 {
            let dec = fnk_sqm_offload_bind(&base_dl_input(q)).unwrap();
            assert!(!dec.bind_plcr4095, "Q{q} must ALWAYS bypass PLCR 4095");
            assert_eq!(dec.plcr_flow_id, 0);
            assert_eq!(dec.plcr_bucket, 0);
            assert!(!dec.fast23_yellow_ecn);
            assert!(!dec.fast23_cascade_4095);
            assert_eq!(dec.fast23_flags, 0);
            assert!(!dec.allow_leaf_ds_plcr);
        }

        for q in 3..=7u8 {
            let dec = fnk_sqm_offload_bind(&base_dl_input(q)).unwrap();
            assert!(dec.bind_plcr4095, "Q{q} must bind PLCR 4095");
            assert_eq!(dec.plcr_flow_id, 4095);
            assert_eq!(dec.plcr_bucket, 2091);
            assert!(dec.fast23_yellow_ecn);
            assert_eq!(dec.fast23_flags & FNK_FAST23_SQM_YELLOW_ECN, FNK_FAST23_SQM_YELLOW_ECN);
        }
    }

    #[test]
    fn wifi_wmm_decouples_q6_from_ac_bk_only_q7_uses_ac_bk() {
        assert_eq!(fnk_sqm_wifi_wmm_map(0), (FnkWifiWmmAc::AcVo, FNK_WMM_DSCP_AC_VO));
        assert_eq!(fnk_sqm_wifi_wmm_map(1), (FnkWifiWmmAc::AcVo, FNK_WMM_DSCP_AC_VO));
        assert_eq!(fnk_sqm_wifi_wmm_map(2), (FnkWifiWmmAc::AcVi, FNK_WMM_DSCP_AC_VI));
        for q in 3..=6u8 {
            assert_eq!(
                fnk_sqm_wifi_wmm_map(q),
                (FnkWifiWmmAc::AcBe, FNK_WMM_DSCP_AC_BE),
                "Q{q} must map to AC_BE (never AC_BK)"
            );
        }
        assert_eq!(fnk_sqm_wifi_wmm_map(7), (FnkWifiWmmAc::AcBk, FNK_WMM_DSCP_AC_BK));

        // Explicit Q6 elephant on Wi-Fi stays AC_BE and forbids cascaded leaf PLCR.
        let mut q6 = base_dl_input(6);
        q6.ds_bt_mode = FnkDsBtMode::Police as u8;
        let d6 = fnk_sqm_offload_bind(&q6).unwrap();
        assert_eq!(d6.wifi_wmm_ac, FnkWifiWmmAc::AcBe);
        assert_eq!(d6.wifi_wmm_dscp, 0x00);
        assert!(!d6.allow_leaf_ds_plcr);
        assert!(!d6.fast23_cascade_4095);
        assert_eq!(d6.leaf_plcr_kind, FnkLeafPlcrKind::None);
    }

    #[test]
    fn cascaded_leaf_plcr_forbidden_on_q6_allowed_only_on_q7_police() {
        // 0x53510002 (ds_bulk) is ALWAYS rejected when PLCR 4095 is active.
        assert!(fnk_sqm_reject_cascaded_leaf(0x5351_0002, 6, true, FnkDsBtMode::Police));
        assert!(fnk_sqm_reject_cascaded_leaf(0x5351_0002, 6, true, FnkDsBtMode::Auto));
        assert!(fnk_sqm_reject_cascaded_leaf(0x5351_0002, 7, true, FnkDsBtMode::Police));

        // 0x53510001 (ds_bt) is ONLY allowed on Q7 when ds_bt_mode == Police.
        assert!(!fnk_sqm_reject_cascaded_leaf(0x5351_0001, 7, true, FnkDsBtMode::Police));
        assert!(fnk_sqm_reject_cascaded_leaf(0x5351_0001, 7, true, FnkDsBtMode::Auto));
        assert!(fnk_sqm_reject_cascaded_leaf(0x5351_0001, 6, true, FnkDsBtMode::Police));

        // Explicit per-flow cap (0x5352xxxx) is not blocked by leaf ds_bulk rejection.
        assert!(!fnk_sqm_reject_cascaded_leaf(0x5352_0001, 6, true, FnkDsBtMode::Auto));

        // Verify Q7 Police decision sets allow_leaf_ds_plcr + cascade_4095 + AC_BK.
        let mut q7 = base_dl_input(7);
        q7.ds_bt_mode = FnkDsBtMode::Police as u8;
        let d7 = fnk_sqm_offload_bind(&q7).unwrap();
        assert!(d7.bind_plcr4095);
        assert!(d7.allow_leaf_ds_plcr);
        assert!(d7.fast23_cascade_4095);
        assert_eq!(d7.leaf_plcr_kind, FnkLeafPlcrKind::DsBtQ7);
        assert_eq!(d7.wifi_wmm_ac, FnkWifiWmmAc::AcBk);
        assert_eq!(
            d7.fast23_flags,
            FNK_FAST23_SQM_CASCADE_4095 | FNK_FAST23_SQM_YELLOW_ECN
        );

        // Non-compounding Q7 leaf PLCR profile uses calibrated +8.0% PPPoE overhead, 100ms CBS, and cf_flag=0.
        let leaf_p = fnk_sqm_leaf_bt_plcr_calc(360_000, 60, FnkWanEncap::Pppoe, 0).unwrap();
        assert_eq!(leaf_p.effective_rate_kbps, 216_000);
        assert_eq!(leaf_p.pir_wire_bps, 233_280_000);
        // 100 ms = 2_916_000 bytes (anchored to nominal base_down_kbps, NOT 11.56 MB)
        assert_eq!(leaf_p.cbs, 2_916_000);
        assert_eq!(leaf_p.ebs, 0);
        assert_eq!(leaf_p.eir_tok, 0);
        assert_eq!(leaf_p.cf_flag, 0);
        assert_eq!(leaf_p.yellow_ecn, 0);
    }

    #[test]
    fn egress_tm_mode_and_uplink_never_bind_plcr4095() {
        let mut tm = base_dl_input(4);
        tm.dl_shaper_mode = FnkDlShaperMode::EgressTm as u8;
        let d_tm = fnk_sqm_offload_bind(&tm).unwrap();
        assert!(!d_tm.bind_plcr4095);
        assert_eq!(d_tm.plcr_flow_id, 0);

        let mut ul = base_dl_input(4);
        ul.is_wan_dl = 0;
        let d_ul = fnk_sqm_offload_bind(&ul).unwrap();
        assert!(!d_ul.bind_plcr4095);

        let mut plcr_only = base_dl_input(4);
        plcr_only.dl_shaper_mode = FnkDlShaperMode::PlcrOnly as u8;
        let d_po = fnk_sqm_offload_bind(&plcr_only).unwrap();
        assert!(d_po.bind_plcr4095);
        assert!(!d_po.fast23_yellow_ecn);
    }

    #[test]
    fn invalid_enum_discriminants_return_einval() {
        let mut dec = fnk_sqm_offload_bind(&base_dl_input(4)).unwrap();

        let mut bad_shaper = base_dl_input(4);
        bad_shaper.dl_shaper_mode = 3;
        assert_eq!(fnk_sqm_offload_bind(&bad_shaper), Err(ERR_EINVAL));
        assert_eq!(ferro_npu_sqm_offload_bind(&bad_shaper, &mut dec), ERR_EINVAL);

        let mut bad_bt = base_dl_input(4);
        bad_bt.ds_bt_mode = 4;
        assert_eq!(fnk_sqm_offload_bind(&bad_bt), Err(ERR_EINVAL));
        assert_eq!(ferro_npu_sqm_offload_bind(&bad_bt, &mut dec), ERR_EINVAL);
    }
}
