// SPDX-License-Identifier: GPL-2.0-only
//! ZX279133 NPU-side Wi-Fi WOE, TCF 5 Iron Laws, Iron Rule #4, PS Barrier,
//! Ring Safety & L1 SER, and RX Trap Classification engine.
//!
//! Strictly `#![no_std]` (no `std`, no `alloc`, no `f32`/`f64`, no heap
//! allocation, no panicking indexing). All mutable state lives in caller-owned
//! fixed-size [`FnkWoeArena`] initialized in place (`<= 512 B` stack frames).

pub mod ps_barrier;
pub mod ring_ser;
pub mod rx_trap;
pub mod stats;
pub mod tcf_fsm;
pub mod vport;

// Supplemental Linux `asm-generic/errno*.h` negative constants not in `ferro-kcore-abi`.
pub const EEXIST: i32 = -17;
pub const ENODEV: i32 = -19;
pub const EOVERFLOW: i32 = -75;
pub const ENETDOWN: i32 = -100;
pub const ETIMEDOUT: i32 = -110;
pub const EINPROGRESS: i32 = -115;
pub const ECANCELED: i32 = -125;

pub use ps_barrier::{
    fnk_dekker_enter_hold, fnk_dekker_ps_hold_verify, fnk_dekker_wake_clear, FnkCpuDmadEpoch,
    FnkCpuDmadSnap, FnkDekkerPsHoldState, FnkDekkerVerdict, FnkPsBarrierAction,
    FnkPsBarrierTable, FnkVportPsBarrier, FnkVportPuntEpoch,
};
pub use ring_ser::{
    fnk_idm_rls_decide, fnk_woe_ser_tx_ready_133, fnk_woe_tkpla_can_resync,
    fnk_woe_tkpla_validate_entry, fnk_woe_tok_flush_rsv, fnk_woe_tok_recycle_one,
    fnk_woe_validate_ddr_geometry, FnkIdmRlsAction, FnkIdmRlsDecision, FnkSerAbortPlan,
    FnkSerFsm, FnkSerState, FnkTkplaEntry8b, FnkTkplaPortRange, FnkTkplaResolved,
    FnkTokRecycleAction, FnkTokRecycleResult, FnkTokRingState, FnkWoeDdrGeometry,
    FnkWoeRingSerArena,
};
pub use rx_trap::{
    fnk_rx_trap_classify, FnkRxTrapAction, FnkRxTrapDecision, FnkRxTrapInput,
};
pub use stats::{
    fnk_eq2_verify, FnkBandLinkStats, FnkEq2Report, FnkRetireStage, FnkRxTrapStats,
    FnkVportStats, FnkWoeStatsArena,
};
pub use tcf_fsm::{
    tcf_compute_bases, tcf_default_qid, tcf_is_private_qid, FnkLockDomain, FnkTcfBook,
    FnkTcfDozePlan, FnkTcfHwPrecond, FnkTcfOwner, FnkTcfQueryPlan, FnkTcfSection, FnkTcfStaKey,
    FnkTcfStepOrder, FnkWoeschWriteOrder, TCF_LAYOUT,
};
pub use vport::{
    is_valid_unicast_mac, mac_hash_bucket, FnkMldAdmitReq, FnkMldAdmitRes, FnkMldRetireRecord,
    FnkOwnerCheck, FnkStaEntry, FnkTaAliasEntry, FnkVportTable, FnkWifiSlot,
};

/// Unified caller-owned fixed-size NPU WOE state arena.
///
/// Allocated once by `npu.ko` (e.g. `kvzalloc` / `devm_kzalloc`) and initialized
/// strictly in place via [`FnkWoeArena::init`] with `<= 256 B` stack usage.
#[repr(C)]
pub struct FnkWoeArena {
    pub vports: FnkVportTable,
    pub tcf: FnkTcfBook,
    pub ps: FnkPsBarrierTable,
    pub rings: FnkWoeRingSerArena,
    pub stats: FnkWoeStatsArena,
}

impl FnkWoeArena {
    /// Initializes every sub-arena in place with zero heap allocation and
    /// small stack frame (`<= 256 B`).
    pub fn init(&mut self, cpu_ring_depth: u32) {
        self.vports.init();
        self.tcf.init();
        self.ps.init(cpu_ring_depth);
        self.rings.init();
        self.stats.init();
    }

    /// Quarantines a single failed MLD slot (`-EUCLEAN` on TCF/ERAM) strictly
    /// per-slot (`slot_draining_mask` / `slot_quarantine_mask`) while recording
    /// first-cause telemetry in `stats` — leaving all other 22 MLD child vports
    /// open for admission (Race 1B fix!).
    pub fn quarantine_mld_slot(
        &mut self,
        wcid: u16,
        vport: u8,
        band_idx: u8,
        gen: u32,
        errno: i32,
    ) -> Result<(), i32> {
        self.vports.quarantine_slot(vport, errno)?;
        self.stats.record_ps_error(vport, errno);
        self.stats
            .record_retire(vport, FnkRetireStage::Quarantine, errno, gen, wcid, band_idx);
        Ok(())
    }

    /// Classifies an IDM RX descriptor via [`fnk_rx_trap_classify`] and updates
    /// matching telemetry + Race 4 isolated Q11 punt/trap accounting.
    pub fn classify_and_account_rx_trap(&mut self, inp: &FnkRxTrapInput) -> FnkRxTrapDecision {
        let dec = fnk_rx_trap_classify(inp);
        if dec.is_q16_23 != 0 {
            self.stats.rx_traps.q16_23_pkts =
                self.stats.rx_traps.q16_23_pkts.saturating_add(1);
        }
        match dec.action {
            FnkRxTrapAction::RAW_TRAP62 => {
                // Race 4: Q11 0x62 RX traps are isolated from per-vport punt epochs!
                if inp.queue == 11 {
                    self.ps.note_q11_rx_trap62(1);
                }
                self.stats.record_trap62(
                    dec.source_port,
                    dec.trap_reason,
                    true,
                    dec.is_short_wifi_trap != 0,
                );
            }
            FnkRxTrapAction::SKB_TRAP62_63 => {
                if inp.queue == 11 && dec.trap_type == rx_trap::PPU_TRAP_WIFI_RX_ERR {
                    self.ps.note_q11_rx_trap62(1);
                }
                if dec.low_power_flag != 0 {
                    self.stats.rx_traps.low_power_q15_pkts =
                        self.stats.rx_traps.low_power_q15_pkts.saturating_add(1);
                    if dec.is_short_wifi_trap != 0 {
                        self.stats.rx_traps.short_trap_pkts =
                            self.stats.rx_traps.short_trap_pkts.saturating_add(1);
                    }
                } else if dec.reorder_flag == 0 && dec.trap_type == rx_trap::PPU_TRAP_WIFI_RX_ERR {
                    self.stats.record_trap62(
                        dec.source_port,
                        dec.trap_reason,
                        false,
                        dec.is_short_wifi_trap != 0,
                    );
                } else {
                    self.stats.rx_traps.trap63_pkts =
                        self.stats.rx_traps.trap63_pkts.saturating_add(1);
                    if dec.is_short_wifi_trap != 0 {
                        self.stats.rx_traps.short_trap_pkts =
                            self.stats.rx_traps.short_trap_pkts.saturating_add(1);
                    }
                }
            }
            FnkRxTrapAction::TRAP64_TX_PUNT => {
                self.stats.rx_traps.trap64_tx_pkts =
                    self.stats.rx_traps.trap64_tx_pkts.saturating_add(1);
                let _ = self.ps.note_vport_punt_enqueued(dec.target_vport);
            }
            FnkRxTrapAction::Meta3WifiEgress => {
                self.stats.rx_traps.meta3_wf_pkts =
                    self.stats.rx_traps.meta3_wf_pkts.saturating_add(1);
                let _ = self.ps.note_vport_punt_enqueued(dec.target_vport);
            }
            FnkRxTrapAction::DropShortTrap => {
                self.stats.rx_traps.short_trap_drops =
                    self.stats.rx_traps.short_trap_drops.saturating_add(1);
            }
            FnkRxTrapAction::NormalStack => {}
        }
        dec
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ferro_kcore_abi::errno::{EUCLEAN, OK};
    use std::boxed::Box;

    /// End-to-end integration test across `FnkWoeArena` verifying Races 1A, 1B,
    /// 4, 5, and 6 simultaneously on a caller-owned heap-zeroed arena.
    #[test]
    fn arena_end_to_end_all_races_eradicated() {
        let mut arena: Box<FnkWoeArena> = unsafe { Box::new_zeroed().assume_init() };
        arena.init(ring_ser::OEM48M_CPU_RING_DEPTH);
        arena.tcf.set_enabled(true, true);

        // Bind parent VAP and admit 2 MLD peers.
        let parent = arena
            .vports
            .bind_vap(1, [0x02, 0x00, 0x00, 0xaa, 0xbb, 0x01], 1, 0, 0)
            .unwrap();
        let peer_a = arena
            .vports
            .mld_admit(&FnkMldAdmitReq {
                parent_vport: parent,
                band_idx: 1,
                bss_idx: 0,
                direct: 1,
                start_ps: 0,
                _pad: 0,
                wcid: 3,
                bssid: [0x02, 0x00, 0x00, 0xaa, 0xbb, 0x10],
                mac: [0xa6, 0xb0, 0x4d, 0xf6, 0xae, 0xe0],
                now_us: 1000,
            })
            .unwrap();
        arena.vports.mark_mld_programmed(3, peer_a.vport, false).unwrap();

        let key_a = FnkTcfStaKey {
            sta_slot: peer_a.sta_slot,
            wcid: 3,
            vport: peer_a.vport,
            band_idx: 1,
            bss_idx: 0,
            mld5: 1,
            mac: [0xa6, 0xb0, 0x4d, 0xf6, 0xae, 0xe0],
            _pad: [0; 2],
        };
        let _qid_a = arena.tcf.pin(&key_a).unwrap();

        // Enter micro-doze on peer A under leaf TcfHwDomain (Race 6)
        let hw0 = FnkTcfHwPrecond {
            ext_reg: 0,
            gate_reg: 0,
            cfg_reg: 1,
            fill_time_reg: tcf_fsm::TCF_FILL_TIME_EXPECTED,
            hw_fill: 1024,
            hw_cap: 65536,
        };
        let doze_plan = arena
            .tcf
            .plan_doze_rate(&key_a, &hw0, 8, 4096, false, false, false)
            .unwrap();
        assert_eq!(doze_plan.lock_domain, FnkLockDomain::TcfHwDomain);
        assert_eq!(doze_plan.requires_datapath_lock, 0);
        assert_eq!(arena.tcf.commit_shape_result(peer_a.sta_slot, &doze_plan, OK, OK), OK);

        // Escalate peer A while sta_dirty=true -> Race 1A Iron Rule #4 holds!
        let hw_doze = FnkTcfHwPrecond {
            hw_fill: 8,
            hw_cap: 4096,
            ..hw0
        };
        let esc = arena
            .tcf
            .plan_ps_transition(&key_a, &hw_doze, true, true, false, false)
            .unwrap();
        assert_eq!(esc.step_order, FnkTcfStepOrder::EramIdmThenWoesch);
        assert_eq!(esc.defer_woesch_until_eram_fenced, 1);

        // Quarantine peer A's slot with -EUCLEAN -> Race 1B: peer B STILL admits!
        arena
            .quarantine_mld_slot(3, peer_a.vport, 1, peer_a.generation, EUCLEAN)
            .unwrap();
        let peer_b = arena
            .vports
            .mld_admit(&FnkMldAdmitReq {
                parent_vport: parent,
                band_idx: 1,
                bss_idx: 0,
                direct: 1,
                start_ps: 0,
                _pad: 0,
                wcid: 4,
                bssid: [0x02, 0x00, 0x00, 0xaa, 0xbb, 0x10],
                mac: [0x02, 0x11, 0x22, 0x33, 0x44, 0x55],
                now_us: 2000,
            })
            .expect("Race 1B: peer B must admit while peer A is quarantined");
        assert_ne!(peer_b.vport, peer_a.vport);

        // Classify continuous 0x62 raw traps + 0x64 punt on peer B -> Race 4 isolated!
        let raw62 = FnkRxTrapInput {
            meta0: 0x0000_1462,
            meta3: 0,
            word1: 49u32 << 16,
            len: 16,
            queue: 11,
            flags: rx_trap::RX_TRAP_F_WOE_ACTIVE | rx_trap::RX_TRAP_F_RAW_CB_READY,
        };
        for _ in 0..100 {
            assert_eq!(
                arena.classify_and_account_rx_trap(&raw62).action,
                FnkRxTrapAction::RAW_TRAP62
            );
        }
        let punt64 = FnkRxTrapInput {
            meta0: ((peer_b.vport as u32) << 16) | 0x64,
            meta3: 0,
            word1: 0,
            len: 1200,
            queue: 11,
            flags: rx_trap::RX_TRAP_F_WOE_ACTIVE,
        };
        assert_eq!(
            arena.classify_and_account_rx_trap(&punt64).action,
            FnkRxTrapAction::TRAP64_TX_PUNT
        );
        let ep_b = arena.ps.snapshot_vport_punt_epoch(peer_b.vport).unwrap();
        assert_eq!(ep_b.enqueued, 1);
        assert_eq!(arena.ps.q11_rx_trap62_seen, 100);
        arena.ps.note_vport_punt_xmitted(peer_b.vport).unwrap();
        assert!(arena.ps.is_vport_punt_drained(peer_b.vport, ep_b.enqueued));
    }
}
