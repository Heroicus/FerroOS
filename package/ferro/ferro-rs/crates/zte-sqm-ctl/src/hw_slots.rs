// SPDX-License-Identifier: GPL-2.0-only
//! ZX279133 NPU Hardware MAC Rate-Limit Slot Manager adapter over
//! `ferro_common::rate_slots` (zero logic duplication).

use ferro_sys::uapi_npu::{zte_npu_clients_resp, ZTE_NPU_CTL_MAX_CLIENTS};

pub use ferro_common::rate_slots::{
    bit_s_to_npu_bytes_per_sec, kbps_to_bit_s, kbps_to_npu_bytes_per_sec,
    npu_bytes_per_sec_to_kbps, HostLimitRule, HwClientReadback, HwRateSlotEntry, HwRateSlotManager,
    HwSlotCounts, HwSlotState, SlotAllocationError, SlotMutationOutcome, MAX_HW_RATE_SLOTS,
};

use crate::parse::parse_mac_str;
use crate::uci::UciDoc;

const _: () = assert!(MAX_HW_RATE_SLOTS == ZTE_NPU_CTL_MAX_CLIENTS);

/// Reconstruct an [`HwRateSlotManager`] from ZTE UCI `host_limit` sections,
/// live kernel `/dev/zx279133-ctl` `GET_CLIENTS` snapshot, and currently online MACs.
pub fn from_snapshot(
    uci_doc: Option<&UciDoc>,
    hw_resp: Option<&zte_npu_clients_resp>,
    online_macs: &[[u8; 6]],
) -> HwRateSlotManager {
    let mut rules = Vec::new();
    if let Some(doc) = uci_doc {
        for s in &doc.secs {
            if s.stype != "host_limit" {
                continue;
            }
            let Some(mac) = parse_mac_str(s.get("mac", "")) else {
                continue;
            };
            let up_kbps = s.get_u32("up_kbps", 0);
            let down_kbps = s.get_u32("down_kbps", 0);
            if up_kbps == 0 && down_kbps == 0 {
                continue;
            }
            rules.push(HostLimitRule {
                mac,
                up_kbps,
                down_kbps,
            });
        }
    }

    let mut hw_clients = Vec::new();
    if let Some(resp) = hw_resp {
        let cnt = (resp.count as usize).min(ZTE_NPU_CTL_MAX_CLIENTS);
        hw_clients.reserve(cnt);
        for ce in &resp.entries[..cnt] {
            hw_clients.push(HwClientReadback {
                mac: ce.mac,
                slot: ce.slot,
                programmed: ce.programmed != 0,
                error: ce.error,
                burst_bytes: ce.burst_bytes,
                upload_bps: ce.upload_bps,
                download_bps: ce.download_bps,
            });
        }
    }

    HwRateSlotManager::from_rules_and_hw(&rules, &hw_clients, online_macs)
}
