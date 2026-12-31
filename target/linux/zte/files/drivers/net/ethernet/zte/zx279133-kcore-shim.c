// SPDX-License-Identifier: GPL-2.0-only
/*
 * zx279133-kcore-shim.c — Linux kernel bridge for `ferro_npu_kcore.o`.
 *
 * Linked directly into `npu.ko` alongside `ferro_npu_kcore.o` so both
 * `npu.ko` and `fnoffload.ko` call the single linked Rust `.text` image
 * through GPL-exported symbols without duplicating object code.
 */

#include <linux/export.h>
#include <linux/kernel.h>
#include <linux/module.h>
#include <linux/panic.h>

#include "ferro_npu_kcore.h"

void __noreturn ferro_npu_kcore_panic(uint32_t line)
{
	panic("ferro-npu-kcore: panic at line %u\n", line);
}

/* 1. Handshake */
EXPORT_SYMBOL_GPL(ferro_npu_kcore_abi_version);

/* 2. Hardware Hashing, Checksums & ChaCha-QR Mask */
EXPORT_SYMBOL_GPL(ferro_npu_crc16_rev);
EXPORT_SYMBOL_GPL(ferro_npu_crc32_rev);
EXPORT_SYMBOL_GPL(ferro_npu_ddr_way_bucket);
EXPORT_SYMBOL_GPL(ferro_npu_ipv6_crc32);
EXPORT_SYMBOL_GPL(ferro_npu_ipv4_tun_base_csum);
EXPORT_SYMBOL_GPL(ferro_npu_sec_udp_hdr_mask16);

/* 3. /dev/zx279133-ctl Validators & Hardware Table Codecs */
EXPORT_SYMBOL_GPL(ferro_npu_ctl_validate_flow_op);
EXPORT_SYMBOL_GPL(ferro_npu_ctl_validate_mesh_roam);
EXPORT_SYMBOL_GPL(ferro_npu_ctl_validate_wan_binding);
EXPORT_SYMBOL_GPL(ferro_npu_zcam_fast_multi_encode);
EXPORT_SYMBOL_GPL(ferro_npu_zcam_fast_full_encode);
EXPORT_SYMBOL_GPL(ferro_npu_zcam_host_encode);
EXPORT_SYMBOL_GPL(ferro_npu_zcam_mul_encode);
EXPORT_SYMBOL_GPL(ferro_npu_zcam_fast_apply_meter);
EXPORT_SYMBOL_GPL(ferro_npu_wanid_nat66_encode);
EXPORT_SYMBOL_GPL(ferro_npu_wltbl_global_encode);
EXPORT_SYMBOL_GPL(ferro_npu_wltbl_bssid_encode);
EXPORT_SYMBOL_GPL(ferro_npu_wltbl_tid_encode);
EXPORT_SYMBOL_GPL(ferro_npu_plcr_pack);
EXPORT_SYMBOL_GPL(ferro_npu_plcr_unpack);

/* 4. Flow Offload Policy */
EXPORT_SYMBOL_GPL(ferro_npu_flow_is_ctrl_udp_port);
EXPORT_SYMBOL_GPL(ferro_npu_flow_hw_retry_delay_ms);
EXPORT_SYMBOL_GPL(ferro_npu_mcast_v4_allowed);
EXPORT_SYMBOL_GPL(ferro_npu_mcast_v6_allowed);

/* 5. WOE / TCF / PS Barrier / RX-Trap Engine */
EXPORT_SYMBOL_GPL(ferro_npu_rx_trap_classify);
EXPORT_SYMBOL_GPL(ferro_npu_tcf_plan_doze);
EXPORT_SYMBOL_GPL(ferro_npu_tcf_clamp_doze_params);
EXPORT_SYMBOL_GPL(ferro_npu_tcf_is_private_qid);
EXPORT_SYMBOL_GPL(ferro_npu_tcf_woesch_ind_encode);
EXPORT_SYMBOL_GPL(ferro_npu_tcf_compute_bases);
EXPORT_SYMBOL_GPL(ferro_npu_vport_slot_admit_mask);
EXPORT_SYMBOL_GPL(ferro_npu_cpu_dmad_kick_advance);
EXPORT_SYMBOL_GPL(ferro_npu_eq2_verify);
EXPORT_SYMBOL_GPL(ferro_npu_woe_validate_ddr_geometry);

/* 6. SQM Hybrid ECN, Q0-Q2 Bypass, Sustained Elephant & Egress TM */
EXPORT_SYMBOL_GPL(ferro_npu_sqm_meter_unit_bps);
EXPORT_SYMBOL_GPL(ferro_npu_sqm_plcr4095_calc);
EXPORT_SYMBOL_GPL(ferro_npu_sqm_plcr4095_plan_update);
EXPORT_SYMBOL_GPL(ferro_npu_sqm_offload_bind);
EXPORT_SYMBOL_GPL(ferro_npu_sqm_wifi_wmm_dscp);
EXPORT_SYMBOL_GPL(ferro_npu_sqm_reject_cascaded_leaf);
EXPORT_SYMBOL_GPL(ferro_npu_sqm_hi_sample_filter);
EXPORT_SYMBOL_GPL(ferro_npu_sqm_hi_eval_stage);
EXPORT_SYMBOL_GPL(ferro_npu_sqm_eval_elephant);
EXPORT_SYMBOL_GPL(ferro_npu_sqm_egress_tm_resolve_mode);
EXPORT_SYMBOL_GPL(ferro_npu_sqm_ssch_plan_port);
EXPORT_SYMBOL_GPL(ferro_npu_sqm_ssch_plan_red_queue);
EXPORT_SYMBOL_GPL(ferro_npu_sqm_woesch_plan_sta);
