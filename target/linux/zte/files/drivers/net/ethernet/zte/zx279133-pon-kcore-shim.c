// SPDX-License-Identifier: GPL-2.0-only
/*
 * zx279133-pon-kcore-shim.c — Linux kernel bridge for `ferro_pon_kcore.o`.
 *
 * Linked directly into `npu-pon.ko` alongside `ferro_pon_kcore.o` so the
 * native PON driver and any downstream GPL optical helpers share the single
 * linked Rust `.text` image without duplicating object code.
 */

#include <linux/export.h>
#include <linux/kernel.h>
#include <linux/module.h>
#include <linux/panic.h>

#include "ferro_pon_kcore.h"

void __noreturn ferro_pon_kcore_panic(uint32_t line)
{
	panic("ferro-pon-kcore: panic at line %u\n", line);
}

/* 1. Handshake */
EXPORT_SYMBOL_GPL(ferro_pon_kcore_abi_version);

/* 2. ITU-T G.984/G.987/G.9807 PLOAM & IEEE 802.3ah/802.3av EPON MPCP FSM */
EXPORT_SYMBOL_GPL(ferro_pon_ploam_timers_default);
EXPORT_SYMBOL_GPL(ferro_pon_ploam_init);
EXPORT_SYMBOL_GPL(ferro_pon_ploam_reset);
EXPORT_SYMBOL_GPL(ferro_pon_ploam_tick);
EXPORT_SYMBOL_GPL(ferro_pon_ploam_rx_msg);
EXPORT_SYMBOL_GPL(ferro_pon_ploam_trigger_dying_gasp);
EXPORT_SYMBOL_GPL(ferro_pon_mpcp_init);
EXPORT_SYMBOL_GPL(ferro_pon_mpcp_tick);
EXPORT_SYMBOL_GPL(ferro_pon_mpcp_rx_pdu);
EXPORT_SYMBOL_GPL(ferro_pon_mpcp_confirm_ack);
EXPORT_SYMBOL_GPL(ferro_pon_mpcp_trigger_dying_gasp);

/* 3. Plug-in Optical Auto-Detect */
EXPORT_SYMBOL_GPL(ferro_pon_autodetect_config_default);
EXPORT_SYMBOL_GPL(ferro_pon_autodetect_init);
EXPORT_SYMBOL_GPL(ferro_pon_autodetect_set_mode);
EXPORT_SYMBOL_GPL(ferro_pon_autodetect_step);
EXPORT_SYMBOL_GPL(ferro_pon_autodetect_rx_power_ok);

/* 4. Dual-BoB Calibration, SFF-8472 Integer DDM & Laser Safety Latch */
EXPORT_SYMBOL_GPL(ferro_pon_bob_ddm_thresholds_default);
EXPORT_SYMBOL_GPL(ferro_pon_bob_uw10_to_001dbm);
EXPORT_SYMBOL_GPL(ferro_pon_bob_decode_ddm);
EXPORT_SYMBOL_GPL(ferro_pon_bob_eval_ddm_alarms);
EXPORT_SYMBOL_GPL(ferro_pon_bob_verify_sff_a0);
EXPORT_SYMBOL_GPL(ferro_pon_bob_verify_calib_hdr);
EXPORT_SYMBOL_GPL(ferro_pon_bob_verify_raw_blob);
EXPORT_SYMBOL_GPL(ferro_pon_bob_is_rx_dark);
EXPORT_SYMBOL_GPL(ferro_pon_bob_safety_init);
EXPORT_SYMBOL_GPL(ferro_pon_bob_safety_set_calib);
EXPORT_SYMBOL_GPL(ferro_pon_bob_safety_eval);
EXPORT_SYMBOL_GPL(ferro_pon_bob_safety_clear);

/* 5. ITU-T G.988 OMCI CRC-32, GEM/T-CONT/Alloc-ID & 986 Ingress VLAN */
EXPORT_SYMBOL_GPL(ferro_pon_omci_crc32);
EXPORT_SYMBOL_GPL(ferro_pon_omci_crc32_verify);
EXPORT_SYMBOL_GPL(ferro_pon_omci_frame_sign);
EXPORT_SYMBOL_GPL(ferro_pon_omci_frame_verify);
EXPORT_SYMBOL_GPL(ferro_pon_gem_table_init);
EXPORT_SYMBOL_GPL(ferro_pon_gem_bind_tcont);
EXPORT_SYMBOL_GPL(ferro_pon_gem_unbind_tcont);
EXPORT_SYMBOL_GPL(ferro_pon_gem_add);
EXPORT_SYMBOL_GPL(ferro_pon_gem_remove);
EXPORT_SYMBOL_GPL(ferro_pon_gem_lookup);
EXPORT_SYMBOL_GPL(ferro_pon_gem_validate_ingress_vlan);
