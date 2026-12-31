// SPDX-License-Identifier: GPL-2.0-only
/*
 * zx279201-fttr-kcore-shim.c — Linux kernel bridge for `ferro_fttr_kcore.o`.
 *
 * Linked directly into `zx279201.ko` alongside `ferro_fttr_kcore.o` so the
 * companion MFD driver and downstream GPL FTTR consumers share the single
 * linked Rust `.text` image without duplicating object code.
 */

#include <linux/export.h>
#include <linux/kernel.h>
#include <linux/module.h>
#include <linux/panic.h>

#include "ferro_fttr_kcore.h"

void __noreturn ferro_fttr_kcore_panic(uint32_t line)
{
	panic("ferro-fttr-kcore: panic at line %u\n", line);
}

/* 1. Handshake */
EXPORT_SYMBOL_GPL(ferro_fttr_kcore_abi_version);

/* 2. Laser-Lease Watchdog & ZX279201 SPI Ioctl Allowlist */
EXPORT_SYMBOL_GPL(ferro_fttr_lease_init);
EXPORT_SYMBOL_GPL(ferro_fttr_lease_clamp_ms);
EXPORT_SYMBOL_GPL(ferro_fttr_lease_arm_ms);
EXPORT_SYMBOL_GPL(ferro_fttr_lease_arm_us);
EXPORT_SYMBOL_GPL(ferro_fttr_lease_poll_ms);
EXPORT_SYMBOL_GPL(ferro_fttr_lease_poll_us);
EXPORT_SYMBOL_GPL(ferro_fttr_lease_release);
EXPORT_SYMBOL_GPL(ferro_fttr_ioctl_allowed);
EXPORT_SYMBOL_GPL(ferro_fttr_ioctl_validate);

/* 3. Board-Aware SFP Combo Mux, GPIO Dir & PVT/SFP Throttle */
EXPORT_SYMBOL_GPL(ferro_fttr_sfp_resolve_board);
EXPORT_SYMBOL_GPL(ferro_fttr_sfp_board_profile);
EXPORT_SYMBOL_GPL(ferro_fttr_sfp_mux_rmw);
EXPORT_SYMBOL_GPL(ferro_fttr_sfp_gpio_init_plan);
EXPORT_SYMBOL_GPL(ferro_fttr_sfp_gpio_dir_plan);
EXPORT_SYMBOL_GPL(ferro_fttr_sfp_gpio_sample);
EXPORT_SYMBOL_GPL(ferro_fttr_sfp_host_mode_resolve);
EXPORT_SYMBOL_GPL(ferro_fttr_sfp_seq_init);
EXPORT_SYMBOL_GPL(ferro_fttr_sfp_seq_step);
EXPORT_SYMBOL_GPL(ferro_fttr_sfp_pvt_poll_plan);

/* 4. FTTR UNI56 Datapath, 32-ONU Mask, 0x0702 Framing & Isolation */
EXPORT_SYMBOL_GPL(ferro_fttr_uni56_onu_table_init);
EXPORT_SYMBOL_GPL(ferro_fttr_uni56_onu_set_reg_mask);
EXPORT_SYMBOL_GPL(ferro_fttr_uni56_onu_learn_gem);
EXPORT_SYMBOL_GPL(ferro_fttr_uni56_onu_flush);
EXPORT_SYMBOL_GPL(ferro_fttr_uni56_gem_list_set);
EXPORT_SYMBOL_GPL(ferro_fttr_uni56_gem_allowed);
EXPORT_SYMBOL_GPL(ferro_fttr_uni56_parse_rx_tag);
EXPORT_SYMBOL_GPL(ferro_fttr_uni56_eval_rx_isolate);
EXPORT_SYMBOL_GPL(ferro_fttr_uni56_eval_tx_policy);
EXPORT_SYMBOL_GPL(ferro_fttr_uni56_zcam_encode);

/* 5. 751 L4 GEM RX Fault Detection & Bounded Recovery FSM */
EXPORT_SYMBOL_GPL(ferro_fttr_l4_gem_init);
EXPORT_SYMBOL_GPL(ferro_fttr_l4_gem_step);
EXPORT_SYMBOL_GPL(ferro_fttr_l4_gem_reset);
