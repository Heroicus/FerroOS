// SPDX-License-Identifier: GPL-2.0-only
/*
 * zx279133-sec-kcore-shim.c — Linux kernel bridge for `ferro_sec_kcore.o`.
 *
 * Linked directly into `zx279133-ipsec` alongside `ferro_sec_kcore.o` so the
 * BTTL SEC driver and downstream GPL crypto consumers share the single linked
 * Rust `.text` image without duplicating object code.
 */

#include <linux/export.h>
#include <linux/kernel.h>
#include <linux/module.h>
#include <linux/panic.h>

#include "ferro_sec_kcore.h"

void __noreturn ferro_sec_kcore_panic(uint32_t line)
{
	panic("ferro-sec-kcore: panic at line %u\n", line);
}

/* 1. Handshake & Shared Hardware Primitives */
EXPORT_SYMBOL_GPL(ferro_sec_kcore_abi_version);
EXPORT_SYMBOL_GPL(ferro_sec_volatile_zeroize);
EXPORT_SYMBOL_GPL(ferro_sec_decode_pd_status);
EXPORT_SYMBOL_GPL(ferro_sec_queue_topology_plan);

/* 2. PD0-PD3 Descriptor Ring, Backlog, Direct-Batch Doorbell & Split-PD0 ZC */
EXPORT_SYMBOL_GPL(ferro_sec_pd_ring_size);
EXPORT_SYMBOL_GPL(ferro_sec_pd_ring_align);
EXPORT_SYMBOL_GPL(ferro_sec_pd_ring_init);
EXPORT_SYMBOL_GPL(ferro_sec_pd_ring_set_mode);
EXPORT_SYMBOL_GPL(ferro_sec_pd_ring_set_resetting);
EXPORT_SYMBOL_GPL(ferro_sec_pd_ring_submit);
EXPORT_SYMBOL_GPL(ferro_sec_pd_ring_flush_db);
EXPORT_SYMBOL_GPL(ferro_sec_pd_ring_complete);
EXPORT_SYMBOL_GPL(ferro_sec_pd_ring_drain_backlog);
EXPORT_SYMBOL_GPL(ferro_sec_pd_ring_fail_backlog);
EXPORT_SYMBOL_GPL(ferro_sec_pd_ring_reclaim_all);
EXPORT_SYMBOL_GPL(ferro_sec_pd_ring_stats);
EXPORT_SYMBOL_GPL(ferro_sec_pd_fair_drain_budget);
EXPORT_SYMBOL_GPL(ferro_sec_pd_classify_zc);

/* 3. Hardware SA / Session Lifecycle & 20-Algorithm Descriptor Encoder */
EXPORT_SYMBOL_GPL(ferro_sec_sa_table_size);
EXPORT_SYMBOL_GPL(ferro_sec_sa_table_align);
EXPORT_SYMBOL_GPL(ferro_sec_sa_table_init);
EXPORT_SYMBOL_GPL(ferro_sec_sa_alg_info);
EXPORT_SYMBOL_GPL(ferro_sec_sa_alloc);
EXPORT_SYMBOL_GPL(ferro_sec_sa_acquire);
EXPORT_SYMBOL_GPL(ferro_sec_sa_release);
EXPORT_SYMBOL_GPL(ferro_sec_sa_revoke);
EXPORT_SYMBOL_GPL(ferro_sec_sa_rekey);
EXPORT_SYMBOL_GPL(ferro_sec_sa_query);
EXPORT_SYMBOL_GPL(ferro_sec_sa_encode_desc);
EXPORT_SYMBOL_GPL(ferro_sec_sa_table_teardown);

/* 4. Lazy BPool Lifecycle FSM */
EXPORT_SYMBOL_GPL(ferro_sec_bpool_size);
EXPORT_SYMBOL_GPL(ferro_sec_bpool_align);
EXPORT_SYMBOL_GPL(ferro_sec_bpool_init);
EXPORT_SYMBOL_GPL(ferro_sec_bpool_begin_alloc);
EXPORT_SYMBOL_GPL(ferro_sec_bpool_commit_alloc);
EXPORT_SYMBOL_GPL(ferro_sec_bpool_alloc_slot);
EXPORT_SYMBOL_GPL(ferro_sec_bpool_free_slot);
EXPORT_SYMBOL_GPL(ferro_sec_bpool_free_batch);
EXPORT_SYMBOL_GPL(ferro_sec_bpool_commit_burst);
EXPORT_SYMBOL_GPL(ferro_sec_bpool_tick);
EXPORT_SYMBOL_GPL(ferro_sec_bpool_commit_shrink);
EXPORT_SYMBOL_GPL(ferro_sec_bpool_set_gcm_tfms);
EXPORT_SYMBOL_GPL(ferro_sec_bpool_begin_release);
EXPORT_SYMBOL_GPL(ferro_sec_bpool_finish_release);
EXPORT_SYMBOL_GPL(ferro_sec_bpool_begin_teardown);
EXPORT_SYMBOL_GPL(ferro_sec_bpool_reclaim_owner);
EXPORT_SYMBOL_GPL(ferro_sec_bpool_audit);

/* 5. kTLS Record Framing, Nonce/IV, Sequence Guard & SW Fallback */
EXPORT_SYMBOL_GPL(ferro_sec_ktls_seq_init);
EXPORT_SYMBOL_GPL(ferro_sec_ktls_seq_advance);
EXPORT_SYMBOL_GPL(ferro_sec_ktls_build_nonce);
EXPORT_SYMBOL_GPL(ferro_sec_ktls_plan_record);
