/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * ferro_sec_kcore.h — C11 / Linux kernel FFI contract for `ferro-sec-kcore`.
 *
 * Byte-for-byte ABI mirror of `package/zte/ferro-kcore/crates/ferro-sec-kcore`
 * `#[repr(C)]` structures and all 51 `ferro_sec_*` exported C-ABI symbols for
 * the ZTE ZX279133 / ZX279132 BTTL SEC hardware crypto & IPsec engine.
 */
#ifndef __FERRO_SEC_KCORE_H
#define __FERRO_SEC_KCORE_H

#ifdef __KERNEL__
#include <linux/compiler_attributes.h>
#include <linux/stddef.h>
#include <linux/types.h>
#else
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#endif

/* Opaque caller-allocated state machines (allocate via kzalloc(ferro_sec_*_size())). */
struct ferro_sec_pd_ring;
struct ferro_sec_sa_table;
struct ferro_sec_bpool;

/* -------------------------------------------------------------------------
 * ABI Version & Hardware Constants
 * ------------------------------------------------------------------------- */
#define FERRO_SEC_KCORE_ABI_VERSION		1U

#define FERRO_SEC_MAX_HW_QUEUES			4U
#define FERRO_SEC_RING_SLOTS			4096U
#define FERRO_SEC_PD0_SLOTS			2048U
#define FERRO_SEC_PD0_DIR_SLOTS			1024U
#define FERRO_SEC_PD0_ENC_BASE			0U
#define FERRO_SEC_PD0_DEC_BASE			1024U
#define FERRO_SEC_PD1_BASE			2048U
#define FERRO_SEC_PD1_SLOTS			2048U
#define FERRO_SEC_DESC_STRIDE			128U
#define FERRO_SEC_CTX_STATIC_OFFSET		0x080000U
#define FERRO_SEC_CTX_STATIC_SIZE		320U
#define FERRO_SEC_CTX_KEY_MAX			96U
#define FERRO_SEC_CTX_AAD_OFFSET		192U
#define FERRO_SEC_CTX_AAD_MAX			128U
#define FERRO_SEC_CTX_DYNAMIC_OFFSET		0x1c0000U
#define FERRO_SEC_CTX_DYNAMIC_SIZE		64U
#define FERRO_SEC_MAX_PKT_LEN			65280U

#define FERRO_SEC_DIR_ENC			0U
#define FERRO_SEC_DIR_DEC			1U
#define FERRO_SEC_DIR_BIDIR			2U

#define FERRO_SEC_DB_BATCH_CAPACITY		64U
#define FERRO_SEC_BACKLOG_CAPACITY		256U
#define FERRO_SEC_SA_MAX_SLOTS			256U
#define FERRO_SEC_SA_MAX_CIPHER_KEY		32U
#define FERRO_SEC_SA_MAX_AUTH_KEY		64U
#define FERRO_SEC_BPOOL_MAX_SLOTS		256U
#define FERRO_SEC_BPOOL_DEF_SLOTS		128U
#define FERRO_SEC_BPOOL_MIN_SLOTS		16U
#define FERRO_SEC_BPOOL_SLOT_SIZE		20480U

/* PD submit request flags (struct ferro_sec_pd_submit_req::flags) */
#define FERRO_SEC_PD_SUB_F_MAY_BACKLOG		(1U << 0)
#define FERRO_SEC_PD_SUB_F_DIRECT_BATCH		(1U << 1)
#define FERRO_SEC_PD_SUB_F_FLUSH_DB		(1U << 2)
#define FERRO_SEC_PD_SUB_F_SPLIT_PD0_ZC		(1U << 3)
#define FERRO_SEC_PD_SUB_F_USES_BPOOL		(1U << 4)

/* PD submit actions (struct ferro_sec_pd_submit_result::action) */
#define FERRO_SEC_PD_ACT_REJECTED		0U
#define FERRO_SEC_PD_ACT_SUBMIT_SINGLE_DB	1U
#define FERRO_SEC_PD_ACT_STAGED_COALESCED	2U
#define FERRO_SEC_PD_ACT_FLUSH_COALESCED_DB	3U
#define FERRO_SEC_PD_ACT_BACKLOGGED		4U

/* Doorbell flush modes (struct ferro_sec_db_flush_plan::mode) */
#define FERRO_SEC_PD_DB_MODE_NONE		0U
#define FERRO_SEC_PD_DB_MODE_SINGLE_PULSE	1U
#define FERRO_SEC_PD_DB_MODE_COALESCED		2U

/* Queue topology operating modes (struct ferro_sec_queue_topology::mode) */
#define FERRO_SEC_PD_TOPO_1Q_MUX		0U
#define FERRO_SEC_PD_TOPO_2Q_DEDICATED		1U
#define FERRO_SEC_PD_TOPO_4Q_DEDICATED		2U

/* Split-PD0 zero-copy DMA paths (struct ferro_sec_zc_plan::path) */
#define FERRO_SEC_ZC_PATH_FULL			0U
#define FERRO_SEC_ZC_PATH_INPLACE		1U
#define FERRO_SEC_ZC_PATH_DUAL			2U
#define FERRO_SEC_ZC_PATH_HALF_SRC_ZC		3U
#define FERRO_SEC_ZC_PATH_HALF_DST_ZC		4U
#define FERRO_SEC_ZC_PATH_BPOOL_BOTH		5U
#define FERRO_SEC_ZC_PATH_KMALLOC_BOUNCE	6U

/* BPool flags (struct ferro_sec_zc_plan::bpool_flags) */
#define FERRO_SEC_BPOOL_NONE			0U
#define FERRO_SEC_BPOOL_SRC_ONLY		1U
#define FERRO_SEC_BPOOL_DST_ONLY		2U
#define FERRO_SEC_BPOOL_BOTH			3U

/* 20-algorithm registry IDs (struct ferro_sec_sa_alloc_req::alg_id) */
#define FERRO_SEC_ALG_NONE			0U
#define FERRO_SEC_ALG_AES_128_GCM		1U
#define FERRO_SEC_ALG_AES_192_GCM		2U
#define FERRO_SEC_ALG_AES_256_GCM		3U
#define FERRO_SEC_ALG_AES_128_CBC		4U
#define FERRO_SEC_ALG_AES_192_CBC		5U
#define FERRO_SEC_ALG_AES_256_CBC		6U
#define FERRO_SEC_ALG_AES_128_CTR		7U
#define FERRO_SEC_ALG_AES_192_CTR		8U
#define FERRO_SEC_ALG_AES_256_CTR		9U
#define FERRO_SEC_ALG_CHACHA20_POLY1305		10U
#define FERRO_SEC_ALG_SHA1			11U
#define FERRO_SEC_ALG_SHA256			12U
#define FERRO_SEC_ALG_SHA512			13U
#define FERRO_SEC_ALG_HMAC_SHA1			14U
#define FERRO_SEC_ALG_HMAC_SHA224		15U
#define FERRO_SEC_ALG_HMAC_SHA256		16U
#define FERRO_SEC_ALG_HMAC_SHA384		17U
#define FERRO_SEC_ALG_HMAC_SHA512		18U
#define FERRO_SEC_ALG_AUTHENC_HMAC_SHA1_AES_CBC	19U
#define FERRO_SEC_ALG_AUTHENC_HMAC_SHA256_AES_CBC 20U
#define FERRO_SEC_ALG_COUNT			20U

/* Algorithm capability flags (struct ferro_sec_alg_info::flags) */
#define FERRO_SEC_ALG_F_HW_NATIVE		(1U << 0)
#define FERRO_SEC_ALG_F_SW_FALLBACK		(1U << 1)
#define FERRO_SEC_ALG_F_AEAD			(1U << 2)
#define FERRO_SEC_ALG_F_AUTHENC			(1U << 3)
#define FERRO_SEC_ALG_F_HASH_ONLY		(1U << 4)
#define FERRO_SEC_ALG_F_USE_DEC_CSTAT		(1U << 5)
#define FERRO_SEC_ALG_F_UNKEYED_HASH		(1U << 6)

/* SA lifecycle states (struct ferro_sec_sa_snap::state) */
#define FERRO_SEC_SA_STATE_FREE			0U
#define FERRO_SEC_SA_STATE_ACTIVE		1U
#define FERRO_SEC_SA_STATE_REVOKING		2U

/* Descriptor encode flags (struct ferro_sec_desc_encode_req::flags) */
#define FERRO_SEC_DESC_F_INLINE_AAD		(1U << 0)
#define FERRO_SEC_DESC_F_USE_DEC_KEY		(1U << 1)

/* Lazy BPool FSM states (struct ferro_sec_bpool_snap::state) */
#define FERRO_SEC_BPOOL_STATE_UNINIT		0U
#define FERRO_SEC_BPOOL_STATE_ALLOCATING	1U
#define FERRO_SEC_BPOOL_STATE_ACTIVE		2U
#define FERRO_SEC_BPOOL_STATE_BURST		3U
#define FERRO_SEC_BPOOL_STATE_SHRINKING		4U
#define FERRO_SEC_BPOOL_STATE_TEARDOWN		5U

/* BPool slot ownership tags */
#define FERRO_SEC_BPOOL_OWNER_NONE		0U
#define FERRO_SEC_BPOOL_OWNER_PD0_ENC		1U
#define FERRO_SEC_BPOOL_OWNER_PD0_DEC		2U
#define FERRO_SEC_BPOOL_OWNER_PD1		3U

/* BPool lifecycle action hints */
#define FERRO_SEC_BPOOL_ACT_NONE		0U
#define FERRO_SEC_BPOOL_ACT_INIT_SYNC		1U
#define FERRO_SEC_BPOOL_ACT_INIT_ASYNC		2U
#define FERRO_SEC_BPOOL_ACT_EXPAND_BURST	3U
#define FERRO_SEC_BPOOL_ACT_SHRINK_TO_BASE	4U
#define FERRO_SEC_BPOOL_ACT_RELEASE_IDLE	5U

/* kTLS protocol constants */
#define FERRO_SEC_KTLS_VER_1_2			0x0303U
#define FERRO_SEC_KTLS_VER_1_3			0x0304U

#define FERRO_SEC_KTLS_CIPHER_AES_128_GCM	1U
#define FERRO_SEC_KTLS_CIPHER_AES_256_GCM	2U
#define FERRO_SEC_KTLS_CIPHER_CHACHA20_POLY1305	3U
#define FERRO_SEC_KTLS_CIPHER_AES_128_CCM	4U

#define FERRO_SEC_KTLS_GCM_IV_MODE_J0_16B	1U
#define FERRO_SEC_KTLS_GCM_IV_MODE_RAW_12B	2U

#define FERRO_SEC_KTLS_ROUTE_HW_OFFLOAD		0U
#define FERRO_SEC_KTLS_ROUTE_SW_FALLBACK	1U
#define FERRO_SEC_KTLS_ROUTE_REJECT		2U

#define FERRO_SEC_KTLS_REASON_OK_HW		0U
#define FERRO_SEC_KTLS_REASON_SW_UNSUPPORTED_CIPHER 1U
#define FERRO_SEC_KTLS_REASON_SW_HW_UNAVAILABLE	2U
#define FERRO_SEC_KTLS_REASON_SW_EMPTY_PAYLOAD	3U
#define FERRO_SEC_KTLS_REASON_SW_SMALL_RECORD	4U
#define FERRO_SEC_KTLS_REASON_SW_EXCEEDS_HW_LIMIT 5U
#define FERRO_SEC_KTLS_REASON_ERR_BAD_VERSION	6U
#define FERRO_SEC_KTLS_REASON_ERR_BAD_CONTENT_TYPE 7U
#define FERRO_SEC_KTLS_REASON_ERR_RECORD_TOO_LARGE 8U
#define FERRO_SEC_KTLS_REASON_ERR_RECORD_TOO_SHORT 9U
#define FERRO_SEC_KTLS_REASON_ERR_SEQ_EXHAUSTED	10U

#define FERRO_SEC_KTLS_HW_CAP_GCM		(1U << 0)
#define FERRO_SEC_KTLS_HW_CAP_CCM		(1U << 1)
#define FERRO_SEC_KTLS_HW_CAP_RING_AAD		(1U << 2)
#define FERRO_SEC_KTLS_HW_CAP_DUAL_DMA		(1U << 3)
#define FERRO_SEC_KTLS_HW_CAP_UNALIGNED_DMA	(1U << 4)
#define FERRO_SEC_KTLS_HW_CAP_BPOOL_READY	(1U << 5)

/* -------------------------------------------------------------------------
 * #[repr(C)] Structures & Static ABI Layout Assertions
 * ------------------------------------------------------------------------- */

struct ferro_sec_queue_topology {
	uint8_t mode;
	uint8_t cpu_num;
	uint8_t active_wins;
	uint8_t pd0_mux_active;
	uint16_t pd0_max_inflight;
	uint16_t sec_max_inflight;
	uint32_t queue_cfg_reg;
	uint32_t ram_gap_reg;
	uint32_t win_base[4];
	uint32_t win_mask[4];
};
_Static_assert(sizeof(struct ferro_sec_queue_topology) == 48 &&
	       _Alignof(struct ferro_sec_queue_topology) == 4,
	       "ferro_sec_queue_topology ABI mismatch");

struct ferro_sec_pd_ring_cfg {
	uint32_t ring_phys_base;
	uint16_t slot_base;
	uint16_t slot_capacity;
	uint16_t max_inflight;
	uint16_t batch_watermark;
	uint16_t backlog_max;
	uint8_t queue_id;
	uint8_t dir;
	uint8_t hw_queues;
	uint8_t mux_active;
	uint8_t db_batch_ok;
	uint8_t pad;
};
_Static_assert(sizeof(struct ferro_sec_pd_ring_cfg) == 20 &&
	       _Alignof(struct ferro_sec_pd_ring_cfg) == 4,
	       "ferro_sec_pd_ring_cfg ABI mismatch");

struct ferro_sec_pd_submit_req {
	uint64_t req_cookie;
	uint64_t sa_handle;
	uint32_t payload_len;
	uint32_t flags;
};
_Static_assert(sizeof(struct ferro_sec_pd_submit_req) == 24 &&
	       _Alignof(struct ferro_sec_pd_submit_req) == 8,
	       "ferro_sec_pd_submit_req ABI mismatch");

struct ferro_sec_pd_submit_result {
	uint8_t action;
	uint8_t db_mode;
	uint16_t hw_slot;
	uint16_t rel_slot;
	uint16_t db_count;
	uint32_t pd_phys;
	uint32_t seq;
};
_Static_assert(sizeof(struct ferro_sec_pd_submit_result) == 16 &&
	       _Alignof(struct ferro_sec_pd_submit_result) == 4,
	       "ferro_sec_pd_submit_result ABI mismatch");

struct ferro_sec_db_flush_plan {
	uint8_t mode;
	uint8_t queue_id;
	uint8_t dir;
	uint8_t pad0;
	uint16_t count;
	uint16_t pad1;
	uint32_t fifo_push_off;
	uint32_t db_reg_off;
	uint32_t pd_phys[FERRO_SEC_DB_BATCH_CAPACITY];
	uint16_t hw_slots[FERRO_SEC_DB_BATCH_CAPACITY];
};
_Static_assert(sizeof(struct ferro_sec_db_flush_plan) == 400 &&
	       _Alignof(struct ferro_sec_db_flush_plan) == 4,
	       "ferro_sec_db_flush_plan ABI mismatch");

struct ferro_sec_pd_completion {
	uint64_t req_cookie;
	uint64_t sa_handle;
	int32_t status;
	uint32_t seq;
	uint16_t hw_slot;
	uint16_t rel_slot;
	uint8_t out_of_order;
	uint8_t slot_flags;
	uint8_t pad[2];
};
_Static_assert(sizeof(struct ferro_sec_pd_completion) == 32 &&
	       _Alignof(struct ferro_sec_pd_completion) == 8,
	       "ferro_sec_pd_completion ABI mismatch");

struct ferro_sec_backlog_entry {
	uint64_t req_cookie;
	uint64_t sa_handle;
	uint32_t payload_len;
	uint32_t flags;
};
_Static_assert(sizeof(struct ferro_sec_backlog_entry) == 24 &&
	       _Alignof(struct ferro_sec_backlog_entry) == 8,
	       "ferro_sec_backlog_entry ABI mismatch");

struct ferro_sec_backlog_promoted {
	struct ferro_sec_backlog_entry entry;
	uint32_t pd_phys;
	uint32_t seq;
	uint16_t hw_slot;
	uint16_t rel_slot;
	uint8_t pad[4];
};
_Static_assert(sizeof(struct ferro_sec_backlog_promoted) == 40 &&
	       _Alignof(struct ferro_sec_backlog_promoted) == 8,
	       "ferro_sec_backlog_promoted ABI mismatch");

struct ferro_sec_pd_ring_stats {
	uint64_t submitted;
	uint64_t completed;
	uint64_t errors;
	uint64_t backlogged;
	uint64_t backlog_promoted;
	uint64_t backlog_failed;
	uint64_t ring_full_rejects;
	uint64_t db_coalesced_flushes;
	uint64_t db_single_pulses;
	uint64_t db_idle_flushes;
	uint64_t out_of_order_completions;
	uint64_t spurious_completions;
	uint64_t ring_wraps;
	uint16_t inflight_count;
	uint16_t free_count;
	uint16_t backlog_count;
	uint16_t pending_db_count;
	uint16_t slot_capacity;
	uint16_t max_inflight;
	uint16_t batch_watermark;
	uint8_t queue_id;
	uint8_t dir;
	uint8_t mux_active;
	uint8_t db_batch_ok;
	uint8_t resetting;
	uint8_t pad[5];
};
_Static_assert(sizeof(struct ferro_sec_pd_ring_stats) == 128 &&
	       _Alignof(struct ferro_sec_pd_ring_stats) == 8,
	       "ferro_sec_pd_ring_stats ABI mismatch");

struct ferro_sec_zc_input {
	uint64_t full_va;
	uint64_t src_va;
	uint64_t dst_va;
	uint32_t pay_in_len;
	uint32_t pay_out_len;
	uint32_t total_span;
	uint32_t aad_len;
	uint32_t dcache_line;
	uint8_t dir;
	uint8_t is_rfc4106;
	uint8_t same_src_dst;
	uint8_t hw_unaligned_dma_ok;
	uint8_t gcm_dual_dma_ok;
	uint8_t gcm_ring_aad_ok;
	uint8_t bpool_ready;
	uint8_t pad[5];
};
_Static_assert(sizeof(struct ferro_sec_zc_input) == 56 &&
	       _Alignof(struct ferro_sec_zc_input) == 8,
	       "ferro_sec_zc_input ABI mismatch");

struct ferro_sec_zc_plan {
	uint8_t path;
	uint8_t bpool_flags;
	uint8_t stage_aad_in_ring;
	uint8_t copy_aad_only;
	uint16_t aad_padded_len;
	uint16_t pad;
	uint32_t sync_in_len;
	uint32_t sync_out_len;
	uint32_t sync_bidir_len;
	uint32_t head_pad;
};
_Static_assert(sizeof(struct ferro_sec_zc_plan) == 24 &&
	       _Alignof(struct ferro_sec_zc_plan) == 4,
	       "ferro_sec_zc_plan ABI mismatch");

struct ferro_sec_alg_info {
	uint8_t alg_id;
	uint8_t hw_cipher_id;
	uint8_t hw_auth_id;
	uint8_t cipher_key_min;
	uint8_t cipher_key_max;
	uint8_t auth_key_min;
	uint8_t auth_key_max;
	uint8_t iv_len;
	uint8_t icv_len;
	uint8_t block_size;
	uint16_t flags;
};
_Static_assert(sizeof(struct ferro_sec_alg_info) == 12 &&
	       _Alignof(struct ferro_sec_alg_info) == 2,
	       "ferro_sec_alg_info ABI mismatch");

struct ferro_sec_sa_alloc_req {
	uint8_t alg_id;
	uint8_t dir;
	uint8_t cipher_key_len;
	uint8_t auth_key_len;
	uint8_t icv_len;
	uint8_t key_id;
	uint16_t pad;
	uint32_t spi;
	uint32_t owner_tag;
	uint8_t cipher_key[FERRO_SEC_SA_MAX_CIPHER_KEY];
	uint8_t dec_key[FERRO_SEC_SA_MAX_CIPHER_KEY];
	uint8_t auth_key[FERRO_SEC_SA_MAX_AUTH_KEY];
	uint8_t salt[4];
	uint32_t pad2;
};
_Static_assert(sizeof(struct ferro_sec_sa_alloc_req) == 152 &&
	       _Alignof(struct ferro_sec_sa_alloc_req) == 4,
	       "ferro_sec_sa_alloc_req ABI mismatch");

struct ferro_sec_sa_snap {
	uint64_t handle;
	uint32_t epoch;
	uint32_t refcnt;
	uint32_t spi;
	uint32_t owner_tag;
	uint32_t cstat_enc_phys;
	uint32_t cstat_dec_phys;
	uint16_t cstat_enc_slot;
	uint16_t cstat_dec_slot;
	uint16_t slot_idx;
	uint16_t alg_flags;
	uint8_t alg_id;
	uint8_t state;
	uint8_t dir;
	uint8_t cipher_key_len;
	uint8_t auth_key_len;
	uint8_t icv_len;
	uint8_t hw_cipher_id;
	uint8_t hw_auth_id;
};
_Static_assert(sizeof(struct ferro_sec_sa_snap) == 48 &&
	       _Alignof(struct ferro_sec_sa_snap) == 8,
	       "ferro_sec_sa_snap ABI mismatch");

struct ferro_sec_desc_encode_req {
	uint64_t sa_handle;
	uint16_t hw_slot;
	uint16_t plain_len;
	uint16_t aad_len;
	uint16_t icv_len;
	uint8_t dir;
	uint8_t pad[3];
	uint32_t flags;
	uint32_t src_phys;
	uint32_t src2_phys;
	uint32_t dst_phys;
	uint32_t cstat_override_phys;
};
_Static_assert(sizeof(struct ferro_sec_desc_encode_req) == 40 &&
	       _Alignof(struct ferro_sec_desc_encode_req) == 8,
	       "ferro_sec_desc_encode_req ABI mismatch");

struct ferro_sec_bpool_cfg {
	uint16_t base_slots;
	uint16_t max_slots;
	uint8_t burst_high_pct;
	uint8_t shrink_low_pct;
	uint8_t enabled;
	uint8_t dual_dma_ok;
	uint32_t idle_timeout_ms;
	uint32_t oom_cooldown_ms;
	uint32_t shrink_hyst_ms;
};
_Static_assert(sizeof(struct ferro_sec_bpool_cfg) == 20 &&
	       _Alignof(struct ferro_sec_bpool_cfg) == 4,
	       "ferro_sec_bpool_cfg ABI mismatch");

struct ferro_sec_bpool_alloc_res {
	uint32_t token;
	uint16_t slot_idx;
	uint8_t action_hint;
	uint8_t state;
};
_Static_assert(sizeof(struct ferro_sec_bpool_alloc_res) == 8 &&
	       _Alignof(struct ferro_sec_bpool_alloc_res) == 4,
	       "ferro_sec_bpool_alloc_res ABI mismatch");

struct ferro_sec_bpool_tick_action {
	uint8_t action;
	uint8_t state;
	uint16_t target_slots;
	uint32_t next_check_ms;
};
_Static_assert(sizeof(struct ferro_sec_bpool_tick_action) == 8 &&
	       _Alignof(struct ferro_sec_bpool_tick_action) == 4,
	       "ferro_sec_bpool_tick_action ABI mismatch");

struct ferro_sec_bpool_snap {
	uint64_t lazy_inits;
	uint64_t burst_expansions;
	uint64_t shrink_cycles;
	uint64_t idle_releases;
	uint64_t oom_failures;
	uint64_t double_free_blocked;
	uint64_t owner_reclaims;
	uint64_t alloc_bytes;
	uint32_t active_gcm_tfms;
	uint16_t total_slots;
	uint16_t base_slots;
	uint16_t max_slots;
	uint16_t free_count;
	uint16_t in_use;
	uint16_t bitmap_popcount;
	uint8_t state;
	uint8_t removing;
	uint8_t invariants_ok;
	uint8_t pad[5];
};
_Static_assert(sizeof(struct ferro_sec_bpool_snap) == 88 &&
	       _Alignof(struct ferro_sec_bpool_snap) == 8,
	       "ferro_sec_bpool_snap ABI mismatch");

struct ferro_sec_ktls_seq_guard {
	uint64_t seq_num;
	uint64_t hard_limit;
	uint64_t rekey_warn_limit;
	uint8_t wrapped_blocked;
	uint8_t rekey_required;
	uint8_t pad[6];
};
_Static_assert(sizeof(struct ferro_sec_ktls_seq_guard) == 32 &&
	       _Alignof(struct ferro_sec_ktls_seq_guard) == 8,
	       "ferro_sec_ktls_seq_guard ABI mismatch");

struct ferro_sec_ktls_nonce_req {
	uint64_t seq_num;
	uint16_t tls_version;
	uint8_t cipher;
	uint8_t gcm_iv_mode;
	uint32_t pad;
	uint8_t static_iv[12];
	uint8_t explicit_iv[8];
	uint8_t use_seq_as_explicit;
	uint8_t pad2[3];
};
_Static_assert(sizeof(struct ferro_sec_ktls_nonce_req) == 40 &&
	       _Alignof(struct ferro_sec_ktls_nonce_req) == 8,
	       "ferro_sec_ktls_nonce_req ABI mismatch");

struct ferro_sec_ktls_record_req {
	uint64_t seq_num;
	uint64_t src_va;
	uint64_t dst_va;
	uint64_t full_va;
	uint32_t input_len;
	uint32_t min_hw_offload_len;
	uint32_t hw_caps;
	uint32_t dcache_line;
	uint16_t tls_version;
	uint8_t cipher;
	uint8_t dir;
	uint8_t content_type;
	uint8_t same_src_dst;
	uint8_t seq_exhausted;
	uint8_t gcm_iv_mode;
};
_Static_assert(sizeof(struct ferro_sec_ktls_record_req) == 56 &&
	       _Alignof(struct ferro_sec_ktls_record_req) == 8,
	       "ferro_sec_ktls_record_req ABI mismatch");

struct ferro_sec_ktls_record_plan {
	uint8_t route;
	uint8_t reason;
	uint8_t dma_path;
	uint8_t bpool_flags;
	uint8_t aad_len;
	uint8_t explicit_iv_len;
	uint8_t tag_len;
	uint8_t inner_ct_overhead;
	uint16_t crypt_plain_len;
	uint16_t wire_body_len;
	uint16_t pay_in_len;
	uint16_t pay_out_len;
	uint8_t aad_bytes[16];
};
_Static_assert(sizeof(struct ferro_sec_ktls_record_plan) == 32 &&
	       _Alignof(struct ferro_sec_ktls_record_plan) == 2,
	       "ferro_sec_ktls_record_plan ABI mismatch");

/* -------------------------------------------------------------------------
 * Exported `ferro_sec_*` C-ABI Functions (51 symbols)
 * ------------------------------------------------------------------------- */

/* 1. Handshake & Shared Hardware Primitives */
uint32_t ferro_sec_kcore_abi_version(void);
void ferro_sec_volatile_zeroize(uint8_t *buf, size_t len);
int32_t ferro_sec_decode_pd_status(uint16_t raw_be_status);
int32_t ferro_sec_queue_topology_plan(uint8_t hw_queues, uint8_t force_mux_pd0,
				      uint32_t default_qcfg, uint32_t ring_phys,
				      struct ferro_sec_queue_topology *out_plan);

/* 2. PD0–PD3 Descriptor Ring, Backlog, Direct-Batch Doorbell & Split-PD0 ZC */
size_t ferro_sec_pd_ring_size(void);
size_t ferro_sec_pd_ring_align(void);
int32_t ferro_sec_pd_ring_init(struct ferro_sec_pd_ring *ring,
			       const struct ferro_sec_pd_ring_cfg *cfg);
int32_t ferro_sec_pd_ring_set_mode(struct ferro_sec_pd_ring *ring,
				   uint8_t mux_active, uint8_t db_batch_ok,
				   uint16_t batch_watermark);
int32_t ferro_sec_pd_ring_set_resetting(struct ferro_sec_pd_ring *ring,
					uint8_t resetting);
int32_t ferro_sec_pd_ring_submit(struct ferro_sec_pd_ring *ring,
				 const struct ferro_sec_pd_submit_req *req,
				 struct ferro_sec_pd_submit_result *out_res);
int32_t ferro_sec_pd_ring_flush_db(struct ferro_sec_pd_ring *ring,
				   uint8_t force,
				   struct ferro_sec_db_flush_plan *out_db);
int32_t ferro_sec_pd_ring_complete(struct ferro_sec_pd_ring *ring,
				   uint32_t pd_phys, uint16_t raw_pd_status,
				   struct ferro_sec_pd_completion *out_comp);
int32_t ferro_sec_pd_ring_drain_backlog(
	struct ferro_sec_pd_ring *ring, uint16_t max_items,
	struct ferro_sec_backlog_promoted *out_promoted, uint16_t *out_count);
int32_t ferro_sec_pd_ring_fail_backlog(
	struct ferro_sec_pd_ring *ring, int32_t err_code,
	struct ferro_sec_backlog_entry *out_failed, uint16_t max_out,
	uint16_t *out_count);
int32_t ferro_sec_pd_ring_reclaim_all(struct ferro_sec_pd_ring *ring,
				      uint16_t *out_reclaimed);
int32_t ferro_sec_pd_ring_stats(const struct ferro_sec_pd_ring *ring,
				struct ferro_sec_pd_ring_stats *out_stats);
int32_t ferro_sec_pd_fair_drain_budget(uint16_t enc_backlog,
				       uint16_t dec_backlog,
				       uint16_t total_budget,
				       uint8_t last_favored_dir,
				       uint16_t *out_enc, uint16_t *out_dec,
				       uint8_t *out_next_favored);
int32_t ferro_sec_pd_classify_zc(const struct ferro_sec_zc_input *input,
				 struct ferro_sec_zc_plan *out_plan);

/* 3. Hardware SA / Session Lifecycle & 20-Algorithm Descriptor Encoder */
size_t ferro_sec_sa_table_size(void);
size_t ferro_sec_sa_table_align(void);
int32_t ferro_sec_sa_table_init(struct ferro_sec_sa_table *tbl,
				uint32_t ring_phys);
int32_t ferro_sec_sa_alg_info(uint8_t alg_id,
			      struct ferro_sec_alg_info *out_info);
int32_t ferro_sec_sa_alloc(struct ferro_sec_sa_table *tbl,
			   const struct ferro_sec_sa_alloc_req *req,
			   uint64_t *out_handle, uint32_t *out_cstat_enc_phys,
			   uint32_t *out_cstat_dec_phys);
int32_t ferro_sec_sa_acquire(struct ferro_sec_sa_table *tbl, uint64_t handle);
int32_t ferro_sec_sa_release(struct ferro_sec_sa_table *tbl, uint64_t handle,
			     uint8_t *out_freed);
int32_t ferro_sec_sa_revoke(struct ferro_sec_sa_table *tbl, uint64_t handle,
			    uint8_t *out_freed_now);
int32_t ferro_sec_sa_rekey(struct ferro_sec_sa_table *tbl, uint64_t old_handle,
			   const struct ferro_sec_sa_alloc_req *new_req,
			   uint64_t *out_new_handle,
			   uint8_t *out_old_freed_now);
int32_t ferro_sec_sa_query(const struct ferro_sec_sa_table *tbl,
			   uint64_t handle, struct ferro_sec_sa_snap *out_snap);
int32_t ferro_sec_sa_encode_desc(const struct ferro_sec_sa_table *tbl,
				 const struct ferro_sec_desc_encode_req *req,
				 uint8_t *out_desc128);
int32_t ferro_sec_sa_table_teardown(struct ferro_sec_sa_table *tbl,
				    uint16_t *out_wiped);

/* 4. Lazy BPool Lifecycle FSM */
size_t ferro_sec_bpool_size(void);
size_t ferro_sec_bpool_align(void);
int32_t ferro_sec_bpool_init(struct ferro_sec_bpool *pool,
			     const struct ferro_sec_bpool_cfg *cfg);
int32_t ferro_sec_bpool_begin_alloc(struct ferro_sec_bpool *pool,
				    uint64_t now_ms, uint8_t ignore_cooldown,
				    uint16_t *out_target_slots);
int32_t ferro_sec_bpool_commit_alloc(struct ferro_sec_bpool *pool,
				     uint16_t built_slots, uint64_t now_ms);
int32_t ferro_sec_bpool_alloc_slot(struct ferro_sec_bpool *pool, uint8_t owner,
				   uint8_t may_sleep, uint64_t now_ms,
				   struct ferro_sec_bpool_alloc_res *out_res);
int32_t ferro_sec_bpool_free_slot(struct ferro_sec_bpool *pool,
				  uint16_t slot_idx, uint32_t token,
				  uint64_t now_ms);
int32_t ferro_sec_bpool_free_batch(struct ferro_sec_bpool *pool,
				   const uint16_t *slot_ids,
				   const uint32_t *tokens, uint16_t count,
				   uint64_t now_ms, uint16_t *out_freed);
int32_t ferro_sec_bpool_commit_burst(struct ferro_sec_bpool *pool,
				     uint16_t added_slots, uint64_t now_ms);
int32_t ferro_sec_bpool_tick(struct ferro_sec_bpool *pool, uint64_t now_ms,
			     struct ferro_sec_bpool_tick_action *out_action);
int32_t ferro_sec_bpool_commit_shrink(struct ferro_sec_bpool *pool,
				      uint16_t new_total_slots,
				      uint64_t now_ms);
int32_t ferro_sec_bpool_set_gcm_tfms(struct ferro_sec_bpool *pool,
				     uint32_t active_tfms, uint64_t now_ms);
int32_t ferro_sec_bpool_begin_release(struct ferro_sec_bpool *pool,
				      uint64_t now_ms, uint8_t force);
int32_t ferro_sec_bpool_finish_release(struct ferro_sec_bpool *pool);
int32_t ferro_sec_bpool_begin_teardown(struct ferro_sec_bpool *pool);
int32_t ferro_sec_bpool_reclaim_owner(struct ferro_sec_bpool *pool,
				      uint8_t owner, uint64_t now_ms,
				      uint16_t *out_reclaimed);
int32_t ferro_sec_bpool_audit(const struct ferro_sec_bpool *pool,
			      struct ferro_sec_bpool_snap *out_snap);

/* 5. kTLS Record Framing, Nonce/IV, Sequence Guard & SW Fallback */
int32_t ferro_sec_ktls_seq_init(struct ferro_sec_ktls_seq_guard *guard,
				uint64_t initial_seq, uint64_t hard_limit,
				uint64_t rekey_warn_limit);
int32_t ferro_sec_ktls_seq_advance(struct ferro_sec_ktls_seq_guard *guard,
				   uint64_t *out_seq, uint8_t *out_rekey_warn);
int32_t ferro_sec_ktls_build_nonce(const struct ferro_sec_ktls_nonce_req *req,
				   uint8_t *out_nonce12, uint8_t *out_j0_16);
int32_t ferro_sec_ktls_plan_record(const struct ferro_sec_ktls_record_req *req,
				   struct ferro_sec_ktls_record_plan *out_plan);

/* Panic bridge provided by the hosting kernel C shim (`zx279133-ipsec.c`). */
#ifdef __KERNEL__
extern void __noreturn ferro_sec_kcore_panic(uint32_t line);
#endif

#endif /* __FERRO_SEC_KCORE_H */
