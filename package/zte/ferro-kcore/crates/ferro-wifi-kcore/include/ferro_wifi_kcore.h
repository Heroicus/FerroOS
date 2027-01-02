/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * ferro_wifi_kcore.h — C11 / Linux kernel FFI contract for `ferro-wifi-kcore`.
 *
 * Byte-for-byte ABI mirror of `package/zte/ferro-kcore/crates/ferro-wifi-kcore`
 * `#[repr(C)]` structures and `ferro_wifi_*` exported C-ABI symbols.
 */
#ifndef __FERRO_WIFI_KCORE_H
#define __FERRO_WIFI_KCORE_H

#ifdef __KERNEL__
#include <linux/compiler_attributes.h>
#include <linux/types.h>
#include <linux/stddef.h>
#else
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#endif

/* Opaque caller-allocated engine context (allocate via kzalloc(ferro_wifi_ctx_size())). */
struct ferro_wifi_ctx;

/* -------------------------------------------------------------------------
 * Constants & Flag Definitions
 * ------------------------------------------------------------------------- */
#define FWK_KCORE_ABI_VERSION		1U
#define FWK_PS_VPORT_BASE		16U
#define FWK_PS_VPORT_END		47U
#define FWK_MAX_PEERS			31U
#define FWK_WTBL_MAX			1024U
#define FWK_MAX_MLD_LINKS		15U
#define FWK_LINK_UNSPECIFIED		15U
#define FWK_BAND_2G			0U
#define FWK_BAND_5G			1U
#define FWK_MLO_REARMS_MAX		2U
#define FWK_PS_TX_LIMIT			8U

#define FWK_RX_PM_UNKNOWN		0U
#define FWK_RX_PM_AWAKE			1U
#define FWK_RX_PM_SLEEP			2U
#define FWK_RX_PM_NULL_SLEEP		3U

#define FWK_R16_BACKOFF_LEVELS		4U
#define FWK_PS_HOLD_LEVELS		3U
#define FWK_WOE_MAX_BANDS		2U
#define FWK_WOE_FREE_BATCH_MAX		128U
#define FWK_PP_EN_CTRL_CMD_LEN		16U
#define FWK_V7_DROP_SLOTS		8U
#define FWK_WCID_NONE			0xffffU

/* struct fwk_config::flags */
#define FWK_CFG_TCF_ENABLED		(1U << 0)
#define FWK_CFG_MLO_PS_PAIR		(1U << 1)
#define FWK_CFG_MLO_PARTNER_PS_GATE	(1U << 2)
#define FWK_CFG_MLO_TCF_DOZE		(1U << 3)
#define FWK_CFG_MLO_PS_BYPASS		(1U << 4)
#define FWK_CFG_ALLOW_2G_SETUP		(1U << 5)
#define FWK_CFG_MLD_DIRECT		(1U << 6)
#define FWK_CFG_MLO_ENABLED		(1U << 7)
#define FWK_CFG_PROACTIVE_PS_HOLD	(1U << 13)
#define FWK_CFG_RX_PM_SLEEP_FENCE	(1U << 14)
#define FWK_CFG_R16_PS_HOLD		(1U << 15)

/* struct fwk_link_snap::flags */
#define FWK_LINK_F_VALID		(1U << 0)
#define FWK_LINK_F_STA			(1U << 1)
#define FWK_LINK_F_DISABLED		(1U << 2)
#define FWK_LINK_F_OFFCHANNEL		(1U << 3)
#define FWK_LINK_F_MCU_PS		(1U << 4)
#define FWK_LINK_F_PS_SLEEP_HINT	(1U << 5)
#define FWK_LINK_F_SW_CRYPTO		(1U << 6)
#define FWK_LINK_F_4ADDR		(1U << 7)
#define FWK_LINK_F_PTK_READY		(1U << 8)
#define FWK_LINK_F_MLD_SECURE		(1U << 9)
#define FWK_LINK_F_HW_KEY_NONZERO	(1U << 10)
#define FWK_LINK_F_TWT_ACTIVE		(1U << 11)
#define FWK_LINK_F_CSA_ACTIVE		(1U << 12)
#define FWK_LINK_F_BEACON_OK		(1U << 13)
#define FWK_LINK_F_HE_CAP		(1U << 14)
#define FWK_LINK_F_EHT_CAP		(1U << 15)
#define FWK_LINK_F_CHAN_MATCH		(1U << 16)
#define FWK_LINK_F_BSSID_VALID		(1U << 17)
#define FWK_LINK_F_PEER_ADDR_VALID	(1U << 18)
#define FWK_LINK_F_PS_HOLD_ACTIVE	(1U << 19)

/* struct fwk_sta_snap::flags */
#define FWK_STA_F_MLO			(1U << 0)
#define FWK_STA_F_VIF_IS_MLD		(1U << 1)
#define FWK_STA_F_VIF_IS_AP		(1U << 2)
#define FWK_STA_F_ENCAP_OFFLOAD		(1U << 3)
#define FWK_STA_F_WME			(1U << 4)
#define FWK_STA_F_AUTHORIZED		(1U << 5)
#define FWK_STA_F_MLO_PENDING		(1U << 6)
#define FWK_STA_F_SW_CRYPTO		(1U << 7)
#define FWK_STA_F_4ADDR			(1U << 8)
#define FWK_STA_F_HW_READY		(1U << 9)
#define FWK_STA_F_IS_MT7990		(1U << 10)
#define FWK_STA_F_NEG_TTLM_VALID	(1U << 11)
#define FWK_STA_F_TARGET_ELIGIBLE	(1U << 12)
#define FWK_STA_F_DISTINCT_LINK_ADDRS	(1U << 13)
#define FWK_STA_F_SETUP_BSSID_MATCH	(1U << 14)
#define FWK_STA_F_NON_MLO_ADDR_MATCH	(1U << 15)
#define FWK_STA_F_DEFLINK_MATCH		(1U << 16)
#define FWK_STA_F_SEC_BSSID_MATCH	(1U << 17)

/* struct fwk_ps_action::op */
#define FWK_PS_OP_NOOP			0U
#define FWK_PS_OP_SET_DIRECT		1U
#define FWK_PS_OP_SET_TCF_PACE		2U
#define FWK_PS_OP_SET_IDM_FENCE		3U
#define FWK_PS_OP_REVOKE		4U
#define FWK_PS_OP_QUERY_TCF_PENDING	5U

/* struct fwk_peer_debug_snap::mode_applied */
#define FWK_HW_MODE_DIRECT		0U
#define FWK_HW_MODE_TCF_PACE_5G_HOLD	1U
#define FWK_HW_MODE_TCF_MICRO_DOZE	2U
#define FWK_HW_MODE_IDM_FENCE		3U

/* struct fwk_ps_action::action_flags */
#define FWK_ACT_ARM_PS_HOLD		(1U << 0)
#define FWK_ACT_CLEAR_PS_HOLD		(1U << 1)
#define FWK_ACT_SET_INFLIGHT_LIMIT	(1U << 2)
#define FWK_ACT_CLEAR_INFLIGHT_LIMIT	(1U << 3)
#define FWK_ACT_SCHEDULE_WORK		(1U << 4)
#define FWK_ACT_SET_RECHECK		(1U << 5)
#define FWK_ACT_CLEAR_RECHECK		(1U << 6)
#define FWK_ACT_QUEUE_REKEY_WORK	(1U << 7)
#define FWK_ACT_SINGLE_5G_HOLD_PACING	(1U << 8)
#define FWK_ACT_DUAL_SLEEP_DOZE		(1U << 9)
#define FWK_ACT_TXQ_SCHEDULE		(1U << 10)
#define FWK_ACT_CLEAR_DEF_RX_PM		(1U << 11)
#define FWK_ACT_CLEAR_SEC_RX_PM		(1U << 12)

/* struct fwk_ps_action::reason_code */
#define FWK_REASON_NONE			0U
#define FWK_REASON_GRACE_ARMED		1U
#define FWK_REASON_GRACE_CANCELED	2U
#define FWK_REASON_SINGLE_5G_HOLD_PACE	3U
#define FWK_REASON_DUAL_SLEEP_TCF_DOZE	4U
#define FWK_REASON_IDM_FENCE_SLEEP	5U
#define FWK_REASON_IDM_ESCALATE_R16	6U
#define FWK_REASON_IDM_ESCALATE_PENDING	7U
#define FWK_REASON_IDM_ESCALATE_EXPIRE	8U
#define FWK_REASON_WAKE_HOLD_DEFER	9U
#define FWK_REASON_WAKE_DRAIN_WAIT	10U
#define FWK_REASON_WAKE_DRAIN_COMPLETE	11U
#define FWK_REASON_WAKE_DRAIN_TIMEOUT	12U
#define FWK_REASON_WAKE_DIRECT_IMMEDIATE 13U
#define FWK_REASON_STALE_RX_PM_IGNORED	14U
#define FWK_REASON_RX_PM_TTL_EXPIRED	15U
#define FWK_REASON_PS_HOLD_PROACTIVE	16U
#define FWK_REASON_PS_HOLD_BACKOFF_EXTEND 17U
#define FWK_REASON_PS_HOLD_TIMEOUT_CLEAR 18U
#define FWK_REASON_SER_EPOCH_STALE	19U
#define FWK_REASON_REVOKED_ESTALE	20U
#define FWK_REASON_CONTROLLED_2G_FALLBACK 21U

/* struct fwk_ser_action::phase */
#define FWK_SER_PHASE_RUNNING		0U
#define FWK_SER_PHASE_ENTERING		1U
#define FWK_SER_PHASE_QUIESCED		2U
#define FWK_SER_PHASE_DRAINING_RX	3U
#define FWK_SER_PHASE_RESETTING_TX	4U
#define FWK_SER_PHASE_REBINDING		5U
#define FWK_SER_PHASE_RESUMING		6U
#define FWK_SER_PHASE_DETACHED		7U

/* struct fwk_ser_action::step_flags */
#define FWK_SER_STEP_STOP_PS		(1U << 0)
#define FWK_SER_STEP_QUIESCE_RX		(1U << 1)
#define FWK_SER_STEP_FENCE_TX_BANDS	(1U << 2)
#define FWK_SER_STEP_RESET_TCF_PAIR	(1U << 3)
#define FWK_SER_STEP_RESET_TX_RINGS	(1U << 4)
#define FWK_SER_STEP_CLEAR_PCPU_BATCH	(1U << 5)
#define FWK_SER_STEP_REBIND_WIFI_OPS	(1U << 6)
#define FWK_SER_STEP_ENABLE_WOE		(1U << 7)
#define FWK_SER_STEP_RESUME_PS		(1U << 8)
#define FWK_SER_STEP_ROLLBACK_NATIVE_TX	(1U << 9)
#define FWK_SER_STEP_ABORT_CLEANUP	(1U << 10)

/* struct fwk_mlo_woe_route_eval::state */
#define FWK_MLO_ROUTE_DIRECT_AWAKE	0U
#define FWK_MLO_ROUTE_HOLD_5G_PACE	1U
#define FWK_MLO_ROUTE_2G_FALLBACK	2U
#define FWK_MLO_ROUTE_DUAL_SLEEP	3U
#define FWK_MLO_ROUTE_BLOCKED		4U

/* T2LM sync actions */
#define FWK_T2LM_ACTION_NOOP		0U
#define FWK_T2LM_ACTION_SUSPEND		1U
#define FWK_T2LM_ACTION_RESUME_RECHECK	2U
#define FWK_T2LM_ACTION_POLICY_RECHECK	3U

/* Token routes */
#define FWK_TOKEN_ROUTE_HOST		0U
#define FWK_TOKEN_ROUTE_BAND0		1U
#define FWK_TOKEN_ROUTE_BAND1		2U
#define FWK_TOKEN_ROUTE_UNKNOWN		3U

/* RX poll complete actions */
#define FWK_RX_POLL_IDLE		0U
#define FWK_RX_POLL_DRAIN_TOKENS	1U
#define FWK_RX_POLL_SYNC_TX_DONE	2U

/* RRO RX tag errors */
#define FWK_RX_TAG_OK			0U
#define FWK_RX_TAG_ERR_INVALID_PA	1U
#define FWK_RX_TAG_ERR_BAD_MAGIC	2U
#define FWK_RX_TAG_ERR_INVALID_TOKEN	3U
#define FWK_RX_TAG_ERR_PA_MISMATCH	4U
#define FWK_RX_TAG_ERR_EAPOL		5U

/* RRO rxdmad_c drop reasons */
#define FWK_RXDMAD_ACCEPT		0U
#define FWK_RXDMAD_DROP_REPEAT		1U
#define FWK_RXDMAD_DROP_OLDPKT		2U
#define FWK_RXDMAD_DROP_PN		3U

/* RRO trap reassembly decisions */
#define FWK_TRAP_SINGLE_COMPLETE	0U
#define FWK_TRAP_START_MULTI_FRAG	1U
#define FWK_TRAP_APPEND_FRAG		2U
#define FWK_TRAP_REASSEMBLED_COMPLETE	3U
#define FWK_TRAP_DROP_LEN		4U
#define FWK_TRAP_DROP_FRAG_OVERFLOW	5U

/* BA scheduler decisions */
#define FWK_BA_DECISION_INELIGIBLE	0U
#define FWK_BA_DECISION_START_SESSION	1U
#define FWK_BA_DECISION_RATE_LIMITED	2U

/* -------------------------------------------------------------------------
 * Exact `#[repr(C)]` Structures
 * ------------------------------------------------------------------------- */

struct fwk_config {
	uint32_t flags;
	uint32_t primary_5g_hold_us;
	uint32_t ps_grace_us;
	uint32_t tcf_doze_max_us;
	uint32_t tcf_doze_pending_max;
	uint32_t tcf_doze_r16_max;
	uint32_t r16_clean_reset_us;
	uint32_t r16_backoff_us[FWK_R16_BACKOFF_LEVELS];
	uint32_t tcf_doze_fill;
	uint32_t tcf_doze_cap;
	uint32_t single_5g_pace_fill;
	uint32_t single_5g_pace_cap;
	uint32_t wake_hold_tcf_us;
	uint32_t wake_hold_idm_us;
	uint32_t drain_max_us;
	uint32_t drain_low_backlog;
	uint32_t rx_pm_ttl_us;
	uint32_t ps_hold_backoff_us[FWK_PS_HOLD_LEVELS];
	int32_t degrade_rssi_dbm;
	uint32_t degrade_retry_permille;
	uint32_t degrade_window_us;
	uint16_t ps_tx_inflight_limit;
	uint16_t max_concurrent_doze;
};

struct fwk_link_snap {
	uint64_t rx_pm_ts_us;
	uint64_t mcu_ps_ts_us;
	uint32_t flags;
	uint16_t wcid;
	uint16_t ps_span;
	uint16_t retry_permille;
	int16_t rssi_dbm;
	uint8_t link_id;
	uint8_t band_idx;
	uint8_t bss_idx;
	uint8_t woe_vport;
	uint8_t rx_pm;
	uint8_t _pad[7];
};

struct fwk_sta_snap {
	struct fwk_link_snap def;
	struct fwk_link_snap sec;
	uint32_t flags;
	uint32_t sta_link_gen;
	uint32_t vif_link_gen;
	uint32_t vif_beacon_gen;
	uint32_t ser_epoch;
	uint16_t sta_valid_links;
	uint16_t vif_valid_links;
	uint16_t vif_active_links;
	uint16_t peer_mld_links;
	uint16_t tx_released_links;
	uint16_t quiet_links;
	uint16_t neg_ttlm_disabled;
	uint16_t attlm_disabled;
	uint16_t woe_setup_wcid;
	uint16_t fw_mld_idx;
	uint8_t deflink_id;
	uint8_t seclink_id;
	uint8_t woe_setup_id;
	uint8_t fw_mld_link_id;
	uint8_t fw_sec_link_id;
	uint8_t has_sec;
	uint8_t woe_direct_id;
	uint8_t woe_direct_band;
};

struct fwk_hw_epoch_snap {
	uint64_t idm_started;
	uint64_t idm_done;
	uint64_t dmad_submitted;
	uint64_t dmad_consumed;
	uint64_t partner_submitted;
	uint64_t partner_consumed;
	uint32_t idm_pending;
	uint32_t txq_backlog;
	uint32_t tcf_pending;
	uint8_t tcf_pending_valid;
	uint8_t tcf_stale;
	uint8_t valid;
	uint8_t _pad;
};

struct fwk_ps_action {
	uint64_t next_due_us;
	uint64_t ps_hold_until_us;
	uint32_t op;
	uint32_t tcf_fill;
	uint32_t tcf_cap;
	uint32_t action_flags;
	uint32_t reason_code;
	uint16_t tx_inflight_limit;
	uint8_t vport;
	uint8_t eram_write_needed;
};

struct fwk_ser_action {
	uint32_t phase;
	uint32_t ser_epoch;
	uint32_t step_flags;
	int32_t err_code;
};

struct fwk_admission_result {
	int32_t errno_val;
	uint32_t reason;
	uint16_t setup_wcid;
	uint16_t t2lm_disabled_mask;
	uint8_t band_idx;
	uint8_t bss_idx;
	uint8_t admitted;
	uint8_t mark_t2lm_suspended;
};

struct fwk_peer_debug_snap {
	uint16_t wcid;
	uint16_t partner_wcid;
	uint32_t tcf_cookie;
	uint32_t generation;
	uint32_t ps_changes;
	uint32_t eram_writes;
	uint32_t idm_entries;
	uint32_t tcf_doze_entries;
	uint32_t tcf_doze_wakes;
	uint32_t tcf_5g_hold_entries;
	uint32_t grace_cancels;
	uint32_t grace_expires;
	uint32_t r16_fuse_trips;
	uint32_t r16_recoveries;
	uint32_t rx_pm_stale_ignored;
	uint32_t rx_pm_ttl_expired;
	uint32_t drain_completed;
	uint32_t drain_expired;
	uint32_t drain_last_us;
	uint32_t cross_band_spill_prevented;
	uint32_t fallback_2g_entries;
	uint32_t ps_hold_arm_count;
	uint32_t ps_hold_wake_clear_count;
	uint32_t ps_hold_timeout_count;
	uint8_t bound;
	uint8_t mlo;
	uint8_t revoked;
	uint8_t wanted_asleep;
	uint8_t mode_applied;
	uint8_t grace_active;
	uint8_t r16_backoff_level;
	uint8_t r16_permanent_blocked;
	uint8_t ps_hold_active;
	uint8_t ps_hold_level;
	uint8_t _pad[2];
};

struct fwk_ps_global_snap {
	uint32_t ser_epoch;
	uint32_t stale_epoch_drops;
	uint16_t doze_active;
	uint8_t stopped;
	uint8_t _pad;
};

struct fwk_t2lm_woe_state {
	uint16_t disabled_links;
	uint8_t suspended;
	uint8_t _pad;
};

struct fwk_mlo_tx_link_decision {
	uint8_t selected_link_id;
	uint8_t selected_band;
	uint8_t hold_5g_active;
	uint8_t fallback_2g_active;
	uint8_t spilled_to_2g;
	uint8_t _pad[3];
};

struct fwk_mlo_woe_route_eval {
	uint32_t state;
	uint64_t hold_5g_deadline_us;
	uint8_t pace_allowed;
	uint8_t pair_valid;
	uint8_t def_asleep;
	uint8_t sec_asleep;
	uint8_t _pad[4];
};

struct fwk_wcid_alloc_result {
	int32_t errno_val;
	uint16_t wcid;
	uint8_t fallback_used;
	uint8_t _pad;
};

struct fwk_free_batch_band {
	uint16_t tokens[FWK_WOE_FREE_BATCH_MAX];
	uint16_t count;
	bool need_sync;
	uint8_t _pad[5];
	uint64_t hw_free_total;
};

struct fwk_free_batch {
	struct fwk_free_batch_band bands[FWK_WOE_MAX_BANDS];
};

struct fwk_tx_free_collect_result {
	uint8_t route;
	bool claimed_by_woe;
	bool hw_cross_band;
	bool should_flush;
	bool defer_sync;
	uint8_t band_idx;
	uint16_t batch_count;
};

struct fwk_rx_poll_action {
	uint8_t kind;
	uint8_t defer_sync;
	uint8_t flush_cpu_dmad;
	uint8_t _pad;
	uint16_t count;
	uint16_t _pad2;
};

struct fwk_host_batch_input {
	bool is_woe_tx;
	bool sta_ps_active;
	bool asymmetric_5g_sleep;
	bool ps_hold_active;
	uint16_t custom_ps_cap;
};

struct fwk_host_batch_budget {
	uint16_t burst_limit;
	uint16_t schedule_budget;
};

struct fwk_cpu_dmad_desc {
	uint8_t buf0[4];
	uint8_t ctrl[4];
	uint8_t buf1[4];
	uint8_t info[4];
};

struct fwk_txd3_params {
	uint8_t rem_tx_count;
	bool is_data;
	bool is_mt7990;
	bool oem_data_sw_pm;
	bool protect_frame;
	bool no_ack;
	bool is_beacon;
};

struct fwk_woe_rx_tag {
	uint32_t magic;
	uint16_t rx_token_id;
	uint8_t qid;
	uint8_t flags;
	uint64_t pad;
};

struct fwk_parsed_rxdmad_c {
	uint64_t sdp0_pa;
	uint16_t rx_token_id;
	uint16_t sdl0;
	uint8_t ind_reason;
	uint8_t magic_cnt;
	bool more;
	bool pn_chk_fail_bit;
};

struct fwk_emi_didx_advance {
	uint16_t new_didx;
	uint16_t delta;
};

struct fwk_r24_counters {
	uint64_t non_data;
	uint64_t null_ndata;
	uint64_t mc_bc;
	uint64_t non_hdrt;
	uint64_t uc_hdrt;
};

struct fwk_trap_reasm_decision {
	uint8_t action;
	uint8_t drop_stale_head;
	uint8_t frag_idx;
	uint8_t drop_this_buf_overflow;
	uint8_t nr_frags;
	uint8_t _pad;
	uint16_t sdl0;
	uint32_t total_len;
};

struct fwk_mru_state {
	uint64_t bss_mask;
	uint8_t request;
	uint8_t ack;
	bool pending;
	int8_t boot_mode;
	uint8_t _pad[4];
};

struct fwk_ba_check_request {
	bool woe_active;
	uint16_t wcid_idx;
	uint16_t def_wcid_idx;
	bool wcid_is_sta;
	bool wcid_sta_disabled;
	bool def_is_sta;
	bool def_sta_disabled;
	bool sta_wme;
	bool is_mlo;
	bool mlo_target;
	bool def_is_deflink;
	uint8_t woe_vport;
	bool woe_mld_secure;
	bool has_ht;
	bool has_he;
	bool has_eht;
	uint16_t ampdu_state_mask;
	uint8_t tid;
};

struct fwk_sdo_ba_trigger {
	uint16_t wlan_idx;
	uint8_t tid;
	uint8_t _pad;
};

struct fwk_sdo_parse_summary {
	uint16_t advertised_total;
	uint16_t parsed_events;
	uint16_t triggers_written;
	uint16_t triggers_dropped_full;
	bool truncated;
};

struct fwk_red_token_pools {
	uint16_t hw_tkn[4];
	uint16_t sw_tkn;
	uint16_t _pad;
};

struct fwk_v7_drop_slot {
	uint16_t key;
	uint16_t _pad;
	uint32_t headers;
	uint32_t no_try;
};

struct fwk_v7_drop_histogram {
	struct fwk_v7_drop_slot slots[FWK_V7_DROP_SLOTS];
	uint32_t overflow;
	uint32_t overflow_no_try;
};

/* -------------------------------------------------------------------------
 * Compile-Time C11 ABI Size & Alignment Verification
 * ------------------------------------------------------------------------- */
_Static_assert(sizeof(bool) == 1, "bool must be 1 byte");
_Static_assert(sizeof(struct fwk_config) == 108, "fwk_config size mismatch");
_Static_assert(_Alignof(struct fwk_config) == 4, "fwk_config align mismatch");
_Static_assert(sizeof(struct fwk_link_snap) == 40, "fwk_link_snap size mismatch");
_Static_assert(_Alignof(struct fwk_link_snap) == 8, "fwk_link_snap align mismatch");
_Static_assert(sizeof(struct fwk_sta_snap) == 128, "fwk_sta_snap size mismatch");
_Static_assert(_Alignof(struct fwk_sta_snap) == 8, "fwk_sta_snap align mismatch");
_Static_assert(sizeof(struct fwk_hw_epoch_snap) == 64, "fwk_hw_epoch_snap size mismatch");
_Static_assert(_Alignof(struct fwk_hw_epoch_snap) == 8, "fwk_hw_epoch_snap align mismatch");
_Static_assert(sizeof(struct fwk_ps_action) == 40, "fwk_ps_action size mismatch");
_Static_assert(_Alignof(struct fwk_ps_action) == 8, "fwk_ps_action align mismatch");
_Static_assert(sizeof(struct fwk_ser_action) == 16, "fwk_ser_action size mismatch");
_Static_assert(_Alignof(struct fwk_ser_action) == 4, "fwk_ser_action align mismatch");
_Static_assert(sizeof(struct fwk_admission_result) == 16, "fwk_admission_result size mismatch");
_Static_assert(_Alignof(struct fwk_admission_result) == 4, "fwk_admission_result align mismatch");
_Static_assert(sizeof(struct fwk_peer_debug_snap) == 104, "fwk_peer_debug_snap size mismatch");
_Static_assert(_Alignof(struct fwk_peer_debug_snap) == 4, "fwk_peer_debug_snap align mismatch");
_Static_assert(sizeof(struct fwk_ps_global_snap) == 12, "fwk_ps_global_snap size mismatch");
_Static_assert(_Alignof(struct fwk_ps_global_snap) == 4, "fwk_ps_global_snap align mismatch");
_Static_assert(sizeof(struct fwk_t2lm_woe_state) == 4, "fwk_t2lm_woe_state size mismatch");
_Static_assert(_Alignof(struct fwk_t2lm_woe_state) == 2, "fwk_t2lm_woe_state align mismatch");
_Static_assert(sizeof(struct fwk_mlo_tx_link_decision) == 8, "fwk_mlo_tx_link_decision size mismatch");
_Static_assert(_Alignof(struct fwk_mlo_tx_link_decision) == 1, "fwk_mlo_tx_link_decision align mismatch");
_Static_assert(sizeof(struct fwk_mlo_woe_route_eval) == 24, "fwk_mlo_woe_route_eval size mismatch");
_Static_assert(_Alignof(struct fwk_mlo_woe_route_eval) == 8, "fwk_mlo_woe_route_eval align mismatch");
_Static_assert(sizeof(struct fwk_wcid_alloc_result) == 8, "fwk_wcid_alloc_result size mismatch");
_Static_assert(_Alignof(struct fwk_wcid_alloc_result) == 4, "fwk_wcid_alloc_result align mismatch");
_Static_assert(sizeof(struct fwk_free_batch) == 544, "fwk_free_batch size mismatch");
_Static_assert(_Alignof(struct fwk_free_batch) == 8, "fwk_free_batch align mismatch");
_Static_assert(sizeof(struct fwk_tx_free_collect_result) == 8, "fwk_tx_free_collect_result size mismatch");
_Static_assert(_Alignof(struct fwk_tx_free_collect_result) == 2, "fwk_tx_free_collect_result align mismatch");
_Static_assert(sizeof(struct fwk_rx_poll_action) == 8, "fwk_rx_poll_action size mismatch");
_Static_assert(_Alignof(struct fwk_rx_poll_action) == 2, "fwk_rx_poll_action align mismatch");
_Static_assert(sizeof(struct fwk_host_batch_input) == 6, "fwk_host_batch_input size mismatch");
_Static_assert(_Alignof(struct fwk_host_batch_input) == 2, "fwk_host_batch_input align mismatch");
_Static_assert(sizeof(struct fwk_host_batch_budget) == 4, "fwk_host_batch_budget size mismatch");
_Static_assert(_Alignof(struct fwk_host_batch_budget) == 2, "fwk_host_batch_budget align mismatch");
_Static_assert(sizeof(struct fwk_cpu_dmad_desc) == 16, "fwk_cpu_dmad_desc size mismatch");
_Static_assert(_Alignof(struct fwk_cpu_dmad_desc) == 1, "fwk_cpu_dmad_desc align mismatch");
_Static_assert(sizeof(struct fwk_txd3_params) == 7, "fwk_txd3_params size mismatch");
_Static_assert(_Alignof(struct fwk_txd3_params) == 1, "fwk_txd3_params align mismatch");
_Static_assert(sizeof(struct fwk_woe_rx_tag) == 16, "fwk_woe_rx_tag size mismatch");
_Static_assert(_Alignof(struct fwk_woe_rx_tag) == 8, "fwk_woe_rx_tag align mismatch");
_Static_assert(sizeof(struct fwk_parsed_rxdmad_c) == 16, "fwk_parsed_rxdmad_c size mismatch");
_Static_assert(_Alignof(struct fwk_parsed_rxdmad_c) == 8, "fwk_parsed_rxdmad_c align mismatch");
_Static_assert(sizeof(struct fwk_emi_didx_advance) == 4, "fwk_emi_didx_advance size mismatch");
_Static_assert(_Alignof(struct fwk_emi_didx_advance) == 2, "fwk_emi_didx_advance align mismatch");
_Static_assert(sizeof(struct fwk_r24_counters) == 40, "fwk_r24_counters size mismatch");
_Static_assert(_Alignof(struct fwk_r24_counters) == 8, "fwk_r24_counters align mismatch");
_Static_assert(sizeof(struct fwk_trap_reasm_decision) == 12, "fwk_trap_reasm_decision size mismatch");
_Static_assert(_Alignof(struct fwk_trap_reasm_decision) == 4, "fwk_trap_reasm_decision align mismatch");
_Static_assert(sizeof(struct fwk_mru_state) == 16, "fwk_mru_state size mismatch");
_Static_assert(_Alignof(struct fwk_mru_state) == 8, "fwk_mru_state align mismatch");
_Static_assert(sizeof(struct fwk_ba_check_request) == 24, "fwk_ba_check_request size mismatch");
_Static_assert(_Alignof(struct fwk_ba_check_request) == 2, "fwk_ba_check_request align mismatch");
_Static_assert(sizeof(struct fwk_sdo_ba_trigger) == 4, "fwk_sdo_ba_trigger size mismatch");
_Static_assert(_Alignof(struct fwk_sdo_ba_trigger) == 2, "fwk_sdo_ba_trigger align mismatch");
_Static_assert(sizeof(struct fwk_sdo_parse_summary) == 10, "fwk_sdo_parse_summary size mismatch");
_Static_assert(_Alignof(struct fwk_sdo_parse_summary) == 2, "fwk_sdo_parse_summary align mismatch");
_Static_assert(sizeof(struct fwk_red_token_pools) == 12, "fwk_red_token_pools size mismatch");
_Static_assert(_Alignof(struct fwk_red_token_pools) == 2, "fwk_red_token_pools align mismatch");
_Static_assert(sizeof(struct fwk_v7_drop_histogram) == 104, "fwk_v7_drop_histogram size mismatch");
_Static_assert(_Alignof(struct fwk_v7_drop_histogram) == 4, "fwk_v7_drop_histogram align mismatch");

/* -------------------------------------------------------------------------
 * Exported `ferro_wifi_*` C-ABI Functions
 * ------------------------------------------------------------------------- */

/* Panic bridge defined in `zte_woe.c` and invoked by Rust panic handler. */
#ifdef __KERNEL__
void __noreturn ferro_wifi_kcore_panic(uint32_t line);
#else
void ferro_wifi_kcore_panic(uint32_t line);
#endif

/* 1. ABI Handshake & Opaque Context Lifecycle */
uint32_t ferro_wifi_kcore_abi_version(void);
size_t ferro_wifi_ctx_size(void);
size_t ferro_wifi_ctx_align(void);
void ferro_wifi_config_default(struct fwk_config *out_cfg);
int32_t ferro_wifi_ctx_init(uint8_t *ctx_mem, size_t mem_len,
			    const struct fwk_config *cfg);
int32_t ferro_wifi_ctx_update_config(struct ferro_wifi_ctx *ctx,
				     const struct fwk_config *cfg);

/* 2. PS Engine */
bool ferro_wifi_ps_bind_peer(struct ferro_wifi_ctx *ctx, uint8_t vport,
			     uint16_t wcid, uint8_t phy_idx,
			     const uint8_t *mac_ptr, bool mlo,
			     uint32_t generation, bool start_fenced,
			     uint64_t now_us);
bool ferro_wifi_ps_unbind_peer(struct ferro_wifi_ctx *ctx, uint8_t vport,
			       uint16_t wcid, const uint8_t *mac_ptr);
int32_t ferro_wifi_ps_on_rx_pm(struct ferro_wifi_ctx *ctx, uint8_t vport,
			       bool is_sec_link, uint8_t pm_val,
			       uint64_t obs_ts_us, uint64_t now_us,
			       const struct fwk_sta_snap *sta_snap,
			       struct fwk_ps_action *out_action);
int32_t ferro_wifi_ps_on_mcu_sync(struct ferro_wifi_ctx *ctx, uint8_t vport,
				  bool is_sec_link, bool mcu_asleep,
				  uint64_t sync_ts_us, uint64_t now_us,
				  const struct fwk_sta_snap *sta_snap,
				  struct fwk_ps_action *out_action);
int32_t ferro_wifi_ps_on_clean_tx_ack(struct ferro_wifi_ctx *ctx, uint8_t vport,
				      bool is_sec_link, uint64_t now_us,
				      const struct fwk_sta_snap *sta_snap,
				      struct fwk_ps_action *out_action);
int32_t ferro_wifi_ps_on_event(struct ferro_wifi_ctx *ctx, uint8_t vport,
			       bool setup_sleep_hint, uint64_t now_us,
			       const struct fwk_sta_snap *sta_snap,
			       struct fwk_ps_action *out_action);
int32_t ferro_wifi_ps_on_r16_loss(struct ferro_wifi_ctx *ctx, uint8_t vport,
				  uint64_t now_us, uint32_t hw_free_count,
				  uint32_t host_free_count,
				  uint32_t r16_headers,
				  struct fwk_ps_action *out_action);
int32_t ferro_wifi_ps_on_hold_timeout(struct ferro_wifi_ctx *ctx,
				      uint8_t vport, uint64_t now_us,
				      const struct fwk_sta_snap *sta_snap,
				      struct fwk_ps_action *out_action);
int32_t ferro_wifi_ps_tick_worker(struct ferro_wifi_ctx *ctx, uint8_t vport,
				  uint64_t now_us,
				  const struct fwk_sta_snap *sta_snap,
				  const struct fwk_hw_epoch_snap *hw_snap,
				  struct fwk_ps_action *out_action);
int32_t ferro_wifi_ps_commit_op(struct ferro_wifi_ctx *ctx, uint8_t vport,
				uint32_t op, bool is_5g_hold_pace,
				int32_t errno_val, uint64_t now_us,
				struct fwk_ps_action *out_action);
bool ferro_wifi_ps_earliest_due_us(const struct ferro_wifi_ctx *ctx,
				   uint64_t now_us, uint64_t *out_due_us);
bool ferro_wifi_ps_peer_due_us(const struct ferro_wifi_ctx *ctx,
			       uint8_t vport, uint64_t now_us,
			       uint64_t *out_due_us);
void ferro_wifi_ps_stop_for_ser(struct ferro_wifi_ctx *ctx,
				uint32_t new_ser_epoch);
void ferro_wifi_ps_resume_after_ser(struct ferro_wifi_ctx *ctx,
				    uint32_t new_ser_epoch, uint64_t now_us);
bool ferro_wifi_ps_mark_revoked(struct ferro_wifi_ctx *ctx, uint8_t vport);
bool ferro_wifi_ps_peer_snapshot(const struct ferro_wifi_ctx *ctx,
				 uint8_t vport,
				 struct fwk_peer_debug_snap *out_snap);
bool ferro_wifi_ps_global_snapshot(const struct ferro_wifi_ctx *ctx,
				   struct fwk_ps_global_snap *out_snap);

/* 3. MLO Link Selection, T2LM/ATTLM & Band-Split WCID Allocator */
int32_t ferro_wifi_mlo_select_tx_link(struct ferro_wifi_ctx *ctx,
				      uint16_t wcid_key,
				      const struct fwk_sta_snap *sta_snap,
				      uint64_t now_us,
				      struct fwk_mlo_tx_link_decision *out_decision);
void ferro_wifi_mlo_clear_hyst(struct ferro_wifi_ctx *ctx, uint16_t wcid_key);
int32_t ferro_wifi_mlo_eval_woe_route(struct ferro_wifi_ctx *ctx, uint8_t vport,
				      const struct fwk_sta_snap *sta_snap,
				      bool setup_sleep_hint, uint64_t now_us,
				      struct fwk_mlo_woe_route_eval *out_eval);
uint16_t ferro_wifi_t2lm_effective_disabled(uint16_t valid_links,
					    uint16_t neg_ttlm_disabled,
					    uint16_t attlm_disabled);
uint32_t ferro_wifi_t2lm_evaluate_sync(struct fwk_t2lm_woe_state *state,
				       bool is_mlo, uint16_t valid_links,
				       uint16_t neg_ttlm_disabled,
				       uint16_t attlm_disabled,
				       bool had_vport, bool was_pending,
				       bool authorized);
int32_t ferro_wifi_wcid_alloc_band_split(uint32_t *mask_ptr, size_t mask_words,
					 uint8_t band_idx, uint16_t limit,
					 struct fwk_wcid_alloc_result *out_res);

/* 4. Admission Gate */
int32_t ferro_wifi_admission_check(const struct ferro_wifi_ctx *ctx,
				   const struct fwk_sta_snap *sta_snap,
				   struct fwk_admission_result *out_res);
bool ferro_wifi_should_withdraw_vport(bool sw_crypto, bool four_addr,
				      bool decap_offload_enabled,
				      uint16_t t2lm_disabled_mask);

/* 5. SER FSM */
uint32_t ferro_wifi_ser_epoch(const struct ferro_wifi_ctx *ctx);
uint32_t ferro_wifi_ser_phase(const struct ferro_wifi_ctx *ctx);
bool ferro_wifi_ser_accept_event(struct ferro_wifi_ctx *ctx,
				 uint32_t event_epoch);
int32_t ferro_wifi_ser_begin(struct ferro_wifi_ctx *ctx, bool rx_bound,
			     bool tcf_enabled,
			     struct fwk_ser_action *out_action);
int32_t ferro_wifi_ser_enter_quiesce(struct ferro_wifi_ctx *ctx, bool rx_bound,
				     bool tcf_enabled,
				     struct fwk_ser_action *out_action);
int32_t ferro_wifi_ser_on_rx_quiesced(struct ferro_wifi_ctx *ctx,
				      int32_t rx_part1_err,
				      struct fwk_ser_action *out_action);
int32_t ferro_wifi_ser_on_tx_fenced(struct ferro_wifi_ctx *ctx,
				    bool band0_ready, bool band1_ready,
				    struct fwk_ser_action *out_action);
int32_t ferro_wifi_ser_on_tx_reset_done(struct ferro_wifi_ctx *ctx,
					int32_t reset_err,
					struct fwk_ser_action *out_action);
int32_t ferro_wifi_ser_on_rebind_done(struct ferro_wifi_ctx *ctx,
				      bool band0_ok, bool band1_ok,
				      struct fwk_ser_action *out_action);
int32_t ferro_wifi_ser_on_resume_done(struct ferro_wifi_ctx *ctx,
				      bool fw_recovered, int32_t enable_err,
				      struct fwk_ser_action *out_action);
int32_t ferro_wifi_ser_rollback(struct ferro_wifi_ctx *ctx, int32_t err_code,
				struct fwk_ser_action *out_action);

/* 6. TX Ring & Token Routing */
int32_t ferro_wifi_tx_configure_tokens(struct ferro_wifi_ctx *ctx,
				       uint16_t native_token_size,
				       uint16_t b0_start, uint16_t b0_count,
				       uint16_t b1_start, uint16_t b1_count);
uint8_t ferro_wifi_tx_route_token(const struct ferro_wifi_ctx *ctx,
				  uint16_t token_id);
void ferro_wifi_tx_free_batch_reset(struct fwk_free_batch *batch);
int32_t ferro_wifi_tx_free_collect(const struct ferro_wifi_ctx *ctx,
				   struct fwk_free_batch *batch,
				   uint16_t token_id, bool wcid_is_sta,
				   uint8_t wcid_phy_idx,
				   struct fwk_tx_free_collect_result *out_res);
uint16_t ferro_wifi_tx_free_commit_drain(struct fwk_free_batch *batch,
					 uint8_t band_idx, bool defer_sync);
int32_t ferro_wifi_tx_poll_complete(struct fwk_free_batch *batch,
				    uint8_t band_idx, bool band_configured,
				    bool cpu_dmad_pending,
				    struct fwk_rx_poll_action *out_action);
void ferro_wifi_tx_encode_cpu_dmad(uint32_t cpu_txd_pa_lo, uint32_t len0,
				   uint32_t buf1_pa_lo, uint32_t len1,
				   uint32_t info,
				   struct fwk_cpu_dmad_desc *out_desc);
int32_t ferro_wifi_tx_host_batch_budget(const struct fwk_host_batch_input *input,
					struct fwk_host_batch_budget *out_budget);
uint32_t ferro_wifi_tx_encode_txd3(const struct fwk_txd3_params *params);
void ferro_wifi_tx_dmad_stage(struct ferro_wifi_ctx *ctx, uint8_t band_idx,
			      uint32_t next_wr);
bool ferro_wifi_tx_dmad_pending_wr(const struct ferro_wifi_ctx *ctx,
				   uint8_t band_idx, bool woe_active,
				   uint32_t *out_wr);
bool ferro_wifi_tx_dmad_complete_flush(struct ferro_wifi_ctx *ctx,
				       uint8_t band_idx, int32_t submit_rc);
void ferro_wifi_tx_dmad_reset(struct ferro_wifi_ctx *ctx, uint8_t band_idx);

/* 7. RRO 3.1 & WOE RX */
uint8_t ferro_wifi_rro_validate_tag(const struct fwk_woe_rx_tag *tag,
				    uint64_t sdp0_pa, size_t expected_buf_addr,
				    size_t actual_buf_addr,
				    uint64_t expected_dma_addr,
				    uint16_t *out_token);
int32_t ferro_wifi_rro_parse_rxdmad_c(const uint8_t *raw16,
				      struct fwk_parsed_rxdmad_c *out_parsed,
				      uint8_t *out_drop_reason);
bool ferro_wifi_rro_validate_trap_hdr(uint8_t trap_type, bool reorder_flag,
				      bool low_power_flag, size_t payload_len);
uint8_t ferro_wifi_rro_classify_r24(struct ferro_wifi_ctx *ctx,
				    uint32_t rxd0_le, uint32_t rxd2_le,
				    uint32_t rxd3_le);
int32_t ferro_wifi_rro_get_r24_counters(const struct ferro_wifi_ctx *ctx,
					struct fwk_r24_counters *out_cnt);
void ferro_wifi_rro_emi_init(struct ferro_wifi_ctx *ctx, uint16_t ndesc);
void ferro_wifi_rro_emi_reset(struct ferro_wifi_ctx *ctx);
bool ferro_wifi_rro_emi_on_rd_idx(struct ferro_wifi_ctx *ctx, uint16_t rd_idx,
				  uint16_t *out_cidx);
bool ferro_wifi_rro_emi_poll_didx(struct ferro_wifi_ctx *ctx, uint16_t emi_didx,
				  struct fwk_emi_didx_advance *out_adv);
bool ferro_wifi_rro_emi_hw_has_more(const struct ferro_wifi_ctx *ctx,
				    uint16_t hw_didx);
int32_t ferro_wifi_rro_ta_insert(struct ferro_wifi_ctx *ctx,
				 const uint8_t *ta_mac,
				 const uint8_t *mld_mac);
bool ferro_wifi_rro_ta_delete_by_ta(struct ferro_wifi_ctx *ctx,
				    const uint8_t *ta_mac);
bool ferro_wifi_rro_ta_pop_for_mld(struct ferro_wifi_ctx *ctx,
				   const uint8_t *mld_mac_or_null,
				   uint8_t *out_ta_mac);
bool ferro_wifi_rro_ta_lookup(const struct ferro_wifi_ctx *ctx,
			      const uint8_t *ta_mac, uint8_t *out_mld_mac);
uint16_t ferro_wifi_rro_ta_count(const struct ferro_wifi_ctx *ctx);
int32_t ferro_wifi_rro_trap_push_segment(struct ferro_wifi_ctx *ctx,
					 uint8_t qid, uint16_t sdl0, bool more,
					 uint32_t buf_size,
					 uint32_t skb_head_max,
					 uint32_t buf_offset,
					 struct fwk_trap_reasm_decision *out_dec);
bool ferro_wifi_rro_trap_drop_head(struct ferro_wifi_ctx *ctx);

/* 8. MRU Policy */
void ferro_wifi_mru_init(struct fwk_mru_state *state, int8_t boot_mode);
int32_t ferro_wifi_mru_begin_apply(struct fwk_mru_state *state, bool supported,
				   bool ready, bool enable, uint8_t *out_cmd16);
int32_t ferro_wifi_mru_finish_apply(struct fwk_mru_state *state, bool enable,
				    int32_t mcu_ret, bool still_ready);
int32_t ferro_wifi_mru_prepare_replay(struct fwk_mru_state *state,
				      bool supported, bool ready,
				      bool *out_enable, uint8_t *out_cmd16);
int32_t ferro_wifi_mru_on_bss_change(struct fwk_mru_state *state,
				     bool supported, bool ready,
				     uint8_t band_idx, uint8_t bss_idx,
				     bool active, bool *out_enable,
				     uint8_t *out_cmd16);
uint64_t ferro_wifi_mru_debugfs_get(const struct fwk_mru_state *state,
				    bool ready);
void ferro_wifi_mru_build_cmd(bool enable, uint8_t *out_cmd16);

/* 9. BA Scheduler */
uint8_t ferro_wifi_ba_check_tid(struct ferro_wifi_ctx *ctx,
				const struct fwk_ba_check_request *req,
				uint64_t now_us, uint16_t *out_def_wcid,
				uint8_t *out_tid);
void ferro_wifi_ba_clear_wcid(struct ferro_wifi_ctx *ctx, uint16_t wcid_idx);
bool ferro_wifi_ba_select_next_wmm_tid(uint16_t ampdu_state_mask,
				       uint32_t now_sec, uint8_t *out_tid);
int32_t ferro_wifi_ba_parse_sdo_events(const uint8_t *data, size_t len,
				       struct fwk_sdo_ba_trigger *out_triggers,
				       size_t max_triggers,
				       struct fwk_sdo_parse_summary *out_summary);

/* 10. Control-Plane Policy */
int32_t ferro_wifi_ctrl_get_red_tokens(bool woe_active,
				       const uint32_t *band_counts,
				       size_t num_bands,
				       uint32_t host_token_size,
				       struct fwk_red_token_pools *out_pools);
bool ferro_wifi_ctrl_default_oem_red_en(void);
int8_t ferro_wifi_ctrl_clamp_eht160_backoff(int32_t qdb);
void ferro_wifi_ctrl_apply_eht160_backoff(uint8_t band, int8_t *mcs12_13_hdb,
					  int32_t backoff_qdb,
					  int32_t max_power_hdb);
uint32_t ferro_wifi_ctrl_effective_rts_thresh(bool is_mt7990,
					      uint32_t requested);

/* 11. Telemetry & WTBL Poll Throttle */
bool ferro_wifi_should_poll_sta(struct ferro_wifi_ctx *ctx, bool woe_active,
				uint16_t wcid_idx, uint64_t now_us);
void ferro_wifi_wtbl_poll_clear(struct ferro_wifi_ctx *ctx, uint16_t wcid_idx);
bool ferro_wifi_v7_drop_is_s3_r16(uint8_t ver, uint32_t info_host);
uint8_t ferro_wifi_v7_drop_classify_source(uint32_t tokens, uint32_t hw,
					   uint32_t host);
uint16_t ferro_wifi_v7_drop_encode_key(uint8_t source, uint8_t stat,
				       uint8_t reason);
int32_t ferro_wifi_v7_drop_record_pair(struct fwk_v7_drop_histogram *hist,
				       const uint32_t *words_le, size_t n_words,
				       uint32_t tokens, uint32_t hw,
				       uint32_t host);
uint32_t ferro_wifi_txs_ppdu_net_tx_bytes(uint32_t tx_bytes,
					  uint32_t retry_bytes);

#endif /* __FERRO_WIFI_KCORE_H */
