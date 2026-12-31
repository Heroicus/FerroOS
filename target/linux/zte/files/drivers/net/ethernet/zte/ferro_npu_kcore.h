/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * ferro_npu_kcore.h — C11 / Linux kernel FFI contract for `ferro-npu-kcore`.
 *
 * Byte-for-byte ABI mirror of `package/zte/ferro-kcore/crates/ferro-npu-kcore`
 * `#[repr(C)]` structures and all 48 `ferro_npu_*` exported C-ABI symbols.
 */
#ifndef __FERRO_NPU_KCORE_H
#define __FERRO_NPU_KCORE_H

#ifdef __KERNEL__
#include <linux/compiler_attributes.h>
#include <linux/stddef.h>
#include <linux/types.h>
#else
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#endif

/* -------------------------------------------------------------------------
 * ABI Version & Constants
 * ------------------------------------------------------------------------- */
#define FERRO_NPU_KCORE_ABI_VERSION		1U

/* IDM RX trap classifier input flags (struct ferro_npu_rx_trap_input::flags) */
#define FERRO_NPU_RX_TRAP_F_WOE_ACTIVE		(1U << 0)
#define FERRO_NPU_RX_TRAP_F_RAW_CB_READY	(1U << 1)
#define FERRO_NPU_RX_TRAP_F_WOE_EXT_DESC_32B	(1U << 2)
#define FERRO_NPU_RX_TRAP_F_IS_XSK		(1U << 3)
#define FERRO_NPU_RX_TRAP_F_IS_USB		(1U << 4)

/* IDM RX trap classifier actions (struct ferro_npu_rx_trap_decision::action) */
#define FERRO_NPU_RX_TRAP_NORMAL_STACK		0U
#define FERRO_NPU_RX_TRAP_META3_WIFI_EGRESS	1U
#define FERRO_NPU_RX_TRAP_RAW_TRAP62		2U
#define FERRO_NPU_RX_TRAP_SKB_TRAP62_63		3U
#define FERRO_NPU_RX_TRAP_TRAP64_TX_PUNT	4U
#define FERRO_NPU_RX_TRAP_DROP_SHORT		5U

/* TCF / WOESCH FSM step orders (Iron Rule #4 / Race 1A) */
#define FERRO_NPU_TCF_STEP_NONE			0U
#define FERRO_NPU_TCF_STEP_WOESCH_ONLY		1U
#define FERRO_NPU_TCF_STEP_ERAM_IDM_THEN_WOESCH	2U
#define FERRO_NPU_TCF_STEP_WOESCH_THEN_ERAM_WAKE 3U
#define FERRO_NPU_TCF_STEP_ERAM_ONLY		4U

/* WOESCH RAM 2/3 write order (Iron Law #3) */
#define FERRO_NPU_WOESCH_WRITE_NOOP		0U
#define FERRO_NPU_WOESCH_WRITE_FILL_THEN_CAP	1U
#define FERRO_NPU_WOESCH_WRITE_CAP_THEN_FILL	2U

/* TCF locking domain tags (Race 6) */
#define FERRO_NPU_LOCK_TCF_HW_DOMAIN		1U
#define FERRO_NPU_LOCK_DATAPATH_DOMAIN		2U

/* WOESCH indirect RAM selectors */
#define FERRO_NPU_WOESCH_RAM_SELECTOR		0U
#define FERRO_NPU_WOESCH_RAM_DEPTH		1U
#define FERRO_NPU_WOESCH_RAM_FILL		2U
#define FERRO_NPU_WOESCH_RAM_CAP		3U

/* SQM downlink shaping modes (`dl_shaper_mode`) */
#define FERRO_NPU_SQM_DL_HYBRID_ECN		0U
#define FERRO_NPU_SQM_DL_EGRESS_TM		1U
#define FERRO_NPU_SQM_DL_PLCR_ONLY		2U

/* SQM WAN encapsulation overhead modes */
#define FERRO_NPU_SQM_ENCAP_IPOE		0U
#define FERRO_NPU_SQM_ENCAP_PPPOE		1U

/* SQM tear-free PLCR 4095 update actions */
#define FERRO_NPU_SQM_PLCR_ACT_SKIP		0U
#define FERRO_NPU_SQM_PLCR_ACT_SINGLE_WORD	1U
#define FERRO_NPU_SQM_PLCR_ACT_PING_PONG_FLIP	2U
#define FERRO_NPU_SQM_PLCR_ACT_FULL_WRITE	3U

/* SQM downstream BT policing modes */
#define FERRO_NPU_SQM_DS_BT_OFF			0U
#define FERRO_NPU_SQM_DS_BT_POLICE		1U
#define FERRO_NPU_SQM_DS_BT_SOFTWARE		2U
#define FERRO_NPU_SQM_DS_BT_AUTO		3U

/* SQM Wi-Fi WMM AC targets & DSCPs */
#define FERRO_NPU_SQM_WMM_AC_VO			0U
#define FERRO_NPU_SQM_WMM_AC_VI			1U
#define FERRO_NPU_SQM_WMM_AC_BE			2U
#define FERRO_NPU_SQM_WMM_AC_BK			3U

#define FERRO_NPU_SQM_WMM_DSCP_AC_VO		0x30U
#define FERRO_NPU_SQM_WMM_DSCP_AC_VI		0x20U
#define FERRO_NPU_SQM_WMM_DSCP_AC_BE		0x00U
#define FERRO_NPU_SQM_WMM_DSCP_AC_BK		0x08U

/* SQM leaf PLCR classes */
#define FERRO_NPU_SQM_LEAF_NONE			0U
#define FERRO_NPU_SQM_LEAF_PER_FLOW_CAP		1U
#define FERRO_NPU_SQM_LEAF_DS_BT_Q7		2U

/* SQM fast[23] hardware control flags */
#define FERRO_NPU_SQM_FAST23_CASCADE_4095	0x20U
#define FERRO_NPU_SQM_FAST23_PRE_YELLOW		0x40U
#define FERRO_NPU_SQM_FAST23_YELLOW_ECN		0x80U

/* SQM foreground hi_prio_busy stages */
#define FERRO_NPU_SQM_HI_IDLE			0U
#define FERRO_NPU_SQM_HI_LIGHT			1U
#define FERRO_NPU_SQM_HI_HEAVY			2U

/* SQM sustained elephant demotion actions */
#define FERRO_NPU_SQM_ELEPHANT_KEEP		0U
#define FERRO_NPU_SQM_ELEPHANT_DEMOTE_Q6_BULK	1U
#define FERRO_NPU_SQM_ELEPHANT_DEMOTE_Q7_PCDN	2U

/* SQM calibrated defaults */
#define FERRO_NPU_SQM_PLCR_DEFAULT_ECN_CIR_PCT	96U
#define FERRO_NPU_SQM_ELEPHANT_DEFAULT_MB	128U
#define FERRO_NPU_SQM_ELEPHANT_MAX_MB		4096U
#define FERRO_NPU_SQM_ELEPHANT_MIN_DUR_MS	5000U
#define FERRO_NPU_SQM_WAN_DL_PLCR_PRIMARY_ID	4095U
#define FERRO_NPU_SQM_WAN_DL_PLCR_ALT_ID	4094U

/* -------------------------------------------------------------------------
 * #[repr(C)] Structures & Static ABI Layout Assertions
 * ------------------------------------------------------------------------- */

/* Byte-identical mirror of `struct zte_npu_flow_dir` (`codecs::ctl::FlowDir`). */
struct ferro_npu_flow_dir {
	uint32_t ingress_ifindex;
	uint32_t egress_ifindex;
	uint8_t family;
	uint8_t proto;
	uint16_t sport;
	uint16_t dport;
	uint16_t xsport;
	uint16_t xdport;
	uint8_t src[16];
	uint8_t dst[16];
	uint8_t xsrc[16];
	uint8_t xdst[16];
	uint8_t eth_src[6];
	uint8_t eth_dst[6];
	uint8_t queue;
	uint8_t pad0;
	uint16_t reserved0;
	uint32_t flags;
	uint32_t reserved[2];
};
_Static_assert(sizeof(struct ferro_npu_flow_dir) == 112 &&
	       _Alignof(struct ferro_npu_flow_dir) == 4,
	       "ferro_npu_flow_dir ABI mismatch");

/* Byte-identical mirror of `struct zte_npu_flow_op_req` (`codecs::ctl::FlowOpReq`). */
struct ferro_npu_flow_op_req {
	uint32_t version;
	uint32_t op;
	uint32_t flags;
	uint32_t lease_ms;
	uint64_t handle;
	uint32_t status;
	uint32_t count;
	uint32_t owner_pid;
	uint32_t owner_uid;
	uint64_t packets;
	uint64_t bytes;
	struct ferro_npu_flow_dir fwd;
	struct ferro_npu_flow_dir rev;
};
_Static_assert(sizeof(struct ferro_npu_flow_op_req) == 280 &&
	       _Alignof(struct ferro_npu_flow_op_req) == 8,
	       "ferro_npu_flow_op_req ABI mismatch");

struct ferro_npu_mesh_roam_req {
	uint8_t sta_mac[6];
	uint16_t vid;
	uint32_t new_ifindex;
	uint32_t flags;
	uint32_t flushed_fdb;
	uint32_t flushed_flows;
};
_Static_assert(sizeof(struct ferro_npu_mesh_roam_req) == 24 &&
	       _Alignof(struct ferro_npu_mesh_roam_req) == 4,
	       "ferro_npu_mesh_roam_req ABI mismatch");

struct ferro_npu_wan_binding_req {
	uint32_t version;
	uint32_t flags;
	uint32_t ifindex;
	uint16_t vlan_id;
	uint16_t pppoe_sid;
	uint32_t wanid_mask;
	uint32_t matched;
	uint32_t flushed;
	uint32_t reserved;
};
_Static_assert(sizeof(struct ferro_npu_wan_binding_req) == 32 &&
	       _Alignof(struct ferro_npu_wan_binding_req) == 4,
	       "ferro_npu_wan_binding_req ABI mismatch");

struct ferro_npu_nat66_encoded {
	uint32_t words[4];
	uint32_t dip_adj;
};
_Static_assert(sizeof(struct ferro_npu_nat66_encoded) == 20 &&
	       _Alignof(struct ferro_npu_nat66_encoded) == 4,
	       "ferro_npu_nat66_encoded ABI mismatch");

struct ferro_npu_tid_words {
	uint32_t r40;
	uint32_t r41;
};
_Static_assert(sizeof(struct ferro_npu_tid_words) == 8 &&
	       _Alignof(struct ferro_npu_tid_words) == 4,
	       "ferro_npu_tid_words ABI mismatch");

struct ferro_npu_plcr_profile {
	uint32_t cir;
	uint32_t cbs;
	uint32_t eir;
	uint32_t ebs;
	uint8_t cd_mode;
	uint8_t cf_flag;
	uint8_t cm_flag;
	uint8_t pkt_sign;
};
_Static_assert(sizeof(struct ferro_npu_plcr_profile) == 20 &&
	       _Alignof(struct ferro_npu_plcr_profile) == 4,
	       "ferro_npu_plcr_profile ABI mismatch");

struct ferro_npu_woesch_ind_cmd {
	uint32_t cmd_word;
	uint32_t data_word;
	uint32_t value_mask;
	bool write;
	uint8_t _pad[3];
};
_Static_assert(sizeof(struct ferro_npu_woesch_ind_cmd) == 16 &&
	       _Alignof(struct ferro_npu_woesch_ind_cmd) == 4,
	       "ferro_npu_woesch_ind_cmd ABI mismatch");

struct ferro_npu_rx_trap_input {
	uint32_t meta0;
	uint32_t meta3;
	uint32_t word1;
	uint16_t len;
	uint8_t queue;
	uint8_t flags;
};
_Static_assert(sizeof(struct ferro_npu_rx_trap_input) == 16 &&
	       _Alignof(struct ferro_npu_rx_trap_input) == 4,
	       "ferro_npu_rx_trap_input ABI mismatch");

struct ferro_npu_rx_trap_decision {
	uint8_t action;
	uint8_t trap_type;
	uint8_t trap_reason;
	uint8_t source_port;
	uint8_t target_vport;
	uint8_t reorder_flag;
	uint8_t low_power_flag;
	uint8_t is_short_wifi_trap;
	uint8_t is_q16_23;
	uint8_t _pad[3];
};
_Static_assert(sizeof(struct ferro_npu_rx_trap_decision) == 12 &&
	       _Alignof(struct ferro_npu_rx_trap_decision) == 1,
	       "ferro_npu_rx_trap_decision ABI mismatch");

struct ferro_npu_tcf_hw_precond {
	uint32_t ext_reg;
	uint32_t gate_reg;
	uint32_t cfg_reg;
	uint32_t fill_time_reg;
	uint32_t hw_fill;
	uint32_t hw_cap;
};
_Static_assert(sizeof(struct ferro_npu_tcf_hw_precond) == 24 &&
	       _Alignof(struct ferro_npu_tcf_hw_precond) == 4,
	       "ferro_npu_tcf_hw_precond ABI mismatch");

struct ferro_npu_tcf_doze_plan {
	uint8_t step_order;
	uint8_t write_order;
	uint8_t lock_domain;
	uint8_t tighten;
	uint16_t qid;
	uint8_t eram_idm_bit;
	uint8_t defer_woesch_until_eram_fenced;
	uint32_t target_fill;
	uint32_t target_cap;
	uint32_t prior_fill;
	uint32_t prior_cap;
	uint8_t requires_datapath_lock;
	uint8_t forced_quarantine_restore;
	uint8_t target_doze;
	uint8_t _pad;
};
_Static_assert(sizeof(struct ferro_npu_tcf_doze_plan) == 28 &&
	       _Alignof(struct ferro_npu_tcf_doze_plan) == 4,
	       "ferro_npu_tcf_doze_plan ABI mismatch");

struct ferro_npu_tcf_doze_req {
	uint16_t qid;
	uint8_t tcf_enabled;
	uint8_t hw_ready;
	uint8_t enter_doze;
	uint8_t asleep;
	uint8_t sta_dirty;
	uint8_t mld_ps;
	uint8_t mld_ps_active;
	uint8_t owner_doze;
	uint8_t owner_quarantine;
	uint8_t _pad0;
	uint32_t req_fill;
	uint32_t req_cap;
	uint32_t saved_fill;
	uint32_t saved_cap;
	uint32_t doze_fill;
	uint32_t doze_cap;
	uint8_t has_hw_precond;
	uint8_t _pad1[3];
	struct ferro_npu_tcf_hw_precond hw;
};
_Static_assert(sizeof(struct ferro_npu_tcf_doze_req) == 64 &&
	       _Alignof(struct ferro_npu_tcf_doze_req) == 4,
	       "ferro_npu_tcf_doze_req ABI mismatch");

struct ferro_npu_eq2_report {
	uint32_t free;
	uint32_t inflight;
	uint32_t deferred;
	uint32_t rsv;
	uint32_t sum;
	uint32_t token_count;
	uint8_t ok;
	uint8_t underflow;
	uint8_t deferred_mismatch;
	uint8_t _pad;
};
_Static_assert(sizeof(struct ferro_npu_eq2_report) == 28 &&
	       _Alignof(struct ferro_npu_eq2_report) == 4,
	       "ferro_npu_eq2_report ABI mismatch");

struct ferro_npu_woe_ddr_geometry {
	uint8_t expanded_48m;
	uint8_t _pad[3];
	uint32_t tokring_off;
	uint32_t tx_dmad_off;
	uint32_t buf_pool_off;
	uint32_t tkpla_off;
	uint32_t reorder_off;
	uint32_t reorder_size;
	uint32_t tkpla_int_thd;
	uint32_t tx_buf_size;
	uint32_t cpu_ring_depth;
	uint32_t woe_txd_depth;
	uint32_t port_ddr_off[2];
	uint32_t port_ddr_size[2];
	uint32_t buf_depth[2];
	uint16_t tok_start[2];
	uint32_t tok_count[2];
};
_Static_assert(sizeof(struct ferro_npu_woe_ddr_geometry) == 80 &&
	       _Alignof(struct ferro_npu_woe_ddr_geometry) == 4,
	       "ferro_npu_woe_ddr_geometry ABI mismatch");

struct ferro_npu_sqm_plcr4095_input {
	uint32_t rate_kbps;
	uint32_t unit_bps;
	uint32_t ecn_cir_pct;
	uint32_t prev_cbs;
	uint8_t encap;
	uint8_t ecn_ce_mark;
	uint8_t _pad[2];
};
_Static_assert(sizeof(struct ferro_npu_sqm_plcr4095_input) == 20 &&
	       _Alignof(struct ferro_npu_sqm_plcr4095_input) == 4,
	       "ferro_npu_sqm_plcr4095_input ABI mismatch");

struct ferro_npu_sqm_plcr4095_profile {
	uint32_t effective_rate_kbps;
	uint32_t unit_bps;
	uint64_t pir_wire_bps;
	uint64_t cir_wire_bps;
	uint64_t eir_wire_bps;
	uint32_t cir_tok;
	uint32_t eir_tok;
	uint32_t cbs;
	uint32_t ideal_cbs;
	uint32_t ebs;
	uint8_t cd_mode;
	uint8_t cf_flag;
	uint8_t cm_flag;
	uint8_t pkt_sign;
	uint8_t yellow_ecn;
	uint8_t cbs_preserved;
	uint8_t _pad[2];
	uint32_t words[3];
};
_Static_assert(sizeof(struct ferro_npu_sqm_plcr4095_profile) == 72 &&
	       _Alignof(struct ferro_npu_sqm_plcr4095_profile) == 8,
	       "ferro_npu_sqm_plcr4095_profile ABI mismatch");

struct ferro_npu_sqm_plcr_live_state {
	uint32_t active_rate_kbps;
	uint32_t active_cbs;
	uint32_t active_ebs;
	uint32_t active_words[3];
	uint16_t active_plcr_id;
	uint8_t active_encap;
	uint8_t active_ecn_ce_mark;
	uint8_t active_ecn_cir_pct;
	uint8_t _pad[3];
};
_Static_assert(sizeof(struct ferro_npu_sqm_plcr_live_state) == 32 &&
	       _Alignof(struct ferro_npu_sqm_plcr_live_state) == 4,
	       "ferro_npu_sqm_plcr_live_state ABI mismatch");

struct ferro_npu_sqm_plcr_update_plan {
	uint8_t action;
	uint8_t word_mask;
	uint16_t target_plcr_id;
	uint16_t next_active_plcr_id;
	uint8_t _pad[2];
	struct ferro_npu_sqm_plcr4095_profile profile;
};
_Static_assert(sizeof(struct ferro_npu_sqm_plcr_update_plan) == 80 &&
	       _Alignof(struct ferro_npu_sqm_plcr_update_plan) == 8,
	       "ferro_npu_sqm_plcr_update_plan ABI mismatch");

struct ferro_npu_sqm_offload_bind_input {
	uint8_t egress_queue;
	uint8_t dl_shaper_mode;
	uint8_t ds_bt_mode;
	uint16_t active_plcr_id;
	uint8_t is_wan_dl;
	uint8_t wan_dl_pipe_enabled;
	uint8_t ecn_ce_mark;
	uint8_t not_decap;
	uint8_t prio_explicit;
	uint8_t is_exempt;
	uint8_t has_per_flow_cap;
	uint8_t is_wifi_egress;
};
_Static_assert(sizeof(struct ferro_npu_sqm_offload_bind_input) == 14 &&
	       _Alignof(struct ferro_npu_sqm_offload_bind_input) == 2,
	       "ferro_npu_sqm_offload_bind_input ABI mismatch");

struct ferro_npu_sqm_offload_bind_decision {
	bool bind_plcr4095;
	bool fast23_yellow_ecn;
	bool fast23_cascade_4095;
	bool wifi_sqm_qos_rewrite;
	bool allow_leaf_ds_plcr;
	uint8_t fast23_flags;
	uint8_t wifi_wmm_ac;
	uint8_t wifi_wmm_dscp;
	uint8_t leaf_plcr_kind;
	uint8_t _pad;
	uint16_t plcr_flow_id;
	uint16_t plcr_bucket;
};
_Static_assert(sizeof(struct ferro_npu_sqm_offload_bind_decision) == 14 &&
	       _Alignof(struct ferro_npu_sqm_offload_bind_decision) == 2,
	       "ferro_npu_sqm_offload_bind_decision ABI mismatch");

struct ferro_npu_sqm_hi_sample_input {
	uint8_t queue;
	uint8_t cat_id;
	uint16_t app_id;
	uint8_t current_stage;
	uint8_t _pad[3];
	uint64_t pkts;
	uint64_t bytes;
	uint64_t window_rt_pkts;
};
_Static_assert(sizeof(struct ferro_npu_sqm_hi_sample_input) == 32 &&
	       _Alignof(struct ferro_npu_sqm_hi_sample_input) == 8,
	       "ferro_npu_sqm_hi_sample_input ABI mismatch");

struct ferro_npu_sqm_hi_sample_result {
	uint64_t add_window_bytes;
	uint64_t add_window_pkts;
	uint64_t add_rt_pkts;
	bool fast_attack;
	uint8_t _pad[7];
};
_Static_assert(sizeof(struct ferro_npu_sqm_hi_sample_result) == 32 &&
	       _Alignof(struct ferro_npu_sqm_hi_sample_result) == 8,
	       "ferro_npu_sqm_hi_sample_result ABI mismatch");

struct ferro_npu_sqm_hi_window_input {
	uint64_t window_bytes;
	uint64_t window_pkts;
	uint64_t window_rt_pkts;
	uint32_t dt_ms;
	uint32_t link_down_kbps;
	uint8_t force_attack;
	uint8_t _pad[7];
};
_Static_assert(sizeof(struct ferro_npu_sqm_hi_window_input) == 40 &&
	       _Alignof(struct ferro_npu_sqm_hi_window_input) == 8,
	       "ferro_npu_sqm_hi_window_input ABI mismatch");

struct ferro_npu_sqm_elephant_input {
	uint64_t ul_bytes;
	uint64_t dl_bytes;
	uint64_t flow_duration_ms;
	uint64_t since_last_demote_ms;
	uint64_t secondary_mac_bytes_ps;
	uint32_t link_down_kbps;
	uint32_t elephant_mb;
	uint32_t min_duration_ms;
	uint8_t current_queue;
	uint8_t hi_prio_stage;
	uint8_t hi_prio_active;
	uint8_t hw_demoted;
	uint8_t is_pinned_or_exempt;
	uint8_t is_bt;
	uint8_t has_mac_policy;
	uint8_t _pad;
};
_Static_assert(sizeof(struct ferro_npu_sqm_elephant_input) == 64 &&
	       _Alignof(struct ferro_npu_sqm_elephant_input) == 8,
	       "ferro_npu_sqm_elephant_input ABI mismatch");

struct ferro_npu_sqm_elephant_decision {
	uint8_t action;
	uint8_t target_queue;
	uint8_t new_hw_demoted;
	bool contended;
	bool release_probe;
	uint8_t _pad[3];
};
_Static_assert(sizeof(struct ferro_npu_sqm_elephant_decision) == 8 &&
	       _Alignof(struct ferro_npu_sqm_elephant_decision) == 1,
	       "ferro_npu_sqm_elephant_decision ABI mismatch");

struct ferro_npu_sqm_ssch_port_plan {
	uint8_t port;
	uint8_t _pad;
	uint16_t red_base_qid;
	uint32_t eff_clock_hz;
	uint32_t fill_time;
	uint32_t fill;
	uint32_t cap;
	uint32_t nominal_kbps;
	uint32_t cfg_enable_bit;
};
_Static_assert(sizeof(struct ferro_npu_sqm_ssch_port_plan) == 28 &&
	       _Alignof(struct ferro_npu_sqm_ssch_port_plan) == 4,
	       "ferro_npu_sqm_ssch_port_plan ABI mismatch");

struct ferro_npu_sqm_red_queue_orig {
	uint16_t max_space;
	uint16_t _pad;
	uint32_t out_word;
	uint32_t in_word;
};
_Static_assert(sizeof(struct ferro_npu_sqm_red_queue_orig) == 12 &&
	       _Alignof(struct ferro_npu_sqm_red_queue_orig) == 4,
	       "ferro_npu_sqm_red_queue_orig ABI mismatch");

struct ferro_npu_sqm_red_queue_plan {
	uint16_t rqid;
	uint16_t green_th0;
	uint16_t green_th1;
	uint16_t yellow_th0;
	uint16_t yellow_th1;
	uint16_t ddr_out_max;
	uint16_t sram_in_max;
	uint16_t _pad;
	uint32_t out_word;
	uint32_t in_word;
};
_Static_assert(sizeof(struct ferro_npu_sqm_red_queue_plan) == 24 &&
	       _Alignof(struct ferro_npu_sqm_red_queue_plan) == 4,
	       "ferro_npu_sqm_red_queue_plan ABI mismatch");

struct ferro_npu_sqm_woesch_sta_plan {
	uint16_t qid;
	uint16_t _pad;
	uint32_t fill_time;
	uint32_t fill;
	uint32_t cap;
	uint32_t nominal_kbps;
	uint32_t cmd_write_fill;
	uint32_t cmd_write_cap;
};
_Static_assert(sizeof(struct ferro_npu_sqm_woesch_sta_plan) == 28 &&
	       _Alignof(struct ferro_npu_sqm_woesch_sta_plan) == 4,
	       "ferro_npu_sqm_woesch_sta_plan ABI mismatch");

/* -------------------------------------------------------------------------
 * Kernel Panic Hook Provided by `zx279133-kcore-shim.c`
 * ------------------------------------------------------------------------- */
#ifdef __KERNEL__
void __noreturn ferro_npu_kcore_panic(uint32_t line);
#else
void ferro_npu_kcore_panic(uint32_t line);
#endif

/* -------------------------------------------------------------------------
 * 48 Exported `ferro_npu_*` C-ABI Functions
 * ------------------------------------------------------------------------- */

/* 1. Handshake (1) */
uint32_t ferro_npu_kcore_abi_version(void);

/* 2. Hardware Hashing, Checksums & ChaCha-QR Mask (6) */
uint16_t ferro_npu_crc16_rev(uint16_t poly, const uint8_t *data, size_t len);
uint32_t ferro_npu_crc32_rev(uint32_t poly, const uint8_t *data, size_t len);
int32_t ferro_npu_ddr_way_bucket(const uint8_t *key16, uint8_t way,
				 uint32_t *out_bucket);
uint32_t ferro_npu_ipv6_crc32(uint32_t crc, const uint8_t *data, size_t len);
uint16_t ferro_npu_ipv4_tun_base_csum(uint8_t tos, uint8_t ttl, uint8_t proto,
				      uint32_t sip_host, uint32_t dip_host);
int32_t ferro_npu_sec_udp_hdr_mask16(const uint8_t *key16, const uint8_t *icv16,
				     uint8_t *out16);

/* 3. /dev/zx279133-ctl Validators & Hardware Table Codecs (14) */
int32_t ferro_npu_ctl_validate_flow_op(const struct ferro_npu_flow_op_req *req,
				       uint32_t *out_lease_ms);
int32_t ferro_npu_ctl_validate_mesh_roam(const struct ferro_npu_mesh_roam_req *req);
int32_t ferro_npu_ctl_validate_wan_binding(const struct ferro_npu_wan_binding_req *req);

int32_t ferro_npu_zcam_fast_multi_encode(const uint8_t *fast32,
					 const uint8_t *key16, uint32_t age,
					 uint32_t *out_words8);
int32_t ferro_npu_zcam_fast_full_encode(const uint8_t *fast32,
					const uint8_t *key16, uint32_t age,
					uint8_t footer, uint32_t *out_words16);
int32_t ferro_npu_zcam_host_encode(const uint8_t *mac6, uint16_t port,
				   uint32_t *out_words4);
int32_t ferro_npu_zcam_mul_encode(const uint8_t *mac6, uint16_t wcid,
				  uint8_t vport, uint32_t *out_words4);
int32_t ferro_npu_zcam_fast_apply_meter(uint8_t *fast32, uint16_t bucket,
					uint16_t plcr_id);
int32_t ferro_npu_wanid_nat66_encode(const uint8_t *orig16,
				     const uint8_t *xlate16,
				     uint8_t require_csum_neutral,
				     struct ferro_npu_nat66_encoded *out);
int32_t ferro_npu_wltbl_global_encode(uint8_t woe_hw_active, uint8_t wmm_qos_en,
				      uint8_t mul_to_uni_en, uint8_t d17_loaded,
				      uint16_t tx_buf_size,
				      uint32_t *out_words4);
int32_t ferro_npu_wltbl_bssid_encode(uint8_t vport, const uint8_t *bssid6,
				     uint8_t band_idx, uint8_t bss_idx,
				     uint32_t extra_flags, uint8_t valid,
				     uint32_t *out_words4);
int32_t ferro_npu_wltbl_tid_encode(uint8_t band_idx, uint8_t baid,
				   uint8_t baid_valid, uint8_t valid,
				   uint8_t is_zx279132, uint8_t has_tcf_qid,
				   uint16_t tcf_qid,
				   struct ferro_npu_tid_words *out);
int32_t ferro_npu_plcr_pack(const struct ferro_npu_plcr_profile *p,
			    uint32_t *out_words3);
int32_t ferro_npu_plcr_unpack(const uint32_t *words3,
			      struct ferro_npu_plcr_profile *out);

/* 4. Flow Offload Policy (4) */
uint8_t ferro_npu_flow_is_ctrl_udp_port(uint16_t sport, uint16_t dport);
uint32_t ferro_npu_flow_hw_retry_delay_ms(int32_t error, uint8_t failures);
uint8_t ferro_npu_mcast_v4_allowed(const uint8_t *dip4);
uint8_t ferro_npu_mcast_v6_allowed(const uint8_t *dip16);

/* 5. WOE / TCF / PS Barrier / RX-Trap Engine (10) */
int32_t ferro_npu_rx_trap_classify(const struct ferro_npu_rx_trap_input *inp,
				   struct ferro_npu_rx_trap_decision *out);
int32_t ferro_npu_tcf_plan_doze(const struct ferro_npu_tcf_doze_req *req,
				struct ferro_npu_tcf_doze_plan *out);
int32_t ferro_npu_tcf_clamp_doze_params(uint32_t req_fill, uint32_t req_cap,
					uint32_t saved_fill, uint32_t saved_cap,
					uint32_t *out_fill, uint32_t *out_cap);
uint8_t ferro_npu_tcf_is_private_qid(uint16_t qid);
int32_t ferro_npu_tcf_woesch_ind_encode(uint32_t prev_cmd, uint16_t qid,
					uint8_t ram, uint8_t write,
					uint32_t write_val,
					struct ferro_npu_woesch_ind_cmd *out);
int32_t ferro_npu_tcf_compute_bases(uint64_t pa, uint64_t len,
				    uint32_t *out_bases15);
int32_t ferro_npu_vport_slot_admit_mask(uint32_t reserved_mask,
					uint32_t pinned_mask,
					uint32_t draining_mask,
					uint32_t quarantine_mask,
					uint32_t used_mask,
					uint8_t active_2g_count,
					uint8_t band_idx,
					uint8_t *out_slot_idx);
int32_t ferro_npu_cpu_dmad_kick_advance(uint32_t *wr_kicked,
					uint64_t *cpu_dmad_kicked,
					uint32_t next_wr, uint32_t ring_depth);
int32_t ferro_npu_eq2_verify(uint32_t free, uint32_t raw_in_flight,
			     uint32_t deferred_cnt,
			     uint32_t deferred_bitmap_weight, uint8_t has_rsv,
			     uint32_t token_count,
			     struct ferro_npu_eq2_report *out);
int32_t ferro_npu_woe_validate_ddr_geometry(uint64_t ddr_pa, uint32_t ddr_size,
					    uint16_t chip_id, uint8_t is_132,
					    uint64_t tcf_pa, uint32_t tcf_size,
					    struct ferro_npu_woe_ddr_geometry *out);

/* 6. SQM Hybrid ECN, Q0-Q2 Bypass, Sustained Elephant & Egress TM (13) */
uint32_t ferro_npu_sqm_meter_unit_bps(uint64_t p1376_vco_hz,
				      uint8_t is_zx279132);
int32_t ferro_npu_sqm_plcr4095_calc(const struct ferro_npu_sqm_plcr4095_input *input,
				    struct ferro_npu_sqm_plcr4095_profile *out);
int32_t ferro_npu_sqm_plcr4095_plan_update(const struct ferro_npu_sqm_plcr_live_state *prev,
					   const struct ferro_npu_sqm_plcr4095_input *input,
					   uint8_t ping_pong_enabled,
					   struct ferro_npu_sqm_plcr_update_plan *out);
int32_t ferro_npu_sqm_offload_bind(const struct ferro_npu_sqm_offload_bind_input *input,
				   struct ferro_npu_sqm_offload_bind_decision *out);
uint8_t ferro_npu_sqm_wifi_wmm_dscp(uint8_t egress_queue);
uint8_t ferro_npu_sqm_reject_cascaded_leaf(uint32_t hw_index,
					   uint8_t egress_queue,
					   uint8_t plcr4095_active,
					   uint8_t ds_bt_mode);
int32_t ferro_npu_sqm_hi_sample_filter(const struct ferro_npu_sqm_hi_sample_input *input,
				       struct ferro_npu_sqm_hi_sample_result *out);
uint8_t ferro_npu_sqm_hi_eval_stage(const struct ferro_npu_sqm_hi_window_input *w);
int32_t ferro_npu_sqm_eval_elephant(const struct ferro_npu_sqm_elephant_input *input,
				    struct ferro_npu_sqm_elephant_decision *out);
uint8_t ferro_npu_sqm_egress_tm_resolve_mode(uint8_t requested,
					     uint8_t tcf_available);
int32_t ferro_npu_sqm_ssch_plan_port(uint8_t port, uint32_t rate_kbps,
				     uint64_t wclk_hz, uint32_t fill_time,
				     uint32_t cap_override,
				     struct ferro_npu_sqm_ssch_port_plan *out);
int32_t ferro_npu_sqm_ssch_plan_red_queue(uint8_t port, uint8_t queue,
					  uint32_t rate_kbps,
					  const struct ferro_npu_sqm_red_queue_orig *orig,
					  struct ferro_npu_sqm_red_queue_plan *out);
int32_t ferro_npu_sqm_woesch_plan_sta(uint16_t qid, uint32_t rate_kbps,
				      uint64_t wclk_hz, uint32_t fill_time,
				      uint8_t tcf_available,
				      struct ferro_npu_sqm_woesch_sta_plan *out);

#endif /* __FERRO_NPU_KCORE_H */
