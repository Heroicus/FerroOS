/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * ferro_fttr_kcore.h — C11 / Linux kernel FFI contract for `ferro-fttr-kcore`.
 *
 * Byte-for-byte ABI mirror of `package/zte/ferro-kcore/crates/ferro-fttr-kcore`
 * `#[repr(C)]` structures and all 33 `ferro_fttr_*` exported C-ABI symbols.
 */
#ifndef __FERRO_FTTR_KCORE_H
#define __FERRO_FTTR_KCORE_H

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
 * ABI Version & Hardware Constants
 * ------------------------------------------------------------------------- */
#define FERRO_FTTR_KCORE_ABI_VERSION		1U

/* Laser-lease watchdog bounds (`433` / `743`) */
#define FERRO_FTTR_LASER_LEASE_MIN_MS		500U
#define FERRO_FTTR_LASER_LEASE_MAX_MS		30000U
#define FERRO_FTTR_ZX201_IOC_READ		0x35U
#define FERRO_FTTR_ZX201_IOC_WRITE		0x36U
#define FERRO_FTTR_ZX201_IOC_LASER_LEASE_NR	0x37U

/* Laser-lease actions */
#define FERRO_FTTR_LASER_ACT_NOOP		0U
#define FERRO_FTTR_LASER_ACT_ARM_TIMER		1U
#define FERRO_FTTR_LASER_ACT_CANCEL_TIMER	2U
#define FERRO_FTTR_LASER_ACT_FORCE_LASER_OFF	3U

/* SPI ioctl validated operation kinds */
#define FERRO_FTTR_IOCTL_OP_NONE		0U
#define FERRO_FTTR_IOCTL_OP_READ		1U
#define FERRO_FTTR_IOCTL_OP_WRITE_FULL		2U
#define FERRO_FTTR_IOCTL_OP_WRITE_MASKED	3U

/* Supported companion FTTR/SFP board identities (`756` / `783`) */
#define FERRO_FTTR_BOARD_UNKNOWN		0U
#define FERRO_FTTR_BOARD_G100S_17N3		1U
#define FERRO_FTTR_BOARD_G100P_17N3_256M	2U
#define FERRO_FTTR_BOARD_G100P_17N6		3U
#define FERRO_FTTR_BOARD_G100S_17N6		4U

/* Bootargs VID bitmask flags (`756`) */
#define FERRO_FTTR_VID_BIT_10			(1U << 10)
#define FERRO_FTTR_VID_BIT_11			(1U << 11)
#define FERRO_FTTR_VID_BIT_13			(1U << 13)
#define FERRO_FTTR_VID_BIT_14			(1U << 14)

/* PCA9535 SFP/RJ45 combo mux hardware constants */
#define FERRO_FTTR_SFP_MUX_ADDR_DEFAULT		0x22U
#define FERRO_FTTR_SFP_MUX_PORT1_REG		0x03U
#define FERRO_FTTR_SFP_MUX_WIFI_PWR_MASK	(1U << 0)

/* ZX279201 GPIO & adaptive poll constants (`743` / `780` / `783`) */
#define FERRO_FTTR_ZX201_GPIO_OUT_REG		0x000038U
#define FERRO_FTTR_ZX201_GPIO_IN_REG		0x00003cU
#define FERRO_FTTR_ZX201_GPIO_PON_ABS_SFP	2U
#define FERRO_FTTR_ZX201_GPIO_BOB_RESET		6U
#define FERRO_FTTR_ZX201_GPIO_G100_STOCK_INIT	0xffa70018U
#define FERRO_FTTR_SFP_POLL_FAST_MS		250U
#define FERRO_FTTR_SFP_POLL_STEADY_MS		1500U
#define FERRO_FTTR_PVT_POLL_US			50U
#define FERRO_FTTR_PVT_TIMEOUT_US		500000U

/* SFP combo host modes (`750` / `752`) */
#define FERRO_FTTR_SFP_MODE_AUTO		0U
#define FERRO_FTTR_SFP_MODE_ETH			1U
#define FERRO_FTTR_SFP_MODE_SFP_2500X		2U
#define FERRO_FTTR_SFP_MODE_HSGMII		3U
#define FERRO_FTTR_SFP_MODE_HSGMII_AN		4U
#define FERRO_FTTR_SFP_MODE_SGMII_1G_AN		5U
#define FERRO_FTTR_SFP_MODE_SGMII_1G		6U
#define FERRO_FTTR_SFP_MODE_1000X_AN		7U
#define FERRO_FTTR_SFP_MODE_2500X_AN		8U
#define FERRO_FTTR_SFP_MODE_USXGMII		9U
#define FERRO_FTTR_SFP_MODE_USXGMII_NOAN	10U
#define FERRO_FTTR_SFP_MODE_SFP_1G		11U

/* Resolved PCS/SerDes host interfaces */
#define FERRO_FTTR_IFACE_NONE			0U
#define FERRO_FTTR_IFACE_2500BASEX		1U
#define FERRO_FTTR_IFACE_1000BASEX		2U
#define FERRO_FTTR_IFACE_SGMII			3U
#define FERRO_FTTR_IFACE_USXGMII		4U

/* Safe mux-switch sequencing phases & commands */
#define FERRO_FTTR_MUX_PHASE_IDLE		0U
#define FERRO_FTTR_MUX_PHASE_TX_DISABLE		1U
#define FERRO_FTTR_MUX_PHASE_WAIT_SETTLE	2U
#define FERRO_FTTR_MUX_PHASE_SWITCH_MUX		3U
#define FERRO_FTTR_MUX_PHASE_VERIFY_MUX		4U
#define FERRO_FTTR_MUX_PHASE_FAULTED		5U

#define FERRO_FTTR_MUX_CMD_NONE			0U
#define FERRO_FTTR_MUX_CMD_ASSERT_TX_DISABLE	1U
#define FERRO_FTTR_MUX_CMD_WAIT_US		2U
#define FERRO_FTTR_MUX_CMD_WRITE_MUX_RMW	3U
#define FERRO_FTTR_MUX_CMD_READ_VERIFY_MUX	4U
#define FERRO_FTTR_MUX_CMD_COMMIT_RECONFIG	5U

/* FTTR UNI56 datapath constants (`739` / `744` / `751` / `757`) */
#define FERRO_FTTR_UNI_PORT			56U
#define FERRO_FTTR_RJ45_UNI_PORT		57U
#define FERRO_FTTR_RJ45_RX_PORT			58U
#define FERRO_FTTR_OMCI_TPID			0x0701U
#define FERRO_FTTR_FTTR_TPID			0x0702U
#define FERRO_FTTR_LAN_TPID			0x0703U
#define FERRO_FTTR_GEM_UNI_MIN			0x0100U
#define FERRO_FTTR_GEM_UNI_MAX			0x0ffcU
#define FERRO_FTTR_MC_GEM			0x0ffdU
#define FERRO_FTTR_BC_GEM			0x0ffeU
#define FERRO_FTTR_MAX_ONUS			32U
#define FERRO_FTTR_MAX_GEMS			100U
#define FERRO_FTTR_ZCAM_WORDS			4U
#define FERRO_FTTR_SDT34_TAG_MAP1_UNI56		0x80398038U

/* RX tag classification kinds */
#define FERRO_FTTR_RX_KIND_NOT_FTTR		0U
#define FERRO_FTTR_RX_KIND_TAGGED_0702		1U
#define FERRO_FTTR_RX_KIND_HW_STRIPPED_UNI56	2U
#define FERRO_FTTR_RX_KIND_OMCI_0701		3U
#define FERRO_FTTR_RX_KIND_LAN_0703		4U

/* RX isolation actions */
#define FERRO_FTTR_RX_ISO_ALLOW			0U
#define FERRO_FTTR_RX_ISO_DROP_SHORT		1U
#define FERRO_FTTR_RX_ISO_DROP_INVALID_SA	2U
#define FERRO_FTTR_RX_ISO_DROP_SPOOFED_LOCAL_SA	3U
#define FERRO_FTTR_RX_ISO_DROP_LATERAL_UNICAST	4U
#define FERRO_FTTR_RX_ISO_DROP_GEM_DISALLOWED	5U

/* TX isolation & hairpin policy actions */
#define FERRO_FTTR_TX_DROP_DISABLED_OR_SHORT	0U
#define FERRO_FTTR_TX_DROP_ISOLATED		1U
#define FERRO_FTTR_TX_DROP_HAIRPIN_DISABLED	2U
#define FERRO_FTTR_TX_DROP_SAME_GEM_REFLECT	3U
#define FERRO_FTTR_TX_DROP_NO_HAIRPIN_PEERS	4U
#define FERRO_FTTR_TX_FORWARD_SINGLE_GEM	5U
#define FERRO_FTTR_TX_REPLICATE_SPLIT_HORIZON	6U

/* `751` L4 GEM RX recovery FSM states & per-frame actions */
#define FERRO_FTTR_L4_STATE_HEALTHY		0U
#define FERRO_FTTR_L4_STATE_RECOVERING		1U
#define FERRO_FTTR_L4_STATE_COOLDOWN		2U
#define FERRO_FTTR_L4_STATE_ESCALATED		3U

#define FERRO_FTTR_L4_ACT_DELIVER_DIRECT	0U
#define FERRO_FTTR_L4_ACT_RECOVERED_SA_FDB	1U
#define FERRO_FTTR_L4_ACT_RECOVERED_SINGLE_ONU	2U
#define FERRO_FTTR_L4_ACT_FALLBACK_ETH0		3U
#define FERRO_FTTR_L4_ACT_DROP_DISALLOWED_GEM	4U

/* -------------------------------------------------------------------------
 * #[repr(C)] Structures & Static ABI Layout Assertions
 * ------------------------------------------------------------------------- */

struct ferro_fttr_laser_lease {
	uint64_t owner_id;
	uint64_t deadline_ticks;
	uint32_t lease_ms;
	uint32_t forced_off_count;
	uint32_t expiries;
	uint32_t renew_count;
	uint8_t armed;
	uint8_t tick_is_us;
	uint8_t laser_lit;
	uint8_t forced_off_latched;
	uint8_t laser_allowed;
	uint8_t shutdown_failed;
	uint8_t _pad[2];
};
_Static_assert(sizeof(struct ferro_fttr_laser_lease) == 40 &&
	       _Alignof(struct ferro_fttr_laser_lease) == 8,
	       "ferro_fttr_laser_lease ABI mismatch");

struct ferro_fttr_laser_event {
	uint64_t deadline_ticks;
	uint32_t effective_lease_ms;
	uint32_t forced_off_count;
	uint8_t action;
	uint8_t forced_off_latched;
	uint8_t armed;
	uint8_t _pad[5];
};
_Static_assert(sizeof(struct ferro_fttr_laser_event) == 24 &&
	       _Alignof(struct ferro_fttr_laser_event) == 8,
	       "ferro_fttr_laser_event ABI mismatch");

struct ferro_fttr_ioctl_req {
	uint32_t cmd;
	uint8_t bus;
	uint8_t mode;
	uint8_t reserved[2];
	uint8_t address[4];
	uint8_t data[4];
	uint8_t has_cap_sys_rawio;
	uint8_t pon_serdes_on;
	uint8_t laser_allowed;
	uint8_t shutdown_failed;
};
_Static_assert(sizeof(struct ferro_fttr_ioctl_req) == 20 &&
	       _Alignof(struct ferro_fttr_ioctl_req) == 4,
	       "ferro_fttr_ioctl_req ABI mismatch");

struct ferro_fttr_ioctl_plan {
	uint32_t reg;
	uint32_t write_mask;
	uint32_t sanitized_val;
	uint8_t op_kind;
	uint8_t needs_pon_serdes;
	uint8_t laser_claim;
	uint8_t laser_release;
};
_Static_assert(sizeof(struct ferro_fttr_ioctl_plan) == 16 &&
	       _Alignof(struct ferro_fttr_ioctl_plan) == 4,
	       "ferro_fttr_ioctl_plan ABI mismatch");

struct ferro_fttr_board_mux_profile {
	uint16_t mux_addr;
	uint8_t mux_reg;
	uint8_t sel_bit;
	uint8_t sel_active_low;
	uint8_t has_serdes_en;
	uint8_t serdes_en_bit;
	uint8_t serdes_en_active_low;
	uint8_t protected_mask;
	uint8_t fttr_gpio_init_supported;
	uint8_t board;
	uint8_t _pad;
	uint32_t gpio_stock_init;
	uint32_t gpio_stock_mask;
};
_Static_assert(sizeof(struct ferro_fttr_board_mux_profile) == 20 &&
	       _Alignof(struct ferro_fttr_board_mux_profile) == 4,
	       "ferro_fttr_board_mux_profile ABI mismatch");

struct ferro_fttr_mux_rmw_plan {
	uint16_t mux_addr;
	uint8_t mux_reg;
	uint8_t orig_latch;
	uint8_t new_latch;
	uint8_t verify_mask;
	uint8_t protected_mask;
	uint8_t need_write;
};
_Static_assert(sizeof(struct ferro_fttr_mux_rmw_plan) == 8 &&
	       _Alignof(struct ferro_fttr_mux_rmw_plan) == 2,
	       "ferro_fttr_mux_rmw_plan ABI mismatch");

struct ferro_fttr_gpio_reg_plan {
	uint32_t reg;
	uint32_t mask;
	uint32_t value;
};
_Static_assert(sizeof(struct ferro_fttr_gpio_reg_plan) == 12 &&
	       _Alignof(struct ferro_fttr_gpio_reg_plan) == 4,
	       "ferro_fttr_gpio_reg_plan ABI mismatch");

struct ferro_fttr_host_mode_plan {
	uint16_t target_speed_mbps;
	uint8_t target_iface;
	uint8_t target_an;
	uint8_t want_sfp;
	uint8_t use_usxgmii_profile;
	uint8_t is_hsgmii;
	uint8_t mode;
};
_Static_assert(sizeof(struct ferro_fttr_host_mode_plan) == 8 &&
	       _Alignof(struct ferro_fttr_host_mode_plan) == 2,
	       "ferro_fttr_host_mode_plan ABI mismatch");

struct ferro_fttr_sfp_mux_state {
	uint64_t phase_start_us;
	struct ferro_fttr_board_mux_profile profile;
	uint8_t mode;
	uint8_t present;
	uint8_t present_cand;
	uint8_t debounce_cnt;
	uint8_t sfp_active;
	uint8_t sfp_link_up;
	uint8_t sfp_notified;
	uint8_t retry_cnt;
	uint8_t seq_phase;
	uint8_t seq_target_sfp;
	uint8_t seq_expected_latch;
	uint8_t seq_verify_mask;
	uint8_t seq_retries;
	uint8_t cur_iface;
	uint8_t cur_an;
	uint8_t tx_disabled;
	uint16_t cur_speed_mbps;
	uint16_t settle_us;
};
_Static_assert(sizeof(struct ferro_fttr_sfp_mux_state) == 48 &&
	       _Alignof(struct ferro_fttr_sfp_mux_state) == 8,
	       "ferro_fttr_sfp_mux_state ABI mismatch");

struct ferro_fttr_sfp_step_input {
	uint64_t now_us;
	uint32_t gpio_in_reg;
	uint32_t innerport_status;
	uint8_t mux_latch_read;
	uint8_t mux_io_ok;
	uint8_t tx_disable_ack;
	uint8_t reconfig_ok;
	uint8_t has_gpio_in;
	uint8_t has_innerport;
	uint8_t _pad[2];
};
_Static_assert(sizeof(struct ferro_fttr_sfp_step_input) == 24 &&
	       _Alignof(struct ferro_fttr_sfp_step_input) == 8,
	       "ferro_fttr_sfp_step_input ABI mismatch");

struct ferro_fttr_sfp_step_action {
	uint32_t next_poll_ms;
	uint32_t wait_us;
	uint16_t mux_addr;
	uint16_t target_speed_mbps;
	uint8_t cmd;
	uint8_t seq_phase;
	uint8_t mux_reg;
	uint8_t mux_new_latch;
	uint8_t mux_verify_mask;
	uint8_t target_iface;
	uint8_t target_an;
	uint8_t present_changed;
	uint8_t need_xmac_rearm;
	uint8_t invalidate_rj45_cache;
	uint8_t notify_netdev;
	uint8_t notify_sfp_active;
	uint8_t notify_link_up;
	uint8_t debouncing;
	uint8_t _pad[2];
};
_Static_assert(sizeof(struct ferro_fttr_sfp_step_action) == 28 &&
	       _Alignof(struct ferro_fttr_sfp_step_action) == 4,
	       "ferro_fttr_sfp_step_action ABI mismatch");

struct ferro_fttr_poll_plan {
	uint32_t sfp_poll_ms;
	uint32_t pvt_poll_us;
	uint32_t pvt_timeout_us;
	uint8_t pvt_timed_out;
	uint8_t sfp_fast_mode;
	uint8_t _pad[2];
};
_Static_assert(sizeof(struct ferro_fttr_poll_plan) == 16 &&
	       _Alignof(struct ferro_fttr_poll_plan) == 4,
	       "ferro_fttr_poll_plan ABI mismatch");

struct ferro_fttr_onu_table {
	uint32_t reg_mask;
	uint32_t fdb_mask;
	uint16_t allowed_gem_count;
	uint16_t _pad;
	uint16_t onu_gem[FERRO_FTTR_MAX_ONUS];
	uint16_t allowed_gems[FERRO_FTTR_MAX_GEMS];
};
_Static_assert(sizeof(struct ferro_fttr_onu_table) == 276 &&
	       _Alignof(struct ferro_fttr_onu_table) == 4,
	       "ferro_fttr_onu_table ABI mismatch");

struct ferro_fttr_rx_tag_input {
	uint32_t meta0;
	uint16_t pkt_len;
	uint8_t hdr_len;
	uint8_t source_port;
	uint8_t primary_hw_port;
	uint8_t zx201_tagging;
	uint8_t companion_fttr;
	uint8_t _pad0;
	uint8_t hdr[22];
	uint8_t _pad1[2];
};
_Static_assert(sizeof(struct ferro_fttr_rx_tag_input) == 36 &&
	       _Alignof(struct ferro_fttr_rx_tag_input) == 4,
	       "ferro_fttr_rx_tag_input ABI mismatch");

struct ferro_fttr_rx_tag_result {
	uint16_t in_gem;
	uint16_t vlan_id;
	uint16_t inner_eth_proto;
	uint8_t frame_kind;
	uint8_t strip_len;
	uint8_t l4_recovery_candidate;
	uint8_t has_vlan;
	uint8_t gem_valid_unicast;
	uint8_t _pad;
};
_Static_assert(sizeof(struct ferro_fttr_rx_tag_result) == 12 &&
	       _Alignof(struct ferro_fttr_rx_tag_result) == 2,
	       "ferro_fttr_rx_tag_result ABI mismatch");

struct ferro_fttr_rx_isolate_input {
	uint8_t da[6];
	uint8_t sa[6];
	uint16_t pkt_len;
	uint16_t in_gem;
	uint8_t client_isolate;
	uint8_t sa_is_local_mac;
	uint8_t da_is_local_mac;
	uint8_t da_in_fttr_fdb;
};
_Static_assert(sizeof(struct ferro_fttr_rx_isolate_input) == 20 &&
	       _Alignof(struct ferro_fttr_rx_isolate_input) == 2,
	       "ferro_fttr_rx_isolate_input ABI mismatch");

struct ferro_fttr_rx_isolate_decision {
	uint8_t action;
	uint8_t drop;
	uint8_t count_isolate_rx_drop;
	uint8_t allow_learn;
};
_Static_assert(sizeof(struct ferro_fttr_rx_isolate_decision) == 4 &&
	       _Alignof(struct ferro_fttr_rx_isolate_decision) == 1,
	       "ferro_fttr_rx_isolate_decision ABI mismatch");

struct ferro_fttr_tx_policy_input {
	uint8_t da[6];
	uint8_t sa[6];
	uint16_t pkt_len;
	uint16_t in_gem;
	uint16_t fdb_dst_gem;
	uint8_t fttr_enabled;
	uint8_t conduit_running;
	uint8_t client_isolate;
	uint8_t hairpin_en;
	uint8_t sa_in_fttr_fdb;
	uint8_t _pad;
};
_Static_assert(sizeof(struct ferro_fttr_tx_policy_input) == 24 &&
	       _Alignof(struct ferro_fttr_tx_policy_input) == 2,
	       "ferro_fttr_tx_policy_input ABI mismatch");

struct ferro_fttr_tx_policy_decision {
	uint32_t replicate_onu_mask;
	uint16_t dst_gem;
	uint16_t min_tagged_len;
	uint8_t action;
	uint8_t drop;
	uint8_t count_isolate_tx_drop;
	uint8_t need_pad;
};
_Static_assert(sizeof(struct ferro_fttr_tx_policy_decision) == 12 &&
	       _Alignof(struct ferro_fttr_tx_policy_decision) == 4,
	       "ferro_fttr_tx_policy_decision ABI mismatch");

struct ferro_fttr_l4_gem_fsm {
	uint64_t last_escalation_ms;
	uint64_t fault_count;
	uint64_t recovered_sa_count;
	uint64_t recovered_single_onu_count;
	uint64_t fallback_eth0_count;
	uint64_t healthy_rx_count;
	uint32_t consecutive_faults;
	uint32_t healthy_streak;
	uint32_t escalation_count;
	uint32_t max_escalations;
	uint32_t fault_burst_threshold;
	uint32_t cooldown_ms;
	uint32_t healthy_reset_streak;
	uint32_t affected_onu_mask;
	uint8_t state;
	uint8_t _pad[7];
};
_Static_assert(sizeof(struct ferro_fttr_l4_gem_fsm) == 88 &&
	       _Alignof(struct ferro_fttr_l4_gem_fsm) == 8,
	       "ferro_fttr_l4_gem_fsm ABI mismatch");

struct ferro_fttr_l4_gem_input {
	uint64_t now_ms;
	uint8_t sa[6];
	uint16_t eth_proto;
	uint16_t hw_gem;
	uint16_t sa_fdb_gem;
	uint8_t sa_fdb_fresh;
	uint8_t da_is_fttr_or_bridge_local;
	uint8_t da_is_unicast;
	uint8_t _pad;
};
_Static_assert(sizeof(struct ferro_fttr_l4_gem_input) == 24 &&
	       _Alignof(struct ferro_fttr_l4_gem_input) == 8,
	       "ferro_fttr_l4_gem_input ABI mismatch");

struct ferro_fttr_l4_gem_decision {
	uint16_t resolved_gem;
	uint8_t action;
	uint8_t fsm_state;
	uint8_t request_hook_resync;
	uint8_t cooldown_active;
	uint8_t drop_healthy_onus;
	uint8_t _pad;
	uint32_t escalation_count;
	uint32_t affected_onu_mask;
};
_Static_assert(sizeof(struct ferro_fttr_l4_gem_decision) == 16 &&
	       _Alignof(struct ferro_fttr_l4_gem_decision) == 4,
	       "ferro_fttr_l4_gem_decision ABI mismatch");

/* -------------------------------------------------------------------------
 * Kernel Panic Hook Provided by the C Kernel Shim
 * ------------------------------------------------------------------------- */
#ifdef __KERNEL__
void __noreturn ferro_fttr_kcore_panic(uint32_t line);
#else
void ferro_fttr_kcore_panic(uint32_t line);
#endif

/* -------------------------------------------------------------------------
 * 33 Exported `ferro_fttr_*` C-ABI Functions
 * ------------------------------------------------------------------------- */

/* 1. Handshake (1) */
uint32_t ferro_fttr_kcore_abi_version(void);

/* 2. Laser-Lease Watchdog & ZX279201 SPI Ioctl Allowlist (9) */
int32_t ferro_fttr_lease_init(struct ferro_fttr_laser_lease *st);
uint32_t ferro_fttr_lease_clamp_ms(uint32_t req_ms);
int32_t ferro_fttr_lease_arm_ms(struct ferro_fttr_laser_lease *st,
				uint64_t owner_id, uint32_t req_ms,
				uint64_t now_ms,
				struct ferro_fttr_laser_event *out);
int32_t ferro_fttr_lease_arm_us(struct ferro_fttr_laser_lease *st,
				uint64_t owner_id, uint32_t req_ms,
				uint64_t now_us,
				struct ferro_fttr_laser_event *out);
int32_t ferro_fttr_lease_poll_ms(struct ferro_fttr_laser_lease *st,
				 uint64_t now_ms, uint8_t hw_laser_lit,
				 struct ferro_fttr_laser_event *out);
int32_t ferro_fttr_lease_poll_us(struct ferro_fttr_laser_lease *st,
				 uint64_t now_us, uint8_t hw_laser_lit,
				 struct ferro_fttr_laser_event *out);
int32_t ferro_fttr_lease_release(struct ferro_fttr_laser_lease *st,
				 uint64_t owner_id, uint8_t hw_laser_lit,
				 struct ferro_fttr_laser_event *out);
int32_t ferro_fttr_ioctl_allowed(uint32_t reg, uint8_t write,
				 uint8_t pon_serdes_on);
int32_t ferro_fttr_ioctl_validate(const struct ferro_fttr_ioctl_req *req,
				  struct ferro_fttr_ioctl_plan *out);

/* 3. Board-Aware SFP Combo Mux, GPIO Dir & PVT/SFP Throttle (10) */
uint8_t ferro_fttr_sfp_resolve_board(uint8_t dt_board, uint32_t vid_mask);
int32_t ferro_fttr_sfp_board_profile(uint8_t board,
				     struct ferro_fttr_board_mux_profile *out);
int32_t ferro_fttr_sfp_mux_rmw(const struct ferro_fttr_board_mux_profile *profile,
			       uint8_t orig_latch, uint8_t enable_sfp,
			       struct ferro_fttr_mux_rmw_plan *out);
int32_t ferro_fttr_sfp_gpio_init_plan(uint8_t board,
				      struct ferro_fttr_gpio_reg_plan *out);
int32_t ferro_fttr_sfp_gpio_dir_plan(uint8_t pin, uint8_t is_output,
				     uint8_t value,
				     struct ferro_fttr_gpio_reg_plan *out);
int32_t ferro_fttr_sfp_gpio_sample(uint32_t dir_out_reg, uint32_t in_reg,
				   uint8_t pin, uint8_t *out_level,
				   uint8_t *out_is_input);
int32_t ferro_fttr_sfp_host_mode_resolve(uint8_t mode, uint8_t sfp_present,
					 struct ferro_fttr_host_mode_plan *out);
int32_t ferro_fttr_sfp_seq_init(struct ferro_fttr_sfp_mux_state *st,
				uint8_t board, uint8_t mode);
int32_t ferro_fttr_sfp_seq_step(struct ferro_fttr_sfp_mux_state *st,
				const struct ferro_fttr_sfp_step_input *inp,
				struct ferro_fttr_sfp_step_action *out);
int32_t ferro_fttr_sfp_pvt_poll_plan(uint8_t debouncing, uint8_t mux_busy,
				     uint32_t elapsed_pvt_us,
				     struct ferro_fttr_poll_plan *out);

/* 4. FTTR UNI56 Datapath, 32-ONU Mask, 0x0702 Framing & Isolation (10) */
int32_t ferro_fttr_uni56_onu_table_init(struct ferro_fttr_onu_table *tbl);
int32_t ferro_fttr_uni56_onu_set_reg_mask(struct ferro_fttr_onu_table *tbl,
					  uint32_t reg_mask);
int32_t ferro_fttr_uni56_onu_learn_gem(struct ferro_fttr_onu_table *tbl,
				       uint16_t gemport);
int32_t ferro_fttr_uni56_onu_flush(struct ferro_fttr_onu_table *tbl,
				   uint8_t onu_id);
int32_t ferro_fttr_uni56_gem_list_set(struct ferro_fttr_onu_table *tbl,
				      const uint16_t *gems, uint16_t count);
uint8_t ferro_fttr_uni56_gem_allowed(const struct ferro_fttr_onu_table *tbl,
				     uint16_t gemport);
int32_t ferro_fttr_uni56_parse_rx_tag(const struct ferro_fttr_rx_tag_input *inp,
				      struct ferro_fttr_rx_tag_result *out);
int32_t ferro_fttr_uni56_eval_rx_isolate(const struct ferro_fttr_onu_table *tbl,
					 const struct ferro_fttr_rx_isolate_input *inp,
					 struct ferro_fttr_rx_isolate_decision *out);
int32_t ferro_fttr_uni56_eval_tx_policy(const struct ferro_fttr_onu_table *tbl,
					const struct ferro_fttr_tx_policy_input *inp,
					struct ferro_fttr_tx_policy_decision *out);
int32_t ferro_fttr_uni56_zcam_encode(const uint8_t *mac6, uint16_t vid,
				     uint16_t gemport, uint8_t primary_hw_port,
				     uint8_t table_id, uint32_t *out_words4);

/* 5. `751` L4 GEM RX Fault Detection & Bounded Recovery FSM (3) */
int32_t ferro_fttr_l4_gem_init(struct ferro_fttr_l4_gem_fsm *fsm,
			       uint32_t fault_burst_threshold,
			       uint32_t cooldown_ms, uint32_t max_escalations);
int32_t ferro_fttr_l4_gem_step(struct ferro_fttr_l4_gem_fsm *fsm,
			       const struct ferro_fttr_onu_table *tbl,
			       const struct ferro_fttr_l4_gem_input *inp,
			       struct ferro_fttr_l4_gem_decision *out);
int32_t ferro_fttr_l4_gem_reset(struct ferro_fttr_l4_gem_fsm *fsm);

#endif /* __FERRO_FTTR_KCORE_H */
