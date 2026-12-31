/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * ferro_pon_kcore.h — C11 / Linux kernel FFI contract for `ferro-pon-kcore`.
 *
 * Byte-for-byte ABI mirror of `package/zte/ferro-kcore/crates/ferro-pon-kcore`
 * `#[repr(C)]` structures and all 40 `ferro_pon_*` exported C-ABI symbols.
 */
#ifndef __FERRO_PON_KCORE_H
#define __FERRO_PON_KCORE_H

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
 * ABI Version & Optical Mode Constants (matches uapi/linux/zte_pon.h)
 * ------------------------------------------------------------------------- */
#define FERRO_PON_KCORE_ABI_VERSION		1U

#define FPK_MODE_EPON				0U
#define FPK_MODE_10GEPON_ASYM			1U
#define FPK_MODE_10GEPON_SYM			4U
#define FPK_MODE_GPON				6U
#define FPK_MODE_XGPON				7U
#define FPK_MODE_XGSPON				8U
#define FPK_MODE_AUTO				0xffU

/* -------------------------------------------------------------------------
 * ITU-T G.984 / G.987 / G.9807 PLOAM Activation FSM Constants
 * ------------------------------------------------------------------------- */
#define FPK_ONU_O1_INITIAL			1U
#define FPK_ONU_O2_STANDBY			2U
#define FPK_ONU_O2_3_STANDBY			3U
#define FPK_ONU_O3_SERIAL_NUM			3U
#define FPK_ONU_O4_RANGING			4U
#define FPK_ONU_O5_OPERATION			5U
#define FPK_ONU_O6_POPUP			6U
#define FPK_ONU_O7_EMERGENCY_STOP		7U

#define FPK_ONU_ID_UNASSIGNED			0x03ffU
#define FPK_ONU_ID_GPON_BCAST			0x00ffU
#define FPK_ONU_ID_XGPON_BCAST			0x03ffU
#define FPK_ONU_ID_XGPON_ALT_BCAST		0x03feU
#define FPK_OMCC_GEM_UNASSIGNED			0xffffU

#define FPK_PLOAM_DS_UPSTREAM_OVERHEAD		0x01U
#define FPK_PLOAM_DS_ASSIGN_ONU_ID		0x03U
#define FPK_PLOAM_DS_RANGING_TIME		0x04U
#define FPK_PLOAM_DS_DEACTIVATE_ONU_ID		0x05U
#define FPK_PLOAM_DS_DISABLE_SN			0x06U
#define FPK_PLOAM_DS_GPON_POPUP			0x0cU
#define FPK_PLOAM_DS_CONFIGURE_PORT_ID		0x0eU
#define FPK_PLOAM_DS_XGPON_POPUP		0x12U
#define FPK_PLOAM_DS_RANGING_ADJUST		0x15U

#define FPK_PLOAM_US_NONE			0x00U
#define FPK_PLOAM_US_GPON_DYING_GASP		0x06U
#define FPK_PLOAM_US_GPON_ACK			0x09U
#define FPK_PLOAM_US_XGPON_ACK			0x09U
#define FPK_PLOAM_US_XGPON_DYING_GASP		0x0aU

#define FPK_PLOAM_ACT_NONE			0U
#define FPK_PLOAM_ACT_ENABLE_TX			(1U << 0)
#define FPK_PLOAM_ACT_DISABLE_TX		(1U << 1)
#define FPK_PLOAM_ACT_FORCE_TX_DISABLE		(1U << 2)
#define FPK_PLOAM_ACT_ENABLE_SN_GRANT		(1U << 3)
#define FPK_PLOAM_ACT_DISABLE_SN_GRANT		(1U << 4)
#define FPK_PLOAM_ACT_PROGRAM_ONU_ID		(1U << 5)
#define FPK_PLOAM_ACT_PROGRAM_EQD		(1U << 6)
#define FPK_PLOAM_ACT_INIT_OMCI_FIFO		(1U << 7)
#define FPK_PLOAM_ACT_RESET_HW			(1U << 8)
#define FPK_PLOAM_ACT_SEND_ACK			(1U << 9)
#define FPK_PLOAM_ACT_ENTER_POPUP		(1U << 10)
#define FPK_PLOAM_ACT_SEND_DYING_GASP		(1U << 11)
#define FPK_PLOAM_ACT_UPDATE_OMCC_GEM		(1U << 12)

/* -------------------------------------------------------------------------
 * IEEE 802.3ah / 802.3av EPON / 10G-EPON MPCP FSM Constants
 * ------------------------------------------------------------------------- */
#define FPK_MPCP_UNREGISTERED			0U
#define FPK_MPCP_WAIT_DISCOVERY			1U
#define FPK_MPCP_REGISTERING			2U
#define FPK_MPCP_PENDING_ACK			3U
#define FPK_MPCP_REGISTERED			4U
#define FPK_MPCP_SILENCED			5U
#define FPK_MPCP_EMERGENCY_STOP			6U

#define FPK_LLID_UNASSIGNED			0xffffU
#define FPK_LLID_MAX_UNICAST			0x7ffeU

#define FPK_MPCP_OP_GATE			0x0002U
#define FPK_MPCP_OP_REPORT			0x0003U
#define FPK_MPCP_OP_REGISTER_REQ		0x0004U
#define FPK_MPCP_OP_REGISTER			0x0005U
#define FPK_MPCP_OP_REGISTER_ACK		0x0006U

#define FPK_MPCP_GATE_F_DISCOVERY		(1U << 3)

#define FPK_MPCP_REG_F_REREGISTER		1U
#define FPK_MPCP_REG_F_DEREGISTER		2U
#define FPK_MPCP_REG_F_ACK			3U
#define FPK_MPCP_REG_F_NACK			4U

#define FPK_MPCP_ACT_NONE			0U
#define FPK_MPCP_ACT_TX_REG_REQ			(1U << 0)
#define FPK_MPCP_ACT_TX_REG_ACK			(1U << 1)
#define FPK_MPCP_ACT_TX_REPORT			(1U << 2)
#define FPK_MPCP_ACT_ENABLE_DATAPATH		(1U << 3)
#define FPK_MPCP_ACT_QUIESCE_USCH		(1U << 4)
#define FPK_MPCP_ACT_FLUSH_FLOWS		(1U << 5)
#define FPK_MPCP_ACT_DISABLE_TX			(1U << 6)
#define FPK_MPCP_ACT_SOFT_RESET_EMAC		(1U << 7)
#define FPK_MPCP_ACT_TX_DYING_GASP		(1U << 8)

/* -------------------------------------------------------------------------
 * Plug-in Optical Auto-Detect Constants
 * ------------------------------------------------------------------------- */
#define FPK_DETECT_NO_SIGNAL			0U
#define FPK_DETECT_SWITCHING			1U
#define FPK_DETECT_PROBING			2U
#define FPK_DETECT_VERIFYING			3U
#define FPK_DETECT_LOCKED			4U

#define FPK_RX_POWER_MIN_001DBM			(-3000)
#define FPK_RX_POWER_MAX_001DBM			(-400)
#define FPK_DBM_INVALID				(-32768)

#define FPK_DETECT_ACT_NONE			0U
#define FPK_DETECT_ACT_DISABLE_TX		(1U << 0)
#define FPK_DETECT_ACT_RESET_MAC_SERDES		(1U << 1)
#define FPK_DETECT_ACT_SWITCH_MODE		(1U << 2)
#define FPK_DETECT_ACT_DECLARE_LOCKED		(1U << 3)
#define FPK_DETECT_ACT_UNLOCKED			(1U << 4)
#define FPK_DETECT_ACT_SELECT_AUX_BOB		(1U << 5)
#define FPK_DETECT_ACT_SELECT_PRI_BOB		(1U << 6)

/* -------------------------------------------------------------------------
 * Dual-BoB Calibration, SFF-8472 DDM & Laser Safety Latch Constants
 * ------------------------------------------------------------------------- */
#define FPK_BOB_CALIB_MAGIC			0x424f4231U /* "BOB1" */
#define FPK_BOB_CALIB_VERSION			1U
#define FPK_BOB_SLOT_PRIMARY			0U
#define FPK_BOB_SLOT_AUX_GPON			1U
#define FPK_BOB_CHIP_GN25L95			1U
#define FPK_BOB_CHIP_GN28L95			2U
#define FPK_BOB_CHIP_GN28L96			3U
#define FPK_BOB_CHIP_UX3326S			4U
#define FPK_BOB_RAW_GN28_LEN			1028U
#define FPK_BOB_RAW_UX3326_LEN			5744U
#define FPK_SFF_A0_MIN_LEN			96U

#define FPK_A2_REG6E_RX_LOS_BIT			(1U << 1)
#define FPK_A2_REG6E_TX_FAULT_BIT		(1U << 2)
#define FPK_A2_REG6E_SOFT_TX_DIS_BIT		(1U << 6)
#define FPK_DDM_FLOOR_001DBM			(-4000)

#define FPK_DDM_F_TEMP_HIGH			(1U << 0)
#define FPK_DDM_F_TEMP_LOW			(1U << 1)
#define FPK_DDM_F_VCC_HIGH			(1U << 2)
#define FPK_DDM_F_VCC_LOW			(1U << 3)
#define FPK_DDM_F_BIAS_HIGH			(1U << 4)
#define FPK_DDM_F_BIAS_LOW			(1U << 5)
#define FPK_DDM_F_TX_PWR_HIGH			(1U << 6)
#define FPK_DDM_F_TX_PWR_LOW			(1U << 7)
#define FPK_DDM_F_RX_PWR_HIGH			(1U << 8)
#define FPK_DDM_F_RX_PWR_LOW			(1U << 9)

#define FPK_SAFETY_F_O7_EMERGENCY		(1U << 0)
#define FPK_SAFETY_F_ROGUE_TX			(1U << 1)
#define FPK_SAFETY_F_OVER_TEMP			(1U << 2)
#define FPK_SAFETY_F_TX_FAULT			(1U << 3)
#define FPK_SAFETY_F_CALIB_CORRUPT		(1U << 4)
#define FPK_SAFETY_F_OVER_BIAS			(1U << 5)
#define FPK_SAFETY_F_OVER_TX_POWER		(1U << 6)

#define FPK_SAFETY_MAX_TEMP_MILLI_C		85000
#define FPK_SAFETY_COOL_TEMP_MILLI_C		80000
#define FPK_ALARM_LEVEL_OK			0U
#define FPK_ALARM_LEVEL_WARN			1U
#define FPK_ALARM_LEVEL_CRITICAL		2U

/* -------------------------------------------------------------------------
 * OMCI CRC-32, GEM/T-CONT/Alloc-ID & `986` Ingress VLAN Constants
 * ------------------------------------------------------------------------- */
#define FPK_OMCI_CRC32_POLY			0x04c11db7U
#define FPK_OMCI_DEV_BASELINE			0x0aU
#define FPK_OMCI_DEV_EXTENDED			0x0bU
#define FPK_OMCI_BASELINE_LEN			48U
#define FPK_OMCI_EXTENDED_MIN_LEN		14U
#define FPK_OMCI_MAX_PDU			1980U

#define FPK_GEM_ID_MAX				4095U
#define FPK_TCONT_COUNT				64U
#define FPK_GEM_TABLE_CAP			64U
#define FPK_TCONT_NONE				0xffU

#define FPK_VLAN_PASS				0U
#define FPK_VLAN_TRANSLATE			1U
#define FPK_VLAN_PUSH_ANI			2U
#define FPK_VLAN_UNSPEC				0xffffU
#define FPK_VLAN_UNTAGGED			0xfffeU
#define FPK_VLAN_VID_MAX			4094U

/* -------------------------------------------------------------------------
 * #[repr(C)] Structures & Static ABI Layout Assertions
 * ------------------------------------------------------------------------- */

struct ferro_pon_ploam_timers {
	uint32_t los_assert_us;
	uint32_t los_clear_us;
	uint32_t lof_assert_us;
	uint32_t lof_clear_us;
	uint32_t lods_assert_us;
	uint32_t to1_ranging_ms;
	uint32_t to2_popup_ms;
	uint8_t dying_gasp_repeat;
	uint8_t _pad[3];
};
_Static_assert(sizeof(struct ferro_pon_ploam_timers) == 32 &&
	       _Alignof(struct ferro_pon_ploam_timers) == 4,
	       "ferro_pon_ploam_timers ABI mismatch");

struct ferro_pon_ploam_ctx {
	struct ferro_pon_ploam_timers timers;
	uint32_t eqd;
	uint32_t state_seq;
	uint32_t ploam_rx_cnt;
	uint32_t ploam_tx_cnt;
	uint32_t deactivate_cnt;
	uint32_t disable_sn_cnt;
	uint32_t ranging_timeout_cnt;
	uint32_t popup_recovery_cnt;
	uint32_t los_debounce_us;
	uint32_t los_clear_acc_us;
	uint32_t lof_debounce_us;
	uint32_t lof_clear_acc_us;
	uint32_t lods_debounce_us;
	uint32_t to1_elapsed_ms;
	uint32_t to2_elapsed_ms;
	uint16_t onu_id;
	uint16_t omcc_gem_id;
	uint16_t tick_us_rem;
	uint8_t pon_mode;
	uint8_t state;
	uint8_t prev_state;
	uint8_t emergency_stop;
	uint8_t dying_gasp_sent;
	uint8_t los_active;
	uint8_t lof_active;
	uint8_t lods_active;
	uint8_t tx_enabled;
	uint8_t sn_grant_enabled;
	uint8_t omcc_ready;
	uint8_t eqd_valid;
	uint8_t sn_valid;
	uint8_t last_msg_id;
	uint8_t last_seq_no;
	uint8_t _pad[3];
	uint8_t sn[8];
};
_Static_assert(sizeof(struct ferro_pon_ploam_ctx) == 124 &&
	       _Alignof(struct ferro_pon_ploam_ctx) == 4,
	       "ferro_pon_ploam_ctx ABI mismatch");

struct ferro_pon_ploam_tick_input {
	uint32_t dt_us;
	uint8_t rx_los_raw;
	uint8_t rx_lof_raw;
	uint8_t rx_lods_raw;
	uint8_t ds_synced;
};
_Static_assert(sizeof(struct ferro_pon_ploam_tick_input) == 8 &&
	       _Alignof(struct ferro_pon_ploam_tick_input) == 4,
	       "ferro_pon_ploam_tick_input ABI mismatch");

struct ferro_pon_ploam_msg {
	uint16_t dst_onu_id;
	uint8_t msg_id;
	uint8_t seq_no;
	uint8_t mic_ok;
	uint8_t payload_len;
	uint8_t _pad[2];
	uint8_t payload[16];
};
_Static_assert(sizeof(struct ferro_pon_ploam_msg) == 24 &&
	       _Alignof(struct ferro_pon_ploam_msg) == 2,
	       "ferro_pon_ploam_msg ABI mismatch");

struct ferro_pon_ploam_action {
	uint32_t action_flags;
	uint32_t new_eqd;
	uint16_t new_onu_id;
	uint16_t new_omcc_gem_id;
	uint8_t new_state;
	uint8_t state_changed;
	uint8_t tx_msg_id;
	uint8_t tx_repeat;
	uint8_t ack_seq_no;
	uint8_t tx_enable;
	uint8_t sn_grant_enable;
	uint8_t emergency_stop;
};
_Static_assert(sizeof(struct ferro_pon_ploam_action) == 20 &&
	       _Alignof(struct ferro_pon_ploam_action) == 4,
	       "ferro_pon_ploam_action ABI mismatch");

struct ferro_pon_mpcp_ctx {
	uint32_t olt_timestamp;
	uint32_t grant_start;
	uint32_t grant_len;
	uint32_t rx_disgate_cnt;
	uint32_t rx_norgate_cnt;
	uint32_t rx_register_cnt;
	uint32_t tx_reg_req_cnt;
	uint32_t tx_reg_ack_cnt;
	uint32_t tx_report_cnt;
	uint32_t nack_cnt;
	uint32_t dereg_cnt;
	uint32_t eop_err_cnt;
	uint32_t gate_idle_ms;
	uint32_t reg_wait_ms;
	uint32_t silence_rem_ms;
	uint32_t gate_timeout_ms;
	uint32_t reg_timeout_ms;
	uint32_t silence_duration_ms;
	uint16_t assigned_llid;
	uint16_t sync_time_tq;
	uint8_t pon_mode;
	uint8_t state;
	uint8_t emergency_stop;
	uint8_t eop_wedged;
};
_Static_assert(sizeof(struct ferro_pon_mpcp_ctx) == 80 &&
	       _Alignof(struct ferro_pon_mpcp_ctx) == 4,
	       "ferro_pon_mpcp_ctx ABI mismatch");

struct ferro_pon_mpcp_tick_input {
	uint32_t dt_ms;
	uint8_t rx_los;
	uint8_t ds_sync;
	uint8_t eop_err;
	uint8_t emergency_stop;
};
_Static_assert(sizeof(struct ferro_pon_mpcp_tick_input) == 8 &&
	       _Alignof(struct ferro_pon_mpcp_tick_input) == 4,
	       "ferro_pon_mpcp_tick_input ABI mismatch");

struct ferro_pon_mpcp_pdu {
	uint32_t timestamp;
	uint32_t grant_start;
	uint32_t grant_len;
	uint16_t opcode;
	uint16_t assigned_port;
	uint16_t sync_time_tq;
	uint8_t flags;
	uint8_t reg_flag;
	uint8_t echoed_grants;
	uint8_t _pad[3];
};
_Static_assert(sizeof(struct ferro_pon_mpcp_pdu) == 24 &&
	       _Alignof(struct ferro_pon_mpcp_pdu) == 4,
	       "ferro_pon_mpcp_pdu ABI mismatch");

struct ferro_pon_mpcp_action {
	uint32_t action_flags;
	uint16_t assigned_llid;
	uint16_t sync_time_tq;
	uint8_t new_state;
	uint8_t state_changed;
	uint8_t tx_enable;
	uint8_t datapath_ready;
	uint8_t dying_gasp_oam;
	uint8_t _pad[3];
};
_Static_assert(sizeof(struct ferro_pon_mpcp_action) == 16 &&
	       _Alignof(struct ferro_pon_mpcp_action) == 4,
	       "ferro_pon_mpcp_action ABI mismatch");

struct ferro_pon_detect_config {
	int32_t rx_min_001dbm;
	int32_t rx_max_001dbm;
	uint32_t dwell_ms;
	uint32_t settle_ms;
	uint32_t lock_hysteresis_ms;
	uint32_t unlock_los_debounce_ms;
	uint32_t signal_debounce_ms;
	uint8_t configured_mode;
	uint8_t last_known_good;
	uint8_t has_aux_gpon_bob;
	uint8_t _pad;
};
_Static_assert(sizeof(struct ferro_pon_detect_config) == 32 &&
	       _Alignof(struct ferro_pon_detect_config) == 4,
	       "ferro_pon_detect_config ABI mismatch");

struct ferro_pon_detect_ctx {
	struct ferro_pon_detect_config cfg;
	uint32_t dwell_elapsed_ms;
	uint32_t settle_elapsed_ms;
	uint32_t sync_hold_ms;
	uint32_t los_debounce_ms;
	uint32_t signal_stable_ms;
	uint32_t mode_switch_cnt;
	uint32_t lock_cnt;
	uint32_t unlock_cnt;
	uint32_t probe_cycle_cnt;
	uint8_t state;
	uint8_t current_mode;
	uint8_t locked_mode;
	uint8_t probe_idx;
	uint8_t probe_len;
	uint8_t probe_order[4];
	uint8_t tx_enable_allowed;
	uint8_t warm_reconnect_used;
	uint8_t _pad;
};
_Static_assert(sizeof(struct ferro_pon_detect_ctx) == 80 &&
	       _Alignof(struct ferro_pon_detect_ctx) == 4,
	       "ferro_pon_detect_ctx ABI mismatch");

struct ferro_pon_detect_input {
	uint32_t dt_ms;
	int32_t rx_power_001dbm;
	uint8_t rx_los;
	uint8_t pll_locked;
	uint8_t cdr_locked;
	uint8_t ds_frame_sync;
	uint8_t rx_power_valid;
	uint8_t emergency_stop;
	uint8_t _pad[2];
};
_Static_assert(sizeof(struct ferro_pon_detect_input) == 16 &&
	       _Alignof(struct ferro_pon_detect_input) == 4,
	       "ferro_pon_detect_input ABI mismatch");

struct ferro_pon_detect_action {
	uint32_t action_flags;
	uint8_t new_state;
	uint8_t state_changed;
	uint8_t target_mode;
	uint8_t switch_mode;
	uint8_t hw_reset_required;
	uint8_t tx_disable_required;
	uint8_t tx_enable_allowed;
	uint8_t use_aux_gpon_bob;
	uint8_t locked_mode;
	uint8_t warm_reconnect;
	uint8_t _pad[2];
};
_Static_assert(sizeof(struct ferro_pon_detect_action) == 16 &&
	       _Alignof(struct ferro_pon_detect_action) == 4,
	       "ferro_pon_detect_action ABI mismatch");

struct ferro_pon_bob_calib_header {
	uint32_t magic;
	uint32_t payload_len;
	uint32_t payload_crc32;
	uint32_t flags;
	uint16_t version;
	int16_t min_temp_c;
	int16_t max_temp_c;
	uint16_t max_bias_ma;
	uint8_t bob_slot;
	uint8_t chip_type;
	uint8_t _pad[2];
	uint32_t header_crc32;
};
_Static_assert(sizeof(struct ferro_pon_bob_calib_header) == 32 &&
	       _Alignof(struct ferro_pon_bob_calib_header) == 4,
	       "ferro_pon_bob_calib_header ABI mismatch");

struct ferro_pon_ddm_sample {
	int32_t temp_milli_c;
	uint32_t vcc_mv;
	uint32_t bias_ua;
	int32_t tx_power_001dbm;
	int32_t rx_power_001dbm;
	uint8_t valid;
	uint8_t tx_dark;
	uint8_t rx_dark;
	uint8_t _pad;
};
_Static_assert(sizeof(struct ferro_pon_ddm_sample) == 24 &&
	       _Alignof(struct ferro_pon_ddm_sample) == 4,
	       "ferro_pon_ddm_sample ABI mismatch");

struct ferro_pon_ddm_thresholds {
	int32_t temp_high_alarm_mc;
	int32_t temp_high_warn_mc;
	int32_t temp_low_warn_mc;
	int32_t temp_low_alarm_mc;
	uint32_t vcc_high_alarm_mv;
	uint32_t vcc_high_warn_mv;
	uint32_t vcc_low_warn_mv;
	uint32_t vcc_low_alarm_mv;
	uint32_t bias_high_alarm_ua;
	uint32_t bias_high_warn_ua;
	uint32_t bias_low_warn_ua;
	uint32_t bias_low_alarm_ua;
	int32_t tx_high_alarm_001dbm;
	int32_t tx_high_warn_001dbm;
	int32_t tx_low_warn_001dbm;
	int32_t tx_low_alarm_001dbm;
	int32_t rx_high_alarm_001dbm;
	int32_t rx_high_warn_001dbm;
	int32_t rx_low_warn_001dbm;
	int32_t rx_low_alarm_001dbm;
};
_Static_assert(sizeof(struct ferro_pon_ddm_thresholds) == 80 &&
	       _Alignof(struct ferro_pon_ddm_thresholds) == 4,
	       "ferro_pon_ddm_thresholds ABI mismatch");

struct ferro_pon_laser_safety_ctx {
	uint32_t latched_faults;
	uint32_t active_faults;
	uint32_t trip_count;
	int32_t max_temp_milli_c;
	int32_t cool_temp_milli_c;
	uint32_t max_bias_ua;
	uint8_t has_aux_gpon_bob;
	uint8_t pri_calib_ok;
	uint8_t aux_calib_ok;
	uint8_t tx_allowed;
	uint8_t last_pon_mode;
	uint8_t _pad[3];
};
_Static_assert(sizeof(struct ferro_pon_laser_safety_ctx) == 32 &&
	       _Alignof(struct ferro_pon_laser_safety_ctx) == 4,
	       "ferro_pon_laser_safety_ctx ABI mismatch");

struct ferro_pon_laser_safety_input {
	struct ferro_pon_ddm_sample ddm;
	uint32_t tx_burst_stuck_ms;
	uint8_t pon_mode;
	uint8_t onu_state;
	uint8_t tx_requested;
	uint8_t detect_tx_allowed;
	uint8_t rogue_tx_pin;
	uint8_t tx_fault_pin;
	uint8_t ben_expected_off;
	uint8_t cur_aux_reg6e;
	uint8_t calib_corrupt_event;
	uint8_t _pad[3];
};
_Static_assert(sizeof(struct ferro_pon_laser_safety_input) == 40 &&
	       _Alignof(struct ferro_pon_laser_safety_input) == 4,
	       "ferro_pon_laser_safety_input ABI mismatch");

struct ferro_pon_laser_safety_decision {
	uint32_t latched_faults;
	uint32_t active_faults;
	uint8_t tx_allowed;
	uint8_t force_tx_disable;
	uint8_t use_aux_gpon_bob;
	uint8_t pri_tx_enable;
	uint8_t aux_tx_enable;
	uint8_t aux_mux_select;
	uint8_t aux_reg6e_next;
	uint8_t newly_tripped;
	uint8_t alarm_level;
	uint8_t _pad[3];
};
_Static_assert(sizeof(struct ferro_pon_laser_safety_decision) == 20 &&
	       _Alignof(struct ferro_pon_laser_safety_decision) == 4,
	       "ferro_pon_laser_safety_decision ABI mismatch");

struct ferro_pon_tcont_entry {
	uint16_t alloc_id;
	uint8_t active;
	uint8_t is_omcc;
};
_Static_assert(sizeof(struct ferro_pon_tcont_entry) == 4 &&
	       _Alignof(struct ferro_pon_tcont_entry) == 2,
	       "ferro_pon_tcont_entry ABI mismatch");

struct ferro_pon_gem_entry {
	uint16_t gem_id;
	uint16_t alloc_id;
	uint16_t uni_vid;
	uint16_t ani_vid;
	uint8_t tcont_idx;
	uint8_t vlan_act;
	uint8_t pbit_mask;
	uint8_t multicast;
	uint8_t aes_enable;
	uint8_t active;
	uint8_t _pad[2];
};
_Static_assert(sizeof(struct ferro_pon_gem_entry) == 16 &&
	       _Alignof(struct ferro_pon_gem_entry) == 2,
	       "ferro_pon_gem_entry ABI mismatch");

struct ferro_pon_gem_table {
	struct ferro_pon_tcont_entry tconts[FPK_TCONT_COUNT];
	struct ferro_pon_gem_entry gems[FPK_GEM_TABLE_CAP];
	uint8_t tcont_count;
	uint8_t gem_count;
	uint8_t _pad[2];
};
_Static_assert(sizeof(struct ferro_pon_gem_table) == 1284 &&
	       _Alignof(struct ferro_pon_gem_table) == 2,
	       "ferro_pon_gem_table ABI mismatch");

struct ferro_pon_vlan_ingress_input {
	uint16_t ingress_vid;
	uint16_t epon_llid;
	uint8_t ingress_tagged;
	uint8_t pcp;
	uint8_t onu_state;
	uint8_t service_ready;
	uint8_t is_epon;
	uint8_t epon_tx_ready;
	uint8_t np_vlan_enabled;
	uint8_t np_wan_vlan_enabled;
	uint8_t is_ipv6;
	uint8_t v6_vlan_ok;
	uint8_t host_consumes_wire_vid;
	uint8_t _pad;
};
_Static_assert(sizeof(struct ferro_pon_vlan_ingress_input) == 16 &&
	       _Alignof(struct ferro_pon_vlan_ingress_input) == 2,
	       "ferro_pon_vlan_ingress_input ABI mismatch");

struct ferro_pon_vlan_ingress_decision {
	int32_t reason_rc;
	uint16_t gem_id;
	uint16_t alloc_id;
	uint16_t wire_vid;
	uint8_t allowed;
	uint8_t vlan_act;
	uint8_t tcont_idx;
	uint8_t need_reply_rewrite;
	uint8_t _pad[2];
};
_Static_assert(sizeof(struct ferro_pon_vlan_ingress_decision) == 16 &&
	       _Alignof(struct ferro_pon_vlan_ingress_decision) == 4,
	       "ferro_pon_vlan_ingress_decision ABI mismatch");

/* -------------------------------------------------------------------------
 * Kernel Panic Hook Provided by Kernel Shim
 * ------------------------------------------------------------------------- */
#ifdef __KERNEL__
void __noreturn ferro_pon_kcore_panic(uint32_t line);
#else
void ferro_pon_kcore_panic(uint32_t line);
#endif

/* -------------------------------------------------------------------------
 * 40 Exported `ferro_pon_*` C-ABI Functions
 * ------------------------------------------------------------------------- */

/* 1. Handshake (1) */
uint32_t ferro_pon_kcore_abi_version(void);

/* 2. ITU-T G.984/G.987/G.9807 PLOAM & IEEE 802.3ah/802.3av EPON MPCP FSM (11) */
int32_t ferro_pon_ploam_timers_default(struct ferro_pon_ploam_timers *out);
int32_t ferro_pon_ploam_init(struct ferro_pon_ploam_ctx *ctx, uint8_t pon_mode,
			     const uint8_t *sn8,
			     const struct ferro_pon_ploam_timers *timers);
int32_t ferro_pon_ploam_reset(struct ferro_pon_ploam_ctx *ctx,
			      uint8_t preserve_emergency);
int32_t ferro_pon_ploam_tick(struct ferro_pon_ploam_ctx *ctx,
			     const struct ferro_pon_ploam_tick_input *inp,
			     struct ferro_pon_ploam_action *out);
int32_t ferro_pon_ploam_rx_msg(struct ferro_pon_ploam_ctx *ctx,
			       const struct ferro_pon_ploam_msg *msg,
			       struct ferro_pon_ploam_action *out);
int32_t ferro_pon_ploam_trigger_dying_gasp(struct ferro_pon_ploam_ctx *ctx,
					   struct ferro_pon_ploam_action *out);

int32_t ferro_pon_mpcp_init(struct ferro_pon_mpcp_ctx *ctx, uint8_t pon_mode);
int32_t ferro_pon_mpcp_tick(struct ferro_pon_mpcp_ctx *ctx,
			    const struct ferro_pon_mpcp_tick_input *inp,
			    struct ferro_pon_mpcp_action *out);
int32_t ferro_pon_mpcp_rx_pdu(struct ferro_pon_mpcp_ctx *ctx,
			      const struct ferro_pon_mpcp_pdu *pdu,
			      struct ferro_pon_mpcp_action *out);
int32_t ferro_pon_mpcp_confirm_ack(struct ferro_pon_mpcp_ctx *ctx,
				   struct ferro_pon_mpcp_action *out);
int32_t ferro_pon_mpcp_trigger_dying_gasp(struct ferro_pon_mpcp_ctx *ctx,
					  struct ferro_pon_mpcp_action *out);

/* 3. Plug-in Optical Auto-Detect (5) */
int32_t ferro_pon_autodetect_config_default(struct ferro_pon_detect_config *out);
int32_t ferro_pon_autodetect_init(struct ferro_pon_detect_ctx *ctx,
				  const struct ferro_pon_detect_config *cfg);
int32_t ferro_pon_autodetect_set_mode(struct ferro_pon_detect_ctx *ctx,
				      uint8_t mode, uint8_t last_good_mode);
int32_t ferro_pon_autodetect_step(struct ferro_pon_detect_ctx *ctx,
				  const struct ferro_pon_detect_input *inp,
				  struct ferro_pon_detect_action *out);
uint8_t ferro_pon_autodetect_rx_power_ok(uint8_t rx_los, int32_t rx_power_001dbm,
					 int32_t min_001dbm, int32_t max_001dbm);

/* 4. Dual-BoB Calibration, SFF-8472 Integer DDM & Laser Safety Latch (12) */
int32_t ferro_pon_bob_ddm_thresholds_default(struct ferro_pon_ddm_thresholds *out);
int32_t ferro_pon_bob_uw10_to_001dbm(uint16_t raw_01uw);
int32_t ferro_pon_bob_decode_ddm(const uint8_t *raw_a2_60, uint8_t calibrated,
				 struct ferro_pon_ddm_sample *out);
int32_t ferro_pon_bob_eval_ddm_alarms(const struct ferro_pon_ddm_sample *sample,
				      const struct ferro_pon_ddm_thresholds *thr,
				      uint32_t *out_alarms,
				      uint32_t *out_warns);
int32_t ferro_pon_bob_verify_sff_a0(const uint8_t *a0_96, size_t len);
int32_t ferro_pon_bob_verify_calib_hdr(const struct ferro_pon_bob_calib_header *hdr,
				       const uint8_t *payload,
				       size_t payload_len);
int32_t ferro_pon_bob_verify_raw_blob(const uint8_t *blob, size_t blob_len,
				      uint32_t *out_crc32);
uint8_t ferro_pon_bob_is_rx_dark(uint8_t rx_hi, uint8_t rx_lo, uint8_t reg6e);
int32_t ferro_pon_bob_safety_init(struct ferro_pon_laser_safety_ctx *ctx,
				  uint8_t has_aux_gpon_bob);
int32_t ferro_pon_bob_safety_set_calib(struct ferro_pon_laser_safety_ctx *ctx,
				       uint8_t bob_slot, uint8_t verified);
int32_t ferro_pon_bob_safety_eval(struct ferro_pon_laser_safety_ctx *ctx,
				  const struct ferro_pon_laser_safety_input *inp,
				  struct ferro_pon_laser_safety_decision *out);
int32_t ferro_pon_bob_safety_clear(struct ferro_pon_laser_safety_ctx *ctx,
				   const struct ferro_pon_laser_safety_input *inp);

/* 5. ITU-T G.988 OMCI CRC-32, GEM/T-CONT/Alloc-ID & `986` Ingress VLAN (11) */
uint32_t ferro_pon_omci_crc32(const uint8_t *data, size_t len);
int32_t ferro_pon_omci_crc32_verify(const uint8_t *pdu, size_t pdu_len,
				    uint32_t expected_crc);
int32_t ferro_pon_omci_frame_sign(uint8_t *frame, size_t frame_len);
int32_t ferro_pon_omci_frame_verify(const uint8_t *frame, size_t frame_len);
int32_t ferro_pon_gem_table_init(struct ferro_pon_gem_table *tbl);
int32_t ferro_pon_gem_bind_tcont(struct ferro_pon_gem_table *tbl,
				 uint8_t tcont_idx, uint16_t alloc_id,
				 uint8_t is_omcc, uint8_t is_gpon);
int32_t ferro_pon_gem_unbind_tcont(struct ferro_pon_gem_table *tbl,
				   uint8_t tcont_idx, uint8_t force);
int32_t ferro_pon_gem_add(struct ferro_pon_gem_table *tbl,
			  const struct ferro_pon_gem_entry *entry);
int32_t ferro_pon_gem_remove(struct ferro_pon_gem_table *tbl, uint16_t gem_id);
int32_t ferro_pon_gem_lookup(const struct ferro_pon_gem_table *tbl,
			     uint16_t gem_id,
			     struct ferro_pon_gem_entry *out);
int32_t ferro_pon_gem_validate_ingress_vlan(
	const struct ferro_pon_gem_table *tbl,
	const struct ferro_pon_vlan_ingress_input *inp,
	struct ferro_pon_vlan_ingress_decision *out);

#endif /* __FERRO_PON_KCORE_H */
