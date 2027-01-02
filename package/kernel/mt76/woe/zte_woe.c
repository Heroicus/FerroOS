// SPDX-License-Identifier: GPL-2.0-only
/*
 * G100S/G100P MT7993 thin C glue for WOE TX, HW RRO 3.1 RX, MLO/PS engine,
 * admission gate, SER FSM, BA scheduler, and WTBL poll throttling.
 *
 * All protocol state machines and decision logic delegate directly to the
 * `#![no_std]` Rust core (`ferro-wifi-kcore`, `ferro_wifi_*` C-ABI).
 * C retains only module parameters, Linux locks/hrtimer/workqueue, debugfs
 * formatting, mac80211 snapshot extraction, NPU ABI calls, and SKB/DMA MMIO.
 */

#include <linux/delay.h>
#include <linux/hex.h>
#include <linux/hrtimer.h>
#include <linux/jiffies.h>
#include <linux/ktime.h>
#include <linux/math64.h>
#include <linux/mm.h>
#include <linux/moduleparam.h>
#include <linux/of.h>
#include <linux/pci.h>
#include <linux/percpu.h>
#include <linux/seq_file.h>
#include <linux/skbuff.h>
#include <linux/workqueue.h>
#include <linux/zte_woe.h>

#include "mt7996.h"
#include "mac.h"
#include "../dma.h"
#include "zte_woe.h"
#include "ferro_wifi_kcore.h"

/* Rust `#![no_std]` panic handler bridge linked with `ferro_wifi_kcore.o`. */
void __noreturn ferro_wifi_kcore_panic(u32 line)
{
	panic("ferro_wifi_kcore panic line=%u", line);
}

/* -------------------------------------------------------------------------
 * Module Parameters (`etc/modules.d/mt7996e` & ELF marker compatibility)
 * ------------------------------------------------------------------------- */
static bool zte_woe_en;
module_param(zte_woe_en, bool, 0444);
MODULE_PARM_DESC(zte_woe_en, "Enable ZTE WOE at probe time (default=0)");

static bool zte_tcf = true;
module_param(zte_tcf, bool, 0400);
MODULE_PARM_DESC(zte_tcf, "Cold-start hardware queues on a provisioned G100S");

static bool zte_woe_rx = true;
module_param(zte_woe_rx, bool, 0644);
MODULE_PARM_DESC(zte_woe_rx, "Use WOE RX at the next HW RRO ring allocation (default=1)");

static bool zte_mld_partner_ps_gate;
module_param(zte_mld_partner_ps_gate, bool, 0644);
MODULE_PARM_DESC(zte_mld_partner_ps_gate,
		 "Punt MLO direct TX to IDM whenever the partner link sleeps (default=0)");

static bool zte_mlo_ps_pair = true;
module_param(zte_mlo_ps_pair, bool, 0644);
MODULE_PARM_DESC(zte_mlo_ps_pair,
		 "Allow a confirmed awake firmware partner to keep MLD direct TX");

static bool zte_mlo_tcf_doze = false;
module_param(zte_mlo_tcf_doze, bool, 0644);
MODULE_PARM_DESC(zte_mlo_tcf_doze,
		 "Enable bounded adaptive TCF micro-doze for verified sleeping MLO pairs (default=0)");

static bool zte_woe_rx_pm_fence = false;
module_param(zte_woe_rx_pm_fence, bool, 0644);
MODULE_PARM_DESC(zte_woe_rx_pm_fence,
		 "Allow unconfirmed QoS-Data RX PM=1 to trigger WOE sleep fence/TTL (default=0; Null/QoS-Null PM=1 always fences)");

static bool zte_woe_r16_ps_hold = false;
module_param(zte_woe_r16_ps_hold, bool, 0644);
MODULE_PARM_DESC(zte_woe_r16_ps_hold,
		 "Arm adaptive 40/80/160 ms PS_HOLD and early non-MLO fence on v7_s3_r16 loss (default=0)");

static unsigned int zte_mlo_tcf_doze_max_ms = 36U;
module_param(zte_mlo_tcf_doze_max_ms, uint, 0644);
MODULE_PARM_DESC(zte_mlo_tcf_doze_max_ms,
		 "Max TCF micro-doze window in ms before IDM escalation (default=36, clamped 4..64)");

static unsigned int zte_mlo_tcf_doze_pending_max = 1536U;
module_param(zte_mlo_tcf_doze_pending_max, uint, 0644);
MODULE_PARM_DESC(zte_mlo_tcf_doze_pending_max,
		 "Max WOESCH pending packets during TCF micro-doze (default=1536, clamped 256..3072)");

static unsigned int zte_mlo_tcf_doze_r16_max = 8U;
module_param(zte_mlo_tcf_doze_r16_max, uint, 0644);
MODULE_PARM_DESC(zte_mlo_tcf_doze_r16_max,
		 "Max v7 stat=3 reason=16 hits during TCF micro-doze before backoff trip (default=8)");

static unsigned int zte_mlo_tcf_doze_fill = 6U;
module_param(zte_mlo_tcf_doze_fill, uint, 0644);
MODULE_PARM_DESC(zte_mlo_tcf_doze_fill,
		 "WOESCH TCF micro-doze fill rate unit (default=6, clamped 4..8)");

static unsigned int zte_mlo_tcf_doze_cap = 3072U;
module_param(zte_mlo_tcf_doze_cap, uint, 0644);
MODULE_PARM_DESC(zte_mlo_tcf_doze_cap,
		 "WOESCH TCF micro-doze token bucket cap bytes (default=3072, clamped 2048..4096)");

/* Sysfs callback (`module_param_cb`) registered below `zte_woe_ref_lock`. */
static bool zte_mlo_ps_bypass = false;

static unsigned int zte_mlo_ps_wake_hold_ms = 0U;
module_param(zte_mlo_ps_wake_hold_ms, uint, 0644);
MODULE_PARM_DESC(zte_mlo_ps_wake_hold_ms,
		 "IDM PS wake hold in ms before reopening direct TX (default=0, max=100)");

static unsigned int zte_mlo_ps_grace_ms = 5U;
module_param(zte_mlo_ps_grace_ms, uint, 0644);
MODULE_PARM_DESC(zte_mlo_ps_grace_ms,
		 "Undispatched MLO PS bounce grace window in ms (default=5, max=100)");

static unsigned int zte_mlo_5g_hold_ms = 0U;
module_param(zte_mlo_5g_hold_ms, uint, 0644);
MODULE_PARM_DESC(zte_mlo_5g_hold_ms,
		 "Primary 5 GHz anti-flap hold window in ms before 2.4 GHz spillover (default=0)");

static char zte_mld5_peer[18];
module_param_string(zte_mld5_peer, zte_mld5_peer, sizeof(zte_mld5_peer), 0400);
MODULE_PARM_DESC(zte_mld5_peer, "One station MAC on a verified AP MLD link");

#if defined(G100_MLD_WOE_DIRECT) || defined(G100_MLD_WOE_LAB)
#define MT7996_MLD_TRIAL_DEFAULT true
MODULE_INFO(g100_mld_woe, "direct");
#else
#define MT7996_MLD_TRIAL_DEFAULT false
#endif

static bool zte_mld5_direct = MT7996_MLD_TRIAL_DEFAULT;
module_param(zte_mld5_direct, bool, 0400);
MODULE_PARM_DESC(zte_mld5_direct, "Allow the selected AP MLD peers to enter D-16");

static bool zte_mld5_all = MT7996_MLD_TRIAL_DEFAULT;
module_param(zte_mld5_all, bool, 0400);
MODULE_PARM_DESC(zte_mld5_all, "Select all eligible peers instead of a single named peer");

static bool zte_mld5_mlo = MT7996_MLD_TRIAL_DEFAULT;
module_param(zte_mld5_mlo, bool, 0644);
MODULE_PARM_DESC(zte_mld5_mlo, "Also consider dual-link peers with a verified setup WCID");

static bool zte_mld2 = MT7996_MLD_TRIAL_DEFAULT;
module_param(zte_mld2, bool, 0400);
MODULE_PARM_DESC(zte_mld2, "Also permit confirmed 2.4 GHz setup or legacy links");

/* -------------------------------------------------------------------------
 * Constants & Thin C Context Structures
 * ------------------------------------------------------------------------- */
#define MT7996_ZTE_WOE_CPU_TXD_MAX_LEN	128U
#define MT7996_ZTE_WOE_WTBL_MAX		FWK_WTBL_MAX
#define MT7996_ZTE_WOE_SER_READY_LOOPS	500U /* 500 x 100 us = 50 ms */
#define MT7996_PS_BASE			FWK_PS_VPORT_BASE
#define MT7996_PS_END			FWK_PS_VPORT_END
#define MT7996_MLO_REARMS		FWK_MLO_REARMS_MAX
#define MT7996_MLO_RECHECK_MS		1000U

static atomic64_t zte_woe_tx_calls;
static atomic64_t zte_woe_tx_ok;
static atomic64_t zte_woe_tx_err;

struct mt7996_woe_band {
	u32 woe_id;
	bool configured;
	bool reset_ready;
	bool enabled;
	struct mt76_queue *tx_q;
	u32 token_start;
	u32 token_end;
	atomic64_t hw_free;
	struct zte_woe_ring_info info;
	spinlock_t cpu_tx_lock;
	bool cpu_dmad_pending;
	struct mt7996_zte_woe_ctx *parent;
};

/* Minimal C-side retirement/timing metadata paired with Rust `PeerPsState`. */
struct mt7996_woe_ps_peer_glue {
	u8 mac[ETH_ALEN];
	u16 wcid;
	u8 phy_idx;
	bool mlo;
	bool drained;
	bool rearm;
	bool timing;
	bool work_pending;
	bool need_txq_sched;
	u8 rearms;
	u8 latched_start_fenced;
	u32 generation;
	u64 rx_pm_ts_us[2];
	u64 mcu_ps_ts_us[2];
	u64 work_due_us;
	u64 hold_due_us;
	ktime_t queued_at;
};

struct mt7996_woe_ps {
	struct work_struct work;
	struct hrtimer timer;
	struct mt7996_dev *dev;
	struct workqueue_struct *wq;
	struct mutex io;
	spinlock_t lock;
	DECLARE_BITMAP(retry_wait, MT7996_ZTE_WOE_WTBL_MAX);
	u64 timer_due_us;
	bool stopped;
	bool tcf;
	bool empty_scan;
	u32 mcu, updates, stale, errors;
	u32 deferred, forced, peak, clears, expired, capped;
	u32 queue_us, apply_us, nodev, reaped;
	u32 doze_enter, doze_wake, doze_expire;
	u32 doze_fuse_pending, doze_fuse_r16, doze_pending_peak;
	struct mt7996_woe_ps_peer_glue peers[FWK_MAX_PEERS];
};

struct mt7996_zte_woe_ctx {
	struct ferro_wifi_ctx *kcore; /* Allocated via devm_kzalloc(ferro_wifi_ctx_size()) */
	struct mt7996_woe_ps ps;
	spinlock_t mlo_tx_lock;
	spinlock_t ba_lock;
	spinlock_t wtbl_poll_lock;
	struct fwk_config last_cfg;
	bool active;
	bool ser_in_progress;
	bool ser_l1_recover;
	u16 native_token_size;
	u16 native_token_start;
	bool red_relaxed;
	phys_addr_t bar0_pa;
	struct fwk_free_batch __percpu *pcpu_free;
	struct mt7996_woe_band bands[ZTE_WOE_MAX_PORTS];
	struct {
		bool bound;
		bool enabled;
		bool requested;
		bool failed;
		bool ser_part1_ok;
		spinlock_t trap_lock;
		spinlock_t deliver_lock;
		spinlock_t emi_lock;
		struct sk_buff *trap_head;
		struct mutex ta_lock;
		atomic64_t rls_ok;
		atomic64_t rls_miss;
		atomic64_t rls_bad_magic;
		atomic64_t trap_ok;
		atomic64_t trap_drop;
		atomic64_t trap_drop_hdr;
		atomic64_t trap_drop_tok;
		atomic64_t trap_drop_repeat;
		atomic64_t trap_drop_oldpkt;
		atomic64_t trap_drop_pn;
		atomic64_t trap_drop_len;
		atomic64_t trap_drop_frag;
		atomic64_t trap_drop_rxchk;
		atomic64_t trap_drop_oom;
		atomic64_t trap_dup;
		atomic64_t didx_pushes;
		atomic64_t cidx_updates;
		atomic64_t ser_recycles;
	} rx;
};

static inline u64 mt7996_woe_now_us(void)
{
	return div_u64(ktime_get_ns(), 1000U);
}

static void mt7996_woe_build_cfg(struct mt7996_zte_woe_ctx *ctx,
				 struct fwk_config *cfg)
{
	u32 flags = 0;

	ferro_wifi_config_default(cfg);
	if (ctx && ctx->ps.tcf)
		flags |= FWK_CFG_TCF_ENABLED;
	if (READ_ONCE(zte_mlo_ps_pair))
		flags |= FWK_CFG_MLO_PS_PAIR;
	if (READ_ONCE(zte_mld_partner_ps_gate))
		flags |= FWK_CFG_MLO_PARTNER_PS_GATE;
	if (READ_ONCE(zte_mlo_tcf_doze))
		flags |= FWK_CFG_MLO_TCF_DOZE;
	if (READ_ONCE(zte_mlo_ps_bypass))
		flags |= FWK_CFG_MLO_PS_BYPASS;
	if (READ_ONCE(zte_mld2))
		flags |= FWK_CFG_ALLOW_2G_SETUP;
	if (READ_ONCE(zte_mld5_direct))
		flags |= FWK_CFG_MLD_DIRECT;
	if (READ_ONCE(zte_mld5_mlo))
		flags |= FWK_CFG_MLO_ENABLED;
	if (READ_ONCE(zte_woe_rx_pm_fence))
		flags |= FWK_CFG_RX_PM_SLEEP_FENCE;
	if (READ_ONCE(zte_woe_r16_ps_hold))
		flags |= FWK_CFG_R16_PS_HOLD;

	cfg->flags = flags;
	cfg->primary_5g_hold_us =
		min_t(u32, READ_ONCE(zte_mlo_5g_hold_ms), 200U) * 1000U;
	cfg->ps_grace_us =
		min_t(u32, READ_ONCE(zte_mlo_ps_grace_ms), 100U) * 1000U;
	cfg->tcf_doze_max_us =
		clamp_t(u32, READ_ONCE(zte_mlo_tcf_doze_max_ms), 4U, 64U) * 1000U;
	cfg->tcf_doze_pending_max =
		clamp_t(u32, READ_ONCE(zte_mlo_tcf_doze_pending_max), 256U, 3072U);
	cfg->tcf_doze_r16_max =
		clamp_t(u32, READ_ONCE(zte_mlo_tcf_doze_r16_max), 1U, 64U);
	cfg->tcf_doze_fill =
		clamp_t(u32, READ_ONCE(zte_mlo_tcf_doze_fill), 4U, 8U);
	cfg->tcf_doze_cap =
		clamp_t(u32, READ_ONCE(zte_mlo_tcf_doze_cap), 2048U, 4096U);
	cfg->wake_hold_idm_us =
		min_t(u32, READ_ONCE(zte_mlo_ps_wake_hold_ms), 100U) * 1000U;
}

static bool mt7996_mld5_target(struct ieee80211_sta *sta)
{
	u8 addr[ETH_ALEN];

	if (!sta || !sta->wme || !is_valid_ether_addr(sta->addr) ||
	    (sta->mlo && !READ_ONCE(zte_mld5_mlo)))
		return false;
	if (zte_mld5_all)
		return zte_mld5_direct && !zte_mld5_peer[0];

	return strlen(zte_mld5_peer) == 17 && mac_pton(zte_mld5_peer, addr) &&
	       is_valid_ether_addr(addr) && ether_addr_equal(addr, sta->addr);
}

bool mt7996_zte_woe_mlo_target(struct ieee80211_sta *sta)
{
	return sta && sta->mlo && mt7996_mld5_target(sta);
}

static void mt7996_ps_hw_snapshot(struct mt7996_dev *dev, u8 port, u8 band_idx,
				  bool dual, struct fwk_hw_epoch_snap *hw);
static void mt7996_zte_woe_del_ta_aliases(struct mt7996_zte_woe_ctx *ctx,
					  const u8 *mld_mac);

/* -------------------------------------------------------------------------
 * mac80211 -> `struct fwk_sta_snap` Snapshot Builders
 * ------------------------------------------------------------------------- */
static void mt7996_woe_fill_link_snap(struct mt7996_dev *dev,
				      struct mt7996_sta_link *link,
				      struct fwk_link_snap *out)
{
	struct mt76_wcid *w;
	u32 flags = 0;
	int ack_sig;

	memset(out, 0, sizeof(*out));
	out->link_id = FWK_LINK_UNSPECIFIED;
	out->rssi_dbm = -50;
	if (!link)
		return;

	w = &link->wcid;
	out->wcid = w->idx;
	out->ps_span = READ_ONCE(link->woe_ps_span);
	out->link_id = w->link_id;
	out->band_idx = w->phy_idx;
	out->woe_vport = READ_ONCE(link->woe_vport);
	out->rx_pm = READ_ONCE(link->woe_rx_pm);

	ack_sig = READ_ONCE(link->ack_signal);
	if (ack_sig < 0 && ack_sig > -128)
		out->rssi_dbm = (s16)ack_sig;

	if (w->link_valid && w->idx < MT7996_ZTE_WOE_WTBL_MAX &&
	    mt76_wcid_ptr(dev, w->idx) == w)
		flags |= FWK_LINK_F_VALID;
	if (w->sta)
		flags |= FWK_LINK_F_STA;
	if (w->sta_disabled || w->idx >= MT7996_ZTE_WOE_WTBL_MAX ||
	    mt76_wcid_ptr(dev, w->idx) != w)
		flags |= FWK_LINK_F_DISABLED;
	if (w->offchannel)
		flags |= FWK_LINK_F_OFFCHANNEL;
	if (test_bit(MT_WCID_FLAG_PS, &w->flags))
		flags |= FWK_LINK_F_MCU_PS;
	if (READ_ONCE(link->woe_ps_sleep))
		flags |= FWK_LINK_F_PS_SLEEP_HINT;
	if (test_bit(MT_WCID_FLAG_SW_CRYPTO, &w->flags))
		flags |= FWK_LINK_F_SW_CRYPTO;
	if (test_bit(MT_WCID_FLAG_4ADDR, &w->flags))
		flags |= FWK_LINK_F_4ADDR;
	if (READ_ONCE(link->woe_ptk_ready))
		flags |= FWK_LINK_F_PTK_READY;
	if (READ_ONCE(link->woe_mld_secure))
		flags |= FWK_LINK_F_MLD_SECURE;
	if (READ_ONCE(w->hw_key_idx))
		flags |= FWK_LINK_F_HW_KEY_NONZERO;
	if (READ_ONCE(link->twt.flowid_mask) || READ_ONCE(link->twt.btwt_mask))
		flags |= FWK_LINK_F_TWT_ACTIVE;
	if (test_bit(MT_WCID_FLAG_PS_HOLD, &mt76_wcid_primary(w)->flags))
		flags |= FWK_LINK_F_PS_HOLD_ACTIVE;

	out->flags = flags;
}

/* Lockless RCU-safe snapshot for hot TX/RX/PS/worker paths. */
static void mt7996_woe_fill_sta_snap_rcu(struct mt7996_dev *dev,
					 struct ieee80211_vif *vif,
					 struct ieee80211_sta *sta,
					 struct mt7996_sta *msta,
					 u32 ser_epoch,
					 struct fwk_sta_snap *snap)
{
	struct mt7996_sta_link *def, *sec = NULL;
	u8 def_id, sec_id;
	u32 flags = 0;

	memset(snap, 0, sizeof(*snap));
	snap->ser_epoch = ser_epoch;
	snap->deflink_id = FWK_LINK_UNSPECIFIED;
	snap->seclink_id = FWK_LINK_UNSPECIFIED;
	snap->woe_setup_id = FWK_LINK_UNSPECIFIED;
	snap->fw_mld_link_id = FWK_LINK_UNSPECIFIED;
	snap->fw_sec_link_id = FWK_LINK_UNSPECIFIED;
	snap->woe_direct_id = FWK_LINK_UNSPECIFIED;
	snap->woe_direct_band = 0;

	if (!sta || !msta)
		return;

	if (!vif && msta->vif)
		vif = container_of((void *)msta->vif, struct ieee80211_vif, drv_priv);

	def = &msta->deflink;
	def_id = READ_ONCE(msta->deflink_id);
	sec_id = READ_ONCE(msta->seclink_id);

	mt7996_woe_fill_link_snap(dev, def, &snap->def);
	if (vif && def_id < IEEE80211_MLD_MAX_NUM_LINKS) {
		const struct ieee80211_bss_conf *conf =
			rcu_dereference(vif->link_conf[def_id]);

		if (conf && conf->csa_active)
			snap->def.flags |= FWK_LINK_F_CSA_ACTIVE;
	}
	if (sec_id < IEEE80211_MLD_MAX_NUM_LINKS && sec_id != def_id) {
		sec = mt7996_sta_link(msta, sec_id);
		if (sec && sec != def && sec->sta == msta) {
			mt7996_woe_fill_link_snap(dev, sec, &snap->sec);
			if (vif) {
				const struct ieee80211_bss_conf *sconf =
					rcu_dereference(vif->link_conf[sec_id]);

				if (sconf && sconf->csa_active)
					snap->sec.flags |= FWK_LINK_F_CSA_ACTIVE;
			}
			snap->has_sec = 1;
		}
	}

	if (sta->mlo)
		flags |= FWK_STA_F_MLO;
	if (vif && ieee80211_vif_is_mld(vif))
		flags |= FWK_STA_F_VIF_IS_MLD;
	if (vif && vif->type == NL80211_IFTYPE_AP)
		flags |= FWK_STA_F_VIF_IS_AP;
	if (vif && (vif->offload_flags & IEEE80211_OFFLOAD_ENCAP_ENABLED))
		flags |= FWK_STA_F_ENCAP_OFFLOAD;
	if (sta->wme)
		flags |= FWK_STA_F_WME;
	if (READ_ONCE(msta->woe_authorized))
		flags |= FWK_STA_F_AUTHORIZED;
	if (READ_ONCE(msta->woe_mlo_pending))
		flags |= FWK_STA_F_MLO_PENDING;
	if (test_bit(MT_WCID_FLAG_SW_CRYPTO, &msta->wcid_flags))
		flags |= FWK_STA_F_SW_CRYPTO;
	if (test_bit(MT_WCID_FLAG_4ADDR, &msta->wcid_flags))
		flags |= FWK_STA_F_4ADDR;
	if (is_mt7990(&dev->mt76))
		flags |= FWK_STA_F_IS_MT7990;
	if (READ_ONCE(msta->neg_ttlm.valid))
		flags |= FWK_STA_F_NEG_TTLM_VALID;
	if (def->sta == msta && def_id == def->wcid.link_id)
		flags |= FWK_STA_F_DEFLINK_MATCH;

	snap->flags = flags;
	snap->sta_link_gen = READ_ONCE(msta->woe_link_gen);
	if (msta->vif) {
		snap->vif_link_gen = READ_ONCE(msta->vif->woe_link_gen);
		snap->vif_beacon_gen = READ_ONCE(msta->vif->woe_beacon_gen);
		snap->quiet_links = READ_ONCE(msta->vif->quiet_links);
		snap->attlm_disabled =
			READ_ONCE(msta->vif->attlm_stop_links) |
			READ_ONCE(msta->vif->attlm_hold_links);
	}
	snap->sta_valid_links = READ_ONCE(sta->valid_links);
	if (vif) {
		snap->vif_valid_links = READ_ONCE(vif->valid_links);
		snap->vif_active_links = READ_ONCE(vif->active_links);
	} else {
		snap->vif_active_links = snap->sta_valid_links;
	}
	{
		struct mt7996_zte_woe_ctx *ctx = READ_ONCE(dev->mt76.woe);
		u8 port = READ_ONCE(def->woe_vport);

		if (ctx && port >= MT7996_PS_BASE && port < MT7996_PS_END) {
			const struct mt7996_woe_ps_peer_glue *pg =
				&ctx->ps.peers[port - MT7996_PS_BASE];

			snap->def.rx_pm_ts_us = READ_ONCE(pg->rx_pm_ts_us[0]);
			snap->def.mcu_ps_ts_us = READ_ONCE(pg->mcu_ps_ts_us[0]);
			if (snap->has_sec) {
				snap->sec.rx_pm_ts_us = READ_ONCE(pg->rx_pm_ts_us[1]);
				snap->sec.mcu_ps_ts_us = READ_ONCE(pg->mcu_ps_ts_us[1]);
			}
		}
	}
	snap->peer_mld_links = READ_ONCE(msta->peer_mld_links);
	snap->tx_released_links = READ_ONCE(msta->tx_released_links);
	snap->neg_ttlm_disabled = READ_ONCE(msta->woe_t2lm_disabled_links);
	snap->woe_setup_wcid = READ_ONCE(msta->woe_setup_wcid);
	snap->fw_mld_idx = READ_ONCE(msta->fw_mld_idx);
	snap->deflink_id = def_id;
	snap->seclink_id = sec_id;
	snap->woe_setup_id = READ_ONCE(msta->woe_setup_id);
	snap->fw_mld_link_id = READ_ONCE(msta->fw_mld_link_id);
	snap->fw_sec_link_id = READ_ONCE(msta->fw_sec_link_id);
	if (smp_load_acquire(&def->woe_vport)) {
		snap->woe_direct_id = READ_ONCE(msta->woe_direct_id);
		snap->woe_direct_band = READ_ONCE(msta->woe_direct_band);
	}
}

static inline void
mt7996_woe_apply_pre_admit_target(struct fwk_sta_snap *snap)
{
	if (snap->has_sec &&
	    snap->woe_direct_id == FWK_LINK_UNSPECIFIED &&
	    snap->def.band_idx == FWK_BAND_2G &&
	    snap->sec.band_idx == FWK_BAND_5G &&
	    snap->seclink_id < FWK_MAX_MLD_LINKS &&
	    snap->seclink_id != snap->deflink_id) {
		snap->woe_direct_id = snap->seclink_id;
		snap->woe_direct_band = FWK_BAND_5G;
	}
}

/* -------------------------------------------------------------------------
 * PS Engine Glue (`hrtimer` + `WQ_UNBOUND | WQ_MEM_RECLAIM` workqueue + Dekker)
 * ------------------------------------------------------------------------- */
static struct ieee80211_sta *
mt7996_ps_station(struct mt7996_woe_ps *ps,
		  const struct mt7996_woe_ps_peer_glue *pg, u8 port)
{
	struct mt76_wcid *wcid = mt76_wcid_ptr(ps->dev, pg->wcid);
	struct ieee80211_sta *sta = wcid_to_sta(wcid);
	struct mt7996_sta_link *link;
	struct mt7996_sta *msta;
	u16 direct_wcid;

	if (!sta || (READ_ONCE(sta->valid_links) && !wcid->link_valid) ||
	    wcid->sta_disabled || wcid->idx != pg->wcid ||
	    !ether_addr_equal(sta->addr, pg->mac))
		return NULL;
	link = container_of(wcid, struct mt7996_sta_link, wcid);
	msta = link->sta;
	if (!msta || smp_load_acquire(&msta->deflink.woe_vport) != port)
		return NULL;
	direct_wcid = READ_ONCE(msta->woe_direct_wcid);
	if (direct_wcid ? direct_wcid != pg->wcid :
	    msta->deflink.wcid.idx != pg->wcid)
		return NULL;
	return sta;
}

static enum hrtimer_restart mt7996_woe_ps_timer_cb(struct hrtimer *t)
{
	struct mt7996_woe_ps *ps = container_of(t, struct mt7996_woe_ps, timer);
	unsigned long flags;

	spin_lock_irqsave(&ps->lock, flags);
	ps->timer_due_us = 0;
	if (!ps->stopped)
		queue_work(ps->wq, &ps->work);
	spin_unlock_irqrestore(&ps->lock, flags);
	return HRTIMER_NORESTART;
}

/* Caller holds ps->lock. Schedules ps->work immediately or reduces µs hrtimer
 * without pushing back an earlier active deadline on the shared ps->timer.
 */
static void mt7996_woe_ps_schedule_locked(struct mt7996_woe_ps *ps,
					  u64 now_us, u64 due_us)
{
	u64 rem_us;

	if (ps->stopped)
		return;
	ps->empty_scan = false;
	if (!due_us || (s64)(due_us - now_us) <= 0) {
		queue_work(ps->wq, &ps->work);
		return;
	}
	if (ps->timer_due_us && (s64)(due_us - ps->timer_due_us) >= 0 &&
	    hrtimer_active(&ps->timer))
		return;
	rem_us = min_t(u64, due_us - now_us, 5000000ULL);
	ps->timer_due_us = now_us + rem_us;
	hrtimer_start(&ps->timer, ns_to_ktime(rem_us * 1000ULL),
		      HRTIMER_MODE_REL_SOFT);
}

static void mt7996_ps_elapsed(ktime_t start, u32 *peak)
{
	s64 us = ktime_us_delta(ktime_get(), start);

	if (us > *peak)
		*peak = min_t(s64, us, U32_MAX);
}

struct mt7996_woe_ps_post {
	struct mt76_wcid *sched_wcid;
	bool kick_tx_worker;
};

/* Run deferred TXQ/worker wakeups AFTER dropping ps->lock (IRQs enabled) while
 * still holding rcu_read_lock(), because mt76_wcid_txq_schedule() acquires
 * spin_lock_bh(&local->active_txq_lock[ac]).
 */
static void mt7996_woe_ps_post_unlocked(struct mt7996_dev *dev,
					const struct mt7996_woe_ps_post *post)
{
	if (post->sched_wcid)
		mt76_wcid_txq_schedule(&dev->mt76, post->sched_wcid);
	else if (post->kick_tx_worker)
		mt76_worker_schedule(&dev->mt76.tx_worker);
}

static void mt7996_woe_sync_cfg_locked(struct mt7996_zte_woe_ctx *ctx,
					const struct fwk_config *live_cfg)
{
	unsigned long cflags;
	u32 changed;

	if (!ctx || !ctx->kcore || !live_cfg ||
	    memcmp(live_cfg, &ctx->last_cfg, sizeof(*live_cfg)) == 0)
		return;
	changed = live_cfg->flags ^ ctx->last_cfg.flags;
	spin_lock_irqsave(&ctx->mlo_tx_lock, cflags);
	ferro_wifi_ctx_update_config(ctx->kcore, live_cfg);
	ctx->last_cfg = *live_cfg;
	spin_unlock_irqrestore(&ctx->mlo_tx_lock, cflags);

	if ((changed & FWK_CFG_MLO_PS_BYPASS) && !ctx->ps.stopped) {
		bool bypass_now = !!(live_cfg->flags & FWK_CFG_MLO_PS_BYPASS);
		bool resched = false;
		u64 now_us = mt7996_woe_now_us();
		unsigned int i;

		for (i = 0; i < FWK_MAX_PEERS; i++) {
			struct mt7996_woe_ps_peer_glue *pg = &ctx->ps.peers[i];
			struct fwk_peer_debug_snap psnap;

			if (pg->drained)
				continue;
			if (ferro_wifi_ps_peer_snapshot(ctx->kcore,
							MT7996_PS_BASE + i,
							&psnap) &&
			    psnap.bound &&
			    (!bypass_now || psnap.wanted_asleep ||
			     psnap.mode_applied != FWK_HW_MODE_DIRECT ||
			     psnap.grace_active || psnap.ps_hold_active ||
			     pg->work_pending)) {
				pg->work_pending = true;
				pg->work_due_us = 0;
				pg->queued_at = ktime_get();
				pg->timing = true;
				resched = true;
			}
		}
		if (resched)
			mt7996_woe_ps_schedule_locked(&ctx->ps, now_us, 0);
	}
}

static inline void
mt7996_woe_sync_bypass_if_stale_locked(struct mt7996_zte_woe_ctx *ctx)
{
	bool cur, cached;

	if (!ctx || !ctx->kcore)
		return;
	cur = READ_ONCE(zte_mlo_ps_bypass);
	cached = !!(ctx->last_cfg.flags & FWK_CFG_MLO_PS_BYPASS);
	if (unlikely(cur != cached)) {
		struct fwk_config live_cfg;

		mt7996_woe_build_cfg(ctx, &live_cfg);
		mt7996_woe_sync_cfg_locked(ctx, &live_cfg);
	}
}

static void mt7996_woe_record_ps_due_locked(struct mt7996_woe_ps_peer_glue *pg,
					    const struct fwk_ps_action *act,
					    bool clear_when_unscheduled)
{
	u32 f = act->action_flags;

	if (!pg)
		return;
	if (f & FWK_ACT_ARM_PS_HOLD)
		pg->hold_due_us = act->ps_hold_until_us;
	else if (f & FWK_ACT_CLEAR_PS_HOLD)
		pg->hold_due_us = 0;

	if (f & FWK_ACT_SCHEDULE_WORK) {
		pg->work_pending = true;
		pg->work_due_us = act->next_due_us;
	} else if (act->reason_code == FWK_REASON_GRACE_CANCELED ||
		   (clear_when_unscheduled && !act->eram_write_needed)) {
		pg->work_pending = false;
		pg->work_due_us = 0;
		if (act->reason_code == FWK_REASON_GRACE_CANCELED)
			pg->timing = false;
	}
}

/* Caller holds ps->lock (IRQs disabled) and rcu_read_lock().
 * Clears every host PS fence bit (link->woe_rx_pm, MT_WCID_FLAG_PS_HOLD,
 * primary->tx_inflight_limit, primary->ps_start, CoDel pause) across
 * unbind/reconcile/revoke/fatal-commit paths without taking spin_lock_bh(),
 * deferring mt76_wcid_txq_schedule() via `post` until after ps->lock drops.
 */
static void mt7996_woe_ps_release_host_fence_locked(
	struct mt7996_woe_ps *ps, u8 port, struct mt7996_sta *msta,
	struct mt76_wcid *wcid, struct mt7996_woe_ps_post *post)
{
	struct mt7996_dev *dev = ps->dev;
	struct ieee80211_sta *sta = NULL;
	struct mt7996_woe_ps_peer_glue *pg =
		(port >= MT7996_PS_BASE && port < MT7996_PS_END) ?
		&ps->peers[port - MT7996_PS_BASE] : NULL;
	struct mt76_wcid *primary;
	bool need_sched = false;

	if (pg) {
		pg->work_pending = false;
		pg->work_due_us = 0;
		pg->hold_due_us = 0;
		pg->timing = false;
		WRITE_ONCE(pg->rx_pm_ts_us[0], 0);
		WRITE_ONCE(pg->rx_pm_ts_us[1], 0);
	}

	if (!msta && wcid)
		sta = wcid_to_sta(mt76_wcid_primary(wcid));
	if (!sta && pg && port >= MT7996_PS_BASE && port < MT7996_PS_END)
		sta = mt7996_ps_station(ps, pg, port);
	if (!msta && sta)
		msta = (void *)sta->drv_priv;
	if (!wcid && msta)
		wcid = &msta->deflink.wcid;
	if (!wcid && pg && pg->wcid < MT7996_ZTE_WOE_WTBL_MAX) {
		struct mt76_wcid *cand = mt76_wcid_ptr(dev, pg->wcid);

		if (cand && cand->idx == pg->wcid)
			wcid = cand;
	}
	if (!wcid)
		return;

	primary = mt76_wcid_primary(wcid);
	if (!sta)
		sta = wcid_to_sta(primary);
	if (!msta && sta)
		msta = (void *)sta->drv_priv;

	if (msta) {
		u8 sec_id = READ_ONCE(msta->seclink_id);
		struct mt7996_sta_link *sec = NULL;

		WRITE_ONCE(msta->deflink.woe_rx_pm, 0);
		if (sec_id < IEEE80211_MLD_MAX_NUM_LINKS &&
		    sec_id != READ_ONCE(msta->deflink_id))
			sec = mt7996_sta_link(msta, sec_id);
		if (sec && sec != &msta->deflink && sec->sta == msta)
			WRITE_ONCE(sec->woe_rx_pm, 0);
		WRITE_ONCE(msta->woe_recheck, false);
	}

	WRITE_ONCE(primary->ps_start, 0);
	if (sta)
		ieee80211_sta_ps_codel_pause(sta, false);
	need_sched |= mt76_wcid_tx_limit_set_nosched(&dev->mt76, wcid, 0);
	smp_mb();
	need_sched |= mt76_wcid_ps_hold_clear_nosched(&dev->mt76, wcid);

	if (need_sched) {
		if (post)
			post->sched_wcid = primary;
		else if (pg)
			pg->need_txq_sched = true;
	} else if (post && !post->sched_wcid && !pg) {
		post->kick_tx_worker = true;
	}
}

/* Applies Dekker-ordered `FwkPsAction` directives emitted by `ferro-wifi-kcore`.
 * Caller holds ps->lock (IRQs disabled); never invoke spin_lock_bh() or
 * ieee80211_schedule_txq() here — defer via `post` to mt7996_woe_ps_post_unlocked().
 */
static void mt7996_woe_apply_ps_action_locked(struct mt7996_woe_ps *ps,
					      struct mt7996_sta *msta,
					      struct mt76_wcid *wcid,
					      u64 now_us,
					      const struct fwk_ps_action *act,
					      struct mt7996_woe_ps_post *post)
{
	struct mt7996_dev *dev = ps->dev;
	u32 f = act->action_flags;

	if (!f)
		return;

	if (msta && (f & (FWK_ACT_CLEAR_DEF_RX_PM | FWK_ACT_CLEAR_SEC_RX_PM))) {
		u8 port = READ_ONCE(msta->deflink.woe_vport);
		struct mt7996_woe_ps_peer_glue *pg =
			(port >= MT7996_PS_BASE && port < MT7996_PS_END) ?
			&ps->peers[port - MT7996_PS_BASE] : NULL;

		if (f & FWK_ACT_CLEAR_DEF_RX_PM) {
			WRITE_ONCE(msta->deflink.woe_rx_pm, 0);
			if (pg)
				WRITE_ONCE(pg->rx_pm_ts_us[0], 0);
		}
		if (f & FWK_ACT_CLEAR_SEC_RX_PM) {
			u8 sec_id = READ_ONCE(msta->seclink_id);
			struct mt7996_sta_link *sec = NULL;

			if (sec_id < IEEE80211_MLD_MAX_NUM_LINKS &&
			    sec_id != READ_ONCE(msta->deflink_id))
				sec = mt7996_sta_link(msta, sec_id);
			if (sec && sec != &msta->deflink && sec->sta == msta)
				WRITE_ONCE(sec->woe_rx_pm, 0);
			if (pg)
				WRITE_ONCE(pg->rx_pm_ts_us[1], 0);
		}
	}

	if (wcid) {
		struct mt76_wcid *primary = mt76_wcid_primary(wcid);
		struct ieee80211_sta *sta = wcid_to_sta(primary);
		bool need_sched = false;

		/* Dekker wake ordering: clear ps_start + tx_inflight_limit + smp_mb()
		 * BEFORE clearing PS_HOLD.
		 * Dekker sleep / 1-frame TIM probe ordering: set ps_start + new
		 * tx_inflight_limit + smp_mb() BEFORE clearing or arming PS_HOLD.
		 */
		if (f & FWK_ACT_CLEAR_INFLIGHT_LIMIT) {
			bool had_ps = READ_ONCE(primary->ps_start) ||
				      READ_ONCE(primary->tx_inflight_limit);

			if (had_ps) {
				WRITE_ONCE(primary->ps_start, 0);
				if (sta)
					ieee80211_sta_ps_codel_pause(sta, false);
				need_sched |= mt76_wcid_tx_limit_set_nosched(
					&dev->mt76, wcid, 0);
				smp_mb();
			}
		} else if (f & FWK_ACT_SET_INFLIGHT_LIMIT) {
			bool was_ps = READ_ONCE(primary->ps_start) != 0;

			if (!was_ps)
				WRITE_ONCE(primary->ps_start, jiffies | 1UL);
			if (sta && !was_ps)
				ieee80211_sta_ps_codel_pause(sta, true);
			need_sched |= mt76_wcid_tx_limit_set_nosched(
				&dev->mt76, wcid,
				act->tx_inflight_limit ?: MT_PS_TX_LIMIT);
			smp_mb();
		}
		if (f & FWK_ACT_CLEAR_PS_HOLD)
			need_sched |= mt76_wcid_ps_hold_clear_nosched(&dev->mt76,
								      wcid);
		if (f & FWK_ACT_TXQ_SCHEDULE) {
			need_sched = true;
			if (post)
				post->kick_tx_worker = true;
		}

		if (f & FWK_ACT_ARM_PS_HOLD) {
			u64 dur_us = (act->ps_hold_until_us > now_us) ?
				     (act->ps_hold_until_us - now_us) : 40000ULL;
			unsigned long tj = usecs_to_jiffies(dur_us) + 1UL;

			if (test_bit(MT_WCID_FLAG_PS_HOLD, &primary->flags)) {
				unsigned long until_j = (jiffies + tj) ?: 1UL;

				WRITE_ONCE(primary->ps_hold_until, until_j);
				smp_wmb();
				smp_mb();
				if (!READ_ONCE(primary->tx_inflight_limit))
					need_sched |=
						mt76_wcid_ps_hold_clear_nosched(
							&dev->mt76, wcid);
				else
					timer_reduce(&dev->mt76.ps_hold_timer,
						     until_j);
			} else {
				need_sched |= mt76_wcid_ps_hold_set_nosched(
					&dev->mt76, wcid, tj);
			}
		}
		if (need_sched && post)
			post->sched_wcid = primary;
	}

	if (msta) {
		if (f & FWK_ACT_SET_RECHECK) {
			WRITE_ONCE(msta->woe_recheck_after,
				   jiffies + msecs_to_jiffies(MT7996_MLO_RECHECK_MS));
			WRITE_ONCE(msta->woe_recheck, true);
		} else if (f & FWK_ACT_CLEAR_RECHECK) {
			WRITE_ONCE(msta->woe_recheck, false);
		}
	}

	if ((f & FWK_ACT_QUEUE_REKEY_WORK) && !ps->stopped)
		wiphy_work_queue(mt76_hw(dev)->wiphy, &dev->woe_rekey_work);

	if (f & FWK_ACT_SCHEDULE_WORK)
		mt7996_woe_ps_schedule_locked(ps, now_us, act->next_due_us);
}

static bool mt7996_mlo_transient(int error)
{
	return error == -EIO || error == -ETIMEDOUT || error == -EAGAIN ||
	       error == -EBUSY || error == -ENOSPC || error == -ENODEV;
}

static void mt7996_mlo_retry_later(struct mt7996_woe_ps *ps,
				   struct mt7996_sta *msta)
{
	struct mt7996_sta_link *link = &msta->deflink;

	link->woe_retry_due = jiffies + msecs_to_jiffies(50U << msta->woe_mlo_rearms);
	WRITE_ONCE(link->woe_retry, true);
	__set_bit(link->wcid.idx, ps->retry_wait);
	mt7996_woe_ps_schedule_locked(ps, mt7996_woe_now_us(), 0);
}

static void mt7996_ps_reschedule(struct mt7996_woe_ps *ps)
{
	struct mt7996_zte_woe_ctx *ctx =
		container_of(ps, struct mt7996_zte_woe_ctx, ps);
	unsigned long flags, now_j;
	u64 now_us, earliest_us = 0;
	bool has_due = false;
	bool defer_empty;
	unsigned int i;

	spin_lock_irqsave(&ps->lock, flags);
	defer_empty = ps->empty_scan;
	ps->empty_scan = false;
	now_j = jiffies;
	now_us = mt7996_woe_now_us();

	rcu_read_lock();
	for_each_set_bit(i, ps->retry_wait, MT7996_ZTE_WOE_WTBL_MAX) {
		struct mt76_wcid *w = mt76_wcid_ptr(ps->dev, i);
		struct ieee80211_sta *sta = wcid_to_sta(w);
		struct mt7996_sta *msta = sta ? (void *)sta->drv_priv : NULL;
		unsigned long due_j;
		u64 cand_us;

		if (!sta || !sta->mlo || &msta->deflink.wcid != w ||
		    !READ_ONCE(msta->deflink.woe_retry)) {
			__clear_bit(i, ps->retry_wait);
			continue;
		}
		due_j = msta->deflink.woe_retry_due;
		if (!time_after(due_j, now_j)) {
			__clear_bit(i, ps->retry_wait);
			if (!ps->stopped)
				wiphy_work_queue(mt76_hw(ps->dev)->wiphy,
						 &ps->dev->woe_rekey_work);
			continue;
		}
		cand_us = now_us + (u64)jiffies_to_usecs(due_j - now_j);
		if (!has_due || cand_us < earliest_us) {
			earliest_us = cand_us;
			has_due = true;
		}
	}
	rcu_read_unlock();

	if (ctx->kcore) {
		u64 kcore_due = 0;

		if (ferro_wifi_ps_earliest_due_us(ctx->kcore, now_us, &kcore_due)) {
			if (!has_due || kcore_due < earliest_us) {
				earliest_us = kcore_due;
				has_due = true;
			}
		}
	}

	if (has_due && !ps->stopped) {
		if (!earliest_us || (s64)(earliest_us - now_us) <= 0) {
			if (!defer_empty) {
				queue_work(ps->wq, &ps->work);
			} else {
				/* Defense-in-depth: never 0-delay self-requeue after an
				 * empty scan pass with zero serviced peers.
				 */
				u64 target_due = now_us + 1000ULL;

				if (!hrtimer_active(&ps->timer) ||
				    (s64)(target_due - ps->timer_due_us) < 0) {
					ps->timer_due_us = target_due;
					hrtimer_start(&ps->timer,
						      ns_to_ktime(1000000ULL),
						      HRTIMER_MODE_REL_SOFT);
				}
			}
		} else {
			u64 rem_us = min_t(u64, earliest_us - now_us, 5000000ULL);
			u64 target_due = now_us + rem_us;

			if (!hrtimer_active(&ps->timer) ||
			    ps->timer_due_us != target_due) {
				ps->timer_due_us = target_due;
				hrtimer_start(&ps->timer,
					      ns_to_ktime(rem_us * 1000ULL),
					      HRTIMER_MODE_REL_SOFT);
			}
		}
	} else if (!hrtimer_active(&ps->timer)) {
		ps->timer_due_us = 0;
	}
	spin_unlock_irqrestore(&ps->lock, flags);
}

static void mt7996_woe_ps_work(struct work_struct *work)
{
	struct mt7996_woe_ps *ps = container_of(work, struct mt7996_woe_ps, work);
	struct mt7996_zte_woe_ctx *ctx =
		container_of(ps, struct mt7996_zte_woe_ctx, ps);
	struct fwk_config live_cfg;
	bool made_progress = false;
	unsigned int i;

	if (!ctx->kcore)
		return;

	/* Sync live runtime sysfs tunables into Rust engine config when changed. */
	mt7996_woe_build_cfg(ctx, &live_cfg);
	if (memcmp(&live_cfg, &ctx->last_cfg, sizeof(live_cfg)) != 0) {
		spin_lock_irq(&ps->lock);
		mt7996_woe_sync_cfg_locked(ctx, &live_cfg);
		spin_unlock_irq(&ps->lock);
	}

	for (i = 0; i < FWK_MAX_PEERS; i++) {
		struct mt7996_woe_ps_peer_glue *pg = &ps->peers[i];
		struct fwk_peer_debug_snap psnap;
		struct fwk_sta_snap sta_snap;
		struct fwk_hw_epoch_snap hw_snap;
		struct fwk_ps_action act, commit_act;
		struct ieee80211_sta *sta;
		struct mt7996_sta *msta;
		struct mt76_wcid *wcid;
		struct mt7996_woe_ps_post post = {};
		unsigned long flags;
		u8 port = MT7996_PS_BASE + i;
		u64 now_us, peer_due_us = 0;
		u32 doze_pend = 0;
		bool need_hw = false, need_tcf_pend = false;
		bool due_peer;
		u16 pwcid = 0;
		u32 pgen = 0;
		u8 pmac[ETH_ALEN];
		ktime_t begin;
		int ret;

		spin_lock_irqsave(&ps->lock, flags);
		if (ps->stopped ||
		    !ferro_wifi_ps_peer_snapshot(ctx->kcore, port, &psnap) ||
		    (!psnap.bound && !pg->drained && !pg->need_txq_sched)) {
			spin_unlock_irqrestore(&ps->lock, flags);
			continue;
		}
		if (pg->drained || pg->need_txq_sched) {
			bool was_drained = pg->drained;

			made_progress = true;
			rcu_read_lock();
			if (pg->need_txq_sched) {
				pg->need_txq_sched = false;
				mt7996_woe_ps_release_host_fence_locked(
					ps, port, NULL, NULL, &post);
				if (!post.sched_wcid &&
				    pg->wcid < MT7996_ZTE_WOE_WTBL_MAX) {
					struct mt76_wcid *pw =
						mt76_wcid_ptr(ps->dev, pg->wcid);

					if (pw && pw->sta &&
					    !pw->sta_disabled &&
					    pw->idx == pg->wcid)
						post.sched_wcid =
							mt76_wcid_primary(pw);
					else
						post.kick_tx_worker = true;
				}
			}
			spin_unlock_irqrestore(&ps->lock, flags);
			mt7996_woe_ps_post_unlocked(ps->dev, &post);
			rcu_read_unlock();
			if (was_drained && !READ_ONCE(ps->stopped))
				wiphy_work_queue(mt76_hw(ps->dev)->wiphy,
						 &ps->dev->woe_rekey_work);
			if (was_drained)
				continue;
			spin_lock_irqsave(&ps->lock, flags);
			if (ps->stopped ||
			    !ferro_wifi_ps_peer_snapshot(ctx->kcore, port, &psnap) ||
			    !psnap.bound) {
				spin_unlock_irqrestore(&ps->lock, flags);
				continue;
			}
		}

		now_us = mt7996_woe_now_us();
		due_peer = ferro_wifi_ps_peer_due_us(ctx->kcore, port, now_us,
						     &peer_due_us) &&
			   (!peer_due_us || (s64)(now_us - peer_due_us) >= 0);
		if (!due_peer) {
			spin_unlock_irqrestore(&ps->lock, flags);
			continue;
		}
		if (pg->timing) {
			u64 ready_us = max_t(u64, ktime_to_us(pg->queued_at),
					     pg->work_due_us);
			if (now_us > ready_us)
				ps->queue_us = max_t(u32, ps->queue_us,
						     min_t(u64, now_us - ready_us,
							   U32_MAX));
			pg->timing = false;
		}

		need_hw = psnap.mode_applied == FWK_HW_MODE_IDM_FENCE &&
			  (!psnap.wanted_asleep ||
			   (ctx->last_cfg.flags & FWK_CFG_MLO_PS_BYPASS));
		need_tcf_pend = ps->tcf &&
				psnap.mode_applied == FWK_HW_MODE_TCF_MICRO_DOZE &&
				psnap.wanted_asleep;
		pwcid = pg->wcid;
		pgen = pg->generation;
		ether_addr_copy(pmac, pg->mac);
		spin_unlock_irqrestore(&ps->lock, flags);

		mutex_lock(&ps->io);
		memset(&hw_snap, 0, sizeof(hw_snap));
		if (need_hw)
			mt7996_ps_hw_snapshot(ps->dev, port, pg->phy_idx,
					      pg->mlo, &hw_snap);
		if (need_tcf_pend) {
			int pend_rc = zte_wifi_mld_tcf_pending_gen(pwcid, port, pmac,
								   pgen, &doze_pend);
			if (pend_rc == -ESTALE) {
				hw_snap.tcf_pending_valid = 1;
				hw_snap.tcf_stale = 1;
			} else if (!pend_rc) {
				hw_snap.tcf_pending_valid = 1;
				hw_snap.tcf_pending = doze_pend;
			} else {
				hw_snap.tcf_pending_valid = 2;
			}
		}

		memset(&post, 0, sizeof(post));
		spin_lock_irqsave(&ps->lock, flags);
		if (ps->stopped || pg->drained ||
		    pg->wcid != pwcid || pg->generation != pgen ||
		    !ferro_wifi_ps_peer_snapshot(ctx->kcore, port, &psnap) ||
		    !psnap.bound)
			goto unlock_next;
		if (hw_snap.tcf_pending_valid == 1 && !hw_snap.tcf_stale &&
		    hw_snap.tcf_pending > ps->doze_pending_peak)
			ps->doze_pending_peak = hw_snap.tcf_pending;

		now_us = mt7996_woe_now_us();
		rcu_read_lock();
		sta = mt7996_ps_station(ps, pg, port);
		msta = sta ? (void *)sta->drv_priv : NULL;
		wcid = msta ? &msta->deflink.wcid : NULL;
		mt7996_woe_fill_sta_snap_rcu(ps->dev, NULL, sta, msta,
					     ferro_wifi_ser_epoch(ctx->kcore),
					     &sta_snap);
		if (sta) {
			u32 depth = ieee80211_sta_ps_backlog(sta);

			hw_snap.txq_backlog = depth;
			if (depth > ps->peak)
				ps->peak = depth;
		}

		/* Check adaptive PS_HOLD timeout first (40ms -> 80ms -> 160ms). */
		made_progress = true;
		if (psnap.ps_hold_active) {
			ferro_wifi_ps_on_hold_timeout(ctx->kcore, port, now_us,
						      &sta_snap, &act);
			mt7996_woe_record_ps_due_locked(pg, &act, false);
			mt7996_woe_apply_ps_action_locked(ps, msta, wcid,
							  now_us, &act, &post);
		}

		ferro_wifi_ps_tick_worker(ctx->kcore, port, now_us, &sta_snap,
					  &hw_snap, &act);
		mt7996_woe_record_ps_due_locked(pg, &act, true);

		if (!pg->work_pending)
			pg->timing = false;
		if (act.reason_code == FWK_REASON_WAKE_DRAIN_WAIT)
			ps->deferred++;
		else if (act.reason_code == FWK_REASON_WAKE_DRAIN_COMPLETE)
			ps->clears++;
		else if (act.reason_code == FWK_REASON_WAKE_DRAIN_TIMEOUT)
			ps->expired++;
		else if (act.reason_code == FWK_REASON_IDM_ESCALATE_PENDING)
			ps->doze_fuse_pending++;
		else if (act.reason_code == FWK_REASON_IDM_ESCALATE_EXPIRE)
			ps->doze_expire++;
		else if (act.reason_code == FWK_REASON_REVOKED_ESTALE)
			ps->stale++;

		mt7996_woe_apply_ps_action_locked(ps, msta, wcid, now_us, &act,
						  &post);
		if (act.op == FWK_PS_OP_REVOKE) {
			mt7996_woe_ps_release_host_fence_locked(ps, port, msta,
								wcid, &post);
			pg->generation = 0;
			pg->drained = false;
		}
		spin_unlock_irqrestore(&ps->lock, flags);
		mt7996_woe_ps_post_unlocked(ps->dev, &post);
		rcu_read_unlock();

		if (!act.eram_write_needed) {
			mutex_unlock(&ps->io);
			continue;
		}

		/* Execute NPU hardware ERAM / WOESCH write under ps->io outside ps->lock. */
		begin = ktime_get();
		if (act.op == FWK_PS_OP_SET_TCF_PACE) {
			ret = zte_wifi_mld_tcf_doze_rate_gen(pwcid, port, pmac,
							     pgen, act.tcf_fill,
							     act.tcf_cap);
			if (ret == -EOPNOTSUPP) {
				/* Immediate fallback to IDM fence if hardware declines TCF pace. */
				act.op = FWK_PS_OP_SET_IDM_FENCE;
				ret = zte_wifi_mld_ps_set_gen(pwcid, port, pmac,
							      true, pgen);
			}
		} else if (act.op == FWK_PS_OP_SET_IDM_FENCE) {
			ret = zte_wifi_mld_ps_set_gen(pwcid, port, pmac, true, pgen);
		} else if (act.op == FWK_PS_OP_SET_DIRECT) {
			ret = zte_wifi_mld_ps_set_gen(pwcid, port, pmac, false, pgen);
		} else {
			ret = 0;
		}

		{
			struct fwk_peer_debug_snap after_snap = {};
			struct mt7996_woe_ps_post cpost = {};

			spin_lock_irqsave(&ps->lock, flags);
			mt7996_ps_elapsed(begin, &ps->apply_us);
			if (ps->stopped || pg->drained ||
			    pg->wcid != pwcid || pg->generation != pgen)
				goto unlock_next;

			now_us = mt7996_woe_now_us();
			rcu_read_lock();
			sta = mt7996_ps_station(ps, pg, port);
			msta = sta ? (void *)sta->drv_priv : NULL;
			wcid = msta ? &msta->deflink.wcid
				    : mt76_wcid_ptr(ps->dev, pwcid);
			ferro_wifi_ps_commit_op(
				ctx->kcore, port, act.op,
				!!(act.action_flags & FWK_ACT_SINGLE_5G_HOLD_PACING),
				ret, now_us, &commit_act);
			mt7996_woe_record_ps_due_locked(pg, &commit_act, true);
			if (!ret &&
			    (commit_act.action_flags & FWK_ACT_SCHEDULE_WORK) &&
			    (!commit_act.next_due_us ||
			     (s64)(commit_act.next_due_us - now_us) <= 0)) {
				pg->queued_at = ktime_get();
				pg->timing = true;
			}
			if (!ret) {
				ps->updates++;
				if (act.op == FWK_PS_OP_SET_TCF_PACE)
					ps->doze_enter++;
				else if (act.op == FWK_PS_OP_SET_DIRECT &&
					 psnap.mode_applied ==
						 FWK_HW_MODE_TCF_MICRO_DOZE)
					ps->doze_wake++;
			} else if (ret == -ESTALE) {
				ps->stale++;
			} else if (ret == -ENODEV) {
				ps->nodev++;
			} else if (ret != -EAGAIN ||
				   !(commit_act.action_flags &
				     FWK_ACT_SCHEDULE_WORK) ||
				   (commit_act.next_due_us > now_us &&
				    (commit_act.next_due_us - now_us) >=
					    250000ULL)) {
				ps->errors++;
			}
			mt7996_woe_apply_ps_action_locked(ps, msta, wcid,
							  now_us, &commit_act,
							  &cpost);
			if (!ferro_wifi_ps_peer_snapshot(ctx->kcore, port,
							 &after_snap) ||
			    !after_snap.bound) {
				mt7996_woe_ps_release_host_fence_locked(
					ps, port, msta, wcid, &cpost);
				pg->generation = 0;
				pg->drained = false;
			}
			spin_unlock_irqrestore(&ps->lock, flags);
			mt7996_woe_ps_post_unlocked(ps->dev, &cpost);
			rcu_read_unlock();
			mutex_unlock(&ps->io);
			continue;
		}
unlock_next:
		spin_unlock_irqrestore(&ps->lock, flags);
		mutex_unlock(&ps->io);
	}
	if (!made_progress) {
		unsigned long flags;

		spin_lock_irqsave(&ps->lock, flags);
		ps->empty_scan = true;
		spin_unlock_irqrestore(&ps->lock, flags);
	}
	mt7996_ps_reschedule(ps);
}

static void mt7996_woe_ps_init(struct mt7996_woe_ps *ps, struct mt7996_dev *dev)
{
	ps->dev = dev;
	spin_lock_init(&ps->lock);
	mutex_init(&ps->io);
	INIT_WORK(&ps->work, mt7996_woe_ps_work);
	hrtimer_setup(&ps->timer, mt7996_woe_ps_timer_cb, CLOCK_MONOTONIC,
		      HRTIMER_MODE_REL_SOFT);
}

static void mt7996_woe_ps_stop(struct mt7996_woe_ps *ps, u32 new_ser_epoch)
{
	struct mt7996_zte_woe_ctx *ctx =
		container_of(ps, struct mt7996_zte_woe_ctx, ps);
	unsigned long flags;
	unsigned int i;

	spin_lock_irqsave(&ps->lock, flags);
	ps->stopped = true;
	ps->empty_scan = false;
	ps->timer_due_us = 0;
	for (i = 0; i < FWK_MAX_PEERS; i++) {
		ps->peers[i].work_pending = false;
		ps->peers[i].work_due_us = 0;
		ps->peers[i].hold_due_us = 0;
	}
	if (ctx->kcore)
		ferro_wifi_ps_stop_for_ser(ctx->kcore, new_ser_epoch);
	spin_unlock_irqrestore(&ps->lock, flags);
	hrtimer_cancel(&ps->timer);
	cancel_work_sync(&ps->work);
}

static void mt7996_woe_ps_resume(struct mt7996_woe_ps *ps, u32 new_ser_epoch)
{
	struct mt7996_zte_woe_ctx *ctx =
		container_of(ps, struct mt7996_zte_woe_ctx, ps);
	unsigned long flags;
	unsigned int i;
	u64 now_us;

	spin_lock_irqsave(&ps->lock, flags);
	ps->stopped = false;
	ps->empty_scan = false;
	now_us = mt7996_woe_now_us();
	for (i = 0; i < FWK_MAX_PEERS; i++) {
		struct mt7996_woe_ps_peer_glue *pg = &ps->peers[i];

		pg->work_pending = false;
		pg->work_due_us = 0;
		pg->hold_due_us = 0;
		pg->timing = false;
		WRITE_ONCE(pg->rx_pm_ts_us[0], 0);
		WRITE_ONCE(pg->rx_pm_ts_us[1], 0);
		WRITE_ONCE(pg->mcu_ps_ts_us[0], 0);
		WRITE_ONCE(pg->mcu_ps_ts_us[1], 0);
	}
	if (ctx->kcore) {
		mt7996_woe_sync_bypass_if_stale_locked(ctx);
		ferro_wifi_ps_resume_after_ser(ctx->kcore, new_ser_epoch,
					       now_us);
		for (i = 0; i < FWK_MAX_PEERS; i++) {
			struct mt7996_woe_ps_peer_glue *pg = &ps->peers[i];
			struct fwk_peer_debug_snap psnap = {};

			if (pg->drained)
				continue;
			if (ferro_wifi_ps_peer_snapshot(ctx->kcore,
							MT7996_PS_BASE + i,
							&psnap) &&
			    psnap.bound &&
			    psnap.mode_applied != FWK_HW_MODE_DIRECT) {
				pg->work_pending = true;
				pg->work_due_us = now_us;
				pg->queued_at = ktime_get();
				pg->timing = true;
			}
		}
	}
	spin_unlock_irqrestore(&ps->lock, flags);
	mt7996_ps_reschedule(ps);
}

static void mt7996_ps_retired(struct mt7996_woe_ps *ps, u8 port, int error,
			      struct mt7996_woe_ps_post *post)
{
	struct mt7996_zte_woe_ctx *ctx =
		container_of(ps, struct mt7996_zte_woe_ctx, ps);
	struct mt7996_woe_ps_peer_glue *pg = &ps->peers[port - MT7996_PS_BASE];

	mt7996_woe_ps_release_host_fence_locked(ps, port, NULL, NULL, post);
	if (ctx->kcore)
		ferro_wifi_ps_mark_revoked(ctx->kcore, port);
	pg->drained = true;
	pg->rearm = mt7996_mlo_transient(error) && pg->rearms < MT7996_MLO_REARMS;
	if (pg->mlo && pg->rearm) {
		struct ieee80211_sta *sta;
		struct mt7996_sta *msta;

		sta = mt7996_ps_station(ps, pg, port);
		msta = sta ? (void *)sta->drv_priv : NULL;
		if (sta && sta->mlo) {
			u16 direct_wcid = READ_ONCE(msta->woe_direct_wcid) ?:
					  msta->deflink.wcid.idx;

			if (direct_wcid == pg->wcid &&
			    msta->woe_setup_wcid == msta->deflink.wcid.idx &&
			    msta->woe_mlo_rearms == pg->rearms) {
				mt7996_mlo_retry_later(ps, msta);
				return;
			}
		}
		pg->rearm = false;
	}
	mt7996_woe_ps_schedule_locked(ps, mt7996_woe_now_us(), 0);
}

static void mt7996_woe_mld_retired(void *priv, u16 wcid, u8 port,
				   u32 generation, int error)
{
	struct mt7996_woe_band *band = priv;
	struct mt7996_woe_ps *ps = &band->parent->ps;
	struct mt7996_woe_ps_peer_glue *pg;
	unsigned long flags;

	if (port < MT7996_PS_BASE || port >= MT7996_PS_END)
		return;
	pg = &ps->peers[port - MT7996_PS_BASE];
	rcu_read_lock();
	spin_lock_irqsave(&ps->lock, flags);
	if (!ps->stopped && !pg->drained && generation &&
	    pg->generation == generation && pg->wcid == wcid)
		mt7996_ps_retired(ps, port, error, NULL);
	spin_unlock_irqrestore(&ps->lock, flags);
	rcu_read_unlock();
}

static void mt7996_woe_ps_owner(struct mt7996_zte_woe_ctx *ctx,
				struct mt7996_sta_link *link,
				const u8 *mac, u8 port, bool bind)
{
	struct mt7996_woe_ps *ps;
	struct mt7996_woe_ps_peer_glue *pg;
	struct mt7996_woe_ps_post post = {};
	struct fwk_config live_cfg;
	unsigned long flags;
	u64 now_us;

	if (!ctx || !ctx->kcore || port < MT7996_PS_BASE || port >= MT7996_PS_END)
		return;

	ps = &ctx->ps;
	pg = &ps->peers[port - MT7996_PS_BASE];
	if (bind)
		mt7996_woe_build_cfg(ctx, &live_cfg);
	mutex_lock(&ps->io);
	rcu_read_lock();
	spin_lock_irqsave(&ps->lock, flags);
	now_us = mt7996_woe_now_us();

	if (link->wcid.idx < MT7996_ZTE_WOE_WTBL_MAX) {
		WRITE_ONCE(link->woe_retry, false);
		__clear_bit(link->wcid.idx, ps->retry_wait);
	}

	if (bind && !ps->stopped && READ_ONCE(ctx->active)) {
		struct ieee80211_sta *sta = wcid_to_sta(&link->wcid);
		struct mt7996_sta *msta = link->sta;
		struct fwk_peer_debug_snap old_snap = {};
		u32 gen = 0;
		u16 old_wcid = pg->wcid;
		u16 direct_wcid = (msta && READ_ONCE(msta->woe_direct_wcid)) ?
				  READ_ONCE(msta->woe_direct_wcid) :
				  link->wcid.idx;
		u8 direct_band = (msta && READ_ONCE(msta->woe_direct_wcid)) ?
				 READ_ONCE(msta->woe_direct_band) :
				 link->wcid.phy_idx;
		u8 old_mac[ETH_ALEN];
		bool had_old;
		bool old_bound = false;
		int status;

		mt7996_woe_sync_cfg_locked(ctx, &live_cfg);
		ether_addr_copy(old_mac, pg->mac);
		had_old = ferro_wifi_ps_peer_snapshot(ctx->kcore, port, &old_snap);
		old_bound = had_old && old_snap.bound;
		if (had_old && (old_snap.bound || old_snap.revoked) &&
		    (pg->wcid != direct_wcid || !ether_addr_equal(pg->mac, mac))) {
			mt7996_woe_ps_release_host_fence_locked(ps, port, NULL,
								NULL, &post);
			wiphy_work_queue(mt76_hw(ps->dev)->wiphy,
					 &ps->dev->woe_rekey_work);
		}

		pg->wcid = direct_wcid;
		pg->phy_idx = direct_band;
		ether_addr_copy(pg->mac, mac);
		pg->mlo = sta && sta->mlo;
		pg->drained = false;
		pg->rearm = false;
		pg->timing = false;
		pg->work_pending = false;
		pg->need_txq_sched = false;
		pg->work_due_us = 0;
		pg->hold_due_us = 0;
		pg->rearms = pg->mlo ? link->sta->woe_mlo_rearms : 0;
		WRITE_ONCE(pg->rx_pm_ts_us[0], 0);
		WRITE_ONCE(pg->rx_pm_ts_us[1], 0);
		WRITE_ONCE(pg->mcu_ps_ts_us[0], 0);
		WRITE_ONCE(pg->mcu_ps_ts_us[1], 0);

		status = zte_wifi_mld_generation(pg->wcid, port, mac, &gen);
		pg->generation = gen;
		if (!status) {
			u8 latched = READ_ONCE(pg->latched_start_fenced);
			bool start_fenced = latched ? (latched == 2U)
						    : (pg->mlo &&
						       !READ_ONCE(zte_mlo_ps_bypass));
			struct fwk_sta_snap snap;
			struct fwk_ps_action act;

			WRITE_ONCE(pg->latched_start_fenced, 0U);
			ferro_wifi_ps_bind_peer(ctx->kcore, port, pg->wcid,
						pg->phy_idx, mac, pg->mlo, gen,
						start_fenced, now_us);
			mt7996_woe_fill_sta_snap_rcu(ps->dev, NULL, sta,
						     link->sta,
						     ferro_wifi_ser_epoch(ctx->kcore),
						     &snap);
			ferro_wifi_ps_on_event(ctx->kcore, port,
					       test_bit(MT_WCID_FLAG_PS, &link->wcid.flags),
					       now_us, &snap, &act);
			mt7996_woe_record_ps_due_locked(pg, &act, false);
			mt7996_woe_apply_ps_action_locked(ps, link->sta,
							  &link->wcid, now_us,
							  &act, &post);
		} else {
			WRITE_ONCE(pg->latched_start_fenced, 0U);
			if (old_bound)
				ferro_wifi_ps_unbind_peer(ctx->kcore, port,
							  old_wcid, old_mac);
			if (status == -EINPROGRESS) {
				mt7996_woe_ps_release_host_fence_locked(
					ps, port, link->sta, &link->wcid,
					&post);
				pg->generation = 0;
				pg->drained = false;
			} else if (gen) {
				mt7996_ps_retired(ps, port, status, &post);
			} else {
				mt7996_woe_ps_release_host_fence_locked(
					ps, port, link->sta, &link->wcid,
					&post);
				ferro_wifi_ps_mark_revoked(ctx->kcore, port);
				wiphy_work_queue(mt76_hw(ps->dev)->wiphy,
						 &ps->dev->woe_rekey_work);
			}
		}
	} else if (!bind &&
		   pg->wcid == ((link->sta && READ_ONCE(link->sta->woe_direct_wcid)) ?
				READ_ONCE(link->sta->woe_direct_wcid) :
				link->wcid.idx) &&
		   ether_addr_equal(pg->mac, mac)) {
		WRITE_ONCE(pg->latched_start_fenced, 0U);
		mt7996_woe_ps_release_host_fence_locked(ps, port, link->sta,
							&link->wcid, &post);
		ferro_wifi_ps_unbind_peer(ctx->kcore, port, pg->wcid, mac);
		pg->generation = 0;
		pg->drained = false;
	} else if (!bind) {
		WRITE_ONCE(pg->latched_start_fenced, 0U);
		mt7996_woe_ps_release_host_fence_locked(ps, 0, link->sta,
							&link->wcid, &post);
	}

	spin_unlock_irqrestore(&ps->lock, flags);
	mt7996_woe_ps_post_unlocked(ps->dev, &post);
	rcu_read_unlock();
	mutex_unlock(&ps->io);
}

/* -------------------------------------------------------------------------
 * Exported PS / RX-PM / PS_SYNC / r16 Loss / MLO Link Select Hooks
 * ------------------------------------------------------------------------- */
static struct mt7996_sta_link *
mt7996_woe_resolve_setup_link(struct mt7996_dev *dev,
			      struct mt7996_sta_link *link,
			      bool *is_sec_out)
{
	*is_sec_out = false;
	if (!link || !link->sta)
		return link;
	if (link != &link->sta->deflink) {
		struct mt7996_sta *msta = link->sta;
		u8 sec_id = READ_ONCE(msta->seclink_id);
		struct mt7996_sta_link *def = &msta->deflink;

		if (sec_id >= IEEE80211_MLD_MAX_NUM_LINKS ||
		    mt7996_sta_link(msta, sec_id) != link)
			return NULL;
		if (def->wcid.idx >= MT7996_ZTE_WOE_WTBL_MAX ||
		    !def->wcid.link_valid ||
		    mt76_wcid_ptr(dev, def->wcid.idx) != &def->wcid)
			return NULL;
		*is_sec_out = true;
		return def;
	}
	return link;
}

void mt7996_zte_woe_ps_loss_pair(struct mt7996_dev *dev,
				 struct mt7996_sta_link *link,
				 u32 hw_free, u32 host_free, u32 r16_headers)
{
	struct mt7996_zte_woe_ctx *ctx;
	struct mt7996_sta *msta;
	struct mt7996_woe_ps *ps;
	struct fwk_ps_action act;
	unsigned long flags;
	u64 now_us;
	u8 port;

	if (!dev || !link || !r16_headers)
		return;

	rcu_read_lock();
	if (link->wcid.idx >= MT7996_ZTE_WOE_WTBL_MAX || !link->wcid.sta ||
	    link->wcid.sta_disabled ||
	    rcu_access_pointer(dev->mt76.wcid[link->wcid.idx]) != &link->wcid)
		goto out;

	ctx = READ_ONCE(dev->mt76.woe);
	msta = link->sta;
	if (!ctx || !ctx->kcore || !READ_ONCE(ctx->active) ||
	    READ_ONCE(ctx->ser_in_progress) || !msta) {
		/* Non-WOE fallback: arm PS_HOLD only when zte_woe_r16_ps_hold is opted in. */
		if (READ_ONCE(zte_woe_r16_ps_hold) && (hw_free || host_free) &&
		    READ_ONCE(mt76_wcid_primary(&link->wcid)->tx_inflight_limit))
			mt76_wcid_ps_hold_set(&dev->mt76, &link->wcid,
					      msecs_to_jiffies(40U));
		goto out;
	}

	port = READ_ONCE(msta->deflink.woe_vport);
	if (port < MT7996_PS_BASE || port >= MT7996_PS_END) {
		if (READ_ONCE(zte_woe_r16_ps_hold) && (hw_free || host_free) &&
		    READ_ONCE(mt76_wcid_primary(&link->wcid)->tx_inflight_limit))
			mt76_wcid_ps_hold_set(&dev->mt76, &link->wcid,
					      msecs_to_jiffies(40U));
		goto out;
	}

	{
		struct mt7996_woe_ps_post post = {};

		ps = &ctx->ps;
		spin_lock_irqsave(&ps->lock, flags);
		if (!ps->stopped) {
			mt7996_woe_sync_bypass_if_stale_locked(ctx);
			now_us = mt7996_woe_now_us();
			ferro_wifi_ps_on_r16_loss(ctx->kcore, port, now_us, hw_free,
						  host_free, r16_headers, &act);
			mt7996_woe_record_ps_due_locked(
				&ps->peers[port - MT7996_PS_BASE], &act, false);
			if (act.reason_code == FWK_REASON_IDM_ESCALATE_R16)
				ps->doze_fuse_r16++;
			else if (act.reason_code == FWK_REASON_IDM_FENCE_SLEEP) {
				WRITE_ONCE(msta->deflink.woe_rx_pm, FWK_RX_PM_NULL_SLEEP);
				WRITE_ONCE(ps->peers[port - MT7996_PS_BASE].rx_pm_ts_us[0],
					   now_us ?: 1ULL);
				ps->mcu++;
				ps->peers[port - MT7996_PS_BASE].queued_at = ktime_get();
				ps->peers[port - MT7996_PS_BASE].timing = true;
			}
			mt7996_woe_apply_ps_action_locked(ps, msta,
							  &msta->deflink.wcid,
							  now_us, &act, &post);
		}
		spin_unlock_irqrestore(&ps->lock, flags);
		mt7996_woe_ps_post_unlocked(dev, &post);
	}
out:
	rcu_read_unlock();
}

void mt7996_zte_woe_ps_loss(struct mt7996_dev *dev, struct mt7996_sta_link *link)
{
	mt7996_zte_woe_ps_loss_pair(dev, link, 1U, 0U, 1U);
}

bool mt7996_zte_woe_rx_pm_event(struct mt7996_dev *dev,
				struct mt7996_sta_link *link, u8 pm,
				u64 obs_ts_us)
{
	struct mt7996_zte_woe_ctx *ctx;
	struct mt7996_sta_link *def;
	struct mt7996_woe_ps *ps;
	struct fwk_peer_debug_snap psnap;
	struct fwk_sta_snap snap;
	struct fwk_ps_action act;
	unsigned long flags;
	bool is_sec = false, caller_handle = true;
	bool rx_pm_fence = READ_ONCE(zte_woe_rx_pm_fence);
	u8 port;

	if (!dev || !link)
		return false;

	rcu_read_lock();
	if (link->wcid.idx >= MT7996_ZTE_WOE_WTBL_MAX || !link->wcid.sta ||
	    link->wcid.sta_disabled ||
	    rcu_access_pointer(dev->mt76.wcid[link->wcid.idx]) != &link->wcid ||
	    !link->sta) {
		caller_handle = false;
		goto out;
	}

	ctx = READ_ONCE(dev->mt76.woe);
	if (!ctx || !ctx->kcore || !READ_ONCE(ctx->active))
		goto out;

	/* Under active WOE RRO 3.1, unbound or SER-transitional links have no
	 * Rust 120ms TTL or clean-TX-ACK self-heal; never let mac.c latch
	 * link->woe_rx_pm >= 2 (pm == 2 or Null pm == 3) via caller_handle,
	 * because uplink QoS-Data PM=0 bypasses mac_fill_rx under HW RRO 3.1.
	 * Bound Rust peers still fence pm == 3 under ps->lock below.
	 */
	if (pm >= FWK_RX_PM_SLEEP &&
	    (!rx_pm_fence || READ_ONCE(zte_mlo_ps_bypass)))
		caller_handle = false;
	if (READ_ONCE(ctx->ser_in_progress))
		goto out;

	def = mt7996_woe_resolve_setup_link(dev, link, &is_sec);
	if (!def)
		goto out;
	port = READ_ONCE(def->woe_vport);
	if (port < MT7996_PS_BASE || port >= MT7996_PS_END)
		goto out;

	{
		struct mt7996_woe_ps_post post = {};

		ps = &ctx->ps;
		spin_lock_irqsave(&ps->lock, flags);
		mt7996_woe_sync_bypass_if_stale_locked(ctx);
		if (!ps->stopped && READ_ONCE(def->woe_vport) == port &&
		    ferro_wifi_ps_peer_snapshot(ctx->kcore, port, &psnap) &&
		    psnap.bound) {
			u64 now_us = mt7996_woe_now_us();
			struct ieee80211_sta *sta = wcid_to_sta(&def->wcid);
			u32 clr_bit = is_sec ? FWK_ACT_CLEAR_SEC_RX_PM
					     : FWK_ACT_CLEAR_DEF_RX_PM;
			bool bypass = READ_ONCE(zte_mlo_ps_bypass) ||
				      (ctx->last_cfg.flags & FWK_CFG_MLO_PS_BYPASS);
			bool twt_sleep = (pm >= FWK_RX_PM_SLEEP) &&
					 (READ_ONCE(link->twt.flowid_mask) ||
					  READ_ONCE(link->twt.btwt_mask));
			bool fence_active = !bypass && rx_pm_fence &&
					    (ctx->last_cfg.flags & FWK_CFG_RX_PM_SLEEP_FENCE);

			/* Bound WOE peer is owned exclusively by Rust under ps->lock;
			 * return false so mac.c performs no unlocked woe_rx_pm write
			 * or mt7996_mac_sta_ps_update() clobber.
			 */
			caller_handle = false;
			mt7996_woe_fill_sta_snap_rcu(dev, NULL, sta, def->sta,
						     ferro_wifi_ser_epoch(ctx->kcore),
						     &snap);
			ferro_wifi_ps_on_rx_pm(ctx->kcore, port, is_sec, pm, obs_ts_us,
					       now_us, &snap, &act);
			mt7996_woe_record_ps_due_locked(
				&ps->peers[port - MT7996_PS_BASE], &act, false);
			if (act.reason_code != FWK_REASON_STALE_RX_PM_IGNORED) {
				if (pm == 1 &&
				    test_bit(MT_WCID_FLAG_PS_HOLD,
					     &mt76_wcid_primary(&def->wcid)->flags))
					act.action_flags |=
						FWK_ACT_CLEAR_PS_HOLD |
						FWK_ACT_TXQ_SCHEDULE;
				if (!twt_sleep &&
				    !(pm >= FWK_RX_PM_SLEEP && bypass) &&
				    !(pm == FWK_RX_PM_SLEEP && !fence_active) &&
				    !(act.action_flags & clr_bit)) {
					WRITE_ONCE(link->woe_rx_pm, pm);
					WRITE_ONCE(ps->peers[port - MT7996_PS_BASE].rx_pm_ts_us[is_sec],
						   bypass ? 0ULL : (obs_ts_us ?: 1ULL));
				}
				if (act.action_flags & FWK_ACT_SCHEDULE_WORK) {
					ps->mcu++;
					if (!act.next_due_us ||
					    (s64)(act.next_due_us - now_us) <= 0) {
						ps->peers[port - MT7996_PS_BASE].queued_at = ktime_get();
						ps->peers[port - MT7996_PS_BASE].timing = true;
					}
				}
				mt7996_woe_apply_ps_action_locked(ps, def->sta,
								  &def->wcid,
								  now_us, &act,
								  &post);
			}
		}
		spin_unlock_irqrestore(&ps->lock, flags);
		mt7996_woe_ps_post_unlocked(dev, &post);
	}
out:
	rcu_read_unlock();
	return caller_handle;
}

static bool mt7996_woe_mlo_recheck_prepare(struct mt7996_dev *dev,
					   struct mt7996_zte_woe_ctx *ctx,
					   struct mt7996_sta_link *def,
					   struct fwk_sta_snap *snap)
{
	struct mt7996_woe_ps *ps = &ctx->ps;
	u8 port = READ_ONCE(def->woe_vport);
	struct ieee80211_sta *sta;

	if (ps->stopped || !def->sta || !READ_ONCE(def->sta->woe_authorized))
		return false;
	if (!((READ_ONCE(def->woe_retry) &&
	       !time_after(def->woe_retry_due, jiffies)) ||
	      (!port && READ_ONCE(def->sta->woe_recheck) &&
	       !time_after(READ_ONCE(def->sta->woe_recheck_after), jiffies))))
		return false;

	sta = wcid_to_sta(&def->wcid);
	mt7996_woe_fill_sta_snap_rcu(dev, NULL, sta, def->sta,
				     ferro_wifi_ser_epoch(ctx->kcore), snap);
	mt7996_woe_apply_pre_admit_target(snap);
	return true;
}

static void mt7996_woe_mlo_recheck_commit(struct mt7996_dev *dev,
					  struct mt7996_sta_link *def,
					  const struct fwk_mlo_woe_route_eval *ev)
{
	if (ev->state == FWK_MLO_ROUTE_DIRECT_AWAKE)
		wiphy_work_queue(mt76_hw(dev)->wiphy, &dev->woe_rekey_work);
	else
		WRITE_ONCE(def->sta->woe_recheck_after,
			   jiffies + msecs_to_jiffies(MT7996_MLO_RECHECK_MS));
}

bool mt7996_zte_woe_ps_sync_event(struct mt7996_dev *dev,
				  struct mt7996_sta_link *link, bool asleep,
				  u64 sync_ts_us)
{
	struct mt7996_zte_woe_ctx *ctx;
	struct mt7996_sta_link *def;
	struct mt7996_woe_ps *ps;
	struct fwk_peer_debug_snap psnap;
	struct fwk_sta_snap snap;
	struct fwk_ps_action act;
	unsigned long flags;
	bool is_sec = false, woe_owned = false;
	u8 port;

	if (!dev || !link)
		return false;

	rcu_read_lock();
	if (link->wcid.idx >= MT7996_ZTE_WOE_WTBL_MAX || !link->wcid.sta ||
	    link->wcid.sta_disabled ||
	    rcu_access_pointer(dev->mt76.wcid[link->wcid.idx]) != &link->wcid ||
	    !link->sta)
		goto out;

	ctx = READ_ONCE(dev->mt76.woe);
	if (!ctx || !ctx->kcore || !READ_ONCE(ctx->active) ||
	    READ_ONCE(ctx->ser_in_progress))
		goto out;

	def = mt7996_woe_resolve_setup_link(dev, link, &is_sec);
	if (!def)
		goto out;

	{
		struct mt7996_woe_ps_post post = {};
		u64 now_us = mt7996_woe_now_us();

		ps = &ctx->ps;
		spin_lock_irqsave(&ps->lock, flags);
		mt7996_woe_sync_bypass_if_stale_locked(ctx);
		if (mt7996_woe_mlo_recheck_prepare(dev, ctx, def, &snap)) {
			struct fwk_mlo_woe_route_eval ev;

			if (is_sec && snap.has_sec) {
				if (asleep)
					snap.sec.flags |= FWK_LINK_F_MCU_PS;
				else
					snap.sec.flags &= ~FWK_LINK_F_MCU_PS;
			}
			ferro_wifi_mlo_eval_woe_route(ctx->kcore,
						      READ_ONCE(def->woe_vport),
						      &snap, !is_sec && asleep,
						      now_us, &ev);
			mt7996_woe_mlo_recheck_commit(dev, def, &ev);
		}
		port = READ_ONCE(def->woe_vport);
		if (port >= MT7996_PS_BASE && port < MT7996_PS_END && !ps->stopped &&
		    ferro_wifi_ps_peer_snapshot(ctx->kcore, port, &psnap) &&
		    psnap.bound) {
			struct ieee80211_sta *sta = wcid_to_sta(&def->wcid);
			struct mt7996_woe_ps_peer_glue *pg =
				&ps->peers[port - MT7996_PS_BASE];

			u64 eff_ts = sync_ts_us ?: 1ULL;
			u64 prev_mcu_ts = READ_ONCE(pg->mcu_ps_ts_us[is_sec]);

			woe_owned = true;
			if (!prev_mcu_ts || (s64)(eff_ts - prev_mcu_ts) >= 0)
				WRITE_ONCE(pg->mcu_ps_ts_us[is_sec], eff_ts);
			mt7996_woe_fill_sta_snap_rcu(dev, NULL, sta, def->sta,
						     ferro_wifi_ser_epoch(ctx->kcore),
						     &snap);
			ferro_wifi_ps_on_mcu_sync(ctx->kcore, port, is_sec, asleep,
						  sync_ts_us, now_us, &snap, &act);
			mt7996_woe_record_ps_due_locked(pg, &act, false);
			if (act.action_flags & FWK_ACT_SCHEDULE_WORK) {
				ps->mcu++;
				if (!act.next_due_us ||
				    (s64)(act.next_due_us - now_us) <= 0) {
					pg->queued_at = ktime_get();
					pg->timing = true;
				}
			}
			mt7996_woe_apply_ps_action_locked(ps, def->sta,
							  &def->wcid, now_us,
							  &act, &post);
		}
		spin_unlock_irqrestore(&ps->lock, flags);
		mt7996_woe_ps_post_unlocked(dev, &post);
	}
out:
	rcu_read_unlock();
	return woe_owned;
}

void mt7996_zte_woe_ps_event(struct mt7996_dev *dev,
			     struct mt7996_sta_link *link, bool asleep)
{
	struct mt7996_zte_woe_ctx *ctx;
	struct mt7996_sta_link *def;
	struct mt7996_woe_ps *ps;
	struct fwk_peer_debug_snap psnap;
	struct fwk_sta_snap snap;
	struct fwk_ps_action act;
	unsigned long flags;
	bool is_sec = false;
	u8 port;

	if (!dev || !link)
		return;

	rcu_read_lock();
	if (link->wcid.idx >= MT7996_ZTE_WOE_WTBL_MAX || !link->wcid.sta ||
	    link->wcid.sta_disabled ||
	    rcu_access_pointer(dev->mt76.wcid[link->wcid.idx]) != &link->wcid ||
	    !link->sta)
		goto out;

	ctx = READ_ONCE(dev->mt76.woe);
	if (!ctx || !ctx->kcore || !READ_ONCE(ctx->active) ||
	    READ_ONCE(ctx->ser_in_progress))
		goto out;

	def = mt7996_woe_resolve_setup_link(dev, link, &is_sec);
	if (!def)
		goto out;

	{
		struct mt7996_woe_ps_post post = {};
		u64 now_us = mt7996_woe_now_us();

		ps = &ctx->ps;
		spin_lock_irqsave(&ps->lock, flags);
		mt7996_woe_sync_bypass_if_stale_locked(ctx);
		if (mt7996_woe_mlo_recheck_prepare(dev, ctx, def, &snap)) {
			struct fwk_mlo_woe_route_eval ev;

			if (is_sec && snap.has_sec && asleep)
				snap.sec.flags |= FWK_LINK_F_MCU_PS;
			ferro_wifi_mlo_eval_woe_route(ctx->kcore,
						      READ_ONCE(def->woe_vport),
						      &snap, !is_sec && asleep,
						      now_us, &ev);
			mt7996_woe_mlo_recheck_commit(dev, def, &ev);
		}
		port = READ_ONCE(def->woe_vport);
		if (port >= MT7996_PS_BASE && port < MT7996_PS_END && !ps->stopped &&
		    ferro_wifi_ps_peer_snapshot(ctx->kcore, port, &psnap) &&
		    psnap.bound) {
			struct ieee80211_sta *sta = wcid_to_sta(&def->wcid);
			struct mt7996_woe_ps_peer_glue *pg =
				&ps->peers[port - MT7996_PS_BASE];

			mt7996_woe_fill_sta_snap_rcu(dev, NULL, sta, def->sta,
						     ferro_wifi_ser_epoch(ctx->kcore),
						     &snap);
			ferro_wifi_ps_on_event(ctx->kcore, port,
					       !is_sec && asleep, now_us, &snap,
					       &act);
			mt7996_woe_record_ps_due_locked(pg, &act, false);
			if (act.action_flags & FWK_ACT_SCHEDULE_WORK) {
				ps->mcu++;
				if (!act.next_due_us ||
				    (s64)(act.next_due_us - now_us) <= 0) {
					pg->queued_at = ktime_get();
					pg->timing = true;
				}
			}
			mt7996_woe_apply_ps_action_locked(ps, def->sta,
							  &def->wcid, now_us,
							  &act, &post);
		}
		spin_unlock_irqrestore(&ps->lock, flags);
		mt7996_woe_ps_post_unlocked(dev, &post);
	}
out:
	rcu_read_unlock();
}

void mt7996_zte_woe_ps_clean_tx_ack(struct mt7996_dev *dev,
				    struct mt7996_sta_link *link,
				    u64 now_us)
{
	struct mt7996_zte_woe_ctx *ctx;
	struct mt7996_sta_link *def;
	struct mt7996_woe_ps *ps;
	struct fwk_peer_debug_snap psnap;
	struct fwk_sta_snap snap;
	struct fwk_ps_action act;
	unsigned long flags;
	bool is_sec = false;
	u8 port;

	if (!dev || !link)
		return;

	rcu_read_lock();
	if (link->wcid.idx >= MT7996_ZTE_WOE_WTBL_MAX || !link->wcid.sta ||
	    link->wcid.sta_disabled ||
	    rcu_access_pointer(dev->mt76.wcid[link->wcid.idx]) != &link->wcid ||
	    !link->sta)
		goto out;

	ctx = READ_ONCE(dev->mt76.woe);
	if (!ctx || !ctx->kcore || !READ_ONCE(ctx->active) ||
	    READ_ONCE(ctx->ser_in_progress))
		goto out;
	if (READ_ONCE(link->woe_rx_pm) < FWK_RX_PM_SLEEP)
		goto out;

	def = mt7996_woe_resolve_setup_link(dev, link, &is_sec);
	if (!def)
		goto out;
	port = READ_ONCE(def->woe_vport);
	if (port < MT7996_PS_BASE || port >= MT7996_PS_END)
		goto out;

	{
		struct mt7996_woe_ps_post post = {};

		ps = &ctx->ps;
		spin_lock_irqsave(&ps->lock, flags);
		mt7996_woe_sync_bypass_if_stale_locked(ctx);
		if (!ps->stopped && READ_ONCE(def->woe_vport) == port &&
		    ferro_wifi_ps_peer_snapshot(ctx->kcore, port, &psnap) &&
		    psnap.bound) {
			struct ieee80211_sta *sta = wcid_to_sta(&def->wcid);

			mt7996_woe_fill_sta_snap_rcu(dev, NULL, sta, def->sta,
						     ferro_wifi_ser_epoch(ctx->kcore),
						     &snap);
			ferro_wifi_ps_on_clean_tx_ack(ctx->kcore, port, is_sec,
						      now_us, &snap, &act);
			mt7996_woe_record_ps_due_locked(
				&ps->peers[port - MT7996_PS_BASE], &act, false);
			if (act.action_flags & FWK_ACT_SCHEDULE_WORK) {
				ps->mcu++;
				if (!act.next_due_us ||
				    (s64)(act.next_due_us - now_us) <= 0) {
					ps->peers[port - MT7996_PS_BASE].queued_at = ktime_get();
					ps->peers[port - MT7996_PS_BASE].timing = true;
				}
			}
			mt7996_woe_apply_ps_action_locked(ps, def->sta,
							  &def->wcid, now_us,
							  &act, &post);
		}
		spin_unlock_irqrestore(&ps->lock, flags);
		mt7996_woe_ps_post_unlocked(dev, &post);
	}
out:
	rcu_read_unlock();
}

u8 mt7996_zte_woe_select_tx_link(struct mt7996_dev *dev,
				 struct ieee80211_vif *vif,
				 struct ieee80211_sta *sta,
				 struct mt7996_sta *msta, u64 now_us)
{
	struct mt7996_zte_woe_ctx *ctx;
	struct fwk_sta_snap snap;
	struct fwk_mlo_tx_link_decision dec;
	unsigned long flags;
	u8 def_id;

	if (!msta)
		return 0;
	def_id = READ_ONCE(msta->deflink_id);
	if (!dev)
		return def_id;
	ctx = READ_ONCE(dev->mt76.woe);
	if (!ctx || !ctx->kcore)
		return def_id;

	rcu_read_lock();
	mt7996_woe_fill_sta_snap_rcu(dev, vif, sta, msta,
				     ferro_wifi_ser_epoch(ctx->kcore), &snap);
	spin_lock_irqsave(&ctx->mlo_tx_lock, flags);
	ferro_wifi_mlo_select_tx_link(ctx->kcore, msta->deflink.wcid.idx,
				      &snap, now_us, &dec);
	spin_unlock_irqrestore(&ctx->mlo_tx_lock, flags);
	rcu_read_unlock();

	return dec.selected_link_id < IEEE80211_MLD_MAX_NUM_LINKS ?
	       dec.selected_link_id : def_id;
}

/* -------------------------------------------------------------------------
 * Reconcile, Status & Admission Helpers
 * ------------------------------------------------------------------------- */
static void mt7996_mlo_admit(struct mt7996_woe_ps *ps, struct ieee80211_vif *vif,
			     struct ieee80211_sta *sta)
{
	struct mt7996_zte_woe_ctx *ctx =
		container_of(ps, struct mt7996_zte_woe_ctx, ps);
	struct mt7996_sta *msta = (void *)sta->drv_priv;
	struct mt7996_sta_link *link = &msta->deflink;
	unsigned long flags;
	int ret;

	spin_lock_irqsave(&ps->lock, flags);
	if (ps->stopped || !READ_ONCE(msta->woe_authorized) ||
	    !msta->woe_mlo_pending || link->woe_vport)
		goto out;
	if (READ_ONCE(link->woe_retry)) {
		struct fwk_sta_snap snap;
		struct fwk_mlo_woe_route_eval ev;

		if (time_after(link->woe_retry_due, jiffies))
			goto out;
		if (!READ_ONCE(zte_mlo_ps_bypass) && ctx->kcore) {
			rcu_read_lock();
			mt7996_woe_fill_sta_snap_rcu(ps->dev, vif, sta, msta,
						     ferro_wifi_ser_epoch(ctx->kcore),
						     &snap);
			mt7996_woe_apply_pre_admit_target(&snap);
			ferro_wifi_mlo_eval_woe_route(ctx->kcore, 0, &snap,
						      false, mt7996_woe_now_us(),
						      &ev);
			rcu_read_unlock();
			if (ev.state != FWK_MLO_ROUTE_DIRECT_AWAKE)
				goto out;
		}
		msta->woe_mlo_rearms++;
	}
	spin_unlock_irqrestore(&ps->lock, flags);

	WRITE_ONCE(msta->woe_reassess, READ_ONCE(msta->woe_reassess) + 1);
	ret = mt7996_zte_woe_sta_update(ps->dev, vif, sta, true);
	WRITE_ONCE(msta->woe_route_status, ret);

	spin_lock_irqsave(&ps->lock, flags);
	if (!ps->stopped && !link->woe_vport && mt7996_mlo_transient(ret) &&
	    msta->woe_mlo_rearms < MT7996_MLO_REARMS) {
		mt7996_mlo_retry_later(ps, msta);
		goto out;
	}
	msta->woe_mlo_pending = false;
	if (!link->woe_vport) {
		WRITE_ONCE(msta->woe_recheck_after,
			   jiffies + msecs_to_jiffies(MT7996_MLO_RECHECK_MS));
		WRITE_ONCE(msta->woe_recheck,
			   mt7996_mlo_transient(ret) && !ps->stopped);
		WRITE_ONCE(link->woe_retry, false);
		__clear_bit(link->wcid.idx, ps->retry_wait);
	}
out:
	spin_unlock_irqrestore(&ps->lock, flags);
}

void mt7996_zte_woe_reconcile(struct mt7996_dev *dev,
			      struct ieee80211_vif *vif, struct ieee80211_sta *sta)
{
	struct mt7996_zte_woe_ctx *ctx = READ_ONCE(dev->mt76.woe);
	struct mt7996_sta *msta = (void *)sta->drv_priv;
	struct mt7996_sta_link *link = &msta->deflink;
	struct mt7996_woe_ps *ps;
	struct mt7996_woe_ps_peer_glue *pg;
	struct fwk_peer_debug_snap psnap;
	unsigned long flags;
	u8 port = READ_ONCE(link->woe_vport);
	u16 def_idx = link->wcid.idx;
	u16 idx = READ_ONCE(msta->woe_direct_wcid) ?: def_idx;
	bool stale, same, drained = false, rearm = false;
	u32 generation;
	int ret;

	if (!ctx || !ctx->kcore || !READ_ONCE(ctx->active) ||
	    READ_ONCE(ctx->ser_in_progress) || def_idx >= MT7996_ZTE_WOE_WTBL_MAX ||
	    rcu_access_pointer(dev->mt76.wcid[def_idx]) != &link->wcid)
		return;

	ps = &ctx->ps;
	if (!port && sta->mlo) {
		mt7996_mlo_admit(ps, vif, sta);
		return;
	}
	if (port < MT7996_PS_BASE || port >= MT7996_PS_END)
		return;

	pg = &ps->peers[port - MT7996_PS_BASE];
	mutex_lock(&ps->io);
	{
		struct mt7996_woe_ps_post post = {};

		rcu_read_lock();
		spin_lock_irqsave(&ps->lock, flags);
		ferro_wifi_ps_peer_snapshot(ctx->kcore, port, &psnap);
		same = pg->wcid == idx && ether_addr_equal(pg->mac, sta->addr);
		stale = !ps->stopped && (psnap.revoked || (psnap.bound && !same) ||
					 (sta->mlo && READ_ONCE(link->woe_retry)));
		if (stale && same) {
			ret = zte_wifi_mld_generation(idx, port, sta->addr, &generation);
			if (!pg->drained && generation && generation == pg->generation &&
			    ret && ret != -EINPROGRESS)
				mt7996_ps_retired(ps, port, ret, &post);
			if (ret == -EINPROGRESS ||
			    (generation && generation != pg->generation))
				stale = false;
			else if (pg->drained && generation && ret) {
				struct mt7996_sta_link *dlink = link;
				u8 did = READ_ONCE(msta->woe_direct_id);

				if (did < IEEE80211_MLD_MAX_NUM_LINKS &&
				    did != READ_ONCE(msta->deflink_id)) {
					struct mt7996_sta_link *cand =
						mt7996_sta_link(msta, did);

					if (cand && cand->sta == msta)
						dlink = cand;
				}
				drained = true;
				rearm = pg->rearm && pg->rearms == msta->woe_mlo_rearms &&
					!test_bit(MT_WCID_FLAG_PS, &dlink->wcid.flags);
			}
		}
		if (stale && sta->mlo && READ_ONCE(link->woe_retry)) {
			drained = true;
			rearm = true;
			if (time_after(link->woe_retry_due, jiffies))
				stale = false;
		}
		spin_unlock_irqrestore(&ps->lock, flags);
		mt7996_woe_ps_post_unlocked(dev, &post);
		rcu_read_unlock();
	}

	if (!stale) {
		mutex_unlock(&ps->io);
		return;
	}
	ret = drained ? 0 : zte_wltbl_sta_update(idx, port, sta->addr, false);
	if (!ret || ret == -ESTALE) {
		struct mt7996_woe_ps_post post = {};

		rcu_read_lock();
		spin_lock_irqsave(&ps->lock, flags);
		mt7996_woe_ps_release_host_fence_locked(ps, same ? port : 0,
							msta, &link->wcid,
							&post);
		if (same) {
			ferro_wifi_ps_unbind_peer(ctx->kcore, port, idx, sta->addr);
			pg->generation = 0;
			pg->drained = false;
		}
		WRITE_ONCE(link->woe_vport, 0);
		smp_wmb();
		WRITE_ONCE(msta->woe_direct_id, FWK_LINK_UNSPECIFIED);
		WRITE_ONCE(msta->woe_direct_band, 0);
		WRITE_ONCE(msta->woe_direct_wcid, 0);
		ps->reaped++;
		spin_unlock_irqrestore(&ps->lock, flags);
		mt7996_woe_ps_post_unlocked(dev, &post);
		rcu_read_unlock();
	}
	mutex_unlock(&ps->io);
	if (READ_ONCE(link->woe_vport))
		return;

	mt7996_zte_woe_del_ta_aliases(ctx, sta->addr);
	if (sta->mlo && READ_ONCE(link->woe_retry)) {
		msta->woe_mlo_pending = msta->vif == (void *)vif->drv_priv &&
			msta->woe_link_gen == msta->vif->woe_link_gen &&
			msta->woe_setup_wcid == def_idx && msta->woe_setup_id == msta->deflink_id &&
			READ_ONCE(msta->woe_authorized) && link->woe_ptk_ready &&
			link->woe_mld_secure && !link->wcid.hw_key_idx;
		if (msta->woe_mlo_pending)
			mt7996_mlo_admit(ps, vif, sta);
		else
			WRITE_ONCE(link->woe_retry, false);
		return;
	}

	if (!sta->mlo && msta->woe_rekey_allowed) {
		struct mt7996_vif *mvif = (void *)vif->drv_priv;
		struct mt7996_vif_link *vl;
		struct ieee80211_bss_conf *conf;
		u8 id = msta->deflink_id;

		msta->woe_rekey_allowed = false;
		if ((drained && !rearm) || msta->woe_rearm_tried || msta->vif != mvif ||
		    id >= IEEE80211_MLD_MAX_NUM_LINKS ||
		    (ieee80211_vif_is_mld(vif) ?
		     (sta->valid_links != BIT(id) ||
		      !(vif->active_links & vif->valid_links & BIT(id))) :
		     (id != 0 || sta->valid_links || vif->valid_links)))
			return;
		msta->woe_rearm_tried = true;
		mutex_lock(&dev->mt76.mutex);
		vl = mt7996_vif_link(dev, vif, id);
		conf = link_conf_dereference_protected(vif, id);
		if (vl && conf && conf->enable_beacon && !conf->csa_active &&
		    conf->bssid && is_valid_ether_addr(msta->woe_auth_bssid) &&
		    ether_addr_equal(conf->bssid, msta->woe_auth_bssid) &&
		    vl->mt76.idx == msta->woe_auth_bss &&
		    vl->mt76.band_idx == link->wcid.phy_idx) {
			msta->woe_link_gen = mvif->woe_link_gen;
			msta->woe_rekey_allowed = true;
		}
		mutex_unlock(&dev->mt76.mutex);
	}
}

const char *mt7996_zte_woe_status(struct mt7996_dev *dev, struct ieee80211_sta *sta,
				   u8 *id, u16 *wcid)
{
	struct mt7996_zte_woe_ctx *ctx = READ_ONCE(dev->mt76.woe);
	struct mt7996_sta *msta = (void *)sta->drv_priv;
	struct mt7996_sta_link *link = &msta->deflink;
	struct fwk_peer_debug_snap psnap;
	const char *why = "stale";
	unsigned long flags;
	u8 port;

	*id = 0xff;
	*wcid = 0xffff;
	if (!ctx || !ctx->kcore || !READ_ONCE(ctx->active) ||
	    READ_ONCE(ctx->ser_in_progress))
		return "disabled";
	if (!sta->mlo)
		return "none";
	if (!READ_ONCE(msta->woe_authorized) || !READ_ONCE(link->woe_ptk_ready) ||
	    !READ_ONCE(link->woe_mld_secure))
		return "wait_key";

	spin_lock_irqsave(&ctx->ps.lock, flags);
	port = smp_load_acquire(&link->woe_vport);
	if (!port) {
		if (READ_ONCE(msta->woe_route_status) == -ENOSPC)
			why = "wait_slot";
		else if (READ_ONCE(link->woe_retry) || READ_ONCE(msta->woe_recheck))
			why = "retry";
		else
			why = "wait_link";
		goto out;
	}
	if (port < MT7996_PS_BASE || port >= MT7996_PS_END)
		goto out;
	{
		u16 expected_wcid = READ_ONCE(msta->woe_direct_wcid) ?: link->wcid.idx;
		u8 direct_id = READ_ONCE(msta->woe_direct_wcid) ?
			       READ_ONCE(msta->woe_direct_id) : link->wcid.link_id;

		if (!ferro_wifi_ps_peer_snapshot(ctx->kcore, port, &psnap) ||
		    !psnap.bound || ctx->ps.stopped || !psnap.mlo ||
		    psnap.wcid != expected_wcid ||
		    mt7996_ps_station(&ctx->ps, &ctx->ps.peers[port - MT7996_PS_BASE], port) != sta)
			goto out;

		if (!READ_ONCE(zte_mlo_ps_bypass) && psnap.wanted_asleep) {
			why = (psnap.mode_applied == FWK_HW_MODE_TCF_MICRO_DOZE ||
			       psnap.mode_applied == FWK_HW_MODE_TCF_PACE_5G_HOLD) ?
			      "tcf_doze" : "ps";
			goto out;
		}
		*id = direct_id;
		*wcid = psnap.wcid;
		why = (psnap.mode_applied == FWK_HW_MODE_IDM_FENCE) ? "drain" : "eligible";
	}
out:
	spin_unlock_irqrestore(&ctx->ps.lock, flags);
	return why;
}

/* -------------------------------------------------------------------------
 * Kernel 428 WOE `wifi_ops` & `mt76_zte_woe_ops` Callbacks
 * ------------------------------------------------------------------------- */
static struct mt7996_woe_band *
mt7996_woe_band_by_txq(struct mt7996_zte_woe_ctx *ctx, struct mt76_queue *q)
{
	u32 i;

	if (!ctx || !READ_ONCE(ctx->active))
		return NULL;
	for (i = 0; i < ZTE_WOE_MAX_PORTS; i++) {
		if (ctx->bands[i].configured && ctx->bands[i].tx_q == q)
			return &ctx->bands[i];
	}
	return NULL;
}

static struct mt7996_woe_band *
mt7996_woe_band_by_txq_any(struct mt7996_zte_woe_ctx *ctx, struct mt76_queue *q)
{
	u32 i;

	if (!ctx)
		return NULL;
	for (i = 0; i < ZTE_WOE_MAX_PORTS; i++) {
		if (ctx->bands[i].configured && ctx->bands[i].tx_q == q)
			return &ctx->bands[i];
	}
	return NULL;
}

static u32 mt7996_woe_cb_read_hw_didx(void *priv, u32 woe_id)
{
	struct mt7996_woe_band *b = priv;

	(void)woe_id;
	return (b->tx_q && b->tx_q->regs) ? readl(&b->tx_q->regs->dma_idx) : 0;
}

static void mt7996_woe_cb_notify_tx_dmad_wr(void *priv, u32 woe_id, u32 wr_idx)
{
	struct mt7996_woe_band *b = priv;

	(void)woe_id;
	if (b->tx_q && b->tx_q->regs)
		writel(wr_idx, &b->tx_q->regs->cpu_idx);
}

static void mt7996_woe_flush_pending_cpu_dmad(struct mt7996_woe_band *b)
{
	unsigned long flags;
	u32 pending_wr = 0;

	if (!b || !b->parent || !b->parent->kcore)
		return;

	spin_lock_irqsave(&b->cpu_tx_lock, flags);
	if (ferro_wifi_tx_dmad_pending_wr(b->parent->kcore, b->woe_id,
					  READ_ONCE(b->parent->active),
					  &pending_wr)) {
		int rc = zte_woe_submit_cpu_dmad(b->woe_id, pending_wr);

		if (ferro_wifi_tx_dmad_complete_flush(b->parent->kcore,
						      b->woe_id, rc))
			WRITE_ONCE(b->cpu_dmad_pending, false);
	}
	spin_unlock_irqrestore(&b->cpu_tx_lock, flags);
}

static void mt7996_woe_cb_notify_cpu_dmad_done(void *priv, u32 woe_id)
{
	(void)woe_id;
	mt7996_woe_flush_pending_cpu_dmad(priv);
}

static bool mt7996_ps_ring_snapshot(struct mt7996_zte_woe_ctx *ctx, u8 band,
				     u64 *submitted, u64 *consumed)
{
	struct mt7996_woe_band *b;

	if (band >= ZTE_WOE_MAX_PORTS)
		return false;
	b = &ctx->bands[band];
	if (!b->configured || !b->enabled)
		return false;
	mt7996_woe_flush_pending_cpu_dmad(b);
	if (READ_ONCE(b->cpu_dmad_pending))
		return false;
	return !zte_woe_cpu_dmad_epoch(b->woe_id, submitted, consumed);
}

static void mt7996_ps_hw_snapshot(struct mt7996_dev *dev, u8 port, u8 band_idx,
				  bool dual, struct fwk_hw_epoch_snap *hw)
{
	struct mt7996_zte_woe_ctx *ctx = READ_ONCE(dev->mt76.woe);
	u64 enq = 0, cmp = 0;

	memset(hw, 0, sizeof(*hw));
	if (!ctx || !READ_ONCE(ctx->active) || READ_ONCE(ctx->ser_in_progress))
		return;
	if (!zte_wifi_vport_punt_epoch(port, &enq, &cmp)) {
		hw->idm_started = cmp;
		hw->idm_done = cmp;
		hw->idm_pending = (enq > cmp) ?
			(u32)min_t(u64, enq - cmp, U32_MAX) : 0U;
	} else {
		zte_wifi_idm_q11_epoch(&hw->idm_started, &hw->idm_done,
				       &hw->idm_pending);
	}
	if (!mt7996_ps_ring_snapshot(ctx, band_idx, &hw->dmad_submitted,
				     &hw->dmad_consumed))
		return;
	if (dual && (band_idx ^ 1) < ZTE_WOE_MAX_PORTS &&
	    ctx->bands[band_idx ^ 1].configured &&
	    ctx->bands[band_idx ^ 1].enabled &&
	    !mt7996_ps_ring_snapshot(ctx, band_idx ^ 1,
				     &hw->partner_submitted,
				     &hw->partner_consumed))
		return;
	hw->valid = 1;
}

static const struct zte_woe_wifi_ops mt7996_zte_woe_hw_ops = {
	.read_hw_didx = mt7996_woe_cb_read_hw_didx,
	.notify_tx_dmad_wr = mt7996_woe_cb_notify_tx_dmad_wr,
	.notify_cpu_dmad_done = mt7996_woe_cb_notify_cpu_dmad_done,
	.mld_retired = mt7996_woe_mld_retired,
};

static bool mt7996_woe_op_tx_sync_idx(struct mt76_dev *mdev,
				      struct mt76_queue *q)
{
	struct mt7996_woe_band *b = mt7996_woe_band_by_txq_any(mdev->woe, q);

	if (!b || !b->info.tx_dmad_ring_pa || !q->regs)
		return false;

	writel(lower_32_bits(b->info.tx_dmad_ring_pa), &q->regs->desc_base);
	writel(b->info.tx_ring_depth ? b->info.tx_ring_depth : q->ndesc,
	       &q->regs->ring_size);
	writel(0, &q->regs->cpu_idx);
	q->head = 0;
	q->tail = 0;
	q->queued = 0;
	return true;
}

static bool mt7996_woe_op_tx_has_space(struct mt76_dev *mdev,
				       struct mt76_queue *q)
{
	struct mt7996_woe_band *b = mt7996_woe_band_by_txq(mdev->woe, q);

	return b && woe_get_num_of_ept_cpu_txd(b->woe_id) > 0U &&
	       woe_get_num_of_ept_cpu_dmad(b->woe_id) > 0U;
}

static void mt7996_woe_abort_txwi(struct mt76_dev *mdev,
				  struct mt76_wcid *wcid, void *txwi,
				  struct mt76_txwi_cache *t,
				  struct mt76_tx_info *tx_info)
{
	if (txwi) {
		struct mt76_connac_fw_txp *txp =
			(struct mt76_connac_fw_txp *)((u8 *)txwi + MT_TXD_SIZE);
		bool wake = false;

		mt76_token_release(mdev, le16_to_cpu(txp->token), &wake);
		if (wake)
			mt76_set_tx_blocked(mdev, false);
	}
	if (!t)
		return;

	mt76_connac_txp_skb_unmap(mdev, t);
	if (t->skb) {
		struct mt76_tx_cb *cb = mt76_tx_skb_cb(t->skb);
		u8 pktid = cb->pktid;

		if (pktid >= MT_PACKET_ID_FIRST) {
			struct mt76_wcid *target = wcid;

			rcu_read_lock();
			spin_lock_bh(&mdev->status_lock);
			if (!target || target->idx != cb->wcid)
				target = __mt76_wcid_ptr(mdev, cb->wcid);
			if (target && idr_find(&target->pktid, pktid) == t->skb) {
				idr_remove(&target->pktid, pktid);
				if (idr_is_empty(&target->pktid))
					list_del_init(&target->list);
			}
			cb->pktid = MT_PACKET_ID_NO_SKB;
			cb->wcid = U16_MAX;
			spin_unlock_bh(&mdev->status_lock);
			rcu_read_unlock();
		}
		if (tx_info)
			tx_info->skb = t->skb;
		t->skb = NULL;
	}
}

static int mt7996_woe_op_tx_add_buf(struct mt76_dev *mdev,
				    struct mt76_queue *q,
				    struct mt76_wcid *wcid,
				    void *txwi,
				    struct mt76_txwi_cache *t,
				    struct mt76_tx_info *tx_info)
{
	struct mt7996_zte_woe_ctx *ctx = mdev->woe;
	struct mt7996_woe_band *b = mt7996_woe_band_by_txq(ctx, q);
	struct fwk_cpu_dmad_desc desc;
	void *cpu_txd;
	struct mt76_desc *cpu_dmad;
	dma_addr_t cpu_txd_pa = 0;
	u32 txd_idx = 0, next_dmad_wr = 0, len0, len1;
	unsigned long flags;

	BUILD_BUG_ON(sizeof(desc) != sizeof(*cpu_dmad));
	atomic64_inc(&zte_woe_tx_calls);
	if (!b || !ctx->kcore || !txwi || !tx_info) {
		atomic64_inc(&zte_woe_tx_err);
		mt7996_woe_abort_txwi(mdev, wcid, txwi, t, tx_info);
		return -ENODEV;
	}

	len0 = min_t(u32, tx_info->buf[0].len, MT7996_ZTE_WOE_CPU_TXD_MAX_LEN);
	len1 = (tx_info->nbuf > 1) ? tx_info->buf[1].len : 0U;

	spin_lock_irqsave(&b->cpu_tx_lock, flags);
	cpu_txd = zte_woe_alloc_cpu_txd(b->woe_id, &txd_idx, &cpu_txd_pa);
	if (!cpu_txd) {
		atomic64_inc(&zte_woe_tx_err);
		spin_unlock_irqrestore(&b->cpu_tx_lock, flags);
		mt7996_woe_abort_txwi(mdev, wcid, txwi, t, tx_info);
		return -ENOMEM;
	}

	cpu_dmad = zte_woe_alloc_cpu_dmad(b->woe_id, &next_dmad_wr, NULL);
	if (!cpu_dmad) {
		atomic64_inc(&zte_woe_tx_err);
		zte_woe_rollback_cpu_txd(b->woe_id, txd_idx);
		spin_unlock_irqrestore(&b->cpu_tx_lock, flags);
		mt7996_woe_abort_txwi(mdev, wcid, txwi, t, tx_info);
		return -ENOMEM;
	}

	memcpy(cpu_txd, txwi, len0);
	ferro_wifi_tx_encode_cpu_dmad(lower_32_bits(cpu_txd_pa), len0,
				      len1 ? lower_32_bits(tx_info->buf[1].addr) : 0U,
				      len1, tx_info->info, &desc);
	memcpy(cpu_dmad, &desc, sizeof(desc));
	dma_wmb();

	ferro_wifi_tx_dmad_stage(ctx->kcore, b->woe_id, next_dmad_wr);
	WRITE_ONCE(b->cpu_dmad_pending, true);
	spin_unlock_irqrestore(&b->cpu_tx_lock, flags);

	atomic64_inc(&zte_woe_tx_ok);
	return (int)next_dmad_wr;
}

static void mt7996_woe_op_tx_kick(struct mt76_dev *mdev, struct mt76_queue *q)
{
	mt7996_woe_flush_pending_cpu_dmad(mt7996_woe_band_by_txq(mdev->woe, q));
}

static void mt7996_woe_op_tx_cleanup(struct mt76_dev *mdev,
				     struct mt76_queue *q, bool flush)
{
	struct mt7996_woe_band *b = mt7996_woe_band_by_txq(mdev->woe, q);

	if (!b || !q->regs)
		return;
	if (flush || READ_ONCE(b->cpu_dmad_pending)) {
		zte_woe_sync_tx_done(b->woe_id);
		if (READ_ONCE(b->cpu_dmad_pending))
			mt7996_woe_flush_pending_cpu_dmad(b);
	}
}

static void mt7996_woe_drain_free(struct mt7996_woe_band *b,
				  struct fwk_free_batch *batch,
				  bool defer_sync)
{
	u32 i = b->woe_id;
	u16 cnt = batch->bands[i].count;

	atomic64_add(cnt, &b->hw_free);
	zte_woe_tx_free_batch(i, batch->bands[i].tokens, cnt, defer_sync);
	ferro_wifi_tx_free_commit_drain(batch, (u8)i, defer_sync);
}

static void mt7996_woe_op_rx_poll_complete(struct mt76_dev *mdev,
					   enum mt76_rxq_id qid)
{
	struct mt7996_zte_woe_ctx *ctx = mdev->woe;
	struct fwk_free_batch *batch;
	u32 i;

	(void)qid;
	if (!ctx || !READ_ONCE(ctx->active) || !ctx->pcpu_free)
		return;

	local_bh_disable();
	batch = this_cpu_ptr(ctx->pcpu_free);
	for (i = 0; i < ZTE_WOE_MAX_PORTS; i++) {
		struct mt7996_woe_band *b = &ctx->bands[i];
		struct fwk_rx_poll_action act;

		ferro_wifi_tx_poll_complete(batch, (u8)i, b->configured,
					    READ_ONCE(b->cpu_dmad_pending),
					    &act);
		if (act.kind == FWK_RX_POLL_DRAIN_TOKENS)
			mt7996_woe_drain_free(b, batch, act.defer_sync != 0);
		else if (act.kind == FWK_RX_POLL_SYNC_TX_DONE)
			zte_woe_sync_tx_done(i);
		if (b->configured && READ_ONCE(b->cpu_dmad_pending))
			mt7996_woe_flush_pending_cpu_dmad(b);
	}
	local_bh_enable();
}

static const struct mt76_zte_woe_ops mt7996_mt76_woe_ops = {
	.tx_sync_idx = mt7996_woe_op_tx_sync_idx,
	.tx_has_space = mt7996_woe_op_tx_has_space,
	.tx_add_buf = mt7996_woe_op_tx_add_buf,
	.tx_kick = mt7996_woe_op_tx_kick,
	.tx_cleanup = mt7996_woe_op_tx_cleanup,
	.rx_poll_complete = mt7996_woe_op_rx_poll_complete,
};

/* -------------------------------------------------------------------------
 * Sysfs `zte_qidx` Diagnostics (Preserves all required ELF markers)
 * ------------------------------------------------------------------------- */
static struct mt7996_dev *zte_woe_dev_ref;
static DEFINE_MUTEX(zte_woe_ref_lock);

static void mt7996_woe_clear_ref(void *data)
{
	mutex_lock(&zte_woe_ref_lock);
	if (zte_woe_dev_ref == data)
		zte_woe_dev_ref = NULL;
	mutex_unlock(&zte_woe_ref_lock);
}

static int zte_qidx_read(char *buf)
{
	struct mt7996_dev *dev = READ_ONCE(zte_woe_dev_ref);
	struct mt7996_zte_woe_ctx *ctx;
	struct fwk_ps_global_snap gsnap = {};
	int n = 0, i;

	if (!dev)
		return scnprintf(buf, PAGE_SIZE, "dev not ready\n");
	ctx = dev->mt76.woe;
	if (!ctx)
		return scnprintf(buf, PAGE_SIZE, "woe ctx absent\n");

	for (i = 0; i < ZTE_WOE_MAX_PORTS; i++) {
		struct mt7996_woe_band *b = &ctx->bands[i];
		u32 c, d;

		if (!b->tx_q || !b->tx_q->regs)
			continue;
		c = readl(&b->tx_q->regs->cpu_idx);
		d = readl(&b->tx_q->regs->dma_idx);
		n += scnprintf(buf + n, PAGE_SIZE - n,
			       "woe%u: cpu_idx=%u dma_idx=%u %s tx_calls=%lld tx_ok=%lld tx_err=%lld hw_free=%lld\n",
			       i, c, d, (c == d) ? "CAUGHT_UP" : "LAG",
			       (long long)atomic64_read(&zte_woe_tx_calls),
			       (long long)atomic64_read(&zte_woe_tx_ok),
			       (long long)atomic64_read(&zte_woe_tx_err),
			       (long long)atomic64_read(&b->hw_free));
	}
	if (!n)
		n = scnprintf(buf, PAGE_SIZE, "no tx queue bound\n");

	if (ctx->kcore) {
		unsigned long flags;

		spin_lock_irqsave(&ctx->ps.lock, flags);
		ferro_wifi_ps_global_snapshot(ctx->kcore, &gsnap);
		spin_unlock_irqrestore(&ctx->ps.lock, flags);
	}

	n += scnprintf(buf + n, PAGE_SIZE - n,
		       "ps_gate: mcu=%u updates=%u stale=%u errors=%u kcore_abi=%u ser_epoch=%u\n",
		       READ_ONCE(ctx->ps.mcu), READ_ONCE(ctx->ps.updates),
		       READ_ONCE(ctx->ps.stale), READ_ONCE(ctx->ps.errors),
		       ferro_wifi_kcore_abi_version(), gsnap.ser_epoch);
	n += scnprintf(buf + n, PAGE_SIZE - n,
		       "ps_drain: capped=%u clears=%u deferred=%u peak=%u forced=%u expired=%u\n",
		       READ_ONCE(ctx->ps.capped), READ_ONCE(ctx->ps.clears),
		       READ_ONCE(ctx->ps.deferred), READ_ONCE(ctx->ps.peak),
		       READ_ONCE(ctx->ps.forced), READ_ONCE(ctx->ps.expired));
	n += scnprintf(buf + n, PAGE_SIZE - n,
		       "ps_timing: queue_max_us=%u apply_max_us=%u nodev=%u reaped=%u\n",
		       READ_ONCE(ctx->ps.queue_us), READ_ONCE(ctx->ps.apply_us),
		       READ_ONCE(ctx->ps.nodev), READ_ONCE(ctx->ps.reaped));
	n += scnprintf(buf + n, PAGE_SIZE - n,
		       "ps_hold: on=%d wake=%d timeout=%d\n",
		       ctx->ps.dev ? atomic_read(&ctx->ps.dev->mt76.ps_hold_on) : 0,
		       ctx->ps.dev ? atomic_read(&ctx->ps.dev->mt76.ps_hold_wake) : 0,
		       ctx->ps.dev ? atomic_read(&ctx->ps.dev->mt76.ps_hold_timeout) : 0);
	n += scnprintf(buf + n, PAGE_SIZE - n,
		       "tcf_doze: active=%u enter=%u wake=%u expire=%u fuse_pending=%u fuse_r16=%u pending_peak=%u\n",
		       gsnap.doze_active, READ_ONCE(ctx->ps.doze_enter),
		       READ_ONCE(ctx->ps.doze_wake), READ_ONCE(ctx->ps.doze_expire),
		       READ_ONCE(ctx->ps.doze_fuse_pending),
		       READ_ONCE(ctx->ps.doze_fuse_r16),
		       READ_ONCE(ctx->ps.doze_pending_peak));
	n += scnprintf(buf + n, PAGE_SIZE - n, "ps_tcf: enabled=%u\n",
		       ctx->ps.tcf);

	if (ctx->kcore) {
		for (i = 0; i < FWK_MAX_PEERS && n < PAGE_SIZE - 1; i++) {
			struct fwk_peer_debug_snap p;
			unsigned long flags;
			bool ok;

			spin_lock_irqsave(&ctx->ps.lock, flags);
			ok = ferro_wifi_ps_peer_snapshot(ctx->kcore,
							 MT7996_PS_BASE + i, &p);
			spin_unlock_irqrestore(&ctx->ps.lock, flags);
			if (!ok || !p.bound)
				continue;
			n += scnprintf(buf + n, PAGE_SIZE - n,
				       "tcf_peer: port=%u wcid=%u cookie=%u mode=%u wanted=%u ps_chg=%u eram=%u doze=%u hold5g=%u grace_c=%u r16_lvl=%u r16_recov=%u rx_stale=%u rx_ttl=%u spill_prev=%u drain_us=%u\n",
				       MT7996_PS_BASE + i, p.wcid, p.tcf_cookie,
				       p.mode_applied, p.wanted_asleep,
				       p.ps_changes, p.eram_writes,
				       p.tcf_doze_entries, p.tcf_5g_hold_entries,
				       p.grace_cancels, p.r16_backoff_level,
				       p.r16_recoveries, p.rx_pm_stale_ignored,
				       p.rx_pm_ttl_expired,
				       p.cross_band_spill_prevented,
				       p.drain_last_us);
		}
	}
	return n;
}

static int zte_qidx_show(char *buf, const struct kernel_param *kp)
{
	int len;

	(void)kp;
	mutex_lock(&zte_woe_ref_lock);
	len = zte_qidx_read(buf);
	mutex_unlock(&zte_woe_ref_lock);
	return len;
}
module_param_call(zte_qidx, NULL, zte_qidx_show, NULL, 0444);

static int zte_mlo_ps_bypass_set(const char *val, const struct kernel_param *kp)
{
	struct mt7996_dev *dev;
	struct mt7996_zte_woe_ctx *ctx;
	struct fwk_config live_cfg;
	unsigned long flags;
	bool prev, now;
	int ret;

	mutex_lock(&zte_woe_ref_lock);
	prev = READ_ONCE(zte_mlo_ps_bypass);
	ret = param_set_bool(val, kp);
	if (ret) {
		mutex_unlock(&zte_woe_ref_lock);
		return ret;
	}
	now = READ_ONCE(zte_mlo_ps_bypass);
	if (now == prev) {
		mutex_unlock(&zte_woe_ref_lock);
		return 0;
	}
	dev = READ_ONCE(zte_woe_dev_ref);
	ctx = dev ? READ_ONCE(dev->mt76.woe) : NULL;
	if (ctx && ctx->kcore && READ_ONCE(ctx->active) &&
	    !READ_ONCE(ctx->ser_in_progress)) {
		mt7996_woe_build_cfg(ctx, &live_cfg);
		spin_lock_irqsave(&ctx->ps.lock, flags);
		mt7996_woe_sync_cfg_locked(ctx, &live_cfg);
		spin_unlock_irqrestore(&ctx->ps.lock, flags);
		mt7996_ps_reschedule(&ctx->ps);
	}
	mutex_unlock(&zte_woe_ref_lock);
	return 0;
}

static const struct kernel_param_ops zte_mlo_ps_bypass_ops = {
	.set = zte_mlo_ps_bypass_set,
	.get = param_get_bool,
};
module_param_cb(zte_mlo_ps_bypass, &zte_mlo_ps_bypass_ops,
		&zte_mlo_ps_bypass, 0644);
MODULE_PARM_DESC(zte_mlo_ps_bypass,
		 "Bypass WOE dynamic PS IDM fencing across Non-MLO/MLO peers while keeping MLO Blocked safety (default=0)");

void mt7996_zte_woe_get_red_tokens(struct mt7996_dev *dev,
				   u16 hw_tkn[4], u16 *sw_tkn)
{
	struct mt76_dev *mdev = &dev->mt76;
	struct mt7996_zte_woe_ctx *ctx = mdev->woe;
	struct fwk_red_token_pools pools;
	u32 band_cnts[ZTE_WOE_MAX_PORTS] = {};
	u32 i;

	if (ctx) {
		for (i = 0; i < ZTE_WOE_MAX_PORTS; i++)
			band_cnts[i] = ctx->bands[i].info.token_count;
	}
	ferro_wifi_ctrl_get_red_tokens(ctx != NULL, band_cnts,
				       ZTE_WOE_MAX_PORTS, mdev->token_size,
				       &pools);
	for (i = 0; i < 4; i++)
		hw_tkn[i] = pools.hw_tkn[i];
	*sw_tkn = pools.sw_tkn;
}

/* -------------------------------------------------------------------------
 * Probe Initialization (`ferro_wifi_ctx_size()` heap allocation)
 * ------------------------------------------------------------------------- */
void mt7996_zte_woe_init(struct mt7996_dev *dev)
{
	struct mt76_dev *mdev = &dev->mt76;
	struct mt7996_zte_woe_ctx *ctx;
	struct fwk_config cfg;
	size_t kcore_sz;
	u32 num_bands, i = 0;

	if (devm_add_action_or_reset(mdev->dev, mt7996_woe_clear_ref, dev))
		return;
	mutex_lock(&zte_woe_ref_lock);
	zte_woe_dev_ref = dev;
	mutex_unlock(&zte_woe_ref_lock);

	if (!zte_woe_en || !is_mt7990(mdev) ||
	    !(of_machine_is_compatible("zte,g100s-17n3") ||
	      of_machine_is_compatible("zte,g100p-17n3-256m") ||
	      of_machine_is_compatible("zte,g100p-17n6")) ||
	    !zte_woe_available() ||
	    mtk_wed_device_active(&mdev->mmio.wed) ||
	    mtk_wed_device_active(&mdev->mmio.wed_hif2) ||
	    mt76_npu_device_active(mdev) ||
	    !dev_is_pci(mdev->dev))
		return;

	if (ferro_wifi_kcore_abi_version() != FWK_KCORE_ABI_VERSION) {
		dev_err(mdev->dev, "ferro-wifi-kcore ABI mismatch\n");
		return;
	}

	ctx = devm_kzalloc(mdev->dev, sizeof(*ctx), GFP_KERNEL);
	if (!ctx)
		return;

	kcore_sz = ferro_wifi_ctx_size();
	ctx->kcore = devm_kzalloc(mdev->dev, kcore_sz, GFP_KERNEL);
	if (!ctx->kcore)
		return;

	ctx->pcpu_free = devm_alloc_percpu(mdev->dev, struct fwk_free_batch);
	if (!ctx->pcpu_free)
		return;

	mt7996_woe_ps_init(&ctx->ps, dev);
	spin_lock_init(&ctx->mlo_tx_lock);
	spin_lock_init(&ctx->ba_lock);
	spin_lock_init(&ctx->wtbl_poll_lock);
	ctx->rx.requested = READ_ONCE(zte_woe_rx);
	spin_lock_init(&ctx->rx.trap_lock);
	spin_lock_init(&ctx->rx.deliver_lock);
	spin_lock_init(&ctx->rx.emi_lock);
	mutex_init(&ctx->rx.ta_lock);

	{
		struct pci_dev *pdev = to_pci_dev(mdev->dev);
		struct pci_bus_region region;

		if (!pci_resource_len(pdev, 0))
			return;
		pcibios_resource_to_bus(pdev->bus, &region, &pdev->resource[0]);
		ctx->bar0_pa = region.start;
	}
	if (!ctx->bar0_pa || upper_32_bits(ctx->bar0_pa))
		return;

	ctx->native_token_start = mdev->token_start;
	ctx->native_token_size = mdev->token_size;

	num_bands = ZTE_WOE_MAX_PORTS;
	for (i = 0; i < num_bands; i++) {
		struct mt7996_woe_band *b = &ctx->bands[i];

		b->parent = ctx;
		b->woe_id = i;
		spin_lock_init(&b->cpu_tx_lock);

		if (!woe_init_all(i, mt76_chip(mdev), 0U) ||
		    zte_woe_get_ring_info(i, &b->info) ||
		    b->info.enabled || b->info.is_zx279132 ||
		    !b->info.tx_dmad_ring_pa || upper_32_bits(b->info.tx_dmad_ring_pa) ||
		    !b->info.tx_ring_depth || !b->info.token_count ||
		    b->info.token_start < 1024 ||
		    b->info.token_start >= MT_TXFREE_INFO_MSDU_ID ||
		    b->info.token_count > MT_TXFREE_INFO_MSDU_ID - b->info.token_start)
			goto fail;

		b->token_start = b->info.token_start;
		b->token_end = b->token_start + b->info.token_count - 1;
		if (!i && b->token_start > ctx->native_token_size)
			goto fail;
		if (i && b->token_start <= ctx->bands[0].token_end)
			goto fail;
		if (zte_woe_register_wifi_ops(i, &mt7996_zte_woe_hw_ops, b)) {
			zte_woe_unregister_wifi_ops(i);
			goto fail;
		}
		b->configured = true;
	}

	ctx->ps.wq = devm_alloc_workqueue(mdev->dev, "mt7996-woe-ps",
					  WQ_UNBOUND | WQ_MEM_RECLAIM, 1);
	if (!ctx->ps.wq)
		goto fail;

	if (of_machine_is_compatible("zte,g100s-17n3")) {
		int mode = zte_woe_tcf_start(zte_tcf);

		if (mode < 0)
			goto fail;
		ctx->ps.tcf = mode == 1;
	}

	mt7996_woe_build_cfg(ctx, &cfg);
	ctx->last_cfg = cfg;
	if (ferro_wifi_ctx_init((u8 *)ctx->kcore, kcore_sz, &cfg) ||
	    ferro_wifi_tx_configure_tokens(ctx->kcore, ctx->native_token_size,
					   ctx->bands[0].info.token_start,
					   ctx->bands[0].info.token_count,
					   ctx->bands[1].info.token_start,
					   ctx->bands[1].info.token_count))
		goto fail;

	mdev->token_start = 0;
	mdev->token_size = ctx->bands[0].token_start;
	mdev->woe = ctx;
	mdev->woe_ops = &mt7996_mt76_woe_ops;
	return;

fail:
	while (i)
		zte_woe_unregister_wifi_ops(--i);
	dev_warn(mdev->dev, "WOE port setup failed, using native TX\n");
}

/* -------------------------------------------------------------------------
 * HW RRO 3.1 & WOE RX Thin Glue (All 14 Frozen NPU RRO ABI Calls Preserved)
 * ------------------------------------------------------------------------- */
static void mt7996_zte_woe_del_ta_aliases(struct mt7996_zte_woe_ctx *ctx,
					  const u8 *mld_mac)
{
	u8 ta[ETH_ALEN];

	if (!ctx || !ctx->kcore)
		return;

	mutex_lock(&ctx->rx.ta_lock);
	while (ferro_wifi_rro_ta_pop_for_mld(ctx->kcore, mld_mac, ta))
		zte_wltbl_sta_ta_alias_del(ta);
	mutex_unlock(&ctx->rx.ta_lock);
}

static void mt7996_zte_woe_add_ta_aliases(struct mt7996_zte_woe_ctx *ctx,
					  struct ieee80211_sta *sta)
{
	u8 tas[IEEE80211_MLD_MAX_NUM_LINKS + 1][ETH_ALEN];
	unsigned long valid_links;
	unsigned int link_id, n = 0, j;

	if (!ctx || !ctx->kcore || !READ_ONCE(ctx->rx.enabled) || !sta ||
	    !is_valid_ether_addr(sta->addr))
		return;

	rcu_read_lock();
	if (is_valid_ether_addr(sta->deflink.addr) &&
	    !ether_addr_equal(sta->deflink.addr, sta->addr))
		ether_addr_copy(tas[n++], sta->deflink.addr);
	valid_links = READ_ONCE(sta->valid_links);
	for_each_set_bit(link_id, &valid_links, IEEE80211_MLD_MAX_NUM_LINKS) {
		struct ieee80211_link_sta *lsta = rcu_dereference(sta->link[link_id]);
		bool dup = false;

		if (!lsta || !is_valid_ether_addr(lsta->addr) ||
		    ether_addr_equal(lsta->addr, sta->addr))
			continue;
		for (j = 0; j < n; j++) {
			if (ether_addr_equal(tas[j], lsta->addr)) {
				dup = true;
				break;
			}
		}
		if (!dup && n < ARRAY_SIZE(tas))
			ether_addr_copy(tas[n++], lsta->addr);
	}
	rcu_read_unlock();

	mt7996_zte_woe_del_ta_aliases(ctx, sta->addr);
	if (!n)
		return;

	mutex_lock(&ctx->rx.ta_lock);
	for (j = 0; j < n; j++) {
		if (!zte_wltbl_sta_ta_alias_add(tas[j], sta->addr)) {
			if (ferro_wifi_rro_ta_insert(ctx->kcore, tas[j], sta->addr))
				zte_wltbl_sta_ta_alias_del(tas[j]);
		}
	}
	mutex_unlock(&ctx->rx.ta_lock);
}

void mt7996_zte_woe_sta_ta_clear(struct mt7996_dev *dev,
				 struct ieee80211_sta *sta)
{
	struct mt7996_zte_woe_ctx *ctx = dev ? READ_ONCE(dev->mt76.woe) : NULL;

	if (!ctx || !sta)
		return;
	mt7996_zte_woe_del_ta_aliases(ctx, sta->addr);
}

void mt7996_zte_woe_sta_ta_sync(struct mt7996_dev *dev,
				struct ieee80211_sta *sta)
{
	struct mt7996_zte_woe_ctx *ctx = dev ? READ_ONCE(dev->mt76.woe) : NULL;
	struct mt7996_sta *msta;

	if (!ctx || !READ_ONCE(ctx->active) || !sta)
		return;
	msta = (void *)sta->drv_priv;
	if (!READ_ONCE(msta->deflink.woe_vport))
		return;
	mt7996_zte_woe_add_ta_aliases(ctx, sta);
}

static void mt7996_zte_woe_rx_drop_trap_head(struct mt7996_zte_woe_ctx *ctx)
{
	struct sk_buff *head;

	spin_lock_bh(&ctx->rx.trap_lock);
	head = ctx->rx.trap_head;
	WRITE_ONCE(ctx->rx.trap_head, NULL);
	if (ctx->kcore)
		ferro_wifi_rro_trap_drop_head(ctx->kcore);
	spin_unlock_bh(&ctx->rx.trap_lock);
	if (head)
		dev_kfree_skb_any(head);
}

static void mt7996_zte_woe_rx_flush_amsdu(struct mt7996_dev *dev)
{
	struct mt76_dev *mdev = &dev->mt76;
	struct mt7996_zte_woe_ctx *ctx = READ_ONCE(mdev->woe);
	struct sk_buff *heads[__MT_MAX_BAND] = {};
	unsigned int i;

	if (!ctx)
		return;

	spin_lock_bh(&ctx->rx.deliver_lock);
	for (i = 0; i < ARRAY_SIZE(mdev->phys); i++) {
		struct mt76_phy *phy = mdev->phys[i];

		if (!phy)
			continue;
		spin_lock_bh(&phy->rx_amsdu[MT_RXQ_RRO_RXDMAD_C].lock);
		heads[i] = phy->rx_amsdu[MT_RXQ_RRO_RXDMAD_C].head;
		phy->rx_amsdu[MT_RXQ_RRO_RXDMAD_C].head = NULL;
		phy->rx_amsdu[MT_RXQ_RRO_RXDMAD_C].tail = NULL;
		spin_unlock_bh(&phy->rx_amsdu[MT_RXQ_RRO_RXDMAD_C].lock);
	}
	spin_unlock_bh(&ctx->rx.deliver_lock);

	for (i = 0; i < ARRAY_SIZE(heads); i++) {
		if (heads[i])
			dev_kfree_skb_any(heads[i]);
	}
}

static void mt7996_zte_woe_rx_purge_rx_skb(struct mt7996_dev *dev)
{
	struct mt76_dev *mdev = &dev->mt76;
	struct mt7996_zte_woe_ctx *ctx = READ_ONCE(mdev->woe);
	struct sk_buff_head purge;
	struct sk_buff *skb;

	if (!ctx)
		return;

	__skb_queue_head_init(&purge);
	spin_lock_bh(&ctx->rx.deliver_lock);
	skb_queue_splice_tail_init(&mdev->rx_skb[MT_RXQ_RRO_RXDMAD_C], &purge);
	spin_unlock_bh(&ctx->rx.deliver_lock);

	while ((skb = __skb_dequeue(&purge)) != NULL)
		dev_kfree_skb_any(skb);
}

#ifdef ZTE_WOE_RX_RAW_TRAP_API
static void mt7996_zte_woe_rx_trap_raw_cb(void *priv,
					  const struct zte_wifi_rx_trap_info *info,
					  const void *data, unsigned int len);
#endif

/* Preserves strict RX detach order: unregister raw trap BEFORE purge_rx_skb. */
static void mt7996_zte_woe_rx_detach_hw(struct mt7996_dev *dev, bool permanent)
{
	struct mt76_dev *mdev = &dev->mt76;
	struct mt7996_zte_woe_ctx *ctx = mdev->woe;
	struct mt76_queue *q = &mdev->q_rx[MT_RXQ_RRO_RXDMAD_C];

	if (!ctx)
		return;
	WRITE_ONCE(ctx->rx.enabled, false);
	if (permanent)
		WRITE_ONCE(ctx->rx.failed, true);
	if (READ_ONCE(ctx->rx.bound)) {
		zte_woe_rx_rro_unbind(0);
#ifdef ZTE_WOE_RX_RAW_TRAP_API
		zte_wifi_unregister_rx_trap_raw_cb(mt7996_zte_woe_rx_trap_raw_cb);
#endif
		zte_wifi_unregister_rx_trap_cb();
		zte_wifi_unregister_rx_recycle_cb(0);
		mt7996_zte_woe_rx_drop_trap_head(ctx);
		mt7996_zte_woe_rx_flush_amsdu(dev);
		mt7996_zte_woe_rx_purge_rx_skb(dev);
		smp_wmb();
		WRITE_ONCE(ctx->rx.bound, false);
	} else {
		mt7996_zte_woe_rx_drop_trap_head(ctx);
		mt7996_zte_woe_rx_flush_amsdu(dev);
		mt7996_zte_woe_rx_purge_rx_skb(dev);
	}
	if (permanent) {
		mt7996_zte_woe_del_ta_aliases(ctx, NULL);
		q->flags &= ~MT_QFLAG_EMI_EN;
		q->emi_cpu_idx = NULL;
	}
}

bool mt7996_zte_woe_rx_use_emi(struct mt7996_dev *dev)
{
	struct mt76_dev *mdev = &dev->mt76;
	struct mt7996_zte_woe_ctx *ctx = READ_ONCE(mdev->woe);

	return is_mt7990(mdev) &&
	       mdev->hwrro_mode == MT76_HWRRO_V3_1 &&
	       ctx && ctx->rx.requested && !READ_ONCE(ctx->rx.failed) &&
	       !mtk_wed_device_active(&mdev->mmio.wed) &&
	       !mt76_npu_device_active(mdev);
}

bool mt7996_zte_woe_rx_enabled(struct mt7996_dev *dev)
{
	struct mt7996_zte_woe_ctx *ctx = READ_ONCE(dev->mt76.woe);

	return ctx && READ_ONCE(ctx->rx.enabled);
}

static void mt7996_zte_woe_rx_rd_cb(void *priv, u32 woe_id, u32 rd_idx)
{
	struct mt7996_dev *dev = priv;
	struct mt7996_zte_woe_ctx *ctx;
	unsigned long flags;
	u16 cidx = 0;
	bool ok;

	if (unlikely(!dev || woe_id != 0))
		return;
	ctx = READ_ONCE(dev->mt76.woe);
	if (unlikely(!ctx || !ctx->kcore || !READ_ONCE(ctx->rx.enabled) ||
		     !dev->wed_rro.emi_rings_cpu.ptr || rd_idx > U16_MAX))
		return;

	spin_lock_irqsave(&ctx->rx.emi_lock, flags);
	ok = ferro_wifi_rro_emi_on_rd_idx(ctx->kcore, (u16)rd_idx, &cidx);
	spin_unlock_irqrestore(&ctx->rx.emi_lock, flags);
	if (unlikely(!ok))
		return;

	WRITE_ONCE(dev->wed_rro.emi_rings_cpu.ptr->ring[0].idx, cpu_to_le16(cidx));
	dma_wmb();
	atomic64_inc(&ctx->rx.cidx_updates);
}

static void mt7996_zte_woe_rx_recycle_pa(void *priv, u32 woe_id, u32 sdp0_pa)
{
	struct mt7996_dev *dev = priv;
	struct mt76_dev *mdev;
	struct mt7996_zte_woe_ctx *ctx;
	struct mt76_zte_woe_rx_tag *tag;
	struct mt76_txwi_cache *t;
	void *buf;
	u16 tok = 0;
	u8 err;

	(void)woe_id;
	if (unlikely(!dev || sdp0_pa < L1_CACHE_BYTES))
		return;
	mdev = &dev->mt76;
	ctx = READ_ONCE(mdev->woe);
	if (unlikely(!ctx))
		return;

	if (unlikely(!IS_ALIGNED(sdp0_pa, L1_CACHE_BYTES) ||
		     !pfn_valid(PFN_DOWN((phys_addr_t)sdp0_pa - L1_CACHE_BYTES)))) {
		atomic64_inc(&ctx->rx.rls_bad_magic);
		return;
	}

	buf = phys_to_virt((phys_addr_t)sdp0_pa) - L1_CACHE_BYTES;
	tag = buf;
	err = ferro_wifi_rro_validate_tag((const struct fwk_woe_rx_tag *)tag,
					  sdp0_pa, (size_t)buf, (size_t)buf,
					  sdp0_pa, &tok);
	if (unlikely(err)) {
		atomic64_inc(&ctx->rx.rls_bad_magic);
		return;
	}

	t = mt76_rx_token_release(mdev, tok);
	if (unlikely(!t)) {
		atomic64_inc(&ctx->rx.rls_miss);
		return;
	}
	err = ferro_wifi_rro_validate_tag((const struct fwk_woe_rx_tag *)tag,
					  sdp0_pa, (size_t)t->ptr, (size_t)buf,
					  (u64)t->dma_addr, &tok);
	if (unlikely(err)) {
		atomic64_inc(&ctx->rx.rls_miss);
		return;
	}

	WRITE_ONCE(tag->magic, 0);
	t->ptr = NULL;
	t->dma_addr = 0;
	mt76_put_page_pool_buf(buf, false);
	mt76_put_rxwi(mdev, t);

	atomic64_inc(&ctx->rx.rls_ok);
	if (READ_ONCE(ctx->ser_in_progress))
		atomic64_inc(&ctx->rx.ser_recycles);
}

static void mt7996_zte_woe_rx_trap_dmad(struct mt7996_dev *dev,
					struct mt7996_zte_woe_ctx *ctx,
					const struct zte_wifi_rx_trap_info *info,
					const struct mt76_rro_rxdmad_c *dmad,
					bool batch_mode)
{
	struct mt76_dev *mdev = &dev->mt76;
	struct fwk_parsed_rxdmad_c parsed;
	struct fwk_trap_reasm_decision dec;
	struct mt76_txwi_cache *t;
	struct mt76_queue *q;
	struct sk_buff *rx_skb = NULL, *stale = NULL;
	dma_addr_t sdp0_pa;
	u32 info_word = 0;
	u8 drop_reason = 0, qid;
	void *buf;

	ferro_wifi_rro_parse_rxdmad_c((const u8 *)dmad, &parsed, &drop_reason);
	sdp0_pa = (dma_addr_t)parsed.sdp0_pa;

	t = mt76_rx_token_release(mdev, parsed.rx_token_id);
	if (unlikely(!t)) {
		if (unlikely(READ_ONCE(ctx->rx.trap_head)))
			mt7996_zte_woe_rx_drop_trap_head(ctx);
		atomic64_inc(&ctx->rx.trap_dup);
		return;
	}
	if (unlikely(!t->ptr || t->dma_addr != sdp0_pa ||
		     t->qid >= __MT_RXQ_MAX)) {
		if (unlikely(READ_ONCE(ctx->rx.trap_head)))
			mt7996_zte_woe_rx_drop_trap_head(ctx);
		atomic64_inc(&ctx->rx.trap_drop);
		atomic64_inc(&ctx->rx.trap_drop_tok);
		return;
	}

	qid = t->qid;
	q = &mdev->q_rx[qid];
	buf = t->ptr;
	t->ptr = NULL;
	t->dma_addr = 0;
	mt76_put_rxwi(mdev, t);

	if (q->buf_offset >= L1_CACHE_BYTES) {
		struct mt76_zte_woe_rx_tag *tag = buf;

		WRITE_ONCE(tag->magic, 0);
	}

	if (unlikely(drop_reason)) {
		if (unlikely(READ_ONCE(ctx->rx.trap_head)))
			mt7996_zte_woe_rx_drop_trap_head(ctx);
		atomic64_inc(&ctx->rx.trap_drop);
		if (drop_reason == FWK_RXDMAD_DROP_REPEAT)
			atomic64_inc(&ctx->rx.trap_drop_repeat);
		else if (drop_reason == FWK_RXDMAD_DROP_OLDPKT)
			atomic64_inc(&ctx->rx.trap_drop_oldpkt);
		else
			atomic64_inc(&ctx->rx.trap_drop_pn);
		mt76_put_page_pool_buf(buf, false);
		return;
	}

	/* Lockless single-segment fastpath (99.9% of trapped frames: TX_FREE/TXS/SDO/r24).
	 * Only acquire trap_lock for multi-fragment reassembly or stale trap_head cleanup.
	 */
	if (likely(!parsed.more && !READ_ONCE(ctx->rx.trap_head))) {
		u32 head_max = (u32)SKB_WITH_OVERHEAD(q->buf_size);
		u32 max_len = (head_max > (u32)q->buf_offset) ?
			      (head_max - (u32)q->buf_offset) : 0U;

		if (unlikely(!parsed.sdl0 || (u32)parsed.sdl0 > max_len)) {
			atomic64_inc(&ctx->rx.trap_drop);
			atomic64_inc(&ctx->rx.trap_drop_len);
			mt76_put_page_pool_buf(buf, false);
			return;
		}
		goto single_complete_unlocked;
	}

	spin_lock_bh(&ctx->rx.trap_lock);
	ferro_wifi_rro_trap_push_segment(ctx->kcore, qid, parsed.sdl0,
					 parsed.more, q->buf_size,
					 SKB_WITH_OVERHEAD(q->buf_size),
					 q->buf_offset, &dec);

	if (dec.drop_stale_head && ctx->rx.trap_head) {
		stale = ctx->rx.trap_head;
		WRITE_ONCE(ctx->rx.trap_head, NULL);
	}

	if (dec.action == FWK_TRAP_DROP_LEN) {
		spin_unlock_bh(&ctx->rx.trap_lock);
		if (stale)
			dev_kfree_skb_any(stale);
		atomic64_inc(&ctx->rx.trap_drop);
		atomic64_inc(&ctx->rx.trap_drop_len);
		mt76_put_page_pool_buf(buf, false);
		return;
	}

	if (dec.action == FWK_TRAP_SINGLE_COMPLETE) {
		/* Stale head (if any) was detached under trap_lock; never hold
		 * trap_lock across dma_sync, rx_check, or napi_build_skb.
		 */
		spin_unlock_bh(&ctx->rx.trap_lock);
		if (stale) {
			dev_kfree_skb_any(stale);
			stale = NULL;
		}
		goto single_complete_unlocked;
	}

	dma_sync_single_for_cpu(mdev->dma_dev, sdp0_pa, parsed.sdl0,
				page_pool_get_dma_dir(q->page_pool));

	if (dec.action == FWK_TRAP_APPEND_FRAG ||
	    dec.action == FWK_TRAP_REASSEMBLED_COMPLETE ||
	    dec.action == FWK_TRAP_DROP_FRAG_OVERFLOW) {
		struct sk_buff *head = ctx->rx.trap_head;

		if (head && !dec.drop_this_buf_overflow &&
		    dec.frag_idx < ARRAY_SIZE(skb_shinfo(head)->frags)) {
			struct page *page = virt_to_head_page(buf);
			int offset = buf - page_address(page) + q->buf_offset;

			skb_add_rx_frag(head, dec.frag_idx, page, offset,
					parsed.sdl0, q->buf_size);
		} else {
			mt76_put_page_pool_buf(buf, false);
		}

		if (dec.action == FWK_TRAP_APPEND_FRAG) {
			spin_unlock_bh(&ctx->rx.trap_lock);
			if (stale)
				dev_kfree_skb_any(stale);
			return;
		}
		WRITE_ONCE(ctx->rx.trap_head, NULL);
		spin_unlock_bh(&ctx->rx.trap_lock);
		if (stale)
			dev_kfree_skb_any(stale);
		if (dec.action == FWK_TRAP_DROP_FRAG_OVERFLOW || !head) {
			atomic64_inc(&ctx->rx.trap_drop);
			atomic64_inc(&ctx->rx.trap_drop_frag);
			if (head)
				dev_kfree_skb_any(head);
			return;
		}
		rx_skb = head;
		goto deliver;
	}

	/* FWK_TRAP_START_MULTI_FRAG */
	if (unlikely(info->trap_reason == 0x24U && parsed.sdl0 >= 32)) {
		const __le32 *rxd = buf + q->buf_offset;

		ferro_wifi_rro_classify_r24(ctx->kcore,
					    (__force u32)rxd[0],
					    (__force u32)rxd[2],
					    (__force u32)rxd[3]);
	}

	rx_skb = info->napi ? napi_build_skb(buf, q->buf_size) :
			      build_skb(buf, q->buf_size);
	if (unlikely(!rx_skb)) {
		ferro_wifi_rro_trap_drop_head(ctx->kcore);
		spin_unlock_bh(&ctx->rx.trap_lock);
		if (stale)
			dev_kfree_skb_any(stale);
		atomic64_inc(&ctx->rx.trap_drop);
		atomic64_inc(&ctx->rx.trap_drop_oom);
		mt76_put_page_pool_buf(buf, false);
		return;
	}

	skb_reserve(rx_skb, q->buf_offset);
	skb_mark_for_recycle(rx_skb);
	*(u32 *)rx_skb->cb = info_word;
	__skb_put(rx_skb, parsed.sdl0);

	WRITE_ONCE(ctx->rx.trap_head, rx_skb);
	spin_unlock_bh(&ctx->rx.trap_lock);
	if (stale)
		dev_kfree_skb_any(stale);
	return;

single_complete_unlocked:
	dma_sync_single_for_cpu(mdev->dma_dev, sdp0_pa, parsed.sdl0,
				page_pool_get_dma_dir(q->page_pool));

	if (unlikely(info->trap_reason == 0x24U && parsed.sdl0 >= 32)) {
		const __le32 *rxd = buf + q->buf_offset;

		ferro_wifi_rro_classify_r24(ctx->kcore,
					    (__force u32)rxd[0],
					    (__force u32)rxd[2],
					    (__force u32)rxd[3]);
	}

	if (mdev->drv->rx_check &&
	    !mdev->drv->rx_check(mdev, buf + q->buf_offset, parsed.sdl0)) {
		atomic64_inc(&ctx->rx.trap_drop);
		atomic64_inc(&ctx->rx.trap_drop_rxchk);
		mt76_put_page_pool_buf(buf, false);
		return;
	}

	rx_skb = info->napi ? napi_build_skb(buf, q->buf_size) :
			      build_skb(buf, q->buf_size);
	if (unlikely(!rx_skb)) {
		atomic64_inc(&ctx->rx.trap_drop);
		atomic64_inc(&ctx->rx.trap_drop_oom);
		mt76_put_page_pool_buf(buf, false);
		return;
	}

	skb_reserve(rx_skb, q->buf_offset);
	skb_mark_for_recycle(rx_skb);
	*(u32 *)rx_skb->cb = info_word;
	__skb_put(rx_skb, parsed.sdl0);

deliver:
	rcu_read_lock();
	spin_lock_bh(&ctx->rx.deliver_lock);
	mt7996_queue_rx_skb(mdev, MT_RXQ_RRO_RXDMAD_C, rx_skb, &info_word);
	if (!batch_mode)
		mt76_rx_poll_complete(mdev, MT_RXQ_RRO_RXDMAD_C, info->napi);
	spin_unlock_bh(&ctx->rx.deliver_lock);
	rcu_read_unlock();

	atomic64_inc(&ctx->rx.trap_ok);
}

static void mt7996_zte_woe_rx_trap_cb(void *priv,
				      const struct zte_wifi_rx_trap_info *info,
				      struct sk_buff *skb)
{
	struct mt7996_dev *dev = priv;
	struct mt7996_zte_woe_ctx *ctx;
	struct mt76_rro_rxdmad_c dmad;

	if (unlikely(!skb))
		return;
	if (unlikely(!dev || !info)) {
		dev_kfree_skb_any(skb);
		return;
	}
	ctx = READ_ONCE(dev->mt76.woe);
	if (unlikely(!ctx || !ctx->kcore || !READ_ONCE(ctx->rx.enabled))) {
		dev_kfree_skb_any(skb);
		return;
	}
	if (unlikely(!ferro_wifi_rro_validate_trap_hdr(info->trap_type,
						       info->reorder_flag,
						       info->low_power_flag,
						       skb->len) ||
		     skb_copy_bits(skb, 0, &dmad, sizeof(dmad)))) {
		atomic64_inc(&ctx->rx.trap_drop);
		atomic64_inc(&ctx->rx.trap_drop_hdr);
		dev_kfree_skb_any(skb);
		return;
	}
	dev_kfree_skb_any(skb);
	mt7996_zte_woe_rx_trap_dmad(dev, ctx, info, &dmad, false);
}

#ifdef ZTE_WOE_RX_RAW_TRAP_API
static void mt7996_zte_woe_rx_trap_raw_cb(void *priv,
					  const struct zte_wifi_rx_trap_info *info,
					  const void *data, unsigned int len)
{
	struct mt7996_dev *dev = priv;
	struct mt7996_zte_woe_ctx *ctx;
	struct mt76_rro_rxdmad_c dmad;

	if (unlikely(!dev || !info || !data))
		return;
	ctx = READ_ONCE(dev->mt76.woe);
	if (unlikely(!ctx || !ctx->kcore || !READ_ONCE(ctx->rx.enabled)))
		return;
	if (unlikely(!ferro_wifi_rro_validate_trap_hdr(info->trap_type,
						       info->reorder_flag,
						       info->low_power_flag,
						       len))) {
		atomic64_inc(&ctx->rx.trap_drop);
		atomic64_inc(&ctx->rx.trap_drop_hdr);
		return;
	}
	memcpy(&dmad, data, sizeof(dmad));
	mt7996_zte_woe_rx_trap_dmad(dev, ctx, info, &dmad, true);
}

static void mt7996_zte_woe_rx_trap_flush_cb(void *priv,
					    struct napi_struct *napi)
{
	struct mt7996_dev *dev = priv;
	struct mt76_dev *mdev;
	struct mt7996_zte_woe_ctx *ctx;

	if (unlikely(!dev))
		return;
	mdev = &dev->mt76;
	ctx = READ_ONCE(mdev->woe);
	if (unlikely(!ctx || !READ_ONCE(ctx->rx.enabled)))
		return;

	rcu_read_lock();
	spin_lock_bh(&ctx->rx.deliver_lock);
	if (!skb_queue_empty(&mdev->rx_skb[MT_RXQ_RRO_RXDMAD_C]))
		mt76_rx_poll_complete(mdev, MT_RXQ_RRO_RXDMAD_C, napi);
	spin_unlock_bh(&ctx->rx.deliver_lock);
	rcu_read_unlock();
}
#endif

int mt7996_zte_woe_rxdmad_c_poll(struct napi_struct *napi, int budget)
{
	struct mt76_dev *mdev = mt76_priv(napi->dev);
	struct mt7996_dev *dev = container_of(mdev, struct mt7996_dev, mt76);
	struct mt7996_zte_woe_ctx *ctx = READ_ONCE(mdev->woe);
	struct mt76_queue *q = &mdev->q_rx[MT_RXQ_RRO_RXDMAD_C];
	__le16 *emi_didx_va;
	struct fwk_emi_didx_advance adv;
	u16 didx, hw_didx = 0;
	unsigned long flags;
	bool advanced, has_more = false;
	int done = 0, loops = 0;

	if (unlikely(!ctx || !ctx->kcore || !READ_ONCE(ctx->rx.bound))) {
		smp_rmb();
		return mt76_dma_rx_poll(napi, budget);
	}
	if (unlikely(!budget))
		return 0;
	if (unlikely(!READ_ONCE(ctx->rx.enabled))) {
		napi_complete_done(napi, 0);
		return 0;
	}
	if (unlikely(!dev->wed_rro.emi_rings_dma.ptr || !q->ndesc || !q->regs)) {
		if (napi_complete_done(napi, 0))
			mt7996_irq_enable(dev, MT_INT_RX(MT_RXQ_RRO_RXDMAD_C));
		return 0;
	}

	emi_didx_va = &dev->wed_rro.emi_rings_dma.ptr->ring[0].idx;
	do {
		didx = le16_to_cpu(READ_ONCE(*emi_didx_va));
		dma_rmb();

		spin_lock_irqsave(&ctx->rx.emi_lock, flags);
		advanced = ferro_wifi_rro_emi_poll_didx(ctx->kcore, didx, &adv);
		spin_unlock_irqrestore(&ctx->rx.emi_lock, flags);
		if (advanced) {
			woe_set_rx_wr_index(0, 0, adv.new_didx);
			atomic64_inc(&ctx->rx.didx_pushes);
			done++;
		}

		hw_didx = (u16)(readl(&q->regs->dma_idx) & GENMASK(15, 0));
		spin_lock_irqsave(&ctx->rx.emi_lock, flags);
		has_more = ferro_wifi_rro_emi_hw_has_more(ctx->kcore, hw_didx);
		spin_unlock_irqrestore(&ctx->rx.emi_lock, flags);
		if (!has_more)
			break;
	} while (++loops < budget);

	if (done && has_more)
		return budget;

	if (done >= budget)
		done = budget - 1;
	if (napi_complete_done(napi, done))
		mt7996_irq_enable(dev, MT_INT_RX(MT_RXQ_RRO_RXDMAD_C));
	return done;
}

bool mt7996_zte_woe_rx_start(struct mt7996_dev *dev)
{
	struct mt76_dev *mdev = &dev->mt76;
	struct mt7996_zte_woe_ctx *ctx = READ_ONCE(mdev->woe);
	struct mt76_queue *q = &mdev->q_rx[MT_RXQ_RRO_RXDMAD_C];
	int ret;

	if (!mt7996_zte_woe_rx_use_emi(dev)) {
		if (is_mt7990(mdev) && (q->flags & MT_QFLAG_EMI_EN)) {
			q->flags &= ~MT_QFLAG_EMI_EN;
			q->emi_cpu_idx = NULL;
			mt7996_rro_hw_init(dev);
			mt76_queue_reset(dev, q, true);
		}
		return false;
	}

	if (!ctx->kcore || !q->ndesc || !q->desc_dma || upper_32_bits(q->desc_dma) ||
	    !dev->wed_rro.emi_rings_cpu.ptr || !dev->wed_rro.emi_rings_dma.ptr)
		goto fail;

	ret = zte_wifi_register_rx_recycle_cb(0, mt7996_zte_woe_rx_recycle_pa, dev);
	if (ret)
		goto fail;

	WRITE_ONCE(ctx->rx.bound, true);
	smp_wmb();
	ret = zte_wifi_register_rx_trap_cb(mt7996_zte_woe_rx_trap_cb, dev);
	if (ret) {
		zte_wifi_unregister_rx_recycle_cb(0);
		WRITE_ONCE(ctx->rx.bound, false);
		goto fail;
	}
#ifdef ZTE_WOE_RX_RAW_TRAP_API
	ret = zte_wifi_register_rx_trap_raw_cb(mt7996_zte_woe_rx_trap_raw_cb,
					       mt7996_zte_woe_rx_trap_flush_cb,
					       dev);
	if (ret && ret != -EOPNOTSUPP) {
		zte_wifi_unregister_rx_trap_cb();
		zte_wifi_unregister_rx_recycle_cb(0);
		WRITE_ONCE(ctx->rx.bound, false);
		goto fail;
	}
#endif

	{
		unsigned long flags;

		spin_lock_irqsave(&ctx->rx.emi_lock, flags);
		ferro_wifi_rro_emi_init(ctx->kcore, (u16)q->ndesc);
		spin_unlock_irqrestore(&ctx->rx.emi_lock, flags);
	}
	WRITE_ONCE(ctx->rx.enabled, true);
	ret = zte_woe_rx_rro_bind(0, q->desc_dma, q->ndesc, q->buf_size,
				  mt7996_zte_woe_rx_rd_cb, dev);
	if (ret) {
		WRITE_ONCE(ctx->rx.enabled, false);
#ifdef ZTE_WOE_RX_RAW_TRAP_API
		zte_wifi_unregister_rx_trap_raw_cb(mt7996_zte_woe_rx_trap_raw_cb);
#endif
		zte_wifi_unregister_rx_trap_cb();
		zte_wifi_unregister_rx_recycle_cb(0);
		mt7996_zte_woe_rx_drop_trap_head(ctx);
		mt7996_zte_woe_rx_flush_amsdu(dev);
		mt7996_zte_woe_rx_purge_rx_skb(dev);
		smp_wmb();
		WRITE_ONCE(ctx->rx.bound, false);
		dev_warn(mdev->dev,
			 "WOE RX rro_bind failed (%d), falling back to host RRO RX\n",
			 ret);
		goto fail;
	}

	dev_info(mdev->dev,
		 "ZTE WOE RX RRO 3.1 active: desc_pa=%pad depth=%u buf_sz=%u\n",
		 &q->desc_dma, q->ndesc, q->buf_size);
	return true;

fail:
	mt7996_zte_woe_rx_detach_hw(dev, true);
	mt7996_rro_hw_init(dev);
	mt76_queue_reset(dev, q, true);
	return false;
}

void mt7996_zte_woe_rx_ser_drain(struct mt7996_dev *dev, bool force)
{
	struct mt7996_zte_woe_ctx *ctx = READ_ONCE(dev->mt76.woe);
	int ret;

	if (!ctx || !READ_ONCE(ctx->rx.bound))
		return;

	ret = zte_woe_rx_rro_ser_drain_idm(0);
	mt7996_zte_woe_rx_drop_trap_head(ctx);
	mt7996_zte_woe_rx_flush_amsdu(dev);
	mt7996_zte_woe_rx_purge_rx_skb(dev);
	if (force || !ctx->rx.ser_part1_ok || ret) {
		if (!force)
			dev_warn(dev->mt76.dev,
				 "WOE RX SER drain/part1 failed (%d), falling back to host RRO RX\n",
				 ret);
		mt7996_zte_woe_rx_detach_hw(dev, true);
	}
}

void mt7996_zte_woe_rx_ser_part2(struct mt7996_dev *dev)
{
	struct mt7996_zte_woe_ctx *ctx = READ_ONCE(dev->mt76.woe);
	struct mt76_queue *q = &dev->mt76.q_rx[MT_RXQ_RRO_RXDMAD_C];
	unsigned long flags;
	int ret;

	if (!ctx || !READ_ONCE(ctx->rx.bound))
		return;

	if (ctx->kcore) {
		spin_lock_irqsave(&ctx->rx.emi_lock, flags);
		ferro_wifi_rro_emi_reset(ctx->kcore);
		spin_unlock_irqrestore(&ctx->rx.emi_lock, flags);
	}
	WRITE_ONCE(ctx->rx.enabled, true);
	ret = zte_woe_rx_rro_ser_part2(0);
	if (ret) {
		WRITE_ONCE(ctx->rx.enabled, false);
		dev_warn(dev->mt76.dev,
			 "WOE RX SER part2 failed (%d), falling back to host RRO RX\n",
			 ret);
		mt7996_zte_woe_rx_detach_hw(dev, true);
		mt7996_rro_hw_init(dev);
		mt76_queue_reset(dev, q, true);
		mt76_queue_rx_reset(dev, MT_RXQ_RRO_RXDMAD_C);
	}
}

void mt7996_zte_woe_rx_cleanup(struct mt7996_dev *dev)
{
	struct mt7996_zte_woe_ctx *ctx = READ_ONCE(dev->mt76.woe);

	if (!ctx || !READ_ONCE(ctx->rx.bound))
		return;

	(void)zte_woe_rx_rro_ser_drain_idm(0);
	mt7996_zte_woe_rx_detach_hw(dev, true);
}

bool mt7996_zte_woe_sta_hw_active(struct mt7996_dev *dev, const u8 *mac,
				  unsigned long max_age_jiffies)
{
	return dev && mac && mt76_zte_woe_active(&dev->mt76) &&
	       zte_wifi_sta_is_hw_active(mac, max_age_jiffies);
}

bool mt7996_zte_woe_sta_get_hw_stats(struct mt7996_dev *dev, const u8 *mac,
				     u64 *rx_pkts, u64 *rx_bytes,
				     u64 *tx_pkts, u64 *tx_bytes)
{
	return dev && mac && mt76_zte_woe_active(&dev->mt76) &&
	       zte_wifi_sta_get_hw_stats(mac, rx_pkts, rx_bytes, tx_pkts, tx_bytes);
}

void mt7996_zte_woe_rx_debugfs_show(struct mt7996_dev *dev,
				    struct seq_file *s)
{
	struct mt7996_zte_woe_ctx *ctx = READ_ONCE(dev->mt76.woe);
	struct fwk_r24_counters r24 = {};
	u16 ta_cnt = 0;

	if (!ctx) {
		seq_puts(s,
			 "enabled=0 rls_ok=0 rls_miss=0 rls_bad_magic=0 "
			 "trap_ok=0 trap_drop=0 trap_dup=0 didx_pushes=0 "
			 "cidx_updates=0 ta_aliases=0 ser_recycles=0 "
			 "trap_drop_reasons=hdr:0,tok:0,rep:0,old:0,pn:0,len:0,frag:0,rxchk:0,oom:0 "
			 "r24_mc_bc=0 r24_non_hdrt=0 r24_null_ndata=0 r24_non_data=0 r24_uc_hdrt=0\n");
		return;
	}

	if (ctx->kcore) {
		spin_lock_bh(&ctx->rx.trap_lock);
		ferro_wifi_rro_get_r24_counters(ctx->kcore, &r24);
		spin_unlock_bh(&ctx->rx.trap_lock);

		mutex_lock(&ctx->rx.ta_lock);
		ta_cnt = ferro_wifi_rro_ta_count(ctx->kcore);
		mutex_unlock(&ctx->rx.ta_lock);
	}

	seq_printf(s,
		   "enabled=%u rls_ok=%lld rls_miss=%lld rls_bad_magic=%lld "
		   "trap_ok=%lld trap_drop=%lld trap_dup=%lld "
		   "didx_pushes=%lld cidx_updates=%lld ta_aliases=%u "
		   "ser_recycles=%lld "
		   "trap_drop_reasons=hdr:%lld,tok:%lld,rep:%lld,old:%lld,pn:%lld,len:%lld,frag:%lld,rxchk:%lld,oom:%lld "
		   "r24_mc_bc=%llu r24_non_hdrt=%llu r24_null_ndata=%llu r24_non_data=%llu r24_uc_hdrt=%llu\n",
		   !!READ_ONCE(ctx->rx.enabled),
		   (long long)atomic64_read(&ctx->rx.rls_ok),
		   (long long)atomic64_read(&ctx->rx.rls_miss),
		   (long long)atomic64_read(&ctx->rx.rls_bad_magic),
		   (long long)atomic64_read(&ctx->rx.trap_ok),
		   (long long)atomic64_read(&ctx->rx.trap_drop),
		   (long long)atomic64_read(&ctx->rx.trap_dup),
		   (long long)atomic64_read(&ctx->rx.didx_pushes),
		   (long long)atomic64_read(&ctx->rx.cidx_updates),
		   (unsigned int)ta_cnt,
		   (long long)atomic64_read(&ctx->rx.ser_recycles),
		   (long long)atomic64_read(&ctx->rx.trap_drop_hdr),
		   (long long)atomic64_read(&ctx->rx.trap_drop_tok),
		   (long long)atomic64_read(&ctx->rx.trap_drop_repeat),
		   (long long)atomic64_read(&ctx->rx.trap_drop_oldpkt),
		   (long long)atomic64_read(&ctx->rx.trap_drop_pn),
		   (long long)atomic64_read(&ctx->rx.trap_drop_len),
		   (long long)atomic64_read(&ctx->rx.trap_drop_frag),
		   (long long)atomic64_read(&ctx->rx.trap_drop_rxchk),
		   (long long)atomic64_read(&ctx->rx.trap_drop_oom),
		   (unsigned long long)r24.mc_bc,
		   (unsigned long long)r24.non_hdrt,
		   (unsigned long long)r24.null_ndata,
		   (unsigned long long)r24.non_data,
		   (unsigned long long)r24.uc_hdrt);
}

/* -------------------------------------------------------------------------
 * L1 SER Recovery & Detach (Delegated to `ferro_wifi_ser_*`)
 * ------------------------------------------------------------------------- */
void mt7996_zte_woe_ser_begin(struct mt7996_dev *dev)
{
	struct mt7996_zte_woe_ctx *ctx = dev->mt76.woe;
	struct fwk_ser_action sact;

	if (!ctx || !ctx->kcore || !READ_ONCE(ctx->active) || ctx->ser_in_progress)
		return;
	ctx->ser_l1_recover = true;
	ferro_wifi_ser_begin(ctx->kcore, READ_ONCE(ctx->rx.bound),
			     ctx->ps.tcf, &sact);
	zte_woe_ser_begin();
}

void mt7996_zte_woe_ser_enter(struct mt7996_dev *dev)
{
	struct mt7996_zte_woe_ctx *ctx = dev->mt76.woe;
	struct fwk_ser_action sact;
	unsigned int i;

	if (!ctx || ctx->ser_in_progress)
		return;
	WRITE_ONCE(ctx->ser_in_progress, true);
	WRITE_ONCE(ctx->active, false);

	if (ctx->kcore) {
		ferro_wifi_ser_enter_quiesce(ctx->kcore, READ_ONCE(ctx->rx.bound),
					     ctx->ps.tcf, &sact);
		mt7996_woe_ps_stop(&ctx->ps, sact.ser_epoch);
	} else {
		mt7996_woe_ps_stop(&ctx->ps, 1);
	}

	/* Enforced by SER FSM: quiesce WOE RX RRO ring 0 BEFORE fencing TX bands. */
	if (READ_ONCE(ctx->rx.bound)) {
		int rx_ret;

		WRITE_ONCE(ctx->rx.enabled, false);
		rx_ret = zte_woe_rx_rro_ser_part1(0);
		ctx->rx.ser_part1_ok = (rx_ret == 0);
		if (ctx->kcore)
			ferro_wifi_ser_on_rx_quiesced(ctx->kcore, rx_ret, &sact);
		if (rx_ret)
			dev_warn(dev->mt76.dev, "WOE RX SER part1 failed: %d\n",
				 rx_ret);
	}

	for (i = 0; i < ZTE_WOE_MAX_PORTS; i++) {
		struct mt7996_woe_band *b = &ctx->bands[i];

		b->reset_ready = false;
		if (b->enabled && !woe_set_ser_mode(i, 1))
			b->reset_ready = true;
	}
	for (i = 0; i < ZTE_WOE_MAX_PORTS; i++) {
		struct mt7996_woe_band *b = &ctx->bands[i];
		unsigned int n;

		if (b->reset_ready) {
			for (n = 0; n < MT7996_ZTE_WOE_SER_READY_LOOPS; n++) {
				if (woe_get_ser_tx_ready(i))
					break;
				usleep_range(100, 150);
			}
			b->reset_ready = n < MT7996_ZTE_WOE_SER_READY_LOOPS;
		}
		if (b->enabled && !b->reset_ready)
			dev_warn(dev->mt76.dev,
				 "WOE%u not idle, leaving port fenced\n", i);
		if (b->tx_q && woe_enable(i, 0U))
			b->reset_ready = false;
		WRITE_ONCE(b->enabled, false);
		if (b->configured)
			zte_woe_unregister_wifi_ops(i);
		b->configured = false;
	}
}

static void mt7996_woe_detach(struct mt7996_dev *dev, bool probe_rollback)
{
	struct mt76_dev *mdev = &dev->mt76;
	struct mt7996_zte_woe_ctx *ctx = mdev->woe;
	struct fwk_ser_action sact;
	unsigned int i;

	if (!ctx || WARN_ON_ONCE(!ctx->ser_in_progress))
		return;
	if (ctx->kcore)
		ferro_wifi_ser_rollback(ctx->kcore, 0, &sact);
	if (ctx->rx.bound)
		mt7996_zte_woe_rx_detach_hw(dev, true);
	mt7996_zte_woe_del_ta_aliases(ctx, NULL);

	for (i = 0; i < ZTE_WOE_MAX_PORTS; i++) {
		struct mt7996_woe_band *b = &ctx->bands[i];

		if (!b->tx_q)
			continue;
		if (zte_woe_set_tx_wr_ptr_addr(i, 0))
			b->reset_ready = false;
		if (woe_set_phyaddr_of_wifi_tx_ring_rd(i, 0))
			b->reset_ready = false;
		if (b->reset_ready && !probe_rollback && !ctx->ps.tcf &&
		    (woe_ser_reset_tx(i) || woe_set_ser_mode(i, 0)))
			dev_warn(mdev->dev, "WOE%u TX reset failed\n", i);
		b->tx_q->flags &= ~MT_QFLAG_ZTE_WOE_TX;
		if (probe_rollback)
			mt76_queue_reset(dev, b->tx_q, true);
	}
	if (ctx->ps.tcf && !probe_rollback &&
	    (!ctx->bands[0].reset_ready || !ctx->bands[1].reset_ready ||
	     zte_woe_tcf_ser_pair()))
		dev_warn(mdev->dev, "TCF pair not drained, retaining DMA fence\n");
	if (ctx->red_relaxed)
		zte_woe_tm_red_relax(false);
	mdev->token_start = ctx->native_token_start;
	mdev->token_size = ctx->native_token_size;
	WRITE_ONCE(mdev->woe, NULL);
	if (ctx->ser_l1_recover) {
		ctx->ser_l1_recover = false;
		zte_woe_ser_abort();
	}
}

bool mt7996_zte_woe_ser_reset(struct mt7996_dev *dev)
{
	struct mt76_dev *mdev = &dev->mt76;
	struct mt7996_zte_woe_ctx *ctx = mdev->woe;
	struct fwk_ser_action sact;
	unsigned int i;
	int cpu, reset_err = 0;

	if (!ctx || !ctx->kcore || !ctx->ser_l1_recover || !ctx->ser_in_progress)
		return false;

	ferro_wifi_ser_on_tx_fenced(ctx->kcore,
				    ctx->bands[0].tx_q && ctx->bands[0].reset_ready,
				    ctx->bands[1].tx_q && ctx->bands[1].reset_ready,
				    &sact);
	if (sact.phase != FWK_SER_PHASE_RESETTING_TX)
		return false;

	if (sact.step_flags & FWK_SER_STEP_RESET_TCF_PAIR) {
		reset_err = zte_woe_tcf_ser_pair();
	} else {
		for (i = 0; i < ZTE_WOE_MAX_PORTS && !reset_err; i++)
			reset_err = woe_ser_reset_tx(i);
		for (i = 0; i < ZTE_WOE_MAX_PORTS && !reset_err; i++)
			reset_err = woe_set_ser_mode(i, 0);
	}
	if (reset_err) {
		ferro_wifi_ser_on_tx_reset_done(ctx->kcore, reset_err, &sact);
		goto fail_fence;
	}

	if (ctx->pcpu_free) {
		for_each_possible_cpu(cpu)
			ferro_wifi_tx_free_batch_reset(per_cpu_ptr(ctx->pcpu_free, cpu));
	}
	for (i = 0; i < ZTE_WOE_MAX_PORTS; i++) {
		struct mt7996_woe_band *b = &ctx->bands[i];
		unsigned long flags;

		spin_lock_irqsave(&b->cpu_tx_lock, flags);
		ferro_wifi_tx_dmad_reset(ctx->kcore, i);
		WRITE_ONCE(b->cpu_dmad_pending, false);
		spin_unlock_irqrestore(&b->cpu_tx_lock, flags);
	}

	ferro_wifi_ser_on_tx_reset_done(ctx->kcore, 0, &sact);
	for (i = 0; i < ZTE_WOE_MAX_PORTS; i++) {
		struct mt7996_woe_band *b = &ctx->bands[i];

		if (zte_woe_register_wifi_ops(i, &mt7996_zte_woe_hw_ops, b)) {
			while (i) {
				--i;
				zte_woe_unregister_wifi_ops(i);
				ctx->bands[i].configured = false;
			}
			ferro_wifi_ser_on_rebind_done(ctx->kcore, false, false, &sact);
			goto fail_fence;
		}
		b->configured = true;
	}
	ferro_wifi_ser_on_rebind_done(ctx->kcore, true, true, &sact);
	return sact.phase == FWK_SER_PHASE_RESUMING;

fail_fence:
	for (i = 0; i < ZTE_WOE_MAX_PORTS; i++) {
		(void)woe_set_ser_mode(i, 1);
		ctx->bands[i].reset_ready = false;
	}
	return false;
}

void mt7996_zte_woe_ser_resume(struct mt7996_dev *dev, bool recovered)
{
	struct mt76_dev *mdev = &dev->mt76;
	struct mt7996_zte_woe_ctx *ctx = mdev->woe;
	struct mt76_queue *q[ZTE_WOE_MAX_PORTS] = {};
	struct fwk_ser_action sact;
	unsigned int i;
	int en_err = 0;

	if (!ctx || !ctx->kcore || !ctx->ser_l1_recover)
		return;

	if (recovered) {
		for (i = 0; i < ZTE_WOE_MAX_PORTS; i++) {
			struct mt7996_woe_band *b = &ctx->bands[i];

			if (!b->configured || !b->tx_q || woe_enable(i, 1U)) {
				en_err = -EIO;
				break;
			}
			WRITE_ONCE(b->enabled, true);
		}
	}

	ferro_wifi_ser_on_resume_done(ctx->kcore, recovered, en_err, &sact);
	if (sact.phase == FWK_SER_PHASE_RUNNING) {
		ctx->ser_l1_recover = false;
		WRITE_ONCE(ctx->ser_in_progress, false);
		WRITE_ONCE(ctx->active, true);
		zte_woe_ser_commit();
		mt7996_woe_ps_resume(&ctx->ps, sact.ser_epoch);
		dev_info(mdev->dev, "WOE L1 SER recovered in place\n");
		return;
	}

	/* Deterministic rollback to native TX */
	{
		bool rx_was_bound = READ_ONCE(ctx->rx.bound);
		u32 glo_mask = MT_WFDMA0_GLO_CFG_TX_DMA_EN |
			       (rx_was_bound ? MT_WFDMA0_GLO_CFG_RX_DMA_EN : 0);
		u32 hif1_ofs = MT_WFDMA0_PCIE1(0) - MT_WFDMA0(0);
		u32 glo_prev, glo_hif2_prev = 0;

		if (rx_was_bound) {
			WRITE_ONCE(ctx->rx.enabled, false);
			(void)zte_woe_rx_rro_ser_part1(0);
		}
		for (i = 0; i < ZTE_WOE_MAX_PORTS; i++) {
			struct mt7996_woe_band *b = &ctx->bands[i];

			q[i] = b->tx_q;
			b->reset_ready = false;
			if (b->enabled)
				(void)woe_enable(i, 0U);
			WRITE_ONCE(b->enabled, false);
			(void)woe_set_ser_mode(i, 1);
			if (b->configured)
				zte_woe_unregister_wifi_ops(i);
			b->configured = false;
		}
		glo_prev = mt76_rr(dev, MT_WFDMA0_GLO_CFG) & glo_mask;
		mt76_clear(dev, MT_WFDMA0_GLO_CFG, glo_mask);
		if (dev->hif2) {
			glo_hif2_prev = mt76_rr(dev, MT_WFDMA0_GLO_CFG + hif1_ofs) &
					glo_mask;
			mt76_clear(dev, MT_WFDMA0_GLO_CFG + hif1_ofs, glo_mask);
		}
		usleep_range(1000, 2000);
		if (rx_was_bound)
			mt7996_zte_woe_rx_cleanup(dev);
		mt7996_zte_woe_exit(dev);
		for (i = 0; i < ZTE_WOE_MAX_PORTS; i++) {
			if (q[i])
				mt76_queue_reset(dev, q[i], true);
		}
		if (rx_was_bound && dev->mt76.hwrro_mode == MT76_HWRRO_V3_1 &&
		    !mt76_npu_device_active(&dev->mt76)) {
			mt7996_rro_hw_init(dev);
			mt76_queue_reset(dev,
					 &dev->mt76.q_rx[MT_RXQ_RRO_RXDMAD_C],
					 true);
			mt76_queue_rx_reset(dev, MT_RXQ_RRO_RXDMAD_C);
		}
		if (glo_prev)
			mt76_set(dev, MT_WFDMA0_GLO_CFG, glo_prev);
		if (dev->hif2 && glo_hif2_prev)
			mt76_set(dev, MT_WFDMA0_GLO_CFG + hif1_ofs, glo_hif2_prev);
		dev_warn(mdev->dev,
			 "WOE disabled after L1 SER resume failure, using native TX\n");
	}
}

void mt7996_zte_woe_attach_queues(struct mt7996_dev *dev,
				  struct mt7996_phy *phy2)
{
	struct mt76_dev *mdev = &dev->mt76;
	struct mt7996_zte_woe_ctx *ctx = mdev->woe;
	struct mt76_queue *q[2] = {
		dev->mphy.q_tx[MT_TXQ_BE],
		phy2 ? phy2->mt76->q_tx[MT_TXQ_BE] : NULL,
	};
	u32 cidx[2], didx[2];
	unsigned int i;

	if (!ctx || ctx->active)
		return;
	if (!q[0] || !q[1] || q[0] == q[1] || mdev->token_count)
		goto fail;
	for (i = 0; i < ARRAY_SIZE(q); i++) {
		phys_addr_t base;

		if (!q[i]->regs || !q[i]->desc || q[i]->queued || !q[i]->ndesc)
			goto fail;
		base = ctx->bar0_pa + ((u8 __iomem *)q[i]->regs -
				       (u8 __iomem *)mdev->mmio.regs);
		if (upper_32_bits(base + sizeof(struct mt76_queue_regs) - 1))
			goto fail;
		cidx[i] = base + offsetof(struct mt76_queue_regs, cpu_idx);
		didx[i] = base + offsetof(struct mt76_queue_regs, dma_idx);
	}
	for (i = 0; i < ARRAY_SIZE(q); i++) {
		ctx->bands[i].tx_q = q[i];
		if (zte_woe_set_tx_wr_ptr_addr(i, cidx[i]) ||
		    woe_set_phyaddr_of_wifi_tx_ring_rd(i, didx[i]))
			goto fail;
	}
	WRITE_ONCE(ctx->active, true);
	for (i = 0; i < ARRAY_SIZE(q); i++) {
		if (!mt7996_woe_op_tx_sync_idx(mdev, q[i]))
			goto fail;
		q[i]->flags |= MT_QFLAG_ZTE_WOE_TX;
	}
	if (!zte_woe_tm_red_relax(true))
		ctx->red_relaxed = true;
	for (i = 0; i < ARRAY_SIZE(q); i++) {
		if (woe_enable(i, 1U))
			goto fail;
		WRITE_ONCE(ctx->bands[i].enabled, true);
	}
	return;

fail:
	mt7996_zte_woe_ser_enter(dev);
	mt7996_woe_detach(dev, true);
	dev_warn(mdev->dev, "WOE queue setup failed, using native TX\n");
}

void mt7996_zte_woe_quiesce(struct mt7996_dev *dev, bool probe_failed)
{
	struct mt76_dev *mdev = &dev->mt76;
	struct mt7996_zte_woe_ctx *ctx = mdev->woe;

	mt7996_woe_clear_ref(dev);
	if (!ctx || ctx->ser_in_progress)
		return;

	if (mdev->tx_napi.dev) {
		int irq = to_pci_dev(mdev->dev)->irq;

		dev->recovery.hw_init_done = false;
		clear_bit(MT76_STATE_INITIALIZED, &dev->mphy.state);
		mt7996_irq_disable(dev, ~0U);
		if (probe_failed) {
			synchronize_irq(irq);
			if (dev->hif2)
				synchronize_irq(dev->hif2->irq);
		} else {
			devm_free_irq(mdev->dev, irq, dev);
			if (dev->hif2)
				devm_free_irq(mdev->dev, dev->hif2->irq, dev);
		}
		tasklet_kill(&mdev->irq_tasklet);
		cancel_work_sync(&dev->dump_work);
		cancel_work_sync(&dev->reset_work);
		napi_disable(&mdev->tx_napi);
		synchronize_net();
		tasklet_kill(&mdev->irq_tasklet);
		cancel_work_sync(&dev->wed_rro.work);
		mt76_worker_teardown(&mdev->tx_worker);
	}

	mt7996_zte_woe_ser_enter(dev);
}

void mt7996_zte_woe_exit(struct mt7996_dev *dev)
{
	if (!dev->mt76.woe)
		return;
	mt7996_woe_detach(dev, false);
	dev->mt76.woe_ops = NULL;
}

/* -------------------------------------------------------------------------
 * TX_FREE Collect, WTBL Poll Throttle & TX BA Scheduler (`ferro_wifi_*`)
 * ------------------------------------------------------------------------- */
bool mt7996_zte_woe_tx_free_collect(struct mt7996_dev *dev, u16 token_id,
				    struct mt76_wcid *wcid)
{
	struct mt7996_zte_woe_ctx *ctx = dev->mt76.woe;
	struct fwk_free_batch *batch;
	struct fwk_tx_free_collect_result res;

	if (!ctx || !ctx->kcore || !READ_ONCE(ctx->active) || !ctx->pcpu_free)
		return false;

	local_bh_disable();
	batch = this_cpu_ptr(ctx->pcpu_free);
	ferro_wifi_tx_free_collect(ctx->kcore, batch, token_id,
				   wcid && wcid->sta,
				   wcid ? wcid->phy_idx : 0, &res);
	if (unlikely(res.hw_cross_band && wcid)) {
		struct mt7996_sta_link *link =
			container_of(wcid, struct mt7996_sta_link, wcid);

		atomic_inc(&link->hw_cross_band);
	}
	if (res.should_flush && res.band_idx < ZTE_WOE_MAX_PORTS)
		mt7996_woe_drain_free(&ctx->bands[res.band_idx], batch,
				      res.defer_sync);
	local_bh_enable();
	return res.claimed_by_woe;
}

bool mt7996_zte_woe_should_poll_sta(struct mt7996_dev *dev, u16 idx)
{
	struct mt7996_zte_woe_ctx *ctx = READ_ONCE(dev->mt76.woe);
	unsigned long flags;
	bool should;

	if (!ctx || !ctx->kcore)
		return true;
	spin_lock_irqsave(&ctx->wtbl_poll_lock, flags);
	should = ferro_wifi_should_poll_sta(ctx->kcore, READ_ONCE(ctx->active),
					    idx, mt7996_woe_now_us());
	spin_unlock_irqrestore(&ctx->wtbl_poll_lock, flags);
	return should;
}

void mt7996_zte_woe_check_tx_ba(struct mt7996_dev *dev,
				struct mt76_wcid *wcid, u8 tid)
{
	struct mt7996_zte_woe_ctx *ctx;
	struct mt76_wcid *def_wcid;
	struct ieee80211_sta *sta;
	struct mt7996_sta *msta;
	struct fwk_ba_check_request req = {};
	u16 out_wcid = 0;
	u8 out_tid = 0;

	if (!dev || !wcid)
		return;
	ctx = dev->mt76.woe;
	if (!ctx || !ctx->kcore || !READ_ONCE(ctx->active))
		return;

	def_wcid = READ_ONCE(wcid->def_wcid) ?: wcid;
	sta = wcid_to_sta(def_wcid);
	msta = sta ? (void *)sta->drv_priv : NULL;

	req.woe_active = true;
	req.wcid_idx = wcid->idx;
	req.def_wcid_idx = READ_ONCE(wcid->def_wcid) ? def_wcid->idx : FWK_WCID_NONE;
	req.wcid_is_sta = wcid->sta;
	req.wcid_sta_disabled = wcid->sta_disabled;
	req.def_is_sta = def_wcid->sta;
	req.def_sta_disabled = def_wcid->sta_disabled;
	req.sta_wme = sta && sta->wme;
	req.is_mlo = sta && sta->mlo;
	req.mlo_target = sta && mt7996_zte_woe_mlo_target(sta);
	req.def_is_deflink = msta && def_wcid == &msta->deflink.wcid;
	req.woe_vport = msta ? READ_ONCE(msta->deflink.woe_vport) : 0;
	req.woe_mld_secure = msta && READ_ONCE(msta->deflink.woe_mld_secure);
	req.has_ht = sta && sta->deflink.ht_cap.ht_supported;
	req.has_he = sta && sta->deflink.he_cap.has_he;
	req.has_eht = sta && sta->deflink.eht_cap.has_eht;
	req.ampdu_state_mask = (u16)(READ_ONCE(def_wcid->ampdu_state) & 0xffU);
	req.tid = tid;

	{
		unsigned long flags;
		u8 dec;

		spin_lock_irqsave(&ctx->ba_lock, flags);
		dec = ferro_wifi_ba_check_tid(ctx->kcore, &req,
					      mt7996_woe_now_us(),
					      &out_wcid, &out_tid);
		spin_unlock_irqrestore(&ctx->ba_lock, flags);
		if (dec != FWK_BA_DECISION_START_SESSION)
			return;
	}

	rcu_read_lock();
	if (sta && !test_and_set_bit(out_tid, &def_wcid->ampdu_state)) {
		if (ieee80211_start_tx_ba_session(sta, out_tid, 0))
			clear_bit(out_tid, &def_wcid->ampdu_state);
	}
	rcu_read_unlock();
}

/* -------------------------------------------------------------------------
 * mac80211 VIF / STA Control-Plane Hooks (`ferro_wifi_admission_check`)
 * ------------------------------------------------------------------------- */
static struct net_device *mt7996_woe_vif_ndev(struct ieee80211_vif *vif)
{
	struct wireless_dev *wdev = vif ? ieee80211_vif_to_wdev(vif) : NULL;

	return wdev ? wdev->netdev : NULL;
}

static int mt7996_mld5_vport(struct mt7996_dev *dev, struct ieee80211_vif *vif,
			     struct ieee80211_sta *sta, struct net_device *ndev,
			     u8 *direct_id_out, u8 *direct_band_out,
			     u16 *direct_wcid_out)
{
	struct mt7996_sta *msta = (void *)sta->drv_priv;
	struct mt7996_vif *mvif = (void *)vif->drv_priv;
	struct mt7996_zte_woe_ctx *ctx = READ_ONCE(dev->mt76.woe);
	struct fwk_sta_snap snap;
	struct fwk_admission_result adm;
	struct mt7996_sta_link *ls;
	struct mt7996_vif_link *vl;
	struct ieee80211_bss_conf *conf;
	struct ieee80211_link_sta *peer;
	struct mt76_phy *phy;
	u8 bssid[ETH_ALEN] = {}, sec_bssid[ETH_ALEN] = {}, id, band;
	int ret;

	if (!ctx || !ctx->kcore)
		return -EOPNOTSUPP;

	mutex_lock(&dev->mt76.mutex);
	rcu_read_lock();
	mt7996_woe_fill_sta_snap_rcu(dev, vif, sta, msta,
				     ferro_wifi_ser_epoch(ctx->kcore), &snap);
	rcu_read_unlock();
	if (mt7996_mld5_target(sta))
		snap.flags |= FWK_STA_F_TARGET_ELIGIBLE;
	if (READ_ONCE(ctx->active) && !READ_ONCE(ctx->ser_in_progress) &&
	    READ_ONCE(ctx->bands[0].enabled) && READ_ONCE(ctx->bands[1].enabled) &&
	    dev->recovery.hw_init_done && !dev->recovery.hw_full_reset &&
	    !dev->recovery.restart)
		snap.flags |= FWK_STA_F_HW_READY;

	id = msta->deflink_id;
	band = msta->deflink.wcid.phy_idx;
	if (id < IEEE80211_MLD_MAX_NUM_LINKS && band <= 1 && msta->vif == mvif) {
		ls = mt7996_sta_link_protected(dev, msta, id);
		vl = mt7996_vif_link(dev, vif, id);
		conf = link_conf_dereference_protected(vif, id);
		peer = link_sta_dereference_protected(sta, id);

		if (ls == &msta->deflink &&
		    ls->wcid.idx < MT7996_ZTE_WOE_WTBL_MAX &&
		    rcu_access_pointer(dev->mt76.wcid[ls->wcid.idx]) == &ls->wcid &&
		    vl && conf && peer &&
		    peer == &sta->deflink && peer->sta == sta &&
		    peer->link_id == id && conf->link_id == id) {
			snap.def.bss_idx = vl->mt76.idx;
			if (test_bit(MT_WCID_FLAG_SW_CRYPTO, &vl->msta_link.wcid.flags))
				snap.def.flags |= FWK_LINK_F_SW_CRYPTO;
			if (vl->mt76.offchannel)
				snap.def.flags |= FWK_LINK_F_OFFCHANNEL;
			if (conf->enable_beacon)
				snap.def.flags |= FWK_LINK_F_BEACON_OK;
			if (conf->csa_active)
				snap.def.flags |= FWK_LINK_F_CSA_ACTIVE;
			if (peer->he_cap.has_he)
				snap.def.flags |= FWK_LINK_F_HE_CAP;
			if (peer->eht_cap.has_eht)
				snap.def.flags |= FWK_LINK_F_EHT_CAP;
			if (is_valid_ether_addr(peer->addr))
				snap.def.flags |= FWK_LINK_F_PEER_ADDR_VALID;
			if (conf->bssid && is_valid_ether_addr(conf->addr) &&
			    ether_addr_equal(conf->addr, conf->bssid) &&
			    !(!sta->mlo && ieee80211_vif_is_mld(vif) &&
			      ether_addr_equal(conf->addr, vif->addr))) {
				snap.def.flags |= FWK_LINK_F_BSSID_VALID;
				ether_addr_copy(bssid, conf->addr);
			}
			if (!sta->mlo && ether_addr_equal(peer->addr, sta->addr))
				snap.flags |= FWK_STA_F_NON_MLO_ADDR_MATCH;
			if (!is_valid_ether_addr(mvif->woe_setup_bssid[band]) ||
			    (mvif->woe_setup_bss[band] == vl->mt76.idx &&
			     ether_addr_equal(mvif->woe_setup_bssid[band], bssid)))
				snap.flags |= FWK_STA_F_SETUP_BSSID_MATCH;

			phy = mt76_vif_link_phy(&vl->mt76);
			if (phy && vl->mt76.band_idx == band &&
			    phy->band_idx == band && vl->mt76.ctx &&
			    vl->mt76.ctx->def.chan &&
			    vl->mt76.ctx->def.chan->band ==
				    (band ? NL80211_BAND_5GHZ : NL80211_BAND_2GHZ) &&
			    conf->chanreq.oper.chan == vl->mt76.ctx->def.chan)
				snap.def.flags |= FWK_LINK_F_CHAN_MATCH;

			if (sta->mlo && snap.has_sec &&
			    msta->seclink_id < IEEE80211_MLD_MAX_NUM_LINKS &&
			    msta->seclink_id != id) {
				u8 other = msta->seclink_id;
				u8 other_band = band ^ 1;
				struct mt7996_sta_link *als =
					mt7996_sta_link_protected(dev, msta, other);
				struct mt7996_vif_link *avl =
					mt7996_vif_link(dev, vif, other);
				struct ieee80211_bss_conf *alt =
					link_conf_dereference_protected(vif, other);
				struct ieee80211_link_sta *apeer =
					link_sta_dereference_protected(sta, other);
				struct mt76_phy *aphy =
					avl ? mt76_vif_link_phy(&avl->mt76) : NULL;

				if (als && avl && alt && apeer && als != ls &&
				    apeer->sta == sta && apeer->link_id == other &&
				    alt->link_id == other) {
					snap.sec.bss_idx = avl->mt76.idx;
					if (test_bit(MT_WCID_FLAG_SW_CRYPTO,
						     &avl->msta_link.wcid.flags))
						snap.sec.flags |= FWK_LINK_F_SW_CRYPTO;
					if (avl->mt76.offchannel)
						snap.sec.flags |= FWK_LINK_F_OFFCHANNEL;
					if (alt->enable_beacon)
						snap.sec.flags |= FWK_LINK_F_BEACON_OK;
					if (alt->csa_active)
						snap.sec.flags |= FWK_LINK_F_CSA_ACTIVE;
					if (apeer->eht_cap.has_eht)
						snap.sec.flags |= FWK_LINK_F_EHT_CAP;
					if (is_valid_ether_addr(apeer->addr))
						snap.sec.flags |= FWK_LINK_F_PEER_ADDR_VALID;
					if (alt->bssid && is_valid_ether_addr(alt->addr) &&
					    ether_addr_equal(alt->addr, alt->bssid)) {
						snap.sec.flags |= FWK_LINK_F_BSSID_VALID;
						ether_addr_copy(sec_bssid, alt->addr);
					}
					if (other_band <= 1 &&
					    (!is_valid_ether_addr(mvif->woe_setup_bssid[other_band]) ||
					     (mvif->woe_setup_bss[other_band] == avl->mt76.idx &&
					      ether_addr_equal(mvif->woe_setup_bssid[other_band],
							       sec_bssid))))
						snap.flags |= FWK_STA_F_SEC_BSSID_MATCH;
					if (!ether_addr_equal(apeer->addr, peer->addr) &&
					    !ether_addr_equal(conf->addr, alt->addr))
						snap.flags |= FWK_STA_F_DISTINCT_LINK_ADDRS;
					if (aphy && avl->mt76.band_idx == other_band &&
					    aphy->band_idx == other_band &&
					    avl->mt76.ctx && avl->mt76.ctx->def.chan &&
					    avl->mt76.ctx->def.chan->band ==
						    (other_band ? NL80211_BAND_5GHZ :
								  NL80211_BAND_2GHZ) &&
					    alt->chanreq.oper.chan ==
						    avl->mt76.ctx->def.chan)
						snap.sec.flags |= FWK_LINK_F_CHAN_MATCH;
				}
			}
		}
	}

	{
		unsigned long ps_flags;

		spin_lock_irqsave(&ctx->ps.lock, ps_flags);
		ferro_wifi_admission_check(ctx->kcore, &snap, &adm);
		spin_unlock_irqrestore(&ctx->ps.lock, ps_flags);
	}
	if (adm.mark_t2lm_suspended) {
		WRITE_ONCE(msta->woe_t2lm_disabled_links, adm.t2lm_disabled_mask);
		msta->woe_t2lm_suspended = true;
	}
	mutex_unlock(&dev->mt76.mutex);

	if (!adm.admitted)
		return adm.errno_val;
	if (ctx != READ_ONCE(dev->mt76.woe) || READ_ONCE(ctx->ser_in_progress) ||
	    !READ_ONCE(ctx->active))
		return -EAGAIN;

	{
		bool direct_is_sec = sta->mlo && snap.has_sec &&
				     adm.band_idx == snap.sec.band_idx &&
				     adm.setup_wcid == snap.sec.wcid;
		const u8 *direct_bssid = direct_is_sec ? sec_bssid : bssid;
		u8 direct_id = direct_is_sec ? snap.seclink_id : id;
		bool start_fenced = sta->mlo && !READ_ONCE(zte_mlo_ps_bypass);

		if (sta->mlo)
			ret = zte_wifi_mld_add_ps(ndev, direct_bssid,
						  adm.bss_idx, adm.setup_wcid,
						  sta->addr, zte_mld5_direct,
						  adm.band_idx, start_fenced);
		else if (adm.band_idx)
			ret = zte_wifi_mld5_add(ndev, direct_bssid, adm.bss_idx,
						adm.setup_wcid, sta->addr,
						zte_mld5_direct);
		else
			ret = zte_wifi_mld_add(ndev, direct_bssid, adm.bss_idx,
					       adm.setup_wcid, sta->addr,
					       zte_mld5_direct, adm.band_idx);
		if (ret < 0)
			return ret;
		if (zte_mld5_direct && (u32)ret >= MT7996_PS_BASE &&
		    (u32)ret < MT7996_PS_END) {
			unsigned long ps_flags;

			spin_lock_irqsave(&ctx->ps.lock, ps_flags);
			WRITE_ONCE(ctx->ps.peers[ret - MT7996_PS_BASE].latched_start_fenced,
				   start_fenced ? 2U : 1U);
			spin_unlock_irqrestore(&ctx->ps.lock, ps_flags);
		}
		if (zte_mld5_direct) {
			mvif->woe_setup_bss[adm.band_idx] = adm.bss_idx;
			ether_addr_copy(mvif->woe_setup_bssid[adm.band_idx],
					direct_bssid);
			if (direct_id_out)
				*direct_id_out = direct_id;
			if (direct_band_out)
				*direct_band_out = adm.band_idx;
			if (direct_wcid_out)
				*direct_wcid_out = adm.setup_wcid;
		}
		dev_info_ratelimited(dev->mt76.dev,
				     "MLD band %u: link %u BSS %u vport %d WCID %u %s\n",
				     adm.band_idx, direct_id, adm.bss_idx, ret,
				     adm.setup_wcid,
				     zte_mld5_direct ? "queued" : "eligible only");
	}
	return zte_mld5_direct ? ret : -EAGAIN;
}

void mt7996_zte_mld5_unpin(struct ieee80211_vif *vif, const u8 *bssid,
			    u8 bss_idx)
{
	struct net_device *ndev;

	if (!zte_mld5_direct || (!zte_mld5_all && !zte_mld5_peer[0]))
		return;
	ndev = mt7996_woe_vif_ndev(vif);
	if (ndev)
		zte_wifi_mld5_remove(ndev, bssid, bss_idx);
}

void mt7996_zte_woe_vif_update(struct mt7996_dev *dev,
			       struct ieee80211_vif *vif,
			       u8 bss_idx, u8 band_idx,
			       const u8 *bssid, bool valid)
{
	struct net_device *ndev = mt7996_woe_vif_ndev(vif);
	int vport;

	if (!dev || !ndev)
		return;
	vport = zte_wifi_vport_register(ndev, bss_idx, band_idx);
	if (dev->mt76.woe && vport >= 16)
		zte_wltbl_bssid_update((u8)vport, bssid ? bssid : vif->addr,
				       band_idx, valid);
}

void mt7996_zte_woe_vif_remove(struct mt7996_dev *dev,
			       struct ieee80211_vif *vif, u8 band_idx)
{
	struct net_device *ndev = mt7996_woe_vif_ndev(vif);
	int vport;

	if (!dev || !ndev)
		return;
	if (dev->mt76.woe) {
		vport = zte_wifi_get_vport(ndev);
		if (vport >= 16)
			zte_wltbl_bssid_update((u8)vport, vif->addr, band_idx,
					       false);
	}
	zte_wifi_vport_unregister(ndev);
}

int mt7996_zte_woe_sta_update(struct mt7996_dev *dev,
			       struct ieee80211_vif *vif,
			       struct ieee80211_sta *sta, bool valid)
{
	struct mt7996_sta *msta = (void *)sta->drv_priv;
	struct mt7996_sta_link *link = &msta->deflink;
	struct mt7996_zte_woe_ctx *ctx = READ_ONCE(dev->mt76.woe);
	struct net_device *ndev = mt7996_woe_vif_ndev(vif);
	int parent_vport = ndev ? zte_wifi_get_vport(ndev) : -ENODEV;
	u16 wcid = valid ? link->wcid.idx :
		   (READ_ONCE(msta->woe_direct_wcid) ?: link->wcid.idx);
	u8 direct_id = READ_ONCE(msta->deflink_id);
	u8 direct_band = link->wcid.phy_idx;
	bool child_vport = false;
	int ret, vport = READ_ONCE(link->woe_vport);

	if (valid) {
		struct mt7996_vif *mvif = (void *)vif->drv_priv;

		if (!ctx || !READ_ONCE(ctx->active) || !ndev ||
		    link->wcid.sta_disabled || !link->wcid.sta)
			return -ENODEV;
		if (vif->type != NL80211_IFTYPE_AP ||
		    !(vif->offload_flags & IEEE80211_OFFLOAD_ENCAP_ENABLED) ||
		    ferro_wifi_should_withdraw_vport(
			    test_bit(MT_WCID_FLAG_SW_CRYPTO, &msta->wcid_flags) ||
			    test_bit(MT_WCID_FLAG_SW_CRYPTO, &link->wcid.flags),
			    test_bit(MT_WCID_FLAG_4ADDR, &msta->wcid_flags) ||
			    test_bit(MT_WCID_FLAG_4ADDR, &link->wcid.flags),
			    true, 0))
			return -EOPNOTSUPP;

		vport = mt7996_mld5_vport(dev, vif, sta, ndev, &direct_id,
					  &direct_band, &wcid);
		if (vport >= 16 && vport <= 47) {
			child_vport = (vport != parent_vport);
			if (!ctx || ctx != READ_ONCE(dev->mt76.woe) ||
			    !READ_ONCE(ctx->active) || READ_ONCE(ctx->ser_in_progress) ||
			    dev->recovery.restart || dev->recovery.hw_full_reset ||
			    !dev->recovery.hw_init_done) {
				WRITE_ONCE(msta->woe_direct_id, direct_id);
				WRITE_ONCE(msta->woe_direct_band, direct_band);
				WRITE_ONCE(msta->woe_direct_wcid, wcid);
				smp_store_release(&link->woe_vport, vport);
				valid = false;
				goto withdraw;
			}
			goto accepted;
		}
		if (ieee80211_vif_is_mld(vif))
			return vport < 0 ? vport : -EINVAL;
		if (test_bit(MT_WCID_FLAG_SW_CRYPTO,
			     &mvif->deflink.msta_link.wcid.flags))
			return -EOPNOTSUPP;
		vport = parent_vport;
		if (vport < 16 || vport > 47)
			return vport < 0 ? vport : -EINVAL;
	} else if (!vport) {
		return 0;
	} else {
		child_vport = (vport != parent_vport);
	}

withdraw:
	if (!valid) {
		mt7996_zte_woe_del_ta_aliases(ctx, sta->addr);
		if (ctx && ctx->kcore) {
			unsigned long flags;

			spin_lock_irqsave(&ctx->mlo_tx_lock, flags);
			ferro_wifi_mlo_clear_hyst(ctx->kcore, link->wcid.idx);
			if (wcid != link->wcid.idx)
				ferro_wifi_mlo_clear_hyst(ctx->kcore, wcid);
			spin_unlock_irqrestore(&ctx->mlo_tx_lock, flags);
		}
	}
	if (!valid && child_vport)
		mt7996_woe_ps_owner(ctx, link, sta->addr, vport, false);
	ret = zte_wltbl_sta_update(wcid, vport, sta->addr, valid);
	if (!valid && ret == -ESTALE) {
		WRITE_ONCE(link->woe_vport, 0);
		smp_wmb();
		WRITE_ONCE(msta->woe_direct_id, FWK_LINK_UNSPECIFIED);
		WRITE_ONCE(msta->woe_direct_band, 0);
		WRITE_ONCE(msta->woe_direct_wcid, 0);
		return 0;
	}
	if (ret) {
		dev_warn_ratelimited(dev->mt76.dev,
				     "WLTBL WCID %u %s failed: %d\n", wcid,
				     valid ? "publish" : "withdraw", ret);
		if (!valid && child_vport &&
		    mt76_zte_woe_active(&dev->mt76) &&
		    dev->recovery.hw_init_done && !dev->recovery.hw_full_reset) {
			dev->recovery.restart = true;
			queue_work(dev->mt76.wq, &dev->reset_work);
		}
		return ret;
	}

accepted:
	if (valid) {
		WRITE_ONCE(msta->woe_direct_id, direct_id);
		WRITE_ONCE(msta->woe_direct_band, direct_band);
		WRITE_ONCE(msta->woe_direct_wcid, wcid);
		smp_store_release(&link->woe_vport, vport);
	} else {
		WRITE_ONCE(link->woe_vport, 0);
		smp_wmb();
		WRITE_ONCE(msta->woe_direct_id, FWK_LINK_UNSPECIFIED);
		WRITE_ONCE(msta->woe_direct_band, 0);
		WRITE_ONCE(msta->woe_direct_wcid, 0);
	}
	if (valid && child_vport)
		mt7996_woe_ps_owner(ctx, link, sta->addr, vport, true);
	if (valid)
		mt7996_zte_woe_add_ta_aliases(ctx, sta);
	if (ctx && ctx->kcore && wcid < MT7996_ZTE_WOE_WTBL_MAX) {
		unsigned long flags;

		spin_lock_irqsave(&ctx->ba_lock, flags);
		ferro_wifi_ba_clear_wcid(ctx->kcore, wcid);
		if (link->wcid.idx != wcid &&
		    link->wcid.idx < MT7996_ZTE_WOE_WTBL_MAX)
			ferro_wifi_ba_clear_wcid(ctx->kcore, link->wcid.idx);
		spin_unlock_irqrestore(&ctx->ba_lock, flags);

		spin_lock_irqsave(&ctx->wtbl_poll_lock, flags);
		ferro_wifi_wtbl_poll_clear(ctx->kcore, wcid);
		if (link->wcid.idx != wcid &&
		    link->wcid.idx < MT7996_ZTE_WOE_WTBL_MAX)
			ferro_wifi_wtbl_poll_clear(ctx->kcore, link->wcid.idx);
		spin_unlock_irqrestore(&ctx->wtbl_poll_lock, flags);
	}
	return 0;
}
