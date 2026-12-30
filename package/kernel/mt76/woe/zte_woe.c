// SPDX-License-Identifier: GPL-2.0-only
/* G100S/G100P MT7993 host/direct TX and unified HW RRO RX. */

#include <linux/delay.h>
#include <linux/hex.h>
#include <linux/jiffies.h>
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

static bool zte_woe_en;   /* 默认关闭：由 /etc/modules.d/mt7996e 传 zte_woe_en=1 才启用 */
static atomic64_t zte_woe_tx_calls;
static atomic64_t zte_woe_tx_ok;
static atomic64_t zte_woe_tx_err;

module_param(zte_woe_en, bool, 0444);
/* Selection only at probe. A queue number does not grant independent
 * PLE credits: never leave the unbounded direct path open during PS.
 */
static bool zte_tcf = true;
module_param(zte_tcf, bool, 0400);
MODULE_PARM_DESC(zte_tcf, "Cold-start hardware queues on a provisioned G100S");
/* Firmware owns per-link PS scheduling.
 * Keeping partner identity/key/offchannel checks mandatory while not punting
 * an awake setup link whenever its idle partner sleeps prevents 99%+ CPU IDM
 * fallback on asymmetric-PS MLO phones (Xiaomi, Huawei, Honor).
 */
static bool zte_mld_partner_ps_gate;
module_param(zte_mld_partner_ps_gate, bool, 0644);
MODULE_PARM_DESC(zte_mld_partner_ps_gate,
		 "Punt MLO direct TX to IDM whenever the partner link sleeps (default=0)");
/* This changes only the NPU route. Never write an mt76 PS flag here. */
static bool zte_mlo_ps_pair = true;
module_param(zte_mlo_ps_pair, bool, 0644);
MODULE_PARM_DESC(zte_mlo_ps_pair,
		 "Allow a confirmed awake firmware partner to keep MLD direct TX");

static bool zte_mlo_tcf_doze = true;
module_param(zte_mlo_tcf_doze, bool, 0644);
MODULE_PARM_DESC(zte_mlo_tcf_doze,
		 "Enable bounded adaptive TCF micro-doze for verified sleeping MLO pairs (default=1)");

static unsigned int zte_mlo_tcf_doze_max_ms = 24U;
module_param(zte_mlo_tcf_doze_max_ms, uint, 0644);
MODULE_PARM_DESC(zte_mlo_tcf_doze_max_ms,
		 "Max TCF micro-doze window in ms before IDM escalation (default=24, clamped 4..28)");

static unsigned int zte_mlo_tcf_doze_pending_max = 2048U;
module_param(zte_mlo_tcf_doze_pending_max, uint, 0644);
MODULE_PARM_DESC(zte_mlo_tcf_doze_pending_max,
		 "Max WOESCH pending packets during TCF micro-doze (default=2048, clamped 256..3072)");

static unsigned int zte_mlo_tcf_doze_r16_max = 8U;
module_param(zte_mlo_tcf_doze_r16_max, uint, 0644);
MODULE_PARM_DESC(zte_mlo_tcf_doze_r16_max,
		 "Max v7 stat=3 reason=16 hits during TCF micro-doze before fuse trip (default=8)");

static unsigned int zte_mlo_tcf_doze_cooldown_ms = 80U;
module_param(zte_mlo_tcf_doze_cooldown_ms, uint, 0644);
MODULE_PARM_DESC(zte_mlo_tcf_doze_cooldown_ms,
		 "Cooldown in ms after TCF micro-doze expiry/fuse before retrying (default=80)");

static unsigned int zte_mlo_tcf_doze_fill = 16U;
module_param(zte_mlo_tcf_doze_fill, uint, 0644);
MODULE_PARM_DESC(zte_mlo_tcf_doze_fill,
		 "WOESCH TCF micro-doze fill rate unit (default=16, clamped 1..64)");

static unsigned int zte_mlo_tcf_doze_cap = 6144U;
module_param(zte_mlo_tcf_doze_cap, uint, 0644);
MODULE_PARM_DESC(zte_mlo_tcf_doze_cap,
		 "WOESCH TCF micro-doze token bucket cap bytes (default=6144, clamped 2048..16384)");

static bool zte_mlo_ps_bypass;
module_param(zte_mlo_ps_bypass, bool, 0644);
MODULE_PARM_DESC(zte_mlo_ps_bypass,
		 "Skip IDM CPU punt on MLO PS transitions (default=0)");
static unsigned int zte_mlo_ps_wake_hold_ms = 5U;
module_param(zte_mlo_ps_wake_hold_ms, uint, 0644);
MODULE_PARM_DESC(zte_mlo_ps_wake_hold_ms,
		 "Extra MLO PS wake hold in ms before reopening direct TX (default=5, max=100)");
static unsigned int zte_mlo_ps_grace_ms;
module_param(zte_mlo_ps_grace_ms, uint, 0644);
MODULE_PARM_DESC(zte_mlo_ps_grace_ms,
		 "Delay IDM for an already direct, verified sleeping MLO pair (default=0, max=100 ms)");
MODULE_PARM_DESC(zte_woe_en,
		 "Enable ZTE WOE at probe time (default=0)");
static bool zte_woe_rx = true;
module_param(zte_woe_rx, bool, 0644);
MODULE_PARM_DESC(zte_woe_rx,
		 "Use WOE RX at the next HW RRO ring allocation (default=1)");

#define MT7996_ZTE_WOE_CPU_TXD_MAX_LEN	128U
#define MT7996_ZTE_WOE_BATCH_MAX	128U
/* mt7996 WTBL 上限（MT7996_WTBL_STA 是依赖 dev 的宏，文件作用域不可用） */
#define MT7996_ZTE_WOE_WTBL_MAX			1024

#define MT7996_ZTE_WOE_SER_READY_LOOPS		500U /* 500 x 100 us = 50 ms */
#define MT7996_ZTE_WOE_BA_START_JIFFIES		HZ
#define MT7996_ZTE_WOE_STA_POLL_JIFFIES		(HZ / 4)

struct mt7996_zte_woe_free_batch {
	u16 tokens[ZTE_WOE_MAX_PORTS][MT7996_ZTE_WOE_BATCH_MAX];
	u16 count[ZTE_WOE_MAX_PORTS];
	bool need_sync[ZTE_WOE_MAX_PORTS];
};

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

	/* CPU-originated TX lockstep state */
	spinlock_t cpu_tx_lock;
	u32 pending_cpu_dmad_wr;
	bool cpu_dmad_pending;

	struct mt7996_zte_woe_ctx *parent;
};

/*
 * The WOE path cannot see mt76's per-AC queue limits. Redirect only a
 * sleeping peer's private output to IDM. RX and MCU handlers never sleep
 * or retain STA pointers. The worker also serializes against unbind, so an
 * old notification cannot be replayed after reuse of the same MAC & WCID.
 */
#define MT7996_PS_BASE		16U
#define MT7996_PS_END		47U	/* exclusive, USB owns 47 */
#define MT7996_PS_LOW		8U
#define MT7996_PS_CLEAR_MS	250U
#define MT7996_PS_WAKE_HOLD_MS	5U
#define MT7996_PS_WAKE_HOLD_NONMLO_MS 0U
#define MT7996_MLO_REARMS	2U
#define MT7996_MLO_RECHECK_MS	1000U
struct mt7996_ps_hw_snap {
	u64 idm_started, idm_done;
	u64 dmad_submitted, dmad_consumed;
	u64 partner_submitted, partner_consumed;
	u32 idm_pending;
	bool valid;
};

struct mt7996_woe_ps_peer {
	u8 mac[ETH_ALEN];
	u16 wcid;
	u8 phy_idx;
	bool bound;
	bool wanted;
	bool applied;
	bool pending;
	bool revoked;
	bool mlo, sleep_pending, drained, rearm;
	bool shaped, shape_blocked;
	bool doze_mid_checked, doze_escalate;
	bool grace;
	u16 partner_wcid;
	u32 link_gen, direct_gen;
	u32 pace_on, pace_off, pace_failed, shape_r16;
	u32 grace_on, grace_cancel, grace_expire;
	unsigned long doze_started_at, doze_deadline, doze_cooldown_until;
	bool hw_target_set;
	bool dmad_target_set;
	u8 rearms;
	u32 generation;
	u32 tcf_cookie;
	u64 idm_target, dmad_target, partner_target;
	u32 idm_waits, dmad_waits, backoffs;
	unsigned long due;
	bool timing;
	ktime_t queued_at;
	unsigned long wake_at;
	u8 retries;
};

static inline unsigned int
mt7996_ps_wake_hold_ms(const struct mt7996_woe_ps_peer *peer)
{
	if (!peer->mlo || peer->shaped)
		return MT7996_PS_WAKE_HOLD_NONMLO_MS;
	return min_t(unsigned int, READ_ONCE(zte_mlo_ps_wake_hold_ms), 100U);
}

static inline unsigned int mt7996_ps_grace_ms(void)
{
	return min_t(unsigned int, READ_ONCE(zte_mlo_ps_grace_ms), 100U);
}

static inline unsigned int mt7996_tcf_doze_max_ms(void)
{
	return clamp_t(unsigned int, READ_ONCE(zte_mlo_tcf_doze_max_ms), 4U, 28U);
}

static inline unsigned int mt7996_tcf_doze_pending_max(void)
{
	return clamp_t(unsigned int, READ_ONCE(zte_mlo_tcf_doze_pending_max), 256U, 3072U);
}

static inline unsigned int mt7996_tcf_doze_r16_max(void)
{
	return clamp_t(unsigned int, READ_ONCE(zte_mlo_tcf_doze_r16_max), 1U, 64U);
}

static inline unsigned int mt7996_tcf_doze_cooldown_ms(void)
{
	return min_t(unsigned int, READ_ONCE(zte_mlo_tcf_doze_cooldown_ms), 5000U);
}

static inline u32 mt7996_tcf_doze_fill(void)
{
	return clamp_t(u32, READ_ONCE(zte_mlo_tcf_doze_fill), 1U, 64U);
}

static inline u32 mt7996_tcf_doze_cap(void)
{
	return clamp_t(u32, READ_ONCE(zte_mlo_tcf_doze_cap), 2048U, 16384U);
}

struct mt7996_woe_ps {
	struct delayed_work work;
	struct mt7996_dev *dev;
	struct workqueue_struct *wq;
	struct mutex io;
	spinlock_t lock;
	DECLARE_BITMAP(retry_wait, MT7996_ZTE_WOE_WTBL_MAX);
	bool stopped;
	bool tcf;
	u32 tcf_generation;
	u32 mcu, updates, stale, errors;
	u32 deferred, forced, peak, clears, expired, capped;
	u32 queue_us, apply_us, nodev, reaped;
	u32 doze_active, doze_enter, doze_wake, doze_expire;
	u32 doze_fuse_pending, doze_fuse_r16, doze_cooldown_skip, doze_busy_skip;
	u32 doze_pending_peak;
	struct mt7996_woe_ps_peer peers[MT7996_PS_END - MT7996_PS_BASE];
};

struct mt7996_zte_woe_ctx {
	struct mt7996_woe_ps ps;
	bool active;
	bool ser_in_progress;
	bool ser_l1_recover;
	u16 native_token_size;
	u16 native_token_start;
	bool red_relaxed;
	phys_addr_t bar0_pa;
	struct mt7996_zte_woe_free_batch __percpu *pcpu_free;
	unsigned long sta_poll_next[MT7996_ZTE_WOE_WTBL_MAX];
	unsigned long ba_start_next[MT7996_ZTE_WOE_WTBL_MAX];
	struct mt7996_woe_band bands[ZTE_WOE_MAX_PORTS];
	struct {
		bool bound;
		bool enabled;
		bool requested;
		bool failed;
		bool ser_part1_ok;
		u32 last_didx;
		spinlock_t trap_lock;
		spinlock_t deliver_lock;
		struct sk_buff *trap_head;
		u8 trap_head_qid;
		struct mutex ta_lock;
		struct {
			bool used;
			u8 ta_mac[ETH_ALEN];
			u8 mld_mac[ETH_ALEN];
		} ta_aliases[64];
		atomic_t ta_alias_cnt;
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
		atomic64_t r24_mc_bc;
		atomic64_t r24_non_hdrt;
		atomic64_t r24_null_ndata;
		atomic64_t r24_non_data;
		atomic64_t r24_uc_hdrt;
	} rx;
};

static void mt7996_ps_hw_snapshot(struct mt7996_dev *dev, u8 band_idx, bool dual,
				  struct mt7996_ps_hw_snap *hw);
static void mt7996_zte_woe_del_ta_aliases(struct mt7996_zte_woe_ctx *ctx,
					  const u8 *mld_mac);

/* Caller holds ps->lock and RCU. Only the original authorized child
 * may own this slot. Never cache a WCID or STA pointer in scheduled work. */
static struct ieee80211_sta *
mt7996_ps_station(struct mt7996_woe_ps *ps, struct mt7996_woe_ps_peer *peer)
{
	struct mt76_wcid *wcid = mt76_wcid_ptr(ps->dev, peer->wcid);
	struct ieee80211_sta *sta = wcid_to_sta(wcid);
	struct mt7996_sta_link *link;

	if (!sta || (READ_ONCE(sta->valid_links) && !wcid->link_valid) ||
	    wcid->sta_disabled || wcid->idx != peer->wcid ||
	    !ether_addr_equal(sta->addr, peer->mac))
		return NULL;
	link = container_of(wcid, struct mt7996_sta_link, wcid);
	if (READ_ONCE(link->woe_vport) != MT7996_PS_BASE + (peer - ps->peers))
		return NULL;
	return sta;
}

/* Caller holds ps->lock. Queue every edge, including a reversal while
 * the first MMIO operation is running. The last request always wins.
 */
static void mt7996_woe_ps_request(struct mt7996_woe_ps *ps,
				  struct mt7996_woe_ps_peer *peer, bool asleep)
{
	if (ps->stopped || !peer->bound || peer->wanted == asleep)
		return;
	if (asleep) {
		if (peer->pending && peer->applied && !peer->shaped &&
		    ktime_us_delta(ktime_get(), peer->queued_at) <
			mt7996_ps_wake_hold_ms(peer) * 1000)
			atomic_inc(&ps->dev->woe_wake_suppressed);
		/* A wake racing an undispatched sleep must still cross IDM. */
		peer->sleep_pending = true;
	} else {
		peer->wake_at = jiffies;
		peer->doze_escalate = false;
	}
	peer->hw_target_set = false;
	peer->dmad_target_set = false;
	peer->due = jiffies;
	peer->queued_at = ktime_get();
	peer->timing = true;
	peer->wanted = asleep;
	peer->pending = true;
	peer->retries = 0;
	mod_delayed_work(ps->wq, &ps->work, 0);
}

/* An edge is urgent. A timer retry is per peer even though the work
 * item is shared. Otherwise one slow station can postpone another's
 * first trigger or cause a burst of premature MMIO retries.
 */
static void mt7996_ps_defer(struct mt7996_woe_ps_peer *peer,
			    unsigned long delay)
{
	peer->pending = true;
	peer->due = jiffies + delay;
}

static void mt7996_ps_reschedule(struct mt7996_woe_ps *ps)
{
	unsigned long flags, now, earliest = 0;
	bool pending = false;
	unsigned int i;

	spin_lock_irqsave(&ps->lock, flags);
	now = jiffies;
	/* WCIDs only select timers. The live setup link owns the intent and
	 * deadline, so recycling a port cannot invalidate another STA's retry.
	 */
	rcu_read_lock();
	for_each_set_bit(i, ps->retry_wait, MT7996_ZTE_WOE_WTBL_MAX) {
		struct mt76_wcid *w = mt76_wcid_ptr(ps->dev, i);
		struct ieee80211_sta *sta = wcid_to_sta(w);
		struct mt7996_sta *msta = sta ? (void *)sta->drv_priv : NULL;
		unsigned long due;

		if (!sta || !sta->mlo || &msta->deflink.wcid != w ||
		    !READ_ONCE(msta->deflink.woe_retry)) {
			__clear_bit(i, ps->retry_wait);
			continue;
		}
		due = msta->deflink.woe_retry_due;
		if (!time_after(due, now)) {
			__clear_bit(i, ps->retry_wait);
			if (!ps->stopped)
				wiphy_work_queue(mt76_hw(ps->dev)->wiphy,
						 &ps->dev->woe_rekey_work);
			continue;
		}
		if (!pending || due - now < earliest)
			earliest = due - now;
		pending = true;
	}
	rcu_read_unlock();
	for (i = 0; i < ARRAY_SIZE(ps->peers); i++) {
		struct mt7996_woe_ps_peer *p = &ps->peers[i];
		unsigned long delay;

		if ((!p->bound && !p->drained) || !p->pending)
			continue;
		delay = time_after(p->due, now) ? p->due - now : 0;
		if (!pending || delay < earliest)
			earliest = delay;
		pending = true;
	}
	if (pending && !ps->stopped)
		mod_delayed_work(ps->wq, &ps->work, earliest);
	spin_unlock_irqrestore(&ps->lock, flags);
}

/* A fixed, per-edge barrier: wait for the IDM packets already in flight,
 * then sample the CPU DMAD producers they can have used. A host MLO frame
 * may have selected either band. Both G100 variants have these counters; no
 * TCF arena is needed. Retain the bounded 250 ms escape hatch so continuous
 * downlink traffic flowing through IDM can never livelock direct cutover.
 */
static bool mt7996_ps_draining(struct mt7996_woe_ps *ps,
			       struct mt7996_woe_ps_peer *peer,
			       const struct mt7996_ps_hw_snap *hw)
{
	struct ieee80211_sta *sta;
	unsigned long age = jiffies - peer->wake_at;
	bool overdue = age >= msecs_to_jiffies(MT7996_PS_CLEAR_MS);
	u32 depth;

	if (!peer->applied || peer->shaped)
		return false;
	rcu_read_lock();
	sta = mt7996_ps_station(ps, peer);
	if (!sta) {
		rcu_read_unlock();
		return true;
	}
	depth = ieee80211_sta_ps_backlog(sta);
	rcu_read_unlock();

	if (depth > ps->peak)
		ps->peak = depth;
	if (overdue) {
		ps->expired++;
		return false;
	}
	if (depth > MT7996_PS_LOW) {
		peer->hw_target_set = false;
		peer->dmad_target_set = false;
		goto wait;
	}
	if (ps->tcf || peer->mlo) {
		if (!hw || !hw->valid)
			goto wait;
		if (!peer->hw_target_set) {
			peer->idm_target = hw->idm_started + hw->idm_pending;
			peer->hw_target_set = true;
			peer->dmad_target_set = !peer->mlo;
			peer->dmad_target = hw->dmad_submitted;
		}
		if (hw->idm_done < peer->idm_target &&
		    (hw->idm_pending || hw->idm_done != hw->idm_started)) {
			peer->idm_waits++;
			goto wait;
		}
		if (!peer->dmad_target_set) {
			peer->dmad_target = hw->dmad_submitted;
			peer->partner_target = hw->partner_submitted;
			peer->dmad_target_set = true;
		}
		if (hw->dmad_consumed < peer->dmad_target ||
		    (peer->mlo && hw->partner_consumed < peer->partner_target)) {
			peer->dmad_waits++;
			goto wait;
		}
	}
	ps->clears++;
	return false;
wait:
	mt7996_ps_defer(peer, 1);
	ps->deferred++;
	return true;
}

/* ps->lock protects these maxima. Time only the first dispatch of an
 * edge so intentional waits for TXQ drain are not counted as starvation. */
static void mt7996_ps_elapsed(ktime_t start, u32 *peak)
{
	s64 us = ktime_us_delta(ktime_get(), start);

	if (us > *peak)
		*peak = min_t(s64, us, U32_MAX);
}

static bool mt7996_mlo_single_link(struct ieee80211_sta *sta,
				   struct mt7996_sta *msta)
{
	u8 id = READ_ONCE(msta->deflink_id);
	u8 sec = READ_ONCE(msta->seclink_id);

	return sta && sta->mlo && id < IEEE80211_MLD_MAX_NUM_LINKS &&
	       (sec == IEEE80211_LINK_UNSPECIFIED || sec == id) &&
	       READ_ONCE(sta->valid_links) == BIT(id);
}

/* Do not redirect the vport or manufacture a WCID. Firmware may schedule
 * either member of the acknowledged pair. A zeroed PS flag on an unreported
 * partner is NOT evidence of wakefulness. Caller holds RCU and ps->lock.
 */
static bool mt7996_mlo_route_ready(struct mt7996_dev *dev,
				    struct mt7996_sta *msta, bool setup_sleep,
				    bool *pace, const struct mt7996_woe_ps_peer *strict)
{
	struct mt7996_sta_link *def = &msta->deflink, *sec;
	struct ieee80211_sta *sta = wcid_to_sta(&def->wcid);
	u8 setup = READ_ONCE(msta->deflink_id);
	u8 id = READ_ONCE(msta->seclink_id);
	bool partner_sleep, pair;

	if (pace)
		*pace = false;

	if (!sta || !sta->mlo || setup >= IEEE80211_MLD_MAX_NUM_LINKS)
		return false;
	if (!READ_ONCE(zte_mlo_ps_bypass))
		setup_sleep |= test_bit(MT_WCID_FLAG_PS, &def->wcid.flags) ||
			       READ_ONCE(def->woe_rx_pm) == 2 || READ_ONCE(def->woe_ps_sleep);
	if (mt7996_mlo_single_link(sta, msta))
		return !strict && !setup_sleep;
	if (id >= IEEE80211_MLD_MAX_NUM_LINKS || id == setup)
		return false;
	sec = mt7996_sta_link(msta, id);
	if (!sec || sec == def || sec->sta != msta || !sec->wcid.sta ||
	    !sec->wcid.link_valid || sec->wcid.link_id != id ||
	    sec->wcid.idx >= MT7996_ZTE_WOE_WTBL_MAX ||
	    sec->wcid.phy_idx != (def->wcid.phy_idx ^ 1) ||
	    READ_ONCE(sec->wcid.hw_key_idx) ||
	    sec->wcid.sta_disabled || sec->wcid.offchannel ||
	    mt76_wcid_ptr(dev, sec->wcid.idx) != &sec->wcid ||
	    !READ_ONCE(sec->woe_mld_secure) || !READ_ONCE(sec->woe_ptk_ready))
		return false;

	partner_sleep = test_bit(MT_WCID_FLAG_PS, &sec->wcid.flags) ||
			READ_ONCE(sec->woe_rx_pm) == 2 || READ_ONCE(sec->woe_ps_sleep);
	if (READ_ONCE(zte_mld_partner_ps_gate))
		return !strict && !setup_sleep && !partner_sleep;
	if (!setup_sleep && !strict)
		return true;

	/* Only extend direct TX for a live unrestricted firmware pair.
	 * Negotiated TID maps and quiet links cannot be assumed usable.
	 */
	pair = READ_ONCE(zte_mlo_ps_pair) &&
	       READ_ONCE(def->woe_ps_span) > sec->wcid.idx &&
	       READ_ONCE(sec->woe_ps_span) > def->wcid.idx &&
	       !(READ_ONCE(msta->tx_released_links) & (BIT(setup) | BIT(id))) &&
	       !READ_ONCE(sec->woe_vport) &&
	       !READ_ONCE(msta->neg_ttlm.valid) && msta->vif &&
	       !READ_ONCE(msta->vif->quiet_links) &&
	       READ_ONCE(msta->woe_authorized) &&
	       READ_ONCE(msta->woe_link_gen) == READ_ONCE(msta->vif->woe_link_gen) &&
	       READ_ONCE(msta->woe_setup_id) == setup &&
	       READ_ONCE(msta->woe_setup_wcid) == def->wcid.idx &&
	       READ_ONCE(msta->fw_mld_idx) == def->wcid.idx &&
	       READ_ONCE(msta->fw_mld_link_id) == setup &&
	       READ_ONCE(msta->fw_sec_link_id) == id &&
	       READ_ONCE(sta->valid_links) == (BIT(setup) | BIT(id)) &&
	       READ_ONCE(msta->peer_mld_links) == (BIT(setup) | BIT(id)) &&
	       def->wcid.link_valid && def->wcid.link_id == setup &&
	       !def->wcid.sta_disabled && !def->wcid.offchannel &&
	       !READ_ONCE(def->wcid.hw_key_idx) &&
	       READ_ONCE(def->woe_ptk_ready) && READ_ONCE(def->woe_mld_secure);
	/* Even a setup wake must match the original unrestricted pair before
	 * it may cancel a deferred fence. Never infer identity from a PS bit.
	 */
	if (strict && (!pair || def->sta != msta || !def->wcid.sta ||
		       def->wcid.idx != strict->wcid || def->wcid.phy_idx != strict->phy_idx ||
		       mt76_wcid_ptr(dev, strict->wcid) != &def->wcid ||
		       sec->wcid.idx != strict->partner_wcid ||
		       READ_ONCE(msta->woe_link_gen) != strict->link_gen ||
		       READ_ONCE(def->woe_ps_span) <= def->wcid.idx ||
		       READ_ONCE(sec->woe_ps_span) <= sec->wcid.idx))
		return false;
	/* Require complete bitmap coverage on both WCIDs. RX PM=1 can
	 * tighten an already verified queue before PS_SYNC arrives. It
	 * can never authorize a new queue or reopen an IDM-fenced route.
	 */
	if (pace && pair && partner_sleep &&
	    (READ_ONCE(def->woe_ps_sleep) || READ_ONCE(def->woe_rx_pm) == 2) &&
	    (READ_ONCE(sec->woe_ps_sleep) || READ_ONCE(sec->woe_rx_pm) == 2))
		*pace = true;
	return pair && (!setup_sleep || !partner_sleep);
}

static bool mt7996_mlo_direct_ready(struct mt7996_dev *dev,
				     struct mt7996_sta *msta, bool setup_sleep)
{
	return mt7996_mlo_route_ready(dev, msta, setup_sleep, NULL, NULL);
}

static void mt7996_ps_set_shaped(struct mt7996_woe_ps *ps,
				 struct mt7996_woe_ps_peer *peer, bool shaped)
{
	if (peer->shaped == shaped)
		return;
	peer->shaped = shaped;
	if (shaped) {
		ps->doze_active++;
	} else {
		if (ps->doze_active)
			ps->doze_active--;
		peer->doze_mid_checked = false;
		peer->doze_started_at = 0;
		peer->doze_deadline = 0;
	}
}

static void mt7996_ps_arm_doze_cooldown(struct mt7996_woe_ps_peer *peer)
{
	unsigned int ms = mt7996_tcf_doze_cooldown_ms();

	if (!ms)
		return;
	peer->doze_cooldown_until = (jiffies + max(msecs_to_jiffies(ms), 1UL)) ?: 1UL;
}

static void mt7996_ps_clear_grace(struct mt7996_woe_ps_peer *peer)
{
	peer->grace = false;
	peer->direct_gen = 0;
	peer->partner_wcid = U16_MAX;
	peer->link_gen = 0;
}

/* Caller holds ps->lock. Capture the verified dual-link identity before
 * and after direct cutover so grace can never survive a link swap or rekey.
 */
static bool mt7996_mlo_pair_id(struct mt7996_woe_ps *ps,
			       struct mt7996_woe_ps_peer *peer,
			       u16 *partner_wcid, u32 *link_gen)
{
	struct ieee80211_sta *sta;
	struct mt7996_sta *msta;
	struct mt7996_sta_link *def, *sec;
	u8 setup, id;
	bool ok = false;

	rcu_read_lock();
	sta = mt7996_ps_station(ps, peer);
	if (!sta || !sta->mlo)
		goto out;
	msta = (void *)sta->drv_priv;
	def = &msta->deflink;
	setup = READ_ONCE(msta->deflink_id);
	id = READ_ONCE(msta->seclink_id);
	if (setup >= IEEE80211_MLD_MAX_NUM_LINKS ||
	    id >= IEEE80211_MLD_MAX_NUM_LINKS || id == setup)
		goto out;
	sec = mt7996_sta_link(msta, id);
	if (!sec || sec == def || sec->sta != msta || !sec->wcid.sta ||
	    !sec->wcid.link_valid || sec->wcid.link_id != id ||
	    sec->wcid.idx >= MT7996_ZTE_WOE_WTBL_MAX ||
	    sec->wcid.phy_idx != (def->wcid.phy_idx ^ 1) ||
	    mt76_wcid_ptr(ps->dev, sec->wcid.idx) != &sec->wcid)
		goto out;
	if (!msta->vif ||
	    READ_ONCE(sta->valid_links) != (BIT(setup) | BIT(id)) ||
	    READ_ONCE(msta->peer_mld_links) != (BIT(setup) | BIT(id)) ||
	    READ_ONCE(msta->woe_setup_id) != setup ||
	    READ_ONCE(msta->woe_setup_wcid) != def->wcid.idx ||
	    READ_ONCE(msta->fw_mld_idx) != def->wcid.idx ||
	    READ_ONCE(msta->fw_mld_link_id) != setup ||
	    READ_ONCE(msta->fw_sec_link_id) != id ||
	    READ_ONCE(msta->woe_link_gen) != READ_ONCE(msta->vif->woe_link_gen))
		goto out;
	*partner_wcid = sec->wcid.idx;
	*link_gen = READ_ONCE(msta->woe_link_gen);
	ok = true;
out:
	rcu_read_unlock();
	return ok;
}

static void mt7996_ps_revoke(struct mt7996_woe_ps *ps,
			      struct mt7996_woe_ps_peer *peer)
{
	mt7996_ps_set_shaped(ps, peer, false);
	mt7996_ps_clear_grace(peer);
	peer->doze_escalate = false;
	peer->doze_cooldown_until = 0;
	peer->pending = false;
	peer->bound = false;
	peer->revoked = true;
	ps->stale++;
	wiphy_work_queue(mt76_hw(ps->dev)->wiphy, &ps->dev->woe_rekey_work);
}

/* ps->lock serializes both callers. Only the first confirmed dual sleep
 * may arm this timer, never a retry or an admission. The worker and every
 * subsequent indication check the same fixed due time and live owner.
 * A true return consumes this event (or skips this worker pass).
 */
static bool mt7996_mlo_grace(struct mt7996_woe_ps *ps,
			      struct mt7996_woe_ps_peer *peer, bool event,
			      bool setup_sleep)
{
	unsigned int ms = mt7996_ps_grace_ms();
	unsigned long now = jiffies;
	struct ieee80211_sta *sta;
	bool dual = false, awake = false;
	u32 gen;

	if (!peer->grace && (!event || !ms || !ps->tcf || !peer->direct_gen ||
			     peer->pending || peer->wanted || peer->sleep_pending ||
			     READ_ONCE(zte_mlo_tcf_doze)))
		return false;

	/* Atomic lookup only. In particular, never issue a "wake" write to
	 * probe an output: that could open a gated or recycled route.
	 */
	if (zte_wifi_mld_generation(peer->wcid, MT7996_PS_BASE + (peer - ps->peers),
				    peer->mac, &gen) || !gen || gen != peer->generation) {
		mt7996_ps_revoke(ps, peer);
		return true;
	}
	if (ms && ps->tcf && peer->mlo && peer->direct_gen == gen &&
	    !peer->applied && !peer->shaped && !peer->shape_blocked &&
	    !peer->drained && !peer->revoked && !READ_ONCE(zte_mlo_tcf_doze) &&
	    !READ_ONCE(zte_mlo_ps_bypass)) {
		rcu_read_lock();
		sta = mt7996_ps_station(ps, peer);
		if (sta && sta->mlo)
			awake = mt7996_mlo_route_ready(ps->dev, (void *)sta->drv_priv,
						       setup_sleep, &dual, peer);
		rcu_read_unlock();
	}

	if (!peer->grace) {
		if (!dual)
			return false;
		/* Queue an immediate pass so the shared worker picks the earliest
		 * of all peers' deadlines, even when another one is already due.
		 */
		mt7996_woe_ps_request(ps, peer, true);
		peer->grace = true;
		peer->grace_on++;
		peer->timing = false;
		peer->due = now + msecs_to_jiffies(ms);
		return true;
	}
	if (dual && time_after(peer->due, now))
		return true;

	peer->grace = false;
	if (awake) {
		/* No write was dispatched, so there is no IDM traffic to drain. */
		peer->grace_cancel++;
		peer->wanted = false;
		peer->sleep_pending = false;
		peer->pending = false;
		return true;
	}
	/* Deadline or lost proof: keep the original sleep fence, including
	 * the sleep_pending interlock against a racing subsequent wake.
	 * Return false so an event caller still processes any valid wake
	 * (e.g. Tag 0/1 setup wake or runtime grace=0) after the IDM fence.
	 */
	mt7996_ps_clear_grace(peer);
	peer->grace_expire++;
	peer->due = now;
	if (event)
		mod_delayed_work(ps->wq, &ps->work, 0);
	return false;
}

/* Re-evaluate the binding after dispatch, not just at the PS edge. A
 * paced queue never replaces the admission or IDM drain barrier.
 * Enforce single-concurrency and deep-sleep cooldown under ps->lock.
 */
static bool mt7996_mlo_may_pace(struct mt7996_woe_ps *ps,
				 struct mt7996_woe_ps_peer *peer)
{
	struct ieee80211_sta *sta;
	bool pace = false;

	if (!ps->tcf || !peer->mlo || !peer->wanted || peer->shape_blocked ||
	    peer->doze_escalate ||
	    !READ_ONCE(zte_mlo_tcf_doze) || READ_ONCE(zte_mlo_ps_bypass))
		return false;
	rcu_read_lock();
	sta = mt7996_ps_station(ps, peer);
	if (sta && sta->mlo)
		mt7996_mlo_route_ready(ps->dev, (void *)sta->drv_priv,
				       false, &pace, NULL);
	rcu_read_unlock();
	if (!pace)
		return false;
	if (!peer->shaped) {
		if (ps->doze_active) {
			ps->doze_busy_skip++;
			return false;
		}
		if (peer->doze_cooldown_until) {
			if (time_after(peer->doze_cooldown_until, jiffies)) {
				ps->doze_cooldown_skip++;
				return false;
			}
			peer->doze_cooldown_until = 0;
		}
		peer->shape_r16 = 0;
	}
	return true;
}

/* Conservative circuit breaker. A zero-attempt TX_FREE does not prove
 * loss on a specific radio, but a run of them during one paced interval
 * is sufficient reason to retire this optimization until the next bind.
 * Never perform MMIO from the completion path.
 */
void mt7996_zte_woe_ps_loss(struct mt7996_dev *dev,
			    struct mt7996_sta_link *link)
{
	struct mt7996_zte_woe_ctx *ctx = READ_ONCE(dev->mt76.woe);
	struct mt7996_woe_ps_peer *peer;
	struct mt7996_sta *msta = link->sta;
	struct mt7996_woe_ps *ps;
	unsigned long flags;
	u8 port;

	if (!ctx || !READ_ONCE(ctx->active) || !msta ||
	    READ_ONCE(ctx->ser_in_progress))
		return;
	port = READ_ONCE(msta->deflink.woe_vport);
	if (port < MT7996_PS_BASE || port >= MT7996_PS_END)
		return;
	ps = &ctx->ps;
	peer = &ps->peers[port - MT7996_PS_BASE];
	if (!READ_ONCE(peer->shaped))
		return;
	spin_lock_irqsave(&ps->lock, flags);
	if (!ps->stopped && peer->bound && peer->shaped && peer->wanted &&
	    !peer->doze_escalate &&
	    peer->wcid == msta->deflink.wcid.idx &&
	    wcid_to_sta(&msta->deflink.wcid) &&
	    READ_ONCE(msta->deflink.woe_vport) == port &&
	    mt7996_sta_link(msta, link->wcid.link_id) == link &&
	    mt7996_ps_station(ps, peer) == wcid_to_sta(&msta->deflink.wcid) &&
	    ++peer->shape_r16 >= mt7996_tcf_doze_r16_max()) {
		peer->shape_blocked = true;
		peer->doze_escalate = true;
		ps->doze_fuse_r16++;
		mt7996_ps_arm_doze_cooldown(peer);
		peer->pending = true;
		peer->due = jiffies;
		mod_delayed_work(ps->wq, &ps->work, 0);
	}
	spin_unlock_irqrestore(&ps->lock, flags);
}

/* ps->io pins the binding, ps->lock pins the requested edge. Never
 * restore direct TX from a recycled WCID or a removed setup link. */
static bool mt7996_ps_wake_ready(struct mt7996_woe_ps *ps,
				 struct mt7996_woe_ps_peer *peer)
{
	struct ieee80211_sta *sta;
	struct mt76_wcid *w;
	bool ready;
	s64 left;

	left = mt7996_ps_wake_hold_ms(peer) * 1000 -
		ktime_us_delta(ktime_get(), peer->queued_at);
	if (left > 0) {
		mt7996_ps_defer(peer, msecs_to_jiffies((left + 999) / 1000));
		return false;
	}

	rcu_read_lock();
	sta = mt7996_ps_station(ps, peer);
	w = mt76_wcid_ptr(ps->dev, peer->wcid);
	ready = sta && w && wcid_to_sta(w) == sta && !w->sta_disabled &&
		!w->offchannel &&
		(peer->mlo || !test_bit(MT_WCID_FLAG_PS, &w->flags));
	if (ready && peer->mlo) {
		struct mt7996_sta *msta = (void *)sta->drv_priv;
		u8 sec_id = READ_ONCE(msta->seclink_id);
		bool single = mt7996_mlo_single_link(sta, msta);

		ready = sta->mlo && READ_ONCE(msta->woe_authorized) &&
			w == &msta->deflink.wcid && w->link_valid &&
			w->link_id == READ_ONCE(msta->deflink_id) &&
			!READ_ONCE(w->hw_key_idx) &&
			READ_ONCE(msta->woe_setup_id) == READ_ONCE(msta->deflink_id) &&
			READ_ONCE(msta->woe_setup_wcid) == w->idx && msta->vif &&
			READ_ONCE(msta->fw_mld_idx) == w->idx &&
			READ_ONCE(msta->fw_mld_link_id) == w->link_id &&
			READ_ONCE(msta->peer_mld_links) == READ_ONCE(sta->valid_links) &&
			w->link_id < IEEE80211_MLD_MAX_NUM_LINKS &&
			(single ?
			 READ_ONCE(sta->valid_links) == BIT(w->link_id) :
			 (sec_id < IEEE80211_MLD_MAX_NUM_LINKS &&
			  READ_ONCE(sta->valid_links) == (BIT(w->link_id) | BIT(sec_id)))) &&
			READ_ONCE(msta->woe_link_gen) == READ_ONCE(msta->vif->woe_link_gen) &&
			READ_ONCE(msta->deflink.woe_ptk_ready) &&
			READ_ONCE(msta->deflink.woe_mld_secure) &&
			mt7996_mlo_direct_ready(ps->dev, msta, false);
		/* A member can be off-channel for a scan or between publications.
		 * Do not infer an awake edge. Let a later verified RX/PS event
		 * re-evaluate both members even if its PM bit did not change.
		 */
		if (!ready && sta->mlo && READ_ONCE(msta->woe_authorized) &&
		    msta->woe_setup_wcid == peer->wcid) {
			WRITE_ONCE(msta->woe_recheck_after,
				   jiffies + msecs_to_jiffies(MT7996_MLO_RECHECK_MS));
			WRITE_ONCE(msta->woe_recheck, true);
		}
	}
	rcu_read_unlock();
	return ready;
}

static void mt7996_woe_ps_work(struct work_struct *work)
{
	struct mt7996_woe_ps *ps =
		container_of(to_delayed_work(work), struct mt7996_woe_ps, work);
	unsigned int i;

	for (i = 0; i < ARRAY_SIZE(ps->peers); i++) {
		struct mt7996_woe_ps_peer *peer = &ps->peers[i];
		struct mt7996_ps_hw_snap hw = {};
		unsigned long flags;
		ktime_t begin;
		u16 partner_wcid = U16_MAX;
		u32 link_gen = 0, doze_fill = 0, doze_cap = 0, doze_pend = 0;
		bool target, pace, pair_ok = false, declined = false;
		bool doze_pend_checked = false;
		int ret, doze_pend_ret = 0;

		if (!READ_ONCE(peer->pending))
			continue;

		mutex_lock(&ps->io);
		/* Sample NPU monotonic epochs and flush pending CPU_DMAD
		 * strictly outside ps->lock (serialized by ps->io).
		 */
		if ((ps->tcf || READ_ONCE(peer->mlo)) && READ_ONCE(peer->bound) &&
		    READ_ONCE(peer->applied) && !READ_ONCE(peer->wanted) &&
		    !time_after(READ_ONCE(peer->due), jiffies))
			mt7996_ps_hw_snapshot(ps->dev, READ_ONCE(peer->phy_idx),
					      READ_ONCE(peer->mlo), &hw);

		/* Mid-window and expiry WOESCH pending query runs outside
		 * ps->lock under ps->io (<5 us) when the peer is still dozing.
		 */
		if (ps->tcf && READ_ONCE(peer->bound) && READ_ONCE(peer->shaped) &&
		    READ_ONCE(peer->wanted) && !READ_ONCE(peer->doze_escalate) &&
		    !time_after(READ_ONCE(peer->due), jiffies)) {
			u16 pwcid;
			u32 pgen;
			u8 pmac[ETH_ALEN];
			bool do_query = false;

			spin_lock_irqsave(&ps->lock, flags);
			if (!ps->stopped && peer->bound && peer->shaped &&
			    peer->wanted && !peer->doze_escalate &&
			    !time_after(peer->due, jiffies)) {
				pwcid = peer->wcid;
				pgen = peer->generation;
				ether_addr_copy(pmac, peer->mac);
				do_query = true;
			}
			spin_unlock_irqrestore(&ps->lock, flags);
			if (do_query) {
				doze_pend_ret = zte_wifi_mld_tcf_pending_gen(
					pwcid, MT7996_PS_BASE + i, pmac, pgen,
					&doze_pend);
				doze_pend_checked = true;
			}
		}

		spin_lock_irqsave(&ps->lock, flags);
		if (!peer->pending)
			goto unlock;
		if (peer->grace && !ps->stopped && peer->bound &&
		    mt7996_mlo_grace(ps, peer, false, false))
			goto unlock;
		if (time_after(peer->due, jiffies))
			goto unlock;
		peer->pending = false;
		if (!ps->stopped && peer->drained)
			wiphy_work_queue(mt76_hw(ps->dev)->wiphy, &ps->dev->woe_rekey_work);
		target = peer->wanted || (peer->sleep_pending && !peer->applied);
		if (ps->stopped || !peer->bound)
			goto unlock;
		if (doze_pend_checked) {
			if (doze_pend_ret == -ESTALE) {
				mt7996_ps_revoke(ps, peer);
				goto unlock;
			}
			if (!doze_pend_ret && doze_pend > ps->doze_pending_peak)
				ps->doze_pending_peak = doze_pend;
		}
		if (peer->timing) {
			peer->timing = false;
			mt7996_ps_elapsed(peer->queued_at, &ps->queue_us);
		}
		if (!target)
			peer->sleep_pending = false;
		if (target && peer->mlo && READ_ONCE(zte_mlo_ps_bypass)) {
			peer->sleep_pending = false;
			peer->wanted = peer->applied;
			goto unlock;
		}
		if (!target && peer->applied && !mt7996_ps_wake_ready(ps, peer)) {
			/* A later valid wake may retry a failed identity check.
			 * Never drop the bounded tcf_doze deadline while shaped.
			 */
			if (!peer->pending) {
				peer->wanted = peer->applied;
				if (peer->shaped) {
					unsigned long rem =
						(peer->doze_deadline &&
						 time_after(peer->doze_deadline, jiffies)) ?
						peer->doze_deadline - jiffies : 0UL;

					mt7996_ps_defer(peer, rem);
				}
			}
			goto unlock;
		}
		if (!target && mt7996_ps_draining(ps, peer, &hw))
			goto unlock;
		if (target && peer->shaped) {
			bool pend_fuse = doze_pend_checked &&
				(doze_pend_ret ||
				 doze_pend > mt7996_tcf_doze_pending_max());
			bool expired = !peer->doze_deadline ||
				!time_after(peer->doze_deadline, jiffies);

			if (peer->doze_escalate) {
				pace = false;
			} else if (pend_fuse) {
				if (!doze_pend_ret)
					ps->doze_fuse_pending++;
				peer->doze_escalate = true;
				mt7996_ps_arm_doze_cooldown(peer);
				pace = false;
			} else if (expired) {
				ps->doze_expire++;
				peer->doze_escalate = true;
				mt7996_ps_arm_doze_cooldown(peer);
				pace = false;
			} else if (!mt7996_mlo_may_pace(ps, peer)) {
				peer->doze_escalate = true;
				pace = false;
			} else {
				unsigned long rem =
					time_after(peer->doze_deadline, jiffies) ?
					peer->doze_deadline - jiffies : 1UL;

				peer->doze_mid_checked = true;
				peer->sleep_pending = false;
				mt7996_ps_defer(peer, rem);
				goto unlock;
			}
		} else {
			pace = target && !peer->applied &&
			       mt7996_mlo_may_pace(ps, peer);
		}
		if (target == peer->applied && pace == peer->shaped) {
			peer->sleep_pending = false;
			goto unlock;
		}
		if (pace) {
			doze_fill = mt7996_tcf_doze_fill();
			doze_cap = mt7996_tcf_doze_cap();
		}
		if (!target && peer->mlo && !READ_ONCE(zte_mlo_ps_bypass))
			pair_ok = mt7996_mlo_pair_id(ps, peer, &partner_wcid, &link_gen);
		mt7996_ps_clear_grace(peer);
		spin_unlock_irqrestore(&ps->lock, flags);

		/* The NPU independently checks the owner, association, BSSID,
		 * bridge policy and MMIO readback. */
		begin = ktime_get();
		if (pace) {
			ret = zte_wifi_mld_tcf_doze_rate_gen(peer->wcid, MT7996_PS_BASE + i,
							     peer->mac, peer->generation,
							     doze_fill, doze_cap);
			if (ret == -EOPNOTSUPP) {
				declined = true;
				pace = false;
			}
		}
		if (!pace)
			ret = zte_wifi_mld_ps_set_gen(peer->wcid, MT7996_PS_BASE + i,
						      peer->mac, target, peer->generation);

		spin_lock_irqsave(&ps->lock, flags);
		mt7996_ps_elapsed(begin, &ps->apply_us);
		if (declined)
			peer->pace_failed++;
		if (ps->stopped || peer->drained)
			goto unlock;
		if (!ret) {
			bool was_shaped = peer->shaped;

			if (pace && !was_shaped) {
				peer->pace_on++;
				ps->doze_enter++;
			}
			if (!pace && was_shaped) {
				peer->pace_off++;
				if (!target)
					ps->doze_wake++;
			}
			mt7996_ps_set_shaped(ps, peer, pace);
			peer->applied = target;
			if (!target)
				peer->doze_escalate = false;
			if (!target && peer->bound && peer->mlo && pair_ok &&
			    !READ_ONCE(zte_mlo_ps_bypass) &&
			    !peer->wanted && !peer->sleep_pending) {
				u16 now_partner;
				u32 now_gen;

				if (mt7996_mlo_pair_id(ps, peer, &now_partner, &now_gen) &&
				    now_partner == partner_wcid && now_gen == link_gen) {
					peer->partner_wcid = partner_wcid;
					peer->link_gen = link_gen;
					peer->direct_gen = peer->generation;
				}
			}
			if (target) {
				peer->sleep_pending = false;
				if (pace && !was_shaped) {
					unsigned int max_ms = mt7996_tcf_doze_max_ms();
					unsigned long max_j = max(msecs_to_jiffies(max_ms), 1UL);
					unsigned long mid_j = max(msecs_to_jiffies(max_ms / 2U), 1UL);

					peer->doze_mid_checked = false;
					peer->doze_started_at = jiffies;
					peer->doze_deadline =
						(peer->doze_started_at + max_j) ?: 1UL;
					if (peer->wanted)
						mt7996_ps_defer(peer,
								min_t(unsigned long, mid_j, max_j));
				}
				if (!peer->wanted)
					mt7996_ps_defer(peer, 0);
			}
			peer->retries = 0;
			ps->updates++;
		} else if (ret == -EAGAIN && peer->pending && peer->wanted != target) {
			/* The new edge already queued the current state. */
			goto unlock;
		} else if (ret == -EAGAIN && peer->retries < 4) {
			/* Never hold up another WCID on a transient bridge or
			 * reset state. A new RX edge preempts this delayed retry.
			 */
			mt7996_ps_defer(peer, msecs_to_jiffies(5U << peer->retries));
			peer->retries++;
		} else if (ret == -EAGAIN && peer->applied && (!target || peer->shaped)) {
			if (peer->retries == 4)
				peer->backoffs++;
			peer->retries = 5;
			peer->hw_target_set = false;
			mt7996_ps_defer(peer, msecs_to_jiffies(250));
		} else if (ret == -ESTALE) {
			mt7996_ps_revoke(ps, peer);
		} else if (ret == -ENODEV) {
			mt7996_ps_set_shaped(ps, peer, false);
			mt7996_ps_clear_grace(peer);
			peer->doze_escalate = false;
			peer->doze_cooldown_until = 0;
			peer->bound = false;
			ps->nodev++;
		} else {
			/* Leave failed writes to the NPU retirement path. A later
			 * matching indication may retry a transient failure. */
			if (ret == -EAGAIN) {
				peer->sleep_pending = false;
				peer->wanted = peer->applied;
			} else {
				mt7996_ps_set_shaped(ps, peer, false);
				mt7996_ps_clear_grace(peer);
				peer->doze_escalate = false;
				peer->doze_cooldown_until = 0;
				peer->bound = false;
			}
			ps->errors++;
		}
unlock:
		spin_unlock_irqrestore(&ps->lock, flags);
		mutex_unlock(&ps->io);
	}
	mt7996_ps_reschedule(ps);
}

static void mt7996_woe_ps_init(struct mt7996_woe_ps *ps, struct mt7996_dev *dev)
{
	ps->dev = dev;
	spin_lock_init(&ps->lock);
	mutex_init(&ps->io);
	INIT_DELAYED_WORK(&ps->work, mt7996_woe_ps_work);
}

static void mt7996_woe_ps_stop(struct mt7996_woe_ps *ps)
{
	unsigned long flags;
	unsigned int i;

	spin_lock_irqsave(&ps->lock, flags);
	ps->stopped = true;
	for (i = 0; i < ARRAY_SIZE(ps->peers); i++) {
		if (ps->peers[i].shaped) {
			/* During tcf_doze NPU r36[29] is 0 and kernel
			 * zx279133_tcf_ser_locked() restores WOESCH RAM 2/3.
			 * Clear applied with shaped so post-SER state matches
			 * hardware (applied=0, shaped=0).
			 */
			ps->peers[i].applied = false;
			ps->peers[i].wanted = false;
			ps->peers[i].sleep_pending = false;
			ps->peers[i].pending = false;
		}
		mt7996_ps_set_shaped(ps, &ps->peers[i], false);
		mt7996_ps_clear_grace(&ps->peers[i]);
		ps->peers[i].doze_escalate = false;
		ps->peers[i].doze_cooldown_until = 0;
	}
	spin_unlock_irqrestore(&ps->lock, flags);
	cancel_delayed_work_sync(&ps->work);
}

static bool mt7996_mlo_transient(int error)
{
	return error == -EIO || error == -ETIMEDOUT || error == -EAGAIN ||
	       error == -EBUSY || error == -ENOSPC || error == -ENODEV;
}

/* ps->lock serializes the timer bitmap with retirement and wake events. */
static void mt7996_mlo_retry_later(struct mt7996_woe_ps *ps,
				   struct mt7996_sta *msta)
{
	struct mt7996_sta_link *link = &msta->deflink;

	link->woe_retry_due = jiffies + msecs_to_jiffies(50U << msta->woe_mlo_rearms);
	WRITE_ONCE(link->woe_retry, true);
	__set_bit(link->wcid.idx, ps->retry_wait);
	mod_delayed_work(ps->wq, &ps->work, 0);
}

/* Record the completed drain on the original association while the NPU
 * still excludes output reuse. Never retain a borrowed station pointer.
 */
static void mt7996_ps_retired(struct mt7996_woe_ps *ps,
			      struct mt7996_woe_ps_peer *peer, int error)
{
	mt7996_ps_set_shaped(ps, peer, false);
	mt7996_ps_clear_grace(peer);
	peer->doze_escalate = false;
	peer->doze_cooldown_until = 0;
	peer->bound = false;
	peer->revoked = true;
	peer->drained = true;
	peer->rearm = mt7996_mlo_transient(error) && peer->rearms < MT7996_MLO_REARMS;
	if (peer->mlo && peer->rearm) {
		struct ieee80211_sta *sta;
		struct mt7996_sta *msta;

		rcu_read_lock();
		sta = mt7996_ps_station(ps, peer);
		msta = sta ? (void *)sta->drv_priv : NULL;
		if (sta && sta->mlo && msta->woe_setup_wcid == peer->wcid &&
		    msta->deflink.wcid.idx == peer->wcid &&
		    msta->woe_mlo_rearms == peer->rearms) {
			peer->pending = false;
			mt7996_mlo_retry_later(ps, msta);
			rcu_read_unlock();
			return;
		}
		rcu_read_unlock();
		peer->rearm = false;
	}
	mt7996_ps_defer(peer, peer->rearm ? msecs_to_jiffies(50U << peer->rearms) : 0);
	mod_delayed_work(ps->wq, &ps->work, 0);
}

/* Called under the port TX lock. Never call into the NPU or cache a
 * station pointer here. A recycled slot must not inherit this timer. */
static void mt7996_woe_mld_retired(void *priv, u16 wcid, u8 port,
				   u32 generation, int error)
{
	struct mt7996_woe_band *band = priv;
	struct mt7996_woe_ps *ps = &band->parent->ps;
	struct mt7996_woe_ps_peer *peer;
	unsigned long flags;

	if (port < MT7996_PS_BASE || port >= MT7996_PS_END)
		return;
	peer = &ps->peers[port - MT7996_PS_BASE];
	spin_lock_irqsave(&ps->lock, flags);
	if (!ps->stopped && !peer->drained && generation &&
	    peer->generation == generation && peer->wcid == wcid)
		mt7996_ps_retired(ps, peer, error);
	spin_unlock_irqrestore(&ps->lock, flags);
}

/* Runs in the serialized STA/key path. Never acquire the link PS lock
 * while holding the WOE lock; MCU and RX notifications nest them in the
 * opposite order. Only dedicated per-STA child vports are registered. */
static void mt7996_woe_ps_owner(struct mt7996_zte_woe_ctx *ctx,
				struct mt7996_sta_link *link,
				const u8 *mac, u8 port, bool bind)
{
	struct mt7996_woe_ps_peer *peer;
	struct mt7996_woe_ps *ps;
	unsigned long flags;

	if (!ctx || port < MT7996_PS_BASE || port >= MT7996_PS_END)
		return;

	ps = &ctx->ps;
	peer = &ps->peers[port - MT7996_PS_BASE];
	mutex_lock(&ps->io);
	spin_lock_irqsave(&ps->lock, flags);
	if (link->wcid.idx < MT7996_ZTE_WOE_WTBL_MAX) {
		WRITE_ONCE(link->woe_retry, false);
		__clear_bit(link->wcid.idx, ps->retry_wait);
	}
	if (bind && !ps->stopped && READ_ONCE(ctx->active)) {
		struct ieee80211_sta *sta = wcid_to_sta(&link->wcid);
		int status;

		/* A bridge change can retire a slot independently of the
		 * radio. Reconcile the old WCID under the wiphy lock. */
		if ((peer->bound || peer->revoked) &&
		    (peer->wcid != link->wcid.idx || !ether_addr_equal(peer->mac, mac)))
			wiphy_work_queue(mt76_hw(ps->dev)->wiphy, &ps->dev->woe_rekey_work);
		peer->revoked = false;
		peer->drained = false;
		peer->rearm = false;
		peer->sleep_pending = false;
		peer->mlo = sta && sta->mlo;
		peer->rearms = peer->mlo ? link->sta->woe_mlo_rearms : 0;
		peer->timing = false;
		peer->hw_target_set = false;
		peer->dmad_target_set = false;
		peer->idm_waits = 0;
		peer->dmad_waits = 0;
		peer->backoffs = 0;
		/* Diagnostic generation only; never use a recycled WCID as
		 * evidence of a continuous association. */
		{
			u32 cookie;
			unsigned int j;

			for (;;) {
				cookie = ++ps->tcf_generation;
				if (!cookie)
					continue;
				for (j = 0; j < ARRAY_SIZE(ps->peers); j++)
					if (ps->peers[j].bound &&
					    ps->peers[j].tcf_cookie == cookie)
						break;
				if (j == ARRAY_SIZE(ps->peers))
					break;
			}
			peer->tcf_cookie = cookie;
		}
		peer->wcid = link->wcid.idx;
		peer->phy_idx = link->wcid.phy_idx;
		ether_addr_copy(peer->mac, mac);
		peer->pending = false;
		/* With explicit PS bypass, MLO starts directly on hardware
		 * WOE without IDM CPU punting. Legacy IDM mode starts behind
		 * the IDM wake fence until verified awake.
		 */
		mt7996_ps_set_shaped(ps, peer, false);
		mt7996_ps_clear_grace(peer);
		peer->shape_blocked = false;
		peer->doze_escalate = false;
		peer->doze_cooldown_until = 0;
		peer->pace_on = peer->pace_off = peer->pace_failed = peer->shape_r16 = 0;
		peer->grace_on = peer->grace_cancel = peer->grace_expire = 0;
		peer->applied = peer->mlo && !READ_ONCE(zte_mlo_ps_bypass);
		peer->wanted = peer->applied;
		peer->retries = 0;
		/* Atomic lookup also catches a drain completed before bind. */
		status = zte_wifi_mld_generation(peer->wcid, port, mac, &peer->generation);
		peer->bound = !status;
		if (peer->generation && status && status != -EINPROGRESS)
			mt7996_ps_retired(ps, peer, status);
		else if (status && status != -EINPROGRESS) {
			peer->revoked = true;
			wiphy_work_queue(mt76_hw(ps->dev)->wiphy, &ps->dev->woe_rekey_work);
		}
		if (peer->mlo) {
			if (READ_ONCE(zte_mlo_ps_bypass)) {
				WRITE_ONCE(link->sta->woe_recheck, false);
			} else {
				bool gate;

				rcu_read_lock();
				gate = !mt7996_mlo_direct_ready(ps->dev, link->sta, false);
				WRITE_ONCE(link->sta->woe_recheck_after,
					   jiffies + msecs_to_jiffies(MT7996_MLO_RECHECK_MS));
				WRITE_ONCE(link->sta->woe_recheck, gate);
				mt7996_woe_ps_request(ps, peer, gate);
				rcu_read_unlock();
			}
		} else if (test_bit(MT_WCID_FLAG_PS, &link->wcid.flags))
			mt7996_woe_ps_request(ps, peer, true);
	} else if (!bind && peer->wcid == link->wcid.idx &&
		   ether_addr_equal(peer->mac, mac)) {
		mt7996_ps_set_shaped(ps, peer, false);
		mt7996_ps_clear_grace(peer);
		peer->doze_escalate = false;
		peer->doze_cooldown_until = 0;
		peer->generation = 0;
		peer->drained = false;
		peer->revoked = false;
		peer->bound = false;
		peer->pending = false;
	}
	spin_unlock_irqrestore(&ps->lock, flags);
	mutex_unlock(&ps->io);
}

/* Observe the result of the upstream per-link PS transition.
 * TCF isolates awake stations at the NPU, not sleeping cells in PLE.
 * An absent TX_FREE attempt is a loss observation, not a credit.
 */
void mt7996_zte_woe_ps_event(struct mt7996_dev *dev,
			     struct mt7996_sta_link *link, bool asleep)
{
	struct mt7996_zte_woe_ctx *ctx = READ_ONCE(dev->mt76.woe);
	struct mt7996_woe_ps_peer *peer;
	struct mt7996_woe_ps *ps;
	unsigned long flags;
	u8 port;
	u16 idx = link->wcid.idx;

	if (!ctx || !READ_ONCE(ctx->active) || READ_ONCE(ctx->ser_in_progress) ||
	    idx >= MT7996_ZTE_WOE_WTBL_MAX || !link->wcid.sta ||
	    link->wcid.sta_disabled ||
	    rcu_access_pointer(dev->mt76.wcid[idx]) != &link->wcid)
		return;

	ps = &ctx->ps;
	spin_lock_irqsave(&ps->lock, flags);
	/* An event preceding bind is covered by the owner's PS snapshot;
	 * an event following it must see the newly published vport.
	 */
	/* Both link callbacks run under RCU after updating the source bit.
	 * Serialize the combined snapshot here, not under either link lock.
	 */
	if (link->sta && link != &link->sta->deflink) {
		struct mt7996_sta *msta = link->sta;
		u8 id = READ_ONCE(msta->seclink_id);

		if (id >= IEEE80211_MLD_MAX_NUM_LINKS ||
		    mt7996_sta_link(msta, id) != link)
			goto out;
		link = &msta->deflink;
		idx = link->wcid.idx;
		if (idx >= MT7996_ZTE_WOE_WTBL_MAX || !link->wcid.link_valid ||
		    mt76_wcid_ptr(dev, idx) != &link->wcid)
			goto out;
		/* The source state is already published on the partner.
		 * Only a setup event may supply an early setup sleep hint. */
		asleep = false;
	}
	port = READ_ONCE(link->woe_vport);
	if (!ps->stopped && link->sta && READ_ONCE(link->sta->woe_authorized) &&
	    ((READ_ONCE(link->woe_retry) &&
	      !time_after(link->woe_retry_due, jiffies)) ||
	     (!port && READ_ONCE(link->sta->woe_recheck) &&
	      !time_after(READ_ONCE(link->sta->woe_recheck_after), jiffies)))) {
		if (mt7996_mlo_direct_ready(dev, link->sta, asleep))
			wiphy_work_queue(mt76_hw(dev)->wiphy, &dev->woe_rekey_work);
		else
			WRITE_ONCE(link->sta->woe_recheck_after,
				   jiffies + msecs_to_jiffies(MT7996_MLO_RECHECK_MS));
	}
	if (port < MT7996_PS_BASE || port >= MT7996_PS_END)
		goto out;
	peer = &ps->peers[port - MT7996_PS_BASE];
	if (peer->bound && !ps->stopped && peer->wcid == idx &&
	    READ_ONCE(link->woe_vport) == port &&
	    rcu_access_pointer(dev->mt76.wcid[idx]) == &link->wcid) {
		if (!peer->mlo && peer->wanted == asleep &&
		    peer->applied == asleep && !peer->pending)
			goto out;
		if (peer->mlo) {
			struct mt7996_sta *msta = link->sta;
			bool pace;

			if (READ_ONCE(zte_mlo_ps_bypass)) {
				WRITE_ONCE(msta->woe_recheck, false);
				if (peer->grace && !peer->applied) {
					mt7996_ps_clear_grace(peer);
					peer->wanted = false;
					peer->sleep_pending = false;
					peer->pending = false;
				} else if (peer->applied || peer->wanted) {
					ps->mcu++;
					mt7996_woe_ps_request(ps, peer, false);
				}
				goto out;
			}
			if (mt7996_mlo_grace(ps, peer, true, asleep)) {
				ps->mcu++;
				if (peer->grace || peer->wanted) {
					WRITE_ONCE(msta->woe_recheck_after,
						   jiffies + msecs_to_jiffies(MT7996_MLO_RECHECK_MS));
					WRITE_ONCE(msta->woe_recheck, true);
				} else {
					WRITE_ONCE(msta->woe_recheck, false);
				}
				goto out;
			}
			asleep = !mt7996_mlo_route_ready(dev, msta, asleep, &pace, NULL);
			if (asleep && peer->shaped && peer->wanted &&
			    (!pace || peer->shape_blocked || peer->doze_escalate ||
			     !READ_ONCE(zte_mlo_tcf_doze)) &&
			    (!peer->pending || time_after(peer->due, jiffies))) {
				ps->mcu++;
				peer->due = jiffies;
				peer->pending = true;
				mod_delayed_work(ps->wq, &ps->work, 0);
				WRITE_ONCE(msta->woe_recheck_after,
					   jiffies + msecs_to_jiffies(MT7996_MLO_RECHECK_MS));
				WRITE_ONCE(msta->woe_recheck, true);
				goto out;
			}
			if (peer->wanted == asleep && peer->applied == asleep &&
			    !peer->pending)
				goto out;
			if (asleep) {
				WRITE_ONCE(msta->woe_recheck_after,
					   jiffies + msecs_to_jiffies(MT7996_MLO_RECHECK_MS));
				WRITE_ONCE(msta->woe_recheck, true);
			} else {
				WRITE_ONCE(msta->woe_recheck, false);
			}
		}
		ps->mcu++;
		mt7996_woe_ps_request(ps, peer, asleep);
	}
out:
	spin_unlock_irqrestore(&ps->lock, flags);
}

/* Only the live PTK0 iterator may spend an association's retry budget.
 * Recheck PS here as a new sleep can race the backoff timer. Never hold
 * ps->lock across a sleeping admission or the NPU's drain callback.
 */
static void mt7996_mlo_admit(struct mt7996_woe_ps *ps, struct ieee80211_vif *vif,
			     struct ieee80211_sta *sta)
{
	struct mt7996_sta *msta = (void *)sta->drv_priv;
	struct mt7996_sta_link *link = &msta->deflink;
	unsigned long flags;
	int ret;

	spin_lock_irqsave(&ps->lock, flags);
	if (ps->stopped || !READ_ONCE(msta->woe_authorized) ||
	    !msta->woe_mlo_pending || link->woe_vport)
		goto out;
	if (READ_ONCE(link->woe_retry)) {
		bool ready;

		if (time_after(link->woe_retry_due, jiffies))
			goto out;
		rcu_read_lock();
		ready = READ_ONCE(zte_mlo_ps_bypass) ||
			mt7996_mlo_direct_ready(ps->dev, msta, false);
		rcu_read_unlock();
		if (!ready)
			goto out;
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
	/* A successful admission may already have retired again. */
	if (!link->woe_vport) {
		/* Exhaustion is not a lifetime ban. A genuine awake RX/MCU
		 * report can request another key walk, rate-limited per STA.
		 */
		WRITE_ONCE(msta->woe_recheck_after,
			   jiffies + msecs_to_jiffies(MT7996_MLO_RECHECK_MS));
		WRITE_ONCE(msta->woe_recheck,
			   mt7996_mlo_transient(ret) && !ps->stopped);
		WRITE_ONCE(link->woe_retry, false);
		__clear_bit(link->wcid.idx, ps->retry_wait);
		spin_unlock_irqrestore(&ps->lock, flags);
		return;
	}
out:
	spin_unlock_irqrestore(&ps->lock, flags);
}

/* Called from the key iterator under the wiphy lock, on a live PTK0
 * station. Do not unpublish a link just because a PS request got ESTALE.
 * A matching tuple must be drained by the NPU, or already superseded,
 * before the radio can forget it. A failed drain stays fenced. */
void mt7996_zte_woe_reconcile(struct mt7996_dev *dev,
			      struct ieee80211_vif *vif, struct ieee80211_sta *sta)
{
	struct mt7996_zte_woe_ctx *ctx = READ_ONCE(dev->mt76.woe);
	struct mt7996_sta *msta = (void *)sta->drv_priv;
	struct mt7996_sta_link *link = &msta->deflink;
	struct mt7996_woe_ps_peer *peer;
	struct mt7996_woe_ps *ps;
	unsigned long flags;
	u8 port = READ_ONCE(link->woe_vport);
	u16 idx = link->wcid.idx;
	bool stale, same, drained = false, rearm = false;
	u32 generation;
	int ret;

	if (!ctx || !READ_ONCE(ctx->active) || READ_ONCE(ctx->ser_in_progress) ||
	    idx >= MT7996_ZTE_WOE_WTBL_MAX ||
	    rcu_access_pointer(dev->mt76.wcid[idx]) != &link->wcid)
		return;

	ps = &ctx->ps;
	if (!port && sta->mlo) {
		mt7996_mlo_admit(ps, vif, sta);
		return;
	}
	if (port < MT7996_PS_BASE || port >= MT7996_PS_END)
		return;
	peer = &ps->peers[port - MT7996_PS_BASE];
	mutex_lock(&ps->io);
	spin_lock_irqsave(&ps->lock, flags);
	same = peer->wcid == idx && ether_addr_equal(peer->mac, sta->addr);
	stale = !ps->stopped && (peer->revoked || (peer->bound && !same) ||
				  (sta->mlo && READ_ONCE(link->woe_retry)));
	if (stale && same) {
		/* ESTALE may precede withdrawal. Only the matching completed
		 * drain can rearm; unrelated iterator runs cannot skip backoff.
		 */
		ret = zte_wifi_mld_generation(idx, port, sta->addr, &generation);
		/* A concurrent lookup can see completion before the port callback. */
		if (!peer->drained && generation && generation == peer->generation &&
		    ret && ret != -EINPROGRESS)
			mt7996_ps_retired(ps, peer, ret);
		if (ret == -EINPROGRESS || (peer->drained && peer->pending) ||
		    (generation && generation != peer->generation))
			stale = false;
		else if (peer->drained && generation && ret) {
			drained = true;
			rearm = peer->rearm && peer->rearms == msta->woe_mlo_rearms &&
				!test_bit(MT_WCID_FLAG_PS, &link->wcid.flags);
		}
	}
	if (stale && sta->mlo && READ_ONCE(link->woe_retry)) {
		/* The callback already proved completion for this association.
		 * A replacement may now own the slot; never withdraw its row.
		 */
		drained = true;
		rearm = true;
		if (time_after(link->woe_retry_due, jiffies))
			stale = false;
	}
	spin_unlock_irqrestore(&ps->lock, flags);
	if (!stale) {
		mutex_unlock(&ps->io);
		return;
	}
	/* Do not delete a second time after a confirmed drain. */
	ret = drained ? 0 : zte_wltbl_sta_update(idx, port, sta->addr, false);
	if (!ret || ret == -ESTALE) {
		spin_lock_irqsave(&ps->lock, flags);
		if (same) {
			mt7996_ps_clear_grace(peer);
			peer->generation = 0;
			peer->drained = false;
			peer->revoked = false;
			peer->bound = false;
			peer->pending = false;
		}
		WRITE_ONCE(link->woe_vport, 0);
		ps->reaped++;
		spin_unlock_irqrestore(&ps->lock, flags);
	}
	mutex_unlock(&ps->io);
	if (READ_ONCE(link->woe_vport))
		return;
	mt7996_zte_woe_del_ta_aliases(ctx, sta->addr);

	/* The caller is already iterating live uploaded PTK0s under wiphy.
	 * Reuse the complete setup/member/key/PHY checks on this same pass. */
	if (sta->mlo && READ_ONCE(link->woe_retry)) {
		msta->woe_mlo_pending = msta->vif == (void *)vif->drv_priv &&
			msta->woe_link_gen == msta->vif->woe_link_gen &&
			msta->woe_setup_wcid == idx && msta->woe_setup_id == msta->deflink_id &&
			READ_ONCE(msta->woe_authorized) && link->woe_ptk_ready &&
			link->woe_mld_secure && !link->wcid.hw_key_idx;
		if (msta->woe_mlo_pending)
			mt7996_mlo_admit(ps, vif, sta);
		else
			WRITE_ONCE(link->woe_retry, false);
		return;
	}

	/* A second BSS starting after DFS may have retired both BSSes.
	 * A still-authorized single-link PTK0 may be rechecked once if
	 * its own BSS is unchanged. Normal admission revalidates all PHY,
	 * link, key, and NPU conditions before making it a direct target.
	 * Never allow a repeated stale response to start a work loop. */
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

/* Called by woe_tx under RCU. Report the requested owner separately from
 * the programmed hardware state exported in zx279133_wifi. Do no MMIO,
 * rate polling or per-packet accounting here.
 */
const char *mt7996_zte_woe_status(struct mt7996_dev *dev, struct ieee80211_sta *sta,
				   u8 *id, u16 *wcid)
{
	struct mt7996_zte_woe_ctx *ctx = READ_ONCE(dev->mt76.woe);
	struct mt7996_sta *msta = (void *)sta->drv_priv;
	struct mt7996_sta_link *link = &msta->deflink;
	struct mt7996_woe_ps_peer *peer;
	const char *why = "stale";
	unsigned long flags;
	u8 port;

	*id = 0xff;
	*wcid = 0xffff;
	if (!ctx || !READ_ONCE(ctx->active) || READ_ONCE(ctx->ser_in_progress))
		return "disabled";
	if (!sta->mlo)
		return "none";
	if (!READ_ONCE(msta->woe_authorized) || !READ_ONCE(link->woe_ptk_ready) ||
	    !READ_ONCE(link->woe_mld_secure))
		return "wait_key";
	spin_lock_irqsave(&ctx->ps.lock, flags);
	port = READ_ONCE(link->woe_vport);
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
	peer = &ctx->ps.peers[port - MT7996_PS_BASE];
	if (!peer->bound || ctx->ps.stopped || !peer->mlo ||
	    peer->wcid != link->wcid.idx || mt7996_ps_station(&ctx->ps, peer) != sta)
		goto out;
	if (!READ_ONCE(zte_mlo_ps_bypass) &&
	    (peer->wanted || !mt7996_mlo_direct_ready(dev, msta, false))) {
		why = peer->shaped ? "tcf_doze" : "ps";
		goto out;
	}
	*id = link->wcid.link_id;
	*wcid = peer->wcid;
	why = peer->applied || peer->sleep_pending ? "drain" : "eligible";
out:
	spin_unlock_irqrestore(&ctx->ps.lock, flags);
	return why;
}

/* Kernel 428 WOE wifi_ops callbacks */
static u32 mt7996_woe_cb_read_hw_didx(void *priv, u32 woe_id)
{
	struct mt7996_woe_band *b = priv;

	(void)woe_id;
	if (!b->tx_q || !b->tx_q->regs)
		return 0;
	return readl(&b->tx_q->regs->dma_idx);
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

	if (!b)
		return;

	/* Kick, NAPI and the NPU IRQ can race. ZX133 writes WR unconditionally,
	 * so serialize publication with allocation, not just the snapshot.
	 * The NPU drops p->tx_lock before invoking its completion callback.
	 */
	spin_lock_irqsave(&b->cpu_tx_lock, flags);
	if (b->cpu_dmad_pending && READ_ONCE(b->parent->active) &&
	    !zte_woe_submit_cpu_dmad(b->woe_id, b->pending_cpu_dmad_wr))
		b->cpu_dmad_pending = false;
	spin_unlock_irqrestore(&b->cpu_tx_lock, flags);
}

static void mt7996_woe_cb_notify_cpu_dmad_done(void *priv, u32 woe_id)
{
	struct mt7996_woe_band *b = priv;

	(void)woe_id;
	mt7996_woe_flush_pending_cpu_dmad(b);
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

static void mt7996_ps_hw_snapshot(struct mt7996_dev *dev, u8 band_idx, bool dual,
				  struct mt7996_ps_hw_snap *hw)
{
	struct mt7996_zte_woe_ctx *ctx = READ_ONCE(dev->mt76.woe);

	memset(hw, 0, sizeof(*hw));
	if (!ctx || !READ_ONCE(ctx->active) || READ_ONCE(ctx->ser_in_progress))
		return;
	zte_wifi_idm_q11_epoch(&hw->idm_started, &hw->idm_done, &hw->idm_pending);
	if (!mt7996_ps_ring_snapshot(ctx, band_idx, &hw->dmad_submitted,
				       &hw->dmad_consumed))
		return;
	if (dual && (band_idx ^ 1) < ZTE_WOE_MAX_PORTS &&
	    ctx->bands[band_idx ^ 1].configured &&
	    ctx->bands[band_idx ^ 1].enabled &&
	    !mt7996_ps_ring_snapshot(ctx, band_idx ^ 1,
				     &hw->partner_submitted, &hw->partner_consumed))
		return;
	hw->valid = true;
}

static const struct zte_woe_wifi_ops mt7996_zte_woe_hw_ops = {
	.read_hw_didx = mt7996_woe_cb_read_hw_didx,
	.notify_tx_dmad_wr = mt7996_woe_cb_notify_tx_dmad_wr,
	.notify_cpu_dmad_done = mt7996_woe_cb_notify_cpu_dmad_done,
	.mld_retired = mt7996_woe_mld_retired,
};

/* mt76_zte_woe_ops implementations (invoked from mt76.ko dma.c) */
static bool mt7996_woe_op_tx_sync_idx(struct mt76_dev *mdev,
				      struct mt76_queue *q)
{
	struct mt7996_zte_woe_ctx *ctx = mdev->woe;
	/* Match configured WOE TX queues even while ctx->ser_in_progress is set
	 * so mt76_dma_reset_tx_queue() preserves tx_dmad_ring_pa during L1 SER.
	 */
	struct mt7996_woe_band *b = mt7996_woe_band_by_txq_any(ctx, q);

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
	struct mt7996_zte_woe_ctx *ctx = mdev->woe;
	struct mt7996_woe_band *b = mt7996_woe_band_by_txq(ctx, q);

	if (!b)
		return false;
	return woe_get_num_of_ept_cpu_txd(b->woe_id) > 0U &&
	       woe_get_num_of_ept_cpu_dmad(b->woe_id) > 0U;
}

static void mt7996_woe_release_tx_token(struct mt76_dev *mdev, void *txwi)
{
	struct mt76_connac_fw_txp *txp =
		(struct mt76_connac_fw_txp *)((u8 *)txwi + MT_TXD_SIZE);
	bool wake = false;
	u16 tok = le16_to_cpu(txp->token);

	mt76_token_release(mdev, tok, &wake);
	if (wake)
		mt76_set_tx_blocked(mdev, false);
}

static void mt7996_woe_abort_txwi(struct mt76_dev *mdev,
				  struct mt76_wcid *wcid, void *txwi,
				  struct mt76_txwi_cache *t,
				  struct mt76_tx_info *tx_info)
{
	if (txwi)
		mt7996_woe_release_tx_token(mdev, txwi);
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
			/* The TXQ owner need not own the selected link's PID. */
			if (!target || target->idx != cb->wcid)
				target = __mt76_wcid_ptr(mdev, cb->wcid);
			if (target &&
			    idr_find(&target->pktid, pktid) == t->skb) {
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
	void *cpu_txd;
	struct mt76_desc *cpu_dmad;
	dma_addr_t cpu_txd_pa = 0;
	u32 txd_idx = 0, next_dmad_wr = 0, len0, len1, ctrl;
	unsigned long flags;

	atomic64_inc(&zte_woe_tx_calls);

	if (!b || !txwi || !tx_info) {
		atomic64_inc(&zte_woe_tx_err);
		mt7996_woe_abort_txwi(mdev, wcid, txwi, t, tx_info);
		return -ENODEV;
	}

	len0 = min_t(u32, tx_info->buf[0].len, MT7996_ZTE_WOE_CPU_TXD_MAX_LEN);
	len1 = (tx_info->nbuf > 1) ? tx_info->buf[1].len : 0U;

	/*
	 * Hold b->cpu_tx_lock across CPU_TXD + CPU_DMAD allocation, descriptor
	 * write, and pending_cpu_dmad_wr update so concurrent callers or IRQ
	 * notify_cpu_dmad_done() can never observe or submit an unfilled slot.
	 * Lock hierarchy: b->cpu_tx_lock -> woe p->tx_lock (leaf).
	 */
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
	ctrl = FIELD_PREP(MT_DMA_CTL_SD_LEN0, len0);
	if (len1)
		ctrl |= FIELD_PREP(MT_DMA_CTL_SD_LEN1, len1) |
			MT_DMA_CTL_LAST_SEC1;
	else
		ctrl |= MT_DMA_CTL_LAST_SEC0;

	cpu_dmad->buf0 = cpu_to_le32(lower_32_bits(cpu_txd_pa));
	cpu_dmad->buf1 = cpu_to_le32(len1 ? lower_32_bits(tx_info->buf[1].addr) : 0U);
	cpu_dmad->ctrl = cpu_to_le32(ctrl);
	cpu_dmad->info = cpu_to_le32(tx_info->info);
	dma_wmb();

	b->pending_cpu_dmad_wr = next_dmad_wr;
	b->cpu_dmad_pending = true;
	spin_unlock_irqrestore(&b->cpu_tx_lock, flags);

	atomic64_inc(&zte_woe_tx_ok);
	return (int)next_dmad_wr;
}

static void mt7996_woe_op_tx_kick(struct mt76_dev *mdev, struct mt76_queue *q)
{
	struct mt7996_zte_woe_ctx *ctx = mdev->woe;
	struct mt7996_woe_band *b = mt7996_woe_band_by_txq(ctx, q);

	mt7996_woe_flush_pending_cpu_dmad(b);
}

static void mt7996_woe_op_tx_cleanup(struct mt76_dev *mdev,
				     struct mt76_queue *q, bool flush)
{
	struct mt7996_zte_woe_ctx *ctx = mdev->woe;
	struct mt7996_woe_band *b = mt7996_woe_band_by_txq(ctx, q);

	if (!b || !q->regs)
		return;
	/*
	 * Defer routine WFDMA TX DMA_IDX MMIO reads to once per NAPI poll in
	 * mt7996_woe_op_rx_poll_complete(), which drains TX_FREE batches.
	 */
	if (flush || READ_ONCE(b->cpu_dmad_pending)) {
		zte_woe_sync_tx_done(b->woe_id);
		if (READ_ONCE(b->cpu_dmad_pending))
			mt7996_woe_flush_pending_cpu_dmad(b);
	}
}

/* Count WA-reported hardware tokens, separately from successful NPU batches.
 * TX_FREE signals buffer ownership, not an over-the-air ACK.
 */
static void mt7996_woe_drain_free(struct mt7996_woe_band *b,
				 struct mt7996_zte_woe_free_batch *batch,
				 bool defer_sync)
{
	u32 i = b->woe_id;
	u16 cnt = batch->count[i];

	atomic64_add(cnt, &b->hw_free);
	zte_woe_tx_free_batch(i, batch->tokens[i], cnt, defer_sync);
	batch->count[i] = 0;
	batch->need_sync[i] = defer_sync;
}

static void mt7996_woe_op_rx_poll_complete(struct mt76_dev *mdev,
					   enum mt76_rxq_id qid)
{
	struct mt7996_zte_woe_ctx *ctx = mdev->woe;
	struct mt7996_zte_woe_free_batch *batch;
	u32 i;

	(void)qid;
	if (!ctx || !READ_ONCE(ctx->active) || !ctx->pcpu_free)
		return;

	local_bh_disable();
	batch = this_cpu_ptr(ctx->pcpu_free);
	for (i = 0; i < ZTE_WOE_MAX_PORTS; i++) {
		struct mt7996_woe_band *b = &ctx->bands[i];
		if (!b->configured) {
			batch->count[i] = 0;
			batch->need_sync[i] = false;
			continue;
		}
		if (batch->count[i]) {
			mt7996_woe_drain_free(b, batch, false);
		} else if (batch->need_sync[i] ||
			   READ_ONCE(b->cpu_dmad_pending)) {
			batch->need_sync[i] = false;
			zte_woe_sync_tx_done(i);
		}
		if (READ_ONCE(b->cpu_dmad_pending))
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

static struct mt7996_dev *zte_woe_dev_ref;
static DEFINE_MUTEX(zte_woe_ref_lock);

static void mt7996_woe_clear_ref(void *data)
{
	mutex_lock(&zte_woe_ref_lock);
	if (zte_woe_dev_ref == data)
		zte_woe_dev_ref = NULL;
	mutex_unlock(&zte_woe_ref_lock);
}

/*
 * 读取 /sys/module/mt7996e/parameters/zte_qidx 时打印每条 band 的
 * Wi-Fi 芯片队列索引：cpu_idx（驱动写的）与 dma_idx（芯片读到的）。
 * hw_didx 停滞时两者会拉开差距。
 */
static int zte_qidx_read(char *buf)
{
	struct mt7996_dev *dev = READ_ONCE(zte_woe_dev_ref);
	struct mt7996_zte_woe_ctx *ctx;
	int n = 0, i;

	if (!dev)
		return scnprintf(buf, PAGE_SIZE, "dev not ready\n");
	ctx = dev->mt76.woe;
	if (!ctx)
		return scnprintf(buf, PAGE_SIZE, "woe ctx absent\n");

	for (i = 0; i < ZTE_WOE_MAX_PORTS; i++) {
		struct mt7996_woe_band *b = &ctx->bands[i];
		u32 c = 0xffffffffU, d = 0xffffffffU;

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
	n += scnprintf(buf + n, PAGE_SIZE - n,
		       "ps_gate: mcu=%u updates=%u stale=%u errors=%u\n",
		       READ_ONCE(ctx->ps.mcu),
		       READ_ONCE(ctx->ps.updates), READ_ONCE(ctx->ps.stale),
		       READ_ONCE(ctx->ps.errors));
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
		       "tcf_doze: active=%u enter=%u wake=%u expire=%u fuse_pending=%u fuse_r16=%u cooldown_skip=%u busy_skip=%u pending_peak=%u\n",
		       READ_ONCE(ctx->ps.doze_active),
		       READ_ONCE(ctx->ps.doze_enter),
		       READ_ONCE(ctx->ps.doze_wake),
		       READ_ONCE(ctx->ps.doze_expire),
		       READ_ONCE(ctx->ps.doze_fuse_pending),
		       READ_ONCE(ctx->ps.doze_fuse_r16),
		       READ_ONCE(ctx->ps.doze_cooldown_skip),
		       READ_ONCE(ctx->ps.doze_busy_skip),
		       READ_ONCE(ctx->ps.doze_pending_peak));
	n += scnprintf(buf + n, PAGE_SIZE - n,
		       "ps_tcf: enabled=%u\n",
		       ctx->ps.tcf);
	if (ctx->ps.tcf) {
		for (i = 0; i < ARRAY_SIZE(ctx->ps.peers) && n < PAGE_SIZE - 1; i++) {
			struct mt7996_woe_ps_peer *p = &ctx->ps.peers[i];

			if (READ_ONCE(p->bound))
				n += scnprintf(buf + n, PAGE_SIZE - n,
					       "tcf_peer: port=%u wcid=%u cookie=%u applied=%u wanted=%u backoffs=%u idm_wait=%u dmad_wait=%u shaped=%u pace_on=%u pace_off=%u pace_failed=%u blocked=%u grace=%u grace_on=%u grace_cancel=%u grace_expire=%u\n",
					       MT7996_PS_BASE + i, READ_ONCE(p->wcid),
					       READ_ONCE(p->tcf_cookie), READ_ONCE(p->applied),
					       READ_ONCE(p->wanted), READ_ONCE(p->backoffs),
					       READ_ONCE(p->idm_waits), READ_ONCE(p->dmad_waits),
					       READ_ONCE(p->shaped), READ_ONCE(p->pace_on),
					       READ_ONCE(p->pace_off), READ_ONCE(p->pace_failed),
					       READ_ONCE(p->shape_blocked), READ_ONCE(p->grace),
					       READ_ONCE(p->grace_on), READ_ONCE(p->grace_cancel),
					       READ_ONCE(p->grace_expire));
		}
	}
	return n;
}

static int zte_qidx_show(char *buf, const struct kernel_param *kp)
{
	int len;

	mutex_lock(&zte_woe_ref_lock);
	len = zte_qidx_read(buf);
	mutex_unlock(&zte_woe_ref_lock);
	return len;
}
module_param_call(zte_qidx, NULL, zte_qidx_show, NULL, 0444);


void mt7996_zte_woe_get_red_tokens(struct mt7996_dev *dev,
				   u16 hw_tkn[4], u16 *sw_tkn)
{
	struct mt76_dev *mdev = &dev->mt76;
	struct mt7996_zte_woe_ctx *ctx = mdev->woe;
	u32 cnt, i;

	for (i = 0; i < 4; i++)
		hw_tkn[i] = 0x4000U;
	*sw_tkn = 0x2000U; /* OEM ph_dev+0x74 = 8192 */

	if (!ctx)
		return;

	for (i = 0; i < min_t(u32, ARRAY_SIZE(ctx->bands), 3U); i++) {
		cnt = ctx->bands[i].info.token_count;
		if (cnt && cnt <= 0x4000U)
			hw_tkn[i] = (u16)cnt;
	}
	cnt = mdev->token_size;
	if (cnt && cnt <= 0x4000U)
		hw_tkn[3] = (u16)cnt;
}

void mt7996_zte_woe_init(struct mt7996_dev *dev)
{
	struct mt76_dev *mdev = &dev->mt76;
	struct mt7996_zte_woe_ctx *ctx;
	u32 num_bands, i;

	if (devm_add_action_or_reset(mdev->dev, mt7996_woe_clear_ref, dev))
		return;
	mutex_lock(&zte_woe_ref_lock);
	zte_woe_dev_ref = dev;
	mutex_unlock(&zte_woe_ref_lock);

	/* A multi-profile APK can be installed on other ZX279133 boards. */
	if (!zte_woe_en || !is_mt7990(mdev) ||
	    !(of_machine_is_compatible("zte,g100s-17n3") ||
	      of_machine_is_compatible("zte,g100p-17n3-256m") ||
	      of_machine_is_compatible("zte,g100p-17n6")) ||
	    !zte_woe_available() ||
	    mtk_wed_device_active(&mdev->mmio.wed) ||
	    mtk_wed_device_active(&mdev->mmio.wed_hif2) ||
	    mt76_npu_device_active(mdev))
		return;
	if (!dev_is_pci(mdev->dev))
		return;

	ctx = devm_kzalloc(mdev->dev, sizeof(*ctx), GFP_KERNEL);
	if (!ctx)
		return;

	ctx->pcpu_free = devm_alloc_percpu(mdev->dev, struct mt7996_zte_woe_free_batch);
	if (!ctx->pcpu_free)
		return;

	mt7996_woe_ps_init(&ctx->ps, dev);
	/* Headroom and coherent index buffers form one immutable ring layout. */
	ctx->rx.requested = READ_ONCE(zte_woe_rx);
	spin_lock_init(&ctx->rx.trap_lock);
	spin_lock_init(&ctx->rx.deliver_lock);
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

	num_bands = ZTE_WOE_MAX_PORTS;   /* mt7996 双频 */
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
			/* The backend publishes wifi_priv before requesting IRQs. */
			zte_woe_unregister_wifi_ops(i);
			goto fail;
		}
		b->configured = true;
	}

	/* RX often arrives on the same core servicing the high-rate IDM/Wi-Fi
	 * queue. A per-CPU kworker can starve behind NAPI (measured up to 16ms
	 * queue_max_us on MLO phones) and miss the entire awake window.
	 * The managed pool outlives cancel_delayed_work_sync() on detach. */
	ctx->ps.wq = devm_alloc_workqueue(mdev->dev, "mt7996-woe-ps",
					  WQ_HIGHPRI | WQ_UNBOUND, 1);
	if (!ctx->ps.wq)
		goto fail;

	if (of_machine_is_compatible("zte,g100s-17n3")) {
		int mode = zte_woe_tcf_start(zte_tcf);

		if (mode < 0)
			goto fail;
		ctx->ps.tcf = mode == 1;
	}
	/* Reserve host tokens before queue allocation. Neither engine may
	 * submit until both physical queues exist and have been validated.
	 */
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

static void mt7996_zte_woe_del_ta_aliases(struct mt7996_zte_woe_ctx *ctx,
					  const u8 *mld_mac)
{
	unsigned int i;

	if (!ctx)
		return;

	mutex_lock(&ctx->rx.ta_lock);
	for (i = 0; i < ARRAY_SIZE(ctx->rx.ta_aliases); i++) {
		if (!ctx->rx.ta_aliases[i].used)
			continue;
		if (mld_mac &&
		    !ether_addr_equal(ctx->rx.ta_aliases[i].mld_mac, mld_mac))
			continue;
		zte_wltbl_sta_ta_alias_del(ctx->rx.ta_aliases[i].ta_mac);
		ctx->rx.ta_aliases[i].used = false;
		atomic_dec(&ctx->rx.ta_alias_cnt);
	}
	mutex_unlock(&ctx->rx.ta_lock);
}

static void mt7996_zte_woe_add_ta_aliases(struct mt7996_zte_woe_ctx *ctx,
					  struct ieee80211_sta *sta)
{
	u8 tas[IEEE80211_MLD_MAX_NUM_LINKS + 1][ETH_ALEN];
	unsigned long valid_links;
	unsigned int link_id, n = 0, i, j;

	if (!ctx || !READ_ONCE(ctx->rx.enabled) || !sta ||
	    !is_valid_ether_addr(sta->addr))
		return;

	rcu_read_lock();
	if (is_valid_ether_addr(sta->deflink.addr) &&
	    !ether_addr_equal(sta->deflink.addr, sta->addr)) {
		ether_addr_copy(tas[n++], sta->deflink.addr);
	}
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
		int slot = -1;

		for (i = 0; i < ARRAY_SIZE(ctx->rx.ta_aliases); i++) {
			if (ctx->rx.ta_aliases[i].used &&
			    ether_addr_equal(ctx->rx.ta_aliases[i].ta_mac, tas[j])) {
				slot = (int)i;
				break;
			}
			if (!ctx->rx.ta_aliases[i].used && slot < 0)
				slot = (int)i;
		}
		if (slot < 0)
			break;
		if (!zte_wltbl_sta_ta_alias_add(tas[j], sta->addr)) {
			if (!ctx->rx.ta_aliases[slot].used)
				atomic_inc(&ctx->rx.ta_alias_cnt);
			ctx->rx.ta_aliases[slot].used = true;
			ether_addr_copy(ctx->rx.ta_aliases[slot].ta_mac, tas[j]);
			ether_addr_copy(ctx->rx.ta_aliases[slot].mld_mac, sta->addr);
		}
	}
	mutex_unlock(&ctx->rx.ta_lock);
}

void mt7996_zte_woe_sta_ta_clear(struct mt7996_dev *dev,
				 struct ieee80211_sta *sta)
{
	struct mt7996_zte_woe_ctx *ctx;

	if (!dev || !sta)
		return;
	ctx = READ_ONCE(dev->mt76.woe);
	if (!ctx)
		return;
	mt7996_zte_woe_del_ta_aliases(ctx, sta->addr);
}

void mt7996_zte_woe_sta_ta_sync(struct mt7996_dev *dev,
				struct ieee80211_sta *sta)
{
	struct mt7996_zte_woe_ctx *ctx;
	struct mt7996_sta *msta;

	if (!dev || !sta)
		return;
	ctx = READ_ONCE(dev->mt76.woe);
	if (!ctx || !READ_ONCE(ctx->active))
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
	ctx->rx.trap_head = NULL;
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
	struct mt76_queue *q;
	u16 cidx;

	if (unlikely(!dev || woe_id != 0))
		return;
	ctx = READ_ONCE(dev->mt76.woe);
	if (unlikely(!ctx || !READ_ONCE(ctx->rx.enabled)))
		return;
	if (unlikely(!dev->wed_rro.emi_rings_cpu.ptr))
		return;

	q = &dev->mt76.q_rx[MT_RXQ_RRO_RXDMAD_C];
	if (unlikely(!q->ndesc || rd_idx >= q->ndesc))
		return;

	cidx = (rd_idx ? rd_idx : q->ndesc) - 1;
	WRITE_ONCE(dev->wed_rro.emi_rings_cpu.ptr->ring[0].idx,
		   cpu_to_le16(cidx));
	dma_wmb();
	atomic64_inc(&ctx->rx.cidx_updates);
}

/* Path A: NPU FREE_RING2..4 & SER IDM drain zero-copy page recycle.
 * Ownership is claimed atomically via mt76_rx_token_release().
 */
static void mt7996_zte_woe_rx_recycle_pa(void *priv, u32 woe_id, u32 sdp0_pa)
{
	struct mt7996_dev *dev = priv;
	struct mt76_dev *mdev;
	struct mt7996_zte_woe_ctx *ctx;
	struct mt76_zte_woe_rx_tag *tag;
	struct mt76_txwi_cache *t;
	void *buf;
	u16 tok;

	(void)woe_id;
	if (unlikely(!dev || sdp0_pa < L1_CACHE_BYTES))
		return;
	mdev = &dev->mt76;
	ctx = READ_ONCE(mdev->woe);
	if (unlikely(!ctx))
		return;

	if (unlikely(!pfn_valid(PFN_DOWN((phys_addr_t)sdp0_pa - L1_CACHE_BYTES)))) {
		atomic64_inc(&ctx->rx.rls_bad_magic);
		return;
	}

	buf = phys_to_virt((phys_addr_t)sdp0_pa) - L1_CACHE_BYTES;
	tag = buf;
	if (unlikely(READ_ONCE(tag->magic) != MT76_ZTE_WOE_RX_TAG_MAGIC)) {
		atomic64_inc(&ctx->rx.rls_bad_magic);
		dev_warn_ratelimited(mdev->dev,
				     "WOE RX recycle bad magic=0x%08x pa=0x%08x\n",
				     READ_ONCE(tag->magic), sdp0_pa);
		return;
	}

	tok = READ_ONCE(tag->rx_token_id);
	t = mt76_rx_token_release(mdev, tok);
	if (unlikely(!t)) {
		atomic64_inc(&ctx->rx.rls_miss);
		return;
	}
	if (unlikely(!t->ptr || t->ptr != buf ||
		     t->dma_addr != (dma_addr_t)sdp0_pa)) {
		atomic64_inc(&ctx->rx.rls_miss);
		dev_warn_ratelimited(mdev->dev,
				     "WOE RX recycle mismatch tok=%u pa=0x%08x t_pa=%pad\n",
				     tok, sdp0_pa, &t->dma_addr);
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

static void mt7996_zte_woe_rx_classify_r24(struct mt7996_zte_woe_ctx *ctx,
					   const void *rxd_buf)
{
	const __le32 *rxd = rxd_buf;
	u32 rxd0 = le32_to_cpu(rxd[0]);
	u32 rxd2 = le32_to_cpu(rxd[2]);
	u32 rxd3 = le32_to_cpu(rxd[3]);

	if (FIELD_GET(MT_RXD0_PKT_TYPE, rxd0) != PKT_TYPE_NORMAL) {
		atomic64_inc(&ctx->rx.r24_non_data);
	} else if (rxd2 & (MT_RXD2_NORMAL_NULL_FRAME | MT_RXD2_NORMAL_NDATA)) {
		atomic64_inc(&ctx->rx.r24_null_ndata);
	} else if (FIELD_GET(MT_RXD3_NORMAL_ADDR_TYPE, rxd3) !=
		   MT_RXD3_NORMAL_U2M) {
		atomic64_inc(&ctx->rx.r24_mc_bc);
	} else if (!(rxd2 & MT_RXD2_NORMAL_HDR_TRANS)) {
		atomic64_inc(&ctx->rx.r24_non_hdrt);
	} else {
		atomic64_inc(&ctx->rx.r24_uc_hdrt);
	}
}

/* Shared Path B processor for 16B LE32 rxdmad_c from both legacy SKB trap
 * (batch_mode=false) and zero-SKB raw Q11 trap (batch_mode=true).
 * Claims the exact same rx_token via mt76_rx_token_release() so double-free
 * across recycle / trap / SER / rmmod is structurally impossible.
 */
static void mt7996_zte_woe_rx_trap_dmad(struct mt7996_dev *dev,
					struct mt7996_zte_woe_ctx *ctx,
					const struct zte_wifi_rx_trap_info *info,
					const struct mt76_rro_rxdmad_c *dmad,
					bool batch_mode)
{
	struct mt76_dev *mdev = &dev->mt76;
	struct mt76_txwi_cache *t;
	struct mt76_queue *q;
	struct sk_buff *rx_skb;
	dma_addr_t sdp0_pa;
	u32 data0, data1, data2, info_word = 0;
	u16 rx_token_id;
	u8 ind_reason, qid;
	int sdl0, data_len, max_len;
	bool more;
	void *buf;

	data0 = le32_to_cpu(dmad->data0);
	data1 = le32_to_cpu(dmad->data1);
	data2 = le32_to_cpu(dmad->data2);

	sdp0_pa = (dma_addr_t)data0;
#ifdef CONFIG_ARCH_DMA_ADDR_T_64BIT
	sdp0_pa |= ((dma_addr_t)FIELD_GET(MT_DMA_CTL_SDP0_H, data2)) << 32;
#endif
	rx_token_id = FIELD_GET(RRO_RXDMAD_DATA2_RX_TOKEN_ID_MASK, data2);
	ind_reason = FIELD_GET(RRO_RXDMAD_DATA2_IND_REASON_MASK, data2);
	sdl0 = FIELD_GET(RRO_RXDMAD_DATA1_SDL0_MASK, data1);
	more = !FIELD_GET(RRO_RXDMAD_DATA1_LS_MASK, data1);

	t = mt76_rx_token_release(mdev, rx_token_id);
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
		dev_warn_ratelimited(mdev->dev,
				     "WOE RX trap mismatch tok=%u pa=%pad t_pa=%pad qid=%u\n",
				     rx_token_id, &sdp0_pa, &t->dma_addr, t->qid);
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

	if (unlikely(ind_reason == MT_DMA_WED_IND_REASON_REPEAT ||
		     ind_reason == MT_DMA_WED_IND_REASON_OLDPKT ||
		     ind_reason == MT_DMA_WED_IND_REASON_PN_CHK_FAIL ||
		     (data1 & MT_DMA_CTL_PN_CHK_FAIL))) {
		if (unlikely(READ_ONCE(ctx->rx.trap_head)))
			mt7996_zte_woe_rx_drop_trap_head(ctx);
		atomic64_inc(&ctx->rx.trap_drop);
		if (ind_reason == MT_DMA_WED_IND_REASON_REPEAT)
			atomic64_inc(&ctx->rx.trap_drop_repeat);
		else if (ind_reason == MT_DMA_WED_IND_REASON_OLDPKT)
			atomic64_inc(&ctx->rx.trap_drop_oldpkt);
		else
			atomic64_inc(&ctx->rx.trap_drop_pn);
		mt76_put_page_pool_buf(buf, false);
		return;
	}

	/* Lock-free fastpath for single-segment traps (no pending trap_head). */
	if (likely(!more && !READ_ONCE(ctx->rx.trap_head))) {
		data_len = SKB_WITH_OVERHEAD(q->buf_size);
		max_len = data_len > q->buf_offset ?
			  SKB_WITH_OVERHEAD(q->buf_size) - q->buf_offset : 0;
		if (unlikely(sdl0 <= 0 || sdl0 > max_len)) {
			atomic64_inc(&ctx->rx.trap_drop);
			atomic64_inc(&ctx->rx.trap_drop_len);
			mt76_put_page_pool_buf(buf, false);
			return;
		}

		dma_sync_single_for_cpu(mdev->dma_dev, sdp0_pa, sdl0,
					page_pool_get_dma_dir(q->page_pool));

		if (unlikely(info->trap_reason == 0x24U && sdl0 >= 32))
			mt7996_zte_woe_rx_classify_r24(ctx, buf + q->buf_offset);

		if (mdev->drv->rx_check &&
		    !mdev->drv->rx_check(mdev, buf + q->buf_offset, sdl0)) {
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
		__skb_put(rx_skb, sdl0);
		goto deliver;
	}

	spin_lock_bh(&ctx->rx.trap_lock);
	if (unlikely(ctx->rx.trap_head && ctx->rx.trap_head_qid != qid)) {
		struct sk_buff *stale = ctx->rx.trap_head;

		ctx->rx.trap_head = NULL;
		dev_kfree_skb_any(stale);
	}
	data_len = ctx->rx.trap_head ? q->buf_size : SKB_WITH_OVERHEAD(q->buf_size);
	max_len = data_len > q->buf_offset ? data_len - q->buf_offset : 0;
	if (unlikely(sdl0 <= 0 || sdl0 > max_len)) {
		struct sk_buff *stale = ctx->rx.trap_head;

		ctx->rx.trap_head = NULL;
		spin_unlock_bh(&ctx->rx.trap_lock);
		if (stale)
			dev_kfree_skb_any(stale);
		atomic64_inc(&ctx->rx.trap_drop);
		atomic64_inc(&ctx->rx.trap_drop_len);
		mt76_put_page_pool_buf(buf, false);
		return;
	}

	dma_sync_single_for_cpu(mdev->dma_dev, sdp0_pa, sdl0,
				page_pool_get_dma_dir(q->page_pool));

	if (ctx->rx.trap_head) {
		struct sk_buff *head = ctx->rx.trap_head;
		struct skb_shared_info *shinfo = skb_shinfo(head);
		int nr_frags = shinfo->nr_frags;

		if (nr_frags < ARRAY_SIZE(shinfo->frags)) {
			struct page *page = virt_to_head_page(buf);
			int offset = buf - page_address(page) + q->buf_offset;

			skb_add_rx_frag(head, nr_frags, page, offset,
					sdl0, q->buf_size);
		} else {
			mt76_put_page_pool_buf(buf, false);
		}

		if (more) {
			spin_unlock_bh(&ctx->rx.trap_lock);
			return;
		}

		ctx->rx.trap_head = NULL;
		spin_unlock_bh(&ctx->rx.trap_lock);
		if (unlikely(nr_frags >= ARRAY_SIZE(shinfo->frags))) {
			atomic64_inc(&ctx->rx.trap_drop);
			atomic64_inc(&ctx->rx.trap_drop_frag);
			dev_kfree_skb_any(head);
			return;
		}

		rx_skb = head;
		goto deliver;
	}

	if (unlikely(info->trap_reason == 0x24U && sdl0 >= 32))
		mt7996_zte_woe_rx_classify_r24(ctx, buf + q->buf_offset);

	if (!more && mdev->drv->rx_check &&
	    !mdev->drv->rx_check(mdev, buf + q->buf_offset, sdl0)) {
		spin_unlock_bh(&ctx->rx.trap_lock);
		atomic64_inc(&ctx->rx.trap_drop);
		atomic64_inc(&ctx->rx.trap_drop_rxchk);
		mt76_put_page_pool_buf(buf, false);
		return;
	}

	rx_skb = info->napi ? napi_build_skb(buf, q->buf_size) :
			      build_skb(buf, q->buf_size);
	if (unlikely(!rx_skb)) {
		spin_unlock_bh(&ctx->rx.trap_lock);
		atomic64_inc(&ctx->rx.trap_drop);
		atomic64_inc(&ctx->rx.trap_drop_oom);
		mt76_put_page_pool_buf(buf, false);
		return;
	}

	skb_reserve(rx_skb, q->buf_offset);
	skb_mark_for_recycle(rx_skb);
	*(u32 *)rx_skb->cb = info_word;
	__skb_put(rx_skb, sdl0);

	if (more) {
		ctx->rx.trap_head = rx_skb;
		ctx->rx.trap_head_qid = qid;
		spin_unlock_bh(&ctx->rx.trap_lock);
		return;
	}
	spin_unlock_bh(&ctx->rx.trap_lock);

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

/* Path B (legacy SKB wrapper): PPU D-16c NP1 Trap (0x62 / 0x63) delivering
 * raw 16B LE32 rxdmad_c inside a wrapper sk_buff.
 */
static void mt7996_zte_woe_rx_trap_cb(void *priv,
				      const struct zte_wifi_rx_trap_info *info,
				      struct sk_buff *skb)
{
	struct mt7996_dev *dev = priv;
	struct mt76_dev *mdev;
	struct mt7996_zte_woe_ctx *ctx;
	struct mt76_rro_rxdmad_c dmad;

	if (unlikely(!skb))
		return;
	if (unlikely(!dev || !info)) {
		dev_kfree_skb_any(skb);
		return;
	}
	mdev = &dev->mt76;
	ctx = READ_ONCE(mdev->woe);
	if (unlikely(!ctx || !READ_ONCE(ctx->rx.enabled))) {
		dev_kfree_skb_any(skb);
		return;
	}

	if (unlikely(info->trap_type != 0x62 || info->reorder_flag ||
		     info->low_power_flag || skb->len < sizeof(dmad) ||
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
/* Path B (zero-SKB Q11 raw fastpath): directly consumes 16B LE32 rxdmad_c
 * from the reused IDM RX page and flushes once per NAPI poll batch.
 */
static void mt7996_zte_woe_rx_trap_raw_cb(void *priv,
					  const struct zte_wifi_rx_trap_info *info,
					  const void *data, unsigned int len)
{
	struct mt7996_dev *dev = priv;
	struct mt76_dev *mdev;
	struct mt7996_zte_woe_ctx *ctx;
	struct mt76_rro_rxdmad_c dmad;

	if (unlikely(!dev || !info || !data))
		return;
	mdev = &dev->mt76;
	ctx = READ_ONCE(mdev->woe);
	if (unlikely(!ctx || !READ_ONCE(ctx->rx.enabled)))
		return;

	if (unlikely(info->trap_type != 0x62 || info->reorder_flag ||
		     info->low_power_flag || len < sizeof(dmad))) {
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

/* Dedicated doorbell NAPI for MT_RXQ_RRO_RXDMAD_C under WOE RX (wr=2/rd=1). */
int mt7996_zte_woe_rxdmad_c_poll(struct napi_struct *napi, int budget)
{
	struct mt76_dev *mdev = mt76_priv(napi->dev);
	struct mt7996_dev *dev = container_of(mdev, struct mt7996_dev, mt76);
	struct mt7996_zte_woe_ctx *ctx = READ_ONCE(mdev->woe);
	struct mt76_queue *q = &mdev->q_rx[MT_RXQ_RRO_RXDMAD_C];
	__le16 *emi_didx_va;
	u32 didx, hw_didx;
	int done = 0, loops = 0;

	if (unlikely(!ctx || !READ_ONCE(ctx->rx.bound))) {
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

		if (didx < q->ndesc && didx != ctx->rx.last_didx) {
			ctx->rx.last_didx = didx;
			woe_set_rx_wr_index(0, 0, didx);
			atomic64_inc(&ctx->rx.didx_pushes);
			done++;
		}

		/* MMIO read of 0xa65c flushes PCIe posted writes to EMI DIDX. */
		hw_didx = readl(&q->regs->dma_idx) & GENMASK(15, 0);
		if (hw_didx == ctx->rx.last_didx || hw_didx >= q->ndesc)
			break;
	} while (++loops < budget);

	if (done && hw_didx != ctx->rx.last_didx && hw_didx < q->ndesc)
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

	if (!q->ndesc || !q->desc_dma || upper_32_bits(q->desc_dma) ||
	    !dev->wed_rro.emi_rings_cpu.ptr ||
	    !dev->wed_rro.emi_rings_dma.ptr)
		goto fail;

	ret = zte_wifi_register_rx_recycle_cb(0, mt7996_zte_woe_rx_recycle_pa,
					      dev);
	if (ret) {
		dev_warn(mdev->dev,
			 "WOE RX register_rx_recycle_cb failed: %d\n", ret);
		goto fail;
	}

	WRITE_ONCE(ctx->rx.bound, true);
	smp_wmb();
	ret = zte_wifi_register_rx_trap_cb(mt7996_zte_woe_rx_trap_cb, dev);
	if (ret) {
		dev_warn(mdev->dev,
			 "WOE RX register_rx_trap_cb failed: %d\n", ret);
		zte_wifi_unregister_rx_recycle_cb(0);
		WRITE_ONCE(ctx->rx.bound, false);
		goto fail;
	}
#ifdef ZTE_WOE_RX_RAW_TRAP_API
	ret = zte_wifi_register_rx_trap_raw_cb(mt7996_zte_woe_rx_trap_raw_cb,
					       mt7996_zte_woe_rx_trap_flush_cb,
					       dev);
	if (ret && ret != -EOPNOTSUPP) {
		dev_warn(mdev->dev,
			 "WOE RX register_rx_trap_raw_cb failed: %d\n", ret);
		zte_wifi_unregister_rx_trap_cb();
		zte_wifi_unregister_rx_recycle_cb(0);
		WRITE_ONCE(ctx->rx.bound, false);
		goto fail;
	}
#endif

	ctx->rx.last_didx = 0;
	WRITE_ONCE(ctx->rx.enabled, true);
	ret = zte_woe_rx_rro_bind(0, q->desc_dma, q->ndesc, q->buf_size,
				  mt7996_zte_woe_rx_rd_cb, dev);
	if (ret) {
		WRITE_ONCE(ctx->rx.enabled, false);
		dev_warn(mdev->dev,
			 "WOE RX rro_bind failed (%d), falling back to host RRO RX\n",
			 ret);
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
	int ret;

	if (!ctx || !READ_ONCE(ctx->rx.bound))
		return;

	ctx->rx.last_didx = 0;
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
		return;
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
	if (!dev || !mac || !mt76_zte_woe_active(&dev->mt76))
		return false;

	return zte_wifi_sta_is_hw_active(mac, max_age_jiffies);
}

bool mt7996_zte_woe_sta_get_hw_stats(struct mt7996_dev *dev, const u8 *mac,
				     u64 *rx_pkts, u64 *rx_bytes,
				     u64 *tx_pkts, u64 *tx_bytes)
{
	if (!dev || !mac || !mt76_zte_woe_active(&dev->mt76))
		return false;

	return zte_wifi_sta_get_hw_stats(mac, rx_pkts, rx_bytes,
					 tx_pkts, tx_bytes);
}

void mt7996_zte_woe_rx_debugfs_show(struct mt7996_dev *dev,
				    struct seq_file *s)
{
	struct mt7996_zte_woe_ctx *ctx = READ_ONCE(dev->mt76.woe);

	if (!ctx) {
		seq_puts(s,
			 "enabled=0 rls_ok=0 rls_miss=0 rls_bad_magic=0 "
			 "trap_ok=0 trap_drop=0 trap_dup=0 didx_pushes=0 "
			 "cidx_updates=0 ta_aliases=0 ser_recycles=0 "
			 "trap_drop_reasons=hdr:0,tok:0,rep:0,old:0,pn:0,len:0,frag:0,rxchk:0,oom:0 "
			 "r24_mc_bc=0 r24_non_hdrt=0 r24_null_ndata=0 r24_non_data=0 r24_uc_hdrt=0\n");
		return;
	}

	seq_printf(s,
		   "enabled=%u rls_ok=%lld rls_miss=%lld rls_bad_magic=%lld "
		   "trap_ok=%lld trap_drop=%lld trap_dup=%lld "
		   "didx_pushes=%lld cidx_updates=%lld ta_aliases=%u "
		   "ser_recycles=%lld "
		   "trap_drop_reasons=hdr:%lld,tok:%lld,rep:%lld,old:%lld,pn:%lld,len:%lld,frag:%lld,rxchk:%lld,oom:%lld "
		   "r24_mc_bc=%lld r24_non_hdrt=%lld r24_null_ndata=%lld r24_non_data=%lld r24_uc_hdrt=%lld\n",
		   !!READ_ONCE(ctx->rx.enabled),
		   (long long)atomic64_read(&ctx->rx.rls_ok),
		   (long long)atomic64_read(&ctx->rx.rls_miss),
		   (long long)atomic64_read(&ctx->rx.rls_bad_magic),
		   (long long)atomic64_read(&ctx->rx.trap_ok),
		   (long long)atomic64_read(&ctx->rx.trap_drop),
		   (long long)atomic64_read(&ctx->rx.trap_dup),
		   (long long)atomic64_read(&ctx->rx.didx_pushes),
		   (long long)atomic64_read(&ctx->rx.cidx_updates),
		   (unsigned int)atomic_read(&ctx->rx.ta_alias_cnt),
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
		   (long long)atomic64_read(&ctx->rx.r24_mc_bc),
		   (long long)atomic64_read(&ctx->rx.r24_non_hdrt),
		   (long long)atomic64_read(&ctx->rx.r24_null_ndata),
		   (long long)atomic64_read(&ctx->rx.r24_non_data),
		   (long long)atomic64_read(&ctx->rx.r24_uc_hdrt));
}

/* Hold kernel WOE datapath mode across an in-place L1 SER window so
 * woe_enable(i, 0) does not disarm PPU D-16 / WLTBL / MLD child vports.
 */
void mt7996_zte_woe_ser_begin(struct mt7996_dev *dev)
{
	struct mt7996_zte_woe_ctx *ctx = dev->mt76.woe;

	if (!ctx || !READ_ONCE(ctx->active) || ctx->ser_in_progress)
		return;
	ctx->ser_l1_recover = true;
	zte_woe_ser_begin();
}

/* Called with no active TX worker or RX pollers during reset/removal.
 * Probe rollback has no registered AP yet. Keep the callbacks allocated
 * until PCI detach in case a poll already loaded the context pointer.
 */
void mt7996_zte_woe_ser_enter(struct mt7996_dev *dev)
{
	struct mt7996_zte_woe_ctx *ctx = dev->mt76.woe;
	unsigned int i;

	if (!ctx || ctx->ser_in_progress)
		return;
	WRITE_ONCE(ctx->ser_in_progress, true);
	WRITE_ONCE(ctx->active, false);
	mt7996_woe_ps_stop(&ctx->ps);

	/* Quiesce WOE RX RRO ring 0 BEFORE woe_enable(i, 0U) touches WOE_CTRL
	 * or RX_RING_EN so in-flight RXQM bursts & NP1 left_bp drain cleanly.
	 */
	if (READ_ONCE(ctx->rx.bound)) {
		int rx_ret;

		WRITE_ONCE(ctx->rx.enabled, false);
		rx_ret = zte_woe_rx_rro_ser_part1(0);
		ctx->rx.ser_part1_ok = (rx_ret == 0);
		if (rx_ret)
			dev_warn(dev->mt76.dev,
				 "WOE RX SER part1 failed: %d\n", rx_ret);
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
			dev_warn(dev->mt76.dev, "WOE%u not idle, leaving port fenced\n", i);
		if (b->tx_q && woe_enable(i, 0U))
			b->reset_ready = false;
		WRITE_ONCE(b->enabled, false);
		if (b->configured)
			zte_woe_unregister_wifi_ops(i);
		b->configured = false;
	}
}

/* WFDMA must be stopped before retiring a live ring. A failed SER or
 * unconfirmed idle port must never be re-seeded or re-enabled.
 */
static void mt7996_woe_detach(struct mt7996_dev *dev, bool probe_rollback)
{
	struct mt76_dev *mdev = &dev->mt76;
	struct mt7996_zte_woe_ctx *ctx = mdev->woe;
	unsigned int i;

	if (!ctx || WARN_ON_ONCE(!ctx->ser_in_progress))
		return;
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
		/* SER's native queue reset runs later in mt7996_dma_reset().
		 * Only an aborted probe needs the original descriptors now.
		 */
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

/* Reset WOE TX rings and software state in place during L1 SER after WFDMA
 * has stopped and before mt76_dma_reset_tx_queue() re-syncs ring bases.
 * Returns false on any error so caller falls back cleanly to mt7996_zte_woe_exit().
 */
bool mt7996_zte_woe_ser_reset(struct mt7996_dev *dev)
{
	struct mt76_dev *mdev = &dev->mt76;
	struct mt7996_zte_woe_ctx *ctx = mdev->woe;
	unsigned int i;
	int cpu;

	if (!ctx || !ctx->ser_l1_recover || !ctx->ser_in_progress)
		return false;

	for (i = 0; i < ZTE_WOE_MAX_PORTS; i++) {
		struct mt7996_woe_band *b = &ctx->bands[i];

		if (!b->tx_q || !b->reset_ready) {
			dev_warn(mdev->dev,
				 "WOE%u not ready for in-place L1 SER reset\n", i);
			return false;
		}
	}

	if (ctx->ps.tcf) {
		int ret = zte_woe_tcf_ser_pair();

		if (ret) {
			dev_warn(mdev->dev,
				 "WOE TCF L1 SER pair reset failed: %d\n", ret);
			for (i = 0; i < ZTE_WOE_MAX_PORTS; i++)
				ctx->bands[i].reset_ready = false;
			return false;
		}
	} else {
		for (i = 0; i < ZTE_WOE_MAX_PORTS; i++) {
			int ret = woe_ser_reset_tx(i);

			if (ret) {
				dev_warn(mdev->dev,
					 "WOE%u L1 SER tx_reset failed: %d\n",
					 i, ret);
				goto fail_fence;
			}
		}
		for (i = 0; i < ZTE_WOE_MAX_PORTS; i++) {
			int ret = woe_set_ser_mode(i, 0);

			if (ret) {
				dev_warn(mdev->dev,
					 "WOE%u L1 SER exit mode failed: %d\n",
					 i, ret);
				goto fail_fence;
			}
		}
	}

	/* All NAPIs and tx_worker are stopped: clear any stale pre-SER state. */
	if (ctx->pcpu_free) {
		for_each_possible_cpu(cpu) {
			struct mt7996_zte_woe_free_batch *batch =
				per_cpu_ptr(ctx->pcpu_free, cpu);

			for (i = 0; i < ZTE_WOE_MAX_PORTS; i++) {
				batch->count[i] = 0;
				batch->need_sync[i] = false;
			}
		}
	}
	for (i = 0; i < ZTE_WOE_MAX_PORTS; i++) {
		struct mt7996_woe_band *b = &ctx->bands[i];
		unsigned long flags;

		spin_lock_irqsave(&b->cpu_tx_lock, flags);
		b->cpu_dmad_pending = false;
		b->pending_cpu_dmad_wr = 0;
		spin_unlock_irqrestore(&b->cpu_tx_lock, flags);
	}

	for (i = 0; i < ZTE_WOE_MAX_PORTS; i++) {
		struct mt7996_woe_band *b = &ctx->bands[i];

		if (zte_woe_register_wifi_ops(i, &mt7996_zte_woe_hw_ops, b)) {
			dev_warn(mdev->dev,
				 "WOE%u L1 SER register_wifi_ops failed\n", i);
			while (i) {
				--i;
				zte_woe_unregister_wifi_ops(i);
				ctx->bands[i].configured = false;
			}
			goto fail_fence;
		}
		b->configured = true;
	}

	return true;

fail_fence:
	for (i = 0; i < ZTE_WOE_MAX_PORTS; i++) {
		(void)woe_set_ser_mode(i, 1);
		ctx->bands[i].reset_ready = false;
	}
	return false;
}

static void mt7996_woe_ps_resume(struct mt7996_woe_ps *ps)
{
	unsigned long flags;
	unsigned int i;

	spin_lock_irqsave(&ps->lock, flags);
	ps->stopped = false;
	for (i = 0; i < ARRAY_SIZE(ps->peers); i++) {
		struct mt7996_woe_ps_peer *peer = &ps->peers[i];

		mt7996_ps_clear_grace(peer);
		if (!peer->bound)
			continue;
		/* mt7996_mac_reset_sta_ps() woke every STA while ps was stopped;
		 * queue an immediate wake sync for any peer still marked asleep.
		 */
		if (peer->wanted || peer->applied || peer->sleep_pending) {
			peer->sleep_pending = false;
			peer->hw_target_set = false;
			peer->dmad_target_set = false;
			peer->wanted = false;
			peer->pending = true;
			peer->due = jiffies;
			peer->retries = 0;
		}
	}
	spin_unlock_irqrestore(&ps->lock, flags);
	mt7996_ps_reschedule(ps);
}

/* Called in mt7996_mac_reset_work() immediately after mt7996_dma_start() while
 * NAPIs, tx_worker, and mac80211 TX queues are still stopped.
 */
void mt7996_zte_woe_ser_resume(struct mt7996_dev *dev, bool recovered)
{
	struct mt76_dev *mdev = &dev->mt76;
	struct mt7996_zte_woe_ctx *ctx = mdev->woe;
	struct mt76_queue *q[ZTE_WOE_MAX_PORTS] = {};
	unsigned int i;

	if (!ctx || !ctx->ser_l1_recover)
		return;

	if (!recovered) {
		dev_warn(mdev->dev,
			 "L1 SER firmware recovery incomplete, detaching WOE\n");
		goto fail;
	}

	for (i = 0; i < ZTE_WOE_MAX_PORTS; i++) {
		struct mt7996_woe_band *b = &ctx->bands[i];

		if (!b->configured || !b->tx_q || woe_enable(i, 1U)) {
			dev_warn(mdev->dev,
				 "WOE%u L1 SER re-enable failed, detaching WOE\n", i);
			goto fail;
		}
		WRITE_ONCE(b->enabled, true);
	}

	ctx->ser_l1_recover = false;
	WRITE_ONCE(ctx->ser_in_progress, false);
	WRITE_ONCE(ctx->active, true);
	zte_woe_ser_commit();
	mt7996_woe_ps_resume(&ctx->ps);
	dev_info(mdev->dev, "WOE L1 SER recovered in place\n");
	return;

fail:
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

/* Called once, after band 1 registration but before ieee80211_register_hw.
 * Both data queues are unused here. Never reinterpret page_pool RX rings.
 */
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

/* Serialized by PCI probe/remove. Keep the queue hooks and storage alive
 * through mt76_dma_cleanup(), including its final TX cleanup callbacks.
 */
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
		/* Failed probe releases its IRQs in pci.c. Normal remove would
		 * otherwise leave devm IRQ handlers alive past mt76_free_device.
		 */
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
		/* mt7996_stop_hardware() has disabled every registered RX NAPI. */
		napi_disable(&mdev->tx_napi);
		/* A poll may re-arm the IRQ tasklet after napi_complete(). */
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

bool mt7996_zte_woe_tx_free_collect(struct mt7996_dev *dev, u16 token_id,
				   struct mt76_wcid *wcid)
{
	struct mt7996_zte_woe_ctx *ctx = dev->mt76.woe;
	struct mt7996_zte_woe_free_batch *batch;
	u32 i;

	if (!ctx || !READ_ONCE(ctx->active) || !ctx->pcpu_free)
		return false;

	local_bh_disable();
	batch = this_cpu_ptr(ctx->pcpu_free);
	for (i = 0; i < ZTE_WOE_MAX_PORTS; i++) {
		struct mt7996_woe_band *b = &ctx->bands[i];

		if (!b->configured)
			continue;
		if (token_id >= b->token_start && token_id <= b->token_end) {
			/* The token range identifies the ingress WOE ring;
			 * the TX_FREE PAIR need not name that radio.
			 */
			if (unlikely(wcid && wcid->sta && wcid->phy_idx != i)) {
				struct mt7996_sta_link *link;

				link = container_of(wcid, struct mt7996_sta_link, wcid);
				atomic_inc(&link->hw_cross_band);
			}
			batch->tokens[i][batch->count[i]++] = token_id;
			if (batch->count[i] == MT7996_ZTE_WOE_BATCH_MAX)
				mt7996_woe_drain_free(b, batch, true);
			local_bh_enable();
			return true;
		}
	}

	if (token_id < (u16)dev->mt76.token_size) {
		for (i = 0; i < ZTE_WOE_MAX_PORTS; i++) {
			if (ctx->bands[i].configured)
				batch->need_sync[i] = true;
		}
	}
	local_bh_enable();
	return false;
}

bool mt7996_zte_woe_should_poll_sta(struct mt7996_dev *dev, u16 idx)
{
	struct mt7996_zte_woe_ctx *ctx = READ_ONCE(dev->mt76.woe);
	unsigned long now, next;

	if (!ctx || !READ_ONCE(ctx->active) || idx >= MT7996_ZTE_WOE_WTBL_MAX)
		return true;

	now = jiffies;
	next = READ_ONCE(ctx->sta_poll_next[idx]);
	if (next && time_before(now, next))
		return false;

	WRITE_ONCE(ctx->sta_poll_next[idx],
		   (now + MT7996_ZTE_WOE_STA_POLL_JIFFIES) ?: 1UL);
	return true;
}

void mt7996_zte_woe_check_tx_ba(struct mt7996_dev *dev,
				struct mt76_wcid *wcid, u8 tid)
{
	struct mt7996_zte_woe_ctx *ctx;
	struct mt76_wcid *def_wcid;
	struct ieee80211_sta *sta;
	struct mt7996_sta *msta;
	unsigned long now, next;
	u16 idx;

	if (!dev || !wcid || !wcid->sta || wcid->sta_disabled || tid >= 8U)
		return;
	def_wcid = READ_ONCE(wcid->def_wcid) ?: wcid;
	if (!def_wcid->sta || def_wcid->sta_disabled)
		return;
	ctx = dev->mt76.woe;
	idx = def_wcid->idx;
	if (!ctx || !READ_ONCE(ctx->active) || idx >= MT7996_ZTE_WOE_WTBL_MAX)
		return;
	if (test_bit(tid, &def_wcid->ampdu_state))
		return;

	sta = wcid_to_sta(def_wcid);
	if (!sta || !sta->wme)
		return;
	msta = (void *)sta->drv_priv;
	if (sta->mlo) {
		if (!mt7996_zte_woe_mlo_target(sta) ||
		    def_wcid != &msta->deflink.wcid ||
		    !READ_ONCE(msta->deflink.woe_vport) ||
		    !READ_ONCE(msta->deflink.woe_mld_secure) ||
		    !(sta->deflink.eht_cap.has_eht || sta->deflink.he_cap.has_he))
			return;
	} else if (!(sta->deflink.ht_cap.ht_supported ||
		     sta->deflink.he_cap.has_he)) {
		return;
	}

	now = jiffies;
	next = READ_ONCE(ctx->ba_start_next[idx]);
	if (next && time_before(now, next))
		return;

	WRITE_ONCE(ctx->ba_start_next[idx],
		   (now + MT7996_ZTE_WOE_BA_START_JIFFIES) ?: 1UL);
	rcu_read_lock();
	if (!test_and_set_bit(tid, &def_wcid->ampdu_state)) {
		if (ieee80211_start_tx_ba_session(sta, tid, 0))
			clear_bit(tid, &def_wcid->ampdu_state);
	}
	rcu_read_unlock();
}

/* mac80211 VIF / STA control-plane hooks */
static struct net_device *mt7996_woe_vif_ndev(struct ieee80211_vif *vif)
{
	struct wireless_dev *wdev;

	if (!vif)
		return NULL;
	wdev = ieee80211_vif_to_wdev(vif);
	return wdev ? wdev->netdev : NULL;
}

/* Probe-time only. Normal builds require opt-in. A named station
 * without the direct switch can check eligibility without reserving a port.
 */
static char zte_mld5_peer[18];
module_param_string(zte_mld5_peer, zte_mld5_peer, sizeof(zte_mld5_peer), 0400);
MODULE_PARM_DESC(zte_mld5_peer, "One station MAC on a verified AP MLD link");
/* A config-preserving upgrade can retain an older modules.d line
 * with only zte_woe_en and zte_mru. Keep explicit user parameters above
 * the trial defaults without touching the restored file or boot hooks.
 */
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

/* Only the setup WCID may own the MLD address. The second member is
 * checked for consistency and is never used as a substitute target.
 */
static bool mt7996_mld5_members(struct mt7996_dev *dev,
				struct ieee80211_vif *vif, struct ieee80211_sta *sta)
{
	struct mt7996_sta *msta = (void *)sta->drv_priv;
	struct mt7996_vif *mvif = (void *)vif->drv_priv;
	struct mt7996_sta_link *ls;
	struct ieee80211_link_sta *peer;
	struct ieee80211_bss_conf *conf;
	struct mt7996_vif_link *vl;
	struct mt76_phy *phy;
	u8 id = msta->woe_setup_id, other = msta->seclink_id;
	u8 other_band = msta->deflink.wcid.phy_idx == 1 ? 0 : 1;

	if (!READ_ONCE(msta->woe_authorized) || !msta->woe_mlo_pending ||
	    msta->vif != mvif ||
	    msta->woe_link_gen != mvif->woe_link_gen ||
	    id >= IEEE80211_MLD_MAX_NUM_LINKS ||
	    (sta->valid_links & vif->active_links) != sta->valid_links ||
	    (sta->valid_links & vif->valid_links) != sta->valid_links ||
	    id != sta->deflink.link_id || id != msta->deflink_id ||
	    link_sta_dereference_protected(sta, id) != &sta->deflink ||
	    msta->woe_setup_wcid != msta->deflink.wcid.idx ||
	    msta->fw_mld_idx != msta->woe_setup_wcid ||
	    msta->fw_mld_link_id != id ||
	    msta->peer_mld_links != sta->valid_links ||
	    msta->fw_sec_link_id != (sta->valid_links == BIT(id) ? id : other) ||
	    !msta->deflink.woe_mld_secure || msta->deflink.wcid.hw_key_idx ||
	    !sta->deflink.eht_cap.has_eht || sta->deflink.sta != sta ||
	    !is_valid_ether_addr(sta->deflink.addr))
		return false;

	if ((other == IEEE80211_LINK_UNSPECIFIED || other == id) &&
	    sta->valid_links == BIT(id))
		return true;

	if (other >= IEEE80211_MLD_MAX_NUM_LINKS || other == id ||
	    sta->valid_links != (BIT(id) | BIT(other)))
		return false;

	ls = mt7996_sta_link_protected(dev, msta, other);
	vl = mt7996_vif_link(dev, vif, other);
	conf = link_conf_dereference_protected(vif, other);
	peer = link_sta_dereference_protected(sta, other);
	if (!ls || !vl || !conf || !peer || ls == &msta->deflink ||
	    !ls->woe_mld_secure || !ls->woe_ptk_ready || ls->woe_vport ||
	    ls->sta != msta || ls->wcid.idx == msta->woe_setup_wcid ||
	    ls->wcid.idx >= MT7996_ZTE_WOE_WTBL_MAX ||
	    rcu_access_pointer(dev->mt76.wcid[ls->wcid.idx]) != &ls->wcid ||
	    !ls->wcid.sta || ls->wcid.sta_disabled || ls->wcid.offchannel ||
	    !ls->wcid.link_valid || ls->wcid.link_id != other ||
	    ls->wcid.phy_idx != other_band || ls->wcid.hw_key_idx ||
	    vl->mt76.band_idx != other_band || vl->mt76.offchannel ||
	    peer->sta != sta || peer->link_id != other ||
	    !peer->eht_cap.has_eht || !is_valid_ether_addr(peer->addr) ||
	    ether_addr_equal(peer->addr, sta->deflink.addr) ||
	    conf->link_id != other || conf->csa_active || !conf->enable_beacon ||
	    !conf->bssid || !is_valid_ether_addr(conf->addr) ||
	    !ether_addr_equal(conf->addr, conf->bssid))
		return false;

	phy = mt76_vif_link_phy(&vl->mt76);
	return phy && phy->band_idx == other_band && vl->mt76.ctx &&
	       vl->mt76.ctx->def.chan &&
	       vl->mt76.ctx->def.chan->band ==
		       (other_band ? NL80211_BAND_5GHZ : NL80211_BAND_2GHZ) &&
	       conf->chanreq.oper.chan == vl->mt76.ctx->def.chan;
}

/* Called from a serialized authorization callback or wiphy work.
 * Copy link data before touching the NPU.
 */
static int mt7996_mld5_vport(struct mt7996_dev *dev, struct ieee80211_vif *vif,
			     struct ieee80211_sta *sta, struct net_device *ndev)
{
	struct mt7996_sta *msta = (void *)sta->drv_priv;
	struct mt7996_vif *mvif = (void *)vif->drv_priv;
	struct mt7996_zte_woe_ctx *ctx = READ_ONCE(dev->mt76.woe);
	struct mt7996_sta_link *ls;
	struct mt7996_vif_link *vl;
	struct ieee80211_bss_conf *conf;
	struct ieee80211_link_sta *peer;
	struct mt76_phy *phy;
	u8 bssid[ETH_ALEN], bss_idx, id, band;
	u16 wcid;
	int ret = -EOPNOTSUPP;

	if (!mt7996_mld5_target(sta) || !is_mt7990(&dev->mt76) ||
	    !ctx || !READ_ONCE(ctx->active) || READ_ONCE(ctx->ser_in_progress) ||
	    !READ_ONCE(ctx->bands[0].enabled) || !READ_ONCE(ctx->bands[1].enabled) ||
	    vif->type != NL80211_IFTYPE_AP ||
	    !(vif->offload_flags & IEEE80211_OFFLOAD_ENCAP_ENABLED) ||
	    test_bit(MT_WCID_FLAG_4ADDR, &msta->wcid_flags) ||
	    test_bit(MT_WCID_FLAG_4ADDR, &msta->deflink.wcid.flags) ||
	    test_bit(MT_WCID_FLAG_SW_CRYPTO, &msta->wcid_flags) ||
	    test_bit(MT_WCID_FLAG_SW_CRYPTO, &msta->deflink.wcid.flags) ||
	    !dev->recovery.hw_init_done || dev->recovery.hw_full_reset ||
	    dev->recovery.restart ||
	    (ieee80211_vif_is_mld(vif) ?
	     (sta->mlo ? (hweight16(sta->valid_links) != 1 &&
			  hweight16(sta->valid_links) != 2) :
			 hweight16(sta->valid_links) != 1) :
	     (sta->mlo || sta->valid_links != 0)))
		return ret;

	mutex_lock(&dev->mt76.mutex);
	if (sta->mlo && (!ieee80211_vif_is_mld(vif) ||
			 !mt7996_mld5_members(dev, vif, sta))) {
		/* Missing peer publication can race authorization. Do not
		 * turn an invalidated association into a new retry.
		 */
		if (READ_ONCE(msta->woe_authorized) && msta->woe_mlo_pending &&
		    msta->woe_setup_id == msta->deflink_id &&
		    msta->woe_setup_wcid == msta->deflink.wcid.idx &&
		    msta->vif == mvif && msta->woe_link_gen == mvif->woe_link_gen)
			ret = -EAGAIN;
		goto out;
	}
	id = msta->deflink_id;
	band = msta->deflink.wcid.phy_idx;
	/* Use the actual setup WCID and its matching BSS/ring on either band.
	 * A live 5 GHz member must never impersonate a 2.4 GHz setup WCID.
	 * Dual-link admission always starts behind the IDM wake fence.
	 */
	if (band > 1 || (!band && !zte_mld2) || msta->vif != mvif ||
	    id >= IEEE80211_MLD_MAX_NUM_LINKS)
		goto out;
	if (ieee80211_vif_is_mld(vif)) {
		if ((!sta->mlo && sta->valid_links != BIT(id)) ||
		    !(vif->active_links & BIT(id)) ||
		    !(vif->valid_links & BIT(id)))
			goto out;
	} else if (sta->mlo || id != 0 || sta->valid_links || vif->valid_links) {
		goto out;
	}

	ls = mt7996_sta_link_protected(dev, msta, id);
	vl = mt7996_vif_link(dev, vif, id);
	conf = link_conf_dereference_protected(vif, id);
	peer = link_sta_dereference_protected(sta, id);
	/* A WMM station on one AP link need not support HE. Its confirmed
	 * PTK and link WCID identify the route; BA has its own HT/HE gate.
	 */
	if (ls != &msta->deflink || !vl || !conf || !peer ||
	    !ls->woe_ptk_ready || ls->sta != msta ||
	    test_bit(MT_WCID_FLAG_4ADDR, &msta->wcid_flags) ||
	    test_bit(MT_WCID_FLAG_4ADDR, &ls->wcid.flags) ||
	    test_bit(MT_WCID_FLAG_SW_CRYPTO, &msta->wcid_flags) ||
	    test_bit(MT_WCID_FLAG_SW_CRYPTO, &ls->wcid.flags) ||
	    test_bit(MT_WCID_FLAG_SW_CRYPTO, &vl->msta_link.wcid.flags) ||
	    ls->wcid.idx >= MT7996_ZTE_WOE_WTBL_MAX ||
	    rcu_access_pointer(dev->mt76.wcid[ls->wcid.idx]) != &ls->wcid ||
	    (ieee80211_vif_is_mld(vif) && !ls->wcid.link_valid) ||
	    ls->wcid.link_id != id ||
	    !ls->wcid.sta || ls->wcid.sta_disabled || ls->wcid.offchannel ||
	    ls->wcid.hw_key_idx || ls->woe_vport ||
	    vl->mt76.offchannel || vl->mt76.band_idx != band ||
	    peer != &sta->deflink || peer->sta != sta || peer->link_id != id ||
	    (!sta->mlo && !ether_addr_equal(peer->addr, sta->addr)) ||
	    (sta->mlo && !peer->he_cap.has_he) ||
	    conf->link_id != id || !conf->bssid ||
	    !ether_addr_equal(conf->addr, conf->bssid) || !is_valid_ether_addr(conf->addr) ||
	    (!sta->mlo && ieee80211_vif_is_mld(vif) &&
	     ether_addr_equal(conf->addr, vif->addr)))
		goto out;
	if (conf->csa_active || !conf->enable_beacon) {
		if (sta->mlo && READ_ONCE(msta->woe_authorized) &&
		    msta->woe_mlo_pending)
			ret = -EAGAIN;
		goto out;
	}
	if (sta->mlo && msta->seclink_id < IEEE80211_MLD_MAX_NUM_LINKS &&
	    msta->seclink_id != id) {
		/* The AP MLD address may coincide with one link address. It is
		 * the two distinct BSS rows, not the netdev address, that own
		 * the hardware mapping. Both were validated under this mutex.
		 */
		u8 other = msta->seclink_id;
		struct ieee80211_bss_conf *alt;
		struct mt7996_vif_link *avl;
		struct mt7996_sta_link *als;

		alt = link_conf_dereference_protected(vif, other);
		avl = mt7996_vif_link(dev, vif, other);
		als = mt7996_sta_link_protected(dev, msta, other);
		if (!alt || !avl || !als || vl->mt76.idx == avl->mt76.idx ||
		    test_bit(MT_WCID_FLAG_4ADDR, &als->wcid.flags) ||
		    test_bit(MT_WCID_FLAG_SW_CRYPTO, &als->wcid.flags) ||
		    test_bit(MT_WCID_FLAG_SW_CRYPTO, &avl->msta_link.wcid.flags) ||
		    ether_addr_equal(conf->addr, alt->addr))
			goto out;
	}

	phy = mt76_vif_link_phy(&vl->mt76);
	if (!phy || phy->band_idx != band || !vl->mt76.ctx || !vl->mt76.ctx->def.chan ||
	    vl->mt76.ctx->def.chan->band !=
		    (band ? NL80211_BAND_5GHZ : NL80211_BAND_2GHZ))
		goto out;
	if (!conf->chanreq.oper.chan ||
	    conf->chanreq.oper.chan != vl->mt76.ctx->def.chan) {
		if (sta->mlo && READ_ONCE(msta->woe_authorized) &&
		    msta->woe_mlo_pending)
			ret = -EAGAIN;
		goto out;
	}
	/* The NPU child output is a vport, not a link ID. Publish the
	 * acknowledged PEER_MLD WCID together with its own BSS and radio.
	 */
	wcid = sta->mlo ? msta->fw_mld_idx : ls->wcid.idx;
	bss_idx = vl->mt76.idx;
	ether_addr_copy(bssid, conf->addr);
	if (is_valid_ether_addr(mvif->woe_setup_bssid[band]) &&
	    (mvif->woe_setup_bss[band] != bss_idx ||
	     !ether_addr_equal(mvif->woe_setup_bssid[band], bssid)))
		goto out;
	ret = 0;
out:
	mutex_unlock(&dev->mt76.mutex);
	if (ret)
		return ret;

	if (ctx != READ_ONCE(dev->mt76.woe) || READ_ONCE(ctx->ser_in_progress) ||
	    !READ_ONCE(ctx->active))
		return -EAGAIN;

	if (sta->mlo)
		ret = zte_wifi_mld_add_ps(ndev, bssid, bss_idx, wcid, sta->addr,
					  zte_mld5_direct, band,
					  !READ_ONCE(zte_mlo_ps_bypass));
	else if (band)
		ret = zte_wifi_mld5_add(ndev, bssid, bss_idx, wcid, sta->addr,
					zte_mld5_direct);
	else
		ret = zte_wifi_mld_add(ndev, bssid, bss_idx, wcid, sta->addr,
					zte_mld5_direct, band);
	if (ret < 0)
		return ret;
	if (zte_mld5_direct) {
		mvif->woe_setup_bss[band] = bss_idx;
		ether_addr_copy(mvif->woe_setup_bssid[band], bssid);
	}
	dev_info_ratelimited(dev->mt76.dev,
			     "MLD band %u: link %u BSS %u vport %d WCID %u %s\n",
			     band, id, bss_idx, ret, wcid,
			     zte_mld5_direct ? "queued" : "eligible only");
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

/* STA, key and link callbacks run outside the mt76 mutex.
 * The NPU validates MAC, WCID and the vport captured on authorization.
 * A down transition cannot fail, so retain a failed withdrawal for retry.
 */
int mt7996_zte_woe_sta_update(struct mt7996_dev *dev,
			       struct ieee80211_vif *vif,
			       struct ieee80211_sta *sta, bool valid)
{
	struct mt7996_sta *msta = (void *)sta->drv_priv;
	struct mt7996_sta_link *link = &msta->deflink;
	struct mt7996_zte_woe_ctx *ctx = READ_ONCE(dev->mt76.woe);
	struct net_device *ndev = mt7996_woe_vif_ndev(vif);
	int parent_vport = ndev ? zte_wifi_get_vport(ndev) : -ENODEV;
	u16 wcid = link->wcid.idx;
	bool child_vport = false;
	int ret, vport = READ_ONCE(link->woe_vport);

	if (valid) {
		struct mt7996_vif *mvif = (void *)vif->drv_priv;

		if (!ctx || !READ_ONCE(ctx->active) || !ndev ||
		    link->wcid.sta_disabled || !link->wcid.sta)
			return -ENODEV;
		if (vif->type != NL80211_IFTYPE_AP ||
		    !(vif->offload_flags & IEEE80211_OFFLOAD_ENCAP_ENABLED) ||
		    test_bit(MT_WCID_FLAG_4ADDR, &msta->wcid_flags) ||
		    test_bit(MT_WCID_FLAG_4ADDR, &link->wcid.flags) ||
		    test_bit(MT_WCID_FLAG_SW_CRYPTO, &msta->wcid_flags) ||
		    test_bit(MT_WCID_FLAG_SW_CRYPTO, &link->wcid.flags))
			return -EOPNOTSUPP;
		vport = mt7996_mld5_vport(dev, vif, sta, ndev);
		if (vport >= 16 && vport <= 47) {
			child_vport = (vport != parent_vport);
			/* Revoke a reservation raced by a radio reset. Preserve
			 * ownership on error so its WCID cannot be reassigned.
			 */
			if (!ctx || ctx != READ_ONCE(dev->mt76.woe) ||
			    !READ_ONCE(ctx->active) || READ_ONCE(ctx->ser_in_progress) ||
			    dev->recovery.restart || dev->recovery.hw_full_reset ||
			    !dev->recovery.hw_init_done) {
				WRITE_ONCE(link->woe_vport, vport);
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
	if (!valid)
		mt7996_zte_woe_del_ta_aliases(ctx, sta->addr);
	if (!valid && child_vport)
		mt7996_woe_ps_owner(ctx, link, sta->addr, vport, false);
	ret = zte_wltbl_sta_update(wcid, vport, sta->addr, valid);
	if (!valid && ret == -ESTALE) {
		WRITE_ONCE(link->woe_vport, 0);
		return 0;
	}
	if (ret) {
		dev_warn_ratelimited(dev->mt76.dev,
				     "WLTBL WCID %u %s failed: %d\n", wcid,
				     valid ? "publish" : "withdraw", ret);
		/* A rekey or link change may not be followed by STA removal.
		 * Keep the WCID reserved and recover using the normal DMA stop
		 * sequence. Never tear down live rings from a key callback.
		 */
		if (!valid && child_vport &&
		    mt76_zte_woe_active(&dev->mt76) &&
		    dev->recovery.hw_init_done && !dev->recovery.hw_full_reset) {
			dev->recovery.restart = true;
			queue_work(dev->mt76.wq, &dev->reset_work);
		}
		return ret;
	}
accepted:
	WRITE_ONCE(link->woe_vport, valid ? vport : 0);
	if (valid && child_vport)
		mt7996_woe_ps_owner(ctx, link, sta->addr, vport, true);
	if (valid)
		mt7996_zte_woe_add_ta_aliases(ctx, sta);
	if (ctx && wcid < MT7996_ZTE_WOE_WTBL_MAX) {
		WRITE_ONCE(ctx->ba_start_next[wcid], 0UL);
		WRITE_ONCE(ctx->sta_poll_next[wcid], 0UL);
	}
	return 0;
}
