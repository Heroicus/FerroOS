# SPDX-License-Identifier: GPL-2.0-only
"""Run the production per-MLD PS glue in zte_woe.c linked against host ferro-wifi-kcore."""
from pathlib import Path
import re
import subprocess
import tempfile
import unittest

if __package__:
    from .mt76_source import LINUX_ERRNO_SHIM, MT76, ROOT, function, kcore_link_args, run_kcore_cargo_tests, trees
else:
    from mt76_source import LINUX_ERRNO_SHIM, MT76, ROOT, function, kcore_link_args, run_kcore_cargo_tests, trees

SRC = (Path(__file__).resolve().parents[2] / "package/kernel/mt76/woe/zte_woe.c").read_text()

PARAMS = SRC[
    SRC.index("static bool zte_mld_partner_ps_gate;") : SRC.index(
        "#define MT7996_ZTE_WOE_CPU_TXD_MAX_LEN"
    )
]
PS_TYPES = SRC[
    SRC.index("/* Minimal C-side retirement/timing metadata") : SRC.index(
        "struct mt7996_zte_woe_ctx {"
    )
]
LOGIC = SRC[
    SRC.index("static inline u64 mt7996_woe_now_us(void)") : SRC.index(
        "/* -------------------------------------------------------------------------\n"
        " * Kernel 428 WOE `wifi_ops`"
    )
]

HARNESS_PRE = r"""
#include <assert.h>
#include <errno.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include "ferro_wifi_kcore.h"
""" + LINUX_ERRNO_SHIM + r"""

typedef uint8_t u8;
typedef uint16_t u16;
typedef int16_t s16;
typedef uint32_t u32;
typedef uint64_t u64;
typedef int64_t s64;
typedef int64_t ktime_t;
typedef int spinlock_t;

#define ETH_ALEN 6
#define U16_MAX UINT16_MAX
#define U32_MAX UINT32_MAX
#define BIT(i) (1UL << (i))
#define min_t(t, a, b) ((t)(a) < (t)(b) ? (t)(a) : (t)(b))
#define max_t(t, a, b) ((t)(a) > (t)(b) ? (t)(a) : (t)(b))
#define max(a, b) ((a) > (b) ? (a) : (b))
#define clamp_t(t, val, lo, hi) \
	((t)(val) < (t)(lo) ? (t)(lo) : ((t)(val) > (t)(hi) ? (t)(hi) : (t)(val)))
#define READ_ONCE(x) (x)
#define WRITE_ONCE(x, v) ((x) = (v))
#define smp_mb() ((void)0)
#define smp_wmb() ((void)0)
#define smp_load_acquire(p) (*(p))
#define smp_store_release(p, v) do { *(p) = (v); } while (0)
#define container_of(p, t, f) ((t *)((char *)(p) - offsetof(t, f)))
#define ether_addr_copy(a, b) memcpy((a), (b), 6)
#define ether_addr_equal(a, b) (!memcmp((a), (b), 6))
#define is_valid_ether_addr(a) (!((a)[0] & 1) && memcmp((a), "\0\0\0\0\0\0", 6))
#define rcu_access_pointer(p) (p)
#define rcu_dereference(p) (p)
#define likely(x) __builtin_expect(!!(x), 1)
#define unlikely(x) __builtin_expect(!!(x), 0)
#define module_param(...)
#define module_param_cb(...)
#define module_param_string(...)
#define MODULE_PARM_DESC(...)
#define MODULE_INFO(...)

#define MT7996_ZTE_WOE_WTBL_MAX FWK_WTBL_MAX
#define MT7996_PS_BASE FWK_PS_VPORT_BASE
#define MT7996_PS_END FWK_PS_VPORT_END
#define MT7996_MLO_REARMS FWK_MLO_REARMS_MAX
#define MT7996_MLO_RECHECK_MS 1000U
#define MT_PS_TX_LIMIT 8U
#define IEEE80211_MLD_MAX_NUM_LINKS 15
#define IEEE80211_OFFLOAD_ENCAP_ENABLED 1U
#define NL80211_IFTYPE_AP 3
enum { MT_WCID_FLAG_PS, MT_WCID_FLAG_PS_HOLD, MT_WCID_FLAG_SW_CRYPTO, MT_WCID_FLAG_4ADDR };

#define DECLARE_BITMAP(name, n) bool name[n]
#define for_each_set_bit(i, map, n) for ((i) = 0; (i) < (n); (i)++) if ((map)[i])
#define __set_bit(i, map) ((map)[i] = true)
#define __clear_bit(i, map) ((map)[i] = false)
#define test_bit(i, p) (((*(p)) & BIT(i)) != 0)

/* Simulated monotonic clock in microseconds (jiffies = 1 ms ticks for test clarity). */
static u64 sim_now_us = 1000000ULL;
static unsigned long jiffies = 1000UL;
static inline u64 ktime_get_ns(void) { return sim_now_us * 1000ULL; }
static inline ktime_t ktime_get(void) { return (ktime_t)sim_now_us; }
static inline s64 ktime_to_us(ktime_t kt) { return (s64)kt; }
static inline s64 ktime_us_delta(ktime_t a, ktime_t b) { return a - b; }
static inline u64 div_u64(u64 a, u32 b) { return a / b; }
static inline ktime_t ns_to_ktime(u64 ns) { return (ktime_t)ns; }
#define msecs_to_jiffies(ms) ((unsigned long)(ms))
#define usecs_to_jiffies(us) ((unsigned long)(((us) + 999ULL) / 1000ULL))
#define jiffies_to_usecs(j) ((u64)(j) * 1000ULL)
#define time_after(a, b) ((long)((b) - (a)) < 0)

enum hrtimer_restart { HRTIMER_NORESTART };
#define CLOCK_MONOTONIC 1
#define HRTIMER_MODE_REL 1
#define HRTIMER_MODE_REL_SOFT 2

struct work_struct {
	void (*fn)(struct work_struct *);
	bool queued;
};
struct hrtimer {
	enum hrtimer_restart (*cb)(struct hrtimer *);
	bool armed;
	u64 due_us;
};
struct workqueue_struct { int dummy; };
struct mutex { int busy; };
struct wiphy { int dummy; };
struct wiphy_work { int queued; };
struct ieee80211_hw { struct wiphy *wiphy; };

static int held, readers, reconciles, withdrawals, unbinds;
#define spin_lock_init(p) (*(p) = 0)
#define spin_lock_irq(p) do { assert(!held && !*(p)); held = *(p) = 1; } while (0)
#define spin_unlock_irq(p) do { assert(held && *(p)); held = *(p) = 0; } while (0)
#define spin_lock_irqsave(p, f) do { assert(!*(p)); (f) = 1; *(p) = 1; held++; } while (0)
#define spin_unlock_irqrestore(p, f) do { assert(*(p) && (f) && held > 0); *(p) = 0; held--; } while (0)
#define mutex_init(p) ((p)->busy = 0)
#define mutex_lock(p) do { assert(!held && !(p)->busy); (p)->busy = 1; } while (0)
#define mutex_unlock(p) do { assert(!held && (p)->busy); (p)->busy = 0; } while (0)
#define rcu_read_lock() do { readers++; } while (0)
#define rcu_read_unlock() do { assert(readers > 0); readers--; } while (0)

#define INIT_WORK(w, f) do { (w)->fn = (f); (w)->queued = false; } while (0)
#define queue_work(wq, w) do { (void)(wq); (w)->queued = true; } while (0)
#define cancel_work_sync(w) do { assert(!held); (w)->queued = false; } while (0)
#define hrtimer_setup(t, f, c, m) do { (void)(c); (void)(m); (t)->cb = (f); (t)->armed = false; (t)->due_us = 0; } while (0)
#define hrtimer_active(t) ((t)->armed)
#define hrtimer_start(t, ns, m) do { (void)(m); (t)->armed = true; (t)->due_us = sim_now_us + ((u64)(ns) / 1000ULL); } while (0)
#define hrtimer_cancel(t) do { assert(!held); (t)->armed = false; (t)->due_us = 0; } while (0)
#define wiphy_work_queue(w, wk) do { (void)(w); (wk)->queued++; reconciles++; } while (0)
#define timer_reduce(tmr, exp) do { *(tmr) = (exp); } while (0)

struct mt76_wcid {
	u16 idx;
	bool link_valid, sta, sta_disabled, offchannel;
	u8 hw_key_idx, phy_idx, link_id;
	unsigned long flags;
	unsigned long ps_start;
	unsigned long ps_hold_until;
	u16 tx_inflight_limit;
};
struct mt7996_sta;
struct mt7996_sta_link {
	struct mt76_wcid wcid;
	struct mt7996_sta *sta;
	u8 woe_vport, woe_rx_pm;
	u16 woe_ps_span;
	bool woe_ptk_ready, woe_mld_secure, woe_ps_sleep, woe_retry;
	unsigned long woe_retry_due;
	int ack_signal;
	struct { u32 flowid_mask, btwt_mask; } twt;
};
struct ieee80211_bss_conf;
struct mt7996_vif {
	u32 woe_link_gen, woe_beacon_gen;
	u16 quiet_links, attlm_stop_links, attlm_hold_links;
	struct ieee80211_bss_conf *_vif_tail_zero[32];
};
struct ieee80211_vif {
	void *drv_priv;
	int type;
	bool mld;
	u16 active_links, valid_links;
	u32 offload_flags;
	struct ieee80211_bss_conf *link_conf[IEEE80211_MLD_MAX_NUM_LINKS];
};
struct mt7996_sta {
	struct mt7996_sta_link deflink;
	struct mt7996_sta_link *link[IEEE80211_MLD_MAX_NUM_LINKS];
	struct mt7996_vif *vif;
	u8 deflink_id, seclink_id, woe_setup_id, woe_mlo_rearms;
	u8 woe_direct_id, woe_direct_band;
	u16 woe_direct_wcid;
	u8 woe_auth_bss, woe_auth_bssid[6];
	u16 woe_setup_wcid, fw_mld_idx, peer_mld_links, tx_released_links, woe_t2lm_disabled_links;
	u8 fw_mld_link_id, fw_sec_link_id;
	u32 woe_link_gen;
	unsigned long wcid_flags;
	struct { bool valid; } neg_ttlm;
	bool woe_rekey_allowed, woe_rearm_tried, woe_mlo_pending;
	bool woe_authorized, woe_recheck;
	unsigned long woe_recheck_after;
	int woe_route_status;
	u32 woe_reassess;
};
struct ieee80211_sta {
	u8 addr[6];
	u32 depth;
	bool mlo, wme;
	u16 valid_links;
	struct mt7996_sta drv_priv[1];
};
struct mt7996_vif_link { struct { u8 idx, band_idx; } mt76; };
struct ieee80211_bss_conf { bool enable_beacon, csa_active; const u8 *bssid; };
struct mt7996_zte_woe_ctx;
struct mt7996_dev {
	struct {
		struct mt7996_zte_woe_ctx *woe;
		struct mt76_wcid *wcid[MT7996_ZTE_WOE_WTBL_MAX];
		struct mutex mutex;
		bool mt7993;
		int tx_worker;
		unsigned long ps_hold_timer;
		int ps_hold_on, ps_hold_wake, ps_hold_timeout;
	} mt76;
	struct wiphy_work woe_rekey_work;
};

static struct ieee80211_sta stas[32];
static struct wiphy g_wiphy;
static struct ieee80211_hw g_hw = { .wiphy = &g_wiphy };
static struct mt7996_vif_link g_viflink;
static struct ieee80211_bss_conf g_bss_conf;

#define mt76_hw(d) (&g_hw)
#define mt76_wcid_ptr(d, i) ((i) < MT7996_ZTE_WOE_WTBL_MAX ? (d)->mt76.wcid[(i)] : NULL)
#define mt76_wcid_primary(w) (w)
#define mt7996_sta_link(m, i) ((i) < IEEE80211_MLD_MAX_NUM_LINKS ? (m)->link[(i)] : NULL)
#define wcid_to_sta(w) ((w) && (w)->sta ? &stas[(w)->idx] : NULL)
#define ieee80211_vif_is_mld(v) ((v)->mld)
#define is_mt7990(m) ((m)->mt7993)
#define mt7996_vif_link(d, v, i) (&g_viflink)
#define link_conf_dereference_protected(v, i) (&g_bss_conf)

enum { OP_LIMIT = 1, OP_HOLD_SET = 2, OP_HOLD_CLEAR = 3 };
struct dekker_ev { int op; u16 val; };
static struct dekker_ev dekker_log[64];
static unsigned int dekker_log_n;
static int ps_hold_sets, ps_hold_clears, tx_worker_scheds, txq_scheds;
static void dekker_log_reset(void) { dekker_log_n = 0; }
static bool mt76_wcid_tx_limit_set_nosched(void *mdev, struct mt76_wcid *w, u16 lim) {
	u16 prev = w->tx_inflight_limit;
	(void)mdev;
	assert(held > 0);
	w->tx_inflight_limit = lim;
	if (dekker_log_n < 64)
		dekker_log[dekker_log_n++] = (struct dekker_ev){ OP_LIMIT, lim };
	return prev && (!lim || lim > prev);
}
static bool mt76_wcid_ps_hold_set_nosched(void *mdev, struct mt76_wcid *w, unsigned long tj) {
	(void)mdev;
	assert(held > 0);
	w->flags |= BIT(MT_WCID_FLAG_PS_HOLD);
	w->ps_hold_until = (jiffies + tj) ?: 1UL;
	ps_hold_sets++;
	if (dekker_log_n < 64)
		dekker_log[dekker_log_n++] = (struct dekker_ev){ OP_HOLD_SET, w->tx_inflight_limit };
	if (!w->tx_inflight_limit) {
		w->flags &= ~BIT(MT_WCID_FLAG_PS_HOLD);
		return true;
	}
	return false;
}
static bool mt76_wcid_ps_hold_clear_nosched(void *mdev, struct mt76_wcid *w) {
	bool was = (w->flags & BIT(MT_WCID_FLAG_PS_HOLD)) != 0;
	(void)mdev;
	assert(held > 0);
	w->flags &= ~BIT(MT_WCID_FLAG_PS_HOLD);
	if (was) {
		ps_hold_clears++;
		if (dekker_log_n < 64)
			dekker_log[dekker_log_n++] = (struct dekker_ev){ OP_HOLD_CLEAR, w->tx_inflight_limit };
	}
	return was;
}
static void mt76_wcid_txq_schedule(void *mdev, struct mt76_wcid *w) {
	(void)mdev; (void)w;
	/* CRITICAL: ieee80211_schedule_txq() takes spin_lock_bh(&active_txq_lock[ac]).
	 * MUST NEVER run while ps->lock (IRQs disabled) is held, and MUST hold RCU.
	 */
	assert(!held && readers > 0);
	txq_scheds++;
}
static void mt76_wcid_ps_hold_set(void *mdev, struct mt76_wcid *w, unsigned long tj) {
	(void)mdev;
	assert(!held && readers > 0);
	w->flags |= BIT(MT_WCID_FLAG_PS_HOLD);
	w->ps_hold_until = (jiffies + tj) ?: 1UL;
	ps_hold_sets++;
	if (dekker_log_n < 64)
		dekker_log[dekker_log_n++] = (struct dekker_ev){ OP_HOLD_SET, w->tx_inflight_limit };
}
static void mt76_worker_schedule(int *w) {
	assert(!held);
	(*w)++;
	tx_worker_scheds++;
}
static u32 ieee80211_sta_ps_backlog(struct ieee80211_sta *s) {
	assert(held && readers);
	return s->depth;
}
static int ps_codel_pauses, ps_codel_resumes;
static void ieee80211_sta_ps_codel_pause(struct ieee80211_sta *s, bool pause) {
	(void)s;
	if (pause)
		ps_codel_pauses++;
	else
		ps_codel_resumes++;
}
static int mac_pton(const char *s, u8 *a) {
	(void)s; (void)a;
	return 0;
}

""" + PARAMS + "\n" + PS_TYPES + r"""
struct mt7996_zte_woe_ctx {
	struct ferro_wifi_ctx *kcore;
	struct mt7996_woe_ps ps;
	spinlock_t mlo_tx_lock;
	struct fwk_config last_cfg;
	bool active;
	bool ser_in_progress;
};
struct mt7996_woe_band {
	struct mt7996_zte_woe_ctx *parent;
};

static struct fwk_hw_epoch_snap mock_hw = { .valid = 1 };
static int hw_snaps, eram_writes, pace_calls, pending_calls;
static bool target_idm[48], target_doze[48];
static u32 last_doze_fill, last_doze_cap, mock_tcf_pending;
static int eram_response, pace_response, pending_response, retirement_status;
static void (*ps_set_hook)(u8 port, bool asleep);
static u32 lease_gen = 1;

static u8 last_hw_snap_port;
static void (*hw_snap_hook)(u8 port);
static void mt7996_ps_hw_snapshot(struct mt7996_dev *dev, u8 port, u8 band_idx,
				  bool dual, struct fwk_hw_epoch_snap *hw)
{
	(void)dev; (void)band_idx; (void)dual;
	assert(!held);
	last_hw_snap_port = port;
	hw_snaps++;
	*hw = mock_hw;
	if (hw_snap_hook) {
		void (*fn)(u8) = hw_snap_hook;
		hw_snap_hook = NULL;
		fn(port);
	}
}
static void mt7996_zte_woe_del_ta_aliases(struct mt7996_zte_woe_ctx *ctx, const u8 *mac)
{
	(void)ctx; (void)mac;
	unbinds++;
}
static int mt7996_zte_woe_sta_update(struct mt7996_dev *dev, struct ieee80211_vif *vif,
				     struct ieee80211_sta *sta, bool valid)
{
	(void)dev; (void)vif; (void)sta; (void)valid;
	return 0;
}
static int zte_wltbl_sta_update(u16 wcid, u8 port, const u8 *mac, bool valid)
{
	(void)wcid; (void)port; (void)mac; (void)valid;
	withdrawals++;
	return 0;
}
static int zte_wifi_mld_generation(u16 wcid, u8 port, const u8 *mac, u32 *gen)
{
	assert(held && wcid && port && mac);
	*gen = lease_gen;
	return retirement_status;
}
static int zte_wifi_mld_ps_set_gen(u16 wcid, u8 port, const u8 *mac, bool asleep, u32 gen)
{
	assert(!held && wcid && port < 48 && mac && gen == lease_gen);
	eram_writes++;
	if (eram_response)
		return eram_response;
	target_idm[port] = asleep;
	if (asleep || !asleep)
		target_doze[port] = false;
	if (ps_set_hook) {
		void (*fn)(u8, bool) = ps_set_hook;
		ps_set_hook = NULL;
		fn(port, asleep);
	}
	return 0;
}
static int zte_wifi_mld_tcf_doze_rate_gen(u16 wcid, u8 port, const u8 *mac,
					  u32 gen, u32 fill, u32 cap)
{
	assert(!held && wcid && port < 48 && mac && gen == lease_gen && !target_idm[port]);
	pace_calls++;
	last_doze_fill = fill;
	last_doze_cap = cap;
	if (pace_response)
		return pace_response;
	target_doze[port] = true;
	return 0;
}
static int zte_wifi_mld_tcf_pending_gen(u16 wcid, u8 port, const u8 *mac,
					u32 gen, u32 *pending)
{
	assert(!held && wcid && port < 48 && mac && gen == lease_gen && pending);
	pending_calls++;
	if (pending_response)
		return pending_response;
	*pending = mock_tcf_pending;
	return 0;
}

""" + LOGIC + r"""

static struct mt7996_zte_woe_ctx g_ctx;
static struct mt7996_dev g_dev;
static u8 *g_kcore_buf;
static size_t g_kcore_sz;
static const u8 M1[6] = { 2, 0, 0, 0, 0, 1 };

static void advance_us(u64 delta_us)
{
	u64 target = sim_now_us + delta_us;
	for (unsigned int guard = 0; guard < 2048; guard++) {
		if (g_ctx.ps.work.queued) {
			g_ctx.ps.work.queued = false;
			g_ctx.ps.work.fn(&g_ctx.ps.work);
			assert(!held && !readers && !g_ctx.ps.io.busy);
			continue;
		}
		if (g_ctx.ps.timer.armed && g_ctx.ps.timer.due_us <= target) {
			sim_now_us = g_ctx.ps.timer.due_us;
			jiffies = (unsigned long)(sim_now_us / 1000ULL);
			g_ctx.ps.timer.armed = false;
			g_ctx.ps.timer.cb(&g_ctx.ps.timer);
			continue;
		}
		break;
	}
	sim_now_us = target;
	jiffies = (unsigned long)(sim_now_us / 1000ULL);
}

static void sync_live_cfg(void)
{
	struct fwk_config cfg;
	unsigned long flags;

	mt7996_woe_build_cfg(&g_ctx, &cfg);
	spin_lock_irqsave(&g_ctx.ps.lock, flags);
	mt7996_woe_sync_cfg_locked(&g_ctx, &cfg);
	spin_unlock_irqrestore(&g_ctx.ps.lock, flags);
}

static void init_live_ctx(bool tcf_enabled)
{
	struct fwk_config cfg;

	if (!g_kcore_buf) {
		g_kcore_sz = ferro_wifi_ctx_size();
		g_kcore_buf = calloc(1, g_kcore_sz);
		assert(g_kcore_buf != NULL);
	}
	memset(g_kcore_buf, 0, g_kcore_sz);
	memset(&g_ctx, 0, sizeof(g_ctx));
	memset(&g_dev, 0, sizeof(g_dev));
	memset(stas, 0, sizeof(stas));
	memset(target_idm, 0, sizeof(target_idm));
	memset(target_doze, 0, sizeof(target_doze));
	zte_mlo_ps_bypass = false;
	zte_mlo_tcf_doze = false;
	zte_woe_rx_pm_fence = false;
	zte_woe_r16_ps_hold = false;
	zte_mlo_5g_hold_ms = 0U;
	zte_mlo_ps_wake_hold_ms = 0U;
	zte_mlo_ps_grace_ms = 5U;
	sim_now_us = 1000000ULL;
	jiffies = 1000UL;
	held = readers = reconciles = withdrawals = unbinds = 0;
	hw_snaps = eram_writes = pace_calls = pending_calls = 0;
	ps_hold_sets = ps_hold_clears = tx_worker_scheds = 0;
	ps_codel_pauses = ps_codel_resumes = 0;
	dekker_log_reset();
	last_hw_snap_port = 0;
	eram_response = pace_response = pending_response = retirement_status = 0;
	mock_tcf_pending = 0;
	mock_hw = (struct fwk_hw_epoch_snap){ .valid = 1 };
	lease_gen = 1;

	g_ctx.kcore = (struct ferro_wifi_ctx *)g_kcore_buf;
	g_ctx.active = true;
	g_ctx.ps.tcf = tcf_enabled;
	g_dev.mt76.woe = &g_ctx;
	g_dev.mt76.mt7993 = true;
	mt7996_woe_ps_init(&g_ctx.ps, &g_dev);
	mt7996_woe_build_cfg(&g_ctx, &cfg);
	g_ctx.last_cfg = cfg;
	assert(ferro_wifi_ctx_init(g_kcore_buf, g_kcore_sz, &cfg) == 0);
}
"""


def run_live_ps_glue(case_c: str) -> None:
    """Compile and execute a C test case against real zte_woe.c PS glue + host ferro-wifi-kcore."""
    cflags, ldflags = kcore_link_args("ferro-wifi-kcore")
    with tempfile.TemporaryDirectory() as tmp:
        exe = Path(tmp) / "ps_glue"
        subprocess.run(
            [
                "cc",
                "-std=gnu11",
                "-O2",
                "-Wall",
                "-Wextra",
                "-Werror",
                "-Wno-unused-function",
                "-Wno-unused-parameter",
                "-Wno-unused-variable",
                *cflags,
                "-x",
                "c",
                "-",
                "-x",
                "none",
                *ldflags,
                "-o",
                str(exe),
            ],
            input=HARNESS_PRE + case_c,
            text=True,
            check=True,
        )
        subprocess.run([str(exe)], check=True, timeout=8)


class PowerDispatchTests(unittest.TestCase):
    def test_module_param_defaults_dekker_and_ser_ordering(self):
        # Verify production defaults in zte_woe.c match ferro-wifi-kcore.
        self.assertRegex(SRC, r"static bool zte_mlo_tcf_doze\s*=\s*false;")
        self.assertRegex(SRC, r"static bool zte_woe_rx_pm_fence\s*=\s*false;")
        self.assertRegex(SRC, r"static bool zte_woe_r16_ps_hold\s*=\s*false;")
        self.assertRegex(SRC, r"static unsigned int zte_mlo_tcf_doze_max_ms\s*=\s*36U;")
        self.assertRegex(SRC, r"static unsigned int zte_mlo_tcf_doze_pending_max\s*=\s*1536U;")
        self.assertRegex(SRC, r"static unsigned int zte_mlo_tcf_doze_r16_max\s*=\s*8U;")
        self.assertRegex(SRC, r"static unsigned int zte_mlo_tcf_doze_fill\s*=\s*6U;")
        self.assertRegex(SRC, r"static unsigned int zte_mlo_tcf_doze_cap\s*=\s*3072U;")
        self.assertRegex(SRC, r"static bool zte_mlo_ps_bypass\s*=\s*false;")
        self.assertIn("zte_mlo_ps_bypass_set", SRC)
        self.assertIn("module_param_cb(zte_mlo_ps_bypass", SRC)
        self.assertRegex(SRC, r"static unsigned int zte_mlo_ps_wake_hold_ms\s*=\s*0U;")
        self.assertRegex(SRC, r"static unsigned int zte_mlo_ps_grace_ms\s*=\s*5U;")
        self.assertRegex(SRC, r"static unsigned int zte_mlo_5g_hold_ms\s*=\s*0U;")
        self.assertIn("hrtimer_setup(&ps->timer, mt7996_woe_ps_timer_cb", SRC)
        self.assertIn("zte_wifi_vport_punt_epoch(port, &enq, &cmp)", SRC)
        self.assertIn("FWK_ACT_CLEAR_DEF_RX_PM", SRC)
        self.assertIn("FWK_ACT_CLEAR_SEC_RX_PM", SRC)
        self.assertIn("FWK_CFG_RX_PM_SLEEP_FENCE", SRC)
        self.assertIn("FWK_CFG_R16_PS_HOLD", SRC)
        self.assertIn("WQ_MEM_RECLAIM", SRC)
        self.assertNotIn("WQ_HIGHPRI", SRC)
        self.assertIn("ieee80211_sta_ps_codel_pause", SRC)

        # Crash Immunity Part A2: verify stale psnap re-fetch after mutex_lock(&ps->io)
        # in mt7996_woe_ps_work and wcid->sta_disabled + rcu_access_pointer guards in PS hooks.
        ps_work = SRC[
            SRC.index("static void mt7996_woe_ps_work(") : SRC.index(
                "static void mt7996_woe_ps_init("
            )
        ]
        after_io = ps_work[ps_work.index("mutex_lock(&ps->io);") :]
        self.assertLess(
            after_io.index("ferro_wifi_ps_peer_snapshot(ctx->kcore, port, &psnap)"),
            after_io.index("if (psnap.ps_hold_active)"),
        )
        for fn_name in (
            "mt7996_zte_woe_ps_loss_pair",
            "mt7996_zte_woe_rx_pm_event",
            "mt7996_zte_woe_ps_sync_event",
            "mt7996_zte_woe_ps_clean_tx_ack",
        ):
            fn_src = function(SRC, fn_name)
            self.assertIn("link->wcid.sta_disabled", fn_src)
            self.assertIn("rcu_access_pointer(dev->mt76.wcid[link->wcid.idx]) != &link->wcid", fn_src)

        # Always verify 3-way byte-identical ferro_wifi_kcore.h (even without MT76_ARCHIVE)
        # and verify patch 288 Crash Immunity invariants (no unlocked PS_HOLD bypass, wcid guards).
        hdr_kcore = (
            ROOT / "package/zte/ferro-kcore/crates/ferro-wifi-kcore/include/ferro_wifi_kcore.h"
        ).read_bytes()
        hdr_woe = (MT76 / "woe/ferro_wifi_kcore.h").read_bytes()
        self.assertEqual(hdr_kcore, hdr_woe)

        p288_text = (MT76 / "woe/patches/288-mt7996-ferro-wifi-kcore.patch").read_text()
        hdr_block = p288_text[
            p288_text.index("+++ b/mt7996/ferro_wifi_kcore.h\n") : p288_text.index(
                "--- a/mt7996/Makefile\n"
            )
        ]
        hdr_embedded = "\n".join(
            line[1:] for line in hdr_block.splitlines()[2:] if line.startswith("+")
        ) + "\n"
        self.assertEqual(hdr_kcore, hdr_embedded.encode("utf-8"))

        mac_diff = p288_text[p288_text.index("--- a/mt7996/mac.c\n") :]
        added_mac = "\n".join(
            line[1:] for line in mac_diff.splitlines() if line.startswith("+") and not line.startswith("+++")
        )
        self.assertNotIn("mt76_wcid_ps_hold_set", added_mac)
        self.assertNotIn("MT_PS_HOLD_MS", added_mac)
        self.assertEqual(added_mac.count("!wcid->sta_disabled"), 4)
        self.assertEqual(added_mac.count("mt76_wcid_ptr(dev, wcid->idx) == wcid"), 4)

        # Dekker ordering in mt7996_woe_apply_ps_action_locked:
        # wake clears tx_inflight_limit + smp_mb() BEFORE clearing PS_HOLD;
        # sleep sets tx_inflight_limit BEFORE arming PS_HOLD.
        apply_fn = SRC[
            SRC.index("static void mt7996_woe_apply_ps_action_locked(") : SRC.index(
                "static bool mt7996_mlo_transient("
            )
        ]
        self.assertLess(
            apply_fn.index("FWK_ACT_CLEAR_INFLIGHT_LIMIT"),
            apply_fn.index("smp_mb();"),
        )
        self.assertLess(
            apply_fn.index("smp_mb();"),
            apply_fn.index("FWK_ACT_CLEAR_PS_HOLD"),
        )
        self.assertLess(
            apply_fn.index("FWK_ACT_SET_INFLIGHT_LIMIT"),
            apply_fn.index("FWK_ACT_ARM_PS_HOLD"),
        )
        # Blocker #3: mt7996_woe_apply_ps_action_locked must NEVER call mt7996_mac_sta_ps_update!
        self.assertNotIn("mt7996_mac_sta_ps_update(", apply_fn)

        # SER enter stops PS workqueue/hrtimer strictly BEFORE woe_set_ser_mode(i, 1).
        ser_enter = SRC[
            SRC.index("void mt7996_zte_woe_ser_enter(") : SRC.index(
                "static void mt7996_woe_detach("
            )
        ]
        self.assertLess(
            ser_enter.index("mt7996_woe_ps_stop(&ctx->ps, sact.ser_epoch)"),
            ser_enter.index("woe_set_ser_mode(i, 1)"),
        )

    def test_c_rust_live_ps_glue_sleep_wake_doze_rx_pm_and_ser(self):
        run_live_ps_glue(r"""
static struct mt7996_sta_link *g_stale_psnap_link;
static void inject_ps_hold_during_hw_snap(u8 port)
{
	(void)port;
	/* Runs while mt7996_woe_ps_work released ps->lock for mt7996_ps_hw_snapshot:
	 * pre-unlock psnap.ps_hold_active was 0. Re-enter sleep so BUG 4 guard permits
	 * arming PS_HOLD, expire it by 45ms, and confirm post-lock psnap re-fetch sees
	 * psnap.ps_hold_active == 1 and clears MT_WCID_FLAG_PS_HOLD! */
	g_stale_psnap_link->wcid.flags |= BIT(MT_WCID_FLAG_PS);
	mt7996_zte_woe_ps_event(&g_dev, g_stale_psnap_link, true);
	mt7996_zte_woe_ps_loss_pair(&g_dev, g_stale_psnap_link, 2, 0, 2);
	assert(g_stale_psnap_link->wcid.flags & BIT(MT_WCID_FLAG_PS_HOLD));
	sim_now_us += 45000;
}

int main(void)
{
	struct ieee80211_sta *sta = &stas[7];
	struct mt7996_sta *msta = sta->drv_priv;
	struct mt7996_sta_link *def = &msta->deflink;
	struct mt7996_sta_link sec = {0};
	struct mt7996_vif mvif = { .woe_link_gen = 7 };
	u8 id;
	u16 wc;

	/* 1. Band-0 (2.4G) non-MLO peer: sleep -> immediate IDM fence, wake -> drain -> direct */
	init_live_ctx(true);
	memcpy(sta->addr, M1, 6);
	sta->wme = true;
	sta->mlo = false;
	msta->vif = &mvif;
	msta->woe_authorized = true;
	def->sta = msta;
	def->wcid = (struct mt76_wcid){
		.idx = 7, .sta = true, .link_valid = true, .phy_idx = 0, .link_id = 0,
	};
	def->woe_vport = 17;
	def->woe_ptk_ready = true;
	def->woe_mld_secure = true;
	g_dev.mt76.wcid[7] = &def->wcid;

	mt7996_woe_ps_owner(&g_ctx, def, M1, 17, true);
	advance_us(10000);
	assert(!target_idm[17] && eram_writes == 0);

	/* Repeated awake is a zero-work no-op. */
	mt7996_zte_woe_ps_event(&g_dev, def, false);
	assert(!g_ctx.ps.work.queued && g_ctx.ps.mcu == 0 && eram_writes == 0);

	/* Real sleep on Band-0 non-MLO -> immediate IDM fence (0ms grace, 0 proactive PS_HOLD). */
	def->wcid.flags |= BIT(MT_WCID_FLAG_PS);
	mt7996_zte_woe_ps_event(&g_dev, def, true);
	assert(g_ctx.ps.work.queued && !g_ctx.ps.timer.armed);
	assert(ps_hold_sets == 0 && !(def->wcid.flags & BIT(MT_WCID_FLAG_PS_HOLD)));
	advance_us(1000);
	assert(target_idm[17] && eram_writes == 1 && ps_hold_sets == 0);
	assert(def->wcid.tx_inflight_limit == 2);

	/* OEM default: r16 records telemetry only — NEVER arms PS_HOLD or 1-frame TIM probe! */
	mt7996_zte_woe_ps_loss_pair(&g_dev, def, 2, 0, 2);
	assert(ps_hold_sets == 0 && !(def->wcid.flags & BIT(MT_WCID_FLAG_PS_HOLD)));
	assert(def->wcid.tx_inflight_limit == 2);

	/* Opt-in zte_woe_r16_ps_hold: reactive r16 arms PS_HOLD; 40ms timeout releases 1-frame TIM probe. */
	zte_woe_r16_ps_hold = true;
	sync_live_cfg();
	mt7996_zte_woe_ps_loss_pair(&g_dev, def, 2, 0, 2);
	assert(ps_hold_sets == 1 && (def->wcid.flags & BIT(MT_WCID_FLAG_PS_HOLD)));
	advance_us(40000);
	assert(!(def->wcid.flags & BIT(MT_WCID_FLAG_PS_HOLD)));
	assert(def->wcid.tx_inflight_limit == 1);
	zte_woe_r16_ps_hold = false;
	sync_live_cfg();

	/* Crash Immunity A2: disabled or mismatched WCID is immediately rejected by PS hooks. */
	def->wcid.sta_disabled = true;
	mt7996_zte_woe_ps_loss_pair(&g_dev, def, 4, 4, 4);
	assert(!mt7996_zte_woe_rx_pm_event(&g_dev, def, 2, sim_now_us));
	assert(!mt7996_zte_woe_ps_sync_event(&g_dev, def, false, sim_now_us));
	mt7996_zte_woe_ps_clean_tx_ack(&g_dev, def, sim_now_us);
	def->wcid.sta_disabled = false;
	assert(target_idm[17]);

	/* Real wake -> direct WOE (passes port 17 into mt7996_ps_hw_snapshot).
	 * Also verify fresh psnap re-fetch after mutex_lock(&ps->io): inject sleep + expired
	 * PS_HOLD while ps->lock is dropped in mt7996_ps_hw_snapshot, confirm post-lock
	 * psnap re-fetch clears PS_HOLD, then wake to Direct cleanly! */
	zte_woe_r16_ps_hold = true;
	sync_live_cfg();
	g_stale_psnap_link = def;
	hw_snap_hook = inject_ps_hold_during_hw_snap;
	def->wcid.flags &= ~BIT(MT_WCID_FLAG_PS);
	mt7996_zte_woe_ps_event(&g_dev, def, false);
	advance_us(1000);
	assert(!hw_snap_hook);
	assert(!(def->wcid.flags & BIT(MT_WCID_FLAG_PS_HOLD)));
	def->wcid.flags &= ~BIT(MT_WCID_FLAG_PS);
	mt7996_zte_woe_ps_event(&g_dev, def, false);
	advance_us(10000);
	assert(!(def->wcid.flags & BIT(MT_WCID_FLAG_PS_HOLD)));
	assert(!target_idm[17] && eram_writes == 2 && last_hw_snap_port == 17);
	assert(def->wcid.tx_inflight_limit == 0);
	zte_woe_r16_ps_hold = false;
	sync_live_cfg();

	/* 2. Dual-link MLO peer: OEM default goes Direct <-> IdmFence on MCU PS_SYNC,
	 *    rx_pm=2 is observe-only (never writes woe_rx_pm=2), opt-in TCF doze/TTL works, SER safe. */
	init_live_ctx(true);
	memcpy(sta->addr, M1, 6);
	sta->wme = true;
	sta->mlo = true;
	sta->valid_links = BIT(0) | BIT(1);
	msta->vif = &mvif;
	msta->woe_link_gen = 7;
	msta->woe_authorized = true;
	msta->deflink_id = 1;
	msta->seclink_id = 0;
	msta->woe_setup_id = 1;
	msta->woe_setup_wcid = 7;
	msta->fw_mld_idx = 7;
	msta->fw_mld_link_id = 1;
	msta->fw_sec_link_id = 0;
	msta->peer_mld_links = BIT(0) | BIT(1);
	def->sta = msta;
	def->wcid = (struct mt76_wcid){
		.idx = 7, .sta = true, .link_valid = true, .phy_idx = 1, .link_id = 1,
	};
	def->woe_vport = 17;
	def->woe_ptk_ready = true;
	def->woe_mld_secure = true;
	def->woe_ps_span = 16;
	sec.sta = msta;
	sec.wcid = (struct mt76_wcid){
		.idx = 8, .sta = true, .link_valid = true, .phy_idx = 0, .link_id = 0,
	};
	sec.woe_ptk_ready = true;
	sec.woe_mld_secure = true;
	sec.woe_ps_span = 16;
	msta->link[1] = def;
	msta->link[0] = &sec;
	g_dev.mt76.wcid[7] = &def->wcid;
	g_dev.mt76.wcid[8] = &sec.wcid;

	/* MLO binds behind IDM initially, then wakes into direct WOE. */
	target_idm[17] = true;
	mt7996_woe_ps_owner(&g_ctx, def, M1, 17, true);
	advance_us(10000);
	assert(!target_idm[17]);
	assert(strcmp(mt7996_zte_woe_status(&g_dev, sta, &id, &wc), "eligible") == 0);
	assert(id == 1 && wc == 7);

	/* Stale RX PM (obs_ts_us older than last MCU sync) MUST be rejected! */
	mt7996_zte_woe_ps_sync_event(&g_dev, def, false, sim_now_us);
	assert(!mt7996_zte_woe_rx_pm_event(&g_dev, def, 1, sim_now_us - 500));

	/* OEM default: unconfirmed rx_pm=2 is observe-only — never writes woe_rx_pm=2 or fences! */
	assert(!mt7996_zte_woe_rx_pm_event(&g_dev, def, 2, sim_now_us));
	assert(!mt7996_zte_woe_rx_pm_event(&g_dev, &sec, 2, sim_now_us));
	advance_us(5000);
	assert(def->woe_rx_pm == 0 && sec.woe_rx_pm == 0);
	assert(!target_idm[17] && !target_doze[17] && def->wcid.tx_inflight_limit == 0);

	/* OEM default dual MCU PS_SYNC enters IdmFence (NOT TcfMicroDoze) with 0 PS_HOLD. */
	def->wcid.flags |= BIT(MT_WCID_FLAG_PS);
	sec.wcid.flags |= BIT(MT_WCID_FLAG_PS);
	def->woe_ps_sleep = true;
	sec.woe_ps_sleep = true;
	mt7996_zte_woe_ps_sync_event(&g_dev, def, true, sim_now_us);
	assert(!g_ctx.ps.peers[1].timing);
	mt7996_zte_woe_ps_sync_event(&g_dev, &sec, true, sim_now_us);
	advance_us(5000);
	assert(target_idm[17] && !target_doze[17] && pace_calls == 0);
	assert(ps_hold_sets == 0 && !(def->wcid.flags & BIT(MT_WCID_FLAG_PS_HOLD)));
	assert(strcmp(mt7996_zte_woe_status(&g_dev, sta, &id, &wc), "ps") == 0);

	/* Wake restores direct immediately with 0ms IDM wake hold! */
	def->wcid.flags &= ~BIT(MT_WCID_FLAG_PS);
	sec.wcid.flags &= ~BIT(MT_WCID_FLAG_PS);
	def->woe_ps_sleep = false;
	sec.woe_ps_sleep = false;
	mt7996_zte_woe_ps_sync_event(&g_dev, def, false, sim_now_us);
	mt7996_zte_woe_ps_sync_event(&g_dev, &sec, false, sim_now_us);
	advance_us(0);
	assert(!target_doze[17] && !target_idm[17]);

	/* Opt-in zte_mlo_tcf_doze + zte_woe_rx_pm_fence A/B diagnostics still work cleanly. */
	zte_mlo_tcf_doze = true;
	zte_woe_rx_pm_fence = true;
	sync_live_cfg();

	def->wcid.flags |= BIT(MT_WCID_FLAG_PS);
	sec.wcid.flags |= BIT(MT_WCID_FLAG_PS);
	def->woe_ps_sleep = true;
	sec.woe_ps_sleep = true;
	mt7996_zte_woe_ps_sync_event(&g_dev, def, true, sim_now_us);
	mt7996_zte_woe_ps_sync_event(&g_dev, &sec, true, sim_now_us);
	advance_us(10000);
	assert(target_doze[17] && !target_idm[17] && pace_calls >= 1);
	assert(last_doze_fill == 6 && last_doze_cap == 3072);
	assert(strcmp(mt7996_zte_woe_status(&g_dev, sta, &id, &wc), "tcf_doze") == 0);

	/* Redundant RX PM=2 while MCU PS is already active is rejected without TTL bump. */
	assert(!mt7996_zte_woe_rx_pm_event(&g_dev, def, 2, sim_now_us));
	assert(def->woe_rx_pm == 0);

	/* Wake restores direct immediately with 0ms hold from micro-doze. */
	def->wcid.flags &= ~BIT(MT_WCID_FLAG_PS);
	sec.wcid.flags &= ~BIT(MT_WCID_FLAG_PS);
	def->woe_ps_sleep = false;
	sec.woe_ps_sleep = false;
	mt7996_zte_woe_ps_sync_event(&g_dev, def, false, sim_now_us);
	mt7996_zte_woe_ps_sync_event(&g_dev, &sec, false, sim_now_us);
	advance_us(2000);
	assert(!target_doze[17] && !target_idm[17]);

	/* Opt-in rx_pm_fence: bound WOE rx_pm_event writes link->woe_rx_pm inside ps->lock;
	 * with zte_mlo_5g_hold_ms=0 (Bug A1 fix), 5G-only sleep stays awake while 2.4G is awake,
	 * then dual sleep sets tx_inflight_limit + ps_codel_pause and expires cleanly at 120ms! */
	assert(!mt7996_zte_woe_rx_pm_event(&g_dev, def, 2, sim_now_us));
	assert(def->woe_rx_pm == 2 && def->wcid.tx_inflight_limit == 0);
	assert(!mt7996_zte_woe_rx_pm_event(&g_dev, &sec, 2, sim_now_us));
	assert(sec.woe_rx_pm == 2 && def->wcid.tx_inflight_limit == 2);
	assert(ps_codel_pauses >= 1);
	advance_us(50000);
	assert(def->woe_rx_pm == 2 && sec.woe_rx_pm == 2 && target_idm[17]);
	advance_us(75000);
	assert(def->woe_rx_pm == 0 && sec.woe_rx_pm == 0);
	assert(def->wcid.tx_inflight_limit == 0);
	assert(ps_codel_resumes >= 1);
	assert(g_ctx.ps.peers[1].rx_pm_ts_us[0] == 0 && g_ctx.ps.peers[1].rx_pm_ts_us[1] == 0);
	advance_us(5000);
	assert(!target_doze[17] && !target_idm[17]);

	/* L1 SER stop/resume advances ser_epoch cleanly and leaves zero locks held. */
	mt7996_woe_ps_stop(&g_ctx.ps, 2);
	assert(g_ctx.ps.stopped);
	mt7996_woe_ps_resume(&g_ctx.ps, 2);
	assert(!g_ctx.ps.stopped);
	mt7996_woe_ps_owner(&g_ctx, def, M1, 17, false);
	mt7996_woe_ps_stop(&g_ctx.ps, 3);
	assert(!held && !readers && !g_ctx.ps.io.busy);
	free(g_kcore_buf);
	return 0;
}
""")

    def test_l3_blockers_hrtimer_reduce_ttl_ownership_and_dekker(self):
        run_live_ps_glue(r"""
static const u8 M2[6] = { 2, 0, 0, 0, 0, 2 };

static void setup_mlo_peer(struct ieee80211_sta *sta, struct mt7996_sta_link *sec,
                           struct mt7996_vif *mvif, const u8 *mac, u16 def_wcid,
                           u16 sec_wcid, u8 port)
{
	struct mt7996_sta *msta = sta->drv_priv;
	struct mt7996_sta_link *def = &msta->deflink;

	memcpy(sta->addr, mac, 6);
	sta->wme = true;
	sta->mlo = true;
	sta->valid_links = BIT(0) | BIT(1);
	msta->vif = mvif;
	msta->woe_link_gen = mvif->woe_link_gen;
	msta->woe_authorized = true;
	msta->deflink_id = 1;
	msta->seclink_id = 0;
	msta->woe_setup_id = 1;
	msta->woe_setup_wcid = def_wcid;
	msta->fw_mld_idx = def_wcid;
	msta->fw_mld_link_id = 1;
	msta->fw_sec_link_id = 0;
	msta->peer_mld_links = BIT(0) | BIT(1);
	def->sta = msta;
	def->wcid = (struct mt76_wcid){
		.idx = def_wcid, .sta = true, .link_valid = true, .phy_idx = 1, .link_id = 1,
	};
	def->woe_vport = port;
	def->woe_ptk_ready = true;
	def->woe_mld_secure = true;
	def->woe_ps_span = 16;
	sec->sta = msta;
	sec->wcid = (struct mt76_wcid){
		.idx = sec_wcid, .sta = true, .link_valid = true, .phy_idx = 0, .link_id = 0,
	};
	sec->woe_ptk_ready = true;
	sec->woe_mld_secure = true;
	sec->woe_ps_span = 16;
	msta->link[1] = def;
	msta->link[0] = sec;
	g_dev.mt76.wcid[def_wcid] = &def->wcid;
	g_dev.mt76.wcid[sec_wcid] = &sec->wcid;
	target_idm[port] = true;
	mt7996_woe_ps_owner(&g_ctx, def, mac, port, true);
	advance_us(10000);
	assert(!target_idm[port]);
}

int main(void)
{
	struct mt7996_vif mvif = { .woe_link_gen = 7 };

	/* ================================================================
	 * BLOCKER #1: Shared hrtimer MUST NOT push back earlier deadlines
	 * ================================================================ */
	/* 1A: Dual-link MLO def rx_pm=2 (+5ms grace), sec rx_pm=2 50us later (+120ms TTL)
	 * -> ps->timer stays at T0 + 5000us and ERAM paces/fences at 5ms! */
	{
		struct ieee80211_sta *sta = &stas[2];
		struct mt7996_sta_link *def = &sta->drv_priv->deflink;
		struct mt7996_sta_link sec = {0};
		u64 t0;

		init_live_ctx(true);
		zte_woe_rx_pm_fence = true;
		zte_woe_r16_ps_hold = true;
		zte_mlo_5g_hold_ms = 32U;
		sync_live_cfg();
		setup_mlo_peer(sta, &sec, &mvif, M1, 2, 3, 16);
		t0 = sim_now_us;
		assert(!mt7996_zte_woe_rx_pm_event(&g_dev, def, 2, t0));
		assert(g_ctx.ps.timer.armed && g_ctx.ps.timer.due_us == t0 + 5000);
		sim_now_us = t0 + 50;
		assert(!mt7996_zte_woe_rx_pm_event(&g_dev, &sec, 2, sim_now_us));
		assert(g_ctx.ps.timer.armed && g_ctx.ps.timer.due_us == t0 + 5000);
		/* 1B: hw_free r16 (+40ms PS_HOLD) during 5ms grace MUST NOT push out 5ms grace! */
		sim_now_us = t0 + 200;
		mt7996_zte_woe_ps_loss_pair(&g_dev, def, 2, 0, 2);
		assert(g_ctx.ps.timer.armed && g_ctx.ps.timer.due_us == t0 + 5000);
		advance_us(4800); /* sim_now_us == t0 + 5000 */
		assert(target_doze[16] || target_idm[16]);
	}

	/* 1C: Cross-peer: Peer A active +500us, Peer B rx_pm=2 (+120ms) -> stays at Peer A +500us! */
	{
		struct ieee80211_sta *sta_a = &stas[2], *sta_b = &stas[4];
		struct mt7996_sta_link *def_a = &sta_a->drv_priv->deflink;
		struct mt7996_sta_link *def_b = &sta_b->drv_priv->deflink;
		struct mt7996_sta_link sec_a = {0}, sec_b = {0};
		u64 t0;

		init_live_ctx(true);
		zte_woe_rx_pm_fence = true;
		zte_woe_r16_ps_hold = true;
		zte_mlo_5g_hold_ms = 32U;
		sync_live_cfg();
		setup_mlo_peer(sta_a, &sec_a, &mvif, M1, 2, 3, 16);
		setup_mlo_peer(sta_b, &sec_b, &mvif, M2, 4, 5, 17);
		t0 = sim_now_us;
		/* Peer A enters 5ms grace at t0 (due t0 + 5000). */
		assert(!mt7996_zte_woe_rx_pm_event(&g_dev, def_a, 2, t0));
		assert(g_ctx.ps.timer.armed && g_ctx.ps.timer.due_us == t0 + 5000);
		/* 500us later (Peer A has +4500us left), Peer B enters sleep (+5ms / +120ms). */
		sim_now_us = t0 + 500;
		assert(!mt7996_zte_woe_rx_pm_event(&g_dev, def_b, 2, sim_now_us));
		assert(g_ctx.ps.timer.armed && g_ctx.ps.timer.due_us == t0 + 5000);
	}

	/* ================================================================
	 * BLOCKER #2: 120ms rx_pm=2 TTL wakes after SetIdmFence commit AND
	 *             inside on_ps_hold_timeout()
	 * ================================================================ */
	/* 2A: Band-0 non-MLO unconfirmed rx_pm=2 -> SetIdmFence commits at t0 -> timer stays armed
	 * for t0 + 120ms -> wakes cleanly to Direct with woe_rx_pm=0 & tx_inflight_limit=0! */
	{
		struct ieee80211_sta *sta = &stas[7];
		struct mt7996_sta *msta = sta->drv_priv;
		struct mt7996_sta_link *def = &msta->deflink;
		u64 t0;

		init_live_ctx(true);
		zte_woe_rx_pm_fence = true;
		zte_woe_r16_ps_hold = true;
		sync_live_cfg();
		memcpy(sta->addr, M1, 6);
		sta->wme = true;
		sta->mlo = false;
		msta->vif = &mvif;
		msta->woe_authorized = true;
		def->sta = msta;
		def->wcid = (struct mt76_wcid){
			.idx = 7, .sta = true, .link_valid = true, .phy_idx = 0, .link_id = 0,
		};
		def->woe_vport = 17;
		def->woe_ptk_ready = true;
		def->woe_mld_secure = true;
		g_dev.mt76.wcid[7] = &def->wcid;
		mt7996_woe_ps_owner(&g_ctx, def, M1, 17, true);
		advance_us(1000);

		t0 = sim_now_us;
		assert(!mt7996_zte_woe_rx_pm_event(&g_dev, def, 2, t0));
		assert(def->woe_rx_pm == 2 && def->wcid.tx_inflight_limit == 2);
		advance_us(1000); /* SetIdmFence commits! */
		assert(target_idm[17] && g_ctx.ps.timer.armed && g_ctx.ps.timer.due_us == t0 + 120000);
		advance_us(118000); /* t0 + 119ms: still asleep */
		assert(target_idm[17] && def->woe_rx_pm == 2);
		advance_us(3000); /* t0 + 122ms: TTL expired + 0ms IDM wake hold -> Direct! */
		assert(!target_idm[17] && def->woe_rx_pm == 0 && def->wcid.tx_inflight_limit == 0);
	}

	/* 2A-L3 Ratchet: unbound or SER-transitional links MUST NEVER latch woe_rx_pm=3
	 * via caller_handle under active WOE RRO 3.1 (no Rust TTL / clean-TX-ACK self-heal). */
	{
		struct ieee80211_sta *sta = &stas[9];
		struct mt7996_sta *msta = sta->drv_priv;
		struct mt7996_sta_link *def = &msta->deflink;

		init_live_ctx(true);
		zte_woe_rx_pm_fence = false;
		sync_live_cfg();
		memcpy(sta->addr, M2, 6);
		sta->wme = true;
		sta->mlo = false;
		msta->vif = &mvif;
		msta->woe_authorized = true;
		def->sta = msta;
		def->wcid = (struct mt76_wcid){
			.idx = 9, .sta = true, .link_valid = true, .phy_idx = 1, .link_id = 1,
		};
		def->woe_vport = 16; /* parent vport (unbound / non-MLD VIF) */
		g_dev.mt76.wcid[9] = &def->wcid;

		assert(!mt7996_zte_woe_rx_pm_event(&g_dev, def, FWK_RX_PM_NULL_SLEEP, sim_now_us));
		assert(def->woe_rx_pm == 0);
		assert(!mt7996_zte_woe_rx_pm_event(&g_dev, def, FWK_RX_PM_SLEEP, sim_now_us));
		assert(def->woe_rx_pm == 0);

		/* Also verify ser_in_progress suppresses caller_handle for pm=3 on bound peers! */
		def->woe_vport = 17;
		mt7996_woe_ps_owner(&g_ctx, def, M2, 17, true);
		g_ctx.ser_in_progress = true;
		assert(!mt7996_zte_woe_rx_pm_event(&g_dev, def, FWK_RX_PM_NULL_SLEEP, sim_now_us));
		assert(def->woe_rx_pm == 0);
		g_ctx.ser_in_progress = false;
	}

	/* 2B: on_ps_hold_timeout() firing when rx_pm=2 TTL expired -> wakes cleanly (limit=0, NOT 1)! */
	{
		struct ieee80211_sta *sta = &stas[7];
		struct mt7996_sta *msta = sta->drv_priv;
		struct mt7996_sta_link *def = &msta->deflink;
		u64 t0;

		init_live_ctx(true);
		zte_woe_rx_pm_fence = true;
		zte_woe_r16_ps_hold = true;
		sync_live_cfg();
		memcpy(sta->addr, M1, 6);
		sta->wme = true;
		sta->mlo = false;
		msta->vif = &mvif;
		msta->woe_authorized = true;
		def->sta = msta;
		def->wcid = (struct mt76_wcid){
			.idx = 7, .sta = true, .link_valid = true, .phy_idx = 1, .link_id = 1,
		};
		def->woe_vport = 17;
		def->woe_ptk_ready = true;
		def->woe_mld_secure = true;
		g_dev.mt76.wcid[7] = &def->wcid;
		mt7996_woe_ps_owner(&g_ctx, def, M1, 17, true);
		advance_us(1000);

		t0 = sim_now_us;
		assert(!mt7996_zte_woe_rx_pm_event(&g_dev, def, 2, t0));
		advance_us(80000); /* t0 + 80ms: IdmFence committed; now r16 arms 40ms PS_HOLD -> due t0 + 120ms */
		assert(target_idm[17]);
		mt7996_zte_woe_ps_loss_pair(&g_dev, def, 1, 0, 1);
		assert(def->wcid.flags & BIT(MT_WCID_FLAG_PS_HOLD));
		advance_us(40000); /* t0 + 120ms: on_ps_hold_timeout runs right on TTL expiry! */
		assert(!(def->wcid.flags & BIT(MT_WCID_FLAG_PS_HOLD)));
		assert(def->woe_rx_pm == 0);
		assert(def->wcid.tx_inflight_limit == 0); /* MUST NOT be trapped at 1! */
		advance_us(2000); /* 1ms IDM wake hold completes -> Direct! */
		assert(!target_idm[17] && def->wcid.tx_inflight_limit == 0);
	}

	/* ================================================================
	 * BLOCKER #3 & #4: Single Rust ownership, no clobber, Dekker order
	 * ================================================================ */
	{
		struct ieee80211_sta *sta = &stas[2];
		struct mt7996_sta_link *def = &sta->drv_priv->deflink;
		struct mt7996_sta_link sec = {0};

		init_live_ctx(true);
		zte_woe_rx_pm_fence = true;
		zte_woe_r16_ps_hold = true;
		zte_mlo_5g_hold_ms = 32U;
		sync_live_cfg();
		setup_mlo_peer(sta, &sec, &mvif, M1, 2, 3, 16);

		/* 3A: MLO 5G single-link hold (def MCU PS + PS_HOLD armed, sec awake)
		 * receiving PM=1 UL frame on def MUST keep PS_HOLD armed & limit == 2! */
		def->wcid.flags |= BIT(MT_WCID_FLAG_PS);
		assert(mt7996_zte_woe_ps_sync_event(&g_dev, def, true, sim_now_us));
		assert(def->wcid.tx_inflight_limit == 2);
		mt7996_zte_woe_ps_loss_pair(&g_dev, def, 2, 0, 2);
		assert(def->wcid.flags & BIT(MT_WCID_FLAG_PS_HOLD));
		assert(!mt7996_zte_woe_rx_pm_event(&g_dev, def, 2, sim_now_us + 100));
		assert((def->wcid.flags & BIT(MT_WCID_FLAG_PS_HOLD)) != 0);
		assert(def->wcid.tx_inflight_limit == 2);

		/* 3B: Simultaneous CLEAR_SEC_RX_PM | SET_INFLIGHT_LIMIT(1) | CLEAR_PS_HOLD:
		 * Dekker order MUST write limit=1 BEFORE clearing PS_HOLD and NEVER transiently 0! */
		sec.woe_rx_pm = 2;
		{
			struct fwk_ps_action comb = {
				.action_flags = FWK_ACT_CLEAR_SEC_RX_PM |
						FWK_ACT_SET_INFLIGHT_LIMIT |
						FWK_ACT_CLEAR_PS_HOLD |
						FWK_ACT_TXQ_SCHEDULE,
				.tx_inflight_limit = 1,
			};
			unsigned long flags;
			struct mt7996_woe_ps_post post = {};
			int scheds_before = txq_scheds;
			dekker_log_reset();
			spin_lock_irqsave(&g_ctx.ps.lock, flags);
			mt7996_woe_apply_ps_action_locked(&g_ctx.ps, sta->drv_priv,
							  &def->wcid, sim_now_us,
							  &comb, &post);
			spin_unlock_irqrestore(&g_ctx.ps.lock, flags);
			rcu_read_lock();
			mt7996_woe_ps_post_unlocked(&g_dev, &post);
			rcu_read_unlock();
			assert(txq_scheds == scheds_before + 1);
			assert(sec.woe_rx_pm == 0);
			assert(def->wcid.tx_inflight_limit == 1);
			assert(!(def->wcid.flags & BIT(MT_WCID_FLAG_PS_HOLD)));
			assert(dekker_log_n == 2);
			assert(dekker_log[0].op == OP_LIMIT && dekker_log[0].val == 1);
			assert(dekker_log[1].op == OP_HOLD_CLEAR && dekker_log[1].val == 1);
		}

		/* 3C: Sleeping STA in TIM probe (tx_inflight_limit == 1) receiving PM=1 UL frame
		 * MUST keep tx_inflight_limit == 1 (NOT clobbered back to 8)! */
		sec.wcid.flags |= BIT(MT_WCID_FLAG_PS);
		assert(mt7996_zte_woe_ps_sync_event(&g_dev, &sec, true, sim_now_us + 200));
		advance_us(41000); /* TIM probe expires PS_HOLD -> limit == 1 */
		assert(def->wcid.tx_inflight_limit == 1);
		assert(!mt7996_zte_woe_rx_pm_event(&g_dev, def, 2, sim_now_us + 100));
		assert(def->wcid.tx_inflight_limit == 1);

		/* 4: Unbound / non-WOE peer (woe_vport == 0):
		 *    - With zte_woe_rx_pm_fence=true, returns true so mac.c retains non-WOE path.
		 *    - With OEM default zte_woe_rx_pm_fence=false while WOE active, pm==2 returns
		 *      false (never writes woe_rx_pm=2!), pm==1 returns true, and ps_loss_pair
		 *      non-WOE fallback never arms PS_HOLD when zte_woe_r16_ps_hold=false! */
		{
			struct ieee80211_sta *unb = &stas[9];
			struct mt7996_sta *umsta = unb->drv_priv;
			struct mt7996_sta_link *udef = &umsta->deflink;

			udef->sta = umsta;
			udef->wcid = (struct mt76_wcid){
				.idx = 9, .sta = true, .link_valid = true, .tx_inflight_limit = 8,
			};
			udef->woe_vport = 0;
			g_dev.mt76.wcid[9] = &udef->wcid;
			assert(mt7996_zte_woe_rx_pm_event(&g_dev, udef, 2, sim_now_us));
			assert(!mt7996_zte_woe_ps_sync_event(&g_dev, udef, true, sim_now_us));

			zte_woe_rx_pm_fence = false;
			zte_woe_r16_ps_hold = false;
			sync_live_cfg();
			assert(!mt7996_zte_woe_rx_pm_event(&g_dev, udef, 2, sim_now_us));
			assert(mt7996_zte_woe_rx_pm_event(&g_dev, udef, 1, sim_now_us));
			int sets_before = ps_hold_sets;
			mt7996_zte_woe_ps_loss_pair(&g_dev, udef, 1, 1, 2);
			assert(ps_hold_sets == sets_before);
		}
	}

	free(g_kcore_buf);
	return 0;
}
""")

    def test_band1_non_mlo_doze_concurrent_and_clean_tx_ack(self):
        run_live_ps_glue(r"""
static void setup_non_mlo_peer(struct ieee80211_sta *sta, struct mt7996_vif *mvif,
                               const u8 *mac, u16 wcid, u8 band_idx, u8 port)
{
	struct mt7996_sta *msta = sta->drv_priv;
	struct mt7996_sta_link *def = &msta->deflink;

	memcpy(sta->addr, mac, 6);
	sta->wme = true;
	sta->mlo = false;
	msta->vif = mvif;
	msta->woe_authorized = true;
	def->sta = msta;
	def->wcid = (struct mt76_wcid){
		.idx = wcid, .sta = true, .link_valid = true, .phy_idx = band_idx, .link_id = band_idx,
	};
	def->woe_vport = port;
	def->woe_ptk_ready = true;
	def->woe_mld_secure = true;
	g_dev.mt76.wcid[wcid] = &def->wcid;
	mt7996_woe_ps_owner(&g_ctx, def, mac, port, true);
	advance_us(1000);
}

static void setup_mlo_peer_slot(struct ieee80211_sta *sta, struct mt7996_sta_link *sec,
                                struct mt7996_vif *mvif, const u8 *mac, u16 def_wcid,
                                u16 sec_wcid, u8 port)
{
	struct mt7996_sta *msta = sta->drv_priv;
	struct mt7996_sta_link *def = &msta->deflink;

	memcpy(sta->addr, mac, 6);
	sta->wme = true;
	sta->mlo = true;
	sta->valid_links = BIT(0) | BIT(1);
	msta->vif = mvif;
	msta->woe_link_gen = mvif->woe_link_gen;
	msta->woe_authorized = true;
	msta->deflink_id = 1;
	msta->seclink_id = 0;
	msta->woe_setup_id = 1;
	msta->woe_setup_wcid = def_wcid;
	msta->fw_mld_idx = def_wcid;
	msta->fw_mld_link_id = 1;
	msta->fw_sec_link_id = 0;
	msta->peer_mld_links = BIT(0) | BIT(1);
	def->sta = msta;
	def->wcid = (struct mt76_wcid){
		.idx = def_wcid, .sta = true, .link_valid = true, .phy_idx = 1, .link_id = 1,
	};
	def->woe_vport = port;
	def->woe_ptk_ready = true;
	def->woe_mld_secure = true;
	def->woe_ps_span = 32;
	sec->sta = msta;
	sec->wcid = (struct mt76_wcid){
		.idx = sec_wcid, .sta = true, .link_valid = true, .phy_idx = 0, .link_id = 0,
	};
	sec->woe_ptk_ready = true;
	sec->woe_mld_secure = true;
	sec->woe_ps_span = 32;
	msta->link[1] = def;
	msta->link[0] = sec;
	g_dev.mt76.wcid[def_wcid] = &def->wcid;
	g_dev.mt76.wcid[sec_wcid] = &sec->wcid;
	target_idm[port] = true;
	mt7996_woe_ps_owner(&g_ctx, def, mac, port, true);
	advance_us(10000);
	assert(!target_idm[port]);
}

int main(void)
{
	struct mt7996_vif mvif = { .woe_link_gen = 7 };

	/* ================================================================
	 * PART 1: Non-MLO Band-1 (5G) & Band-0 (2.4G) strictly use Direct
	 *         <-> IdmFence on MCU PS_SYNC (NEVER TcfMicroDoze even when
	 *         zte_mlo_tcf_doze is opted in!).
	 * ================================================================ */
	{
		struct ieee80211_sta *sta5 = &stas[7];
		struct mt7996_sta_link *def5 = &sta5->drv_priv->deflink;
		struct ieee80211_sta *sta2 = &stas[8];
		struct mt7996_sta_link *def2 = &sta2->drv_priv->deflink;
		const u8 mac2[6] = { 2, 0, 0, 0, 0, 2 };
		struct fwk_peer_debug_snap psnap;

		init_live_ctx(true);
		zte_mlo_tcf_doze = true;
		sync_live_cfg();
		setup_non_mlo_peer(sta5, &mvif, M1, 7, 1, 17);
		setup_non_mlo_peer(sta2, &mvif, mac2, 8, 0, 18);

		/* 1A: Band-1 non-MLO enters SetIdmFence immediately (0us grace, 0 pace_calls). */
		def5->wcid.flags |= BIT(MT_WCID_FLAG_PS);
		assert(mt7996_zte_woe_ps_sync_event(&g_dev, def5, true, sim_now_us));
		assert(g_ctx.ps.work.queued && !g_ctx.ps.timer.armed);
		advance_us(0);
		assert(target_idm[17] && !target_doze[17] && pace_calls == 0);
		assert(ferro_wifi_ps_peer_snapshot(g_ctx.kcore, 17, &psnap));
		assert(psnap.mode_applied == FWK_HW_MODE_IDM_FENCE);

		/* 1B: Wake restores Direct immediately with 0us wake hold! */
		def5->wcid.flags &= ~BIT(MT_WCID_FLAG_PS);
		assert(mt7996_zte_woe_ps_sync_event(&g_dev, def5, false, sim_now_us));
		advance_us(0);
		assert(!target_idm[17] && !target_doze[17]);
		assert(ferro_wifi_ps_peer_snapshot(g_ctx.kcore, 17, &psnap));
		assert(psnap.mode_applied == FWK_HW_MODE_DIRECT);

		/* 1C: Band-0 (2.4G) non-MLO also uses 0us grace + immediate SetIdmFence. */
		def2->wcid.flags |= BIT(MT_WCID_FLAG_PS);
		assert(mt7996_zte_woe_ps_sync_event(&g_dev, def2, true, sim_now_us));
		assert(g_ctx.ps.work.queued);
		advance_us(0);
		assert(target_idm[18] && !target_doze[18]);
	}

	/* ================================================================
	 * PART 2: Opt-in zte_mlo_tcf_doze allows up to 8 concurrent MLO
	 *         peers, then caps 9th cleanly to SetIdmFence.
	 * ================================================================ */
	{
		static struct mt7996_sta_link secs[9];
		struct fwk_ps_global_snap gsnap;

		init_live_ctx(true);
		zte_mlo_tcf_doze = true;
		sync_live_cfg();
		memset(secs, 0, sizeof(secs));
		for (u8 i = 0; i < 9; i++) {
			u8 mac[6] = { 2, 0xaa, 0, 0, 0, (u8)(i + 1) };
			u16 def_wcid = (u16)(1 + i);
			u16 sec_wcid = (u16)(20 + i);
			u8 port = (u8)(16 + i);
			setup_mlo_peer_slot(&stas[def_wcid], &secs[i], &mvif, mac,
			                    def_wcid, sec_wcid, port);
		}
		for (u8 i = 0; i < 9; i++) {
			struct mt7996_sta_link *def = &stas[1 + i].drv_priv->deflink;
			def->wcid.flags |= BIT(MT_WCID_FLAG_PS);
			secs[i].wcid.flags |= BIT(MT_WCID_FLAG_PS);
			assert(mt7996_zte_woe_ps_sync_event(&g_dev, def, true, sim_now_us));
			assert(mt7996_zte_woe_ps_sync_event(&g_dev, &secs[i], true, sim_now_us));
		}
		advance_us(5000);
		for (u8 i = 0; i < 8; i++)
			assert(target_doze[16 + i] && !target_idm[16 + i]);
		/* 9th concurrent dozing MLO peer cleanly falls back to SetIdmFence. */
		assert(target_idm[24] && !target_doze[24]);
		assert(ferro_wifi_ps_global_snapshot(g_ctx.kcore, &gsnap));
		assert(gsnap.doze_active == 8);
	}

	/* ================================================================
	 * PART 3: Opt-in rx_pm_fence + clean 802.11 TX ACK proof clears
	 *         unconfirmed rx_pm=2 at >= 3ms (ignores < 3ms & mcu_ps)
	 * ================================================================ */
	{
		struct ieee80211_sta *sta5 = &stas[7];
		struct mt7996_sta_link *def5 = &sta5->drv_priv->deflink;
		struct ieee80211_sta *sta2 = &stas[8];
		struct mt7996_sta_link *def2 = &sta2->drv_priv->deflink;
		const u8 mac2[6] = { 2, 0, 0, 0, 0, 2 };
		struct fwk_peer_debug_snap psnap;
		u64 t0;

		init_live_ctx(true);
		zte_woe_rx_pm_fence = true;
		sync_live_cfg();
		setup_non_mlo_peer(sta5, &mvif, M1, 7, 1, 17);
		setup_non_mlo_peer(sta2, &mvif, mac2, 8, 0, 18);

		/* 3A: Band-1 non-MLO peer in IdmFence from opt-in unconfirmed rx_pm=2. */
		t0 = sim_now_us;
		assert(!mt7996_zte_woe_rx_pm_event(&g_dev, def5, 2, t0));
		advance_us(1000);
		assert(target_idm[17] && !target_doze[17] &&
		       def5->woe_rx_pm == 2 && def5->wcid.tx_inflight_limit == 2);

		/* Clean TX ACK at < 1.5ms (t0 + 1.4ms) MUST be ignored! */
		advance_us(400); /* t0 + 1.4ms */
		mt7996_zte_woe_ps_clean_tx_ack(&g_dev, def5, sim_now_us);
		assert(def5->woe_rx_pm == 2 && def5->wcid.tx_inflight_limit == 2 && target_idm[17]);

		/* Clean TX ACK at >= 1.5ms (t0 + 1.5ms) MUST immediately clear rx_pm=2 & wake to Direct! */
		advance_us(100); /* t0 + 1.5ms */
		mt7996_zte_woe_ps_clean_tx_ack(&g_dev, def5, sim_now_us);
		assert(def5->woe_rx_pm == 0 && def5->wcid.tx_inflight_limit == 0);
		assert(g_ctx.ps.peers[1].rx_pm_ts_us[0] == 0);
		advance_us(0); /* 0us IDM wake hold! */
		assert(!target_doze[17] && !target_idm[17]);
		assert(ferro_wifi_ps_peer_snapshot(g_ctx.kcore, 17, &psnap));
		assert(psnap.mode_applied == FWK_HW_MODE_DIRECT && psnap.rx_pm_ttl_expired == 0);

		/* 3B: Band-0 peer in IdmFence from opt-in unconfirmed rx_pm=2 -> clean TX ACK wakes! */
		t0 = sim_now_us;
		assert(!mt7996_zte_woe_rx_pm_event(&g_dev, def2, 2, t0));
		advance_us(1000);
		assert(target_idm[18] && def2->woe_rx_pm == 2 && def2->wcid.tx_inflight_limit == 2);
		advance_us(1000); /* t0 + 2.0ms >= 1.5ms */
		mt7996_zte_woe_ps_clean_tx_ack(&g_dev, def2, sim_now_us);
		assert(def2->woe_rx_pm == 0 && def2->wcid.tx_inflight_limit == 0);
		advance_us(0);
		assert(!target_idm[18]);
		assert(ferro_wifi_ps_peer_snapshot(g_ctx.kcore, 18, &psnap));
		assert(psnap.mode_applied == FWK_HW_MODE_DIRECT && psnap.rx_pm_ttl_expired == 0);

		/* 3C: Confirmed MCU PS sleep MUST NOT be cleared by clean TX ACK. */
		def5->wcid.flags |= BIT(MT_WCID_FLAG_PS);
		assert(mt7996_zte_woe_ps_sync_event(&g_dev, def5, true, sim_now_us));
		advance_us(1000);
		assert(target_idm[17]);
		mt7996_zte_woe_ps_clean_tx_ack(&g_dev, def5, sim_now_us);
		advance_us(1000);
		assert(target_idm[17]);
	}

	free(g_kcore_buf);
	return 0;
}
""")

    def test_ps_action_never_takes_bh_lock_under_ps_lock_ratchet(self):
        """1-second ratchet: forbid spin_lock_bh/ieee80211_schedule_txq inside ps->lock (IRQs off)
        and enforce soft-IRQ hrtimer mode for ps->timer."""
        apply_fn = function(SRC, "mt7996_woe_apply_ps_action_locked")
        for forbidden in (
            "mt76_wcid_tx_limit_set(",
            "mt76_wcid_ps_hold_clear(",
            "mt76_wcid_ps_hold_set(",
            "mt76_wcid_txq_schedule(",
            "ieee80211_schedule_txq(",
            "mt76_worker_schedule(",
            "spin_lock_bh(",
        ):
            self.assertNotIn(forbidden, apply_fn)
        self.assertIn("mt76_wcid_tx_limit_set_nosched(", apply_fn)
        self.assertIn("mt76_wcid_ps_hold_clear_nosched(", apply_fn)
        self.assertIn("mt76_wcid_ps_hold_set_nosched(", apply_fn)
        # Ensure ps->timer runs in softirq mode (HRTIMER_MODE_REL_SOFT), never hard-IRQ.
        for fn_name in ("mt7996_woe_ps_init", "mt7996_woe_ps_schedule_locked", "mt7996_ps_reschedule"):
            body = function(SRC, fn_name)
            self.assertIn("HRTIMER_MODE_REL_SOFT", body)
            self.assertNotRegex(body, r"\bHRTIMER_MODE_REL\b(?!_SOFT)")

    def test_band1_patched_mac_tx_free_wiring(self):
        # Verify 3-way byte-identical ferro_wifi_kcore.h and patched mac.c TX_FREE wiring on pinned driver replay.
        tree = trees()[2]
        mac_c = (tree / "mt7996/mac.c").read_text()
        tx_free = function(mac_c, "mt7996_mac_tx_free")
        self.assertEqual(tx_free.count("mt7996_zte_woe_ps_clean_tx_ack("), 2)
        self.assertIn("if (stat || !tx_count)", tx_free)
        self.assertIn("pair_drop = true;", tx_free)
        self.assertIn("!pair_drop && !pair_r16_cnt", tx_free)
        self.assertNotIn("mt76_wcid_ps_hold_set(", tx_free)
        self.assertEqual(tx_free.count("!wcid->sta_disabled"), 4)
        self.assertEqual(tx_free.count("mt76_wcid_ptr(dev, wcid->idx) == wcid"), 4)

        hdr_kcore = (ROOT / "package/zte/ferro-kcore/crates/ferro-wifi-kcore/include/ferro_wifi_kcore.h").read_bytes()
        hdr_woe = (MT76 / "woe/ferro_wifi_kcore.h").read_bytes()
        hdr_patched = (tree / "mt7996/ferro_wifi_kcore.h").read_bytes()
        self.assertEqual(hdr_kcore, hdr_woe)
        self.assertEqual(hdr_kcore, hdr_patched)

    def test_ferro_wifi_kcore_ps_and_mlo_proof_suite(self):
        run_kcore_cargo_tests(
            "ferro-wifi-kcore",
            "core_engine::proof_tests::",
            "core_engine::ps_engine::ps_hold_schedule_tests::",
            "tests::ffi_ps_mlo_admission_ser_roundtrip",
        )

    def test_v701_oem_bypass_timing_clear_and_ser_resume_sync(self):
        run_live_ps_glue(r"""
int main(void)
{
	struct ieee80211_sta *sta_nm = &stas[7];
	struct mt7996_sta *msta_nm = sta_nm->drv_priv;
	struct mt7996_sta_link *def_nm = &msta_nm->deflink;
	struct ieee80211_sta *sta_mlo = &stas[8];
	struct mt7996_sta *msta_mlo = sta_mlo->drv_priv;
	struct mt7996_sta_link *def_mlo = &msta_mlo->deflink;
	struct mt7996_sta_link sec_mlo = {0};
	struct mt7996_vif mvif = { .woe_link_gen = 7 };
	struct fwk_peer_debug_snap psnap;

	/* 1. Opt into global OEM bypass (default in C): Non-MLO + MLO stay Direct on all PS edges,
	 *    while MLO Blocked still fences to IdmFence and restores to Direct on unblock. */
	init_live_ctx(true);
	zte_mlo_ps_bypass = true;
	zte_woe_r16_ps_hold = false;
	sync_live_cfg();

	memcpy(sta_nm->addr, M1, 6);
	sta_nm->wme = true;
	sta_nm->mlo = false;
	msta_nm->vif = &mvif;
	msta_nm->woe_authorized = true;
	def_nm->sta = msta_nm;
	def_nm->wcid = (struct mt76_wcid){
		.idx = 7, .sta = true, .link_valid = true, .phy_idx = 1, .link_id = 1,
	};
	def_nm->woe_vport = 17;
	def_nm->woe_ptk_ready = true;
	def_nm->woe_mld_secure = true;
	g_dev.mt76.wcid[7] = &def_nm->wcid;

	mt7996_woe_ps_owner(&g_ctx, def_nm, M1, 17, true);
	def_nm->wcid.flags |= BIT(MT_WCID_FLAG_PS);
	assert(mt7996_zte_woe_ps_sync_event(&g_dev, def_nm, true, sim_now_us));
	assert(!mt7996_zte_woe_rx_pm_event(&g_dev, def_nm, 3, sim_now_us));
	mt7996_zte_woe_ps_loss_pair(&g_dev, def_nm, 4, 2, 6);
	advance_us(150000);
	assert(!target_idm[17] && eram_writes == 0);
	assert(def_nm->wcid.tx_inflight_limit == 0 && !(def_nm->wcid.flags & BIT(MT_WCID_FLAG_PS_HOLD)));
	assert(def_nm->woe_rx_pm == 0 && g_ctx.ps.peers[1].rx_pm_ts_us[0] == 0);
	assert(ferro_wifi_ps_peer_snapshot(g_ctx.kcore, 17, &psnap) && psnap.rx_pm_ttl_expired == 0);

	/* MLO peer with global bypass: PS_SYNC stays Direct, Blocked (partner offchannel) fences! */
	memcpy(sta_mlo->addr, (const u8[6]){2, 0, 0, 0, 0, 9}, 6);
	sta_mlo->wme = true;
	sta_mlo->mlo = true;
	sta_mlo->valid_links = BIT(0) | BIT(1);
	msta_mlo->vif = &mvif;
	msta_mlo->woe_link_gen = 7;
	msta_mlo->woe_authorized = true;
	msta_mlo->deflink_id = 1;
	msta_mlo->seclink_id = 0;
	msta_mlo->woe_setup_id = 1;
	msta_mlo->woe_setup_wcid = 8;
	msta_mlo->fw_mld_idx = 8;
	msta_mlo->fw_mld_link_id = 1;
	msta_mlo->fw_sec_link_id = 0;
	msta_mlo->peer_mld_links = BIT(0) | BIT(1);
	def_mlo->sta = msta_mlo;
	def_mlo->wcid = (struct mt76_wcid){
		.idx = 8, .sta = true, .link_valid = true, .phy_idx = 1, .link_id = 1,
	};
	def_mlo->woe_vport = 18;
	def_mlo->woe_ptk_ready = true;
	def_mlo->woe_mld_secure = true;
	def_mlo->woe_ps_span = 16;
	sec_mlo.sta = msta_mlo;
	sec_mlo.wcid = (struct mt76_wcid){
		.idx = 9, .sta = true, .link_valid = true, .phy_idx = 0, .link_id = 0,
	};
	sec_mlo.woe_ptk_ready = true;
	sec_mlo.woe_mld_secure = true;
	sec_mlo.woe_ps_span = 16;
	msta_mlo->link[1] = def_mlo;
	msta_mlo->link[0] = &sec_mlo;
	g_dev.mt76.wcid[8] = &def_mlo->wcid;
	g_dev.mt76.wcid[9] = &sec_mlo.wcid;

	mt7996_woe_ps_owner(&g_ctx, def_mlo, sta_mlo->addr, 18, true);
	def_mlo->wcid.flags |= BIT(MT_WCID_FLAG_PS);
	sec_mlo.wcid.flags |= BIT(MT_WCID_FLAG_PS);
	assert(mt7996_zte_woe_ps_sync_event(&g_dev, def_mlo, true, sim_now_us));
	assert(mt7996_zte_woe_ps_sync_event(&g_dev, &sec_mlo, true, sim_now_us));
	advance_us(10000);
	assert(!target_idm[18] && eram_writes == 0);

	/* MLO Blocked topology fences to IdmFence; SER resume must re-sync work_pending and restore Direct! */
	sec_mlo.wcid.offchannel = true;
	mt7996_zte_woe_ps_event(&g_dev, def_mlo, false);
	advance_us(5000);
	assert(target_idm[18] && eram_writes == 1);

	/* SER stop while fenced in IdmFence; partner offchannel clears; SER resume MUST wake peer 18! */
	u32 ep = ferro_wifi_ser_epoch(g_ctx.kcore);
	mt7996_woe_ps_stop(&g_ctx.ps, ep);
	sec_mlo.wcid.offchannel = false;
	def_mlo->wcid.flags &= ~BIT(MT_WCID_FLAG_PS);
	sec_mlo.wcid.flags &= ~BIT(MT_WCID_FLAG_PS);
	mt7996_woe_ps_resume(&g_ctx.ps, ep);
	assert(g_ctx.ps.peers[2].work_pending);
	advance_us(5000);
	assert(!target_idm[18] && eram_writes == 2);

	/* 2. Bug 2: C pg->timing MUST clear on FWK_PS_OP_NOOP (and GRACE_CANCELED) when !work_pending! */
	zte_mlo_ps_bypass = false;
	zte_mlo_ps_grace_ms = 0U;
	sync_live_cfg();
	g_ctx.ps.queue_us = 0;
	def_mlo->wcid.flags |= BIT(MT_WCID_FLAG_PS);
	sec_mlo.wcid.flags |= BIT(MT_WCID_FLAG_PS);
	mt7996_zte_woe_ps_sync_event(&g_dev, def_mlo, true, sim_now_us);
	mt7996_zte_woe_ps_sync_event(&g_dev, &sec_mlo, true, sim_now_us);
	assert(g_ctx.ps.peers[2].timing);
	def_mlo->wcid.flags &= ~BIT(MT_WCID_FLAG_PS);
	sec_mlo.wcid.flags &= ~BIT(MT_WCID_FLAG_PS);
	mt7996_zte_woe_ps_sync_event(&g_dev, def_mlo, false, sim_now_us);
	mt7996_zte_woe_ps_sync_event(&g_dev, &sec_mlo, false, sim_now_us);
	advance_us(0); /* tick_worker emits FWK_PS_OP_NOOP -> pg->timing MUST clear! */
	assert(!g_ctx.ps.peers[2].timing);
	sim_now_us += 320000;
	def_mlo->wcid.flags |= BIT(MT_WCID_FLAG_PS);
	sec_mlo.wcid.flags |= BIT(MT_WCID_FLAG_PS);
	mt7996_zte_woe_ps_sync_event(&g_dev, def_mlo, true, sim_now_us);
	mt7996_zte_woe_ps_sync_event(&g_dev, &sec_mlo, true, sim_now_us);
	advance_us(5000);
	assert(target_idm[18] && !g_ctx.ps.peers[2].timing);
	assert(g_ctx.ps.queue_us < 50000);

	/* 3. True dispatch queue_max_us timing + default 5 ms MLO bounce grace:
	 *    - A 3 ms MLO micro-sleep cancels via 5 ms grace with 0 ERAM writes & 0 queue_max_us inflation.
	 *    - Deferred work fired 250 us after work_due_us records queue_us == 250 us (never 5 ms!). */
	def_mlo->wcid.flags &= ~BIT(MT_WCID_FLAG_PS);
	sec_mlo.wcid.flags &= ~BIT(MT_WCID_FLAG_PS);
	mt7996_zte_woe_ps_sync_event(&g_dev, def_mlo, false, sim_now_us);
	mt7996_zte_woe_ps_sync_event(&g_dev, &sec_mlo, false, sim_now_us);
	advance_us(1000);
	assert(!target_idm[18]);

	zte_mlo_ps_grace_ms = 5U;
	sync_live_cfg();
	g_ctx.ps.queue_us = 0;
	eram_writes = 0;
	def_mlo->wcid.flags |= BIT(MT_WCID_FLAG_PS);
	sec_mlo.wcid.flags |= BIT(MT_WCID_FLAG_PS);
	mt7996_zte_woe_ps_sync_event(&g_dev, def_mlo, true, sim_now_us);
	mt7996_zte_woe_ps_sync_event(&g_dev, &sec_mlo, true, sim_now_us);
	advance_us(3000);
	def_mlo->wcid.flags &= ~BIT(MT_WCID_FLAG_PS);
	sec_mlo.wcid.flags &= ~BIT(MT_WCID_FLAG_PS);
	mt7996_zte_woe_ps_sync_event(&g_dev, def_mlo, false, sim_now_us);
	mt7996_zte_woe_ps_sync_event(&g_dev, &sec_mlo, false, sim_now_us);
	advance_us(3000);
	assert(!target_idm[18] && eram_writes == 0 && g_ctx.ps.queue_us == 0);

	/* Now test true dispatch latency measurement (250 us late dispatch) without 5 ms grace inflation! */
	def_mlo->wcid.flags |= BIT(MT_WCID_FLAG_PS);
	sec_mlo.wcid.flags |= BIT(MT_WCID_FLAG_PS);
	mt7996_zte_woe_ps_sync_event(&g_dev, def_mlo, true, sim_now_us);
	mt7996_zte_woe_ps_sync_event(&g_dev, &sec_mlo, true, sim_now_us);
	advance_us(5000);
	assert(target_idm[18]);
	def_mlo->wcid.flags &= ~BIT(MT_WCID_FLAG_PS);
	sec_mlo.wcid.flags &= ~BIT(MT_WCID_FLAG_PS);
	mt7996_zte_woe_ps_sync_event(&g_dev, def_mlo, false, sim_now_us);
	mt7996_zte_woe_ps_sync_event(&g_dev, &sec_mlo, false, sim_now_us);
	sim_now_us += 250;
	advance_us(0);
	assert(!target_idm[18] && g_ctx.ps.queue_us == 250);

	mt7996_woe_ps_stop(&g_ctx.ps, 3);
	free(g_kcore_buf);
	return 0;
}
""")

    def test_v701_runtime_bypass_toggle_latched_fence_and_rcu_csa_snapshot(self):
        run_live_ps_glue(r"""
int main(void)
{
	struct ieee80211_sta *sta_nm = &stas[7];
	struct mt7996_sta *msta_nm = sta_nm->drv_priv;
	struct mt7996_sta_link *def_nm = &msta_nm->deflink;
	struct ieee80211_sta *sta_mlo = &stas[8];
	struct mt7996_sta *msta_mlo = sta_mlo->drv_priv;
	struct mt7996_sta_link *def_mlo = &msta_mlo->deflink;
	struct mt7996_sta_link sec_mlo = {0};
	struct mt7996_vif mvif = { .woe_link_gen = 7 };
	struct ieee80211_bss_conf conf0 = { .enable_beacon = true };
	struct ieee80211_bss_conf conf1 = { .enable_beacon = true };
	struct ieee80211_vif vif = {
		.drv_priv = &mvif, .mld = true, .type = NL80211_IFTYPE_AP,
		.valid_links = BIT(0) | BIT(1), .active_links = BIT(0) | BIT(1),
		.link_conf = { [0] = &conf0, [1] = &conf1 },
	};
	struct fwk_peer_debug_snap psnap;
	struct fwk_ps_global_snap gsnap;

	/* Start with bypass=false, tcf_doze=true, r16_ps_hold=true. */
	init_live_ctx(true);
	zte_mlo_ps_bypass = false;
	zte_mlo_tcf_doze = true;
	zte_woe_r16_ps_hold = true;
	sync_live_cfg();

	/* Non-MLO peer in IdmFence + PS_HOLD active on vport 17. */
	memcpy(sta_nm->addr, M1, 6);
	sta_nm->wme = true;
	sta_nm->mlo = false;
	msta_nm->vif = &mvif;
	msta_nm->woe_authorized = true;
	def_nm->sta = msta_nm;
	def_nm->wcid = (struct mt76_wcid){
		.idx = 7, .sta = true, .link_valid = true, .phy_idx = 1, .link_id = 1,
	};
	def_nm->woe_vport = 17;
	def_nm->woe_ptk_ready = true;
	def_nm->woe_mld_secure = true;
	g_dev.mt76.wcid[7] = &def_nm->wcid;
	mt7996_woe_ps_owner(&g_ctx, def_nm, M1, 17, true);
	def_nm->wcid.flags |= BIT(MT_WCID_FLAG_PS);
	assert(mt7996_zte_woe_ps_sync_event(&g_dev, def_nm, true, sim_now_us));
	advance_us(1000);
	mt7996_zte_woe_ps_loss_pair(&g_dev, def_nm, 2, 0, 2);
	assert(target_idm[17] && (def_nm->wcid.flags & BIT(MT_WCID_FLAG_PS_HOLD)));
	assert(def_nm->wcid.tx_inflight_limit == 2);

	/* MLO peer in DualSleep TcfMicroDoze on vport 18 (using vif.link_conf!). */
	memcpy(sta_mlo->addr, (const u8[6]){2, 0, 0, 0, 0, 9}, 6);
	sta_mlo->wme = true;
	sta_mlo->mlo = true;
	sta_mlo->valid_links = BIT(0) | BIT(1);
	msta_mlo->vif = &mvif;
	msta_mlo->woe_link_gen = 7;
	msta_mlo->woe_authorized = true;
	msta_mlo->deflink_id = 1;
	msta_mlo->seclink_id = 0;
	msta_mlo->woe_setup_id = 1;
	msta_mlo->woe_setup_wcid = 8;
	msta_mlo->fw_mld_idx = 8;
	msta_mlo->fw_mld_link_id = 1;
	msta_mlo->fw_sec_link_id = 0;
	msta_mlo->peer_mld_links = BIT(0) | BIT(1);
	def_mlo->sta = msta_mlo;
	def_mlo->wcid = (struct mt76_wcid){
		.idx = 8, .sta = true, .link_valid = true, .phy_idx = 1, .link_id = 1,
	};
	def_mlo->woe_vport = 18;
	def_mlo->woe_ptk_ready = true;
	def_mlo->woe_mld_secure = true;
	def_mlo->woe_ps_span = 16;
	sec_mlo.sta = msta_mlo;
	sec_mlo.wcid = (struct mt76_wcid){
		.idx = 9, .sta = true, .link_valid = true, .phy_idx = 0, .link_id = 0,
	};
	sec_mlo.woe_ptk_ready = true;
	sec_mlo.woe_mld_secure = true;
	sec_mlo.woe_ps_span = 16;
	msta_mlo->link[1] = def_mlo;
	msta_mlo->link[0] = &sec_mlo;
	g_dev.mt76.wcid[8] = &def_mlo->wcid;
	g_dev.mt76.wcid[9] = &sec_mlo.wcid;
	mt7996_woe_ps_owner(&g_ctx, def_mlo, sta_mlo->addr, 18, true);
	advance_us(1000);
	def_mlo->wcid.flags |= BIT(MT_WCID_FLAG_PS);
	sec_mlo.wcid.flags |= BIT(MT_WCID_FLAG_PS);
	assert(mt7996_zte_woe_ps_sync_event(&g_dev, def_mlo, true, sim_now_us));
	assert(mt7996_zte_woe_ps_sync_event(&g_dev, &sec_mlo, true, sim_now_us));
	advance_us(5000);
	assert(target_doze[18] && !target_idm[18]);
	assert(ferro_wifi_ps_global_snapshot(g_ctx.kcore, &gsnap) && gsnap.doze_active == 1);

	/* 1. Toggle zte_mlo_ps_bypass 0 -> 1 cleanly unfences BOTH Non-MLO IdmFence (17)
	 *    and MLO TcfMicroDoze (18) to Direct immediately without hanging or escalating! */
	zte_mlo_ps_bypass = true;
	sync_live_cfg();
	advance_us(1000);
	assert(!target_idm[17] && !(def_nm->wcid.flags & BIT(MT_WCID_FLAG_PS_HOLD)));
	assert(def_nm->wcid.tx_inflight_limit == 0);
	assert(!target_doze[18] && !target_idm[18]);
	assert(def_mlo->wcid.tx_inflight_limit == 0);
	assert(ferro_wifi_ps_global_snapshot(g_ctx.kcore, &gsnap) && gsnap.doze_active == 0);
	assert(ferro_wifi_ps_peer_snapshot(g_ctx.kcore, 17, &psnap) &&
	       psnap.mode_applied == FWK_HW_MODE_DIRECT);
	assert(ferro_wifi_ps_peer_snapshot(g_ctx.kcore, 18, &psnap) &&
	       psnap.mode_applied == FWK_HW_MODE_DIRECT);

	/* 2. Runtime RCU snapshot (FWK_LINK_F_CSA_ACTIVE from vif->link_conf[sec_id]) fences
	 *    to IdmFence even under zte_mlo_ps_bypass=true, and restores Direct when CSA clears! */
	struct fwk_sta_snap rcu_snap;
	conf0.csa_active = true;
	rcu_read_lock();
	mt7996_woe_fill_sta_snap_rcu(&g_dev, &vif, sta_mlo, msta_mlo,
				     ferro_wifi_ser_epoch(g_ctx.kcore), &rcu_snap);
	rcu_read_unlock();
	assert(rcu_snap.has_sec && (rcu_snap.sec.flags & FWK_LINK_F_CSA_ACTIVE));
	struct fwk_mlo_woe_route_eval route_ev;
	ferro_wifi_mlo_eval_woe_route(g_ctx.kcore, 18, &rcu_snap, false, sim_now_us, &route_ev);
	assert(route_ev.state == FWK_MLO_ROUTE_BLOCKED);
	/* Drive CSA fence through tick_worker (peer 18 moves to IdmFence while partner CSA active). */
	struct fwk_ps_action csa_act, csa_cact;
	unsigned long psf;
	spin_lock_irqsave(&g_ctx.ps.lock, psf);
	ferro_wifi_ps_on_event(g_ctx.kcore, 18, false, sim_now_us, &rcu_snap, &csa_act);
	assert(csa_act.action_flags & FWK_ACT_SCHEDULE_WORK);
	ferro_wifi_ps_tick_worker(g_ctx.kcore, 18, sim_now_us, &rcu_snap, &mock_hw, &csa_act);
	assert(csa_act.op == FWK_PS_OP_SET_IDM_FENCE);
	ferro_wifi_ps_commit_op(g_ctx.kcore, 18, FWK_PS_OP_SET_IDM_FENCE, false, 0,
				sim_now_us, &csa_cact);
	spin_unlock_irqrestore(&g_ctx.ps.lock, psf);
	assert(ferro_wifi_ps_peer_snapshot(g_ctx.kcore, 18, &psnap) &&
	       psnap.mode_applied == FWK_HW_MODE_IDM_FENCE);

	conf0.csa_active = false;
	rcu_read_lock();
	mt7996_woe_fill_sta_snap_rcu(&g_dev, &vif, sta_mlo, msta_mlo,
				     ferro_wifi_ser_epoch(g_ctx.kcore), &rcu_snap);
	rcu_read_unlock();
	assert(!(rcu_snap.sec.flags & FWK_LINK_F_CSA_ACTIVE));
	spin_lock_irqsave(&g_ctx.ps.lock, psf);
	ferro_wifi_ps_on_event(g_ctx.kcore, 18, false, sim_now_us, &rcu_snap, &csa_act);
	ferro_wifi_ps_tick_worker(g_ctx.kcore, 18, sim_now_us, &rcu_snap, &mock_hw, &csa_act);
	assert(csa_act.op == FWK_PS_OP_SET_DIRECT);
	ferro_wifi_ps_commit_op(g_ctx.kcore, 18, FWK_PS_OP_SET_DIRECT, false, 0,
				sim_now_us, &csa_cact);
	spin_unlock_irqrestore(&g_ctx.ps.lock, psf);

	/* 3. Toggle 1 -> 0 WITHOUT explicit sync_live_cfg(): mt7996_woe_sync_bypass_if_stale_locked()
	 *    syncs inside ps->lock on the next PS_SYNC so fencing re-enables immediately! */
	def_nm->wcid.flags &= ~BIT(MT_WCID_FLAG_PS);
	zte_mlo_ps_bypass = false;
	def_nm->wcid.flags |= BIT(MT_WCID_FLAG_PS);
	assert(mt7996_zte_woe_ps_sync_event(&g_dev, def_nm, true, sim_now_us));
	advance_us(1000);
	assert(target_idm[17]);

	/* 4. Latched start_fenced (2 = fenced) survives concurrent 0 -> 1 bypass flip before ps_owner
	 *    and cleanly wakes hardware IDM back to Direct! */
	target_idm[19] = true;
	g_ctx.ps.peers[3].latched_start_fenced = 2U;
	zte_mlo_ps_bypass = true;
	sync_live_cfg();
	struct ieee80211_sta *sta_race = &stas[10];
	struct mt7996_sta *msta_race = sta_race->drv_priv;
	struct mt7996_sta_link *def_race = &msta_race->deflink;
	struct mt7996_sta_link sec_race = {0};
	memcpy(sta_race->addr, (const u8[6]){2, 0, 0, 0, 0, 0x0a}, 6);
	sta_race->wme = true;
	sta_race->mlo = true;
	sta_race->valid_links = BIT(0) | BIT(1);
	msta_race->vif = &mvif;
	msta_race->woe_link_gen = 7;
	msta_race->woe_authorized = true;
	msta_race->deflink_id = 1;
	msta_race->seclink_id = 0;
	msta_race->woe_setup_id = 1;
	msta_race->woe_setup_wcid = 10;
	msta_race->fw_mld_idx = 10;
	msta_race->fw_mld_link_id = 1;
	msta_race->fw_sec_link_id = 0;
	msta_race->peer_mld_links = BIT(0) | BIT(1);
	def_race->sta = msta_race;
	def_race->wcid = (struct mt76_wcid){
		.idx = 10, .sta = true, .link_valid = true, .phy_idx = 1, .link_id = 1,
	};
	def_race->woe_vport = 19;
	def_race->woe_ptk_ready = true;
	def_race->woe_mld_secure = true;
	sec_race.sta = msta_race;
	sec_race.wcid = (struct mt76_wcid){
		.idx = 11, .sta = true, .link_valid = true, .phy_idx = 0, .link_id = 0,
	};
	sec_race.woe_ptk_ready = true;
	sec_race.woe_mld_secure = true;
	msta_race->link[1] = def_race;
	msta_race->link[0] = &sec_race;
	g_dev.mt76.wcid[10] = &def_race->wcid;
	g_dev.mt76.wcid[11] = &sec_race.wcid;
	mt7996_woe_ps_owner(&g_ctx, def_race, sta_race->addr, 19, true);
	assert(g_ctx.ps.peers[3].latched_start_fenced == 0U);
	advance_us(1000);
	assert(!target_idm[19]);
	assert(ferro_wifi_ps_peer_snapshot(g_ctx.kcore, 19, &psnap) &&
	       psnap.mode_applied == FWK_HW_MODE_DIRECT);

	mt7996_woe_ps_stop(&g_ctx.ps, 4);
	free(g_kcore_buf);
	return 0;
}
""")

    def test_v710_woe_ps_no_zero_delay_spin_on_commit_race_and_mcu_ts_skew(self):
        run_live_ps_glue(r"""
static struct mt7996_sta_link *g_spin_def;
static struct mt7996_sta_link *g_spin_sec;
static u8 g_spin_inject_pm;

static void inject_rx_pm_during_ps_set(u8 port, bool asleep)
{
	(void)port; (void)asleep;
	sim_now_us += 250;
	mt7996_zte_woe_rx_pm_event(&g_dev, g_spin_def, g_spin_inject_pm, sim_now_us);
}

static void inject_sec_wake_during_ps_set(u8 port, bool asleep)
{
	(void)port; (void)asleep;
	sim_now_us += 250;
	mt7996_zte_woe_ps_sync_event(&g_dev, g_spin_sec, false, sim_now_us);
}

static bool g_spin_bypass_target;
static void inject_bypass_toggle_during_ps_set(u8 port, bool asleep)
{
	(void)port; (void)asleep;
	sim_now_us += 250;
	zte_mlo_ps_bypass = g_spin_bypass_target;
	sync_live_cfg();
}

static unsigned int drain_queued_work_bounded(unsigned int max_runs)
{
	unsigned int runs = 0;

	while (g_ctx.ps.work.queued && runs < max_runs) {
		g_ctx.ps.work.queued = false;
		g_ctx.ps.work.fn(&g_ctx.ps.work);
		assert(!held && !readers && !g_ctx.ps.io.busy);
		runs++;
	}
	return runs;
}

static void setup_mlo_pair_peer(struct mt7996_vif *mvif, struct ieee80211_sta *sta,
				struct mt7996_sta_link *sec)
{
	struct mt7996_sta *msta = sta->drv_priv;
	struct mt7996_sta_link *def = &msta->deflink;

	memset(sec, 0, sizeof(*sec));
	memcpy(sta->addr, M1, 6);
	sta->wme = true;
	sta->mlo = true;
	sta->valid_links = BIT(0) | BIT(1);
	msta->vif = mvif;
	msta->woe_link_gen = 7;
	msta->woe_authorized = true;
	msta->deflink_id = 1;
	msta->seclink_id = 0;
	msta->woe_setup_id = 1;
	msta->woe_setup_wcid = 8;
	msta->fw_mld_idx = 8;
	msta->fw_mld_link_id = 1;
	msta->fw_sec_link_id = 0;
	msta->peer_mld_links = BIT(0) | BIT(1);
	def->sta = msta;
	def->wcid = (struct mt76_wcid){
		.idx = 8, .sta = true, .link_valid = true, .phy_idx = 1, .link_id = 1,
	};
	def->woe_vport = 17;
	def->woe_ptk_ready = true;
	def->woe_mld_secure = true;
	def->woe_ps_span = 16;
	sec->sta = msta;
	sec->wcid = (struct mt76_wcid){
		.idx = 9, .sta = true, .link_valid = true, .phy_idx = 0, .link_id = 0,
	};
	sec->woe_ptk_ready = true;
	sec->woe_mld_secure = true;
	sec->woe_ps_span = 16;
	msta->link[1] = def;
	msta->link[0] = sec;
	g_dev.mt76.wcid[8] = &def->wcid;
	g_dev.mt76.wcid[9] = &sec->wcid;
}

int main(void)
{
	struct mt7996_vif mvif = { .woe_link_gen = 7 };
	struct ieee80211_sta *sta;
	struct mt7996_sta *msta;
	struct mt7996_sta_link *def;
	struct mt7996_sta_link sec;
	struct fwk_peer_debug_snap psnap;
	u64 d = 0;
	unsigned int runs;
	u32 upd_before;

	/* 1. Bug #1A: Awake RX (pm=1) or partner wake MCU PS_SYNC arriving WHILE SetDirect
	 *    is executing NPU ERAM I/O must NEVER leave Rust peer.pending=true and cause
	 *    an immediate 0-delay mt7996-woe-ps CPU spin loop.
	 */
	init_live_ctx(true);
	zte_mlo_tcf_doze = false;
	zte_mlo_ps_bypass = false;
	sync_live_cfg();
	sta = &stas[8];
	msta = sta->drv_priv;
	def = &msta->deflink;
	setup_mlo_pair_peer(&mvif, sta, &sec);
	mt7996_woe_ps_owner(&g_ctx, def, sta->addr, 17, true);
	advance_us(5000);
	assert(!target_idm[17]);

	def->wcid.flags |= BIT(MT_WCID_FLAG_PS);
	sec.wcid.flags |= BIT(MT_WCID_FLAG_PS);
	mt7996_zte_woe_ps_sync_event(&g_dev, def, true, sim_now_us);
	mt7996_zte_woe_ps_sync_event(&g_dev, &sec, true, sim_now_us);
	advance_us(10000);
	assert(target_idm[17]);

	g_spin_def = def;
	g_spin_sec = &sec;
	ps_set_hook = inject_sec_wake_during_ps_set;
	def->wcid.flags &= ~BIT(MT_WCID_FLAG_PS);
	sec.wcid.flags &= ~BIT(MT_WCID_FLAG_PS);
	mt7996_zte_woe_ps_sync_event(&g_dev, def, false, sim_now_us);
	runs = drain_queued_work_bounded(16);
	assert(runs >= 1 && runs <= 4);
	assert(!g_ctx.ps.work.queued);
	assert(!target_idm[17]);
	assert(!ferro_wifi_ps_peer_due_us(g_ctx.kcore, 17, sim_now_us, &d));
	assert(!ferro_wifi_ps_earliest_due_us(g_ctx.kcore, sim_now_us, &d));

	/* 2. Bug #1B: Null PM=1 arriving during SetDirect NPU I/O followed by MCU PS_SYNC
	 *    must terminate cleanly in <= 2 work passes with zero 0-delay spin!
	 */
	def->wcid.flags |= BIT(MT_WCID_FLAG_PS);
	sec.wcid.flags |= BIT(MT_WCID_FLAG_PS);
	mt7996_zte_woe_ps_sync_event(&g_dev, def, true, sim_now_us + 1000);
	mt7996_zte_woe_ps_sync_event(&g_dev, &sec, true, sim_now_us + 1000);
	sim_now_us += 1000;
	advance_us(10000);
	assert(target_idm[17]);

	g_spin_inject_pm = FWK_RX_PM_NULL_SLEEP;
	ps_set_hook = inject_rx_pm_during_ps_set;
	def->wcid.flags &= ~BIT(MT_WCID_FLAG_PS);
	sec.wcid.flags &= ~BIT(MT_WCID_FLAG_PS);
	mt7996_zte_woe_ps_sync_event(&g_dev, def, false, sim_now_us);
	mt7996_zte_woe_ps_sync_event(&g_dev, &sec, false, sim_now_us);
	runs = drain_queued_work_bounded(16);
	assert(runs >= 1 && runs <= 4);
	assert(!g_ctx.ps.work.queued);
	assert(!target_idm[17]);
	/* Null PM=1 TTL is still scheduled cleanly in the future (~120ms), not spinning now! */
	assert(ferro_wifi_ps_peer_due_us(g_ctx.kcore, 17, sim_now_us, &d) && d > sim_now_us);
	/* Later MCU PS_SYNC supersedes Null PM=1 cleanly on both Rust and C sides. */
	sim_now_us += 10000;
	mt7996_zte_woe_ps_sync_event(&g_dev, def, false, sim_now_us);
	assert(def->woe_rx_pm == 0 && g_ctx.ps.peers[1].rx_pm_ts_us[0] == 0);
	assert(!ferro_wifi_ps_earliest_due_us(g_ctx.kcore, sim_now_us + 120000, &d));

	/* 3. Bug #2: CPU1 MCU PS_SYNC with sync_ts_us < CPU0 Null PM=1 obs_ts_us must NOT
	 *    clobber C rx_pm_ts_us, and TTL expiry at +120ms must complete in 1 pass (0 spin).
	 */
	u64 t_obs = sim_now_us + 200;
	sim_now_us = t_obs;
	mt7996_zte_woe_rx_pm_event(&g_dev, def, FWK_RX_PM_NULL_SLEEP, t_obs);
	mt7996_zte_woe_ps_sync_event(&g_dev, def, false, t_obs - 20);
	assert(def->woe_rx_pm == FWK_RX_PM_NULL_SLEEP &&
	       g_ctx.ps.peers[1].rx_pm_ts_us[0] == t_obs);
	/* Bounce sec link through grace cancel so peer.pending=false while def_rx_pm=3 stays live. */
	sec.wcid.flags |= BIT(MT_WCID_FLAG_PS);
	mt7996_zte_woe_ps_sync_event(&g_dev, &sec, true, t_obs + 100);
	sec.wcid.flags &= ~BIT(MT_WCID_FLAG_PS);
	mt7996_zte_woe_ps_sync_event(&g_dev, &sec, false, t_obs + 200);
	sim_now_us = t_obs + 125000;
	g_ctx.ps.work.queued = true;
	upd_before = g_ctx.ps.updates;
	runs = drain_queued_work_bounded(16);
	assert(runs == 1 && !g_ctx.ps.work.queued);
	assert(g_ctx.ps.updates == upd_before);
	assert(def->woe_rx_pm == 0 && g_ctx.ps.peers[1].rx_pm_ts_us[0] == 0);
	assert(ferro_wifi_ps_peer_snapshot(g_ctx.kcore, 17, &psnap) &&
	       psnap.rx_pm_ttl_expired == 1);
	assert(!ferro_wifi_ps_earliest_due_us(g_ctx.kcore, sim_now_us, &d));

	/* 4. Awake pm=1 RX frame > 120ms old must NOT mark peer due in mt7996_woe_ps_work(). */
	mt7996_zte_woe_rx_pm_event(&g_dev, def, FWK_RX_PM_AWAKE, sim_now_us);
	sim_now_us += 200000;
	assert(!ferro_wifi_ps_peer_due_us(g_ctx.kcore, 17, sim_now_us, &d));
	assert(!ferro_wifi_ps_earliest_due_us(g_ctx.kcore, sim_now_us, &d));

	/* 5. Defense-in-depth: empty-scan reschedule never 0-delay requeues. */
	g_ctx.ps.work.queued = false;
	g_ctx.ps.timer.armed = false;
	def->wcid.flags |= BIT(MT_WCID_FLAG_PS);
	sec.wcid.flags |= BIT(MT_WCID_FLAG_PS);
	mt7996_zte_woe_ps_sync_event(&g_dev, def, true, sim_now_us);
	mt7996_zte_woe_ps_sync_event(&g_dev, &sec, true, sim_now_us);
	sim_now_us += 6000;
	g_ctx.ps.work.queued = false;
	g_ctx.ps.timer.armed = false;
	g_ctx.ps.empty_scan = true;
	mt7996_ps_reschedule(&g_ctx.ps);
	assert(!g_ctx.ps.work.queued && !g_ctx.ps.empty_scan &&
	       g_ctx.ps.timer.armed &&
	       g_ctx.ps.timer.due_us == sim_now_us + 1000ULL);

	/* 6. P1 regression A: zte_mlo_ps_bypass 0 -> 1 during in-flight SetIdmFence must NOT
	 *    strand the peer in IdmFence; next worker pass immediately restores Direct!
	 *    P1 regression B: zte_mlo_ps_bypass 1 -> 0 during in-flight SetDirect must NOT
	 *    drop resync_edge; sleeping peer immediately re-fences to IdmFence with zero spin!
	 */
	init_live_ctx(true);
	zte_mlo_tcf_doze = false;
	zte_mlo_ps_bypass = false;
	sync_live_cfg();
	sta = &stas[8];
	msta = sta->drv_priv;
	def = &msta->deflink;
	setup_mlo_pair_peer(&mvif, sta, &sec);
	mt7996_woe_ps_owner(&g_ctx, def, sta->addr, 17, true);
	advance_us(5000);
	assert(!target_idm[17]);

	def->wcid.flags |= BIT(MT_WCID_FLAG_PS);
	sec.wcid.flags |= BIT(MT_WCID_FLAG_PS);
	mt7996_zte_woe_ps_sync_event(&g_dev, def, true, sim_now_us);
	mt7996_zte_woe_ps_sync_event(&g_dev, &sec, true, sim_now_us);
	g_spin_bypass_target = true;
	ps_set_hook = inject_bypass_toggle_during_ps_set;
	sim_now_us += 6000;
	g_ctx.ps.work.queued = true;
	runs = drain_queued_work_bounded(16);
	assert(runs >= 2 && runs <= 6);
	assert(!g_ctx.ps.work.queued && ps_set_hook == NULL);
	assert(!target_idm[17] && def->wcid.tx_inflight_limit == 0);
	assert(ferro_wifi_ps_peer_snapshot(g_ctx.kcore, 17, &psnap) &&
	       psnap.mode_applied == FWK_HW_MODE_DIRECT && !psnap.wanted_asleep);
	assert(!ferro_wifi_ps_earliest_due_us(g_ctx.kcore, sim_now_us, &d));

	/* Now force IdmFence via bypass=0, then trigger bypass 0 -> 1 -> SetDirect, and
	 * flip bypass 1 -> 0 mid-SetDirect while STA stays in MCU_PS!
	 */
	zte_mlo_ps_bypass = false;
	sync_live_cfg();
	advance_us(5000);
	assert(target_idm[17]);

	zte_mlo_ps_bypass = true;
	sync_live_cfg();
	g_spin_bypass_target = false;
	ps_set_hook = inject_bypass_toggle_during_ps_set;
	runs = drain_queued_work_bounded(16);
	assert(runs >= 2 && runs <= 6);
	assert(!g_ctx.ps.work.queued && ps_set_hook == NULL);
	assert(target_idm[17]);
	assert(ferro_wifi_ps_peer_snapshot(g_ctx.kcore, 17, &psnap) &&
	       psnap.mode_applied == FWK_HW_MODE_IDM_FENCE && psnap.wanted_asleep);
	assert(!ferro_wifi_ps_earliest_due_us(g_ctx.kcore, sim_now_us, &d));

	mt7996_woe_ps_stop(&g_ctx.ps, 5);
	free(g_kcore_buf);
	return 0;
}
""")

    def test_v710_p0a_mlo_2g_setup_5g_direct_binding_and_anti_flood(self):
        """End-to-end live C+Rust glue test for P0-A 5 GHz direct binding (def=2.4G, sec=5G):
        - Pitfall #1: single vport host on msta->deflink.woe_vport while pg->wcid == sec.wcid (5G)
        - Pitfall #2: sleeping 2.4G deflink never fences awake 5G direct WOE1
        - Pitfall #3: sleeping 5G direct immediately engages SetIdmFence with ZERO host TX throttle
          (tx_inflight_limit == 0) so CPU Host TX serves awake 2.4G without blasting sleeping 5G
        - Status & reconcile report direct_id=1, direct_wcid=sec_wcid cleanly and tear down properly.
        """
        run_live_ps_glue(r"""
int main(void)
{
	struct mt7996_vif mvif = { .woe_link_gen = 1 };
	struct ieee80211_sta *sta = &stas[9];
	struct mt7996_sta *msta = sta->drv_priv;
	struct mt7996_sta_link *def = &msta->deflink;
	struct mt7996_sta_link sec = {0};
	struct fwk_peer_debug_snap psnap;
	u8 st_id = 0xff;
	u16 st_wc = 0xffff;

	init_live_ctx(true);
	zte_mlo_tcf_doze = false;
	zte_mlo_ps_bypass = false;
	sync_live_cfg();

	/* Apple MLD associated on 2.4 GHz (def wcid=9, link_id=0, band=0),
	 * with 5 GHz partner (sec wcid=19, link_id=1, band=1) bound to WOE1 direct! */
	memcpy(sta->addr, M1, 6);
	sta->wme = true;
	sta->mlo = true;
	sta->valid_links = BIT(0) | BIT(1);
	msta->vif = &mvif;
	msta->woe_link_gen = 1;
	msta->woe_authorized = true;
	msta->deflink_id = 0;
	msta->seclink_id = 1;
	msta->woe_setup_id = 0;
	msta->woe_setup_wcid = 9;
	msta->fw_mld_idx = 9;
	msta->fw_mld_link_id = 0;
	msta->fw_sec_link_id = 1;
	msta->peer_mld_links = BIT(0) | BIT(1);
	msta->woe_direct_id = 1;
	msta->woe_direct_band = 1;
	msta->woe_direct_wcid = 19;

	def->sta = msta;
	def->wcid = (struct mt76_wcid){
		.idx = 9, .sta = true, .link_valid = true, .phy_idx = 0, .link_id = 0,
	};
	def->woe_vport = 17; /* Pitfall #1: single vport host stays on deflink! */
	def->woe_ptk_ready = true;
	def->woe_mld_secure = true;
	def->woe_ps_span = 64;

	sec.sta = msta;
	sec.wcid = (struct mt76_wcid){
		.idx = 19, .sta = true, .link_valid = true, .phy_idx = 1, .link_id = 1,
	};
	sec.woe_vport = 0; /* NEVER store vport on heap-allocated sec! */
	sec.woe_ptk_ready = true;
	sec.woe_mld_secure = true;
	sec.woe_ps_span = 64;

	msta->link[0] = def;
	msta->link[1] = &sec;
	g_dev.mt76.wcid[9] = &def->wcid;
	g_dev.mt76.wcid[19] = &sec.wcid;
	/* Note: wcid_to_sta() maps wcid->idx -> &stas[idx] in this test harness,
	 * so mirror sta identity in stas[19] pointing to the same sta/msta semantics
	 * by checking via wcid->idx=9 or using sec wcid=9? Instead check mt7996_ps_station
	 * works with real wcid_to_sta(&sec.wcid) by binding sta=&stas[19] for sec! */
	stas[19] = *sta;
	stas[19].drv_priv[0] = *msta;
	/* Use a single STA object (&stas[9]) with sec.wcid.idx=9? No, def=9, sec=19 must be distinct.
	 * In real kernel, wcid_to_sta(wcid) returns wcid->sta_ptr for both links (same struct ieee80211_sta *).
	 * Here wcid_to_sta(w) returns &stas[w->idx], so place def at idx=9 and verify on same sta via
	 * dedicated alias? Wait: mt7996_ps_station checks link->sta->deflink.woe_vport == port, and
	 * mt7996_zte_woe_status checks mt7996_ps_station(...) == sta! Let's bind pg->wcid=19 on stas[19]
	 * with def.idx=9 and sec.idx=19 so wcid_to_sta(&sec.wcid) == &stas[19] == sta! */
	sta = &stas[19];
	msta = sta->drv_priv;
	def = &msta->deflink;
	def->sta = msta;
	sec.sta = msta;
	msta->link[0] = def;
	msta->link[1] = &sec;
	g_dev.mt76.wcid[9] = &def->wcid;
	g_dev.mt76.wcid[19] = &sec.wcid;
	/* Also keep stas[9] synced for wcid_to_sta(&def->wcid) inside mt7996_woe_ps_owner! */
	stas[9].mlo = true;
	stas[9].wme = true;
	stas[9].valid_links = BIT(0) | BIT(1);
	memcpy(stas[9].addr, M1, 6);

	target_idm[17] = true;
	mt7996_woe_ps_owner(&g_ctx, def, M1, 17, true);
	assert(g_ctx.ps.peers[17 - MT7996_PS_BASE].wcid == 19);
	assert(g_ctx.ps.peers[17 - MT7996_PS_BASE].phy_idx == 1);
	advance_us(10000);
	assert(!target_idm[17]);
	assert(strcmp(mt7996_zte_woe_status(&g_dev, sta, &st_id, &st_wc), "eligible") == 0);
	assert(st_id == 1 && st_wc == 19);

	/* Pitfall #2: 2.4 GHz def sleeps while 5 GHz direct stays awake -> MUST stay Direct! */
	def->wcid.flags |= BIT(MT_WCID_FLAG_PS);
	assert(mt7996_zte_woe_ps_sync_event(&g_dev, def, true, sim_now_us));
	advance_us(20000);
	assert(!target_idm[17]);
	assert(ferro_wifi_ps_peer_snapshot(g_ctx.kcore, 17, &psnap) &&
	       psnap.mode_applied == FWK_HW_MODE_DIRECT && !psnap.wanted_asleep);

	/* Pitfall #3 (Anti-flood): 2.4 GHz wakes, 5 GHz direct sleeps -> MUST IMMEDIATELY
	 * SetIdmFence on WOE1 (wcid=19) with ZERO host TX throttle (tx_inflight_limit == 0)! */
	def->wcid.flags &= ~BIT(MT_WCID_FLAG_PS);
	sec.wcid.flags |= BIT(MT_WCID_FLAG_PS);
	assert(mt7996_zte_woe_ps_sync_event(&g_dev, def, false, sim_now_us));
	assert(mt7996_zte_woe_ps_sync_event(&g_dev, &sec, true, sim_now_us));
	advance_us(1000);
	assert(target_idm[17]);
	assert(def->wcid.tx_inflight_limit == 0);
	assert(!(def->wcid.flags & BIT(MT_WCID_FLAG_PS_HOLD)));
	assert(strcmp(mt7996_zte_woe_status(&g_dev, sta, &st_id, &st_wc), "ps") == 0);

	/* 5 GHz direct wakes -> immediately restores Direct WOE1 (wcid=19)! */
	sec.wcid.flags &= ~BIT(MT_WCID_FLAG_PS);
	assert(mt7996_zte_woe_ps_sync_event(&g_dev, &sec, false, sim_now_us));
	advance_us(5000);
	assert(!target_idm[17]);
	assert(strcmp(mt7996_zte_woe_status(&g_dev, sta, &st_id, &st_wc), "eligible") == 0);
	assert(st_id == 1 && st_wc == 19);

	/* Clean unbind uses direct_wcid=19 and clears peer slot. */
	mt7996_woe_ps_owner(&g_ctx, def, M1, 17, false);
	assert(ferro_wifi_ps_peer_snapshot(g_ctx.kcore, 17, &psnap) && !psnap.bound);

	/* Round-1 P1-3: Unbound (woe_vport == 0, woe_recheck == true) pre-admit route check:
	 * - 2.4G def sleeping + 5G sec awake (even with ps_span=0 / pair=false) ->
	 *   5G wake / sync event MUST queue woe_rekey_work!
	 * - 5G sec sleeping + 2.4G def awake -> MUST NOT spuriously queue woe_rekey_work! */
	def->woe_vport = 0;
	msta->woe_direct_id = FWK_LINK_UNSPECIFIED;
	msta->woe_direct_band = 0;
	msta->woe_direct_wcid = 0;
	msta->woe_recheck = true;
	msta->woe_mlo_pending = false;
	def->woe_ps_span = 0;
	sec.woe_ps_span = 0;
	/* Keep stas[9] aligned since mt7996_woe_mlo_recheck_prepare uses wcid_to_sta(&def->wcid). */
	stas[9].drv_priv[0] = *msta;
	stas[9].drv_priv[0].deflink.sta = &stas[9].drv_priv[0];
	stas[9].drv_priv[0].link[0] = &stas[9].drv_priv[0].deflink;
	stas[9].drv_priv[0].link[1] = &sec;
	sec.sta = &stas[9].drv_priv[0];
	g_dev.mt76.wcid[9] = &stas[9].drv_priv[0].deflink.wcid;
	def = &stas[9].drv_priv[0].deflink;
	msta = &stas[9].drv_priv[0];

	/* Subcase 1: 5G sec asleep, 2.4G def awake -> MUST NOT queue woe_rekey_work,
	 * and arms woe_recheck_after cooldown! */
	msta->woe_recheck_after = jiffies;
	def->wcid.flags &= ~BIT(MT_WCID_FLAG_PS);
	sec.wcid.flags |= BIT(MT_WCID_FLAG_PS);
	g_dev.woe_rekey_work.queued = false;
	mt7996_zte_woe_ps_sync_event(&g_dev, &sec, true, sim_now_us + 1000ULL);
	assert(!g_dev.woe_rekey_work.queued);
	assert(time_after(msta->woe_recheck_after, jiffies));
	msta->woe_recheck_after = jiffies;
	mt7996_zte_woe_ps_event(&g_dev, &sec, true);
	assert(!g_dev.woe_rekey_work.queued);

	/* Subcase 2: 2.4G def asleep, 5G sec wakes (past recheck cooldown) ->
	 * MUST immediately queue woe_rekey_work even with ps_span=0 / pair=false! */
	advance_us(1100000ULL);
	def->wcid.flags |= BIT(MT_WCID_FLAG_PS);
	sec.wcid.flags &= ~BIT(MT_WCID_FLAG_PS);
	g_dev.woe_rekey_work.queued = false;
	mt7996_zte_woe_ps_sync_event(&g_dev, &sec, false, sim_now_us + 2000ULL);
	assert(g_dev.woe_rekey_work.queued);

	mt7996_woe_ps_stop(&g_ctx.ps, 6);
	free(g_kcore_buf);
	return 0;
}
""")


if __name__ == "__main__":
    unittest.main()
