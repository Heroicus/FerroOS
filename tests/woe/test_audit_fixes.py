# SPDX-License-Identifier: GPL-2.0-only
"""Regression tests covering all verified P0/P1/P2 Wi-Fi, mac80211, hostapd, and C-Rust parity fixes."""
from pathlib import Path
import re
import subprocess
import tempfile
import unittest

if __package__:
    from . import test_ps_dispatch as psd
    from .mt76_source import LINUX_ERRNO_SHIM, ROOT, function, kcore_link_args
else:
    import test_ps_dispatch as psd
    from mt76_source import LINUX_ERRNO_SHIM, ROOT, function, kcore_link_args


WOE_C_PATH = ROOT / "package/kernel/mt76/woe/zte_woe.c"
PATCH_288 = ROOT / "package/kernel/mt76/woe/patches/288-mt7996-ferro-wifi-kcore.patch"
PATCH_290 = ROOT / "package/kernel/mt76/woe/patches/290-mt7996-woe-ps-irqsafe-txq-schedule.patch"
PATCH_294 = ROOT / "package/kernel/mt76/woe/patches/294-mt7996-mlo-5g-woe-direct-and-tx-failed-fix.patch"
PATCH_387 = ROOT / "package/kernel/mac80211/patches/subsys/387-mac80211-bypass-codel-during-driver-ps.patch"
PATCH_877 = ROOT / "package/network/services/hostapd/patches/877-mld-prefer-ready-5ghz.patch"
HOSTAPD_UC = ROOT / "package/network/config/wifi-scripts/files-ucode/usr/share/ucode/wifi/hostapd.uc"

WOE_C = WOE_C_PATH.read_text()


def compile_and_run_c(code: str, link_kcore: bool = False):
    cmd_extra = []
    ld_extra = []
    if link_kcore:
        cflags, ldflags = kcore_link_args("ferro-wifi-kcore")
        cmd_extra = list(cflags)
        ld_extra = list(ldflags)
    with tempfile.TemporaryDirectory() as tmp:
        exe = Path(tmp) / "audit_test"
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
                "-Wno-sign-compare",
                *cmd_extra,
                "-x",
                "c",
                "-",
                *(["-x", "none", *ld_extra] if ld_extra else []),
                "-o",
                str(exe),
            ],
            input=code,
            text=True,
            check=True,
        )
        subprocess.run([str(exe)], check=True, timeout=8)


class AuditRegressionTests(unittest.TestCase):
    def test_patch_hunk_counts_and_cumulative_offsets_exact(self):
        for p in (PATCH_288, PATCH_290, PATCH_294, PATCH_387, PATCH_877):
            lines = p.read_text().splitlines()
            cur_file = None
            cum_delta = 0
            i = 0
            while i < len(lines):
                if lines[i].startswith("--- "):
                    cur_file = lines[i][4:]
                    cum_delta = 0
                m = re.match(r"^@@ -(\d+)(?:,(\d+))? \+(\d+)(?:,(\d+))? @@", lines[i])
                if m:
                    os_, ol_, ns_, nl_ = int(m[1]), int(m[2] or 1), int(m[3]), int(m[4] or 1)
                    j = i + 1
                    old_c = new_c = 0
                    while j < len(lines) and not lines[j].startswith(("@@", "--- ", "+++ ", "diff --git")):
                        ch = lines[j][:1]
                        if ch == " ":
                            old_c += 1
                            new_c += 1
                        elif ch == "-":
                            old_c += 1
                        elif ch == "+":
                            new_c += 1
                        elif ch == "\\":
                            pass
                        else:
                            break
                        j += 1
                    self.assertEqual(old_c, ol_, f"{p.name} {cur_file} L{i+1} old_c")
                    self.assertEqual(new_c, nl_, f"{p.name} {cur_file} L{i+1} new_c")
                    if cur_file != "/dev/null":
                        self.assertEqual(ns_, os_ + cum_delta, f"{p.name} {cur_file} L{i+1} new_start")
                    cum_delta += new_c - old_c
                    i = j
                    continue
                i += 1

    def test_iron_rules_and_c_parity_invariants(self):
        # Iron rules preserved
        self.assertRegex(WOE_C, r"static\s+bool\s+zte_mld_partner_ps_gate;")
        self.assertRegex(WOE_C, r"static\s+bool\s+zte_mlo_tcf_doze\s*=\s*false;")
        self.assertRegex(WOE_C, r"static\s+unsigned\s+int\s+zte_mlo_5g_hold_ms\s*=\s*0U;")
        self.assertIn("WQ_MEM_RECLAIM", WOE_C)
        self.assertIn("static bool zte_oem_red;", PATCH_288.read_text())

        # Patch 290 null wcid check
        self.assertIn(
            "\n+\t(void)dev;\n+\tif (!wcid)\n+\t\treturn false;",
            PATCH_290.read_text(),
        )

        # rx_poll_complete re-reads b->cpu_dmad_pending after drain/sync
        poll_fn = function(WOE_C, "mt7996_woe_op_rx_poll_complete")
        self.assertIn("if (b->configured && READ_ONCE(b->cpu_dmad_pending))", poll_fn)
        self.assertNotIn("act.flush_cpu_dmad", poll_fn)

        # rx_start rro_bind failure clears rx.bound & unregisters callbacks before fail: detach
        rx_start = function(WOE_C, "mt7996_zte_woe_rx_start")
        bind_fail = rx_start[rx_start.index("ret = zte_woe_rx_rro_bind(") :]
        self.assertIn("zte_wifi_unregister_rx_trap_raw_cb(mt7996_zte_woe_rx_trap_raw_cb);", bind_fail)
        self.assertIn("zte_wifi_unregister_rx_trap_cb();", bind_fail)
        self.assertIn("zte_wifi_unregister_rx_recycle_cb(0);", bind_fail)
        self.assertLess(bind_fail.index("WRITE_ONCE(ctx->rx.bound, false);"), bind_fail.index("goto fail;"))

    def test_p0_p1_p2_live_ps_glue_behaviors(self):
        psd.run_live_ps_glue(r"""
static void setup_dual_mlo_peer(struct ieee80211_sta *sta, struct mt7996_sta_link *sec,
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
	struct mt7996_vif mvif = { .woe_link_gen = 1 };
	struct ieee80211_sta *sta = &stas[1];
	struct mt7996_sta *msta = sta->drv_priv;
	struct mt7996_sta_link *def = &msta->deflink;
	struct mt7996_sta_link sec = {0};
	const u8 mac2[6] = { 0x02, 0x11, 0x22, 0x33, 0x44, 0x02 };
	struct fwk_peer_debug_snap psnap;
	struct fwk_ps_global_snap gsnap;

	/* 1. MLO Blocked != asleep: withdraws WOE via SetIdmFence WITHOUT
	 *    tx_inflight_limit, ps_start, or CoDel pause; r16 also does not fence it. */
	init_live_ctx(true);
	zte_woe_r16_ps_hold = true;
	sync_live_cfg();
	setup_dual_mlo_peer(sta, &sec, &mvif, M1, 1, 2, 16);
	mvif.attlm_hold_links = BIT(0);
	ps_codel_pauses = ps_codel_resumes = 0;
	mt7996_zte_woe_ps_event(&g_dev, def, false);
	advance_us(2000);
	assert(target_idm[16]);
	assert(def->wcid.tx_inflight_limit == 0 && def->wcid.ps_start == 0);
	assert(ps_codel_pauses == 0);
	mt7996_zte_woe_ps_loss_pair(&g_dev, def, 4, 4, 4);
	assert(!(def->wcid.flags & BIT(MT_WCID_FLAG_PS_HOLD)));
	assert(def->wcid.tx_inflight_limit == 0);
	mvif.attlm_hold_links = 0;

	/* 2. Quiet-link / policy recheck (mt7996_zte_woe_ps_event(..., false)) MUST NOT
	 *    wipe woe_rx_pm or fake MCU PS_SYNC wake when firmware MCU_PS is still asleep! */
	def->wcid.flags |= BIT(MT_WCID_FLAG_PS);
	sec.wcid.flags |= BIT(MT_WCID_FLAG_PS);
	assert(mt7996_zte_woe_ps_sync_event(&g_dev, def, true, sim_now_us));
	assert(mt7996_zte_woe_ps_sync_event(&g_dev, &sec, true, sim_now_us));
	u64 mcu_ts_saved = g_ctx.ps.peers[0].mcu_ps_ts_us[0];
	assert(mcu_ts_saved != 0);
	def->woe_rx_pm = 3;
	mt7996_zte_woe_ps_event(&g_dev, def, false);
	assert(def->woe_rx_pm == 3);
	assert(g_ctx.ps.peers[0].mcu_ps_ts_us[0] == mcu_ts_saved);
	advance_us(2000);
	assert(target_idm[16]);

	/* 3. Unbind / slot-replace / reconcile / revoke / fatal-commit host-fence release
	 *    clears woe_rx_pm, PS_HOLD, tx_inflight_limit, ps_start, CoDel, and runs txq_schedule! */
	def->wcid.flags |= BIT(MT_WCID_FLAG_PS_HOLD);
	sec.woe_rx_pm = 2;
	int sched_before = txq_scheds, res_before = ps_codel_resumes;
	mt7996_woe_ps_owner(&g_ctx, def, M1, 16, false);
	assert(def->woe_rx_pm == 0 && sec.woe_rx_pm == 0);
	assert(!(def->wcid.flags & BIT(MT_WCID_FLAG_PS_HOLD)));
	assert(def->wcid.tx_inflight_limit == 0 && def->wcid.ps_start == 0);
	assert(txq_scheds > sched_before && ps_codel_resumes > res_before);

	/* Rebind with zte_mlo_ps_bypass toggled BEFORE bind: fresh config applies immediately! */
	zte_mlo_ps_bypass = true;
	def->wcid.flags &= ~BIT(MT_WCID_FLAG_PS);
	sec.wcid.flags &= ~BIT(MT_WCID_FLAG_PS);
	mt7996_woe_ps_owner(&g_ctx, def, M1, 16, true);
	assert(ferro_wifi_ps_peer_snapshot(g_ctx.kcore, 16, &psnap));
	assert(psnap.bound && psnap.mode_applied == FWK_HW_MODE_DIRECT);
	zte_mlo_ps_bypass = false;
	sync_live_cfg();

	/* Re-enter DualSleep TCF micro-doze, test fatal -EIO commit unbinds + decrements doze_active + releases host fence! */
	zte_mlo_tcf_doze = true;
	sync_live_cfg();
	mt7996_woe_ps_owner(&g_ctx, def, M1, 16, false);
	mt7996_woe_ps_owner(&g_ctx, def, M1, 16, true);
	advance_us(1000);
	def->wcid.flags |= BIT(MT_WCID_FLAG_PS);
	sec.wcid.flags |= BIT(MT_WCID_FLAG_PS);
	assert(mt7996_zte_woe_ps_sync_event(&g_dev, def, true, sim_now_us));
	assert(mt7996_zte_woe_ps_sync_event(&g_dev, &sec, true, sim_now_us));
	advance_us(5000);
	assert(target_doze[16]);
	assert(ferro_wifi_ps_global_snapshot(g_ctx.kcore, &gsnap) && gsnap.doze_active == 1);

	/* Pending non-ESTALE query error (-EIO) escalates TcfMicroDoze -> SetIdmFence;
	 * if ERAM SetIdmFence also fails with hard -EIO, doze_active drops to 0, unbinds, and releases host fence! */
	pending_response = -EIO;
	eram_response = -EIO;
	def->wcid.flags |= BIT(MT_WCID_FLAG_PS_HOLD);
	def->woe_rx_pm = 2;
	u32 err_before = g_ctx.ps.errors;
	advance_us(20000);
	assert(ferro_wifi_ps_global_snapshot(g_ctx.kcore, &gsnap) && gsnap.doze_active == 0);
	assert(ferro_wifi_ps_peer_snapshot(g_ctx.kcore, 16, &psnap) && !psnap.bound);
	assert(g_ctx.ps.errors == err_before + 1);
	assert(def->woe_rx_pm == 0 && !(def->wcid.flags & BIT(MT_WCID_FLAG_PS_HOLD)));
	assert(def->wcid.tx_inflight_limit == 0 && def->wcid.ps_start == 0);
	pending_response = 0;
	eram_response = 0;
	zte_mlo_tcf_doze = false;
	sync_live_cfg();

	/* 4. -EINPROGRESS on mt7996_woe_ps_owner unbinds stale Rust slot and releases host fence! */
	def->wcid.flags &= ~BIT(MT_WCID_FLAG_PS);
	sec.wcid.flags &= ~BIT(MT_WCID_FLAG_PS);
	mt7996_woe_ps_owner(&g_ctx, def, M1, 16, true);
	def->wcid.tx_inflight_limit = 2;
	def->wcid.ps_start = jiffies | 1UL;
	def->wcid.flags |= BIT(MT_WCID_FLAG_PS_HOLD);
	retirement_status = -EINPROGRESS;
	mt7996_woe_ps_owner(&g_ctx, def, M1, 16, true);
	retirement_status = 0;
	assert(ferro_wifi_ps_peer_snapshot(g_ctx.kcore, 16, &psnap) && !psnap.bound);
	assert(def->wcid.tx_inflight_limit == 0 && !(def->wcid.flags & BIT(MT_WCID_FLAG_PS_HOLD)));

	/* 5. Wake readiness check: offchannel blocks SetDirect & arms woe_recheck; once ready, SetDirect succeeds.
	 *    Also test -EAGAIN 5/10/20/40ms retries + 250ms exhausted wake backoff + ps_work idle skip! */
	mt7996_woe_ps_owner(&g_ctx, def, M1, 16, true);
	advance_us(1000); /* complete initial IdmFence -> Direct bind transition */
	assert(!target_idm[16]);
	int snaps_before = hw_snaps;
	/* Idle peer in Direct: ps_work skips completely without acquiring io/hw_snap! */
	g_ctx.ps.work.fn(&g_ctx.ps.work);
	assert(hw_snaps == snaps_before);

	def->wcid.flags |= BIT(MT_WCID_FLAG_PS);
	sec.wcid.flags |= BIT(MT_WCID_FLAG_PS);
	assert(mt7996_zte_woe_ps_sync_event(&g_dev, def, true, sim_now_us));
	assert(mt7996_zte_woe_ps_sync_event(&g_dev, &sec, true, sim_now_us));
	advance_us(5000);
	assert(target_idm[16]);

	/* Wake while offchannel -> blocked by wake_ready(), arms woe_recheck, keeps SetIdmFence. */
	def->wcid.flags &= ~BIT(MT_WCID_FLAG_PS);
	sec.wcid.flags &= ~BIT(MT_WCID_FLAG_PS);
	def->wcid.offchannel = true;
	msta->woe_recheck = false;
	assert(mt7996_zte_woe_ps_sync_event(&g_dev, def, false, sim_now_us));
	assert(mt7996_zte_woe_ps_sync_event(&g_dev, &sec, false, sim_now_us));
	advance_us(2000);
	assert(target_idm[16] && msta->woe_recheck);

	/* Return on-channel, then inject 5 consecutive -EAGAIN errors on SetDirect:
	 * retries 1..4 do NOT increment ps->errors; 5th (-EAGAIN exhausted) sets 250ms retry + increments errors! */
	def->wcid.offchannel = false;
	eram_response = -EAGAIN;
	err_before = g_ctx.ps.errors;
	assert(mt7996_zte_woe_ps_sync_event(&g_dev, def, false, sim_now_us));
	advance_us(74999); /* 4 attempts (0, 5ms, 15ms, 35ms) still retrying -EAGAIN */
	assert(g_ctx.ps.errors == err_before);
	advance_us(1); /* 5th attempt at t=75ms hits 250ms retry backoff */
	assert(g_ctx.ps.errors == err_before + 1);
	assert(ferro_wifi_ps_peer_snapshot(g_ctx.kcore, 16, &psnap) && psnap.bound);
	eram_response = 0;
	advance_us(255000);
	assert(!target_idm[16]);

	/* 6. Async mld_retired clears host fence immediately under ps->lock and defers
	 *    mt76_wcid_txq_schedule cleanly to ps_work under rcu_read_lock! */
	def->wcid.flags |= BIT(MT_WCID_FLAG_PS);
	sec.wcid.flags |= BIT(MT_WCID_FLAG_PS);
	assert(mt7996_zte_woe_ps_sync_event(&g_dev, def, true, sim_now_us));
	assert(mt7996_zte_woe_ps_sync_event(&g_dev, &sec, true, sim_now_us));
	advance_us(5000);
	assert(target_idm[16]);
	def->wcid.flags |= BIT(MT_WCID_FLAG_PS_HOLD);
	def->woe_rx_pm = 2;
	sched_before = txq_scheds;
	struct mt7996_woe_band band0 = { .parent = &g_ctx };
	mt7996_woe_mld_retired(&band0, def->wcid.idx, 16, lease_gen, -EIO);
	/* Immediately cleared under ps->lock without calling txq_schedule yet */
	assert(def->woe_rx_pm == 0 && !(def->wcid.flags & BIT(MT_WCID_FLAG_PS_HOLD)));
	assert(def->wcid.tx_inflight_limit == 0 && txq_scheds == sched_before);
	advance_us(1000);
	assert(txq_scheds > sched_before);

	/* 7. Independent FWK_ACT_TXQ_SCHEDULE + PS_HOLD extension race barrier test! */
	init_live_ctx(false);
	sta = &stas[2];
	msta = sta->drv_priv;
	def = &msta->deflink;
	memset(&sec, 0, sizeof(sec));
	setup_dual_mlo_peer(sta, &sec, &mvif, mac2, 2, 3, 17);
	struct mt7996_woe_ps_post post_chk = {};
	struct fwk_ps_action act_chk = {
		.vport = 17,
		.action_flags = FWK_ACT_CLEAR_PS_HOLD | FWK_ACT_TXQ_SCHEDULE,
	};
	unsigned long f;
	def->wcid.flags &= ~BIT(MT_WCID_FLAG_PS_HOLD); /* bit already 0 */
	spin_lock_irqsave(&g_ctx.ps.lock, f);
	mt7996_woe_apply_ps_action_locked(&g_ctx.ps, msta, &def->wcid, sim_now_us, &act_chk, &post_chk);
	spin_unlock_irqrestore(&g_ctx.ps.lock, f);
	assert(post_chk.sched_wcid == &def->wcid && post_chk.kick_tx_worker);

	/* PS_HOLD extension clears PS_HOLD when primary->tx_inflight_limit == 0 */
	def->wcid.flags |= BIT(MT_WCID_FLAG_PS_HOLD);
	def->wcid.tx_inflight_limit = 0;
	memset(&post_chk, 0, sizeof(post_chk));
	act_chk = (struct fwk_ps_action){
		.vport = 17,
		.ps_hold_until_us = sim_now_us + 40000ULL,
		.action_flags = FWK_ACT_ARM_PS_HOLD,
	};
	spin_lock_irqsave(&g_ctx.ps.lock, f);
	mt7996_woe_apply_ps_action_locked(&g_ctx.ps, msta, &def->wcid,
					  sim_now_us, &act_chk, &post_chk);
	spin_unlock_irqrestore(&g_ctx.ps.lock, f);
	assert(!(def->wcid.flags & BIT(MT_WCID_FLAG_PS_HOLD)));
	assert(post_chk.sched_wcid == &def->wcid);

	free(g_kcore_buf);
	return 0;
}
""")

    def test_p1_idm_epoch_no_double_counting(self):
        hw_snap_fn = function(WOE_C, "mt7996_ps_hw_snapshot")
        ring_snap_fn = function(WOE_C, "mt7996_ps_ring_snapshot")
        code = r"""
#include <assert.h>
#include <stdbool.h>
#include <stdint.h>
#include <string.h>
#include "ferro_wifi_kcore.h"

typedef uint8_t u8;
typedef uint16_t u16;
typedef uint32_t u32;
typedef uint64_t u64;
#define ZTE_WOE_MAX_PORTS 2
#define U32_MAX UINT32_MAX
#define READ_ONCE(x) (x)
#define WRITE_ONCE(x, v) ((x) = (v))
#define min_t(t, a, b) ((t)(a) < (t)(b) ? (t)(a) : (t)(b))

struct mt7996_woe_band {
	u32 woe_id;
	bool configured, enabled, cpu_dmad_pending;
};
struct mt7996_zte_woe_ctx {
	bool active, ser_in_progress;
	struct mt7996_woe_band bands[ZTE_WOE_MAX_PORTS];
};
struct mt7996_dev {
	struct { struct mt7996_zte_woe_ctx *woe; } mt76;
};

static u64 sim_enq, sim_cmp, sim_sub, sim_cons;
static void mt7996_woe_flush_pending_cpu_dmad(struct mt7996_woe_band *b) { (void)b; }
static int zte_woe_cpu_dmad_epoch(u32 id, u64 *s, u64 *c) { (void)id; *s = sim_sub; *c = sim_cons; return 0; }
static int zte_wifi_vport_punt_epoch(u8 port, u64 *enq, u64 *cmp) {
	(void)port; *enq = sim_enq; *cmp = sim_cmp; return 0;
}
static void zte_wifi_idm_q11_epoch(u64 *s, u64 *d, u32 *p) { *s = *d = *p = 0; }

""" + ring_snap_fn + "\n" + hw_snap_fn + r"""

int main(void)
{
	struct mt7996_zte_woe_ctx ctx = {
		.active = true,
		.bands = { [0] = { .woe_id = 0, .configured = true, .enabled = true } },
	};
	struct mt7996_dev dev = { .mt76.woe = &ctx };
	struct fwk_hw_epoch_snap hw = {0};
	uint8_t buf[65536];
	memset(buf, 0, sizeof(buf));
	assert(ferro_wifi_ctx_size() <= sizeof(buf));
	struct fwk_config cfg;
	ferro_wifi_config_default(&cfg);
	cfg.flags = (cfg.flags & ~FWK_CFG_MLO_PS_BYPASS) | FWK_CFG_TCF_ENABLED;
	struct ferro_wifi_ctx *kcore = (struct ferro_wifi_ctx *)buf;
	assert(ferro_wifi_ctx_init(buf, sizeof(buf), &cfg) == 0);

	const u8 mac[6] = { 0x02, 1, 2, 3, 4, 5 };
	assert(ferro_wifi_ps_bind_peer(kcore, 16, 7, 0, mac, false, 1, false, 1000));
	struct fwk_sta_snap sta = {
		.ser_epoch = ferro_wifi_ser_epoch(kcore),
		.deflink_id = 0,
		.def = { .wcid = 7, .flags = FWK_LINK_F_STA | FWK_LINK_F_MCU_PS },
	};
	struct fwk_ps_action act, cact;
	ferro_wifi_ps_on_mcu_sync(kcore, 16, false, true, 10000, 10000, &sta, &act);
	ferro_wifi_ps_tick_worker(kcore, 16, 10000, &sta, &hw, &act);
	assert(act.op == FWK_PS_OP_SET_IDM_FENCE);
	ferro_wifi_ps_commit_op(kcore, 16, FWK_PS_OP_SET_IDM_FENCE, false, 0, 10000, &cact);

	/* Wake with 10 punts in-flight (enq=100, cmp=90): target MUST be 100, NOT 110! */
	sta.def.flags &= ~FWK_LINK_F_MCU_PS;
	ferro_wifi_ps_on_mcu_sync(kcore, 16, false, false, 20000, 20000, &sta, &act);

	sim_enq = 100; sim_cmp = 90; sim_sub = 50; sim_cons = 50;
	mt7996_ps_hw_snapshot(&dev, 16, 0, false, &hw);
	assert(hw.idm_started == 90 && hw.idm_done == 90 && hw.idm_pending == 10);
	ferro_wifi_ps_tick_worker(kcore, 16, 20000, &sta, &hw, &act);
	assert(act.reason_code == FWK_REASON_WAKE_DRAIN_WAIT);

	/* Even if 5 new post-wake packets enter queue while cmp reaches 100: drain MUST complete immediately! */
	sim_enq = 105; sim_cmp = 100;
	mt7996_ps_hw_snapshot(&dev, 16, 0, false, &hw);
	ferro_wifi_ps_tick_worker(kcore, 16, 21000, &sta, &hw, &act);
	assert(act.op == FWK_PS_OP_SET_DIRECT);
	assert(act.reason_code == FWK_REASON_WAKE_DRAIN_COMPLETE);
	return 0;
}
"""
        compile_and_run_c(code, link_kcore=True)

    def test_p1_patch_387_edge_triggered_codel_and_wrap_guard(self):
        p387 = PATCH_387.read_text()
        sta_hunk = p387[p387.index("@@ -763,") : p387.index("--- a/net/mac80211/tx.c")]
        sta_fields = "\n".join(
            line[1:]
            for line in sta_hunk.splitlines()
            if line.startswith("+") and "ps_codel_" in line
        )
        pause_fn = "\n".join(
            line[1:]
            for line in p387[p387.index("@@ -7521,") :].splitlines()
            if line.startswith("+") and not line.startswith("+++") and "EXPORT_SYMBOL_GPL" not in line
        )
        dequeue_lines = []
        in_dq = False
        for line in p387.splitlines():
            if line.startswith("@@ -1458,"):
                in_dq = True
                continue
            if line.startswith("@@ -7521,"):
                break
            if in_dq and line.startswith("+"):
                dequeue_lines.append(line[1:])
        dequeue_body = "\n".join(dequeue_lines)

        code = r"""
#include <assert.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

typedef uint32_t u32;
typedef int32_t s32;
typedef u32 codel_time_t;
typedef struct { int v; } atomic_t;
#define READ_ONCE(x) (x)
#define WRITE_ONCE(x, val) ((x) = (val))
#define smp_wmb() ((void)0)
#define smp_rmb() ((void)0)
#define atomic_read(p) ((p)->v)
#define atomic_read_acquire(p) ((p)->v)
#define atomic_set_release(p, x) ((p)->v = (x))
static inline int atomic_cmpxchg(atomic_t *p, int old, int nw) {
	int cur = p->v;
	if (cur == old) p->v = nw;
	return cur;
}
#define cpu_relax() ((void)0)
#define local_irq_save(f) ((void)(f = 0))
#define local_irq_restore(f) ((void)(f))
#define container_of(p, t, m) ((t *)((char *)(p) - offsetof(t, m)))
#define msecs_to_jiffies(ms) (ms)
#define MS2TIME(ms) ((codel_time_t)(ms))
#define time_after(a, b) ((long)((b) - (a)) < 0)
#define codel_time_before_eq(a, b) ((s32)((a) - (b)) <= 0)
#define codel_time_after(a, b) ((s32)((a) - (b)) > 0)

struct sk_buff { codel_time_t ts; };
struct fq_flow { struct sk_buff *queue; };
struct codel_vars { u32 first_above_time; bool dropping; };
struct ieee80211_sta { int dummy; };
struct sta_info {
	struct ieee80211_sta sta;
""" + sta_fields + r"""
};
struct txq_info { struct { struct ieee80211_sta *sta; } txq; };

static u32 sim_time, sim_jiffies;
static codel_time_t codel_get_time(void) { return sim_time; }
#define jiffies sim_jiffies
static struct sk_buff *skb_peek(struct sk_buff **q) { return *q; }
static codel_time_t codel_skb_time_func(struct sk_buff *s) { return s->ts; }
static struct sk_buff *fq_flow_dequeue(void *fq, struct fq_flow *flow) { (void)fq; return flow->queue; }
static struct sk_buff *codel_dequeue(void *txqi, void *bl, void *cp, struct codel_vars *cv, ...) { (void)txqi; (void)bl; (void)cp; (void)cv; return NULL; }

""" + pause_fn + r"""

static struct sk_buff *run_dequeue(struct txq_info *txqi, void *fq, struct fq_flow *flow,
				   struct codel_vars *cvars, void *cparams)
{
""" + dequeue_body + r"""
	return codel_dequeue(txqi, fq, cparams, cvars);
}

int main(void)
{
	struct sta_info sinfo = {0};
	struct txq_info txqi = { .txq.sta = &sinfo.sta };
	struct codel_vars cv = { .first_above_time = 123, .dropping = true };
	struct sk_buff skb = {0};
	struct fq_flow flow = { .queue = &skb };
	int fq = 0, cparams = 0;

	/* Repeated pause(false) when already unpaused is a NO-OP */
	sim_time = 50; sim_jiffies = 50;
	ieee80211_sta_ps_codel_pause(&sinfo.sta, false);
	assert(!sinfo.ps_codel_wake_valid && sinfo.ps_codel_wake_time == 0);

	/* True -> false wake edge sets 500ms exemption window */
	ieee80211_sta_ps_codel_pause(&sinfo.sta, true);
	assert(sinfo.ps_codel_state.v == 1 && !sinfo.ps_codel_wake_valid);
	sim_time = 1000; sim_jiffies = 1000;
	ieee80211_sta_ps_codel_pause(&sinfo.sta, false);
	assert(sinfo.ps_codel_state.v == 0 && sinfo.ps_codel_wake_valid && sinfo.ps_codel_wake_time == 1000);

	/* Repeated pause(false) at t=1400ms (2.4G DTIM chatter) MUST NOT extend 500ms window! */
	sim_time = 1400; sim_jiffies = 1400;
	ieee80211_sta_ps_codel_pause(&sinfo.sta, false);
	assert(sinfo.ps_codel_wake_time == 1000 && sinfo.ps_codel_wake_jiffies == 1000);

	/* Pre-wake buffered frame within 5000ms exempted */
	skb.ts = 980;
	assert(run_dequeue(&txqi, &fq, &flow, &cv, &cparams) == &skb);

	/* 36.6-minute modular wrap frame (> 5000ms ago) REJECTED by lower bound check! */
	skb.ts = (codel_time_t)(1000U - 6000U);
	assert(run_dequeue(&txqi, &fq, &flow, &cv, &cparams) == NULL);

	/* Past 500ms window relative to original wake (t=1501 > 1000+500) expires cleanly */
	sim_time = 1501; sim_jiffies = 1501;
	skb.ts = 980;
	assert(run_dequeue(&txqi, &fq, &flow, &cv, &cparams) == NULL);
	assert(!sinfo.ps_codel_wake_valid);
	return 0;
}
"""
        self.assertIn("atomic_t ps_codel_state", sta_fields)
        self.assertIn("codel_time_after(", dequeue_body)
        compile_and_run_c(code)

    def test_p1_patch_877_350ms_grace_window(self):
        p877 = PATCH_877.read_text()
        state_struct = re.search(r"struct mlo_probe_state \{\n((?:\+[^\n]+\n)+)\+?\};", p877).group(1)
        state_def = "struct mlo_probe_state {\n" + "\n".join(l[1:] for l in state_struct.splitlines()) + "\n};"
        beacon_fn = "\n".join(
            l[1:] for l in p877[p877.index("+static bool mlo_defer_probe(") : p877.index(" static bool parse_ml_probe_req")].splitlines()
            if l.startswith("+")
        )
        code = r"""
#include <assert.h>
#include <stdbool.h>
#include <stdint.h>
#include <string.h>
#define ETH_ALEN 6
typedef uint8_t u8;
typedef uint32_t u32;
struct os_reltime { long sec; long usec; };
""" + state_def + r"""
struct hostapd_conf { bool mld_ap, mlo_prefer_5ghz; };
struct hostapd_iface { int freq; };
struct hostapd_data { struct hostapd_conf *conf; struct hostapd_iface *iface; int mld; bool disabled; u8 own_addr[6]; struct mlo_probe_state mlo_probe; };
struct ieee80211_mgmt { u8 da[6], sa[6], bssid[6]; };
struct ieee802_11_elems { const u8 *probe_req_mle; const u8 *eht_capabilities; int eht_capabilities_len; const u8 *he_capabilities; int he_capabilities_len; const u8 *vht_capabilities; };
#define ARRAY_SIZE(a) (sizeof(a) / sizeof((a)[0]))
#define IEEE80211_EHT_CAPAB_MIN_LEN 1
#define IEEE80211_HE_CAPAB_MIN_LEN 1
#define is_24ghz_freq(f) ((f) < 3000)
#define is_broadcast_ether_addr(a) ((a)[0] == 0xff)
#define is_multicast_ether_addr(a) ((a)[0] & 1)
#define is_zero_ether_addr(a) ((a)[0] == 0 && (a)[1] == 0)
#define ether_addr_equal(a, b) (memcmp((a), (b), 6) == 0)
#define os_memcpy memcpy
#define ap_get_sta(h, a) ((void *)0)
#define mlo_5ghz_available(h) true
static struct os_reltime sim_now;
static int os_get_reltime(struct os_reltime *t) { *t = sim_now; return 0; }
static int os_reltime_before(const struct os_reltime *a, const struct os_reltime *b) {
	return a->sec < b->sec || (a->sec == b->sec && a->usec < b->usec);
}
static void os_reltime_sub(const struct os_reltime *a, const struct os_reltime *b, struct os_reltime *res) {
	res->sec = a->sec - b->sec;
	res->usec = a->usec - b->usec;
	if (res->usec < 0) { res->sec--; res->usec += 1000000; }
}
""" + beacon_fn + r"""
int main(void)
{
	struct hostapd_conf conf = { .mld_ap = true, .mlo_prefer_5ghz = true };
	struct hostapd_iface iface = { .freq = 2412 };
	struct hostapd_data hapd = { .conf = &conf, .iface = &iface, .mld = 1 };
	struct ieee80211_mgmt mgmt = {
		.da = { 0xff, 0xff, 0xff, 0xff, 0xff, 0xff },
		.bssid = { 0xff, 0xff, 0xff, 0xff, 0xff, 0xff },
		.sa = { 0x02, 0xaa, 0xbb, 0xcc, 0xdd, 0x11 },
	};
	struct ieee802_11_elems elems = { .vht_capabilities = (const u8 *)"x" };

	/* Initial broadcast probe -> deferred */
	sim_now = (struct os_reltime){ 10, 0 };
	assert(mlo_defer_probe(&hapd, &mgmt, &elems, -50, false) == true);
	assert(hapd.mlo_probe.steered == 1 && hapd.mlo_probe.fallback_admit == 0);

	/* 15 ms, 150 ms, and 350 ms retries MUST remain suppressed (dual-probe defense!) */
	sim_now = (struct os_reltime){ 10, 15000 };
	assert(mlo_defer_probe(&hapd, &mgmt, &elems, -50, false) == true);
	sim_now = (struct os_reltime){ 10, 150000 };
	assert(mlo_defer_probe(&hapd, &mgmt, &elems, -50, false) == true);
	sim_now = (struct os_reltime){ 10, 350000 };
	assert(mlo_defer_probe(&hapd, &mgmt, &elems, -50, false) == true);
	assert(hapd.mlo_probe.fallback_admit == 0);

	/* Past 350 ms (351 ms) -> admitted via fallback_admit! */
	sim_now = (struct os_reltime){ 10, 351000 };
	assert(mlo_defer_probe(&hapd, &mgmt, &elems, -50, false) == false);
	assert(hapd.mlo_probe.fallback_admit == 1);
	return 0;
}
"""
        compile_and_run_c(code)

    def test_p1_patch_288_mac_fill_rx_caller_handle_gating(self):
        p288 = PATCH_288.read_text()
        mac_hunk1 = p288[p288.index("@@ -682,") : p288.index("@@ -1276,")]
        added_body = "\n".join(
            l[1:] for l in mac_hunk1.splitlines()
            if (l.startswith("+") or l.startswith(" ")) and not l.startswith("@@")
        )
        self.assertIn("READ_ONCE(link->woe_rx_pm) != pm || pm == 3 ||", added_body)
        self.assertIn("ps_hold", added_body)
        # Ensure woe_rx_pm, ps_update, and ps_hold_clear ONLY run when mt7996_zte_woe_rx_pm_event() returns true.
        code = r"""
#include <assert.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
typedef uint8_t u8;
#define READ_ONCE(x) (x)
#define WRITE_ONCE(x, v) ((x) = (v))
#define MT_WCID_FLAG_PS_HOLD 1
#define test_bit(b, p) (((*(p)) & (1UL << (b))) != 0)
#define ieee80211_is_data(f) (true)
#define ieee80211_has_pm(f) (((f) & 1) != 0)
#define ieee80211_is_nullfunc(f) (((f) & 2) != 0)
#define ieee80211_is_qos_nullfunc(f) (false)
#define container_of(p, t, m) ((t *)((char *)(p) - offsetof(t, m)))
#define mt76_wcid_primary(w) (w)
#define ktime_get_ns() 1000000ULL
struct mt76_wcid { unsigned long flags; bool link_valid; };
struct mt7996_sta { int dummy; };
struct mt7996_sta_link { struct mt76_wcid wcid; struct mt7996_sta *sta; uint8_t woe_rx_pm; struct { int flowid_mask, btwt_mask; } twt; };
struct ieee80211_sta { bool mlo; uint16_t valid_links; };
struct mt7996_dev { int mt76; };
static struct ieee80211_sta *g_mock_sta;
#define wcid_to_sta(w) ((void)(w), g_mock_sta)
static int ps_updates, ps_hold_clears, rx_pm_calls;
static bool mock_caller_handle;
static bool mt7996_zte_woe_rx_pm_event(struct mt7996_dev *d, struct mt7996_sta_link *l, uint8_t pm, uint64_t ts) {
	(void)d; (void)l; (void)pm; (void)ts; rx_pm_calls++; return mock_caller_handle;
}
static void mt7996_mac_sta_ps_update(struct mt7996_dev *d, struct mt7996_sta *s) { (void)d; (void)s; ps_updates++; }
static void mt76_wcid_ps_hold_clear(int *m, struct mt76_wcid *w) { (void)m; (void)w; ps_hold_clears++; }

static void run_fill_rx(struct mt7996_dev *dev, struct mt7996_sta_link *link, struct ieee80211_sta *sta_in, int fc)
{
	struct { struct mt76_wcid *wcid; } st = { &link->wcid }, *status = &st;
	g_mock_sta = sta_in;
	if (
""" + added_body + r"""
}
int main(void)
{
	struct mt7996_dev dev = {0};
	struct mt7996_sta msta = {0};
	struct ieee80211_sta sta = {0};
	struct mt7996_sta_link link = { .sta = &msta, .woe_rx_pm = 3 };

	/* WOE-owned (caller_handle = false): */
	mock_caller_handle = false;
	run_fill_rx(&dev, &link, &sta, 3 /* null + PM=1 -> pm=3 */);
	assert(rx_pm_calls == 1 && ps_updates == 0 && ps_hold_clears == 0);

	/* pm=1 with PS_HOLD active enters rx_pm_event even if woe_rx_pm==1, and NEVER clobbers unlocked! */
	link.woe_rx_pm = 1;
	link.wcid.flags = 1UL << MT_WCID_FLAG_PS_HOLD;
	run_fill_rx(&dev, &link, &sta, 0 /* data PM=0 -> pm=1 */);
	assert(rx_pm_calls == 2 && ps_updates == 0 && ps_hold_clears == 0);

	/* Non-WOE fallback (caller_handle = true): executes both updates! */
	mock_caller_handle = true;
	link.woe_rx_pm = 2;
	run_fill_rx(&dev, &link, &sta, 0);
	assert(rx_pm_calls == 3 && link.woe_rx_pm == 1 && ps_updates == 1 && ps_hold_clears == 1);
	return 0;
}
"""
        compile_and_run_c(code)

    def test_p1_hostapd_uc_country_preservation_and_option_dedup(self):
        uc = HOSTAPD_UC.read_text()
        self.assertIn("function resolve_country_code(config)", uc)
        fn = uc[uc.index("function resolve_country_code(config)") : uc.index("function device_cell_density_append")]
        self.assertIn("config.country_code ??= config.country;", fn)
        self.assertLess(fn.index("if (config.country_code)\n\t\treturn;"), fn.index("global.ubus.call"))
        self.assertIn("config.country_code = country;\n\t\treturn;", fn)
        self.assertIn("resolve_country_code(config);", fn)
        self.assertIn("if (!exists(config, 'country_code') || !config.country_code)", fn)

        # Structured hostapd_options dedup stripping (MUST be POSIX ERE — ucode uses regcomp REG_EXTENDED, no `(?:...)`)
        self.assertRegex(
            uc,
            r"HOSTAPD_STRIP_STRUCTURED_OPT\s*=\s*/\^\(he_mu_beamformer\|eht_mu_beamformer\|eht_oper_chwidth\)\[ \\t\]\*=/;",
        )
        self.assertNotIn("(?:", uc, "ucode regexes use POSIX ERE and reject PCRE (?:...) with REG_BADRPT")
        self.assertIn("if (match(trimmed, HOSTAPD_STRIP_STRUCTURED_OPT))\n\t\t\t\t\tcontinue;", uc)
        # Verify exact regex behavior in Python as well
        rx = re.compile(r"^(he_mu_beamformer|eht_mu_beamformer|eht_oper_chwidth)[ \t]*=")
        for match_opt in ("he_mu_beamformer=1", "eht_mu_beamformer = 0", "eht_oper_chwidth=2"):
            self.assertRegex(match_opt, rx)
        self.assertNotRegex("bss_load_update_period=50", rx)


if __name__ == "__main__":
    unittest.main()
