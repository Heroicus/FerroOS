# SPDX-License-Identifier: GPL-2.0-only
"""Offline checks. MT76_ARCHIVE may point to the local .tar.zst or '-' for stdin."""
import hashlib
from pathlib import Path
import subprocess
import tempfile
import unittest

HERE = Path(__file__).resolve().parent
if __package__:
    from .mt76_source import run_kcore_cargo_tests
else:
    from mt76_source import run_kcore_cargo_tests
MT76 = HERE.parents[1] / "package/kernel/mt76"
WOE = MT76 / "woe"
DRIVER = (WOE / "zte_woe.c").read_text()
PATCH = next((WOE / "patches").glob("211-*")).read_text()
ADDED = "\n".join(line[1:] for line in PATCH.splitlines() if line.startswith("+"))


def check_order(case, text, *markers):
    offset = 0
    for marker in markers:
        pos = text.find(marker, offset)
        case.assertNotEqual(pos, -1, marker)
        offset = pos + len(marker)


class WoeLifecycleTests(unittest.TestCase):
    def test_tx_only_release(self):
        core = next((WOE / "patches").glob("210-*")).read_text()
        source = DRIVER + core + ADDED
        for experiment in ("zte_woe_inject", "zte_woe_rx_off", "zte_prof",
                           "zte_woe_dbg", "MT_QFLAG_ZTE_WOE_RX", "rx_slab_"):
            self.assertNotIn(experiment, source)
        self.assertIn("mt7996_woe_op_rx_poll_complete", DRIVER)
        self.assertIn("zte_woe_tx_free_batch", DRIVER)

    def test_platform_and_token_partition(self):
        init = DRIVER.split("void mt7996_zte_woe_init(", 1)[1].split("\n}", 1)[0]
        check_order(self, init, "!is_mt7990(mdev)", 'of_machine_is_compatible("zte,g100s-17n3")',
                    'of_machine_is_compatible("zte,g100p-17n3-256m")',
                    'of_machine_is_compatible("zte,g100p-17n6")',
                    "woe_init_all(i, mt76_chip(mdev)", "token_start < 1024",
                    "token_start <= ctx->bands[0].token_end", "zte_woe_register_wifi_ops",
                    "mdev->token_size = ctx->bands[0].token_start", "fail:", "zte_woe_unregister_wifi_ops")
        self.assertNotIn("module_param(zte_woe_rx_bind", DRIVER)
        self.assertNotIn("zte_woe_bind_rx_ring(", DRIVER)

    def test_n6_paired_woe_without_tcf(self):
        if __package__:
            from .test_backend import build_sources, body
        else:
            from test_backend import build_sources, body
        with tempfile.TemporaryDirectory() as tmp:
            build_sources(Path(tmp))
            src = (Path(tmp) / "zx279133-woe.c").read_text()
        paired = src.split("w->paired_ports =", 1)[1].split(";", 1)[0]
        for board in ("zte,g100s-17n3", "zte,g100p-17n3-256m", "zte,g100p-17n6"):
            self.assertIn(board, paired)
            self.assertIn(board, (WOE / "zte_mru.c").read_text())
        selection = body(src, "static int zx133_tcf_region(")
        check_order(self, selection, '!of_property_read_bool(np, "zte,g100s-tcf")',
                    "return 0;", '!of_machine_is_compatible("zte,g100s-17n3")', "return -EINVAL;")
        self.assertNotIn("g100p-", selection)
        self.assertRegex(DRIVER, r'if \(of_machine_is_compatible\("zte,g100s-17n3"\)\) \{\s*'
                                r'int mode = zte_woe_tcf_start\(zte_tcf\);')

    def test_both_queues_before_enable(self):
        self.assertEqual(ADDED.count("mt7996_zte_woe_attach_queues("), 1)
        attach = DRIVER.split("void mt7996_zte_woe_attach_queues(", 1)[1].split("\n}", 1)[0]
        check_order(self, attach, "q[0] == q[1]", "zte_woe_set_tx_wr_ptr_addr",
                    "woe_set_phyaddr_of_wifi_tx_ring_rd", "!mt7996_woe_op_tx_sync_idx",
                    "if (woe_enable(i, 1U))", "goto fail", "fail:",
                    "mt7996_zte_woe_ser_enter", "mt7996_woe_detach(dev, true)")
        self.assertIn("mt76_queue_reset(dev, b->tx_q, true)", DRIVER)

    def test_no_token_reuse_before_dma_stop(self):
        dma = PATCH.split("--- a/mt7996/dma.c", 1)[1].split("--- a/mt7996/mac.c", 1)[0]
        check_order(self, dma, "mt7996_zte_woe_ser_enter(dev)", "mt76_clear(dev, MT_WFDMA0_GLO_CFG",
                    "mt7996_dma_disable(dev, force)", "mt7996_zte_woe_exit(dev)",
                    "mt7996_tx_token_put(dev)", "idr_init(&dev->mt76.token)")
        check_order(self, DRIVER, "void mt7996_zte_woe_ser_enter(", "woe_set_ser_mode(i, 1)",
                    "woe_get_ser_tx_ready(i)", "woe_enable(i, 0U)", "zte_woe_unregister_wifi_ops(i)",
                    "static void mt7996_woe_detach", "zte_woe_set_tx_wr_ptr_addr(i, 0)",
                    "woe_set_phyaddr_of_wifi_tx_ring_rd(i, 0)", "b->reset_ready && !probe_rollback",
                    "woe_ser_reset_tx(i)", "woe_set_ser_mode(i, 0)", "~MT_QFLAG_ZTE_WOE_TX",
                    "mdev->token_size = ctx->native_token_size", "WRITE_ONCE(mdev->woe, NULL)")
        self.assertIn("if (!mt76_zte_woe_active(mdev))", ADDED)
        self.assertIn("if (!woe)", ADDED)

    def test_l1_ser_in_place_recovery(self):
        patch272 = next((WOE / "patches").glob("272-*")).read_text()
        dma272 = patch272.split("--- a/mt7996/dma.c", 1)[1].split("--- a/mt7996/mac.c", 1)[0]
        mac272 = patch272.split("--- a/mt7996/mac.c", 1)[1]
        check_order(self, dma272, "if (!force)", "mt7996_zte_woe_ser_begin(dev)",
                    "mt7996_zte_woe_ser_enter(dev)",
                    "if (force || !mt7996_zte_woe_ser_reset(dev))",
                    "mt7996_zte_woe_exit(dev)", "mt7996_tx_token_put(dev)",
                    "idr_init(&dev->mt76.token)")
        check_order(self, mac272, "mt7996_dma_start(dev, false, false)",
                    "mt7996_zte_woe_ser_resume(dev, true)",
                    "abort:", "mt7996_zte_woe_ser_resume(dev, false)")
        check_order(self, DRIVER,
                    "static void mt7996_woe_ps_resume(", "ps->stopped = false",
                    "ferro_wifi_ps_resume_after_ser(", "mt7996_ps_reschedule(ps)",
                    "mt7996_woe_band_by_txq_any(",
                    "mt7996_woe_op_tx_sync_idx(", "mt7996_woe_band_by_txq_any(mdev->woe, q)",
                    "void mt7996_zte_woe_ser_begin(", "ctx->ser_l1_recover = true",
                    "ferro_wifi_ser_begin(", "zte_woe_ser_begin()",
                    "void mt7996_zte_woe_ser_enter(", "ferro_wifi_ser_enter_quiesce(",
                    "mt7996_woe_ps_stop(&ctx->ps, sact.ser_epoch)",
                    "b->reset_ready = false",
                    "static void mt7996_woe_detach(", "ferro_wifi_ser_rollback(",
                    "zte_woe_ser_abort()",
                    "bool mt7996_zte_woe_ser_reset(", "ferro_wifi_ser_on_tx_fenced(",
                    "zte_woe_tcf_ser_pair()",
                    "woe_ser_reset_tx(i)", "woe_set_ser_mode(i, 0)",
                    "for_each_possible_cpu(cpu)", "ferro_wifi_tx_free_batch_reset(",
                    "ferro_wifi_tx_dmad_reset(", "WRITE_ONCE(b->cpu_dmad_pending, false)",
                    "zte_woe_register_wifi_ops(i, &mt7996_zte_woe_hw_ops, b)",
                    "b->configured = true", "ferro_wifi_ser_on_rebind_done(",
                    "void mt7996_zte_woe_ser_resume(", "if (recovered)",
                    "woe_enable(i, 1U)", "ferro_wifi_ser_on_resume_done(",
                    "zte_woe_ser_commit()",
                    "mt7996_woe_ps_resume(&ctx->ps, sact.ser_epoch)",
                    "mt7996_zte_woe_exit(dev)", "mt76_queue_reset(dev, q[i], true)")
        run_kcore_cargo_tests("ferro-wifi-kcore", "ser")

    def test_station_retirement(self):
        check_order(self, DRIVER, "int mt7996_zte_woe_sta_update(", "vport = READ_ONCE(link->woe_vport)",
                    "zte_wltbl_sta_update(wcid, vport, sta->addr, valid)", "ret == -ESTALE",
                    "WRITE_ONCE(link->woe_vport, 0)", "smp_wmb();",
                    "WRITE_ONCE(msta->woe_direct_wcid, 0)", "if (ret)", "return ret;",
                    "smp_store_release(&link->woe_vport, vport)",
                    "mt7996_woe_ps_owner(")
        lifecycle = next((WOE / "patches").glob("212-*")).read_text()
        check_order(self, lifecycle, "msta_link->woe_vport && mt76_zte_woe_active",
                    "msta_link->sta_rec_reserved = true",
                    "if (new_state < old_state)", "msta->deflink.woe_vport",
                    "mt7996_zte_woe_sta_update(dev, vif, sta, false)")
        self.assertIn("mt7996_zte_woe_del_ta_aliases(ctx, sta->addr)", DRIVER)

    def test_opt_in_mld5(self):
        patch = next((WOE / 'patches').glob('212-*')).read_text()
        self.assertNotIn('--- a/mt7996/zte_woe.', patch)
        self.assertIn('static char zte_mld5_peer[18];', DRIVER)
        self.assertIn('static bool zte_mld5_direct = MT7996_MLD_TRIAL_DEFAULT;', DRIVER)
        check_order(self, DRIVER, 'static bool zte_mld5_all = MT7996_MLD_TRIAL_DEFAULT;',
                    'static bool zte_mld5_mlo = MT7996_MLD_TRIAL_DEFAULT;',
                    'static bool zte_mld2 = MT7996_MLD_TRIAL_DEFAULT;',
                    'static bool mt7996_mld5_target(', 'sta->mlo && !READ_ONCE(zte_mld5_mlo)',
                    'if (zte_mld5_all)', 'return zte_mld5_direct && !zte_mld5_peer[0]',
                    'mac_pton(', 'ether_addr_equal(addr, sta->addr)',
                    'static int mt7996_mld5_vport(', 'FWK_STA_F_TARGET_ELIGIBLE',
                    'FWK_STA_F_HW_READY', 'band = msta->deflink.wcid.phy_idx',
                    'rcu_access_pointer(dev->mt76.wcid[ls->wcid.idx])',
                    'ether_addr_equal(conf->addr, conf->bssid)',
                    'ether_addr_equal(peer->addr, sta->addr)',
                    'NL80211_BAND_5GHZ', 'FWK_STA_F_DISTINCT_LINK_ADDRS',
                    'ferro_wifi_admission_check(ctx->kcore, &snap, &adm)',
                    'mutex_unlock(&dev->mt76.mutex)', 'zte_wifi_mld_add_ps(',
                    'zte_wifi_mld5_add(', 'zte_wifi_mld_add(',
                    'return zte_mld5_direct ? ret : -EAGAIN')
        run_kcore_cargo_tests("ferro-wifi-kcore", "admission_gate")
        check_order(self, patch, 'woe_ptk_ready = !err && confirmed && cmd == SET_KEY',
                    'mt7996_zte_mld5_unpin(', 'IEEE80211_KEY_FLAG_PAIRWISE',
                    'woe_ptk_ready = false', 'mt7996_zte_woe_sta_update(dev, vif, sta, false)',
                    'if (cmd == SET_KEY && msta->deflink.woe_vport)',
                    'return -EBUSY', 'MT76_STA_EVENT_AUTHORIZE')

    def test_rekey_after_failed_withdrawal(self):
        """Execute the driver's error path and the gate before normal key handling."""
        patch = next((WOE / 'patches').glob('212-*')).read_text()
        lines = patch.split('/* A changed or withdrawn pairwise key', 1)[1].split(
            '/* The hardware does not support', 1)[0]
        guard = '\n'.join(line[1:] for line in lines.splitlines() if line.startswith('+'))
        # Execute the common withdrawal barrier, including MLO keys.
        guard = ("if (sta && vif->type == NL80211_IFTYPE_AP && "
                 "(key->flags & IEEE80211_KEY_FLAG_PAIRWISE)) {\n"
                 "struct mt7996_sta *msta = sta->drv_priv;\n" +
                 guard[guard.index("msta->deflink.woe_ptk_ready = false;"):])
        update = DRIVER.split('int mt7996_zte_woe_sta_update(', 1)[1]
        on_error = update[update.index('if (!valid && ret == -ESTALE)'):update.index('accepted:')]
        program = r'''
#include <assert.h>
#include <errno.h>
#include <stdbool.h>
#define dev_warn_ratelimited(...) ((void)0)
#define WRITE_ONCE(x,y) ((x)=(y))
#define smp_wmb() ((void)0)
#define FWK_LINK_UNSPECIFIED 15U
#define mt76_zte_woe_active(m) ((m)->active)
#define ieee80211_vif_is_mld(v) ((v)->mld)
#define IEEE80211_KEY_FLAG_PAIRWISE 1
#define SET_KEY 1
#define DISABLE_KEY 0
struct device { struct { bool active; int wq; } mt76;
    struct { bool hw_init_done:1, hw_full_reset:1, restart:1; } recovery; int reset_work; };
enum { NL80211_IFTYPE_AP=1, NL80211_IFTYPE_STATION };
struct iface { bool mld; int type, parent_vport; };
struct keyconf { int flags; };
struct sta_link { int woe_vport; bool woe_ptk_ready; };
struct mt7996_sta { struct sta_link deflink; unsigned char woe_direct_id, woe_direct_band; unsigned short woe_direct_wcid; };
struct peer { bool mlo; struct mt7996_sta *drv_priv; };
static int ret, queued;
static void queue_work(int wq, int *work) { (void)wq; (void)work; queued++; }
static int mt7996_zte_woe_sta_update(struct device *dev, struct iface *vif,
                                      struct peer *sta, bool valid) {
    struct mt7996_sta *msta = sta->drv_priv;
    struct sta_link *link = &msta->deflink;
    bool child_vport = link->woe_vport != vif->parent_vport;
    assert(!valid);
    @ON_ERROR@
    link->woe_vport = 0;
    return 0;
}
static int key_change(struct device *dev, struct iface *vif, struct peer *sta,
                      struct keyconf *key, int cmd) {
    @GUARD@
    return 0; /* Control reaches the original key logic. */
}
int main(void) {
    struct device dev = {.mt76.active=true, .recovery.hw_init_done=true};
    struct iface vif = {.mld=true,.type=NL80211_IFTYPE_AP,.parent_vport=17};
    struct keyconf key = {IEEE80211_KEY_FLAG_PAIRWISE};
    struct mt7996_sta entry = {.deflink={16, true}, .woe_direct_id=1, .woe_direct_band=1, .woe_direct_wcid=131};
    struct peer sta = {false, &entry};
    ret = -EIO;
    assert(key_change(&dev,&vif,&sta,&key,DISABLE_KEY)==0);
    assert(!entry.deflink.woe_ptk_ready && entry.deflink.woe_vport==16);
    assert(dev.recovery.restart && queued==1);
    dev.recovery.hw_full_reset=true;
    assert(key_change(&dev,&vif,&sta,&key,SET_KEY)==-EBUSY && queued==1);
    dev.recovery.hw_full_reset=false;
    ret = -ESTALE;
    assert(key_change(&dev,&vif,&sta,&key,SET_KEY)==0);
    assert(!entry.deflink.woe_vport && queued==1);
    assert(entry.woe_direct_id==FWK_LINK_UNSPECIFIED && !entry.woe_direct_band && !entry.woe_direct_wcid);
    entry.deflink = (struct sta_link){16,true};
    ret = -EIO;
    sta.mlo=true;
    assert(key_change(&dev,&vif,&sta,&key,SET_KEY)==-EBUSY);
    assert(!entry.deflink.woe_ptk_ready && queued==2);
    entry.deflink.woe_ptk_ready=true;
    sta.mlo=false;
    vif.mld=false;
    vif.type=NL80211_IFTYPE_STATION;
    assert(!key_change(&dev,&vif,&sta,&key,SET_KEY));
    assert(entry.deflink.woe_ptk_ready && queued==2);
    /* Legacy APs need the same rekey barrier as APs on MLD links. */
    vif.type=NL80211_IFTYPE_AP;
    assert(key_change(&dev,&vif,&sta,&key,SET_KEY)==-EBUSY);
    assert(!entry.deflink.woe_ptk_ready && queued==3);
    vif.parent_vport=16;
    assert(key_change(&dev,&vif,&sta,&key,SET_KEY)==-EBUSY && queued==3);
}
'''.replace('@ON_ERROR@', on_error).replace('@GUARD@', guard)
        with tempfile.TemporaryDirectory() as tmp:
            binary = Path(tmp) / 'key'
            subprocess.run(['cc', '-std=c11', '-Wall', '-Wextra', '-Werror',
                            '-x', 'c', '-', '-o', binary], input=program, text=True, check=True)
            subprocess.run([binary], check=True)

    def test_pinned_patch_stack(self):
        if __package__:
            from .mt76_source import prepare
        else:
            from mt76_source import prepare
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            prepare(base)
            self.assertIn("mt76_chip(dev) == 0x7993", (base / "mt76_connac.h").read_text())
            init = (base / "mt7996/init.c").read_text()
            check_order(self, init, "mt7996_register_phy(dev, MT_BAND1)",
                        "mt7996_zte_woe_attach_queues(dev", "mt76_register_device(&dev->mt76")
            main = (base / "mt7996/main.c").read_text()
            debug = (base / "mt7996/debugfs.c").read_text()
            check_order(self, debug, 'sta_hw=%lld sta_host=%lld', 'peer_mlo=%u valid_links=%u',
                        'link_valid=%u link_id=%u mld5_ptk_ready=%u woe_vport=%u',
                        'READ_ONCE(link->woe_ptk_ready)', 'READ_ONCE(link->woe_vport)')
            check_order(self, main, "mt7996_vif_link_set_key(", "err = mt7996_mcu_add_key(",
                        "woe_ptk_ready = !err", "static int mt7996_set_key(",
                        "woe_ptk_ready = false", "mt7996_zte_woe_sta_update(dev, vif, sta, false)",
                        "switch (key->cipher)", "mt7996_set_hw_key(hw, cmd, vif")
            check_order(self, main, "void mt7996_mac_sta_remove_link(", "msta_link->woe_vport &&",
                        "msta_link->sta_rec_reserved = true", "mt76_wcid_mask_clear(")
            dma_src = (base / "mt7996/dma.c").read_text()
            dma_reset = dma_src.split("void mt7996_dma_reset(", 1)[1].split("\n}", 1)[0]
            check_order(self, dma_reset, "if (!force)", "mt7996_zte_woe_ser_begin(dev)",
                        "mt7996_zte_woe_ser_enter(dev)", "mt7996_dma_disable(dev, force)",
                        "if (force || !mt7996_zte_woe_ser_reset(dev))",
                        "mt7996_zte_woe_exit(dev)", "mt7996_tx_token_put(dev)",
                        "idr_init(&dev->mt76.token)", "mt76_dma_reset_tx_queue")
            mac_src = (base / "mt7996/mac.c").read_text()
            mac_reset = mac_src.split("void mt7996_mac_reset_work(", 1)[1].split("\n}", 1)[0]
            check_order(self, mac_reset, "mt7996_dma_reset(dev, false)",
                        "mt7996_dma_start(dev, false, false)",
                        "mt7996_zte_woe_ser_resume(dev, true)",
                        "abort:", "mt7996_zte_woe_ser_resume(dev, false)")


if __name__ == "__main__":
    unittest.main()
