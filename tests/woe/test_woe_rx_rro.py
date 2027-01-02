# SPDX-License-Identifier: GPL-2.0-only
"""Offline verification for MT7993 HW RRO 3.1 unified rxdmad_c WOE RX (D-16c).

Validates both structural invariants (patch 274, ABI alignment, EAPOL 0x888e
blacklist, 64B cacheline headroom isolation, SER/rmmod ordering, control-plane
closure) and compiled C runtime behavior of the real zte_woe.c / mcu.c code.
"""
from pathlib import Path
import re
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[2]
MT76 = ROOT / "package/kernel/mt76"
WOE_DIR = MT76 / "woe"
WOE_C = WOE_DIR / "zte_woe.c"
WOE_H = WOE_DIR / "zte_woe.h"
PATCH_274 = WOE_DIR / "patches/274-mt7996-oem-mt7993-woe-rx-npu.patch"


def extract_c_func(src: str, signature_prefix: str) -> str:
    pos = 0
    while True:
        pos = src.index(signature_prefix, pos)
        close = src.index(")", pos)
        after = src[close + 1:close + 8].lstrip()
        if after.startswith("{"):
            break
        pos = close + 1
    end = src.index("\n}\n", pos) + 3
    return src[pos:end]


def extract_added_code(patch_text: str, filename: str) -> str:
    header = f"+++ b/{filename}\n"
    start = patch_text.index(header) + len(header)
    next_file = patch_text.find("\n--- a/", start)
    chunk = patch_text[start:] if next_file == -1 else patch_text[start:next_file]
    lines = []
    for line in chunk.splitlines():
        if line.startswith("+++") or line.startswith("---") or line.startswith("@@"):
            continue
        if line.startswith("+"):
            lines.append(line[1:])
        elif line.startswith(" "):
            lines.append(line[1:])
    return "\n".join(lines) + "\n"


if __package__:
    from .mt76_source import LINUX_ERRNO_SHIM, kcore_link_args, prepare
else:
    from mt76_source import LINUX_ERRNO_SHIM, kcore_link_args, prepare

class WoeRxRroTests(unittest.TestCase):
    def setUp(self):
        self.woe_c = WOE_C.read_text()
        self.woe_h = WOE_H.read_text()
        self.patch_274 = PATCH_274.read_text()

    def test_frozen_c_abi_and_module_param(self):
        # Module parameter zte_woe_rx (bool, 0644, default true) for A/B switch.
        self.assertRegex(self.woe_c, r"static\s+bool\s+zte_woe_rx\s*=\s*true;")
        self.assertRegex(self.woe_c, r"module_param\(zte_woe_rx,\s*bool,\s*0644\);")

        # Exact frozen C ABI symbols required by Phase 2 contract.
        required_symbols = [
            "zte_woe_rx_rro_bind(",
            "zte_woe_rx_rro_unbind(",
            "zte_woe_rx_rro_ser_part1(",
            "zte_woe_rx_rro_ser_drain_idm(",
            "zte_woe_rx_rro_ser_part2(",
            "zte_wltbl_sta_ta_alias_add(",
            "zte_wltbl_sta_ta_alias_del(",
            "zte_wifi_sta_get_hw_stats(",
            "zte_wifi_sta_is_hw_active(",
            "woe_set_rx_wr_index(",
            "zte_wifi_register_rx_trap_cb(",
            "zte_wifi_unregister_rx_trap_cb(",
            "zte_wifi_register_rx_recycle_cb(",
            "zte_wifi_unregister_rx_recycle_cb(",
        ]
        for sym in required_symbols:
            self.assertIn(sym, self.woe_c, f"Missing frozen ABI call: {sym}")

        # zte_woe.h declares both #ifdef CONFIG_MT7996_ZTE_WOE and #else stubs.
        exported_helpers = [
            "mt7996_zte_woe_rx_use_emi",
            "mt7996_zte_woe_rx_enabled",
            "mt7996_zte_woe_rx_start",
            "mt7996_zte_woe_rxdmad_c_poll",
            "mt7996_zte_woe_rx_ser_drain",
            "mt7996_zte_woe_rx_ser_part2",
            "mt7996_zte_woe_rx_cleanup",
            "mt7996_zte_woe_sta_ta_clear",
            "mt7996_zte_woe_sta_ta_sync",
            "mt7996_zte_woe_sta_hw_active",
            "mt7996_zte_woe_sta_get_hw_stats",
            "mt7996_zte_woe_rx_debugfs_show",
        ]
        ifdef_part, else_part = self.woe_h.split("#else", 1)
        for fn in exported_helpers:
            self.assertIn(fn, ifdef_part, f"Missing declaration for {fn}")
            self.assertIn(fn, else_part, f"Missing !CONFIG_MT7996_ZTE_WOE stub for {fn}")

        # Dependency gate: zte_woe_rx + MT76_HWRRO_V3_1 + is_mt7990 + mdev->woe.
        use_emi = extract_c_func(self.woe_c, "bool mt7996_zte_woe_rx_use_emi(")
        self.assertIn("ctx->rx.requested = READ_ONCE(zte_woe_rx)", self.woe_c)
        for token in ("ctx->rx.requested", "MT76_HWRRO_V3_1", "is_mt7990",
                      "READ_ONCE(mdev->woe)", "ctx->rx.failed"):
            self.assertIn(token, use_emi)

    def test_headroom_cacheline_isolation_and_emi_layout(self):
        # 16B tag in independent 64B cacheline (buf+0), SDP0 at buf+64.
        self.assertIn("#define MT76_ZTE_WOE_RX_TAG_MAGIC\t0x574f4552U", self.patch_274)
        self.assertIn("BUILD_BUG_ON(sizeof(*tag) != 16);", self.patch_274)
        self.assertIn("BUILD_BUG_ON(sizeof(*tag) > L1_CACHE_BYTES);", self.patch_274)
        self.assertIn("upper_32_bits(qbuf.addr)", self.patch_274)

        # dma_sync_single_for_cpu length fixed to SKB_WITH_OVERHEAD - buf_offset
        # in dma.c (host/fallback), and zte_woe.c passes SKB_WITH_OVERHEAD + buf_offset
        # into ferro_wifi_rro_trap_push_segment() for exact length validation.
        self.assertIn("SKB_WITH_OVERHEAD(q->buf_size) - q->buf_offset", self.patch_274)
        trap_dmad = extract_c_func(self.woe_c, "static void mt7996_zte_woe_rx_trap_dmad(")
        self.assertIn("ferro_wifi_rro_trap_push_segment(ctx->kcore, qid, parsed.sdl0,", trap_dmad)
        self.assertIn("SKB_WITH_OVERHEAD(q->buf_size),", trap_dmad)
        self.assertIn("q->buf_offset, &dec);", trap_dmad)
        # Host fallback rx_check passes data + q->buf_offset.
        self.assertIn("dev->drv->rx_check(dev, data + q->buf_offset, len)", self.patch_274)

        # RRO_BAND0, RRO_BAND1, and RRO_RXDMAD_C all configure 64B offset + size.
        self.assertIn("q_rx[MT_RXQ_RRO_BAND0].buf_offset = L1_CACHE_BYTES;", self.patch_274)
        self.assertIn("q_rx[MT_RXQ_RRO_BAND1].buf_offset = L1_CACHE_BYTES;", self.patch_274)
        self.assertIn("q_rx[MT_RXQ_RRO_RXDMAD_C].buf_offset = L1_CACHE_BYTES;", self.patch_274)

        # EMI 0xa6f0/0xa6f4 + 0xa604 |= 0x4c gated on mt7996_zte_woe_rx_use_emi(dev).
        self.assertIn("(!is_mt7990(&dev->mt76) ||\n+\t\t\t     mt7996_zte_woe_rx_use_emi(dev))",
                      self.patch_274)
        self.assertIn("MT_RRO_RX_RING_AP_CIDX_ADDR", self.patch_274)
        self.assertIn("MT_RRO_RX_RING_AP_DIDX_ADDR", self.patch_274)
        self.assertIn("MT_RRO_3_1_GLOBAL_CONFIG_RXDMAD_SEL", self.patch_274)
        self.assertIn("MT_RRO_3_1_GLOBAL_CONFIG_RX_DIDX_WR_EN", self.patch_274)
        self.assertIn("MT_RRO_3_1_GLOBAL_CONFIG_RX_CIDX_RD_EN", self.patch_274)

    def test_ser_and_rmmod_strict_ordering(self):
        # L1 SER enter calls part1 STRICTLY BEFORE woe_enable(i, 0U) (P0/P1 #2).
        ser_enter = extract_c_func(self.woe_c, "void mt7996_zte_woe_ser_enter(")
        ser_enter_code = re.sub(r"/\*.*?\*/", "", ser_enter, flags=re.S)
        self.assertLess(
            ser_enter_code.index("zte_woe_rx_rro_ser_part1(0)"),
            ser_enter_code.index("woe_enable(i, 0U)"),
        )
        # L1 SER resume fail path also calls part1 strictly before woe_enable(i, 0U).
        ser_resume = extract_c_func(self.woe_c, "void mt7996_zte_woe_ser_resume(")
        ser_resume_fail = ser_resume[ser_resume.index("/* Deterministic rollback to native TX */"):]
        self.assertLess(
            ser_resume_fail.index("zte_woe_rx_rro_ser_part1(0)"),
            ser_resume_fail.index("woe_enable(i, 0U)"),
        )

        # P1 #3: rx_start strips stale MT_QFLAG_EMI_EN and reverts 0xa604 on !use_emi fallback.
        rx_start = extract_c_func(self.woe_c, "bool mt7996_zte_woe_rx_start(")
        early_fallback = rx_start[:rx_start.index("!q->ndesc")]
        self.assertIn("q->flags & MT_QFLAG_EMI_EN", early_fallback)
        self.assertIn("q->flags &= ~MT_QFLAG_EMI_EN;", early_fallback)
        self.assertIn("q->emi_cpu_idx = NULL;", early_fallback)
        self.assertIn("mt7996_rro_hw_init(dev);", early_fallback)
        self.assertIn("mt76_queue_reset(dev, q, true);", early_fallback)

        # P2b: reconcile clears driver-side MLO TA aliases when retiring stale vport.
        reconcile = extract_c_func(self.woe_c, "void mt7996_zte_woe_reconcile(")
        self.assertIn("mt7996_zte_woe_del_ta_aliases(ctx, sta->addr);", reconcile)

        # Upstream failure branches go straight to abort, never to DMA start.
        ser = next((WOE_DIR / "patches").glob("272-*")).read_text()
        self.assertLess(ser.index("mt7996_zte_woe_ser_resume(dev, false)"),
                        ser.index("mt7996_mac_reset_l1_abort(dev)"))

        quiesce = extract_c_func(self.woe_c, "void mt7996_zte_woe_quiesce(")
        self.assertIn("mt7996_zte_woe_ser_enter(dev);", quiesce)

        # mt7996_dma_cleanup order: dma_disable -> rx_cleanup -> rro_msdu_page_map_free
        # strictly BEFORE mt76_dma_cleanup (page_pool_destroy).
        dma_added = extract_added_code(self.patch_274, "mt7996/dma.c")
        cleanup_start = dma_added.index("void mt7996_dma_cleanup(")
        cleanup = dma_added[cleanup_start:]
        i_disable = cleanup.index("mt7996_dma_disable(dev, true);")
        i_rx_clean = cleanup.index("mt7996_zte_woe_rx_cleanup(dev);")
        i_rro_free = cleanup.index("mt7996_rro_msdu_page_map_free(dev);")
        i_dma_clean = cleanup.index("mt76_dma_cleanup(&dev->mt76);")
        self.assertLess(i_disable, i_rx_clean)
        self.assertLess(i_rx_clean, i_rro_free)
        self.assertLess(i_rro_free, i_dma_clean)

        # rx_cleanup calls ser_drain_idm before detaching/unbinding.
        rx_cleanup = extract_c_func(self.woe_c, "void mt7996_zte_woe_rx_cleanup(")
        self.assertLess(
            rx_cleanup.index("zte_woe_rx_rro_ser_drain_idm(0)"),
            rx_cleanup.index("mt7996_zte_woe_rx_detach_hw(dev, true)"),
        )

        # Detach sequence: disable flag -> rro_unbind -> unregister trap -> unregister recycle
        # -> drop_trap_head -> flush_amsdu -> clear bound (STRICTLY after synchronize_rcu),
        # and on permanent detach also flush all MLO TA aliases (P0 #1 part 4).
        detach = extract_c_func(self.woe_c, "static void mt7996_zte_woe_rx_detach_hw(")
        self.assertLess(
            detach.index("WRITE_ONCE(ctx->rx.enabled, false)"),
            detach.index("zte_woe_rx_rro_unbind(0)"),
        )
        self.assertLess(
            detach.index("zte_woe_rx_rro_unbind(0)"),
            detach.index("zte_wifi_unregister_rx_trap_cb()"),
        )
        self.assertLess(
            detach.index("zte_wifi_unregister_rx_trap_cb()"),
            detach.index("zte_wifi_unregister_rx_recycle_cb(0)"),
        )
        self.assertLess(
            detach.index("zte_wifi_unregister_rx_recycle_cb(0)"),
            detach.index("mt7996_zte_woe_rx_flush_amsdu(dev)"),
        )
        self.assertLess(
            detach.index("mt7996_zte_woe_rx_flush_amsdu(dev)"),
            detach.index("WRITE_ONCE(ctx->rx.bound, false)"),
        )
        self.assertIn("mt7996_zte_woe_del_ta_aliases(ctx, NULL);", detach)

        # rx_start sets bound=true BEFORE registering trap_cb so rxdmad_c_poll never
        # enters mt76_dma_rx_poll concurrently with an active trap_cb.
        self.assertLess(
            rx_start.index("WRITE_ONCE(ctx->rx.bound, true)"),
            rx_start.index("zte_wifi_register_rx_trap_cb("),
        )
        # rx_ser_drain flushes pending phy->rx_amsdu[MT_RXQ_RRO_RXDMAD_C].
        ser_drain = extract_c_func(self.woe_c, "void mt7996_zte_woe_rx_ser_drain(")
        self.assertIn("mt7996_zte_woe_rx_flush_amsdu(dev);", ser_drain)

        # The RX rate cache is serialized; A-MSDU, queue sizing,
        # TA aliases and AP MLD beacon refresh stay connected.
        self.assertIn("spin_lock_bh(&dev->mt76.rx_lock);", self.patch_274)
        self.assertIn("spin_unlock_bh(&dev->mt76.rx_lock);", self.patch_274)
        # 8ff5a5a1 polls firmware via MCU, not the old shared WTBL window.
        self.assertNotIn("wtbl_lock", self.patch_274)
        self.assertIn("mt76_wcid_add_poll(&dev->mt76, wcid);", self.patch_274)
        self.assertIn("pp_params.pool_size = 2048;", self.patch_274)
        self.assertIn("case MT_RXQ_RRO_BAND0:", self.patch_274)
        self.assertIn("case MT_RXQ_RRO_BAND1:", self.patch_274)
        self.assertIn("case MT_RXQ_RRO_BAND2:", self.patch_274)
        self.assertIn("status->amsdu = false;", self.patch_274)
        self.assertIn("status->first_amsdu = false;", self.patch_274)
        self.assertIn("status->last_amsdu = false;", self.patch_274)
        self.assertIn("mt7996_zte_woe_sta_ta_sync(dev, sta);", self.patch_274)
        self.assertIn("mvif->woe_beacon_gen = mvif->woe_link_gen;", self.patch_274)
        self.assertIn("spin_lock_init(&ctx->rx.deliver_lock);", self.woe_c)
        self.assertIn("mt76_rx_poll_complete(mdev, MT_RXQ_RRO_RXDMAD_C, info->napi);",
                      self.woe_c)

        # Control plane: MLD/MLO link_sta_statistics + sta_statistics + jiffies?:1UL + debugfs woe_rx.
        self.assertIn("mt7996_zte_woe_sta_ta_clear(dev, sta);", self.patch_274)
        self.assertIn("NL80211_STA_INFO_INACTIVE_TIME", self.patch_274)
        self.assertIn("NL80211_STA_INFO_RX_BITRATE", self.patch_274)
        self.assertIn("NL80211_STA_INFO_RX_BYTES64", self.patch_274)
        self.assertIn("NL80211_STA_INFO_SIGNAL", self.patch_274)
        self.assertIn("u16 valid_links = READ_ONCE(sta->valid_links);", self.patch_274)
        self.assertIn("if (valid_links && !(valid_links & BIT(link_id)))", self.patch_274)
        self.assertIn("if (!valid_links) {", self.patch_274)
        self.assertIn("WRITE_ONCE(wcid->last_active, jiffies ?: 1UL);", self.patch_274)
        self.assertIn("mt7996_mcu_queue_rx_sta_poll(dev, wcid);", self.patch_274)
        self.assertIn('debugfs_create_file("woe_rx", 0400', self.patch_274)

    def test_patch_stack_zero_fuzz_and_eapol_blacklist(self):
        with tempfile.TemporaryDirectory() as tmp:
            work = Path(tmp)
            prepare(work)

            # Verify EAPOL 0x888e (ETH_P_PAE) is in HW HDR_TRANS blacklist.
            mcu_c = (work / "mt7996/mcu.c").read_text()
            hdr_fn = extract_c_func(mcu_c, "int mt7996_mcu_set_hdr_trans(")
            self.assertIn("UNI_HDR_TRANS_BLACKLIST", hdr_fn)
            self.assertIn("ETH_P_PAE", hdr_fn)
            self.assertIn("req_blacklist->enable = 1;", hdr_fn)

            # Verify full L1 SER order in patched mt7996/dma.c.
            dma_c = (work / "mt7996/dma.c").read_text()
            reset_fn = extract_c_func(dma_c, "void mt7996_dma_reset(")
            ser_steps = [
                "mt7996_zte_woe_ser_begin(dev);",
                "mt7996_zte_woe_ser_enter(dev);",
                "mt76_clear(dev, MT_WFDMA0_GLO_CFG,",
                "mt7996_zte_woe_rx_ser_drain(dev, force);",
                "mt7996_rro_msdu_page_map_free(dev);",
                "mt7996_dma_disable(dev, force);",
                "mt7996_zte_woe_ser_reset(dev)",
                "mt7996_rro_hw_init(dev);",
                "mt76_queue_rx_reset(dev, i);",
                "mt7996_zte_woe_rx_ser_part2(dev);",
                "mt7996_dma_enable(dev, !force);",
            ]
            last_pos = -1
            for step in ser_steps:
                pos = reset_fn.index(step)
                self.assertGreater(pos, last_pos, f"SER order violated at: {step}")
                last_pos = pos

            # Verify rmmod order in patched mt7996/init.c: unregister -> shared stop -> WOE drain -> DMA cleanup.
            init_c = (work / "mt7996/init.c").read_text()
            unreg_fn = extract_c_func(init_c, "void mt7996_unregister_device(")
            self.assertLess(unreg_fn.index("mt76_unregister_device(&dev->mt76);"),
                            unreg_fn.index("mt7996_stop_hardware(dev, false);"))
            stop = extract_c_func(init_c, "static void mt7996_stop_hardware(")
            steps = ["mt7996_dma_rx_napi_disable(dev);", "mt7996_mcu_exit(dev);",
                     "mt7996_zte_woe_quiesce(dev, probe_failed);",
                     "mt7996_dma_cleanup(dev);", "mt7996_zte_woe_exit(dev);"]
            self.assertEqual([stop.index(s) for s in steps], sorted(stop.index(s) for s in steps))
            self.assertEqual(stop.count("mt7996_dma_rx_napi_disable(dev)"), 1)

            # Verify mt76_rx_complete safely handles napi == NULL (fallback) and
            # mt76_create_page_pool sizes MT_RXQ_RRO_BAND0/1/2 to 2048 pages.
            mac80211_c = (work / "mac80211.c").read_text()
            rx_comp = extract_c_func(mac80211_c, "void mt76_rx_complete(")
            self.assertIn("if (!napi)", rx_comp)
            self.assertIn("netif_receive_skb_list(", rx_comp)
            pp_fn = extract_c_func(mac80211_c, "int mt76_create_page_pool(")
            self.assertIn("case MT_RXQ_RRO_BAND0:", pp_fn)
            self.assertIn("case MT_RXQ_RRO_BAND1:", pp_fn)
            self.assertIn("case MT_RXQ_RRO_BAND2:", pp_fn)
            self.assertIn("pp_params.pool_size = 2048;", pp_fn)

            mac_c = (work / "mt7996/mac.c").read_text()
            sta_poll = extract_c_func(mac_c, "void mt7996_mac_sta_poll(")
            self.assertIn("mt7996_mcu_get_per_sta_rssi(", sta_poll)
            self.assertNotIn("mt76_rr(", sta_poll)
            self.assertIn("spin_lock_bh(&dev->mt76.sta_poll_lock)", sta_poll)
            self.assertIn("mt7996_mac_sta_poll(phy->dev)", mac_c)
            fill_rx = extract_c_func(mac_c, "mt7996_mac_fill_rx(")
            self.assertLess(
                fill_rx.index("status->flag |= RX_FLAG_8023;"),
                fill_rx.index("status->amsdu = false;"),
            )
            self.assertLess(fill_rx.index("status->qos_ctl = qos_ctl;"), fill_rx.index("if (hw_aggr)"))
            self.assertIn("mt76_npu_check_ppe(", fill_rx)
            self.assertIn("mt7996_npu_hw_init(dev)", init_c)

            # Verify #1949 P1 #4/#5: change_links TA sync + AP MLD beacon refresh re-admission.
            main_c = (work / "mt7996/main.c").read_text()
            chg_links = extract_c_func(main_c, "mt7996_mac_sta_change_links(")
            rekey_iter = extract_c_func(main_c, "mt7996_woe_rekey_iter(")
            link_info = extract_c_func(main_c, "mt7996_link_info_changed(")
            self.assertIn("if (msta->deflink.woe_vport && (rem || !sta->mlo))", chg_links)
            self.assertIn("mt7996_zte_woe_sta_ta_sync(dev, sta);", chg_links)
            self.assertIn("mvif->woe_beacon_gen != mvif->woe_link_gen", link_info)
            self.assertIn("for_each_set_bit(link_id, &links,", link_info)
            self.assertIn("link_conf_dereference_protected(vif,", link_info)
            self.assertIn("!lconf || !lconf->enable_beacon ||", link_info)
            self.assertIn("lconf->csa_active", link_info)
            self.assertIn("mvif->woe_beacon_gen = mvif->woe_link_gen;", link_info)
            self.assertIn("mvif->woe_beacon_gen == mvif->woe_link_gen", rekey_iter)

            # Compile and execute real patched mt7996_link_info_changed() +
            # mt7996_mac_sta_change_links() + mt7996_woe_rekey_iter() to prove:
            # - dynamic link add TA sync
            # - #1977 dual-link CSA / sequential beacon-up does NOT prematurely advance
            #   woe_beacon_gen while Link 1 still has csa_active=true or enable_beacon=false,
            #   and re-admits 5G-deflink MLO STA once Link 1 finishes CSA / enables beacon!
            mlo_harness = r"""
#include <assert.h>
#include <errno.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

typedef uint8_t u8;
typedef uint16_t u16;
typedef uint32_t u32;
typedef uint64_t u64;
#define BIT(i) (1UL << (i))
#define IEEE80211_MLD_MAX_NUM_LINKS 15
#define IEEE80211_LINK_UNSPECIFIED 0x0f
#define NL80211_IFTYPE_AP 3
#define NL80211_IFTYPE_STATION 2
#define IEEE80211_KEY_FLAG_PAIRWISE BIT(1)
#define IEEE80211_KEY_FLAG_NO_AUTO_TX BIT(2)
#define MT_WCID_TX_INFO_SET BIT(0)
#define BSS_CHANGED_BSSID BIT(0)
#define BSS_CHANGED_BEACON_ENABLED BIT(1)
#define BSS_CHANGED_BEACON BIT(2)
#define BSS_CHANGED_BASIC_RATES BIT(3)
#define BSS_CHANGED_MCAST_RATE BIT(4)
#define BSS_CHANGED_HT BIT(5)
#define BSS_CHANGED_ERP_CTS_PROT BIT(6)
#define BSS_CHANGED_ERP_SLOT BIT(7)
#define BSS_CHANGED_QOS BIT(8)
#define BSS_CHANGED_HE_OBSS_PD BIT(9)
#define BSS_CHANGED_HE_BSS_COLOR BIT(10)
#define BSS_CHANGED_UNSOL_BCAST_PROBE_RESP BIT(11)
#define BSS_CHANGED_FILS_DISCOVERY BIT(12)
#define BSS_CHANGED_MU_GROUPS BIT(13)
#define BSS_CHANGED_TXPOWER BIT(14)
#define HW_BSSID_MAX 4
#define CONN_STATE_PORT_SECURE 1
#define READ_ONCE(x) (x)
#define WRITE_ONCE(x, v) ((x) = (v))
#define smp_load_acquire(p) (*(p))
#define smp_store_release(p, v) do { *(p) = (v); } while (0)
#define time_after(a, b) ((long)((b) - (a)) < 0)
#define for_each_set_bit(b, addr, sz) \
    for ((b) = 0; (b) < (sz); (b)++) \
        if ((*(addr)) & BIT(b))

static unsigned long jiffies = 1000;
struct wiphy { int unused; };
struct wiphy_work { int queued; };
struct ieee80211_hw { struct wiphy *wiphy; };
struct ieee80211_key_conf { int keyidx, link_id, flags; };
struct ieee80211_bss_conf {
    int link_id; bool tx_blocked;
    bool enable_beacon, csa_active, use_cts_prot, use_short_slot, eht_support;
    u8 bssid[6];
    u32 basic_rates;
    int mcast_rate[4];
    int ht_operation_mode, he_obss_pd, he_bss_color, txpower;
};
struct ieee80211_vif {
    void *drv_priv;
    int type;
    bool mld;
    unsigned long valid_links;
    struct ieee80211_bss_conf *link_conf[IEEE80211_MLD_MAX_NUM_LINKS];
};
struct ieee80211_sta { void *drv_priv; bool mlo; };
struct mt7996_vif { unsigned long quiet_links, tx_blocked_links; u32 woe_link_gen, woe_beacon_gen; };
enum nl80211_band { NL80211_BAND_2GHZ, NL80211_BAND_5GHZ };
struct ieee80211_channel { enum nl80211_band band; };
struct mt76_phy { struct { struct ieee80211_channel *chan; } chandef; void *priv; };
struct mt7996_phy { int slottime, txpower; };
struct mt7996_vif_link {
    struct {
        u8 idx, omac_idx;
        bool offchannel;
        int basic_rates_idx, mcast_rates_idx, beacon_rates_idx;
    } mt76;
    int msta_link;
};
struct mt7996_sta_link {
    struct { u16 idx; u8 hw_key_idx; int tx_info; } wcid;
    u8 woe_vport;
    bool woe_ptk_ready, woe_mld_secure, woe_retry;
};
struct mt7996_sta {
    struct mt7996_sta_link deflink;
    struct mt7996_vif *vif;
    u8 deflink_id, woe_setup_id, woe_mlo_rearms;
    u16 woe_setup_wcid, fw_mld_idx, peer_mld_links; u8 fw_mld_link_id, fw_sec_link_id;
    u32 woe_link_gen;
    unsigned long woe_recheck_after;
    bool woe_authorized, woe_recheck, woe_mlo_pending, woe_rekey_allowed;
};
struct mt7996_dev {
    struct { int mutex; bool mt7993, active; int dev; } mt76;
    struct { bool hw_init_done, restart, hw_full_reset; } recovery;
    struct wiphy_work woe_rekey_work;
};
static struct mt7996_dev g_dev = { .mt76 = { .mt7993 = true, .active = true }, .recovery.hw_init_done = true };
static int g_sta_withdraws, g_ta_syncs, g_mld_info_sets, g_reconciles, g_admits, g_rekey_queues, g_leaves;
#define mt7996_hw_dev(hw) (&g_dev)
#define is_mt7990(m) ((m)->mt7993)
#define ieee80211_vif_is_mld(v) ((v)->mld)
#define mt76_zte_woe_active(m) ((m)->active)
#define mutex_lock(m) do { assert(!*(m)); *(m) = 1; } while (0)
#define mutex_unlock(m) do { assert(*(m) == 1); *(m) = 0; } while (0)
#define spin_lock_irqsave(l, f) do { assert(!*(l)); *(l) = 1; (f) = 1; } while (0)
#define spin_unlock_irqrestore(l, f) do { assert(*(l) && (f)); *(l) = 0; } while (0)
#define link_conf_dereference_protected(v, id) ((v)->link_conf[(id)])
#define mt7996_vif_conf_link(d, v, info) ((struct mt7996_vif_link *)NULL)
#define mt76_vif_link_phy(l) ((struct mt76_phy *)NULL)
#define is_zero_ether_addr(a) (0)
#define mt7996_get_rates_table(...) (0)
#define mt7996_mcu_add_bss_info(...) ((void)0)
#define mt7996_mcu_add_sta(...) ((void)0)
#define mt7996_mcu_update_bss_bmc(...) (0)
#define mt7996_mcu_set_protection(...) ((void)0)
#define mt7996_mcu_set_timing(...) ((void)0)
#define mt7996_mcu_set_tx(...) ((void)0)
#define mt7996_mcu_add_obss_spr(...) ((void)0)
#define mt7996_mcu_update_bss_color(...) ((void)0)
#define mt7996_mcu_add_beacon(...) ((void)0)
#define mt7996_zte_mru_bss(...) ((void)0)
#define mt7996_mcu_beacon_inband_discov(...) ((void)0)
#define mt7996_update_mu_group(...) ((void)0)
#define mt7996_mcu_set_txpower_sku(...) ((void)0)
#define dev_warn_ratelimited(...) ((void)0)
static void wiphy_work_queue(struct wiphy *w, struct wiphy_work *work) {
    (void)w;
    work->queued++;
    g_rekey_queues++;
}
static void mt7996_woe_mlo_leave(struct ieee80211_vif *vif) {
    struct mt7996_vif *mv = vif->drv_priv;
    mv->woe_link_gen++;
    g_leaves++;
}
static void mt7996_cancel_mlo_retry(struct mt7996_sta *s) {
    s->woe_mlo_pending = false; s->deflink.woe_retry = false;
}
static int mt7996_zte_woe_sta_update(struct mt7996_dev *d, struct ieee80211_vif *v,
                                     struct ieee80211_sta *s, bool valid) {
    struct mt7996_sta *m = s->drv_priv;
    (void)d; (void)v;
    if (!valid) { g_sta_withdraws++; m->deflink.woe_vport = 0; }
    return 0;
}
static void mt7996_mac_sta_remove_links(struct mt7996_dev *d, struct ieee80211_vif *v,
                                        struct ieee80211_sta *s, unsigned long rem, bool flush) {
    (void)d; (void)v; (void)s; (void)rem;
}
static int mt7996_mac_sta_add_links(struct mt7996_dev *d, struct ieee80211_vif *v,
                                    struct ieee80211_sta *s, unsigned long add) {
    (void)d; (void)v; (void)s; (void)add;
    return 0;
}
#define mt7996_mac_sta_links_stats_reset(...) ((void)0)
#define mt7996_mac_sta_links_reset(...) ((void)0)
#define mt7996_mac_sta_links_bss_add(...) ((void)0)
#define mt7996_mac_sta_links_sync(...) (0)
#define mt7996_sta_scs_sync(...) ((void)0)
#define mt7996_sta_epcs_sync(...) ((void)0)
#define mt7996_mcu_peer_mld_ttlm_req(...) ((void)0)
#define mt7996_update_mu_group(...) ((void)0)
#define mt7996_link_beacon_update(...) ((void)0)
#define mt7996_vif_link_bss_add(...) ((void)0)
#define mt7996_vif_quiet_update(...) ((void)0)
#define BSS_CHANGED_TX_BLOCKED BIT(15)
static void mt7996_zte_woe_sta_ta_sync(struct mt7996_dev *d, struct ieee80211_sta *s) {
    (void)d; (void)s;
    g_ta_syncs++;
}
static bool mt7996_zte_woe_mlo_target(struct ieee80211_sta *s) { return s->mlo; }
static void mt7996_zte_woe_reconcile(struct mt7996_dev *d, struct ieee80211_vif *v,
                                     struct ieee80211_sta *s) {
    struct mt7996_sta *m = s->drv_priv;
    struct mt7996_vif *mv = v->drv_priv;
    (void)d;
    g_reconciles++;
    if (m->deflink.woe_vport && m->woe_link_gen != mv->woe_link_gen) {
        m->deflink.woe_vport = 0; /* simulate stale vport reap after leave */
        return;
    }
    if (!m->deflink.woe_vport && m->woe_mlo_pending) {
        m->woe_mlo_pending = false;
        if (m->woe_link_gen == mv->woe_link_gen) {
            m->deflink.woe_vport = 19;
            g_admits++;
        }
    }
}
static void
""" + rekey_iter + "\nstatic void\n" + link_info + "\nstatic int\n" + chg_links + r"""
int main(void) {
    struct wiphy w = {0};
    struct ieee80211_hw hw = { .wiphy = &w };
    struct mt7996_vif mvif = { .woe_link_gen = 0, .woe_beacon_gen = 0 };
    struct ieee80211_bss_conf conf0 = { .link_id = 0, .enable_beacon = true, .csa_active = false };
    struct ieee80211_bss_conf conf1 = { .link_id = 1, .enable_beacon = true, .csa_active = false };
    struct ieee80211_vif vif = {
        .drv_priv = &mvif, .type = NL80211_IFTYPE_AP, .mld = true,
        .valid_links = BIT(0) | BIT(1),
        .link_conf = { [0] = &conf0, [1] = &conf1 },
    };
    /* 5G-deflink (link 1) MLO client bound with woe_vport=19 */
    struct mt7996_sta msta = {
        .deflink = { .wcid = { .idx = 4, .tx_info = MT_WCID_TX_INFO_SET },
                     .woe_vport = 19, .woe_ptk_ready = true, .woe_mld_secure = true },
        .vif = &mvif, .deflink_id = 1, .woe_setup_id = 1, .woe_setup_wcid = 4,
        .woe_link_gen = 0, .woe_authorized = true,
    };
    struct ieee80211_sta sta = { .drv_priv = &msta, .mlo = true };
    struct ieee80211_key_conf key = { .keyidx = 0, .link_id = -1, .flags = IEEE80211_KEY_FLAG_PAIRWISE };

    /* 1. rem==0 && add!=0 on bound MLO STA keeps woe_vport and calls sta_ta_sync */
    assert(mt7996_mac_sta_change_links(&hw, &vif, &sta, BIT(1), BIT(0) | BIT(1)) == 0);
    assert(msta.deflink.woe_vport == 19 && g_sta_withdraws == 0);
    assert(g_mld_info_sets == 0 && g_ta_syncs == 1);

    /* 2. #1977 P1 regression: 5G (Link 1) enters CSA -> leave bumps woe_link_gen=1,
     * conf1.csa_active=true. Partner 2.4G (Link 0) immediately fires BSS_CHANGED_BEACON
     * (Critical Update). MUST NOT advance woe_beacon_gen or overwrite msta.woe_link_gen! */
    mt7996_woe_mlo_leave(&vif);
    conf1.csa_active = true;
    mt7996_link_info_changed(&hw, &vif, &conf0, BSS_CHANGED_BEACON);
    assert(mvif.woe_link_gen == 1 && mvif.woe_beacon_gen == 0 && g_rekey_queues == 0);
    /* Stale vport reaped during CSA, but msta.woe_link_gen stays 0 (NOT prematurely synced) */
    mt7996_woe_rekey_iter(&hw, &vif, &sta, &key, &g_dev);
    assert(msta.deflink.woe_vport == 0 && msta.woe_link_gen == 0 && g_admits == 0);

    /* 3. Link 1 finishes CSA (csa_active=false) and fires BSS_CHANGED_BEACON ->
     * BOTH links are now enable_beacon && !csa_active -> advances woe_beacon_gen=1
     * and queues woe_rekey_work -> re-admits 5G-deflink MLO STA cleanly! */
    conf1.csa_active = false;
    mt7996_link_info_changed(&hw, &vif, &conf1, BSS_CHANGED_BEACON);
    assert(mvif.woe_beacon_gen == 1 && g_rekey_queues == 1);
    mt7996_woe_rekey_iter(&hw, &vif, &sta, &key, &g_dev);
    assert(msta.woe_link_gen == 1 && msta.deflink.woe_vport == 19 && g_admits == 1);

    /* 4. Sequential beacon startup (Link 0 up before Link 1 enable_beacon=true):
     * Link 0 BSS_CHANGED_BEACON_ENABLED while conf1.enable_beacon=false MUST NOT advance! */
    conf1.enable_beacon = false;
    mt7996_link_info_changed(&hw, &vif, &conf1, BSS_CHANGED_BEACON_ENABLED); /* triggers leave -> gen=2 */
    assert(mvif.woe_link_gen == 2 && mvif.woe_beacon_gen == 1);
    mt7996_link_info_changed(&hw, &vif, &conf0, BSS_CHANGED_BEACON_ENABLED);
    assert(mvif.woe_beacon_gen == 1 && g_rekey_queues == 1);
    /* Once Link 1 enables beacon, both links are ready -> advances woe_beacon_gen=2 & re-admits */
    conf1.enable_beacon = true;
    mt7996_link_info_changed(&hw, &vif, &conf1, BSS_CHANGED_BEACON_ENABLED);
    assert(mvif.woe_beacon_gen == 2 && g_rekey_queues == 2);
    mt7996_woe_rekey_iter(&hw, &vif, &sta, &key, &g_dev);
    assert(msta.woe_link_gen == 2 && msta.deflink.woe_vport == 19 && g_admits == 2);

    /* 5. Subsequent rekey_iter / steady-state BSS_CHANGED_BEACON is idempotent (no work loop) */
    int prev_admits = g_admits, prev_queues = g_rekey_queues;
    mt7996_link_info_changed(&hw, &vif, &conf0, BSS_CHANGED_BEACON);
    mt7996_woe_rekey_iter(&hw, &vif, &sta, &key, &g_dev);
    assert(g_admits == prev_admits && g_rekey_queues == prev_queues);

    /* 6. rem!=0 still withdraws woe_vport, clears authorization, does NOT call sta_ta_sync */
    assert(mt7996_mac_sta_change_links(&hw, &vif, &sta, BIT(0) | BIT(1), BIT(1)) == 0);
    assert(msta.deflink.woe_vport == 0 && g_sta_withdraws == 1 && !msta.woe_authorized);
    assert(msta.woe_setup_id == IEEE80211_LINK_UNSPECIFIED && g_ta_syncs == 1);
    return 0;
}
"""
            mlo_exe = work / "test_mlo_change_and_beacon"
            subprocess.run(
                [
                    "cc", "-std=gnu11", "-O2", "-Wall", "-Wextra", "-Werror",
                    "-Wno-unused-parameter",
                    "-x", "c", "-", "-o", str(mlo_exe),
                ],
                input=mlo_harness,
                text=True,
                check=True,
            )
            subprocess.run([str(mlo_exe)], check=True, timeout=8)

    def test_c_runtime_mld5_vport_deflink_eagain(self):
        # Verify #1977 item 2: mt7996_mld5_vport() + ferro_wifi_admission_check()
        # returns retryable -EAGAIN (not permanent -EOPNOTSUPP) when an authorized
        # pending MLO STA's deflink is transiently in CSA, !enable_beacon, or chan mismatch.
        extracted = "\n".join([
            extract_c_func(self.woe_c, "static void mt7996_woe_fill_link_snap("),
            extract_c_func(self.woe_c, "static void mt7996_woe_fill_sta_snap_rcu("),
            extract_c_func(self.woe_c, "static int mt7996_mld5_vport("),
        ])
        harness = r"""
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
#define BIT(n) (1U << (n))
#define ETH_ALEN 6U
#define IEEE80211_MLD_MAX_NUM_LINKS 15U
#define IEEE80211_LINK_UNSPECIFIED 0x0fU
#define MT7996_ZTE_WOE_WTBL_MAX FWK_WTBL_MAX
#define MT7996_PS_BASE FWK_PS_VPORT_BASE
#define MT7996_PS_END FWK_PS_VPORT_END
#define IEEE80211_OFFLOAD_ENCAP_ENABLED 1U
#define NL80211_IFTYPE_AP 3
#define NL80211_BAND_2GHZ 0
#define NL80211_BAND_5GHZ 1
enum { MT_WCID_FLAG_4ADDR, MT_WCID_FLAG_SW_CRYPTO, MT_WCID_FLAG_PS, MT_WCID_FLAG_PS_HOLD };
static inline bool test_bit(int nr, const unsigned long *addr) {
    return (*addr & (1UL << nr)) != 0;
}
#define READ_ONCE(x) (x)
#define WRITE_ONCE(x, v) ((x) = (v))
#define smp_load_acquire(p) (*(p))
#define smp_store_release(p, v) do { *(p) = (v); } while (0)
#define container_of(ptr, type, member) ((type *)((char *)(ptr) - offsetof(type, member)))
#define hweight16(x) __builtin_popcount((u16)(x))
#define ether_addr_equal(a, b) (memcmp((a), (b), ETH_ALEN) == 0)
#define ether_addr_copy(d, s) memcpy((d), (s), ETH_ALEN)
#define is_valid_ether_addr(a) (!((a)[0] & 1) && memcmp((a), "\0\0\0\0\0\0", 6) != 0)
#define dev_info_ratelimited(...) ((void)0)
#define rcu_access_pointer(p) (p)
#define rcu_read_lock() ((void)0)
#define rcu_read_unlock() ((void)0)
#define rcu_dereference(p) (p)
#define mutex_lock(m) do { assert(!*(m)); *(m) = 1; } while (0)
#define mutex_unlock(m) do { assert(*(m) == 1); *(m) = 0; } while (0)
#define spin_lock_irqsave(l, f) do { assert(!*(l)); *(l) = 1; (f) = 1; } while (0)
#define spin_unlock_irqrestore(l, f) do { assert(*(l) && (f)); *(l) = 0; } while (0)

struct net_device { int unused; };
struct mt76_phy { int band_idx; };
struct channel { int band; };
struct chandef { struct channel *chan; };
struct context { struct chandef def; };
struct mt76_wcid {
    bool sta, link_valid, sta_disabled, offchannel;
    u16 idx;
    u8 link_id, phy_idx, hw_key_idx;
    unsigned long flags;
};
struct mt7996_sta;
struct mt7996_sta_link {
    struct mt7996_sta *sta;
    struct mt76_wcid wcid;
    bool woe_ptk_ready, woe_mld_secure, woe_ps_sleep;
    u8 woe_vport, woe_ps_span, woe_rx_pm;
    int ack_signal;
    struct { u32 flowid_mask, btwt_mask; } twt;
};
struct mt7996_vif_link {
    struct { struct mt76_phy *phy; struct context *ctx; u8 idx, band_idx; bool offchannel; } mt76;
    struct mt7996_sta_link msta_link;
};
struct mt7996_vif {
    u32 woe_link_gen, woe_beacon_gen, quiet_links, attlm_stop_links, attlm_hold_links;
    u8 woe_setup_bss[2], woe_setup_bssid[2][ETH_ALEN];
};
struct mt7996_sta {
    struct mt7996_sta_link deflink, *link[IEEE80211_MLD_MAX_NUM_LINKS];
    struct mt7996_vif *vif;
    u8 deflink_id, seclink_id, woe_setup_id, woe_direct_id, woe_direct_band;
    u16 woe_setup_wcid, woe_direct_wcid, fw_mld_idx, peer_mld_links, tx_released_links, woe_t2lm_disabled_links;
    u8 fw_mld_link_id, fw_sec_link_id;
    u32 woe_link_gen;
    unsigned long wcid_flags;
    struct { bool valid; } neg_ttlm;
    bool woe_authorized, woe_mlo_pending, woe_t2lm_suspended;
};
struct ieee80211_bss_conf {
    int link_id;
    bool csa_active, enable_beacon;
    u8 addr[ETH_ALEN], *bssid;
    struct { struct chandef oper; } chanreq;
};
struct ieee80211_vif {
    void *drv_priv;
    u8 addr[ETH_ALEN];
    unsigned active_links, valid_links, offload_flags;
    bool mld;
    int type;
    struct ieee80211_bss_conf *cfg[IEEE80211_MLD_MAX_NUM_LINKS];
    struct ieee80211_bss_conf *link_conf[IEEE80211_MLD_MAX_NUM_LINKS];
    struct mt7996_vif_link *links[IEEE80211_MLD_MAX_NUM_LINKS];
};
struct ieee80211_link_sta {
    struct ieee80211_sta *sta;
    int link_id;
    u8 addr[ETH_ALEN];
    struct { bool has_he; } he_cap;
    struct { bool has_eht; } eht_cap;
};
struct ieee80211_sta {
    void *drv_priv;
    u8 addr[ETH_ALEN];
    unsigned valid_links;
    bool mlo, wme;
    struct ieee80211_link_sta deflink, *link[IEEE80211_MLD_MAX_NUM_LINKS];
};
struct mt7996_woe_ps_peer_glue { u64 rx_pm_ts_us[2], mcu_ps_ts_us[2]; u8 latched_start_fenced; };
struct mt7996_zte_woe_ctx {
    struct ferro_wifi_ctx *kcore;
    bool active, ser_in_progress;
    struct { bool enabled; } bands[2];
    struct { int lock; struct mt7996_woe_ps_peer_glue peers[FWK_MAX_PEERS]; } ps;
};
struct mt76_dev {
    int mutex, dev;
    bool mt7993;
    struct mt76_wcid *wcid[MT7996_ZTE_WOE_WTBL_MAX];
    struct mt7996_zte_woe_ctx *woe;
};
struct mt7996_dev {
    struct mt76_dev mt76;
    struct { bool hw_init_done, hw_full_reset, restart; } recovery;
};

static bool zte_mld5_direct = true, zte_mlo_ps_bypass = true;
#define is_mt7990(m) ((m)->mt7993)
#define ieee80211_vif_is_mld(v) ((v)->mld)
#define mt76_wcid_ptr(d, i) ((d)->mt76.wcid[(i)])
#define mt76_wcid_primary(w) (w)
#define mt7996_sta_link(m, id) ((m)->link[(id)])
#define mt76_vif_link_phy(l) ((l)->phy)
#define mt7996_vif_link(d, v, id) ((v)->links[(id)])
#define link_conf_dereference_protected(v, id) ((v)->cfg[(id)])
#define link_sta_dereference_protected(s, id) ((s)->link[(id)])
#define mt7996_sta_link_protected(d, m, id) ((m)->link[(id)])
static bool mt7996_mld5_target(struct ieee80211_sta *s) { (void)s; return true; }
static int g_add_ps_calls;
static int zte_wifi_mld_add_ps(struct net_device *d, const u8 *bssid, u8 bss_idx,
                               u16 wcid, const u8 *mac, bool direct, u8 band, bool ps) {
    (void)d; (void)bssid; (void)bss_idx; (void)wcid; (void)mac; (void)direct; (void)band; (void)ps;
    g_add_ps_calls++;
    return 19;
}
static int zte_wifi_mld5_add(struct net_device *d, const u8 *bssid, u8 bss_idx,
                             u16 wcid, const u8 *mac, bool direct) {
    (void)d; (void)bssid; (void)bss_idx; (void)wcid; (void)mac; (void)direct;
    return 19;
}
static int zte_wifi_mld_add(struct net_device *d, const u8 *bssid, u8 bss_idx,
                            u16 wcid, const u8 *mac, bool direct, u8 band) {
    (void)d; (void)bssid; (void)bss_idx; (void)wcid; (void)mac; (void)direct; (void)band;
    return 18;
}
""" + extracted + r"""
int main(void) {
    struct fwk_config cfg;
    size_t kcore_sz = ferro_wifi_ctx_size();
    u8 *kcore_buf = calloc(1, kcore_sz);
    assert(kcore_buf != NULL);
    ferro_wifi_config_default(&cfg);
    assert(ferro_wifi_ctx_init(kcore_buf, kcore_sz, &cfg) == 0);
    struct mt7996_zte_woe_ctx ctx = { .kcore = (struct ferro_wifi_ctx *)kcore_buf, .active = true, .bands = { {true}, {true} } };
    struct mt7996_dev dev = {
        .mt76 = { .mt7993 = true, .woe = &ctx },
        .recovery.hw_init_done = true,
    };
    struct net_device ndev = {0};
    struct channel ch2 = { NL80211_BAND_2GHZ }, ch5 = { NL80211_BAND_5GHZ }, ch5_old = { NL80211_BAND_5GHZ };
    struct context c2 = { { &ch2 } }, c5 = { { &ch5 } };
    struct mt76_phy phy2 = { 0 }, phy5 = { 1 };
    struct mt7996_vif_link vl0 = { .mt76 = { &phy2, &c2, 43, 0, false } };
    struct mt7996_vif_link vl1 = { .mt76 = { &phy5, &c5, 44, 1, false } };
    struct ieee80211_bss_conf conf0 = {
        .link_id = 0, .enable_beacon = true, .csa_active = false,
        .addr = {0x02, 0, 0, 0, 0, 0x10}, .chanreq = { { &ch2 } },
    };
    struct ieee80211_bss_conf conf1 = {
        .link_id = 1, .enable_beacon = true, .csa_active = false,
        .addr = {0x02, 0, 0, 0, 0, 0x20}, .chanreq = { { &ch5 } },
    };
    conf0.bssid = conf0.addr;
    conf1.bssid = conf1.addr;
    struct mt7996_vif mvif = { .woe_link_gen = 1 };
    struct ieee80211_vif vif = {
        .drv_priv = &mvif, .addr = {0x02, 0, 0, 0, 0, 0x99},
        .active_links = BIT(0) | BIT(1), .valid_links = BIT(0) | BIT(1),
        .offload_flags = IEEE80211_OFFLOAD_ENCAP_ENABLED,
        .mld = true, .type = NL80211_IFTYPE_AP,
        .cfg = { [0] = &conf0, [1] = &conf1 },
        .link_conf = { [0] = &conf0, [1] = &conf1 },
        .links = { [0] = &vl0, [1] = &vl1 },
    };
    struct mt7996_sta msta = {
        .deflink = {
            .wcid = { .sta = true, .link_valid = true, .idx = 99, .link_id = 1, .phy_idx = 1 },
            .woe_ptk_ready = true, .woe_mld_secure = true,
        },
        .vif = &mvif, .deflink_id = 1, .seclink_id = 0, .woe_setup_id = 1,
        .woe_setup_wcid = 99, .fw_mld_idx = 99, .peer_mld_links = 3, .fw_mld_link_id = 1, .woe_link_gen = 1,
        .woe_authorized = true, .woe_mlo_pending = true,
    };
    struct mt7996_sta_link sec = {
        .sta = &msta,
        .wcid = { .sta = true, .link_valid = true, .idx = 98, .link_id = 0, .phy_idx = 0 },
        .woe_ptk_ready = true, .woe_mld_secure = true,
    };
    msta.deflink.sta = &msta;
    msta.link[1] = &msta.deflink;
    msta.link[0] = &sec;
    dev.mt76.wcid[99] = &msta.deflink.wcid;
    dev.mt76.wcid[98] = &sec.wcid;

    struct ieee80211_link_sta l0 = {
        .link_id = 0, .addr = {0x02, 0, 0, 0, 0, 0x31},
        .he_cap.has_he = true, .eht_cap.has_eht = true,
    };
    struct ieee80211_sta sta = {
        .drv_priv = &msta, .addr = {0x02, 0, 0, 0, 0, 0x30},
        .valid_links = BIT(0) | BIT(1), .mlo = true, .wme = true,
        .deflink = {
            .link_id = 1, .addr = {0x02, 0, 0, 0, 0, 0x32},
            .he_cap.has_he = true, .eht_cap.has_eht = true,
        },
    };
    sta.deflink.sta = &sta;
    l0.sta = &sta;
    sta.link[1] = &sta.deflink;
    sta.link[0] = &l0;

    /* 1. deflink (5G Link 1) csa_active=true -> retryable -EAGAIN (not -EOPNOTSUPP!) */
    conf1.csa_active = true;
    assert(mt7996_mld5_vport(&dev, &vif, &sta, &ndev, NULL, NULL, NULL) == -EAGAIN);
    assert(g_add_ps_calls == 0 && !dev.mt76.mutex);
    conf1.csa_active = false;

    /* 2. deflink (5G Link 1) !enable_beacon -> retryable -EAGAIN */
    conf1.enable_beacon = false;
    assert(mt7996_mld5_vport(&dev, &vif, &sta, &ndev, NULL, NULL, NULL) == -EAGAIN);
    conf1.enable_beacon = true;

    /* 3. deflink oper.chan != ctx->def.chan -> retryable -EAGAIN */
    conf1.chanreq.oper.chan = &ch5_old;
    assert(mt7996_mld5_vport(&dev, &vif, &sta, &ndev, NULL, NULL, NULL) == -EAGAIN);
    conf1.chanreq.oper.chan = &ch5;

    /* 4. Non-MLO STA under deflink CSA still gets -EOPNOTSUPP */
    sta.mlo = false;
    sta.valid_links = BIT(1);
    ether_addr_copy(sta.deflink.addr, sta.addr);
    conf1.csa_active = true;
    assert(mt7996_mld5_vport(&dev, &vif, &sta, &ndev, NULL, NULL, NULL) == -EOPNOTSUPP);
    conf1.csa_active = false;
    sta.mlo = true;
    sta.valid_links = BIT(0) | BIT(1);

    /* 5. Once deflink CSA/beacon/chan are ready -> admits cleanly (vport 19) */
    assert(mt7996_mld5_vport(&dev, &vif, &sta, &ndev, NULL, NULL, NULL) == 19);
    assert(g_add_ps_calls == 1 && !dev.mt76.mutex);
    free(kcore_buf);
    return 0;
}
"""
        cflags, ldflags = kcore_link_args("ferro-wifi-kcore")
        with tempfile.TemporaryDirectory() as tmp:
            exe = Path(tmp) / "test_mld5_vport_eagain"
            subprocess.run(
                [
                    "cc", "-std=gnu11", "-O2", "-Wall", "-Wextra", "-Werror",
                    "-Wno-unused-function",
                    *cflags, "-x", "c", "-", "-x", "none", *ldflags, "-o", str(exe),
                ],
                input=harness,
                text=True,
                check=True,
            )
            subprocess.run([str(exe)], check=True, timeout=8)

    def test_c_runtime_recycle_trap_doorbell_and_ta_aliases(self):
        # Extract real C functions directly from zte_woe.c and link against ferro-wifi-kcore.
        extracted = "\n".join([
            extract_c_func(self.woe_c, "static bool mt7996_mlo_transient("),
            extract_c_func(self.woe_c, "static void mt7996_zte_woe_del_ta_aliases("),
            extract_c_func(self.woe_c, "static void mt7996_zte_woe_add_ta_aliases("),
            extract_c_func(self.woe_c, "void mt7996_zte_woe_sta_ta_clear("),
            extract_c_func(self.woe_c, "void mt7996_zte_woe_sta_ta_sync("),
            extract_c_func(self.woe_c, "static void mt7996_zte_woe_rx_drop_trap_head("),
            extract_c_func(self.woe_c, "static void mt7996_zte_woe_rx_flush_amsdu("),
            extract_c_func(self.woe_c, "static void mt7996_zte_woe_rx_rd_cb("),
            extract_c_func(self.woe_c, "static void mt7996_zte_woe_rx_recycle_pa("),
            extract_c_func(self.woe_c, "static void mt7996_zte_woe_rx_trap_dmad("),
            extract_c_func(self.woe_c, "static void mt7996_zte_woe_rx_trap_cb("),
            extract_c_func(self.woe_c, "int mt7996_zte_woe_rxdmad_c_poll("),
            extract_c_func(self.woe_c, "void mt7996_zte_woe_rx_debugfs_show("),
        ])

        harness = r"""
#include <assert.h>
#include <errno.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "ferro_wifi_kcore.h"
""" + LINUX_ERRNO_SHIM + r"""

typedef uint8_t u8;
typedef uint16_t u16, __le16;
typedef uint32_t u32, __le32;
typedef uint64_t u64;
typedef uintptr_t phys_addr_t;
typedef uint64_t dma_addr_t;
typedef int atomic_t;
typedef long long atomic64_t;
#define __force
#define U16_MAX UINT16_MAX

#define L1_CACHE_BYTES 64U
#define ETH_ALEN 6U
#define IEEE80211_MLD_MAX_NUM_LINKS 15U
#define MT7996_ZTE_WOE_TA_ALIAS_MAX 128U
#define MT76_ZTE_WOE_RX_TAG_MAGIC 0x574f4552U

#define BIT(n) (1U << (n))
#define GENMASK(h, l) ((UINT32_MAX >> (31U - (h))) & (UINT32_MAX << (l)))
#define FIELD_GET(m, v) (((v) & (m)) >> __builtin_ctz(m))
#define FIELD_PREP(m, v) ((((u32)(v)) << __builtin_ctz(m)) & (m))
#define ARRAY_SIZE(a) (sizeof(a) / sizeof((a)[0]))
#define container_of(p, t, m) ((t *)((char *)(p) - offsetof(t, m)))
#define IS_ALIGNED(x, a) (((x) & ((typeof(x))(a) - 1)) == 0)
#define unlikely(x) (x)
#define likely(x) (x)
#define READ_ONCE(x) (x)
#define WRITE_ONCE(x, v) ((x) = (v))
#define smp_load_acquire(p) (*(p))
#define smp_store_release(p, v) do { *(p) = (v); } while (0)
#define dma_rmb() do {} while (0)
#define dma_wmb() do {} while (0)
#define smp_rmb() do {} while (0)
#define smp_wmb() do {} while (0)
#define cpu_to_le16(v) ((__le16)(v))
#define le16_to_cpu(v) ((u16)(v))
#define cpu_to_le32(v) ((__le32)(v))
#define le32_to_cpu(v) ((u32)(v))
#define atomic_read(p) (*(p))
#define atomic_inc(p) (++(*(p)))
#define atomic_dec(p) (--(*(p)))
#define atomic64_read(p) (*(p))
#define atomic64_inc(p) (++(*(p)))
#define ether_addr_equal(a, b) (memcmp((a), (b), ETH_ALEN) == 0)
#define ether_addr_copy(d, s) memcpy((d), (s), ETH_ALEN)
#define is_valid_ether_addr(a) (!((a)[0] & 1) && memcmp((a), "\0\0\0\0\0\0", 6) != 0)
#define dev_warn_ratelimited(...) ((void)0)

#define MT_RXQ_RRO_BAND0 4
#define MT_RXQ_RRO_BAND1 5
#define MT_RXQ_RRO_RXDMAD_C 7
#define __MT_RXQ_MAX 10
#define __MT_MAX_BAND 3
#define MT_INT_RX(q) BIT(q)
#define MT_DMA_CTL_SDP0_H GENMASK(19, 16)
#define MT_DMA_CTL_PN_CHK_FAIL BIT(13)
#define RRO_RXDMAD_DATA1_SDL0_MASK GENMASK(29, 16)
#define RRO_RXDMAD_DATA1_LS_MASK BIT(30)
#define RRO_RXDMAD_DATA2_RX_TOKEN_ID_MASK GENMASK(31, 16)
#define RRO_RXDMAD_DATA2_IND_REASON_MASK GENMASK(15, 12)
#define MT_DMA_WED_IND_REASON_REPEAT 1
#define MT_DMA_WED_IND_REASON_OLDPKT 2
#define MT_DMA_WED_IND_REASON_PN_CHK_FAIL 13
#define SKB_DATA_OVERHEAD 320U
#define SKB_WITH_OVERHEAD(sz) ((sz) - SKB_DATA_OVERHEAD)
#define PKT_TYPE_NORMAL 2
#define MT_RXD0_PKT_TYPE GENMASK(31, 27)
#define MT_RXD2_NORMAL_HDR_TRANS BIT(7)
#define MT_RXD2_NORMAL_NULL_FRAME BIT(28)
#define MT_RXD2_NORMAL_NDATA BIT(29)
#define MT_RXD3_NORMAL_ADDR_TYPE GENMASK(17, 16)
#define MT_RXD3_NORMAL_U2M BIT(0)
#define likely(x) (x)
#define unlikely(x) (x)
#define READ_ONCE(x) (x)

struct mt76_zte_woe_rx_tag {
    u32 magic;
    u16 rx_token_id;
    u8 qid;
    u8 flags;
    u64 pad;
};

struct mt76_rro_rxdmad_c {
    __le32 data0;
    __le32 data1;
    __le32 data2;
    __le32 data3;
};

struct napi_struct;

struct zte_wifi_rx_trap_info {
    u8 trap_type;
    u8 trap_reason;
    u8 source_port;
    u8 reorder_flag;
    u8 low_power_flag;
    struct napi_struct *napi;
};

struct page {
    u8 *base;
};

struct skb_frag {
    struct page *page;
    int offset;
    int len;
};

struct skb_shared_info {
    int nr_frags;
    struct skb_frag frags[17];
};

struct sk_buff {
    u8 *head;
    u8 *data;
    unsigned int len;
    u8 cb[48];
    bool recycled;
    bool freed;
    bool is_wrapper;
    struct skb_shared_info shinfo;
};

struct seq_file {
    char buf[1024];
    size_t pos;
};

#define seq_puts(s, str) do { \
    int _n = snprintf((s)->buf + (s)->pos, sizeof((s)->buf) - (s)->pos, "%s", (str)); \
    if (_n > 0) (s)->pos += (size_t)_n; \
} while (0)
#define seq_printf(s, ...) do { \
    int _n = snprintf((s)->buf + (s)->pos, sizeof((s)->buf) - (s)->pos, __VA_ARGS__); \
    if (_n > 0) (s)->pos += (size_t)_n; \
} while (0)

struct mt76_txwi_cache {
    void *ptr;
    dma_addr_t dma_addr;
    u8 qid;
    bool freed_rxwi;
};

struct mt76_queue_regs {
    u32 desc_base;
    u32 ring_size;
    u32 cpu_idx;
    u32 dma_idx;
};

struct mt76_queue {
    struct mt76_queue_regs *regs;
    u32 ndesc;
    int buf_size;
    int buf_offset;
    void *page_pool;
};

struct mt7996_wed_rro_ring_idx {
    __le16 idx;
    __le16 rsv;
};

struct mt7996_wed_rro_emi {
    struct mt7996_wed_rro_ring_idx ring[4];
};

struct mt7996_zte_woe_ta_alias {
    bool used;
    u8 ta_mac[ETH_ALEN];
    u8 mld_mac[ETH_ALEN];
};

struct mt7996_zte_woe_rx {
    bool bound;
    bool enabled;
    bool failed;
    bool ser_part1_ok;
    u32 last_didx;
    int trap_lock;
    int deliver_lock;
    int emi_lock;
    struct sk_buff *trap_head;
    u8 trap_head_qid;
    int ta_lock;
    struct mt7996_zte_woe_ta_alias ta_aliases[MT7996_ZTE_WOE_TA_ALIAS_MAX];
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
};

struct mt7996_zte_woe_ctx {
    struct ferro_wifi_ctx *kcore;
    bool active;
    bool ser_in_progress;
    struct mt7996_zte_woe_rx rx;
};

struct mt76_driver_ops {
    bool (*rx_check)(void *dev, void *data, int len);
};

struct mt76_phy {
    struct {
        struct sk_buff *head;
        struct sk_buff **tail;
        u16 seqno;
        int lock;
    } rx_amsdu[__MT_RXQ_MAX];
};

struct mt76_dev {
    int dev;
    int dma_dev;
    struct mt76_driver_ops *drv;
    struct mt7996_zte_woe_ctx *woe;
    struct mt76_phy *phys[__MT_MAX_BAND];
    struct mt76_queue q_rx[__MT_RXQ_MAX];
};

struct mt7996_dev {
    struct mt76_dev mt76;
    struct {
        struct { struct mt7996_wed_rro_emi *ptr; } emi_rings_cpu;
        struct { struct mt7996_wed_rro_emi *ptr; } emi_rings_dma;
    } wed_rro;
};

struct net_device {
    struct mt76_dev *mdev;
};

struct napi_struct {
    struct net_device *dev;
};

struct ieee80211_link_sta {
    u8 addr[ETH_ALEN];
};

struct mt7996_sta_link {
    u8 woe_vport;
};

struct mt7996_sta {
    struct mt7996_sta_link deflink;
};

struct ieee80211_sta {
    void *drv_priv;
    u8 addr[ETH_ALEN];
    bool mlo;
    unsigned long valid_links;
    struct ieee80211_link_sta deflink;
    struct ieee80211_link_sta *link[IEEE80211_MLD_MAX_NUM_LINKS];
};

/* Fake physical arena: 32-bit "PA" maps to arena + (pa - ARENA_PA_BASE). */
#define ARENA_PA_BASE 0x10000000U
static u8 g_arena[64 * 4096] __attribute__((aligned(4096)));
static struct page g_pages[64];

static u32 virt_to_fake_pa(void *p) {
    ptrdiff_t off = (u8 *)p - g_arena;
    assert(off >= 0 && (size_t)off < sizeof(g_arena));
    return (u32)(ARENA_PA_BASE + (u32)off);
}
static bool pfn_valid(phys_addr_t pfn) {
    phys_addr_t lo = ARENA_PA_BASE >> 12;
    phys_addr_t hi = (ARENA_PA_BASE + sizeof(g_arena)) >> 12;
    return pfn >= lo && pfn < hi;
}
#define PFN_DOWN(x) ((x) >> 12)
static void *phys_to_virt(phys_addr_t pa) {
    assert(pa >= ARENA_PA_BASE && pa < ARENA_PA_BASE + sizeof(g_arena));
    return g_arena + (pa - ARENA_PA_BASE);
}
static struct page *virt_to_head_page(void *buf) {
    size_t idx = (size_t)((u8 *)buf - g_arena) / 4096U;
    assert(idx < ARRAY_SIZE(g_pages));
    g_pages[idx].base = g_arena + idx * 4096U;
    return &g_pages[idx];
}
static void *page_address(struct page *p) { return p->base; }

/* Lock / RCU / kernel shims */
static int g_rcu;
#define rcu_read_lock() do { assert(!g_rcu); g_rcu++; } while (0)
#define rcu_read_unlock() do { assert(g_rcu == 1); g_rcu--; } while (0)
#define rcu_dereference(p) (p)
#define rcu_access_pointer(p) (p)
#define spin_lock_bh(l) do { assert(!*(l)); *(l) = 1; } while (0)
#define spin_unlock_bh(l) do { assert(*(l) == 1); *(l) = 0; } while (0)
#define spin_lock_irqsave(l, f) do { assert(!*(l)); *(l) = 1; (f) = 1; } while (0)
#define spin_unlock_irqrestore(l, f) do { assert(*(l) == 1 && (f)); *(l) = 0; } while (0)
#define mutex_lock(l) do { assert(!g_rcu && !*(l)); *(l) = 1; } while (0)
#define mutex_unlock(l) do { assert(*(l) == 1); *(l) = 0; } while (0)
#define for_each_set_bit(b, addr, sz) \
    for ((b) = 0; (b) < (sz); (b)++) \
        if ((*(addr)) & (1UL << (b)))
#define readl(p) (*(volatile u32 *)(p))
#define mt76_priv(ndev) ((ndev)->mdev)
#define skb_shinfo(s) (&(s)->shinfo)

/* Tracking counters & mocks */
static struct mt76_txwi_cache *g_tokens[64];
static int g_pool_puts, g_rxwi_puts, g_wrapper_frees, g_data_frees;
static int g_dma_syncs;
static size_t g_last_dma_sync_len;
static dma_addr_t g_last_dma_sync_pa;
static int g_deliveries, g_poll_completes;
static struct sk_buff *g_last_delivered;
static struct napi_struct *g_last_poll_napi;
static bool g_deliver_lock_held_on_queue;
static bool g_deliver_lock_held_on_complete;
static bool g_wrapper_freed_before_deliver;
static int g_rx_check_calls;
static void *g_last_rx_check_data;
static int g_last_rx_check_len;
static bool g_rx_check_ret = true;
static int g_wr_pushes;
static u32 g_last_wr_idx;
static int g_irq_enables;
static u32 g_last_irq_mask;
static int g_host_poll_calls;
static int g_ta_add_calls, g_ta_del_calls;

static struct mt76_txwi_cache *mt76_rx_token_release(struct mt76_dev *m, u16 id) {
    (void)m;
    if (id >= ARRAY_SIZE(g_tokens))
        return NULL;
    struct mt76_txwi_cache *t = g_tokens[id];
    g_tokens[id] = NULL; /* atomic single-owner claim */
    return t;
}
static void mt76_put_page_pool_buf(void *buf, bool allow_direct) {
    assert(buf != NULL && !allow_direct);
    g_pool_puts++;
}
static void mt76_put_rxwi(struct mt76_dev *m, struct mt76_txwi_cache *t) {
    (void)m;
    assert(t && !t->freed_rxwi);
    t->freed_rxwi = true;
    g_rxwi_puts++;
}
static int page_pool_get_dma_dir(void *pp) { (void)pp; return 2; }
static void dma_sync_single_for_cpu(int dev, dma_addr_t pa, size_t len, int dir) {
    (void)dev; (void)dir;
    g_dma_syncs++;
    g_last_dma_sync_pa = pa;
    g_last_dma_sync_len = len;
}
static void dev_kfree_skb_any(struct sk_buff *skb) {
    assert(skb && !skb->freed);
    skb->freed = true;
    if (skb->is_wrapper)
        g_wrapper_frees++;
    else {
        g_data_frees++;
        free(skb);
    }
}
static int skb_copy_bits(const struct sk_buff *skb, int off, void *to, int len) {
    if (off < 0 || (unsigned int)(off + len) > skb->len)
        return -1;
    memcpy(to, skb->data + off, (size_t)len);
    return 0;
}
static struct sk_buff *build_skb(void *buf, unsigned int frag_size) {
    (void)frag_size;
    struct sk_buff *s = calloc(1, sizeof(*s));
    assert(s);
    s->head = buf;
    s->data = buf;
    return s;
}
static struct sk_buff *napi_build_skb(void *buf, unsigned int frag_size) {
    return build_skb(buf, frag_size);
}
static void skb_reserve(struct sk_buff *s, int len) { s->data += len; }
static void skb_mark_for_recycle(struct sk_buff *s) { s->recycled = true; }
static void *__skb_put(struct sk_buff *s, unsigned int len) {
    void *p = s->data + s->len;
    s->len += len;
    return p;
}
static void skb_add_rx_frag(struct sk_buff *s, int i, struct page *page,
                            int off, int size, unsigned int truesize) {
    (void)truesize;
    s->shinfo.frags[i] = (struct skb_frag){ .page = page, .offset = off, .len = size };
    s->shinfo.nr_frags = i + 1;
    s->len += (unsigned int)size;
}
static void mt7996_queue_rx_skb(struct mt76_dev *m, int qid, struct sk_buff *skb, u32 *info) {
    (void)info;
    assert(g_rcu == 1 && qid == MT_RXQ_RRO_RXDMAD_C && skb && !skb->is_wrapper);
    g_deliver_lock_held_on_queue = (m->woe && m->woe->rx.deliver_lock == 1);
    g_deliveries++;
    g_last_delivered = skb;
    g_wrapper_freed_before_deliver = (g_wrapper_frees > 0);
}
static void mt76_rx_poll_complete(struct mt76_dev *m, int qid, struct napi_struct *napi) {
    assert(g_rcu == 1 && qid == MT_RXQ_RRO_RXDMAD_C);
    g_deliver_lock_held_on_complete = (m->woe && m->woe->rx.deliver_lock == 1);
    g_last_poll_napi = napi;
    g_poll_completes++;
}
static int woe_set_rx_wr_index(u32 woe_id, u32 ring_idx, u32 wr_idx) {
    assert(woe_id == 0 && ring_idx == 0);
    g_wr_pushes++;
    g_last_wr_idx = wr_idx;
    return 0;
}
static bool napi_complete_done(struct napi_struct *n, int done) {
    (void)n; (void)done;
    return true;
}
static void mt7996_irq_enable(struct mt7996_dev *d, u32 mask) {
    (void)d;
    g_irq_enables++;
    g_last_irq_mask = mask;
}
static int mt76_dma_rx_poll(struct napi_struct *n, int budget) {
    (void)n;
    g_host_poll_calls++;
    return budget - 1;
}
static int zte_wltbl_sta_ta_alias_add(const u8 *ta, const u8 *mld) {
    assert(ta && mld && !ether_addr_equal(ta, mld));
    g_ta_add_calls++;
    return 0;
}
static void zte_wltbl_sta_ta_alias_del(const u8 *ta) {
    assert(ta);
    g_ta_del_calls++;
}
static bool mock_rx_check(void *d, void *data, int len) {
    struct mt76_dev *mdev = d;
    assert(mdev && mdev->woe && mdev->woe->rx.trap_lock == 0);
    g_rx_check_calls++;
    g_last_rx_check_data = data;
    g_last_rx_check_len = len;
    return g_rx_check_ret;
}

""" + extracted + r"""

static struct mt76_txwi_cache g_rxwi[32];

static u32 install_buf_q(struct mt7996_dev *dev, u16 tok, int page_idx, u8 qid) {
    u8 *buf = g_arena + page_idx * 4096U;
    memset(buf, 0xaa, 4096U);
    struct mt76_zte_woe_rx_tag *tag = (struct mt76_zte_woe_rx_tag *)buf;
    tag->magic = MT76_ZTE_WOE_RX_TAG_MAGIC;
    tag->rx_token_id = tok;
    tag->qid = qid;
    tag->flags = 0;
    tag->pad = 0;
    u32 sdp0_pa = virt_to_fake_pa(buf + L1_CACHE_BYTES);
    g_rxwi[tok] = (struct mt76_txwi_cache){
        .ptr = buf,
        .dma_addr = sdp0_pa,
        .qid = qid,
        .freed_rxwi = false,
    };
    g_tokens[tok] = &g_rxwi[tok];
    (void)dev;
    return sdp0_pa;
}

static u32 install_buf(struct mt7996_dev *dev, u16 tok, int page_idx) {
    return install_buf_q(dev, tok, page_idx, MT_RXQ_RRO_BAND0);
}

static struct sk_buff make_trap_skb(struct mt76_rro_rxdmad_c *dmad) {
    return (struct sk_buff){
        .head = (u8 *)dmad,
        .data = (u8 *)dmad,
        .len = sizeof(*dmad),
        .is_wrapper = true,
    };
}

int main(void) {
    struct mt7996_dev dev = {0};
    struct mt7996_zte_woe_ctx ctx = {0};
    struct fwk_config cfg;
    size_t kcore_sz = ferro_wifi_ctx_size();
    u8 *kcore_buf = calloc(1, kcore_sz);
    assert(kcore_buf != NULL);
    ferro_wifi_config_default(&cfg);
    assert(ferro_wifi_ctx_init(kcore_buf, kcore_sz, &cfg) == 0);
    ctx.kcore = (struct ferro_wifi_ctx *)kcore_buf;
    ferro_wifi_rro_emi_init(ctx.kcore, 1536);
    struct mt7996_wed_rro_emi emi_cpu = {0}, emi_dma = {0};
    struct mt76_queue_regs regs = {0};
    struct mt76_driver_ops drv = { .rx_check = mock_rx_check };
    struct net_device ndev = { .mdev = &dev.mt76 };
    struct napi_struct napi = { .dev = &ndev };
    struct napi_struct idm_napi = { .dev = &ndev };
    struct mt76_phy phy0 = {0}, phy1 = {0};

    dev.mt76.drv = &drv;
    dev.mt76.woe = &ctx;
    dev.mt76.phys[0] = &phy0;
    dev.mt76.phys[1] = &phy1;
    ctx.active = true;
    dev.wed_rro.emi_rings_cpu.ptr = &emi_cpu;
    dev.wed_rro.emi_rings_dma.ptr = &emi_dma;
    dev.mt76.q_rx[MT_RXQ_RRO_BAND0] = (struct mt76_queue){
        .ndesc = 1536, .buf_size = 1800 + SKB_DATA_OVERHEAD + L1_CACHE_BYTES,
        .buf_offset = L1_CACHE_BYTES,
    };
    dev.mt76.q_rx[MT_RXQ_RRO_BAND1] = (struct mt76_queue){
        .ndesc = 1536, .buf_size = 1800 + SKB_DATA_OVERHEAD + L1_CACHE_BYTES,
        .buf_offset = L1_CACHE_BYTES,
    };
    dev.mt76.q_rx[MT_RXQ_RRO_RXDMAD_C] = (struct mt76_queue){
        .regs = &regs, .ndesc = 1536,
        .buf_size = 1800 + SKB_DATA_OVERHEAD + L1_CACHE_BYTES,
        .buf_offset = L1_CACHE_BYTES,
    };
    ctx.rx.bound = true;
    ctx.rx.enabled = true;

    /* 1. EMI CIDX rd_cb formula: (rd ? rd : ndesc) - 1 */
    mt7996_zte_woe_rx_rd_cb(&dev, 0, 0);
    assert(le16_to_cpu(emi_cpu.ring[0].idx) == 1535 && atomic64_read(&ctx.rx.cidx_updates) == 1);
    mt7996_zte_woe_rx_rd_cb(&dev, 0, 1);
    assert(le16_to_cpu(emi_cpu.ring[0].idx) == 0 && atomic64_read(&ctx.rx.cidx_updates) == 2);
    mt7996_zte_woe_rx_rd_cb(&dev, 0, 1535);
    assert(le16_to_cpu(emi_cpu.ring[0].idx) == 1534 && atomic64_read(&ctx.rx.cidx_updates) == 3);
    /* Out-of-bounds rd or wrong woe_id ignored */
    mt7996_zte_woe_rx_rd_cb(&dev, 0, 1536);
    mt7996_zte_woe_rx_rd_cb(&dev, 1, 10);
    assert(atomic64_read(&ctx.rx.cidx_updates) == 3);

    /* 2. Doorbell NAPI poll: DIDX -> woe_set_rx_wr_index + 0xa65c race recheck + IRQ mask */
    emi_dma.ring[0].idx = cpu_to_le16(42);
    regs.dma_idx = 42;
    /* P1 #4: budget == 0 (e.g. netpoll) returns 0 without calling napi_complete_done(-1) */
    assert(mt7996_zte_woe_rxdmad_c_poll(&napi, 0) == 0);
    assert(g_wr_pushes == 0 && g_irq_enables == 0);
    int work = mt7996_zte_woe_rxdmad_c_poll(&napi, 64);
    assert(work == 1 && g_wr_pushes == 1 && g_last_wr_idx == 42);
    assert(g_irq_enables == 1 && g_last_irq_mask == MT_INT_RX(MT_RXQ_RRO_RXDMAD_C));
    assert(atomic64_read(&ctx.rx.didx_pushes) == 1);
    /* #1949 P0/P1 #2-1: bound=true && enabled=false (SER/detach pause) MUST NOT
     * fall back to mt76_dma_rx_poll or re-enable IRQ! */
    ctx.rx.enabled = false;
    assert(mt7996_zte_woe_rxdmad_c_poll(&napi, 64) == 0);
    assert(g_host_poll_calls == 0 && g_irq_enables == 1);
    /* Only once bound=false (post synchronize_rcu) may it delegate to mt76_dma_rx_poll */
    ctx.rx.bound = false;
    assert(mt7996_zte_woe_rxdmad_c_poll(&napi, 64) == 63 && g_host_poll_calls == 1);
    ctx.rx.bound = true;
    ctx.rx.enabled = true;

    /* #1949 P1 #3: hw_didx != last_didx while EMI DIDX does not advance (done==0)
     * MUST exit cleanly via napi_complete_done(0) + irq_enable, NOT return budget forever! */
    regs.dma_idx = 55; /* differs from last_didx=42 while emi_dma stays 42 */
    assert(mt7996_zte_woe_rxdmad_c_poll(&napi, 64) == 0);
    assert(g_irq_enables == 2 && g_wr_pushes == 1);
    regs.dma_idx = 42;

    /* 3. Path A recycle_pa: valid reclaim, magic clear, duplicate rejection, SER count */
    u32 pa1 = install_buf(&dev, 3, 1);
    mt7996_zte_woe_rx_recycle_pa(&dev, 0, pa1);
    assert(g_pool_puts == 1 && g_rxwi_puts == 1 && atomic64_read(&ctx.rx.rls_ok) == 1);
    assert(g_tokens[3] == NULL);
    /* Second recycle on same PA sees cleared magic -> rls_bad_magic, NO double free */
    mt7996_zte_woe_rx_recycle_pa(&dev, 0, pa1);
    assert(g_pool_puts == 1 && atomic64_read(&ctx.rx.rls_bad_magic) == 1);

    /* Token already claimed by another path -> rls_miss, NO double free */
    u32 pa2 = install_buf(&dev, 4, 2);
    assert(mt76_rx_token_release(&dev.mt76, 4) == &g_rxwi[4]);
    mt7996_zte_woe_rx_recycle_pa(&dev, 0, pa2);
    assert(g_pool_puts == 1 && atomic64_read(&ctx.rx.rls_miss) == 1);

    /* SER recycle increments ser_recycles even on fallback ring_id=1 */
    u32 pa3 = install_buf(&dev, 5, 3);
    ctx.ser_in_progress = true;
    mt7996_zte_woe_rx_recycle_pa(&dev, 1, pa3);
    ctx.ser_in_progress = false;
    assert(g_pool_puts == 2 && atomic64_read(&ctx.rx.rls_ok) == 2);
    assert(atomic64_read(&ctx.rx.ser_recycles) == 1);

    /* 4. Path B trap_cb: 16B LE32 rxdmad_c, wrapper freed first, exact dma_sync len,
     * deliver_lock held across queue+poll_complete, and info->napi passed for GRO! */
    u32 pa4 = install_buf(&dev, 6, 4);
    struct mt76_rro_rxdmad_c dmad = {
        .data0 = cpu_to_le32(pa4),
        .data1 = cpu_to_le32(FIELD_PREP(RRO_RXDMAD_DATA1_SDL0_MASK, 128) |
                             RRO_RXDMAD_DATA1_LS_MASK),
        .data2 = cpu_to_le32(FIELD_PREP(RRO_RXDMAD_DATA2_RX_TOKEN_ID_MASK, 6)),
    };
    struct sk_buff wrap = make_trap_skb(&dmad);
    struct zte_wifi_rx_trap_info info = { .trap_type = 0x62, .napi = &idm_napi };
    mt7996_zte_woe_rx_trap_cb(&dev, &info, &wrap);
    assert(wrap.freed && g_wrapper_freed_before_deliver);
    assert(g_deliver_lock_held_on_queue && g_deliver_lock_held_on_complete);
    assert(g_last_poll_napi == &idm_napi && !ctx.rx.deliver_lock);
    assert(g_dma_syncs == 1 && g_last_dma_sync_pa == pa4 && g_last_dma_sync_len == 128U);
    assert(g_rx_check_calls == 1 && g_last_rx_check_data == (g_arena + 4 * 4096U + L1_CACHE_BYTES));
    assert(g_last_rx_check_len == 128);
    assert(g_deliveries == 1 && g_poll_completes == 1 && atomic64_read(&ctx.rx.trap_ok) == 1);
    assert(g_last_delivered->data == g_arena + 4 * 4096U + L1_CACHE_BYTES);
    assert(g_last_delivered->len == 128 && g_last_delivered->recycled);
    free(g_last_delivered);
    g_last_delivered = NULL;

    /* Duplicate trap on already-claimed token 6 -> trap_dup, NO double free */
    wrap = make_trap_skb(&dmad);
    mt7996_zte_woe_rx_trap_cb(&dev, &info, &wrap);
    assert(wrap.freed && atomic64_read(&ctx.rx.trap_dup) == 1 && g_deliveries == 1);

    /* REPEAT(1), OLDPKT(2), PN_CHK_FAIL(13), and MT_DMA_CTL_PN_CHK_FAIL drop cleanly */
    const u8 bad_reasons[3] = {
        MT_DMA_WED_IND_REASON_REPEAT,
        MT_DMA_WED_IND_REASON_OLDPKT,
        MT_DMA_WED_IND_REASON_PN_CHK_FAIL,
    };
    for (int i = 0; i < 3; i++) {
        u32 pa = install_buf(&dev, (u16)(7 + i), 5 + i);
        dmad = (struct mt76_rro_rxdmad_c){
            .data0 = cpu_to_le32(pa),
            .data1 = cpu_to_le32(FIELD_PREP(RRO_RXDMAD_DATA1_SDL0_MASK, 64) |
                                 RRO_RXDMAD_DATA1_LS_MASK),
            .data2 = cpu_to_le32(FIELD_PREP(RRO_RXDMAD_DATA2_RX_TOKEN_ID_MASK, 7 + i) |
                                 FIELD_PREP(RRO_RXDMAD_DATA2_IND_REASON_MASK, bad_reasons[i])),
        };
        wrap = make_trap_skb(&dmad);
        mt7996_zte_woe_rx_trap_cb(&dev, &info, &wrap);
        assert(wrap.freed);
    }
    u32 pa_pn = install_buf(&dev, 10, 8);
    dmad = (struct mt76_rro_rxdmad_c){
        .data0 = cpu_to_le32(pa_pn),
        .data1 = cpu_to_le32(FIELD_PREP(RRO_RXDMAD_DATA1_SDL0_MASK, 64) |
                             RRO_RXDMAD_DATA1_LS_MASK | MT_DMA_CTL_PN_CHK_FAIL),
        .data2 = cpu_to_le32(FIELD_PREP(RRO_RXDMAD_DATA2_RX_TOKEN_ID_MASK, 10)),
    };
    wrap = make_trap_skb(&dmad);
    mt7996_zte_woe_rx_trap_cb(&dev, &info, &wrap);
    assert(atomic64_read(&ctx.rx.trap_drop) == 4 && g_pool_puts == 6 && g_deliveries == 1);

    /* P2a: trap_cb rejects non-0x62 (e.g. legacy 0x63), reorder_flag=1, low_power_flag=1 */
    {
        struct zte_wifi_rx_trap_info bad_infos[3] = {
            { .trap_type = 0x63 },
            { .trap_type = 0x62, .reorder_flag = 1 },
            { .trap_type = 0x62, .low_power_flag = 1 },
        };
        for (int i = 0; i < 3; i++) {
            wrap = make_trap_skb(&dmad);
            mt7996_zte_woe_rx_trap_cb(&dev, &bad_infos[i], &wrap);
            assert(wrap.freed);
        }
        assert(atomic64_read(&ctx.rx.trap_drop) == 7 && g_deliveries == 1);
    }

    /* Multi-fragment assembly on independent trap_head (LS=0 then LS=1, trap 0x62) */
    u32 pa_f0 = install_buf(&dev, 11, 9);
    u32 pa_f1 = install_buf(&dev, 12, 10);
    dmad = (struct mt76_rro_rxdmad_c){
        .data0 = cpu_to_le32(pa_f0),
        .data1 = cpu_to_le32(FIELD_PREP(RRO_RXDMAD_DATA1_SDL0_MASK, 1000)), /* LS=0 */
        .data2 = cpu_to_le32(FIELD_PREP(RRO_RXDMAD_DATA2_RX_TOKEN_ID_MASK, 11)),
    };
    wrap = make_trap_skb(&dmad);
    info = (struct zte_wifi_rx_trap_info){ .trap_type = 0x62 };
    mt7996_zte_woe_rx_trap_cb(&dev, &info, &wrap);
    assert(ctx.rx.trap_head != NULL && g_deliveries == 1);
    dmad = (struct mt76_rro_rxdmad_c){
        .data0 = cpu_to_le32(pa_f1),
        .data1 = cpu_to_le32(FIELD_PREP(RRO_RXDMAD_DATA1_SDL0_MASK, 400) |
                             RRO_RXDMAD_DATA1_LS_MASK),
        .data2 = cpu_to_le32(FIELD_PREP(RRO_RXDMAD_DATA2_RX_TOKEN_ID_MASK, 12)),
    };
    wrap = make_trap_skb(&dmad);
    mt7996_zte_woe_rx_trap_cb(&dev, &info, &wrap);
    assert(ctx.rx.trap_head == NULL && g_deliveries == 2 && atomic64_read(&ctx.rx.trap_ok) == 2);
    assert(g_last_delivered->len == 1400 && g_last_delivered->shinfo.nr_frags == 1);
    assert(g_last_delivered->shinfo.frags[0].offset == L1_CACHE_BYTES);
    assert(g_last_delivered->shinfo.frags[0].len == 400);
    free(g_last_delivered);
    g_last_delivered = NULL;

    /* P1 #4: Multi-segment head followed by PN_CHK_FAIL tail MUST flush trap_head
     * so next valid trapped frame is NOT corrupted by splicing onto dead head. */
    u32 pa_d0 = install_buf(&dev, 13, 11);
    u32 pa_d1 = install_buf(&dev, 14, 12);
    u32 pa_ok = install_buf(&dev, 15, 13);
    dmad = (struct mt76_rro_rxdmad_c){
        .data0 = cpu_to_le32(pa_d0),
        .data1 = cpu_to_le32(FIELD_PREP(RRO_RXDMAD_DATA1_SDL0_MASK, 900)), /* LS=0 */
        .data2 = cpu_to_le32(FIELD_PREP(RRO_RXDMAD_DATA2_RX_TOKEN_ID_MASK, 13)),
    };
    wrap = make_trap_skb(&dmad);
    mt7996_zte_woe_rx_trap_cb(&dev, &info, &wrap);
    assert(ctx.rx.trap_head != NULL);
    dmad = (struct mt76_rro_rxdmad_c){
        .data0 = cpu_to_le32(pa_d1),
        .data1 = cpu_to_le32(FIELD_PREP(RRO_RXDMAD_DATA1_SDL0_MASK, 100) |
                             RRO_RXDMAD_DATA1_LS_MASK | MT_DMA_CTL_PN_CHK_FAIL),
        .data2 = cpu_to_le32(FIELD_PREP(RRO_RXDMAD_DATA2_RX_TOKEN_ID_MASK, 14)),
    };
    wrap = make_trap_skb(&dmad);
    int prev_data_frees = g_data_frees;
    mt7996_zte_woe_rx_trap_cb(&dev, &info, &wrap);
    assert(ctx.rx.trap_head == NULL && g_data_frees == prev_data_frees + 1);
    /* Next valid frame delivers uncorrupted as a standalone single-frag skb */
    dmad = (struct mt76_rro_rxdmad_c){
        .data0 = cpu_to_le32(pa_ok),
        .data1 = cpu_to_le32(FIELD_PREP(RRO_RXDMAD_DATA1_SDL0_MASK, 120) |
                             RRO_RXDMAD_DATA1_LS_MASK),
        .data2 = cpu_to_le32(FIELD_PREP(RRO_RXDMAD_DATA2_RX_TOKEN_ID_MASK, 15)),
    };
    wrap = make_trap_skb(&dmad);
    mt7996_zte_woe_rx_trap_cb(&dev, &info, &wrap);
    assert(g_deliveries == 3 && g_last_delivered->len == 120 && g_last_delivered->shinfo.nr_frags == 0);
    free(g_last_delivered);
    g_last_delivered = NULL;

    /* P1 #4: Multi-segment head on BAND0 followed by frame on BAND1 flushes stale head */
    u32 pa_b0 = install_buf_q(&dev, 16, 14, MT_RXQ_RRO_BAND0);
    u32 pa_b1 = install_buf_q(&dev, 17, 15, MT_RXQ_RRO_BAND1);
    dmad = (struct mt76_rro_rxdmad_c){
        .data0 = cpu_to_le32(pa_b0),
        .data1 = cpu_to_le32(FIELD_PREP(RRO_RXDMAD_DATA1_SDL0_MASK, 800)), /* LS=0 */
        .data2 = cpu_to_le32(FIELD_PREP(RRO_RXDMAD_DATA2_RX_TOKEN_ID_MASK, 16)),
    };
    wrap = make_trap_skb(&dmad);
    mt7996_zte_woe_rx_trap_cb(&dev, &info, &wrap);
    assert(ctx.rx.trap_head != NULL);
    prev_data_frees = g_data_frees;
    dmad = (struct mt76_rro_rxdmad_c){
        .data0 = cpu_to_le32(pa_b1),
        .data1 = cpu_to_le32(FIELD_PREP(RRO_RXDMAD_DATA1_SDL0_MASK, 96) |
                             RRO_RXDMAD_DATA1_LS_MASK),
        .data2 = cpu_to_le32(FIELD_PREP(RRO_RXDMAD_DATA2_RX_TOKEN_ID_MASK, 17)),
    };
    wrap = make_trap_skb(&dmad);
    mt7996_zte_woe_rx_trap_cb(&dev, &info, &wrap);
    assert(ctx.rx.trap_head == NULL && g_data_frees == prev_data_frees + 1);
    assert(g_deliveries == 4 && g_last_delivered->len == 96 && g_last_delivered->shinfo.nr_frags == 0);
    free(g_last_delivered);
    g_last_delivered = NULL;

    /* P1 #4 + #1857 §4b: trap_dup, tok mismatch, rxchk, len sub-counters + trap_head flush */
    u32 pa_dup_h = install_buf(&dev, 18, 16);
    dmad = (struct mt76_rro_rxdmad_c){
        .data0 = cpu_to_le32(pa_dup_h),
        .data1 = cpu_to_le32(FIELD_PREP(RRO_RXDMAD_DATA1_SDL0_MASK, 600)), /* LS=0 */
        .data2 = cpu_to_le32(FIELD_PREP(RRO_RXDMAD_DATA2_RX_TOKEN_ID_MASK, 18)),
    };
    wrap = make_trap_skb(&dmad);
    mt7996_zte_woe_rx_trap_cb(&dev, &info, &wrap);
    assert(ctx.rx.trap_head != NULL);
    /* Already-released token 18 triggers trap_dup and flushes trap_head */
    prev_data_frees = g_data_frees;
    wrap = make_trap_skb(&dmad);
    mt7996_zte_woe_rx_trap_cb(&dev, &info, &wrap);
    assert(ctx.rx.trap_head == NULL && g_data_frees == prev_data_frees + 1);
    assert(atomic64_read(&ctx.rx.trap_dup) == 2);

    /* rx_check returning false increments trap_drop_rxchk */
    u32 pa_chk = install_buf(&dev, 19, 17);
    dmad = (struct mt76_rro_rxdmad_c){
        .data0 = cpu_to_le32(pa_chk),
        .data1 = cpu_to_le32(FIELD_PREP(RRO_RXDMAD_DATA1_SDL0_MASK, 64) |
                             RRO_RXDMAD_DATA1_LS_MASK),
        .data2 = cpu_to_le32(FIELD_PREP(RRO_RXDMAD_DATA2_RX_TOKEN_ID_MASK, 19)),
    };
    g_rx_check_ret = false;
    wrap = make_trap_skb(&dmad);
    mt7996_zte_woe_rx_trap_cb(&dev, &info, &wrap);
    g_rx_check_ret = true;

    /* 5. MLO Link-MAC (TA) alias add / refresh / sync / clear + -ENODEV transient */
    assert(mt7996_mlo_transient(-ENODEV));
    assert(mt7996_mlo_transient(-EAGAIN) && mt7996_mlo_transient(-EBUSY));
    assert(!mt7996_mlo_transient(-EINVAL) && !mt7996_mlo_transient(-EOPNOTSUPP));

    /* #1949 P1 #3: flush_amsdu frees pending rx_amsdu[MT_RXQ_RRO_RXDMAD_C] across bands */
    struct sk_buff *amsdu0 = build_skb(g_arena, 4096);
    struct sk_buff *amsdu1 = build_skb(g_arena + 4096, 4096);
    phy0.rx_amsdu[MT_RXQ_RRO_RXDMAD_C].head = amsdu0;
    phy0.rx_amsdu[MT_RXQ_RRO_RXDMAD_C].tail = &amsdu0;
    phy1.rx_amsdu[MT_RXQ_RRO_RXDMAD_C].head = amsdu1;
    phy1.rx_amsdu[MT_RXQ_RRO_RXDMAD_C].tail = &amsdu1;
    prev_data_frees = g_data_frees;
    mt7996_zte_woe_rx_flush_amsdu(&dev);
    assert(g_data_frees == prev_data_frees + 2);
    assert(!phy0.rx_amsdu[MT_RXQ_RRO_RXDMAD_C].head && !phy0.rx_amsdu[MT_RXQ_RRO_RXDMAD_C].tail);
    assert(!phy1.rx_amsdu[MT_RXQ_RRO_RXDMAD_C].head && !phy1.rx_amsdu[MT_RXQ_RRO_RXDMAD_C].tail);
    assert(!ctx.rx.deliver_lock);

    struct ieee80211_link_sta l0 = { .addr = {0x02, 0, 0, 0, 0, 0x01} }; /* same as MLD */
    struct ieee80211_link_sta l1 = { .addr = {0x02, 0, 0, 0, 0, 0x11} }; /* distinct 2G TA */
    struct ieee80211_link_sta l2 = { .addr = {0x02, 0, 0, 0, 0, 0x22} }; /* distinct 5G TA */
    struct mt7996_sta msta_ta = { .deflink.woe_vport = 0 };
    struct ieee80211_sta sta = {
        .drv_priv = &msta_ta,
        .addr = {0x02, 0, 0, 0, 0, 0x01},
        .mlo = true,
        .valid_links = BIT(0) | BIT(1),
        .deflink = { .addr = {0x02, 0, 0, 0, 0, 0x01} },
        .link = { [0] = &l0, [1] = &l1, [2] = &l2 },
    };
    /* sta_ta_sync is a no-op while unbound (woe_vport == 0) */
    mt7996_zte_woe_sta_ta_sync(&dev, &sta);
    assert(g_ta_add_calls == 0 && ferro_wifi_rro_ta_count(ctx.kcore) == 0);
    /* Once bound, dynamic link addition (add l2) syncs both TA aliases cleanly */
    msta_ta.deflink.woe_vport = 19;
    mt7996_zte_woe_sta_ta_sync(&dev, &sta);
    assert(g_ta_add_calls == 1 && ferro_wifi_rro_ta_count(ctx.kcore) == 1);
    sta.valid_links = BIT(0) | BIT(1) | BIT(2);
    mt7996_zte_woe_sta_ta_sync(&dev, &sta);
    assert(g_ta_del_calls == 1 && g_ta_add_calls == 3 && ferro_wifi_rro_ta_count(ctx.kcore) == 2);
    /* Re-sync refreshes cleanly without leaking slots or inflating ta_alias_cnt */
    mt7996_zte_woe_add_ta_aliases(&ctx, &sta);
    assert(g_ta_del_calls == 3 && g_ta_add_calls == 5 && ferro_wifi_rro_ta_count(ctx.kcore) == 2);

    /* 6. Debugfs woe_rx shows all 11 base fields + 9 trap_drop_reasons (exact sum) */
    struct seq_file sf = {0};
    mt7996_zte_woe_rx_debugfs_show(&dev, &sf);
    assert(strstr(sf.buf, "enabled=1 ") != NULL);
    assert(strstr(sf.buf, "rls_ok=2 ") != NULL);
    assert(strstr(sf.buf, "rls_miss=1 ") != NULL);
    assert(strstr(sf.buf, "rls_bad_magic=1 ") != NULL);
    assert(strstr(sf.buf, "trap_ok=4 ") != NULL);
    assert(strstr(sf.buf, "trap_drop=9 ") != NULL);
    assert(strstr(sf.buf, "trap_dup=2 ") != NULL);
    assert(strstr(sf.buf, "didx_pushes=1 ") != NULL);
    assert(strstr(sf.buf, "cidx_updates=3 ") != NULL);
    assert(strstr(sf.buf, "ta_aliases=2 ") != NULL);
    assert(strstr(sf.buf, "ser_recycles=1 ") != NULL);
    assert(strstr(sf.buf, "trap_drop_reasons=hdr:3,tok:0,rep:1,old:1,pn:3,len:0,frag:0,rxchk:1,oom:0 ") != NULL);
    /* Verify !ctx zeroed debugfs template also includes trap_drop_reasons */
    dev.mt76.woe = NULL;
    struct seq_file sf0 = {0};
    mt7996_zte_woe_rx_debugfs_show(&dev, &sf0);
    assert(strstr(sf0.buf, "trap_drop_reasons=hdr:0,tok:0,rep:0,old:0,pn:0,len:0,frag:0,rxchk:0,oom:0 ") != NULL);
    dev.mt76.woe = &ctx;

    mt7996_zte_woe_sta_ta_clear(&dev, &sta);
    assert(g_ta_del_calls == 5 && ferro_wifi_rro_ta_count(ctx.kcore) == 0);

    /* Unaligned sdp0_pa must fail cleanly without deriving or dereferencing an unaligned tag */
    int puts_before = g_pool_puts;
    mt7996_zte_woe_rx_recycle_pa(&dev, 0, pa1 + 4U);
    assert(g_pool_puts == puts_before && atomic64_read(&ctx.rx.rls_bad_magic) == 2);
    assert(!g_rcu && !ctx.rx.trap_lock && !ctx.rx.deliver_lock && !ctx.rx.ta_lock);
    free(kcore_buf);
    return 0;
}
"""
        cflags, ldflags = kcore_link_args("ferro-wifi-kcore")
        with tempfile.TemporaryDirectory() as tmp:
            exe = Path(tmp) / "test_woe_rx_runtime"
            subprocess.run(
                [
                    "cc", "-std=gnu11", "-O2", "-Wall", "-Wextra", "-Werror",
                    "-Wno-unused-function", "-Wno-unused-parameter", "-Wno-sign-compare",
                    *cflags, "-x", "c", "-", "-x", "none", *ldflags, "-o", str(exe),
                ],
                input=harness,
                text=True,
                check=True,
            )
            subprocess.run([str(exe)], check=True, timeout=8)

    def test_c_runtime_rx_rate_parser(self):
        mcu_added = extract_added_code(self.patch_274, "mt7996/mcu.c")
        rx_rate_fn = extract_c_func(mcu_added, "static void\nmt7996_mcu_update_rx_rate(")
        harness = r"""
#include <assert.h>
#include <stdint.h>
#include <string.h>

typedef uint8_t u8;
typedef uint16_t u16, __le16;
typedef uint32_t u32;
#define BIT(n) (1U << (n))
#define ARRAY_SIZE(a) (sizeof(a) / sizeof((a)[0]))
enum {
    MT_PHY_TYPE_CCK,
    MT_PHY_TYPE_OFDM,
    MT_PHY_TYPE_HT,
    MT_PHY_TYPE_HT_GF,
    MT_PHY_TYPE_VHT,
    MT_PHY_TYPE_HE_SU = 8,
    MT_PHY_TYPE_HE_EXT_SU,
    MT_PHY_TYPE_HE_TB,
    MT_PHY_TYPE_HE_MU,
    MT_PHY_TYPE_EHT_SU = 13,
    MT_PHY_TYPE_EHT_TRIG,
    MT_PHY_TYPE_EHT_MU,
};
enum {
    IEEE80211_STA_RX_BW_20,
    IEEE80211_STA_RX_BW_40,
    IEEE80211_STA_RX_BW_80,
    IEEE80211_STA_RX_BW_160,
    IEEE80211_STA_RX_BW_320,
};
enum {
    RATE_INFO_BW_20,
    RATE_INFO_BW_40,
    RATE_INFO_BW_80,
    RATE_INFO_BW_160,
    RATE_INFO_BW_320,
};
enum {
    RATE_INFO_FLAGS_MCS = 1,
    RATE_INFO_FLAGS_VHT_MCS = 2,
    RATE_INFO_FLAGS_SHORT_GI = 4,
    RATE_INFO_FLAGS_HE_MCS = 16,
    RATE_INFO_FLAGS_EHT_MCS = 128,
};
enum { NL80211_RATE_INFO_HE_GI_3_2 = 2, NL80211_RATE_INFO_EHT_GI_3_2 = 2 };
struct rate_info { u16 flags, legacy; u8 bw, nss, mcs, he_gi, eht_gi; };
struct all_sta_trx_rate {
    u8 rx_rate, rx_mode, rx_nsts, rx_gi, rx_coding, rx_stbc, rx_bw;
};
""" + rx_rate_fn + r"""
int main(void) {
    struct rate_info r = {0};

    /* EHT SU MCS13, 2SS, 320 MHz, GI 0.8us */
    struct all_sta_trx_rate row = {
        .rx_mode = MT_PHY_TYPE_EHT_SU, .rx_rate = 13, .rx_nsts = 1,
        .rx_gi = 0, .rx_coding = 1, .rx_stbc = 0, .rx_bw = IEEE80211_STA_RX_BW_320,
    };
    mt7996_mcu_update_rx_rate(&r, &row);
    assert(r.flags == RATE_INFO_FLAGS_EHT_MCS && r.mcs == 13 && r.nss == 2);
    assert(r.bw == RATE_INFO_BW_320 && r.eht_gi == 0 && r.legacy == 0);

    /* VHT MCS9, STBC with nsts=1 -> nss=1, SGI, 80 MHz */
    row = (struct all_sta_trx_rate){
        .rx_mode = MT_PHY_TYPE_VHT, .rx_rate = 9, .rx_nsts = 1,
        .rx_gi = 1, .rx_coding = 1, .rx_stbc = 1, .rx_bw = IEEE80211_STA_RX_BW_80,
    };
    mt7996_mcu_update_rx_rate(&r, &row);
    assert(r.flags == (RATE_INFO_FLAGS_VHT_MCS | RATE_INFO_FLAGS_SHORT_GI));
    assert(r.mcs == 9 && r.nss == 1 && r.bw == RATE_INFO_BW_80);

    /* HE SU MCS11, 2SS, GI 1.6us, 160 MHz */
    row = (struct all_sta_trx_rate){
        .rx_mode = MT_PHY_TYPE_HE_SU, .rx_rate = 11, .rx_nsts = 1,
        .rx_gi = 1, .rx_coding = 1, .rx_stbc = 0, .rx_bw = IEEE80211_STA_RX_BW_160,
    };
    mt7996_mcu_update_rx_rate(&r, &row);
    assert(r.flags == RATE_INFO_FLAGS_HE_MCS && r.mcs == 11 && r.nss == 2);
    assert(r.he_gi == 1 && r.bw == RATE_INFO_BW_160);

    /* Malformed row (rx_coding > 1 or invalid MCS) preserves previous rate */
    struct rate_info prev = r;
    row.rx_coding = 3;
    mt7996_mcu_update_rx_rate(&r, &row);
    assert(memcmp(&r, &prev, sizeof(r)) == 0);
    row.rx_coding = 1;
    row.rx_rate = 15;
    mt7996_mcu_update_rx_rate(&r, &row);
    assert(memcmp(&r, &prev, sizeof(r)) == 0);

    /* CCK short preamble bit masked cleanly (idx = 3 -> 11 Mbps = 110) */
    row = (struct all_sta_trx_rate){
        .rx_mode = MT_PHY_TYPE_CCK, .rx_rate = 3 | BIT(2), .rx_bw = IEEE80211_STA_RX_BW_20,
    };
    mt7996_mcu_update_rx_rate(&r, &row);
    assert(r.legacy == 110 && r.flags == 0 && r.bw == RATE_INFO_BW_20);
    return 0;
}
"""
        with tempfile.TemporaryDirectory() as tmp:
            exe = Path(tmp) / "test_rx_rate"
            subprocess.run(
                [
                    "cc", "-std=gnu11", "-O2", "-Wall", "-Wextra", "-Werror",
                    "-x", "c", "-", "-o", str(exe),
                ],
                input=harness,
                text=True,
                check=True,
            )
            subprocess.run([str(exe)], check=True, timeout=8)


if __name__ == "__main__":
    unittest.main()
