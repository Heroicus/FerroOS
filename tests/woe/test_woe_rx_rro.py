# SPDX-License-Identifier: GPL-2.0-only
"""Offline verification for MT7993 HW RRO 3.1 unified rxdmad_c WOE RX (D-16c).

Validates both structural invariants (patch 274, ABI alignment, EAPOL 0x888e
blacklist, 64B cacheline headroom isolation, SER/rmmod ordering, control-plane
closure) and compiled C runtime behavior of the real zte_woe.c / mcu.c code.
"""
import os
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


def apply_all_mt76_patches(archive: Path, work: Path) -> None:
    subprocess.run(
        ["tar", "--zstd", "-xf", str(archive), "--strip-components=1", "-C", str(work)],
        check=True,
    )
    for patch_dir in (MT76 / "patches", WOE_DIR / "patches"):
        for patch in sorted(patch_dir.glob("*.patch")):
            res = subprocess.run(
                ["patch", "-p1", "-f", "-F", "0", "-i", str(patch)],
                cwd=work,
                text=True,
                capture_output=True,
            )
            if res.returncode != 0:
                raise AssertionError(
                    f"Patch {patch.name} failed with --fuzz=0:\n{res.stdout}\n{res.stderr}"
                )
            if "with fuzz" in res.stdout or "offset" in res.stdout:
                raise AssertionError(
                    f"Patch {patch.name} applied with fuzz/offset:\n{res.stdout}"
                )


class WoeRxRroTests(unittest.TestCase):
    def setUp(self):
        self.woe_c = WOE_C.read_text()
        self.woe_h = WOE_H.read_text()
        self.patch_274 = PATCH_274.read_text()

    def test_frozen_c_abi_and_module_param(self):
        # Module parameter zte_woe_rx (bool, 0444, default true) for A/B switch.
        self.assertRegex(self.woe_c, r"static\s+bool\s+zte_woe_rx\s*=\s*true;")
        self.assertRegex(self.woe_c, r"module_param\(zte_woe_rx,\s*bool,\s*0444\);")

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
        for token in ("zte_woe_rx", "MT76_HWRRO_V3_1", "is_mt7990",
                      "READ_ONCE(mdev->woe)", "ctx->rx.failed"):
            self.assertIn(token, use_emi)

    def test_headroom_cacheline_isolation_and_emi_layout(self):
        # 16B tag in independent 64B cacheline (buf+0), SDP0 at buf+64.
        self.assertIn("#define MT76_ZTE_WOE_RX_TAG_MAGIC\t0x574f4552U", self.patch_274)
        self.assertIn("BUILD_BUG_ON(sizeof(*tag) != 16);", self.patch_274)
        self.assertIn("BUILD_BUG_ON(sizeof(*tag) > L1_CACHE_BYTES);", self.patch_274)
        self.assertIn("upper_32_bits(qbuf.addr)", self.patch_274)

        # dma_sync_single_for_cpu length fixed to SKB_WITH_OVERHEAD - buf_offset
        # in both dma.c (host/fallback) and zte_woe.c (trap Path B).
        self.assertIn("SKB_WITH_OVERHEAD(q->buf_size) - q->buf_offset", self.patch_274)
        self.assertIn("SKB_WITH_OVERHEAD(q->buf_size) - q->buf_offset", self.woe_c)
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
        ser_resume_fail = ser_resume[ser_resume.index("fail:"):]
        self.assertLess(
            ser_resume_fail.index("zte_woe_rx_rro_ser_part1(0)"),
            ser_resume_fail.index("woe_enable(i, 0U)"),
        )

        # P1 #3: rx_start strips stale MT_QFLAG_EMI_EN and reverts 0xa604 on !use_emi fallback.
        rx_start = extract_c_func(self.woe_c, "bool mt7996_zte_woe_rx_start(")
        early_fallback = rx_start[:rx_start.index("if (!q->ndesc")]
        self.assertIn("q->flags & MT_QFLAG_EMI_EN", early_fallback)
        self.assertIn("q->flags &= ~MT_QFLAG_EMI_EN;", early_fallback)
        self.assertIn("q->emi_cpu_idx = NULL;", early_fallback)
        self.assertIn("mt7996_rro_hw_init(dev);", early_fallback)
        self.assertIn("mt76_queue_reset(dev, q, true);", early_fallback)

        # P2b: reconcile clears driver-side MLO TA aliases when retiring stale vport.
        reconcile = extract_c_func(self.woe_c, "void mt7996_zte_woe_reconcile(")
        self.assertIn("mt7996_zte_woe_del_ta_aliases(ctx, sta->addr);", reconcile)

        # P2c: mac_reset_work detaches WOE before mt7996_dma_start when !recovered.
        self.assertIn("if (!recovered)\n+\t\tmt7996_zte_woe_ser_resume(dev, false);",
                      self.patch_274)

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

        # Detach sequence: disable flag -> rro_unbind -> unregister trap -> unregister recycle,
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
        self.assertIn("mt7996_zte_woe_del_ta_aliases(ctx, NULL);", detach)

        # Control plane: MLD/MLO link_sta_statistics + sta_statistics + jiffies?:1UL + debugfs woe_rx.
        self.assertIn("mt7996_zte_woe_sta_ta_clear(dev, sta);", self.patch_274)
        self.assertIn("NL80211_STA_INFO_INACTIVE_TIME", self.patch_274)
        self.assertIn("NL80211_STA_INFO_RX_BITRATE", self.patch_274)
        self.assertIn("NL80211_STA_INFO_RX_BYTES64", self.patch_274)
        self.assertIn("NL80211_STA_INFO_SIGNAL", self.patch_274)
        self.assertIn("u16 valid_links = READ_ONCE(sta->valid_links);", self.patch_274)
        self.assertIn("if (!valid_links || id >= IEEE80211_MLD_MAX_NUM_LINKS ||", self.patch_274)
        self.assertIn("bool has_links = !!READ_ONCE(sta->valid_links);", self.patch_274)
        self.assertIn("if (!has_links) {", self.patch_274)
        self.assertIn("WRITE_ONCE(wcid->last_active, jiffies ?: 1UL);", self.patch_274)
        self.assertIn("mt7996_mac_sta_poll(phy->dev);", self.patch_274)
        self.assertIn('debugfs_create_file("woe_rx", 0400', self.patch_274)

    def test_patch_stack_zero_fuzz_and_eapol_blacklist(self):
        archive_env = os.environ.get("MT76_ARCHIVE", "")
        if not archive_env or not Path(archive_env).is_file():
            self.skipTest("Set MT76_ARCHIVE to mt76 tarball to verify full patch stack")

        with tempfile.TemporaryDirectory() as tmp:
            work = Path(tmp)
            apply_all_mt76_patches(Path(archive_env), work)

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

            # Verify rmmod order in patched mt7996/init.c: unregister -> quiesce -> mcu_exit -> dma_cleanup.
            init_c = (work / "mt7996/init.c").read_text()
            unreg_fn = extract_c_func(init_c, "void mt7996_unregister_device(")
            rmmod_steps = [
                "mt76_unregister_device(&dev->mt76);",
                "mt7996_zte_woe_quiesce(dev, false);",
                "mt7996_mcu_exit(dev);",
                "mt7996_dma_cleanup(dev);",
            ]
            last_pos = -1
            for step in rmmod_steps:
                pos = unreg_fn.index(step)
                self.assertGreater(pos, last_pos, f"rmmod order violated at: {step}")
                last_pos = pos

            # Verify mt76_rx_complete safely handles napi == NULL (used by trap_cb).
            mac80211_c = (work / "mac80211.c").read_text()
            rx_comp = extract_c_func(mac80211_c, "void mt76_rx_complete(")
            self.assertIn("if (!napi)", rx_comp)
            self.assertIn("netif_receive_skb_list(", rx_comp)

    def test_c_runtime_recycle_trap_doorbell_and_ta_aliases(self):
        # Extract real C functions directly from zte_woe.c and exercise every path.
        extracted = "\n".join([
            extract_c_func(self.woe_c, "static void mt7996_zte_woe_del_ta_aliases("),
            extract_c_func(self.woe_c, "static void mt7996_zte_woe_add_ta_aliases("),
            extract_c_func(self.woe_c, "void mt7996_zte_woe_sta_ta_clear("),
            extract_c_func(self.woe_c, "static void mt7996_zte_woe_rx_drop_trap_head("),
            extract_c_func(self.woe_c, "static void mt7996_zte_woe_rx_rd_cb("),
            extract_c_func(self.woe_c, "static void mt7996_zte_woe_rx_recycle_pa("),
            extract_c_func(self.woe_c, "static void mt7996_zte_woe_rx_trap_cb("),
            extract_c_func(self.woe_c, "int mt7996_zte_woe_rxdmad_c_poll("),
            extract_c_func(self.woe_c, "void mt7996_zte_woe_rx_debugfs_show("),
        ])

        harness = r"""
#include <assert.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

typedef uint8_t u8;
typedef uint16_t u16, __le16;
typedef uint32_t u32, __le32;
typedef uint64_t u64;
typedef uintptr_t phys_addr_t;
typedef uint64_t dma_addr_t;
typedef int atomic_t;
typedef long long atomic64_t;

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
#define unlikely(x) (x)
#define likely(x) (x)
#define READ_ONCE(x) (x)
#define WRITE_ONCE(x, v) ((x) = (v))
#define dma_rmb() do {} while (0)
#define dma_wmb() do {} while (0)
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

struct zte_wifi_rx_trap_info {
    u8 trap_type;
    u8 trap_reason;
    u8 source_port;
    u8 reorder_flag;
    u8 low_power_flag;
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
};

struct mt7996_zte_woe_ctx {
    bool ser_in_progress;
    struct mt7996_zte_woe_rx rx;
};

struct mt76_driver_ops {
    bool (*rx_check)(void *dev, void *data, int len);
};

struct mt76_dev {
    int dev;
    int dma_dev;
    struct mt76_driver_ops *drv;
    struct mt7996_zte_woe_ctx *woe;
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

struct ieee80211_sta {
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
    (void)m; (void)info;
    assert(g_rcu == 1 && qid == MT_RXQ_RRO_RXDMAD_C && skb && !skb->is_wrapper);
    g_deliveries++;
    g_last_delivered = skb;
    g_wrapper_freed_before_deliver = (g_wrapper_frees > 0);
}
static void mt76_rx_poll_complete(struct mt76_dev *m, int qid, struct napi_struct *napi) {
    (void)m;
    assert(g_rcu == 1 && qid == MT_RXQ_RRO_RXDMAD_C && napi == NULL);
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
    (void)d;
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
    struct mt7996_wed_rro_emi emi_cpu = {0}, emi_dma = {0};
    struct mt76_queue_regs regs = {0};
    struct mt76_driver_ops drv = { .rx_check = mock_rx_check };
    struct net_device ndev = { .mdev = &dev.mt76 };
    struct napi_struct napi = { .dev = &ndev };

    dev.mt76.drv = &drv;
    dev.mt76.woe = &ctx;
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
    /* Fallback when rx.enabled == false delegates cleanly to mt76_dma_rx_poll */
    ctx.rx.enabled = false;
    assert(mt7996_zte_woe_rxdmad_c_poll(&napi, 64) == 63 && g_host_poll_calls == 1);
    ctx.rx.enabled = true;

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

    /* 4. Path B trap_cb: 16B LE32 rxdmad_c, wrapper freed first, exact dma_sync len, napi=NULL */
    u32 pa4 = install_buf(&dev, 6, 4);
    struct mt76_rro_rxdmad_c dmad = {
        .data0 = cpu_to_le32(pa4),
        .data1 = cpu_to_le32(FIELD_PREP(RRO_RXDMAD_DATA1_SDL0_MASK, 128) |
                             RRO_RXDMAD_DATA1_LS_MASK),
        .data2 = cpu_to_le32(FIELD_PREP(RRO_RXDMAD_DATA2_RX_TOKEN_ID_MASK, 6)),
    };
    struct sk_buff wrap = make_trap_skb(&dmad);
    struct zte_wifi_rx_trap_info info = { .trap_type = 0x62 };
    mt7996_zte_woe_rx_trap_cb(&dev, &info, &wrap);
    assert(wrap.freed && g_wrapper_freed_before_deliver);
    assert(g_dma_syncs == 1 && g_last_dma_sync_pa == pa4 && g_last_dma_sync_len == 1800U);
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
    assert(ctx.rx.trap_head != NULL && ctx.rx.trap_head_qid == MT_RXQ_RRO_BAND0);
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
    assert(ctx.rx.trap_head != NULL && ctx.rx.trap_head_qid == MT_RXQ_RRO_BAND0);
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

    /* 5. MLO Link-MAC (TA) alias add / refresh / clear */
    struct ieee80211_link_sta l0 = { .addr = {0x02, 0, 0, 0, 0, 0x01} }; /* same as MLD */
    struct ieee80211_link_sta l1 = { .addr = {0x02, 0, 0, 0, 0, 0x11} }; /* distinct 2G TA */
    struct ieee80211_link_sta l2 = { .addr = {0x02, 0, 0, 0, 0, 0x22} }; /* distinct 5G TA */
    struct ieee80211_sta sta = {
        .addr = {0x02, 0, 0, 0, 0, 0x01},
        .mlo = true,
        .valid_links = BIT(0) | BIT(1) | BIT(2),
        .deflink = { .addr = {0x02, 0, 0, 0, 0, 0x01} },
        .link = { [0] = &l0, [1] = &l1, [2] = &l2 },
    };
    mt7996_zte_woe_add_ta_aliases(&ctx, &sta);
    assert(g_ta_add_calls == 2 && atomic_read(&ctx.rx.ta_alias_cnt) == 2);
    /* Re-sync refreshes cleanly without leaking slots or inflating ta_alias_cnt */
    mt7996_zte_woe_add_ta_aliases(&ctx, &sta);
    assert(g_ta_del_calls == 2 && g_ta_add_calls == 4 && atomic_read(&ctx.rx.ta_alias_cnt) == 2);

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
    assert(strstr(sf.buf, "trap_drop_reasons=hdr:3,tok:0,rep:1,old:1,pn:3,len:0,frag:0,rxchk:1,oom:0\n") != NULL);
    /* Verify !ctx zeroed debugfs template also includes trap_drop_reasons */
    dev.mt76.woe = NULL;
    struct seq_file sf0 = {0};
    mt7996_zte_woe_rx_debugfs_show(&dev, &sf0);
    assert(strstr(sf0.buf, "trap_drop_reasons=hdr:0,tok:0,rep:0,old:0,pn:0,len:0,frag:0,rxchk:0,oom:0\n") != NULL);
    dev.mt76.woe = &ctx;

    mt7996_zte_woe_sta_ta_clear(&dev, &sta);
    assert(g_ta_del_calls == 4 && atomic_read(&ctx.rx.ta_alias_cnt) == 0);
    assert(!g_rcu && !ctx.rx.trap_lock && !ctx.rx.ta_lock);
    return 0;
}
"""
        with tempfile.TemporaryDirectory() as tmp:
            exe = Path(tmp) / "test_woe_rx_runtime"
            subprocess.run(
                [
                    "cc", "-std=gnu11", "-O2", "-Wall", "-Wextra", "-Werror",
                    "-Wno-unused-function", "-Wno-unused-parameter", "-Wno-sign-compare",
                    "-x", "c", "-", "-o", str(exe),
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
