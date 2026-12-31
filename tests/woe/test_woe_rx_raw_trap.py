# SPDX-License-Identifier: GPL-2.0-only
"""Fast (<1s) offline replay and C11 runtime verification for patch 781 and WOE RX raw trap fastpath."""
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile
import unittest

sys.dont_write_bytecode = True

ROOT = Path(__file__).resolve().parents[2]
if __package__:
    from .mt76_source import LINUX_ERRNO_SHIM, kcore_link_args
else:
    from mt76_source import LINUX_ERRNO_SHIM, kcore_link_args
ZTE_PATCHES = ROOT / "target/linux/zte/patches-7.3"
PATCH_781 = ZTE_PATCHES / "781-net-zx279133-woe-rx-raw-trap-fastpath.patch"
WOE_C = ROOT / "package/kernel/mt76/woe/zte_woe.c"
MT76_MK = ROOT / "package/kernel/mt76/Makefile"

PATCH_781_TARGETS = (
    "include/linux/zte_woe.h",
    "drivers/net/ethernet/zte/zx279133.h",
    "drivers/net/ethernet/zte/zx279133-wifi.h",
    "drivers/net/ethernet/zte/zx279133-wifi.c",
    "drivers/net/ethernet/zte/zx279133-idm.c",
)


def _extract_func(src: str, sig_prefix: str) -> str:
    pos = 0
    while True:
        pos = src.index(sig_prefix, pos)
        close = src.index(")", pos)
        after = src[close + 1:close + 12].lstrip()
        if after.startswith("{"):
            break
        pos = close + 1
    start = src.rindex("\n", 0, pos) + 1 if "\n" in src[:pos] else 0
    brace = src.index("{", close)
    depth = 0
    in_str = None
    in_line = False
    in_block = False
    i = brace
    n = len(src)
    while i < n:
        ch = src[i]
        nxt = src[i + 1] if i + 1 < n else ""
        if in_line:
            if ch == "\n":
                in_line = False
        elif in_block:
            if ch == "*" and nxt == "/":
                in_block = False
                i += 1
        elif in_str:
            if ch == "\\":
                i += 1
            elif ch == in_str:
                in_str = None
        else:
            if ch == "/" and nxt == "/":
                in_line = True
                i += 1
            elif ch == "/" and nxt == "*":
                in_block = True
                i += 1
            elif ch in ('"', "'"):
                in_str = ch
            elif ch == "{":
                depth += 1
            elif ch == "}":
                depth -= 1
                if depth == 0:
                    end = i + 1
                    while end < n and src[end] != "\n":
                        end += 1
                    return src[start:end] + "\n"
        i += 1
    raise AssertionError(f"Unclosed brace for {sig_prefix}")


def _check_patch_hygiene(patch_path: Path):
    text = patch_path.read_text()
    lines = text.splitlines()
    for lineno, line in enumerate(lines, 1):
        if line.startswith("+") and not line.startswith("+++"):
            assert line == line.rstrip(" \t"), f"{patch_path.name}:{lineno} trailing whitespace"
    i = 0
    hunks = 0
    while i < len(lines):
        m = re.match(r"^@@ -(\d+)(?:,(\d+))? \+(\d+)(?:,(\d+))? @@", lines[i])
        if not m:
            i += 1
            continue
        hunks += 1
        old_start = int(m.group(1))
        i += 1
        hl = []
        while i < len(lines) and not lines[i].startswith(("@@ ", "--- ", "+++ ")):
            if lines[i].startswith((" ", "+", "-")):
                hl.append(lines[i])
            i += 1
        lead = 0
        for x in hl:
            if x.startswith(" "):
                lead += 1
            else:
                break
        trail = 0
        for x in reversed(hl):
            if x.startswith(" "):
                trail += 1
            else:
                break
        if old_start > 1:
            assert lead == 3, f"{patch_path.name} hunk #{hunks} has {lead} leading context"
        assert trail == 3, f"{patch_path.name} hunk #{hunks} has {trail} trailing context"
    assert hunks >= 5, f"{patch_path.name} expected >= 5 hunks, got {hunks}"


def _replay_up_to_781(work: Path):
    wanted = {t.encode() for t in PATCH_781_TARGETS}
    for rel in PATCH_781_TARGETS:
        (work / rel).parent.mkdir(parents=True, exist_ok=True)
    for patch_path in sorted(ZTE_PATCHES.glob("*.patch")):
        blocks = re.split(rb"(?m)(?=^--- (?:a/|/dev/null))", patch_path.read_bytes())
        chunks = []
        for b in blocks:
            m = re.match(rb"--- [^\n]+\n\+\+\+ b/([^\s\t\r\n]+)", b)
            if m and m.group(1) in wanted:
                chunks.append(b)
        if not chunks:
            continue
        payload = b"".join(chunks)
        if patch_path == PATCH_781:
            dry = subprocess.run(
                ["patch", "--dry-run", "-p1", "-f", "-F", "0", "--verbose"],
                cwd=work, input=payload, capture_output=True, timeout=30,
            )
            out = (dry.stdout + dry.stderr).decode(errors="replace")
            if dry.returncode or re.search(r"offset|fuzz", out, re.I):
                raise AssertionError(f"781 strict -F 0 dry-run failed:\n{out}")
        res = subprocess.run(
            ["patch", "-p1", "-f", "-F", "0", "-s"],
            cwd=work, input=payload, capture_output=True, timeout=30,
        )
        if res.returncode:
            raise AssertionError(
                f"{patch_path.name} apply failed:\n"
                f"{res.stdout.decode(errors='replace')}\n"
                f"{res.stderr.decode(errors='replace')}"
            )


class WoeRxRawTrapTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls._tmp = tempfile.TemporaryDirectory(prefix="w2a-raw-trap-")
        cls.work = Path(cls._tmp.name)
        _replay_up_to_781(cls.work)
        cls.woe_h = (cls.work / "include/linux/zte_woe.h").read_text()
        cls.zx_h = (cls.work / "drivers/net/ethernet/zte/zx279133.h").read_text()
        cls.wifi_h = (cls.work / "drivers/net/ethernet/zte/zx279133-wifi.h").read_text()
        cls.wifi_c = (cls.work / "drivers/net/ethernet/zte/zx279133-wifi.c").read_text()
        cls.idm_c = (cls.work / "drivers/net/ethernet/zte/zx279133-idm.c").read_text()
        cls.woe_c = WOE_C.read_text()
        cls.mt76_mk = MT76_MK.read_text()

    @classmethod
    def tearDownClass(cls):
        cls._tmp.cleanup()

    def test_patch_781_hygiene_abi_and_fastpath_order(self):
        _check_patch_hygiene(PATCH_781)

        # Additive ABI in zte_woe.h with !CONFIG_ZTE_ZX279133_ETH stubs; frozen APIs intact
        for sym in (
            "#define ZTE_WOE_RX_RRO_V31_API 1",
            "#define ZTE_WOE_RX_RAW_TRAP_API 1",
            "typedef void (*zte_wifi_rx_trap_raw_cb_t)(void *priv,",
            "typedef void (*zte_wifi_rx_trap_flush_cb_t)(void *priv,",
            "int zte_wifi_register_rx_trap_cb(zte_wifi_rx_trap_cb_t cb, void *priv);",
            "int zte_wifi_register_rx_trap_raw_cb(zte_wifi_rx_trap_raw_cb_t cb,",
            "void zte_wifi_unregister_rx_trap_raw_cb(zte_wifi_rx_trap_raw_cb_t cb);",
            "#if IS_ENABLED(CONFIG_ZTE_ZX279133_ETH)",
        ):
            self.assertIn(sym, self.woe_h)

        # Kernel exports & RCU storage
        self.assertIn("EXPORT_SYMBOL_GPL(zte_wifi_register_rx_trap_raw_cb);", self.wifi_c)
        self.assertIn("EXPORT_SYMBOL_GPL(zte_wifi_unregister_rx_trap_raw_cb);", self.wifi_c)
        self.assertIn("zte_wifi_rx_trap_raw_cb_t __rcu wifi_rx_trap_raw_cb;", self.zx_h)
        self.assertIn("zte_wifi_rx_trap_flush_cb_t __rcu wifi_rx_trap_flush_cb;", self.zx_h)

        # IDM Q11 fastpath executes STRICTLY BEFORE page_pool_dev_alloc_pages() / napi_build_skb()
        proc_q = _extract_func(self.idm_c, "static int zx279133_idm_rx_process_queue(")
        p_raw = proc_q.index("zx279133_wifi_rx_trap_raw_deliver(")
        p_alloc = proc_q.index("page_pool_dev_alloc_pages(pool)")
        p_skb = proc_q.index("napi_build_skb(")
        p_flush = proc_q.index("zx279133_wifi_rx_trap_raw_flush(eth, napi)")
        self.assertLess(p_raw, p_alloc)
        self.assertLess(p_raw, p_skb)
        self.assertGreater(p_flush, proc_q.index("zx279133_idm_rx_flush_refill(eth)"))
        self.assertIn("wifi_trap_pending = true;", proc_q)
        self.assertRegex(proc_q, r"zx279133_idm_rx_sync_for_device\(\s*eth,\s*page,\s*len\);")
        self.assertIn("ferro_npu_rx_trap_classify(&rx_in, &rx_dec)", proc_q)
        self.assertIn("FERRO_NPU_RX_TRAP_RAW_TRAP62", proc_q)
        self.assertIn("goto reuse_buffer;", proc_q[p_raw:p_alloc])

        # mt76 zte_woe.c structural checks & WQ_UNBOUND | WQ_MEM_RECLAIM PS workqueue & PKG_RELEASE bump
        mk_rel = re.search(
            r"PKG_RELEASE:=\$\(if \$\(CONFIG_TARGET_zte_zx279133\),(\d+),4\)", self.mt76_mk
        )
        self.assertIsNotNone(mk_rel)
        self.assertGreaterEqual(int(mk_rel.group(1)), 56)
        init_fn = _extract_func(self.woe_c, "void mt7996_zte_woe_init(")
        self.assertIn('devm_alloc_workqueue(mdev->dev, "mt7996-woe-ps",\n\t\t\t\t\t  WQ_UNBOUND | WQ_MEM_RECLAIM, 1);', init_fn)
        self.assertNotIn("WQ_HIGHPRI", init_fn)
        self.assertNotIn("WQ_PERCPU", init_fn)

        start_fn = _extract_func(self.woe_c, "bool mt7996_zte_woe_rx_start(")
        self.assertIn("zte_wifi_register_rx_trap_raw_cb(mt7996_zte_woe_rx_trap_raw_cb,", start_fn)
        detach_fn = _extract_func(self.woe_c, "static void mt7996_zte_woe_rx_detach_hw(")
        self.assertLess(
            detach_fn.index("zte_wifi_unregister_rx_trap_raw_cb(mt7996_zte_woe_rx_trap_raw_cb);"),
            detach_fn.index("mt7996_zte_woe_rx_purge_rx_skb(dev);"),
        )
        self.assertLess(
            detach_fn.index("mt7996_zte_woe_rx_purge_rx_skb(dev);"),
            detach_fn.index("WRITE_ONCE(ctx->rx.bound, false);"),
        )

    def test_c_runtime_kernel_raw_trap_dispatch_and_rcu(self):
        cc = os.environ.get("CC") or shutil.which("clang") or shutil.which("cc")
        if not cc:
            self.skipTest("requires host C compiler")

        extracted = "\n".join([
            _extract_func(self.wifi_c, "int zte_wifi_register_rx_trap_raw_cb("),
            _extract_func(self.wifi_c, "void zte_wifi_unregister_rx_trap_raw_cb("),
            _extract_func(self.wifi_c, "bool zx279133_wifi_rx_trap_raw_deliver("),
            _extract_func(self.wifi_c, "void zx279133_wifi_rx_trap_raw_flush("),
        ])

        c_src = r"""
#include <assert.h>
#include <errno.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>

typedef uint8_t u8;
typedef uint16_t u16;
typedef uint32_t u32;
typedef uint64_t u64;
typedef long long atomic64_t;

#define BIT(n) (1U << (n))
#define ETH_HLEN 14U
#define ARRAY_SIZE(a) (sizeof(a) / sizeof((a)[0]))
#define ZX279133_PPU_TRAP_WIFI_RX_ERR 0x62U
#define likely(x) (x)
#define unlikely(x) (x)
#define READ_ONCE(x) (x)
#define WRITE_ONCE(x, v) ((x) = (v))
#define atomic64_inc(p) (++(*(p)))
#define atomic64_read(p) (*(p))
#define __rcu
#define EXPORT_SYMBOL_GPL(x)

struct napi_struct { int id; };
struct zte_wifi_rx_trap_info {
    u8 trap_type, trap_reason, source_port, reorder_flag, low_power_flag;
    struct napi_struct *napi;
};
typedef void (*zte_wifi_rx_trap_raw_cb_t)(void *priv,
                                          const struct zte_wifi_rx_trap_info *info,
                                          const void *data, unsigned int len);
typedef void (*zte_wifi_rx_trap_flush_cb_t)(void *priv, struct napi_struct *napi);

struct zx279133_eth {
    zte_wifi_rx_trap_raw_cb_t wifi_rx_trap_raw_cb;
    zte_wifi_rx_trap_flush_cb_t wifi_rx_trap_flush_cb;
    void *wifi_rx_trap_raw_priv;
    u32 wifi_trap62_last_info;
    atomic64_t wifi_short_rx_packets;
    atomic64_t wifi_trap62_rx_packets;
    atomic64_t wifi_trap62_p49_packets;
    atomic64_t wifi_trap62_p51_packets;
    atomic64_t wifi_trap62_r14_packets;
    atomic64_t wifi_trap62_reason_cnt[64];
};

static struct zx279133_eth *zx279133_wifi_primary_eth;
static int g_rcu_depth, g_sync_rcu_calls;
#define rcu_read_lock() do { g_rcu_depth++; } while (0)
#define rcu_read_unlock() do { assert(g_rcu_depth > 0); g_rcu_depth--; } while (0)
#define rcu_dereference(p) (assert(g_rcu_depth > 0), (p))
#define rcu_access_pointer(p) (p)
#define rcu_assign_pointer(p, v) ((p) = (v))
#define RCU_INIT_POINTER(p, v) ((p) = (v))
static void synchronize_rcu(void) { assert(g_rcu_depth == 0); g_sync_rcu_calls++; }

""" + extracted + r"""

static int g_raw_calls, g_flush_calls;
static struct zte_wifi_rx_trap_info g_last_info;
static unsigned int g_last_len;
static struct napi_struct *g_last_flush_napi;

static void mock_raw_cb(void *priv, const struct zte_wifi_rx_trap_info *info,
                        const void *data, unsigned int len) {
    assert(g_rcu_depth > 0 && priv == (void *)0x1234UL && data != NULL);
    g_raw_calls++;
    g_last_info = *info;
    g_last_len = len;
}
static void other_raw_cb(void *priv, const struct zte_wifi_rx_trap_info *info,
                         const void *data, unsigned int len) {
    (void)priv; (void)info; (void)data; (void)len;
}
static void mock_flush_cb(void *priv, struct napi_struct *napi) {
    assert(g_rcu_depth > 0 && priv == (void *)0x1234UL);
    g_flush_calls++;
    g_last_flush_napi = napi;
}

int main(void) {
    struct zx279133_eth eth = {0};
    struct napi_struct napi = { .id = 11 };
    u8 buf[16] = { 0x11, 0x22 };

    /* 1. Unregistered / -EINVAL / -ENODEV guards */
    assert(zte_wifi_register_rx_trap_raw_cb(NULL, mock_flush_cb, (void *)1) == -EINVAL);
    assert(zte_wifi_register_rx_trap_raw_cb(mock_raw_cb, mock_flush_cb, (void *)1) == -ENODEV);
    zx279133_wifi_primary_eth = &eth;
    assert(!zx279133_wifi_rx_trap_raw_deliver(&eth, 0x2462U, 49U << 16, buf, 16, &napi));
    assert(atomic64_read(&eth.wifi_trap62_rx_packets) == 0);

    /* 2. Register and deliver 0x62 traps (port 49 r=0x24, port 51 r=0x14, short len=12) */
    assert(zte_wifi_register_rx_trap_raw_cb(mock_raw_cb, mock_flush_cb, (void *)0x1234UL) == 0);
    assert(zx279133_wifi_rx_trap_raw_deliver(&eth, (0x24U << 8) | 0x62U, 49U << 16, buf, 16, &napi));
    assert(g_raw_calls == 1 && g_last_info.trap_type == 0x62 && g_last_info.trap_reason == 0x24);
    assert(g_last_info.source_port == 49 && g_last_info.napi == &napi && g_last_len == 16);
    assert(atomic64_read(&eth.wifi_trap62_rx_packets) == 1);
    assert(atomic64_read(&eth.wifi_trap62_p49_packets) == 1);
    assert(atomic64_read(&eth.wifi_trap62_reason_cnt[0x24]) == 1);
    assert(eth.wifi_trap62_last_info == ((49U << 16) | (0x24U << 8) | 0x62U));

    assert(zx279133_wifi_rx_trap_raw_deliver(&eth, (0x14U << 8) | 0x62U, 51U << 16, buf, 12, &napi));
    assert(g_raw_calls == 2 && atomic64_read(&eth.wifi_short_rx_packets) == 1);
    assert(atomic64_read(&eth.wifi_trap62_p51_packets) == 1);
    assert(atomic64_read(&eth.wifi_trap62_r14_packets) == 1);
    assert(atomic64_read(&eth.wifi_trap62_reason_cnt[0x14]) == 1);

    /* 3. Non-0x62 and reorder_flag (BIT 29) fall back without touching stats */
    assert(!zx279133_wifi_rx_trap_raw_deliver(&eth, (0x24U << 8) | 0x63U, 49U << 16, buf, 16, &napi));
    assert(!zx279133_wifi_rx_trap_raw_deliver(&eth, (0x24U << 8) | 0x62U, BIT(29) | (49U << 16), buf, 16, &napi));
    assert(g_raw_calls == 2 && atomic64_read(&eth.wifi_trap62_rx_packets) == 2);

    /* 4. Per-batch flush */
    zx279133_wifi_rx_trap_raw_flush(&eth, &napi);
    assert(g_flush_calls == 1 && g_last_flush_napi == &napi);

    /* 5. Unregister ignores mismatched cb, synchronizes RCU on matching cb */
    zte_wifi_unregister_rx_trap_raw_cb(other_raw_cb);
    assert(g_sync_rcu_calls == 0 && eth.wifi_rx_trap_raw_cb == mock_raw_cb);
    zte_wifi_unregister_rx_trap_raw_cb(mock_raw_cb);
    assert(g_sync_rcu_calls == 1 && eth.wifi_rx_trap_raw_cb == NULL);
    assert(eth.wifi_rx_trap_flush_cb == NULL && eth.wifi_rx_trap_raw_priv == NULL);
    assert(!zx279133_wifi_rx_trap_raw_deliver(&eth, (0x24U << 8) | 0x62U, 49U << 16, buf, 16, &napi));
    zx279133_wifi_rx_trap_raw_flush(&eth, &napi);
    assert(g_flush_calls == 1 && g_rcu_depth == 0);
    return 0;
}
"""
        exe = self.work / "test_kernel_raw_trap"
        comp = subprocess.run(
            [cc, "-std=gnu11", "-O2", "-Wall", "-Wextra", "-Werror", "-x", "c", "-", "-o", str(exe)],
            input=c_src, text=True, capture_output=True,
        )
        self.assertEqual(comp.returncode, 0, f"Kernel raw trap compile failed:\n{comp.stderr}")
        run = subprocess.run([str(exe)], capture_output=True, text=True, timeout=10)
        self.assertEqual(run.returncode, 0, f"Kernel raw trap runtime failed:\n{run.stdout}\n{run.stderr}")

    def test_c_runtime_mt76_opt1_to_opt5_and_r24_telemetry(self):
        cc = os.environ.get("CC") or shutil.which("clang") or shutil.which("cc")
        if not cc:
            self.skipTest("requires host C compiler")

        extracted = "\n".join([
            _extract_func(self.woe_c, "static void mt7996_zte_woe_rx_drop_trap_head("),
            _extract_func(self.woe_c, "static void mt7996_zte_woe_rx_purge_rx_skb("),
            _extract_func(self.woe_c, "static void mt7996_zte_woe_rx_trap_dmad("),
            _extract_func(self.woe_c, "static void mt7996_zte_woe_rx_trap_cb("),
            _extract_func(self.woe_c, "static void mt7996_zte_woe_rx_trap_raw_cb("),
            _extract_func(self.woe_c, "static void mt7996_zte_woe_rx_trap_flush_cb("),
            _extract_func(self.woe_c, "void mt7996_zte_woe_rx_debugfs_show("),
        ])

        c_src = r"""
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
typedef uint64_t dma_addr_t;
typedef int atomic_t;
typedef long long atomic64_t;
#define __force

#define ZTE_WOE_RX_RAW_TRAP_API 1
#define L1_CACHE_BYTES 64U
#define MT76_ZTE_WOE_RX_TAG_MAGIC 0x574f4552U
#define BIT(n) (1U << (n))
#define GENMASK(h, l) ((UINT32_MAX >> (31U - (h))) & (UINT32_MAX << (l)))
#define FIELD_GET(m, v) (((v) & (m)) >> __builtin_ctz(m))
#define FIELD_PREP(m, v) ((((u32)(v)) << __builtin_ctz(m)) & (m))
#define ARRAY_SIZE(a) (sizeof(a) / sizeof((a)[0]))
#define likely(x) (x)
#define unlikely(x) (x)
#define READ_ONCE(x) (x)
#define WRITE_ONCE(x, v) ((x) = (v))
#define cpu_to_le32(v) ((__le32)(v))
#define le32_to_cpu(v) ((u32)(v))
#define atomic_read(p) (*(p))
#define atomic64_read(p) (*(p))
#define atomic64_inc(p) (++(*(p)))
#define dev_warn_ratelimited(...) ((void)0)

#define MT_RXQ_RRO_BAND0 4
#define MT_RXQ_RRO_BAND1 5
#define MT_RXQ_RRO_RXDMAD_C 7
#define __MT_RXQ_MAX 10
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

/* Connac3 RXD DW0..DW3 definitions from mt76_connac.h / mt76_connac3_mac.h */
#define PKT_TYPE_TXS 0
#define PKT_TYPE_NORMAL 2
#define MT_RXD0_PKT_TYPE GENMASK(31, 27)
#define MT_RXD2_NORMAL_HDR_TRANS BIT(7)
#define MT_RXD2_NORMAL_NULL_FRAME BIT(28)
#define MT_RXD2_NORMAL_NDATA BIT(29)
#define MT_RXD3_NORMAL_ADDR_TYPE GENMASK(17, 16)
#define MT_RXD3_NORMAL_U2M BIT(0)

struct mt76_zte_woe_rx_tag { u32 magic; u16 rx_token_id; u8 qid, flags; u64 pad; };
struct mt76_rro_rxdmad_c { __le32 data0, data1, data2, data3; };
struct napi_struct { int id; };
struct zte_wifi_rx_trap_info {
    u8 trap_type, trap_reason, source_port, reorder_flag, low_power_flag;
    struct napi_struct *napi;
};
struct page { u8 *base; };
struct skb_frag { struct page *page; int offset, len; };
struct skb_shared_info { int nr_frags; struct skb_frag frags[17]; };
struct sk_buff {
    struct sk_buff *next;
    u8 *head, *data;
    unsigned int len;
    u8 cb[48];
    bool recycled, freed, is_wrapper, built_napi;
    struct skb_shared_info shinfo;
};
struct sk_buff_head { struct sk_buff *head, *tail; unsigned int qlen; };

static inline void __skb_queue_head_init(struct sk_buff_head *q) { q->head = q->tail = NULL; q->qlen = 0; }
static inline bool skb_queue_empty(const struct sk_buff_head *q) { return q->qlen == 0; }
static inline void __skb_queue_tail(struct sk_buff_head *q, struct sk_buff *s) {
    s->next = NULL;
    if (q->tail) q->tail->next = s; else q->head = s;
    q->tail = s;
    q->qlen++;
}
static inline struct sk_buff *__skb_dequeue(struct sk_buff_head *q) {
    struct sk_buff *s = q->head;
    if (!s) return NULL;
    q->head = s->next;
    if (!q->head) q->tail = NULL;
    s->next = NULL;
    q->qlen--;
    return s;
}
static inline void skb_queue_splice_tail_init(struct sk_buff_head *src, struct sk_buff_head *dst) {
    struct sk_buff *s;
    while ((s = __skb_dequeue(src)) != NULL)
        __skb_queue_tail(dst, s);
}

struct seq_file { char buf[2048]; size_t pos; };
#define seq_puts(s, str) do { \
    int _n = snprintf((s)->buf + (s)->pos, sizeof((s)->buf) - (s)->pos, "%s", (str)); \
    if (_n > 0) (s)->pos += (size_t)_n; \
} while (0)
#define seq_printf(s, ...) do { \
    int _n = snprintf((s)->buf + (s)->pos, sizeof((s)->buf) - (s)->pos, __VA_ARGS__); \
    if (_n > 0) (s)->pos += (size_t)_n; \
} while (0)

struct mt76_txwi_cache { void *ptr; dma_addr_t dma_addr; u8 qid; bool freed_rxwi; };
struct mt76_queue { u32 ndesc; int buf_size, buf_offset; void *page_pool; };
struct mt76_driver_ops { bool (*rx_check)(void *dev, void *data, int len); };

struct mt7996_zte_woe_rx {
    bool bound, enabled;
    int trap_lock, deliver_lock, ta_lock;
    struct sk_buff *trap_head;
    u8 trap_head_qid;
    atomic_t ta_alias_cnt;
    atomic64_t rls_ok, rls_miss, rls_bad_magic;
    atomic64_t trap_ok, trap_drop, trap_drop_hdr, trap_drop_tok;
    atomic64_t trap_drop_repeat, trap_drop_oldpkt, trap_drop_pn;
    atomic64_t trap_drop_len, trap_drop_frag, trap_drop_rxchk, trap_drop_oom;
    atomic64_t trap_dup, didx_pushes, cidx_updates, ser_recycles;
    atomic64_t r24_mc_bc, r24_non_hdrt, r24_null_ndata, r24_non_data, r24_uc_hdrt;
};
struct mt7996_zte_woe_ctx { struct ferro_wifi_ctx *kcore; struct mt7996_zte_woe_rx rx; };
struct mt76_dev {
    int dev, dma_dev;
    struct mt76_driver_ops *drv;
    struct mt7996_zte_woe_ctx *woe;
    struct mt76_queue q_rx[__MT_RXQ_MAX];
    struct sk_buff_head rx_skb[__MT_RXQ_MAX];
};
struct mt7996_dev { struct mt76_dev mt76; };

#define ARENA_PA_BASE 0x20000000U
static u8 g_arena[64 * 4096] __attribute__((aligned(4096)));
static struct page g_pages[64];
static u32 virt_to_pa(void *p) { return (u32)(ARENA_PA_BASE + (size_t)((u8 *)p - g_arena)); }
static struct page *virt_to_head_page(void *buf) {
    size_t idx = (size_t)((u8 *)buf - g_arena) / 4096U;
    g_pages[idx].base = g_arena + idx * 4096U;
    return &g_pages[idx];
}
static void *page_address(struct page *p) { return p->base; }

static int g_rcu_depth, g_trap_lock_acquires, g_deliver_lock_acquires;
#define rcu_read_lock() do { g_rcu_depth++; } while (0)
#define rcu_read_unlock() do { assert(g_rcu_depth > 0); g_rcu_depth--; } while (0)
static void spin_lock_bh(int *l) {
    assert(*l == 0);
    *l = 1;
}
static void spin_unlock_bh(int *l) {
    assert(*l == 1);
    *l = 0;
}
static void mutex_lock(int *m) {
    assert(*m == 0);
    *m = 1;
}
static void mutex_unlock(int *m) {
    assert(*m == 1);
    *m = 0;
}
#define skb_shinfo(s) (&(s)->shinfo)

static struct mt76_txwi_cache *g_tokens[64];
static struct mt76_txwi_cache g_rxwi[64];
static int g_pool_puts, g_dma_syncs, g_build_skb_calls, g_napi_build_skb_calls;
static int g_queue_calls, g_poll_complete_calls, g_completed_skbs, g_freed_skbs;
static size_t g_last_sync_len;
static struct napi_struct *g_last_complete_napi;
static bool g_rx_check_ret = true;

/* Instrument trap_lock specifically via wrapper macros around ctx->rx.trap_lock */
static struct mt7996_zte_woe_ctx *g_ctx_ref;
static void tracked_lock_bh(int *l) {
    if (g_ctx_ref && l == &g_ctx_ref->rx.trap_lock) g_trap_lock_acquires++;
    if (g_ctx_ref && l == &g_ctx_ref->rx.deliver_lock) g_deliver_lock_acquires++;
    spin_lock_bh(l);
}
#define spin_lock_bh(l) tracked_lock_bh(l)

static struct mt76_txwi_cache *mt76_rx_token_release(struct mt76_dev *m, u16 id) {
    (void)m;
    if (id >= ARRAY_SIZE(g_tokens)) return NULL;
    struct mt76_txwi_cache *t = g_tokens[id];
    g_tokens[id] = NULL;
    return t;
}
static void mt76_put_page_pool_buf(void *buf, bool allow_direct) {
    assert(buf && !allow_direct);
    g_pool_puts++;
}
static void mt76_put_rxwi(struct mt76_dev *m, struct mt76_txwi_cache *t) {
    (void)m;
    assert(t && !t->freed_rxwi);
    t->freed_rxwi = true;
}
static int page_pool_get_dma_dir(void *pp) { (void)pp; return 2; }
static void dma_sync_single_for_cpu(int dev, dma_addr_t pa, size_t len, int dir) {
    (void)dev; (void)pa; (void)dir;
    g_dma_syncs++;
    g_last_sync_len = len;
}
static void dev_kfree_skb_any(struct sk_buff *s) {
    assert(s && !s->freed);
    s->freed = true;
    if (!s->is_wrapper) {
        g_freed_skbs++;
        free(s);
    }
}
static int skb_copy_bits(const struct sk_buff *s, int off, void *to, int len) {
    if (off < 0 || (unsigned int)(off + len) > s->len) return -1;
    memcpy(to, s->data + off, (size_t)len);
    return 0;
}
static struct sk_buff *build_skb(void *buf, unsigned int sz) {
    (void)sz;
    g_build_skb_calls++;
    struct sk_buff *s = calloc(1, sizeof(*s));
    s->head = s->data = buf;
    return s;
}
static struct sk_buff *napi_build_skb(void *buf, unsigned int sz) {
    (void)sz;
    g_napi_build_skb_calls++;
    struct sk_buff *s = calloc(1, sizeof(*s));
    s->head = s->data = buf;
    s->built_napi = true;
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
static void mt7996_queue_rx_skb(struct mt76_dev *m, int qid, struct sk_buff *s, u32 *info) {
    (void)info;
    assert(g_rcu_depth > 0 && m->woe->rx.deliver_lock == 1);
    g_queue_calls++;
    __skb_queue_tail(&m->rx_skb[qid], s);
}
static void mt76_rx_poll_complete(struct mt76_dev *m, int qid, struct napi_struct *napi) {
    struct sk_buff *s;
    assert(g_rcu_depth > 0 && m->woe->rx.deliver_lock == 1);
    g_poll_complete_calls++;
    g_last_complete_napi = napi;
    while ((s = __skb_dequeue(&m->rx_skb[qid])) != NULL) {
        assert(s->recycled);
        g_completed_skbs++;
        free(s);
    }
}
static bool mock_rx_check(void *d, void *data, int len) {
    (void)d; (void)data; (void)len;
    /* Crash-immunity invariant: rx_check MUST NEVER be called while holding trap_lock! */
    assert(g_ctx_ref && g_ctx_ref->rx.trap_lock == 0);
    return g_rx_check_ret;
}

""" + extracted + r"""

static u32 install_rxd(u16 tok, int page_idx, u8 qid, u32 dw0, u32 dw2, u32 dw3) {
    u8 *buf = g_arena + page_idx * 4096U;
    memset(buf, 0, 4096U);
    struct mt76_zte_woe_rx_tag *tag = (struct mt76_zte_woe_rx_tag *)buf;
    tag->magic = MT76_ZTE_WOE_RX_TAG_MAGIC;
    tag->rx_token_id = tok;
    tag->qid = qid;
    __le32 *rxd = (__le32 *)(buf + L1_CACHE_BYTES);
    rxd[0] = cpu_to_le32(dw0);
    rxd[2] = cpu_to_le32(dw2);
    rxd[3] = cpu_to_le32(dw3);
    u32 pa = virt_to_pa(buf + L1_CACHE_BYTES);
    g_rxwi[tok] = (struct mt76_txwi_cache){ .ptr = buf, .dma_addr = pa, .qid = qid };
    g_tokens[tok] = &g_rxwi[tok];
    return pa;
}

static struct mt76_rro_rxdmad_c make_dmad(u32 pa, u16 tok, int sdl0, bool ls, u8 ind, u32 extra_d1) {
    return (struct mt76_rro_rxdmad_c){
        .data0 = cpu_to_le32(pa),
        .data1 = cpu_to_le32(FIELD_PREP(RRO_RXDMAD_DATA1_SDL0_MASK, sdl0) |
                             (ls ? RRO_RXDMAD_DATA1_LS_MASK : 0U) | extra_d1),
        .data2 = cpu_to_le32(FIELD_PREP(RRO_RXDMAD_DATA2_RX_TOKEN_ID_MASK, tok) |
                             FIELD_PREP(RRO_RXDMAD_DATA2_IND_REASON_MASK, ind)),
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
    struct mt76_driver_ops drv = { .rx_check = mock_rx_check };
    struct napi_struct napi = { .id = 11 };

    g_ctx_ref = &ctx;
    dev.mt76.drv = &drv;
    dev.mt76.woe = &ctx;
    ctx.rx.bound = true;
    ctx.rx.enabled = true;
    for (int i = 0; i < __MT_RXQ_MAX; i++)
        __skb_queue_head_init(&dev.mt76.rx_skb[i]);
    dev.mt76.q_rx[MT_RXQ_RRO_BAND0] = (struct mt76_queue){
        .ndesc = 1536, .buf_size = 1800 + SKB_DATA_OVERHEAD + L1_CACHE_BYTES,
        .buf_offset = L1_CACHE_BYTES,
    };
    dev.mt76.q_rx[MT_RXQ_RRO_BAND1] = dev.mt76.q_rx[MT_RXQ_RRO_BAND0];

    struct zte_wifi_rx_trap_info info24 = { .trap_type = 0x62, .trap_reason = 0x24, .napi = &napi };

    /* 1. OPT-2 pre-sync drops: REPEAT, OLDPKT, PN_CHK_FAIL, CTL_PN, bad sdl0 -> ZERO dma_sync! */
    u32 p0 = install_rxd(1, 0, MT_RXQ_RRO_BAND0, 0, 0, 0);
    u32 p1 = install_rxd(2, 1, MT_RXQ_RRO_BAND0, 0, 0, 0);
    u32 p2 = install_rxd(3, 2, MT_RXQ_RRO_BAND0, 0, 0, 0);
    u32 p3 = install_rxd(4, 3, MT_RXQ_RRO_BAND0, 0, 0, 0);
    u32 p4 = install_rxd(5, 4, MT_RXQ_RRO_BAND0, 0, 0, 0);
    u32 p5 = install_rxd(6, 5, MT_RXQ_RRO_BAND0, 0, 0, 0);
    struct mt76_rro_rxdmad_c drops[6] = {
        make_dmad(p0, 1, 96, true, MT_DMA_WED_IND_REASON_REPEAT, 0),
        make_dmad(p1, 2, 96, true, MT_DMA_WED_IND_REASON_OLDPKT, 0),
        make_dmad(p2, 3, 96, true, MT_DMA_WED_IND_REASON_PN_CHK_FAIL, 0),
        make_dmad(p3, 4, 96, true, 0, MT_DMA_CTL_PN_CHK_FAIL),
        make_dmad(p4, 5, 0, true, 0, 0),
        make_dmad(p5, 6, 1801, true, 0, 0),
    };
    for (int i = 0; i < 6; i++)
        mt7996_zte_woe_rx_trap_raw_cb(&dev, &info24, &drops[i], sizeof(drops[i]));
    assert(g_dma_syncs == 0 && g_trap_lock_acquires == 0 && g_pool_puts == 6);
    assert(atomic64_read(&ctx.rx.trap_drop) == 6);
    assert(atomic64_read(&ctx.rx.trap_drop_repeat) == 1);
    assert(atomic64_read(&ctx.rx.trap_drop_oldpkt) == 1);
    assert(atomic64_read(&ctx.rx.trap_drop_pn) == 2);
    assert(atomic64_read(&ctx.rx.trap_drop_len) == 2);

    /* Empty flush skips mt76_rx_poll_complete */
    mt7996_zte_woe_rx_trap_flush_cb(&dev, &napi);
    assert(g_poll_complete_calls == 0);

    /* 2. OPT-1 + OPT-2 (exact sdl0 sync) + OPT-3 (napi_build_skb) + OPT-4 (batch flush) +
     *    OPT-5 (lock-free single-segment + all 5 r24_* buckets) */
    u32 d_normal = FIELD_PREP(MT_RXD0_PKT_TYPE, PKT_TYPE_NORMAL);
    u32 d_txs    = FIELD_PREP(MT_RXD0_PKT_TYPE, PKT_TYPE_TXS);
    u32 u2m      = FIELD_PREP(MT_RXD3_NORMAL_ADDR_TYPE, MT_RXD3_NORMAL_U2M);
    u32 mc       = FIELD_PREP(MT_RXD3_NORMAL_ADDR_TYPE, 2);

    /* 2a. r24_mc_bc */
    u32 q0 = install_rxd(10, 10, MT_RXQ_RRO_BAND0, d_normal, MT_RXD2_NORMAL_HDR_TRANS, mc);
    struct mt76_rro_rxdmad_c m0 = make_dmad(q0, 10, 96, true, 0, 0);
    mt7996_zte_woe_rx_trap_raw_cb(&dev, &info24, &m0, sizeof(m0));
    assert(g_dma_syncs == 1 && g_last_sync_len == 96U);

    /* 2b. r24_non_hdrt */
    u32 q1 = install_rxd(11, 11, MT_RXQ_RRO_BAND0, d_normal, 0, u2m);
    struct mt76_rro_rxdmad_c m1 = make_dmad(q1, 11, 128, true, 0, 0);
    mt7996_zte_woe_rx_trap_raw_cb(&dev, &info24, &m1, sizeof(m1));
    assert(g_dma_syncs == 2 && g_last_sync_len == 128U);

    /* 2c. r24_null_ndata */
    u32 q2 = install_rxd(12, 12, MT_RXQ_RRO_BAND0, d_normal, MT_RXD2_NORMAL_NULL_FRAME, u2m);
    struct mt76_rro_rxdmad_c m2 = make_dmad(q2, 12, 64, true, 0, 0);
    mt7996_zte_woe_rx_trap_raw_cb(&dev, &info24, &m2, sizeof(m2));
    assert(g_dma_syncs == 3 && g_last_sync_len == 64U);

    /* 2d. r24_uc_hdrt */
    u32 q3 = install_rxd(13, 13, MT_RXQ_RRO_BAND0, d_normal, MT_RXD2_NORMAL_HDR_TRANS, u2m);
    struct mt76_rro_rxdmad_c m3 = make_dmad(q3, 13, 1500, true, 0, 0);
    mt7996_zte_woe_rx_trap_raw_cb(&dev, &info24, &m3, sizeof(m3));
    assert(g_dma_syncs == 4 && g_last_sync_len == 1500U);

    /* 2e. r24_non_data (even when rx_check consumes it!) */
    u32 q4 = install_rxd(14, 14, MT_RXQ_RRO_BAND0, d_txs, 0, 0);
    struct mt76_rro_rxdmad_c m4 = make_dmad(q4, 14, 48, true, 0, 0);
    g_rx_check_ret = false;
    mt7996_zte_woe_rx_trap_raw_cb(&dev, &info24, &m4, sizeof(m4));
    g_rx_check_ret = true;

    /* All 5 single-segment frames used lockless fastpath (0 trap_lock acquires) +
     * napi_build_skb (0 build_skb) and buffered 4 frames in rx_skb with 0 flushes! */
    assert(g_trap_lock_acquires == 0);
    assert(g_napi_build_skb_calls == 4 && g_build_skb_calls == 0);
    assert(g_queue_calls == 4 && g_poll_complete_calls == 0);
    assert(dev.mt76.rx_skb[MT_RXQ_RRO_RXDMAD_C].qlen == 4);

    /* Single flush completes all 4 frames at once */
    mt7996_zte_woe_rx_trap_flush_cb(&dev, &napi);
    assert(g_poll_complete_calls == 1 && g_completed_skbs == 4 && g_last_complete_napi == &napi);
    assert(skb_queue_empty(&dev.mt76.rx_skb[MT_RXQ_RRO_RXDMAD_C]));

    /* 3. Legacy SKB callback with napi == NULL uses lockless fastpath + build_skb() & flushes immediately */
    u32 q5 = install_rxd(15, 15, MT_RXQ_RRO_BAND0, d_normal, MT_RXD2_NORMAL_HDR_TRANS, u2m);
    struct mt76_rro_rxdmad_c m5 = make_dmad(q5, 15, 80, true, 0, 0);
    struct sk_buff wrap = { .head = (u8 *)&m5, .data = (u8 *)&m5, .len = sizeof(m5), .is_wrapper = true };
    struct zte_wifi_rx_trap_info info_legacy = { .trap_type = 0x62, .trap_reason = 0x10, .napi = NULL };
    mt7996_zte_woe_rx_trap_cb(&dev, &info_legacy, &wrap);
    assert(g_trap_lock_acquires == 0);
    assert(wrap.freed && g_build_skb_calls == 1 && g_poll_complete_calls == 2 && g_completed_skbs == 5);
    /* 4. Multi-segment slowpath takes trap_lock & reassembles fragments cleanly */
    int locks_before = g_trap_lock_acquires;
    u32 q6 = install_rxd(16, 16, MT_RXQ_RRO_BAND0, d_normal, MT_RXD2_NORMAL_HDR_TRANS, u2m);
    u32 q7 = install_rxd(17, 17, MT_RXQ_RRO_BAND0, 0, 0, 0);
    struct mt76_rro_rxdmad_c mf0 = make_dmad(q6, 16, 1000, false, 0, 0);
    struct mt76_rro_rxdmad_c mf1 = make_dmad(q7, 17, 300, true, 0, 0);
    mt7996_zte_woe_rx_trap_raw_cb(&dev, &info_legacy, &mf0, sizeof(mf0));
    assert(ctx.rx.trap_head != NULL && g_trap_lock_acquires == locks_before + 1);
    mt7996_zte_woe_rx_trap_raw_cb(&dev, &info_legacy, &mf1, sizeof(mf1));
    assert(ctx.rx.trap_head == NULL && g_trap_lock_acquires == locks_before + 2);
    assert(dev.mt76.rx_skb[MT_RXQ_RRO_RXDMAD_C].qlen == 1);

    /* 4b. Slowpath stale-head drop followed by single-complete frame MUST release
     * trap_lock BEFORE calling rx_check & build_skb (verified by mock_rx_check assert!). */
    u32 q8 = install_rxd(18, 18, MT_RXQ_RRO_BAND0, d_normal, MT_RXD2_NORMAL_HDR_TRANS, u2m);
    u32 q9 = install_rxd(19, 19, MT_RXQ_RRO_BAND1, d_normal, MT_RXD2_NORMAL_HDR_TRANS, u2m);
    struct mt76_rro_rxdmad_c stale0 = make_dmad(q8, 18, 900, false, 0, 0);
    struct mt76_rro_rxdmad_c single1 = make_dmad(q9, 19, 120, true, 0, 0);
    mt7996_zte_woe_rx_trap_raw_cb(&dev, &info_legacy, &stale0, sizeof(stale0));
    assert(ctx.rx.trap_head != NULL);
    mt7996_zte_woe_rx_trap_raw_cb(&dev, &info_legacy, &single1, sizeof(single1));
    assert(ctx.rx.trap_head == NULL && ctx.rx.trap_lock == 0);
    assert(dev.mt76.rx_skb[MT_RXQ_RRO_RXDMAD_C].qlen == 2);

    /* 5. Detach residual purge drains queued rx_skb safely */
    int freed_before = g_freed_skbs;
    mt7996_zte_woe_rx_purge_rx_skb(&dev);
    assert(skb_queue_empty(&dev.mt76.rx_skb[MT_RXQ_RRO_RXDMAD_C]));
    assert(g_freed_skbs == freed_before + 2);

    /* 6. Debugfs woe_rx preserves all legacy keys and appends all 5 r24_* counters */
    struct seq_file sf = {0};
    mt7996_zte_woe_rx_debugfs_show(&dev, &sf);
    assert(strstr(sf.buf, "enabled=1 ") != NULL);
    assert(strstr(sf.buf, "trap_ok=7 ") != NULL);
    assert(strstr(sf.buf, "trap_drop=7 ") != NULL);
    assert(strstr(sf.buf, "trap_drop_reasons=hdr:0,tok:0,rep:1,old:1,pn:2,len:2,frag:0,rxchk:1,oom:0 ") != NULL);
    assert(strstr(sf.buf, "r24_mc_bc=1 r24_non_hdrt=1 r24_null_ndata=1 r24_non_data=1 r24_uc_hdrt=1\n") != NULL);

    dev.mt76.woe = NULL;
    struct seq_file sf0 = {0};
    mt7996_zte_woe_rx_debugfs_show(&dev, &sf0);
    assert(strstr(sf0.buf, "r24_mc_bc=0 r24_non_hdrt=0 r24_null_ndata=0 r24_non_data=0 r24_uc_hdrt=0\n") != NULL);
    assert(g_rcu_depth == 0 && !ctx.rx.trap_lock && !ctx.rx.deliver_lock && !ctx.rx.ta_lock);
    free(kcore_buf);
    return 0;
}
"""
        cflags, ldflags = kcore_link_args("ferro-wifi-kcore")
        exe = self.work / "test_mt76_raw_trap"
        comp = subprocess.run(
            [cc, "-std=gnu11", "-O2", "-Wall", "-Wextra", "-Werror",
             "-Wno-unused-function", "-Wno-unused-parameter", "-Wno-sign-compare",
             *cflags, "-x", "c", "-", "-x", "none", *ldflags, "-o", str(exe)],
            input=c_src, text=True, capture_output=True,
        )
        self.assertEqual(comp.returncode, 0, f"mt76 raw trap compile failed:\n{comp.stderr}")
        run = subprocess.run([str(exe)], capture_output=True, text=True, timeout=10)
        self.assertEqual(run.returncode, 0, f"mt76 raw trap runtime failed:\n{run.stdout}\n{run.stderr}")


if __name__ == "__main__":
    unittest.main()
