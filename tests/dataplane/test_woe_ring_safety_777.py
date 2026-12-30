# SPDX-License-Identifier: GPL-2.0-only
"""Deterministic C & replay tests for patch 777 (ZX279133 WOE ring safety & EQ2)."""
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
ZTE_PATCHES = ROOT / "target/linux/zte/patches-7.3"
PATCH_777 = ZTE_PATCHES / "777-net-zx279133-woe-ring-safety.patch"

TARGETS = (
    "drivers/net/ethernet/zte/zx279133.h",
    "drivers/net/ethernet/zte/zx279133-wifi.h",
    "drivers/net/ethernet/zte/zx279133-wifi.c",
    "drivers/net/ethernet/zte/zx279133-idm.c",
    "drivers/net/ethernet/zte/zx279133-woe.c",
)


def _extract_func(src: str, sig_prefix: str) -> str:
    idx = src.index(sig_prefix)
    start = src.rindex("\n", 0, idx) + 1 if "\n" in src[:idx] else 0
    brace = src.index("{", idx)
    depth = 0
    in_str = None
    in_line_comment = False
    in_block_comment = False
    i = brace
    n = len(src)
    while i < n:
        ch = src[i]
        nxt = src[i + 1] if i + 1 < n else ""
        if in_line_comment:
            if ch == "\n":
                in_line_comment = False
        elif in_block_comment:
            if ch == "*" and nxt == "/":
                in_block_comment = False
                i += 1
        elif in_str:
            if ch == "\\":
                i += 1
            elif ch == in_str:
                in_str = None
        else:
            if ch == "/" and nxt == "/":
                in_line_comment = True
                i += 1
            elif ch == "/" and nxt == "*":
                in_block_comment = True
                i += 1
            elif ch in ('"', "'"):
                in_str = ch
            elif ch == "{":
                depth += 1
            elif ch == "}":
                depth -= 1
                if depth == 0:
                    return src[start:i + 1] + "\n"
        i += 1
    raise AssertionError(f"Unclosed brace for {sig_prefix}")


def _replay_777_targets(work: Path):
    wanted = {t.encode() for t in TARGETS}
    for rel in TARGETS:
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
        if patch_path.name == PATCH_777.name:
            dry = subprocess.run(
                ["patch", "--dry-run", "-p1", "-f", "-F0", "--verbose"],
                cwd=work, input=payload, capture_output=True, timeout=30,
            )
            out = (dry.stdout + dry.stderr).decode(errors="replace")
            if dry.returncode or re.search(r"offset|fuzz", out, re.I):
                raise AssertionError(f"{patch_path.name} dry-run failed:\n{out}")
        res = subprocess.run(
            ["patch", "-p1", "-f", "-F0", "-s"],
            cwd=work, input=payload, capture_output=True, timeout=30,
        )
        if res.returncode:
            raise AssertionError(
                f"{patch_path.name} apply failed:\n"
                f"{res.stdout.decode(errors='replace')}\n"
                f"{res.stderr.decode(errors='replace')}"
            )


def _check_symmetric_3_3_context(patch_text: str, name: str):
    """Verify every hunk in a unified diff has >=3 leading/trailing context lines (unless BOF/EOF)."""
    lines = patch_text.splitlines()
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
        hunk_lines = []
        while i < len(lines) and not lines[i].startswith(("@@ ", "--- ", "+++ ")):
            if lines[i].startswith((" ", "+", "-")):
                hunk_lines.append(lines[i])
            i += 1
        lead = 0
        for hl in hunk_lines:
            if hl.startswith(" "):
                lead += 1
            else:
                break
        trail = 0
        for hl in reversed(hunk_lines):
            if hl.startswith(" "):
                trail += 1
            else:
                break
        if old_start > 1:
            assert lead == 3, f"{name} hunk #{hunks} at line {old_start} has {lead} leading context (expected 3)"
        assert trail == 3, f"{name} hunk #{hunks} at line {old_start} has {trail} trailing context (expected 3)"
    assert hunks > 0, f"{name} has no hunks"


class WoeRingSafety777Tests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls._tmp = tempfile.TemporaryDirectory()
        cls.work = Path(cls._tmp.name)
        _replay_777_targets(cls.work)
        cls.zx_h = (cls.work / "drivers/net/ethernet/zte/zx279133.h").read_text()
        cls.wifi_h = (cls.work / "drivers/net/ethernet/zte/zx279133-wifi.h").read_text()
        cls.wifi_c = (cls.work / "drivers/net/ethernet/zte/zx279133-wifi.c").read_text()
        cls.idm_c = (cls.work / "drivers/net/ethernet/zte/zx279133-idm.c").read_text()
        cls.woe_c = (cls.work / "drivers/net/ethernet/zte/zx279133-woe.c").read_text()

    @classmethod
    def tearDownClass(cls):
        cls._tmp.cleanup()

    def _compile_and_run(self, c_src: str, tag: str):
        cc = os.environ.get("CC") or shutil.which("clang") or shutil.which("cc")
        if not cc:
            self.skipTest("requires host C compiler")
        exe = self.work / f"test_{tag}"
        res = subprocess.run(
            [cc, "-std=gnu11", "-Wall", "-Werror", "-O2", "-x", "c", "-", "-o", str(exe)],
            input=c_src, text=True, capture_output=True,
        )
        self.assertEqual(res.returncode, 0, f"C compile failed for {tag}:\n{res.stderr}")
        run = subprocess.run([str(exe)], capture_output=True, text=True, timeout=15)
        self.assertEqual(run.returncode, 0, f"C test failed for {tag}:\n{run.stdout}\n{run.stderr}")

    def test_patch_777_format_whitespace_and_debugfs(self):
        raw = PATCH_777.read_text()
        _check_symmetric_3_3_context(raw, PATCH_777.name)
        for lineno, line in enumerate(raw.splitlines(), 1):
            if line.startswith("+") and not line.startswith("+++"):
                self.assertEqual(line, line.rstrip(" \t"), f"trailing ws line {lineno}")
        # Verify debugfs exposes zero_skips and EQ2 conservation
        self.assertIn("atomic64_t wifi_rls_zero_skips;", self.zx_h)
        self.assertIn("zero_skips=%lld", self.wifi_c)
        self.assertIn("rls_zero_skips=%llu", self.woe_c)
        self.assertIn("eq2: free=%u inflight=%u deferred=%u rsv=%u sum=%u/%u status=%s rsv_holds=%lld", self.woe_c)
        # Never mask TX_TOK_RING index with & 2047 (breaks 48M Band0 7168 / Band1 16384)
        rec = _extract_func(self.woe_c, "static void zte_woe_133_recycle_one_tok_locked(")
        self.assertIn("(p->tok_ring_wr + 1U) % p->tok_ring_depth", rec)
        self.assertNotIn("& 2047", rec)
        # Verify stop/SER/reinit paths clear reserve state cleanly
        for sig in (
            "static void zte_woe_seed_tx_rings_locked(",
            "void zte_woe_unregister_wifi_ops(",
            "int woe_ser_reset_tx(",
        ):
            fn = _extract_func(self.woe_c, sig)
            self.assertIn("p->has_rsv_tok = false;", fn, sig)
            self.assertIn("p->rsv_tok = 0;", fn, sig)
            self.assertIn("p->rsv_pa = 0;", fn, sig)
        unreg = _extract_func(self.woe_c, "void zte_woe_unregister_wifi_ops(")
        self.assertIn("__set_bit(p->rsv_tok - p->token_start,\n\t\t\t\t  p->token_in_flight);", unreg)
        # Verify woe_ser_reset_tx holds tkpla_lock and guards shared TKPLA resync
        ser_tx = _extract_func(self.woe_c, "int woe_ser_reset_tx(")
        self.assertIn("zte_woe_133_tkpla_can_resync(w)", ser_tx)
        self.assertIn("spin_lock_irqsave(&w->tkpla_lock, tflags);", ser_tx)
        self.assertIn("ZX133_WOE_TKPLA_WRP_UPD", ser_tx)
        self.assertIn("ZX133_WOE_TKPLA_RDP", ser_tx)

    def test_c_idm_free_ring_dma_lag_retry_clear_and_zero_skips(self):
        fn = _extract_func(self.idm_c, "void zx279133_idm_poll_wifi_rls_ring(")
        c_src = r"""
#include <assert.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

typedef uint8_t u8;
typedef uint16_t u16;
typedef uint32_t u32;
typedef uint64_t u64;
typedef uint32_t __be32;
typedef int spinlock_t;
typedef struct { long long counter; } atomic64_t;

#define __iomem
#define __force
#define unlikely(x) (x)
#define likely(x) (x)
#define ARRAY_SIZE(a) (sizeof(a) / sizeof((a)[0]))
#define ZX279133_WIFI_MAX_RLS_RINGS 3U
#define ZX_IDM_REORDER_RLS_RING_DEPTH 16U
#define ZX_IDM_REORDER_RLS_POLL_CAP 8U
#define ZX279133_IDM_BASE 0U
#define ZX279133_IDM_FREE_RING2 0U
#define ZX279133_IDM_FREE_RING3 64U
#define ZX279133_IDM_FREE_RING4 128U
#define ZX_IDM_REORDER_RLS_CNT0 0x10U
#define ZX_IDM_REORDER_RLS_CNT1 0x14U
#define ZX_IDM_REORDER_RLS_CNT2 0x18U
#define ZX_IDM_REORDER_RLS_ACK01 0x20U
#define ZX_IDM_REORDER_RLS_ACK2 0x24U

typedef void (*zte_wifi_rx_recycle_cb_t)(void *priv, u32 ring, u32 pa);

struct zx279133_eth {
    u8 *base;
    u8 *idm_mem;
    bool is_zx279132;
    spinlock_t wifi_rx_rls_lock[ZX279133_WIFI_MAX_RLS_RINGS];
    zte_wifi_rx_recycle_cb_t wifi_rx_rls_cb[ZX279133_WIFI_MAX_RLS_RINGS];
    void *wifi_rx_rls_priv[ZX279133_WIFI_MAX_RLS_RINGS];
    u32 wifi_rx_rls_idx[ZX279133_WIFI_MAX_RLS_RINGS];
    atomic64_t wifi_rls_recycled_packets;
    atomic64_t wifi_rls_zero_skips;
};

static u8 g_idm_regs[256];
static u8 g_idm_mem[256];
static int g_udelay_calls;
static int g_wmb_seq, g_ack_seq, g_seq;
static u32 g_last_ack01, g_last_ack2;
static u32 g_lag_slot_off = 0xffffffffU;
static u32 g_lag_fill_be32;
static bool g_slab_active;
static u32 g_cb_pas[32];
static int g_cb_cnt;
static u32 g_slab_pas[32];
static int g_slab_cnt;

static inline u32 be32_to_cpu(__be32 v) { return __builtin_bswap32(v); }
static inline __be32 cpu_to_be32(u32 v) { return __builtin_bswap32(v); }
static inline void spin_lock_bh(spinlock_t *l) { assert(++(*l) == 1); }
static inline void spin_unlock_bh(spinlock_t *l) { assert(--(*l) == 0); }
static inline void atomic64_inc(atomic64_t *a) { a->counter++; }
static inline void atomic64_add(u32 v, atomic64_t *a) { a->counter += v; }
static inline void dma_rmb(void) {}
static inline void wmb(void) { g_wmb_seq = ++g_seq; }
static inline void udelay(unsigned int us) {
    assert(us == 1U);
    g_udelay_calls++;
    if (g_lag_slot_off != 0xffffffffU) {
        *(u32 *)(g_idm_mem + g_lag_slot_off) = g_lag_fill_be32;
        g_lag_slot_off = 0xffffffffU;
    }
}
static inline u32 readl_relaxed(const void *p) {
    u32 v;
    memcpy(&v, p, sizeof(v));
    return v;
}
static inline void __raw_writel(u32 v, void *p) {
    memcpy(p, &v, sizeof(v));
}
static inline u32 readl(const void *p) {
    u32 v;
    memcpy(&v, p, sizeof(v));
    return v;
}
static inline void writel(u32 v, void *p) {
    size_t off = (const u8 *)p - g_idm_regs;
    if (off == ZX_IDM_REORDER_RLS_ACK01) {
        g_ack_seq = ++g_seq;
        g_last_ack01 = v;
        /* Decrement HW CNT registers just like real silicon */
        u32 c0, c1;
        memcpy(&c0, g_idm_regs + ZX_IDM_REORDER_RLS_CNT0, 4);
        memcpy(&c1, g_idm_regs + ZX_IDM_REORDER_RLS_CNT1, 4);
        c0 -= (v & 0xffffU);
        c1 -= ((v >> 16) & 0xffffU);
        memcpy(g_idm_regs + ZX_IDM_REORDER_RLS_CNT0, &c0, 4);
        memcpy(g_idm_regs + ZX_IDM_REORDER_RLS_CNT1, &c1, 4);
    } else if (off == ZX_IDM_REORDER_RLS_ACK2) {
        g_ack_seq = ++g_seq;
        g_last_ack2 = v;
        u32 c2;
        memcpy(&c2, g_idm_regs + ZX_IDM_REORDER_RLS_CNT2, 4);
        c2 -= v;
        memcpy(g_idm_regs + ZX_IDM_REORDER_RLS_CNT2, &c2, 4);
    }
    memcpy(p, &v, sizeof(v));
}
static bool zte_woe_rx_slab_any_active(void) { return g_slab_active; }
static void zte_woe_rx_slab_recycle_batch(u32 ring, const u32 *pas, u32 n) {
    (void)ring;
    for (u32 i = 0; i < n; i++)
        g_slab_pas[g_slab_cnt++] = pas[i];
}
static void mock_cb(void *priv, u32 ring, u32 pa) {
    (void)priv; (void)ring;
    assert(pa != 0U); /* Must NEVER recycle PA 0! */
    g_cb_pas[g_cb_cnt++] = pa;
}

""" + fn + r"""

int main(void) {
    struct zx279133_eth eth;
    memset(&eth, 0, sizeof(eth));
    eth.base = g_idm_regs;
    eth.idm_mem = g_idm_mem;
    eth.wifi_rx_rls_cb[0] = mock_cb;
    eth.wifi_rx_rls_priv[0] = &eth;

    /* Slot 0: normal PA 0x81234000
     * Slot 1: initially 0 (DMA lag), appears as 0x82345000 on udelay(1) retry
     * Slot 2: permanently 0 -> skipped + zero_skips++
     * Slot 3: normal PA 0x83456000
     */
    u32 *r0 = (u32 *)(g_idm_mem + ZX279133_IDM_FREE_RING2);
    r0[0] = cpu_to_be32(0x81234000U);
    r0[1] = 0U;
    r0[2] = 0U;
    r0[3] = cpu_to_be32(0x83456000U);
    g_lag_slot_off = ZX279133_IDM_FREE_RING2 + 1U * 4U;
    g_lag_fill_be32 = cpu_to_be32(0x82345000U);
    u32 cnt = 4U;
    memcpy(g_idm_regs + ZX_IDM_REORDER_RLS_CNT0, &cnt, 4);

    zx279133_idm_poll_wifi_rls_ring(&eth, 0U);

    /* 3 real PAs recycled, 1 permanent zero skipped, 2 udelay retries (slot 1 + slot 2) */
    assert(g_cb_cnt == 3);
    assert(g_cb_pas[0] == 0x81234000U);
    assert(g_cb_pas[1] == 0x82345000U);
    assert(g_cb_pas[2] == 0x83456000U);
    assert(g_udelay_calls == 2);
    assert(eth.wifi_rls_recycled_packets.counter == 3);
    assert(eth.wifi_rls_zero_skips.counter == 1);
    assert(eth.wifi_rx_rls_idx[0] == 4U);
    /* Every consumed slot must be cleared to 0 so prior-lap stale PA cannot be re-read */
    for (int i = 0; i < 4; i++)
        assert(r0[i] == 0U);
    /* All 4 slots ACKed to HW (no HoL deadlock) strictly AFTER wmb() */
    assert(g_last_ack01 == 4U);
    assert(g_wmb_seq > 0 && g_ack_seq > g_wmb_seq);

    /* Second test: slab branch (cb == NULL) on ring 2 */
    g_slab_active = true;
    g_udelay_calls = 0;
    u32 *r2 = (u32 *)(g_idm_mem + ZX279133_IDM_FREE_RING4);
    r2[0] = 0U; /* permanently zero */
    r2[1] = cpu_to_be32(0x84567000U);
    cnt = 2U;
    memcpy(g_idm_regs + ZX_IDM_REORDER_RLS_CNT2, &cnt, 4);
    zx279133_idm_poll_wifi_rls_ring(&eth, 2U);
    assert(g_slab_cnt == 1 && g_slab_pas[0] == 0x84567000U);
    assert(eth.wifi_rls_zero_skips.counter == 2);
    assert(eth.wifi_rls_recycled_packets.counter == 4);
    assert(r2[0] == 0U && r2[1] == 0U);
    assert(g_last_ack2 == 2U);
    return 0;
}
"""
        self._compile_and_run(c_src, "idm_free_ring")

    def test_c_tkpla_clear_on_consume_and_ser_resync_guard(self):
        drain_fn = _extract_func(self.woe_c, "static u32 zte_woe_133_drain_tkpla(")
        can_fn = _extract_func(self.woe_c, "static bool zte_woe_133_tkpla_can_resync(")
        c_src = r"""
#include <assert.h>
#include <stdbool.h>
#include <stdint.h>
#include <string.h>

typedef uint8_t u8;
typedef uint16_t u16;
typedef uint32_t u32;
typedef uint64_t u64;
typedef uint16_t __le16;
typedef uint32_t __le32;
typedef uint64_t phys_addr_t;
typedef int spinlock_t;
typedef struct { long long counter; } atomic64_t;

#define __iomem
#define __packed __attribute__((packed))
#define unlikely(x) (x)
#define likely(x) (x)
#define READ_ONCE(x) (x)
#define WRITE_ONCE(x, v) ((x) = (v))
#define smp_load_acquire(p) (*(p))
#define lower_32_bits(x) ((u32)(x))
#define ZTE_WOE_MAX_PORTS 2U
#define ZTE_WOE_TKPLA_DEPTH 8U
#define ZX133_WOE_TKPLA_WRP 0x10U
#define ZX133_WOE_TKPLA_RDP 0x14U
#define ZX133_WOE_TKPLA_WRP_UPD 0x18U

struct zte_woe_tkpla_entry_8b {
    __le16 token_id;
    u8 buf_cnt;
    u8 rsv;
    __le32 buf_pa;
} __packed;

struct zte_woe_soc_data { bool is_zx279132; u32 num_ports; };

struct zte_woe_port_ctx {
    bool initialized;
    bool enabled;
    bool ser_held;
    phys_addr_t ddr_phys;
    u32 buf_ring_depth;
    u32 tx_buf_size;
    u32 token_start;
    u32 token_count;
    u32 *token_pa_map;
    u8 *token_pa_valid;
};

struct zte_woe_dev {
    const struct zte_woe_soc_data *soc;
    u8 *base;
    void *ddr_virt;
    u32 buf_pool_off;
    u32 tkpla_off;
    bool tkpla_initialized;
    bool paired_ports;
    bool pair_ready;
    bool ser_recovering;
    spinlock_t tkpla_lock;
    u32 tkpla_rdp;
    atomic64_t tkpla_err_count;
    struct zte_woe_port_ctx ports[ZTE_WOE_MAX_PORTS];
};

static struct zte_woe_dev *g_zte_woe;
static u8 g_woe_regs[64];
static int g_seq, g_dma_wmb_seq, g_wrp_upd_seq, g_rdp_seq;
static u32 g_last_wrp_upd, g_last_rdp;

static inline bool zte_woe_is_132(const struct zte_woe_dev *w) { return w->soc->is_zx279132; }
static inline u16 le16_to_cpu(__le16 v) { return v; }
static inline u32 le32_to_cpu(__le32 v) { return v; }
#define spin_lock_irqsave(l, f) do { (f) = 0; assert(++(*(l)) == 1); } while (0)
#define spin_unlock_irqrestore(l, f) do { (void)(f); assert(--(*(l)) == 0); } while (0)
static inline void atomic64_inc(atomic64_t *a) { a->counter++; }
static inline void dma_rmb(void) {}
static inline void smp_wmb(void) {}
static inline void dma_wmb(void) { g_dma_wmb_seq = ++g_seq; }
static inline u32 readl(const void *p) { u32 v; memcpy(&v, p, 4); return v; }
static inline void writel(u32 v, void *p) {
    size_t off = (const u8 *)p - g_woe_regs;
    if (off == ZX133_WOE_TKPLA_WRP_UPD) { g_wrp_upd_seq = ++g_seq; g_last_wrp_upd = v; }
    if (off == ZX133_WOE_TKPLA_RDP) { g_rdp_seq = ++g_seq; g_last_rdp = v; }
    memcpy(p, &v, 4);
}

static bool zte_woe_port_running(void) {
    struct zte_woe_dev *w = g_zte_woe;
    for (u32 i = 0; i < w->soc->num_ports; i++)
        if (w->ports[i].enabled) return true;
    return false;
}
static bool zte_woe_any_enabled(void) {
    struct zte_woe_dev *w = g_zte_woe;
    if (w->ser_recovering) return true;
    if (w->paired_ports) return w->pair_ready;
    return zte_woe_port_running();
}

""" + drain_fn + can_fn + r"""

int main(void) {
    struct zte_woe_soc_data soc = { .is_zx279132 = false, .num_ports = 2 };
    struct zte_woe_tkpla_entry_8b ring[ZTE_WOE_TKPLA_DEPTH];
    u32 pa_map[16] = {};
    u8 pa_valid[16] = {};
    struct zte_woe_dev w;
    memset(&w, 0, sizeof(w));
    memset(ring, 0, sizeof(ring));
    w.soc = &soc;
    w.base = g_woe_regs;
    w.ddr_virt = ring;
    w.buf_pool_off = 0x100000U;
    w.tkpla_off = 0;
    w.tkpla_initialized = true;
    w.paired_ports = true;
    w.ports[0].initialized = true;
    w.ports[0].ddr_phys = 0x92000000ULL;
    w.ports[0].buf_ring_depth = 16;
    w.ports[0].tx_buf_size = 1600;
    w.ports[0].token_start = 0;
    w.ports[0].token_count = 16;
    w.ports[0].token_pa_map = pa_map;
    w.ports[0].token_pa_valid = pa_valid;
    w.ports[1].initialized = true;
    g_zte_woe = &w;

    /* Entry 0: valid (tok=3, pa=0x92100000 + 2*1600)
     * Entry 1: invalid (buf_cnt=2) -> error counted, buf_cnt STILL cleared to 0!
     */
    ring[0].token_id = 3;
    ring[0].buf_cnt = 1;
    ring[0].buf_pa = 0x92100000U + 2U * 1600U;
    ring[1].token_id = 4;
    ring[1].buf_cnt = 2;
    ring[1].buf_pa = 0x92100000U + 3U * 1600U;
    u32 wrp = 2U;
    memcpy(g_woe_regs + ZX133_WOE_TKPLA_WRP, &wrp, 4);

    assert(zte_woe_133_drain_tkpla(&w) == 2U);
    assert(pa_valid[3] == 1U && pa_map[3] == 0x92100000U + 2U * 1600U);
    assert(w.tkpla_err_count.counter == 1);
    /* Consumed entries must have buf_cnt cleared to 0 */
    assert(ring[0].buf_cnt == 0U && ring[1].buf_cnt == 0U);
    /* dma_wmb() must precede WRP_UPD and RDP */
    assert(g_dma_wmb_seq > 0 && g_wrp_upd_seq > g_dma_wmb_seq && g_rdp_seq > g_dma_wmb_seq);
    assert(g_last_wrp_upd == 2U && g_last_rdp == 2U && w.tkpla_rdp == 2U);

    /* Shared-TKPLA SER resync guard:
     * 1. Sibling band enabled -> MUST NOT resync
     */
    w.ports[0].enabled = false;
    w.ports[1].enabled = true;
    w.pair_ready = false;
    w.ser_recovering = false;
    assert(!zte_woe_133_tkpla_can_resync(&w));

    /* 2. Target band itself still enabled -> MUST NOT resync */
    w.ports[0].enabled = true;
    w.ports[1].enabled = false;
    assert(!zte_woe_133_tkpla_can_resync(&w));

    /* 3. Both bands stopped, not in L1 SER -> !zte_woe_any_enabled() -> resync allowed */
    w.ports[0].enabled = false;
    w.ports[1].enabled = false;
    assert(!zte_woe_any_enabled());
    assert(zte_woe_133_tkpla_can_resync(&w));

    /* 4. In-place L1 SER (ser_recovering=true, zte_woe_any_enabled()=true):
     *    only Band0 ser_held -> denied; BOTH ser_held -> allowed!
     */
    w.ser_recovering = true;
    assert(zte_woe_any_enabled());
    w.ports[0].ser_held = true;
    w.ports[1].ser_held = false;
    assert(!zte_woe_133_tkpla_can_resync(&w));
    w.ports[1].ser_held = true;
    assert(zte_woe_133_tkpla_can_resync(&w));
    return 0;
}
"""
        self._compile_and_run(c_src, "tkpla_and_ser_guard")

    def test_c_tx_tok_ring_non_pot_7168_16384_reserve_and_eq2(self):
        sync_fn = _extract_func(self.woe_c, "static u32 zte_woe_sync_tok_in_flight_locked(")
        flush_fn = _extract_func(self.woe_c, "static void zte_woe_133_flush_rsv_tok_locked(")
        rec_fn = _extract_func(self.woe_c, "static void zte_woe_133_recycle_one_tok_locked(")
        batch_fn = _extract_func(self.woe_c, "int zte_woe_tx_free_batch(")
        c_src = r"""
#include <assert.h>
#include <errno.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

typedef uint8_t u8;
typedef uint16_t u16;
typedef uint32_t u32;
typedef uint64_t u64;
typedef uint16_t __be16;
typedef uint32_t __be32;
typedef uint16_t __le16;
typedef uint32_t __le32;
typedef int spinlock_t;
typedef struct { long long counter; } atomic64_t;

#define __iomem
#define unlikely(x) (x)
#define likely(x) (x)
#define READ_ONCE(x) (x)
#define WRITE_ONCE(x, v) ((x) = (v))
#define EXPORT_SYMBOL_GPL(x)
#define ZTE_WOE_MAX_PORTS 2U
#define ZTE_WOE_MAX_TOKENS_PER_PORT 16384U
#define ZTE_WOE_DEFERRED_FREE_MAX 16384U
#define ZTE_WOE_TX_BUFRING_OFFSET 0U
#define ZX132_WOE_TX_BUF_RING_WR 0U
#define ZX132_WOE_TX_TOK_RING_WR 4U
#define ZX133_WOE_TX_TOK_RING_WR(b) (0x10U + 4U * (b))
#define ZX133_IDM_WOE_BP_WR_PTR(b) (0x20U + 4U * (b))

static inline u16 cpu_to_be16(u16 v) { return __builtin_bswap16(v); }
static inline u32 cpu_to_be32(u32 v) { return __builtin_bswap32(v); }
static inline u16 cpu_to_le16(u16 v) { return v; }
static inline u32 cpu_to_le32(u32 v) { return v; }
static inline u32 le32_to_cpu(u32 v) { return v; }
#define spin_lock_irqsave(l, f) do { (f) = 0; assert(++(*(l)) == 1); } while (0)
#define spin_unlock_irqrestore(l, f) do { (void)(f); assert(--(*(l)) == 0); } while (0)
static inline void atomic64_inc(atomic64_t *a) { a->counter++; }
static inline void smp_rmb(void) {}
static inline void dma_wmb(void) {}

static inline void __set_bit(u32 nr, unsigned long *bm) { bm[nr / 64] |= (1UL << (nr % 64)); }
static inline void __clear_bit(u32 nr, unsigned long *bm) { bm[nr / 64] &= ~(1UL << (nr % 64)); }
static inline bool test_bit(u32 nr, const unsigned long *bm) { return !!(bm[nr / 64] & (1UL << (nr % 64))); }
static inline bool __test_and_set_bit(u32 nr, unsigned long *bm) {
    bool old = test_bit(nr, bm);
    __set_bit(nr, bm);
    return old;
}
static inline u32 bitmap_weight(const unsigned long *bm, u32 nbits) {
    u32 w = 0;
    for (u32 i = 0; i < nbits; i++)
        if (test_bit(i, bm)) w++;
    return w;
}

struct zte_woe_wifi_ops {
    u32 (*read_hw_didx)(void *priv, u32 woe_id);
};
struct zte_woe_soc_data { bool is_zx279132; u32 num_ports; };
struct zte_woe_port_ctx {
    u32 woe_id;
    bool initialized;
    void *ddr_virt;
    u32 buf_ring_depth;
    u32 tok_ring_depth;
    u32 token_start;
    u32 token_count;
    u32 buf_ring_wr;
    u32 tok_ring_wr;
    u32 tok_ring_sw_rd;
    u32 *token_pa_map;
    u8 *token_pa_valid;
    u16 *tok_ring_shadow;
    u32 token_map_buf_idx;
    unsigned long token_in_flight[ZTE_WOE_MAX_TOKENS_PER_PORT / 64];
    unsigned long token_deferred[ZTE_WOE_MAX_TOKENS_PER_PORT / 64];
    u16 *deferred_free_tok;
    u16 deferred_head;
    u16 deferred_tail;
    u16 deferred_free_cnt;
    bool has_rsv_tok;
    u16 rsv_tok;
    u32 rsv_pa;
    u32 tok_ring_free;
    atomic64_t tx_tok_rsv_holds;
    spinlock_t tx_lock;
    const struct zte_woe_wifi_ops *wifi_ops;
    void *wifi_priv;
    atomic64_t tx_free_batches;
    atomic64_t tx_tkpla_deferred;
    atomic64_t tx_dup_free;
};
struct zte_woe_dev {
    const struct zte_woe_soc_data *soc;
    u8 *base;
    u32 tokring_off;
    atomic64_t tkpla_err_count;
    struct zte_woe_port_ctx ports[ZTE_WOE_MAX_PORTS];
};

static struct zte_woe_dev *g_zte_woe;
static u8 g_woe_regs[0x5000];
static u8 g_idm_regs[64];
static u32 g_sim_hw_rd;
static int g_hw_rd_reads;
static u32 g_hw_rd_next_on_resample;
static bool g_hw_rd_advance_on_second_read;
static u32 g_last_tok_wr_mmio = 0xffffffffU;
static u32 g_last_bp_wr_mmio = 0xffffffffU;

static inline bool zte_woe_is_132(const struct zte_woe_dev *w) { return w->soc->is_zx279132; }
static inline bool zte_woe_port_valid(const struct zte_woe_dev *w, u32 id) { return w && id < w->soc->num_ports; }
static inline u32 zte_woe_133_band(u32 id) { return id; }
static inline void *zte_woe_idm_base(void) { return g_idm_regs; }
static inline u32 zte_woe_read_hw_tok_rd(const struct zte_woe_dev *w, struct zte_woe_port_ctx *p) {
    (void)w; (void)p;
    g_hw_rd_reads++;
    if (g_hw_rd_advance_on_second_read && g_hw_rd_reads >= 2) {
        g_sim_hw_rd = g_hw_rd_next_on_resample;
        g_hw_rd_advance_on_second_read = false;
    }
    return g_sim_hw_rd;
}
static inline u32 readl(const void *p) { (void)p; return 0; }
static inline void writel(u32 v, void *p) {
    if ((const u8 *)p >= g_woe_regs && (const u8 *)p < g_woe_regs + sizeof(g_woe_regs))
        g_last_tok_wr_mmio = v;
    else
        g_last_bp_wr_mmio = v;
}
static inline void zte_woe_writel(struct zte_woe_port_ctx *p, u32 off, u32 v) { (void)p; (void)off; (void)v; }
static inline u32 zte_woe_133_drain_tkpla(struct zte_woe_dev *w) { (void)w; return 0; }
static inline void zte_woe_advance_tx_done_locked(struct zte_woe_port_ctx *p, u32 hw_didx) { (void)p; (void)hw_didx; }

""" + sync_fn + flush_fn + rec_fn + batch_fn + r"""

static void check_eq2(const struct zte_woe_port_ctx *p) {
    u32 raw_in_flight = bitmap_weight(p->token_in_flight, p->token_count);
    u32 deferred = p->deferred_free_cnt;
    u32 def_bits = bitmap_weight(p->token_deferred, p->token_count);
    assert(deferred == def_bits);
    assert(raw_in_flight >= deferred);
    u32 inflight = raw_in_flight - deferred;
    u32 rsv = p->has_rsv_tok ? 1U : 0U;
    assert(p->tok_ring_free + inflight + deferred + rsv == p->token_count);
}

static void run_depth_test(u32 depth, u32 tok_start) {
    struct zte_woe_soc_data soc = { .is_zx279132 = false, .num_ports = 2 };
    struct zte_woe_dev *w = calloc(1, sizeof(*w));
    assert(w);
    w->soc = &soc;
    w->base = g_woe_regs;
    w->tokring_off = depth * 4U;

    u8 *ddr = calloc(1, depth * 6U);
    u32 *pa_map = calloc(depth, sizeof(u32));
    u8 *pa_valid = calloc(depth, sizeof(u8));
    u16 *shadow = calloc(depth, sizeof(u16));
    u16 *defq = calloc(ZTE_WOE_DEFERRED_FREE_MAX, sizeof(u16));
    assert(ddr && pa_map && pa_valid && shadow && defq);

    struct zte_woe_port_ctx *p = &w->ports[0];
    p->woe_id = 0;
    p->initialized = true;
    p->ddr_virt = ddr;
    p->buf_ring_depth = depth;
    p->tok_ring_depth = depth;
    p->token_start = tok_start;
    p->token_count = depth;
    p->token_pa_map = pa_map;
    p->token_pa_valid = pa_valid;
    p->tok_ring_shadow = shadow;
    p->deferred_free_tok = defq;

    /* Seed ring [0..depth-1], wr = depth - 1, rd = 0 */
    __be16 *tok_ring = (__be16 *)(ddr + w->tokring_off);
    for (u32 i = 0; i < depth; i++) {
        u16 tok = (u16)(tok_start + i);
        tok_ring[i] = cpu_to_be16(tok);
        shadow[i] = tok;
    }
    p->buf_ring_wr = depth - 1U;
    p->tok_ring_wr = depth - 1U;
    p->tok_ring_sw_rd = 0;
    p->tok_ring_free = depth;
    g_zte_woe = w;
    check_eq2(p);

    /* 1. Non-PoT wrap test across boundary (depth-1 -> 0 -> ... -> 127) + hw_rd caching */
    g_sim_hw_rd = 128U; /* HW popped 128 tokens [0..127] */
    u16 batch[128];
    for (u32 i = 0; i < 128U; i++) {
        batch[i] = (u16)(tok_start + i);
        pa_map[i] = 0x92100000U + i * 1600U;
        pa_valid[i] = 1U;
    }
    g_hw_rd_reads = 0;
    g_hw_rd_advance_on_second_read = false;
    assert(zte_woe_tx_free_batch(0, batch, 128U, 1U) == 0);
    /* Cached hw_rd across entire 128-token batch -> exactly ONE MMIO read! */
    assert(g_hw_rd_reads == 1);
    /* Wrapped past depth-1 (7167 or 16383) to 0..127 -> final wr == 127 */
    assert(p->tok_ring_wr == 127U);
    assert(g_last_tok_wr_mmio == 127U);
    assert(!p->has_rsv_tok);
    check_eq2(p);

    /* 2. Apparent full (twr == hw_rd) resolved on live re-sample */
    /* Place wr at depth - 2, hw_rd at depth - 1, and mark 1 extra token in-flight */
    p->tok_ring_wr = depth - 2U;
    p->buf_ring_wr = depth - 2U;
    p->tok_ring_sw_rd = depth - 1U;
    g_sim_hw_rd = depth - 1U;
    __set_bit(0, p->token_in_flight);
    p->tok_ring_free = depth - 1U;
    pa_map[0] = 0x92200000U;
    pa_valid[0] = 1U;
    g_hw_rd_reads = 0;
    /* On 2nd read (resample), HW advanced rd from depth-1 to 0, popping shadow[depth-1] */
    g_hw_rd_advance_on_second_read = true;
    g_hw_rd_next_on_resample = 0U;
    u16 t0 = (u16)(tok_start + 0U);
    assert(zte_woe_tx_free_batch(0, &t0, 1U, 1U) == 0);
    assert(g_hw_rd_reads == 2); /* Initial sync + 1 resample on apparent full */
    assert(p->tok_ring_wr == depth - 1U);
    assert(!p->has_rsv_tok);
    check_eq2(p);

    /* 3. Genuine full (twr == hw_rd even after re-sample): hold 1 SW reserve + EQ2 */
    /* Reset state cleanly: wr = depth - 1, hw_rd = 0, tokens 0 and 1 in-flight */
    memset(p->token_in_flight, 0, sizeof(p->token_in_flight));
    memset(p->token_deferred, 0, sizeof(p->token_deferred));
    p->deferred_head = p->deferred_tail = p->deferred_free_cnt = 0;
    p->tok_ring_wr = depth - 1U;
    p->buf_ring_wr = depth - 1U;
    p->tok_ring_sw_rd = 0U;
    g_sim_hw_rd = 0U;
    __set_bit(0, p->token_in_flight);
    __set_bit(1, p->token_in_flight);
    p->tok_ring_free = depth - 2U;
    pa_map[0] = 0x92300000U; pa_valid[0] = 1U;
    pa_map[1] = 0x92300640U; pa_valid[1] = 1U;
    g_hw_rd_reads = 0;
    g_hw_rd_advance_on_second_read = false;
    u16 two[2] = { (u16)(tok_start + 0U), (u16)(tok_start + 1U) };
    assert(zte_woe_tx_free_batch(0, two, 2U, 1U) == 0);
    /* Must NOT collide WR == RD (wr stayed at depth-1 != hw_rd=0) */
    assert(p->tok_ring_wr == depth - 1U);
    assert(p->buf_ring_wr == depth - 1U);
    /* Token 0 held in SW reserve; token 1 safely deferred; EQ2 holds! */
    assert(p->has_rsv_tok && p->rsv_tok == two[0] && p->rsv_pa == 0x92300000U);
    assert(p->tx_tok_rsv_holds.counter == 1);
    assert(p->deferred_free_cnt == 1U);
    check_eq2(p);

    /* 4. Next batch after HW advances rd to 2: reserve flushes FIRST, then deferred! */
    /* Make sure shadow[0..1] hold distinct tokens (e.g. tok_start+2, tok_start+3) */
    shadow[0] = (u16)(tok_start + 2U);
    shadow[1] = (u16)(tok_start + 3U);
    g_sim_hw_rd = 2U;
    assert(zte_woe_tx_free_batch(0, NULL, 0U, 1U) == 0);
    assert(!p->has_rsv_tok && p->rsv_tok == 0U && p->rsv_pa == 0U);
    assert(p->deferred_free_cnt == 0U);
    /* Slot 0 got rsv_tok (two[0]) with rsv_pa; Slot 1 got deferred (two[1]) */
    assert(tok_ring[0] == cpu_to_be16(two[0]));
    assert(tok_ring[1] == cpu_to_be16(two[1]));
    assert(((__be32 *)ddr)[0] == cpu_to_be32(0x92300000U));
    assert(((__be32 *)ddr)[1] == cpu_to_be32(0x92300640U));
    assert(p->tok_ring_wr == 1U && p->buf_ring_wr == 1U);
    check_eq2(p);

    /* 5. Unregister while a reserve token is held preserves EQ2 (rsv -> in_flight) */
    p->tok_ring_wr = depth - 1U;
    p->buf_ring_wr = depth - 1U;
    p->tok_ring_sw_rd = 0U;
    g_sim_hw_rd = 0U;
    memset(p->token_in_flight, 0, sizeof(p->token_in_flight));
    memset(p->token_deferred, 0, sizeof(p->token_deferred));
    p->deferred_head = p->deferred_tail = p->deferred_free_cnt = 0;
    __set_bit(5, p->token_in_flight);
    p->tok_ring_free = depth - 1U;
    pa_map[5] = 0x92400000U;
    pa_valid[5] = 1U;
    u16 t5 = (u16)(tok_start + 5U);
    assert(zte_woe_tx_free_batch(0, &t5, 1U, 1U) == 0);
    assert(p->has_rsv_tok && p->rsv_tok == t5);
    check_eq2(p);
    /* Mirror zte_woe_unregister_wifi_ops() reserve-clear accounting */
    if (p->has_rsv_tok) {
        if (p->rsv_tok >= p->token_start &&
            p->rsv_tok < p->token_start + p->token_count)
            __set_bit(p->rsv_tok - p->token_start, p->token_in_flight);
        p->has_rsv_tok = false;
    }
    p->rsv_tok = 0;
    p->rsv_pa = 0;
    assert(!p->has_rsv_tok && test_bit(5, p->token_in_flight));
    check_eq2(p);

    free(defq); free(shadow); free(pa_valid); free(pa_map); free(ddr); free(w);
}

int main(void) {
    /* 48M Band0 non-PoT depth = 7168, Band1 depth = 16384 */
    run_depth_test(7168U, 0U);
    run_depth_test(16384U, 8192U);
    return 0;
}
"""
        self._compile_and_run(c_src, "tok_ring_eq2")


if __name__ == "__main__":
    unittest.main()
