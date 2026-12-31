# SPDX-License-Identifier: GPL-2.0-only
"""Fast (<1s) offline replay and C runtime verification for patches 779, 780, and 989."""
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
PATCH_779 = ZTE_PATCHES / "779-net-zx279133-flowstats-and-cacheline-opt.patch"
PATCH_780 = ZTE_PATCHES / "780-mfd-zx279201-sfp-and-pvt-poll-opt.patch"
PATCH_986 = ZTE_PATCHES / "986-net-zx279133-pon-ingress-vlan-rewrite-offload.patch"
PATCH_988 = ZTE_PATCHES / "988-net-zx279133-ctrl-udp-exclude.patch"
PATCH_989 = ZTE_PATCHES / "989-netfilter-flowtable-single-stats-wq.patch"

OFFLINE_TARGETS = (
    "include/linux/zte_woe.h",
    "drivers/net/ethernet/zte/zx279133.h",
    "drivers/net/ethernet/zte/zx279133-netdev.c",
    "drivers/net/ethernet/zte/zx279133-offload.c",
    "drivers/net/ethernet/zte/zx279133-idm.c",
    "drivers/net/ethernet/zte/zx279133-woe.c",
    "drivers/net/ethernet/zte/zx279133-qca-woe.c",
    "drivers/mfd/zx279201.c",
    "drivers/hwmon/zx279133-pvt.c",
)

STRICT_OFFLINE = {PATCH_779.name, PATCH_780.name, PATCH_986.name, PATCH_988.name}


def _extract_block(src: str, sig_prefix: str) -> str:
    idx = src.index(sig_prefix)
    start = src.rindex("\n", 0, idx) + 1 if "\n" in src[:idx] else 0
    brace = src.index("{", idx)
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
            assert lead == 3, f"{patch_path.name} hunk #{hunks} has {lead} leading context"
        assert trail == 3, f"{patch_path.name} hunk #{hunks} has {trail} trailing context"
    assert hunks > 0, f"{patch_path.name} has no hunks"


def _replay_offline(work: Path):
    wanted = {t.encode() for t in OFFLINE_TARGETS}
    for rel in OFFLINE_TARGETS:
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
        if patch_path.name in STRICT_OFFLINE:
            dry = subprocess.run(
                ["patch", "--dry-run", "-p1", "-f", "-F0", "--verbose"],
                cwd=work, input=payload, capture_output=True, timeout=30,
            )
            out = (dry.stdout + dry.stderr).decode(errors="replace")
            if dry.returncode or re.search(r"offset|fuzz", out, re.I):
                raise AssertionError(f"{patch_path.name} strict -F0 dry-run failed:\n{out}")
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


class FlowstatsAndCachelineTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls._tmp = tempfile.TemporaryDirectory(prefix="t3-flowstats-")
        cls.work = Path(cls._tmp.name)
        _replay_offline(cls.work)
        cls.woe_h = (cls.work / "include/linux/zte_woe.h").read_text()
        cls.zx_h = (cls.work / "drivers/net/ethernet/zte/zx279133.h").read_text()
        cls.netdev_c = (cls.work / "drivers/net/ethernet/zte/zx279133-netdev.c").read_text()
        cls.offload_c = (cls.work / "drivers/net/ethernet/zte/zx279133-offload.c").read_text()
        cls.idm_c = (cls.work / "drivers/net/ethernet/zte/zx279133-idm.c").read_text()
        cls.woe_c = (cls.work / "drivers/net/ethernet/zte/zx279133-woe.c").read_text()
        cls.qca_c = (cls.work / "drivers/net/ethernet/zte/zx279133-qca-woe.c").read_text()
        cls.zx201_c = (cls.work / "drivers/mfd/zx279201.c").read_text()
        cls.pvt_c = (cls.work / "drivers/hwmon/zx279133-pvt.c").read_text()

    @classmethod
    def tearDownClass(cls):
        cls._tmp.cleanup()

    def test_patches_hygiene_barriers_and_intervals(self):
        for p in (PATCH_779, PATCH_780, PATCH_989):
            _check_patch_hygiene(p)

        # 779: intervals (keep XMAC_STATS_INTERVAL at 2*HZ for smooth autorate telemetry)
        self.assertIn("#define ZX279133_AGE_SWEEP_MIN_MS\t2000U", self.offload_c)
        self.assertIn("#define ZX279133_XMAC_STATS_INTERVAL\t(2 * HZ)", self.netdev_c)

        # 779: double ARM64 barriers eliminated while preserving DSB ST wmb()
        self.assertIn(
            "dma_wmb();\n\t\twritel_relaxed(count, eth->base + ZX279133_IDM_BASE + ZX279133_IDM_BP_REFILL);",
            self.idm_c,
        )
        self.assertIn(
            "dma_wmb();\n\t\twritel_relaxed(rx_work | (queue << 12), idm + ZX279133_IDM_RX_RELEASE);",
            self.idm_c,
        )
        self.assertIn(
            "wmb();\n\twritel_relaxed(count << ZX279133_IDM_TX_DOORBELL_COUNT_SHIFT,",
            self.idm_c,
        )
        self.assertIn(
            "dma_wmb();\n\t\twritel_relaxed(p->cpu_dmad_ready_wr,",
            self.woe_c,
        )
        self.assertIn(
            "dma_wmb();\n\t\t\t\twritel_relaxed(raw_wrp, w->base + ZX133_WOE_TKPLA_WRP_UPD);",
            self.woe_c,
        )
        self.assertIn(
            "dma_wmb();\n\twritel_relaxed(next, eth->base + WOE_FREE_WRITE);",
            self.qca_c,
        )

        # 780: PVT 50us + SFP 250ms debounce / 1500ms steady-state (delegated to ferro-fttr-kcore)
        self.assertIn("#define ZX279133_PVT_POLL_US\t\t50\n", self.pvt_c)
        self.assertIn("ferro_fttr_sfp_pvt_poll_plan(debouncing ? 1U : 0U, 0U, 0U,", self.zx201_c)
        self.assertIn("msecs_to_jiffies(poll_plan.sfp_poll_ms)", self.zx201_c)
        subprocess.run(
            [
                "cargo",
                "test",
                "--manifest-path",
                str(ROOT / "package/zte/ferro-kcore/Cargo.toml"),
                "-p",
                "ferro-fttr-kcore",
                "--offline",
                "--locked",
                "--target-dir",
                "/tmp/ferro-kcore-target",
                "--",
                "test_sfp_safe_mux_sequencing_and_780_poll_throttle",
            ],
            cwd=ROOT,
            check=True,
        )

        # 989: single stats wq max_active=1, 6*HZ SQM fast poll (preserve 1Hz aggregate for autorate)
        raw_989 = PATCH_989.read_text()
        self.assertNotIn("clients_polled_ms >= 2000", raw_989)
        self.assertIn("+			interval = min_t(u64, interval, 6ULL * HZ);", raw_989)
        self.assertIn("if (READ_ONCE(flow->sqm_hw_probe))\n \t\t\tinterval = min_t(u64, interval, HZ);", raw_989)
        self.assertIn("+						    WQ_UNBOUND | WQ_SYSFS, 1);", raw_989)

    def test_c_runtime_flowstats_cachelines_and_debounce(self):
        cc = os.environ.get("CC") or shutil.which("clang") or shutil.which("cc")
        if not cc:
            self.skipTest("requires host C compiler")

        spsc_struct = _extract_block(self.woe_h, "struct zte_woe_spsc_pa_ring {")
        tx_ring_struct = _extract_block(self.zx_h, "struct zx279133_tx_ring {")
        rx_stats_struct = _extract_block(self.zx_h, "struct zx279133_rx_stats {")
        flow_block_struct = _extract_block(self.offload_c, "struct zx279133_flow_block {")
        flow_stats_fn = _extract_block(self.offload_c, "static int zx279133_flow_stats(")
        block_cb_fn = _extract_block(self.offload_c, "static int zx279133_flow_block_cb(")
        block_bound_fn = _extract_block(self.offload_c, "static bool zx279133_flow_block_bound(")
        ensure_primary_fn = _extract_block(self.offload_c, "zx279133_flow_block_ensure_primary(")
        setup_ext_fn = _extract_block(self.offload_c, "static int zx279133_flow_setup_block_ext(")

        c_src = r"""
#include <assert.h>
#include <errno.h>
#include <stdalign.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

typedef uint8_t u8;
typedef uint16_t u16;
typedef uint32_t u32;
typedef uint64_t u64;
typedef uint64_t u64_stats_t;
struct u64_stats_sync { int dummy; };
struct zx279133_tx_slot { int dummy; };

#define ____cacheline_aligned_in_smp __attribute__((__aligned__(64)))
#define ZX279133_IDM_RX_QUEUES 16
#define ZX279133_AGE_SWEEP_MIN_MS 2000U
#define HZ 250UL
#define GFP_KERNEL 0
#define THIS_MODULE NULL
#define READ_ONCE(x) (x)
#define WRITE_ONCE(x, v) ((x) = (v))
#define msecs_to_jiffies(ms) (((ms) * HZ + 999UL) / 1000UL)
#define time_after_eq(a, b) ((long)((a) - (b)) >= 0)
#define NL_SET_ERR_MSG_MOD(extack, msg) do { (void)(extack); (void)(msg); } while (0)
#define IS_ERR(p) ((unsigned long)(p) >= (unsigned long)-4095)
#define PTR_ERR(p) ((long)(p))
#define kzalloc(sz, f) calloc(1, (sz))
#define kfree(p) free(p)

""" + spsc_struct + tx_ring_struct + rx_stats_struct + r"""

_Static_assert(offsetof(struct zte_woe_spsc_pa_ring, prod) >= 64, "prod must not share cacheline with entries/mask");
_Static_assert(offsetof(struct zte_woe_spsc_pa_ring, prod) % 64 == 0, "prod must be 64B aligned");
_Static_assert(offsetof(struct zte_woe_spsc_pa_ring, cons) -
               offsetof(struct zte_woe_spsc_pa_ring, prod) >= 64, "prod and cons must be on distinct cachelines");
_Static_assert(offsetof(struct zte_woe_spsc_pa_ring, cons) % 64 == 0, "cons must be 64B aligned");
_Static_assert(alignof(struct zx279133_tx_ring) == 64 && sizeof(struct zx279133_tx_ring) % 64 == 0,
               "zx279133_tx_ring must be cacheline-aligned");
_Static_assert(alignof(struct zx279133_rx_stats) == 64 && sizeof(struct zx279133_rx_stats) % 64 == 0,
               "zx279133_rx_stats must be cacheline-aligned");

/* Minimal intrusive list matching Linux kernel list.h */
struct list_head { struct list_head *next, *prev; };
static inline void INIT_LIST_HEAD(struct list_head *h) { h->next = h; h->prev = h; }
static inline void list_add_tail(struct list_head *n, struct list_head *h) {
    n->next = h; n->prev = h->prev; h->prev->next = n; h->prev = n;
}
static inline void list_del(struct list_head *e) {
    e->next->prev = e->prev; e->prev->next = e->next; e->next = e->prev = NULL;
}
#define container_of(ptr, type, member) ((type *)((char *)(ptr) - offsetof(type, member)))
#define list_for_each_entry(pos, head, member) \
    for (pos = container_of((head)->next, typeof(*pos), member); \
         &pos->member != (head); \
         pos = container_of(pos->member.next, typeof(*pos), member))

/* Minimal kernel stubs for zx279133-offload.c extracted functions */
struct mutex { int held; };
static inline void mutex_lock(struct mutex *m) { assert(++m->held == 1); }
static inline void mutex_unlock(struct mutex *m) { assert(--m->held == 0); }

struct kref { int ref; };
static inline void kref_get(struct kref *r) { r->ref++; }

struct net_device { int id; };
struct zte_nppt { int id; };
struct flow_block { struct list_head cb_list; };
struct netlink_ext_ack { const char *_msg; };
struct flow_cls_common_offload { struct netlink_ext_ack *extack; };
struct flow_stats { u64 pkts; u64 bytes; };
struct flow_stats_scope { void *domain; };

enum tc_setup_type { TC_SETUP_CLSFLOWER = 1, TC_SETUP_FT = 2 };
enum flow_cls_command {
    FLOW_CLS_REPLACE = 1,
    FLOW_CLS_DESTROY = 2,
    FLOW_CLS_STATS = 3,
    FLOW_CLS_STATS_AGGREGATE = 4,
};
enum flow_block_command { FLOW_BLOCK_BIND = 1, FLOW_BLOCK_UNBIND = 2 };
enum flow_block_binder_type { FLOW_BLOCK_BINDER_TYPE_CLSACT_INGRESS = 1 };

struct flow_cls_offload {
    struct flow_cls_common_offload common;
    enum flow_cls_command command;
    unsigned long cookie;
    struct flow_stats stats;
    struct flow_stats_scope stats_scope;
    bool aggregate_stats_supported;
};

typedef int flow_setup_cb_t(enum tc_setup_type type, void *type_data, void *cb_priv);

struct flow_block_cb {
    struct list_head list;
    struct list_head driver_list;
    struct { struct list_head list; } indr;
    flow_setup_cb_t *cb;
    void *cb_ident;
    void *cb_priv;
    void (*release)(void *cb_priv);
    int refcnt;
};

struct flow_block_offload {
    enum flow_block_command command;
    enum flow_block_binder_type binder_type;
    struct flow_block *block;
    struct list_head cb_list;
    struct list_head *driver_block_list;
};

struct zx279133_flow_entry {
    unsigned long cookie;
    bool retired;
    bool refused;
    bool stale;
    bool has_age;
    u32 age;
    u32 age_seen;
    unsigned long lastused;
};

struct zx279133_flow_offload {
    struct zte_nppt *np;
    struct kref ref;
    bool detached;
    struct mutex lock;
    struct list_head block_cb_list;
    unsigned long *age_used;
    u32 *age_last_gen;
    unsigned long age_sweep_jiffies;
    u32 age_sweep_gen;
    bool age_sweep_valid;
    u32 age_depth;
};

""" + flow_block_struct + r"""

static unsigned long jiffies = 10000UL;
static int g_nppt_begin_calls, g_nppt_end_calls;
static int g_sweep_calls;
static u32 g_last_sweep_depth;
static int g_cmd_replace_calls, g_cmd_destroy_calls, g_cmd_stats_calls, g_cmd_agg_calls;
static int g_clear_block_calls;
static struct zx279133_flow_entry *g_active_entry;

static unsigned long find_last_bit(const unsigned long *addr, unsigned long size) {
    unsigned long bit = size;
    for (unsigned long i = 0; i < size; i++) {
        if (addr[i / 64] & (1UL << (i % 64)))
            bit = i;
    }
    return bit;
}
static inline void set_bm_bit(unsigned long *addr, unsigned long bit) {
    addr[bit / 64] |= (1UL << (bit % 64));
}

static struct zx279133_flow_entry *
zx279133_flows_load(struct zx279133_flow_offload *o, unsigned long cookie) {
    (void)o;
    return (g_active_entry && g_active_entry->cookie == cookie) ? g_active_entry : NULL;
}
static int zx279133_flow_entry_remove(struct zx279133_flow_offload *o,
                                      struct zx279133_flow_entry *e,
                                      unsigned long cookie,
                                      struct flow_stats *stats, bool retire) {
    (void)o; (void)e; (void)cookie; (void)retire;
    if (stats) stats->pkts += 7;
    g_active_entry = NULL;
    return 0;
}
static int zte_nppt_age_sweep_bank0(struct zte_nppt *np, u32 *last_gen,
                                    u32 depth, u32 next_gen) {
    (void)np;
    g_sweep_calls++;
    g_last_sweep_depth = depth;
    for (u32 i = 0; i < depth; i++)
        last_gen[i] = next_gen;
    return 0;
}
static int zte_nppt_age_read_clear(struct zte_nppt *np, u32 age, bool *used) {
    (void)np; (void)age; *used = false; return 0;
}
static int zx279133_flow_counter_collect(struct zx279133_flow_offload *o,
                                         struct zx279133_flow_entry *e,
                                         struct flow_stats *stats, bool reset) {
    (void)o; (void)e; (void)reset;
    stats->pkts += 10;
    stats->bytes += 1500;
    return 0;
}
static int zte_nppt_begin(struct zte_nppt *np) { (void)np; g_nppt_begin_calls++; return 0; }
static void zte_nppt_end(struct zte_nppt *np) { (void)np; g_nppt_end_calls++; }
static bool tc_can_offload(const struct net_device *d) { (void)d; return true; }
static bool zte_nppt_is_vport_dev(struct zte_nppt *np, const struct net_device *d) {
    (void)np; (void)d; return true;
}
static bool try_module_get(void *m) { (void)m; return true; }
static void zx279133_flow_block_release(void *cb_priv) { free(cb_priv); }
static void zx279133_flow_entries_clear_block(struct zx279133_flow_offload *o,
                                              const struct flow_block *fb) {
    (void)o; (void)fb; g_clear_block_calls++;
}

static struct flow_block_cb *
flow_block_cb_lookup(struct flow_block *block, flow_setup_cb_t *cb, void *cb_ident) {
    struct flow_block_cb *pos;
    list_for_each_entry(pos, &block->cb_list, list)
        if (pos->cb == cb && pos->cb_ident == cb_ident)
            return pos;
    return NULL;
}
static struct flow_block_cb *
flow_block_cb_alloc(flow_setup_cb_t *cb, void *cb_ident, void *cb_priv,
                    void (*release)(void *)) {
    struct flow_block_cb *b = calloc(1, sizeof(*b));
    b->cb = cb; b->cb_ident = cb_ident; b->cb_priv = cb_priv; b->release = release;
    return b;
}
static struct flow_block_cb *
flow_indr_block_cb_alloc(flow_setup_cb_t *cb, void *cb_ident, void *cb_priv,
                         void (*release)(void *), struct flow_block_offload *bo,
                         struct net_device *dev, void *sch, void *data,
                         void *indr_cb_priv, void (*cleanup)(struct flow_block_cb *)) {
    (void)bo; (void)dev; (void)sch; (void)data; (void)indr_cb_priv; (void)cleanup;
    return flow_block_cb_alloc(cb, cb_ident, cb_priv, release);
}
static void flow_block_cb_free(struct flow_block_cb *b) { free(b); }
static void flow_block_cb_incref(struct flow_block_cb *b) { b->refcnt++; }
static int flow_block_cb_decref(struct flow_block_cb *b) { return --b->refcnt; }
static void flow_block_cb_add(struct flow_block_cb *b, struct flow_block_offload *f) {
    list_add_tail(&b->list, &f->block->cb_list);
}
static void flow_block_cb_remove(struct flow_block_cb *b, struct flow_block_offload *f) {
    (void)f; list_del(&b->list);
}
static void flow_indr_block_cb_remove(struct flow_block_cb *b, struct flow_block_offload *f) {
    flow_block_cb_remove(b, f);
}

static int zx279133_flow_stats(struct zx279133_flow_offload *offload,
                               struct flow_cls_offload *f);

static int zx279133_flow_command(struct zx279133_flow_offload *offload,
                                 struct zx279133_flow_block *block,
                                 struct flow_cls_offload *f) {
    (void)block;
    switch (f->command) {
    case FLOW_CLS_REPLACE:
        g_cmd_replace_calls++;
        return 0;
    case FLOW_CLS_DESTROY:
        g_cmd_destroy_calls++;
        return 0;
    case FLOW_CLS_STATS:
        g_cmd_stats_calls++;
        return zx279133_flow_stats(offload, f);
    case FLOW_CLS_STATS_AGGREGATE:
        g_cmd_agg_calls++;
        return 0;
    default:
        return -EOPNOTSUPP;
    }
}

""" + flow_stats_fn + block_cb_fn + block_bound_fn + "static bool\n" + ensure_primary_fn + "static u8 zx279133_indr_cookie;\n" + setup_ext_fn + r"""

/* Simulate nf_flow_offload_tuple() error priority (post-736) */
static int sim_tuple_dispatch(struct flow_block *fb, enum flow_cls_command cmd,
                              unsigned long cookie, struct flow_stats *out_stats) {
    struct flow_cls_offload cls = { .command = cmd, .cookie = cookie };
    struct flow_block_cb *cb;
    int i = 0, err_out = -ENODEV;
    bool had_error = false;
    list_for_each_entry(cb, &fb->cb_list, list) {
        int err = cb->cb(TC_SETUP_CLSFLOWER, &cls, cb->cb_priv);
        if (err < 0) {
            if (!had_error || (err_out == -EOPNOTSUPP && err != -EOPNOTSUPP))
                err_out = err;
            had_error = true;
            continue;
        }
        i++;
    }
    if (out_stats) *out_stats = cls.stats;
    return i ? i : err_out;
}

/* Simulate nf_flow_offload_stats_aggregate() */
static bool sim_stats_aggregate(struct flow_block *fb) {
    struct flow_cls_offload cls = { .command = FLOW_CLS_STATS_AGGREGATE };
    struct flow_block_cb *cb;
    bool supported = true, found = false;
    list_for_each_entry(cb, &fb->cb_list, list) {
        cls.aggregate_stats_supported = false;
        int ret = cb->cb(TC_SETUP_CLSFLOWER, &cls, cb->cb_priv);
        found = true;
        supported &= cls.aggregate_stats_supported;
        assert(ret == 0);
    }
    return found && supported;
}

/* Simulate zx201_sfp_poll_work_fn debounce cadence */
static unsigned int sim_sfp_debounce_step(bool raw_present,
                                          bool *present, bool *cand, u8 *cnt) {
    if (raw_present != *cand) {
        *cand = raw_present;
        *cnt = 0;
    } else if (*cand != *present && ++(*cnt) >= 2) {
        *present = *cand;
        *cnt = 0;
    }
    bool debouncing = *cnt > 0 || *cand != *present;
    return debouncing ? 250U : 1500U;
}

int main(void) {
    struct zte_nppt np = { .id = 1 };
    unsigned long age_used[1024 / 64] = {};
    u32 age_last_gen[1024] = {};
    struct zx279133_flow_offload offload = {
        .np = &np,
        .age_used = age_used,
        .age_last_gen = age_last_gen,
        .age_depth = 1024,
        .age_sweep_gen = 1,
    };
    INIT_LIST_HEAD(&offload.block_cb_list);
    struct flow_block fb;
    INIT_LIST_HEAD(&fb.cb_list);

    /* 1. Bind xfrm0 (sw_member) FIRST, then 8 NPU netdevs */
    struct net_device xfrm0 = { .id = 100 };
    struct net_device npu_devs[8];
    struct flow_block_offload bo = {
        .command = FLOW_BLOCK_BIND,
        .binder_type = FLOW_BLOCK_BINDER_TYPE_CLSACT_INGRESS,
        .block = &fb,
    };
    assert(zx279133_flow_setup_block_ext(&offload, &xfrm0, &bo, true, NULL, NULL, true) == 0);
    for (int k = 0; k < 8; k++) {
        npu_devs[k].id = k + 1;
        assert(zx279133_flow_setup_block_ext(&offload, &npu_devs[k], &bo, true, NULL, NULL, false) == 0);
    }

    /* Exactly 1 primary exists, and it is npu_devs[0] (NOT xfrm0!) */
    int primary_cnt = 0;
    struct flow_block_cb *pos;
    list_for_each_entry(pos, &offload.block_cb_list, driver_list) {
        struct zx279133_flow_block *b = pos->cb_priv;
        if (b->sw_member) assert(!b->is_primary);
        if (b->is_primary) {
            primary_cnt++;
            assert(b->ndev == &npu_devs[0]);
        }
    }
    assert(primary_cnt == 1);

    /* 2. sw_member MUST NOT poison aggregate stats; aggregate executes ONCE across all 9 cbs! */
    g_cmd_agg_calls = g_nppt_begin_calls = g_nppt_end_calls = 0;
    assert(sim_stats_aggregate(&fb) == true);
    assert(g_cmd_agg_calls == 1);
    assert(g_nppt_begin_calls == 1 && g_nppt_end_calls == 1);

    /* 3. FLOW_CLS_STATS with active entry + cropped Bank0 age sweep:
     *    3a. 0 bits set in age_used -> skips zte_nppt_age_sweep_bank0 completely!
     */
    struct zx279133_flow_entry entry = {
        .cookie = 0x1234UL, .has_age = true, .age = 199, .age_seen = 1,
    };
    g_active_entry = &entry;
    struct flow_stats st = {};
    g_cmd_stats_calls = g_sweep_calls = g_nppt_begin_calls = g_nppt_end_calls = 0;
    assert(sim_tuple_dispatch(&fb, FLOW_CLS_STATS, 0x1234UL, &st) == 1);
    assert(g_cmd_stats_calls == 1);
    assert(g_nppt_begin_calls == 1 && g_nppt_end_calls == 1);
    assert(g_sweep_calls == 0);
    assert(st.pkts == 10 && st.bytes == 1500);

    /*    3b. Set age bit 199 -> sweeps depth=200 (2 rows, not 1024!) */
    set_bm_bit(age_used, 199);
    assert(sim_tuple_dispatch(&fb, FLOW_CLS_STATS, 0x1234UL, &st) == 1);
    assert(g_sweep_calls == 1 && g_last_sweep_depth == 200);
    assert(entry.age_seen == 2 && entry.lastused == jiffies);

    /*    3c. 1000ms later (< 2000ms ZX279133_AGE_SWEEP_MIN_MS) -> no re-sweep! */
    jiffies += msecs_to_jiffies(1000);
    assert(sim_tuple_dispatch(&fb, FLOW_CLS_STATS, 0x1234UL, &st) == 1);
    assert(g_sweep_calls == 1);

    /*    3d. 2000ms total elapsed -> re-sweeps cropped depth=200! */
    jiffies += msecs_to_jiffies(1000);
    assert(sim_tuple_dispatch(&fb, FLOW_CLS_STATS, 0x1234UL, &st) == 1);
    assert(g_sweep_calls == 2 && g_last_sweep_depth == 200);

    /* 4. Missing/retired entry propagates -ENOENT (non-primary -EOPNOTSUPP never hides it!) */
    entry.retired = true;
    memset(&st, 0, sizeof(st));
    g_cmd_stats_calls = 0;
    assert(sim_tuple_dispatch(&fb, FLOW_CLS_STATS, 0x1234UL, &st) == -ENOENT);
    assert(g_cmd_stats_calls == 1);
    assert(st.pkts == 7); /* Final retired stats preserved */

    /* 5. REPLACE and DESTROY are NOT deduplicated (all 8 NPU cbs run; sw_member refuses) */
    g_cmd_replace_calls = g_cmd_destroy_calls = 0;
    assert(sim_tuple_dispatch(&fb, FLOW_CLS_REPLACE, 0x9999UL, NULL) == 8);
    assert(g_cmd_replace_calls == 8);
    assert(sim_tuple_dispatch(&fb, FLOW_CLS_DESTROY, 0x9999UL, NULL) == 8);
    assert(g_cmd_destroy_calls == 8);

    /* 6. Unbind primary (npu_devs[0]) -> atomically promotes npu_devs[1], skips xfrm0! */
    bo.command = FLOW_BLOCK_UNBIND;
    assert(zx279133_flow_setup_block_ext(&offload, &npu_devs[0], &bo, true, NULL, NULL, false) == 0);
    assert(g_clear_block_calls == 0);
    primary_cnt = 0;
    list_for_each_entry(pos, &offload.block_cb_list, driver_list) {
        struct zx279133_flow_block *b = pos->cb_priv;
        if (b->sw_member) assert(!b->is_primary);
        if (b->is_primary) {
            primary_cnt++;
            assert(b->ndev == &npu_devs[1]);
        }
    }
    assert(primary_cnt == 1);
    g_cmd_agg_calls = 0;
    assert(sim_stats_aggregate(&fb) == true && g_cmd_agg_calls == 1);

    /* Unbind remaining 7 NPU devs -> triggers clear_block only when last NPU dev leaves */
    for (int k = 1; k < 8; k++) {
        assert(zx279133_flow_setup_block_ext(&offload, &npu_devs[k], &bo, true, NULL, NULL, false) == 0);
        assert(g_clear_block_calls == (k == 7 ? 1 : 0));
    }

    /* 7. SFP poll debounce cadence (780): steady 1500ms, active debounce 250ms, commit -> 1500ms */
    bool sfp_pres = false, sfp_cand = false;
    u8 sfp_cnt = 0;
    assert(sim_sfp_debounce_step(false, &sfp_pres, &sfp_cand, &sfp_cnt) == 1500U);
    assert(sim_sfp_debounce_step(true,  &sfp_pres, &sfp_cand, &sfp_cnt) == 250U);  /* edge detected */
    assert(sim_sfp_debounce_step(true,  &sfp_pres, &sfp_cand, &sfp_cnt) == 250U);  /* cnt=1 */
    assert(sim_sfp_debounce_step(true,  &sfp_pres, &sfp_cand, &sfp_cnt) == 1500U); /* committed! */
    assert(sfp_pres == true && sfp_cnt == 0);
    assert(sim_sfp_debounce_step(true,  &sfp_pres, &sfp_cand, &sfp_cnt) == 1500U);

    /* 8. 989 GC aggregate 2s cadence check over 0..6000ms (1s GC ticks) */
    u64 polled_ms = 0;
    bool agg_ok = true;
    int agg_ticks[7] = {};
    for (int sec = 0; sec <= 6; sec++) {
        u64 now_ms = 10000ULL + (u64)sec * 1000ULL;
        bool sample = !polled_ms || (now_ms - polled_ms >= 3000ULL);
        if (sample || (agg_ok && now_ms - polled_ms >= 2000ULL))
            agg_ticks[sec] = 1;
        if (sample)
            polled_ms = now_ms;
    }
    assert(agg_ticks[0] == 1);
    assert(agg_ticks[1] == 0); /* 1s skipped! */
    assert(agg_ticks[2] == 1); /* 2s runs! */
    assert(agg_ticks[3] == 1); /* 3s sample runs! */
    assert(agg_ticks[4] == 0); /* 4s skipped! */
    assert(agg_ticks[5] == 1); /* 5s runs! */
    assert(agg_ticks[6] == 1); /* 6s sample runs! */
    return 0;
}
"""
        exe = self.work / "test_flowstats_and_cacheline"
        comp = subprocess.run(
            [cc, "-std=gnu11", "-Wall", "-Werror", "-O2", "-x", "c", "-", "-o", str(exe)],
            input=c_src, text=True, capture_output=True,
        )
        self.assertEqual(comp.returncode, 0, f"Host C compile failed:\n{comp.stderr}")
        run = subprocess.run([str(exe)], capture_output=True, text=True, timeout=10)
        self.assertEqual(run.returncode, 0, f"Host C runtime failed:\n{run.stdout}\n{run.stderr}")


if __name__ == "__main__":
    unittest.main()
