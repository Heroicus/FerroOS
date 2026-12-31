# SPDX-License-Identifier: GPL-2.0-only
"""Deterministic patch-hygiene, replay, and ASan/UBSan C tests for Patch 784 (Track S1a)."""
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
PATCH_784 = ZTE_PATCHES / "784-net-zx279133-flow-churn-cps-softpark-and-batch.patch"
PATCH_986 = ZTE_PATCHES / "986-net-zx279133-pon-ingress-vlan-rewrite-offload.patch"
PATCH_988 = ZTE_PATCHES / "988-net-zx279133-ctrl-udp-exclude.patch"

OFFLINE_ZTE_TARGETS = (
    "drivers/net/ethernet/zte/zx279133-offload.c",
    "drivers/net/ethernet/zte/zx279133-offload-api.c",
)

STRICT_ZTE_NAMES = {PATCH_784.name, PATCH_986.name, PATCH_988.name}

FORBIDDEN_SUBSYSTEM_FILES = (
    "zx279133-woe.c",
    "zx279133-qca-woe.c",
    "zx279133-ipsec.c",
    "zx279201.c",
    "nf_flow_table_sqm.c",
)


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


def _extract_added_section(patch_text: str, rel_file: str) -> str:
    blocks = re.split(r"(?m)(?=^--- (?:a/|/dev/null))", patch_text)
    for blk in blocks:
        m = re.match(r"--- [^\n]+\n\+\+\+ b/([^\s\t\r\n]+)", blk)
        if m and m.group(1) == rel_file:
            lines = []
            for ln in blk.splitlines():
                if ln.startswith(("+++", "---", "@@")):
                    continue
                if ln.startswith("+"):
                    lines.append(ln[1:])
                elif ln.startswith(" "):
                    lines.append(ln[1:])
            return "\n".join(lines) + "\n"
    raise AssertionError(f"{rel_file} not found in patch")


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
            assert lead == 3, f"{patch_path.name} hunk #{hunks} at line {old_start} has {lead} leading context"
        assert trail == 3, f"{patch_path.name} hunk #{hunks} at line {old_start} has {trail} trailing context"
    assert hunks > 0, f"{patch_path.name} has no hunks"


def _replay_offline_zte(work: Path):
    wanted = {t.encode() for t in OFFLINE_ZTE_TARGETS}
    for rel in OFFLINE_ZTE_TARGETS:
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
        if patch_path.name in STRICT_ZTE_NAMES:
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


class ApexS1aFlowChurnTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls._tmp = tempfile.TemporaryDirectory(prefix="apex-s1a-")
        cls.work = Path(cls._tmp.name)
        _replay_offline_zte(cls.work)
        cls.raw_784 = PATCH_784.read_text()
        cls.offload_c = (cls.work / "drivers/net/ethernet/zte/zx279133-offload.c").read_text()
        cls.api_c = (cls.work / "drivers/net/ethernet/zte/zx279133-offload-api.c").read_text()

    @classmethod
    def tearDownClass(cls):
        cls._tmp.cleanup()

    def _compile_and_run(self, c_src: str, tag: str, extra_flags=()):
        cc = os.environ.get("CC") or shutil.which("clang") or shutil.which("cc")
        if not cc:
            self.skipTest("requires host C compiler")
        exe = self.work / f"test_{tag}"
        cmd = [
            cc, "-std=gnu11", "-Wall", "-Wextra", "-Werror",
            "-fsanitize=address,undefined", "-fno-omit-frame-pointer",
            "-O2", *extra_flags, "-x", "c", "-", "-o", str(exe),
        ]
        res = subprocess.run(cmd, input=c_src, text=True, capture_output=True)
        self.assertEqual(res.returncode, 0, f"C compile failed for {tag}:\n{res.stderr}")
        run = subprocess.run([str(exe)], capture_output=True, text=True, timeout=20)
        self.assertEqual(run.returncode, 0, f"C runtime failed for {tag}:\n{run.stdout}\n{run.stderr}")

    def test_patch_784_hygiene_scope_and_exact_defaults(self):
        self.assertTrue(PATCH_784.is_file(), f"Missing {PATCH_784}")
        _check_patch_hygiene(PATCH_784)

        touched = re.findall(r"^\+\+\+ b/([^\s\t\r\n]+)", self.raw_784, re.M)
        self.assertEqual(
            touched,
            [
                "net/netfilter/nft_flow_offload.c",
                "drivers/net/ethernet/zte/zx279133-offload.c",
                "drivers/net/ethernet/zte/zx279133-offload-api.c",
            ],
        )
        for bad in FORBIDDEN_SUBSYSTEM_FILES:
            self.assertNotIn(bad, self.raw_784)

        # Exact defaults and module parameters
        self.assertIn("+static u8 admit_pkts __read_mostly = 6;", self.raw_784)
        self.assertIn("module_param(admit_pkts, byte, 0644);", self.raw_784)
        self.assertIn("+static unsigned int soft_park_enter_cps __read_mostly = 12000;", self.raw_784)
        self.assertIn("+module_param(soft_park_enter_cps, uint, 0644);", self.raw_784)
        self.assertIn("+static unsigned int soft_park_exit_cps __read_mostly = 6000;", self.raw_784)
        self.assertIn("+module_param(soft_park_exit_cps, uint, 0644);", self.raw_784)
        self.assertIn("+static bool soft_park_active;", self.raw_784)
        self.assertIn("+module_param(soft_park_active, bool, 0444);", self.raw_784)
        self.assertIn("+module_param_cb(soft_park_skips, &soft_park_skips_ops, NULL, 0444);", self.raw_784)

        # Barrier & hardware ordering invariants in zx279133-offload-api.c
        zcam_fn = _extract_block(self.api_c, "static int zx279133_zcam_access(")
        self.assertIn(
            "writel_relaxed(src[i],\n\t\t\t\t       eth->pps_base + ZX279133_SE_ALG_WR_DATA + 4 * i);",
            zcam_fn,
        )
        self.assertIn("writel(cmd, eth->pps_base + ZX279133_SE_ALG_WR_CMD);", zcam_fn)

        ddr_wr = _extract_block(self.api_c, "int zte_nppt_ddr_write(")
        self.assertIn(
            "wmb();\n\twriteb_relaxed(ddr_table[0] | BIT(7), dst);\n"
            "\t/* Complete the valid-bit write before reporting the rule in hardware. */\n\twmb();",
            ddr_wr,
        )

        ddr_reloc = _extract_block(self.api_c, "int zte_nppt_ddr_relocate(")
        self.assertIn("wmb();\n\twriteb_relaxed(new_footer | BIT(7), dst);\n\twmb();", ddr_reloc)
        self.assertIn("writeb_relaxed(0, src);\n\twmb();", ddr_reloc)
        self.assertIn("udelay(2);", ddr_reloc)

    def test_c_cps_hysteresis_mice_gate_and_smp_asan_ubsan(self):
        nft_added = _extract_added_section(self.raw_784, "net/netfilter/nft_flow_offload.c")
        sp_struct = _extract_block(nft_added, "struct nft_flow_soft_park {")
        admit_fn = _extract_block(nft_added, "static bool nft_flow_admit_gate(")
        eval_fn = _extract_block(nft_added, "static bool nft_flow_soft_park_eval(")

        c_src = r"""
#include <assert.h>
#include <pthread.h>
#include <stdbool.h>
#include <stdint.h>
#include <string.h>

typedef uint8_t u8;
typedef uint32_t u32;
typedef uint64_t u64;

#define CONFIG_NF_CONNTRACK_MARK 1
#define HZ 250UL
#define NFT_FLOW_ADMIT_COUNTED 0x80U
#define NFT_FLOW_ADMIT_PKTS_MASK 0x7fU
#define likely(x) __builtin_expect(!!(x), 1)
#define unlikely(x) __builtin_expect(!!(x), 0)
#define min_t(t, a, b) ({ t _a = (a); t _b = (b); _a < _b ? _a : _b; })
#define time_after_eq(a, b) ((long)((a) - (b)) >= 0)
#define READ_ONCE(x) __atomic_load_n(&(x), __ATOMIC_RELAXED)
#define WRITE_ONCE(x, v) __atomic_store_n(&(x), (v), __ATOMIC_RELAXED)

typedef struct { int counter; } atomic_t;
typedef struct { long long counter; } atomic64_t;
#define ATOMIC_INIT(v) { (v) }
#define ATOMIC64_INIT(v) { (v) }

static inline int atomic_inc_return(atomic_t *v) {
    return __atomic_add_fetch(&v->counter, 1, __ATOMIC_SEQ_CST);
}
static inline int atomic_xchg(atomic_t *v, int n) {
    return __atomic_exchange_n(&v->counter, n, __ATOMIC_SEQ_CST);
}
static inline int atomic_read(const atomic_t *v) {
    return __atomic_load_n(&v->counter, __ATOMIC_RELAXED);
}
static inline void atomic64_inc(atomic64_t *v) {
    __atomic_add_fetch(&v->counter, 1, __ATOMIC_RELAXED);
}
static inline long long atomic64_read(const atomic64_t *v) {
    return __atomic_load_n(&v->counter, __ATOMIC_RELAXED);
}
static inline unsigned long cmpxchg_ulong(unsigned long *ptr, unsigned long oldv, unsigned long newv) {
    unsigned long expected = oldv;
    __atomic_compare_exchange_n(ptr, &expected, newv, false, __ATOMIC_SEQ_CST, __ATOMIC_SEQ_CST);
    return expected;
}
#define cmpxchg(ptr, o, n) cmpxchg_ulong((ptr), (o), (n))

static inline u64 div_u64(u64 dividend, u32 divisor) {
    return dividend / divisor;
}

static inline bool nf_flow_sqm_mark_is_fast(u32 mark) {
    return (mark & 0xffff0000U) == 0x53000000U && (mark & 0xc0U) == 0xc0U;
}

struct nf_conn {
    u32 mark;
    u8 ft_admit_pkts;
};

""" + sp_struct + admit_fn + eval_fn + r"""

struct smp_ctx {
    struct nft_flow_soft_park *sp;
    bool *active;
    unsigned long base_jiffies;
    int tid;
};

static void *smp_worker(void *arg) {
    struct smp_ctx *c = arg;
    for (int win = 0; win < 6; win++) {
        unsigned long now = c->base_jiffies + (unsigned long)win * HZ + (unsigned long)(c->tid % 5);
        int burst = (win % 2 == 0) ? 4000 : 1000;
        for (int i = 0; i < burst; i++) {
            bool sqm_fast = (i % 500 == 0);
            bool skipped = nft_flow_soft_park_eval(c->sp, c->active, now, true, sqm_fast, 12000, 6000);
            if (sqm_fast)
                assert(!skipped);
        }
    }
    return NULL;
}

int main(void) {
    /* 1. Mice-flow gate: admit_pkts=6 vs 3-packet SQM fast-track */
    {
        struct nf_conn normal = { .mark = 0, .ft_admit_pkts = 0 };
        bool count_new = false, sqm_fast = true;
        for (int p = 1; p <= 5; p++) {
            assert(!nft_flow_admit_gate(&normal, 6, &count_new, &sqm_fast));
            assert((normal.ft_admit_pkts & NFT_FLOW_ADMIT_PKTS_MASK) == (u8)p);
            assert((normal.ft_admit_pkts & NFT_FLOW_ADMIT_COUNTED) == 0);
        }
        /* Packet 6 admits and marks COUNTED once */
        assert(nft_flow_admit_gate(&normal, 6, &count_new, &sqm_fast));
        assert(count_new == true && sqm_fast == false);
        assert(normal.ft_admit_pkts == (NFT_FLOW_ADMIT_COUNTED | 6));
        /* Packet 7 (if previously parked) must NOT recount in CPS meter */
        assert(nft_flow_admit_gate(&normal, 6, &count_new, &sqm_fast));
        assert(count_new == false && sqm_fast == false);

        /* Non-fast SQM mark (e.g. FINAL|DEFAULT Q4 or BT Q7 without NF_SQM_F_FAST) must wait 6 pkts */
        struct nf_conn bt = { .mark = 0x530000a7U, .ft_admit_pkts = 0 };
        for (int p = 1; p <= 5; p++)
            assert(!nft_flow_admit_gate(&bt, 6, &count_new, &sqm_fast));
        assert(nft_flow_admit_gate(&bt, 6, &count_new, &sqm_fast));
        assert(count_new == true && sqm_fast == false);

        /* SQM fast-marked gaming/QoS flow (0x53000000 | NF_SQM_F_FAST | NF_SQM_F_FINAL | Q1) */
        struct nf_conn game = { .mark = 0x530000c1U, .ft_admit_pkts = 0 };
        assert(!nft_flow_admit_gate(&game, 6, &count_new, &sqm_fast)); /* pkt 1 */
        assert(!nft_flow_admit_gate(&game, 6, &count_new, &sqm_fast)); /* pkt 2 */
        assert(nft_flow_admit_gate(&game, 6, &count_new, &sqm_fast));  /* pkt 3 fast-track! */
        assert(count_new == true && sqm_fast == true);
        assert(game.ft_admit_pkts == (NFT_FLOW_ADMIT_COUNTED | 6));

        /* admit_pkts=0 disables mice gate while still counting once */
        struct nf_conn zero_gate = { .mark = 0, .ft_admit_pkts = 0 };
        assert(nft_flow_admit_gate(&zero_gate, 0, &count_new, &sqm_fast));
        assert(count_new == true && sqm_fast == false);
        assert(nft_flow_admit_gate(&zero_gate, 0, &count_new, &sqm_fast));
        assert(count_new == false);

        /* admit_pkts=255 clamped safely to 127 without wrapping bit 7 */
        struct nf_conn big_gate = { .mark = 0, .ft_admit_pkts = 0 };
        for (int p = 1; p <= 126; p++)
            assert(!nft_flow_admit_gate(&big_gate, 255, &count_new, &sqm_fast));
        assert(nft_flow_admit_gate(&big_gate, 255, &count_new, &sqm_fast));
        assert(count_new == true && big_gate.ft_admit_pkts == 0xffU);
    }

    /* 2. Exact CPS hysteresis state machine:
     *    0 -> 12500 (enter) -> 9000 (stay parked) -> 5500 (exit)
     *    + marked SQM bypass + enter=0 disabled + silence recovery + exit>enter clamp
     */
    {
        unsigned long t0 = 100000UL;
        struct nft_flow_soft_park sp = {
            .win_start = t0,
            .win_cnt = ATOMIC_INIT(0),
            .skips = ATOMIC64_INIT(0),
        };
        bool active = false;

        /* Window 0: 12500 arrivals -> first 11999 admitted, 12000th latches active, 501 skipped */
        int admitted = 0, skipped = 0;
        for (int i = 0; i < 12500; i++) {
            if (nft_flow_soft_park_eval(&sp, &active, t0 + (unsigned long)(i / 100), true, false, 12000, 6000))
                skipped++;
            else
                admitted++;
        }
        assert(active == true);
        assert(admitted == 11999);
        assert(skipped == 501);
        assert(atomic64_read(&sp.skips) == 501);

        /* Window 1 (t0 + HZ): 9000 new arrivals (in hysteresis band 6000 < 9000 < 12000) */
        unsigned long t1 = t0 + HZ;
        for (int i = 0; i < 9000; i++) {
            assert(nft_flow_soft_park_eval(&sp, &active, t1, true, false, 12000, 6000) == true);
        }
        assert(active == true);
        assert(atomic_read(&sp.win_cnt) == 9000);

        /* Repeated packets from an already-parked flow (count_new=false) stay skipped
         * and MUST NOT inflate win_cnt!
         */
        for (int i = 0; i < 5000; i++) {
            assert(nft_flow_soft_park_eval(&sp, &active, t1 + 10, false, false, 12000, 6000) == true);
        }
        assert(atomic_read(&sp.win_cnt) == 9000);

        /* Marked SQM priority flow MUST bypass soft-park immediately without incrementing skips */
        long long skips_before = atomic64_read(&sp.skips);
        assert(nft_flow_soft_park_eval(&sp, &active, t1 + 20, true, true, 12000, 6000) == false);
        assert(atomic64_read(&sp.skips) == skips_before);
        assert(active == true);

        /* Window 2 (t0 + 2*HZ): rollover observes prev_cps=9001 (> 6000) -> MUST STAY PARKED! */
        unsigned long t2 = t0 + 2UL * HZ;
        for (int i = 0; i < 5500; i++) {
            assert(nft_flow_soft_park_eval(&sp, &active, t2, true, false, 12000, 6000) == true);
        }
        assert(active == true);
        assert(atomic_read(&sp.win_cnt) == 5500);

        /* Window 3 (t0 + 3*HZ): rollover observes prev_cps=5500 (<= 6000) -> EXITS SOFT-PARK! */
        unsigned long t3 = t0 + 3UL * HZ;
        assert(nft_flow_soft_park_eval(&sp, &active, t3, true, false, 12000, 6000) == false);
        assert(active == false);
        assert(atomic_read(&sp.win_cnt) == 1);

        /* Re-enter storm, then verify enter_cps=0 immediately disables & clears active */
        for (int i = 1; i < 12000; i++)
            nft_flow_soft_park_eval(&sp, &active, t3, true, false, 12000, 6000);
        assert(active == true);
        assert(nft_flow_soft_park_eval(&sp, &active, t3 + 5, true, false, 0, 6000) == false);
        assert(active == false);

        /* Re-enter storm at t4, then verify >= 2s silence recovers immediately */
        unsigned long t4 = t3 + 2UL * HZ;
        for (int i = 0; i < 12100; i++)
            nft_flow_soft_park_eval(&sp, &active, t4, true, false, 12000, 6000);
        assert(active == true);
        assert(nft_flow_soft_park_eval(&sp, &active, t4 + 3UL * HZ, true, false, 12000, 6000) == false);
        assert(active == false);

        /* Sparse 1.5s window normalization: 7000 flows over 1.5s = 4666 CPS <= 6000 -> exits! */
        unsigned long t5 = t4 + 5UL * HZ;
        for (int i = 0; i < 12100; i++)
            nft_flow_soft_park_eval(&sp, &active, t5, true, false, 12000, 6000);
        assert(active == true);
        unsigned long t6 = t5 + HZ;
        for (int i = 0; i < 7000; i++)
            nft_flow_soft_park_eval(&sp, &active, t6, true, false, 12000, 6000);
        assert(active == true);
        assert(nft_flow_soft_park_eval(&sp, &active, t6 + (3UL * HZ) / 2UL, true, false, 12000, 6000) == false);
        assert(active == false);

        /* exit_cps > enter_cps is clamped safely to enter_cps */
        unsigned long t7 = t6 + 4UL * HZ;
        for (int i = 0; i < 100; i++)
            nft_flow_soft_park_eval(&sp, &active, t7, true, false, 100, 5000);
        assert(active == true);
        /* Next window sees 101 > clamped exit 100 -> stays parked */
        for (int i = 0; i < 101; i++)
            nft_flow_soft_park_eval(&sp, &active, t7 + HZ, true, false, 100, 5000);
        assert(active == true);
        /* Window with 100 (<= clamped exit 100) exits at t7 + 3*HZ */
        unsigned long t8 = t7 + 2UL * HZ;
        for (int i = 0; i < 100; i++)
            nft_flow_soft_park_eval(&sp, &active, t8, true, false, 100, 5000);
        assert(nft_flow_soft_park_eval(&sp, &active, t8 + HZ, true, false, 100, 5000) == false);
        assert(active == false);
    }

    /* 3. Multi-threaded SMP lockless window rollover stress (ASan + UBSan) */
    {
        struct nft_flow_soft_park sp = {
            .win_start = 500000UL,
            .win_cnt = ATOMIC_INIT(0),
            .skips = ATOMIC64_INIT(0),
        };
        bool active = false;
        pthread_t th[4];
        struct smp_ctx ctx[4];
        for (int i = 0; i < 4; i++) {
            ctx[i] = (struct smp_ctx){ .sp = &sp, .active = &active, .base_jiffies = 500000UL, .tid = i };
            assert(pthread_create(&th[i], NULL, smp_worker, &ctx[i]) == 0);
        }
        for (int i = 0; i < 4; i++)
            assert(pthread_join(th[i], NULL) == 0);
        assert(atomic64_read(&sp.skips) > 0);
    }

    return 0;
}
"""
        self._compile_and_run(c_src, "s1a_softpark", extra_flags=("-pthread",))

    def test_c_lockless_bucket_empty_precheck_and_destroy_fastpath(self):
        bucket_fn = _extract_block(self.offload_c, "static inline bool\nzx279133_flows_bucket_empty(")
        destroy_fn = _extract_block(self.offload_c, "static int zx279133_flow_destroy(")
        replace_fn = _extract_block(self.offload_c, "static int zx279133_flow_replace(")
        self.assertIn(
            "if (zx279133_flows_bucket_empty(offload, f->cookie))\n\t\t\treturn ret;",
            replace_fn,
        )

        c_src = r"""
#include <assert.h>
#include <errno.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

typedef uint32_t u32;
#define READ_ONCE(x) (x)

struct hlist_node { struct hlist_node *next, **pprev; };
struct hlist_head { struct hlist_node *first; };
struct mutex { int held; int acquisitions; };
static inline void mutex_lock(struct mutex *m) { assert(++m->held == 1); m->acquisitions++; }
static inline void mutex_unlock(struct mutex *m) { assert(--m->held == 0); }

struct flow_stats { uint64_t pkts; };
struct flow_cls_offload {
    unsigned long cookie;
    struct flow_stats stats;
};
struct zx279133_flow_entry {
    struct hlist_node cookie_node;
    unsigned long cookie;
    bool retired;
    uint64_t final_pkts;
};
struct zx279133_flow_offload {
    struct mutex lock;
    struct hlist_head *cookie_ht;
    unsigned int cookie_ht_bits;
};

static inline u32 zx279133_cookie_bucket(const struct zx279133_flow_offload *o, unsigned long cookie) {
    return (u32)(cookie & ((1UL << o->cookie_ht_bits) - 1UL));
}
static inline void hlist_add_head(struct hlist_node *n, struct hlist_head *h) {
    n->next = h->first;
    n->pprev = &h->first;
    if (n->next) n->next->pprev = &n->next;
    h->first = n;
}
static inline void hlist_del_init(struct hlist_node *n) {
    if (!n->pprev) return;
    *n->pprev = n->next;
    if (n->next) n->next->pprev = n->pprev;
    n->pprev = NULL;
    n->next = NULL;
}
static struct zx279133_flow_entry *zx279133_flows_load(const struct zx279133_flow_offload *o, unsigned long cookie) {
    if (!o->cookie_ht) return NULL;
    for (struct hlist_node *cur = o->cookie_ht[zx279133_cookie_bucket(o, cookie)].first; cur; cur = cur->next) {
        struct zx279133_flow_entry *e = (struct zx279133_flow_entry *)((char *)cur - offsetof(struct zx279133_flow_entry, cookie_node));
        if (e->cookie == cookie)
            return e;
    }
    return NULL;
}
static int zx279133_flow_entry_remove(struct zx279133_flow_offload *o,
                                      struct zx279133_flow_entry *e,
                                      unsigned long cookie,
                                      struct flow_stats *stats, bool retire) {
    (void)o; (void)cookie; (void)retire;
    assert(o->lock.held == 1);
    if (stats) stats->pkts += e->final_pkts;
    hlist_del_init(&e->cookie_node);
    return 0;
}

""" + bucket_fn + destroy_fn + r"""

int main(void) {
    struct hlist_head ht[8] = {};
    struct zx279133_flow_offload offload = { .cookie_ht = ht, .cookie_ht_bits = 3 };

    /* 1. Empty bucket: FLOW_CLS_DESTROY skips offload->lock completely */
    struct flow_cls_offload f = { .cookie = 0x105UL };
    assert(zx279133_flow_destroy(&offload, &f) == -ENOENT);
    assert(offload.lock.acquisitions == 0);

    /* 2. Active entry removed on callback #1; callbacks #2..#8 take ZERO locks! */
    struct zx279133_flow_entry e1 = { .cookie = 0x105UL, .final_pkts = 42 };
    hlist_add_head(&e1.cookie_node, &ht[zx279133_cookie_bucket(&offload, e1.cookie)]);
    assert(zx279133_flow_destroy(&offload, &f) == 0);
    assert(f.stats.pkts == 42);
    assert(offload.lock.acquisitions == 1);
    for (int cb = 2; cb <= 8; cb++) {
        assert(zx279133_flow_destroy(&offload, &f) == -ENOENT);
    }
    assert(offload.lock.acquisitions == 1);

    /* 3. Colliding sibling in same bucket: non-matching cookie takes lock and returns -ENOENT,
     *    while retired entry keeps bucket non-empty and delivers final_pkts cleanly.
     */
    struct zx279133_flow_entry retired = { .cookie = 0x105UL, .retired = true, .final_pkts = 99 };
    hlist_add_head(&retired.cookie_node, &ht[zx279133_cookie_bucket(&offload, retired.cookie)]);
    struct flow_cls_offload miss = { .cookie = 0x205UL }; /* same bucket (5) */
    assert(zx279133_flow_destroy(&offload, &miss) == -ENOENT);
    assert(offload.lock.acquisitions == 2);
    struct flow_cls_offload hit = { .cookie = 0x105UL };
    assert(zx279133_flow_destroy(&offload, &hit) == 0);
    assert(hit.stats.pkts == 99);
    assert(offload.lock.acquisitions == 3);

    /* 4. NULL cookie_ht handled safely */
    struct zx279133_flow_offload uninit = { .cookie_ht = NULL, .cookie_ht_bits = 0 };
    assert(zx279133_flows_bucket_empty(&uninit, 0x105UL) == true);
    assert(zx279133_flow_destroy(&uninit, &hit) == -ENOENT);
    assert(uninit.lock.acquisitions == 0);
    return 0;
}
"""
        self._compile_and_run(c_src, "s1a_bucket_empty")


if __name__ == "__main__":
    unittest.main()
