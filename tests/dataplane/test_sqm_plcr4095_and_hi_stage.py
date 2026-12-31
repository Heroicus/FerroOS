#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Zero-fuzz replay and C runtime verification for patch 782 (calibrated PLCR 4095 + SQM hi_stage gate)."""
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[2]
PATCHES = ROOT / "target/linux/zte/patches-7.3"
PATCH_782 = PATCHES / "782-net-zx279133-sqm-plcr4095-burst-and-hi-stage-fix.patch"


def _extract_file_patch(patch_path: Path, rel_path: str) -> str | None:
    text = patch_path.read_text(encoding="utf-8")
    marker = f"+++ b/{rel_path}\n"
    if marker not in text:
        return None
    pos = text.index(marker)
    hdr_start = text.rfind("--- ", 0, pos)
    rest = text[hdr_start:]
    nxt = rest.find("\n--- ", len("--- a/") + 10)
    return rest if nxt < 0 else rest[: nxt + 1]


def _replay_file(rel_path: str) -> str:
    with tempfile.TemporaryDirectory(prefix="p782-replay-") as tmp:
        root = Path(tmp)
        for p in sorted(PATCHES.glob("*.patch")):
            fp = _extract_file_patch(p, rel_path)
            if not fp:
                continue
            res = subprocess.run(
                ["patch", "-p1", "-f", "-F", "0"],
                cwd=root,
                input=fp,
                text=True,
                capture_output=True,
                check=False,
            )
            out = (res.stdout + res.stderr).strip()
            if res.returncode != 0 or "fuzz" in out.lower() or "offset" in out.lower():
                raise AssertionError(f"{p.name} on {rel_path} failed/fuzzy:\n{out}")
        return (root / rel_path).read_text(encoding="utf-8")


def _run_c(source: str) -> None:
    cc = shutil.which("cc") or shutil.which("gcc") or shutil.which("clang")
    if not cc:
        raise unittest.SkipTest("host C compiler unavailable")
    with tempfile.TemporaryDirectory(prefix="p782-c-") as tmp:
        bin_path = Path(tmp) / "fixture"
        subprocess.run(
            [cc, "-std=gnu11", "-O2", "-Wall", "-Wextra", "-Werror", "-x", "c", "-", "-o", str(bin_path)],
            input=source,
            text=True,
            check=True,
        )
        subprocess.run([str(bin_path)], check=True)


class SqmPlcr4095AndHiStageTests(unittest.TestCase):
    def test_patch_782_zero_fuzz_zero_offset_and_c_behavior(self):
        raw = PATCH_782.read_text(encoding="utf-8")
        for lineno, ln in enumerate(raw.splitlines(), 1):
            if ln.startswith("+"):
                self.assertFalse(ln.endswith(" ") or ln.endswith("\t"), f"trailing ws line {lineno}: {ln!r}")

        meter_c = _replay_file("drivers/net/ethernet/zte/zx279133-meter.c")
        sqm_c = _replay_file("net/netfilter/nf_flow_table_sqm.c")

        self.assertIn("ferro_npu_sqm_plcr4095_plan_update(&prev_live, &inp, 0U, &plan)", meter_c)
        self.assertIn("FERRO_NPU_SQM_PLCR_ACT_SKIP", meter_c)
        self.assertIn("FERRO_NPU_SQM_PLCR_ACT_SINGLE_WORD", meter_c)
        self.assertNotIn("div_u64(cir_bps * 1080ULL, 1000ULL)", meter_c)
        self.assertNotIn("div_u64(pir_bps * 1080ULL, 1000ULL)", meter_c)
        self.assertIn("(q == 1U && pkts > 0 && bytes <= pkts * 512ULL)", sqm_c)
        self.assertIn("u8 cat_id = READ_ONCE(flow->sqm_cat_id);", sqm_c)
        self.assertIn("if (cat_id != 0U || app_id != 0U)", sqm_c)
        self.assertIn("kops->hi_sample_filter(", sqm_c)

        # Verify pure-Rust ferro-npu-kcore SQM PLCR 4095 (12ms CBS / 8ms EBS, 94% default ECN CIR,
        # tear-free single-word live updates, Q0-Q2 bypass, and sustained elephant classification).
        subprocess.run(
            [
                "cargo",
                "test",
                "--manifest-path",
                str(ROOT / "package/zte/ferro-kcore/Cargo.toml"),
                "-p",
                "ferro-npu-kcore",
                "--offline",
                "--locked",
                "--target-dir",
                "/tmp/ferro-kcore-target",
                "--",
                "sqm::",
            ],
            cwd=ROOT,
            check=True,
        )

        # Extract the exact patched hi_stage function and compile/execute its C fallback path on host cc
        s_start = sqm_c.index("static inline void nf_sqm_note_hi_traffic(")
        s_end = sqm_c.index("\nstatic inline bool nf_sqm_ds_bt_plcr_active(", s_start)
        hi_fn = sqm_c[s_start:s_end]

        c_src = r"""
#include <assert.h>
#include <stdbool.h>
#include <stdint.h>
#include <string.h>

typedef uint8_t u8;
typedef uint16_t u16;
typedef uint32_t u32;
typedef uint64_t u64;
typedef struct { long long counter; } atomic64_t;

#define READ_ONCE(x) (x)
#define rcu_read_lock() do {} while (0)
#define rcu_read_unlock() do {} while (0)
#define rcu_dereference(p) (p)
static inline long long atomic64_read(const atomic64_t *a) { return a->counter; }
static inline void atomic64_add(long long v, atomic64_t *a) { a->counter += v; }
static inline long long atomic64_add_return(long long v, atomic64_t *a) { a->counter += v; return a->counter; }

struct nf_sqm_kcore_ops {
    int (*hi_sample_filter)(u8, u8, u16, u8, u64, u64, u64, u64 *, u64 *, u64 *, bool *);
};
static const struct nf_sqm_kcore_ops *nf_sqm_kcore_ops = NULL;

#define NF_SQM_HI_IDLE 0
#define NF_SQM_HI_LIGHT 1
#define NF_SQM_HI_HEAVY 2
#define NF_SQM_HI_LIGHT_MIN_BPS 262144ULL
#define NF_SQM_HI_LIGHT_PPS 80ULL
#define NF_SQM_HI_LIGHT_RT_PPS 25ULL

struct nf_sqm_net {
    atomic64_t hi_window_bytes;
    atomic64_t hi_window_pkts;
    atomic64_t hi_rt_window_pkts;
    u8 hi_prio_busy;
};
static bool last_fast_attack;
static void nf_sqm_refresh_hi_busy(struct nf_sqm_net *sqm, bool fa) { (void)sqm; last_fast_attack = fa; }
""" + hi_fn + r"""

int main(void) {
    /* nf_sqm_note_hi_traffic: Q0/Q2 and large-MTU Q1 bulk do NOT increment hi_rt_window_pkts */
    struct nf_sqm_net sqm = {0};
    nf_sqm_note_hi_traffic(&sqm, 0, 1, 100, 30, 1800);       /* Q0 control/ACK */
    assert(sqm.hi_rt_window_pkts.counter == 0 && !last_fast_attack);
    nf_sqm_note_hi_traffic(&sqm, 2, 1, 100, 30, 30000);      /* Q2 HTTPS/chat */
    assert(sqm.hi_rt_window_pkts.counter == 0 && !last_fast_attack);
    nf_sqm_note_hi_traffic(&sqm, 1, 1, 100, 10, 14720);      /* Q1 1472B/pkt bulk UDP */
    assert(sqm.hi_rt_window_pkts.counter == 0 && !last_fast_attack);

    /* Real Q1 small-packet gaming (<= 512 B/pkt) triggers fast_attack immediately */
    memset(&sqm, 0, sizeof(sqm));
    nf_sqm_note_hi_traffic(&sqm, 1, 1, 100, 25, 25 * 180);
    assert(sqm.hi_rt_window_pkts.counter == 25 && last_fast_attack);
    return 0;
}
"""
        _run_c(c_src)


if __name__ == "__main__":
    unittest.main()
