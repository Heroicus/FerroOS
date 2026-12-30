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

        self.assertIn("div_u64(cir_bps * 1080ULL, 1000ULL)", meter_c)
        self.assertIn("div_u64(pir_bps * 1080ULL, 1000ULL)", meter_c)
        self.assertIn("clamp_t(u64, div_u64(cir_wire, 80ULL), 131072ULL, 16777216ULL)", meter_c)
        self.assertIn("clamp_t(u64, div_u64(pir_wire, 80ULL), 131072ULL, 16777216ULL)", meter_c)
        self.assertIn("div_u64(pir_bps * 96ULL, 100ULL)", meter_c)
        self.assertIn("(q == 1U && pkts > 0 && bytes <= pkts * 512ULL)", sqm_c)
        self.assertIn("READ_ONCE(flow->sqm_cat_id) != 0U ||", sqm_c)
        self.assertIn("if (cat_id != 0U || app_id != 0U)", sqm_c)

        # Extract the exact patched functions and compile/execute on host cc
        m_start = meter_c.index("int zx279133_meter_wan_dl_pipe_set(")
        m_end = meter_c.index("\nu16 zte_nppt_meter_bucket(", m_start)
        meter_fn = meter_c[m_start:m_end]

        s_start = sqm_c.index("static inline void nf_sqm_note_hi_traffic(")
        s_end = sqm_c.index("\nstatic inline bool nf_sqm_ds_bt_plcr_active(", s_start)
        hi_fn = sqm_c[s_start:s_end]

        c_src = r"""
#include <assert.h>
#include <errno.h>
#include <stdbool.h>
#include <stdint.h>
#include <string.h>

typedef uint8_t u8;
typedef uint16_t u16;
typedef uint32_t u32;
typedef uint64_t u64;
typedef struct { long long counter; } atomic64_t;

#define READ_ONCE(x) (x)
#define WRITE_ONCE(x, v) ((x) = (v))
#define max_t(t, a, b) ({ t _a = (a); t _b = (b); _a > _b ? _a : _b; })
#define min_t(t, a, b) ({ t _a = (a); t _b = (b); _a < _b ? _a : _b; })
#define clamp_t(t, v, lo, hi) min_t(t, max_t(t, v, lo), hi)
static inline u64 div_u64(u64 a, u32 b) { return a / b; }
static inline long long atomic64_add_return(long long v, atomic64_t *a) { a->counter += v; return a->counter; }

#define METER_LEAF_EXT_END 0
#define METER_BUCKETS 1
#define METER_DEFAULT_UNIT_BPS 44041U

struct zte_nppt_plcr_profile { u32 cir, cbs, eir, ebs; u8 cd_mode, cf_flag, cm_flag, pkt_sign; };
struct meter_profile { struct zte_nppt_plcr_profile config; unsigned int refs; };
struct zte_nppt_meter { bool used; u8 profile; };
struct zx279133_meter_pool {
    struct meter_profile profiles[2];
    struct zte_nppt_meter buckets[2];
    bool wan_dl_active;
};
struct zx279133_eth {
    bool sqm_wan_dl_pipe_active, sqm_wan_dl_ecn_mark;
    u64 sqm_wan_dl_cir_bps, sqm_wan_dl_pir_bps;
};
static struct zte_nppt_plcr_profile last_profile;
static u32 zx279133_meter_unit_bps(struct zx279133_eth *eth) { (void)eth; return METER_DEFAULT_UNIT_BPS; }
static int zx279133_meter_put(struct zx279133_meter_pool *p, struct zx279133_eth *e, struct zte_nppt_meter *m) {
    (void)p; (void)e; m->used = false; return 0;
}
static int zx279133_native_plcr_profile_set(struct zx279133_eth *e, u8 id, const struct zte_nppt_plcr_profile *p) {
    (void)e; (void)id; last_profile = *p; return 0;
}
static int zx279133_native_plcr_profile_get(struct zx279133_eth *e, u8 id, struct zte_nppt_plcr_profile *p) {
    (void)e; (void)id; *p = last_profile; return 0;
}
static bool meter_profile_equal(const struct zte_nppt_plcr_profile *a, const struct zte_nppt_plcr_profile *b) {
    return memcmp(a, b, sizeof(*a)) == 0;
}
static int meter_get(struct zx279133_meter_pool **pool, struct zx279133_eth *e,
                     const struct zte_nppt_plcr_profile *w, const void *s, u32 ai,
                     unsigned int first, unsigned int end, bool ext, struct zte_nppt_meter **out) {
    (void)e; (void)s; (void)ai; (void)first; (void)end; (void)ext;
    last_profile = *w;
    (*pool)->buckets[0].used = true;
    (*pool)->buckets[0].profile = 0;
    (*pool)->profiles[0].refs = 1;
    (*pool)->profiles[0].config = *w;
    *out = &(*pool)->buckets[0];
    return 0;
}
""" + meter_fn + r"""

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
    struct zx279133_meter_pool pool = {0};
    struct zx279133_meter_pool *pp = &pool;
    struct zx279133_eth eth = {0};

    /* 1. 365 Mbps with 96% ECN CIR: +8.0% wire compensation (IPv4+IPv6 PPPoE) + 100ms byte-unit CBS/EBS */
    assert(zx279133_meter_wan_dl_pipe_set(&pp, &eth, 350400000ULL, 365000000ULL, true) == 0);
    assert(eth.sqm_wan_dl_cir_bps == 350400000ULL);
    assert(eth.sqm_wan_dl_pir_bps == 365000000ULL);
    assert(last_profile.cir == (u32)((350400000ULL * 1080ULL / 1000ULL) / 44041ULL));
    assert(last_profile.cir + last_profile.eir == (u32)((365000000ULL * 1080ULL / 1000ULL) / 44041ULL));
    assert(last_profile.cbs == (u32)((350400000ULL * 1080ULL / 1000ULL) / 80ULL));
    assert(last_profile.ebs == (u32)((365000000ULL * 1080ULL / 1000ULL) / 80ULL));
    assert(last_profile.ebs > last_profile.cbs);
    assert(last_profile.cbs > 4000000U && last_profile.cbs < 5000000U);
    assert(last_profile.cf_flag == 1 && last_profile.cm_flag == 1);

    /* 2. Default cir_bps=0 with ecn_mark=true uses 96% fallback; 10 Gbps ceiling fits 18-bit cir_tok & 16 MiB cap */
    assert(zx279133_meter_wan_dl_pipe_set(&pp, &eth, 0, 10000000000ULL, true) == 0);
    assert(eth.sqm_wan_dl_cir_bps == 9600000000ULL);
    assert(last_profile.cir <= 0x3ffffU && last_profile.eir <= 0x3ffffU);
    assert(last_profile.cbs == 16777216U && last_profile.ebs == 16777216U);

    /* 3. Small 10 Mbps line respects 131072 B (128 KiB) floor */
    assert(zx279133_meter_wan_dl_pipe_set(&pp, &eth, 9600000ULL, 10000000ULL, true) == 0);
    assert(last_profile.cbs == 131072U && last_profile.ebs >= 131072U);

    /* 4. nf_sqm_note_hi_traffic: Q0/Q2 and large-MTU Q1 bulk do NOT increment hi_rt_window_pkts */
    struct nf_sqm_net sqm = {0};
    nf_sqm_note_hi_traffic(&sqm, 0, 30, 1800);       /* Q0 control/ACK */
    assert(sqm.hi_rt_window_pkts.counter == 0 && !last_fast_attack);
    nf_sqm_note_hi_traffic(&sqm, 2, 30, 30000);      /* Q2 HTTPS/chat */
    assert(sqm.hi_rt_window_pkts.counter == 0 && !last_fast_attack);
    nf_sqm_note_hi_traffic(&sqm, 1, 10, 14720);      /* Q1 1472B/pkt bulk UDP */
    assert(sqm.hi_rt_window_pkts.counter == 0 && !last_fast_attack);

    /* 5. Real Q1 small-packet gaming (<= 512 B/pkt) triggers fast_attack immediately */
    memset(&sqm, 0, sizeof(sqm));
    nf_sqm_note_hi_traffic(&sqm, 1, 25, 25 * 180);
    assert(sqm.hi_rt_window_pkts.counter == 25 && last_fast_attack);
    return 0;
}
"""
        _run_c(c_src)


if __name__ == "__main__":
    unittest.main()
