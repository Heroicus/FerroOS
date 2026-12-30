# SPDX-License-Identifier: GPL-2.0-only
"""Regression tests for PON ingress VLAN rewrite offload (986, push_ani/translate)."""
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
PATCH_986 = ZTE_PATCHES / "986-net-zx279133-pon-ingress-vlan-rewrite-offload.patch"

TARGETS = {
    "include/linux/zte_nppt_offload.h",
    "drivers/net/ethernet/zte/zx279133-offload-api.c",
    "drivers/net/ethernet/zte/zx279133-offload.c",
    "drivers/net/ethernet/zte/zx279133-pon.c",
}


def _extract_func(src: str, sig_prefix: str) -> str:
    idx = src.index(sig_prefix)
    start = src.rindex("\n", 0, idx) + 1 if "\n" in src[:idx] else 0
    end = src.index("\n}", idx) + 2
    return src[start:end] + "\n"


def _replay_targets(work: Path):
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
        if patch_path.name == PATCH_986.name:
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


class PonIngressVlanRewriteTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        tmp = tempfile.TemporaryDirectory()
        cls.addClassCleanup(tmp.cleanup)
        cls.work = Path(tmp.name)
        _replay_targets(cls.work)
        cls.hdr = (cls.work / "include/linux/zte_nppt_offload.h").read_text()
        cls.api = (cls.work / "drivers/net/ethernet/zte/zx279133-offload-api.c").read_text()
        cls.offload = (cls.work / "drivers/net/ethernet/zte/zx279133-offload.c").read_text()
        cls.pon = (cls.work / "drivers/net/ethernet/zte/zx279133-pon.c").read_text()

    def test_986_zero_trailing_whitespace_and_abi(self):
        for i, line in enumerate(PATCH_986.read_text().splitlines(), 1):
            if line.startswith("+") and not line.startswith("+++"):
                self.assertEqual(line, line.rstrip(" \t"), f"trailing ws line {i}")

        self.assertIn("enum zx279133_flow_port zte_nppt_dev_in_vlan_port_pon_vid(", self.hdr)
        fn = _extract_func(self.api, "enum zx279133_flow_port zte_nppt_dev_in_vlan_port_pon_vid(")
        self.assertIn("false, port, NULL, pon_wire_vid,", fn)
        self.assertIn("EXPORT_SYMBOL_GPL(zte_nppt_dev_in_vlan_port_pon_vid);", self.api)

    def test_flow_parse_ingress_uses_pon_vid_eagain_and_vid_key_gate(self):
        parse = _extract_func(self.offload, "\nzx279133_flow_parse(")
        # Both META and non-META ingress lookups must use zte_nppt_dev_in_vlan_port_pon_vid
        self.assertEqual(parse.count("zte_nppt_dev_in_vlan_port_pon_vid("), 2)
        self.assertNotIn("zte_nppt_dev_vlan_port(", parse)

        # -EAGAIN propagation when PON flow mapping is not yet ready
        p_none = parse.index("if (*ingress == ZX279133_FLOW_PORT_NONE)")
        p_eagain = parse.index("if (in_pon_rc == -EAGAIN)", p_none)
        p_ret_eagain = parse.index("return -EAGAIN;", p_eagain)
        p_ret_unsup = parse.index('"unsupported ingress device"', p_none)
        self.assertTrue(p_none < p_eagain < p_ret_eagain < p_ret_unsup)

        # Active VID key gate must run after *ipv6 is set and match egress policy
        p_ipv6 = parse.index("*ipv6 = true;")
        p_gate = parse.index("if (*ingress == ZX279133_FLOW_PORT_WAN && in_pon_wire_vid)")
        self.assertLess(p_ipv6, p_gate)
        gate_block = parse[p_gate:p_gate + 400]
        self.assertIn("!zx279133_vlan_enabled(offload->np)", gate_block)
        self.assertIn("!zx279133_wan_vlan_enabled(offload->np)", gate_block)
        self.assertIn("(*ipv6 && !v6_vlan_ok)", gate_block)
        self.assertIn("return -EOPNOTSUPP;", gate_block)

    def test_c_runtime_push_ani_translate_and_direct_ani_vid_parity(self):
        cc = shutil.which("clang") or shutil.which("cc")
        if not cc:
            self.skipTest("requires host C compiler")

        lookup_fn = _extract_func(self.pon, "static int zx279133_pon_lookup_flow_gem_vid(")
        c_src = r"""
#include <assert.h>
#include <errno.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

typedef uint8_t u8;
typedef uint16_t u16;
typedef uint32_t u32;

#define BIT(n) (1U << (n))
#define READ_ONCE(x) (x)
#define VLAN_VID_MASK 0x0fffU
#define ETH_P_8021Q 0x8100U
#define htons(x) (x)
#define ZX279133_PON_TX_IDLE 0xffffffffU

enum {
    ZTE_PON_VLAN_PASS = 0,
    ZTE_PON_VLAN_PUSH_ANI = 1,
    ZTE_PON_VLAN_TRANSLATE = 2,
};
#define ZTE_PON_VLAN_UNTAGGED 0xfffeU
#define ZTE_PON_VLAN_UNSPEC   0xffffU

enum zx279133_flow_port {
    ZX279133_FLOW_PORT_NONE = 0,
    ZX279133_FLOW_PORT_WAN = 1,
    ZX279133_FLOW_PORT_LAN = 2,
};

struct net_device { int id; };
struct zx279133_pon_flow_entry {
    bool multicast;
    u8 tcont_idx;
    u16 gem_id;
    u8 pbit_mask;
    u16 uni_vid;
    u16 ani_vid;
    u8 vlan_act;
};
struct zx279133_pon {
    int pon_onu_state;
    int pon_mode;
    u16 pon_onu_id;
    bool service_ready;
    int path_lock;
    struct net_device *ndev;
    unsigned int flow_count;
    struct zx279133_pon_flow_entry flows[8];
};

static struct zx279133_pon *g_zx279133_pon;
static u32 zx279133_tx_pon_control = ZX279133_PON_TX_IDLE;
static u16 g_host_consumed_vid;

static inline void spin_lock_bh(int *l) { assert(++(*l) == 1); }
static inline void spin_unlock_bh(int *l) { assert(--(*l) == 0); }
static inline bool zx279133_pon_mode_is_epon(int m) { return m == 1; }
static inline bool zx279133_pon_epon_tx_ready(const struct zx279133_pon *p) { return p->service_ready; }
static bool zx279133_pon_host_consumes_vid(struct net_device *ndev, u16 proto, u16 vid)
{
    (void)ndev; (void)proto;
    return g_host_consumed_vid != 0 && g_host_consumed_vid == vid;
}

""" + lookup_fn + r"""
static int zx279133_pon_lookup_flow_gem(u16 vlan_id, u8 pcp, u16 *gem_id, u8 *tcont_idx)
{
    return zx279133_pon_lookup_flow_gem_vid(vlan_id, pcp, gem_id, tcont_idx, NULL);
}

static enum zx279133_flow_port
sim_flow_dev_vlan_port(u16 lookup_vid, u8 pcp, bool hook_registered,
                       u16 *gemport, u16 *pon_wire_vid, int *pon_rc)
{
    u16 pon_gem = 0, wire_vid = 0;
    u8 tcont_idx = 0;
    int hook_ret;

    if (pon_wire_vid) *pon_wire_vid = 0;
    if (pon_rc) *pon_rc = 0;

    if (pon_wire_vid && hook_registered)
        hook_ret = zx279133_pon_lookup_flow_gem_vid(lookup_vid, pcp & 7U,
                                                    &pon_gem, &tcont_idx,
                                                    &wire_vid);
    else if (hook_registered)
        hook_ret = zx279133_pon_lookup_flow_gem(lookup_vid, pcp & 7U,
                                                &pon_gem, &tcont_idx);
    else
        hook_ret = -EAGAIN;

    if (!hook_registered || hook_ret) {
        *gemport = 0;
        if (pon_rc && hook_ret != -EOPNOTSUPP)
            *pon_rc = !hook_registered ? -EAGAIN : (hook_ret ? hook_ret : -EAGAIN);
        return ZX279133_FLOW_PORT_NONE;
    }
    *gemport = pon_gem;
    if (pon_wire_vid)
        *pon_wire_vid = wire_vid;
    return ZX279133_FLOW_PORT_WAN;
}

int main(void)
{
    struct net_device pon_ndev = { .id = 1 };
    struct zx279133_pon pon;
    u16 gem = 0, wire_vid = 0;
    int rc = 0;

    memset(&pon, 0, sizeof(pon));
    pon.pon_onu_state = 5;
    pon.service_ready = true;
    pon.ndev = &pon_ndev;
    pon.flow_count = 3;
    /* Flow 0: untagged PON + OLT push_ani -> ani_vid 41 */
    pon.flows[0] = (struct zx279133_pon_flow_entry){
        .tcont_idx = 1, .gem_id = 256, .pbit_mask = 0xff,
        .uni_vid = ZTE_PON_VLAN_UNTAGGED, .ani_vid = 41,
        .vlan_act = ZTE_PON_VLAN_PUSH_ANI,
    };
    /* Flow 1: pon.100 + OLT TRANSLATE 100 -> ani_vid 42 */
    pon.flows[1] = (struct zx279133_pon_flow_entry){
        .tcont_idx = 2, .gem_id = 257, .pbit_mask = 0xff,
        .uni_vid = 100, .ani_vid = 42,
        .vlan_act = ZTE_PON_VLAN_TRANSLATE,
    };
    /* Flow 2: direct wire-exact pon.43 (PASS) */
    pon.flows[2] = (struct zx279133_pon_flow_entry){
        .tcont_idx = 3, .gem_id = 258, .pbit_mask = 0xff,
        .uni_vid = 43, .ani_vid = 43,
        .vlan_act = ZTE_PON_VLAN_PASS,
    };
    g_zx279133_pon = &pon;

    /* 1. Untagged pon + push_ani: legacy NULL wire_vid fails, new ingress API succeeds */
    assert(sim_flow_dev_vlan_port(0, 0, true, &gem, NULL, NULL) == ZX279133_FLOW_PORT_NONE);
    assert(sim_flow_dev_vlan_port(0, 0, true, &gem, &wire_vid, &rc) == ZX279133_FLOW_PORT_WAN);
    assert(gem == 256 && wire_vid == 41 && rc == 0);

    /* 2. pon.<uni_vid> + TRANSLATE: legacy NULL wire_vid fails, new ingress API succeeds */
    assert(sim_flow_dev_vlan_port(100, 0, true, &gem, NULL, NULL) == ZX279133_FLOW_PORT_NONE);
    assert(sim_flow_dev_vlan_port(100, 0, true, &gem, &wire_vid, &rc) == ZX279133_FLOW_PORT_WAN);
    assert(gem == 257 && wire_vid == 42 && rc == 0);

    /* 3. Normal pon.<ani_vid> (PASS, zero regression): wire_vid == 0 */
    assert(sim_flow_dev_vlan_port(43, 0, true, &gem, &wire_vid, &rc) == ZX279133_FLOW_PORT_WAN);
    assert(gem == 258 && wire_vid == 0 && rc == 0);
    /* Direct match on ani_vid 41 also takes top-priority score=6 with wire_vid == 0 */
    assert(sim_flow_dev_vlan_port(41, 0, true, &gem, &wire_vid, &rc) == ZX279133_FLOW_PORT_WAN);
    assert(gem == 256 && wire_vid == 0 && rc == 0);

    /* 4. Host consumes ani_vid 41 -> untagged push_ani must still be rejected (-EOPNOTSUPP) */
    g_host_consumed_vid = 41;
    assert(sim_flow_dev_vlan_port(0, 0, true, &gem, &wire_vid, &rc) == ZX279133_FLOW_PORT_NONE);
    assert(rc == 0 && wire_vid == 0);
    g_host_consumed_vid = 0;

    /* 5. Transient PON not ready (O5 not reached or hook absent) -> -EAGAIN */
    pon.service_ready = false;
    assert(sim_flow_dev_vlan_port(0, 0, true, &gem, &wire_vid, &rc) == ZX279133_FLOW_PORT_NONE);
    assert(rc == -EAGAIN);
    pon.service_ready = true;
    assert(sim_flow_dev_vlan_port(0, 0, false, &gem, &wire_vid, &rc) == ZX279133_FLOW_PORT_NONE);
    assert(rc == -EAGAIN);

    return 0;
}
"""
        binary = self.work / "pon_ingress_test"
        subprocess.run(
            [cc, "-std=gnu11", "-Wall", "-Werror", "-x", "c", "-o", str(binary), "-"],
            input=c_src, text=True, check=True,
        )
        subprocess.run([str(binary)], check=True)


if __name__ == "__main__":
    unittest.main()
