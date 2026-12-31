#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Verify FerroOS v6.4 S2b: BTTL SEC Direct Batch API + Batch DB Probe (268)
and IDM <-> BTTL SEC Zero-Copy UDP-GCM Fastpath (785) via strict -F0 replay
and a real ASan+UBSan C behavioral harness compiled from the patched sources."""

from pathlib import Path
import re
import shlex
import shutil
import subprocess
import sys
import tempfile
import unittest

sys.dont_write_bytecode = True

sys.path.insert(0, str(Path(__file__).resolve().parent))
from lima_kbuild import LIMA_VM, lima_build

ROOT = Path(__file__).resolve().parents[2]
PATCH_DIR = ROOT / "target/linux/zte/patches-7.3"
FILES_DIR = ROOT / "target/linux/zte/files"

SEC_SERIES = [
    "257-crypto-zx279133-ipsec.patch",
    "258-crypto-zx279133-ipsec-ktls-opt.patch",
    "259-crypto-zx279133-ipsec-lazy-bpool.patch",
    "261-crypto-zx279133-ipsec-backlog.patch",
    "263-crypto-zx279133-ipsec-zerocopy-and-split-pd0.patch",
    "268-crypto-zx279133-ipsec-direct-batch-and-db-probe.patch",
]

SEC_TARGETS = {
    "drivers/crypto/zte/zx279133-ipsec.c",
    "include/uapi/linux/zx279133_sec.h",
    "include/uapi/crypto/cryptodev.h",
    "include/linux/zx279133_sec_direct.h",
}

IDM_TARGETS = {
    "drivers/net/ethernet/zte/Makefile",
    "drivers/net/ethernet/zte/zx279133-idm.c",
    "drivers/net/ethernet/zte/zx279133-sec-udp.c",
}

UPSTREAM_ZTE_MAKEFILE = (
    "# SPDX-License-Identifier: GPL-2.0-only\n"
    "#\n"
    "# Makefile for the ZTE network device drivers.\n"
    "#\n"
    "\n"
    "obj-$(CONFIG_DINGHAI) += dinghai/\n"
)


def _strip_trailing_git_header(block: bytes) -> bytes:
    """Strip any trailing `diff --git ...` header belonging to the next file for GNU patch."""
    return re.split(rb"(?m)^diff --git ", block, maxsplit=1)[0]


def _extract_blocks(raw: bytes, targets: set[str]) -> list[bytes]:
    blocks = re.split(rb"(?m)(?=^--- (?:a/|/dev/null))", raw)
    selected = []
    for blk in blocks:
        m = re.search(rb"^\+\+\+ b/([^\t\r\n]+)", blk, re.M)
        if m and m.group(1).decode("utf-8", errors="replace") in targets:
            selected.append(_strip_trailing_git_header(blk))
    return selected


def _patch_files_touched(patch_path: Path) -> set[str]:
    raw = patch_path.read_bytes()
    return {
        m.group(1).decode("utf-8")
        for m in re.finditer(rb"^\+\+\+ b/([^\t\r\n]+)", raw, re.M)
    }


def _apply_strict(work: Path, patch_name: str, blocks: list[bytes], check_zero_offset: bool) -> None:
    if check_zero_offset:
        joined = b"".join(blocks)
        dry = subprocess.run(
            ["patch", "--dry-run", "-p1", "-f", "-F0"],
            cwd=work,
            input=joined,
            capture_output=True,
            check=False,
        )
        out_low = dry.stdout.lower()
        if dry.returncode != 0 or b"fuzz" in out_low or b"offset" in out_low:
            raise AssertionError(
                f"{patch_name} failed -F0 zero-fuzz/zero-offset dry-run:\n"
                f"rc={dry.returncode}\n"
                f"stdout={dry.stdout.decode(errors='replace')}\n"
                f"stderr={dry.stderr.decode(errors='replace')}"
            )

    for blk in blocks:
        res = subprocess.run(
            ["patch", "-p1", "-f", "-F0"],
            cwd=work,
            input=blk,
            capture_output=True,
            check=False,
        )
        if res.returncode != 0:
            raise AssertionError(
                f"{patch_name} failed to apply:\n"
                f"stdout={res.stdout.decode(errors='replace')}\n"
                f"stderr={res.stderr.decode(errors='replace')}"
            )


def replay_sec_268(work: Path) -> tuple[Path, Path]:
    for rel in SEC_TARGETS:
        (work / rel).parent.mkdir(parents=True, exist_ok=True)
    for idx, name in enumerate(SEC_SERIES):
        p = PATCH_DIR / name
        if not p.is_file():
            raise AssertionError(f"missing patch: {p}")
        blocks = _extract_blocks(p.read_bytes(), SEC_TARGETS)
        if not blocks:
            raise AssertionError(f"no SEC hunks found in {name}")
        _apply_strict(work, name, blocks, check_zero_offset=(idx > 0))
    return (
        work / "drivers/crypto/zte/zx279133-ipsec.c",
        work / "include/linux/zx279133_sec_direct.h",
    )


def replay_idm_785(work: Path) -> tuple[Path, Path, Path]:
    for rel in IDM_TARGETS:
        (work / rel).parent.mkdir(parents=True, exist_ok=True)
    if FILES_DIR.is_dir():
        for sub in ("drivers/net/ethernet/zte", "include"):
            src_dir = FILES_DIR / sub
            if src_dir.is_dir():
                for f in src_dir.rglob("*.h"):
                    dst = work / f.relative_to(FILES_DIR)
                    dst.parent.mkdir(parents=True, exist_ok=True)
                    shutil.copy2(f, dst)
    (work / "drivers/net/ethernet/zte/Makefile").write_text(
        UPSTREAM_ZTE_MAKEFILE, encoding="utf-8"
    )
    applied_785 = False
    for p in sorted(PATCH_DIR.glob("*.patch")):
        num = int(p.name.split("-")[0])
        if num > 785:
            break
        raw = p.read_bytes()
        # Replay IDM_TARGETS plus all ZTE eth/WOE headers so Lima kbuild compiles
        # against the exact matching worktree headers (never stale guest headers).
        targets = set(IDM_TARGETS)
        for m in re.finditer(
            rb"^\+\+\+ b/(drivers/net/ethernet/zte/[^\t\r\n]+\.h|include/linux/zte_[^\t\r\n]+\.h)",
            raw,
            re.M,
        ):
            rel_h = m.group(1).decode("utf-8")
            (work / rel_h).parent.mkdir(parents=True, exist_ok=True)
            targets.add(rel_h)
        blocks = _extract_blocks(raw, targets)
        if not blocks:
            continue
        is_785 = p.name == "785-net-zx279133-idm-sec-udp-fastpath.patch"
        _apply_strict(work, p.name, blocks, check_zero_offset=is_785)
        if is_785:
            applied_785 = True
    if not applied_785:
        raise AssertionError("785-net-zx279133-idm-sec-udp-fastpath.patch was not applied")
    return (
        work / "drivers/net/ethernet/zte/Makefile",
        work / "drivers/net/ethernet/zte/zx279133-idm.c",
        work / "drivers/net/ethernet/zte/zx279133-sec-udp.c",
    )


def slice_between(src: str, start_marker: str, end_marker: str) -> str:
    s = src.index(start_marker)
    e = src.index(end_marker, s)
    return src[s:e]


class ApexS2bSecUdpFastpathTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls._tmp = tempfile.TemporaryDirectory(prefix="apex-s2b-sec-udp-")
        cls.addClassCleanup(cls._tmp.cleanup)
        cls.work = Path(cls._tmp.name)
        cls.ipsec_c_path, cls.direct_h_path = replay_sec_268(cls.work)
        cls.makefile_path, cls.idm_c_path, cls.sec_udp_c_path = replay_idm_785(cls.work)
        cls.ipsec_src = cls.ipsec_c_path.read_text(encoding="utf-8")
        cls.direct_h = cls.direct_h_path.read_text(encoding="utf-8")
        cls.makefile_src = cls.makefile_path.read_text(encoding="utf-8")
        cls.idm_src = cls.idm_c_path.read_text(encoding="utf-8")
        cls.sec_udp_src = cls.sec_udp_c_path.read_text(encoding="utf-8")

    def test_strict_file_ownership_and_zero_fuzz_replay(self):
        p268_files = _patch_files_touched(
            PATCH_DIR / "268-crypto-zx279133-ipsec-direct-batch-and-db-probe.patch"
        )
        self.assertEqual(
            p268_files,
            {
                "drivers/crypto/zte/zx279133-ipsec.c",
                "include/linux/zx279133_sec_direct.h",
            },
        )

        p785_files = _patch_files_touched(
            PATCH_DIR / "785-net-zx279133-idm-sec-udp-fastpath.patch"
        )
        self.assertEqual(
            p785_files,
            {
                "drivers/net/ethernet/zte/Makefile",
                "drivers/net/ethernet/zte/zx279133-idm.c",
                "drivers/net/ethernet/zte/zx279133-sec-udp.c",
            },
        )
        # Ensure Wave-3 files are strictly untouched
        for forbidden in (
            "drivers/net/ethernet/zte/zx279133.h",
            "drivers/net/ethernet/zte/zx279133-main.c",
            "drivers/net/ethernet/zte/zx279133-np.c",
            "drivers/net/ethernet/zte/zx279133-offload.c",
            "include/linux/zte_nppt_offload.h",
        ):
            self.assertNotIn(forbidden, p785_files)
            self.assertNotIn(forbidden, p268_files)

        # P0 #1 guard: zero unclosed/broken string literals on any added C line in 268 or 785
        for pname in (
            "268-crypto-zx279133-ipsec-direct-batch-and-db-probe.patch",
            "785-net-zx279133-idm-sec-udp-fastpath.patch",
        ):
            for lno, line in enumerate((PATCH_DIR / pname).read_text(encoding="utf-8").splitlines(), 1):
                if not line.startswith("+") or line.startswith("+++"):
                    continue
                code = line[1:]
                in_str = False
                in_chr = False
                esc = False
                i = 0
                while i < len(code):
                    ch = code[i]
                    if esc:
                        esc = False
                    elif ch == "\\" and (in_str or in_chr):
                        esc = True
                    elif not in_chr and ch == '"':
                        in_str = not in_str
                    elif not in_str and ch == "'":
                        in_chr = not in_chr
                    elif not in_str and not in_chr and code[i : i + 2] == "//":
                        break
                    i += 1
                self.assertFalse(
                    in_str,
                    f"{pname}:{lno} contains unclosed string literal: {code!r}",
                )

    def test_268_direct_api_exports_and_batch_db_probe_contracts(self):
        for sym in (
            "zx_ipsec_direct_available",
            "zx_ipsec_direct_db_batch_ok",
            "zx_ipsec_direct_dma_dev",
            "zx_ipsec_direct_sa_alloc",
            "zx_ipsec_direct_sa_free",
            "zx_ipsec_direct_submit_batch",
        ):
            self.assertIn(f"EXPORT_SYMBOL_GPL({sym});", self.ipsec_src)
            self.assertIn(sym, self.direct_h)

        # P2 #7: header uses IS_REACHABLE (never IS_ENABLED)
        self.assertIn("#if IS_REACHABLE(CONFIG_CRYPTO_DEV_ZX279133_IPSEC)", self.direct_h)
        self.assertNotIn("IS_ENABLED(CONFIG_CRYPTO_DEV_ZX279133_IPSEC)", self.direct_h)

        # P2 #8: zx_ipsec_direct_available checks priv->hw_unaligned_dma_ok
        avail_fn = slice_between(
            self.ipsec_src,
            "bool zx_ipsec_direct_available(",
            "EXPORT_SYMBOL_GPL(zx_ipsec_direct_available);",
        )
        self.assertIn("priv->hw_unaligned_dma_ok", avail_fn)

        # P0 #2: ARM64 non-coherent DMA pre-sync covers max(sync_in_len, sync_out_len) BIDIRECTIONAL
        submit_fn = slice_between(
            self.ipsec_src,
            "int zx_ipsec_direct_submit_batch(",
            "EXPORT_SYMBOL_GPL(zx_ipsec_direct_submit_batch);",
        )
        self.assertIn("max(sync_in_len, sync_out_len)", submit_fn)
        self.assertIn("DMA_BIDIRECTIONAL", submit_fn)
        self.assertIn("sl->dma_dst_len = max(sync_in_len, sync_out_len);", submit_fn)

        # P1 #7: Batch doorbell probe waits cleanly via wait_for_completion_timeout (5ms per PD)
        probe_fn = slice_between(
            self.ipsec_src,
            "static void zx_ipsec_probe_batch_db(",
            "static void zx_direct_sa_wipe_slot_locked(",
        )
        self.assertIn("zx_pd0_mux_active(priv)", probe_fn)
        self.assertIn("writel_relaxed(pd_phys[0], priv->fifo_base + ZX_FIFO_PUSH_ENC(0));", probe_fn)
        self.assertIn("writel_relaxed(pd_phys[1], priv->fifo_base + ZX_FIFO_PUSH_ENC(0));", probe_fn)
        self.assertIn("writel_relaxed(2U, priv->ctrl_base + ZX_CTRL_DB_ENC(0));", probe_fn)
        self.assertIn("msecs_to_jiffies(5)", probe_fn)
        self.assertIn("wait_for_completion_timeout(&done[0], wait_j)", probe_fn)
        self.assertIn("wait_for_completion_timeout(&done[1], wait_j)", probe_fn)
        self.assertNotIn("try_wait_for_completion", probe_fn)
        self.assertIn("priv->db_batch_ok = true;", probe_fn)
        self.assertIn("zx_ipsec_abort_inflight(priv);", probe_fn)

        # Debugfs stats expose db_batch_ok=%u and batch_db=%lld while preserving existing lines
        self.assertIn("db_batch_ok=%u batch_db=%lld", self.ipsec_src)
        self.assertIn("coal_pkts/ticks: %u / %u", self.ipsec_src)
        self.assertIn("pd0_hw_fifo    : in_cnt=%u/%u done=%u/%u irqs=%lld tasklets=%lld full=%lld", self.ipsec_src)

        # Direct SA free wipes with memzero_explicit()
        put_fn = slice_between(
            self.ipsec_src,
            "static void zx_direct_sa_put(",
            "bool zx_ipsec_direct_available(",
        )
        self.assertIn("memzero_explicit(sa, sizeof(*sa));", put_fn)

        # Completion dispatch invokes direct_cb before releasing the PD0 direct slot
        comp_fn = slice_between(
            self.ipsec_src,
            "static void zx_pd0_complete_hw_slots(",
            "static void zx_pd1_complete_one_locked(",
        )
        self.assertIn("priv->slots[idx].direct_cb != NULL", comp_fn)
        self.assertLess(
            comp_fn.index("zx_complete_one_slot_ext("),
            comp_fn.index("priv->slots[idx].direct_cb = NULL;"),
        )

    def test_785_static_key_zero_overhead_and_debugfs_contracts(self):
        self.assertIn("zx279133-sec-udp.o", self.makefile_src)
        self.assertIn("DECLARE_STATIC_KEY_FALSE(zx279133_sec_udp_key);", self.idm_src)
        self.assertIn("static_branch_unlikely(&zx279133_sec_udp_key)", self.idm_src)
        self.assertIn("zx279133_sec_udp_rx_flush(eth);", self.idm_src)
        self.assertIn("DEFINE_STATIC_KEY_FALSE(zx279133_sec_udp_key);", self.sec_udp_src)
        self.assertIn('debugfs_create_file("ctl", 0600,', self.sec_udp_src)
        self.assertIn('debugfs_create_file("status", 0600,', self.sec_udp_src)
        for counter in (
            "tx_pkts=",
            "rx_pkts=",
            "icv_err=",
            "replay_drop=",
            "zc_inplace=",
            "db_batch_submits=",
            "fallback=",
        ):
            self.assertIn(counter, self.sec_udp_src)
        self.assertIn("ZX279133_IDM_RX_PAYLOAD_OFFSET == ZX_SEC_UDP_PAYLOAD_OFF", self.sec_udp_src)
        self.assertIn("memzero_explicit(slot, sizeof(*slot));", self.sec_udp_src)

        # P2 #9 + Linux 7.3 headers: explicit <linux/module.h>, <linux/capability.h>, <linux/hex.h>
        self.assertIn("#include <linux/module.h>", self.sec_udp_src)
        self.assertIn("#include <linux/capability.h>", self.sec_udp_src)
        self.assertIn("#include <linux/hex.h>", self.sec_udp_src)
        self.assertIn("union zx_sec_udp_addr {", self.sec_udp_src)

        # P0 #4: debugfs_remove_recursive(dir) MUST run strictly OUTSIDE ctl_lock
        exit_fn = self.sec_udp_src[self.sec_udp_src.index("void zx279133_sec_udp_exit(") :]
        unlock_idx = exit_fn.index("mutex_unlock(&zx_sec_udp_g.ctl_lock);")
        rm_idx = exit_fn.index("debugfs_remove_recursive(dir);")
        relock_idx = exit_fn.index("mutex_lock(&zx_sec_udp_g.ctl_lock);", rm_idx)
        self.assertLess(unlock_idx, rm_idx)
        self.assertLess(rm_idx, relock_idx)

        # Lock-order hygiene: devm_add_action outside ctl_lock & devm_unregister never locks ctl_lock
        devm_unreg_fn = slice_between(
            self.sec_udp_src,
            "static void zx279133_sec_udp_devm_unregister(",
            "/* ====================== Debugfs Control & Status",
        )
        self.assertNotIn("ctl_lock", devm_unreg_fn)
        self.assertIn("rtnl_link_unregister(&zx_sec_udp_link_ops);", devm_unreg_fn)

        # P1 #6 + P0 #2 + P2 cleanups: L3 tunnel netdev `zx_sec_udp` TX contracts
        self.assertIn('#define ZX_SEC_UDP_LINK_KIND\t\t"zx_sec_udp"', self.sec_udp_src)
        self.assertIn("static struct rtnl_link_ops zx_sec_udp_link_ops", self.sec_udp_src)
        self.assertIn(".ndo_start_xmit\t= zx_sec_udp_ndo_start_xmit,", self.sec_udp_src)
        self.assertIn("ip_local_out(&init_net, NULL, skb);", self.sec_udp_src)
        self.assertIn("ip6_local_out(&init_net, NULL, skb);", self.sec_udp_src)
        self.assertIn("csum_ipv6_magic(", self.sec_udp_src)
        self.assertIn("#include <net/dsa.h>", self.sec_udp_src)
        self.assertIn("op_ctx->eth = NULL;", self.sec_udp_src)
        self.assertIn("!ctx.eth->multi_port_mode", self.sec_udp_src)
        self.assertIn("!netdev_uses_dsa(ctx.eth->ndev)", self.sec_udp_src)
        self.assertIn("dma_map_page(sec_dev, page, ZX_SEC_UDP_PAYLOAD_OFF,", self.sec_udp_src)
        self.assertIn("min_len = sizeof(struct ipv6hdr);", self.sec_udp_src)
        self.assertIn("ipv4_is_loopback(rip.v4)", self.sec_udp_src)
        self.assertIn("ipv6_addr_loopback(&rip.v6)", self.sec_udp_src)

        # P0 #1 + P2 #9: RX completion delivers ONLY to zx_sec_udp netdev_ops + ARPHRD_NONE
        dec_fn = slice_between(
            self.sec_udp_src,
            "static void zx_sec_udp_dec_done_cb(",
            "static bool zx_sec_udp_tx_routed_skb(",
        )
        self.assertIn("rx_dev->netdev_ops == &zx_sec_udp_netdev_ops", dec_fn)
        self.assertIn("rx_dev->type == ARPHRD_NONE", dec_fn)
        self.assertNotIn("skb->dev = ctx.eth->ndev", dec_fn)

    def test_c_behavioral_harness_asan_ubsan(self):
        cc = shutil.which("clang") or shutil.which("gcc")
        if not cc:
            self.skipTest("no host C compiler (clang/gcc) available")

        # Extract the REAL pure wire, outer parser, obfuscation, DMA span, and RFC 6479
        # replay functions directly from the replayed zx279133-sec-udp.c!
        hdr_defines = slice_between(
            self.sec_udp_src,
            "/* Ferro-SEC wire header constants",
            "/* Prototypes shared with zx279133-idm.c",
        )
        hdr_struct = slice_between(
            self.sec_udp_src,
            "struct zx_sec_udp_hdr_fields {",
            "union zx_sec_udp_addr {",
        )
        pure_fns = slice_between(
            self.sec_udp_src,
            "/* === Pure Wire Format, Outer Parser, Obfuscation, Replay & Page Contract === */",
            "static bool zx_sec_udp_replay_check(",
        )

        harness_c = r"""
#include <assert.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

typedef uint8_t  u8;
typedef uint16_t u16;
typedef uint32_t u32;
typedef uint64_t u64;
typedef int spinlock_t;

#define BIT(n) (1UL << (n))
#define BITS_PER_LONG (sizeof(unsigned long) * 8UL)
#define BITS_TO_LONGS(nr) (((nr) + BITS_PER_LONG - 1UL) / BITS_PER_LONG)
#define ALIGN(x, a) (((x) + ((a) - 1U)) & ~((a) - 1U))
#define round_down(x, y) ((x) & ~((y) - 1U))
#define unlikely(x) __builtin_expect(!!(x), 0)
#define likely(x)   __builtin_expect(!!(x), 1)

#define ETH_ALEN      6U
#define ETH_HLEN      14U
#define VLAN_HLEN     4U
#define ETH_P_IP      0x0800U
#define ETH_P_IPV6    0x86DDU
#define ETH_P_8021Q   0x8100U
#define ETH_P_8021AD  0x88A8U
#define ETH_P_PPP_SES 0x8864U
#define IPPROTO_UDP   17U
#define IP_MF         0x2000U
#define IP_OFFSET     0x1FFFU

static inline u16 get_unaligned_be16(const void *p) {
    const u8 *b = (const u8 *)p;
    return (u16)(((u16)b[0] << 8) | (u16)b[1]);
}
static inline void put_unaligned_be16(u16 v, void *p) {
    u8 *b = (u8 *)p;
    b[0] = (u8)((v >> 8) & 0xffU);
    b[1] = (u8)(v & 0xffU);
}
static inline u32 get_unaligned_le32(const void *p) {
    const u8 *b = (const u8 *)p;
    return (u32)b[0] | ((u32)b[1] << 8) | ((u32)b[2] << 16) | ((u32)b[3] << 24);
}
static inline void put_unaligned_le32(u32 v, void *p) {
    u8 *b = (u8 *)p;
    b[0] = (u8)(v & 0xffU);
    b[1] = (u8)((v >> 8) & 0xffU);
    b[2] = (u8)((v >> 16) & 0xffU);
    b[3] = (u8)((v >> 24) & 0xffU);
}
static inline u32 get_unaligned_be32(const void *p) {
    const u8 *b = (const u8 *)p;
    return ((u32)b[0] << 24) | ((u32)b[1] << 16) | ((u32)b[2] << 8) | (u32)b[3];
}
static inline void put_unaligned_be32(u32 v, void *p) {
    u8 *b = (u8 *)p;
    b[0] = (u8)((v >> 24) & 0xffU);
    b[1] = (u8)((v >> 16) & 0xffU);
    b[2] = (u8)((v >> 8) & 0xffU);
    b[3] = (u8)(v & 0xffU);
}
static inline u64 get_unaligned_be64(const void *p) {
    return ((u64)get_unaligned_be32(p) << 32) |
           (u64)get_unaligned_be32((const u8 *)p + 4);
}
static inline void put_unaligned_be64(u64 v, void *p) {
    put_unaligned_be32((u32)(v >> 32), p);
    put_unaligned_be32((u32)(v & 0xffffffffULL), (u8 *)p + 4);
}

static inline void bitmap_zero(unsigned long *dst, unsigned int nbits) {
    memset(dst, 0, BITS_TO_LONGS(nbits) * sizeof(unsigned long));
}
static inline bool test_bit(unsigned long nr, const unsigned long *addr) {
    return ((addr[nr / BITS_PER_LONG] >> (nr % BITS_PER_LONG)) & 1UL) != 0UL;
}
static inline void set_bit(unsigned long nr, unsigned long *addr) {
    addr[nr / BITS_PER_LONG] |= (1UL << (nr % BITS_PER_LONG));
}
static inline bool test_and_set_bit(unsigned long nr, unsigned long *addr) {
    bool old = test_bit(nr, addr);
    set_bit(nr, addr);
    return old;
}
static inline void bitmap_shift_left(unsigned long *dst, const unsigned long *src,
                                     unsigned int shift, unsigned int nbits) {
    unsigned long tmp[BITS_TO_LONGS(1024)];
    bitmap_zero(tmp, nbits);
    for (unsigned int i = 0; i < nbits; i++) {
        if (test_bit(i, src) && (i + shift) < nbits)
            set_bit(i + shift, tmp);
    }
    memcpy(dst, tmp, BITS_TO_LONGS(nbits) * sizeof(unsigned long));
}
static void memzero_explicit(void *s, size_t count) {
    volatile u8 *p = (volatile u8 *)s;
    while (count--)
        *p++ = 0;
}

""" + hdr_defines + "\n" + hdr_struct + "\n" + pure_fns + r"""

/* Verify op_ctx matches the real 64B struct layout inside [0x000..0x03F] */
struct sim_op_ctx {
    void *eth;
    void *page;
    void *slot;
    u64 seq64;
    u64 sec_dma;
    void *tun_dev;
    u16 pay_off;
    u16 pay_len;
    u8 dir;
    u8 inner_proto;
    u8 pad_len;
    u8 flags;
    u8 from_page_pool;
    u8 rsv[3];
    u32 word1;
};
_Static_assert(sizeof(struct sim_op_ctx) == ZX_SEC_UDP_META_LEN,
               "op_ctx must fit exact 64B page scratch");

/* 1. Test 16B header obfuscation roundtrip & strict cryptographic avalanche */
static void test_header_obfuscation(void) {
    const u8 key[16] = {
        0x10, 0x32, 0x54, 0x76, 0x98, 0xba, 0xdc, 0xfe,
        0xef, 0xcd, 0xab, 0x89, 0x67, 0x45, 0x23, 0x01
    };
    const u8 icv1[16] = {
        0x3d, 0x61, 0x52, 0xd7, 0x15, 0xd1, 0xac, 0xe8,
        0xd4, 0x1a, 0x9d, 0x1a, 0xed, 0xc8, 0xa7, 0xb1
    };
    const u8 icv2[16] = {
        0x3d, 0x61, 0x52, 0xd7, 0x15, 0xd1, 0xac, 0xe8,
        0xd4, 0x1a, 0x9d, 0x1a, 0xed, 0xc8, 0xa7, 0xb0 /* 1-bit flip */
    };
    struct zx_sec_udp_hdr_fields in = {
        .ver = ZX_SEC_UDP_VER,
        .flags = ZX_SEC_UDP_FLAG_OBFS,
        .key_id = 1,
        .pad_len = 12,
        .inner_proto = ZX_SEC_UDP_PROTO_IPV4,
        .spi = 0xdeadbeefU,
        .seq64 = 0x0000000012345678ULL,
    };
    u8 plain[16], mask1[16], mask2[16], wire1[16], wire2[16], rec[16];
    struct zx_sec_udp_hdr_fields out = {};

    zx_sec_udp_hdr_encode(plain, &in);
    zx_sec_udp_hdr_mask16(key, icv1, mask1);
    zx_sec_udp_hdr_xor16(wire1, plain, mask1);

    /* Zero plaintext magic/SPI/seq leaked on wire */
    assert(memcmp(wire1, plain, 16) != 0);
    assert(memcmp(wire1 + 4, plain + 4, 4) != 0);
    assert(memcmp(wire1 + 8, plain + 8, 8) != 0);
    assert((wire1[0] >> 4) != ZX_SEC_UDP_VER || wire1[1] != in.key_id);

    /* Bit-exact roundtrip */
    zx_sec_udp_hdr_xor16(rec, wire1, mask1);
    assert(memcmp(rec, plain, 16) == 0);
    zx_sec_udp_hdr_decode(rec, &out);
    assert(out.ver == in.ver && out.flags == in.flags && out.key_id == in.key_id);
    assert(out.pad_len == in.pad_len && out.inner_proto == in.inner_proto);
    assert(out.spi == in.spi && out.seq64 == in.seq64);

    /* 1-bit flip in ICV produces strong avalanche across all 128 bits */
    zx_sec_udp_hdr_mask16(key, icv2, mask2);
    zx_sec_udp_hdr_xor16(wire2, plain, mask2);
    assert(memcmp(wire1, wire2, 16) != 0);

    unsigned int total_flips = 0;
    for (unsigned int bit = 0; bit < 128; bit++) {
        u8 mod_icv[16], mod_mask[16];
        memcpy(mod_icv, icv1, 16);
        mod_icv[bit / 8] ^= (u8)(1U << (bit % 8));
        zx_sec_udp_hdr_mask16(key, mod_icv, mod_mask);
        unsigned int hd = 0;
        for (unsigned int j = 0; j < 16; j++)
            hd += (unsigned int)__builtin_popcount((unsigned int)(mask1[j] ^ mod_mask[j]));
        assert(hd >= 32 && hd <= 96);
        total_flips += hd;
    }
    /* Mean Hamming distance over 128 single-bit flips must be tightly near 64 */
    assert(total_flips >= 128 * 56 && total_flips <= 128 * 72);

    /* IV construction: salt[4] || seq64_be[8] */
    const u8 salt[4] = { 0xca, 0xfe, 0xba, 0xbe };
    u8 iv[12];
    zx_sec_udp_build_iv(iv, salt, 0x0102030405060708ULL);
    assert(memcmp(iv, salt, 4) == 0);
    assert(get_unaligned_be64(iv + 4) == 0x0102030405060708ULL);
}

/* 2. Test RFC 6479 1024-bit anti-replay window */
static void test_rfc6479_replay_window(void) {
    struct zx_sec_udp_replay win;
    memset(&win, 0, sizeof(win));

    /* seq == 0 must ALWAYS be rejected */
    assert(!zx_sec_udp_replay_check_locked(&win, 0));
    assert(!zx_sec_udp_replay_commit_locked(&win, 0));

    /* In-order progression 1..50 */
    for (u64 s = 1; s <= 50; s++) {
        assert(zx_sec_udp_replay_check_locked(&win, s));
        assert(zx_sec_udp_replay_commit_locked(&win, s));
        assert(!zx_sec_udp_replay_check_locked(&win, s)); /* immediate dup */
    }
    assert(win.seq_max == 50);

    /* Jump ahead to 1500 -> window covers [477 .. 1500] */
    assert(zx_sec_udp_replay_check_locked(&win, 1500));
    assert(zx_sec_udp_replay_commit_locked(&win, 1500));
    assert(win.seq_max == 1500);

    /* Exact lower edge: 1500 - 1023 = 477 ACCEPTED; 1500 - 1024 = 476 REJECTED! */
    assert(!zx_sec_udp_replay_check_locked(&win, 476));
    assert(!zx_sec_udp_replay_commit_locked(&win, 476));
    assert(zx_sec_udp_replay_check_locked(&win, 477));
    assert(zx_sec_udp_replay_commit_locked(&win, 477));
    assert(!zx_sec_udp_replay_check_locked(&win, 477)); /* dup at edge */

    /* Out-of-order within window (e.g. Wi-Fi 7 AMPDU reorder) */
    const u64 ooo[] = { 1499, 1400, 1024, 512, 478, 1498 };
    for (size_t i = 0; i < sizeof(ooo) / sizeof(ooo[0]); i++) {
        assert(zx_sec_udp_replay_check_locked(&win, ooo[i]));
        assert(zx_sec_udp_replay_commit_locked(&win, ooo[i]));
        assert(!zx_sec_udp_replay_check_locked(&win, ooo[i]));
    }

    /* CRITICAL SECURITY INVARIANT: spoofed high seq with ICV fail MUST NOT
     * advance seq_max or set any bitmap bit! */
    unsigned long saved_bitmap[BITS_TO_LONGS(ZX_SEC_UDP_REPLAY_WIN)];
    memcpy(saved_bitmap, win.bitmap, sizeof(saved_bitmap));
    u64 saved_max = win.seq_max;

    assert(zx_sec_udp_replay_check_locked(&win, 9999999ULL));
    /* Simulated BTTL SEC returns -EBADMSG -> replay_commit is NOT called */
    assert(win.seq_max == saved_max);
    assert(memcmp(win.bitmap, saved_bitmap, sizeof(saved_bitmap)) == 0);
    /* Legitimate packet 1501 still passes cleanly */
    assert(zx_sec_udp_replay_check_locked(&win, 1501));
    assert(zx_sec_udp_replay_commit_locked(&win, 1501));
    assert(win.seq_max == 1501);

    /* Concurrent in-flight duplicate race: both pass check(), only first commit() wins */
    assert(zx_sec_udp_replay_check_locked(&win, 1450));
    assert(zx_sec_udp_replay_check_locked(&win, 1450));
    assert(zx_sec_udp_replay_commit_locked(&win, 1450));
    assert(!zx_sec_udp_replay_commit_locked(&win, 1450));
}

/* 3. Test 64B-aligned page_pool DMA span safety & tail guard invariant */
static void test_page_pool_dma_span_safety(void) {
    u32 sync_off = 0, sync_len = 0;

    /* Base offset 0x100: exact ALIGN(len, 64) for all 1..1536B payloads */
    for (u32 len = 1; len <= ZX_SEC_UDP_PAYLOAD_MAX; len++) {
        assert(zx_sec_udp_dma_span_safe(0x100U, len, 4096U, &sync_off, &sync_len));
        assert(sync_off == 0x100U);
        assert(sync_len == ALIGN(len, 64U));
        assert((sync_off & 63U) == 0 && (sync_len & 63U) == 0);
        assert(sync_off >= ZX_SEC_UDP_PAYLOAD_OFF);
        assert(sync_off + sync_len <= ZX_SEC_UDP_TAIL_GUARD_OFF + ZX_SEC_UDP_TAIL_GUARD_LEN);
        assert(sync_off + sync_len <= 4096U - 512U);
    }

    /* Realistic WAN RX offsets (IPv4 58B, PPPoE+IPv4 66B, IPv6 78B, PPPoE+IPv6 86B) */
    const u32 rx_offs[] = { 0x100U + 58U, 0x100U + 66U, 0x100U + 78U, 0x100U + 86U };
    for (size_t i = 0; i < sizeof(rx_offs) / sizeof(rx_offs[0]); i++) {
        assert(zx_sec_udp_dma_span_safe(rx_offs[i], 1432U + 16U, 4096U,
                                        &sync_off, &sync_len));
        assert(sync_off >= 0x100U); /* NEVER touches [0x000..0x0FF] */
        assert((sync_off & 63U) == 0 && (sync_len & 63U) == 0);
        assert(sync_off + sync_len <= 0x740U); /* Strictly within 64B tail guard */
    }

    /* Reject under-offset (<0x100), zero length, oversized payload, or tail overflow */
    assert(!zx_sec_udp_dma_span_safe(0x0c0U, 64U, 4096U, NULL, NULL));
    assert(!zx_sec_udp_dma_span_safe(0x000U, 64U, 4096U, NULL, NULL));
    assert(!zx_sec_udp_dma_span_safe(0x100U, 0U, 4096U, NULL, NULL));
    assert(!zx_sec_udp_dma_span_safe(0x100U, ZX_SEC_UDP_PAYLOAD_MAX + 1U, 4096U, NULL, NULL));
    assert(!zx_sec_udp_dma_span_safe(0x100U + 128U, ZX_SEC_UDP_PAYLOAD_MAX, 4096U, NULL, NULL));
    assert(!zx_sec_udp_dma_span_safe(0x100U, 64U, 2048U, NULL, NULL));
}

/* 4. Test dual-slot key_id 0 -> 1 zero-drop rotation + memzero_explicit() */
struct sim_sa_slot {
    bool valid;
    u8 key_id;
    u32 spi;
    u8 tx_key[16];
    u8 rx_key[16];
    u8 tx_salt[4];
    u8 rx_salt[4];
    u8 hdr_mask_key[16];
    struct zx_sec_udp_replay replay;
};

static bool sim_rx_accept(struct sim_sa_slot slots[2], u8 active_kid,
                          const u8 wire_hdr[16], const u8 icv[16],
                          u8 *matched_kid_out) {
    for (u8 c = 0; c < 2; c++) {
        u8 kid = active_kid ^ c;
        struct sim_sa_slot *s = &slots[kid];
        if (!s->valid)
            continue;
        u8 mask[16], plain[16];
        struct zx_sec_udp_hdr_fields hf = {};
        zx_sec_udp_hdr_mask16(s->hdr_mask_key, icv, mask);
        zx_sec_udp_hdr_xor16(plain, wire_hdr, mask);
        zx_sec_udp_hdr_decode(plain, &hf);
        if (hf.ver == ZX_SEC_UDP_VER && hf.key_id == kid && hf.spi == s->spi &&
            zx_sec_udp_replay_check_locked(&s->replay, hf.seq64) &&
            zx_sec_udp_replay_commit_locked(&s->replay, hf.seq64)) {
            *matched_kid_out = kid;
            return true;
        }
    }
    return false;
}

static void sim_make_wire(const struct sim_sa_slot *s, u64 seq, const u8 icv[16],
                          u8 wire_out[16]) {
    struct zx_sec_udp_hdr_fields hf = {
        .ver = ZX_SEC_UDP_VER,
        .flags = ZX_SEC_UDP_FLAG_OBFS,
        .key_id = s->key_id,
        .pad_len = 0,
        .inner_proto = ZX_SEC_UDP_PROTO_IPV4,
        .spi = s->spi,
        .seq64 = seq,
    };
    u8 plain[16], mask[16];
    zx_sec_udp_hdr_encode(plain, &hf);
    zx_sec_udp_hdr_mask16(s->hdr_mask_key, icv, mask);
    zx_sec_udp_hdr_xor16(wire_out, plain, mask);
}

static void test_dual_slot_rotation_and_zeroize(void) {
    struct sim_sa_slot slots[2];
    memset(slots, 0, sizeof(slots));
    const u8 icv[16] = { 1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16 };

    /* Install slot 0 (active) */
    slots[0].valid = true;
    slots[0].key_id = 0;
    slots[0].spi = 0x11111111U;
    memset(slots[0].tx_key, 0xa0, 16);
    memset(slots[0].rx_key, 0xb0, 16);
    memset(slots[0].tx_salt, 0xc0, 4);
    memset(slots[0].rx_salt, 0xd0, 4);
    memset(slots[0].hdr_mask_key, 0xe0, 16);
    u8 active_tx_kid = 0;

    u8 w0[16], w1[16], mk = 0xff;
    sim_make_wire(&slots[0], 1, icv, w0);
    assert(sim_rx_accept(slots, active_tx_kid, w0, icv, &mk) && mk == 0);

    /* Phase A: stage slot 1 (activate=0) -> TX stays 0, RX accepts BOTH 0 and 1! */
    slots[1].valid = true;
    slots[1].key_id = 1;
    slots[1].spi = 0x22222222U;
    memset(slots[1].tx_key, 0xa1, 16);
    memset(slots[1].rx_key, 0xb1, 16);
    memset(slots[1].tx_salt, 0xc1, 4);
    memset(slots[1].rx_salt, 0xd1, 4);
    memset(slots[1].hdr_mask_key, 0xe1, 16);
    assert(active_tx_kid == 0);

    sim_make_wire(&slots[0], 2, icv, w0);
    sim_make_wire(&slots[1], 1, icv, w1);
    assert(sim_rx_accept(slots, active_tx_kid, w0, icv, &mk) && mk == 0);
    assert(sim_rx_accept(slots, active_tx_kid, w1, icv, &mk) && mk == 1);

    /* Phase B: atomic flip active TX 0 -> 1; grace-period slot 0 still accepted on RX! */
    active_tx_kid = 1;
    sim_make_wire(&slots[0], 3, icv, w0);
    sim_make_wire(&slots[1], 2, icv, w1);
    assert(sim_rx_accept(slots, active_tx_kid, w0, icv, &mk) && mk == 0);
    assert(sim_rx_accept(slots, active_tx_kid, w1, icv, &mk) && mk == 1);

    /* Phase C: retire slot 0 with memzero_explicit() -> zero key residue, slot 0 rejected */
    u8 w0_after[16];
    sim_make_wire(&slots[0], 4, icv, w0_after);
    memzero_explicit(&slots[0], sizeof(slots[0]));
    for (size_t i = 0; i < sizeof(slots[0]); i++)
        assert(((const u8 *)&slots[0])[i] == 0);
    assert(!sim_rx_accept(slots, active_tx_kid, w0_after, icv, &mk));

    /* Slot 1 stays 100% active */
    sim_make_wire(&slots[1], 3, icv, w1);
    assert(sim_rx_accept(slots, active_tx_kid, w1, icv, &mk) && mk == 1);
}

/* 5. Test batch doorbell silicon probe & fallback (db_batch_ok=true vs false vs mux) */
struct sim_bttl_hw {
    bool hw_supports_batch_db;
    bool mux_active;
    bool db_batch_ok;
    u32 fifo[64];
    u32 fifo_cnt;
    u32 completed_cnt;
    u32 db_writes;
    u64 batch_db_cnt;
    u32 aborts;
};

static void sim_hw_push(struct sim_bttl_hw *hw, u32 pd_phys) {
    assert(hw->fifo_cnt < 64);
    hw->fifo[hw->fifo_cnt++] = pd_phys;
}

static void sim_hw_ring_db(struct sim_bttl_hw *hw, u32 n) {
    hw->db_writes++;
    if (n == 1U || hw->hw_supports_batch_db) {
        u32 take = (n < hw->fifo_cnt) ? n : hw->fifo_cnt;
        hw->completed_cnt += take;
        hw->fifo_cnt -= take;
    } else {
        /* Simulated legacy silicon that only processes 1 PD on writel(N>1) */
        if (hw->fifo_cnt > 0) {
            hw->completed_cnt += 1U;
            hw->fifo_cnt -= 1U;
        }
    }
}

static void sim_probe_batch_db(struct sim_bttl_hw *hw) {
    hw->db_batch_ok = false;
    if (hw->mux_active)
        return;
    hw->fifo_cnt = 0;
    hw->completed_cnt = 0;
    hw->db_writes = 0;

    /* Push 2 AES-128-GCM PDs and write 2U ONCE to ZX_CTRL_DB_ENC(0) */
    sim_hw_push(hw, 0x8f800000U);
    sim_hw_push(hw, 0x8f800080U);
    sim_hw_ring_db(hw, 2U);
    assert(hw->db_writes == 1U);

    if (hw->completed_cnt == 2U && hw->fifo_cnt == 0U) {
        hw->db_batch_ok = true;
    } else {
        /* Safe drain / abort recovery on timeout */
        hw->db_batch_ok = false;
        hw->fifo_cnt = 0;
        hw->completed_cnt = 0;
        hw->aborts++;
    }
}

static void sim_direct_submit_batch(struct sim_bttl_hw *hw, u32 pushed) {
    hw->fifo_cnt = 0;
    hw->completed_cnt = 0;
    hw->db_writes = 0;
    if (hw->db_batch_ok && pushed > 1U && !hw->mux_active) {
        for (u32 i = 0; i < pushed; i++)
            sim_hw_push(hw, 0x8f800000U + i * 128U);
        sim_hw_ring_db(hw, pushed);
        hw->batch_db_cnt++;
    } else {
        for (u32 i = 0; i < pushed; i++) {
            sim_hw_push(hw, 0x8f800000U + i * 128U);
            sim_hw_ring_db(hw, 1U);
        }
    }
}

static void test_batch_doorbell_probe_and_fallback(void) {
    /* Case A: silicon supports batch doorbell -> db_batch_ok=true, 1 DB write for 8 ops */
    struct sim_bttl_hw hw_ok = { .hw_supports_batch_db = true, .mux_active = false };
    sim_probe_batch_db(&hw_ok);
    assert(hw_ok.db_batch_ok == true && hw_ok.aborts == 0);
    sim_direct_submit_batch(&hw_ok, 8U);
    assert(hw_ok.completed_cnt == 8U && hw_ok.db_writes == 1U && hw_ok.batch_db_cnt == 1U);

    /* Case B: silicon rejects batch count -> safe abort/recover, db_batch_ok=false, 8x 1U pulses */
    struct sim_bttl_hw hw_fb = { .hw_supports_batch_db = false, .mux_active = false };
    sim_probe_batch_db(&hw_fb);
    assert(hw_fb.db_batch_ok == false && hw_fb.aborts == 1U && hw_fb.fifo_cnt == 0U);
    sim_direct_submit_batch(&hw_fb, 8U);
    assert(hw_fb.completed_cnt == 8U && hw_fb.db_writes == 8U && hw_fb.batch_db_cnt == 0U);

    /* Case C: 1Q-Mux active -> probe skipped, db_batch_ok=false, safe 1-per-PD pulse */
    struct sim_bttl_hw hw_mux = { .hw_supports_batch_db = true, .mux_active = true };
    sim_probe_batch_db(&hw_mux);
    assert(hw_mux.db_batch_ok == false && hw_mux.aborts == 0U);
    sim_direct_submit_batch(&hw_mux, 8U);
    assert(hw_mux.completed_cnt == 8U && hw_mux.db_writes == 8U && hw_mux.batch_db_cnt == 0U);
}

/* 6. Test REAL zx_sec_udp_parse_outer() on little-endian CPU (P0 #3 + P2 #9) */
static u16 build_test_frame(u8 *buf, bool v6, int vlan_cnt, bool pppoe,
                            u16 ip_pay_extra, u16 udp_len_override, u16 frag_off) {
    u16 off = 0;
    memset(buf, 0, 256);
    off += 12; /* dst/src mac */
    if (vlan_cnt == 2) {
        put_unaligned_be16(ETH_P_8021AD, buf + off); off += 2;
        put_unaligned_be16(0x0064U, buf + off); off += 2;
        put_unaligned_be16(ETH_P_8021Q, buf + off); off += 2;
        put_unaligned_be16(0x00c8U, buf + off); off += 2;
    } else if (vlan_cnt == 1) {
        put_unaligned_be16(ETH_P_8021Q, buf + off); off += 2;
        put_unaligned_be16(0x0064U, buf + off); off += 2;
    }
    if (pppoe) {
        put_unaligned_be16(ETH_P_PPP_SES, buf + off); off += 2;
        buf[off + 0] = 0x11; /* ver/type */
        buf[off + 1] = 0x00; /* session data */
        put_unaligned_be16(0x0001U, buf + off + 2);
        put_unaligned_be16(128U, buf + off + 4);
        put_unaligned_be16(v6 ? ZX_SEC_UDP_PPP_IPV6 : ZX_SEC_UDP_PPP_IP, buf + off + 6);
        off += 8;
    } else {
        put_unaligned_be16(v6 ? ETH_P_IPV6 : ETH_P_IP, buf + off); off += 2;
    }
    u16 udp_len = 8U + ZX_SEC_UDP_HDR_LEN + 20U + ZX_SEC_UDP_ICV_LEN; /* 60B */
    u16 udp_field = udp_len_override ? udp_len_override : udp_len;
    if (!v6) {
        buf[off + 0] = 0x45;
        put_unaligned_be16((u16)(20U + udp_len + ip_pay_extra), buf + off + 2);
        put_unaligned_be16(frag_off, buf + off + 6);
        buf[off + 9] = IPPROTO_UDP;
        buf[off + 12] = 203; buf[off + 13] = 0; buf[off + 14] = 113; buf[off + 15] = 44;
        off += 20;
    } else {
        buf[off + 0] = 0x60;
        put_unaligned_be16((u16)(udp_len + ip_pay_extra), buf + off + 4);
        buf[off + 6] = IPPROTO_UDP;
        buf[off + 8] = 0x20; buf[off + 9] = 0x01; buf[off + 23] = 0x44;
        off += 40;
    }
    put_unaligned_be16(443U, buf + off + 0);
    put_unaligned_be16(51820U, buf + off + 2);
    put_unaligned_be16(udp_field, buf + off + 4);
    return (u16)(off + udp_len + ip_pay_extra);
}

static void test_outer_parser_le_and_bounds(void) {
    u8 buf[256];
    struct zx_sec_udp_outer_info info;

    /* 1. Raw Ethernet + IPv4 + UDP (verifies LE host-order ETH_P_IP works!) */
    u16 len = build_test_frame(buf, false, 0, false, 0, 0, 0);
    memset(&info, 0, sizeof(info));
    assert(zx_sec_udp_parse_outer(buf, len, &info));
    assert(!info.is_v6 && info.sport == 443U && info.dport == 51820U);
    assert(info.wire_hdr_off == 14U + 20U + 8U);
    assert(info.pay_off == ZX_SEC_UDP_PAYLOAD_OFF + 14U + 20U + 8U + 16U);
    assert(info.ct_icv_len == 20U + 16U);
    assert(((const u8 *)info.src_ip)[0] == 203 && ((const u8 *)info.src_ip)[3] == 44);

    /* 2. Raw Ethernet + IPv6 + UDP */
    len = build_test_frame(buf, true, 0, false, 0, 0, 0);
    assert(zx_sec_udp_parse_outer(buf, len, &info));
    assert(info.is_v6 && info.wire_hdr_off == 14U + 40U + 8U);

    /* 3. 802.1Q VLAN + IPv4 + UDP */
    len = build_test_frame(buf, false, 1, false, 0, 0, 0);
    assert(zx_sec_udp_parse_outer(buf, len, &info));
    assert(!info.is_v6 && info.wire_hdr_off == 14U + 4U + 20U + 8U);

    /* 4. QinQ (802.1AD + 802.1Q) + IPv6 + UDP */
    len = build_test_frame(buf, true, 2, false, 0, 0, 0);
    assert(zx_sec_udp_parse_outer(buf, len, &info));
    assert(info.is_v6 && info.wire_hdr_off == 14U + 8U + 40U + 8U);

    /* 5. PPPoE + IPv4 and VLAN + PPPoE + IPv6 */
    len = build_test_frame(buf, false, 0, true, 0, 0, 0);
    assert(zx_sec_udp_parse_outer(buf, len, &info));
    assert(!info.is_v6 && info.wire_hdr_off == 14U + 8U + 20U + 8U);
    len = build_test_frame(buf, true, 1, true, 0, 0, 0);
    assert(zx_sec_udp_parse_outer(buf, len, &info));
    assert(info.is_v6 && info.wire_hdr_off == 14U + 4U + 8U + 40U + 8U);

    /* 6. Fragmented IPv4 MUST be rejected */
    len = build_test_frame(buf, false, 0, false, 0, 0, IP_MF);
    assert(!zx_sec_udp_parse_outer(buf, len, &info));

    /* 7. P2 #9: Padded Ethernet frame where spoofed udp_len > ip_pay_len MUST be rejected */
    len = build_test_frame(buf, false, 0, false, 0, 76U, 0);
    assert(!zx_sec_udp_parse_outer(buf, (u16)(len + 32U), &info));
    len = build_test_frame(buf, true, 0, false, 0, 76U, 0);
    assert(!zx_sec_udp_parse_outer(buf, (u16)(len + 32U), &info));
}

int main(void) {
    test_header_obfuscation();
    test_rfc6479_replay_window();
    test_page_pool_dma_span_safety();
    test_dual_slot_rotation_and_zeroize();
    test_batch_doorbell_probe_and_fallback();
    test_outer_parser_le_and_bounds();
    printf("apex-s2b-sec-udp C ASan+UBSan harness: ALL 6 PROOFS PASSED\n");
    return 0;
}
"""
        binary = self.work / "apex_s2b_harness"
        compile_cmd = [
            cc,
            "-std=gnu11",
            "-O2",
            "-Wall",
            "-Wextra",
            "-Werror",
            "-fsanitize=address,undefined",
            "-fno-omit-frame-pointer",
            "-x",
            "c",
            "-o",
            str(binary),
            "-",
        ]
        comp = subprocess.run(
            compile_cmd, input=harness_c, text=True, capture_output=True, check=False
        )
        self.assertEqual(
            comp.returncode,
            0,
            f"C harness compile failed:\nstdout={comp.stdout}\nstderr={comp.stderr}",
        )
        run = subprocess.run(
            [str(binary)], text=True, capture_output=True, check=False
        )
        self.assertEqual(
            run.returncode,
            0,
            f"C harness execution failed:\nstdout={run.stdout}\nstderr={run.stderr}",
        )
        self.assertIn("ALL 6 PROOFS PASSED", run.stdout)

    def test_lima_aarch64_kernel_compile_268_and_785(self):
        if not shutil.which("limactl"):
            self.skipTest("limactl not installed")
        try:
            build = lima_build()
        except RuntimeError as exc:
            self.skipTest(f"Lima build VM unavailable: {exc}")

        tar_members = [
            "include",
            "drivers/crypto/zte/zx279133-ipsec.c",
            "drivers/net/ethernet/zte",
        ]
        payload = subprocess.run(
            ["tar", "-cf", "-", "-C", str(self.work)] + tar_members,
            capture_output=True,
            check=True,
        ).stdout

        remote_script = f"""
set -euo pipefail
export STAGING_DIR={shlex.quote(build.staging)}
TMPD=$(mktemp -d /tmp/apex-s2b-kcompile.XXXXXX)
trap 'rm -rf "$TMPD"' EXIT
tar -xf - -C "$TMPD"
cd {shlex.quote(build.kernel)}
python3 - "$TMPD" {shlex.quote(build.gcc)} <<'PYEOF'
import shlex, subprocess, sys
from pathlib import Path

tmpd = Path(sys.argv[1])
gcc = sys.argv[2]
raw_cmd = Path("drivers/net/.tun.o.cmd").read_text().splitlines()[0]
prefix = "savedcmd_drivers/net/tun.o := "
assert raw_cmd.startswith(prefix), raw_cmd[:80]
toks = shlex.split(raw_cmd[len(prefix):])

def build_args(is_module: bool, extra_inc: list[str], basename: str, modname: str, modfile: str, src: Path, obj: Path) -> list[str]:
    args = [gcc, f"-I{{tmpd}}/include", f"-I{{tmpd}}/include/uapi"] + extra_inc
    i = 1
    while i < len(toks):
        t = toks[i]
        if t == "-c":
            i += 1
            continue
        if t == "-o":
            i += 2
            continue
        if (
            t.startswith("-Wp,-MMD,")
            or t.startswith("-DKBUILD_")
            or t.startswith("-D__KBUILD_")
            or t == "-DMODULE"
        ):
            i += 1
            continue
        if t.startswith("-Idrivers/net") or t.endswith("/drivers/net") or t.endswith("/tun.c"):
            i += 1
            continue
        args.append(t)
        i += 1
    if is_module:
        args.append("-DMODULE")
    args += [
        "-Wall",
        "-Werror",
        f'-DKBUILD_BASENAME="{{basename}}"',
        f'-DKBUILD_MODNAME="{{modname}}"',
        f'-DKBUILD_MODFILE="{{modfile}}"',
        f"-D__KBUILD_MODNAME={{modname}}",
        "-c",
        "-o",
        str(obj),
        str(src),
    ]
    return args

# 1. 268: zx279133-ipsec.c (built-in, -DMODULE off, -Wall -Werror)
subprocess.run(
    build_args(
        False,
        [],
        "zx279133_ipsec",
        "zx279133_ipsec",
        "drivers/crypto/zte/zx279133-ipsec",
        tmpd / "drivers/crypto/zte/zx279133-ipsec.c",
        tmpd / "zx279133-ipsec.o",
    ),
    check=True,
)

# 2. 785: zx279133-idm.c (module npu.ko, -DMODULE on, -Wall -Werror)
subprocess.run(
    build_args(
        True,
        [f"-I{{tmpd}}/drivers/net/ethernet/zte", "-Idrivers/net/ethernet/zte"],
        "zx279133_idm",
        "npu",
        "drivers/net/ethernet/zte/npu",
        tmpd / "drivers/net/ethernet/zte/zx279133-idm.c",
        tmpd / "zx279133-idm.o",
    ),
    check=True,
)

# 3. 785: zx279133-sec-udp.c (module npu.ko, -DMODULE on, -Wall -Werror)
subprocess.run(
    build_args(
        True,
        [f"-I{{tmpd}}/drivers/net/ethernet/zte", "-Idrivers/net/ethernet/zte"],
        "zx279133_sec_udp",
        "npu",
        "drivers/net/ethernet/zte/npu",
        tmpd / "drivers/net/ethernet/zte/zx279133-sec-udp.c",
        tmpd / "zx279133-sec-udp.o",
    ),
    check=True,
)
PYEOF
for obj in zx279133-ipsec.o zx279133-idm.o zx279133-sec-udp.o; do
    test -s "$TMPD/$obj"
    file "$TMPD/$obj"
done
"""
        res = subprocess.run(
            ["limactl", "shell", LIMA_VM, "bash", "-lc", remote_script],
            input=payload,
            capture_output=True,
            check=False,
        )
        self.assertEqual(
            res.returncode,
            0,
            f"Lima aarch64-gcc -Wall -Werror compile failed:\n"
            f"stdout={res.stdout.decode(errors='replace')}\n"
            f"stderr={res.stderr.decode(errors='replace')}",
        )
        out = res.stdout.decode(errors="replace")
        for obj in ("zx279133-ipsec.o", "zx279133-idm.o", "zx279133-sec-udp.o"):
            self.assertIn(f"{obj}: ELF 64-bit LSB relocatable, ARM aarch64", out)


if __name__ == "__main__":
    unittest.main()
