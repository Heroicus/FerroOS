#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Verify FerroOS v6.4.0 Track S1b (Patch 786): Zone-G PPU single-pass IPIP, 6in4/6rd, GREv4, and IPv6-inner FOU/GUE."""
from pathlib import Path
import os
import random
import re
import shutil
import struct
import subprocess
import sys
import tempfile
import unittest

sys.dont_write_bytecode = True

ROOT = Path(__file__).resolve().parents[2]
ZTE_PATCHES = ROOT / "target/linux/zte/patches-7.3"
PATCH786 = ZTE_PATCHES / "786-net-zx279133-ppu-zoneg-6in4-ipip-gre-v6fou.patch"

NPISA_CANDIDATES = [
    *(
        [Path(os.environ["NPISA_DIR"])]
        if os.environ.get("NPISA_DIR")
        else []
    ),
    Path("/Users/heroicus/ChatGPT/光猫优化/_archive/G100-shared/artifacts/public-source/zx279133-ponwrt-build/npu-mcode"),
    ROOT.parent / "G100-shared/artifacts/public-source/zx279133-ponwrt-build/npu-mcode",
    ROOT.parent.parent / "_archive/G100-shared/artifacts/public-source/zx279133-ponwrt-build/npu-mcode",
]

ZFP_UDP_TUN_PC = 5748
ZFP_UDP_TUN_WORDS = 160
ZFP_EXT_TUN_PC = 5908
ZFP_EXT_TUN_WORDS = 224
ZFP_EXT_TUN_ACTIVE_WORDS = 221
ZFP_EXT_TUN_PARSE_PC = 6015
ZFP_EXT_TUN_MISS_PC = 6119
ZFP_GOLDEN_RESERVE_PC = 6132
ZFP_CBR_TARGET_LIMIT = 8192

PATCH786_ZTE_TARGETS = {
    "include/linux/zte_nppt_offload.h",
    "drivers/net/ethernet/zte/zx279133.h",
    "drivers/net/ethernet/zte/zx279133-main.c",
    "drivers/net/ethernet/zte/zx279133-np.c",
    "drivers/net/ethernet/zte/zx279133-offload-api.c",
    "drivers/net/ethernet/zte/zx279133-shared-stats.h",
    "drivers/net/ethernet/zte/zx279133-offload.c",
}

PATCH786_TARGETS = PATCH786_ZTE_TARGETS | {
    "net/ipv6/sit.c",
    "net/netfilter/nf_flow_table_offload.c",
}

STRICT_ZERO_OFFSET_PATCHES = {
    "773-net-zx279133-ppu-udp-tunnel.patch",
    "784-net-zx279133-flow-churn-cps-softpark-and-batch.patch",
    "786-net-zx279133-ppu-zoneg-6in4-ipip-gre-v6fou.patch",
    "986-net-zx279133-pon-ingress-vlan-rewrite-offload.patch",
    "988-net-zx279133-ctrl-udp-exclude.patch",
}


def _load_npisa():
    for cand in NPISA_CANDIDATES:
        if (cand / "npisa.py").is_file():
            if str(cand) not in sys.path:
                sys.path.insert(0, str(cand))
            import npisa  # type: ignore

            return npisa
    return None


def _rfc1071(data: bytes) -> int:
    if len(data) & 1:
        data += b"\x00"
    s = sum(struct.unpack(f"!{len(data) // 2}H", data))
    while s >> 16:
        s = (s & 0xFFFF) + (s >> 16)
    return (~s) & 0xFFFF


def _rfc1624(hc: int, old_val: int, new_val: int) -> int:
    s = ((~hc) & 0xFFFF) + ((~old_val) & 0xFFFF) + (new_val & 0xFFFF)
    while s >> 16:
        s = (s & 0xFFFF) + (s >> 16)
    return (~s) & 0xFFFF


def _c_ip4_base_csum(tos: int, ttl: int, proto: int, sip: int, dip: int) -> int:
    """Exact mirror of zx279133_udp_tun_ip4_base_csum() in zx279133-np.c."""
    s = (
        (0x4500 | (tos & 0xFF))
        + (((ttl & 0xFF) << 8) | (proto & 0xFF))
        + ((sip >> 16) & 0xFFFF)
        + (sip & 0xFFFF)
        + ((dip >> 16) & 0xFFFF)
        + (dip & 0xFFFF)
    )
    while s >> 16:
        s = (s & 0xFFFF) + (s >> 16)
    return (~s) & 0xFFFF


def _ipv6_crc32_be(data: bytes) -> int:
    """Exact mirror of zx279133_ipv6_crc32() (MSB-first poly 0x04c11db7, init 0, xorout 0)."""
    crc = 0
    for b in data:
        crc ^= b << 24
        for _ in range(8):
            if crc & 0x80000000:
                crc = ((crc << 1) ^ 0x04C11DB7) & 0xFFFFFFFF
            else:
                crc = (crc << 1) & 0xFFFFFFFF
    return crc


def _replay_zte_files_strict(work: Path, targets: set[str]) -> list[str]:
    """Replay full ZTE patch chain on targets with -F0 and enforce zero fuzz/offset on key patches."""
    for rel in targets:
        (work / rel).parent.mkdir(parents=True, exist_ok=True)

    applied_strict = []
    for patch_path in sorted(ZTE_PATCHES.glob("*.patch")):
        blocks = re.split(rb"(?m)(?=^--- (?:a/|/dev/null))", patch_path.read_bytes())
        sel = [
            re.split(rb"(?m)^diff --git ", blk, maxsplit=1)[0]
            for blk in blocks
            if (m := re.search(rb"^\+\+\+ b/([^\t\n]+)", blk, re.M))
            and m.group(1).decode() in targets
        ]
        if not sel:
            continue
        if patch_path.name in STRICT_ZERO_OFFSET_PATCHES:
            dry = subprocess.run(
                ["patch", "--dry-run", "-p1", "-f", "-F0"],
                cwd=work,
                input=b"".join(sel),
                capture_output=True,
                check=False,
            )
            out = dry.stdout.decode(errors="replace")
            err = dry.stderr.decode(errors="replace")
            if dry.returncode != 0 or "fuzz" in out.lower() or "offset" in out.lower():
                raise AssertionError(
                    f"{patch_path.name} failed strict -F0 zero-fuzz zero-offset dry-run:\n"
                    f"stdout={out}\nstderr={err}"
                )
            applied_strict.append(patch_path.name)
        for blk in sel:
            res = subprocess.run(
                ["patch", "-p1", "-f", "-F0"],
                cwd=work,
                input=blk,
                capture_output=True,
                check=False,
            )
            if res.returncode != 0:
                raise AssertionError(
                    f"{patch_path.name} failed -F0 apply:\n"
                    f"stdout={res.stdout.decode(errors='replace')}\n"
                    f"stderr={res.stderr.decode(errors='replace')}"
                )
    return applied_strict


def _extract_ext_prog_words(np_src: str) -> list[int]:
    m = re.search(
        r"static const u64 zx279133_zfp_ext_tun_prog\[ZFP_EXT_TUN_WORDS\]\s*=\s*\{(.*?)\};",
        np_src,
        re.S,
    )
    if not m:
        raise AssertionError("zx279133_zfp_ext_tun_prog not found in zx279133-np.c")
    return [int(tok, 16) for tok in re.findall(r"0x([0-9a-fA-F]+)ULL", m.group(1))]


def _insn_rw_regs(npisa, w: int, fmt, d: dict) -> tuple[set[int], set[int]]:
    """Return (written_32b_regs, read_32b_regs) including implicit h1/h5 (r6) and lkup.crc32 results."""
    if w == 0:
        return set(), set()

    w_bits = set(npisa._writes(fmt, d))
    if fmt is npisa.Lkup and (w & 0xFFF) == 0x009:
        base_r = 34 if (d["fam"] >> 22) & 1 else 32
        w_bits |= set(range(base_r * 32, (base_r + 2) * 32))
    r_bits = set(npisa._reads(fmt, d))
    if fmt in (npisa.Ld, npisa.St, npisa.Sti, npisa.Cp, npisa.Kld):
        for bkey in ("base", "sbase"):
            if bkey in d:
                if d[bkey] == 1:
                    r_bits |= set(range(6 * 32 + 0, 6 * 32 + 9))
                elif d[bkey] == 5:
                    r_bits |= set(range(6 * 32 + 16, 6 * 32 + 25))

    w_regs = {b // 32 for b in w_bits if b < 2048}
    r_regs = {b // 32 for b in r_bits if b < 2048}
    return w_regs, r_regs


def _run_ext_ppu_sim(
    npisa,
    words: list[int],
    entry_pc: int,
    stop_pcs: set[int],
    regs: list[int],
    pkt_buf: bytes,
    sdt_mem: dict,
):
    regs = list(regs)
    buf = bytearray(pkt_buf)
    key = bytearray(64)
    idx_val = 0
    pc = entry_pc
    steps = 0

    def getb(r, lo, wid):
        return (regs[r] >> lo) & ((1 << wid) - 1)

    def setb(r, lo, wid, val, x=0):
        mask = ((1 << wid) - 1) << lo
        regs[r] = ((val << lo) & mask) if x else ((regs[r] & ~mask) | ((val << lo) & mask))

    def eval_cond(c):
        if c == npisa.ALWAYS:
            return True
        sel, inv, bit = c >> 6, (c >> 5) & 1, c & 31
        v = (regs[npisa.COND_SEL[sel]] >> bit) & 1
        return (v == 0) if inv else (v == 1)

    def hbase(b):
        if b == 1:
            return regs[6] & 0x1FF
        if b == 3:
            return 0
        if b == 5:
            return (regs[6] >> 16) & 0x1FF
        raise AssertionError(f"Unsupported header base h{b}")

    while pc not in stop_pcs:
        steps += 1
        if steps >= 600:
            raise AssertionError(f"PPU simulation exceeded 600 cycles at PC {pc}")
        idx = pc - ZFP_EXT_TUN_PC
        if not (0 <= idx < len(words)):
            raise AssertionError(
                f"PC {pc} escaped ZFP_EXT_TUN range without hitting stop_pcs {stop_pcs}"
            )
        w = words[idx]
        if w == 0:
            pc += 1
            continue
        fmt, d = npisa.decode(w, pc)
        if fmt is npisa.Br:
            pc = d["target"] if eval_cond(d["cond"]) else (pc + 1)
        elif fmt is npisa.Mov:
            if eval_cond(d["cond"]):
                if d["dst"] == 1024:
                    pc = regs[d["src"] // 32] & 0xFFFF
                    continue
                setb(
                    d["dst"] // 32,
                    d["dst"] % 32,
                    d["width"],
                    getb(d["src"] // 32, d["src"] % 32, d["width"]),
                    d["x"],
                )
            pc += 1
        elif fmt is npisa.Movi:
            if eval_cond(d["cond"]):
                setb(d["dst"] // 32, d["dst"] % 32, d["width"], d["imm"], d["x"])
            pc += 1
        elif fmt is npisa.Clr:
            setb(d["dst"] // 32, d["dst"] % 32, d["width"], 0, 0)
            pc += 1
        elif fmt is npisa.Add:
            setb(
                d["dst"] // 32,
                d["dst"] % 32,
                d["width"],
                getb(d["src"] // 32, d["src"] % 32, d["width"])
                + getb(d["src2"] // 32, d["src2"] % 32, d["swidth"]),
            )
            pc += 1
        elif fmt is npisa.Sub:
            setb(
                d["dst"] // 32,
                d["dst"] % 32,
                d["width"],
                getb(d["src"] // 32, d["src"] % 32, d["width"])
                - getb(d["src2"] // 32, d["src2"] % 32, d["swidth"]),
            )
            pc += 1
        elif fmt is npisa.Addi:
            setb(
                d["dst"] // 32,
                d["dst"] % 32,
                d["width"],
                getb(d["src"] // 32, d["src"] % 32, d["swidth"]) + d["imm"],
            )
            pc += 1
        elif fmt is npisa.Subi:
            setb(
                d["dst"] // 32,
                d["dst"] % 32,
                d["width"],
                getb(d["src"] // 32, d["src"] % 32, d["swidth"]) - d["imm"],
            )
            pc += 1
        elif fmt is npisa.Shri:
            setb(
                d["dst"] // 32,
                d["dst"] % 32,
                d["width"],
                getb(d["src"] // 32, d["src"] % 32, d["swidth"]) >> d["imm"],
            )
            pc += 1
        elif fmt is npisa.Csum:
            setb(
                d["dst"] // 32,
                d["dst"] % 32,
                16,
                _rfc1624(
                    getb(d["src"] // 32, d["src"] % 32, 16),
                    getb(d["old"] // 32, d["old"] % 32, 16),
                    getb(d["new"] // 32, d["new"] % 32, 16),
                ),
            )
            pc += 1
        elif fmt in (npisa.Bcmp, npisa.Bcmpr):
            v1 = getb(d["src"] // 32, d["src"] % 32, d["width"])
            v2 = (
                d["value"]
                if fmt is npisa.Bcmp
                else getb(d["src2"] // 32, d["src2"] % 32, d["width2"])
            )
            op = npisa.CMP_OPS[(d["o"], d["mode"])]
            taken = {
                "eq": v1 == v2,
                "ne": v1 != v2,
                "lt": v1 < v2,
                "le": v1 <= v2,
                "gt": v1 > v2,
                "ge": v1 >= v2,
            }[op]
            pc = d["target"] if taken else (pc + 1)
        elif fmt is npisa.Ld:
            if eval_cond(d["cond"]):
                pos = hbase(d["base"]) + d["off"]
                dr, db = divmod(d["d"], 4)
                setb(
                    dr,
                    db * 8,
                    d["n"] * 8,
                    int.from_bytes(buf[pos : pos + d["n"]], "big"),
                    d["x"],
                )
            pc += 1
        elif fmt is npisa.St:
            pos = hbase(d["base"]) + d["off"]
            sr, sb = divmod(d["a"], 4)
            buf[pos : pos + d["n"]] = (
                struct.pack("!II", regs[sr - 1], regs[sr])
                if d["n"] == 8
                else getb(sr, sb * 8, d["n"] * 8).to_bytes(d["n"], "big")
            )
            pc += 1
        elif fmt is npisa.Sti:
            pos = hbase(d["base"]) + d["off"]
            buf[pos : pos + d["n"]] = d["imm"].to_bytes(d["n"], "big")
            pc += 1
        elif fmt is npisa.Cp:
            sp, dp = hbase(d["sbase"]) + d["soff"], hbase(d["base"]) + d["off"]
            buf[dp : dp + d["n"]] = bytes(buf[sp : sp + d["n"]])
            if d["x"]:
                setb(6, 0, 8, (regs[6] & 0xFF) + d["n"])
                setb(6, 16, 8, ((regs[6] >> 16) & 0xFF) + d["n"])
            pc += 1
        elif fmt is npisa.Kld:
            if eval_cond(d["cond"]):
                pos = hbase(d["base"]) + d["off"]
                key[d["d"] : d["d"] + d["n"]] = buf[pos : pos + d["n"]]
            pc += 1
        elif fmt is npisa.Kmov:
            if eval_cond(d["cond"]):
                val = getb(d["src"] // 32, d["src"] % 32, d["n"] * 8)
                key[d["d"] : d["d"] + d["n"]] = val.to_bytes(d["n"], "big")
            pc += 1
        elif fmt is npisa.Loop:
            cnt = getb(1, 16, 8)
            if cnt != 0:
                setb(1, 16, 8, cnt - 1)
                pc = d["start"]
            else:
                pc = d["target"]
        elif fmt is npisa.Xmov:
            idx_val = regs[d["src"] // 32]
            pc += 1
        elif fmt is npisa.Lkup and (w & 0xFFF) == 0x002:
            sdt, slot = (w >> 29) & 0x1FF, (w >> 22) & 0xF
            row = sdt_mem[(sdt, idx_val)]
            res = 32 + 2 * slot
            regs[res], regs[res + 1], regs[res + 2], regs[res + 3] = (
                row[3],
                row[2],
                row[1],
                row[0],
            )
            pc += 1
        elif fmt is npisa.Lkup and (w & 0xFFF) == 0x009:
            L = key[2]
            if not (1 <= L <= 45):
                raise AssertionError(f"Invalid CRC32 key length {L} at PC {pc}")
            crc = _ipv6_crc32_be(bytes(key[3 : 3 + L]))
            res = 32 + 4 * d["slot"] + (2 if (d["fam"] >> 22) & 1 else 0)
            regs[res] = crc
            pc += 1
        else:
            raise AssertionError(f"Unhandled PPU instruction @ PC {pc}: {fmt}")
    return pc, regs, bytes(buf)


class ApexS1bZoneGTunnelTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls._tmp = tempfile.TemporaryDirectory(prefix="apex-s1b-zoneg-")
        cls.addClassCleanup(cls._tmp.cleanup)
        cls.work = Path(cls._tmp.name)
        cls.applied_strict = _replay_zte_files_strict(cls.work, PATCH786_ZTE_TARGETS)
        cls.nppt_h = (cls.work / "include/linux/zte_nppt_offload.h").read_text(encoding="utf-8")
        cls.hdr_src = (cls.work / "drivers/net/ethernet/zte/zx279133.h").read_text(encoding="utf-8")
        cls.main_src = (cls.work / "drivers/net/ethernet/zte/zx279133-main.c").read_text(encoding="utf-8")
        cls.np_src = (cls.work / "drivers/net/ethernet/zte/zx279133-np.c").read_text(encoding="utf-8")
        cls.off_api_src = (cls.work / "drivers/net/ethernet/zte/zx279133-offload-api.c").read_text(encoding="utf-8")
        cls.shared_stats_h = (cls.work / "drivers/net/ethernet/zte/zx279133-shared-stats.h").read_text(encoding="utf-8")
        cls.off_src = (cls.work / "drivers/net/ethernet/zte/zx279133-offload.c").read_text(encoding="utf-8")
        cls.prog_words = _extract_ext_prog_words(cls.np_src)

    def test_patch786_ownership_hygiene_and_strict_f0_replay(self):
        self.assertTrue(PATCH786.is_file(), f"Missing {PATCH786}")
        self.assertEqual(set(self.applied_strict), STRICT_ZERO_OFFSET_PATCHES)

        raw = PATCH786.read_text(encoding="utf-8")
        touched = set(re.findall(r"^\+\+\+ b/([^\t\n]+)", raw, re.M))
        self.assertEqual(touched, PATCH786_TARGETS)
        for forbidden in ("zx279133-idm.c", "Makefile", "zte_woe.c", "mt76"):
            self.assertNotIn(forbidden, raw)

        # No trailing whitespace on added lines.
        for lineno, line in enumerate(raw.splitlines(), 1):
            if line.startswith("+") and not line.startswith("+++"):
                self.assertFalse(
                    line.endswith(" ") or line.endswith("\t"),
                    f"Trailing whitespace in 786 line {lineno}: {line!r}",
                )

        # Capability, ABI flags, sysfs/debugfs, netdev recognition, decap-only byte stats, Patch 784 coexistence.
        self.assertIn("#define ZTE_NPPT_CAP_TUN_EXT\t\tBIT_ULL(18)", self.nppt_h)
        for flag in (
            "ZX279133_WANID_UDP_F_IPV6_IN",
            "ZX279133_WANID_UDP_F_GRE",
            "ZX279133_WANID_UDP_F_RAW_IP",
        ):
            self.assertIn(flag, self.nppt_h)
        self.assertIn("ZTE_NPPT_CAP_TUN_EXT", self.off_api_src)
        self.assertIn("zfp_ext_tun=%u", self.main_src)
        self.assertIn("zfp_ext_tun=%u", self.off_src)
        self.assertIn("ARPHRD_SIT", self.off_src)
        self.assertIn("ARPHRD_IPGRE", self.off_src)
        self.assertIn("ARPHRD_TUNNEL", self.off_src)
        self.assertIn("ARPHRD_TUNNEL6", self.off_src)
        self.assertIn("tun_id > U32_MAX", self.off_src)
        self.assertIn("IPV6_MIN_MTU", self.off_src)
        self.assertIn("entry->tun_udp == ZX279133_WANID_UDP_TUN_DECAP", self.shared_stats_h)
        self.assertIn("if (entry->tun_udp == ZX279133_WANID_UDP_TUN_DECAP)", self.off_src)
        # Coexistence with Patch 784 flow churn primitives.
        self.assertIn("zx279133_flows_bucket_empty", self.off_src)
        self.assertIn("writel_relaxed", self.off_api_src)

        # Verify tun_udp_* fields are NOT aliased inside the xlate_src_v6/xlate_dst_v6 union.
        spec_m = re.search(r"struct zx279133_flow_spec\s*\{(.*?)\n\};", self.off_src, re.S)
        self.assertIsNotNone(spec_m)
        spec_body = spec_m.group(1)
        union_end = spec_body.index("\tu32 tun_udp_sip")
        self.assertNotIn("tun_udp_sip", spec_body[:union_end])
        self.assertIn("xlate_src_v6", spec_body[:union_end])
        self.assertIn("tun_udp_proto", spec_body[union_end:])

        # Verify outer-IPv4 tun_udp address invalidation runs BEFORE the IPv6 branch in addr_work.
        aw_start = self.off_src.index("static void zx279133_offload_addr_work(")
        aw_end = self.off_src.index("static void zx279133_offload_addr_work_init", aw_start) if "zx279133_offload_addr_work_init" in self.off_src[aw_start:] else aw_start + 8000
        aw_body = self.off_src[aw_start:aw_end]
        pos_tun = aw_body.index("if (entry->spec.tun_udp)")
        pos_v6 = aw_body.index("if (entry->spec.ipv6)")
        self.assertLess(pos_tun, pos_v6, "Outer-IPv4 tun_udp invalidation must precede IPv6 continue branch")

    def test_zoneg_microcode_static_audit_and_hazards(self):
        defs = {
            m.group(1): int(m.group(2))
            for m in re.finditer(r"^#define\s+(ZFP_[A-Z0-9_]+)\s+(\d+)U?\b", self.hdr_src, re.M)
        }
        self.assertEqual(defs["ZFP_UDP_TUN_PC"], ZFP_UDP_TUN_PC)
        self.assertEqual(defs["ZFP_UDP_TUN_WORDS"], ZFP_UDP_TUN_WORDS)
        self.assertEqual(defs["ZFP_EXT_TUN_PC"], ZFP_EXT_TUN_PC)
        self.assertEqual(defs["ZFP_EXT_TUN_WORDS"], ZFP_EXT_TUN_WORDS)
        self.assertEqual(defs["ZFP_EXT_TUN_PARSE_PC"], ZFP_EXT_TUN_PARSE_PC)
        self.assertEqual(defs["ZFP_EXT_TUN_MISS_PC"], ZFP_EXT_TUN_MISS_PC)
        self.assertEqual(defs["ZFP_GOLDEN_RESERVE_PC"], ZFP_GOLDEN_RESERVE_PC)

        # Alignment, non-overlap, and < 8192 CBR limit.
        self.assertEqual(ZFP_EXT_TUN_PC % 4, 0)
        self.assertEqual(ZFP_EXT_TUN_WORDS % 4, 0)
        self.assertEqual(ZFP_GOLDEN_RESERVE_PC % 4, 0)
        self.assertEqual(ZFP_UDP_TUN_PC + ZFP_UDP_TUN_WORDS, ZFP_EXT_TUN_PC)
        self.assertEqual(ZFP_EXT_TUN_PC + ZFP_EXT_TUN_WORDS, ZFP_GOLDEN_RESERVE_PC)
        self.assertLess(ZFP_GOLDEN_RESERVE_PC, ZFP_CBR_TARGET_LIMIT)
        self.assertLess(ZFP_GOLDEN_RESERVE_PC, defs["ZFP_ZONE_E1_START"])

        self.assertEqual(len(self.prog_words), ZFP_EXT_TUN_WORDS)
        self.assertTrue(all(w == 0 for w in self.prog_words[ZFP_EXT_TUN_ACTIVE_WORDS:]))
        self.assertNotEqual(self.prog_words[ZFP_EXT_TUN_ACTIVE_WORDS - 1], 0)

        # Verify hook word and zero 0x533 opcodes everywhere.
        m_hook = re.search(r"#define\s+ZFP_EXT_TUN_PC638_HOOK\s+0x([0-9a-fA-F]+)ULL", self.np_src)
        self.assertIsNotNone(m_hook)
        hook_word = int(m_hook.group(1), 16)
        self.assertNotEqual((hook_word >> 52) & 0xFFF, 0x533)
        self.assertEqual((hook_word >> 15) & 0xFFFF, ZFP_EXT_TUN_PARSE_PC)

        for idx, w in enumerate(self.prog_words):
            pc = ZFP_EXT_TUN_PC + idx
            self.assertNotEqual((w >> 52) & 0xFFF, 0x533, f"Forbidden 0x533 opcode at PC {pc}")

        npisa = _load_npisa()
        if npisa is None:
            self.skipTest(f"npisa.py simulator not present in standalone CI (checked {len(NPISA_CANDIDATES)} paths; set NPISA_DIR)")

        # Decode PC 638 hook and verify call target.
        hf, hd = npisa.decode(hook_word, 638)
        self.assertIsNotNone(hf)
        self.assertEqual(hf.encode(hd), hook_word)
        self.assertEqual(npisa.code_targets(hf, hd), (ZFP_EXT_TUN_PARSE_PC,))
        self.assertLess(ZFP_EXT_TUN_PARSE_PC, ZFP_CBR_TARGET_LIMIT)

        # Official npisa hazard detector.
        self.assertEqual(npisa.hazards(self.prog_words, ZFP_EXT_TUN_PC), [])

        allowed_ext_targets = {807, 1552, 5308}
        decoded = []
        for idx, w in enumerate(self.prog_words):
            pc = ZFP_EXT_TUN_PC + idx
            fmt, fields = npisa.decode(w, pc)
            decoded.append((pc, w, fmt, fields))
            if w != 0:
                self.assertIsNotNone(fmt, f"Unrecognized instruction at PC {pc}: {w:#018x}")
                self.assertEqual(fmt.encode(fields), w, f"Encode roundtrip mismatch at PC {pc}")
            for tgt in npisa.code_targets(fmt, fields):
                self.assertLess(tgt, ZFP_CBR_TARGET_LIMIT, f"Target {tgt} >= 8192 at PC {pc}")
                self.assertTrue(
                    (ZFP_EXT_TUN_PC <= tgt < ZFP_EXT_TUN_PC + ZFP_EXT_TUN_WORDS)
                    or tgt in allowed_ext_targets,
                    f"Unexpected branch target {tgt} at PC {pc}",
                )

        # Strict 1-cycle whole-register CFG RAW hazard audit across EVERY sequential & branch edge.
        cfg_raw_hazards = []
        for i, (pc, w, fmt, fields) in enumerate(decoded):
            w_regs, _ = _insn_rw_regs(npisa, w, fmt, fields)
            if not w_regs:
                continue
            succs = []
            if fmt is npisa.Br and fields["cond"] == npisa.ALWAYS:
                succs.append(fields["target"])
            elif fmt is npisa.Loop:
                succs.extend([fields["start"], fields["target"]])
            elif fmt is npisa.Mov and fields["dst"] == 1024 and fields["cond"] == npisa.ALWAYS:
                pass
            else:
                if i + 1 < len(decoded):
                    succs.append(pc + 1)
                succs.extend(npisa.code_targets(fmt, fields))
            for spc in succs:
                if ZFP_EXT_TUN_PC <= spc < ZFP_EXT_TUN_PC + len(decoded):
                    _, sw, sf, sd = decoded[spc - ZFP_EXT_TUN_PC]
                    _, r_regs = _insn_rw_regs(npisa, sw, sf, sd)
                    overlap = sorted(w_regs & r_regs)
                    if overlap:
                        cfg_raw_hazards.append((pc, spc, overlap))
        self.assertEqual(cfg_raw_hazards, [], f"1-cycle whole-register CFG RAW hazards: {cfg_raw_hazards}")

    def test_rfc1624_ipv4_checksum_all_outer_protos(self):
        rng = random.Random(0x64051B)
        for proto, hlen in ((4, 20), (41, 20), (47, 24), (17, 28), (17, 32)):
            for _ in range(150):
                tos = rng.randrange(0, 256)
                ttl = rng.randrange(1, 256)
                sip = rng.randrange(1, 1 << 32)
                dip = rng.randrange(1, 1 << 32)
                tot_len = hlen + rng.randrange(20, 1460)
                base = _c_ip4_base_csum(tos, ttl, proto, sip, dip)
                inc = _rfc1624(base, 0, tot_len)
                hdr = struct.pack("!BBHHHBBHII", 0x45, tos, tot_len, 0, 0, ttl, proto, inc, sip, dip)
                self.assertEqual(_rfc1071(hdr), 0)
                hdr_zero = struct.pack("!BBHHHBBHII", 0x45, tos, tot_len, 0, 0, ttl, proto, 0, sip, dip)
                self.assertEqual(inc, _rfc1071(hdr_zero))

    def test_ppu_simulation_ipip_6in4_gre_v6fou_gue(self):
        npisa = _load_npisa()
        if npisa is None:
            self.skipTest("npisa.py simulator not present in standalone CI; set NPISA_DIR")

        home_ip, peer_ip = 0x64400102, 0xC633640A
        home_port, peer_port = 51820, 443

        inner_v4_tcp = (
            struct.pack("!BBHHHBBHII", 0x45, 0, 60, 0x1234, 0x4000, 63, 6, 0, 0x0A000002, 0x08080808)
            + struct.pack("!HH", 54321, 443)
            + bytes(range(36))
        )
        inner_v4_udp = (
            struct.pack("!BBHHHBBHII", 0x45, 0, 48, 0x5678, 0x4000, 63, 17, 0, 0x0A000003, 0x01010101)
            + struct.pack("!HHHH", 55555, 53, 28, 0)
            + bytes(range(20))
        )
        sip6 = bytes.fromhex("20010db8000100000000000000000002")
        dip6 = bytes.fromhex("26064700470000000000000000001111")
        inner_v6_tcp = (
            struct.pack("!IHBB", 0x60000000, 20, 6, 63)
            + sip6
            + dip6
            + struct.pack("!HH", 43210, 443)
            + bytes(range(16))
        )
        inner_v6_udp = (
            struct.pack("!IHBB", 0x60000000, 20, 17, 63)
            + sip6
            + dip6
            + struct.pack("!HHHH", 51820, 443, 20, 0)
            + bytes(range(12))
        )
        want_sip32 = _ipv6_crc32_be(sip6 + dip6)
        want_dip32 = _ipv6_crc32_be(dip6 + sip6)

        modes = [
            # (name, outer_proto, hlen, udp_extra, ext_hdr, encap_flags, peer_flags, inner_v6, inner_l4, inner_pkt)
            ("IPIP-4in4-TCP",     4,  20, 0,  0,          0x0, 0x00, False, 6,  inner_v4_tcp),
            ("IPIP-4in4-UDP",     4,  20, 0,  0,          0x0, 0x00, False, 17, inner_v4_udp),
            ("6in4-6rd-TCP",      41, 20, 0,  0,          0x8, 0x04, True,  6,  inner_v6_tcp),
            ("6in4-6rd-UDP",      41, 20, 0,  0,          0x8, 0x04, True,  17, inner_v6_udp),
            ("GREv4-innerV4-TCP", 47, 24, 0,  0x00000800, 0x4, 0x08, False, 6,  inner_v4_tcp),
            ("GREv4-innerV6-TCP", 47, 24, 0,  0x000086DD, 0xC, 0x0C, True,  6,  inner_v6_tcp),
            ("FOUv4-28B-TCP",     17, 28, 8,  0,          0x1, 0x11, False, 6,  inner_v4_tcp),
            ("FOUv6-28B-UDP",     17, 28, 8,  0,          0x9, 0x15, True,  17, inner_v6_udp),
            ("GUEv4-32B-TCP",     17, 32, 12, 0x00040000, 0x3, 0x13, False, 6,  inner_v4_tcp),
            ("GUEv6-32B-TCP",     17, 32, 12, 0x00290000, 0xB, 0x17, True,  6,  inner_v6_tcp),
        ]

        for name, oproto, hlen, udp_extra, ext_hdr, eflags, pflags, is_v6, inner_l4, inner in modes:
            bcsum = _c_ip4_base_csum(0x10, 64, oproto, home_ip, peer_ip)
            ports_enc = ((home_port << 16) | peer_port) if oproto == 17 else 0
            ports_dec = ((peer_port << 16) | home_port) if oproto == 17 else 0
            sdt = {
                (0x2A, 2): [peer_ip, home_ip, (64 << 24) | (oproto << 16) | bcsum, 0x4510 << 16],
                (0x29, 2): [eflags, (udp_extra << 16) | hlen, ext_hdr, ports_enc],
                (0x29, 18): [1 if is_v6 else 0, 0, 0, hlen],
                (0x2A, 16): [(1 << 31) | (1 << 30) | (17 << 16) | (28 << 8) | 0x11, 0, (9999 << 16) | 9998, 0xCB007199],
                (0x2A, 17): [(1 << 31) | (oproto << 16) | (hlen << 8) | pflags, ext_hdr, ports_dec, peer_ip],
            }

            # 1) ENCAP (IPoE 14B and 802.1Q VLAN 18B)
            in_et = b"\x86\xdd" if is_v6 else b"\x08\x00"
            for l2_in in (
                bytes.fromhex("aabbccddeeff112233445566") + in_et,
                bytes.fromhex("aabbccddeeff11223344556681000064") + in_et,
            ):
                pkt = bytearray(256)
                pkt[0x80 : 0x80 + len(l2_in) + len(inner)] = l2_in + inner
                regs = [0] * 64
                regs[32] = 3 << 30
                regs[38] = 2 << 24
                regs[10] = (1 << 3) if is_v6 else (1 << 4)
                regs[18] = (len(l2_in) << 8) | (len(l2_in) + (40 if is_v6 else 20))
                regs[20] = (0x80 << 16) | (len(l2_in) + len(inner))

                epc, ro, bo = _run_ext_ppu_sim(npisa, self.prog_words, ZFP_EXT_TUN_PC, {5308}, regs, pkt, sdt)
                self.assertEqual(epc, 5308, name)
                ps, pl = (ro[20] >> 16) & 0xFF, ro[20] & 0xFFFF
                self.assertEqual(ps, 0x80 - hlen, name)
                self.assertEqual(pl, len(l2_in) + hlen + len(inner), name)
                wire = bo[ps : ps + pl]
                self.assertEqual(wire[: len(l2_in) - 2], l2_in[:-2], name)
                self.assertEqual(wire[len(l2_in) - 2 : len(l2_in)], b"\x08\x00", name)
                self.assertEqual((ro[10] >> 4) & 1, 1, name)
                self.assertEqual((ro[10] >> 3) & 1, 0, name)
                self.assertEqual((ro[10] >> 11) & 1, 0, name)

                oip = wire[len(l2_in) : len(l2_in) + 20]
                self.assertEqual(_rfc1071(oip), 0, f"{name}: bad outer IPv4 checksum")
                self.assertEqual(
                    struct.unpack("!BBHHHBBHII", oip)[:7],
                    (0x45, 0x10, hlen + len(inner), 0, 0, 64, oproto),
                    name,
                )
                self.assertEqual(struct.unpack("!II", oip[12:20]), (home_ip, peer_ip), name)
                if oproto == 47:
                    self.assertEqual(struct.unpack("!I", wire[len(l2_in) + 20 : len(l2_in) + 24])[0], ext_hdr, name)
                elif oproto == 17:
                    self.assertEqual(
                        struct.unpack("!HHHH", wire[len(l2_in) + 20 : len(l2_in) + 28]),
                        (home_port, peer_port, udp_extra + len(inner), 0),
                        name,
                    )
                    if hlen == 32:
                        self.assertEqual(struct.unpack("!I", wire[len(l2_in) + 28 : len(l2_in) + 32])[0], ext_hdr, name)
                self.assertEqual(wire[len(l2_in) + hlen :], inner, f"{name}: inner packet corrupted on encap")

            # 2) WAN INGRESS PARSE + ZCAM MISS RESTORE + DECAP (IPoE 14B, VLAN 18B, PPPoE 22B, VLAN+PPPoE 26B)
            extra_wire = b""
            if oproto == 47:
                extra_wire = struct.pack("!I", ext_hdr)
            elif oproto == 17:
                extra_wire = struct.pack("!HHHH", peer_port, home_port, udp_extra + len(inner), 0)
                if hlen == 32:
                    extra_wire += struct.pack("!I", ext_hdr)
            in_oip = struct.pack("!BBHHHBBHII", 0x45, 0x10, hlen + len(inner), 0, 0, 64, oproto, 0, peer_ip, home_ip)

            l2_variants = [
                ("IPoE-14B", bytes.fromhex("112233445566aabbccddeeff0800"), False),
                ("VLAN-18B", bytes.fromhex("112233445566aabbccddeeff8100002a0800"), False),
                ("PPPoE-22B", bytes.fromhex("112233445566aabbccddeeff886411001234") + struct.pack("!HH", hlen + len(inner) + 2, 0x0021), True),
                ("VLAN+PPPoE-26B", bytes.fromhex("112233445566aabbccddeeff8100002a886411001234") + struct.pack("!HH", hlen + len(inner) + 2, 0x0021), True),
            ]
            for l2_name, l2_wan, is_pppoe in l2_variants:
                frame = l2_wan + in_oip + extra_wire + inner
                pkt2 = bytearray(256)
                pkt2[0x80 : 0x80 + len(frame)] = frame
                regs2 = [0] * 64
                regs2[1] = 639
                outer_l4 = (len(l2_wan) + 20) if oproto == 17 else 0
                regs2[10] = ((1 << 14) if is_pppoe else 0) | ((1 << 5) if oproto == 17 else 0) | (1 << 4) | (1 << 2)
                regs2[18] = (len(l2_wan) << 8) | outer_l4
                regs2[20] = (0x80 << 16) | len(frame)

                epc, rp, bp = _run_ext_ppu_sim(npisa, self.prog_words, ZFP_EXT_TUN_PARSE_PC, {639}, regs2, pkt2, sdt)
                self.assertEqual(epc, 639, f"{name}/{l2_name}")
                self.assertEqual((rp[2] >> 31) & 1, 1, f"{name}/{l2_name} failed PARSE match")
                self.assertEqual((rp[18] >> 8) & 0xFF, len(l2_wan) + hlen, f"{name}/{l2_name}")
                self.assertEqual(rp[18] & 0xFF, len(l2_wan) + hlen + (40 if is_v6 else 20), f"{name}/{l2_name}")
                self.assertEqual((rp[10] >> 3) & 1, 1 if is_v6 else 0, f"{name}/{l2_name}")
                self.assertEqual((rp[10] >> 4) & 1, 0 if is_v6 else 1, f"{name}/{l2_name}")
                self.assertEqual((rp[10] >> 6) & 1, 1 if inner_l4 == 6 else 0, f"{name}/{l2_name}")
                self.assertEqual((rp[10] >> 5) & 1, 1 if inner_l4 == 17 else 0, f"{name}/{l2_name}")
                if is_v6:
                    self.assertEqual(struct.unpack("!I", bp[60:64])[0], want_sip32, f"{name}/{l2_name} SIP32")
                    self.assertEqual(struct.unpack("!I", bp[56:60])[0], want_dip32, f"{name}/{l2_name} DIP32")

                # ZCAM-miss outer metadata & header-pointer restore
                rm_in = list(rp)
                rm_in[6] = ((0x80 + len(l2_wan) + hlen) << 16) | (0x80 + len(l2_wan) + hlen + (40 if is_v6 else 20))
                epc, rm, _ = _run_ext_ppu_sim(npisa, self.prog_words, ZFP_EXT_TUN_MISS_PC, {1552}, rm_in, bp, sdt)
                self.assertEqual(epc, 1552)
                self.assertEqual((rm[18] >> 8) & 0xFF, len(l2_wan))
                self.assertEqual(rm[18] & 0xFF, outer_l4)
                self.assertEqual((rm[6] >> 16) & 0xFF, 0x80 + len(l2_wan))
                self.assertEqual(rm[6] & 0xFF, 0x80 + outer_l4)
                self.assertEqual((rm[10] >> 2) & 0x1F, (regs2[10] >> 2) & 0x1F)
                self.assertEqual((rm[3] >> 16) & 0x1F, (regs2[10] >> 2) & 0x1F)

                # DECAP (tests overlap-safe backward L2 slide on 20B/24B/28B/32B vs 22B/26B PPPoE!)
                rd_in = list(rp)
                rd_in[32] = (3 << 30) | (1 << 29) | ((2 << 26) if is_pppoe else 0)
                rd_in[38] = 18 << 24
                epc, rd, bd = _run_ext_ppu_sim(npisa, self.prog_words, ZFP_EXT_TUN_PC, {807}, rd_in, bp, sdt)
                self.assertEqual(epc, 807)
                ps2, pl2 = (rd[20] >> 16) & 0xFF, rd[20] & 0xFFFF
                self.assertEqual(ps2, 0x80 + hlen)
                self.assertEqual(pl2, len(l2_wan) + len(inner))
                self.assertEqual((rd[18] >> 8) & 0xFF, len(l2_wan))
                if not is_pppoe:
                    want_et = b"\x86\xdd" if is_v6 else b"\x08\x00"
                    self.assertEqual(bd[ps2 : ps2 + len(l2_wan) - 2], l2_wan[:-2], f"{name}/{l2_name} L2 damaged")
                    self.assertEqual(bd[ps2 + len(l2_wan) - 2 : ps2 + len(l2_wan)], want_et, f"{name}/{l2_name} EtherType")
                else:
                    self.assertEqual(bd[ps2 : ps2 + len(l2_wan)], l2_wan, f"{name}/{l2_name} PPPoE L2 overlap corruption")
                    # Also verify PPPoE-keep updates length & PPP proto (0x0021 vs 0x0057)
                    rdk_in = list(rp)
                    rdk_in[32] = (3 << 30) | (1 << 29)
                    rdk_in[38] = 18 << 24
                    epc, rdk, bdk = _run_ext_ppu_sim(npisa, self.prog_words, ZFP_EXT_TUN_PC, {807}, rdk_in, bp, sdt)
                    self.assertEqual(epc, 807)
                    psk, plk = (rdk[20] >> 16) & 0xFF, rdk[20] & 0xFFFF
                    want_ppp = 0x0057 if is_v6 else 0x0021
                    self.assertEqual(
                        struct.unpack("!HH", bdk[psk + len(l2_wan) - 4 : psk + len(l2_wan)]),
                        (len(inner) + 2, want_ppp),
                        f"{name}/{l2_name} PPPoE-keep hdr",
                    )
                    self.assertEqual(bdk[psk + len(l2_wan) : psk + plk], inner)
                self.assertEqual(bd[ps2 + len(l2_wan) : ps2 + pl2], inner, f"{name}/{l2_name} inner corrupted on decap")

        # 3) 8-slot simultaneous multi-protocol peer table walk (SDT 0x2a[16..23], hit slot 23!)
        sdt8 = {}
        peer_defs = [
            (16, 4,  20, 0x00, 0,          0,                     0xC6336401),
            (17, 41, 20, 0x04, 0,          0,                     0xC6336402),
            (18, 47, 24, 0x08, 0x00000800, 0,                     0xC6336403),
            (19, 47, 24, 0x0C, 0x000086DD, 0,                     0xC6336404),
            (20, 17, 28, 0x11, 0,          (5000 << 16) | 5001,   0xC6336405),
            (21, 17, 28, 0x15, 0,          (5002 << 16) | 5003,   0xC6336406),
            (22, 17, 32, 0x13, 0x00040000, (5004 << 16) | 5005,   0xC6336407),
            (23, 17, 32, 0x17, 0x00290000, (peer_port << 16) | home_port, peer_ip),
        ]
        for idx, oproto, hlen, pflags, hdr, ports, sip in peer_defs:
            more = (1 << 30) if idx < 23 else 0
            sdt8[(0x2A, idx)] = [(1 << 31) | more | (oproto << 16) | (hlen << 8) | pflags, hdr, ports, sip]
        eth = bytes.fromhex("112233445566aabbccddeeff0800")
        oip = struct.pack("!BBHHHBBHII", 0x45, 0, 32 + len(inner_v6_tcp), 0, 0, 64, 17, 0, peer_ip, home_ip)
        udp_gue = struct.pack("!HHHHI", peer_port, home_port, 12 + len(inner_v6_tcp), 0, 0x00290000)
        fr8 = eth + oip + udp_gue + inner_v6_tcp
        pkt8 = bytearray(256)
        pkt8[0x80 : 0x80 + len(fr8)] = fr8
        regs8 = [0] * 64
        regs8[1] = 639
        regs8[10] = (1 << 5) | (1 << 4) | (1 << 2)
        regs8[18] = (14 << 8) | 34
        regs8[20] = (0x80 << 16) | len(fr8)
        epc, r8, b8 = _run_ext_ppu_sim(npisa, self.prog_words, ZFP_EXT_TUN_PARSE_PC, {639}, regs8, pkt8, sdt8)
        self.assertEqual(epc, 639)
        self.assertEqual((r8[2] >> 31) & 1, 1, "8th peer slot (SDT 0x2a[23]) failed to match")
        self.assertEqual((r8[18] >> 8) & 0xFF, 14 + 32)
        self.assertEqual(struct.unpack("!I", b8[60:64])[0], want_sip32)
        self.assertEqual(struct.unpack("!I", b8[56:60])[0], want_dip32)

    def test_ppu_simulation_negative_rejections(self):
        npisa = _load_npisa()
        if npisa is None:
            self.skipTest("npisa.py simulator not present in standalone CI; set NPISA_DIR")

        home_ip, peer_ip = 0x64400102, 0xC633640A
        home_port, peer_port = 51820, 443
        eth = bytes.fromhex("112233445566aabbccddeeff0800")
        inner_v4 = struct.pack("!BBHHHBBHII", 0x45, 0, 40, 1, 0, 64, 6, 0, 0x0A000002, 0x08080808) + bytes(20)
        sip6 = bytes.fromhex("20010db8000100000000000000000002")
        dip6 = bytes.fromhex("26064700470000000000000000001111")
        inner_v6_tcp = struct.pack("!IHBB", 0x60000000, 20, 6, 63) + sip6 + dip6 + bytes(20)

        sdt = {
            (0x2A, 16): [(1 << 31) | (1 << 30) | (47 << 16) | (24 << 8) | 0x08, 0x00000800, 0, peer_ip],
            (0x2A, 17): [(1 << 31) | (1 << 30) | (47 << 16) | (24 << 8) | 0x0C, 0x000086DD, 0, peer_ip],
            (0x2A, 18): [(1 << 31) | (1 << 30) | (17 << 16) | (32 << 8) | 0x17, 0x00290000, (peer_port << 16) | home_port, peer_ip],
            (0x2A, 19): [(1 << 31) | (41 << 16) | (20 << 8) | 0x04, 0, 0, peer_ip],
        }

        def build_frame(oproto, payload, ver_ihl=0x45, frag=0, src_ip=peer_ip):
            oip = struct.pack("!BBHHHBBHII", ver_ihl, 0, 20 + len(payload), 0, frag, 64, oproto, 0, src_ip, home_ip)
            return eth + oip + payload

        negatives = [
            # Keyed / csum / seq / v1 / non-IP GRE MUST be rejected to Linux CPU stack!
            ("keyed_GRE_v4", build_frame(47, struct.pack("!II", 0x20000800, 0x11223344) + inner_v4), False),
            ("keyed_GRE_v6", build_frame(47, struct.pack("!II", 0x200086DD, 0x11223344) + inner_v6_tcp), False),
            ("csum_GRE_v4",  build_frame(47, struct.pack("!II", 0x80000800, 0) + inner_v4), False),
            ("seq_GRE_v4",   build_frame(47, struct.pack("!II", 0x10000800, 1) + inner_v4), False),
            ("ver1_GRE_v4",  build_frame(47, struct.pack("!I", 0x00010800) + inner_v4), False),
            ("arp_GRE",      build_frame(47, struct.pack("!I", 0x00000806) + inner_v4), False),
            # Non-matching peer / ESP / ports / GUE proto
            ("unknown_peer_sip", build_frame(41, inner_v6_tcp, src_ip=0xCB0071FF), False),
            ("ipsec_esp_proto50", build_frame(50, inner_v4), False),
            ("gue_bad_dport", build_frame(17, struct.pack("!HHHHI", peer_port, 9999, 12 + len(inner_v6_tcp), 0, 0x00290000) + inner_v6_tcp), True),
            ("gue_bad_sport", build_frame(17, struct.pack("!HHHHI", 12345, home_port, 12 + len(inner_v6_tcp), 0, 0x00290000) + inner_v6_tcp), True),
            ("gue_wrong_proto_v4_on_v6_peer", build_frame(17, struct.pack("!HHHHI", peer_port, home_port, 12 + len(inner_v6_tcp), 0, 0x00040000) + inner_v6_tcp), True),
            # Fragmented outer / IPv4 options / truncated keepalive
            ("outer_mf_frag", build_frame(41, inner_v6_tcp, frag=0x2000), False),
            ("outer_off_frag", build_frame(41, inner_v6_tcp, frag=0x0008), False),
            ("outer_ihl6_opts", build_frame(41, b"\x00\x00\x00\x00" + inner_v6_tcp, ver_ihl=0x46), False),
            ("short_keepalive", build_frame(41, b"\x60\x00\x00\x00\x00\x04"), False),
            # Inner IPv6 bad version / ICMPv6 (nh=58) / IPv6 Frag ext hdr (nh=44)
            ("inner_v6_bad_ver", build_frame(41, struct.pack("!IHBB", 0x50000000, 20, 6, 63) + sip6 + dip6 + bytes(20)), False),
            ("inner_v6_icmpv6", build_frame(41, struct.pack("!IHBB", 0x60000000, 20, 58, 63) + sip6 + dip6 + bytes(20)), False),
            ("inner_v6_frag_ext", build_frame(41, struct.pack("!IHBB", 0x60000000, 20, 44, 63) + sip6 + dip6 + bytes(20)), False),
            # Inner IPv4 fragmented
            ("inner_v4_frag", build_frame(47, struct.pack("!I", 0x00000800) + struct.pack("!BBHHHBBHII", 0x45, 0, 40, 1, 0x2001, 64, 6, 0, 0x0A000002, 0x08080808) + bytes(20)), False),
        ]

        for label, frame, is_udp in negatives:
            pkt = bytearray(256)
            pkt[0x80 : 0x80 + len(frame)] = frame
            regs = [0] * 64
            regs[1] = 639
            regs[10] = ((1 << 5) if is_udp else 0) | (1 << 4) | (1 << 2)
            regs[18] = (14 << 8) | (34 if is_udp else 0)
            regs[20] = (0x80 << 16) | len(frame)
            epc, rb, _ = _run_ext_ppu_sim(npisa, self.prog_words, ZFP_EXT_TUN_PARSE_PC, {639}, regs, pkt, sdt)
            self.assertEqual(epc, 639, label)
            self.assertEqual((rb[2] >> 31) & 1, 0, f"{label} MUST NOT match tunnel parser")
            self.assertEqual(rb[18], regs[18], f"{label} mutated r18 on reject")
            self.assertEqual(rb[10], regs[10], f"{label} mutated r10 on reject")

        # Verify ZCAM-miss handler on non-tunnel packet (r2[31]==0) preserves state & executes displaced PC 1551 insn.
        r_nt = [0] * 64
        r_nt[10] = (1 << 6) | (1 << 4) | (1 << 2)
        r_nt[18] = (14 << 8) | 34
        r_nt[20] = (0x80 << 16) | 74
        epc, ro, _ = _run_ext_ppu_sim(npisa, self.prog_words, ZFP_EXT_TUN_MISS_PC, {1552}, r_nt, bytes(256), {})
        self.assertEqual(epc, 1552)
        self.assertEqual(ro[10], r_nt[10])
        self.assertEqual(ro[18], r_nt[18])
        self.assertEqual((ro[3] >> 16) & 0x1F, (r_nt[10] >> 2) & 0x1F)

    def test_host_c_asan_extracted_helpers(self):
        cc = shutil.which("cc") or shutil.which("clang") or shutil.which("gcc")
        if not cc:
            self.skipTest("No host C compiler available")

        m_proto = re.search(
            r"static u8 zx279133_udp_tun_outer_proto\(const struct zx279133_wanid_profile \*profile\)\n\{.*?\n\}",
            self.np_src,
            re.S,
        )
        m_csum = re.search(
            r"static u16 zx279133_udp_tun_ip4_base_csum\(u8 tos, u8 ttl, u8 proto,\n\s*u32 sip, u32 dip\)\n\{.*?\n\}",
            self.np_src,
            re.S,
        )
        self.assertIsNotNone(m_proto)
        self.assertIsNotNone(m_csum)

        harness = f"""
#include <assert.h>
#include <stdint.h>
#include <stdio.h>

typedef uint8_t u8;
typedef uint16_t u16;
typedef uint32_t u32;

#define BIT(n) (1U << (n))
#define IPPROTO_IPIP 4
#define IPPROTO_UDP 17
#define IPPROTO_IPV6 41
#define IPPROTO_GRE 47
#define ZX279133_WANID_UDP_F_GUE BIT(0)
#define ZX279133_WANID_UDP_F_SPORT BIT(1)
#define ZX279133_WANID_UDP_F_IPV6_IN BIT(2)
#define ZX279133_WANID_UDP_F_GRE BIT(3)
#define ZX279133_WANID_UDP_F_RAW_IP BIT(4)

struct zx279133_wanid_profile {{
    u8 tun_udp_flags;
    u8 tun_udp_proto;
}};

{m_proto.group(0)}

{m_csum.group(0)}

int main(void) {{
    struct zx279133_wanid_profile p1 = {{ .tun_udp_flags = ZX279133_WANID_UDP_F_RAW_IP }};
    struct zx279133_wanid_profile p2 = {{ .tun_udp_flags = ZX279133_WANID_UDP_F_RAW_IP | ZX279133_WANID_UDP_F_IPV6_IN }};
    struct zx279133_wanid_profile p3 = {{ .tun_udp_flags = ZX279133_WANID_UDP_F_GRE }};
    struct zx279133_wanid_profile p4 = {{ .tun_udp_flags = ZX279133_WANID_UDP_F_SPORT }};
    struct zx279133_wanid_profile p5 = {{ .tun_udp_flags = 0, .tun_udp_proto = IPPROTO_GRE }};
    assert(zx279133_udp_tun_outer_proto(&p1) == IPPROTO_IPIP);
    assert(zx279133_udp_tun_outer_proto(&p2) == IPPROTO_IPV6);
    assert(zx279133_udp_tun_outer_proto(&p3) == IPPROTO_GRE);
    assert(zx279133_udp_tun_outer_proto(&p4) == IPPROTO_UDP);
    assert(zx279133_udp_tun_outer_proto(&p5) == IPPROTO_GRE);

    u8 protos[4] = {{ IPPROTO_IPIP, IPPROTO_IPV6, IPPROTO_GRE, IPPROTO_UDP }};
    for (int i = 0; i < 4; i++) {{
        u16 c = zx279133_udp_tun_ip4_base_csum(0x10, 64, protos[i], 0x64400102U, 0xC633640AU);
        printf("%u=%04x\\n", protos[i], c);
    }}
    return 0;
}}
"""
        c_file = self.work / "s1b_helper_test.c"
        exe_file = self.work / "s1b_helper_test"
        c_file.write_text(harness, encoding="utf-8")
        comp = subprocess.run(
            [cc, "-Wall", "-Wextra", "-Werror", "-fsanitize=address,undefined", str(c_file), "-o", str(exe_file)],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(comp.returncode, 0, f"Host C compile failed:\n{comp.stderr}")
        run = subprocess.run([str(exe_file)], capture_output=True, text=True, check=False)
        self.assertEqual(run.returncode, 0, f"Host C ASan/UBSan run failed:\n{run.stderr}")
        for line in run.stdout.strip().splitlines():
            p_str, hex_val = line.split("=")
            p_num = int(p_str)
            self.assertEqual(
                int(hex_val, 16),
                _c_ip4_base_csum(0x10, 64, p_num, 0x64400102, 0xC633640A),
                f"C vs Python checksum mismatch for proto {p_num}",
            )

    def test_kernel_flowtable_sit_ipgre_offload_wiring_and_c_asan(self):
        """Verify end-to-end kernel flowtable admission & encap/decap wiring for IPIP, 6in4/6rd, GREv4, IPv6-inner FOU/GUE."""
        raw786 = PATCH786.read_text(encoding="utf-8")
        blocks = re.split(r"(?m)(?=^--- (?:a/|/dev/null))", raw786)
        sit_blk = next(b for b in blocks if "+++ b/net/ipv6/sit.c\n" in b)
        ft_blk = next(b for b in blocks if "+++ b/net/netfilter/nf_flow_table_offload.c\n" in b)

        # 1) Verify net/ipv6/sit.c FOU/GUE forward path plumbing on top of 285.
        for tok in (
            "READ_ONCE(tunnel->encap.type)",
            "READ_ONCE(tunnel->tun_hlen) != 0",
            "TUNNEL_ENCAP_FOU",
            "TUNNEL_ENCAP_GUE",
            "htonl((u32)IPPROTO_IPV6 << 16)",
            "path->tun.udp_encap_type = encap_type;",
            "path->tun.udp_sport = encap_type ? encap_sport : 0;",
            "path->tun.udp_dport = encap_type ? encap_dport : 0;",
            "path->tun.udp_hdr = udp_hdr;",
            "path->tun.udp_hdr_len = udp_hdr_len;",
        ):
            self.assertIn(tok, sit_blk)

        # Verify 285 ipip.c / ip_gre.c already provide the matching forward-path metadata.
        p285 = (ZTE_PATCHES / "285-net-tunnel-forward-path.patch").read_text(encoding="utf-8")
        self.assertIn("path->tun.inner_proto = IPPROTO_IPIP;", p285)
        self.assertIn("path->tun.inner_proto = IPPROTO_GRE;", p285)
        self.assertIn("path->tun.gre_flags = o_flags;", p285)
        self.assertIn("path->tun.in_gre_flags = i_flags;", p285)

        # 2) Extract flow_offload_fill_v4_tun & nf_flow_offload_v4_tun_supported directly from 786's added/context lines.
        def extract_patched_func(diff_blk: str, sig: str) -> str:
            rebuilt = []
            for ln in diff_blk.splitlines():
                if ln.startswith(("+++", "---", "@@")):
                    continue
                if ln.startswith("+") or ln.startswith(" "):
                    rebuilt.append(ln[1:])
            text = "\n".join(rebuilt)
            start = text.index(sig)
            end = text.index("\n}\n", start) + 3
            return text[start:end]

        fill_fn = extract_patched_func(ft_blk, "static int flow_offload_fill_v4_tun(")
        supp_fn = extract_patched_func(ft_blk, "static bool nf_flow_offload_v4_tun_supported(")
        self.assertIn("IPPROTO_GRE", fill_fn)
        self.assertIn("ETH_P_IPV6", fill_fn)
        self.assertIn("ETH_P_IP", fill_fn)
        self.assertIn("TUNNEL_ENCAP_NONE", supp_fn)

        # 3) Compile & execute extracted kernel flowtable admission/encap/decap helpers under ASan/UBSan!
        cc = shutil.which("cc") or shutil.which("clang") or shutil.which("gcc")
        if cc:
            c_harness = f"""
#include <assert.h>
#include <errno.h>
#include <stdbool.h>
#include <stdint.h>
#include <string.h>

typedef uint8_t u8;
typedef uint16_t u16;
typedef uint32_t u32;
typedef uint64_t u64;
typedef uint16_t __be16;
typedef uint32_t __be32;
typedef uint64_t __be64;

#define NFPROTO_IPV4 2
#define NFPROTO_IPV6 10
#define IPPROTO_IPIP 4
#define IPPROTO_IPV6 41
#define IPPROTO_GRE 47
#define ETH_P_IP 0x0800
#define ETH_P_IPV6 0x86DD
#define TUNNEL_ENCAP_NONE 0
#define TUNNEL_ENCAP_FOU 1
#define TUNNEL_ENCAP_GUE 2
#define GRE_KEY 0x2000
#define GRE_CSUM 0x8000
#define GRE_SEQ 0x1000

static inline u32 be32_to_cpu(__be32 v) {{ return __builtin_bswap32(v); }}
static inline __be32 htonl(u32 v) {{ return __builtin_bswap32(v); }}
static inline __be16 htons(u16 v) {{ return __builtin_bswap16(v); }}
static inline __be64 cpu_to_be64(u64 v) {{ return __builtin_bswap64(v); }}
static inline u64 be64_to_cpu(__be64 v) {{ return __builtin_bswap64(v); }}

struct ip_tunnel_info {{
    struct {{
        __be64 tun_id;
        union {{
            struct {{ __be32 src, dst; }} ipv4;
        }} u;
        __be16 tp_src, tp_dst;
    }} key;
    struct {{
        u16 type;
        __be16 sport, dport;
    }} encap;
}};

{fill_fn}

{supp_fn}

int main(void) {{
    struct ip_tunnel_info ti;
    __be32 sip = htonl(0x64400102U), dip = htonl(0xC633640AU);
    __be16 sp = htons(51820), dp = htons(443);

    /* 1. IPIP (4in4) */
    assert(nf_flow_offload_v4_tun_supported(NFPROTO_IPV4, NFPROTO_IPV4, IPPROTO_IPIP, 0, 0, TUNNEL_ENCAP_NONE, 0, 0, 0));
    memset(&ti, 0, sizeof(ti));
    assert(flow_offload_fill_v4_tun(&ti, NFPROTO_IPV4, IPPROTO_IPIP, sip, dip, 0, 0, TUNNEL_ENCAP_NONE, 0, 0, 0, 0) == 0);
    assert(ti.encap.type == TUNNEL_ENCAP_NONE && ti.key.tun_id == 0 && ti.key.u.ipv4.src == sip && ti.key.u.ipv4.dst == dip);

    /* 2. 6in4 / 6rd (SIT) */
    assert(nf_flow_offload_v4_tun_supported(NFPROTO_IPV6, NFPROTO_IPV4, IPPROTO_IPV6, 0, 0, TUNNEL_ENCAP_NONE, 0, 0, 0));
    memset(&ti, 0, sizeof(ti));
    assert(flow_offload_fill_v4_tun(&ti, NFPROTO_IPV6, IPPROTO_IPV6, sip, dip, 0, 0, TUNNEL_ENCAP_NONE, 0, 0, 0, 0) == 0);
    assert(ti.encap.type == TUNNEL_ENCAP_NONE && ti.key.tun_id == 0);

    /* 3a. Stateless GREv4 (inner IPv4) */
    assert(nf_flow_offload_v4_tun_supported(NFPROTO_IPV4, NFPROTO_IPV4, IPPROTO_GRE, 0, 0, TUNNEL_ENCAP_NONE, 0, 0, 0));
    memset(&ti, 0, sizeof(ti));
    assert(flow_offload_fill_v4_tun(&ti, NFPROTO_IPV4, IPPROTO_GRE, sip, dip, 0, 0, TUNNEL_ENCAP_NONE, 0, 0, 0, 0) == 0);
    assert(ti.encap.type == TUNNEL_ENCAP_NONE && be64_to_cpu(ti.key.tun_id) == ETH_P_IP);

    /* 3b. Stateless GREv4 (inner IPv6) */
    assert(nf_flow_offload_v4_tun_supported(NFPROTO_IPV6, NFPROTO_IPV4, IPPROTO_GRE, 0, 0, TUNNEL_ENCAP_NONE, 0, 0, 0));
    memset(&ti, 0, sizeof(ti));
    assert(flow_offload_fill_v4_tun(&ti, NFPROTO_IPV6, IPPROTO_GRE, sip, dip, 0, 0, TUNNEL_ENCAP_NONE, 0, 0, 0, 0) == 0);
    assert(ti.encap.type == TUNNEL_ENCAP_NONE && be64_to_cpu(ti.key.tun_id) == ETH_P_IPV6);

    /* 4a. IPv4-inner FOU (28B) & GUE (32B) */
    assert(nf_flow_offload_v4_tun_supported(NFPROTO_IPV4, NFPROTO_IPV4, IPPROTO_IPIP, 0, 0, TUNNEL_ENCAP_FOU, 0, sp, dp));
    assert(nf_flow_offload_v4_tun_supported(NFPROTO_IPV4, NFPROTO_IPV4, IPPROTO_IPIP, 0, 0, TUNNEL_ENCAP_GUE, 4, sp, dp));
    memset(&ti, 0, sizeof(ti));
    assert(flow_offload_fill_v4_tun(&ti, NFPROTO_IPV4, IPPROTO_IPIP, sip, dip, 0, 0, TUNNEL_ENCAP_GUE, 4, sp, dp, htonl((u32)IPPROTO_IPIP << 16)) == 0);
    assert(ti.encap.type == TUNNEL_ENCAP_GUE && be64_to_cpu(ti.key.tun_id) == ((u64)IPPROTO_IPIP << 16));

    /* 4b. IPv6-inner FOU (28B) & GUE (32B) */
    assert(nf_flow_offload_v4_tun_supported(NFPROTO_IPV6, NFPROTO_IPV4, IPPROTO_IPV6, 0, 0, TUNNEL_ENCAP_FOU, 0, sp, dp));
    memset(&ti, 0, sizeof(ti));
    assert(flow_offload_fill_v4_tun(&ti, NFPROTO_IPV6, IPPROTO_IPV6, sip, dip, 0, 0, TUNNEL_ENCAP_FOU, 0, sp, dp, 0) == 0);
    assert(ti.encap.type == TUNNEL_ENCAP_FOU && ti.key.tun_id == 0 && ti.encap.sport == sp && ti.encap.dport == dp);
    assert(nf_flow_offload_v4_tun_supported(NFPROTO_IPV6, NFPROTO_IPV4, IPPROTO_IPV6, 0, 0, TUNNEL_ENCAP_GUE, 4, sp, dp));
    memset(&ti, 0, sizeof(ti));
    assert(flow_offload_fill_v4_tun(&ti, NFPROTO_IPV6, IPPROTO_IPV6, sip, dip, 0, 0, TUNNEL_ENCAP_GUE, 4, sp, dp, htonl((u32)IPPROTO_IPV6 << 16)) == 0);
    assert(ti.encap.type == TUNNEL_ENCAP_GUE && be64_to_cpu(ti.key.tun_id) == ((u64)IPPROTO_IPV6 << 16));

    /* Negative rejections: keyed/csum/seq GRE, GREv6, IP6IP6, family mismatches, bad UDP ports/len */
    assert(!nf_flow_offload_v4_tun_supported(NFPROTO_IPV4, NFPROTO_IPV4, IPPROTO_GRE, htons(GRE_KEY), htonl(0x11223344U), TUNNEL_ENCAP_NONE, 0, 0, 0));
    assert(!nf_flow_offload_v4_tun_supported(NFPROTO_IPV6, NFPROTO_IPV4, IPPROTO_GRE, htons(GRE_KEY), 0, TUNNEL_ENCAP_NONE, 0, 0, 0));
    assert(!nf_flow_offload_v4_tun_supported(NFPROTO_IPV4, NFPROTO_IPV4, IPPROTO_GRE, 0, htonl(1), TUNNEL_ENCAP_NONE, 0, 0, 0));
    assert(!nf_flow_offload_v4_tun_supported(NFPROTO_IPV4, NFPROTO_IPV4, IPPROTO_GRE, htons(GRE_CSUM), 0, TUNNEL_ENCAP_NONE, 0, 0, 0));
    assert(!nf_flow_offload_v4_tun_supported(NFPROTO_IPV4, NFPROTO_IPV4, IPPROTO_GRE, htons(GRE_SEQ), 0, TUNNEL_ENCAP_NONE, 0, 0, 0));
    assert(flow_offload_fill_v4_tun(&ti, NFPROTO_IPV4, IPPROTO_GRE, sip, dip, htons(GRE_KEY), htonl(1), TUNNEL_ENCAP_NONE, 0, 0, 0, 0) == -EOPNOTSUPP);
    assert(!nf_flow_offload_v4_tun_supported(NFPROTO_IPV4, NFPROTO_IPV6, IPPROTO_GRE, 0, 0, TUNNEL_ENCAP_NONE, 0, 0, 0));
    assert(!nf_flow_offload_v4_tun_supported(NFPROTO_IPV6, NFPROTO_IPV6, IPPROTO_IPV6, 0, 0, TUNNEL_ENCAP_NONE, 0, 0, 0));
    assert(!nf_flow_offload_v4_tun_supported(NFPROTO_IPV6, NFPROTO_IPV4, IPPROTO_IPIP, 0, 0, TUNNEL_ENCAP_NONE, 0, 0, 0));
    assert(!nf_flow_offload_v4_tun_supported(NFPROTO_IPV4, NFPROTO_IPV4, IPPROTO_IPV6, 0, 0, TUNNEL_ENCAP_NONE, 0, 0, 0));
    assert(!nf_flow_offload_v4_tun_supported(NFPROTO_IPV6, NFPROTO_IPV4, IPPROTO_IPV6, 0, 0, TUNNEL_ENCAP_FOU, 0, 0, dp));
    assert(!nf_flow_offload_v4_tun_supported(NFPROTO_IPV6, NFPROTO_IPV4, IPPROTO_IPV6, 0, 0, TUNNEL_ENCAP_GUE, 8, sp, dp));
    return 0;
}}
"""
            c_file = self.work / "s1b_ft_offload_test.c"
            exe_file = self.work / "s1b_ft_offload_test"
            c_file.write_text(c_harness, encoding="utf-8")
            comp = subprocess.run(
                [cc, "-Wall", "-Wextra", "-Werror", "-fsanitize=address,undefined", str(c_file), "-o", str(exe_file)],
                capture_output=True, text=True, check=False,
            )
            self.assertEqual(comp.returncode, 0, f"Flowtable C compile failed:\n{comp.stderr}")
            run = subprocess.run([str(exe_file)], capture_output=True, text=True, check=False)
            self.assertEqual(run.returncode, 0, f"Flowtable C ASan/UBSan failed:\n{run.stderr}")

        # 4) When Lima zwrt-build is running, verify full upstream linux-7.3.10 replay (0-fuzz/0-offset on 786/987/989)
        #    and real aarch64-gcc -Wall -Werror compilation of sit.c, ip_gre.c, ipip.c, nf_flow_table_offload.c & zx279133-offload.c!
        if not shutil.which("limactl"):
            return
        try:
            if __package__:
                from .lima_kbuild import LIMA_VM, lima_build
            else:
                from lima_kbuild import LIMA_VM, lima_build
            build = lima_build()
        except Exception:
            return

        import shlex
        compile_targets = [
            ("net/ipv4/ipip.c", "ipip"),
            ("net/ipv4/ip_gre.c", "ip_gre"),
            ("net/ipv6/sit.c", "sit"),
            ("net/netfilter/nf_flow_table_offload.c", "nf_flow_table"),
            ("drivers/net/ethernet/zte/zx279133-offload.c", "zx279133_fnoffload"),
        ]
        all_targets = {
            "include/linux/netdevice.h",
            "include/net/netfilter/nf_flow_table.h",
            "include/net/netns/flow_table.h",
            "include/net/flow_offload.h",
            *(rel for rel, _ in compile_targets),
        }
        patch_dirs = [
            ROOT / "target/linux/generic/backport-7.3",
            ROOT / "target/linux/generic/pending-7.3",
            ROOT / "target/linux/generic/hack-7.3",
            ZTE_PATCHES,
        ]
        for d in patch_dirs:
            if not d.is_dir():
                continue
            for p in sorted(d.glob("*.patch")):
                for m in re.finditer(rb"^\+\+\+ b/((?:drivers/net/ethernet/zte|include)/[^\t\n]+\.h)\b", p.read_bytes(), re.M):
                    all_targets.add(m.group(1).decode())

        with tempfile.TemporaryDirectory(prefix="s1b-lima-") as td:
            kwork = Path(td)
            for fdir in (ROOT / "target/linux/zte/files", ROOT / "target/linux/zte/files-7.3"):
                if fdir.is_dir():
                    for sub in ("drivers/net/ethernet/zte", "include"):
                        src_sub = fdir / sub
                        if src_sub.is_dir():
                            shutil.copytree(src_sub, kwork / sub, dirs_exist_ok=True)
                            for fp in (kwork / sub).rglob("*"):
                                if fp.is_file():
                                    all_targets.add(str(fp.relative_to(kwork)))
            fetch_py = (
                "import io, sys, tarfile\n"
                f"targets = {sorted(all_targets)!r}\n"
                f'prefix = "linux-{build.version}/"\n'
                'want = {prefix + t: t for t in targets}\n'
                "out = io.BytesIO()\n"
                f'with tarfile.open({build.tarball!r}, "r:xz") as src, tarfile.open(fileobj=out, mode="w") as dst:\n'
                "    for m in src:\n"
                "        if m.name in want:\n"
                "            data = src.extractfile(m).read()\n"
                "            info = tarfile.TarInfo(want[m.name])\n"
                "            info.size = len(data)\n"
                "            dst.addfile(info, io.BytesIO(data))\n"
                "sys.stdout.buffer.write(out.getvalue())\n"
            )
            r = subprocess.run(["limactl", "shell", LIMA_VM, "python3", "-c", fetch_py], capture_output=True, check=False)
            self.assertEqual(r.returncode, 0, r.stderr.decode(errors="replace"))
            subprocess.run(["tar", "-xf", "-"], cwd=kwork, input=r.stdout, check=True)

            strict_k = {
                "786-net-zx279133-ppu-zoneg-6in4-ipip-gre-v6fou.patch",
                "987-netfilter-flowtable-backoff-and-stats-fix.patch",
                "989-netfilter-flowtable-single-stats-wq.patch",
            }
            for d in patch_dirs:
                if not d.is_dir():
                    continue
                for p in sorted(d.glob("*.patch")):
                    pblks = re.split(rb"(?m)(?=^--- (?:a/|/dev/null))", p.read_bytes())
                    sel = []
                    for blk in pblks:
                        m = re.search(rb"^\+\+\+ b/([^\t\n]+)", blk, re.M)
                        if not m or m.group(1).decode() not in all_targets:
                            continue
                        (kwork / m.group(1).decode()).parent.mkdir(parents=True, exist_ok=True)
                        sel.append(re.split(rb"(?m)^diff --git ", blk, maxsplit=1)[0])
                    if not sel:
                        continue
                    if p.name in strict_k:
                        dry = subprocess.run(
                            ["patch", "--dry-run", "-p1", "-f", "-F0", "--verbose"],
                            cwd=kwork, input=b"".join(sel), capture_output=True, check=False,
                        )
                        out = (dry.stdout + dry.stderr).decode(errors="replace")
                        self.assertEqual(dry.returncode, 0, f"{p.name} dry-run failed:\n{out}")
                        self.assertIsNone(re.search(r"offset|fuzz", out, re.I), f"{p.name} fuzz/offset:\n{out}")
                    for blk in sel:
                        pr = subprocess.run(["patch", "-p1", "-f", "-F0"], cwd=kwork, input=blk, capture_output=True, check=False)
                        self.assertEqual(pr.returncode, 0, f"{p.name} apply failed: {pr.stdout.decode(errors='replace')}")

            tar_data = subprocess.run(["tar", "-cf", "-", "-C", str(kwork), "."], capture_output=True, check=True).stdout
            remote_script = f"""
set -euo pipefail
export STAGING_DIR={shlex.quote(build.staging)}
TMPD=$(mktemp -d /tmp/s1b-ut-ktest.XXXXXX)
trap 'rm -rf "$TMPD"' EXIT
tar -xf - -C "$TMPD"
cd {shlex.quote(build.kernel)}
python3 - "$TMPD" {shlex.quote(build.gcc)} <<'PYEOF'
import shlex, subprocess, sys
from pathlib import Path
tmpd, gcc = Path(sys.argv[1]), sys.argv[2]
raw_cmd = Path("drivers/net/.tun.o.cmd").read_text().splitlines()[0]
toks = shlex.split(raw_cmd[len("savedcmd_drivers/net/tun.o := "):])
base_args = [
    gcc, f"-I{{tmpd}}/include", f"-I{{tmpd}}/include/uapi", f"-I{{tmpd}}/drivers/net/ethernet/zte",
    "-DCONFIG_NET_FOU=1", "-DCONFIG_NET_FOU_IP_TUNNELS=1", "-DCONFIG_IPV6_SIT=1",
    "-DCONFIG_IPV6_SIT_6RD=1", "-DCONFIG_NET_IPGRE=1", "-DCONFIG_CFG80211_HEADERS=1",
]
i = 1
while i < len(toks):
    t = toks[i]
    if t == "-c": i += 1; continue
    if t == "-o": i += 2; continue
    if t.startswith(("-Wp,-MMD,", "-DKBUILD_", "-D__KBUILD_")) or t == "-DMODULE": i += 1; continue
    if t.startswith("-Idrivers/net") or t.endswith("/drivers/net") or t.endswith("/tun.c"): i += 1; continue
    base_args.append(t); i += 1
for rel, mod in {compile_targets!r}:
    src, obj = tmpd / rel, tmpd / (Path(rel).stem + ".o")
    subprocess.run(base_args + [
        f"-I{{tmpd}}/{{Path(rel).parent}}", "-Wall", "-Werror",
        f'-DKBUILD_BASENAME="{{Path(rel).stem}}"', f'-DKBUILD_MODNAME="{{mod}}"',
        f'-DKBUILD_MODFILE="{{rel[:-2]}}"', f"-D__KBUILD_MODNAME={{mod}}",
        "-c", "-o", str(obj), str(src),
    ], check=True)
    print(f"OK {{rel}}")
PYEOF
"""
            cr = subprocess.run(["limactl", "shell", LIMA_VM, "bash", "-lc", remote_script], input=tar_data, capture_output=True, check=False)
            self.assertEqual(cr.returncode, 0, f"Lima aarch64 compile failed:\n{cr.stdout.decode(errors='replace')}\n{cr.stderr.decode(errors='replace')}")
            for rel, _ in compile_targets:
                self.assertIn(f"OK {rel}".encode(), cr.stdout)


if __name__ == "__main__":
    unittest.main()
