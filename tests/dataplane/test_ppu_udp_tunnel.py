#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Verify PPU FOU/GUE UDP-over-IPv4 hardware tunnel offload (285/319/773), microcode, and Lima aarch64 compile."""
from pathlib import Path
import os
import random
import re
import shlex
import shutil
import struct
import subprocess
import sys
import tempfile
import unittest

sys.dont_write_bytecode = True

if __package__:
    from .lima_kbuild import LIMA_VM, lima_build
else:
    from lima_kbuild import LIMA_VM, lima_build

ROOT = Path(__file__).resolve().parents[2]
ZTE_PATCHES = ROOT / "target/linux/zte/patches-7.3"
ZTE_CONFIG = ROOT / "target/linux/zte/zx279133/config-7.3"
GENERIC_PATCH_DIRS = [
    ROOT / "target/linux/generic/backport-7.3",
    ROOT / "target/linux/generic/pending-7.3",
    ROOT / "target/linux/generic/hack-7.3",
]

NPISA_CANDIDATES = [
    *(
        [Path(os.environ["NPISA_DIR"])]
        if os.environ.get("NPISA_DIR")
        else []
    ),
    ROOT.parent / "G100-shared/artifacts/public-source/zx279133-ponwrt-build/npu-mcode",
    ROOT.parent.parent / "_archive/G100-shared/artifacts/public-source/zx279133-ponwrt-build/npu-mcode",
]

ZFP_UDP_TUN_PC = 5748
ZFP_UDP_TUN_WORDS = 160
ZFP_UDP_TUN_PARSE_PC = 5834
ZFP_UDP_TUN_MISS_PC = 5891
ZFP_GOLDEN_RESERVE_PC = 5908
ZFP_CBR_TARGET_LIMIT = 8192

PATCH773_TARGETS = {
    "include/linux/zte_nppt_offload.h",
    "drivers/net/ethernet/zte/zx279133.h",
    "drivers/net/ethernet/zte/zx279133-main.c",
    "drivers/net/ethernet/zte/zx279133-np.c",
    "drivers/net/ethernet/zte/zx279133-offload-api.c",
    "drivers/net/ethernet/zte/zx279133-shared-stats.h",
    "drivers/net/ethernet/zte/zx279133-offload.c",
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


def _c_ip4_base_csum(tos: int, ttl: int, sip: int, dip: int) -> int:
    """Exact mirror of zx279133_udp_tun_ip4_base_csum() in zx279133-np.c."""
    s = (
        (0x4500 | (tos & 0xFF))
        + (((ttl & 0xFF) << 8) | 17)
        + ((sip >> 16) & 0xFFFF)
        + (sip & 0xFFFF)
        + ((dip >> 16) & 0xFFFF)
        + (dip & 0xFFFF)
    )
    while s >> 16:
        s = (s & 0xFFFF) + (s >> 16)
    return (~s) & 0xFFFF


def _replay_zte_files(work: Path, targets: set[str]) -> None:
    """Replay all target/linux/zte/patches-7.3/*.patch on targets with -F0 and verify zero offset on 773."""
    for rel in targets:
        (work / rel).parent.mkdir(parents=True, exist_ok=True)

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
        if patch_path.name == "773-net-zx279133-ppu-udp-tunnel.patch":
            dry = subprocess.run(
                ["patch", "--dry-run", "-p1", "-f", "-F0"],
                cwd=work,
                input=b"".join(sel),
                capture_output=True,
                check=False,
            )
            if (
                dry.returncode != 0
                or b"fuzz" in dry.stdout.lower()
                or b"offset" in dry.stdout.lower()
            ):
                raise AssertionError(
                    f"773 failed -F0 zero-offset dry-run:\n"
                    f"stdout={dry.stdout.decode(errors='replace')}\n"
                    f"stderr={dry.stderr.decode(errors='replace')}"
                )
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


def _extract_prog_words(np_src: str) -> list[int]:
    m = re.search(
        r"static const u64 zx279133_zfp_udp_tun_prog\[ZFP_UDP_TUN_WORDS\]\s*=\s*\{(.*?)\};",
        np_src,
        re.S,
    )
    if not m:
        raise AssertionError("zx279133_zfp_udp_tun_prog not found in zx279133-np.c")
    return [int(tok, 16) for tok in re.findall(r"0x([0-9a-fA-F]+)ULL", m.group(1))]


def _run_ppu_sim(npisa, words: list[int], entry_pc: int, stop_pcs: set[int], regs: list[int], pkt_buf: bytes, sdt_mem: dict):
    regs = list(regs)
    buf = bytearray(pkt_buf)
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
        return (regs[6] & 0xFF) if b == 1 else ((regs[6] >> 16) & 0xFF)

    while pc not in stop_pcs:
        steps += 1
        if steps >= 500:
            raise AssertionError(f"PPU simulation exceeded 500 cycles at PC {pc}")
        idx = pc - ZFP_UDP_TUN_PC
        if not (0 <= idx < len(words)):
            raise AssertionError(f"PC {pc} escaped ZFP_UDP_TUN range without hitting stop_pcs {stop_pcs}")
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
                setb(d["dst"] // 32, d["dst"] % 32, d["width"], getb(d["src"] // 32, d["src"] % 32, d["width"]), d["x"])
            pc += 1
        elif fmt is npisa.Movi:
            if eval_cond(d["cond"]):
                setb(d["dst"] // 32, d["dst"] % 32, d["width"], d["imm"], d["x"])
            pc += 1
        elif fmt is npisa.Clr:
            setb(d["dst"] // 32, d["dst"] % 32, d["width"], 0, 0)
            pc += 1
        elif fmt is npisa.Add:
            setb(d["dst"] // 32, d["dst"] % 32, d["width"], getb(d["src"] // 32, d["src"] % 32, d["width"]) + getb(d["src2"] // 32, d["src2"] % 32, d["swidth"]))
            pc += 1
        elif fmt is npisa.Sub:
            setb(d["dst"] // 32, d["dst"] % 32, d["width"], getb(d["src"] // 32, d["src"] % 32, d["width"]) - getb(d["src2"] // 32, d["src2"] % 32, d["swidth"]))
            pc += 1
        elif fmt is npisa.Addi:
            setb(d["dst"] // 32, d["dst"] % 32, d["width"], getb(d["src"] // 32, d["src"] % 32, d["swidth"]) + d["imm"])
            pc += 1
        elif fmt is npisa.Subi:
            setb(d["dst"] // 32, d["dst"] % 32, d["width"], getb(d["src"] // 32, d["src"] % 32, d["swidth"]) - d["imm"])
            pc += 1
        elif fmt is npisa.Shri:
            setb(d["dst"] // 32, d["dst"] % 32, d["width"], getb(d["src"] // 32, d["src"] % 32, d["swidth"]) >> d["imm"])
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
            v2 = d["value"] if fmt is npisa.Bcmp else getb(d["src2"] // 32, d["src2"] % 32, d["width2"])
            op = npisa.CMP_OPS[(d["o"], d["mode"])]
            taken = {"eq": v1 == v2, "ne": v1 != v2, "lt": v1 < v2, "le": v1 <= v2, "gt": v1 > v2, "ge": v1 >= v2}[op]
            pc = d["target"] if taken else (pc + 1)
        elif fmt is npisa.Ld:
            if eval_cond(d["cond"]):
                pos = hbase(d["base"]) + d["off"]
                dr, db = divmod(d["d"], 4)
                setb(dr, db * 8, d["n"] * 8, int.from_bytes(buf[pos : pos + d["n"]], "big"), d["x"])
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
            regs[res], regs[res + 1], regs[res + 2], regs[res + 3] = row[3], row[2], row[1], row[0]
            pc += 1
        else:
            raise AssertionError(f"Unhandled PPU instruction @ PC {pc}: {fmt}")
    return pc, regs, bytes(buf)


class PpuUdpTunnelTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls._tmp = tempfile.TemporaryDirectory(prefix="ppu-udp-tun-")
        cls.addClassCleanup(cls._tmp.cleanup)
        cls.work = Path(cls._tmp.name)
        _replay_zte_files(cls.work, PATCH773_TARGETS)
        cls.hdr_src = (cls.work / "drivers/net/ethernet/zte/zx279133.h").read_text(encoding="utf-8")
        cls.main_src = (cls.work / "drivers/net/ethernet/zte/zx279133-main.c").read_text(encoding="utf-8")
        cls.np_src = (cls.work / "drivers/net/ethernet/zte/zx279133-np.c").read_text(encoding="utf-8")
        cls.off_api_src = (cls.work / "drivers/net/ethernet/zte/zx279133-offload-api.c").read_text(encoding="utf-8")
        cls.shared_stats_h = (cls.work / "drivers/net/ethernet/zte/zx279133-shared-stats.h").read_text(encoding="utf-8")
        cls.off_src = (cls.work / "drivers/net/ethernet/zte/zx279133-offload.c").read_text(encoding="utf-8")
        cls.nppt_h = (cls.work / "include/linux/zte_nppt_offload.h").read_text(encoding="utf-8")
        cls.prog_words = _extract_prog_words(cls.np_src)

    def test_config_and_patch_plumbing(self):
        cfg = ZTE_CONFIG.read_text(encoding="utf-8")
        self.assertIn("CONFIG_NET_FOU=y", cfg)
        self.assertIn("CONFIG_NET_FOU_IP_TUNNELS=y", cfg)
        self.assertIn("CONFIG_NET_UDP_TUNNEL=y", cfg)

        p285 = (ZTE_PATCHES / "285-net-tunnel-forward-path.patch").read_text(encoding="utf-8")
        for sym in ("udp_encap_type", "udp_hdr_len", "udp_sport", "udp_dport", "udp_hdr", "TUNNEL_ENCAP_FOU", "TUNNEL_ENCAP_GUE"):
            self.assertIn(sym, p285)

        p319 = (ZTE_PATCHES / "319-netfilter-flowtable-tunnel-offload.patch").read_text(encoding="utf-8")
        for sym in (
            "nf_flow_udp_tun_push",
            "TUNNEL_ENCAP_FOU",
            "TUNNEL_ENCAP_GUE",
            "FLOW_ACTION_TUNNEL_ENCAP",
            "FLOW_ACTION_TUNNEL_DECAP",
            "tun_ifidx",
            "case NETDEV_CHANGE:",
            "ARPHRD_TUNNEL",
            "ARPHRD_TUNNEL6",
            "ARPHRD_IPGRE",
        ):
            self.assertIn(sym, p319)

        # Verify Zone G slot constants and non-overlap.
        defs = {m.group(1): int(m.group(2)) for m in re.finditer(r"^#define\s+(ZFP_[A-Z0-9_]+)\s+(\d+)U?\b", self.hdr_src, re.M)}
        self.assertEqual(defs["ZFP_UDP_TUN_PC"], ZFP_UDP_TUN_PC)
        self.assertEqual(defs["ZFP_UDP_TUN_WORDS"], ZFP_UDP_TUN_WORDS)
        self.assertEqual(defs["ZFP_UDP_TUN_PARSE_PC"], ZFP_UDP_TUN_PARSE_PC)
        self.assertEqual(defs["ZFP_UDP_TUN_MISS_PC"], ZFP_UDP_TUN_MISS_PC)
        self.assertGreaterEqual(defs["ZFP_GOLDEN_RESERVE_PC"], ZFP_GOLDEN_RESERVE_PC)
        self.assertLess(defs["ZFP_GOLDEN_RESERVE_PC"], ZFP_CBR_TARGET_LIMIT)
        self.assertEqual(defs["ZFP_TNL_RSS_DISP_PC"] + defs["ZFP_TNL_RSS_DISP_WORDS"], ZFP_UDP_TUN_PC)
        self.assertEqual(ZFP_UDP_TUN_PC + ZFP_UDP_TUN_WORDS, ZFP_GOLDEN_RESERVE_PC)
        self.assertLess(ZFP_GOLDEN_RESERVE_PC, ZFP_CBR_TARGET_LIMIT)

        # Verify ABI, capability, sysfs, debugfs, decap-only byte stats, and tunnel-change invalidation.
        self.assertIn("ZTE_NPPT_CAP_TUN_UDP", self.nppt_h)
        self.assertIn("ZTE_NPPT_CAP_TUN_UDP", self.off_api_src)
        self.assertIn("zfp_udp_tun=%u udp_tun_peers=%u", self.main_src)
        self.assertIn("tun_udp %u", self.off_src)
        self.assertIn("udp_tun_stats encap_added=%llu decap_added=%llu flushes=%llu", self.off_src)
        self.assertIn("entry->tun_udp == ZX279133_WANID_UDP_TUN_DECAP", self.shared_stats_h)
        self.assertIn("if (entry->tun_udp == ZX279133_WANID_UDP_TUN_DECAP)", self.off_src)
        self.assertNotIn("if (entry->tun_udp)\n\t\tframe += entry->tun_udp_hlen;", self.off_src)
        self.assertIn("NETDEV_CHANGEADDR", self.off_src)
        self.assertIn("ARPHRD_TUNNEL", self.off_src)
        self.assertIn("ARPHRD_TUNNEL6", self.off_src)
        self.assertIn("if (tun_flush_all || overflow6)", self.off_src)
        # Ensure zx279133_offload_netdev_event does not race to resync stale tunnel flows into ZCAM.
        nd_start = self.off_src.index("static int zx279133_offload_netdev_event(")
        nd_end = self.off_src.index("static struct notifier_block zx279133_offload_netdev_nb", nd_start)
        self.assertNotIn("zx279133_ft_resync_work", self.off_src[nd_start:nd_end])
        self.assertIn("register_netdevice_notifier(&zx279133_offload_netdev_nb)", self.off_src)
        self.assertIn("unregister_netdevice_notifier(&zx279133_offload_netdev_nb)", self.off_src)

    def test_microcode_static_audit_and_npisa_roundtrip(self):
        self.assertEqual(len(self.prog_words), ZFP_UDP_TUN_WORDS)
        self.assertEqual(len(self.prog_words) % 4, 0)

        # Zero 0x533 opcodes anywhere in program or PC 638 hook.
        m_hook = re.search(r"#define\s+ZFP_UDP_TUN_PC638_HOOK\s+0x([0-9a-fA-F]+)ULL", self.np_src)
        self.assertIsNotNone(m_hook)
        hook_word = int(m_hook.group(1), 16)
        self.assertNotEqual((hook_word >> 52) & 0xFFF, 0x533)
        self.assertEqual((hook_word >> 15) & 0xFFFF, ZFP_UDP_TUN_PARSE_PC)

        for idx, w in enumerate(self.prog_words):
            pc = ZFP_UDP_TUN_PC + idx
            self.assertNotEqual((w >> 52) & 0xFFF, 0x533, f"Forbidden 0x533 opcode at PC {pc}")

        # Trailing words 153..159 are NOP padding (PC 5748..5900 active = 153 insns).
        self.assertTrue(all(w == 0 for w in self.prog_words[153:]))
        self.assertNotEqual(self.prog_words[152], 0)

        npisa = _load_npisa()
        if npisa is None:
            return

        self.assertEqual(npisa.hazards(self.prog_words, ZFP_UDP_TUN_PC), [])

        allowed_ext_targets = {807, 1552, 5308}
        decoded = []
        for idx, w in enumerate(self.prog_words):
            pc = ZFP_UDP_TUN_PC + idx
            fmt, fields = npisa.decode(w, pc)
            decoded.append((pc, w, fmt, fields))

            # Lossless round-trip encode check.
            if w != 0:
                self.assertEqual(fmt.encode(fields), w, f"npisa encode mismatch at PC {pc}")

            # Verify every CBR/branch target is valid and < 8192.
            if "target" in fields:
                tgt = fields["target"]
                self.assertLess(tgt, ZFP_CBR_TARGET_LIMIT, f"Branch target {tgt} >= 8192 at PC {pc}")
                self.assertTrue(
                    (ZFP_UDP_TUN_PC <= tgt < ZFP_UDP_TUN_PC + ZFP_UDP_TUN_WORDS) or tgt in allowed_ext_targets,
                    f"Unexpected branch target {tgt} at PC {pc}",
                )

        # Verify zero 1-cycle whole-register RAW hazards across consecutive instructions.
        prev_dst_reg = None
        for pc, w, fmt, fields in decoded:
            if w == 0 or fmt in (npisa.Br, npisa.Bcmp, npisa.Bcmpr, npisa.Loop):
                prev_dst_reg = None
                continue
            read_regs = set()
            for key in ("src", "src2", "old", "new"):
                if key in fields:
                    read_regs.add(fields[key] // 32)
            if fmt is npisa.St:
                sr = fields["a"] // 4
                read_regs.add(sr)
                if fields["n"] == 8:
                    read_regs.add(sr - 1)
            if fmt in (npisa.Ld, npisa.St, npisa.Sti, npisa.Cp):
                read_regs.add(6)
            if prev_dst_reg is not None and prev_dst_reg in read_regs:
                # Allow distinct disjoint bitfield writes/reads inside same 32-bit register?
                # Our program has ZERO strict whole-register RAW hazards, and let's verify
                # bit-overlap precisely:
                prev_pc, prev_w, prev_fmt, prev_f = decoded[pc - ZFP_UDP_TUN_PC - 1]
                wmask = 0
                if prev_fmt in (npisa.Mov, npisa.Movi, npisa.Clr, npisa.Add, npisa.Sub, npisa.Addi, npisa.Subi, npisa.Shri):
                    if prev_f.get("x"):
                        wmask = 0xFFFFFFFF
                    else:
                        lo = prev_f["dst"] % 32
                        wmask = ((1 << prev_f["width"]) - 1) << lo
                elif prev_fmt is npisa.Ld:
                    if prev_f.get("x"):
                        wmask = 0xFFFFFFFF
                    else:
                        lo = (prev_f["d"] % 4) * 8
                        wmask = ((1 << (prev_f["n"] * 8)) - 1) << lo
                elif prev_fmt is npisa.Csum:
                    lo = prev_f["dst"] % 32
                    wmask = 0xFFFF << lo

                rmask = 0
                for key, wkey in (("src", "width"), ("src2", "swidth"), ("old", None), ("new", None)):
                    if key in fields and fields[key] // 32 == prev_dst_reg:
                        lo = fields[key] % 32
                        wid = 16 if wkey is None else fields.get(wkey, fields.get("width", 32))
                        rmask |= ((1 << wid) - 1) << lo
                if fmt is npisa.St:
                    sr = fields["a"] // 4
                    if sr == prev_dst_reg or (fields["n"] == 8 and sr - 1 == prev_dst_reg):
                        rmask |= 0xFFFFFFFF
                if fmt in (npisa.Ld, npisa.St, npisa.Sti, npisa.Cp) and prev_dst_reg == 6:
                    for bkey in ("base", "sbase"):
                        if bkey in fields:
                            rmask |= 0xFF if fields[bkey] == 1 else (0xFF << 16)

                self.assertEqual(
                    wmask & rmask,
                    0,
                    f"1-cycle RAW hazard on r{prev_dst_reg} between PC {prev_pc} (wmask={wmask:#x}) and PC {pc} (rmask={rmask:#x})",
                )

            if fmt in (npisa.Mov, npisa.Movi, npisa.Clr, npisa.Add, npisa.Sub, npisa.Addi, npisa.Subi, npisa.Shri, npisa.Csum):
                prev_dst_reg = fields["dst"] // 32 if fields["dst"] < 1024 else None
            elif fmt is npisa.Ld:
                prev_dst_reg = fields["d"] // 4
            else:
                prev_dst_reg = None

    def test_rfc1624_ipv4_header_checksum_exhaustive(self):
        rng = random.Random(20261228)
        edge_cases = [
            (0x00, 64, 0x00000000, 0x00000000, 48),
            (0xFF, 255, 0xFFFFFFFF, 0xFFFFFFFF, 1500),
            (0x10, 64, 0x64400102, 0xC633640A, 88),
            (0x00, 1, 0x0A000001, 0x0A000002, 65535),
            (0xB8, 64, 0xC0A80102, 0xCB00710A, 1472),
        ]
        for _ in range(2000):
            edge_cases.append(
                (
                    rng.randint(0, 255),
                    rng.randint(1, 255),
                    rng.randint(0, 0xFFFFFFFF),
                    rng.randint(0, 0xFFFFFFFF),
                    rng.randint(48, 1500),
                )
            )
        for tos, ttl, sip, dip, tot_len in edge_cases:
            base = _c_ip4_base_csum(tos, ttl, sip, dip)
            ppu_csum = _rfc1624(base, 0, tot_len)
            hdr = struct.pack("!HHHHBBHII", 0x4500 | tos, tot_len, 0, 0, ttl, 17, ppu_csum, sip, dip)
            self.assertEqual(_rfc1071(hdr), 0, f"Checksum verify failed for tos={tos} ttl={ttl} len={tot_len}")

    def test_ppu_packet_byte_simulation_fou_and_gue(self):
        npisa = _load_npisa()
        if npisa is None:
            self.skipTest("npisa.py not present in environment")

        home_ip, vps_ip = 0x64400102, 0xC633640A
        home_port, vps_port = 51820, 443
        eth_ipoe = bytes.fromhex("aabbccddeeff1122334455660800")
        eth_vlan = bytes.fromhex("aabbccddeeff112233445566810000640800")

        for mode_name, hlen, udp_extra, has_gue, gue_word in (
            ("FOU-28B", 28, 8, 0, 0),
            ("GUE-32B", 32, 12, 1, 0x00040000),
        ):
            base_csum = _c_ip4_base_csum(0x10, 64, home_ip, vps_ip)
            sdt = {
                # ENCAP WANID 2
                (0x2A, 2): [vps_ip, home_ip, (64 << 24) | (17 << 16) | base_csum, 0x4510 << 16],
                (0x29, 2): [has_gue, (udp_extra << 16) | hlen, gue_word, (home_port << 16) | vps_port],
                # DECAP WANID 18
                (0x29, 18): [0, 0, 0, hlen],
                # Multi-peer table: slot 16 (decoy peer, more=1) -> slot 17 (active peer, more=0)
                (0x2A, 16): [(1 << 31) | (1 << 30) | (28 << 8) | 1, 0, (9999 << 16) | 9998, 0xCB007199],
                (0x2A, 17): [(1 << 31) | (hlen << 8) | (has_gue << 1) | 1, gue_word, (vps_port << 16) | home_port, vps_ip],
            }

            for inner_proto, inner_label in ((6, "TCP"), (17, "UDP"), (1, "ICMP")):
                inner_payload = bytes((i * 7 + inner_proto) & 0xFF for i in range(40))
                inner_ip = struct.pack(
                    "!BBHHHBBHII", 0x45, 0, 60, 0x1234, 0x4000, 63, inner_proto, 0, 0x0A000002, 0x08080808
                ) + inner_payload

                # 1) ENCAP across IPoE (14B) and 802.1Q VLAN (18B)
                for l2_hdr in (eth_ipoe, eth_vlan):
                    pkt = bytearray(256)
                    pkt[0x80 : 0x80 + len(l2_hdr) + len(inner_ip)] = l2_hdr + inner_ip
                    regs = [0] * 64
                    regs[32] = 3 << 30
                    regs[38] = 2 << 24
                    regs[10] = 1 << 4
                    regs[18] = (len(l2_hdr) << 8) | (len(l2_hdr) + 20)
                    regs[20] = (0x80 << 16) | (len(l2_hdr) + len(inner_ip))
                    end_pc, r_out, b_out = _run_ppu_sim(npisa, self.prog_words, ZFP_UDP_TUN_PC, {5308}, regs, pkt, sdt)
                    self.assertEqual(end_pc, 5308)
                    pstart, plen = (r_out[20] >> 16) & 0xFF, r_out[20] & 0xFFFF
                    self.assertEqual(pstart, 0x80 - hlen)
                    self.assertEqual(plen, len(l2_hdr) + hlen + len(inner_ip))
                    wire = b_out[pstart : pstart + plen]
                    self.assertEqual(wire[: len(l2_hdr)], l2_hdr)
                    o_ip = wire[len(l2_hdr) : len(l2_hdr) + 20]
                    self.assertEqual(_rfc1071(o_ip), 0, f"{mode_name}/{inner_label} bad outer IPv4 csum")
                    self.assertEqual(
                        struct.unpack("!BBHHHBBHII", o_ip)[:7],
                        (0x45, 0x10, hlen + len(inner_ip), 0, 0, 64, 17),
                    )
                    self.assertEqual(struct.unpack("!II", o_ip[12:20]), (home_ip, vps_ip))
                    self.assertEqual(
                        struct.unpack("!HHHH", wire[len(l2_hdr) + 20 : len(l2_hdr) + 28]),
                        (home_port, vps_port, udp_extra + len(inner_ip), 0),
                    )
                    if has_gue:
                        self.assertEqual(struct.unpack("!I", wire[len(l2_hdr) + 28 : len(l2_hdr) + 32])[0], gue_word)
                    self.assertEqual(wire[len(l2_hdr) + hlen :], inner_ip)

                # 2) WAN INGRESS PARSE (26B VLAN+PPPoE, hits peer slot 17) + MISS RESTORE + DECAP
                l2_wan = (
                    bytes.fromhex("112233445566aabbccddeeff8100002a886411001234")
                    + struct.pack("!HH", hlen + len(inner_ip) + 2, 0x0021)
                )
                in_oip = struct.pack("!BBHHHBBHII", 0x45, 0x10, hlen + len(inner_ip), 0, 0, 64, 17, 0, vps_ip, home_ip)
                in_udp = struct.pack("!HHHH", vps_port, home_port, udp_extra + len(inner_ip), 0)
                in_frame = l2_wan + in_oip + in_udp + (struct.pack("!I", gue_word) if has_gue else b"") + inner_ip

                pkt2 = bytearray(256)
                pkt2[0x80 : 0x80 + len(in_frame)] = in_frame
                regs2 = [0] * 64
                regs2[1] = 639
                regs2[10] = (1 << 14) | (1 << 5) | (1 << 4) | (1 << 2)
                regs2[18] = (26 << 8) | 46
                regs2[20] = (0x80 << 16) | len(in_frame)

                end_pc, r_p, _ = _run_ppu_sim(npisa, self.prog_words, ZFP_UDP_TUN_PARSE_PC, {639}, regs2, pkt2, sdt)
                self.assertEqual(end_pc, 639)
                self.assertEqual((r_p[2] >> 31) & 1, 1)
                self.assertEqual((r_p[2] >> 8) & 0xFF, 26)
                self.assertEqual((r_p[18] >> 8) & 0xFF, 26 + hlen)
                self.assertEqual(r_p[18] & 0xFF, 26 + hlen + 20)
                self.assertEqual((r_p[10] >> 6) & 1, 1 if inner_proto == 6 else 0)
                self.assertEqual((r_p[10] >> 5) & 1, 1 if inner_proto == 17 else 0)

                # ZCAM-miss restore @ PC 5891 -> PC 1552 restores exact outer r10, r18[15:0], and r6 h5/h1.
                r_miss_in = list(r_p)
                # Simulate PC 642..643 having moved h5/h1 to the inner IPv4/L4 headers before ZCAM miss.
                r_miss_in[6] = ((0x80 + 26 + hlen) << 16) | (0x80 + 26 + hlen + 20)
                end_pc, r_m, _ = _run_ppu_sim(npisa, self.prog_words, ZFP_UDP_TUN_MISS_PC, {1552}, r_miss_in, pkt2, sdt)
                self.assertEqual(end_pc, 1552)
                self.assertEqual((r_m[18] >> 8) & 0xFF, 26)
                self.assertEqual(r_m[18] & 0xFF, 46)
                self.assertEqual((r_m[6] >> 16) & 0xFF, 0x80 + 26)
                self.assertEqual(r_m[6] & 0xFF, 0x80 + 46)
                self.assertEqual((r_m[10] >> 2) & 0x1F, (regs2[10] >> 2) & 0x1F)
                self.assertEqual((r_m[3] >> 16) & 0x1F, (regs2[10] >> 2) & 0x1F)

                # DECAP with PPPoE-pop (r32[27:26]==2) preserves 26B L2 + inner payload cleanly.
                r_dec = list(r_p)
                r_dec[32] = (3 << 30) | (1 << 29) | (2 << 26)
                r_dec[38] = 18 << 24
                end_pc, r_d, b_d = _run_ppu_sim(npisa, self.prog_words, ZFP_UDP_TUN_PC, {807}, r_dec, pkt2, sdt)
                self.assertEqual(end_pc, 807)
                ps2, pl2 = (r_d[20] >> 16) & 0xFF, r_d[20] & 0xFFFF
                self.assertEqual(ps2, 0x80 + hlen)
                self.assertEqual(pl2, 26 + len(inner_ip))
                self.assertEqual((r_d[18] >> 8) & 0xFF, 26)
                self.assertEqual(b_d[ps2 : ps2 + 26], l2_wan)
                self.assertEqual(b_d[ps2 + 26 : ps2 + pl2], inner_ip)

                # DECAP with PPPoE-keep (r32[27:26]==0) adjusts PPPoE length by -hlen and sets 0x0021.
                r_dec_keep = list(r_p)
                r_dec_keep[32] = (3 << 30) | (1 << 29)
                r_dec_keep[38] = 18 << 24
                end_pc, r_dk, b_dk = _run_ppu_sim(npisa, self.prog_words, ZFP_UDP_TUN_PC, {807}, r_dec_keep, pkt2, sdt)
                self.assertEqual(end_pc, 807)
                psk, plk = (r_dk[20] >> 16) & 0xFF, r_dk[20] & 0xFFFF
                self.assertEqual(struct.unpack("!HH", b_dk[psk + 22 : psk + 26]), (len(inner_ip) + 2, 0x0021))
                self.assertEqual(b_dk[psk + 26 : psk + plk], inner_ip)

            # 2b) 20B empty inner IPv4 packet (0B payload) ZCAM-miss restore must still point h5/h1 to outer IP/UDP.
            empty_inner = struct.pack("!BBHHHBBHII", 0x45, 0, 20, 0x55AA, 0, 64, 1, 0, 0x0A000002, 0x08080808)
            empty_oip = struct.pack("!BBHHHBBHII", 0x45, 0, hlen + 20, 0, 0, 64, 17, 0, vps_ip, home_ip)
            empty_udp = struct.pack("!HHHH", vps_port, home_port, udp_extra + 20, 0)
            empty_frame = eth_ipoe + empty_oip + empty_udp + (struct.pack("!I", gue_word) if has_gue else b"") + empty_inner
            pkt_e = bytearray(256)
            pkt_e[0x80 : 0x80 + len(empty_frame)] = empty_frame
            regs_e = [0] * 64
            regs_e[1] = 639
            regs_e[10] = (1 << 5) | (1 << 4) | (1 << 2)
            regs_e[18] = (14 << 8) | 34
            regs_e[20] = (0x80 << 16) | len(empty_frame)
            end_pc, r_ep, _ = _run_ppu_sim(npisa, self.prog_words, ZFP_UDP_TUN_PARSE_PC, {639}, regs_e, pkt_e, sdt)
            self.assertEqual(end_pc, 639)
            self.assertEqual((r_ep[2] >> 31) & 1, 1)
            r_ep[6] = ((0x80 + 14 + hlen) << 16) | (0x80 + 14 + hlen + 20)
            end_pc, r_em, _ = _run_ppu_sim(npisa, self.prog_words, ZFP_UDP_TUN_MISS_PC, {1552}, r_ep, pkt_e, sdt)
            self.assertEqual(end_pc, 1552)
            self.assertEqual((r_em[18] >> 8) & 0xFF, 14)
            self.assertEqual(r_em[18] & 0xFF, 34)
            self.assertEqual((r_em[6] >> 16) & 0xFF, 0x80 + 14)
            self.assertEqual(r_em[6] & 0xFF, 0x80 + 34)
            self.assertEqual((r_em[10] >> 2) & 0x1F, (regs_e[10] >> 2) & 0x1F)

            # Non-tunnel ZCAM miss (r2[31]==0) must leave r18/r6 untouched and still execute PC1551_ORIG.
            regs_nt = [0] * 64
            regs_nt[10] = (1 << 6) | (1 << 4) | (1 << 2)
            regs_nt[18] = (18 << 8) | 38
            regs_nt[6] = (0x92 << 16) | 0xA6
            end_pc, r_nt, _ = _run_ppu_sim(npisa, self.prog_words, ZFP_UDP_TUN_MISS_PC, {1552}, regs_nt, pkt_e, sdt)
            self.assertEqual(end_pc, 1552)
            self.assertEqual(r_nt[18], regs_nt[18])
            self.assertEqual(r_nt[6], regs_nt[6])
            self.assertEqual((r_nt[3] >> 16) & 0x1F, (regs_nt[10] >> 2) & 0x1F)

            # 3) Negative PARSE guards: keepalive short packet, bad SIP, bad dport, bad sport, frag, bad GUE.
            good_inner = struct.pack("!BBHHHBBHII", 0x45, 0, 40, 1, 0, 64, 6, 0, 0x0A000002, 0x08080808) + b"\x00" * 20
            good_oip = struct.pack("!BBHHHBBHII", 0x45, 0, hlen + len(good_inner), 0, 0, 64, 17, 0, vps_ip, home_ip)
            good_udp = struct.pack("!HHHH", vps_port, home_port, udp_extra + len(good_inner), 0)
            bad_cases = [
                ("short_keepalive", eth_ipoe + good_oip + struct.pack("!HHHH", vps_port, home_port, 20, 0) + b"KEEPALIVE123"),
                ("bad_sip", eth_ipoe + struct.pack("!BBHHHBBHII", 0x45, 0, hlen + 40, 0, 0, 64, 17, 0, 0x01020304, home_ip) + good_udp + (struct.pack("!I", gue_word) if has_gue else b"") + good_inner),
                ("bad_dport", eth_ipoe + good_oip + struct.pack("!HHHH", vps_port, home_port + 1, udp_extra + 40, 0) + (struct.pack("!I", gue_word) if has_gue else b"") + good_inner),
                ("bad_sport", eth_ipoe + good_oip + struct.pack("!HHHH", vps_port + 1, home_port, udp_extra + 40, 0) + (struct.pack("!I", gue_word) if has_gue else b"") + good_inner),
                ("outer_frag", eth_ipoe + struct.pack("!BBHHHBBHII", 0x45, 0, hlen + 40, 0, 0x2000, 64, 17, 0, vps_ip, home_ip) + good_udp + (struct.pack("!I", gue_word) if has_gue else b"") + good_inner),
                ("outer_ihl6", eth_ipoe + struct.pack("!BBHHHBBHII", 0x46, 0, hlen + 40, 0, 0, 64, 17, 0, vps_ip, home_ip) + good_udp + (struct.pack("!I", gue_word) if has_gue else b"") + good_inner),
            ]
            if has_gue:
                bad_cases.append(
                    ("bad_gue_hdr", eth_ipoe + good_oip + good_udp + struct.pack("!I", 0x00290000) + good_inner)
                )
            for label, frame in bad_cases:
                pkt_b = bytearray(256)
                pkt_b[0x80 : 0x80 + len(frame)] = frame
                regs_b = [0] * 64
                regs_b[1] = 639
                regs_b[10] = (1 << 5) | (1 << 4) | (1 << 2)
                regs_b[18] = (14 << 8) | 34
                regs_b[20] = (0x80 << 16) | len(frame)
                end_pc, r_b, _ = _run_ppu_sim(npisa, self.prog_words, ZFP_UDP_TUN_PARSE_PC, {639}, regs_b, pkt_b, sdt)
                self.assertEqual(end_pc, 639, f"{mode_name}/{label}")
                self.assertEqual((r_b[2] >> 31) & 1, 0, f"{mode_name}/{label} falsely matched")
                self.assertEqual((r_b[18] >> 8) & 0xFF, 14, f"{mode_name}/{label} mutated r18")

    def test_lima_aarch64_kernel_compile_all_10_objects(self):
        if not shutil.which("limactl"):
            self.skipTest("limactl not installed")
        try:
            build = lima_build()
        except RuntimeError as e:
            self.skipTest(str(e))

        compile_targets = [
            ("net/ipv4/ipip.c", "ipip"),
            ("net/netfilter/nf_flow_table_core.c", "nf_flow_table"),
            ("net/netfilter/nf_flow_table_path.c", "nf_flow_table"),
            ("net/netfilter/nf_flow_table_ip.c", "nf_flow_table"),
            ("net/netfilter/nf_flow_table_offload.c", "nf_flow_table"),
            ("net/netfilter/nft_flow_offload.c", "nft_flow_offload"),
            ("drivers/net/ethernet/zte/zx279133-main.c", "zx279133_eth"),
            ("drivers/net/ethernet/zte/zx279133-np.c", "zx279133_eth"),
            ("drivers/net/ethernet/zte/zx279133-offload-api.c", "zx279133_eth"),
            ("drivers/net/ethernet/zte/zx279133-offload.c", "zx279133_fnoffload"),
        ]
        all_targets = {
            "include/linux/netdevice.h",
            "include/net/netfilter/nf_flow_table.h",
            "include/net/flow_offload.h",
            *(rel for rel, _ in compile_targets),
        }
        patch_dirs = GENERIC_PATCH_DIRS + [ZTE_PATCHES]
        for d in patch_dirs:
            if not d.is_dir():
                continue
            for p in sorted(d.glob("*.patch")):
                for m in re.finditer(rb"^\+\+\+ b/((?:drivers/net/ethernet/zte|include)/[^\t\n]+\.h)\b", p.read_bytes(), re.M):
                    all_targets.add(m.group(1).decode())

        with tempfile.TemporaryDirectory(prefix="ppu-udp-kcompile-") as td:
            work = Path(td)
            for fdir in (ROOT / "target/linux/zte/files", ROOT / "target/linux/zte/files-7.3"):
                if fdir.is_dir():
                    for sub in ("drivers/net/ethernet/zte", "include"):
                        src_sub = fdir / sub
                        if src_sub.is_dir():
                            shutil.copytree(src_sub, work / sub, dirs_exist_ok=True)
                            for fp in (work / sub).rglob("*"):
                                if fp.is_file():
                                    all_targets.add(str(fp.relative_to(work)))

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
            subprocess.run(["tar", "-xf", "-"], cwd=work, input=r.stdout, check=True)

            # Full -F0 zero-fuzz apply across generic/{backport,pending,hack}-7.3 + zte/patches-7.3
            for d in patch_dirs:
                if not d.is_dir():
                    continue
                for p in sorted(d.glob("*.patch")):
                    blocks = re.split(rb"(?m)(?=^--- (?:a/|/dev/null))", p.read_bytes())
                    for blk in blocks:
                        m = re.search(rb"^\+\+\+ b/([^\t\n]+)", blk, re.M)
                        if not m or m.group(1).decode() not in all_targets:
                            continue
                        (work / m.group(1).decode()).parent.mkdir(parents=True, exist_ok=True)
                        pr = subprocess.run(["patch", "-p1", "-f", "-F0"], cwd=work, input=blk, capture_output=True, check=False)
                        self.assertEqual(
                            pr.returncode,
                            0,
                            f"-F0 patch apply failed: {p.name} on {m.group(1).decode()}:\n"
                            f"{pr.stdout.decode(errors='replace')}\n{pr.stderr.decode(errors='replace')}",
                        )

            tar_data = subprocess.run(["tar", "-cf", "-", "-C", str(work), "."], capture_output=True, check=True).stdout
            remote_script = f"""
set -euo pipefail
export STAGING_DIR={shlex.quote(build.staging)}
TMPD=$(mktemp -d /tmp/ppu-udp-ktest.XXXXXX)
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

base_args = [
    gcc,
    f"-I{{tmpd}}/include",
    f"-I{{tmpd}}/include/uapi",
    f"-I{{tmpd}}/drivers/net/ethernet/zte",
    "-DCONFIG_NET_FOU=1",
    "-DCONFIG_NET_FOU_IP_TUNNELS=1",
    "-DCONFIG_CFG80211_HEADERS=1",
]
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
    base_args.append(t)
    i += 1

for rel, mod in {compile_targets!r}:
    src = tmpd / rel
    obj = tmpd / (Path(rel).stem + ".o")
    args = (
        base_args
        + [
            f"-I{{tmpd}}/{{Path(rel).parent}}",
            "-Wall",
            "-Werror",
            f'-DKBUILD_BASENAME="{{Path(rel).stem}}"',
            f'-DKBUILD_MODNAME="{{mod}}"',
            f'-DKBUILD_MODFILE="{{rel[:-2]}}"',
            f"-D__KBUILD_MODNAME={{mod}}",
            "-c",
            "-o",
            str(obj),
            str(src),
        ]
    )
    subprocess.run(args, check=True)
    ft = subprocess.run(["file", str(obj)], capture_output=True, text=True, check=True).stdout
    assert "ELF 64-bit LSB relocatable, ARM aarch64" in ft, ft
    print(f"OK {{rel}} -> {{obj.stat().st_size}} bytes")
PYEOF
"""
            cr = subprocess.run(
                ["limactl", "shell", LIMA_VM, "bash", "-lc", remote_script],
                input=tar_data,
                capture_output=True,
                check=False,
            )
            self.assertEqual(
                cr.returncode,
                0,
                f"Lima aarch64-gcc -Wall -Werror compile failed:\n"
                f"stdout={cr.stdout.decode(errors='replace')}\n"
                f"stderr={cr.stderr.decode(errors='replace')}",
            )
            for rel, _ in compile_targets:
                self.assertIn(f"OK {rel}".encode(), cr.stdout)


if __name__ == "__main__":
    unittest.main()
