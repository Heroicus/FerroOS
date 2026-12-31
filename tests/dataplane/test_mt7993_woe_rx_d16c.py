# SPDX-License-Identifier: GPL-2.0-only
"""Verify MT7993 HW RRO 3.1 WOE RX (D-16c) microcode, kernel patch 772, and mac80211 patch 704."""
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import unittest

sys.dont_write_bytecode = True

ROOT = Path(__file__).resolve().parents[2]
ZTE_PATCHES = ROOT / "target/linux/zte/patches-7.3"
MAC80211_PATCHES = ROOT / "package/kernel/mac80211/patches/subsys"

# ---------- Exact 64-bit ZX279133 PPU Encoders (from build_d16c.py) ----------
RSEL = {
    "const": 0, "r12": 1, "r2": 2, "r8": 3, "r9": 4, "r10": 5, "r11": 6,
    "r32": 7, "r34": 8, "r36": 9, "r40": 10, "r44": 11, "r48": 12,
    "r1": 13, "r13": 14, "r15": 15,
}
RSEL_REG = {
    1: 12, 2: 2, 3: 8, 4: 9, 5: 10, 6: 11,
    7: 32, 8: 34, 9: 36, 10: 40, 11: 44, 12: 48, 13: 1, 14: 13, 15: 15,
}

LOW_BASE = 5664
EXT_BASE = 10924
PUNT_PC = 10876

TRAP_REASONS = [
    ("trap_0x10", 0x10),
    ("trap_0x13", 0x13),
    ("trap_0x14", 0x14),
    ("trap_0x15", 0x15),
    ("trap_0x17", 0x17),
    ("trap_0x18", 0x18),
    ("trap_0x1a", 0x1a),
    ("trap_0x11", 0x11),
    ("trap_0x24", 0x24),
    ("trap_0x04", 0x04),
    ("trap_0x12", 0x12),
]
TRAP_PC = {name: LOW_BASE + idx * 2 for idx, (name, _) in enumerate(TRAP_REASONS)}


def enc_nop():
    return 0x0000000000000000


def enc_commit_eop():
    return 0x0018000000000000


def enc_clr_pair_r22_r23():
    return 0x0015c0000001001f


def enc_clr_r16_hi():
    return 0x001420000000000f


def enc_cond(rsel, bit, inv=0):
    return ((rsel & 0xf) << 11) | ((inv & 1) << 10) | ((bit & 0x1f) << 5)


def enc_br(no_pc, yes_pc, rname=None, bit=0, inv=0):
    cond = 0x0520 if rname is None else enc_cond(RSEL[rname], bit, inv)
    return (0x0108 << 48) | ((no_pc & 0xffff) << 31) | ((yes_pc & 0xffff) << 15) | (cond & 0x7fff)


def enc_jmp(cur_pc, tgt_pc):
    return enc_br(cur_pc + 1, tgt_pc)


def enc_cbr(target_pc, src, lsb, wid, imm16, cmp_op=0, is_rel=False):
    assert 0 <= target_pc < 8192
    assert 1 <= wid <= 32
    base = 0x0298000000000000 if is_rel else 0x0290000000000000
    return (
        base
        | (((target_pc >> 6) & 0x7f) << 41)
        | ((src & 0x3f) << 35)
        | ((lsb & 0x1f) << 30)
        | (((imm16 >> 5) & 0x7ff) << 19)
        | ((target_pc & 0x3f) << 13)
        | ((cmp_op & 7) << 10)
        | ((imm16 & 0x1f) << 5)
        | ((wid - 1) & 0x1f)
    )


def enc_ld(dst, dbit, raw_addr, nbytes, clr=0, cond=0x0520):
    assert 1 <= nbytes <= 8
    return (
        (0x070 << 52)
        | ((dst & 0x3f) << 46)
        | ((dbit & 0x1f) << 41)
        | ((raw_addr & 0xffff) << 16)
        | ((clr & 1) << 15)
        | (cond & 0x7fe0)
        | ((nbytes - 1) & 0x1f)
    )


def enc_ld_key(koff, raw_addr, nbytes, cond=0x0520):
    assert 1 <= nbytes <= 8
    return (
        (0x075 << 52)
        | ((koff & 0x3f) << 44)
        | ((raw_addr & 0xffff) << 16)
        | (cond & 0x7fe0)
        | ((nbytes - 1) & 0x1f)
    )


def enc_movi(dst, dbit, wid, imm, clr=0, cond=0x0520):
    assert 1 <= wid <= 16
    mask = 0xffff if wid >= 16 else ((1 << wid) - 1)
    assert (imm & ~mask) == 0
    return (
        (0x010 << 52)
        | ((dst & 0x3f) << 46)
        | ((dbit & 0x1f) << 41)
        | ((imm & 0xffff) << 25)
        | ((clr & 1) << 15)
        | (cond & 0x7fe0)
        | ((wid - 1) & 0x1f)
    )


def enc_copy(dst, dbit, src, sbit, wid, clr=0, cond=0x0520):
    assert 1 <= wid <= 32
    return (
        (0x050 << 52)
        | ((dst & 0x3f) << 46)
        | ((dbit & 0x1f) << 41)
        | ((src & 0x3f) << 35)
        | ((sbit & 0x1f) << 30)
        | ((clr & 1) << 15)
        | (cond & 0x7fe0)
        | ((wid - 1) & 0x1f)
    )


def enc_sub(dst, dbit, s1, b1, s2, b2, w1, dw):
    return (
        (0x061 << 52)
        | ((dst & 0x3f) << 46)
        | ((dbit & 0x1f) << 41)
        | ((s1 & 0x3f) << 35)
        | ((b1 & 0x1f) << 30)
        | ((s2 & 0x3f) << 24)
        | ((b2 & 0x1f) << 19)
        | (((w1 - 1) & 0x1f) << 5)
        | ((dw - 1) & 0x1f)
    )


def assemble_d16c():
    ext = []

    def emit(w):
        ext.append(w)

    # Phase 1: Entry & WL_GLOBAL (SDT 0x64) gate
    emit(enc_nop())
    emit(0x0140000000000523)
    emit(0x0018000c80000002)
    emit(enc_br(EXT_BASE + 4, TRAP_PC["trap_0x13"], "r32", 31, inv=1))
    # Phase 2: Load RXQM + rxdmad_c(data1, data2) + Group4 DW8
    emit(enc_ld(13, 0, 0x1900, 1))
    emit(enc_ld(10, 0, 0x190a, 4))
    emit(enc_ld(11, 0, 0x1912, 4))
    emit(enc_ld(12, 0, 0x1962, 4))
    # Phase 3: Filter RXQM + rxdmad_c
    emit(enc_br(EXT_BASE + len(ext) + 1, TRAP_PC["trap_0x10"], "r13", 0))
    emit(enc_br(EXT_BASE + len(ext) + 1, TRAP_PC["trap_0x24"], "r10", 8))
    emit(enc_br(EXT_BASE + len(ext) + 1, TRAP_PC["trap_0x10"], "r10", 13))
    emit(enc_br(EXT_BASE + len(ext) + 1, TRAP_PC["trap_0x10"], "r10", 14))
    emit(enc_br(EXT_BASE + len(ext) + 1, TRAP_PC["trap_0x10"], "r11", 6))
    emit(enc_cbr(TRAP_PC["trap_0x10"], 11, 12, 4, 0, cmp_op=1))
    emit(enc_cbr(TRAP_PC["trap_0x10"], 11, 0, 4, 0, cmp_op=1))
    emit(enc_cbr(TRAP_PC["trap_0x1a"], 10, 0, 7, 0, cmp_op=0))
    # Phase 4: Load & check Connac3 RXD DW0..DW3
    emit(enc_ld(3, 0, 0x1922, 4))
    emit(enc_ld(4, 0, 0x192a, 4))
    emit(enc_ld(9, 0, 0x1932, 4))
    emit(enc_ld(5, 0, 0x193a, 4))
    emit(enc_cbr(TRAP_PC["trap_0x17"], 3, 27, 5, 2, cmp_op=1))
    emit(enc_cbr(TRAP_PC["trap_0x13"], 4, 23, 4, 0, cmp_op=1))
    emit(enc_cbr(TRAP_PC["trap_0x18"], 4, 19, 1, 0, cmp_op=0))
    emit(enc_br(EXT_BASE + len(ext) + 1, TRAP_PC["trap_0x14"], "r9", 7, inv=1))
    emit(enc_cbr(TRAP_PC["trap_0x13"], 9, 27, 3, 0, cmp_op=1))
    emit(enc_cbr(TRAP_PC["trap_0x13"], 9, 23, 3, 0, cmp_op=1))
    emit(enc_br(EXT_BASE + len(ext) + 1, TRAP_PC["trap_0x17"], "r9", 31))
    emit(enc_cbr(TRAP_PC["trap_0x13"], 5, 24, 1, 0, cmp_op=1))
    emit(enc_cbr(TRAP_PC["trap_0x15"], 5, 16, 2, 1, cmp_op=1))
    # Phase 5: Group4 DW8 FC checks
    emit(enc_br(EXT_BASE + len(ext) + 1, TRAP_PC["trap_0x11"], "r12", 10))
    emit(enc_br(EXT_BASE + len(ext) + 1, TRAP_PC["trap_0x11"], "r12", 13))
    # Phase 6: STAID ZCAM (SDT 0x6e) lookup using Group4 TA[0..5]
    emit(enc_ld_key(0, 0x1964, 1))
    emit(enc_ld_key(1, 0x1962, 1))
    emit(enc_ld_key(2, 0x1970, 1))
    emit(enc_ld_key(3, 0x196e, 1))
    emit(enc_ld_key(4, 0x196c, 1))
    emit(enc_ld_key(5, 0x196a, 1))
    emit(0x0018000dc1800004)
    emit(enc_br(EXT_BASE + len(ext) + 1, TRAP_PC["trap_0x04"], "r44", 31))
    emit(enc_cbr(TRAP_PC["trap_0x12"], 44, 28, 2, 2, cmp_op=0))
    # Phase 7: TID ERAM (SDT 0x67, 0x533-free)
    emit(enc_copy(3, 0, 45, 16, 16, clr=1))
    emit(enc_movi(3, 0, 3, 0, clr=0))
    emit(enc_nop())
    emit(0x0540001800000523)
    emit(0x0018000ce1000002)
    emit(enc_br(EXT_BASE + len(ext) + 1, TRAP_PC["trap_0x04"], "r40", 7, inv=1))
    # Phase 8: payload_offset & payload_len bounds check
    emit(enc_copy(4, 1, 10, 0, 7, clr=1))
    emit(enc_nop())
    emit(enc_sub(5, 0, 10, 16, 4, 0, 14, 14))
    emit(enc_nop())
    emit(enc_cbr(TRAP_PC["trap_0x1a"], 5, 0, 14, 14, cmp_op=6, is_rel=True))
    emit(enc_cbr(TRAP_PC["trap_0x1a"], 5, 0, 14, 4096, cmp_op=5, is_rel=True))
    # Phase 9: Build 32B QMG loopback header (bypass NPU HW Reorder) -> Q 0x1ab
    emit(enc_movi(16, 0, 2, 1, clr=1))
    emit(enc_ld(3, 0, 0x1858, 4))
    emit(enc_copy(17, 26, 44, 2, 6, clr=1))
    emit(enc_copy(17, 13, 3, 24, 2, clr=0))
    emit(enc_ld(18, 0, 0x1902, 4))
    emit(enc_copy(19, 24, 4, 0, 8, clr=1))
    emit(enc_copy(19, 10, 5, 0, 14, clr=0))
    emit(enc_copy(20, 24, 44, 29, 2, clr=1))
    emit(enc_copy(20, 22, 12, 8, 2, clr=0))
    emit(enc_movi(20, 11, 4, 0, clr=0))
    emit(enc_copy(20, 0, 44, 8, 11, clr=0))
    emit(enc_copy(21, 31, 40, 8, 1, clr=1))
    emit(enc_copy(21, 8, 41, 22, 10, clr=0))
    emit(enc_movi(21, 8, 1, 1, clr=0))
    emit(enc_clr_pair_r22_r23())
    emit(enc_copy(22, 24, 45, 0, 8, clr=0))
    emit(0x040000880000101f)
    emit(0x040000980000111f)
    emit(0x040000a80000121f)
    emit(0x040000b80000131f)
    emit(enc_ld(3, 0, 0x1840, 4))
    emit(enc_nop())
    emit(enc_movi(3, 18, 14, 0x20, clr=0))
    emit(enc_copy(3, 0, 19, 10, 14, clr=0))
    emit(enc_nop())
    emit(0x040000180000041b)
    emit(enc_ld(4, 0, 0x1810, 4))
    emit(enc_ld(5, 0, 0x1828, 4))
    emit(enc_movi(4, 7, 9, 0x1ab, clr=0))
    emit(enc_movi(5, 2, 6, 0x0f, clr=0))
    emit(0x040000200000011b)
    emit(0x040000280000029b)
    emit(enc_commit_eop())
    # Phase 10: Trap 0x62 common path (16B rxdmad_c -> Q11 -> ZFP_WOE_PUNT_PC 10876)
    trap62_common_pc = EXT_BASE + len(ext)
    emit(0x040800001902101f)
    emit(0x040800001912111f)
    emit(enc_movi(20, 0, 14, 0x20, clr=1))
    emit(enc_clr_r16_hi())
    emit(enc_movi(16, 16, 5, 0x0b, clr=1))
    emit(enc_nop())
    emit(0x020420840064c1ef)
    emit(enc_movi(17, 16, 8, 0x62, clr=0))
    emit(enc_jmp(EXT_BASE + len(ext), PUNT_PC))

    low = []
    for _, reason in TRAP_REASONS:
        low.append(enc_movi(17, 24, 7, reason, clr=1))
        low.append(enc_jmp(LOW_BASE + len(low), trap62_common_pc))

    while len(low) % 4 != 0:
        low.append(enc_nop())
    while len(ext) % 4 != 0:
        ext.append(enc_nop())
    return low, ext, trap62_common_pc


def decode_rw_regs(w):
    """Return (read_regs, written_regs, is_se_stall) for 1-cycle RAW hazard audit."""
    if w == 0:
        return set(), set(), False
    top16 = (w >> 48) & 0xffff
    top12 = (w >> 52) & 0xfff

    if top16 == 0x0018:
        lo12 = w & 0xfff
        if lo12 in (0x002, 0x003, 0x004):
            off = (w >> 22) & 0xf
            res = 32 + 2 * off
            return set(), {res, res + 1}, True
        return set(), set(), False
    if top12 in (0x000, 0x001):
        dst = (w >> 46) & 0x3f
        if w == enc_clr_pair_r22_r23():
            return set(), {22, 23}, False
        return set(), {dst}, False
    if top16 == 0x0108:
        cond = w & 0x7fe0
        if cond == 0x0520:
            return set(), set(), False
        rsel = (cond >> 11) & 0xf
        return ({RSEL_REG[rsel]} if rsel in RSEL_REG else set()), set(), False
    if top12 in (0x014, 0x015):
        return set(), set(), False
    if top12 == 0x010:
        dst = (w >> 46) & 0x3f
        return set(), {dst}, False
    if top12 in (0x020, 0x021):
        dst = (w >> 46) & 0x3f
        src = (w >> 35) & 0x3f
        return {src}, {dst}, False
    if top12 == 0x029:
        src = (w >> 35) & 0x3f
        return {src}, set(), False
    if top12 == 0x040:
        is_cp = (w >> 51) & 1
        if is_cp:
            return set(), set(), False
        src = (w >> 35) & 0x3f
        nb = (w & 7) + 1
        # NOTE: ST_META encodes pair r16:r17 with src=17 in bits[40:35],
        # or single 4B store with src in bits[11:6] for meta[0x1810/28/40].
        # Handle the exact fixed encodings used in D-16c:
        fixed_st = {
            0x040000880000101f: {16, 17},
            0x040000980000111f: {18, 19},
            0x040000a80000121f: {20, 21},
            0x040000b80000131f: {22, 23},
            0x040000180000041b: {3},
            0x040000200000011b: {4},
            0x040000280000029b: {5},
        }
        if w in fixed_st:
            return fixed_st[w], set(), False
        return ({src - 1, src} if nb > 4 else {src}), set(), False
    if top12 == 0x050:
        dst = (w >> 46) & 0x3f
        src = (w >> 35) & 0x3f
        return {src}, {dst}, False
    if top12 in (0x054, 0x055):
        src = (w >> 35) & 0x3f
        return {src}, set(), False
    if top12 in (0x060, 0x061, 0x062):
        dst = (w >> 46) & 0x3f
        s1 = (w >> 35) & 0x3f
        s2 = (w >> 24) & 0x3f
        return {s1, s2}, {dst}, False
    if top12 == 0x070:
        dst = (w >> 46) & 0x3f
        nb = (w & 0x1f) + 1
        return set(), ({dst, dst + 1} if nb > 4 else {dst}), False
    if top12 == 0x075:
        return set(), set(), False
    return set(), set(), False


def _apply_file(work, rel_path):
    (work / rel_path).parent.mkdir(parents=True, exist_ok=True)
    for path in sorted(ZTE_PATCHES.glob("*.patch")):
        for block in re.split(rb"(?m)(?=^--- (?:a/|/dev/null))", path.read_bytes()):
            if f"+++ b/{rel_path}\n".encode() not in block:
                continue
            block = re.split(rb"(?m)^diff --git ", block, maxsplit=1)[0]
            res = subprocess.run(
                ["patch", "-p1", "-f", "-F0"],
                cwd=work,
                input=block,
                capture_output=True,
            )
            if res.returncode:
                raise AssertionError(
                    f"{path.name} failed on {rel_path}: "
                    f"{res.stdout.decode()} {res.stderr.decode()}"
                )
    return (work / rel_path).read_text()


def _extract_u64_array(src, name):
    m = re.search(rf"static const u64 {re.escape(name)}\[[^\]]+\]\s*=\s*\{{(.*?)\}};", src, re.S)
    if not m:
        raise AssertionError(f"Array {name} not found")
    return [int(x, 16) for x in re.findall(r"0x([0-9a-fA-F]{16})ULL", m.group(1))]


def _extract_func(src, signature_prefix):
    idx = src.find(signature_prefix)
    if idx < 0:
        raise AssertionError(f"Function {signature_prefix} not found")
    brace = src.find("{", idx)
    depth = 0
    for pos in range(brace, len(src)):
        ch = src[pos]
        if ch == "{":
            depth += 1
        elif ch == "}":
            depth -= 1
            if depth == 0:
                return src[idx:pos + 1]
    raise AssertionError(f"Unclosed brace for {signature_prefix}")


class Mt7993WoeRxD16cTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls._tmp = tempfile.TemporaryDirectory()
        work = Path(cls._tmp.name)
        cls.woe_h = _apply_file(work, "include/linux/zte_woe.h")
        cls.zx_h = _apply_file(work, "drivers/net/ethernet/zte/zx279133.h")
        cls.wifi_h = _apply_file(work, "drivers/net/ethernet/zte/zx279133-wifi.h")
        cls.np_c = _apply_file(work, "drivers/net/ethernet/zte/zx279133-np.c")
        cls.wifi_c = _apply_file(work, "drivers/net/ethernet/zte/zx279133-wifi.c")
        cls.idm_c = _apply_file(work, "drivers/net/ethernet/zte/zx279133-idm.c")
        cls.woe_c = _apply_file(work, "drivers/net/ethernet/zte/zx279133-woe.c")
        cls.p772 = (ZTE_PATCHES / "772-net-zx279133-mt7993-woe-rx-npu.patch").read_text()
        cls.p704 = (
            MAC80211_PATCHES / "704-mac80211-preserve-driver-inactive-time.patch"
        ).read_text()

    @classmethod
    def tearDownClass(cls):
        cls._tmp.cleanup()

    def test_d16c_microcode_bit_exact_and_audited(self):
        # Encoder ground-truth self-tests
        self.assertEqual(enc_cbr(7828, 20, 0, 14, 60, 5, is_rel=True), 0x0298f4a0000a978d)
        self.assertEqual(enc_cbr(7819, 4, 0, 16, 60, 6, is_rel=True), 0x0298f42000097b8f)
        self.assertEqual(enc_cbr(4286, 20, 16, 8, 52, 6, is_rel=True), 0x029884a4000fda87)
        self.assertEqual(enc_cbr(5640, 20, 0, 16, 72, 7, is_rel=True), 0x0298b0a000111d0f)
        self.assertEqual(enc_sub(5, 0, 3, 16, 4, 0, 14, 14), 0x0611401c040001ad)
        self.assertEqual(enc_ld_key(0, 0x1964, 1), 0x0750000019640520)

        exp_low, exp_ext, trap62_common_pc = assemble_d16c()
        got_low = _extract_u64_array(self.np_c, "zx279133_ppu_d16c_low")
        got_ext = _extract_u64_array(self.np_c, "zx279133_ppu_d16c_ext")

        self.assertEqual(len(got_low), 24)
        self.assertEqual(len(got_ext), 96)
        self.assertEqual(got_low, exp_low, "D-16c LOW hex array diverges from build_d16c.py")
        self.assertEqual(got_ext, exp_ext, "D-16c EXT hex array diverges from build_d16c.py")
        self.assertEqual(trap62_common_pc, 11009)

        # Static audit across all 120 instructions: 0x533-free, CBR < 8192, BR targets, 0 RAW hazards
        valid_br_targets = set(TRAP_PC.values()) | {trap62_common_pc, PUNT_PC}
        for label, base_pc, block in [("LOW", LOW_BASE, got_low), ("EXT", EXT_BASE, got_ext)]:
            prev_written = set()
            prev_se = False
            for idx, w in enumerate(block):
                pc = base_pc + idx
                # 1. Zero 0x533 opcodes
                self.assertFalse(
                    (w >> 48) == 0x0018 and (w & 0xfff) == 0x533,
                    f"0x533 opcode found in {label} @ PC {pc}",
                )
                # 2. All CBR targets strictly < 8192 and hit valid Zone G trampoline
                if ((w >> 52) & 0xfff) == 0x029:
                    tgt = (((w >> 41) & 0x7f) << 6) | ((w >> 13) & 0x3f)
                    self.assertLess(tgt, 8192, f"CBR target {tgt} >= 8192 @ PC {pc}")
                    self.assertIn(tgt, TRAP_PC.values(), f"Invalid CBR target {tgt} @ PC {pc}")
                # 3. All BR/JMP targets valid
                if (w >> 48) == 0x0108:
                    no_pc = (w >> 31) & 0xffff
                    yes_pc = (w >> 15) & 0xffff
                    self.assertEqual(no_pc, pc + 1, f"BR no_pc {no_pc} != {pc + 1} @ PC {pc}")
                    self.assertIn(yes_pc, valid_br_targets, f"Unexpected BR target {yes_pc} @ PC {pc}")
                # 4. Zero 1-cycle RAW hazards (non-SE write followed immediately by read)
                reads, writes, is_se = decode_rw_regs(w)
                if not prev_se:
                    # Same-register partial MOVI/COPY merge (e.g., r3[15:0] then r3[2:0]) is allowed
                    # only when current instruction does not consume the previous field as a source.
                    raw = prev_written & reads
                    self.assertEqual(
                        raw, set(),
                        f"1-cycle RAW hazard in {label} @ PC {pc}: regs {raw} written at PC {pc - 1}",
                    )
                prev_written = writes
                prev_se = is_se

        # Verify IDLE padding and D-16b / D-18b zero regression
        self.assertIn("zx279133_ppu_scrub_idle_range", self.np_c)
        self.assertIn("zx279133_ppu_d16b_low_133", self.np_c)
        self.assertIn("zx279133_ppu_d16b_ext_133", self.np_c)
        self.assertIn("zx279133_ppu_d18b_low", self.np_c)
        self.assertIn("zx279133_ppu_d18b_ext", self.np_c)
        # Verify SPA mem[49] readback verification in D-16c switcher
        d16c_fn = _extract_func(self.np_c, "int zx279133_np_wifi_woe_rx_d16c_set_locked(")
        self.assertIn("zx279133_spa_woe_rx_pc_set_locked", d16c_fn)
        self.assertIn("__zx279133_spa_indirect_read(eth, 49U, 0, &spa49)", d16c_fn)

    def test_frozen_c_abi_and_exports(self):
        self.assertIn("#define ZTE_WOE_RX_RRO_V31_API 1", self.woe_h)
        self.assertIn("typedef void (*zte_woe_rx_rd_cb_t)(void *priv, u32 woe_id, u32 rd_idx);", self.woe_h)

        for decl in [
            "int zte_woe_rx_rro_bind(u32 woe_id, dma_addr_t desc_pa, u32 depth,",
            "void zte_woe_rx_rro_unbind(u32 woe_id);",
            "int zte_woe_rx_rro_ser_part1(u32 woe_id);",
            "int zte_woe_rx_rro_ser_drain_idm(u32 woe_id);",
            "int zte_woe_rx_rro_ser_part2(u32 woe_id);",
            "int zte_wltbl_sta_ta_alias_add(const u8 *ta_mac, const u8 *mld_mac);",
            "void zte_wltbl_sta_ta_alias_del(const u8 *ta_mac);",
            "bool zte_wifi_sta_get_hw_stats(const u8 *mac, u64 *rx_pkts, u64 *rx_bytes,",
            # Existing signatures preserved unchanged
            "int woe_set_rx_wr_index(u32 woe_id, u32 ring_idx, u32 wr_idx);",
            "int zte_wifi_register_rx_trap_cb(zte_wifi_rx_trap_cb_t cb, void *priv);",
            "int zte_wifi_register_rx_recycle_cb(u32 woe_id, zte_wifi_rx_recycle_cb_t cb,",
            "bool zte_wifi_sta_is_hw_active(const u8 *mac, unsigned long max_age_jiffies);",
            # Trap info NAPI GRO field (#1949)
            "#define ZTE_WIFI_RX_TRAP_INFO_NAPI 1",
            "struct napi_struct *napi;",
        ]:
            self.assertIn(decl, self.woe_h, f"Missing ABI declaration: {decl}")

        combined_c = self.woe_c + "\n" + self.wifi_c
        for sym in [
            "zte_woe_rx_rro_bind",
            "zte_woe_rx_rro_unbind",
            "zte_woe_rx_rro_ser_part1",
            "zte_woe_rx_rro_ser_drain_idm",
            "zte_woe_rx_rro_ser_part2",
            "zte_wltbl_sta_ta_alias_add",
            "zte_wltbl_sta_ta_alias_del",
            "zte_wifi_sta_get_hw_stats",
        ]:
            self.assertIn(f"EXPORT_SYMBOL_GPL({sym});", combined_c)

    def test_woe_rxqm_deadlock_fix_irq_order_and_ring_step(self):
        # 1. woe_set_rx_wr_index MUST NOT touch RX_CPU_RD_SOFT (0x5354)
        wr_fn = _extract_func(self.woe_c, "int woe_set_rx_wr_index(")
        wr_code = re.sub(r"/\*.*?\*/", "", wr_fn, flags=re.S)
        wr_code = re.sub(r"//[^\n]*", "", wr_code)
        self.assertNotIn("ZX133_WOE_RX_CPU_RD_SOFT", wr_code)
        self.assertNotIn("ZX132_WOE_RX_DESC_Q_CPU_RD_PTR", wr_code)
        self.assertNotIn("0x5354", wr_code)
        self.assertIn("ZX133_WOE_RX_DESC_Q_WR(ring)", wr_code)

        # 2. zx133_woe_rx_irq strict ordering: read RD -> rd_cb -> RX_CPU_RD_SOFT -> ~rbit clear + STA readl
        #    AND storm circuit-breaker only marks progress when RD or RX_CNT_ENTER advances (#1945 P0#2)
        irq_fn = _extract_func(self.woe_c, "static irqreturn_t zx133_woe_rx_irq(")
        p_rd = irq_fn.index("ZX133_WOE_RX_DESC_Q_RD(ring)")
        p_cb = irq_fn.index("rd_cb(rd_priv, i, rd)")
        p_soft = irq_fn.index("ZX133_WOE_RX_CPU_RD_SOFT(ring)")
        p_clr = irq_fn.index("writel(~rbit, w->base + ZX133_WOE_RX_THROW_INT_CLR)")
        p_sta = irq_fn.index("readl(w->base + ZX133_WOE_RX_THROW_INT_STA)", p_clr)
        self.assertTrue(p_rd < p_cb < p_soft < p_clr < p_sta)
        self.assertIn("if (rd != p->last_rx_irq_rd)", irq_fn)
        self.assertIn("if (w->rx_rro_enter_acc != prev_enter)", irq_fn)
        self.assertIn("if (rd_progressed)", irq_fn)
        # Ensure rd_cb no longer unconditionally sets any_progressed = true
        self.assertNotRegex(irq_fn, r"rd_cb\(rd_priv,\s*i,\s*rd\);\s*any_progressed\s*=\s*true;")

        # 3. RING_STEP_CFG (0x4d8c) sets BIT(1) rxdring_rdp_minus1_en
        fmt_fn = _extract_func(self.woe_c, "static void zte_woe_133_program_mt7916_fmt(")
        self.assertIn("ZX133_WOE_RING_STEP_RX_RDP_MINUS1", fmt_fn)
        self.assertIn("ZX133_WOE_RING_STEP_CFG", fmt_fn)

        # 4. Bind keeps ring 2 disabled; unbind synchronizes IRQ and restores D-16b
        bind_fn = _extract_func(self.woe_c, "int zte_woe_rx_rro_bind(")
        self.assertIn("woe_id != 0U", bind_fn)
        self.assertIn("ZTE_WOE_WFDMA_MAX_SAFE_DEPTH", bind_fn)
        self.assertIn("zx279133_wifi_set_ppu_d16c(true)", bind_fn)
        self.assertIn("& ~BIT(2)", bind_fn)

        unbind_fn = _extract_func(self.woe_c, "void zte_woe_rx_rro_unbind(")
        self.assertIn("synchronize_irq(rx_irq)", unbind_fn)
        self.assertIn("zx279133_wifi_set_ppu_d16c(false)", unbind_fn)
        self.assertIn("if (!zte_woe_port_running())", unbind_fn)
        # P0 #1: unbind clears RX_RING_SER_EN BIT(0) & RX_SER_CTRL GATE/PTR_CLR
        self.assertIn("ZX133_WOE_RX_RING_SER_EN", unbind_fn)
        self.assertIn("ZX133_WOE_RX_SER_GATE(0U) | ZX133_WOE_RX_SER_PTR_CLR(0U)", unbind_fn)

        # 4b. woe_enable() must not clobber ring 0 RX_RING_EN/RX_INT_EN; WOE_CTRL RX gate requires ring 0 active
        en_fn = _extract_func(self.woe_c, "int woe_enable(")
        self.assertIn("bool rro_bound = READ_ONCE(w->rx_rro_bound);", en_fn)
        self.assertIn("if (rro_bound) {", en_fn)
        self.assertIn("else if (rro_bound &&", en_fn)
        self.assertIn("(readl(w->base + ZX133_WOE_RX_RING_EN) & BIT(0))", en_fn)
        self.assertIn("ZTE_WOE_CTRL_ENABLE | ZTE_WOE_CTRL_RX_EN", en_fn)

        # 4c. restore_hooks_locked() must not revert SPA mem[49..54] while D-16c active
        rest_fn = _extract_func(self.np_c, "static int zx279133_np_wifi_woe_restore_hooks_locked(")
        self.assertIn("if (!ret && !READ_ONCE(eth->ppu_wifi_d16c_active))", rest_fn)
        d16c_set_fn = _extract_func(self.np_c, "int zx279133_np_wifi_woe_rx_d16c_set_locked(")
        self.assertIn("else if (!ret && !enable && !READ_ONCE(eth->wifi_woe_ppu_armed))", d16c_set_fn)

        # 5. Debugfs rx_rro telemetry line fields + 64-bit accumulated enter/sop/eop
        dbg_fn = _extract_func(self.woe_c, "static int zx279133_woe_debugfs_show(")
        for field in [
            "rx_rro:", "rro_bound=", "enter=%llu", "sop=%llu", "eop=%llu",
            "rd=", "wr=", "rx_irqs=", "rls_ok=", "np1_traps=", "np1_reasons=",
            "ser_idm_drained=", "zx133_woe_rx_rro_cnt_sample_locked(w)",
        ]:
            self.assertIn(field, dbg_fn)
        self.assertIn("zx133_woe_rx_rro_cnt_reseed_locked(w, true)", bind_fn)
        self.assertIn("p->last_rx_irq_rd = 0;", bind_fn)
        self.assertIn("zx133_woe_rx_rro_cnt_sample_locked(w)", irq_fn)
        heal_fn = _extract_func(self.woe_c, "static void zte_woe_133_irq_heal_work_fn(")
        self.assertIn("zx133_woe_rx_rro_cnt_sample_locked(w)", heal_fn)

        # 6. IDM group 1 (lan_napi) always excludes Q11 (even under XSK), and Q11 passes napi into tinfo (#1947)
        poll_grp = _extract_func(self.idm_c, "static int zx279133_idm_rx_poll_group(")
        self.assertIn("ZX279133_IDM_DIRECT_RX_MASK & ~BIT(ZX279133_WIFI_IDM_PUNT_Q)", poll_grp)
        proc_q = _extract_func(self.idm_c, "static int zx279133_idm_rx_process_queue(")
        self.assertIn(".napi = napi,", proc_q)

    def test_ser_part1_drain_idm_part2_and_endianness(self):
        p1 = _extract_func(self.woe_c, "int zte_woe_rx_rro_ser_part1(")
        self.assertIn("ZX133_WOE_RX_SER_GATE(r)", p1)
        self.assertIn("ZX133_WOE_RX_RING_SER_EN", p1)
        self.assertIn("ZX133_WOE_RX_CNT_ENTER(r)", p1)
        self.assertIn("ZX133_WOE_RX_CNT_SOP(r)", p1)
        self.assertIn("ZX133_WOE_RX_CNT_EOP(r)", p1)
        self.assertIn("ZX133_WOE_RX_CNT_PROD_CMD(r)", p1)
        self.assertIn("ZX133_WOE_RX_CNT_CONS_CMD(r)", p1)
        self.assertIn("ZX133_WOE_RX_SER_PTR_CLR(r)", p1)
        self.assertIn("ZX133_NPPT_NP1_LEFT_BP(r)", p1)
        self.assertIn("if (!zte_woe_port_running())", p1)
        # Step 4 strict order: mask 0x504c BIT(1+r) & disable 0x5000 -> synchronize_irq -> p->tx_lock -> sample -> PTR_CLR -> zero RX_CPU_RD_SOFT -> reseed
        p_mask = p1.index("~ZX133_WOE_RX_INT_DESC_Q(r)")
        p_dis = p1.index("ZX133_WOE_RX_RING_EN")
        p_sync = p1.index("synchronize_irq(w->shared_rx_irq)")
        p_txl = p1.index("spin_lock_irqsave(&p->tx_lock, flags)")
        p_smp = p1.index("zx133_woe_rx_rro_cnt_sample_locked(w)")
        p_clr = p1.index("ZX133_WOE_RX_SER_PTR_CLR(r)")
        p_soft = p1.index("ZX133_WOE_RX_CPU_RD_SOFT(r)")
        p_rsd = p1.index("zx133_woe_rx_rro_cnt_reseed_locked(w, false)")
        self.assertTrue(p_mask < p_dis < p_sync < p_txl < p_smp < p_clr < p_soft < p_rsd)

        drain_woe = _extract_func(self.woe_c, "int zte_woe_rx_rro_ser_drain_idm(")
        self.assertIn("zx279133_wifi_rx_ser_drain_idm", drain_woe)
        self.assertIn("synchronize_irq(w->shared_rx_irq)", drain_woe)

        drain_idm = _extract_func(self.idm_c, "int zx279133_idm_wifi_rx_ser_drain(")
        self.assertIn("zx279133_idm_poll_wifi_rls_ring", drain_idm)
        self.assertIn("ZX133_IDM_IDM2HW_BP_CNT(band)", drain_idm)
        self.assertIn("ZX133_IDM_HW2IDM_SER_CMD", drain_idm)
        self.assertIn("ZX133_IDM_SER_RDY", drain_idm)
        self.assertIn("pa = readl(idm + ZX133_IDM_SER_BP_ADDR);", drain_idm)
        self.assertIn("ZX133_IDM_SER_ACK_CFG", drain_idm)
        self.assertIn("synchronize_irq(eth->irqs[3])", drain_idm)

        # P0 #1: wifi_rx_rls_lock MUST use spin_lock_bh/spin_unlock_bh (never irqsave)
        # so recycle callbacks calling spin_lock_bh/spin_unlock_bh cannot self-deadlock via do_softirq().
        for fname, src in [("zx279133-idm.c", self.idm_c), ("zx279133-wifi.c", self.wifi_c)]:
            self.assertNotRegex(
                src,
                r"spin_(?:un)?lock_irq(?:save|restore)\s*\(\s*&eth->wifi_rx_rls_lock",
                f"{fname} must not use irqsave/irqrestore on wifi_rx_rls_lock",
            )
            self.assertIn("spin_lock_bh(&eth->wifi_rx_rls_lock[", src)
            self.assertIn("spin_unlock_bh(&eth->wifi_rx_rls_lock[", src)

        # FREE_RING2/3/4 DDR entries are BE32 -> must be converted via be32_to_cpu
        rls_poll = _extract_func(self.idm_c, "void zx279133_idm_poll_wifi_rls_ring(")
        self.assertIn("be32_to_cpu(", rls_poll)

        p2 = _extract_func(self.woe_c, "int zte_woe_rx_rro_ser_part2(")
        self.assertIn("ZX133_WOE_RX_RING_SER_EN", p2)
        self.assertIn("ZX133_WOE_PTR_SET_EN", p2)
        self.assertIn("ZX133_WOE_RX_SER_GATE(r)", p2)
        self.assertIn("ZX133_WOE_RX_RING_EN", p2)
        self.assertIn("ZX133_WOE_RX_INT_DESC_Q(r)", p2)
        self.assertIn("p->last_rx_irq_rd = 0;", p1)
        self.assertIn("p->last_rx_irq_rd = 0;", p2)
        self.assertLess(
            p2.index("zx133_woe_rx_rro_cnt_reseed_locked(w, false)"),
            p2.index("ZX133_WOE_RX_RING_EN"),
        )

    def test_sdt_0x6e_ta_alias_sdt_0x67_valid_and_dstats_and_inactive_time(self):
        # TA alias must not allocate SDT 0x67 slots
        ta_add = _extract_func(self.wifi_c, "int zte_wltbl_sta_ta_alias_add(")
        self.assertNotIn("wifi_sta_slot_used", ta_add)
        self.assertIn("zx279133_wifi_sta_find_by_mac_locked", ta_add)

        # P0 #2: zte_wltbl_sta_update(..., false) invalidates TA aliases & flushes deferred passes
        sta_upd = _extract_func(self.wifi_c, "int zte_wltbl_sta_update(")
        self.assertIn("zx279133_wifi_ta_alias_invalidate_sta_locked(eth, sta,", sta_upd)
        self.assertIn("still_pending = !sta->valid &&", sta_upd)
        self.assertIn("zx279133_wifi_sta_pending(sta) ||", sta_upd)
        self.assertIn("vslot->mld5_draining &&", sta_upd)

        # P1 #3: TUN XDP uplink & punt/tun stats resolve mld5_parent for child vports 17..46
        try_tun = _extract_func(self.idm_c, "static bool zx279133_idm_rx_try_tun(")
        self.assertIn("mld5_parent", try_tun)
        self.assertIn("ctx->lan_port_mask & BIT_ULL(lan_port)", try_tun)
        note_punt = _extract_func(self.wifi_c, "void zx279133_wifi_note_punt(")
        note_tun = _extract_func(self.wifi_c, "void zx279133_wifi_note_tun_xmit(")
        self.assertIn("zx279133_wifi_resolve_parent_vport(eth, vport)", note_punt)
        self.assertIn("zx279133_wifi_resolve_parent_vport(eth, vport)", note_tun)

        # P1 #5: roam_flush resolves mld5_parent and calls zx279133_mld5_retire on eviction
        roam_fn = _extract_func(self.wifi_c, "u32 zx279133_wifi_roam_flush_mac(")
        self.assertIn("sta->mld5_parent", roam_fn)
        self.assertIn('zx279133_mld5_retire(eth, sta, "roam_flush", -ECANCELED)', roam_fn)

        # SDT 0x67 valid bit r40[7] (encoded via ferro-npu-kcore and verified on readback)
        tid_fn = _extract_func(self.np_c, "int zx279133_np_wltbl_tid_write_locked(")
        self.assertIn("ferro_npu_wltbl_tid_encode(", tid_fn)
        self.assertIn("((node[index + 1] ^ r40) & BIT(7))", tid_fn)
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
                "codecs::wltbl::",
            ],
            cwd=ROOT,
            check=True,
        )

        # DSTATS in zx279133-idm.c and nf_flow_table_offload.c (via 772)
        self.assertIn("NETDEV_PCPU_STAT_DSTATS", self.idm_c)
        self.assertIn("dev_dstats_rx_add", self.idm_c)
        self.assertIn("+++ b/net/netfilter/nf_flow_table_offload.c", self.p772)
        self.assertIn("NETDEV_PCPU_STAT_DSTATS", self.p772)
        self.assertIn("struct pcpu_dstats *dstats = this_cpu_ptr(dev->dstats);", self.p772)

        # mac80211 704 patch preserves driver-supplied inactive_time with min() & fixes RX_BYTES64
        self.assertIn("if (!(link_sinfo->filled & BIT_ULL(NL80211_STA_INFO_INACTIVE_TIME)))", self.p704)
        self.assertIn("if (!(sinfo->filled & BIT_ULL(NL80211_STA_INFO_INACTIVE_TIME)))", self.p704)
        self.assertIn("min(link_sinfo->inactive_time, mac_inactive)", self.p704)
        self.assertIn("min(sinfo->inactive_time, mac_inactive)", self.p704)
        self.assertIn("bool have_inactive = !!(provided & BIT_ULL(NL80211_STA_INFO_INACTIVE_TIME));", self.p704)
        self.assertIn("+		     BIT_ULL(NL80211_STA_INFO_RX_BYTES64))) {", self.p704)


if __name__ == "__main__":
    unittest.main()
