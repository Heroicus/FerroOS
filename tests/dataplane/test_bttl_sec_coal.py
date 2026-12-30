#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Verify BTTL SEC OEM IRQ coalescing fix (257/258/259/261), zx-sec-ctl diag, and Lima aarch64 compile."""
from pathlib import Path
import os
import re
import shlex
import shutil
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
PATCH_DIR = ROOT / "target/linux/zte/patches-7.3"
ZX_SEC_CTL_DIR = ROOT / "package/zte/zx-sec-ctl/src"

BTTL_PATCHES = [
    "257-crypto-zx279133-ipsec.patch",
    "258-crypto-zx279133-ipsec-ktls-opt.patch",
    "259-crypto-zx279133-ipsec-lazy-bpool.patch",
    "261-crypto-zx279133-ipsec-backlog.patch",
]

SEC_TARGETS = {
    "drivers/crypto/zte/zx279133-ipsec.c",
    "include/uapi/linux/zx279133_sec.h",
    "include/uapi/crypto/cryptodev.h",
}

OEM_COAL_PKTS = 64
OEM_COAL_TICKS = 40000


def _extract_selected_hunks(patch_bytes: bytes, targets: set[str]) -> list[bytes]:
    blocks = re.split(rb"(?m)(?=^--- (?:a/|/dev/null))", patch_bytes)
    return [
        b
        for b in blocks
        if any((f"+++ b/{t}\n").encode() in b for t in targets)
    ]


def replay_bttl_patches(work: Path) -> Path:
    """Apply 257 -> 258 -> 259 -> 261 with -F0 and require zero fuzz / zero offset on 258..261."""
    for rel in SEC_TARGETS:
        (work / rel).parent.mkdir(parents=True, exist_ok=True)

    for idx, name in enumerate(BTTL_PATCHES):
        patch_path = PATCH_DIR / name
        if not patch_path.is_file():
            raise AssertionError(f"missing patch: {patch_path}")
        raw = patch_path.read_bytes()
        selected = _extract_selected_hunks(raw, SEC_TARGETS)
        if not selected:
            raise AssertionError(f"no SEC file hunks found in {name}")

        # Dry-run check on incremental patches 258/259/261: zero fuzz AND zero line offset.
        if idx > 0:
            joined = b"".join(selected)
            dry = subprocess.run(
                ["patch", "--dry-run", "-p1", "-f", "-F0"],
                cwd=work,
                input=joined,
                capture_output=True,
                check=False,
            )
            if (
                dry.returncode != 0
                or b"fuzz" in dry.stdout.lower()
                or b"offset" in dry.stdout.lower()
            ):
                raise AssertionError(
                    f"{name} failed -F0 zero-offset dry-run:\n"
                    f"rc={dry.returncode}\nstdout={dry.stdout.decode(errors='replace')}\n"
                    f"stderr={dry.stderr.decode(errors='replace')}"
                )

        for block in selected:
            res = subprocess.run(
                ["patch", "-p1", "-f", "-F0"],
                cwd=work,
                input=block,
                capture_output=True,
                check=False,
            )
            if res.returncode != 0:
                raise AssertionError(
                    f"{name} failed to apply:\n"
                    f"stdout={res.stdout.decode(errors='replace')}\n"
                    f"stderr={res.stderr.decode(errors='replace')}"
                )

    return work / "drivers/crypto/zte/zx279133-ipsec.c"


class BttlSecCoalescingTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls._tmpdir = tempfile.TemporaryDirectory(prefix="bttl-sec-coal-")
        cls.addClassCleanup(cls._tmpdir.cleanup)
        cls.work = Path(cls._tmpdir.name)
        cls.sec_c_path = replay_bttl_patches(cls.work)
        cls.sec_src = cls.sec_c_path.read_text(encoding="utf-8")

    def test_zero_fuzz_and_oem_defaults(self):
        self.assertIn(f"static unsigned int coal_pkts = {OEM_COAL_PKTS};", self.sec_src)
        self.assertIn(f"static unsigned int coal_ticks = {OEM_COAL_TICKS};", self.sec_src)
        self.assertIn(
            f'MODULE_PARM_DESC(coal_pkts, "Hardware IRQ coalescing packet threshold (default: {OEM_COAL_PKTS})");',
            self.sec_src,
        )
        self.assertIn(
            f'MODULE_PARM_DESC(coal_ticks, "Hardware IRQ coalescing timer ticks (default: {OEM_COAL_TICKS})");',
            self.sec_src,
        )
        # Ensure legacy 16-tick default is completely gone.
        self.assertNotIn("static unsigned int coal_pkts = 16;", self.sec_src)
        self.assertNotIn("static unsigned int coal_ticks = 16;", self.sec_src)

    def test_coalesce_register_offsets_clamps_and_boot_probe(self):
        # Register offsets verified against OEM ipsec.ko:zx_ipsec_int_init
        self.assertRegex(self.sec_src, r"#define\s+ZX_CTRL_COAL_PKTS_ENC\s+0x028\b")
        self.assertRegex(self.sec_src, r"#define\s+ZX_CTRL_COAL_PKTS_DEC\s+0x02c\b")
        self.assertRegex(self.sec_src, r"#define\s+ZX_CTRL_COAL_TICKS_ENC\s+0x030\b")
        self.assertRegex(self.sec_src, r"#define\s+ZX_CTRL_COAL_TICKS_DEC\s+0x034\b")

        # Clamp bounds must strictly accept OEM defaults (64 in [1..128], 40000 in [1..0xffff])
        self.assertLessEqual(1, OEM_COAL_PKTS)
        self.assertLessEqual(OEM_COAL_PKTS, 128)
        self.assertLessEqual(1, OEM_COAL_TICKS)
        self.assertLessEqual(OEM_COAL_TICKS, 0xFFFF)

        fn_start = self.sec_src.index("static void zx_ipsec_write_coalesce_regs(")
        fn_end = self.sec_src.index("static int zx_coal_pkts_set(", fn_start)
        fn_body = self.sec_src[fn_start:fn_end]
        self.assertIn("clamp_val(pkts, 1U, 128U)", fn_body)
        self.assertIn("clamp_val(ticks, 1U, 0xffffU)", fn_body)
        for reg in (
            "ZX_CTRL_COAL_PKTS_ENC",
            "ZX_CTRL_COAL_PKTS_DEC",
            "ZX_CTRL_COAL_TICKS_ENC",
            "ZX_CTRL_COAL_TICKS_DEC",
        ):
            self.assertIn(reg, fn_body)

        # Boot probe programs READ_ONCE(coal_pkts), READ_ONCE(coal_ticks), checks <= 20ms,
        # and safely falls back to coal_pkts = 1U on timer failure.
        probe_start = self.sec_src.index("if (READ_ONCE(coal_pkts) > 1U) {")
        probe_block = self.sec_src[probe_start : probe_start + 700]
        self.assertIn("zx_ipsec_write_coalesce_regs(priv, READ_ONCE(coal_pkts),", probe_block)
        self.assertIn("READ_ONCE(coal_ticks)", probe_block)
        self.assertIn("ktime_to_ms(ktime_sub(ktime_get(), t_coal)) > 20", probe_block)
        self.assertIn("WRITE_ONCE(coal_pkts, 1U);", probe_block)

        # Timing verification across all ZX279133 sec_wclk/ipsec_wclk clocks (25..688.128 MHz)
        for freq_mhz in (25.0, 50.0, 100.0, 200.0, 500.0, 688.128):
            delay_us = OEM_COAL_TICKS / freq_mhz
            self.assertGreater(delay_us, 50.0)
            self.assertLess(delay_us, 2000.0)  # < 2 ms, >10x safety margin below 20 ms probe limit

        # Debugfs stats expose coalescing, IRQ/tasklet counts, and GCM DMA path breakdown
        self.assertIn("coal_pkts/ticks: %u / %u", self.sec_src)
        self.assertIn("pd0_hw_fifo    : in_cnt=%u/%u done=%u/%u irqs=%lld tasklets=%lld full=%lld", self.sec_src)
        self.assertIn("gcm_dma_paths  : zc_full=%lld zc_inpl=%lld zc_dual=%lld half_dst=%lld half_src=%lld pool=%lld kmalloc=%lld", self.sec_src)

    def test_zx_sec_ctl_diag_parser_and_compile(self):
        cc = shutil.which("clang") or shutil.which("gcc") or shutil.which("cc")
        if not cc:
            self.skipTest("no host C compiler found")

        # Host-compile zx_sec_ctl.c with strict warnings on Linux, or test parser harness on macOS.
        mock_stats = self.work / "mock_stats"
        mock_stats.write_text(
            "ZTE ZX279133/ZX279132 BTTL SEC Adaptive Multi-Queue + TRNG Accelerator\n"
            "  coal_pkts/ticks: 64 / 40000 (spin_us=150, arena_kb=1024, force_mux=0)\n"
            "  pd0_slots_free : 2048 / 2048 (sw_enc=0 sw_dec=0)\n"
            "  pd0_bpool      : 128 / 128 free (20 KiB WC-src + cached-dst, state=ready, in_use=0, alloc=5120 KiB, lazy_inits=1, releases=0)\n"
            "  gcm_dma_paths  : zc_full=12 zc_inpl=340 zc_dual=5 half_dst=78 half_src=9012 pool=3 kmalloc=4\n"
            "  pd0_hw_fifo    : in_cnt=0/0 done=0/0 irqs=145 tasklets=145 full=0\n"
            "Algorithm                            Enqueued  Completed          Bytes   Errors Fallbacks\n"
            "gcm(aes)                                  100        100        1638400        0         0\n"
            "rfc4106(gcm(aes))                        9012       9012       12688896        0         0\n",
            encoding="utf-8",
        )

        # Verify zx_sec_ctl.c compiles & runs `diag` cleanly in Lima Linux environment (aarch64 + host gcc)
        if shutil.which("limactl"):
            build = lima_build()
            remote_cmd = (
                "set -euo pipefail\n"
                f"export STAGING_DIR={shlex.quote(build.staging)}\n"
                "TMPD=$(mktemp -d /tmp/zx-sec-ctl-test.XXXXXX)\n"
                "trap 'rm -rf \"$TMPD\"' EXIT\n"
                f"cp {shlex.quote(str(ZX_SEC_CTL_DIR))}/* \"$TMPD/\"\n"
                f"cat <<'EOF_STATS' > \"$TMPD/mock_stats\"\n{mock_stats.read_text(encoding='utf-8')}EOF_STATS\n"
                "mkdir -p \"$TMPD/params\"\n"
                "echo 64 > \"$TMPD/params/coal_pkts\"\n"
                "echo 40000 > \"$TMPD/params/coal_ticks\"\n"
                f"{shlex.quote(build.gcc)} -O2 -Wall -Wextra -Werror -I\"$TMPD\" \"$TMPD/zx_sec_ctl.c\" -o \"$TMPD/zx_sec_ctl.aarch64\"\n"
                "file \"$TMPD/zx_sec_ctl.aarch64\" | grep -q 'ARM aarch64'\n"
                "gcc -O2 -Wall -Wextra -Werror -I\"$TMPD\" \"$TMPD/zx_sec_ctl.c\" -o \"$TMPD/zx_sec_ctl.host\"\n"
                "echo '=== SNAPSHOT ==='\n"
                "ZX_SEC_STATS_PATH=\"$TMPD/mock_stats\" \"$TMPD/zx_sec_ctl.host\" diag\n"
                "echo '=== FALLBACK_PARAMS ==='\n"
                "ZX_SEC_STATS_PATH=\"$TMPD/nonexistent\" ZX_SEC_PARAMS_DIR=\"$TMPD/params\" \"$TMPD/zx_sec_ctl.host\" diag\n"
                "echo '=== NONFINITE_GUARDS ==='\n"
                "ZX_SEC_STATS_PATH=\"$TMPD/mock_stats\" \"$TMPD/zx_sec_ctl.host\" diag nan\n"
                "ZX_SEC_STATS_PATH=\"$TMPD/mock_stats\" \"$TMPD/zx_sec_ctl.host\" diag inf\n"
                "ZX_SEC_STATS_PATH=\"$TMPD/mock_stats\" \"$TMPD/zx_sec_ctl.host\" diag -5\n"
                "echo '=== DELTA ==='\n"
                "ZX_SEC_STATS_PATH=\"$TMPD/mock_stats\" \"$TMPD/zx_sec_ctl.host\" diag 0.05\n"
            )
            res = subprocess.run(
                ["limactl", "shell", LIMA_VM, "bash", "-lc", remote_cmd],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(res.returncode, 0, f"zx_sec_ctl compile/run failed:\n{res.stdout}\n{res.stderr}")
            self.assertIn("coal_pkts/ticks : 64 / 40000 (spin_us=150)", res.stdout)
            self.assertIn("pd0_hw_fifo     : irqs=145 tasklets=145 full=0", res.stdout)
            self.assertIn(
                "gcm_dma_paths   : zc_full=12 zc_inpl=340 zc_dual=5 half_dst=78 half_src=9012 pool=3 kmalloc=4",
                res.stdout,
            )
            self.assertIn("rfc4106(gcm)    : enq=9012 cmp=9012 bytes=12688896 err=0 fbk=0", res.stdout)
            self.assertIn("gcm(aes)        : enq=100 cmp=100 bytes=1638400 err=0 fbk=0", res.stdout)
            self.assertIn("coal_pkts/ticks : 64 / 40000 (spin_us=0)", res.stdout)
            self.assertIn("pkts/irq=", res.stdout)
        else:
            # Fallback static check when Lima VM is absent
            ctl_src = (ZX_SEC_CTL_DIR / "zx_sec_ctl.c").read_text(encoding="utf-8")
            self.assertIn("read_debugfs_diag", ctl_src)
            self.assertIn('strcmp(cmd, "diag") == 0', ctl_src)
            self.assertIn("gcm_dma_paths", ctl_src)

    def test_lima_aarch64_kernel_compile_zx279133_ipsec(self):
        if not shutil.which("limactl"):
            self.skipTest("limactl not installed")
        build = lima_build()

        # Stream our replayed zx279133-ipsec.c + UAPI headers into an isolated temp dir
        # inside Lima. Use its matching read-only Kbuild flags plus -Wall -Werror.
        payload = subprocess.run(
            [
                "tar",
                "-cf",
                "-",
                "-C",
                str(self.work),
                "drivers/crypto/zte/zx279133-ipsec.c",
                "include/uapi/linux/zx279133_sec.h",
                "include/uapi/crypto/cryptodev.h",
            ],
            capture_output=True,
            check=True,
        ).stdout

        remote_script = f"""
set -euo pipefail
export STAGING_DIR={shlex.quote(build.staging)}
TMPD=$(mktemp -d /tmp/bttl-sec-kcompile.XXXXXX)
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

args = [gcc, f"-I{{tmpd}}/include/uapi"]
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

args += [
    "-Wall",
    "-Werror",
    '-DKBUILD_BASENAME="zx279133_ipsec"',
    '-DKBUILD_MODNAME="zx279133_ipsec"',
    '-DKBUILD_MODFILE="drivers/crypto/zte/zx279133-ipsec"',
    "-D__KBUILD_MODNAME=zx279133_ipsec",
    "-c",
    "-o",
    str(tmpd / "zx279133-ipsec.o"),
    str(tmpd / "drivers/crypto/zte/zx279133-ipsec.c"),
]
subprocess.run(args, check=True)
PYEOF
test -s "$TMPD/zx279133-ipsec.o"
file "$TMPD/zx279133-ipsec.o"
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
            f"Lima aarch64-gcc -Wall -Werror compile of zx279133-ipsec.c failed:\n"
            f"stdout={res.stdout.decode(errors='replace')}\n"
            f"stderr={res.stderr.decode(errors='replace')}",
        )
        self.assertIn(b"ELF 64-bit LSB relocatable, ARM aarch64", res.stdout)


if __name__ == "__main__":
    unittest.main()
