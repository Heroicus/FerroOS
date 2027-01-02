#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Verify BTTL SEC OEM IRQ coalescing fix (257/258/259/261..268), pure-Rust zx-sec-ctl diag, and Lima aarch64 compile."""
from pathlib import Path
import json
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
sys.path.insert(0, str(ROOT / "tests"))
from ferro_test_bin import run_applet

PATCH_DIR = ROOT / "target/linux/zte/patches-7.3"
ZX_SEC_CTL_DIR = ROOT / "package/zte/zx-sec-ctl/src"
SEC_CTL_RS_DIR = ROOT / "package/ferro/ferro-rs/crates/zte-hw-utils/src/sec_ctl"
ZTE_RS_MANIFEST = ROOT / "package/ferro/ferro-rs/Cargo.toml"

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
        # Legacy C zx_sec_ctl.c is retired; UAPI headers remain preserved for kernel/ABI parity.
        self.assertFalse(
            (ZX_SEC_CTL_DIR / "zx_sec_ctl.c").exists(),
            "Legacy zx_sec_ctl.c must remain deleted after pure-Rust cutover",
        )
        for hdr in ("zx279133_sec.h", "zx_sec_sdk.h", "cryptodev.h"):
            self.assertTrue((ZX_SEC_CTL_DIR / hdr).is_file(), f"Missing UAPI header: {hdr}")

        # Verify subsequent BTTL SEC kernel patches (263 zero-copy/split-PD0, 268 direct-batch) stay intact.
        for patch_name in (
            "263-crypto-zx279133-ipsec-zerocopy-and-split-pd0.patch",
            "268-crypto-zx279133-ipsec-direct-batch-and-db-probe.patch",
        ):
            p = PATCH_DIR / patch_name
            self.assertTrue(p.is_file(), f"Missing BTTL SEC patch: {patch_name}")
            self.assertIn("drivers/crypto/zte/zx279133-ipsec.c", p.read_text(encoding="utf-8"))

        # Pure-Rust zte-hw-utils/src/sec_ctl implementation invariants (mod.rs + vectors.rs)
        mod_rs = (SEC_CTL_RS_DIR / "mod.rs").read_text(encoding="utf-8")
        vec_rs = (SEC_CTL_RS_DIR / "vectors.rs").read_text(encoding="utf-8")
        for sym in (
            "pub fn parse_debugfs_diag(",
            "pub fn parse_sec_udp_status(",
            "pub fn clamp_diag_sec(",
            "direct_fastpath",
            "pd1_dev_sec",
            "gcm_dma_paths",
        ):
            self.assertIn(sym, vec_rs)
        for sym in (
            "pub fn read_debugfs_diag_from(",
            "pub fn format_diag_snapshot_json(",
            "pub fn format_diag_delta_json(",
            "pub fn format_sec_udp_status_json(",
            "pub fn cmd_diag_with_paths_json(",
        ):
            self.assertIn(sym, mod_rs)

        # Exercise the real compiled pure-Rust `zx-sec-ctl` applet end-to-end against mock stats.
        mock_stats = self.work / "mock_stats"
        mock_stats.write_text(
            "ZTE ZX279133/ZX279132 BTTL SEC Adaptive Multi-Queue + TRNG Accelerator\n"
            "  coal_pkts/ticks: 64 / 40000 (spin_us=150, arena_kb=1024, force_mux=0)\n"
            "  pd0_slots_free : 2048 / 2048 (sw_enc=0 sw_dec=0)\n"
            "  pd0_bpool      : 128 / 128 free (20 KiB WC-src + cached-dst, state=ready, in_use=0, alloc=5120 KiB, lazy_inits=1, releases=0)\n"
            "  gcm_dma_paths  : zc_full=12 zc_inpl=340 zc_dual=5 half_dst=78 half_src=9012 pool=3 kmalloc=4\n"
            "  pd0_hw_fifo    : in_cnt=0/0 done=0/0 irqs=145 tasklets=145 full=0\n"
            "  direct_fastpath: db_batch_ok=1 batch_db=420 ops=12800 err=0 sa_active=2\n"
            "  pd1_dev_sec    : /dev/zx279133-sec [PD1] (open_fds=1 active_sess=4/256 slots_free=2044/2048 sw=2/1)\n"
            "Algorithm                            Enqueued  Completed          Bytes   Errors Fallbacks\n"
            "gcm(aes)                                  100        100        1638400        0         0\n"
            "rfc4106(gcm(aes))                        9012       9012       12688896        0         0\n",
            encoding="utf-8",
        )
        params_dir = self.work / "params"
        params_dir.mkdir(exist_ok=True)
        (params_dir / "coal_pkts").write_text("64\n", encoding="utf-8")
        (params_dir / "coal_ticks").write_text("40000\n", encoding="utf-8")

        mock_sec_udp = self.work / "mock_sec_udp"
        mock_sec_udp.write_text(
            "enabled=1 active_kid=1 direct_avail=1 link_ops=1 db_batch_ok=1\n"
            "slot0 spi=0x11223344 lport=51820 rport=51821\n"
            "slot1 spi=0xaabbccdd lport=51820 rport=51822\n"
            "tx_pkts=123456 rx_pkts=654321 icv_err=0 replay_drop=0 zc_inplace=777770 db_batch_submits=24500 fallback=0\n",
            encoding="utf-8",
        )

        # 1) Snapshot text output
        snap = run_applet(
            "zx-sec-ctl",
            "diag",
            env=dict(os.environ, ZX_SEC_STATS_PATH=str(mock_stats)),
        )
        self.assertIn("coal_pkts/ticks : 64 / 40000 (spin_us=150)", snap.stdout)
        self.assertIn("pd0_hw_fifo     : irqs=145 tasklets=145 full=0", snap.stdout)
        self.assertIn(
            "gcm_dma_paths   : zc_full=12 zc_inpl=340 zc_dual=5 half_dst=78 half_src=9012 pool=3 kmalloc=4",
            snap.stdout,
        )
        self.assertIn(
            "direct_fastpath : db_batch_ok=1 batch_db=420 ops=12800 err=0 sa_active=2",
            snap.stdout,
        )
        self.assertIn("pd1_dev_sec     : /dev/zx279133-sec [PD1]", snap.stdout)
        self.assertIn("rfc4106(gcm)    : enq=9012 cmp=9012 bytes=12688896 err=0 fbk=0", snap.stdout)
        self.assertIn("gcm(aes)        : enq=100 cmp=100 bytes=1638400 err=0 fbk=0", snap.stdout)

        # 2) Snapshot JSON output
        snap_json = run_applet(
            "zx-sec-ctl",
            "diag",
            "--json",
            env=dict(os.environ, ZX_SEC_STATS_PATH=str(mock_stats)),
        )
        parsed_diag = json.loads(snap_json.stdout)
        self.assertEqual(parsed_diag["mode"], "snapshot")
        self.assertEqual(parsed_diag["coal"], {"pkts": 64, "ticks": 40000, "spin_us": 150})
        self.assertEqual(parsed_diag["pd0_hw_fifo"]["irqs"], 145)
        self.assertTrue(parsed_diag["direct_fastpath"]["db_batch_ok"])
        self.assertEqual(parsed_diag["direct_fastpath"]["ops"], 12800)
        self.assertTrue(parsed_diag["pd1_dev_sec"]["registered"])

        # 3) Fallback sysfs params when debugfs stats file is missing
        fb = run_applet(
            "zx-sec-ctl",
            "diag",
            env=dict(
                os.environ,
                ZX_SEC_STATS_PATH=str(self.work / "nonexistent"),
                ZX_SEC_PARAMS_DIR=str(params_dir),
            ),
        )
        self.assertIn("coal_pkts/ticks : 64 / 40000 (spin_us=0)", fb.stdout)

        # 4) Non-finite & negative duration guards
        for arg in ("nan", "inf", "-5"):
            res = run_applet(
                "zx-sec-ctl",
                "diag",
                arg,
                env=dict(os.environ, ZX_SEC_STATS_PATH=str(mock_stats)),
            )
            self.assertIn("coal_pkts/ticks : 64 / 40000 (spin_us=150)", res.stdout)

        # 5) Timed delta mode
        delta = run_applet(
            "zx-sec-ctl",
            "diag",
            "0.05",
            env=dict(os.environ, ZX_SEC_STATS_PATH=str(mock_stats)),
        )
        self.assertIn("pkts/irq=", delta.stdout)

        # 6) Patch 785 sec-udp status JSON
        sec_udp = run_applet(
            "zx-sec-ctl",
            "sec-udp",
            "status",
            "--json",
            env=dict(os.environ, ZX_SEC_UDP_STATUS_PATH=str(mock_sec_udp)),
        )
        parsed_udp = json.loads(sec_udp.stdout)
        self.assertTrue(parsed_udp["enabled"])
        self.assertTrue(parsed_udp["direct_avail"])
        self.assertTrue(parsed_udp["db_batch_ok"])
        self.assertEqual(parsed_udp["slots"][0]["spi_hex"], "0x11223344")

        # 7) Run offline Rust ABI/KAT/parser parity test suite for zte-hw-utils
        target_dir = os.environ.get("CARGO_TARGET_DIR") or "/tmp/ferro-pytests-target"
        cargo_res = subprocess.run(
            [
                "cargo",
                "test",
                "--manifest-path",
                str(ZTE_RS_MANIFEST),
                "-p",
                "zte-hw-utils",
                "--test",
                "sec_ctl_parity",
                "--offline",
                "--locked",
            ],
            env=dict(os.environ, CARGO_TARGET_DIR=target_dir),
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(
            cargo_res.returncode,
            0,
            f"cargo test -p zte-hw-utils --test sec_ctl_parity failed:\n{cargo_res.stdout}\n{cargo_res.stderr}",
        )

    def test_lima_aarch64_kernel_compile_zx279133_ipsec(self):
        if not shutil.which("limactl"):
            self.skipTest("limactl not installed")
        try:
            build = lima_build()
        except RuntimeError as exc:
            self.skipTest(f"Lima build VM unavailable: {exc}")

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
