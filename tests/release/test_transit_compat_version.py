#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Regression tests for GitHub Issue #63: transit.itb initramfs compat_version sync."""
import os
import stat
import subprocess
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
SCRIPT = ROOT / "target/linux/zte/zx279133/base-files/etc/board.d/05_compat-version"
RESCUE_BUILD = ROOT / "tools/g100s-17n3/build-rescue-itb.sh"
CONFIG_GEN = ROOT / "package/base-files/files/bin/config_generate"
FWTOOL_SH = ROOT / "package/base-files/files/lib/upgrade/fwtool.sh"

MTD_512M_UNIFIED = """\
dev:    size   erasesize  name
mtd0: 00300000 00040000 "u-boot"
mtd1: 00080000 00040000 "u-boot-env"
mtd2: 00280000 00040000 "others"
mtd3: 00400000 00040000 "parameter tags"
mtd4: 00400000 00040000 "wlan"
mtd5: 00800000 00040000 "usercfg"
mtd6: 00600000 00040000 "dbus"
mtd7: 01000000 00040000 "kernel"
mtd8: 1d000000 00040000 "ubi"
"""

MTD_256M_UNIFIED = """\
dev:    size   erasesize  name
mtd0: 00280000 00020000 "u-boot"
mtd7: 01000000 00020000 "kernel"
mtd8: 0d500000 00020000 "ubi"
"""

MTD_2G_AUTOEXPAND = """\
dev:    size   erasesize  name
mtd0: 00300000 00040000 "u-boot"
mtd7: 01000000 00040000 "kernel"
mtd8: 7d000000 00040000 "ubi"
"""

MTD_LEGACY_DUAL_RESCUE = """\
dev:    size   erasesize  name
mtd0: 00300000 00040000 "u-boot"
mtd6: 1c000000 00040000 "ubi"
mtd7: 01000000 00040000 "rescue"
"""

MTD_NO_UBI = """\
dev:    size   erasesize  name
mtd0: 00300000 00040000 "u-boot"
mtd7: 01000000 00040000 "kernel"
"""


class TransitCompatVersionTests(unittest.TestCase):
    def _run_detect(self, board: str, mtd_text: str) -> str:
        code = SCRIPT.read_text(encoding="utf-8")
        fn = code[code.index("detect_g100_compat_version()"):code.index("\nboard_config_update")]
        with tempfile.TemporaryDirectory() as tmp:
            mtd_path = Path(tmp) / "mtd"
            mtd_path.write_text(mtd_text, encoding="utf-8")
            proc = subprocess.run(
                ["sh", "-c", fn + '\ndetect_g100_compat_version "$1" "$2"', "_", board, str(mtd_path)],
                capture_output=True,
                text=True,
                check=True,
            )
            return proc.stdout

    def test_script_syntax_mode_and_rescue_build_gate(self):
        self.assertTrue(SCRIPT.is_file(), f"Missing {SCRIPT}")
        mode = stat.S_IMODE(SCRIPT.stat().st_mode)
        self.assertTrue(mode & 0o111, f"{SCRIPT} must be executable (got {oct(mode)})")
        subprocess.run(["sh", "-n", str(SCRIPT)], check=True)
        rescue_src = RESCUE_BUILD.read_text(encoding="utf-8")
        self.assertIn("etc/board.d/05_compat-version", rescue_src)
        # Verify config_generate reads system.compat_version emitted by ucidef_set_compat_version
        cfg_src = CONFIG_GEN.read_text(encoding="utf-8")
        self.assertIn("json_get_var compat_version compat_version", cfg_src)
        self.assertIn('uci -q set "system.@system[-1].compat_version=$compat_version"', cfg_src)

    def test_detect_matches_ferro_migrate_e1_matrix(self):
        cases = [
            # Unified 512M / 256M / 2G single-system transit.itb boots -> 2.0 (Issue #63)
            ("zte,g100s-17n3", MTD_512M_UNIFIED, "2.0"),
            ("zte,zxen-g100s-17n3", MTD_512M_UNIFIED, "2.0"),
            ("zte,g100p-17n6", MTD_512M_UNIFIED, "2.0"),
            ("zte,g100s-17n3", MTD_256M_UNIFIED, "2.0"),
            ("zte,g100s-17n3", MTD_2G_AUTOEXPAND, "2.0"),
            # Legacy dual-slot rescue layout -> 3.0 (1:1 parity with ferro-migrate E1)
            ("zte,g100s-17n3", MTD_LEGACY_DUAL_RESCUE, "3.0"),
            ("zte,g100p-17n6", MTD_LEGACY_DUAL_RESCUE, "3.0"),
            ("zte,g100p-17n3-256m", MTD_LEGACY_DUAL_RESCUE, "3.0"),
            # Dedicated legacy 256M board -> 1.0
            ("zte,g100p-17n3-256m", MTD_256M_UNIFIED, "1.0"),
            # Missing ubi partition on 17n3 -> unset (fail-safe; never claim 2.0)
            ("zte,g100s-17n3", MTD_NO_UBI, ""),
            # Non-G100 boards -> untouched (default 1.0)
            ("zte,zx279133-sr1010", MTD_512M_UNIFIED, ""),
            ("zte,f7005mv3", MTD_512M_UNIFIED, ""),
        ]
        for board, mtd, expected in cases:
            with self.subTest(board=board, expected=expected):
                self.assertEqual(self._run_detect(board, mtd), expected)

    def test_transit_board_detect_populates_compat_2_0_and_passes_fwtool_major_check(self):
        """End-to-end simulation of transit.itb board_detect -> system.compat_version=2.0 -> fwtool check."""
        code = SCRIPT.read_text(encoding="utf-8")
        # Strip real /lib/functions/* includes to run in host temp dir with faithful shims
        body = code[code.index("detect_g100_compat_version()"):]
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            mtd_path = root / "mtd"
            mtd_path.write_text(MTD_512M_UNIFIED, encoding="utf-8")
            out_compat = root / "compat.out"
            shim = f"""\
set -eu
OUT="{out_compat}"
board_name() {{ printf '%s' "zte,g100s-17n3"; }}
board_config_update() {{ :; }}
board_config_flush() {{ :; }}
ucidef_set_compat_version() {{ printf '%s' "$1" > "$OUT"; }}
"""
            patched = body.replace("/proc/mtd", str(mtd_path))
            subprocess.run(["sh", "-c", shim + patched], check=True)
            devicecompat = out_compat.read_text(encoding="utf-8")
            self.assertEqual(devicecompat, "2.0")

            # Verify exact fwtool.sh major-version gate passes for a 2.0 sysupgrade image
            fwtool_src = FWTOOL_SH.read_text(encoding="utf-8")
            self.assertIn('[ "${devicecompat%.*}" != "${imagecompat%.*}" ]', fwtool_src)
            gate = subprocess.run(
                [
                    "sh",
                    "-c",
                    'devicecompat="$1"; imagecompat="$2"; [ "${devicecompat%.*}" = "${imagecompat%.*}" ]',
                    "_",
                    devicecompat,
                    "2.0",
                ],
                check=False,
            )
            self.assertEqual(gate.returncode, 0)


if __name__ == "__main__":
    unittest.main()
