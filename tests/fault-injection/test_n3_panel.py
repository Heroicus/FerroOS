# SPDX-License-Identifier: GPL-2.0-only
"""Exercise G100 panel labels through the actual normal and recovery DTS includes."""
from pathlib import Path
import re
import subprocess
import tempfile
import unittest

ZTE = Path(__file__).resolve().parents[2] / "target/linux/zte"
DTS = ZTE / "files/arch/arm64/boot/dts/zte"
LEDS = ZTE / "zx279133/base-files/etc/board.d/01_leds"
MARKER = "zte,lan-panel-v1"
N3 = "g100s-17n3"
BOARDS = (N3, "g100p-17n3-256m", "g100p-17n6")


def preprocess(path, tmp):
    # Kernel dt-bindings are not shipped with a pristine host checkout. Only
    # stub their constants; use the actual board, SoC and parent include files.
    for src in DTS.glob("zx279133*.dts*"):
        for header in re.findall(r'^#include <(dt-bindings/[^>]+)>', src.read_text(), re.M):
            stub = tmp / header
            stub.parent.mkdir(parents=True, exist_ok=True)
            stub.touch()
    return subprocess.check_output(
        ["cc", "-E", "-P", "-nostdinc", "-undef", "-D__DTS__", "-x", "assembler-with-cpp",
         "-I", str(tmp), str(path)], text=True)


class PanelTests(unittest.TestCase):
    def test_ge_and_led_maps(self):
        with tempfile.TemporaryDirectory() as root:
            for board in BOARDS:
                order = (2, 3, 4, 5) if board == N3 else (5, 2, 3, 4)
                for suffix in ("", "-migrate"):
                    with self.subTest(board=board, image=suffix or "normal"):
                        src = preprocess(DTS / f"zx279133-zte-{board}{suffix}.dts", Path(root))
                        # PHY assignments are split between the SoC template
                        # and the board overlay. Only interface names move.
                        blocks = re.findall(r"(?:direct_ge_ports:\s*ge-ports|&direct_ge_ports)"
                                            r"\s*\{((?:[^{}]|\{[^{}]*\})*)\}", src)
                        ports = {}
                        for idx, body in re.findall(r"port@(\d+)\s*\{([^{}]*)\}", "\n".join(blocks)):
                            ports[int(idx)] = ports.get(int(idx), "") + body
                        self.assertEqual(set(ports), set(range(4)))
                        for idx, lan in enumerate(order):
                            body = ports[idx]
                            self.assertEqual(re.findall(r'label\s*=\s*"([^"]+)"', body), [f"lan{lan}"])
                            self.assertRegex(body, rf"\breg\s*=\s*<{idx}>;")
                            self.assertRegex(body, rf"phy-handle\s*=\s*<&phy{10 + idx}>;")
                            self.assertRegex(src, rf"phy{10 + idx}:\s*ethernet-phy@{10 + idx:x}"
                                                  rf"\s*\{{[^{{}}]*\breg\s*=\s*<0x{10 + idx:x}>;")
                        self.assertRegex(src, r'zx201_lan:\s*port@3\s*\{[^{}]*label\s*=\s*"lan1"')
                        self.assertEqual(src.count(MARKER), int(board == N3))
                        if board == N3:
                            self.assertRegex(src, rf"/\s*\{{[^{{}}]*{MARKER}\s*;")
                        self.assertNotRegex(src, r"&pca9535_0\s+15\b")
                        leds = re.findall(r"led-lan(\d+)\s*\{([^{}]*)\}", src)
                        expected = {1: 10, **dict(zip(order, (12, 13, 14)))}
                        self.assertCountEqual([int(n) for n, _ in leds], expected.keys())
                        for n, body in leds:
                            self.assertRegex(body, rf'label\s*=\s*"green:lan{n}";')
                            self.assertRegex(body, rf"function-enumerator\s*=\s*<{n}>;")
                            self.assertRegex(body, rf"gpios\s*=\s*<&pca9535_0 {expected[int(n)]} GPIO_ACTIVE_LOW>;")

    def test_board_led_bindings_follow_running_tree(self):
        # Run board.d with an isolated mock DT (including the empty flag file).
        script = re.sub(r"^\. /lib/functions/.*$", "", LEDS.read_text(), flags=re.M)
        script = script.replace("/proc/device-tree/", "./")
        stub = r"""
board_config_update() { :; }
board_config_flush() { :; }
board_name() { echo "$BOARD"; }
ucidef_set_led_netdev() { echo "$@"; }
"""
        for board in (*BOARDS, "zxen-g100s-17n3"):
            for marked in ((True, False) if board in (N3, "zxen-g100s-17n3") else (False,)):
                with self.subTest(board=board, marked=marked), tempfile.TemporaryDirectory() as tmp:
                    if marked:
                        (Path(tmp) / MARKER).touch()
                    result = subprocess.check_output(["sh", "-eu", "-c", stub + script],
                                                     cwd=tmp, text=True, env={"BOARD": "zte," + board})
                    self.assertCountEqual(result.splitlines(), [
                        f"lan{i} LAN{i} green:lan{i} lan{i} link" for i in (1, 2, 3, 4 if marked else 5)
                    ])

    def test_board_led_bindings_follow_chosen_bootargs_vid(self):
        script = re.sub(r"^\. /lib/functions/.*$", "", LEDS.read_text(), flags=re.M)
        script = script.replace("/proc/device-tree/", "./")
        stub = r"""
board_config_update() { :; }
board_config_flush() { :; }
board_name() { echo "$BOARD"; }
ucidef_set_led_netdev() { echo "$@"; }
"""
        cases = [
            # (bootargs_bytes, stale_marker_present, expected_fourth_lan)
            (b"console=ttyS0,115200 vid=10 patch=9ff70000\0", True, 5),
            (b"console=ttyS0,115200 vid=10 patch=9ff70000\0", False, 5),
            (b"console=ttyS0,115200 vid=14 patch=9ff70000\0", False, 4),
            (b"console=ttyS0,115200 vid=14 patch=9ff70000\0", True, 4),
            (b"root=/dev/mtdblock8;vid=11;mem=512M\0", True, 5),
            (b"vid=14 vid=10\0", True, 5),
            (b"myvid=10 vid=10x\0", True, 4),
            (b"myvid=14 vid=14x\0", False, 5),
        ]
        for bootargs, marked, expected in cases:
            with self.subTest(bootargs=bootargs, marked=marked), tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp)
                if marked:
                    (root / MARKER).touch()
                (root / "chosen").mkdir()
                (root / "chosen/bootargs").write_bytes(bootargs)
                result = subprocess.check_output(
                    ["sh", "-eu", "-c", stub + script],
                    cwd=tmp, text=True, env={"BOARD": "zte," + N3},
                )
                self.assertCountEqual(result.splitlines(), [
                    f"lan{i} LAN{i} green:lan{i} lan{i} link" for i in (1, 2, 3, expected)
                ])


if __name__ == "__main__":
    unittest.main()
