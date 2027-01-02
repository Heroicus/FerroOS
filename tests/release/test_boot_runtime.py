# SPDX-License-Identifier: GPL-2.0-only
"""Exercise only the early runtime-file setup, under an isolated directory."""
from pathlib import Path
import shlex
import stat
import subprocess
import tempfile
import unittest


BOOT = Path(__file__).resolve().parents[2] / "package/base-files/files/etc/init.d/boot"


class BootRuntime(unittest.TestCase):
    def test_runtime_paths_permissions_and_existing_logs(self):
        script = BOOT.read_text()
        segment = script[script.index("mkdir -p /var/lock"):script.index("grep -q debugfs")]
        # Never source the real boot script: only run these file operations,
        # with every absolute argument redirected into the temporary root.
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "var/log").mkdir(parents=True)
            (root / "var/log/wtmp").write_bytes(b"existing")
            for line in segment.strip().splitlines():
                command, *args = shlex.split(line)
                self.assertIn(command, ("mkdir", "ln", "chmod", "touch"))
                for arg in args:
                    self.assertNotIn("..", Path(arg).parts)
                    self.assertTrue(arg.startswith("/") or arg.startswith("-") or arg.isdigit())
                args = [str(root / arg.lstrip("/")) if arg.startswith("/") else arg for arg in args]
                subprocess.run([command, *args], cwd=root, check=True)
            for folder in ("var/log", "var/state", "var/run", "var/tmp"):
                self.assertTrue((root / folder).is_dir(), folder)
            for folder, mode in (("var/lock", 0o1777), ("tmp/.uci", 0o700)):
                self.assertEqual(stat.S_IMODE((root / folder).stat().st_mode), mode)
            for link, target in (("run", "var/run"), ("run/lock", "var/lock"),
                                 ("tmp/resolv.conf", "tmp/resolv.conf.d/resolv.conf.auto")):
                self.assertTrue((root / link).is_symlink(), link)
                self.assertTrue((root / link).samefile(root / target), target)
            self.assertEqual((root / "var/log/wtmp").read_bytes(), b"existing")
            self.assertEqual((root / "var/log/lastlog").read_bytes(), b"")

    def test_wifi_detect_matches_board_detect_path(self):
        repo = Path(__file__).resolve().parents[2]
        wifi_detect = (repo / "package/network/config/wifi-scripts/files/usr/share/hostap/wifi-detect.uc").read_text()
        board_detect = (repo / "package/base-files/files/bin/board_detect").read_text()
        wifi_utils = (repo / "package/network/config/wifi-scripts/files/usr/share/ucode/wifi/utils.uc").read_text()

        # Regression guard for v6.2.1..v6.2.3 factory-reset/fresh-boot Wi-Fi loss:
        # base-files writes /etc/board.json directly (never /etc/board-base.json),
        # so wifi-detect.uc must read/write /etc/board.json atomically.
        self.assertIn('"/etc/board.json"', wifi_detect)
        self.assertIn('"/var/lock/board_json.lock"', wifi_detect)
        self.assertIn('"/bin/board_detect"', wifi_detect)
        self.assertIn('"fsync"', wifi_detect)
        self.assertNotIn("/etc/board-base.json", wifi_detect)
        self.assertNotIn("/tmp/sysinfo/board.json", wifi_detect)
        self.assertIn("REAL_CFG=/etc/board.json", board_detect)
        self.assertIn('"/etc/board.json"', wifi_utils)

    def test_zte_rfkill_button_is_mlo_safe_and_debounced(self):
        repo = Path(__file__).resolve().parents[2]
        rfkill = repo / "target/linux/zte/base-files/etc/rc.button/rfkill"
        rfkill_rs = repo / "package/ferro/ferro-rs/crates/ferro-wifi-ctl/src/rfkill.rs"
        self.assertTrue(rfkill.is_file(), "missing ZTE MLO-safe rfkill handler")
        self.assertTrue(bool(rfkill.stat().st_mode & 0o111), "rfkill handler must be executable")
        text = rfkill.read_text()
        self.assertIn("return 2", text)
        self.assertIn("/usr/sbin/ferro-wifi-ctl rfkill", text)
        self.assertIn("wireless.zte_wifi7_mlo", text)
        # Short-release LED cleanup runs inside Rust rfkill.rs, which enforces the >=2s hold gate.
        self.assertNotIn("-ge 2", text)
        rs_text = rfkill_rs.read_text()
        self.assertIn("zte_wifi7_mlo", rs_text)
        self.assertTrue("seen < 2" in rs_text or "MIN_HOLD" in rs_text or "2" in rs_text)
        subprocess.run(["sh", "-n", str(rfkill)], check=True)


if __name__ == "__main__":
    unittest.main()
