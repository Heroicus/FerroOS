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


if __name__ == "__main__":
    unittest.main()
