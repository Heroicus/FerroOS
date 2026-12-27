# SPDX-License-Identifier: GPL-2.0-only
"""Exercise only backup paths from the installed shell script, with a fake packer."""
import os
from pathlib import Path
import subprocess
import tempfile
import unittest


SCRIPT = Path(__file__).resolve().parents[2] / "package/base-files/files/sbin/sysupgrade"


class BackupLists(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.script = self.root / "sysupgrade"
        text = SCRIPT.read_text().split('if [ -n "$CONF_RESTORE" ]; then')[0]
        text = "\n".join(x for x in text.splitlines() if not x.startswith((". /", "include /")))
        text = text.replace("/tmp/sysupgrade.conffiles", str(self.root / "conffiles"))
        text = text.replace("/usr/sbin/ferro-upgrade", str(self.root / "packer"))
        self.script.write_text("rootfs_type() { echo overlay; }\nask_bool() { return 0; }\n"
                               "v() { :; }\nvi() { echo edited >> \"$1\"; }\n" + text + "\nexit 99\n")
        tool = self.root / "packer"
        tool.write_text("""#!/bin/sh
case "$1" in
    list)
        [ -f "$CONFFILES" ] || exit 8
        echo "$CONFFILES" >> "$TRACE"
        echo "$ITEM"
        [ "$ITEM" != fail ] || exit 9
        sleep 0.05 ;;
    pack)
        if [ -n "$CONFFILES" ]; then
            cat "$CONFFILES"
        else
            echo direct
        fi ;;
    *) exit 10 ;;
esac
""")
        tool.chmod(0o700)

    def invoke(self, item, *args):
        return subprocess.Popen(["sh", self.script, *args], stdout=subprocess.PIPE,
                                env=dict(os.environ, TRACE=str(self.root / "trace"), ITEM=item),
                                cwd=self.root, text=True)

    def test_concurrent_backup_lists_and_editor_are_private(self):
        jobs = [(str(i), self.invoke(str(i), "-l")) for i in range(6)]
        jobs.append(("edit", self.invoke("edit", "-i", "-b", "-")))
        for item, job in jobs:
            out, _ = job.communicate(timeout=10)
            self.assertEqual(job.returncode, 0)
            expected = "edited" if item == "edit" else "/etc/backup/installed_packages.txt"
            self.assertEqual(out.splitlines(), [item, expected])
        paths = (self.root / "trace").read_text().splitlines()
        self.assertEqual(len(set(paths)), len(jobs))
        self.assertFalse(list(self.root.glob("conffiles*")))

    def test_no_list_for_direct_pack_and_cleanup_on_failure(self):
        job = self.invoke("direct", "-b", "-")
        self.assertEqual(job.communicate(timeout=10)[0], "direct\n")
        self.assertEqual(job.returncode, 0)
        self.assertFalse((self.root / "trace").exists())
        for args in [("-l",), ("-i", "-b", "-")]:
            job = self.invoke("fail", *args)
            job.communicate(timeout=10)
            self.assertNotEqual(job.returncode, 0)
            self.assertFalse(list(self.root.glob("conffiles*")))


if __name__ == "__main__":
    unittest.main()
