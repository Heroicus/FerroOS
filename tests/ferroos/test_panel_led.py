# SPDX-License-Identifier: GPL-2.0-only
"""Run the shipped one-shot hook against LED class files, never a GPIO device."""
from pathlib import Path
import subprocess
import tempfile
import unittest


ROOT = Path(__file__).resolve().parents[2]
HOOK = ROOT / "package/ferro/ferro-core/files/etc/init.d/ferro-led"
HOTPLUGS = [
    ROOT / "package/ferro/ferro-core/files/etc/hotplug.d/iface/99-ferro-led",
    ROOT / "package/ferro/ferro-core/files/etc/hotplug.d/net/21-ferro-led",
    ROOT / "package/ferro/ferro-core/files/etc/hotplug.d/usb/99-ferro-led",
]


class PanelLED(unittest.TestCase):
    def _build_harness(self, root: Path) -> str:
        script = (
            HOOK.read_text()
            .replace("/sys/class/leds", "./leds")
            .replace("/sys/class/net", "./net")
            .replace("/sys/bus/usb/devices", "./usb")
            .replace("/sys/class/thermal", "./thermal")
            .replace("/proc/net/route", "./proc_route")
            .replace("/proc/net/ipv6_route", "./proc_ipv6_route")
            .replace("/etc/ipsec-gw/enabled", "./ipsec_enabled")
            .replace("/tmp/sysinfo/board_name", "./board")
            .replace("/var/run/", "./")
            .replace("/etc/init.d/led", "native_led")
        )
        script += """
uci() { test "$3" = 'system.@system[-1].leds_off' && command cat off; }
cat() { echo cat >> helpers; command cat "$@"; }
grep() { echo grep >> helpers; command grep "$@"; }
awk() { echo awk >> helpers; command awk "$@"; }
sed() { echo sed >> helpers; command sed "$@"; }
echo() { case "$1" in none) printf '[none] phy0radio';; phy0radio) printf 'none [phy0radio]';; *) printf '%s' "$1";; esac; }
native_led() { test "$1" = restart && printf '[netdev]' > leds/green:lan1/trigger; }
"$1"
"""
        return script

    def test_boot_mute_live_restore_and_dynamic_sync(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            leds = root / "leds"
            for name in (
                "green:power",
                "green:wlan",
                "green:lan1",
                "green:pon",
                "red:los",
                "green:status",
                "green:vpn",
                "green:usb",
                "red:alarm",
            ):
                led = leds / name
                led.mkdir(parents=True)
                (led / "trigger").write_text("none [timer] phy0radio")
                (led / "brightness").write_text("1")
                (led / "max_brightness").write_text("1")
            (root / "net").mkdir()
            (root / "usb").mkdir()
            (root / "thermal").mkdir()
            script = self._build_harness(root)

            def run(action, off, board="zte,g100s-17n3"):
                if board is None:
                    (root / "board").unlink(missing_ok=True)
                else:
                    (root / "board").write_text(board)
                (root / "off").write_text(str(off))
                return subprocess.run(
                    ["sh", "-c", script, "hook", action],
                    cwd=root,
                    capture_output=True,
                    text=True,
                )

            # Unsupported or missing board_name: clean exit 0, zero stderr noise
            r_other = run("boot", 1, "other")
            self.assertEqual(r_other.returncode, 0, r_other.stderr)
            self.assertEqual(r_other.stderr, "")
            self.assertFalse((root / "ferro-led.off").exists())
            r_missing = run("start", 0, None)
            self.assertEqual(r_missing.returncode, 0, r_missing.stderr)
            self.assertEqual(r_missing.stderr, "")

            # Boot mute turns every panel LED dark
            self.assertEqual(run("boot", 1).returncode, 0)
            self.assertTrue((root / "ferro-led.off").exists())
            for led in leds.iterdir():
                self.assertEqual((led / "brightness").read_text().strip(), "0")
                self.assertIn("[none]", (led / "trigger").read_text())

            # Dynamic sync while muted MUST keep all LEDs off
            (root / "net/pppoe-wan").mkdir()
            (root / "net/pppoe-wan/operstate").write_text("unknown\n")
            (root / "net/pppoe-wan/flags").write_text("0x10d1\n")
            (root / "proc_route").write_text(
                "Iface\tDestination\tGateway\tFlags\npppoe-wan\t00000000\t00000000\t0003\n"
            )
            (root / "net/xfrm0").mkdir()
            (root / "net/xfrm0/operstate").write_text("unknown\n")
            (root / "net/xfrm0/flags").write_text("0xc1\n")
            (root / "ipsec_enabled").write_text("1\n")
            (root / "net/zte-mld0/phy80211").mkdir(parents=True)
            (root / "net/zte-mld0/operstate").write_text("up\n")
            (root / "net/zte-mld0/flags").write_text("0x1303\n")
            (root / "usb/1-1").mkdir()
            (root / "usb/1-1/devnum").write_text("2\n")
            (root / "thermal/thermal_zone0").mkdir()
            (root / "thermal/thermal_zone0/temp").write_text("52000\n")

            self.assertEqual(run("sync", 1).returncode, 0)
            self.assertEqual((leds / "green:status/brightness").read_text().strip(), "0")
            self.assertEqual((leds / "green:vpn/brightness").read_text().strip(), "0")
            self.assertEqual((leds / "green:usb/brightness").read_text().strip(), "0")

            # Live restore on g100p-17n6 & g100p-17n3-256m lights power, WLAN, status, VPN, USB
            for board in ("zte,g100p-17n3-256m", "zte,g100p-17n6"):
                self.assertEqual(run("start", 0, board).returncode, 0)
                self.assertFalse((root / "ferro-led.off").exists())
                self.assertTrue((root / "ferro-led.refresh").exists())
                self.assertTrue((root / "ferro-led.refresh-fttr").exists())
                self.assertEqual((leds / "green:power/brightness").read_text().strip(), "1")
                self.assertIn("[phy0radio]", (leds / "green:wlan/trigger").read_text())
                self.assertEqual((leds / "green:wlan/brightness").read_text().strip(), "1")
                self.assertEqual((leds / "green:lan1/trigger").read_text(), "[netdev]")
                self.assertEqual((leds / "green:pon/brightness").read_text().strip(), "0")
                self.assertEqual((leds / "green:status/brightness").read_text().strip(), "1")
                self.assertEqual((leds / "green:vpn/brightness").read_text().strip(), "1")
                self.assertEqual((leds / "green:usb/brightness").read_text().strip(), "1")
                self.assertEqual((leds / "red:alarm/brightness").read_text().strip(), "0")

            # Unplug USB, drop WAN route, stop IPsec, disable WLAN, spike temp >= 85C -> dynamic LEDs update
            (root / "usb/1-1/devnum").unlink()
            (root / "proc_route").write_text("Iface\tDestination\tGateway\tFlags\n")
            (root / "ipsec_enabled").unlink()
            (root / "net/zte-mld0/operstate").write_text("down\n")
            (root / "thermal/thermal_zone0/temp").write_text("87000\n")
            self.assertEqual(run("sync", 0).returncode, 0)
            self.assertEqual((leds / "green:wlan/brightness").read_text().strip(), "0")
            self.assertEqual((leds / "green:status/brightness").read_text().strip(), "0")
            self.assertEqual((leds / "green:vpn/brightness").read_text().strip(), "0")
            self.assertEqual((leds / "green:usb/brightness").read_text().strip(), "0")
            self.assertEqual((leds / "red:alarm/brightness").read_text().strip(), "1")

            # Live mute turns everything back off; zero external forks used
            self.assertEqual(run("start", 1).returncode, 0)
            self.assertEqual((leds / "green:power/brightness").read_text().strip(), "0")
            self.assertEqual((leds / "red:alarm/brightness").read_text().strip(), "0")
            self.assertFalse((root / "helpers").exists(), "LED checks must use shell builtins")

            (leds / "green:power/max_brightness").write_text("0\n")
            self.assertEqual(run("boot", 0).returncode, 1)

    def test_hotplug_scripts_syntax(self):
        for hp in [HOOK, *HOTPLUGS]:
            self.assertTrue(hp.is_file(), f"missing {hp}")
            r = subprocess.run(["sh", "-n", str(hp)], capture_output=True, text=True)
            self.assertEqual(r.returncode, 0, f"sh -n failed for {hp}: {r.stderr}")


if __name__ == "__main__":
    unittest.main()
