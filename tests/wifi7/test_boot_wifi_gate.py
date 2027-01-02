#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Host regression tests for the FerroOS cold-boot Wi-Fi readiness gate.

Covers:
1. WAN default route early release (`watch` + `97-ferro-wifi-gate` iface hotplug).
2. Offline / unplugged fiber fail-safe timeout release (both wait timeout and max_boot_sec ceiling).
3. Pure bridge / fresh factory (no routed WAN) immediate release after boot done.
4. Post-release zero-interception / zero-delay on subsequent reloads and hotplugs.
5. Keep-config upgrade compatibility (missing `wifi_boot_gate` section in `/etc/config/ferroos` defaults ON).
6. Explicit UCI disable (`enabled='0'`) and failsafe (`/tmp/.failsafe`) bypass.
7. `11-wifi-up-oneshot`, `97-ferro-wifi-gate`, and `ferro-wifi-gate` init script behavior & packaging contracts.
8. `wireless.uc` & `wireless-device.uc` ucode hook contract (and live ucode VM execution when host `ucode` exists).
"""
from __future__ import annotations

import json
import os
from pathlib import Path
import shutil
import stat
import subprocess
import sys
import tempfile
import threading
import time
import unittest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tests"))
from ferro_test_bin import install_applet_symlinks, parse_uci_file, run_applet

FERROOS_CFG = ROOT / "package/ferro/ferro-core/files/etc/config/ferroos"
ZTE_CORE_MK = ROOT / "package/ferro/ferro-core/Makefile"
GATE_INIT = ROOT / "package/ferro/ferro-core/files/etc/init.d/ferro-wifi-gate"
GATE_HOTPLUG = ROOT / "package/ferro/ferro-core/files/etc/hotplug.d/iface/97-ferro-wifi-gate"
WIFI_UP_ONESHOT = ROOT / "package/network/config/wifi-scripts/files/etc/hotplug.d/ieee80211/11-wifi-up-oneshot"
WIRELESS_UC = ROOT / "package/network/config/wifi-scripts/files/lib/netifd/wireless.uc"
WIRELESS_DEV_UC = ROOT / "package/network/config/wifi-scripts/files/lib/netifd/wireless-device.uc"
UCODE = shutil.which("ucode")

SAMPLE_WIRELESS = """\
config wifi-device 'radio0'
\toption type 'mac80211'
\toption band '2g'

config wifi-device 'radio1'
\toption type 'mac80211'
\toption band '5g'
"""

PPPOE_NETWORK = """\
config interface 'loopback'
\toption proto 'static'

config interface 'lan'
\toption proto 'static'
\toption ipaddr '192.168.10.1'

config interface 'wan'
\toption proto 'pppoe'
\toption device 'pon'
"""

BRIDGE_NETWORK = """\
config interface 'loopback'
\toption proto 'static'

config interface 'lan'
\toption proto 'static'
\toption ipaddr '192.168.10.1'

config interface 'wan'
\toption proto 'pppoe'
\toption disabled '1'
\toption auto '0'

config interface 'wan_bridge'
\toption proto 'none'
"""

V4_ROUTE_NONE = (
    "Iface\tDestination\tGateway\tFlags\tRefCnt\tUse\tMetric\tMask\tMTU\tWindow\tIRTT\n"
    "br-lan\t000AA8C0\t00000000\t0001\t0\t0\t0\t00FFFFFF\t0\t0\t0\n"
)

V4_ROUTE_UP = (
    "Iface\tDestination\tGateway\tFlags\tRefCnt\tUse\tMetric\tMask\tMTU\tWindow\tIRTT\n"
    "pppoe-wan\t00000000\t00000000\t0001\t0\t0\t0\t00000000\t0\t0\t0\n"
    "br-lan\t000AA8C0\t00000000\t0001\t0\t0\t0\t00FFFFFF\t0\t0\t0\n"
)


class BootWifiGateTests(unittest.TestCase):
    def make_env(
        self,
        *,
        ferroos_uci: str | None = None,
        network_uci: str = PPPOE_NETWORK,
        wireless_uci: str = SAMPLE_WIRELESS,
        uptime: str = "34.50 61.20\n",
        v4_route: str = V4_ROUTE_NONE,
        ubus_status_out: str = '{"radio0":{"up":false},"radio1":{"up":false}}',
    ):
        tmp = tempfile.TemporaryDirectory(prefix="ferro-wifi-gate-")
        self.addCleanup(tmp.cleanup)
        root = Path(tmp.name) / "root"
        bin_dir = Path(tmp.name) / "bin"
        for sub in ("etc/config", "proc/net", "var/run", "var/lock", "tmp"):
            (root / sub).mkdir(parents=True, exist_ok=True)
        bin_dir.mkdir(parents=True, exist_ok=True)

        if ferroos_uci is not None:
            (root / "etc/config/ferroos").write_text(ferroos_uci, encoding="utf-8")
        (root / "etc/config/network").write_text(network_uci, encoding="utf-8")
        (root / "etc/config/wireless").write_text(wireless_uci, encoding="utf-8")
        (root / "proc/uptime").write_text(uptime, encoding="utf-8")
        (root / "proc/net/route").write_text(v4_route, encoding="utf-8")

        install_applet_symlinks(bin_dir, ("ferro-ops",))

        ubus_log = Path(tmp.name) / "ubus.log"
        ubus_mock = bin_dir / "ubus"
        ubus_mock.write_text(
            "#!/bin/sh\n"
            f'printf "%s\\n" "$*" >> "{ubus_log}"\n'
            'case "$*" in\n'
            f'  *"network.wireless status"*) printf \'%s\\n\' \'{ubus_status_out}\'; exit 0 ;;\n'
            'esac\n'
            "exit 0\n",
            encoding="utf-8",
        )
        ubus_mock.chmod(0o755)

        logger_log = Path(tmp.name) / "logger.log"
        logger_mock = bin_dir / "logger"
        logger_mock.write_text(
            "#!/bin/sh\n"
            f'printf "%s\\n" "$*" >> "{logger_log}"\n'
            "exit 0\n",
            encoding="utf-8",
        )
        logger_mock.chmod(0o755)

        wifi_log = Path(tmp.name) / "wifi.log"
        wifi_mock = bin_dir / "wifi"
        wifi_mock.write_text(
            "#!/bin/sh\n"
            f'printf "%s\\n" "$*" >> "{wifi_log}"\n'
            '[ "$1" = "isup" ] && exit 1\n'
            "exit 0\n",
            encoding="utf-8",
        )
        wifi_mock.chmod(0o755)

        env = dict(os.environ, PATH=f"{bin_dir}:{os.environ.get('PATH', '')}")
        return root, bin_dir, ubus_log, wifi_log, env

    def test_packaging_permissions_and_default_config_contracts(self):
        self.assertEqual(stat.S_IMODE(GATE_INIT.stat().st_mode), 0o755)
        for script in (GATE_INIT, GATE_HOTPLUG, WIFI_UP_ONESHOT):
            subprocess.run(["sh", "-n", str(script)], check=True)

        parsed = parse_uci_file(FERROOS_CFG)
        self.assertEqual(parsed["migration"]["schema_version"], "0")
        self.assertEqual(parsed["wifi_boot_gate"]["enabled"], "1")
        self.assertEqual(parsed["wifi_boot_gate"]["timeout"], "30")
        self.assertEqual(parsed["wifi_boot_gate"]["max_boot_sec"], "75")

        mk = ZTE_CORE_MK.read_text(encoding="utf-8")
        self.assertIn("./files/etc/init.d/ferro-wifi-gate", mk)
        self.assertIn("./files/etc/hotplug.d/iface/97-ferro-wifi-gate", mk)

        init_src = GATE_INIT.read_text(encoding="utf-8")
        self.assertIn("START=99", init_src)
        self.assertIn("USE_PROCD=1", init_src)
        self.assertIn("wifi-boot-gate watch", init_src)
        self.assertIn("is_ram_rescue", init_src)

    def test_keep_config_upgrade_missing_section_defaults_enabled(self):
        legacy_ferroos = "config migration 'migration'\n\toption schema_version '14'\n\toption last_firmware '6.1.2'\n"
        root, _, _, _, env = self.make_env(ferroos_uci=legacy_ferroos)

        rc_hold = run_applet("ferro-ops", "wifi-boot-gate", "is-holding", "--root", str(root), check=False, env=env)
        self.assertEqual(rc_hold.returncode, 0, "keep-config legacy ferroos must default to holding")

        st = json.loads(
            run_applet("ferro-ops", "wifi-boot-gate", "status", "--root", str(root), env=env).stdout
        )
        self.assertTrue(st["enabled"])
        self.assertTrue(st["holding"])
        self.assertFalse(st["ready"])
        self.assertEqual(st["timeout"], 30)
        self.assertEqual(st["max_boot_sec"], 75)

    def test_wan_ready_releases_early_and_blocks_premature_hotplug_bringup(self):
        root, bin_dir, ubus_log, wifi_log, env = self.make_env(
            ferroos_uci=FERROOS_CFG.read_text(encoding="utf-8"),
        )
        oneshot_marker = root / "tmp/.wifi-up"
        hp_env = dict(
            env,
            ACTION="add",
            WIFI_UP_MARKER=str(oneshot_marker),
            WIFI_BIN=str(bin_dir / "wifi"),
            FERRO_WIFI_BOOT_READY=str(root / "var/run/ferro-wifi-boot-ready"),
            FERRO_OPS_BIN=str(bin_dir / "ferro-ops"),
            FERRO_WIFI_GATE_ROOT=str(root),
        )

        # 1. During cold boot before WAN is up, 11-wifi-up-oneshot MUST defer cleanly.
        subprocess.run(["sh", str(WIFI_UP_ONESHOT)], env=hp_env, check=True)
        self.assertFalse(oneshot_marker.exists())
        self.assertFalse(wifi_log.exists())

        # 2. iface hotplug BEFORE boot-done MUST NOT release prematurely even if route appears.
        (root / "proc/net/route").write_text(V4_ROUTE_UP, encoding="utf-8")
        iface_env = dict(
            env,
            ACTION="ifup",
            INTERFACE="wan",
            FERRO_WIFI_BOOT_READY=str(root / "var/run/ferro-wifi-boot-ready"),
            FERRO_BOOT_DONE=str(root / "var/run/ferro-boot-done"),
            FERRO_OPS_BIN=str(bin_dir / "ferro-ops"),
            FERRO_WIFI_GATE_ROOT=str(root),
            FERRO_WIFI_GATE_SYNC="1",
        )
        subprocess.run(["sh", str(GATE_HOTPLUG)], env=iface_env, check=True)
        self.assertFalse((root / "var/run/ferro-wifi-boot-ready").exists())
        self.assertFalse(ubus_log.exists())

        # 3. Reset route to down, start watch in background, then bring WAN up after 120ms.
        (root / "proc/net/route").write_text(V4_ROUTE_NONE, encoding="utf-8")

        def bring_wan_up():
            time.sleep(0.12)
            (root / "proc/net/route").write_text(V4_ROUTE_UP, encoding="utf-8")

        t = threading.Thread(target=bring_wan_up)
        t.start()
        t0 = time.monotonic()
        res = run_applet(
            "ferro-ops",
            "wifi-boot-gate",
            "watch",
            "--root",
            str(root),
            "--poll-ms",
            "30",
            "--timeout-ms",
            "5000",
            env=env,
        )
        elapsed = time.monotonic() - t0
        t.join(timeout=2)

        self.assertEqual(res.returncode, 0)
        self.assertLess(elapsed, 2.0, "WAN ready must release immediately, not wait for timeout")
        ready_text = (root / "var/run/ferro-wifi-boot-ready").read_text(encoding="utf-8")
        self.assertIn("reason=wan_ready", ready_text)
        self.assertTrue((root / "var/run/ferro-boot-done").exists())

        calls = ubus_log.read_text(encoding="utf-8").splitlines()
        self.assertEqual(sum("network.wireless retry" in c for c in calls), 1)

        # 4. After release: zero interception on is-holding, hotplug, second watch, and 11-wifi-up-oneshot.
        rc_after = run_applet("ferro-ops", "wifi-boot-gate", "is-holding", "--root", str(root), check=False, env=env)
        self.assertEqual(rc_after.returncode, 1)

        subprocess.run(["sh", str(GATE_HOTPLUG)], env=iface_env, check=True)
        run_applet("ferro-ops", "wifi-boot-gate", "watch", "--root", str(root), env=env)
        self.assertEqual(len(ubus_log.read_text(encoding="utf-8").splitlines()), len(calls))

        subprocess.run(["sh", str(WIFI_UP_ONESHOT)], env=hp_env, check=True)
        self.assertTrue(oneshot_marker.exists())
        self.assertEqual(wifi_log.read_text(encoding="utf-8").splitlines(), ["isup", "up"])

    def test_offline_timeout_failsafe_releases_wifi_without_deadlock(self):
        root, _, ubus_log, _, env = self.make_env(
            ferroos_uci=FERROOS_CFG.read_text(encoding="utf-8"),
            v4_route=V4_ROUTE_NONE,
        )
        res = run_applet(
            "ferro-ops",
            "wifi-boot-gate",
            "watch",
            "--root",
            str(root),
            "--poll-ms",
            "25",
            "--timeout-ms",
            "120",
            env=env,
        )
        self.assertEqual(res.returncode, 0)
        ready_text = (root / "var/run/ferro-wifi-boot-ready").read_text(encoding="utf-8")
        self.assertIn("reason=timeout", ready_text)
        calls = ubus_log.read_text(encoding="utf-8").splitlines()
        self.assertEqual(sum("network.wireless retry" in c for c in calls), 1)

    def test_bridge_mode_and_disabled_and_failsafe_never_stall(self):
        # 1. Pure bridge mode (no routed WAN) releases immediately after S99.
        root_br, _, ubus_br, _, env_br = self.make_env(
            ferroos_uci=FERROOS_CFG.read_text(encoding="utf-8"),
            network_uci=BRIDGE_NETWORK,
            v4_route=V4_ROUTE_NONE,
        )
        run_applet("ferro-ops", "wifi-boot-gate", "watch", "--root", str(root_br), "--timeout-ms", "5000", env=env_br)
        self.assertIn("reason=no_routed_wan", (root_br / "var/run/ferro-wifi-boot-ready").read_text(encoding="utf-8"))
        self.assertEqual(sum("network.wireless retry" in c for c in ubus_br.read_text(encoding="utf-8").splitlines()), 1)

        # 2. Explicitly disabled via UCI -> zero holding.
        root_off, bin_off, _, wifi_off, env_off = self.make_env(
            ferroos_uci="config wifi_boot_gate 'wifi_boot_gate'\n\toption enabled '0'\n",
        )
        rc_off = run_applet("ferro-ops", "wifi-boot-gate", "is-holding", "--root", str(root_off), check=False, env=env_off)
        self.assertEqual(rc_off.returncode, 1)
        subprocess.run(
            ["sh", str(WIFI_UP_ONESHOT)],
            env=dict(
                env_off,
                ACTION="add",
                WIFI_UP_MARKER=str(root_off / "tmp/.wifi-up"),
                WIFI_BIN=str(bin_off / "wifi"),
                FERRO_WIFI_BOOT_READY=str(root_off / "var/run/ferro-wifi-boot-ready"),
                FERRO_OPS_BIN=str(bin_off / "ferro-ops"),
                FERRO_WIFI_GATE_ROOT=str(root_off),
            ),
            check=True,
        )
        self.assertEqual(wifi_off.read_text(encoding="utf-8").splitlines(), ["isup", "up"])

        # 3. Failsafe mode -> zero holding.
        root_fs, _, _, _, env_fs = self.make_env(ferroos_uci=FERROOS_CFG.read_text(encoding="utf-8"))
        (root_fs / "tmp/.failsafe").write_text("", encoding="utf-8")
        rc_fs = run_applet("ferro-ops", "wifi-boot-gate", "is-holding", "--root", str(root_fs), check=False, env=env_fs)
        self.assertEqual(rc_fs.returncode, 1)

    def test_hotplug_probe_releases_immediately_once_boot_done(self):
        root, bin_dir, ubus_log, _, env = self.make_env(
            ferroos_uci=FERROOS_CFG.read_text(encoding="utf-8"),
            v4_route=V4_ROUTE_UP,
        )
        (root / "var/run/ferro-boot-done").write_text("uptime=34\n", encoding="utf-8")
        iface_env = dict(
            env,
            ACTION="ifup",
            INTERFACE="wan",
            FERRO_WIFI_BOOT_READY=str(root / "var/run/ferro-wifi-boot-ready"),
            FERRO_BOOT_DONE=str(root / "var/run/ferro-boot-done"),
            FERRO_OPS_BIN=str(bin_dir / "ferro-ops"),
            FERRO_WIFI_GATE_ROOT=str(root),
            FERRO_WIFI_GATE_SYNC="1",
        )
        subprocess.run(["sh", str(GATE_HOTPLUG)], env=iface_env, check=True)
        self.assertIn("reason=iface_wan", (root / "var/run/ferro-wifi-boot-ready").read_text(encoding="utf-8"))
        self.assertEqual(sum("network.wireless retry" in c for c in ubus_log.read_text(encoding="utf-8").splitlines()), 1)

    def test_netifd_wireless_uc_hook_order_and_contracts(self):
        w_src = WIRELESS_UC.read_text(encoding="utf-8")
        wd_src = WIRELESS_DEV_UC.read_text(encoding="utf-8")

        # Keep test_mld_reload.py's slice untouched between mlo_vif_macaddr and update_config.
        mlo_idx = w_src.index("function mlo_vif_macaddr(")
        upd_idx = w_src.index("function update_config(")
        self.assertNotIn("boot_gate", w_src[mlo_idx:upd_idx])

        # ucode functions are lexically scoped (non-hoisted): verify declaration-before-use ordering.
        hostapd_mlo_idx = w_src.index("function hostapd_update_mlo()")
        fallback_idx = w_src.index("function boot_gate_fallback_release()")
        hold_idx = w_src.index("function boot_gate_hold(")
        init_idx = w_src.index("function config_init(uci)")
        self.assertLess(hostapd_mlo_idx, fallback_idx)
        self.assertLess(fallback_idx, hold_idx)
        self.assertLess(hold_idx, init_idx)

        self.assertIn("boot_gate_load_config(uci);", w_src[init_idx:])
        self.assertIn('boot_gate_mark_ready("manual_up");', w_src)
        self.assertIn("wireless.boot_gate_hold = boot_gate_hold;", w_src)
        self.assertIn("netifd.wireless.boot_gate_hold && netifd.wireless.boot_gate_hold(this)", wd_src)

    @unittest.skipUnless(UCODE, "requires host ucode")
    def test_netifd_wireless_uc_live_vm_hold_release_and_reload(self):
        with tempfile.TemporaryDirectory(prefix="ferro-ucode-gate-") as tmp:
            tdir = Path(tmp)
            ready = tdir / "ferro-wifi-boot-ready"
            failsafe = tdir / "failsafe"
            init_file = tdir / "ferro-wifi-gate"
            uptime = tdir / "uptime"
            init_file.write_text("#!/bin/sh\n", encoding="utf-8")
            uptime.write_text("25.00 40.00\n", encoding="utf-8")

            w_src = WIRELESS_UC.read_text(encoding="utf-8")
            start = w_src.index("const BOOT_GATE_READY_FILE =")
            end = w_src.index("function config_init(uci)")
            snippet = (
                w_src[start:end]
                .replace('"/var/run/ferro-wifi-boot-ready"', json.dumps(str(ready)))
                .replace('"/tmp/.failsafe"', json.dumps(str(failsafe)))
                .replace('"/etc/init.d/ferro-wifi-gate"', json.dumps(str(init_file)))
                .replace('"/proc/uptime"', json.dumps(str(uptime)))
            )
            prog = (
                'import { access, readfile, writefile } from "fs";\n'
                'let retries = 0, timers = [], cancelled = 0, mlo_updates = 0;\n'
                'let netifd = { L_WARNING: 4, log: () => {}, wireless: {} };\n'
                'let wireless = netifd.wireless = { devices: { radio0: { retry_setup: () => { retries++; } } } };\n'
                'let uloop = { timer: (ms, cb) => { let t = { ms, cb, cancel: () => { cancelled++; } }; push(timers, t); return t; } };\n'
                'function hostapd_update_mlo() { mlo_updates++; }\n'
                + snippet
                + """
// 1. Keep-config ferroos (missing wifi_boot_gate) defaults ON and holds during early boot.
let legacy_uci = { get_all: (pkg) => pkg == "ferroos" ? { migration: { ".type": "migration", schema_version: "14" } } : null };
boot_gate_load_config(legacy_uci);
assert(boot_gate.enabled == true && boot_gate.max_boot_sec == 75);
assert(boot_gate_hold(null) == true);
assert(length(timers) == 1 && timers[0].ms == 51000);

// 2. Writing ready marker immediately unblocks subsequent reloads & cancels fallback timer.
writefile(BOOT_GATE_READY_FILE, "reason=wan_ready\\nuptime=38\\n");
assert(boot_gate_hold(null) == false);
assert(cancelled == 1 && boot_gate.ready == true);
// Repeated reload checks are zero-intercept.
assert(boot_gate_hold(null) == false);

// 3. Fallback timer fires if external watcher never released.
boot_gate.ready = false;
boot_gate.logged = false;
boot_gate.timer = null;
system(["rm", "-f", BOOT_GATE_READY_FILE]);
boot_gate_load_config({ get_all: () => ({ wifi_boot_gate: { ".type": "wifi_boot_gate", enabled: "1", timeout: "20", max_boot_sec: "45" } }) });
assert(boot_gate.max_boot_sec == 45);
assert(boot_gate_hold(null) == true);
let cb = timers[length(timers) - 1].cb;
cb();
assert(boot_gate.ready == true && retries == 1 && mlo_updates == 1 && access(BOOT_GATE_READY_FILE, "r"));
"""
            )
            subprocess.run([UCODE, "-e", prog], check=True)


if __name__ == "__main__":
    unittest.main()
