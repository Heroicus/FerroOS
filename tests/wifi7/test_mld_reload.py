# SPDX-License-Identifier: GPL-2.0-only
"""Offline netifd/hostapd MLD contract. Use the real ucode VM, not a JS translation."""
import json
from pathlib import Path
import shutil
import subprocess
import unittest

ROOT = Path(__file__).resolve().parents[2]
WIFI = ROOT / "package/network/config/wifi-scripts"
SHARE = WIFI / "files-ucode/usr/share"
AP = ROOT / "package/network/services/hostapd/files/hostapd.uc"
SCHEMA = SHARE / "schema/wireless.wifi-iface.json"
UCODE = shutil.which("ucode")


class MldReload(unittest.TestCase):
    def test_radio_macaddr_schema(self):
        prop = json.loads(SCHEMA.read_text())["properties"]["radio_macaddr"]
        self.assertEqual((prop["type"], prop["items"]["type"]), ("array", "string"))
        self.assertNotIn("default", prop)

    @unittest.skipUnless(UCODE, "requires host ucode")
    def test_radio_macaddr_validation(self):
        wireless = (WIFI / "files/lib/netifd/wireless.uc").read_text()
        select = wireless[wireless.index("function mlo_vif_macaddr("):wireless.index("function update_config(")]
        validate = (SHARE / "ucode/wifi/validate.uc").read_text()
        body = validate[validate.index("function abort("):].replace("export function", "function")
        prog = """
let schemas = { iface: spec.properties };
let notices = [];
function log(msg) { push(notices, msg); }
""" + select + body + """
let devices = [ "radio0", "radio1" ];
let addresses = [ "02:00:00:00:00:01", "02:00:00:00:00:02" ];
for (let i, dev in devices) {
    let cfg = { radio_macaddr: addresses };
    mlo_vif_macaddr(cfg, devices, dev);
    validate("iface", cfg);
    assert(cfg.macaddr == addresses[i]);
}
assert(!length(notices));
validate("iface", { unrecognised_option: 1 });
assert(length(notices) == 1);
"""
        subprocess.run([UCODE, "-F", f"spec={SCHEMA}", "-e", prog], check=True)

    @unittest.skipUnless(UCODE, "requires host ucode")
    def test_remove_last_link_before_netdev(self):
        subprocess.run([UCODE, "-cdynlink=common,dynlink=fs,dynlink=uloop", "-o", "/dev/null", AP], check=True)
        # Only imports and I/O are mocked. Enter via the registered ubus handlers.
        src = AP.read_text()
        common = (WIFI / "files/usr/share/hostap/common.uc").read_text()
        start = common.index("function txpower_mld(")
        limiter = common[start:common.index("\n}", start) + 2]
        macaddr = common[common.index("function macaddr_args("):common.index("const phy_proto =")]
        prog = limiter + "\n" + macaddr + """
let powers = [];
let logs = [];
assert(txpower_mld([ 14, 17 ]) == 17);
assert(txpower_mld([ 17, 14 ]) == 17);
assert(txpower_mld([ null, 14 ]) == -1);
assert(txpower_mld([ -1, 23 ]) == -1);
assert(txpower_mld([ null, null ]) == null);
assert(txpower_mld([ 20 ]) == 20);
function wdev_set_txpower(name, limit) { push(powers, [name, limit]); }
let events = [];
let api;
let libubus = {
    connect: () => ({
        defer: () => ({ abort: () => {} }),
        publish: (name, methods) => { if (name == "hostapd") api = methods; }
    }),
    guard: () => {}
};
let hostapd = {
    data: {}, bss: {}, interfaces: {}, getpid: () => 1, printf: (msg) => push(logs, msg), udebug_set: () => {},
    remove_iface: (name) => push(events, "remove:" + name)
};
function phy_open(phy, radio) { return { phy, radio, name: phy + "." + radio }; }
let fake_files = {};
function open(path) {
    let lines = fake_files[path];
    if (!lines) return null;
    let idx = 0;
    return {
        read: () => idx < length(lines) ? lines[idx++] + "\\n" : null,
        close: () => {}
    };
}
function access() { return true; }
function readfile() { return ""; }
function is_equal(a, b) { return sprintf("%J", a) == sprintf("%J", b); }
function phy_is_fullmac() { return false; }
function wdev_remove(name) { push(events, "delete:" + name); }
function wdev_set_radio_mask(name, mask) { push(events, "mask:" + mask); }
function wdev_set_up() {}
function init() {
""" + src[src.index("let ubus = libubus.connect"):] + """
}
let callbacks = init();
function setup() {
    events = [];
    hostapd.data.mld = { shared: {
        ifname: "shared", has_wdev: true, iface: { "phy0.0": true, "phy0.1": true }
    }};
    for (let r in [0, 1]) {
        let bss = [{ ifname: "shared", mld_ap: 1 }];
        hostapd.data.config["phy0." + r] = { phy: "phy0", radio_idx: r, bss, orig_bss: bss };
    }
    hostapd.data.pending_config["phy0.1"] = { phydev: phy_open("phy0", 1), abort: () => push(events, "abort") };
}
function down(r) { api.config_set.call({ args: { phy: "phy0", radio: r, config: "" } }); }
setup();
hostapd.data.config["phy0.0"].txpower = 19;
hostapd.data.config["phy0.1"].txpower = 14;
callbacks.bss_create("phy0.0", "shared");
callbacks.bss_create("phy0.1", "shared");
assert(!length(events));
assert(length(powers) == 2);
// One wdev, no per-link TX power API: never clamp both links to the weaker radio.
for (let p in powers) assert(p[0] == "shared" && p[1] == 19);
assert(length(filter(logs, (l) => index(l, "19/14 -> 19") >= 0)) == 2);
callbacks.bss_create("phy0.1", "ordinary");
assert(join(",", events) == "mask:2");
events = [];
down(0);
assert(join(",", events) == "remove:phy0.0");
down(1);
assert(join(",", events) == "remove:phy0.0,abort,remove:phy0.1,delete:shared");
setup();
down(1);
down(0);
assert(join(",", events) == "abort,remove:phy0.1,remove:phy0.0,delete:shared");
setup();
hostapd.bss = { "phy0.0": { shared: true } };
api.mld_set.call({ args: { config: {} } });
assert(events[-1] == "delete:shared");
assert(index(events, "abort") >= 0 && index(events, "remove:phy0.1") > index(events, "abort"));
assert(index(events, "remove:phy0.0") >= 0);

// Non-first MLD BSS transitions must force iface_restart instead of hot-reload.
let real_phy_open = phy_open;
hostapd.data.ubus.defer = () => ({ abort: () => {} });
hostapd.interfaces = { "phy0.1": { state: () => "ENABLED" } };
hostapd.add_iface = () => 0;
function conf_lines(bsses) {
    let out = [ "driver=nl80211", "channel=36" ];
    for (let i = 0; i < length(bsses); i++) {
        let b = bsses[i];
        push(out, (i == 0 ? "interface=" : "bss=") + b.ifname);
        push(out, "bssid=" + b.bssid);
        push(out, "ssid=" + (b.ssid ?? "S"));
        if (b.mld_ap) push(out, "mld_ap=1");
    }
    return out;
}
function check_restart(old_bsses, new_bsses, expect_restart) {
    events = [];
    logs = [];
    hostapd.data.pending_config = {};
    hostapd.data.mld = {
        "zte-mld0": {
            ifname: "zte-mld0", macaddr: "02:aa:bb:cc:dd:00",
            has_wdev: true, iface: { "phy0.0": true }
        }
    };
    phy_open = (phy, radio) => ({
        phy, radio, name: radio != null ? phy + "." + radio : phy,
        macaddr_get: (bus, owner, name, args) => ({ macaddr: args.macaddr ?? "02:aa:bb:cc:dd:99" }),
        macaddr_sync_entry: (addr, args) => macaddr_sync_entry(phy, radio, addr, args),
        wdev_add: () => null
    });
    fake_files["/tmp/old.conf"] = conf_lines(old_bsses);
    fake_files["/tmp/new.conf"] = conf_lines(new_bsses);
    hostapd.data.config["phy0.1"] = null;
    api.config_set.call({ args: { phy: "phy0", radio: 1, config: "/tmp/old.conf" } });
    // Clear pending state so the next config_set attempts iface_reload_config.
    hostapd.data.pending_config = {};
    events = [];
    logs = [];
    api.config_set.call({ args: { phy: "phy0", radio: 1, config: "/tmp/new.conf" } });
    let restarted = length(filter(logs, (l) => index(l, "Restart interface for phy phy0.1") >= 0)) > 0;
    assert(!length(filter(logs, (l) => index(l, "Exception:") >= 0 || index(l, "Error reloading") >= 0)), sprintf("%J", logs));
    assert(restarted == expect_restart, sprintf("expected restart=%J got=%J logs=%J", expect_restart, restarted, logs));
}
let ap0 = { ifname: "phy0.1-ap0", bssid: "02:00:00:00:01:01", ssid: "Extra5G" };
let ap1 = { ifname: "phy0.1-ap1", bssid: "02:00:00:00:01:02", ssid: "Main5G" };
let mld1 = { ifname: "zte-mld0", bssid: "02:aa:bb:cc:dd:02", ssid: "MainMLO", mld_ap: 1 };
let mld1_new_bssid = { ifname: "zte-mld0", bssid: "02:aa:bb:cc:dd:12", ssid: "MainMLO", mld_ap: 1 };
// 1. Add MLD at BSS 1 -> must restart
check_restart([ ap0 ], [ ap0, mld1 ], true);
// 2. Remove MLD at BSS 1 -> must restart
check_restart([ ap0, mld1 ], [ ap0 ], true);
// 3. Toggle non-MLO BSS 1 -> MLD BSS 1 -> must restart
check_restart([ ap0, ap1 ], [ ap0, mld1 ], true);
// 4. Reorder MLD from BSS 1 to BSS 0 -> must restart
check_restart([ ap0, mld1 ], [ mld1, ap0 ], true);
// 5. Change BSSID of MLD at BSS 1 -> must restart
check_restart([ ap0, mld1 ], [ ap0, mld1_new_bssid ], true);
// Unchanged MLD membership and addresses must not trigger a restart.
check_restart([ ap0, mld1 ], [ ap0, mld1 ], false);
phy_open = real_phy_open;
"""
        subprocess.run([UCODE, "-e", prog], check=True)


if __name__ == "__main__":
    unittest.main()
