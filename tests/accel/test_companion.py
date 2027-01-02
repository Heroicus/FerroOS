"""Offline G100 upgrade, companion port selection and SSCH regression cases."""
import json
import os
from pathlib import Path
import re
import subprocess
import tempfile
import unittest

import sys

ROOT = Path(__file__).resolve().parents[2]
ZTE = ROOT / 'target/linux/zte'
LEGACY_CORE_SRC = ROOT / 'package/ferro/ferro-core/src'
ZTE_RS_MANIFEST = ROOT / 'package/ferro/ferro-rs/Cargo.toml'
WAN_PORTS_RS = ROOT / 'package/ferro/ferro-rs/crates/zte-npu-ctl/src/wan_ports.rs'
SQM_TOPOLOGY_RS = ROOT / 'package/ferro/ferro-rs/crates/zte-sqm-ctl/src/topology.rs'
NPPT = 'proc/device-tree/soc/ethernet@19000000/'

sys.path.insert(0, str(ROOT / 'tests'))
from ferro_test_bin import parse_uci_file, run_applet


class Fixture(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)

    def write(self, path, data, executable=False):
        target = self.root / path
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(data)
        if executable:
            target.chmod(0o755)

    def build(self, source):
        self.write('fixture.c', source)
        subprocess.run([os.environ.get('CC', 'cc'), '-std=gnu11', '-Wall',
                        '-Werror', 'fixture.c', '-o', 'fixture'],
                       cwd=self.root, check=True, timeout=30)


class Migration(Fixture):
    """Exercise ferro-migrate R1 (zx201_conduit_guard) against isolated sysroots."""

    def setUp(self):
        super().setUp()
        self.write(
            'etc/config/ferroos',
            "config migration 'migration'\n\toption schema_version '14'\n\toption last_firmware '5.0.10'\n",
        )
        self.write('etc/config/network', "config interface 'lan'\n\toption device 'br-lan'\n")
        self.board('zte,g100s-17n3')

    def board(self, model):
        self.write('tmp/sysinfo/board_name', model + '\n')
        self.write('proc/device-tree/compatible', model + '\0zte,zx279133\0')
        self.write(NPPT + 'label', 'eth0\0')
        self.write(NPPT + 'zte,companion-lan', '\0\0\0\x12')
        status_path = self.root / (NPPT + 'status')
        if status_path.exists():
            status_path.unlink()
        self.data = {'model': {'id': model}, 'network': {
            'lan': {'ports': ['lan1', 'lan2']},
            'zx201_conduit': {'device': 'eth0', 'protocol': 'none'}}}

    def invoke(self):
        self.write('etc/board.json', json.dumps(self.data))
        before = (self.root / 'etc/config/network').read_text()
        run_applet('ferro-migrate', 'run', '--phase', 'main', '--root', str(self.root))
        after = (self.root / 'etc/config/network').read_text()
        return before != after, parse_uci_file(self.root / 'etc/config/network')

    def test_upgrade_and_repeat(self):
        for model in ('zte,g100s-17n3', 'zte,zxen-g100s-17n3', 'zte,g100p-17n3-256m', 'zte,g100p-17n6'):
            self.board(model)
            self.write('etc/config/network', "config interface 'lan'\n\toption device 'br-lan'\n")
            changed, cfg = self.invoke()
            self.assertTrue(changed, model)
            self.assertEqual(cfg['zx201_conduit']['.type'], 'interface')
            self.assertEqual(cfg['zx201_conduit']['proto'], 'none')
            self.assertEqual(cfg['zx201_conduit']['device'], 'eth0')
            changed_again, _ = self.invoke()
            self.assertFalse(changed_again, f'{model} second run must be strictly idempotent')

    def test_custom_ownership(self):
        for body in (
            "config interface 'wan'\n\toption device 'eth0.100'\n",
            "config device 'd'\n\tlist ports 'lan1'\n\tlist ports 'eth0:t'\n",
            "config interface 'lan'\n\toption ifname 'lan1 eth0'\n",
            "config device 'd'\n\toption name 'eth0'\n",
            "config custom 'zx201_conduit'\n",
            "config interface 'other'\n\toption device '@zx201_conduit'\n",
        ):
            with self.subTest(body=body):
                self.write('etc/config/network', body)
                changed, _ = self.invoke()
                self.assertFalse(changed)
                self.assertEqual((self.root / 'etc/config/network').read_text(), body)

    def test_mismatch(self):
        base = "config interface 'lan'\n\toption device 'br-lan'\n"
        self.board('zte,other')
        self.write('etc/config/network', base)
        self.assertFalse(self.invoke()[0])
        self.board('zte,g100s-17n3')
        self.data['model']['id'] = 'zte,g100p-17n3-256m'
        self.assertFalse(self.invoke()[0])
        self.board('zte,g100s-17n3')
        self.data['network']['zx201_conduit']['protocol'] = 'dhcp'
        self.assertFalse(self.invoke()[0])
        self.board('zte,g100s-17n3')
        self.data['network']['lan']['ports'].append('eth0')
        self.assertFalse(self.invoke()[0])
        for path, value in [('proc/device-tree/compatible', 'zte,other\0'),
                            (NPPT + 'label', 'wan\0'), (NPPT + 'zte,companion-lan', ''),
                            (NPPT + 'status', 'disabled\0')]:
            self.board('zte,g100s-17n3')
            self.write(path, value)
            self.assertFalse(self.invoke()[0])

    def test_atomic_commit_does_not_corrupt_existing_sections(self):
        # Single-package atomic write preserves comments and unrelated sections identically
        original = "# keep comment\nconfig interface 'lan'\n\toption device 'br-lan'\n"
        self.write('etc/config/network', original)
        changed, cfg = self.invoke()
        self.assertTrue(changed)
        text = (self.root / 'etc/config/network').read_text()
        self.assertIn('# keep comment', text)
        self.assertEqual(cfg['lan']['device'], 'br-lan')
        self.assertEqual(cfg['zx201_conduit']['device'], 'eth0')


def function(src, name):
    start = src.rindex('\n', 0, src.index(name + '(')) + 1
    return src[start:src.index('\n}', start) + 2] + '\n'


class PortSelection(Fixture):
    def test_candidates(self):
        # Dead legacy C implementations are retired in favor of pure-Rust zte-npu-ctl & zte-sqm-ctl.
        for dead in ('wan_ports.c', 'sqm_ctl.c'):
            self.assertFalse(
                (LEGACY_CORE_SRC / dead).exists(),
                f'Legacy {dead} must stay deleted',
            )

        wan_rs = WAN_PORTS_RS.read_text(encoding='utf-8')
        sqm_rs = SQM_TOPOLOGY_RS.read_text(encoding='utf-8')
        for marker in (
            'pub fn is_companion_internal_port_with(',
            'pub fn is_eligible_wan_port_with(',
            'zte,companion-lan',
            'mini-olt',
            'fttr0',
        ):
            self.assertIn(marker, wan_rs)
        for marker in (
            'pub fn is_companion_internal_port(',
            'fn is_eligible_wan_port(',
            'pub fn sqm_is_direct_eth_port(',
            'pub fn collect_lan_shaper_ports(',
            'zte,companion-lan',
        ):
            self.assertIn(marker, sqm_rs)

        # Exercise the real compiled pure-Rust `sqm-npu-ctl status` applet across every
        # companion conduit / label / brport state transition via ZTE_SYSROOT.
        for dev in ['eth0', 'eth0.2', 'lan1', 'wan', 'mini-olt', 'fttr0']:
            base = self.root / 'sys/class/net' / dev / 'device'
            base.mkdir(parents=True)
            (base / 'driver').symlink_to('../../../zx279133-eth')
        self.write(
            'etc/config/firewall',
            "config zone\n\toption name 'wan'\n\tlist network 'wan'\n\toption masq '1'\n",
        )

        def resolved_wan_phys(dev):
            self.write(
                'etc/config/network',
                f"config interface 'wan'\n\toption proto 'dhcp'\n\toption device '{dev}'\n",
            )
            res = run_applet(
                'sqm-npu-ctl',
                'status',
                env=dict(os.environ, ZTE_SYSROOT=str(self.root)),
            )
            return json.loads(res.stdout)['config']['wan_phys']

        self.assertEqual(resolved_wan_phys('eth0'), 'eth0')
        self.write(NPPT + 'zte,companion-lan', 'present')
        self.assertEqual(resolved_wan_phys('eth0'), '')
        self.write(NPPT + 'label', 'eth0\0')
        for dev in ('eth0', 'eth0.2', 'mini-olt', 'fttr0'):
            self.assertEqual(resolved_wan_phys(dev), '', dev)
        self.assertEqual(resolved_wan_phys('lan1'), 'lan1')
        (self.root / 'sys/class/net/lan1/brport').mkdir()
        self.assertEqual(resolved_wan_phys('lan1'), '')
        self.write(NPPT + 'label', 'wan\0')
        self.assertEqual(resolved_wan_phys('wan'), '')
        self.assertEqual(resolved_wan_phys('eth0'), 'eth0')

        # Also run the direct pure-Rust unit tests covering BOTH `is_eligible_wan_port_with`
        # (zte-npu-ctl) and `sqm_is_direct_eth_port` (zte-sqm-ctl, including brport -> 0/1).
        target_dir = os.environ.get('CARGO_TARGET_DIR') or '/tmp/ferro-pytests-target'
        cargo_env = dict(os.environ, CARGO_TARGET_DIR=target_dir)
        for pkg, flt in (
            ('zte-npu-ctl', 'wan_ports::tests::test_companion_internal_port_matches_test_companion_py'),
            ('zte-sqm-ctl', 'test_companion_port_and_topology_discovery'),
        ):
            res = subprocess.run(
                [
                    'cargo', 'test',
                    '--manifest-path', str(ZTE_RS_MANIFEST),
                    '-p', pkg,
                    '--offline', '--locked',
                    flt,
                ],
                env=cargo_env,
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(
                res.returncode,
                0,
                f'cargo test -p {pkg} {flt} failed:\n{res.stdout}\n{res.stderr}',
            )


class KernelSlots(Fixture):
    def driver_sources(self):
        # CI runs these tests before target/linux/prepare. The three files
        # originate in ZTE patches, so no external kernel checkout is needed.
        # Optionally consume a fully patched Linux driver directory directly.
        if 'ZTE_KERNEL_REFERENCE' in os.environ:
            return Path(os.environ['ZTE_KERNEL_REFERENCE'])
        driver = self.root / 'drivers/net/ethernet/zte'
        driver.mkdir(parents=True)
        chunks = []
        for patch in sorted((ZTE / 'patches-7.3').glob('*.patch')):
            for diff in re.split(rb'(?m)(?=^--- (?:a/|/dev/null))', patch.read_bytes()):
                if re.match(rb'--- [^\n]+\n\+\+\+ b/drivers/net/ethernet/zte/'
                            rb'zx279133-(?:qos|np|main)\.c\s', diff):
                    chunks.append(diff)
        subprocess.run(['patch', '-f', '-s', '-p1'], input=b''.join(chunks),
                       cwd=self.root, check=True, timeout=30)
        return driver

    def test_companion_slot_and_link(self):
        driver = self.driver_sources()
        qos = (driver / 'zx279133-qos.c').read_text()
        np = (driver / 'zx279133-np.c').read_text()
        self.assertEqual(qos.count('zx279133_qos_slot_ndev(eth, p)'), 2)
        self.build('''
#include <assert.h>
#include <errno.h>
#include <stdbool.h>
#include <stdio.h>
#include <string.h>
typedef unsigned char u8;
#define ZX279133_QOS_SSCH_PORTS 6
#define ZX279133_QOS_PORT_PON 6
#define IFNAMSIZ 16
#define ARRAY_SIZE(a) (sizeof(a)/sizeof((a)[0]))
#define READ_ONCE(a) (a)
#define rcu_access_pointer(p) (p)
static int readers;
#define rcu_read_lock() (++readers)
#define rcu_read_unlock() (--readers)
#define rcu_dereference(p) (assert(readers > 0), (p))
#define strscpy(d,s,n) (assert(readers > 0), snprintf(d,n,"%s",s))
#define netif_running(d) ((d)->running)
#define netif_carrier_ok(d) ((d)->carrier)
#define netif_is_bridge_port(d) ((d)->bridged)
#define zx279133_usb_dev_owned(e,d) false
#define zx279133_usb_smac0_available(e) false
struct net_device { char name[16]; bool running, carrier, bridged; };
struct zx279133_eth {
    struct net_device *ndev, *companion_lan_ndev, *lan_ndev, *pon_ndev;
    bool has_pon_port, primary_link_up, zx201_tagging;
    u8 primary_hw_port, primary_xmac_index;
    struct { struct net_device *usb_ndev; } usb;
    struct { struct net_device *ndev; u8 mac_index, hw_port; bool link_up; } phys_ports[4];
};
''' + qos[qos.index('static int zx279133_qos_slot('):qos.index('static u32 zx279133_qos_cap(')] +
            function(np, 'zx279133_multi_eth_port_link_up') +
            function(np, 'zx279133_multi_eth_port_bridged') + '''
int main(void)
{
    struct net_device mac = { "eth0", true, true, false };
    struct net_device lan = { "lan1", true, false, true };
    struct net_device pon = { .name="pon" };
    struct zx279133_eth e = { .ndev=&mac, .companion_lan_ndev=&lan,
        .primary_hw_port=5, .primary_link_up=true, .has_pon_port=true, .pon_ndev=&pon,
        .zx201_tagging=true };
    assert(zx279133_qos_slot(&e, &mac) == 4);
    assert(zx279133_qos_slot(&e, &lan) == 4);
    assert(zx279133_qos_slot(&e, &pon) == 6);
    assert(zx279133_qos_slot_ndev(&e, 4) == &lan);
    assert(!zx279133_multi_eth_port_link_up(&e, 5));
    assert(zx279133_multi_eth_port_bridged(&e, 5));
    lan.carrier = true;
    assert(zx279133_multi_eth_port_link_up(&e, 5));
    lan.running = false;
    assert(!zx279133_multi_eth_port_link_up(&e, 5));
    e.companion_lan_ndev = NULL;
    assert(zx279133_qos_slot(&e, &lan) == -EOPNOTSUPP);
    assert(zx279133_qos_slot_ndev(&e, 4) == &mac);
    assert(zx279133_multi_eth_port_link_up(&e, 5));
    assert(!zx279133_multi_eth_port_bridged(&e, 5));
    e.primary_xmac_index = 1;
    e.lan_ndev = &lan;
    assert(zx279133_qos_slot(&e, &mac) == 5);
    assert(zx279133_qos_slot(&e, &lan) == 4);
    assert(zx279133_qos_slot_ndev(&e, 5) == &mac);
    assert(!readers);
}
''')
        subprocess.run(['./fixture'], cwd=self.root, check=True, timeout=5)


if __name__ == '__main__':
    unittest.main()
