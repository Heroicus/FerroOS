# SPDX-License-Identifier: GPL-2.0-only
"""Check the actual dnsmasq startup stanza with a recording nft shell function."""
from pathlib import Path
import subprocess
import unittest

ROOT = Path(__file__).resolve().parents[2]


class IptvBackend(unittest.TestCase):
    def test_dns_redirect_preserves_set_top_box_dns(self):
        script = (ROOT / "package/network/services/dnsmasq/files/dnsmasq.init").read_text()
        start = script.index('if [ "$dns_redirect" = 1 ]; then')
        block = script[start:script.index("\n}", start)]
        for enabled in ("0", "1"):
            commands = subprocess.check_output([
                "sh", "-c", 'nft() { echo "$*"; }; dns_port=5353; dns_redirect="$1"; ' + block,
                "test", enabled
            ], text=True).splitlines()
            if enabled == "0":
                self.assertEqual(commands, [])
                continue
            self.assertEqual(len(commands), 3)
            rule = commands[-1]
            self.assertIn('iifname != "br-iptv"', rule)
            self.assertIn("meta nfproto { ipv4, ipv6 }", rule)
            self.assertIn("meta l4proto { tcp, udp } th dport 53 counter redirect to :5353", rule)

    def test_multicast_proxy_defaults(self):
        cfg = (ROOT / "package/zte/zte-iptv-omcproxy/files/zte-iptv-omcproxy.config").read_text()
        self.assertIn("option enabled '0'", cfg)
        self.assertIn("option quickleave '0'", cfg)


if __name__ == "__main__":
    unittest.main()
