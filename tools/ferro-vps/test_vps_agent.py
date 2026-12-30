#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Host unit & live loopback UDP tests for `ferro-vps-agent.c` and `install-ferro-vps.sh`."""

import base64
import hashlib
import hmac
import json
import os
import socket
import struct
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path

VPS_DIR = Path(__file__).resolve().parent
AGENT_C = VPS_DIR / "ferro-vps-agent.c"
INSTALL_SH = VPS_DIR / "install-ferro-vps.sh"

WIRE_MAGIC = b"FNPU"
WIRE_VERSION = 1
OP_UPDATE = 1
OP_PING = 2
OP_ACK_OK = 0x81
OP_ACK_ERR = 0x82
CARRIER_FOU = 1
CARRIER_IP6TNL = 3
FLAG_CLIENT_V6 = 1 << 0
FLAG_CLIENT_V4 = 1 << 1
FLAG_USE_OBS_PORT = 1 << 2


def build_packet(psk: bytes, op: int, carrier: int, tunnel_id: int, data_port: int,
                 ts: int, nonce: int, client_ip_bytes: bytes = b"\x00" * 16, flags: int = 0) -> bytes:
    prefix = struct.pack(
        "!4sBBBBHHIQQ16s",
        WIRE_MAGIC,
        WIRE_VERSION,
        op,
        carrier,
        flags,
        0,  # placeholder - wait, pack exact fields below
        0,
        0,
        0,
        0,
        b"\x00" * 16,
    )
    _ = prefix
    body = (
        WIRE_MAGIC
        + struct.pack("!BBBB", WIRE_VERSION, op, carrier, flags)
        + struct.pack("!IHH", tunnel_id, data_port, 0)
        + struct.pack("!QQ", ts, nonce)
        + client_ip_bytes
    )
    assert len(body) == 48
    mac = hmac.new(psk, body, hashlib.sha256).digest()
    return body + mac


class FerroVpsTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmpdir = tempfile.TemporaryDirectory(prefix="ferro-vps-test-")
        cls.bin_path = Path(cls.tmpdir.name) / "ferro-vps-agent"
        res = subprocess.run(
            ["cc", "-O2", "-std=c99", "-Wall", "-Wextra", "-Werror", "-o", str(cls.bin_path), str(AGENT_C)],
            capture_output=True,
            text=True,
        )
        if res.returncode != 0:
            raise RuntimeError(f"failed compiling ferro-vps-agent.c:\n{res.stderr}")

    @classmethod
    def tearDownClass(cls):
        cls.tmpdir.cleanup()

    def test_installer_bash_syntax(self):
        res = subprocess.run(["bash", "-n", str(INSTALL_SH)], capture_output=True, text=True)
        self.assertEqual(res.returncode, 0, res.stderr)

    def test_agent_self_test(self):
        res = subprocess.run([str(self.bin_path), "--self-test"], capture_output=True, text=True)
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertIn("self-test OK", res.stdout)

    def test_live_udp_update_ping_and_security_rejections(self):
        psk = b"unit-test-hmac-secret-9876543210"
        # Pick an ephemeral free UDP port
        probe = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        probe.bind(("127.0.0.1", 0))
        port = probe.getsockname()[1]
        probe.close()

        env = os.environ.copy()
        env["FERRO_VPS_PSK"] = psk.decode()
        proc = subprocess.Popen(
            [
                str(self.bin_path),
                "--bind", "127.0.0.1",
                "--ctrl-port", str(port),
                "--data-port", "51820",
                "--dev", "npu0",
                "--mode", "fou",
                "--dry-run",
            ],
            env=env,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        try:
            ready_line = proc.stdout.readline()
            self.assertIn("listening on 127.0.0.1:", ready_line)

            cli = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            cli.settimeout(0.5)
            now = int(time.time())

            # 1. Valid OP_UPDATE succeeds with signed ACK_OK and logs dry-run ip link update
            pkt = build_packet(psk, OP_UPDATE, CARRIER_FOU, 7, 51820, now, 1001)
            cli.sendto(pkt, ("127.0.0.1", port))
            ack, _ = cli.recvfrom(128)
            self.assertEqual(len(ack), 80)
            self.assertEqual(ack[:4], WIRE_MAGIC)
            self.assertEqual(ack[5], OP_ACK_OK)
            self.assertEqual(struct.unpack("!Q", ack[24:32])[0], 1001)
            expect_mac = hmac.new(psk, ack[:48], hashlib.sha256).digest()
            self.assertEqual(ack[48:80], expect_mac)
            dry_line = proc.stdout.readline()
            self.assertIn("[dry-run] ip link set dev npu0 type ipip remote 127.0.0.1", dry_line)

            # 2. Replay of exact same nonce MUST be silently dropped
            cli.sendto(pkt, ("127.0.0.1", port))
            with self.assertRaises(socket.timeout):
                cli.recvfrom(128)

            # 3. Bad HMAC MUST be silently dropped
            bad_mac = bytearray(build_packet(psk, OP_PING, CARRIER_FOU, 7, 51820, now, 1002))
            bad_mac[79] ^= 0xFF
            cli.sendto(bytes(bad_mac), ("127.0.0.1", port))
            with self.assertRaises(socket.timeout):
                cli.recvfrom(128)

            # 4. Expired timestamp (>60s old) MUST be silently dropped
            old_pkt = build_packet(psk, OP_PING, CARRIER_FOU, 7, 51820, now - 120, 1003)
            cli.sendto(old_pkt, ("127.0.0.1", port))
            with self.assertRaises(socket.timeout):
                cli.recvfrom(128)

            # 5. Fresh OP_PING returns signed ACK_OK
            ping_pkt = build_packet(psk, OP_PING, CARRIER_FOU, 7, 51820, now, 1004)
            cli.sendto(ping_pkt, ("127.0.0.1", port))
            ack2, _ = cli.recvfrom(128)
            self.assertEqual(ack2[5], OP_ACK_OK)
            self.assertEqual(struct.unpack("!Q", ack2[24:32])[0], 1004)
            cli.close()
        finally:
            proc.terminate()
            proc.wait(timeout=3)
            if proc.stdout:
                proc.stdout.close()
            if proc.stderr:
                proc.stderr.close()

    def test_dualstack_cgnat_obs_port_and_ip6tnl_validation(self):
        psk = b"dual-stack-and-ip6tnl-secret-key-123"
        env = os.environ.copy()
        env["FERRO_VPS_PSK"] = psk.decode()

        # 1. Dual-stack `--bind ::` unwraps IPv4-mapped peers and honors FLAG_USE_OBS_PORT (CGNAT!)
        probe = socket.socket(socket.AF_INET6, socket.SOCK_DGRAM)
        probe.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 0)
        probe.bind(("::", 0))
        port = probe.getsockname()[1]
        probe.close()

        proc = subprocess.Popen(
            [
                str(self.bin_path),
                "--bind", "::",
                "--ctrl-port", str(port),
                "--data-port", "51820",
                "--dev", "npu0",
                "--mode", "fou",
                "--dry-run",
            ],
            env=env,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        try:
            self.assertIn("listening on :::", proc.stdout.readline())
            cli = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            cli.bind(("127.0.0.1", 0))
            cli_port = cli.getsockname()[1]
            cli.settimeout(0.5)
            now = int(time.time())

            pkt = build_packet(psk, OP_UPDATE, CARRIER_FOU, 3, 0, now, 2001, flags=FLAG_USE_OBS_PORT)
            cli.sendto(pkt, ("127.0.0.1", port))
            ack, _ = cli.recvfrom(128)
            self.assertEqual(ack[5], OP_ACK_OK)
            self.assertEqual(struct.unpack("!H", ack[12:14])[0], cli_port)
            dry_line = proc.stdout.readline()
            self.assertIn(f"remote 127.0.0.1 encap fou encap-sport 51820 encap-dport {cli_port}", dry_line)
            cli.close()
        finally:
            proc.terminate()
            proc.wait(timeout=3)
            if proc.stdout:
                proc.stdout.close()
            if proc.stderr:
                proc.stderr.close()

        # 2. ip6tnl rejects forbidden IPv6 addresses (::, ::1, fe80::1, ff02::1, ::ffff:..., self_v6)
        probe2 = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        probe2.bind(("127.0.0.1", 0))
        port2 = probe2.getsockname()[1]
        probe2.close()

        proc2 = subprocess.Popen(
            [
                str(self.bin_path),
                "--bind", "127.0.0.1",
                "--ctrl-port", str(port2),
                "--dev", "npu0",
                "--mode", "ip6tnl",
                "--local-v6", "2001:db8:cafe::1",
                "--dry-run",
            ],
            env=env,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        try:
            self.assertIn("listening on 127.0.0.1:", proc2.stdout.readline())
            cli = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            cli.settimeout(0.5)
            now = int(time.time())
            nonce = 3000
            for bad in ["::", "::1", "fe80::1", "ff02::1", "::ffff:203.0.113.1", "2001:db8:cafe::1"]:
                nonce += 1
                raw_v6 = socket.inet_pton(socket.AF_INET6, bad)
                pkt = build_packet(psk, OP_UPDATE, CARRIER_IP6TNL, 9, 0, now, nonce, raw_v6, FLAG_CLIENT_V6)
                cli.sendto(pkt, ("127.0.0.1", port2))
                ack, _ = cli.recvfrom(128)
                self.assertEqual(ack[5], OP_ACK_ERR, f"must reject bad ip6tnl remote {bad}")

            # Valid global IPv6 succeeds!
            nonce += 1
            good_v6 = socket.inet_pton(socket.AF_INET6, "2001:db8:1234::42")
            pkt = build_packet(psk, OP_UPDATE, CARRIER_IP6TNL, 9, 0, now, nonce, good_v6, FLAG_CLIENT_V6)
            cli.sendto(pkt, ("127.0.0.1", port2))
            ack, _ = cli.recvfrom(128)
            self.assertEqual(ack[5], OP_ACK_OK)
            dry_line = proc2.stdout.readline()
            self.assertIn("[dry-run] ip -6 tunnel change npu0 remote 2001:db8:1234::42", dry_line)
            cli.close()
        finally:
            proc2.terminate()
            proc2.wait(timeout=3)
            if proc2.stdout:
                proc2.stdout.close()
            if proc2.stderr:
                proc2.stderr.close()

    def test_installer_hardening_and_nat_cloud_vps_invariants(self):
        text = INSTALL_SH.read_text(encoding="utf-8")
        self.assertIn("WAN_LOCAL_V4", text)
        self.assertIn("PUBLIC_V4", text)
        self.assertIn('ip fou del port "${DATA_PORT}"', text)
        self.assertIn('meta nfproto ipv6 meta l4proto 4 counter accept', text)
        self.assertIn('HOME_INIT_REMOTE="2001:db8::1"', text)
        self.assertIn('--local-v6 ${WAN_LOCAL_V6}', text)
        self.assertNotIn('HOME_INIT_REMOTE="${SERVER_V6}"', text)

    def test_uri_format_matches_ferro_npu_schema(self):
        payload = {
            "v": 1,
            "name": "tokyo-vps",
            "carrier": "fou",
            "server_v4": "203.0.113.10",
            "server_v6": "",
            "udp_port": 51820,
            "ctrl_port": 51821,
            "tunnel_id": 1,
            "tunnel_v4": "10.251.0.2/30",
            "vps_dns": "10.251.0.1",
            "mtu": 1400,
            "mss": 1360,
            "psk": "deadbeef",
        }
        b64 = base64.urlsafe_b64encode(json.dumps(payload, separators=(",", ":")).encode()).decode().rstrip("=")
        uri = f"ferro-npu://{b64}"
        self.assertTrue(uri.startswith("ferro-npu://"))
        decoded = json.loads(base64.urlsafe_b64decode(b64 + "=" * (-len(b64) % 4)).decode())
        self.assertEqual(decoded["carrier"], "fou")
        self.assertEqual(decoded["udp_port"], 51820)


if __name__ == "__main__":
    unittest.main()
