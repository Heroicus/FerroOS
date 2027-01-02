#!/usr/bin/env python3
"""Offline verification for pure-Rust ferro-roam (usteerd) FTTR intelligent roaming policy."""
from pathlib import Path
import subprocess
import unittest

ROOT = Path(__file__).resolve().parents[2]
FERRO_ROAM = ROOT / 'package/ferro/ferro-rs/crates/ferro-roam'
ZTE_RS_MANIFEST = ROOT / 'package/ferro/ferro-rs/Cargo.toml'


class UsteerFTTRPolicyTests(unittest.TestCase):
    def test_patch101_policy_and_fdb_eviction(self):
        core_rs = (FERRO_ROAM / 'src/core.rs').read_text(encoding='utf-8')
        for symbol in (
            'pub fn has_better_load(',
            'pub fn select_beacon_measurement_mode(',
            'pub fn compute_notify_policy(',
            'pub fn try_fdb_evict_stale_sta<',
            'pub fn fttr_roam_check<',
        ):
            self.assertIn(symbol, core_rs)

        # Execute the complete pure-Rust ferro-roam test suite covering all 11 FTTR roaming
        # invariants (has_better_load fix, 11k RCPI standard & Apple rsni==0, 2.4G->5G scan-wait
        # backoff/deadband, 5G->2.4G margin & gentle escalation, anti-bounce dwell, MLO STA
        # protection, legacy non-11v kick gate, 3-factor FDB eviction, Active/Passive/Table
        # beacon measurement fallback, standalone suppression, and exponential scan backoff).
        subprocess.run(
            [
                'cargo', 'test', '--manifest-path', str(ZTE_RS_MANIFEST),
                '-p', 'ferro-roam', '--offline', '--locked',
            ],
            cwd=ROOT,
            check=True,
        )


if __name__ == '__main__':
    unittest.main()
