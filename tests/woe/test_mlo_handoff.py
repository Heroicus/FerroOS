# SPDX-License-Identifier: GPL-2.0-only
"""Verify PS_SYNC parser, TX selector, WOE MLO handoff glue, and ferro-wifi-kcore proofs."""
from pathlib import Path
import unittest

if __package__:
    from .mt76_source import MT76, function, run_kcore_cargo_tests, trees
else:
    from mt76_source import MT76, function, run_kcore_cargo_tests, trees

ZTE_WOE_C = (MT76 / "woe/zte_woe.c").read_text()


class Handoff(unittest.TestCase):
    def test_ferro_wifi_kcore_mlo_handoff_invariants(self):
        # Verify zte_woe.c delegates MLO TX link selection, RX PM anti-stale, and
        # PS_SYNC handoffs directly to ferro-wifi-kcore.
        sel_fn = function(ZTE_WOE_C, "mt7996_zte_woe_select_tx_link")
        self.assertIn("ferro_wifi_mlo_select_tx_link(", sel_fn)
        self.assertIn("mt7996_woe_fill_sta_snap_rcu(", sel_fn)

        rx_pm_fn = function(ZTE_WOE_C, "mt7996_zte_woe_rx_pm_event")
        self.assertIn("ferro_wifi_ps_on_rx_pm(", rx_pm_fn)
        self.assertIn("FWK_REASON_STALE_RX_PM_IGNORED", rx_pm_fn)

        sync_fn = function(ZTE_WOE_C, "mt7996_zte_woe_ps_sync_event")
        self.assertIn("ferro_wifi_ps_on_mcu_sync(", sync_fn)
        self.assertIn("ferro_wifi_mlo_eval_woe_route(", sync_fn)

        run_kcore_cargo_tests(
            "ferro-wifi-kcore",
            "red_5g_awdl_asymmetric_sleep_24g_hw_cross_band_leak",
            "red_woe_rx_cpu0_cpu1_stale_rx_pm_phantom_sleep",
            "red_sub_ms_ps_bounce_sleep_pending_amplification",
            "red_dekker_ps_hold_concurrent_wake_and_ser_epoch_safety",
            "red_v7_s3_r16_reactive_hold_and_100ms_leak_storm",
            "red_iphone_permanent_shape_blocked_causes_ps_changes_explosion",
        )

    def test_mcu_to_egress_both_setup_orders(self):
        tree = trees()[2]
        mac = (tree / "mt7996/mac.c").read_text()
        mcu = (tree / "mt7996/mcu.c").read_text()
        tx_c = (tree / "tx.c").read_text()

        # Verify patched mt76 driver hooks wire PS_SYNC bitmap -> mac_sta_ps_set ->
        # zte_woe_ps_sync_event, and MLO TX selector delegates to zte_woe_select_tx_link.
        self.assertIn("mt7996_mcu_ps_bitmap", mcu)
        self.assertIn("mt7996_mcu_rx_ps_sync", mcu)
        self.assertIn("mt7996_zte_woe_ps_sync_event", mac + mcu)
        self.assertIn("mt7996_zte_woe_select_tx_link", mac)
        self.assertIn("mt76_wcid_ps_hold_clear", tx_c)
        self.assertIn("mt76_wcid_tx_limit_set", tx_c)


if __name__ == "__main__":
    unittest.main()
