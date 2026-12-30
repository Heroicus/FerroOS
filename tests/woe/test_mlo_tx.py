# SPDX-License-Identifier: GPL-2.0-only
"""Exercise native firmware-pair TX and real WOE/host TX_FREE dispatch."""
from pathlib import Path
import re
import tempfile
import unittest

if __package__:
    from .mt76_source import MT76, PATCHES, compile_run, function, trees
else:
    from mt76_source import MT76, PATCHES, compile_run, function, trees


class MloTx(unittest.TestCase):
    def test_native_steering_and_eht(self):
        _, base, post = trees()
        for path, names in (
            ("mt7996/mac.c", ("mt7996_get_tx_wcid", "mt7996_mac_write_txwi_8023",
                              "mt7996_mac_write_txwi_80211", "mt7996_mac_write_txwi",
                              "mt7996_tx_prepare_skb", "mt7996_sta_tx_tid_wcid")),
            ("mt7996/mcu.c", ("mt7996_mcu_sta_eht_mld_tlv", "mt7996_mcu_sta_eht_tlv",
                              "mt7996_mcu_set_peer_mld", "mt7996_mcu_sta_mld_setup_tlv")),
            ("mt7996/main.c", ("mt7996_sta_deflink_set", "mt7996_mac_sta_add_links",
                               "mt7996_tx", "mt7996_vif_deflink_init", "mt7996_vif_link_reuse")),
        ):
            for name in names:
                expected = function((base / path).read_text(), name)
                if name == "mt7996_mac_write_txwi":
                    expected = expected.replace(
                        "\tbool is_8023 = info->flags & IEEE80211_TX_CTL_HW_80211_ENCAP;\n",
                        "\tbool is_8023 = info->flags & IEEE80211_TX_CTL_HW_80211_ENCAP;\n"
                        "\tbool is_data = is_8023 || ieee80211_is_data(hdr->frame_control);\n")
                    expected = expected.replace(
                        "\tval = MT_TXD3_SW_POWER_MGMT |\n"
                        "\t      FIELD_PREP(MT_TXD3_REM_TX_COUNT, tx_count);\n",
                        "\tval = FIELD_PREP(MT_TXD3_REM_TX_COUNT, tx_count);\n"
                        "\tif (!is_data || !is_mt7990(&dev->mt76) || READ_ONCE(zte_oem_data_sw_pm))\n"
                        "\t\tval |= MT_TXD3_SW_POWER_MGMT;\n")
                if name == "mt7996_mac_sta_add_links":
                    expected = expected.replace(
                        "\t\t\tmsta_link->wcid.link_valid = true;",
                        "\t\t\tWRITE_ONCE(msta_link->woe_ps_span, 0);\n"
                        "\t\t\tWRITE_ONCE(msta_link->woe_ps_sleep, false);\n"
                        "\t\t\tWRITE_ONCE(msta_link->woe_rx_pm, 0);\n"
                        "\t\t\tmsta_link->wcid.link_valid = true;")
                if name == "mt7996_tx_prepare_skb":
                    expected = expected.replace(
                        "\t\tlink_id = (tid % 2) ? msta->seclink_id : msta->deflink_id;",
                        "\t\tif (READ_ONCE(msta->neg_ttlm.valid))\n"
                        "\t\t\tlink_id = (tid % 2) ? msta->seclink_id : msta->deflink_id;\n"
                        "\t\telse\n\t\t\tlink_id = mt7996_mlo_tx_link_id(dev, vif, sta, msta);")
                    expected = expected.replace(
                        "if (tid >= 0)\n\t\ttx_wcid", "if (tid >= 0 && READ_ONCE(msta->neg_ttlm.valid))\n\t\ttx_wcid")
                    expected = expected.replace(
                        "id = mt76_token_consume(mdev, &t);\n\tif (id < 0)\n\t\treturn id;",
                        "id = mt76_token_consume(mdev, &t);\n\tif (id < 0) {\n"
                        "\t\tt->skb = NULL;\n\t\treturn id;\n\t}")
                self.assertEqual(expected, function((post / path).read_text(), name))
        mcu = (post / "mt7996/mcu.c").read_text()
        self.assertIn("eht_mld->str_cap[i] = 0x7;", mcu)
        self.assertIn("eht_mld->eml_cap = cpu_to_le16(sta->eml_cap);", mcu)
        self.assertIn(".eml_capabilities = IEEE80211_EML_CAP_EMLSR_SUPP",
                      (post / "mt7996/init.c").read_text())
        self.assertIn("eml_cap=0x%04x", (post / "mt7996/debugfs.c").read_text())
        self.assertNotRegex("".join(p.read_text() for p in PATCHES.glob("*.patch")),
                            r"zte_mlo_fl|zte_mld_str|zte_mlo_emlsr|zte_oem_peer_mld")
        self.assertEqual((base / "mt7996/npu.c").read_bytes(),
                         (post / "mt7996/npu.c").read_bytes())

    def test_native_wtbl_limits_and_twt(self):
        _, base, post = trees()
        for path, name in (("mt7996/mt7996.h", "mt7996_wtbl_sta_limit"),
                           ("mt7996/mt7996.h", "mt7996_dup_wtbl_base"),
                           ("mt7996/init.c", "mt7996_global_wcid_init"),
                           ("mt7996/mcu.c", "mt7996_mcu_set_dup_wtbl"),
                           ("mt7996/mac.c", "mt7996_mac_add_twt_setup"),
                           ("mt7996/mac.c", "mt7996_mac_twt_teardown_flow")):
            self.assertEqual(function((base / path).read_text(), name),
                             function((post / path).read_text(), name))
        self.assertIn('mt7996_wtbl_sta_limit(dev)',
                      function((post / "mt7996/main.c").read_text(), "mt7996_mac_sta_init_link"))

    def test_woe_uses_successful_ppdu_outside_status_lock(self):
        txs = function((trees()[2] / 'mt7996/mac.c').read_text(), 'mt7996_mac_add_txs_skb')
        self.assertIn("mt76_npu_device_active(&dev->mt76)", txs)
        self.assertIn("ieee80211_refresh_tx_agg_session_timer(sta, tid)", txs)
        tail = txs.split("mt76_tx_status_unlock(mdev, &list);")[1]
        self.assertIn("FIELD_GET(MT_TXS0_TXS_FORMAT, txs)", tail)
        self.assertIn("!(txs & MT_TXS0_ACK_ERROR_MASK)", tail)
        self.assertIn("mt7996_zte_woe_check_tx_ba(dev, wcid, FIELD_GET(MT_TXS0_TID, txs))", tail)

    def test_both_setup_orders_txd_and_cross_link_free(self):
        tree = trees()[2]
        mac = (tree / "mt7996/mac.c").read_text()
        desc = (tree / "mt76_connac3_mac.h").read_text()
        definitions = '\n'.join(re.findall(r'^#define (?:MT_TXFREE\w+|MT_TXD[1235]_\w+)\s+[^\n]+',
                                           desc, re.M))
        functions = ''.join(function(mac, name) for name in (
            'mt7996_wcid_add_poll',
            'mt7996_sta_tx_primary_get', 'mt7996_sta_tx_secondary_get',
            'mt7996_get_tx_wcid', 'mt7996_sta_tx_tid_wcid', 'mt7996_mac_write_txwi_8023',
            'mt7996_count_tx_free', 'mt7996_v7_drop_pair', 'mt7996_mac_tx_free'))
        woe = (MT76 / 'woe/zte_woe.c').read_text()
        prog = Path(__file__).with_name('mlo_tx.c').read_text()
        prog = prog.replace('/* DESCRIPTORS */', definitions)
        prog = prog.replace('/* DRIVER */', function(woe, 'mt7996_zte_woe_tx_free_collect') + functions)
        with tempfile.TemporaryDirectory() as tmp:
            compile_run(Path(tmp), prog)


if __name__ == '__main__':
    unittest.main()
