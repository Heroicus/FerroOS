# SPDX-License-Identifier: GPL-2.0-only
"""Run the official PEER_MLD / STA_REC setup encoder, including link reuse."""
from pathlib import Path
import re
import tempfile
import unittest

if __package__:
    from .mt76_source import compile_run, function, trees
else:
    from mt76_source import compile_run, function, trees


class Startup(unittest.TestCase):
    def test_woe_does_not_seed_partner_ps(self):
        _, base, post = trees()
        init = function((post / 'mt7996/main.c').read_text(), 'mt7996_mac_sta_init_link')
        self.assertEqual(init.count('MT_WCID_FLAG_PS'), 1)
        self.assertIn('clear_bit(MT_WCID_FLAG_PS, &msta_link->wcid.flags);', init)
        self.assertLess(init.index('woe_mld_secure = false;'), init.index('rcu_assign_pointer('))
        for name in ('mt7996_mcu_sta_mld_setup_links', 'mt7996_mcu_sta_mld_setup_tlv',
                     'mt7996_mcu_set_peer_mld', 'mt7996_mcu_sta_eht_mld_tlv'):
            self.assertEqual(function((base / 'mt7996/mcu.c').read_text(), name),
                             function((post / 'mt7996/mcu.c').read_text(), name))

    def test_setup_command_and_skip(self):
        radio = trees()[2] / 'mt7996'
        mcu = (radio / 'mcu.c').read_text()
        header = (radio / 'mcu.h').read_text()
        definitions = ''.join(re.search(r'^struct ' + name + r' \{.*?^\} __packed;', header,
                                        re.M | re.S)[0] + '\n'
                              for name in ('sta_rec_mld_setup', 'mld_setup_link'))
        code = function(mcu, 'mt7996_mcu_sta_mld_setup_links') + function(mcu, 'mt7996_mcu_sta_mld_setup_tlv')
        prog = Path(__file__).with_name('mlo_startup.c').read_text()
        with tempfile.TemporaryDirectory() as tmp:
            compile_run(Path(tmp), prog.replace('/* DRIVER */', definitions + code))


if __name__ == '__main__':
    unittest.main()
