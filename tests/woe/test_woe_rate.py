# SPDX-License-Identifier: GPL-2.0-only
"""Exercise native ALL_STA rate decoding, with WOE RX parsing kept separate."""
from pathlib import Path
import re
import tempfile
import unittest

if __package__:
    from .mt76_source import compile_run, function, trees
else:
    from mt76_source import compile_run, function, trees


PRE = r"""
#include <assert.h>
#include <errno.h>
#include <stdbool.h>
#include <stdint.h>
#include <stddef.h>
#include <string.h>
typedef uint8_t u8;
typedef uint16_t u16, __le16;
#define __packed __attribute__((packed))
#define BIT(i) (1U<<(i))
#define GENMASK(h,l) ((BIT((h)+1)-1)&~(BIT(l)-1))
#define NL80211_BAND_2GHZ 0
#define NL80211_RATE_INFO_HE_RU_ALLOC_106 2
enum { IEEE80211_STA_RX_BW_20, IEEE80211_STA_RX_BW_40, IEEE80211_STA_RX_BW_80,
       IEEE80211_STA_RX_BW_160, IEEE80211_STA_RX_BW_320 };
enum { RATE_INFO_BW_20, RATE_INFO_BW_5, RATE_INFO_BW_10, RATE_INFO_BW_40,
       RATE_INFO_BW_80, RATE_INFO_BW_160, RATE_INFO_BW_320, RATE_INFO_BW_HE_RU };
enum { RATE_INFO_FLAGS_MCS=1, RATE_INFO_FLAGS_VHT_MCS=2, RATE_INFO_FLAGS_SHORT_GI=4,
       RATE_INFO_FLAGS_HE_MCS=16, RATE_INFO_FLAGS_EHT_MCS=128 };
enum { NL80211_RATE_INFO_HE_GI_3_2=2, NL80211_RATE_INFO_EHT_GI_3_2=2 };
struct rate_info {u16 flags, legacy; u8 bw,nss,mcs,he_gi,he_dcm,he_ru_alloc,eht_gi;};
struct ieee80211_supported_band { int band,n_bitrates; struct {int bitrate;} bitrates[12]; };
"""
CASES = r"""
_Static_assert(sizeof(struct all_sta_trx_rate)==20,"stride");
_Static_assert(offsetof(struct all_sta_trx_rate,tx_mode)==4,"TX");
_Static_assert(offsetof(struct all_sta_trx_rate,rx_rate)==12,"RX");
int main(void) {
    struct ieee80211_supported_band s = {.band=1,.n_bitrates=8,.bitrates={{60},{90}}};
    struct rate_info r={.legacy=60};
    struct all_sta_trx_rate e={.tx_mode=MT_PHY_TYPE_EHT_SU,.tx_nss=2,.tx_mcs=13,
        .tx_gi=1,.tx_bw=IEEE80211_STA_RX_BW_160,.rx_rate=255,.rx_nsts=255};
    assert(!mt7996_mcu_tx_rate_parse(&r,&s,&e));
    assert(!r.legacy && r.flags==RATE_INFO_FLAGS_EHT_MCS && r.mcs==13 && r.nss==2);
    assert(r.eht_gi==1 && r.bw==RATE_INFO_BW_160);
    struct rate_info before=r;
    e.tx_nss=0; assert(mt7996_mcu_tx_rate_parse(&r,&s,&e)==-EINVAL);
    e.tx_nss=2; e.tx_gi=3; assert(mt7996_mcu_tx_rate_parse(&r,&s,&e)==-EINVAL);
    e.tx_gi=1; e.tx_bw=7; assert(mt7996_mcu_tx_rate_parse(&r,&s,&e)==-EINVAL);
    e.tx_bw=0;e.tx_mcs=14;assert(!mt7996_mcu_tx_rate_parse(&r,&s,&e));
    e=(struct all_sta_trx_rate){0};assert(!mt7996_mcu_tx_rate_parse(&r,&s,&e));
    assert(!memcmp(&before,&r,sizeof(r)));
    e.tx_mode=MT_PHY_TYPE_HE_SU;e.tx_mcs=11;e.tx_stbc=1;e.tx_nss=4;
    assert(!mt7996_mcu_tx_rate_parse(&r,&s,&e));
    assert(r.nss==2 && r.mcs==11 && r.flags==RATE_INFO_FLAGS_HE_MCS);
    e.tx_mode=MT_PHY_TYPE_OFDM;e.tx_mcs=1;
    assert(!mt7996_mcu_tx_rate_parse(&r,&s,&e) && r.legacy==90 && !r.flags);
    s.band=0;s.bitrates[5].bitrate=90;
    assert(!mt7996_mcu_tx_rate_parse(&r,&s,&e) && r.legacy==90);
    e.tx_mcs=8;assert(mt7996_mcu_tx_rate_parse(&r,&s,&e)==-EINVAL && r.legacy==90);
    return 0;
}
"""


class RateReplay(unittest.TestCase):
    def test_rate_events(self):
        _, base, tree = trees()
        mcu = (tree / 'mt7996/mcu.c').read_text()
        parser = function(mcu, 'mt7996_mcu_tx_rate_parse')
        self.assertEqual(parser, function((base / 'mt7996/mcu.c').read_text(), 'mt7996_mcu_tx_rate_parse'))
        event = function(mcu, 'mt7996_mcu_rx_all_sta_info_event')
        self.assertLess(event.index('sta_num > (skb->len - sizeof(*res)) / elem_size'),
                        event.index('mt7996_mcu_update_tx_rate('))
        self.assertIn('mt7996_mcu_update_rx_rate(&wcid->rx_rate,', event)
        self.assertIn('mt7996_zte_woe_rx_enabled(dev)', event)
        self.assertNotIn('mt7996_mcu_refresh_woe_rate', mcu)
        code = [PRE, re.search(r'enum mt76_phy_type \{.*?\n\};',
                               (tree / 'mt76.h').read_text(), re.S)[0],
                re.search(r'struct all_sta_trx_rate \{.*?\n\} __packed;',
                          (tree / 'mt7996/mcu.h').read_text(), re.S)[0]]
        code.extend(re.findall(r'^#define MT_PRXV_TX_(?:DCM|ER_SU_106T)\s+[^\n]+',
                               (tree / 'mt76_connac3_mac.h').read_text(), re.M))
        with tempfile.TemporaryDirectory() as tmp:
            compile_run(Path(tmp), '\n'.join(code + [parser, CASES]))


if __name__ == '__main__':
    unittest.main()
