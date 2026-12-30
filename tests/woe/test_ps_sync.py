# SPDX-License-Identifier: GPL-2.0-only
"""Run the pinned firmware PS parser, per-link transitions and WOE notification."""
from pathlib import Path
import re
import tempfile
import unittest

if __package__:
    from .mt76_source import PATCHES, compile_run, function, trees
else:
    from mt76_source import PATCHES, compile_run, function, trees


PRE = r"""
#include <assert.h>
#include <stdbool.h>
#include <stdint.h>
#include <stddef.h>
#include <string.h>
typedef uint8_t u8;
typedef uint16_t u16, __le16;
#define __packed __attribute__((packed))
#define ARRAY_SIZE(a) (sizeof(a)/sizeof((a)[0]))
#define BIT(i) (1u << (i))
#define GENMASK(h,l) ((BIT((h)+1)-1)&~(BIT(l)-1))
#define FIELD_GET(mask,val) ((mask)&(val))
#define container_of(p,t,m) ((t *)((char *)(p)-offsetof(t,m)))
#define READ_ONCE(x) (x)
#define WRITE_ONCE(x,v) ((x)=(v))
#define le16_to_cpu(x) (x)
#define min_t(t,a,b) ((t)(a)<(t)(b)?(t)(a):(t)(b))
#define max(a,b) ((a)>(b)?(a):(b))
#define time_after_eq(a,b) ((long)((a)-(b)) >= 0)
#define time_before(a,b) ((long)((a)-(b)) < 0)
#define smp_mb() ((void)0)
#define smp_wmb() ((void)0)
#define smp_rmb() ((void)0)
#define smp_mb__after_atomic() ((void)0)
#define rcu_read_lock() ((void)0)
#define rcu_read_unlock() ((void)0)
#define rcu_dereference(x) (x)
#define MT_WCID_FLAG_PS 0
#define MT_WCID_FLAG_TX_HOLD 1
#define MT_WCID_FLAG_PS_HOLD 2
#define atomic_read(x) (*(x))
#define atomic_inc(x) (++*(x))
#define atomic64_inc(x) (++*(x))
#define test_bit(n,p) ((*(p)&BIT(n))!=0)
#define clear_bit(n,p) (*(p)&=~BIT(n))
static bool test_and_set_bit(int n,unsigned long *p) {
    bool v=test_bit(n,p); *p|=BIT(n); return v;
}
static bool test_and_clear_bit(int n,unsigned long *p) {
    bool v=test_bit(n,p); *p&=~BIT(n); return v;
}
static unsigned long jiffies=32;
struct ieee80211_sta {bool mlo; u16 valid_links;};
struct timer_list {bool pending; unsigned long expires;};
#define timer_container_of(var,t,f) container_of(t,typeof(*(var)),f)
static int timer_reduce(struct timer_list *t, unsigned long expires) {
    if (!t->pending || time_before(expires, t->expires)) {
        t->expires = expires;
        t->pending = true;
        return 1;
    }
    return 0;
}
struct mt76_wcid {
    struct ieee80211_sta *peer; bool link_valid, sta;
    struct mt76_wcid *def_wcid;
    unsigned long flags, ps_start, ps_hold_until;
    u16 tx_inflight_limit, tx_inflight, non_aql_packets;
};
struct mt7996_sta_link {
    struct mt76_wcid wcid;
    struct mt7996_sta *sta;
    u8 woe_rx_pm; u16 woe_ps_span; bool woe_ps_sleep;
    struct {u8 flowid_mask, btwt_mask;} twt;
};
struct mt7996_sta {struct mt7996_sta_link deflink, *link[4];};
struct mt76_dev {
    struct mt76_wcid *wcid[16]; bool woe; int tx_worker;
    struct timer_list ps_hold_timer;
    int ps_hold_on, ps_hold_wake, ps_hold_timeout;
};
struct mt7996_dev {struct mt76_dev mt76; uint64_t ps_tag[3];};
struct mt7996_mcu_rxd {u8 dummy[44];};
struct tlv {__le16 tag, len; u8 data[];} __packed;
struct sk_buff {u8 *data; unsigned len;};
static void skb_pull(struct sk_buff *skb,unsigned n) {
    assert(skb->len>=n);skb->len-=n;skb->data+=n;
}
#define mt76_wcid_ptr(d,i) __mt76_wcid_ptr(&(d)->mt76,i)
#define wcid_to_sta(w) ((w)?(w)->peer:NULL)
#define mt76_zte_woe_active(d) ((d)->woe)
#define mt76_worker_schedule(w) (++*(w))
static int schedules, notifications, transient_limit;
#define mt76_sta_txq_schedule(d,w) (++schedules)
static void mt7996_zte_woe_ps_event(struct mt7996_dev *d,
        struct mt7996_sta_link *l, bool asleep) {
    assert(d->mt76.woe && test_bit(0,&l->wcid.flags)==asleep);
    if(l->sta->deflink.wcid.tx_inflight_limit) transient_limit++;
    notifications++;
}
"""
CASES = r"""
static struct mt7996_dev dev = {.mt76.woe=true};
static struct ieee80211_sta legacy, mlo={true, 9};
static struct mt7996_sta single, multi;
static struct mt7996_sta_link other;
static void send_ps(u16 tag, u16 len, const u8 *bytes, unsigned n) {
    u8 buf[128]={0};
    struct tlv *t=(void *)(buf+sizeof(struct mt7996_mcu_ps_sync_event));
    struct sk_buff skb={buf,sizeof(struct mt7996_mcu_ps_sync_event)+4+n};
    t->tag=tag; t->len=len; memcpy(t->data,bytes,n);
    mt7996_mcu_rx_ps_sync(&dev,&skb);
}
static void setup(void) {
    single.link[0]=&single.deflink; single.deflink.sta=&single;
    multi.link[0]=&multi.deflink; multi.link[3]=&other;
    multi.deflink.sta=other.sta=&multi;
    single.deflink.wcid.peer=&legacy;
    single.deflink.wcid.sta=true;
    multi.deflink.wcid.peer=other.wcid.peer=&mlo;
    multi.deflink.wcid.sta=other.wcid.sta=true;
    multi.deflink.wcid.link_valid=other.wcid.link_valid=true;
    other.wcid.def_wcid=&multi.deflink.wcid;
    dev.mt76.wcid[1]=&single.deflink.wcid;
    dev.mt76.wcid[2]=&multi.deflink.wcid;
    dev.mt76.wcid[9]=&other.wcid;
}
#define SINGLE single.deflink.wcid
#define PRIMARY multi.deflink.wcid
#define SECONDARY other.wcid
#define BITMAP(a,b) send_ps(UNI_PS_MULTI_CLIENT_INFO_BITMAP,6,(u8[]){a,b},2)
#define ENTRY(i,p) send_ps(UNI_PS_MULTI_CLIENT_INFO,8,(u8[]){1,0,i,(p)?128:0},4)
int main(void) {
    setup();
"""


def replay(cases):
    _, _, tree = trees()
    src = {name: (tree / name).read_text() for name in
           ('mt76.h', 'tx.c', 'mt7996/mac.c', 'mt7996/mcu.c', 'mt7996/mcu.h')}
    h = src['mt7996/mcu.h']
    parts = [PRE, h[h.index('struct mt7996_mcu_ps_sync_event {'):
                    h.index('struct mt7996_mcu_thermal_notify {')]]
    parts.extend(re.findall(r'^#define MT_(?:PS_TX_LIMIT|MAX_NON_AQL_PKT)\s+\d+',
                            src['mt76.h'], re.M))
    for path, names in (
        ('mt76.h', ('__mt76_wcid_ptr', 'mt76_wcid_primary')),
        ('tx.c', ('mt76_wcid_ps_held', 'mt76_ps_hold_timer_fn', 'mt76_wcid_ps_hold_set',
                  'mt76_wcid_ps_hold_clear', 'mt76_sta_ps_transition',
                  'mt76_wcid_tx_limit_set', 'mt76_wcid_tx_held')),
        ('mt7996/mac.c', ('mt7996_mac_sta_ps_update', 'mt7996_mac_sta_ps_set',
                          'mt7996_mac_reset_sta_ps')),
        ('mt7996/mcu.c', ('mt7996_mcu_ps_transition', 'mt7996_mcu_ps_bitmap', 'mt7996_mcu_rx_ps_sync')),
    ):
        parts.extend(function(src[path], name) for name in names)
    with tempfile.TemporaryDirectory() as tmp:
        compile_run(Path(tmp), '\n'.join(parts + [CASES, cases, 'return 0;}']))


class PowerSaveTests(unittest.TestCase):
    def test_non_mlo_bitmap_sets_and_clears_ps(self):
        replay("""
        BITMAP(255,255);
        assert(SINGLE.flags && SINGLE.tx_inflight_limit==8 && notifications==3);
        assert(single.deflink.woe_ps_span==16 && single.deflink.woe_ps_sleep);
        BITMAP(0,0);
        assert(!SINGLE.flags && !SINGLE.tx_inflight_limit && notifications==6);
        assert(single.deflink.woe_ps_span==16 && !single.deflink.woe_ps_sleep);
        /* Non-MLO on an AP MLD respects link_valid when valid_links is set. */
        legacy.valid_links=BIT(0);
        SINGLE.link_valid=false;
        BITMAP(2,0);
        assert(!SINGLE.flags && !SINGLE.tx_inflight_limit);
        SINGLE.link_valid=true;
        BITMAP(2,0);
        assert(SINGLE.flags && SINGLE.tx_inflight_limit==8);
        BITMAP(0,0);
        assert(!SINGLE.flags && !SINGLE.tx_inflight_limit);
        """)

    def test_twt_is_not_ps(self):
        replay("""
        single.deflink.twt.flowid_mask=1; ENTRY(1,1); BITMAP(2,0);
        single.deflink.twt.flowid_mask=0; single.deflink.twt.btwt_mask=2; ENTRY(1,1); BITMAP(2,0);
        assert(!SINGLE.flags && !SINGLE.tx_inflight_limit);
        single.deflink.twt.btwt_mask=0; ENTRY(1,1);
        assert(SINGLE.flags && SINGLE.tx_inflight_limit==8);
        single.deflink.twt.flowid_mask=1; ENTRY(1,0);
        assert(!SINGLE.flags && !SINGLE.tx_inflight_limit);
        """)

    def test_dual_link_bitmap_zero_tail(self):
        replay("""
        BITMAP(4,2); assert(PRIMARY.flags && SECONDARY.flags && !SINGLE.flags);
        BITMAP(0,0); assert(!PRIMARY.flags && !SECONDARY.flags && notifications==6);
        BITMAP(0,2);
        send_ps(UNI_PS_MULTI_CLIENT_INFO_BITMAP,5,(u8[]){4},1);
        assert(PRIMARY.flags && SECONDARY.flags && notifications==11);
        assert(dev.ps_tag[2]==4);
        """)

    def test_asymmetric_ps_and_cross_link_inflight(self):
        replay("""
        BITMAP(4,0); assert(PRIMARY.flags && !SECONDARY.flags && !PRIMARY.tx_inflight_limit);
        BITMAP(0,2); assert(!PRIMARY.flags && SECONDARY.flags && !PRIMARY.tx_inflight_limit);
        BITMAP(4,2); assert(PRIMARY.tx_inflight_limit==8 && !SECONDARY.tx_inflight_limit);
        PRIMARY.tx_inflight=7; assert(!mt76_wcid_tx_held(&SECONDARY));
        PRIMARY.tx_inflight=8; assert(mt76_wcid_tx_held(&SECONDARY));
        ENTRY(9,0); assert(!mt76_wcid_tx_held(&PRIMARY) && schedules);
        """)

    def test_bitmap_handoff_does_not_invent_sleep(self):
        replay("""
        BITMAP(0,2); assert(!PRIMARY.flags && SECONDARY.flags);
        assert(multi.deflink.woe_ps_span==16 && other.woe_ps_sleep);
        for(int i=0;i<512;i++) {
            BITMAP(4,0);
            assert(PRIMARY.flags && !SECONDARY.flags && other.woe_ps_span==16 && !other.woe_ps_sleep);
            BITMAP(0,2);
            assert(!PRIMARY.flags && SECONDARY.flags && other.woe_ps_sleep);
        }
        assert(!transient_limit && notifications==3075);
        BITMAP(4,2); assert(transient_limit && PRIMARY.tx_inflight_limit==8);
        """)

    def test_partial_bitmap_and_individual_reports(self):
        replay("""
        BITMAP(0,0); assert(multi.deflink.woe_ps_span==16 && other.woe_ps_span==16);
        send_ps(UNI_PS_MULTI_CLIENT_INFO_BITMAP,5,(u8[]){4},1);
        assert(multi.deflink.woe_ps_span==8 && other.woe_ps_span==16);
        ENTRY(9,1); ENTRY(9,0);
        assert(!other.woe_ps_span && !other.woe_ps_sleep && !SECONDARY.flags);
        SECONDARY.link_valid=false;
        BITMAP(0,2); assert(!other.woe_ps_span && !SECONDARY.flags);
        SECONDARY.link_valid=true;
        send_ps(UNI_PS_MULTI_CLIENT_INFO_BITMAP,8,(u8[]){0,0,0,0},4);
        assert(other.woe_ps_span==16);
        """)

    def test_malformed_tlvs_and_count_clamp(self):
        replay("""
        struct sk_buff short_skb={(u8[]){0},1};
        mt7996_mcu_rx_ps_sync(&dev,&short_skb); assert(short_skb.len==1);
        for (int n=0;n<5;n++)
            send_ps(UNI_PS_MULTI_CLIENT_INFO_BITMAP,n,(u8[]){0},0);
        send_ps(UNI_PS_MULTI_CLIENT_INFO,7,(u8[]){255,255,1},3);
        assert(!dev.ps_tag[1] && !dev.ps_tag[2]);
        ENTRY(20,1); ENTRY(0,1); assert(!notifications);
        send_ps(UNI_PS_MULTI_CLIENT_INFO,8,(u8[]){255,255,1,128},4);
        assert(notifications==1 && SINGLE.flags && dev.ps_tag[1]==3);
        """)

    def test_single_client_wake_and_woe_disabled(self):
        replay("""
        dev.mt76.woe=false; ENTRY(1,1);
        send_ps(UNI_PS_CLIENT_INFO,12,(u8[]){0,0,1,0,0,0,0,0},8); assert(SINGLE.flags);
        send_ps(UNI_PS_CLIENT_INFO,12,(u8[]){1,0,1,0,0,0,0,0},8);
        assert(!SINGLE.flags && !notifications && schedules);
        assert(dev.ps_tag[0]==1 && dev.ps_tag[1]==1 && !dev.ps_tag[2]);
        """)

    def test_native_ps_ownership(self):
        _, base, post = trees()
        for path, names in (
                ('mt7996/mcu.c', ('mt7996_mcu_ps_transition', 'mt7996_mcu_rx_ps_sync')),
                ('tx.c', ('mt76_wcid_tx_held', 'mt76_wcid_tx_limit_set'))):
            for name in names:
                actual = function((post / path).read_text(), name)
                if name == 'mt7996_mcu_rx_ps_sync':
                    for counter in ('\t\t\tatomic64_inc(&dev->ps_tag[0]);\n',
                                    '\t\t\tif (cnt)\n\t\t\t\tatomic64_inc(&dev->ps_tag[1]);\n',
                                    '\t\t\tif (bitmap_len)\n\t\t\t\tatomic64_inc(&dev->ps_tag[2]);\n'):
                        self.assertEqual(actual.count(counter), 1)
                        actual = actual.replace(counter, '')
                expected = function((base / path).read_text(), name)
                if name == 'mt7996_mcu_ps_transition':
                    expected = expected.replace('\tmt7996_mac_sta_ps_set(dev, wcid, ps);',
                        '\t/* A single-WCID report cannot attest to the rest of the pair. */\n'
                        '\tWRITE_ONCE(msta_link->woe_ps_span, 0);\n'
                        '\tWRITE_ONCE(msta_link->woe_ps_sleep, false);\n'
                        '\tmt7996_mac_sta_ps_set(dev, wcid, ps);')
                if name == 'mt7996_mcu_rx_ps_sync':
                    # Only the bitmap iteration moves to the tested wake-first helper.
                    a = expected.index('\t\t\tint i;', expected.index('case UNI_PS_MULTI_CLIENT_INFO_BITMAP:'))
                    b = expected.index('\t\t\tbreak;', a)
                    expected = expected[:a] + '\n\t\t\tmt7996_mcu_ps_bitmap(dev, bitmap, bitmap_len);\n' + expected[b:]
                self.assertEqual(expected, actual)
        # Layer 1A & 1B guardrails: MCU remains sole owner of MT_WCID_FLAG_PS,
        # while RX PM=1 arms tx_inflight_limit and MT_WCID_FLAG_PS_HOLD stays distinct.
        ps_upd = function((post / 'mt7996/mac.c').read_text(), 'mt7996_mac_sta_ps_update')
        self.assertIn('READ_ONCE(msta_link->woe_rx_pm) == 2', ps_upd)
        self.assertIn('READ_ONCE(msta_link->woe_ps_sleep)', ps_upd)
        self.assertIn('mt76_wcid_ps_hold_clear(&dev->mt76, wcid);', ps_upd)
        ps_tr = function((post / 'tx.c').read_text(), 'mt76_sta_ps_transition')
        self.assertIn('mt76_wcid_ps_hold_clear(dev, wcid);', ps_tr)
        mt76_h = (post / 'mt76.h').read_text()
        self.assertIn('MT_WCID_FLAG_PS_HOLD,', mt76_h)
        driver = (post / 'mt7996/zte_woe.c').read_text()
        self.assertNotRegex(driver, r'(?:set|clear)_bit\(MT_WCID_FLAG_PS|mt76_sta_ps_transition\(')
        self.assertNotRegex(driver, r'zte_tcf_hold|mt7996_ps_tcf_draining')
        self.assertFalse(list(PATCHES.glob('231-*')))

    def test_layer1_rx_pm_inflight_and_ps_hold_lifecycle(self):
        replay("""
        /* Blocker #1(a) Dekker race rejection: ps_hold_set on awake STA (limit==0)
         * immediately clears PS_HOLD and reschedules without incrementing ps_hold_on. */
        int prev_sched = schedules;
        mt76_wcid_ps_hold_set(&dev.mt76, &SINGLE, 100);
        assert(!test_bit(MT_WCID_FLAG_PS_HOLD, &SINGLE.flags));
        assert(!dev.mt76.ps_hold_on && !dev.mt76.ps_hold_timer.pending && schedules == prev_sched + 1);

        /* Layer 1A: early RX PM=1 on single-link STA arms tx_inflight_limit=8 before PS_SYNC. */
        single.deflink.woe_rx_pm=2;
        mt7996_mac_sta_ps_update(&dev, &single);
        assert(!test_bit(MT_WCID_FLAG_PS, &SINGLE.flags) && SINGLE.tx_inflight_limit==8 && SINGLE.ps_start);

        /* Layer 1B: PS_HOLD sets dedicated bit without touching TX_HOLD, arms timer, idempotent. */
        unsigned long t0 = jiffies;
        mt76_wcid_ps_hold_set(&dev.mt76, &SINGLE, 100);
        mt76_wcid_ps_hold_set(&dev.mt76, &SINGLE, 100);
        assert(test_bit(MT_WCID_FLAG_PS_HOLD, &SINGLE.flags) && !test_bit(MT_WCID_FLAG_TX_HOLD, &SINGLE.flags));
        assert(dev.mt76.ps_hold_on==1 && mt76_wcid_ps_held(&dev.mt76, &SINGLE));
        assert(dev.mt76.ps_hold_timer.pending && dev.mt76.ps_hold_timer.expires == t0 + 100);

        /* Blocker #1(b) Multi-peer ps_hold_timer: later peer does not push back earlier
         * expiry; firing timer auto-releases expired peer, reschedules TXQ, and re-arms. */
        jiffies += 40;
        multi.deflink.woe_rx_pm=2; other.woe_rx_pm=2;
        mt7996_mac_sta_ps_update(&dev, &multi);
        assert(PRIMARY.tx_inflight_limit==8);
        mt76_wcid_ps_hold_set(&dev.mt76, &SECONDARY, 100);
        assert(dev.mt76.ps_hold_on==2 && test_bit(MT_WCID_FLAG_PS_HOLD, &PRIMARY.flags));
        assert(dev.mt76.ps_hold_timer.pending && dev.mt76.ps_hold_timer.expires == t0 + 100);

        jiffies = t0 + 100;
        prev_sched = schedules;
        dev.mt76.ps_hold_timer.pending = false;
        mt76_ps_hold_timer_fn(&dev.mt76.ps_hold_timer);
        assert(!test_bit(MT_WCID_FLAG_PS_HOLD, &SINGLE.flags));
        assert(test_bit(MT_WCID_FLAG_PS_HOLD, &PRIMARY.flags));
        assert(dev.mt76.ps_hold_timeout==1 && schedules == prev_sched + 1);
        assert(dev.mt76.ps_hold_timer.pending && dev.mt76.ps_hold_timer.expires == t0 + 140);

        jiffies = t0 + 140;
        prev_sched = schedules;
        dev.mt76.ps_hold_timer.pending = false;
        mt76_ps_hold_timer_fn(&dev.mt76.ps_hold_timer);
        assert(!test_bit(MT_WCID_FLAG_PS_HOLD, &PRIMARY.flags));
        assert(dev.mt76.ps_hold_timeout==2 && schedules == prev_sched + 1);
        assert(!dev.mt76.ps_hold_timer.pending);

        /* Re-arm and prove RX PM=0 wake immediately clears PS_HOLD and schedules TXQ. */
        prev_sched = schedules;
        mt76_wcid_ps_hold_set(&dev.mt76, &SINGLE, 100);
        assert(dev.mt76.ps_hold_on==3 && mt76_wcid_ps_held(&dev.mt76, &SINGLE));
        single.deflink.woe_rx_pm=1;
        mt7996_mac_sta_ps_update(&dev, &single);
        assert(!SINGLE.tx_inflight_limit && !SINGLE.ps_start && !test_bit(MT_WCID_FLAG_PS_HOLD, &SINGLE.flags));
        assert(dev.mt76.ps_hold_wake==1 && schedules > prev_sched);

        /* Dual-link MLO: single-link RX PM=1 leaves tx_inflight_limit=0; partner wake releases PS_HOLD. */
        other.woe_rx_pm=1;
        mt7996_mac_sta_ps_update(&dev, &multi);
        assert(!PRIMARY.tx_inflight_limit);
        other.woe_rx_pm=2;
        mt7996_mac_sta_ps_update(&dev, &multi);
        assert(PRIMARY.tx_inflight_limit==8);
        mt76_wcid_ps_hold_set(&dev.mt76, &SECONDARY, 100);
        assert(test_bit(MT_WCID_FLAG_PS_HOLD, &PRIMARY.flags) && mt76_wcid_ps_held(&dev.mt76, &SECONDARY));
        other.woe_rx_pm=1;
        mt7996_mac_sta_ps_update(&dev, &multi);
        assert(!PRIMARY.tx_inflight_limit && !test_bit(MT_WCID_FLAG_PS_HOLD, &PRIMARY.flags));
        assert(dev.mt76.ps_hold_wake==2);

        /* Blocker #5: mt7996_mac_reset_sta_ps() clears tx_inflight_limit, ps_start and
         * PS_HOLD on L1 SER even when MT_WCID_FLAG_PS was never set (woe_rx_pm/woe_ps_sleep only). */
        single.deflink.woe_rx_pm=2;
        mt7996_mac_sta_ps_update(&dev, &single);
        mt76_wcid_ps_hold_set(&dev.mt76, &SINGLE, 100);
        multi.deflink.woe_ps_sleep=true; other.woe_ps_sleep=true;
        mt7996_mac_sta_ps_update(&dev, &multi);
        mt76_wcid_ps_hold_set(&dev.mt76, &PRIMARY, 100);
        assert(!test_bit(MT_WCID_FLAG_PS, &SINGLE.flags) && SINGLE.tx_inflight_limit==8 && SINGLE.ps_start);
        assert(!test_bit(MT_WCID_FLAG_PS, &PRIMARY.flags) && PRIMARY.tx_inflight_limit==8 && PRIMARY.ps_start);
        assert(test_bit(MT_WCID_FLAG_PS_HOLD, &SINGLE.flags) && test_bit(MT_WCID_FLAG_PS_HOLD, &PRIMARY.flags));
        mt7996_mac_reset_sta_ps(&dev);
        assert(!single.deflink.woe_rx_pm && !SINGLE.tx_inflight_limit && !SINGLE.ps_start);
        assert(!test_bit(MT_WCID_FLAG_PS_HOLD, &SINGLE.flags));
        assert(!multi.deflink.woe_ps_sleep && !other.woe_ps_sleep && !PRIMARY.tx_inflight_limit && !PRIMARY.ps_start);
        assert(!test_bit(MT_WCID_FLAG_PS_HOLD, &PRIMARY.flags));
        """)

    def test_cross_link_completion_and_external_ring_index(self):
        tree = trees()[2]
        core = (tree / 'tx.c').read_text()
        prog = r"""
#include <assert.h>
#include <stdbool.h>
#include <stdint.h>
typedef uint16_t u16;
struct mt76_wcid {
    int idx, tx_inflight, tx_inflight_limit, non_aql_packets;
    unsigned long flags, ps_hold_until;
    struct mt76_wcid *def_wcid;
};
struct ieee80211_tx_info { int tx_time_est; };
struct sk_buff {struct ieee80211_tx_info info;};
struct ieee80211_sta {int data;};
struct mt76_queue {bool woe; struct {int wcid;} entry[1];};
struct mt76_phy {struct mt76_dev *dev;struct mt76_queue *q_tx[1];};
struct mt76_dev {
    struct driver {int drv_flags;} *drv;
    struct ops { int (*tx_queue_skb)(struct mt76_phy *,struct mt76_queue *,int,
                                    struct sk_buff *,struct mt76_wcid *,struct ieee80211_sta *); } *queue_ops;
    int ps_hold_on, ps_hold_wake, ps_hold_timeout;
};
static unsigned long jiffies = 10;
#define BIT(i) (1UL << (i))
#define MT_WCID_FLAG_PS_HOLD 2
#define MT_DRV_TX_INFLIGHT_LIMIT 1
#define MT_MAX_NON_AQL_PKT 16
#define IEEE80211_SKB_CB(s) (&(s)->info)
#define READ_ONCE(v) (v)
#define WRITE_ONCE(x,v) ((x)=(v))
#define smp_rmb() ((void)0)
#define time_after_eq(a,b) ((long)((a)-(b)) >= 0)
#define test_bit(n,p) ((*(p)&BIT(n))!=0)
static bool test_and_clear_bit(int n,unsigned long *p){bool v=test_bit(n,p);*p&=~BIT(n);return v;}
#define atomic_inc(p) (++*(p))
#define atomic_inc_return(p) (++*(p))
#define atomic_dec_return(p) (--*(p))
#define atomic_cmpxchg(p,old,val) do{if (*(p)==(old)) *(p)=(val);}while(0)
#define mt76_queue_is_zte_woe_tx(q) ((q)->woe)
static int rearmed;
#define mt76_sta_txq_schedule(d,w) (++rearmed)
static int enqueue(struct mt76_phy *p,struct mt76_queue *q,int id,struct sk_buff *s,
                   struct mt76_wcid *w,struct ieee80211_sta *sta){return q->woe ? 2047 : 0;}
"""
        prog += function((tree / 'mt76.h').read_text(), 'mt76_wcid_primary')
        for name in ('mt76_wcid_ps_held', '__mt76_tx_queue_skb', 'mt76_tx_check_inflight', 'mt76_tx_check_non_aql'):
            prog += function(core, name)
        prog += r"""
int main(void) {
    struct mt76_queue q={.woe=true};
    struct driver d={1}; struct ops o={enqueue};
    struct mt76_dev dev={&d,&o}; struct mt76_phy phy={&dev,{&q}};
    struct mt76_wcid primary={.tx_inflight_limit=8,.tx_inflight=7,.non_aql_packets=15};
    struct mt76_wcid partner={.idx=42,.def_wcid=&primary};
    struct ieee80211_sta sta={0}; struct sk_buff s={0}; bool stop=false;
    assert(__mt76_tx_queue_skb(&phy,0,&s,&partner,&sta,&stop)==2047);
    assert(!q.entry[0].wcid && stop && primary.tx_inflight==8 && primary.non_aql_packets==16);
    assert(!partner.tx_inflight && !partner.non_aql_packets);
    mt76_tx_check_inflight(&dev,&partner);mt76_tx_check_non_aql(&dev,&partner,&s);
    assert(rearmed==2 && primary.tx_inflight==7 && primary.non_aql_packets==15);
    /* Active PS_HOLD suppresses mt76_tx_check_inflight refill loop on r16 completion. */
    primary.tx_inflight=8; primary.flags=BIT(MT_WCID_FLAG_PS_HOLD); primary.ps_hold_until=jiffies+100;
    mt76_tx_check_inflight(&dev,&partner);
    assert(rearmed==2 && primary.tx_inflight==7);
    q.woe=false; assert(!__mt76_tx_queue_skb(&phy,0,&s,&partner,&sta,&stop));
    assert(q.entry[0].wcid==42);
}
"""
        with tempfile.TemporaryDirectory() as tmp:
            compile_run(Path(tmp), prog)

    def test_woe_batch_kicks_and_scheduler_budget(self):
        tx = (trees()[2] / 'tx.c').read_text()
        burst = function(tx, 'mt76_txq_send_burst')
        schedule = function(tx, 'mt76_txq_schedule')
        self.assertLess(burst.index('woe && n_frames >= 64'), burst.index('queue_ops->kick'))
        self.assertIn('mt76_wcid_tx_held(wcid)', burst)
        self.assertIn('int woe_budget = 256;', schedule)
        self.assertIn('len > 0 && woe_budget > 0', schedule)
        self.assertLess(schedule.index('local_bh_enable()'), schedule.index('mt76_worker_schedule'))
        self.assertIn('*woe_budget -= n_frames;', function(tx, 'mt76_txq_schedule_list'))


if __name__ == '__main__':
    unittest.main()
