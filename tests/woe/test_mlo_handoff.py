# SPDX-License-Identifier: GPL-2.0-only
"""Join the actual PS_SYNC parser, TXQ limit, TX selector and WOE worker.

The simulated NPU records route writes, not airtime or delivered packets.
The same generator can run on a separately replayed, pre-change mt76 tree.
"""
from pathlib import Path
import re
import subprocess
import tempfile
import unittest

if __package__:
    from . import test_ps_dispatch as d
    from .mt76_source import function, trees
else:
    import test_ps_dispatch as d
    from mt76_source import function, trees


EXTRA = r"""
#include <stdio.h>
#define __packed __attribute__((packed))
typedef u16 __le16;
#define GENMASK(h,l) ((BIT((h)+1)-1)&~(BIT(l)-1))
#define FIELD_GET(m,x) ((m)&(x))
#define le16_to_cpu(x) (x)
#define atomic64_inc(p) (++*(p))
#define mt76_zte_woe_active(d) ((d)->woe != NULL)
#define mt76_worker_schedule(w) ((void)0)
static void scheduled(void);
#define mt76_sta_txq_schedule(d,w) scheduled()
#define clear_bit(i,p) (*(p)&=~BIT(i))
#define smp_mb() ((void)0)
#define rcu_dereference(p) (p)
static int test_and_set_bit(int i, unsigned long *p) {
    int old=test_bit(i,p); *p|=BIT(i); return old;
}
static int test_and_clear_bit(int i, unsigned long *p) {
    int old=test_bit(i,p); *p&=~BIT(i); return old;
}
struct mt7996_mcu_rxd {u8 dummy[44];};
struct tlv {__le16 tag,len;u8 data[];} __packed;
struct sk_buff {u8 *data;unsigned len;};
static void skb_pull(struct sk_buff *s,unsigned n) {
    assert(s->len>=n);s->data+=n;s->len-=n;
}
"""

CASE = r"""
static int want=-1, calls, wrong;
static int selected(void) {
    return mt7996_mlo_tx_link_id(&dev,&vif,&stas[7],&msta);
}
static void scheduled(void) {
    if(want<0) return;
    calls++; wrong+=selected()!=want;
}
static void bitmap_len(bool setup_ps, bool other_ps, unsigned n) {
    u8 buf[sizeof(struct mt7996_mcu_ps_sync_event)+6]={0};
    struct tlv *t=(void *)(buf+sizeof(struct mt7996_mcu_ps_sync_event));
    struct sk_buff skb={buf,sizeof(buf)-2+n};
    t->tag=UNI_PS_MULTI_CLIENT_INFO_BITMAP; t->len=4+n;
    t->data[0]=setup_ps?BIT(7):0; t->data[1]=other_ps?BIT(0):0;
    mt7996_mcu_rx_ps_sync(&dev,&skb);
    assert(!skb.len && !readers && !held);
}
static void bitmap(bool setup_ps, bool other_ps) {
    bitmap_len(setup_ps,other_ps,2);
}
int main(int argc,char **argv) {
    (void)keys;(void)retired;(void)wake_after_hold;(void)b;(void)tick;
    assert((argc==2 || argc==3) && (argv[1][0]=='0' || argv[1][0]=='1'));
    unsigned band=argv[1][0]-'0',handoffs=0,idm=0;
    unsigned phy=argc==3?(unsigned)(argv[2][0]-'0'):band;
    assert(phy<=1);
    int hi=phy?band:1-band;
    unsigned char id; u16 wc;
    mt7996_woe_ps_init(&ctx.ps,&dev);ctx.ps.tcf=true;
    link->wcid.phy_idx=phy; partner.wcid.phy_idx=1-phy;
    link->wcid.link_id=band;partner.wcid.link_id=1-band;
    msta.deflink_id=msta.woe_setup_id=msta.fw_mld_link_id=band;
    msta.fw_sec_link_id=1-band;
    msta.link[band]=link;msta.link[1-band]=&partner;
    partner.wcid.def_wcid=&link->wcid;
    bind_peer();
    bitmap(false,false); drain(); assert(!target[17]);
    assert(selected()==hi);
    msta.link[hi]->woe_rx_pm=2;int early_bad=selected()==hi;
    msta.link[hi]->woe_rx_pm=0;
    mvif.quiet_links=BIT(hi);int quiet_bad=selected()==hi;mvif.quiet_links=0;
    msta.tx_released_links=BIT(hi);int released_bad=selected()==hi;msta.tx_released_links=0;
    bitmap(false,true);drain();assert(!target[17]);writes=0;
    for(int i=0;i<1000;i++) {
        bool def_sleep=(i%2)==0;
        want=def_sleep ? partner.wcid.link_id : link->wcid.link_id;
        calls=0;
        bitmap(def_sleep,!def_sleep);
        assert(calls>0);want=-1;
        drain();idm+=target[17];handoffs++;
        assert(mt7996_mlo_tx_link_id(&dev,&vif,&stas[7],&msta)==
               (def_sleep ? (1-band) : band));
        assert(!link->wcid.tx_inflight_limit && p->wcid==7 && !partner.woe_vport);
        const char *why=mt7996_zte_woe_status(&dev,&stas[7],&id,&wc);
        assert(!strcmp(why,target[17]?"ps":"eligible"));
        if(!target[17]) assert(id==band && wc==7);
    }
    int changes=writes;
    bitmap(false,false);drain();
    bitmap_len(true,false,1);drain();assert(target[17]);
    bitmap(true,false);drain();
#ifdef HAVE_POLICY_RECHECK
    assert(!target[17]);
    mvif.quiet_links=BIT(1-band);
    mt7996_woe_policy_recheck(&dev,&msta);drain();assert(target[17]);
    mvif.quiet_links=0;
    mt7996_woe_policy_recheck(&dev,&msta);drain();assert(!target[17]);
    msta.neg_ttlm.valid=true;
    mt7996_woe_policy_recheck(&dev,&msta);drain();assert(target[17]);
    msta.neg_ttlm.valid=false;
    mt7996_woe_policy_recheck(&dev,&msta);drain();assert(!target[17]);
#endif
    /* Explicit IDM mode (zte_mlo_tcf_doze=false): both sleep crosses IDM cleanly. */
    zte_mlo_tcf_doze=false;
    bitmap(true,true);drain();
    assert(target[17] && !p->shaped && p->applied && !pace_calls);
    assert(link->wcid.tx_inflight_limit==MT_PS_TX_LIMIT);
    bitmap(false,false);drain();
    assert(!target[17] && !link->wcid.tx_inflight_limit);
    /* Opt-in short-sleep grace delays IDM until deadline; partner wake cancels. */
    zte_mlo_ps_grace_ms=30;
    int pre_grace=writes;
    bitmap(true,true); tick(0);
    assert(p->grace && !target[17] && writes==pre_grace && ctx.ps.work.delay==30);
    jiffies+=29; bitmap(true,false);
    assert(!p->grace && !p->pending && !target[17] && writes==pre_grace);
    bitmap(true,true); drain();
    assert(target[17] && !p->grace && p->applied && !pace_calls);
    bitmap(false,false); drain();
    assert(!target[17] && !link->wcid.tx_inflight_limit);
    zte_mlo_ps_grace_ms=0;
    /* Default bounded TCF micro-doze: enters paced at 0ms, wakes at 0ms hold, and
     * hard-expires to IDM at 24ms if still asleep. */
    zte_mlo_tcf_doze=true;
    bitmap(true,true); tick(0);
    assert(p->shaped && !target[17] && p->applied && pace_calls==1 && ctx.ps.doze_active==1);
    bitmap(false,false); tick(0);
    assert(!target[17] && !p->shaped && !link->wcid.tx_inflight_limit && !ctx.ps.doze_active);
    bitmap(true,true); drain();
    assert(target[17] && !p->shaped && p->applied && ctx.ps.doze_expire==1 && !ctx.ps.doze_active);
    bitmap(false,false); drain();
    assert(!target[17] && !p->shaped && !link->wcid.tx_inflight_limit);
    printf("setup=%u phy=%u handoffs=%u idm=%u route_writes=%d sched_bad=%d early_bad=%d quiet_bad=%d released_bad=%d both_sleep=IDM grace=OK paced=OK wake=HW host_5g=OK\n",
           band,phy,handoffs,idm,changes,wrong,early_bad,quiet_bad,released_bad);
    mt7996_woe_ps_stop(&ctx.ps);
    return 0;
}
"""


def program(tree):
    files = {n: (tree / n).read_text() for n in
             ('mt76.h', 'tx.c', 'mt7996/mcu.h', 'mt7996/mac.c',
              'mt7996/mcu.c', 'mt7996/zte_woe.c')}
    src = files['mt7996/zte_woe.c']
    logic = src[src.index('/* Caller holds ps->lock and RCU'):
                src.index('static struct mt7996_woe_band *\nmt7996_woe_band_by_txq(')]
    status = src[src.index('const char *mt7996_zte_woe_status('):
                 src.index('/* Kernel 428 WOE wifi_ops')]
    hdr = files['mt7996/mcu.h']
    pre = d.PRE.replace('struct mt76_wcid {', '''struct mt76_wcid {
    struct mt76_wcid *def_wcid; unsigned long ps_start, ps_hold_until;u16 tx_inflight_limit;''')
    pre = pre.replace('#define MT_WCID_FLAG_PS 0',
                      '#define MT_WCID_FLAG_PS 0\n#define MT_WCID_FLAG_PS_HOLD 2')
    pre = pre.replace('u8 flowid_mask;', 'u8 flowid_mask,btwt_mask;')
    pre = pre.replace('#define wcid_to_sta(w) ((w)?&stas[(w)->idx]:NULL)', """
static struct ieee80211_sta *wcid_to_sta(struct mt76_wcid *w) {
    if (!w || !w->sta) return NULL;
    return &stas[(w->def_wcid ? w->def_wcid : w)->idx];
}""")
    # The linked station can have either setup link ID. Both WCIDs resolve to one MLD.
    fixture = d.FIXTURE.replace('int woe_wake_suppressed;', 'u64 ps_tag[3];int woe_wake_suppressed;')
    fixture = fixture.replace('*secondary;', '*secondary,*link[2];')
    fixture = fixture.replace('return id==0 ? &m->deflink : id==1 ? m->secondary : NULL;',
                              'return (unsigned)id<2 ? m->link[id] : NULL;')
    fixture = fixture.replace('struct {struct mt7996_zte_woe_ctx *woe;',
                              'struct mt76_dev {struct mt7996_zte_woe_ctx *woe; int ps_hold_on, ps_hold_wake, ps_hold_timeout;')
    types = src[src.index('#define MT7996_PS_BASE'):src.index('struct mt7996_zte_woe_ctx {')]
    items = [pre, types, fixture, logic, d.HELPERS, d.MLO.split("int main(void)", 1)[0].replace(
        'msta.seclink_id=1;', 'msta.seclink_id=msta.fw_sec_link_id;'), status, EXTRA,
        hdr[hdr.index('struct mt7996_mcu_ps_sync_event {'):
            hdr.index('struct mt7996_mcu_thermal_notify {')],
        re.search(r'^#define MT_PS_TX_LIMIT\s+\d+', files['mt76.h'], re.M)[0]]
    for path, names in (
        ('mt76.h', ('mt76_wcid_primary',)),
        ('tx.c', ('mt76_wcid_ps_hold_clear', 'mt76_sta_ps_transition', 'mt76_wcid_tx_limit_set')),
        ('mt7996/mac.c', ('mt7996_mac_sta_ps_update','mt7996_mac_sta_ps_set',
                         'mt7996_mlo_tx_link_usable','mt7996_mlo_tx_link_id')),
        ('mt7996/mcu.c', ('mt7996_mcu_ps_transition','mt7996_mcu_ps_bitmap',
                         'mt7996_mcu_rx_ps_sync')),
    ):
        for name in names:
            if name == 'mt7996_mcu_ps_bitmap' and name not in files[path]:
                continue  # pre-change snapshot in A/B replay
            items.append(function(files[path],name))
    main = (tree / 'mt7996/main.c').read_text()
    if 'mt7996_woe_policy_recheck' in main:
        items.append('#define HAVE_POLICY_RECHECK 1')
        items.append(function(main, 'mt7996_woe_policy_recheck'))
    return '\n'.join(items + [CASE])


class Handoff(unittest.TestCase):
    def test_mcu_to_egress_both_setup_orders(self):
        code = program(trees()[2])
        with tempfile.TemporaryDirectory() as tmp:
            exe = Path(tmp) / 'handoff'
            subprocess.run(['cc','-std=gnu11','-Wall','-Werror','-Wno-unused-variable',
                            '-Wno-unused-function','-O2','-x','c','-','-o',exe],
                           text=True, input=code, check=True)
            for band in ('0','1'):
                for phy in ('0','1'):
                    result = subprocess.check_output([exe,band,phy],text=True,timeout=8)
                    self.assertEqual(result.strip(),
                                     f'setup={band} phy={phy} handoffs=1000 idm=0 '
                                     'route_writes=0 sched_bad=0 early_bad=0 quiet_bad=0 '
                                     'released_bad=0 both_sleep=IDM grace=OK paced=OK wake=HW host_5g=OK')


if __name__ == '__main__':
    unittest.main()
