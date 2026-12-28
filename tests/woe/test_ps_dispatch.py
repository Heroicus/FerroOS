# SPDX-License-Identifier: GPL-2.0-only
"""Run the production per-MLD egress workqueue against a deterministic NPU."""
from pathlib import Path
import subprocess
import tempfile
import unittest

SRC = (Path(__file__).resolve().parents[2] / 'package/kernel/mt76/woe/zte_woe.c').read_text()
TYPES = SRC[SRC.index('#define MT7996_PS_BASE'):SRC.index('struct mt7996_zte_woe_ctx {')]
LOGIC = SRC[SRC.index('/* Caller holds ps->lock and RCU'):SRC.index('static struct mt7996_woe_band *\nmt7996_woe_band_by_txq(')]
PRE = r"""
#include <assert.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>
#include <errno.h>
#include <stdbool.h>
typedef uint8_t u8;
typedef uint16_t u16;
typedef uint32_t u32;
typedef uint64_t u64;
typedef int spinlock_t;
typedef int64_t ktime_t;
typedef int64_t s64;
#define U16_MAX UINT16_MAX
#define U32_MAX UINT32_MAX
#define min_t(t,a,b) ((t)(a)<(t)(b)?(t)(a):(t)(b))
#define ktime_get() ((ktime_t)jiffies*1000)
#define ktime_us_delta(a,b) ((a)-(b))
#define WRITE_ONCE(x,v) ((x)=(v))
#define BIT(i) (1U << (i))
#define IEEE80211_MLD_MAX_NUM_LINKS 15
#define IEEE80211_LINK_UNSPECIFIED 15
static bool zte_mld_partner_ps_gate;
static bool zte_mlo_ps_bypass;
static int reconciles, withdrawals, ack, unbinds;
#define wiphy_work_queue(w,p) do{reconciles++;}while(0)
#define is_valid_ether_addr(mac) ((mac)[0]==2)
struct mutex {int busy;};
struct work_struct {void (*fn)(struct work_struct *);};
struct delayed_work {struct work_struct work; bool queued; unsigned int delay;};
static int held, writes, response, interrupts, observed;
static bool target[48];
#define ETH_ALEN 6
#define MT7996_ZTE_WOE_WTBL_MAX 1024
#define DECLARE_BITMAP(name,n) bool name[n]
#define for_each_set_bit(i,map,n) for ((i)=0; (i)<(n); (i)++) if ((map)[i])
#define __set_bit(i,map) ((map)[i]=true)
#define __clear_bit(i,map) ((map)[i]=false)
#define MT_WCID_FLAG_PS 0
#define array_size(a) (sizeof(a)/sizeof((a)[0]))
#define ARRAY_SIZE(a) array_size(a)
#define READ_ONCE(x) (x)
#define test_bit(i,p) ((*(p))&(1U<<(i)))
#define atomic_read(p) (*(p))
#define atomic_inc(p) (++*(p))
#define ether_addr_copy(a,b) memcpy(a,b,6)
#define ether_addr_equal(a,b) (!memcmp(a,b,6))
#define rcu_access_pointer(p) (p)
#define container_of(p,t,f) ((t *)((char *)(p)-offsetof(t,f)))
#define to_delayed_work(w) container_of(w,struct delayed_work,work)
#define mutex_init(p) ((p)->busy=0)
#define mutex_lock(p) do{assert(!held && !(p)->busy); (p)->busy=1;}while(0)
#define mutex_unlock(p) do{assert(!held && (p)->busy); (p)->busy=0;}while(0)
#define spin_lock_init(p) (*(p)=0)
#define spin_lock_irqsave(p,f) do{assert(!held && !*(p)); (f)=1;held=*(p)=1;}while(0)
#define spin_unlock_irqrestore(p,f) do{assert(held && *(p) && (f));held=*(p)=0;}while(0)
#define INIT_DELAYED_WORK(w,fnc) ((w)->work.fn=(fnc))
#define msecs_to_jiffies(n) (n)
#define mod_delayed_work(q,w,d) do{(w)->queued=true;(w)->delay=(d);}while(0)
#define queue_delayed_work(q,w,d) do{if(!(w)->queued){(w)->queued=true;(w)->delay=(d);}}while(0)
#define cancel_delayed_work_sync(w) do{assert(!held);(w)->queued=false;}while(0)
struct ieee80211_sta {u8 addr[6]; u32 depth; u32 cap; bool hold, awake_probe; struct ieee80211_txq *txq[16]; void *drv_priv; bool mlo; u16 valid_links;};
struct mt76_wcid {u16 idx; bool link_valid, sta, sta_disabled, offchannel; u8 hw_key_idx; unsigned long flags; u8 phy_idx,link_id;};
static unsigned long jiffies;
static int readers;
static struct ieee80211_sta stas[10];
#define mt76_wcid_ptr(dev,idx) ((dev)->mt76.wcid[idx])
#define wcid_to_sta(w) ((w)?&stas[(w)->idx]:NULL)
#define rcu_read_lock() do{readers++;}while(0)
#define rcu_read_unlock() do{assert(readers-- > 0);}while(0)
#define time_after(a,b) ((long)((b)-(a))<0)
static u32 ieee80211_sta_ps_backlog(struct ieee80211_sta *s) {
    assert(held && readers);return s->depth;
}
struct mt7996_sta_link {
    struct mt76_wcid wcid;
    struct mt7996_sta *sta;
    u8 woe_vport, rx_pm; bool woe_pm_fallback,woe_ptk_ready,woe_mld_secure;
    bool woe_retry;
    unsigned long woe_retry_due;
    int woe_ps_wake,woe_ps_sleep,free_no_try; uint64_t host_free;
    struct {u8 flowid_mask;} twt;
};
static int zte_wifi_mld_ps_set_gen(u16 wcid,u8 vp,const u8 *mac,bool ps,u32 gen);
static unsigned lease=1;
static int retirement;
static int zte_wifi_mld_generation(u16 wcid, u8 vp, const u8 *mac, u32 *gen) {
    assert(held && wcid && vp && mac);
    *gen=lease;
    return retirement;
}
"""
FIXTURE = r"""
struct mt7996_zte_woe_ctx {struct mt7996_woe_ps ps; bool active,ser_in_progress;};
struct mt7996_woe_band {struct mt7996_zte_woe_ctx *parent;};
struct mt7996_dev {int woe_wake_suppressed;struct {struct mt7996_zte_woe_ctx *woe; struct mt76_wcid *wcid[1024]; struct mutex mutex;} mt76;};
static struct mt7996_ps_hw_snap mock_hw = {.valid=true};
static int hw_snaps;
static void mt7996_ps_hw_snapshot(struct mt7996_dev *d, u8 band_idx, bool dual,
                                  struct mt7996_ps_hw_snap *hw) {
    (void)band_idx; (void)dual;
    assert(!held && d->mt76.woe->ps.io.busy);
    hw_snaps++;
    *hw = mock_hw;
}
struct ieee80211_vif {void *drv_priv;u16 active_links,valid_links;};
#define ieee80211_vif_is_mld(v) (!!(v)->valid_links)
static int mt7996_zte_woe_sta_update(struct mt7996_dev *,struct ieee80211_vif *,
                                     struct ieee80211_sta *,bool);
struct mt7996_vif {u32 woe_link_gen;};
struct mt7996_sta {
    struct mt7996_sta_link deflink;
    struct mt7996_sta_link *secondary;
    struct mt7996_vif *vif;
    u8 deflink_id,seclink_id,woe_auth_bss,woe_auth_bssid[6];u32 woe_link_gen;
    bool woe_rekey_allowed,woe_rearm_tried,woe_mlo_pending;
    bool woe_authorized,woe_recheck; unsigned long woe_recheck_after;
    int woe_route_status; u32 woe_reassess;
    u8 woe_mlo_rearms,woe_setup_id;
    u16 woe_setup_wcid;
};
static struct mt7996_sta_link *mt7996_sta_link(struct mt7996_sta *m,int id) {
    return id==0 ? &m->deflink : id==1 ? m->secondary : NULL;
}
struct mt7996_vif_link {struct {u8 idx,band_idx;} mt76;};
struct ieee80211_bss_conf {bool enable_beacon,csa_active; const u8 *bssid;};
static struct mt7996_vif_link viflink;
static struct ieee80211_bss_conf cfg;
#define mt7996_vif_link(d,v,i) (assert((d)->mt76.mutex.busy), &viflink)
#define link_conf_dereference_protected(v,i) (&cfg)
static int zte_wltbl_sta_update(u16 idx,u8 port,const u8 *addr,bool valid) {
    assert(!held && (idx==8 || idx==7) && port==17 && addr[0]==2 && !valid);
    withdrawals++;
    return ack;
}
#define mt7996_zte_woe_del_ta_aliases(c,m) ((void)(c),(void)(m))
static void mt7996_woe_ps_binding(struct mt7996_dev *d,struct mt7996_sta_link *s,bool on) {
    assert(!held && !d->mt76.woe->ps.io.busy && !s->woe_vport && !on);
    unbinds++;
}
"""
HELPERS = r"""
static struct mt7996_zte_woe_ctx ctx = {.active=true};
static struct mt7996_dev dev = {.mt76.woe=&ctx};
static struct mt7996_sta_link a = {.wcid={.idx=7,.sta=true,.link_valid=true},.woe_vport=17};
static struct mt7996_sta_link b = {.wcid={.idx=9,.sta=true,.link_valid=true},.woe_vport=46};
static const u8 m1[6]={2,0,0,0,0,1},m2[6]={2,0,0,0,0,2};
static int admissions, admit_result;
static bool sleep_during_admit;
static u8 next_port=17;
static int mt7996_zte_woe_sta_update(struct mt7996_dev *d,struct ieee80211_vif *v,
                                     struct ieee80211_sta *s,bool valid) {
    struct mt7996_sta *m=s->drv_priv;
    assert(d==&dev && v->drv_priv==m->vif && valid && !held && !ctx.ps.io.busy);
    assert(!m->deflink.woe_vport && m->woe_mlo_pending && !m->deflink.wcid.flags);
    admissions++;
    if (admit_result) return admit_result;
    retirement=0; lease++;
    target[next_port]=true; /* NPU may publish before the radio binds. */
    if (sleep_during_admit) {
        m->deflink.wcid.flags=BIT(MT_WCID_FLAG_PS);
        mt7996_zte_woe_ps_event(d,&m->deflink,true,true);
    }
    m->deflink.woe_vport=next_port;
    mt7996_woe_ps_owner(&ctx,&m->deflink,s->addr,next_port,true);
    return 0;
}
static void notify(struct mt7996_sta_link *s,bool ps,bool mcu) {
    mt7996_zte_woe_ps_event(&dev,s,ps,mcu);
}
/* Advance a quiet wake through the hardware-only hold in legacy fixtures.
 * The MLO timing tests drive each edge and timer independently. */
static void wake_after_hold(struct mt7996_sta_link *s,bool mcu) {
    notify(s,false,mcu);
    jiffies+=msecs_to_jiffies(MT7996_PS_WAKE_HOLD_MS);
}
static int zte_wifi_mld_ps_set_gen(u16 wcid,u8 vp,const u8 *mac,bool ps,u32 gen) {
    assert(gen==lease);
    assert(!held && ctx.ps.io.busy && (vp==17 || vp==46));
    if(vp==17)assert(wcid==7 && ether_addr_equal(mac,m1));
    else assert(wcid==9 && ether_addr_equal(mac,m2));
    writes++;
    if(interrupts) { interrupts=0; notify(&a,!ps,true);observed++; }
    if(response)return response;
    target[vp]=ps;
    return 0;
}
static unsigned int drain(void) {
    unsigned int n=0; struct delayed_work *w=&ctx.ps.work;
    while(w->queued) {
        assert(++n<=300); jiffies+=w->delay;w->delay=0;
        w->queued=false;
        w->work.fn(&w->work);
        assert(!held && !ctx.ps.io.busy);
    }
    return n;
}
"""

TCF_SETUP = r"""
static void attach(void) {
    (void)mt7996_woe_mld_retired; (void)wake_after_hold;
    mt7996_woe_ps_init(&ctx.ps,&dev);
    memcpy(stas[7].addr,m1,6);memcpy(stas[9].addr,m2,6);
    dev.mt76.wcid[7]=&a.wcid;dev.mt76.wcid[9]=&b.wcid;
    ctx.ps.tcf=true;
    a.wcid.phy_idx=b.wcid.phy_idx=1;
    a.woe_pm_fallback=true; b.woe_pm_fallback=true;
    mt7996_woe_ps_owner(&ctx,&a,m1,17,true);
    mt7996_woe_ps_owner(&ctx,&b,m2,46,true);
    assert(!drain() && !writes);
}
static void finish(void) {
    mt7996_woe_ps_stop(&ctx.ps);
    assert(!held && !readers && !ctx.ps.io.busy && !ctx.ps.work.queued);
    assert(!stas[7].cap && !stas[9].cap && !stas[7].hold && !stas[9].hold);
}
"""

TICK = r"""
static void tick(unsigned int delta) {
    struct delayed_work *w=&ctx.ps.work;
    assert(w->queued);
    jiffies+=delta; w->queued=false;
    w->work.fn(&w->work);
    assert(!held && !readers && !ctx.ps.io.busy);
}
"""

TCF_HOLD = TCF_SETUP + TICK + r"""
int main(void) {
    struct mt7996_woe_ps_peer *p=&ctx.ps.peers[1], *q=&ctx.ps.peers[30];
    attach();
    assert(MT7996_PS_CLEAR_MS==250 && MT7996_PS_LOW==8);
    notify(&a,true,false); notify(&b,true,true);
    assert(drain()==1 && target[17] && target[46]);
    assert(p->bound && q->bound && p->generation==lease);
    /* One busy station may not postpone an independent clean cutover. */
    stas[7].depth=3900;
    notify(&a,false,true); notify(&b,false,true); tick(0);
    assert(p->pending && target[17] && !target[46] && !q->pending);
    assert(ctx.ps.peak==3900 && ctx.ps.deferred==1 && ctx.ps.clears==1);
    assert(!p->hw_target_set && ctx.ps.work.delay==1);
    stas[7].depth=9; tick(1); assert(!p->hw_target_set && target[17]);
    stas[7].depth=8; mock_hw.valid=false; tick(1);
    assert(!p->hw_target_set && target[17] && p->pending);
    mock_hw=(struct mt7996_ps_hw_snap){.valid=true,.idm_started=143,.idm_pending=7,
        .idm_done=142,.dmad_submitted=40,.dmad_consumed=39};
    tick(1);
    assert(target[17] && p->hw_target_set && p->idm_target==150 && p->dmad_target==40);
    assert(p->idm_waits==1 && !p->dmad_waits);
    /* Replenishment above the watermark invalidates both epochs. */
    stas[7].depth=9; tick(1); assert(!p->hw_target_set && target[17]);
    stas[7].depth=0; mock_hw.idm_started=151; mock_hw.idm_pending=2;
    mock_hw.dmad_submitted=42; tick(1);
    assert(target[17] && p->idm_target==153 && p->dmad_target==42);
    mock_hw.idm_started=180; mock_hw.idm_done=152; tick(1);
    assert(target[17] && p->idm_target==153 && p->idm_waits==3);
    mock_hw.idm_done=153; mock_hw.dmad_submitted=90; mock_hw.dmad_consumed=41; tick(1);
    assert(target[17] && p->dmad_waits==1 && p->dmad_target==42);
    mock_hw.dmad_consumed=42; tick(1);
    assert(!target[17] && !p->pending && ctx.ps.clears==2 && !ctx.ps.expired);
    /* A new sleep cancels a pending wake without transient direct TX. */
    notify(&a,true,true);drain(); stas[7].depth=900;
    notify(&a,false,true);tick(0);int saved=writes;
    notify(&a,true,true);tick(0);assert(!p->pending && target[17] && writes==saved);
    /* The bounded escape hatch remains exactly 250 ms even across wrap. */
    jiffies=~0UL-2; notify(&a,false,true);tick(0);
    tick(msecs_to_jiffies(250)-1); assert(target[17] && !ctx.ps.expired);
    tick(1);assert(!target[17] && ctx.ps.expired==1 && !p->pending);
    assert(!ctx.ps.forced && !ctx.ps.errors);
    finish();
    return 0;
}
"""

TCF_OWNERS = TCF_SETUP + TICK + r"""
int main(void) {
    struct mt7996_woe_ps_peer *p=&ctx.ps.peers[1], *q=&ctx.ps.peers[30];
    struct mt7996_woe_band band={.parent=&ctx};
    attach();
    assert(p->tcf_cookie && q->tcf_cookie && p->tcf_cookie!=q->tcf_cookie);
    ctx.ps.tcf=false; mock_hw.valid=false;
    notify(&a,true,true);assert(drain()==1 && target[17]);
    notify(&a,false,false);assert(drain()==1 && !target[17] && !hw_snaps);
    ctx.ps.tcf=true; ctx.ps.tcf_generation=~0U;
    mt7996_woe_ps_owner(&ctx,&a,m1,17,false);
    assert(!p->bound && !p->generation && q->bound);
    mt7996_woe_ps_owner(&ctx,&a,m1,17,true);
    assert(p->tcf_cookie && p->tcf_cookie!=q->tcf_cookie);
    mt7996_woe_mld_retired(&band,7,17,lease+1,-EIO);
    mt7996_woe_mld_retired(&band,9,17,lease,-EIO);
    assert(p->bound && !p->pending && !p->drained);
    struct mt7996_sta_link alt=a;
    dev.mt76.wcid[7]=&alt.wcid;
    notify(&a,true,false); assert(!drain());
    notify(&alt,true,false); assert(drain()==1 && target[17]);
    notify(&alt,false,true); tick(0); assert(p->pending && target[17] && hw_snaps==1);
    alt.wcid.offchannel=true;tick(1); assert(!p->pending && target[17]);
    alt.wcid.offchannel=false;mock_hw.valid=true;
    notify(&alt,false,true); assert(drain()==1 && !target[17]);
    alt.wcid.sta=false; notify(&alt,true,true); assert(!drain());
    alt.wcid.sta=true; alt.wcid.sta_disabled=true; notify(&alt,true,true); assert(!drain());
    alt.wcid.sta_disabled=false;response=-ESTALE;notify(&alt,true,true);tick(0);
    assert(!p->bound && p->revoked && ctx.ps.stale==1 && reconciles==1 && q->bound);
    finish();return 0;
}
"""


MAIN = r"""
int main(void) {
    struct mt7996_sta_link stale=a;
    (void)mt7996_woe_mld_retired; (void)wake_after_hold;
    mt7996_woe_ps_init(&ctx.ps,&dev);
    memcpy(stas[7].addr,m1,6);memcpy(stas[9].addr,m2,6);
    a.woe_pm_fallback=true;
    dev.mt76.wcid[7]=&a.wcid;dev.mt76.wcid[9]=&b.wcid;
    notify(&a,true,false); assert(!drain());
    a.rx_pm=2;
    mt7996_woe_ps_owner(&ctx,&a,m1,17,true);
    assert(drain()==1 && target[17] && writes==1);
    mt7996_woe_ps_owner(&ctx,&b,m2,46,true);
    notify(&a,true,true);notify(&stale,false,true);assert(!drain());
    notify(&a,false,false);notify(&a,true,false);
    assert(drain()==1 && writes==1);
    wake_after_hold(&a,true);notify(&b,true,true);
    assert(drain()==1 && !target[17] && target[46]);
    /* Reversal while the independent MMIO operation is in progress. */
    interrupts=1;notify(&a,true,false);
    assert(drain()==2 && observed==1 && !target[17] && target[46]);
    notify(&a,true,true);
    mt7996_woe_ps_owner(&ctx,&a,m1,17,false);
    assert(drain()==1 && !target[17]);
    a.rx_pm=1;
    mt7996_woe_ps_owner(&ctx,&a,m1,17,true);
    mt7996_woe_ps_owner(&ctx,&a,m2,17,false);
    notify(&a,true,true);assert(drain()==1 && target[17]);
    int old=writes;
    /* Four short retries followed by a bounded backoff. Do not lose a wake. */
    response=-EAGAIN;wake_after_hold(&a,true);
    for (int n=0;n<5;n++) {
        jiffies+=ctx.ps.work.delay;ctx.ps.work.queued=false;
        ctx.ps.work.work.fn(&ctx.ps.work.work);
        assert(ctx.ps.work.queued && target[17] && writes==old+n+1);
        assert(ctx.ps.work.delay==(n==4 ? 250U : (5U<<n)));
    }
    assert(ctx.ps.peers[1].backoffs==1 && !ctx.ps.errors);
    response=0;assert(drain()==1 && !target[17] && ctx.ps.expired==1);
    response=-EAGAIN;notify(&a,true,true);
    ctx.ps.work.queued=false;ctx.ps.work.work.fn(&ctx.ps.work.work);
    assert(ctx.ps.work.queued && ctx.ps.work.delay>0);
    notify(&a,false,true);assert(!ctx.ps.work.delay);response=0;
    assert(drain()==2 && !target[17]);
    response=-ESTALE;notify(&a,true,false);assert(drain()==1 && ctx.ps.stale==1);
    notify(&a,false,true);notify(&a,true,true); assert(!drain());
    mt7996_woe_ps_owner(&ctx,&a,m1,17,true);
    response=-EIO;notify(&a,true,true);assert(drain()==1 && ctx.ps.errors==1);
    assert(!target[17] && target[46]);
    a.rx_pm=2;a.twt.flowid_mask=1;
    mt7996_woe_ps_owner(&ctx,&a,m1,17,true);assert(!drain());
    response=0;
    assert(!stas[7].cap && !stas[9].cap);
    a.twt.flowid_mask=0;a.woe_pm_fallback=false;
    mt7996_woe_ps_owner(&ctx,&a,m1,17,true);assert(!drain());
    a.woe_pm_fallback=true;
    notify(&a,true,false);assert(drain()==1 && target[17]);
    stas[7].depth=3900;
    unsigned long start=jiffies;
    wake_after_hold(&a,false);
    ctx.ps.work.queued=false;ctx.ps.work.work.fn(&ctx.ps.work.work);
    assert(ctx.ps.work.queued && ctx.ps.work.delay==1 && target[17]);
    assert(ctx.ps.peak==3900 && ctx.ps.deferred==1 && !stas[7].cap);
    jiffies+=5; notify(&a,false,true);
    assert(ctx.ps.peers[1].wake_at==start);
    stas[7].depth=4; assert(drain()==1 && !target[17] && target[46]);
    notify(&a,true,false);drain();stas[7].depth=500;
    notify(&a,false,true);drain();
    assert(!ctx.ps.forced && ctx.ps.expired==2 && !target[17] && !stas[7].cap);
    notify(&a,true,false);drain();stas[7].depth=6000;
    wake_after_hold(&a,false);
    ctx.ps.work.queued=false;ctx.ps.work.work.fn(&ctx.ps.work.work);
    assert(ctx.ps.work.queued && target[17] && ctx.ps.peak==6000);
    notify(&a,true,true);drain();
    assert(target[17] && !stas[7].cap);
    mt7996_woe_ps_owner(&ctx,&a,m1,17,false);
    assert(!stas[7].cap && !ctx.ps.peers[1].generation);
    /* A stale cached WCID cannot erase the replacement, nor be
     * admitted a second time after an unsuccessful one-shot retry. */
    struct mt7996_vif mvif={.woe_link_gen=7};
    struct ieee80211_vif vif={.drv_priv=&mvif,.active_links=3,.valid_links=3};
    struct mt7996_sta oldsta={.deflink={.wcid={.idx=8,.sta=true,.link_valid=true},.woe_vport=17},
        .vif=&mvif,.woe_rekey_allowed=true};
    memcpy(oldsta.woe_auth_bssid,m2,6);cfg.bssid=m2;cfg.enable_beacon=true;
    dev.mt76.wcid[8]=&oldsta.deflink.wcid;
    stas[8].drv_priv=&oldsta;stas[8].valid_links=1;
    memcpy(stas[8].addr,m2,6);
    assert(reconciles==1);
    mt7996_woe_ps_owner(&ctx,&a,m1,17,true);
    ack=-EIO;
    mt7996_zte_woe_reconcile(&dev,&vif,&stas[8]);
    assert(withdrawals==1 && !unbinds && oldsta.deflink.woe_vport);
    ack=0;
    mt7996_zte_woe_reconcile(&dev,&vif,&stas[8]);
    assert(ctx.ps.peers[1].wcid==7 && ctx.ps.peers[1].bound);
    assert(!oldsta.deflink.woe_vport && unbinds==1 && oldsta.woe_rearm_tried);
    assert(oldsta.woe_rekey_allowed && oldsta.woe_link_gen==7);
    oldsta.deflink.woe_vport=17;
    mt7996_zte_woe_reconcile(&dev,&vif,&stas[8]);
    assert(!oldsta.woe_rekey_allowed && unbinds==2);
    oldsta.woe_rearm_tried=false;oldsta.woe_rekey_allowed=true;
    oldsta.deflink.woe_vport=17;cfg.bssid=m1;
    mt7996_zte_woe_reconcile(&dev,&vif,&stas[8]);
    assert(!oldsta.woe_rekey_allowed && unbinds==3);
    oldsta.woe_rearm_tried=false;oldsta.deflink.woe_vport=17;cfg.bssid=m2;
    stas[8].mlo=true;
    mt7996_zte_woe_reconcile(&dev,&vif,&stas[8]);
    assert(!oldsta.woe_rearm_tried && unbinds==4);
    assert(ctx.ps.reaped==4);
    drain();notify(&a,false,false);jiffies+=4;
    drain();assert(ctx.ps.queue_us>=4000);
    ctx.ser_in_progress=true;notify(&b,false,false);assert(!drain());
    ctx.ser_in_progress=false;notify(&b,false,false);assert(ctx.ps.work.queued);
    mt7996_woe_ps_stop(&ctx.ps);notify(&a,true,false);assert(!drain());
    assert(!held && !ctx.ps.io.busy && !readers && !stas[9].cap);
}
"""


MLO = r"""
static struct mt7996_vif mvif = {.woe_link_gen=7};
static struct ieee80211_vif vif = {.drv_priv=&mvif, .valid_links=3, .active_links=3};
static struct mt7996_sta msta = {
    .deflink={.wcid={.idx=7,.sta=true,.link_valid=true,.phy_idx=1},
              .woe_ptk_ready=true,.woe_mld_secure=true,.woe_pm_fallback=true},
    .vif=&mvif, .woe_link_gen=7,.woe_setup_wcid=7,
};
static struct mt7996_sta_link *link=&msta.deflink;
static struct mt7996_sta_link partner={
    .wcid={.idx=8,.link_id=1,.sta=true,.link_valid=true},.sta=&msta,
    .woe_ptk_ready=true,.woe_mld_secure=true,
};
static struct mt7996_woe_band band={.parent=&ctx};
static struct mt7996_woe_ps_peer *p=&ctx.ps.peers[1];
static void bind_peer(void) {
    msta.seclink_id=1; msta.secondary=&partner; msta.woe_authorized=true;
    dev.mt76.wcid[8]=&partner.wcid;
    link->sta=&msta;
    link->woe_vport=17;
    dev.mt76.wcid[7]=&link->wcid;
    stas[7].mlo=true; stas[7].drv_priv=&msta; stas[7].valid_links=BIT(0)|BIT(1);
    memcpy(stas[7].addr,m1,6);
    target[17]=!zte_mlo_ps_bypass;
    mt7996_woe_ps_owner(&ctx,link,m1,17,true);
}
static void tick(unsigned int delta) {
    struct delayed_work *w=&ctx.ps.work;
    assert(w->queued);
    jiffies+=delta; w->queued=false;
    w->work.fn(&w->work);
    assert(!held && !readers && !ctx.ps.io.busy);
}
static void retired(int error) {
    retirement=error;
    mt7996_woe_mld_retired(&band,7,17,lease,error);
}
static void keys(void) {
    mt7996_zte_woe_reconcile(&dev,&vif,&stas[7]);
}
int main(void) {
    (void)wake_after_hold;
    mt7996_woe_ps_init(&ctx.ps,&dev);
    ctx.ps.tcf=true;
    bind_peer();
    assert(p->bound && p->mlo && p->applied && !p->wanted);
    assert(drain() && !target[17] && writes==1);
    /* Default (zte_mld_partner_ps_gate=0): an idle sleeping partner must not
     * punt an awake setup link back to CPU IDM while firmware owns MLO PS. */
    partner.wcid.flags=BIT(MT_WCID_FLAG_PS);
    notify(&partner,true,true); assert(!drain() && !target[17]);
    /* Opt-in zte_mld_partner_ps_gate=1 restores strict dual-awake gating. */
    zte_mld_partner_ps_gate=true;
    notify(&partner,true,true); tick(0);
    assert(target[17] && p->wanted && !link->wcid.flags && !stas[7].cap);
    notify(link,false,true); assert(!drain() && target[17]);
    partner.wcid.flags=0; notify(&partner,false,true); tick(0);
    assert(ctx.ps.work.delay==2 && target[17]);
    /* A member vanishing during the hold must not reopen D-16. */
    dev.mt76.wcid[8]=NULL; tick(2); assert(target[17] && !p->pending);
    notify(&partner,false,true); assert(!drain());
    dev.mt76.wcid[8]=&partner.wcid; notify(&partner,false,true);
    assert(drain() && !target[17]);
    zte_mld_partner_ps_gate=false;
    link->wcid.flags=BIT(MT_WCID_FLAG_PS);
    notify(&partner,false,true); assert(drain() && target[17]);
    link->wcid.flags=0; notify(link,false,true); assert(drain() && !target[17]);
    writes=0;
    notify(link,true,true); tick(0);
    assert(target[17] && writes==1 && !p->pending && !stas[7].hold && !stas[7].cap);
    notify(link,false,true); tick(0);
    assert(ctx.ps.work.delay==2);
    tick(1); notify(link,false,true); /* duplicates do not extend the deadline */
    assert(ctx.ps.work.delay==1 && target[17]);
    notify(link,true,false); tick(0);
    assert(dev.woe_wake_suppressed==1 && writes==1 && !p->pending);
    notify(link,false,true); tick(0);
    mock_hw.valid=false; tick(2); assert(target[17] && !p->hw_target_set);
    mock_hw.valid=true; stas[7].depth=9; tick(1); assert(target[17] && !p->hw_target_set);
    stas[7].depth=0; mock_hw.idm_started=13; mock_hw.dmad_submitted=7;
    tick(1); tick(1); assert(target[17] && p->idm_waits);
    mock_hw.idm_done=13; tick(1); assert(target[17] && p->dmad_waits);
    mock_hw.dmad_consumed=7; tick(1); assert(!target[17] && writes==2);
    /* Wake before the first dispatch cannot erase a real sleep edge. */
    notify(link,true,true); notify(link,false,true); tick(0);
    assert(target[17] && writes==3);
    tick(0); tick(1); assert(writes==3);
    mvif.woe_link_gen++; tick(1); assert(target[17] && !p->pending);
    mvif.woe_link_gen--;
    notify(link,false,true); tick(0);
    dev.mt76.wcid[7]=&b.wcid; tick(2);
    assert(target[17] && writes==3);
    dev.mt76.wcid[7]=&link->wcid;
    /* ESTALE before the FAST/TCF barrier cannot start a retry or withdraw. */
    p->revoked=true; retirement=-EINPROGRESS;
    keys(); assert(link->woe_vport && !withdrawals && !msta.woe_mlo_pending);
    for (unsigned i=0;i<3;i++) {
        int old=reconciles;
        mt7996_woe_mld_retired(&band,7,17,lease+1,-EIO);
        assert(!p->drained);
        retired(-ETIMEDOUT);
        if (i<2) {
            unsigned delay=50u<<i;
            tick(0); assert(ctx.ps.work.delay==delay);
            keys(); assert(link->woe_vport && !msta.woe_mlo_pending);
            tick(delay-1); assert(reconciles==old);
            tick(1);
        } else tick(0);
        assert(reconciles==old+1);
        keys(); assert(!withdrawals && !msta.woe_mlo_pending);
        if (i<2) {
            assert(link->woe_vport==17 && p->bound && !link->woe_retry);
            assert(msta.woe_mlo_rearms==i+1 && admissions==(int)i+1);
        } else assert(!link->woe_vport && admissions==2);
    }
    assert(msta.woe_mlo_rearms==2 && !p->generation);
    /* Error finishing before bind, policy withdrawal, and timer cancellation. */
    msta.woe_mlo_rearms=0; lease++; retirement=-EIO; bind_peer();
    assert(p->rearm && !p->bound); drain();
    link->woe_ptk_ready=false; keys(); assert(!msta.woe_mlo_pending);
    link->woe_ptk_ready=true; lease++; retirement=0; bind_peer();
    retired(-ECANCELED); tick(0); keys(); assert(!msta.woe_mlo_pending);
    lease++; retirement=0; bind_peer(); retired(-EIO); drain();
    lease++; retirement=0; keys(); /* same WCID/MAC, different reservation */
    assert(link->woe_vport && !withdrawals && !msta.woe_mlo_pending);
    mt7996_woe_ps_owner(&ctx,link,m1,17,false);
    bind_peer(); retired(-EIO); mt7996_woe_ps_owner(&ctx,link,m1,17,false);
    int old=reconciles;
    assert(drain()==1 && old==reconciles);
    mt7996_woe_ps_stop(&ctx.ps);
    return 0;
}
"""

MLO_RETRY = MLO.split("int main(void)", 1)[0] + r"""
int main(void) {
    (void)wake_after_hold;
    mt7996_woe_ps_init(&ctx.ps,&dev);
    bind_peer();
    /* A busy peer stays on IDM while above the backlog watermark.
     * Once sampled, the hardware epochs stay fixed across new arrivals. */
    ctx.ps.tcf=true;
    stas[7].depth=800;
    notify(link,true,true); tick(0); assert(target[17]);
    notify(link,false,true); tick(2);
    mock_hw.idm_started=10; mock_hw.idm_pending=2; mock_hw.dmad_submitted=30;
    tick(59); assert(!p->hw_target_set && target[17]);
    link->host_free+=2000; tick(10); assert(!p->hw_target_set && target[17]);
    stas[7].depth=9; tick(1);
    assert(!p->hw_target_set && target[17]);
    stas[7].depth=8; tick(1);
    assert(p->hw_target_set && p->idm_target==12 && !p->dmad_target_set);
    mock_hw.idm_started=90; mock_hw.dmad_submitted=99; mock_hw.idm_done=11;
    tick(1); assert(target[17] && p->idm_waits==2);
    mock_hw.idm_done=12; mock_hw.dmad_consumed=29;
    tick(1); assert(target[17] && p->dmad_waits==1);
    mock_hw.dmad_consumed=30; tick(1); assert(target[17] && p->dmad_target==99);
    mock_hw.dmad_consumed=99; tick(1);
    assert(!target[17] && !p->pending && ctx.ps.clears==1 && stas[7].depth==8);
    stas[7].depth=0;

    /* Sleep past the deadline. No polling or budget use until a genuine
     * setup-link wake, even though the old binding has been detached. */
    mock_hw=(struct mt7996_ps_hw_snap){.valid=true};
    stas[7].depth=0;
    link->wcid.flags=BIT(MT_WCID_FLAG_PS);
    retired(-EIO); tick(0); tick(50); keys();
    assert(!link->woe_vport && link->woe_retry && msta.woe_mlo_pending);
    assert(!msta.woe_mlo_rearms && !admissions && !drain());
    int old=reconciles;
    notify(link,false,true); keys(); assert(old==reconciles && !admissions);
    link->wcid.flags=0; notify(link,false,true); assert(reconciles==old+1);
    keys(); assert(admissions==1 && link->woe_vport==17 && !link->woe_retry);

    /* A different station owns the old port before the retry matures. */
    msta.woe_mlo_rearms=0; bind_peer();
    retired(-ETIMEDOUT); tick(0);
    jiffies+=10; lease++; retirement=0;
    b.woe_vport=17; dev.mt76.wcid[9]=&b.wcid; memcpy(stas[9].addr,m2,6);
    mt7996_woe_ps_owner(&ctx,&b,m2,17,true);
    keys(); assert(admissions==1 && link->woe_retry && !withdrawals);
    old=reconciles;
    tick(39); assert(old==reconciles && ctx.ps.work.delay==1);
    next_port=18; tick(1); assert(reconciles==old+1); keys();
    assert(admissions==2 && link->woe_vport==18 && !withdrawals);
    assert(p->bound && p->wcid==9 && b.woe_vport==17 && !link->woe_retry);

    /* A transient first readmission does not spend the second attempt
     * early or clear its intent. A second failure terminates the loop. */
    for (int fail=0;fail<=1;fail++) {
        mt7996_woe_ps_owner(&ctx,link,m1,link->woe_vport,false);
        msta.woe_mlo_rearms=0; next_port=17; bind_peer();
        old=admissions; retired(-EIO); tick(0); tick(50);
        admit_result=-EBUSY; keys();
        assert(admissions==old+1 && msta.woe_mlo_rearms==1);
        assert(link->woe_retry && msta.woe_mlo_pending && !link->woe_vport);
        tick(0); assert(ctx.ps.work.delay==100);
        tick(99); keys(); assert(admissions==old+1);
        if (!fail) admit_result=0;
        tick(1); keys(); keys();
        assert(admissions==old+2 && msta.woe_mlo_rearms==2);
        assert(!!link->woe_vport==!fail && !msta.woe_mlo_pending && !link->woe_retry);
        if (!fail) assert(drain() && !target[17]);
        else assert(!drain());
    }
    mt7996_woe_ps_stop(&ctx.ps);
    return 0;
}
"""


MLO_BACKOFF = MLO.split("int main(void)", 1)[0] + r"""
int main(void) {
    (void)wake_after_hold; (void)b;
    mt7996_woe_ps_init(&ctx.ps,&dev);
    bind_peer();
    assert(drain() && !target[17]);
    retired(-EIO); tick(0); tick(50);
    sleep_during_admit=true;
    keys();
    assert(admissions==1 && p->bound && p->applied && p->wanted);
    assert(target[17] && !p->pending && !drain());
    link->wcid.flags=0;
    for (int cancel=0;cancel<3;cancel++) {
        int before=writes;
        response=-EAGAIN;
        notify(link,false,true);
        for (int i=0; i<30 && writes<before+5; i++) tick(ctx.ps.work.delay);
        assert(writes==before+5 && p->applied && !p->wanted && p->pending);
        assert(p->retries==5 && ctx.ps.work.delay==250 && !p->hw_target_set);
        tick(249); assert(writes==before+5);
        tick(1); assert(writes==before+6 && ctx.ps.work.delay==250);
        response=0;
        if (!cancel) {
            assert(drain() && !target[17] && !p->applied && !p->pending);
            notify(link,true,true); assert(drain() && target[17]);
        } else {
            if (cancel==1) notify(link,true,true);
            else mt7996_woe_ps_owner(&ctx,link,m1,17,false);
            drain();
            assert(writes==before+6 && target[17] && !p->pending);
        }
    }
    mt7996_woe_ps_stop(&ctx.ps);
    return 0;
}
"""


NONMLO_WAKE = TCF_SETUP + TICK + r"""
int main(void) {
    struct mt7996_woe_ps_peer *p=&ctx.ps.peers[1];
    attach();
    assert(MT7996_PS_WAKE_HOLD_NONMLO_MS==0 && MT7996_PS_WAKE_HOLD_MS==2);
    notify(&a,true,false);
    assert(drain()==1 && target[17]);
    /* An empty legacy link can wake immediately; invalid snapshots cannot. */
    notify(&a,false,true);tick(0);
    assert(!target[17] && !p->pending && ctx.ps.clears==1);
    notify(&a,true,false);tick(0);
    mock_hw.valid=false; notify(&a,false,true); tick(0);
    assert(target[17] && p->pending && ctx.ps.work.delay==1);
    notify(&a,true,false);tick(0);
    assert(target[17] && !p->pending && !dev.woe_wake_suppressed);
    mock_hw.valid=true;mock_hw.idm_started=10;mock_hw.idm_done=9;
    mock_hw.dmad_submitted=5;mock_hw.dmad_consumed=4;
    notify(&a,false,true);tick(0);
    assert(target[17] && p->hw_target_set && p->pending && p->idm_waits==1);
    mock_hw.idm_done=10; tick(1);assert(target[17] && p->dmad_waits==1);
    mock_hw.dmad_consumed=5;tick(1);
    assert(!target[17] && !p->pending && !stas[7].hold && !stas[7].cap && ctx.ps.clears==2);
    finish();return 0;
}
"""


DIRECT_STATUS = SRC[SRC.index("const char *mt7996_zte_woe_status("):SRC.index("/* Kernel 428 WOE wifi_ops")]
DUAL_FENCE = MLO.split("int main(void)", 1)[0] + DIRECT_STATUS + r"""
int main(void) {
    u8 id;
    u16 wc;
    (void)keys; (void)retired; (void)wake_after_hold; (void)b; (void)tick;
    mt7996_woe_ps_init(&ctx.ps,&dev);
    ctx.ps.tcf=USE_TCF;
    link->wcid.phy_idx=0; partner.wcid.phy_idx=1;
    partner.wcid.flags=BIT(MT_WCID_FLAG_PS);
    /* With default zte_mld_partner_ps_gate=0, sleeping partner stays direct. */
    bind_peer(); assert(drain() && !target[17]);
    assert(!strcmp(mt7996_zte_woe_status(&dev,&stas[7],&id,&wc),"eligible"));
    assert(id==0 && wc==7 && !partner.woe_vport);
    /* Under opt-in partner PS gate, sleeping partner traps to IDM, and wake
     * drains both rings cleanly. */
    zte_mld_partner_ps_gate=true;
    notify(&partner,true,true); assert(drain() && target[17]);
    assert(!strcmp(mt7996_zte_woe_status(&dev,&stas[7],&id,&wc),"ps"));
    assert(id==255 && wc==65535);
    notify(link,false,true); assert(!drain() && target[17]);
    partner.wcid.flags=0; notify(&partner,false,true);
    mock_hw.idm_started=17; mock_hw.idm_pending=2; mock_hw.idm_done=16;
    tick(2); assert(hw_snaps && p->idm_target==19 && target[17]);
    mock_hw.idm_started=mock_hw.idm_done=19; mock_hw.idm_pending=0;
    mock_hw.dmad_submitted=30; mock_hw.dmad_consumed=29;
    mock_hw.partner_submitted=52; mock_hw.partner_consumed=50;
    tick(1); assert(target[17] && p->dmad_target_set);
    assert(!strcmp(mt7996_zte_woe_status(&dev,&stas[7],&id,&wc),"drain"));
    mock_hw.dmad_consumed=30; mock_hw.partner_consumed=51;
    tick(1); assert(target[17] && p->partner_target==52);
    mock_hw.partner_submitted=98; mock_hw.partner_consumed=52;
    tick(1); assert(!target[17] && !p->pending);
    assert(!strcmp(mt7996_zte_woe_status(&dev,&stas[7],&id,&wc),"eligible"));
    assert(id==0 && wc==7 && !partner.woe_vport);
    /* Continuous heavy backlog must still escape IDM at 250ms, never livelock. */
    zte_mld_partner_ps_gate=false;
    link->wcid.flags=BIT(MT_WCID_FLAG_PS); notify(link,true,true);
    assert(drain() && target[17]);
    stas[7].depth=500; link->wcid.flags=0; notify(link,false,true);
    tick(2); tick(247); assert(target[17] && !ctx.ps.expired);
    tick(1); assert(!target[17] && ctx.ps.expired==1 && !p->pending);
    stas[7].depth=0;
    /* Single-link MLO (seclink_id == deflink_id as set by upstream mt7996)
     * also wakes cleanly into direct offload. */
    msta.seclink_id=0; msta.secondary=NULL;
    stas[7].valid_links=BIT(0);
    link->wcid.flags=BIT(MT_WCID_FLAG_PS); notify(link,true,true);
    assert(drain() && target[17]);
    link->wcid.flags=0; notify(link,false,true);
    assert(drain() && !target[17]);
    assert(!strcmp(mt7996_zte_woe_status(&dev,&stas[7],&id,&wc),"eligible"));
    assert(id==0 && wc==7);
    link->wcid.flags=BIT(MT_WCID_FLAG_PS);notify(link,true,true);
    assert(drain() && target[17]);
    link->wcid.flags=0;notify(link,false,true);msta.woe_authorized=false;
    tick(2); assert(target[17] && !p->pending);
    assert(!strcmp(mt7996_zte_woe_status(&dev,&stas[7],&id,&wc),"wait_key"));
    mt7996_woe_ps_owner(&ctx,link,m1,17,false);
    assert(!p->bound && !p->pending);
    mt7996_woe_ps_stop(&ctx.ps);
    return 0;
}
"""


def run_dispatch(case):
    with tempfile.TemporaryDirectory() as tmp:
        exe = Path(tmp) / 'dispatch'
        pre = PRE
        if case.startswith('#undef msecs_to_jiffies'):
            pre = PRE.replace('#define msecs_to_jiffies(n) (n)', '#define msecs_to_jiffies(n) (((n)+9)/10)')
            pre = pre.replace('(ktime_t)jiffies*1000', '(ktime_t)jiffies*10000')
        subprocess.run(['cc', '-std=c11', '-Werror', '-Wall', '-Wextra', '-O2',
                        '-x', 'c', '-', '-o', exe], input=pre+TYPES+FIXTURE+LOGIC+HELPERS+case,
                       text=True, check=True)
        subprocess.run([exe], cwd=tmp, check=True, timeout=6)


class PowerDispatchTests(unittest.TestCase):
    def test_oem_mlo_ps_bypass_default(self):
        self.assertIn('static bool zte_mlo_ps_bypass;', SRC)
        self.assertNotIn('static bool zte_mlo_ps_bypass = true;', SRC)
        run_dispatch("#define USE_TCF 1\n" + MLO.split("int main(void)", 1)[0] + DIRECT_STATUS + r"""
int main(void) {
    u8 id;
    u16 wc;
    (void)keys; (void)retired; (void)wake_after_hold; (void)b; (void)tick;
    zte_mlo_ps_bypass = true;
    mt7996_woe_ps_init(&ctx.ps, &dev);
    ctx.ps.tcf = 1;
    bind_peer();
    /* OEM mode: MLO starts directly on HW WOE with zero IDM CPU punting. */
    assert(p->bound && p->mlo && !p->applied && !p->wanted && writes == 0);
    assert(!strcmp(mt7996_zte_woe_status(&dev, &stas[7], &id, &wc), "eligible"));
    assert(id == 0 && wc == 7);
    /* PS sleep on setup or partner link never calls zte_wifi_mld_ps_set(true). */
    link->wcid.flags = BIT(MT_WCID_FLAG_PS);
    partner.wcid.flags = BIT(MT_WCID_FLAG_PS);
    notify(link, true, true);
    notify(&partner, true, true);
    assert(!drain() && !target[17] && writes == 0);
    assert(!strcmp(mt7996_zte_woe_status(&dev, &stas[7], &id, &wc), "eligible"));
    /* Runtime A/B toggle 1->0 re-enables IDM gating; 0->1 releases back to HW. */
    zte_mlo_ps_bypass = false;
    notify(link, true, true);
    assert(drain() && target[17] && writes == 1);
    zte_mlo_ps_bypass = true;
    notify(link, true, true);
    assert(drain() && !target[17] && writes == 2);
    mt7996_woe_ps_owner(&ctx, link, m1, 17, false);
    mt7996_woe_ps_stop(&ctx.ps);
    return 0;
}
""")

    def test_2g_setup_5g_partner_both_dma_rings_fence_before_resume(self):
        for tcf in (0, 1):
            with self.subTest(tcf=tcf):
                run_dispatch(f"#define USE_TCF {tcf}\n" + DUAL_FENCE)

    def test_non_mlo_fast_wake_hold(self):
        run_dispatch(NONMLO_WAKE)

    def test_mlo_wake_hold_drain_and_qualified_rearm(self):
        run_dispatch(MLO)

    def test_mlo_rolling_backlog_sleep_port_reuse_and_transient_readmission(self):
        run_dispatch(MLO_RETRY)

    def test_mlo_sleep_during_admission_and_extended_wake_retries(self):
        run_dispatch(MLO_BACKOFF)

    def test_tcf_hold_until_drain(self):
        run_dispatch(TCF_HOLD)

    def test_tcf_real_tick(self):
        run_dispatch('#undef msecs_to_jiffies\n#define msecs_to_jiffies(n) (((n)+9)/10)\n' + TCF_HOLD)

    def test_tcf_activation_scope_and_generation(self):
        run_dispatch(TCF_OWNERS)

    def test_doze_wake_and_retire(self):
        run_dispatch(MAIN)
        begin = SRC.index('void mt7996_zte_woe_ser_enter(')
        stop = SRC.index('mt7996_woe_ps_stop(&ctx->ps)',begin)
        self.assertLess(stop, SRC.index('woe_set_ser_mode(i, 1)',begin))


if __name__ == '__main__':
    unittest.main()
