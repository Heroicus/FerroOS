// SPDX-License-Identifier: GPL-2.0-only
/* Only the kernel glue and hardware are fake. The Python test inserts the
 * native pair selectors, 802.3 packer, TX_FREE parser and WOE token code. */
#include <assert.h>
#include <stdbool.h>
#include <stdint.h>
#include <stddef.h>
#include <string.h>

typedef uint8_t u8;
typedef uint16_t u16;
typedef uint32_t u32, __le32;
#define BIT(i) (1U << (i))
#define GENMASK(h,l) ((UINT32_MAX >> (31-(h))) & (UINT32_MAX << (l)))
#define FIELD_GET(m,v) (((v)&(m)) >> __builtin_ctz(m))
#define FIELD_PREP(m,v) (((u32)(v) << __builtin_ctz(m)) & (m))
#define le32_get_bits(v,m) FIELD_GET(m,v)
#define ARRAY_SIZE(a) (sizeof(a)/sizeof((a)[0]))
#define container_of(p,t,m) ((t *)((char *)(p)-offsetof(t,m)))
#define unlikely(x) (x)
#define READ_ONCE(x) (x)
#define cpu_to_le32(x) (x)
#define le32_to_cpu(x) (x)
#define get_unaligned_be16(p) (((p)[0]<<8)|(p)[1])
#define test_bit(b,p) (!!(*(p)&BIT(b)))
#define MT_PS_HOLD_MS 100U
#define msecs_to_jiffies(n) (n)
#define ktime_get_ns() 0ULL
#define mt7996_zte_woe_ps_loss(d,l) ((void)(l))
#define mt7996_zte_woe_ps_loss_pair(d,l,hw,ho,c) ((void)(l))
#define mt7996_zte_woe_ps_clean_tx_ack(d,l,t) ((void)(l))
static int ps_hold_sets;
#define mt76_wcid_primary(w) ((w)->def_wcid ? (w)->def_wcid : (w))
#define mt76_wcid_ps_hold_set(d,w,t) do { (void)(d); (void)(w); (void)(t); ps_hold_sets++; } while (0)
#define mt7996_zte_woe_should_poll_sta(d,i) true
#define atomic_inc(p) (++*(p))
#define atomic_read(p) (*(p))
static int atomic_cmpxchg(int *p, int old, int val)
{
    int cur = *p;
    if (cur == old)
        *p = val;
    return cur;
}
#define atomic64_add(n,p) (*(p)+=(n))
#define atomic_add(n,p) (*(p)+=(n))
#define IEEE80211_MLD_MAX_NUM_LINKS 4
#define IEEE80211_QOS_CTL_TID_MASK 15
#define IEEE80211_FTYPE_DATA 8
#define IEEE80211_STYPE_QOS_DATA 128
#define ETH_P_802_3_MIN 1536
#define MT_HDR_FORMAT_802_3 0
#define MT_BAND1 1
#define MT_BAND2 2
#define ZTE_WOE_MAX_PORTS 2
#define MT7996_ZTE_WOE_BATCH_MAX 128
#define HZ 100
/* DESCRIPTORS */
struct sk_buff {u8 data[14]; unsigned priority;};
struct ieee80211_link_sta {int id;};
struct ieee80211_sta {
    void *drv_priv; bool wme; u16 valid_links;
    struct ieee80211_link_sta *link[4];
};
struct mt76_wcid {
    u16 idx; u8 phy_idx,link_id; bool sta,sta_disabled,amsdu;
    u16 tx_inflight_limit;
    unsigned long ampdu_state;
    struct mt76_wcid *def_wcid; struct ieee80211_sta *peer;
};
struct mt7996_v7_drop {
    int key, headers, no_try;
};
struct mt7996_sta_link {
    struct mt76_wcid wcid; struct mt7996_sta *sta;
    struct mt7996_v7_drop v7_drop[8];
    int v7_overflow, v7_overflow_no_try;
    int free_stat[3],free_no_try,free_v7_s3_r16_zero,host_free,woe_free,hw_cross_band;
    u8 woe_rx_pm;
    unsigned tx_failed,tx_retries;
};
struct mt7996_sta {
    struct mt7996_sta_link deflink,*link[4];
    u8 deflink_id,seclink_id,fw_mld_link_id,fw_sec_link_id;
    u16 peer_mld_links;
    unsigned tx_failed,tx_retries;
};
struct mt7996_zte_woe_free_batch {u16 tokens[2][128],count[2];bool need_sync[2];};
struct mt7996_woe_band {bool configured; u16 token_start,token_end;};
struct mt7996_zte_woe_ctx {
    bool active; struct mt7996_woe_band bands[2];
    struct mt7996_zte_woe_free_batch *pcpu_free;
};
struct mt76_dev {
    struct mt76_wcid *wcid[32]; struct mt76_phy *phys[3];
    struct mt7996_zte_woe_ctx *woe; int token_size,tx_worker;
};
struct mt7996_dev {struct mt76_dev mt76;};
struct mt76_txwi_cache {int id;};
static struct mt76_txwi_cache host;
static unsigned long jiffies;
static int bh,host_tokens,completed,ba_tid;
static struct mt76_wcid *ba_wcid;
#define mt76_wcid_ptr(d,i) ((d)->mt76.wcid[i])
#define wcid_to_sta(w) ((w)?(w)->peer:NULL)
#define mt7996_sta_link(m,i) ((m)->link[i])
#define mt76_zte_woe_active(d) ((d)->woe!=NULL)
#define rcu_dereference(p) (p)
#define local_bh_disable() (++bh)
#define local_bh_enable() (--bh)
#define this_cpu_ptr(p) (p)
#define mt7996_woe_drain_free(b,f,x) assert(0)
#define mt7996_zte_woe_check_tx_ba(d,w,t) do{ba_wcid=(w);ba_tid=(t);}while(0)
#define LIST_HEAD(l) int l=0
#define list_for_each_entry_safe(p,n,h,m) for((p)=NULL,(n)=NULL; *(h);)
#define skb_list_del_init(p) ((void)(p))
#define napi_consume_skb(p,n) ((void)tmp)
#define WARN_ON_ONCE(x) (x)
#define mt76_queue_tx_cleanup(...) ((void)0)
#define mt76_wcid_add_poll(...) ((void)0)
#define mt76_worker_schedule(x) (++*(x))
#define mt76_set_tx_blocked(...) assert(0)
#define for_each_set_bit(i,p,n) for((i)=0;(i)<(n);(i)++) if(*(p)&BIT(i))
static struct mt76_txwi_cache *mt76_token_release(struct mt76_dev *d,u16 id,bool *wake)
{
    assert(id==42);host_tokens++;return &host;
}
#define mt7996_txwi_free(d,t,l,w,q) do {assert((t)==&host && (l));completed=(w)->idx;}while(0)
/* DRIVER */
int main(void)
{
    for (int setup=0;setup<2;setup++) {
        struct mt7996_zte_woe_free_batch batch={0};
        struct mt7996_zte_woe_ctx ctx={true,{{true,1024,2047},{true,2048,3071}},&batch};
        struct mt7996_dev chip={.mt76={.woe=&ctx,.token_size=1024}};
        struct mt7996_sta m={.peer_mld_links=3,.fw_mld_link_id=setup,.fw_sec_link_id=1-setup,
                             .deflink_id=1-setup,.seclink_id=setup};
        struct ieee80211_link_sta members[2]={{0},{1}};
        struct ieee80211_sta sta={&m,true,3,{members,members+1}};
        struct mt7996_sta_link sec={0},extra={0};
        m.link[setup]=&m.deflink;m.link[1-setup]=&sec;m.link[2]=&extra;
        for (int i=0;i<3;i++) {
            struct mt7996_sta_link *l=m.link[i];l->sta=&m;
            l->wcid=(struct mt76_wcid){.idx=10+i,.sta=true,.phy_idx=i,.link_id=i,
                                      .peer=&sta,.def_wcid=&m.deflink.wcid};
            chip.mt76.wcid[10+i]=&l->wcid;
        }
        assert(mt7996_get_tx_wcid(&extra.wcid)==&m.deflink.wcid);
        assert(mt7996_get_tx_wcid(&sec.wcid)==&sec.wcid);
        for (int tid=0;tid<16;tid++) {
            struct sk_buff skb={.priority=tid,.data={[12]=8}};
            u32 dw[8]={[3]=MT_TXD3_SW_POWER_MGMT};
            struct mt76_wcid *w=mt7996_sta_tx_tid_wcid(&m,&extra.wcid,tid);
            assert(w==(tid%2 ? &sec.wcid : &m.deflink.wcid));
            mt7996_mac_write_txwi_8023(&chip,dw,&skb,w);
            assert(FIELD_GET(MT_TXD1_TID,dw[1])==(unsigned)tid);
            assert(dw[3]&MT_TXD3_SW_POWER_MGMT);
            assert(!(dw[5]&MT_TXD5_FL));
        }
        u16 token=setup ? 2048 : 1024;
        u32 words[]={FIELD_PREP(MT_TXFREE0_MSDU_CNT,2),FIELD_PREP(MT_TXFREE1_VER,7),
            MT_TXFREE_INFO_PAIR|FIELD_PREP(MT_TXFREE_INFO_WLAN_ID,sec.wcid.idx),
            MT_TXFREE_INFO_PAIR,MT_TXFREE_INFO_HEADER|BIT(28),token|(42U<<15)};
        host_tokens=completed=0;ba_tid=-1;
        mt7996_mac_tx_free(&chip,words,sizeof(words));
        assert(!bh && completed==sec.wcid.idx && host_tokens==1);
        assert(sec.host_free==1 && sec.woe_free==1 && sec.hw_cross_band==1);
        assert(sec.free_no_try==1 && sec.free_stat[0]==1 && m.tx_failed==1 && !m.tx_retries);
        assert(batch.count[setup]==1 && batch.tokens[setup][0]==token && !batch.count[1-setup]);
        assert(batch.need_sync[0] && batch.need_sync[1]);
        assert(ba_wcid==&m.deflink.wcid && ba_tid==0);
        m.deflink.wcid.ampdu_state=BIT(0);
        for (int i=0;i<3;i++) {
            jiffies=i*HZ;
            mt7996_count_tx_free(&chip,&sec.wcid,1,0);
            assert(ba_tid==(i==0?1:i+3) && ba_wcid==&m.deflink.wcid);
        }
        /* A short completion still flushes the finished pair. */
        words[0]=FIELD_PREP(MT_TXFREE0_MSDU_CNT,3);
        mt7996_mac_tx_free(&chip,words,sizeof(words));
        assert(host_tokens==2 && batch.count[setup]==2 && chip.mt76.tx_worker==2);
        assert(!sec.free_v7_s3_r16_zero);
        words[0]=FIELD_PREP(MT_TXFREE0_MSDU_CNT,2);
        words[4]=MT_TXFREE_INFO_HEADER|FIELD_PREP(MT_TXFREE_INFO_STAT,3)|0x10;
        mt7996_mac_tx_free(&chip,words,sizeof(words));
        assert(sec.free_v7_s3_r16_zero==1 && !m.deflink.free_v7_s3_r16_zero);
        words[4]|=FIELD_PREP(MT_TXFREE_INFO_COUNT,1);
        mt7996_mac_tx_free(&chip,words,sizeof(words));
        assert(sec.free_v7_s3_r16_zero==1);
        /* P2: retried-then-succeeded PPDU (tx_count=3, stat=0) must add tx_retries=2
         * WITHOUT falsely incrementing tx_failed! */
        {
            unsigned prev_failed = m.tx_failed, prev_retries = m.tx_retries;
            words[0]=FIELD_PREP(MT_TXFREE0_MSDU_CNT,2);
            words[4]=MT_TXFREE_INFO_HEADER|FIELD_PREP(MT_TXFREE_INFO_COUNT,3);
            mt7996_mac_tx_free(&chip,words,sizeof(words));
            assert(m.tx_retries == prev_retries + 2 && m.tx_failed == prev_failed);
        }
        /* Verify v7_drop histogram attributed mixed source (hw=1, host=1). */
        assert(sec.v7_drop[0].key == ((3U << 7) | (1U << 5)) &&
               sec.v7_drop[0].headers == 2 && sec.v7_drop[0].no_try == 2);
        assert(sec.v7_drop[1].key == ((3U << 7) | (3U << 5) | 0x10U) &&
               sec.v7_drop[1].headers == 2 && sec.v7_drop[1].no_try == 1);
        assert(!sec.v7_overflow && !sec.v7_overflow_no_try);
    }
}
