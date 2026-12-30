// SPDX-License-Identifier: GPL-2.0-only
#include <assert.h>
#include <stdint.h>
#include <string.h>
typedef uint8_t u8;
typedef uint16_t __le16, u16;
#define ETH_ALEN 6
#define __packed __attribute__((packed))
#define cpu_to_le16(x) (x)
#define BIT(i) (1U<<(i))
#define ARRAY_SIZE(a) (sizeof(a)/sizeof((a)[0]))
#define IEEE80211_MLD_MAX_NUM_LINKS 4
#define hweight16(v) __builtin_popcount(v)
#define for_each_set_bit(i,p,n) for((i)=0;(i)<(n);(i)++) if(*(p)&BIT(i))
struct mt7996_dev {int unused;};
struct mt7996_sta_link {struct {u16 idx;} wcid;};
struct mt7996_sta {struct mt7996_sta_link *link[4];u16 peer_mld_links,fw_mld_idx;u8 deflink_id,fw_sec_link_id;};
struct mt7996_vif_link {struct {u8 idx;} mt76;};
struct ieee80211_vif {struct mt7996_vif_link *link[4];};
struct ieee80211_sta {struct mt7996_sta *drv_priv;u8 addr[6];unsigned long links;};
struct sk_buff {u8 data[96];unsigned len;};
#define mt7996_mac_sta_links(d,v,s) ((s)->links)
#define mt7996_sta_link_protected(d,s,i) ((s)->link[i])
#define mt7996_vif_link(d,v,i) ((v)->link[i])
#define mt7996_sta_seclink_get(d,s) ((s)->deflink_id)
#define mt76_connac_mcu_add_tlv(s,t,n) ((s)->len=(n),(struct tlv *)(s)->data)
/* DRIVER */
int main(void)
{
    struct mt7996_sta_link low={{9}},high={{61}};
    struct mt7996_vif_link b0={{42}},b3={{45}};
    struct ieee80211_vif vif={{&b0,NULL,NULL,&b3}};
    struct mt7996_sta m={{&low,NULL,NULL,&high},9,61,0,0};
    struct ieee80211_sta sta={&m,{2,0,0,0,0,1},BIT(0)};
    struct sk_buff skb={0};
    struct sta_rec_mld_setup *r=(void *)skb.data;
    struct mld_setup_link *links=(void *)r->link_info;
    mt7996_mcu_sta_mld_setup_tlv(NULL,&skb,&vif,&sta);
    assert(r->link_num==2 && r->setup_wcid==61 && r->primary_id==61);
    assert(r->seconed_id==9 && r->extra_info==EXTRA_INFO_MLD_SKIP);
    assert(links[0].wcid==9 && links[0].bss_idx==42);
    assert(links[1].wcid==61 && links[1].bss_idx==45);
    assert(!memcmp(r->mld_addr,sta.addr,6));
    /* A later link set must not claim that the full original pair was encoded. */
    memset(&skb,0,sizeof(skb));sta.links=BIT(3);m.deflink_id=3;
    mt7996_mcu_sta_mld_setup_tlv(NULL,&skb,&vif,&sta);
    assert(r->link_num==1 && r->setup_wcid==61 && !r->extra_info);
    memset(&skb,0,sizeof(skb));m.peer_mld_links=BIT(3);m.fw_sec_link_id=3;
    mt7996_mcu_sta_mld_setup_tlv(NULL,&skb,&vif,&sta);
    assert(r->link_num==1 && r->setup_wcid==61 && r->seconed_id==61);
    assert(r->extra_info==EXTRA_INFO_MLD_SKIP && skb.len==sizeof(*r)+sizeof(*links));
}
