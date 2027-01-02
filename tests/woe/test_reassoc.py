# SPDX-License-Identifier: GPL-2.0-only
"""Exercise the upstream STA lifecycle and WOE key-rotation hooks together."""
from pathlib import Path
import tempfile
import unittest

if __package__:
    from .mt76_source import PATCHES, compile_run, function, trees
else:
    from mt76_source import PATCHES, compile_run, function, trees


STUBS = r"""
#include <assert.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>
#include <errno.h>
typedef uint8_t u8;
typedef uint16_t u16;
enum set_key_cmd { DISABLE_KEY, SET_KEY };
enum ieee80211_sta_state { IEEE80211_STA_NOTEXIST, IEEE80211_STA_NONE,
    IEEE80211_STA_AUTH, IEEE80211_STA_ASSOC, IEEE80211_STA_AUTHORIZED };
enum mt76_sta_event { MT76_STA_EVENT_ASSOC, MT76_STA_EVENT_AUTHORIZE,
                      MT76_STA_EVENT_DISASSOC };
enum { CONN_STATE_CONNECT, CONN_STATE_PORT_SECURE, CONN_STATE_DISCONNECT };
enum { NL80211_IFTYPE_ADHOC, NL80211_IFTYPE_AP, NL80211_IFTYPE_MESH_POINT };
enum { WLAN_CIPHER_SUITE_TKIP, WLAN_CIPHER_SUITE_CCMP, WLAN_CIPHER_SUITE_CCMP_256,
    WLAN_CIPHER_SUITE_GCMP, WLAN_CIPHER_SUITE_GCMP_256, WLAN_CIPHER_SUITE_SMS4,
    WLAN_CIPHER_SUITE_AES_CMAC, WLAN_CIPHER_SUITE_BIP_CMAC_256, WLAN_CIPHER_SUITE_BIP_GMAC_128,
    WLAN_CIPHER_SUITE_BIP_GMAC_256, WLAN_CIPHER_SUITE_WEP40, WLAN_CIPHER_SUITE_WEP104 };
enum { MT_WCID_FLAG_CHECK_PS, MT_WCID_FLAG_PS, MT_WCID_FLAG_4ADDR,
    MT_WCID_FLAG_HDR_TRANS, MT_WCID_FLAG_TDLS_PEER, MT_WCID_FLAG_TX_HOLD,
    MT_WCID_FLAG_SW_CRYPTO };
enum { MT7996_STA_FLAG_DISCONNECT_QUEUED };
static inline void set_bit(int nr, unsigned long *addr) { *addr |= 1UL << nr; }
static inline void clear_bit(int nr, unsigned long *addr) { *addr &= ~(1UL << nr); }
static inline bool test_bit(int nr, const unsigned long *addr) { return (*addr & (1UL << nr)) != 0; }
#define IEEE80211_KEY_FLAG_PAIRWISE 1
#define IEEE80211_KEY_FLAG_NO_AUTO_TX 2
#define IEEE80211_KEY_FLAG_GENERATE_MMIE 4
#define IEEE80211_MLD_MAX_NUM_LINKS 15
#define MT_WCID_TX_INFO_SET 1
#define BIT(i) (1UL << (i))
#define ARRAY_SIZE(x) ((int)(sizeof(x)/sizeof((x)[0])))
#define fallthrough __attribute__((fallthrough))
#define container_of(p,t,f) ((t *)((char *)(p)-offsetof(t,f)))
struct wiphy { int locked; };
struct wiphy_work { bool pending; };
struct ieee80211_hw { struct wiphy *wiphy; };
struct ieee80211_key_conf { int keyidx, link_id, flags, cipher; };
struct ieee80211_link_sta { int unused; };
struct ieee80211_bss_conf { bool enable_beacon; };
struct ieee80211_sta { void *drv_priv; bool mlo; unsigned long valid_links; };
struct ieee80211_vif { void *drv_priv; bool mld; int type; unsigned long valid_links;
                         struct ieee80211_bss_conf bss_conf; u8 addr[6]; };
struct mt7996_dev { struct { int mutex; bool active; } mt76;
    struct { bool hw_init_done, restart, hw_full_reset; } recovery;
    struct wiphy_work woe_rekey_work; };
struct mt7996_vif {
    unsigned woe_link_gen,woe_beacon_gen,quiet_links;
    u8 woe_setup_bssid[2][6],woe_setup_bss[2];struct {struct {u8 idx;}mt76;}deflink;
};
struct mt7996_sta_link { struct { int sta, sta_disabled, tx_info; u8 hw_key_idx, hw_key_idx2, phy_idx; u16 idx; unsigned long flags; } wcid;
    bool woe_ptk_ready,woe_mld_secure,woe_retry,sta_rec_active,connected; u8 woe_vport; struct { int flow[2]; } twt; };
struct mt7996_sta { struct mt7996_sta_link deflink; bool woe_rekey_allowed; struct {bool valid;} neg_ttlm;
    bool woe_recheck,woe_authorized,woe_mlo_pending,woe_rearm_tried,woe_t2lm_suspended;
    u8 woe_mlo_rearms,woe_setup_id,deflink_id,seclink_id,fw_mld_link_id,woe_auth_bss,woe_auth_bssid[6];
    u8 woe_direct_id,woe_direct_band;
    u16 woe_setup_wcid,woe_direct_wcid,peer_mld_links,fw_mld_idx,woe_t2lm_disabled_links;
    int woe_reassess,woe_route_status,conn_state;unsigned long flags,woe_recheck_after,wcid_flags;
    unsigned woe_link_gen; struct mt7996_vif *vif; };
struct mt7996_vif_link { struct { int cipher; } mt76; struct mt7996_sta_link msta_link; };
static struct mt7996_dev device;
static struct mt7996_vif_link vl;
static struct mt7996_vif mvif;
static struct mt7996_sta station;
static struct wiphy radio = { .locked = 1 };
static struct ieee80211_hw hw = { &radio };
static struct ieee80211_vif vif = { &mvif, true, NL80211_IFTYPE_AP, 3, {true} };
static struct ieee80211_sta sta = { &station, false, BIT(1) };
static struct ieee80211_key_conf key;
static int mcu_error, withdrawn, publishes;
static bool uploaded, allow, refuse_delete, link_up;
static u8 mock_setup_bss, mock_setup_bssid[6];
#define mt7996_hw_dev(hw) (&device)
#define mt76_hw(device) (&hw)
#define mt76_zte_woe_active(m) ((m)->active)
#define ieee80211_vif_is_mld(vif) ((vif)->mld)
#define mutex_lock(m) do { assert(!*(m)); *(m)=1; } while(0)
#define mutex_unlock(m) do { assert(*(m)); *(m)=0; } while(0)
#define for_each_set_bit(i,links,n) for ((i)=0; (i)<(n); (i)++) if (*(links)&BIT(i))
#define for_each_sta_active_link(v,s,l,i) for ((i)=1,(l)=NULL; (i)==1; (i)++)
#define mt7996_vif_link(d,v,i) (assert((d)->mt76.mutex), link_up ? &vl : NULL)
#define mt7996_vif_link_phy(l) ((struct mt7996_phy *)(l))
#define mt7996_sta_link_protected(d,s,i) ((i)==1 ? &(s)->deflink : NULL)
#define link_conf_dereference_protected(v,i) (&(v)->bss_conf)
#define mt76_connac_mcu_get_cipher(c) (c)
#define mt7996_mcu_add_bss_info(...) ((void)0)
#define mt76_wcid_key_setup(d,w,k) ((void)(w))
#define mt7996_mcu_add_beacon(...) ((void)0)
#define READ_ONCE(x) (x)
#define WRITE_ONCE(x,v) ((x)=(v))
#define time_after(a,b) ((long)((b)-(a))<0)
#define jiffies 100
#define IEEE80211_LINK_UNSPECIFIED 15
#define mt7996_sta_pair_key_idx_set(...) ((void)0)
#define mt7996_vif_link_cipher_update(...) ((void)0)
#define mt76_wcid_key_link_setup(...) ((void)0)
#define mt7996_mcu_add_key(d,v,k,c,w,cmd,out) \
    (assert(device.mt76.mutex && !station.deflink.woe_vport), *((bool *)(out))=!mcu_error, mcu_error)
#define mt7996_zte_woe_sta_ta_sync(...) ((void)0)
#define mt7996_zte_woe_mlo_target(s) ((s)->mlo)
#define mt7996_zte_woe_reconcile(...) ((void)0)
#define mt7996_mac_sta_links_stats_reset(...) ((void)0)
#define mt7996_mac_sta_links_reset(...) ((void)0)
#define mt7996_mac_sta_links_bss_add(...) ((void)0)
#define mt7996_mac_sta_links_sync(...) (0)
#define mt7996_mcu_peer_mld_ttlm_req(...) ((void)0)
#define mt7996_sta_epcs_sync(...) ((void)0)
#define mt7996_mac_sta_rec_teardown(...) ((void)0)
#define mt7996_mac_sta_link_connect(d,c,s,l,m) add_sta(m,CONN_STATE_CONNECT)
#define link_sta_dereference_protected(v,i) ((struct ieee80211_link_sta *)NULL)
static bool is_valid_ether_addr(const u8 *a) {
    return (a[0] & 1) == 0 && (a[0] | a[1] | a[2] | a[3] | a[4] | a[5]) != 0;
}
static void ether_addr_copy(u8 *dst, const u8 *src) {
    memcpy(dst, src, 6);
}
static void eth_zero_addr(u8 *addr) {
    memset(addr, 0, 6);
}
#define mt7996_t2lm_active_disabled_links(...) (0)
#define mt7996_mac_sta_links(d,v,s) ((s)->valid_links)
#define mt7996_mac_sta_peer_mld(...) (0)
#define mt7996_mac_sta_links_ps_leave(...) ((void)0)
#define mt7996_sta_ttlm_active(...) (false)
#define mt7996_mac_sta_clear_connected(...) ((void)0)
#define mt7996_sta_scs_sync(...) ((void)0)

#define mt7996_mac_twt_teardown_flow(...) ((void)0)
#define mt7996_mcu_teardown_mld_sta(...) ((void)0)
#define mt7996_mac_sta_add(...) 0
#define mt7996_mac_sta_remove(...) ((void)0)
#define mt7996_mac_sta_add_links(d,v,s,add) ((void)(add),0)
#define mt7996_mac_sta_remove_links(d,v,s,rem,flush) ((void)(rem))
#define mt7996_set_active_links(v) ((void)0)
#define mt7996_mcu_add_sta(d,c,ls,l,m,s,b) ((void)(ls), (void)(c), (void)(l), add_sta((m),(s)))
#define mt7996_mcu_add_rate_ctrl(...) add_sta(&station.deflink,CONN_STATE_CONNECT)
static int add_sta(struct mt7996_sta_link *link, int state) {
    assert(device.mt76.mutex);
    if (state == CONN_STATE_CONNECT && (!link->wcid.sta || link->wcid.sta_disabled))
        return -EINVAL;
    if (state==CONN_STATE_PORT_SECURE) link->woe_mld_secure=!mcu_error;
    return mcu_error;
}
static void mt7996_zte_woe_sta_update(struct mt7996_dev *d, struct ieee80211_vif *v,
                                      struct ieee80211_sta *s, bool valid) {
    assert(!d->mt76.mutex && radio.locked);
    if (!valid) {
        withdrawn++;
        if (!refuse_delete) station.deflink.woe_vport = 0;
    } else if (allow && station.deflink.woe_ptk_ready) {
        assert(!s->mlo && !station.deflink.woe_vport);
        if (v->mld && is_valid_ether_addr(mock_setup_bssid) &&
            station.deflink.wcid.phy_idx < ARRAY_SIZE(mvif.woe_setup_bssid)) {
            mvif.woe_setup_bss[station.deflink.wcid.phy_idx] = mock_setup_bss;
            ether_addr_copy(mvif.woe_setup_bssid[station.deflink.wcid.phy_idx],
                            mock_setup_bssid);
        }
        station.deflink.woe_vport = 16;
        publishes++;
    }
}
static void wiphy_work_queue(struct wiphy *w, struct wiphy_work *work) {
    assert(w->locked && !device.mt76.mutex);
    work->pending=true;
}
static void wiphy_work_cancel(struct wiphy *w, struct wiphy_work *work) {
    assert(w->locked);
    work->pending=false;
}
static void ieee80211_iter_keys(struct ieee80211_hw *h, struct ieee80211_vif *v,
    void (*cb)(struct ieee80211_hw *, struct ieee80211_vif *, struct ieee80211_sta *,
               struct ieee80211_key_conf *, void *), void *data) {
    assert(h->wiphy->locked && !v);
    if (uploaded) cb(h, &vif, &sta, &key, data);
}
"""

SCENARIOS = r"""
static void drain(void) {
    if (device.woe_rekey_work.pending) {
        device.woe_rekey_work.pending = false;
        mt7996_woe_rekey_work(&radio, &device.woe_rekey_work);
    }
}
static int step(enum ieee80211_sta_state from, enum ieee80211_sta_state to) {
    return mt7996_sta_state(&hw, &vif, &sta, from, to);
}
static int command(enum set_key_cmd cmd) {
    int result = mt7996_set_key(&hw, cmd, &vif, &sta, &key);
    if (!result) uploaded = cmd == SET_KEY;
    return result;
}
static void reset_base(bool opt_in, bool mld) {
    device = (struct mt7996_dev){.mt76.active=true, .recovery.hw_init_done=true};
    mvif = (struct mt7996_vif){0};
    vif.mld = mld;
    memset(vif.addr, 0, sizeof(vif.addr));
    mock_setup_bss = 0;
    memset(mock_setup_bssid, 0, sizeof(mock_setup_bssid));
    station = (struct mt7996_sta){.vif=&mvif, .deflink.wcid.sta=1};
    key = (struct ieee80211_key_conf){0,-1,IEEE80211_KEY_FLAG_PAIRWISE,WLAN_CIPHER_SUITE_CCMP};
    link_up=true; uploaded=false; allow=opt_in; refuse_delete=false;
    sta.mlo=false; mcu_error=withdrawn=publishes=0;
}
static void reset(bool opt_in) {
    reset_base(opt_in, true);
    assert(!step(IEEE80211_STA_AUTH, IEEE80211_STA_ASSOC));
    assert(!command(SET_KEY));
    assert(!device.woe_rekey_work.pending && !publishes);
    assert(!step(IEEE80211_STA_ASSOC, IEEE80211_STA_AUTHORIZED));
    assert(publishes==(opt_in ? 1 : 0));
}
static void replace(void) {
    assert(!command(DISABLE_KEY));
    assert(!station.deflink.woe_vport && !station.deflink.woe_ptk_ready);
    assert(!command(SET_KEY));
    assert(!station.deflink.woe_vport);
}
int main(void) {
    reset(true);
    replace();
    assert(withdrawn==1 && publishes==1);
    drain();
    assert(publishes==2);
    assert(!step(IEEE80211_STA_AUTHORIZED, IEEE80211_STA_ASSOC));
    assert(!step(IEEE80211_STA_ASSOC, IEEE80211_STA_AUTH));
    assert(!station.deflink.wcid.sta && station.deflink.wcid.sta_disabled);
    assert(step(IEEE80211_STA_AUTH, IEEE80211_STA_ASSOC)==0);
    assert(!device.mt76.mutex);
    assert(station.deflink.wcid.sta && !station.deflink.wcid.sta_disabled);
    reset(true);
    assert(!command(SET_KEY)); /* direct replacement */
    assert(withdrawn==1 && device.woe_rekey_work.pending && publishes==1);
    drain();
    assert(publishes==2);
    replace(); drain();
    assert(publishes==3 && station.deflink.woe_vport==16);
    reset(false); allow=true;
    replace(); drain();
    assert(!publishes && !device.woe_rekey_work.pending);
    reset(true); assert(!command(DISABLE_KEY)); drain();
    assert(!station.deflink.woe_vport && !device.woe_rekey_work.pending);
    reset(true); refuse_delete=true;
    assert(!command(DISABLE_KEY));
    assert(command(SET_KEY)==-EBUSY && !device.woe_rekey_work.pending);
    assert(station.deflink.woe_vport==16 && !station.woe_rekey_allowed);
    reset(true); mcu_error=-EIO;
    assert(command(SET_KEY)==-EIO && !device.woe_rekey_work.pending);
    assert(!station.deflink.woe_ptk_ready && !station.deflink.woe_vport);
    reset(true); key.flags |= IEEE80211_KEY_FLAG_NO_AUTO_TX;
    replace(); drain();
    assert(!station.deflink.woe_ptk_ready && publishes==1);
    reset(true); key.keyidx=1;
    replace(); drain();
    assert(!station.deflink.woe_vport && publishes==1);
    reset(true); link_up=false;
    replace(); drain();
    assert(!station.deflink.woe_ptk_ready && publishes==1);
    for (int scenario=0; scenario<11; scenario++) {
        reset(true); replace();
        assert(device.woe_rekey_work.pending);
        switch (scenario) {
        case 0: assert(!step(IEEE80211_STA_AUTHORIZED, IEEE80211_STA_ASSOC)); break;
        case 1: assert(!command(DISABLE_KEY)); break;
        case 2: assert(!mt7996_mac_sta_change_links(&hw,&vif,&sta,BIT(1),BIT(0))); break;
        case 3: mvif.woe_link_gen++; break;
        case 4: uploaded=false; break;
        case 5: device.recovery.restart=true; break;
        case 6: sta.mlo=true; break;
        case 7: allow=false; break;
        case 8: device.mt76.active=false; break;
        case 9: mt7996_stop(&hw,false); assert(!device.woe_rekey_work.pending); break;
        case 10: station.deflink.wcid.hw_key_idx=1; break;
        }
        drain();
        assert(publishes==1 && !station.deflink.woe_vport);
    }

    /* Bug 3: in-place non-MLO SAE re-association where STA_AUTHORIZED
     * transitions BEFORE SET_KEY(PTK0):
     * DISABLE_KEY -> AUTHORIZED->ASSOC -> ASSOC->AUTH -> AUTH->ASSOC ->
     * ASSOC->AUTHORIZED (before SET_KEY) -> SET_KEY(PTK0) -> drain().
     */
    {
        static const u8 bssid_5g[6] = {0x02, 0xaa, 0xbb, 0xcc, 0xdd, 0x55};
        static const u8 bssid_2g[6] = {0x02, 0x11, 0x22, 0x33, 0x44, 0x24};
        static const u8 legacy_addr[6] = {0x02, 0x99, 0x88, 0x77, 0x66, 0x11};

        /* 1. Full in-place re-association sequence on MLD AP (cross-band 2G -> 5G):
         *    pre-seed stale 2G auth BSSID so AUTHORIZE must clear it via eth_zero_addr
         *    and mt7996_woe_rekey_iter must record the new 5G setup BSS/BSSID.
         */
        reset(true);
        station.woe_auth_bss = 2;
        ether_addr_copy(station.woe_auth_bssid, bssid_2g);
        station.deflink.wcid.phy_idx = 1;
        station.woe_rearm_tried = true;
        mock_setup_bss = 5;
        ether_addr_copy(mock_setup_bssid, bssid_5g);
        assert(!command(DISABLE_KEY));
        assert(!station.deflink.woe_vport && !station.deflink.woe_ptk_ready);
        assert(!step(IEEE80211_STA_AUTHORIZED, IEEE80211_STA_ASSOC));
        assert(!station.woe_rekey_allowed);
        assert(!step(IEEE80211_STA_ASSOC, IEEE80211_STA_AUTH));
        assert(!station.deflink.wcid.sta && station.deflink.wcid.sta_disabled);
        assert(!step(IEEE80211_STA_AUTH, IEEE80211_STA_ASSOC));
        assert(station.deflink.wcid.sta && !station.deflink.wcid.sta_disabled);
        assert(!step(IEEE80211_STA_ASSOC, IEEE80211_STA_AUTHORIZED));
        assert(publishes == 1 && !station.deflink.woe_vport);
        assert(!station.deflink.woe_ptk_ready && !station.woe_rearm_tried);
        assert(!is_valid_ether_addr(station.woe_auth_bssid));
        assert(station.woe_rekey_allowed && station.woe_link_gen == mvif.woe_link_gen);
        assert(!command(SET_KEY));
        assert(station.deflink.woe_ptk_ready && !station.deflink.wcid.hw_key_idx);
        assert(device.woe_rekey_work.pending && station.woe_rekey_allowed);
        drain();
        assert(publishes == 2 && station.deflink.woe_vport == 16);
        assert(station.woe_rekey_allowed);
        assert(station.woe_auth_bss == 5);
        assert(memcmp(station.woe_auth_bssid, bssid_5g, 6) == 0);
        /* Subsequent PTK0 rekey must keep working and preserve auth_bssid. */
        mock_setup_bss = 9;
        ether_addr_copy(mock_setup_bssid, bssid_2g);
        replace();
        drain();
        assert(publishes == 3 && station.deflink.woe_vport == 16);
        assert(station.woe_rekey_allowed);
        assert(station.woe_auth_bss == 5);
        assert(memcmp(station.woe_auth_bssid, bssid_5g, 6) == 0);

        /* 2. Fresh MLD non-MLO assoc with AUTHORIZE before SET_KEY(PTK0),
         *    and DISABLE_KEY between AUTHORIZE and SET_KEY.
         */
        reset_base(true, true);
        station.deflink.wcid.phy_idx = 1;
        mock_setup_bss = 4;
        ether_addr_copy(mock_setup_bssid, bssid_5g);
        assert(!step(IEEE80211_STA_AUTH, IEEE80211_STA_ASSOC));
        assert(!step(IEEE80211_STA_ASSOC, IEEE80211_STA_AUTHORIZED));
        assert(!publishes && station.woe_rekey_allowed);
        assert(!command(DISABLE_KEY));
        assert(station.woe_rekey_allowed);
        assert(!command(SET_KEY));
        assert(device.woe_rekey_work.pending);
        drain();
        assert(publishes == 1 && station.deflink.woe_vport == 16);
        assert(station.woe_auth_bss == 4);
        assert(memcmp(station.woe_auth_bssid, bssid_5g, 6) == 0);

        /* 3. Non-MLD AP fallback populates woe_auth_bss / woe_auth_bssid from vif. */
        reset_base(true, false);
        mvif.deflink.mt76.idx = 7;
        ether_addr_copy(vif.addr, legacy_addr);
        assert(!step(IEEE80211_STA_AUTH, IEEE80211_STA_ASSOC));
        assert(!step(IEEE80211_STA_ASSOC, IEEE80211_STA_AUTHORIZED));
        assert(!command(SET_KEY));
        drain();
        assert(publishes == 1 && station.deflink.woe_vport == 16);
        assert(station.woe_auth_bss == 7);
        assert(memcmp(station.woe_auth_bssid, legacy_addr, 6) == 0);

        /* 4. Non-opt-in STA with AUTHORIZE before SET_KEY is rejected once and disarmed. */
        reset_base(false, true);
        assert(!step(IEEE80211_STA_AUTH, IEEE80211_STA_ASSOC));
        assert(!step(IEEE80211_STA_ASSOC, IEEE80211_STA_AUTHORIZED));
        assert(!command(SET_KEY));
        assert(device.woe_rekey_work.pending);
        drain();
        assert(!publishes && !station.deflink.woe_vport && !station.woe_rekey_allowed);
        allow = true;
        replace();
        drain();
        assert(!publishes && !device.woe_rekey_work.pending);

        /* 5. Aborted re-assoc (AUTHORIZED->ASSOC before SET_KEY) disarms readmit. */
        reset_base(true, true);
        assert(!step(IEEE80211_STA_AUTH, IEEE80211_STA_ASSOC));
        assert(!step(IEEE80211_STA_ASSOC, IEEE80211_STA_AUTHORIZED));
        assert(station.woe_rekey_allowed);
        assert(!step(IEEE80211_STA_AUTHORIZED, IEEE80211_STA_ASSOC));
        assert(!station.woe_rekey_allowed);
        assert(!command(SET_KEY));
        assert(!device.woe_rekey_work.pending);
        drain();
        assert(!publishes && !station.deflink.woe_vport);

        /* 6. Link generation change before drain blocks stale deferred readmit. */
        reset_base(true, true);
        assert(!step(IEEE80211_STA_AUTH, IEEE80211_STA_ASSOC));
        assert(!step(IEEE80211_STA_ASSOC, IEEE80211_STA_AUTHORIZED));
        assert(!command(SET_KEY));
        assert(device.woe_rekey_work.pending);
        mvif.woe_link_gen++;
        drain();
        assert(!publishes && !station.deflink.woe_vport && !station.woe_rekey_allowed);
    }
    return 0;
}
"""


class ReassociationTests(unittest.TestCase):
    def test_live_key_enumeration(self):
        patch = next(PATCHES.glob("212-*")).read_text()
        self.assertIn("wiphy_work_init(&dev->woe_rekey_work", patch)
        self.assertIn("wiphy_work_cancel(hw->wiphy, &dev->woe_rekey_work)", patch)
        self.assertIn("ieee80211_iter_keys(mt76_hw(dev), NULL, mt7996_woe_rekey_iter", patch)
        self.assertIn("mvif->woe_link_gen++", patch)

    def test_non_mlo_reassoc_readmit_patch(self):
        patch = next(PATCHES.glob("289-*")).read_text()
        self.assertIn("!msta->deflink.woe_vport &&", patch)
        self.assertIn("!msta->deflink.woe_ptk_ready", patch)
        self.assertIn("eth_zero_addr(msta->woe_auth_bssid);", patch)
        self.assertIn("!is_valid_ether_addr(msta->woe_auth_bssid)", patch)
        self.assertIn("msta->woe_rekey_allowed = true;", patch)

    def test_reassoc_and_ptk0(self):
        src = (trees()[2] / "mt7996/main.c").read_text()
        names = ("mt7996_stop", "mt7996_vif_link_set_key", "mt7996_set_hw_key",
                 "mt7996_woe_rekey_iter", "mt7996_woe_rekey_work", "mt7996_cancel_mlo_retry",
                 "mt7996_mark_sw_crypto_locked", "mt7996_set_key",
                 "mt7996_mac_sta_change_links", "mt7996_mac_sta_links_event",
                 "mt7996_mac_sta_event", "mt7996_sta_state")
        code = STUBS + "".join(function(src, name) for name in names) + SCENARIOS
        with tempfile.TemporaryDirectory() as tmp:
            compile_run(Path(tmp), code)


if __name__ == "__main__":
    unittest.main()
