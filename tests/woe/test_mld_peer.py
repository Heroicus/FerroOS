# SPDX-License-Identifier: GPL-2.0-only
"""Exercise the submitted setup-link TLV, admission and revocation code.

The fixture supplies two synthetic radios and stubs only their MCU and
NPU I/O. It cannot verify hardware DMA, completion or over-the-air receipt.
"""
from pathlib import Path
import re
import subprocess
import tempfile
import unittest

if __package__:
    from .mt76_source import LINUX_ERRNO_SHIM, PATCHES, kcore_link_args, trees
else:
    from mt76_source import LINUX_ERRNO_SHIM, PATCHES, kcore_link_args, trees

DRIVER = (PATCHES.parent / "zte_woe.c").read_text()


def function(src, name):
    found = re.search(r"^(?:static )?(?:int|bool|void)\s+" + name + r"\(.*?^\}", src, re.M | re.S)
    if not found:
        raise AssertionError(f"Missing {name}")
    return found.group() + "\n"


def compile_run(work, code, kcore_pkg=None):
    binary = work / "mld"
    cflags, ldflags = kcore_link_args(kcore_pkg) if kcore_pkg else ([], [])
    cmd = ["cc", "-std=c11", "-Wall", "-Wextra", "-Werror",
           "-Wno-unused-parameter", "-Wno-unused-function",
           *cflags, "-x", "c", "-"]
    if ldflags:
        cmd.extend(["-x", "none", *ldflags])
    cmd.extend(["-o", str(binary)])
    subprocess.run(cmd, input=code, text=True, check=True)
    subprocess.run([binary], check=True)


DEFS = r"""
#include <assert.h>
#include <errno.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <stddef.h>
#include "ferro_wifi_kcore.h"
""" + LINUX_ERRNO_SHIM + r"""
typedef uint8_t u8;
typedef uint16_t u16;
typedef int16_t s16;
typedef uint32_t u32;
typedef uint64_t u64;
typedef uint16_t __le16;
typedef uint32_t __le32;
#define ETH_ALEN 6
#define BIT(x) (1UL << (x))
#define IEEE80211_MLD_MAX_NUM_LINKS 15
#define IEEE80211_LINK_UNSPECIFIED 15
#define IEEE80211_EML_CAP_EMLSR_SUPP 1
#define IEEE80211_EML_CAP_EMLMR_SUPPORT 2
#define IEEE80211_KEY_FLAG_PAIRWISE 1
#define IEEE80211_KEY_FLAG_NO_AUTO_TX 2
#define IEEE80211_OFFLOAD_ENCAP_ENABLED 1
#define MT7996_ZTE_WOE_WTBL_MAX FWK_WTBL_MAX
#define MT7996_PS_BASE FWK_PS_VPORT_BASE
#define MT7996_PS_END FWK_PS_VPORT_END
enum { MT_WCID_FLAG_4ADDR, MT_WCID_FLAG_SW_CRYPTO, MT_WCID_FLAG_PS, MT_WCID_FLAG_PS_HOLD };
static inline bool test_bit(int nr, const unsigned long *addr) {
    return (*addr & (1UL << nr)) != 0;
}
#define READ_ONCE(x) (x)
#define WRITE_ONCE(x,y) ((x)=(y))
#define smp_wmb() ((void)0)
#define smp_load_acquire(p) (*(p))
#define smp_store_release(p, v) do { *(p) = (v); } while (0)
#define ether_addr_equal(a,b) (!memcmp(a,b,6))
#define ether_addr_copy(a,b) memcpy(a,b,6)
#define eth_zero_addr(a) memset(a,0,6)
#define is_valid_ether_addr(a) (!((a)[0]&1) && memcmp(a,"\0\0\0\0\0\0",6))
#define container_of(ptr, type, member) ((type *)((char *)(ptr) - offsetof(type, member)))
#define module_param(...)
#define module_param_string(...)
#define MODULE_PARM_DESC(...)
#define MODULE_INFO(...)
#define hweight16(x) __builtin_popcount((unsigned short)(x))
#define mutex_lock(m) do { assert(!*(m)); *(m)=1; } while (0)
#define mutex_unlock(m) do { assert(*(m)); *(m)=0; } while (0)
#define spin_lock_irqsave(l, f) do { (void)(l); (f)=1; } while (0)
#define spin_unlock_irqrestore(l, f) do { (void)(l); (void)(f); } while (0)
#define mt7996_sta_link(m, i) ((m)->link[i])
#define mt7996_sta_link_protected(d,s,i) ((s)->link[i])
#define mt7996_vif_link(d,v,i) ((v)->links[i])
#define link_sta_dereference_protected(s,i) ((s)->link[i])
#define link_conf_dereference_protected(v,i) ((v)->cfg[i])
#define rcu_access_pointer(x) (x)
#define rcu_read_lock() ((void)0)
#define rcu_read_unlock() ((void)0)
#define rcu_dereference(x) (x)
#define mt76_wcid_ptr(d, i) ((d)->mt76.wcid[i])
#define mt76_wcid_primary(w) (w)
#define mt76_vif_link_phy(l) ((l)->phy)
#define mt76_zte_woe_active(m) (!!(m)->woe)
#define NL80211_IFTYPE_AP 1
#define NL80211_IFTYPE_AP_VLAN 2
#define NL80211_BAND_2GHZ 0
#define NL80211_BAND_5GHZ 1
#define ieee80211_vif_is_mld(v) ((v)->mld)
#define is_mt7990(d) ((d)->mt7993)
#define dev_info_ratelimited(...) ((void)0)
#define dev_warn_ratelimited(...) ((void)0)
#define mt7996_woe_ps_owner(c,l,m,p,b) assert((l)->woe_vport==(p))
#define mt7996_zte_woe_add_ta_aliases(c,s) ((void)0)
#define mt7996_zte_woe_del_ta_aliases(c,m) ((void)0)
#define queue_work(...) ((void)0)
#define zte_wifi_get_vport(...) (-1)
struct net_device { int unused; };
struct mt76_phy { int band_idx; };
struct channel { int band; };
struct chandef { struct channel *chan; };
struct context { struct chandef def; };
struct mt76_wcid { bool sta, link_valid, sta_disabled, offchannel;
    u16 idx; u8 link_id, phy_idx, hw_key_idx, hw_key_idx2; int tx_info; unsigned long flags; };
struct mt7996_sta_link {
    struct mt7996_sta *sta;
    struct mt76_wcid wcid;
    bool woe_ptk_ready, woe_mld_secure, woe_ps_sleep;
    u8 woe_vport, woe_ps_span, woe_rx_pm;
    int ack_signal;
    struct { u32 flowid_mask, btwt_mask; } twt;
};
struct mt7996_vif_link {
    struct { struct mt76_phy *phy; struct context *ctx; int idx, band_idx, cipher;
             bool offchannel; struct mt76_wcid *wcid; } mt76; struct mt7996_sta_link msta_link;
};
struct mt7996_vif {
    struct mt7996_vif_link deflink;
    unsigned woe_link_gen, woe_beacon_gen, quiet_links, attlm_stop_links, attlm_hold_links;
    u8 woe_setup_bss[2], woe_setup_bssid[2][6];
};
struct mt7996_sta {
    struct mt7996_sta_link deflink, *link[15];
    u8 deflink_id, seclink_id, woe_setup_id, woe_direct_id, woe_direct_band;
    u16 woe_setup_wcid, woe_direct_wcid, fw_mld_idx, peer_mld_links, tx_released_links, woe_t2lm_disabled_links;
    u8 fw_mld_link_id, fw_sec_link_id;
    unsigned woe_link_gen;
    unsigned long wcid_flags;
    struct mt7996_vif *vif;
    struct { bool valid; } neg_ttlm;
    bool woe_mlo_pending, woe_rekey_allowed, woe_authorized, woe_t2lm_suspended;
};
struct ieee80211_bss_conf { int link_id; bool csa_active, enable_beacon;
    u8 addr[6], *bssid; struct { struct chandef oper; } chanreq;
    struct ieee80211_vif *vif; };
struct ieee80211_vif {
    void *drv_priv; u8 addr[6]; unsigned active_links, valid_links, offload_flags; bool mld; int type;
    struct ieee80211_bss_conf bss_conf, *cfg[15], *link_conf[15]; struct mt7996_vif_link *links[15];
};
struct ieee80211_link_sta {
    struct ieee80211_sta *sta; int link_id; u8 addr[6];
    struct { bool has_he; } he_cap; struct { bool has_eht; } eht_cap;
};
struct ieee80211_sta {
    void *drv_priv; u8 addr[6]; unsigned valid_links, eml_cap; bool mlo, wme;
    struct ieee80211_link_sta deflink, *link[15];
};
struct mt7996_woe_ps_peer_glue { u64 rx_pm_ts_us[2], mcu_ps_ts_us[2]; u8 latched_start_fenced; };
struct mt7996_zte_woe_ctx {
    struct ferro_wifi_ctx *kcore;
    bool active, ser_in_progress;
    int mlo_tx_lock, ba_lock, wtbl_poll_lock;
    struct { bool enabled; } bands[2];
    struct { int lock; struct mt7996_woe_ps_peer_glue peers[FWK_MAX_PEERS]; } ps;
};
struct wiphy_work { bool pending; };
struct mt76_dev { int mutex; bool mt7993; struct mt76_wcid *wcid[1024];
                  struct mt7996_zte_woe_ctx *woe; };
struct mt7996_dev {
    struct mt76_dev mt76;
    struct { bool hw_init_done, hw_full_reset, restart; } recovery;
    struct wiphy_work woe_rekey_work;
};
static struct mt7996_dev device;
static struct mt7996_zte_woe_ctx engine;
static u8 *kcore_buf;
static size_t kcore_sz;
static struct mt7996_vif ap;
static struct mt7996_sta owner;
static struct mt7996_sta_link secondary;
static struct ieee80211_link_sta partner;
static struct ieee80211_vif iface;
static struct ieee80211_sta client;
static struct net_device host;
static struct mt7996_vif_link vlinks[2];
static struct ieee80211_bss_conf bss[2];
static struct mt76_phy phy[2];
static struct context ctxt[2];
static struct channel channel[2];
static int adds, checks, withdrawals, unpins;
static bool reset_race, deny, fail_retire, stale_retire;
static bool zte_mlo_ps_bypass = true;
#define mt7996_woe_vif_ndev(v) (&host)
static int mac_pton(const char *s, u8 *a) {
    if (strcmp(s,"02:00:00:00:00:03")) return 0;
    memcpy(a,(u8[]){2,0,0,0,0,3},6); return 1;
}
static int zte_wifi_mld5_add(struct net_device *dev, const u8 *addr, u8 idx,
                             u16 wcid, const u8 *mac, bool direct) {
    u16 expect_wcid = (client.mlo && owner.deflink.wcid.phy_idx == 0) ? 98 : 99;
    assert(!device.mt76.mutex && dev==&host && wcid==expect_wcid && idx==44);
    assert(ether_addr_equal(addr,bss[1].addr) && ether_addr_equal(mac,client.addr));
    checks++;
    if (deny) return -EBUSY;
    if (direct) adds++;
    if (reset_race) engine.ser_in_progress=true;
    return 19;
}
static int zte_wifi_mld_add_ps(struct net_device *dev, const u8 *addr, u8 idx,
                               u16 wcid, const u8 *mac, bool direct, u8 band, bool start_ps) {
    assert(client.mlo && start_ps==!zte_mlo_ps_bypass);
    if (!band) {
        assert(!device.mt76.mutex && dev==&host && wcid==99 && idx==43);
        assert(ether_addr_equal(addr,bss[0].addr) && ether_addr_equal(mac,client.addr));
        checks++;
        if (deny) return -EBUSY;
        if (direct) adds++;
        return 18;
    }
    return zte_wifi_mld5_add(dev,addr,idx,wcid,mac,direct);
}
static int zte_wifi_mld_add(struct net_device *dev, const u8 *addr, u8 idx,
                            u16 wcid, const u8 *mac, bool direct, u8 band) {
    assert(!device.mt76.mutex && dev==&host && wcid==99 && idx==43 && !band);
    assert(ether_addr_equal(addr,bss[0].addr) && ether_addr_equal(mac,client.addr));
    checks++;
    if (deny) return -EBUSY;
    if (direct) adds++;
    return 18;
}
static void zte_wifi_mld5_remove(struct net_device *d, const u8 *addr, u8 idx) {
    assert(d==&host && (idx==43 || idx==44) && ether_addr_equal(addr,bss[idx-43].addr));
    unpins++;
}
static int zte_wltbl_sta_update(u16 wcid, int port, const u8 *mac, bool valid) {
    u16 expect_wcid = owner.woe_direct_wcid ? owner.woe_direct_wcid : 99;
    int expect_port = 18 + (owner.woe_direct_wcid ? owner.woe_direct_band : owner.deflink.wcid.phy_idx);
    assert(!valid && wcid==expect_wcid && port==expect_port &&
           ether_addr_equal(mac,client.addr));
    withdrawals++;
    if (stale_retire) return -ESTALE;
    return fail_retire ? -EIO : 0;
}
"""

PARAMS = DRIVER[DRIVER.index("static char zte_mld5_peer[18];"):
                DRIVER.index("#define MT7996_ZTE_WOE_CPU_TXD_MAX_LEN")]
GATE = (
    PARAMS + "\n"
    + function(DRIVER, "mt7996_mld5_target")
    + function(DRIVER, "mt7996_woe_fill_link_snap")
    + function(DRIVER, "mt7996_woe_fill_sta_snap_rcu")
    + function(DRIVER, "mt7996_mld5_vport")
    + function(DRIVER, "mt7996_zte_woe_sta_update")
)

FIXTURE = r"""
static void sync_kcore_cfg(void) {
    struct fwk_config cfg;
    ferro_wifi_config_default(&cfg);
    cfg.flags = FWK_CFG_PROACTIVE_PS_HOLD;
    if (zte_mld2) cfg.flags |= FWK_CFG_ALLOW_2G_SETUP;
    if (zte_mld5_direct) cfg.flags |= FWK_CFG_MLD_DIRECT;
    if (zte_mld5_mlo) cfg.flags |= FWK_CFG_MLO_ENABLED;
    if (zte_mlo_ps_bypass) cfg.flags |= FWK_CFG_MLO_PS_BYPASS;
    ferro_wifi_ctx_update_config(engine.kcore, &cfg);
}

/* Logical ID 3 is 5 GHz. ID 0 is its lower-numbered 2.4 GHz partner. */
static void setup(bool mlo) {
    const unsigned mask=BIT(3) | (mlo ? BIT(0) : 0);
    struct fwk_config cfg;
    if (!kcore_buf) {
        kcore_sz = ferro_wifi_ctx_size();
        kcore_buf = calloc(1, kcore_sz);
        assert(kcore_buf != NULL);
    }
    memset(kcore_buf, 0, kcore_sz);
    ferro_wifi_config_default(&cfg);
    assert(ferro_wifi_ctx_init(kcore_buf, kcore_sz, &cfg) == 0);
    device=(struct mt7996_dev){.mt76={.woe=&engine,.mt7993=true},.recovery.hw_init_done=true};
    engine=(struct mt7996_zte_woe_ctx){.kcore=(struct ferro_wifi_ctx *)kcore_buf,.active=true,.bands={{true},{true}}};
    ap=(struct mt7996_vif){0};
    iface=(struct ieee80211_vif){.drv_priv=&ap,.addr={2,0,0,0,0,4},
        .mld=true,.type=NL80211_IFTYPE_AP,.valid_links=9,.active_links=9,
        .offload_flags=IEEE80211_OFFLOAD_ENCAP_ENABLED};
    owner=(struct mt7996_sta){.deflink_id=3,.seclink_id=0,.woe_setup_id=3,
        .woe_setup_wcid=99,.fw_mld_idx=99,.fw_mld_link_id=3,.peer_mld_links=mask,.woe_mlo_pending=mlo,.woe_authorized=mlo,.vif=&ap};
    client=(struct ieee80211_sta){.drv_priv=&owner,.mlo=mlo,.wme=true,
        .valid_links=mask,.addr={2,0,0,0,0,3}};
    for (int n=0;n<2;n++) {
        int id=n ? 3 : 0;
        struct mt7996_sta_link *l=n ? &owner.deflink : &secondary;
        struct ieee80211_link_sta *p=n ? &client.deflink : &partner;
        *p=(struct ieee80211_link_sta){.sta=&client,.link_id=id,.addr={2,0,0,0,0,5+n},
            .he_cap.has_he=true,.eht_cap.has_eht=true};
        if (!mlo && n) ether_addr_copy(p->addr,client.addr);
        *l=(struct mt7996_sta_link){.sta=&owner,.woe_mld_secure=true,.woe_ptk_ready=true,
            .wcid={.idx=98+n,.link_valid=true,.link_id=id,.phy_idx=n,.sta=true}};
        device.mt76.wcid[98+n]=&l->wcid;
        phy[n].band_idx=n;
        channel[n].band=n;
        ctxt[n].def.chan=&channel[n];
        vlinks[n]=(struct mt7996_vif_link){.mt76={.phy=&phy[n],.ctx=&ctxt[n],.idx=43+n,.band_idx=n}};
        bss[n]=(struct ieee80211_bss_conf){.vif=&iface,.link_id=id,.enable_beacon=true,
            .addr={2,0,0,0,0,9+n},.chanreq.oper.chan=&channel[n]};
        bss[n].bssid=bss[n].addr;
        iface.cfg[id]=&bss[n]; iface.link_conf[id]=&bss[n]; iface.links[id]=&vlinks[n];
        if (n || mlo) {client.link[id]=p; owner.link[id]=l;}
    }
    zte_mld5_direct=zte_mld5_all=zte_mld5_mlo=true;
    zte_mld2=false;
    zte_mld5_peer[0]=0;
    checks=adds=withdrawals=unpins=0;
    deny=reset_race=fail_retire=stale_retire=false;
}
/* Keep logical setup ID 3 while exchanging the two actual radios. */
static void low_band(void) {
    owner.deflink.wcid.phy_idx=0; secondary.wcid.phy_idx=1;
    bss[0].link_id=3; bss[1].link_id=0;
    iface.cfg[3]=&bss[0]; iface.cfg[0]=&bss[1];
    iface.link_conf[3]=&bss[0]; iface.link_conf[0]=&bss[1];
    iface.links[3]=&vlinks[0]; iface.links[0]=&vlinks[1];
}
static void publish(void) {
    sync_kcore_cfg();
    mt7996_zte_woe_sta_update(&device,&iface,&client,true);
    assert(!device.mt76.mutex);
}
#define REJECT(change) do { setup(true); change; publish(); \
    assert(!checks && !owner.deflink.woe_vport); } while (0)
static void gate_tests(void) {
    assert(!zte_mld5_peer[0]);
#ifdef G100_MLD_WOE_DIRECT
    assert(zte_mld5_direct && zte_mld5_all && zte_mld5_mlo && zte_mld2);
#else
    assert(!zte_mld5_direct && !zte_mld5_all && !zte_mld5_mlo && !zte_mld2);
#endif
    setup(true); deny=true;
    sync_kcore_cfg();
    assert(mt7996_zte_woe_sta_update(&device,&iface,&client,true)==-EBUSY);
    assert(!owner.deflink.woe_vport && !adds && checks==1);
    setup(true); publish(); assert(adds==1 && owner.deflink.woe_vport==19);
    assert(engine.ps.peers[owner.deflink.woe_vport - MT7996_PS_BASE].latched_start_fenced == 1U);
    assert(ether_addr_equal(ap.woe_setup_bssid[1],bss[1].addr));
    mt7996_zte_woe_sta_update(&device,&iface,&client,false);
    assert(withdrawals==1 && !owner.deflink.woe_vport);
    setup(false); zte_mld5_mlo=false; publish(); assert(adds==1);
    /* A non-HE WMM STA still has exactly one confirmed WCID. Link ID 3
     * is deliberately not the band index. Never relax MLO or PTK gates. */
    setup(false); low_band(); zte_mld2=true;
    client.deflink.he_cap.has_he=client.deflink.eht_cap.has_eht=false;
    client.wme=false; publish(); assert(!checks);
    client.wme=true; owner.deflink.woe_ptk_ready=false; publish(); assert(!checks);
    owner.deflink.woe_ptk_ready=true; client.valid_links |= BIT(0); publish(); assert(!checks);
    client.valid_links=BIT(3); vlinks[0].mt76.band_idx=1; publish(); assert(!checks);
    vlinks[0].mt76.band_idx=0; publish(); assert(adds==1 && owner.deflink.woe_vport==18);
    mt7996_zte_woe_sta_update(&device,&iface,&client,false);
    assert(withdrawals==1 && !owner.deflink.woe_vport);
    setup(false); client.deflink.he_cap.has_he=client.deflink.eht_cap.has_eht=false;
    publish(); assert(adds==1 && owner.deflink.woe_vport==19);
    REJECT(client.deflink.he_cap.has_he=false);
    /* With zte_mld2 enabled, single-link / non-MLO 2.4G binds WOE0 (vport 18),
     * while dual-link 2.4G-setup MLO prefers verified 5 GHz sec WOE1 (vport 19,
     * wcid 98, bss 44) while keeping deflink as vport host & PEER_MLD anchor! */
    setup(false); low_band(); publish(); assert(!checks);
    zte_mld2=true; publish(); assert(adds==1 && owner.deflink.woe_vport==18);
    assert(owner.woe_direct_wcid==99 && owner.woe_direct_band==0);
    assert(ether_addr_equal(ap.woe_setup_bssid[0],bss[0].addr));
    mt7996_zte_woe_sta_update(&device,&iface,&client,false);
    assert(withdrawals==1 && !owner.deflink.woe_vport && !owner.woe_direct_wcid);
    setup(true); low_band(); publish(); assert(!checks);
    zte_mld2=true; publish();
    assert(checks==1 && adds==1 && owner.deflink.woe_vport==19);
    assert(!secondary.woe_vport && owner.woe_setup_id==3 && owner.woe_setup_wcid==99);
    assert(owner.woe_direct_id==0 && owner.woe_direct_wcid==98 && owner.woe_direct_band==1);
    assert(ether_addr_equal(ap.woe_setup_bssid[1],bss[1].addr));
    mt7996_zte_woe_sta_update(&device,&iface,&client,false);
    assert(withdrawals==1 && !owner.deflink.woe_vport && !owner.woe_direct_wcid);
    setup(true); low_band(); zte_mld2=true;
    ether_addr_copy(iface.addr,bss[0].addr); publish();
    assert(adds==1 && owner.deflink.woe_vport==19 && owner.woe_direct_wcid==98);
    mt7996_zte_woe_sta_update(&device,&iface,&client,false);
    assert(withdrawals==1 && !owner.deflink.woe_vport);
    /* Round-1 P1-1: when 5 GHz partner is transiently in CSA or offchannel,
     * reject with -EAGAIN instead of pinning onto 2.4G WOE0; once 5 GHz clears,
     * admit straight onto 5 GHz WOE1 (vport 19, wcid 98)! */
    setup(true); low_band(); zte_mld2=true; secondary.wcid.offchannel=true;
    sync_kcore_cfg();
    assert(mt7996_zte_woe_sta_update(&device,&iface,&client,true)==-EAGAIN);
    assert(!checks && !owner.deflink.woe_vport && !owner.woe_direct_wcid);
    secondary.wcid.offchannel=false; publish();
    assert(checks==1 && adds==1 && owner.deflink.woe_vport==19);
    assert(owner.woe_direct_id==0 && owner.woe_direct_wcid==98 && owner.woe_direct_band==1);
    /* Round-1 P1-2: -ESTALE withdrawal MUST clear woe_direct_{id,band,wcid}! */
    stale_retire=true;
    assert(mt7996_zte_woe_sta_update(&device,&iface,&client,false)==0);
    assert(withdrawals==1 && !owner.deflink.woe_vport);
    assert(owner.woe_direct_id==FWK_LINK_UNSPECIFIED && !owner.woe_direct_band && !owner.woe_direct_wcid);
    stale_retire=false;
    /* 5 GHz CSA active -> -EAGAIN; once CSA ends -> straight onto 5G WOE1. */
    setup(true); low_band(); zte_mld2=true; bss[1].csa_active=true;
    sync_kcore_cfg();
    assert(mt7996_zte_woe_sta_update(&device,&iface,&client,true)==-EAGAIN);
    assert(!checks && !owner.deflink.woe_vport && !owner.woe_direct_wcid);
    bss[1].csa_active=false; publish();
    assert(checks==1 && adds==1 && owner.deflink.woe_vport==19 && owner.woe_direct_wcid==98);
    mt7996_zte_woe_sta_update(&device,&iface,&client,false);
    assert(withdrawals==1 && !owner.deflink.woe_vport && !owner.woe_direct_wcid);
    /* True single-link 2.4G MLO (no 5G partner) still admits onto 2.4G WOE0 (vport 18)! */
    setup(true); low_band(); zte_mld2=true;
    client.valid_links=BIT(3); owner.seclink_id=3; client.link[0]=NULL; owner.link[0]=NULL;
    publish();
    assert(checks==1 && adds==1 && owner.deflink.woe_vport==18);
    assert(owner.woe_direct_id==3 && owner.woe_direct_wcid==99 && owner.woe_direct_band==0);
    mt7996_zte_woe_sta_update(&device,&iface,&client,false);
    assert(withdrawals==1 && !owner.deflink.woe_vport && !owner.woe_direct_wcid);
    REJECT(low_band(); zte_mld2=true; owner.woe_authorized=false);
    REJECT(low_band(); zte_mld2=true; vlinks[0].mt76.ctx=NULL);
    REJECT(low_band(); zte_mld2=true; vlinks[1].mt76.ctx=NULL);
    REJECT(low_band(); zte_mld2=true; vlinks[0].mt76.idx=44);
    REJECT(low_band(); zte_mld2=true; ether_addr_copy(bss[0].addr,bss[1].addr));
    REJECT(low_band(); zte_mld2=true; secondary.woe_ptk_ready=false);
    REJECT(low_band(); zte_mld2=true; secondary.woe_mld_secure=false);
    REJECT(low_band(); zte_mld2=true; secondary.wcid.offchannel=true);
    REJECT(low_band(); zte_mld2=true; owner.woe_link_gen++);
    REJECT(low_band(); zte_mld2=true; bss[1].csa_active=true);
    REJECT(low_band(); zte_mld2=true; device.mt76.wcid[98]=NULL);
    REJECT(low_band(); zte_mld2=true; ap.woe_setup_bssid[1][0]=2);
    setup(false); low_band(); zte_mld2=true; owner.deflink.wcid.hw_key_idx=1; publish();
    assert(!checks);
    setup(true); zte_mld5_all=false; zte_mld5_direct=false;
    strcpy(zte_mld5_peer,"02:00:00:00:00:03");
    sync_kcore_cfg();
    assert(mt7996_zte_woe_sta_update(&device,&iface,&client,true)==-EAGAIN);
    assert(!checks && !adds && !owner.deflink.woe_vport);
    zte_mld5_direct=true; publish(); assert(adds==1);
    REJECT(zte_mld5_mlo=false);
    REJECT(zte_mld5_direct=false);
    REJECT(zte_mld5_all=false);
    REJECT(strcpy(zte_mld5_peer,"02:00:00:00:00:03"));
    REJECT(owner.woe_setup_id=0);
    REJECT(owner.deflink_id=0);
    REJECT(owner.woe_setup_wcid=98);
    REJECT(owner.fw_mld_idx=98);
    REJECT(owner.fw_mld_link_id=0);
    REJECT(owner.fw_sec_link_id=3);
    REJECT(owner.peer_mld_links=0);
    REJECT(owner.peer_mld_links=BIT(3));
    REJECT(owner.seclink_id=3);
    REJECT(owner.seclink_id=15);
    REJECT(owner.woe_mlo_pending=false);
    REJECT(owner.woe_link_gen++);
    REJECT(owner.deflink.woe_mld_secure=false);
    REJECT(secondary.woe_mld_secure=false);
    REJECT(secondary.woe_ptk_ready=false);
    REJECT(owner.deflink.woe_ptk_ready=false);
    REJECT(secondary.wcid.hw_key_idx=1);
    REJECT(owner.deflink.wcid.hw_key_idx=1);
    REJECT(secondary.wcid.idx=99);
    REJECT(device.mt76.wcid[99]=NULL);
    REJECT(device.mt76.wcid[98]=NULL);
    REJECT(secondary.wcid.sta_disabled=true);
    REJECT(client.link[3]=&partner);
    REJECT(client.valid_links=BIT(3));
    /* A verified single-link 5 GHz MLD client (no partner link, e.g. Wi-Fi 7
     * tablet on link1 only; upstream mt7996 sets seclink_id == deflink_id)
     * must admit into hardware WOE direct offload. */
    for (u8 sec = 0; sec < 2; sec++) {
        setup(true);
        client.valid_links=owner.peer_mld_links=BIT(3); owner.fw_sec_link_id=3;
        owner.seclink_id=sec ? 3 : IEEE80211_LINK_UNSPECIFIED;
        client.link[0]=NULL; owner.link[0]=NULL;
        publish();
        assert(adds==1 && owner.deflink.woe_vport==19);
        mt7996_zte_woe_sta_update(&device,&iface,&client,false);
        assert(withdrawals==1 && !owner.deflink.woe_vport);
    }
    /* Static eMLSR/eMLMR capability bits in ML IE do not activate eMLSR;
     * dual-link MLO peers advertising them must still admit into HW WOE. */
    setup(true);
    client.eml_cap=IEEE80211_EML_CAP_EMLSR_SUPP | IEEE80211_EML_CAP_EMLMR_SUPPORT;
    publish();
    assert(adds==1 && owner.deflink.woe_vport==19);
    mt7996_zte_woe_sta_update(&device,&iface,&client,false);
    assert(withdrawals==1 && !owner.deflink.woe_vport);
    REJECT(iface.active_links=BIT(3));
    REJECT(bss[0].csa_active=true);
    REJECT(bss[1].enable_beacon=false);
    REJECT(phy[1].band_idx=0);
    REJECT(low_band(); zte_mld2=true; channel[0].band=NL80211_BAND_5GHZ);
    REJECT(low_band(); zte_mld2=true; secondary.wcid.phy_idx=0);
    REJECT(low_band(); zte_mld2=true; client.valid_links=BIT(3); owner.seclink_id=3; client.link[0]=NULL; owner.link[0]=NULL; ap.woe_setup_bssid[0][0]=2);
    REJECT(engine.ser_in_progress=true);
    REJECT(device.recovery.hw_full_reset=true);
    setup(true); deny=true; publish(); assert(checks==1 && !adds && !owner.deflink.woe_vport);
    setup(true); reset_race=true; publish();
    assert(adds==1 && withdrawals==1 && !owner.deflink.woe_vport);
    setup(true); reset_race=true; fail_retire=true; publish();
    assert(withdrawals==1 && owner.deflink.woe_vport==19 && device.recovery.restart);
}
"""

MCU = r"""
#define __packed __attribute__((packed))
#define le16_to_cpu(x) (x)
#define le32_to_cpu(x) (x)
#define MCU_UNI_CMD_EVENT 2
#define MCU_UNI_CMD_UNSOLICITED_EVENT 4
#define MCU_UNI_EVENT_RESULT 1
#define MCU_UNI_CMD_STA_REC_UPDATE 3
#define MCU_WMWA_UNI_CMD(c) MCU_UNI_CMD_##c
#define mt76_mcu_skb_send_msg(d,s,c,w) (0)
#define dev_kfree_skb(s) ((void)0)
#define skb_headroom(s) ((s)->headroom)
#define skb_headlen(s) ((s)->len)
static int reply_mode;
struct sk_buff { u8 *data; unsigned headroom, len; };
"""

ACK = r"""
static int mt76_mcu_skb_send_and_get_msg(struct mt76_dev *d, struct sk_buff *skb,
                                         int cmd, bool wait, struct sk_buff **out) {
    static struct { struct mt7996_mcu_rxd rxd; struct mt7996_mcu_uni_event event; } response;
    static struct sk_buff reply;
    assert(d->mutex && wait && out);
    response.rxd=(struct mt7996_mcu_rxd){.eid=1,.seq=4,.option=MCU_UNI_CMD_EVENT};
    response.event=(struct mt7996_mcu_uni_event){.cid=3,.status=0};
    reply.data=(u8 *)&response.event;
    reply.headroom=sizeof(response.rxd);
    reply.len=sizeof(response.event);
    *out=&reply;
    switch (reply_mode) {
    case 1: response.rxd.eid=2; break;
    case 2: response.rxd.seq=0; break;
    case 3: response.rxd.option=0; break;
    case 4: response.rxd.option|=MCU_UNI_CMD_UNSOLICITED_EVENT; break;
    case 5: response.event.cid=4; break;
    case 6: response.event.status=1; break;
    case 7: reply.len--; break;
    case 8: reply.headroom--; break;
    case 9: *out=NULL; break;
    case 10: *out=NULL; return -ETIMEDOUT;
    }
    return 0;
}
"""

class MldPeerTests(unittest.TestCase):
    def test_txpower_uses_requested_link_not_first_radio(self):
        src = (trees()[2] / "mt7996/main.c").read_text()
        getter = function(src, "mt7996_get_txpower")
        self.assertIn("rcu_dereference(mvif->mt76.link[link_id])", getter)
        self.assertLess(getter.index("mt7996_vif_link_phy("), getter.index("wdev->radio_mask"))
        self.assertIn("&mvif->deflink.mt76", getter)

    def test_two_link_gate(self):
        with tempfile.TemporaryDirectory() as tmp:
            code = DEFS + GATE + FIXTURE + "int main(void) { gate_tests(); free(kcore_buf); return 0; }"
            compile_run(Path(tmp), code, kcore_pkg="ferro-wifi-kcore")
            compile_run(Path(tmp), "#define G100_MLD_WOE_DIRECT\n" + code, kcore_pkg="ferro-wifi-kcore")

    def test_setup_command_and_lifecycle(self):
        tree = trees()[2] / "mt7996"
        main = (tree / "main.c").read_text()
        mcu = (tree / "mcu.c").read_text()
        header = (tree / "mcu.h").read_text()
        peer = function(mcu, "mt7996_mcu_set_peer_mld")
        self.assertLess(peer.index("MCU_WMWA_UNI_CMD(PEER_MLD)"), peer.index("if (!ret)"))
        self.assertIn("msta->fw_mld_idx = fw_mld_idx;", peer)
        self.assertIn("msta->woe_setup_wcid = msta->fw_mld_idx;", main)
        self.assertIn("WRITE_ONCE(msta_link->woe_mld_secure, confirmed)", mcu)
        self.assertNotIn("mt7996_mcu_peer_mld_info_set", main + mcu)
        parts = [DEFS.split("static struct mt7996_dev device;")[0], MCU]
        for name in ("mt7996_mcu_rxd", "mt7996_mcu_uni_event"):
            parts.append(re.search(r"^struct " + name + r" \{.*?^\}(?: __packed)?;",
                                   header, re.M | re.S)[0])
        parts += [ACK, function(mcu, "mt7996_woe_sta_confirmed"),
                  function(mcu, "mt7996_woe_send_sta"), r"""
int main(void) {
    struct mt76_dev dev = {.mutex=1};
    for (reply_mode=0; reply_mode<=10; reply_mode++) {
        bool ok = true;
        int err = mt7996_woe_send_sta(&dev,NULL,3,&ok);
        assert(err == (reply_mode == 10 ? -ETIMEDOUT : 0));
        assert(ok == (reply_mode == 0));
    }
    return 0;
}
"""]
        with tempfile.TemporaryDirectory() as tmp:
            compile_run(Path(tmp), "\n".join(parts))


if __name__ == "__main__":
    unittest.main()
