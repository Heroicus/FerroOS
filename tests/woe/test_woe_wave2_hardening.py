# SPDX-License-Identifier: GPL-2.0-only
"""Wave-2 hardening, WTBL throttle, VHT A-MSDU cap, and WOE security/topology gate tests."""
from pathlib import Path
import tempfile
import unittest

if __package__:
    from .mt76_source import LINUX_ERRNO_SHIM, MT76, PATCHES, compile_run, function, trees
else:
    from mt76_source import LINUX_ERRNO_SHIM, MT76, PATCHES, compile_run, function, trees

WOE_DIR = MT76 / "woe"
WOE_C = (WOE_DIR / "zte_woe.c").read_text()
WOE_H = (WOE_DIR / "zte_woe.h").read_text()


class WoeWave2HardeningTests(unittest.TestCase):
    def test_should_poll_sta_throttle_wraparound_and_bind_reset(self):
        fn = function(WOE_C, "mt7996_zte_woe_should_poll_sta")
        prog = r"""
#include <assert.h>
#include <limits.h>
#include <stdbool.h>
#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <string.h>
#include "ferro_wifi_kcore.h"
""" + LINUX_ERRNO_SHIM + r"""

typedef uint8_t u8;
typedef uint16_t u16;
typedef uint32_t u32;
typedef uint64_t u64;
#define MT7996_ZTE_WOE_WTBL_MAX FWK_WTBL_MAX
#define READ_ONCE(x) (x)
#define WRITE_ONCE(x, v) ((x) = (v))
#define smp_wmb() ((void)0)
#define spin_lock_irqsave(l, f) do { assert(!*(l)); *(l) = 1; (f) = 1; } while (0)
#define spin_unlock_irqrestore(l, f) do { assert(*(l) && (f)); *(l) = 0; } while (0)

struct mt7996_zte_woe_ctx {
    struct ferro_wifi_ctx *kcore;
    bool active;
    int wtbl_poll_lock;
};
struct mt76_dev {
    struct mt7996_zte_woe_ctx *woe;
};
struct mt7996_dev {
    struct mt76_dev mt76;
};

static u64 mock_now_us;
static u64 mt7996_woe_now_us(void) { return mock_now_us; }
""" + fn + r"""
int main(void) {
    struct fwk_config cfg;
    size_t kcore_sz = ferro_wifi_ctx_size();
    u8 *kcore_buf = calloc(1, kcore_sz);
    assert(kcore_buf != NULL);
    ferro_wifi_config_default(&cfg);
    assert(ferro_wifi_ctx_init(kcore_buf, kcore_sz, &cfg) == 0);

    struct mt7996_zte_woe_ctx ctx = { .kcore = (struct ferro_wifi_ctx *)kcore_buf };
    struct mt7996_dev dev = {0};

    /* WOE NULL / inactive / out-of-range index never throttle. */
    mock_now_us = 1000000ULL;
    assert(mt7996_zte_woe_should_poll_sta(&dev, 7));
    dev.mt76.woe = &ctx;
    assert(mt7996_zte_woe_should_poll_sta(&dev, 7));
    ctx.active = true;
    assert(mt7996_zte_woe_should_poll_sta(&dev, MT7996_ZTE_WOE_WTBL_MAX));

    /* Active WOE enforces 250 ms (250,000 us) window per WCID. */
    assert(mt7996_zte_woe_should_poll_sta(&dev, 7));
    assert(!mt7996_zte_woe_should_poll_sta(&dev, 7));
    mock_now_us = 1249999ULL;
    assert(!mt7996_zte_woe_should_poll_sta(&dev, 7));
    /* Independent WCID is unaffected. */
    assert(mt7996_zte_woe_should_poll_sta(&dev, 8));
    /* At deadline (1,250,000 us), polling resumes and arms next deadline. */
    mock_now_us = 1250000ULL;
    assert(mt7996_zte_woe_should_poll_sta(&dev, 7));
    assert(!mt7996_zte_woe_should_poll_sta(&dev, 7));

    /* Bind/rebind reset (ferro_wifi_wtbl_poll_clear) immediately allows poll. */
    ferro_wifi_wtbl_poll_clear(ctx.kcore, 7);
    assert(mt7996_zte_woe_should_poll_sta(&dev, 7));
    assert(!mt7996_zte_woe_should_poll_sta(&dev, 7));

    /* Near u64 wraparound still advances cleanly without stuck throttling. */
    ferro_wifi_wtbl_poll_clear(ctx.kcore, 9);
    mock_now_us = UINT64_MAX - 100000ULL;
    assert(mt7996_zte_woe_should_poll_sta(&dev, 9));
    mock_now_us = UINT64_MAX;
    assert(!mt7996_zte_woe_should_poll_sta(&dev, 9));
    mock_now_us = 150000ULL;
    assert(mt7996_zte_woe_should_poll_sta(&dev, 9));
    assert(ctx.wtbl_poll_lock == 0);
    free(kcore_buf);
    return 0;
}
"""
        with tempfile.TemporaryDirectory() as tmp:
            compile_run(Path(tmp), prog, kcore_pkg="ferro-wifi-kcore")

        # Verify bind reset, hot-path call sites, and unthrottled 274 periodic poll.
        self.assertIn("ferro_wifi_wtbl_poll_clear(ctx->kcore, wcid);",
                      function(WOE_C, "mt7996_zte_woe_sta_update"))
        self.assertIn("bool mt7996_zte_woe_should_poll_sta(struct mt7996_dev *dev, u16 idx);",
                      WOE_H)
        post = trees()[2]
        mac = (post / "mt7996/mac.c").read_text()
        self.assertEqual(mac.count("mt7996_wcid_add_poll(dev, &msta_link->wcid);"), 3)
        mcu = (post / "mt7996/mcu.c").read_text()
        self.assertIn("mt76_wcid_add_poll(&dev->mt76, wcid);",
                      function(mcu, "mt7996_mcu_queue_rx_sta_poll"))

    def test_vht_80mhz_7991_amsdu_cap_c_runtime(self):
        mcu = (trees()[2] / "mt7996/mcu.c").read_text()
        fn = function(mcu, "mt7996_mcu_sta_amsdu_tlv")
        prog = r"""
#include <assert.h>
#include <stdbool.h>
#include <stdint.h>
#include <string.h>

typedef uint8_t u8;
typedef uint16_t u16;
typedef uint32_t u32;
#define READ_ONCE(x) (x)
#define clamp_t(t, val, lo, hi) ((t)(val) < (t)(lo) ? (t)(lo) : ((t)(val) > (t)(hi) ? (t)(hi) : (t)(val)))
enum { NL80211_IFTYPE_STATION, NL80211_IFTYPE_MESH_POINT, NL80211_IFTYPE_AP };
enum {
    IEEE80211_STA_RX_BW_20,
    IEEE80211_STA_RX_BW_40,
    IEEE80211_STA_RX_BW_80,
    IEEE80211_STA_RX_BW_160,
    IEEE80211_STA_RX_BW_320,
};
enum {
    IEEE80211_MAX_MPDU_LEN_HT_3839 = 3839,
    IEEE80211_MAX_MPDU_LEN_HT_7935 = 7935,
    IEEE80211_MAX_MPDU_LEN_VHT_3895 = 3895,
    IEEE80211_MAX_MPDU_LEN_VHT_7991 = 7991,
    IEEE80211_MAX_MPDU_LEN_VHT_11454 = 11454,
};
enum {
    IEEE80211_VHT_CAP_MAX_MPDU_LENGTH_3895 = 0,
    IEEE80211_VHT_CAP_MAX_MPDU_LENGTH_7991 = 1,
    IEEE80211_VHT_CAP_MAX_MPDU_LENGTH_11454 = 2,
};
#define STA_REC_HW_AMSDU 1

struct sk_buff { int unused; };
struct tlv { int tag; };
struct sta_rec_amsdu {
    struct tlv tlv;
    u8 max_amsdu_num;
    u8 max_mpdu_size;
    u8 amsdu_en;
};
struct mt76_dev { bool mt7990; };
struct mt7996_dev { struct mt76_dev mt76; };
struct ieee80211_vif { int type; };
struct ieee80211_link_sta {
    struct { u16 max_amsdu_len; } agg;
    struct { bool vht_supported; } vht_cap;
    struct { bool has_he; } he_cap;
    int bandwidth;
};
struct mt7996_sta_link { struct { bool amsdu; } wcid; };

#define is_mt7990(d) ((d)->mt7990)
static u32 zte_oem_amsdu_num = 16;
static struct sta_rec_amsdu last_amsdu;
static struct tlv *mt76_connac_mcu_add_tlv(struct sk_buff *skb, int tag, int len) {
    (void)skb; (void)len;
    memset(&last_amsdu, 0, sizeof(last_amsdu));
    last_amsdu.tlv.tag = tag;
    return &last_amsdu.tlv;
}
""" + fn + r"""
static u8 run_case(bool mt7990, bool vht, bool he, int bw, u16 max_len) {
    struct mt7996_dev dev = { .mt76.mt7990 = mt7990 };
    struct sk_buff skb = {0};
    struct ieee80211_vif vif = { .type = NL80211_IFTYPE_AP };
    struct ieee80211_link_sta ls = {
        .agg.max_amsdu_len = max_len,
        .vht_cap.vht_supported = vht,
        .he_cap.has_he = he,
        .bandwidth = bw,
    };
    struct mt7996_sta_link msl = {0};
    mt7996_mcu_sta_amsdu_tlv(&dev, &skb, &vif, &ls, &msl);
    assert(msl.wcid.amsdu);
    return last_amsdu.max_mpdu_size;
}

int main(void) {
    /* VHT-only <=80 MHz on MT7990 is capped at 7991B. */
    assert(run_case(true, true, false, IEEE80211_STA_RX_BW_80,
                    IEEE80211_MAX_MPDU_LEN_VHT_11454) ==
           IEEE80211_VHT_CAP_MAX_MPDU_LENGTH_7991);
    assert(run_case(true, true, false, IEEE80211_STA_RX_BW_40,
                    IEEE80211_MAX_MPDU_LEN_VHT_11454) ==
           IEEE80211_VHT_CAP_MAX_MPDU_LENGTH_7991);
    assert(run_case(true, true, false, IEEE80211_STA_RX_BW_20,
                    IEEE80211_MAX_MPDU_LEN_VHT_11454) ==
           IEEE80211_VHT_CAP_MAX_MPDU_LENGTH_7991);

    /* VHT 160 MHz, HE/EHT <=80 MHz, and non-MT7990 retain 11454B. */
    assert(run_case(true, true, false, IEEE80211_STA_RX_BW_160,
                    IEEE80211_MAX_MPDU_LEN_VHT_11454) ==
           IEEE80211_VHT_CAP_MAX_MPDU_LENGTH_11454);
    assert(run_case(true, true, true, IEEE80211_STA_RX_BW_80,
                    IEEE80211_MAX_MPDU_LEN_VHT_11454) ==
           IEEE80211_VHT_CAP_MAX_MPDU_LENGTH_11454);
    assert(run_case(false, true, false, IEEE80211_STA_RX_BW_80,
                    IEEE80211_MAX_MPDU_LEN_VHT_11454) ==
           IEEE80211_VHT_CAP_MAX_MPDU_LENGTH_11454);

    /* Smaller declared limits stay untouched. */
    assert(run_case(true, true, false, IEEE80211_STA_RX_BW_80,
                    IEEE80211_MAX_MPDU_LEN_VHT_7991) ==
           IEEE80211_VHT_CAP_MAX_MPDU_LENGTH_7991);
    assert(run_case(true, false, false, IEEE80211_STA_RX_BW_20,
                    IEEE80211_MAX_MPDU_LEN_HT_3839) ==
           IEEE80211_VHT_CAP_MAX_MPDU_LENGTH_3895);
    return 0;
}
"""
        with tempfile.TemporaryDirectory() as tmp:
            compile_run(Path(tmp), prog)

    def test_security_topology_admission_denial_mld5_and_legacy_c_runtime(self):
        extracted = "\n".join(function(WOE_C, name) for name in (
            "mt7996_woe_fill_link_snap",
            "mt7996_woe_fill_sta_snap_rcu",
            "mt7996_mld5_vport",
            "mt7996_zte_woe_sta_update",
        ))
        prog = r"""
#include <assert.h>
#include <errno.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include "ferro_wifi_kcore.h"
""" + LINUX_ERRNO_SHIM + r"""

typedef uint8_t u8;
typedef uint16_t u16;
typedef int16_t s16;
typedef uint32_t u32;
typedef uint64_t u64;
#define BIT(n) (1UL << (n))
#define ETH_ALEN 6U
#define IEEE80211_MLD_MAX_NUM_LINKS 15U
#define IEEE80211_LINK_UNSPECIFIED 15U
#define MT7996_ZTE_WOE_WTBL_MAX FWK_WTBL_MAX
#define MT7996_PS_BASE FWK_PS_VPORT_BASE
#define MT7996_PS_END FWK_PS_VPORT_END
#define IEEE80211_OFFLOAD_ENCAP_ENABLED 1U
enum { NL80211_IFTYPE_STATION = 1, NL80211_IFTYPE_AP = 3, NL80211_IFTYPE_AP_VLAN = 4 };
enum { NL80211_BAND_2GHZ = 0, NL80211_BAND_5GHZ = 1 };
enum { MT_WCID_FLAG_4ADDR, MT_WCID_FLAG_SW_CRYPTO, MT_WCID_FLAG_PS, MT_WCID_FLAG_PS_HOLD };
static inline bool test_bit(int nr, const unsigned long *addr) {
    return (*addr & (1UL << nr)) != 0;
}
static inline void set_bit(int nr, unsigned long *addr) { *addr |= 1UL << nr; }
static inline void clear_bit(int nr, unsigned long *addr) { *addr &= ~(1UL << nr); }

#define READ_ONCE(x) (x)
#define WRITE_ONCE(x, y) ((x) = (y))
#define smp_wmb() ((void)0)
#define smp_load_acquire(p) (*(p))
#define smp_store_release(p, v) do { *(p) = (v); } while (0)
#define container_of(ptr, type, member) ((type *)((char *)(ptr) - offsetof(type, member)))
#define hweight16(x) __builtin_popcount((u16)(x))
#define ether_addr_equal(a, b) (memcmp((a), (b), ETH_ALEN) == 0)
#define ether_addr_copy(d, s) memcpy((d), (s), ETH_ALEN)
#define is_valid_ether_addr(a) (!((a)[0] & 1) && memcmp((a), "\0\0\0\0\0\0", 6) != 0)
#define dev_info_ratelimited(...) ((void)0)
#define dev_warn_ratelimited(...) ((void)0)
#define rcu_access_pointer(p) (p)
#define rcu_read_lock() ((void)0)
#define rcu_read_unlock() ((void)0)
#define rcu_dereference(p) (p)
#define mutex_lock(m) do { assert(!*(m)); *(m) = 1; } while (0)
#define mutex_unlock(m) do { assert(*(m) == 1); *(m) = 0; } while (0)
#define spin_lock_irqsave(l, f) do { assert(!*(l)); *(l) = 1; (f) = 1; } while (0)
#define spin_unlock_irqrestore(l, f) do { assert(*(l) && (f)); *(l) = 0; } while (0)
#define queue_work(...) ((void)0)

struct net_device { int unused; };
struct mt76_phy { int band_idx; };
struct channel { int band; };
struct chandef { struct channel *chan; };
struct context { struct chandef def; };
struct mt76_wcid {
    bool sta, link_valid, sta_disabled, offchannel;
    u16 idx;
    u8 link_id, phy_idx, hw_key_idx;
    unsigned long flags;
};
struct mt7996_sta;
struct mt7996_sta_link {
    struct mt7996_sta *sta;
    struct mt76_wcid wcid;
    bool woe_ptk_ready, woe_mld_secure, woe_ps_sleep;
    u8 woe_vport, woe_ps_span, woe_rx_pm;
    int ack_signal;
    struct { u32 flowid_mask, btwt_mask; } twt;
};
struct mt7996_vif_link {
    struct { struct mt76_phy *phy; struct context *ctx; u8 idx, band_idx; bool offchannel; } mt76;
    struct mt7996_sta_link msta_link;
};
struct mt7996_vif {
    struct mt7996_vif_link deflink;
    u32 woe_link_gen, woe_beacon_gen, quiet_links, attlm_stop_links, attlm_hold_links;
    u8 woe_setup_bss[2], woe_setup_bssid[2][ETH_ALEN];
};
struct mt7996_sta {
    struct mt7996_sta_link deflink, *link[IEEE80211_MLD_MAX_NUM_LINKS];
    struct mt7996_vif *vif;
    u8 deflink_id, seclink_id, woe_setup_id, woe_direct_id, woe_direct_band;
    u16 woe_setup_wcid, woe_direct_wcid, fw_mld_idx, peer_mld_links, tx_released_links, woe_t2lm_disabled_links;
    u8 fw_mld_link_id, fw_sec_link_id;
    u32 woe_link_gen;
    unsigned long wcid_flags;
    struct { bool valid; } neg_ttlm;
    bool woe_authorized, woe_mlo_pending, woe_t2lm_suspended;
};
struct ieee80211_bss_conf {
    int link_id;
    bool csa_active, enable_beacon;
    u8 addr[ETH_ALEN], *bssid;
    struct { struct chandef oper; } chanreq;
};
struct ieee80211_vif {
    void *drv_priv;
    u8 addr[ETH_ALEN];
    unsigned active_links, valid_links, offload_flags;
    bool mld;
    int type;
    struct ieee80211_bss_conf *cfg[IEEE80211_MLD_MAX_NUM_LINKS];
    struct ieee80211_bss_conf *link_conf[IEEE80211_MLD_MAX_NUM_LINKS];
    struct mt7996_vif_link *links[IEEE80211_MLD_MAX_NUM_LINKS];
};
struct ieee80211_link_sta {
    struct ieee80211_sta *sta;
    int link_id;
    u8 addr[ETH_ALEN];
    struct { bool has_he; } he_cap;
    struct { bool has_eht; } eht_cap;
};
struct ieee80211_sta {
    void *drv_priv;
    u8 addr[ETH_ALEN];
    unsigned valid_links;
    bool mlo, wme;
    struct ieee80211_link_sta deflink, *link[IEEE80211_MLD_MAX_NUM_LINKS];
};
struct mt7996_woe_ps_peer_glue { u64 rx_pm_ts_us[2], mcu_ps_ts_us[2]; u8 latched_start_fenced; };
struct mt7996_zte_woe_ctx {
    struct ferro_wifi_ctx *kcore;
    bool active, ser_in_progress;
    int mlo_tx_lock, ba_lock, wtbl_poll_lock;
    struct { bool enabled; } bands[2];
    struct { int lock; struct mt7996_woe_ps_peer_glue peers[FWK_MAX_PEERS]; } ps;
};
struct mt76_dev {
    int mutex, dev, wq;
    bool mt7993;
    struct mt76_wcid *wcid[MT7996_ZTE_WOE_WTBL_MAX];
    struct mt7996_zte_woe_ctx *woe;
};
struct mt7996_dev {
    struct mt76_dev mt76;
    struct { bool hw_init_done, hw_full_reset, restart; } recovery;
    int reset_work;
};

static bool zte_mld5_direct = true, zte_mlo_ps_bypass = true;
static bool allow_mld5 = true;
static struct net_device g_ndev;
static int g_wltbl_calls, g_mld_calls;
static u8 *g_kcore_buf;
static size_t g_kcore_sz;

#define is_mt7990(m) ((m)->mt7993)
#define ieee80211_vif_is_mld(v) ((v)->mld)
#define mt76_wcid_ptr(d, i) ((d)->mt76.wcid[(i)])
#define mt76_wcid_primary(w) (w)
#define mt7996_sta_link(m, id) ((m)->link[(id)])
#define mt76_vif_link_phy(l) ((l)->phy)
#define mt7996_vif_link(d, v, id) ((v)->links[(id)])
#define link_conf_dereference_protected(v, id) ((v)->cfg[(id)])
#define link_sta_dereference_protected(s, id) ((s)->link[(id)])
#define mt7996_sta_link_protected(d, m, id) ((m)->link[(id)])
#define mt76_zte_woe_active(m) (!!(m)->woe)
#define mt7996_woe_vif_ndev(v) (&g_ndev)
#define mt7996_zte_woe_add_ta_aliases(c, s) ((void)0)
#define mt7996_zte_woe_del_ta_aliases(c, m) ((void)0)
#define mt7996_woe_ps_owner(c, l, m, p, b) ((void)0)

static bool mt7996_mld5_target(struct ieee80211_sta *s) { (void)s; return allow_mld5; }
static int zte_wifi_get_vport(struct net_device *d) { (void)d; return 17; }
static int zte_wifi_mld_add_ps(struct net_device *d, const u8 *bssid, u8 bss_idx,
                               u16 wcid, const u8 *mac, bool direct, u8 band, bool ps) {
    (void)d; (void)bssid; (void)bss_idx; (void)wcid; (void)mac; (void)direct; (void)band; (void)ps;
    g_mld_calls++;
    return 19;
}
static int zte_wifi_mld5_add(struct net_device *d, const u8 *bssid, u8 bss_idx,
                             u16 wcid, const u8 *mac, bool direct) {
    (void)d; (void)bssid; (void)bss_idx; (void)wcid; (void)mac; (void)direct;
    g_mld_calls++;
    return 19;
}
static int zte_wifi_mld_add(struct net_device *d, const u8 *bssid, u8 bss_idx,
                            u16 wcid, const u8 *mac, bool direct, u8 band) {
    (void)d; (void)bssid; (void)bss_idx; (void)wcid; (void)mac; (void)direct; (void)band;
    g_mld_calls++;
    return 18;
}
static int zte_wltbl_sta_update(u16 wcid, int vport, const u8 *mac, bool valid) {
    (void)wcid; (void)vport; (void)mac; (void)valid;
    g_wltbl_calls++;
    return 0;
}
""" + extracted + r"""
static struct mt7996_zte_woe_ctx ctx;
static struct mt7996_dev dev;
static struct channel ch2 = { NL80211_BAND_2GHZ }, ch5 = { NL80211_BAND_5GHZ };
static struct context c2 = { { &ch2 } }, c5 = { { &ch5 } };
static struct mt76_phy phy2 = { 0 }, phy5 = { 1 };
static struct mt7996_vif_link vl0, vl1;
static struct ieee80211_bss_conf conf0, conf1;
static struct mt7996_vif mvif;
static struct ieee80211_vif vif;
static struct mt7996_sta msta;
static struct mt7996_sta_link sec;
static struct ieee80211_link_sta l0;
static struct ieee80211_sta sta;

static void init_fixture(bool mlo_mode) {
    struct fwk_config cfg;
    if (!g_kcore_buf) {
        g_kcore_sz = ferro_wifi_ctx_size();
        g_kcore_buf = calloc(1, g_kcore_sz);
        assert(g_kcore_buf != NULL);
    }
    memset(g_kcore_buf, 0, g_kcore_sz);
    ferro_wifi_config_default(&cfg);
    assert(ferro_wifi_ctx_init(g_kcore_buf, g_kcore_sz, &cfg) == 0);
    memset(&ctx, 0, sizeof(ctx));
    ctx.kcore = (struct ferro_wifi_ctx *)g_kcore_buf;
    ctx.active = true;
    ctx.bands[0].enabled = ctx.bands[1].enabled = true;
    /* Prime wtbl poll deadline for WCID 99 so admission reset can be asserted */
    assert(ferro_wifi_should_poll_sta(ctx.kcore, true, 99, 1000000ULL));
    assert(!ferro_wifi_should_poll_sta(ctx.kcore, true, 99, 1000001ULL));
    memset(&dev, 0, sizeof(dev));
    dev.mt76.mt7993 = true;
    dev.mt76.woe = &ctx;
    dev.recovery.hw_init_done = true;

    memset(&vl0, 0, sizeof(vl0));
    vl0.mt76.phy = &phy2; vl0.mt76.ctx = &c2; vl0.mt76.idx = 43; vl0.mt76.band_idx = 0;
    memset(&vl1, 0, sizeof(vl1));
    vl1.mt76.phy = &phy5; vl1.mt76.ctx = &c5; vl1.mt76.idx = 44; vl1.mt76.band_idx = 1;

    conf0 = (struct ieee80211_bss_conf){
        .link_id = 0, .enable_beacon = true, .addr = {0x02, 0, 0, 0, 0, 0x10},
        .chanreq = { { &ch2 } },
    };
    conf0.bssid = conf0.addr;
    conf1 = (struct ieee80211_bss_conf){
        .link_id = 1, .enable_beacon = true, .addr = {0x02, 0, 0, 0, 0, 0x20},
        .chanreq = { { &ch5 } },
    };
    conf1.bssid = conf1.addr;

    memset(&mvif, 0, sizeof(mvif));
    mvif.woe_link_gen = 1;
    mvif.deflink = vl0;

    memset(&vif, 0, sizeof(vif));
    vif.drv_priv = &mvif;
    memcpy(vif.addr, (u8[]){0x02, 0, 0, 0, 0, 0x99}, ETH_ALEN);
    vif.type = NL80211_IFTYPE_AP;
    vif.offload_flags = IEEE80211_OFFLOAD_ENCAP_ENABLED;
    vif.mld = mlo_mode;
    vif.active_links = mlo_mode ? (BIT(0) | BIT(1)) : 0;
    vif.valid_links = mlo_mode ? (BIT(0) | BIT(1)) : 0;
    vif.cfg[0] = &conf0; vif.cfg[1] = &conf1;
    vif.link_conf[0] = &conf0; vif.link_conf[1] = &conf1;
    vif.links[0] = mlo_mode ? &vl0 : &mvif.deflink;
    vif.links[1] = &vl1;

    memset(&msta, 0, sizeof(msta));
    msta.vif = &mvif;
    msta.deflink.sta = &msta;
    msta.deflink.wcid = (struct mt76_wcid){
        .sta = true, .link_valid = mlo_mode, .idx = 99,
        .link_id = mlo_mode ? 1 : 0, .phy_idx = mlo_mode ? 1 : 0,
    };
    msta.deflink.woe_ptk_ready = true;
    msta.deflink.woe_mld_secure = true;
    msta.deflink_id = mlo_mode ? 1 : 0;
    msta.seclink_id = mlo_mode ? 0 : IEEE80211_LINK_UNSPECIFIED;
    msta.woe_setup_id = msta.deflink_id;
    msta.woe_setup_wcid = 99;
    msta.fw_mld_idx = 99;
    msta.fw_mld_link_id = msta.deflink_id;
    msta.peer_mld_links = mlo_mode ? (BIT(0) | BIT(1)) : 0;
    msta.woe_link_gen = 1;
    msta.woe_authorized = mlo_mode;
    msta.woe_mlo_pending = mlo_mode;
    msta.link[msta.deflink_id] = &msta.deflink;

    memset(&sec, 0, sizeof(sec));
    sec.sta = &msta;
    sec.wcid = (struct mt76_wcid){ .sta = true, .link_valid = true, .idx = 98, .link_id = 0, .phy_idx = 0 };
    sec.woe_ptk_ready = true;
    sec.woe_mld_secure = true;
    if (mlo_mode) msta.link[0] = &sec;

    dev.mt76.wcid[99] = &msta.deflink.wcid;
    dev.mt76.wcid[98] = &sec.wcid;

    memset(&l0, 0, sizeof(l0));
    l0.sta = &sta; l0.link_id = 0;
    memcpy(l0.addr, (u8[]){0x02, 0, 0, 0, 0, 0x31}, ETH_ALEN);
    l0.he_cap.has_he = true; l0.eht_cap.has_eht = true;

    memset(&sta, 0, sizeof(sta));
    sta.drv_priv = &msta;
    memcpy(sta.addr, (u8[]){0x02, 0, 0, 0, 0, 0x30}, ETH_ALEN);
    sta.mlo = mlo_mode;
    sta.wme = true;
    sta.valid_links = mlo_mode ? (BIT(0) | BIT(1)) : 0;
    sta.deflink.sta = &sta;
    sta.deflink.link_id = msta.deflink_id;
    memcpy(sta.deflink.addr, mlo_mode ? (u8[]){0x02, 0, 0, 0, 0, 0x32} : sta.addr, ETH_ALEN);
    sta.deflink.he_cap.has_he = true; sta.deflink.eht_cap.has_eht = true;
    sta.link[msta.deflink_id] = &sta.deflink;
    if (mlo_mode) sta.link[0] = &l0;

    allow_mld5 = mlo_mode;
    g_wltbl_calls = g_mld_calls = 0;
}

int main(void) {
    /* === 1. MLO MLD5 admission gates === */
    init_fixture(true);
    set_bit(MT_WCID_FLAG_SW_CRYPTO, &msta.wcid_flags);
    assert(mt7996_zte_woe_sta_update(&dev, &vif, &sta, true) == -EOPNOTSUPP);
    assert(!g_mld_calls && !g_wltbl_calls && !msta.deflink.woe_vport);

    init_fixture(true);
    set_bit(MT_WCID_FLAG_SW_CRYPTO, &msta.deflink.wcid.flags);
    assert(mt7996_zte_woe_sta_update(&dev, &vif, &sta, true) == -EOPNOTSUPP);

    init_fixture(true);
    set_bit(MT_WCID_FLAG_SW_CRYPTO, &sec.wcid.flags);
    assert(mt7996_zte_woe_sta_update(&dev, &vif, &sta, true) == -EOPNOTSUPP);

    init_fixture(true);
    set_bit(MT_WCID_FLAG_SW_CRYPTO, &vl1.msta_link.wcid.flags);
    assert(mt7996_zte_woe_sta_update(&dev, &vif, &sta, true) == -EOPNOTSUPP);

    init_fixture(true);
    set_bit(MT_WCID_FLAG_SW_CRYPTO, &vl0.msta_link.wcid.flags);
    assert(mt7996_zte_woe_sta_update(&dev, &vif, &sta, true) == -EOPNOTSUPP);

    init_fixture(true);
    set_bit(MT_WCID_FLAG_4ADDR, &msta.wcid_flags);
    assert(mt7996_zte_woe_sta_update(&dev, &vif, &sta, true) == -EOPNOTSUPP);

    init_fixture(true);
    set_bit(MT_WCID_FLAG_4ADDR, &sec.wcid.flags);
    assert(mt7996_zte_woe_sta_update(&dev, &vif, &sta, true) == -EOPNOTSUPP);

    init_fixture(true);
    vif.type = NL80211_IFTYPE_AP_VLAN;
    assert(mt7996_zte_woe_sta_update(&dev, &vif, &sta, true) == -EOPNOTSUPP);

    init_fixture(true);
    vif.type = NL80211_IFTYPE_STATION;
    assert(mt7996_zte_woe_sta_update(&dev, &vif, &sta, true) == -EOPNOTSUPP);

    init_fixture(true);
    vif.offload_flags = 0;
    assert(mt7996_zte_woe_sta_update(&dev, &vif, &sta, true) == -EOPNOTSUPP);

    /* Clean MLO peer admits and clears wtbl poll deadline for WCID 99. */
    init_fixture(true);
    assert(mt7996_zte_woe_sta_update(&dev, &vif, &sta, true) == 0);
    assert(msta.deflink.woe_vport == 19 && g_mld_calls == 1);
    assert(ferro_wifi_should_poll_sta(ctx.kcore, true, 99, 1000001ULL));

    /* === 2. Legacy non-MLD AP parent_vport fallback gates === */
    init_fixture(false);
    set_bit(MT_WCID_FLAG_SW_CRYPTO, &msta.wcid_flags);
    assert(mt7996_zte_woe_sta_update(&dev, &vif, &sta, true) == -EOPNOTSUPP);
    assert(!g_wltbl_calls);

    init_fixture(false);
    set_bit(MT_WCID_FLAG_SW_CRYPTO, &mvif.deflink.msta_link.wcid.flags);
    assert(mt7996_zte_woe_sta_update(&dev, &vif, &sta, true) == -EOPNOTSUPP);
    assert(!g_wltbl_calls);

    init_fixture(false);
    set_bit(MT_WCID_FLAG_4ADDR, &msta.wcid_flags);
    assert(mt7996_zte_woe_sta_update(&dev, &vif, &sta, true) == -EOPNOTSUPP);
    assert(!g_wltbl_calls);

    init_fixture(false);
    vif.type = NL80211_IFTYPE_AP_VLAN;
    assert(mt7996_zte_woe_sta_update(&dev, &vif, &sta, true) == -EOPNOTSUPP);
    assert(!g_wltbl_calls);

    init_fixture(false);
    vif.offload_flags = 0;
    assert(mt7996_zte_woe_sta_update(&dev, &vif, &sta, true) == -EOPNOTSUPP);
    assert(!g_wltbl_calls);

    /* Clean legacy AP STA admits onto parent_vport 17 and clears wtbl poll deadline. */
    init_fixture(false);
    assert(mt7996_zte_woe_sta_update(&dev, &vif, &sta, true) == 0);
    assert(msta.deflink.woe_vport == 17 && g_wltbl_calls == 1);
    assert(ferro_wifi_should_poll_sta(ctx.kcore, true, 99, 1000001ULL));
    free(g_kcore_buf);
    return 0;
}
"""
        with tempfile.TemporaryDirectory() as tmp:
            compile_run(Path(tmp), prog, kcore_pkg="ferro-wifi-kcore")

    def test_set_key_sw_crypto_and_4addr_decap_withdrawal_lock_order_c_runtime(self):
        main_c = (trees()[2] / "mt7996/main.c").read_text()
        extracted = "\n".join(function(main_c, name) for name in (
            "mt7996_mark_sw_crypto_locked",
            "mt7996_set_key",
            "mt7996_sta_set_4addr",
            "mt7996_sta_set_decap_offload",
        ))
        prog = r"""
#include <assert.h>
#include <errno.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

typedef uint8_t u8;
typedef uint16_t u16;
enum set_key_cmd { DISABLE_KEY, SET_KEY };
enum { NL80211_IFTYPE_ADHOC, NL80211_IFTYPE_AP, NL80211_IFTYPE_MESH_POINT };
enum {
    WLAN_CIPHER_SUITE_TKIP, WLAN_CIPHER_SUITE_CCMP, WLAN_CIPHER_SUITE_CCMP_256,
    WLAN_CIPHER_SUITE_GCMP, WLAN_CIPHER_SUITE_GCMP_256, WLAN_CIPHER_SUITE_SMS4,
    WLAN_CIPHER_SUITE_AES_CMAC, WLAN_CIPHER_SUITE_BIP_CMAC_256,
    WLAN_CIPHER_SUITE_BIP_GMAC_128, WLAN_CIPHER_SUITE_BIP_GMAC_256,
    WLAN_CIPHER_SUITE_WEP40, WLAN_CIPHER_SUITE_WEP104,
};
enum {
    MT_WCID_FLAG_CHECK_PS, MT_WCID_FLAG_PS, MT_WCID_FLAG_4ADDR,
    MT_WCID_FLAG_HDR_TRANS, MT_WCID_FLAG_TDLS_PEER, MT_WCID_FLAG_TX_HOLD,
    MT_WCID_FLAG_SW_CRYPTO,
};
#define IEEE80211_KEY_FLAG_PAIRWISE 1
#define IEEE80211_KEY_FLAG_NO_AUTO_TX 2
#define IEEE80211_MLD_MAX_NUM_LINKS 15
#define IEEE80211_LINK_UNSPECIFIED 15
#define BIT(i) (1UL << (i))
#define READ_ONCE(x) (x)
#define WRITE_ONCE(x, v) ((x) = (v))
#define smp_wmb() ((void)0)
static inline void set_bit(int nr, unsigned long *addr) { *addr |= 1UL << nr; }
static inline void clear_bit(int nr, unsigned long *addr) { *addr &= ~(1UL << nr); }
static inline bool test_bit(int nr, const unsigned long *addr) { return (*addr & (1UL << nr)) != 0; }
static inline void assign_bit(int nr, unsigned long *addr, bool val) {
    if (val) set_bit(nr, addr); else clear_bit(nr, addr);
}

struct wiphy { int unused; };
struct wiphy_work { bool pending; };
struct ieee80211_hw { struct wiphy *wiphy; };
struct ieee80211_key_conf { int keyidx, link_id, flags, cipher; };
struct ieee80211_link_sta { int unused; };
struct ieee80211_sta { void *drv_priv; bool mlo; unsigned long valid_links; };
struct ieee80211_vif { void *drv_priv; int type; unsigned long valid_links; };
struct mt7996_vif { unsigned woe_link_gen; };
struct mt7996_sta_link {
    struct { u16 idx; unsigned long flags; } wcid;
    bool woe_ptk_ready, woe_mld_secure, connected;
    u8 woe_vport;
};
struct mt7996_vif_link { struct mt7996_sta_link msta_link; };
struct mt7996_sta {
    struct mt7996_sta_link deflink;
    struct mt7996_vif *vif;
    unsigned long wcid_flags;
    bool woe_rekey_allowed, woe_authorized, woe_mlo_pending, woe_recheck;
    u8 woe_mlo_rearms, woe_setup_id, deflink_id;
    u16 woe_setup_wcid;
    unsigned woe_link_gen;
};
struct mt7996_dev {
    struct { int mutex; bool active; } mt76;
    struct wiphy_work woe_rekey_work;
};

static struct mt7996_dev g_dev;
static struct mt7996_vif g_mvif;
static struct mt7996_vif_link g_vl;
static struct mt7996_sta g_msta;
static struct wiphy g_wiphy;
static struct ieee80211_hw g_hw = { &g_wiphy };
static struct ieee80211_vif g_vif = { &g_mvif, NL80211_IFTYPE_AP, 0 };
static struct ieee80211_sta g_sta = { &g_msta, false, 0 };
static int g_hw_key_err, g_withdraws, g_hdr_trans_updates;

#define mt7996_hw_dev(hw) (&g_dev)
#define mt76_zte_woe_active(m) ((m)->active)
#define mutex_lock(m) do { assert(!*(m)); *(m) = 1; } while (0)
#define mutex_unlock(m) do { assert(*(m) == 1); *(m) = 0; } while (0)
#define for_each_set_bit(i, links, n) for ((i) = 0; (i) < (n); (i)++) if (*(links) & BIT(i))
#define for_each_sta_active_link(v, s, l, i) for ((i) = 0, (l) = NULL; (i) == 0; (i)++)
#define mt7996_vif_link(d, v, i) (assert((d)->mt76.mutex), ((i) == 0 ? &g_vl : NULL))
#define mt7996_sta_link_protected(d, s, i) (assert((d)->mt76.mutex), ((i) == 0 ? &(s)->deflink : NULL))
#define mt76_wcid_key_setup(d, w, k) ((void)(w))
#define mt7996_cancel_mlo_retry(s) ((void)(s))
#define mt7996_zte_woe_mlo_target(s) ((s)->mlo)
#define wiphy_work_queue(w, wk) ((wk)->pending = true)
#define mt7996_sta_link_hdr_trans_set(m, l) do { \
    assign_bit(MT_WCID_FLAG_4ADDR, &(l)->wcid.flags, test_bit(MT_WCID_FLAG_4ADDR, &(m)->wcid_flags)); \
    assign_bit(MT_WCID_FLAG_HDR_TRANS, &(l)->wcid.flags, test_bit(MT_WCID_FLAG_HDR_TRANS, &(m)->wcid_flags)); \
} while (0)
#define mt7996_mcu_wtbl_update_hdr_trans(d, v, vl, sl) do { assert((d)->mt76.mutex); g_hdr_trans_updates++; } while (0)
#define mt7996_mac_sta_link_ps_leave(d, vl, sl) assert((d)->mt76.mutex)

static int mt7996_set_hw_key(struct ieee80211_hw *hw, enum set_key_cmd cmd,
                             struct ieee80211_vif *vif, struct ieee80211_sta *sta,
                             unsigned int link_id, struct ieee80211_key_conf *key) {
    (void)hw; (void)cmd; (void)vif; (void)sta; (void)link_id; (void)key;
    assert(g_dev.mt76.mutex);
    return g_hw_key_err;
}
static int mt7996_zte_woe_sta_update(struct mt7996_dev *dev, struct ieee80211_vif *vif,
                                     struct ieee80211_sta *sta, bool valid) {
    (void)vif; (void)sta;
    /* Lock-ordering invariant: dev->mt76.mutex MUST NOT be held on withdrawal! */
    assert(!dev->mt76.mutex && !valid);
    g_withdraws++;
    g_msta.deflink.woe_vport = 0;
    return 0;
}
""" + extracted + r"""
static void reset_state(void) {
    g_dev = (struct mt7996_dev){ .mt76.active = true };
    g_vl = (struct mt7996_vif_link){0};
    g_msta = (struct mt7996_sta){
        .vif = &g_mvif,
        .deflink = { .connected = true, .woe_vport = 19 },
    };
    g_hw_key_err = g_withdraws = g_hdr_trans_updates = 0;
}

int main(void) {
    struct ieee80211_key_conf key;

    /* 1. WEP40 STA non-pairwise key marks STA SW_CRYPTO & withdraws unlocked. */
    reset_state();
    key = (struct ieee80211_key_conf){ 0, -1, 0, WLAN_CIPHER_SUITE_WEP40 };
    assert(mt7996_set_key(&g_hw, SET_KEY, &g_vif, &g_sta, &key) == -EOPNOTSUPP);
    assert(test_bit(MT_WCID_FLAG_SW_CRYPTO, &g_msta.wcid_flags));
    assert(test_bit(MT_WCID_FLAG_SW_CRYPTO, &g_msta.deflink.wcid.flags));
    assert(g_withdraws == 1 && !g_msta.deflink.woe_vport && !g_dev.mt76.mutex);

    /* 2. WEP40 VIF GTK marks VIF link SW_CRYPTO. */
    reset_state();
    key = (struct ieee80211_key_conf){ 1, -1, 0, WLAN_CIPHER_SUITE_WEP40 };
    assert(mt7996_set_key(&g_hw, SET_KEY, &g_vif, NULL, &key) == -EOPNOTSUPP);
    assert(test_bit(MT_WCID_FLAG_SW_CRYPTO, &g_vl.msta_link.wcid.flags));
    assert(!test_bit(MT_WCID_FLAG_SW_CRYPTO, &g_msta.wcid_flags));

    /* 3. WPA3/PMF IGTK (AES_CMAC keyidx=4) must NOT poison VIF with SW_CRYPTO! */
    reset_state();
    key = (struct ieee80211_key_conf){ 4, -1, 0, WLAN_CIPHER_SUITE_AES_CMAC };
    assert(mt7996_set_key(&g_hw, SET_KEY, &g_vif, NULL, &key) == -EOPNOTSUPP);
    assert(!test_bit(MT_WCID_FLAG_SW_CRYPTO, &g_vl.msta_link.wcid.flags));

    /* 4. HW -EOPNOTSUPP on CCMP sets SW_CRYPTO and withdraws unlocked. */
    reset_state();
    g_hw_key_err = -EOPNOTSUPP;
    key = (struct ieee80211_key_conf){ 1, -1, 0, WLAN_CIPHER_SUITE_CCMP };
    assert(mt7996_set_key(&g_hw, SET_KEY, &g_vif, &g_sta, &key) == -EOPNOTSUPP);
    assert(test_bit(MT_WCID_FLAG_SW_CRYPTO, &g_msta.wcid_flags));
    assert(g_withdraws == 1 && !g_msta.deflink.woe_vport);

    /* 5. Subsequent HW CCMP success clears STA SW_CRYPTO. */
    g_hw_key_err = 0;
    assert(mt7996_set_key(&g_hw, SET_KEY, &g_vif, &g_sta, &key) == 0);
    assert(!test_bit(MT_WCID_FLAG_SW_CRYPTO, &g_msta.wcid_flags));
    assert(!test_bit(MT_WCID_FLAG_SW_CRYPTO, &g_msta.deflink.wcid.flags));

    /* 6. sta_set_4addr(true) withdraws woe_vport AFTER mutex_unlock; false does not. */
    reset_state();
    mt7996_sta_set_4addr(&g_hw, &g_vif, &g_sta, true);
    assert(test_bit(MT_WCID_FLAG_4ADDR, &g_msta.wcid_flags));
    assert(test_bit(MT_WCID_FLAG_4ADDR, &g_msta.deflink.wcid.flags));
    assert(g_withdraws == 1 && !g_msta.deflink.woe_vport && !g_dev.mt76.mutex);
    g_msta.deflink.woe_vport = 19;
    mt7996_sta_set_4addr(&g_hw, &g_vif, &g_sta, false);
    assert(!test_bit(MT_WCID_FLAG_4ADDR, &g_msta.wcid_flags));
    assert(g_withdraws == 1 && g_msta.deflink.woe_vport == 19);

    /* 7. sta_set_decap_offload(false) withdraws woe_vport AFTER mutex_unlock; true does not. */
    reset_state();
    mt7996_sta_set_decap_offload(&g_hw, &g_vif, &g_sta, true);
    assert(test_bit(MT_WCID_FLAG_HDR_TRANS, &g_msta.wcid_flags));
    assert(g_withdraws == 0 && g_msta.deflink.woe_vport == 19);
    mt7996_sta_set_decap_offload(&g_hw, &g_vif, &g_sta, false);
    assert(!test_bit(MT_WCID_FLAG_HDR_TRANS, &g_msta.wcid_flags));
    assert(g_withdraws == 1 && !g_msta.deflink.woe_vport && !g_dev.mt76.mutex);
    return 0;
}
"""
        with tempfile.TemporaryDirectory() as tmp:
            compile_run(Path(tmp), prog)

    def test_defensive_hardening_txs_napi_rxstats_bar0_and_defaults(self):
        post = trees()[2]
        # TXS unsigned underflow guard
        connac_mac = (post / "mt76_connac_mac.c").read_text()
        self.assertIn("if (tx_b > rty_b)\n\t\t\tstats->tx_bytes += tx_b - rty_b;", connac_mac)

        # SER NAPI NULL-dev guards (all 4 loops)
        mac = (post / "mt7996/mac.c").read_text()
        self.assertEqual(mac.count("dev->mt76.napi[i].dev"), 4)

        # WOE RX stats rx_packets > 0 guards
        main_c = (post / "mt7996/main.c").read_text()
        self.assertIn("if (rx_pkts > 0 && rx_octets)", main_c)
        self.assertIn("if (wcid->stats.rx_packets > 0)", main_c)

        # PCI bus address translation for BAR0
        init_fn = function(WOE_C, "mt7996_zte_woe_init")
        self.assertIn("pcibios_resource_to_bus(pdev->bus, &region, &pdev->resource[0]);", init_fn)
        self.assertNotIn("pci_resource_start(", init_fn)

        # openwrt/mt76#1229: only force_bitmap_ctrl=2 when chandef->punctured != 0.
        mcu_c = (post / "mt7996/mcu.c").read_text()
        punct_fn = function(mcu_c, "mt7996_mcu_set_punct")
        self.assertIn(".force_bitmap_ctrl = chandef->punctured ? 2 : 0,", punct_fn)
        self.assertNotIn(".force_bitmap_ctrl = 2,", punct_fn)

        # No blanket fixed_link -> MT_TXD6_DIS_MAT in mt7996_mac_write_txwi_80211
        # (preserves HW MAT on AC-queue link-pinned MLO frames carrying MLD addrs).
        txwi_fn = function(mac, "mt7996_mac_write_txwi_80211")
        self.assertNotIn("if (fixed_link)\n\t\ttxwi[6] |= cpu_to_le32(MT_TXD6_DIS_MAT);", txwi_fn)

        # Strict OEM PS alignment defaults and P7N20-refuted BA-forbid absent.
        self.assertIn("static bool zte_mlo_ps_bypass = false;", WOE_C)
        self.assertIn("static bool zte_mlo_tcf_doze = false;", WOE_C)
        self.assertIn("static bool zte_woe_rx_pm_fence = false;", WOE_C)
        self.assertIn("static bool zte_woe_r16_ps_hold = false;", WOE_C)
        self.assertIn("static unsigned int zte_mlo_ps_wake_hold_ms = 0U;", WOE_C)
        self.assertIn("static unsigned int zte_mlo_ps_grace_ms = 5U;", WOE_C)
        self.assertIn("static unsigned int zte_mlo_5g_hold_ms = 0U;", WOE_C)
        all_woe = WOE_C + WOE_H + "".join(p.read_text() for p in PATCHES.glob("*.patch"))
        self.assertNotIn("mt7996_woe_ba_awake", all_woe)


if __name__ == "__main__":
    unittest.main()
