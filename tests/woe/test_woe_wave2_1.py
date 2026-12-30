# SPDX-License-Identifier: GPL-2.0-only
"""Wave-2.1 regression tests for patches 281, 282, and 283.

Exercises real patched functions extracted from mt76@8ff5a5a1 + 210..283:
  - 281 P0-1: non-MLO PS_SYNC Tag 2 -> mt7996_zte_woe_ps_event -> IDM fence/wake
              and early RX PM gate (including TWT and removed-link safety)
  - 281 P0-2: mt7996_mac_write_txwi() MT_TXD3_SW_POWER_MGMT=0 on MT7993 host
              data TXDs (802.3 & 802.11), =1 on mgmt/ctrl, =0 on beacons, and
              runtime zte_oem_data_sw_pm A/B toggle
  - 282 P1-A/B: UNI_CMD_SDO_AUTO_BA + PKT_TYPE_SDO_EVENT BA trigger handler,
                UniCmdSetBarRetry per-band, and post-CAC EDCCA re-application
  - 283 P1-C/D: mt7996_v7_drop_pair() source/reason/overflow attribution and
                per-band MT7990/MT7993 WCID pool split in mt7996_mac_sta_init_link()
"""
from pathlib import Path
import re
import subprocess
import tempfile
import unittest

if __package__:
    from . import test_ps_dispatch as d
    from .mt76_source import MT76, PATCHES, compile_run, function, trees
else:
    import test_ps_dispatch as d
    from mt76_source import MT76, PATCHES, compile_run, function, trees


class Wave21Tests(unittest.TestCase):
    def test_281_non_mlo_ps_sync_to_woe_idm_and_wake(self):
        """Real PS_SYNC Tag 2 + mt7996_zte_woe_ps_event + worker for non-MLO STA."""
        tree = trees()[2]
        files = {
            n: (tree / n).read_text()
            for n in (
                "mt76.h",
                "tx.c",
                "mt7996/mcu.h",
                "mt7996/mac.c",
                "mt7996/mcu.c",
                "mt7996/zte_woe.c",
            )
        }
        src = files["mt7996/zte_woe.c"]
        logic = src[
            src.index("/* Caller holds ps->lock and RCU") : src.index(
                "static struct mt7996_woe_band *\nmt7996_woe_band_by_txq("
            )
        ]
        hdr = files["mt7996/mcu.h"]
        pre = d.PRE.replace(
            "struct mt76_wcid {",
            "struct mt76_wcid {\n    struct mt76_wcid *def_wcid; unsigned long ps_start, ps_hold_until; u16 tx_inflight_limit;",
        )
        pre = pre.replace(
            "#define MT_WCID_FLAG_PS 0",
            "#define MT_WCID_FLAG_PS 0\n#define MT_WCID_FLAG_PS_HOLD 2",
        )
        pre = pre.replace("u8 flowid_mask;", "u8 flowid_mask, btwt_mask;")
        pre = pre.replace(
            "#define wcid_to_sta(w) ((w)?&stas[(w)->idx]:NULL)",
            """
static struct ieee80211_sta *wcid_to_sta(struct mt76_wcid *w) {
    if (!w || !w->sta) return NULL;
    return &stas[(w->def_wcid ? w->def_wcid : w)->idx];
}""",
        )
        fixture = d.FIXTURE.replace(
            "int woe_wake_suppressed;", "u64 ps_tag[3]; int woe_wake_suppressed;"
        )
        fixture = fixture.replace("*secondary;", "*secondary, *link[2];")
        fixture = fixture.replace(
            "return id==0 ? &m->deflink : id==1 ? m->secondary : NULL;",
            "return (unsigned)id<2 ? m->link[id] : NULL;",
        )
        fixture = fixture.replace(
            "struct {struct mt7996_zte_woe_ctx *woe;",
            "struct mt76_dev {struct mt7996_zte_woe_ctx *woe; int ps_hold_on, ps_hold_wake, ps_hold_timeout;",
        )
        types = src[
            src.index("#define MT7996_PS_BASE") : src.index("struct mt7996_zte_woe_ctx {")
        ]
        extra = r"""
#define __packed __attribute__((packed))
typedef u16 __le16;
#define GENMASK(h,l) ((BIT((h)+1)-1)&~(BIT(l)-1))
#define FIELD_GET(m,x) ((m)&(x))
#define le16_to_cpu(x) (x)
#define atomic64_inc(p) (++*(p))
#define mt76_zte_woe_active(d) ((d)->woe != NULL)
#define mt76_worker_schedule(w) ((void)0)
static int txq_sched_calls;
#define mt76_sta_txq_schedule(d,w) (++txq_sched_calls)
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
struct tlv {__le16 tag, len; u8 data[];} __packed;
struct sk_buff {u8 *data; unsigned len;};
static void skb_pull(struct sk_buff *s, unsigned n) {
    assert(s->len>=n); s->data+=n; s->len-=n;
}
"""
        case = r"""
static void send_bitmap(u8 b0, u8 b1) {
    u8 buf[sizeof(struct mt7996_mcu_ps_sync_event)+6]={0};
    struct tlv *t=(void *)(buf+sizeof(struct mt7996_mcu_ps_sync_event));
    struct sk_buff skb={buf, sizeof(buf)};
    t->tag=UNI_PS_MULTI_CLIENT_INFO_BITMAP; t->len=6;
    t->data[0]=b0; t->data[1]=b1;
    mt7996_mcu_rx_ps_sync(&dev, &skb);
    assert(!skb.len && !readers && !held);
}
int main(void) {
    (void)wake_after_hold; (void)b;
    mt7996_woe_ps_init(&ctx.ps, &dev);
    ctx.ps.tcf = true;

    /* Non-MLO 5G STA on AP MLD (iPad Pro style): wcid=7 (matches HELPERS mock), link_id=1, woe_vport=17. */
    static struct mt7996_sta ipad = {0};
    ipad.deflink.sta = &ipad;
    ipad.deflink.wcid.idx = 7;
    ipad.deflink.wcid.sta = true;
    ipad.deflink.wcid.phy_idx = 1;
    ipad.deflink.wcid.link_id = 1;
    ipad.deflink.wcid.link_valid = true;
    ipad.deflink.wcid.def_wcid = &ipad.deflink.wcid;
    ipad.deflink.woe_vport = 17;
    ipad.link[1] = &ipad.deflink;
    stas[7].mlo = false;
    stas[7].valid_links = BIT(1);
    stas[7].drv_priv = &ipad;
    memcpy(stas[7].addr, m1, 6);
    dev.mt76.wcid[7] = &ipad.deflink.wcid;
    lease = 1;
    mt7996_woe_ps_owner(&ctx, &ipad.deflink, stas[7].addr, 17, true);
    struct mt7996_woe_ps_peer *p = &ctx.ps.peers[1];
    assert(p->bound && !p->mlo && !p->applied && !p->wanted && !target[17]);

    /* Tag 2 PM=1 on wcid 7: sets MT_WCID_FLAG_PS, tx_inflight_limit=8, fences WOE->IDM! */
    send_bitmap(BIT(7), 0);
    assert(test_bit(MT_WCID_FLAG_PS, &ipad.deflink.wcid.flags));
    assert(ipad.deflink.wcid.tx_inflight_limit == MT_PS_TX_LIMIT);
    assert(ipad.deflink.woe_ps_span == 16 && ipad.deflink.woe_ps_sleep);
    drain();
    assert(target[17] && p->applied && !p->shaped);

    /* Tag 2 PM=0 on wcid 7: clears PS/limit and recovers direct WOE with 0ms wake hold! */
    int before_wake = txq_sched_calls;
    send_bitmap(0, 0);
    assert(!test_bit(MT_WCID_FLAG_PS, &ipad.deflink.wcid.flags));
    assert(ipad.deflink.wcid.tx_inflight_limit == 0);
    assert(txq_sched_calls > before_wake);
    drain();
    assert(!target[17] && !p->applied && !p->wanted);

    /* Legacy non-MLD STA (valid_links=0, link_valid=false, no child vport): still tracks PS! */
    static struct mt7996_sta legacy_sta = {0};
    legacy_sta.deflink.sta = &legacy_sta;
    legacy_sta.deflink.wcid.idx = 4;
    legacy_sta.deflink.wcid.sta = true;
    legacy_sta.deflink.wcid.link_valid = false;
    legacy_sta.deflink.wcid.def_wcid = &legacy_sta.deflink.wcid;
    legacy_sta.link[0] = &legacy_sta.deflink;
    stas[4].mlo = false;
    stas[4].valid_links = 0;
    stas[4].drv_priv = &legacy_sta;
    dev.mt76.wcid[4] = &legacy_sta.deflink.wcid;

    send_bitmap(BIT(4), 0);
    assert(test_bit(MT_WCID_FLAG_PS, &legacy_sta.deflink.wcid.flags));
    assert(legacy_sta.deflink.wcid.tx_inflight_limit == MT_PS_TX_LIMIT);
    send_bitmap(0, 0);
    assert(!test_bit(MT_WCID_FLAG_PS, &legacy_sta.deflink.wcid.flags));
    assert(legacy_sta.deflink.wcid.tx_inflight_limit == 0);

    /* TWT sleep must NOT trigger legacy PS or IDM fence for non-MLO STA. */
    ipad.deflink.twt.flowid_mask = 1;
    send_bitmap(BIT(7), 0);
    assert(!test_bit(MT_WCID_FLAG_PS, &ipad.deflink.wcid.flags));
    assert(!p->wanted && !target[17]);
    ipad.deflink.twt.flowid_mask = 0;

    mt7996_woe_ps_stop(&ctx.ps);
    return 0;
}
"""
        items = [
            pre,
            types,
            fixture,
            logic,
            d.HELPERS,
            extra,
            hdr[
                hdr.index("struct mt7996_mcu_ps_sync_event {") : hdr.index(
                    "struct mt7996_mcu_thermal_notify {"
                )
            ],
            re.search(r"^#define MT_PS_TX_LIMIT\s+\d+", files["mt76.h"], re.M)[0],
        ]
        for path, names in (
            ("mt76.h", ("mt76_wcid_primary",)),
            ("tx.c", ("mt76_wcid_ps_hold_clear", "mt76_sta_ps_transition", "mt76_wcid_tx_limit_set")),
            ("mt7996/mac.c", ("mt7996_mac_sta_ps_update", "mt7996_mac_sta_ps_set")),
            (
                "mt7996/mcu.c",
                ("mt7996_mcu_ps_transition", "mt7996_mcu_ps_bitmap", "mt7996_mcu_rx_ps_sync"),
            ),
        ):
            for name in names:
                items.append(function(files[path], name))
        with tempfile.TemporaryDirectory() as tmp:
            exe = Path(tmp) / "non_mlo_ps"
            subprocess.run(
                [
                    "cc",
                    "-std=gnu11",
                    "-Wall",
                    "-Wextra",
                    "-Werror",
                    "-Wno-sign-compare",
                    "-Wno-unused-variable",
                    "-Wno-unused-function",
                    "-Wno-unused-parameter",
                    "-O2",
                    "-x",
                    "c",
                    "-",
                    "-o",
                    exe,
                ],
                text=True,
                input="\n".join(items + [case]),
                check=True,
            )
            subprocess.run([exe], check=True, timeout=8)

    def test_281_early_rx_pm_gate_static_guardrails(self):
        mac = (trees()[2] / "mt7996/mac.c").read_text()
        fill_rx = function(mac, "mt7996_mac_fill_rx")
        self.assertIn("READ_ONCE(link->sta->deflink.woe_vport)", fill_rx)
        self.assertNotIn("if (sta && sta->mlo && link->sta", fill_rx)
        self.assertIn("link->twt.flowid_mask", fill_rx)
        self.assertIn("link->twt.btwt_mask", fill_rx)
        self.assertIn("mt7996_mac_sta_ps_update(dev, link->sta);", fill_rx)
        self.assertIn("mt76_wcid_ps_hold_clear(&dev->mt76, status->wcid);", fill_rx)
        self.assertIn("module_param(zte_oem_data_sw_pm, bool, 0644);", mac)

    def test_281_host_data_sw_power_mgmt_runtime(self):
        """Compile and run real mt7996_mac_write_txwi() across data/mgmt/ctrl/beacon."""
        tree = trees()[2]
        mac = (tree / "mt7996/mac.c").read_text()
        desc = (tree / "mt76_connac3_mac.h").read_text()
        defs = "\n".join(
            re.findall(r"^#define MT_TXD\d_\w+\s+[^\n]+", desc, re.M)
        )
        fn_txwi = function(mac, "mt7996_mac_write_txwi")
        fn_8023 = function(mac, "mt7996_mac_write_txwi_8023")
        fn_80211 = function(mac, "mt7996_mac_write_txwi_80211")
        prog = (
            r"""
#include <assert.h>
#include <stdbool.h>
#include <stdint.h>
#include <stddef.h>
#include <string.h>

#include <strings.h>

typedef uint8_t u8;
typedef uint16_t u16, __le16;
typedef uint32_t u32, __le32;
#define BIT(i) (1U << (i))
#define GENMASK(h,l) ((UINT32_MAX >> (31-(h))) & (UINT32_MAX << (l)))
#define FIELD_PREP(m,v) (((u32)(v) << __builtin_ctz(m)) & (m))
#define READ_ONCE(x) (x)
#define cpu_to_le16(x) (x)
#define le16_to_cpu(x) (x)
#define cpu_to_le32(x) (x)
#define le32_to_cpu(x) (x)
#define rcu_dereference(p) (p)
#define get_unaligned_be16(p) (((p)[0] << 8) | (p)[1])
#define is_multicast_ether_addr(a) (((a)[0] & 1) != 0)
#define IEEE80211_FCTL_FTYPE 0x000c
#define IEEE80211_FCTL_STYPE 0x00f0
#define IEEE80211_FTYPE_MGMT 0x0000
#define IEEE80211_FTYPE_CTL  0x0004
#define IEEE80211_FTYPE_DATA 0x0008
#define IEEE80211_STYPE_BEACON 0x0080
#define IEEE80211_STYPE_ACTION 0x00d0
#define IEEE80211_STYPE_QOS_DATA 0x0080
#define IEEE80211_STYPE_QOS_NULLFUNC 0x00c0
#define IEEE80211_STYPE_NULLFUNC 0x0040
#define IEEE80211_STYPE_BACK_REQ 0x0080
#define IEEE80211_QOS_CTL_TID_MASK 15
#define IEEE80211_LINK_UNSPECIFIED 0x0f
#define IEEE80211_TX_CTL_HW_80211_ENCAP BIT(0)
#define IEEE80211_TX_CTL_NO_ACK BIT(1)
#define IEEE80211_TX_CTL_USE_MINRATE BIT(2)
#define IEEE80211_TX_CTL_INJECTED BIT(3)
#define BSS_CHANGED_BEACON BIT(0)
#define BSS_CHANGED_BEACON_ENABLED BIT(1)
#define BSS_CHANGED_UNSOL_BCAST_PROBE_RESP BIT(2)
#define BSS_CHANGED_FILS_DISCOVERY BIT(3)
#define ETH_P_802_3_MIN 1536
#define MT_TX_HW_QUEUE_PHY 0x0c
#define MT_TXD_SIZE 32
#define MT_TX_TYPE_FW 3
#define MT_TX_TYPE_CT 1
#define MT_LMAC_ALTX0 0x10
#define MT_LMAC_BCN0 0x12
#define MT7996_MAX_WMM_SETS 4
#define MT_PACKET_ID_FIRST 1
#define MT_HDR_FORMAT_802_3 0
#define MT_HDR_FORMAT_802_11 2
#define MT_TX_ADDBA 7
#define MT_TX_NORMAL 0
#define MT_TX_FRAG_NONE 0
#define MT_TX_FRAG_FIRST 1
#define MT_TX_FRAG_MID 2
#define MT_TX_FRAG_LAST 3
#define MT7996_BASIC_RATES_TBL 1
#define WLAN_CATEGORY_BACK 3
#define WLAN_ACTION_ADDBA_REQ 0
#define IEEE80211_MIN_ACTION_SIZE(x) 26
#define IEEE80211_SEQ_TO_SN(s) (((s) >> 4) & 0xfff)
enum mt76_txq_id { MT_TXQ_VO, MT_TXQ_VI, MT_TXQ_BE, MT_TXQ_BK, MT_TXQ_PSD };
"""
            + defs
            + r"""
struct ieee80211_hdr { __le16 frame_control, duration_id; u8 addr1[6], addr2[6], addr3[6]; __le16 seq_ctrl; };
struct ieee80211_mgmt { __le16 frame_control, duration; u8 da[6], sa[6], bssid[6]; __le16 seq_ctrl; union { struct { u8 category, action_code; } action; } u; };
struct ieee80211_bar { __le16 frame_control, duration; u8 ra[6], ta[6]; __le16 control, start_seq_num; };
struct ieee80211_vif { void *drv_priv; u16 valid_links; };
struct ieee80211_sta { bool wme; };
struct ieee80211_key_conf { int dummy; };
struct ieee80211_tx_info { u32 flags; u8 hw_queue; struct { struct ieee80211_vif *vif; } control; };
struct sk_buff { u8 data[64]; unsigned len; unsigned priority; struct ieee80211_tx_info cb; };
#define IEEE80211_SKB_CB(s) (&(s)->cb)
struct mt76_vif_link { u8 omac_idx, wmm_idx, band_idx, mcast_rates_idx, beacon_rates_idx, basic_rates_idx; };
struct mt7996_vif { struct { struct mt76_vif_link *link[4]; } mt76; };
struct mt76_wcid { u16 idx; bool sta, amsdu, offchannel; u8 hw_key_idx2; struct ieee80211_sta *peer; };
struct mt76_dev { bool mt7990; bool mt7996; };
struct mt7996_dev { struct mt76_dev mt76; };
static bool zte_oem_data_sw_pm;
static bool is_mt7990(struct mt76_dev *d) { return d->mt7990; }
static bool is_mt7996(struct mt76_dev *d) { return d->mt7996; }
static bool ieee80211_is_data(__le16 fc) { return (fc & IEEE80211_FCTL_FTYPE) == IEEE80211_FTYPE_DATA; }
static bool ieee80211_is_mgmt(__le16 fc) { return (fc & IEEE80211_FCTL_FTYPE) == IEEE80211_FTYPE_MGMT; }
static bool ieee80211_is_beacon(__le16 fc) { return (fc & (IEEE80211_FCTL_FTYPE | IEEE80211_FCTL_STYPE)) == (IEEE80211_FTYPE_MGMT | IEEE80211_STYPE_BEACON); }
static bool ieee80211_is_action(__le16 fc) { return (fc & (IEEE80211_FCTL_FTYPE | IEEE80211_FCTL_STYPE)) == (IEEE80211_FTYPE_MGMT | IEEE80211_STYPE_ACTION); }
static bool ieee80211_is_nullfunc(__le16 fc) { return (fc & (IEEE80211_FCTL_FTYPE | IEEE80211_FCTL_STYPE)) == (IEEE80211_FTYPE_DATA | IEEE80211_STYPE_NULLFUNC); }
static bool ieee80211_is_back_req(__le16 fc) { return (fc & (IEEE80211_FCTL_FTYPE | IEEE80211_FCTL_STYPE)) == (IEEE80211_FTYPE_CTL | IEEE80211_STYPE_BACK_REQ); }
static bool ieee80211_has_a4(__le16 fc) { (void)fc; return false; }
static bool ieee80211_has_morefrags(__le16 fc) { (void)fc; return false; }
static bool ieee80211_is_first_frag(__le16 sc) { (void)sc; return true; }
static bool ieee80211_vif_is_mld(struct ieee80211_vif *v) { return v && v->valid_links != 0; }
static bool ieee80211_is_robust_mgmt_frame(struct sk_buff *s) { (void)s; return false; }
static bool ieee80211_is_group_privacy_action(struct sk_buff *s) { (void)s; return false; }
static unsigned ieee80211_get_hdrlen_from_skb(struct sk_buff *s) { (void)s; return 24; }
static u8 skb_get_queue_mapping(struct sk_buff *s) { (void)s; return 2; }
static u8 mt76_connac_lmac_mapping(u8 ac) { return ac; }
static struct ieee80211_sta *wcid_to_sta(struct mt76_wcid *w) { return w ? w->peer : NULL; }
static struct mt76_vif_link *mt7996_offchannel_link(struct mt76_wcid *w) { (void)w; return NULL; }
"""
            + fn_8023
            + "\n"
            + fn_80211
            + "\n"
            + fn_txwi
            + r"""
static u32 run_txwi(struct mt7996_dev *dev, bool is_8023, u16 fc, u32 changed) {
    struct ieee80211_sta sta = { .wme = true };
    struct mt76_wcid wcid = { .idx = 6, .sta = true, .peer = &sta };
    struct sk_buff skb = { .len = 48 };
    __le32 txwi[8] = {0};
    if (is_8023) {
        skb.cb.flags = IEEE80211_TX_CTL_HW_80211_ENCAP;
        /* Put non-data bytes in skb.data[0..1] to prove hdr->frame_control isn't misread */
        skb.data[0] = 0x00; skb.data[1] = 0x00;
        skb.data[12] = 0x08; skb.data[13] = 0x00;
    } else {
        struct ieee80211_hdr *h = (void *)skb.data;
        h->frame_control = fc;
        h->addr1[0] = 0x02;
    }
    mt7996_mac_write_txwi(dev, txwi, &skb, &wcid, NULL, 0, MT_TXQ_BE, changed, 0, false);
    return txwi[3];
}
int main(void) {
    struct mt7996_dev mt7993 = { .mt76 = { .mt7990 = true } };
    struct mt7996_dev mt7996 = { .mt76 = { .mt7996 = true } };

    /* Default (zte_oem_data_sw_pm=false): MT7993 clears SW_POWER_MGMT on ALL data frames */
    assert(!(run_txwi(&mt7993, true, 0, 0) & MT_TXD3_SW_POWER_MGMT));
    assert(!(run_txwi(&mt7993, false, IEEE80211_FTYPE_DATA | IEEE80211_STYPE_QOS_DATA, 0) & MT_TXD3_SW_POWER_MGMT));
    assert(!(run_txwi(&mt7993, false, IEEE80211_FTYPE_DATA | IEEE80211_STYPE_QOS_NULLFUNC, 0) & MT_TXD3_SW_POWER_MGMT));
    assert(!(run_txwi(&mt7993, false, IEEE80211_FTYPE_DATA | IEEE80211_STYPE_NULLFUNC, 0) & MT_TXD3_SW_POWER_MGMT));
    /* Mgmt & Ctrl keep SW_POWER_MGMT=1; Beacon still clears it */
    assert(run_txwi(&mt7993, false, IEEE80211_FTYPE_MGMT | IEEE80211_STYPE_ACTION, 0) & MT_TXD3_SW_POWER_MGMT);
    assert(run_txwi(&mt7993, false, IEEE80211_FTYPE_CTL | IEEE80211_STYPE_BACK_REQ, 0) & MT_TXD3_SW_POWER_MGMT);
    assert(!(run_txwi(&mt7993, false, IEEE80211_FTYPE_MGMT | IEEE80211_STYPE_BEACON, BSS_CHANGED_BEACON) & MT_TXD3_SW_POWER_MGMT));

    /* Runtime A/B toggle zte_oem_data_sw_pm=true restores SW_POWER_MGMT=1 on data */
    zte_oem_data_sw_pm = true;
    assert(run_txwi(&mt7993, true, 0, 0) & MT_TXD3_SW_POWER_MGMT);
    assert(run_txwi(&mt7993, false, IEEE80211_FTYPE_DATA | IEEE80211_STYPE_QOS_DATA, 0) & MT_TXD3_SW_POWER_MGMT);
    zte_oem_data_sw_pm = false;

    /* Non-MT7990 (MT7996) keeps upstream SW_POWER_MGMT=1 on data */
    assert(run_txwi(&mt7996, true, 0, 0) & MT_TXD3_SW_POWER_MGMT);
    assert(run_txwi(&mt7996, false, IEEE80211_FTYPE_DATA | IEEE80211_STYPE_QOS_DATA, 0) & MT_TXD3_SW_POWER_MGMT);
    return 0;
}
"""
        )
        with tempfile.TemporaryDirectory() as tmp:
            compile_run(Path(tmp), prog)

    def test_282_oem_sdo_auto_ba_bar_retry_and_post_cac_edcca(self):
        """Compile & execute real mac_init, edcca_init, dfs_init_radar_detector, and SDO_EVENT."""
        tree = trees()[2]
        mcu = (tree / "mt7996/mcu.c").read_text()
        mac = (tree / "mt7996/mac.c").read_text()
        mac_h = (tree / "mt7996/mac.h").read_text()
        connac_h = (tree / "mt76_connac.h").read_text()

        self.assertIn("PKT_TYPE_SDO_EVENT\t= 0x0d,", connac_h)
        self.assertIn("static bool zte_oem_red = true;", mcu)
        self.assertIn("static bool zte_oem_sdo_ba = true;", mcu)
        self.assertIn("module_param(zte_oem_sdo_ba, bool, 0444);", mcu)
        self.assertIn("static bool zte_oem_bar_retry;", mcu)
        self.assertIn("module_param(zte_oem_bar_retry, bool, 0444);", mcu)
        self.assertIn("case PKT_TYPE_SDO_EVENT:", function(mac, "mt7996_rx_check"))
        qrx = function(mac, "mt7996_queue_rx_skb")
        self.assertIn("case PKT_TYPE_SDO_EVENT:", qrx)
        sdo_branch = qrx[qrx.index("case PKT_TYPE_SDO_EVENT:") : qrx.index("case PKT_TYPE_TXS:")]
        self.assertIn("dev_kfree_skb(skb);", sdo_branch)

        sdo_defs = "\n".join(re.findall(r"^#define MT7996_SDO_EVENT_\w+\s+[^\n]+", mac_h, re.M))
        prog = (
            r"""
#include <assert.h>
#include <stdbool.h>
#include <stdint.h>
#include <stddef.h>
#include <string.h>

#include <strings.h>

typedef uint8_t u8;
typedef uint16_t u16, __le16;
typedef uint32_t u32, __le32;
#define __packed __attribute__((packed))
#define ARRAY_SIZE(a) (sizeof(a)/sizeof((a)[0]))
#define BUILD_BUG_ON(c) ((void)sizeof(char[1 - 2 * !!(c)]))
#define GENMASK(h,l) ((UINT32_MAX >> (31-(h))) & (UINT32_MAX << (l)))
#define FIELD_GET(m,v) (((v)&(m)) >> __builtin_ctz(m))
#define le32_get_bits(v,m) FIELD_GET(m,v)
#define u32_get_bits(v,m) FIELD_GET(m,v)
#define READ_ONCE(x) (x)
#define WRITE_ONCE(x,v) ((x)=(v))
#define cpu_to_le16(x) (x)
#define cpu_to_le32(x) (x)
#define le32_to_cpu(x) (x)
#define rcu_read_lock() ((void)0)
#define rcu_read_unlock() ((void)0)
#define rcu_dereference(p) (p)
#define dev_warn(...) ((void)0)
#define MT_BAND0 0
#define MT_BAND1 1
#define IEEE80211_NUM_TIDS 16
#define MCU_WM_UNI_CMD(x) (0x100 + MCU_UNI_##x)
#define MCU_WA_UNI_CMD(x) (0x200 + MCU_UNI_##x)
#define MCU_UNI_MLO_CONFIG 0x59
#define MCU_UNI_BAND_CONFIG 0x08
#define MCU_UNI_SDO 0x88
#define UNI_BAND_CONFIG_EDCCA_ENABLE 0x05
#define UNI_BAND_CONFIG_EDCCA_THRESHOLD 0x06
#define UNI_BAND_CONFIG_BAR_RETRY 0x0f
#define UNI_CMD_SDO_AUTO_BA 3
enum { MT7996_SDO_EVENT_BA_TRIGGER };
"""
            + sdo_defs
            + r"""
enum mt76_dfs_state { MT_DFS_STATE_UNKNOWN, MT_DFS_STATE_DISABLED, MT_DFS_STATE_CAC, MT_DFS_STATE_ACTIVE };
enum { RDD_CAC_END = 3, RDD_NORMAL_START = 4 };
struct ieee80211_link_sta { struct { bool ht_supported; } ht_cap; struct { bool has_he; } he_cap; };
struct ieee80211_sta { bool wme; struct ieee80211_link_sta *link[4]; };
struct mt76_wcid { u16 idx; u8 link_id; bool sta, sta_disabled; unsigned long ampdu_state; struct mt76_wcid *def_wcid; struct ieee80211_sta *peer; };
struct mt76_phy { u8 band_idx; enum mt76_dfs_state dfs_state; };
struct mt76_dev { void *dev; bool mt7990; bool woe; struct mt76_wcid *wcid[64]; };
struct mt7996_dev { struct mt76_dev mt76; };
struct mt7996_phy { struct mt7996_dev *dev; struct mt76_phy *mt76; bool rdd_stopped; };
static bool zte_oem_mlo_cfg = true, zte_oem_edcca = true, zte_oem_bar_retry = false, zte_oem_sdo_ba = true;
static bool is_mt7990(struct mt76_dev *d) { return d->mt7990; }
static bool mt7996_band_valid(struct mt7996_dev *d, u8 b) { (void)d; return b <= MT_BAND1; }
static bool mt76_zte_woe_active(struct mt76_dev *d) { return d->woe; }
static struct mt76_wcid *mt76_wcid_ptr(struct mt7996_dev *d, u16 i) { return i < 64 ? d->mt76.wcid[i] : NULL; }
static struct ieee80211_sta *wcid_to_sta(struct mt76_wcid *w) { return w ? w->peer : NULL; }
static bool test_and_set_bit(int b, unsigned long *p) { bool o = !!(*p & (1UL << b)); *p |= (1UL << b); return o; }
static void clear_bit(int b, unsigned long *p) { *p &= ~(1UL << b); }
static int ieee80211_start_tx_ba_session(struct ieee80211_sta *s, u8 tid, u16 to) { (void)s; (void)tid; (void)to; return 0; }
static int mmio_writes;
static void mt76_rmw(struct mt7996_dev *d, u32 reg, u32 mask, u32 val) {
    (void)d; (void)mask;
    assert((reg == 0x83088554 && val == 0xce) || (reg == 0x83088558 && val == 0xd8));
    mmio_writes++;
}
struct rec { int cmd; int len; bool wait; u8 bytes[32]; };
static struct rec recs[32];
static int nrecs;
static int mt76_mcu_send_msg(struct mt76_dev *d, int cmd, const void *data, int len, bool wait) {
    (void)d;
    assert(nrecs < 32 && len <= 32);
    recs[nrecs].cmd = cmd;
    recs[nrecs].len = len;
    recs[nrecs].wait = wait;
    memcpy(recs[nrecs].bytes, data, len);
    nrecs++;
    return 0;
}
static int ba_calls;
static u16 last_ba_wcid;
static u8 last_ba_tid;
static void mt7996_zte_woe_check_tx_ba(struct mt7996_dev *d, struct mt76_wcid *w, u8 tid) {
    (void)d;
    ba_calls++;
    last_ba_wcid = w->idx;
    last_ba_tid = tid;
}
static enum mt76_dfs_state next_dfs_state;
static int rdd_cmds;
static int mt7996_get_rdd_idx(struct mt7996_phy *p, bool bg) { (void)p; (void)bg; return 0; }
static enum mt76_dfs_state mt76_phy_dfs_state(struct mt76_phy *p) { (void)p; return next_dfs_state; }
static void mt7996_dfs_stop_radar_detector(struct mt7996_phy *p) { (void)p; }
static int mt7996_dfs_start_radar_detector(struct mt7996_phy *p) { (void)p; return 0; }
static int mt7996_mcu_rdd_cmd(struct mt7996_dev *d, int cmd, u8 idx, u8 val) { (void)d; (void)cmd; (void)idx; (void)val; rdd_cmds++; return 0; }
"""
            + function(mcu, "mt7996_mcu_oem_mt7993_edcca_init")
            + "\n"
            + function(mcu, "mt7996_mcu_oem_mt7993_mac_init")
            + "\n"
            + function(mac, "mt7996_mac_ba_trigger")
            + "\n"
            + function(mac, "mt7996_mac_rx_sdo_event")
            + "\n"
            + function(mac, "mt7996_dfs_init_radar_detector")
            + r"""
int main(void) {
    struct mt7996_dev dev = { .mt76 = { .mt7990 = true, .woe = true } };
    /* Default (zte_oem_bar_retry=false): 1 MLO_CONFIG + 4 EDCCA + 1 SDO_AUTO_BA = 6 msgs (no BAR_RETRY) */
    mt7996_mcu_oem_mt7993_mac_init(&dev);
    assert(nrecs == 6 && mmio_writes == 2);
    /* SDO_AUTO_BA: 0x88 tag 3, len 12, enable=1, target=0, timeout=1000 (0x03e8), wait=false */
    assert(recs[5].cmd == MCU_WA_UNI_CMD(SDO) && recs[5].len == 16 && !recs[5].wait);
    assert(recs[5].bytes[4] == 3 && recs[5].bytes[6] == 12 && recs[5].bytes[8] == 1 && recs[5].bytes[9] == 0);
    assert(recs[5].bytes[12] == 0xe8 && recs[5].bytes[13] == 0x03 && recs[5].bytes[14] == 0 && recs[5].bytes[15] == 0);

    /* Opt-in (zte_oem_bar_retry=true): adds 2 BAR_RETRY msgs (Band 0 & Band 1) -> 8 msgs */
    nrecs = 0; mmio_writes = 0;
    zte_oem_bar_retry = true;
    mt7996_mcu_oem_mt7993_mac_init(&dev);
    assert(nrecs == 8 && mmio_writes == 2);
    assert(recs[5].cmd == MCU_WM_UNI_CMD(BAND_CONFIG) && recs[5].len == 12 && recs[5].wait);
    assert(recs[5].bytes[0] == 0 && recs[5].bytes[4] == 0x0f && recs[5].bytes[6] == 8 && recs[5].bytes[8] == 1);
    assert(recs[6].cmd == MCU_WM_UNI_CMD(BAND_CONFIG) && recs[6].len == 12 && recs[6].wait);
    assert(recs[6].bytes[0] == 1 && recs[6].bytes[4] == 0x0f && recs[6].bytes[6] == 8 && recs[6].bytes[8] == 1);
    assert(recs[7].cmd == MCU_WA_UNI_CMD(SDO) && recs[7].len == 16 && !recs[7].wait);
    zte_oem_bar_retry = false;

    /* Post-CAC RDD_CAC_END on Band 1 re-applies Band 1 EDCCA without touching Band 0 MMIO */
    nrecs = 0; mmio_writes = 0;
    struct mt76_phy mphy = { .band_idx = MT_BAND1, .dfs_state = MT_DFS_STATE_CAC };
    struct mt7996_phy phy = { .dev = &dev, .mt76 = &mphy };
    next_dfs_state = MT_DFS_STATE_ACTIVE;
    assert(mt7996_dfs_init_radar_detector(&phy) == 0);
    assert(mphy.dfs_state == MT_DFS_STATE_ACTIVE && rdd_cmds == 1 && mmio_writes == 0);
    assert(nrecs == 2);
    assert(recs[0].cmd == MCU_WM_UNI_CMD(BAND_CONFIG) && recs[0].bytes[0] == MT_BAND1 && recs[0].bytes[4] == UNI_BAND_CONFIG_EDCCA_THRESHOLD);
    assert(recs[1].cmd == MCU_WM_UNI_CMD(BAND_CONFIG) && recs[1].bytes[0] == MT_BAND1 && recs[1].bytes[4] == UNI_BAND_CONFIG_EDCCA_ENABLE);

    /* SDO_EVENT BA trigger: truncated len<8 is safely ignored; valid event routes via def_wcid */
    u32 short_buf[1] = {0};
    mt7996_mac_rx_sdo_event(&dev, short_buf, 4);
    assert(ba_calls == 0);

    struct mt76_wcid defw = { .idx = 10, .sta = true };
    struct mt76_wcid secw = { .idx = 26, .sta = true, .def_wcid = &defw };
    dev.mt76.wcid[10] = &defw;
    dev.mt76.wcid[26] = &secw;
    /* count=2, entry0: id=0 (BA_TRIGGER), dw_len=0, wcid=26, tid=5; entry1: out-of-bounds truncated */
    u32 pkt[3] = {
        (2U << 20),
        0,
        (0U << 27) | (0U << 21) | (5U << 14) | 26U,
    };
    mt7996_mac_rx_sdo_event(&dev, pkt, sizeof(pkt));
    assert(ba_calls == 1 && last_ba_wcid == 10 && last_ba_tid == 5);
    return 0;
}
"""
        )
        with tempfile.TemporaryDirectory() as tmp:
            compile_run(Path(tmp), prog)

    def test_283_per_band_wcid_split_and_v7_drop_overflow(self):
        """Verify MT7990/MT7993 per-band WCID pool split and v7_drop overflow accounting."""
        tree = trees()[2]
        main_c = (tree / "mt7996/main.c").read_text()
        util_c = (tree / "util.c").read_text()
        mac_c = (tree / "mt7996/mac.c").read_text()
        dbg_c = (tree / "mt7996/debugfs.c").read_text()

        init_fn = function(main_c, "mt7996_mac_sta_init_link")
        self.assertRegex(
            init_fn,
            r"__mt76_wcid_alloc\(dev->mt76\.wcid_mask,\s*128,\s*min_t\(u16,\s*255,\s*limit\)\)",
        )
        self.assertIn("memset(msta_link->v7_drop, 0, sizeof(msta_link->v7_drop));", init_fn)
        self.assertIn("woe_drop", dbg_c)
        self.assertIn("spin_lock_bh(&lock);", function(dbg_c, "mt7996_fl_queue_show"))

        # Extract the exact per-band allocation logic + real __mt76_wcid_alloc + real mt7996_v7_drop_pair
        wcid_alloc_fn = function(util_c, "__mt76_wcid_alloc")
        v7_fn = function(mac_c, "mt7996_v7_drop_pair")
        desc = (tree / "mt76_connac3_mac.h").read_text()
        txfree_defs = "\n".join(re.findall(r"^#define MT_TXFREE\w+\s+[^\n]+", desc, re.M))

        prog = (
            r"""
#include <assert.h>
#include <stdbool.h>
#include <stdint.h>
#include <stddef.h>
#include <string.h>

#include <strings.h>

typedef uint8_t u8;
typedef uint16_t u16;
typedef uint32_t u32, __le32;
#define BIT(i) (1U << (i))
#define GENMASK(h,l) ((UINT32_MAX >> (31-(h))) & (UINT32_MAX << (l)))
#define FIELD_GET(m,v) (((v)&(m)) >> __builtin_ctz(m))
#define FIELD_PREP(m,v) (((u32)(v) << __builtin_ctz(m)) & (m))
#define DIV_ROUND_UP(n,d) (((n) + (d) - 1) / (d))
#define min_t(t,a,b) ({ t _a = (a); t _b = (b); _a < _b ? _a : _b; })
#define ARRAY_SIZE(a) (sizeof(a)/sizeof((a)[0]))
#define container_of(p,t,m) ((t *)((char *)(p)-offsetof(t,m)))
#define le32_to_cpu(x) (x)
#define atomic_read(p) (*(p))
#define atomic_inc(p) (++*(p))
static int atomic_cmpxchg(int *p, int o, int n) { int c = *p; if (c == o) *p = n; return c; }
"""
            + txfree_defs
            + "\n"
            + wcid_alloc_fn
            + r"""
static int mt76_wcid_alloc(u32 *mask, int size) { return __mt76_wcid_alloc(mask, 0, size); }
struct mt76_wcid { u16 idx; bool sta; };
struct mt7996_v7_drop { int key, headers, no_try; };
struct mt7996_sta_link {
    struct mt76_wcid wcid;
    struct mt7996_v7_drop v7_drop[8];
    int v7_overflow, v7_overflow_no_try;
};
"""
            + v7_fn
            + r"""
static int alloc_for_band(u32 *mask, bool mt7990, u8 band_idx, u16 limit) {
    int idx = -1;
    if (mt7990 && band_idx != 0 && limit > 128)
        idx = __mt76_wcid_alloc(mask, 128, min_t(u16, 255, limit));
    if (idx < 0)
        idx = mt76_wcid_alloc(mask, limit);
    return idx;
}
int main(void) {
    u32 mask[32] = {0};
    /* Reserve WCID 0 for global_wcid as mt7996_global_wcid_init() does */
    assert(mt76_wcid_alloc(mask, 511) == 0);

    /* MT7993 limit=511: Band 0 gets 1..127, Band 1 gets 128..254 (<255 avoids 0x00ff & WM <256 TXBF limit) */
    int b0 = alloc_for_band(mask, true, 0, 511);
    int b1 = alloc_for_band(mask, true, 1, 511);
    assert(b0 == 1 && b1 == 128 && b1 != 0xff && (b1 % 32) == 0 && b1 < 255);
    /* Roam Band 0 -> Band 1 never reuses WCID 1 */
    mask[b0 / 32] &= ~BIT(b0 % 32);
    int b1_roam = alloc_for_band(mask, true, 1, 511);
    assert(b1_roam == 129);

    /* Band 1 dedicated range stops strictly at 254 (never allocates 255/256 while 1..127 has room) */
    for (int i = 130; i < 255; i++)
        assert(alloc_for_band(mask, true, 1, 511) == i);
    assert(alloc_for_band(mask, true, 1, 511) == 1);

    /* Edge cases: limit=160 caps Band 1 at 128..159; limit=128 falls back directly to 1..127 */
    u32 small_mask[8] = {0};
    assert(mt76_wcid_alloc(small_mask, 160) == 0);
    for (int i = 128; i < 160; i++)
        assert(alloc_for_band(small_mask, true, 1, 160) == i);
    assert(alloc_for_band(small_mask, true, 1, 160) == 1);
    u32 tiny_mask[8] = {0};
    assert(mt76_wcid_alloc(tiny_mask, 128) == 0);
    assert(alloc_for_band(tiny_mask, true, 1, 128) == 1);

    /* v7_drop_pair: test hw source, host source, unresolved, and >8 distinct reason overflow */
    struct mt7996_sta_link link = { .wcid = { .idx = 255, .sta = true } };
    __le32 words[10];
    for (unsigned r = 0; r < 10; r++)
        words[r] = MT_TXFREE_INFO_HEADER | FIELD_PREP(MT_TXFREE_INFO_STAT, 3) | r;
    /* hw-only pair: source=1, 10 distinct reasons -> 8 slots + 2 overflows (all no_try) */
    mt7996_v7_drop_pair(&link.wcid, words, words + 10, 4, 4, 0);
    for (unsigned r = 0; r < 8; r++) {
        assert(link.v7_drop[r].key == ((1U << 7) | (3U << 5) | r));
        assert(link.v7_drop[r].headers == 1 && link.v7_drop[r].no_try == 1);
    }
    assert(link.v7_overflow == 2 && link.v7_overflow_no_try == 2);

    /* Unresolved pair (hw+host != tokens): source=0 on fresh link */
    struct mt7996_sta_link link2 = { .wcid = { .idx = 256, .sta = true } };
    __le32 w_host = MT_TXFREE_INFO_HEADER | FIELD_PREP(MT_TXFREE_INFO_STAT, 2) |
                    FIELD_PREP(MT_TXFREE_INFO_COUNT, 2) | 5U;
    mt7996_v7_drop_pair(&link2.wcid, &w_host, &w_host + 1, 3, 1, 1);
    assert(link2.v7_drop[0].key == ((0U << 7) | (2U << 5) | 5U));
    assert(link2.v7_drop[0].headers == 1 && link2.v7_drop[0].no_try == 0);
    return 0;
}
"""
        )
        with tempfile.TemporaryDirectory() as tmp:
            compile_run(Path(tmp), prog)


if __name__ == "__main__":
    unittest.main()
