#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Regression & CCMP security tests for Issue #21:
- MT7993 HW RRO 3.1 + WOE RX TID!=0 A-MSDU PN drops (GROUP_4=1 and !GROUP_4 via MT_RXD4_NORMAL_TID)
- Sub-64 BlockAck window skipping HW RRO (ba_rdd_rro=0, ba_pn_chk=0) + SW reorder + BAR routing
- UNI_WED_RRO_BA_SESSION_STATUS != 0 eviction fallback to SW reorder
- Strict CCMP replay protection (no >= 0 PN relaxation; no !GROUP_4 unconditional PN bypass)
"""

from pathlib import Path
import re
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parent))
import mt76_source

ROOT = mt76_source.ROOT
PATCH_293 = (
    ROOT / "package/kernel/mt76/woe/patches/293-mt7996-fix-rro-tid5-amsdu-pn-and-sub64-ba.patch"
)
MAKEFILE = ROOT / "package/kernel/mt76/Makefile"


def extract_c_func(src: str, signature: str) -> str:
    idx = src.index(signature)
    start = src.rfind("\n", 0, idx)
    start = 0 if start < 0 else start + 1
    while start > 0:
        prev_nl = src.rfind("\n", 0, start - 1)
        prev_line = src[prev_nl + 1 : start].strip()
        if prev_line in ("static", "static void", "static int", "static bool", "void", "int"):
            start = 0 if prev_nl < 0 else prev_nl + 1
        else:
            break
    brace = src.index("{", idx)
    depth = 0
    for i in range(brace, len(src)):
        if src[i] == "{":
            depth += 1
        elif src[i] == "}":
            depth -= 1
            if depth == 0:
                return src[start : i + 1] + "\n"
    raise AssertionError(f"Unclosed brace for {signature}")


class RroTid5FixTests(unittest.TestCase):
    def test_makefile_release_bumped_and_patch_present(self):
        self.assertTrue(PATCH_293.is_file())
        makefile = MAKEFILE.read_text()
        m_rel = re.search(
            r"^PKG_RELEASE:=\$\(if \$\(CONFIG_TARGET_zte_zx279133\),(\d+),4\)$",
            makefile,
            re.M,
        )
        self.assertIsNotNone(m_rel)
        self.assertGreaterEqual(int(m_rel.group(1)), 65)

    def test_zero_fuzz_replay_and_live_c_security_and_functional_proofs(self):
        with tempfile.TemporaryDirectory() as tmp:
            work = Path(tmp)
            mt76_source.prepare(work)

            mt76_h = (work / "mt76.h").read_text()
            connac3_h = (work / "mt76_connac3_mac.h").read_text()
            agg_rx_c = (work / "agg-rx.c").read_text()
            mac80211_c = (work / "mac80211.c").read_text()
            mac_c = (work / "mt7996/mac.c").read_text()
            main_c = (work / "mt7996/main.c").read_text()
            mcu_c = (work / "mt7996/mcu.c").read_text()

            # 1. Structural & security invariants on real patched sources
            self.assertIn("u8 hw_rro;\n\tu8 hw_rro_pn;", mt76_h)
            self.assertNotIn("amsdu_subframe", mt76_h)
            self.assertIn("#define MT_RXD4_NORMAL_TID\t\tGENMASK(6, 3)", connac3_h)

            check_pn_fn = extract_c_func(mac80211_c, "void mt76_check_ccmp_pn(")
            # P0-4 invariant: mt76_check_ccmp_pn MUST remain strictly > 0, never >= 0
            self.assertIn("valid = memcmp(status->iv, rx_pn, sizeof(status->iv)) > 0;", check_pn_fn)
            self.assertNotIn(">= 0", check_pn_fn)

            check_ctl_fn = extract_c_func(agg_rx_c, "mt76_rx_aggr_check_ctl(")
            self.assertIn("if (!tid || READ_ONCE(tid->hw_rro))", check_ctl_fn)

            sta_ba_fn = extract_c_func(mcu_c, "mt7996_mcu_sta_ba(")
            self.assertIn("params->buf_size >= 64", sta_ba_fn)
            self.assertIn("ba->ba_pn_chk = hw_rro && wcid->rx_check_pn;", sta_ba_fn)

            ampdu_fn = extract_c_func(main_c, "mt7996_ampdu_action(")
            self.assertIn("if (mt7996_has_hwrro(dev) && params->buf_size >= 64)", ampdu_fn)
            self.assertIn("WRITE_ONCE(rx_tid->hw_rro, 1);", ampdu_fn)
            self.assertIn(
                "if (ret)\n\t\t\tmt76_rx_aggr_stop(&dev->mt76, &msta->deflink.wcid, tid);",
                ampdu_fn,
            )

            rro_evt_fn = extract_c_func(mcu_c, "mt7996_mcu_wed_rro_event(")
            self.assertIn("WRITE_ONCE(tid->hw_rro, 0);", rro_evt_fn)
            self.assertIn("WRITE_ONCE(tid->hw_rro_pn, 0);", rro_evt_fn)

            fill_rx_fn = extract_c_func(mac_c, "mt7996_mac_fill_rx(")
            self.assertIn("FIELD_GET(MT_RXD4_NORMAL_TID, rxd4)", fill_rx_fn)
            self.assertIn("hw_rro_pn = pwcid->rx_check_pn &&", fill_rx_fn)
            self.assertIn("if (hw_rro_pn && is_mt7990(&dev->mt76) &&", fill_rx_fn)
            self.assertIn("(status->flag & RX_FLAG_DECRYPTED)", fill_rx_fn)
            self.assertIn("!(status->flag & RX_FLAG_ONLY_MONITOR)", fill_rx_fn)
            self.assertLess(
                fill_rx_fn.index("status->flag |= RX_FLAG_8023;"),
                fill_rx_fn.index("status->amsdu = false;"),
            )

            # Extract the EXACT patched HDR_TRANS=1 RRO/WOE block from real mt7996_mac_fill_rx()
            # so our live C harness runs the genuine patched branch byte-for-byte!
            b_start = fill_rx_fn.index("\t\tstatus->flag |= RX_FLAG_8023;")
            b_end = fill_rx_fn.index("\t\tif (rxd1 & MT_RXD1_NORMAL_GROUP_4)\n\t\t\tstatus->no_flow_learn")
            real_fill_rx_8023_block = fill_rx_fn[b_start:b_end]

            poll_complete_fn = extract_c_func(mac80211_c, "void mt76_rx_poll_complete(")
            aggr_reorder_fn = extract_c_func(agg_rx_c, "void mt76_rx_aggr_reorder(")
            release_burst_fn = extract_c_func(mac80211_c, "static void mt76_rx_release_burst(")

            harness = r"""
#include <assert.h>
#include <errno.h>
#include <stdbool.h>
#include <stdint.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

typedef uint8_t u8;
typedef int8_t s8;
typedef uint16_t u16;
typedef uint32_t u32;
typedef uint64_t u64;
typedef uint16_t __le16;
typedef uint32_t __le32;

#define __packed __attribute__((packed))
#define __rcu
#define EXPORT_SYMBOL_GPL(x)
#define ARRAY_SIZE(a) (sizeof(a) / sizeof((a)[0]))
#define BUILD_BUG_ON(cond) _Static_assert(!(cond), #cond)
#define READ_ONCE(x) (*(volatile __typeof__(x) *)&(x))
#define WRITE_ONCE(x, v) (*(volatile __typeof__(x) *)&(x) = (v))
#define cpu_to_le16(x) ((__le16)(x))
#define le16_to_cpu(x) ((u16)(x))
#define le32_to_cpu(x) ((u32)(x))
#define BIT(n) (1U << (n))
#define GENMASK(h, l) (((~0U) - (1U << (l)) + 1) & (~0U >> (31 - (h))))
#define FIELD_GET(mask, reg) (((reg) & (mask)) >> __builtin_ctz(mask))
#define FIELD_PREP(mask, val) (((u32)(val) << __builtin_ctz(mask)) & (mask))
#define IS_ERR(p) ((uintptr_t)(p) >= (uintptr_t)-4095)
#define PTR_ERR(p) ((int)(intptr_t)(p))

#define IEEE80211_NUM_TIDS 16
#define IEEE80211_MAX_CHAINS 4
#define IEEE80211_QOS_CTL_TID_MASK 0x000f
#define IEEE80211_QOS_CTL_ACK_POLICY_MASK 0x0060
#define IEEE80211_QOS_CTL_ACK_POLICY_NOACK 0x0020
#define IEEE80211_SEQ_TO_SN(s) (((s) & 0xfff0) >> 4)

#define MT_RXD1_NORMAL_GROUP_4  BIT(19)
#define MT_RXD4_NORMAL_PAYLOAD_FORMAT GENMASK(1, 0)
#define MT_RXD4_FIRST_AMSDU_FRAME     GENMASK(1, 0)
#define MT_RXD4_MID_AMSDU_FRAME       BIT(1)
#define MT_RXD4_LAST_AMSDU_FRAME      BIT(0)
#define MT_RXD4_NORMAL_TID            GENMASK(6, 3)

#define RX_FLAG_DECRYPTED       BIT(0)
#define RX_FLAG_ONLY_MONITOR    BIT(1)
#define RX_FLAG_IV_STRIPPED     BIT(2)
#define RX_FLAG_PN_VALIDATED    BIT(3)
#define RX_FLAG_8023            BIT(4)
#define RX_FLAG_DUP_VALIDATED   BIT(5)

#define MT76_HWRRO_OFF  0
#define MT76_HWRRO_V3   1
#define MT76_HWRRO_V3_1 2

enum mt76_rxq_id {
    MT_RXQ_MAIN = 0,
    MT_RXQ_RRO_RXDMAD_C = 1,
    __MT_RXQ_MAX = 2,
};

#define MT_BA_TYPE_ORIGINATOR 1
#define MT_BA_TYPE_RECIPIENT  2
#define STA_REC_BA 6
#define MT7996_STA_UPDATE_MAX_SIZE 64
#define MCU_WMWA_UNI_CMD(x) 1
#define UNI_WED_RRO_BA_SESSION_STATUS 0
#define UNI_WED_RRO_BA_SESSION_DELETE 2
#define GFP_ATOMIC 0

typedef int spinlock_t;
static void spin_lock_bh(spinlock_t *l) { (void)l; }
static void spin_unlock_bh(spinlock_t *l) { (void)l; }
static void rcu_read_lock(void) {}
static void rcu_read_unlock(void) {}
#define rcu_dereference(p) (p)

struct ieee80211_sta { int dummy; };
struct ieee80211_hdr { __le16 frame_control; __le16 duration_id; u8 addr1[6]; u8 addr2[6]; u8 addr3[6]; __le16 seq_ctrl; };
struct ieee80211_bar { __le16 frame_control; __le16 duration; u8 ra[6]; u8 ta[6]; __le16 control; __le16 start_seq_num; };
struct ieee80211_ampdu_params { u16 buf_size; u16 ssn; u8 tid; bool amsdu; };

static bool ieee80211_is_ctl(__le16 fc) { return (fc & 0x000c) == 0x0004; }
static bool ieee80211_is_back_req(__le16 fc) { return (fc & 0x00fc) == 0x0084; }
static bool ieee80211_is_mgmt(__le16 fc) { return (fc & 0x000c) == 0x0000; }
static bool ieee80211_is_data_qos(__le16 fc) { return (fc & 0x008c) == 0x0088; }
static bool ieee80211_is_qos_nullfunc(__le16 fc) { return (fc & 0x00fc) == 0x00c8; }
static bool ieee80211_has_tods(__le16 fc) { return !!(fc & 0x0100); }
static bool ieee80211_is_frag(struct ieee80211_hdr *h) { (void)h; return false; }
static bool ieee80211_is_first_frag(__le16 s) { (void)s; return true; }
static bool ieee80211_sn_less(u16 sn1, u16 sn2) { return ((sn1 - sn2) & 0xfff) > 0x800; }
static u16 ieee80211_sn_inc(u16 sn) { return (sn + 1) & 0xfff; }
static u16 ieee80211_sn_sub(u16 sn1, u16 sn2) { return (sn1 - sn2) & 0xfff; }

struct mt76_dev;
struct mt76_wcid;

struct mt76_rx_status {
    union {
        struct mt76_wcid *wcid;
        u16 wcid_idx;
    };
    u32 reorder_time;
    u32 ampdu_ref;
    u32 timestamp;
    u8 iv[6];
    u8 phy_idx:2;
    u8 aggr:1;
    u8 no_flow_learn:1;
    u8 qos_ctl;
    u16 seqno;
    u16 freq;
    u32 flag;
    u8 enc_flags;
    u8 encoding:3, bw:4;
    union {
        struct { u8 he_ru:3; u8 he_gi:2; u8 he_dcm:1; };
        struct { u8 ru:4; u8 gi:2; } eht;
    };
    u8 amsdu:1, first_amsdu:1, last_amsdu:1, skip_pn_check:1, group:1,
       key_id:2, misrouted:1;
    u8 rate_idx;
    u8 nss:5, band:3;
    u8 chains;
    s8 chain_signal[IEEE80211_MAX_CHAINS];
};

BUILD_BUG_ON(sizeof(struct mt76_rx_status) > 48);

struct sk_buff_shinfo {
    struct sk_buff *frag_list;
};

struct sk_buff {
    struct sk_buff *next;
    struct sk_buff *prev;
    struct sk_buff_shinfo shinfo;
    u8 cb[48];
    u8 *data;
    u32 len;
    int id;
    bool freed;
};
#define skb_shinfo(s) (&(s)->shinfo)

struct sk_buff_head {
    struct sk_buff *head;
    struct sk_buff *tail;
};

static void __skb_queue_head_init(struct sk_buff_head *q) { q->head = q->tail = NULL; }
static void __skb_queue_tail(struct sk_buff_head *q, struct sk_buff *s) {
    s->next = NULL;
    s->prev = q->tail;
    if (q->tail) q->tail->next = s;
    else q->head = s;
    q->tail = s;
}
static struct sk_buff *__skb_dequeue(struct sk_buff_head *q) {
    struct sk_buff *s = q->head;
    if (!s) return NULL;
    q->head = s->next;
    if (q->head) q->head->prev = NULL;
    else q->tail = NULL;
    s->next = s->prev = NULL;
    return s;
}
static void __skb_unlink(struct sk_buff *s, struct sk_buff_head *q) {
    if (s->prev) s->prev->next = s->next;
    else q->head = s->next;
    if (s->next) s->next->prev = s->prev;
    else q->tail = s->prev;
    s->next = s->prev = NULL;
}
static void skb_pull(struct sk_buff *s, u32 len) { s->data += len; s->len -= len; }

static int g_freed_skbs = 0;
static void dev_kfree_skb(struct sk_buff *s) {
    /* Dropping head also drops any chained frag_list subframes (mirrors Linux kfree_skb) */
    struct sk_buff *n = skb_shinfo(s)->frag_list;
    skb_shinfo(s)->frag_list = NULL;
    s->freed = true;
    g_freed_skbs++;
    while (n) {
        struct sk_buff *nx = n->next;
        n->next = NULL;
        n->freed = true;
        g_freed_skbs++;
        n = nx;
    }
}

static void *mt76_skb_get_hdr(struct sk_buff *skb) { return skb->data; }

struct mt76_rx_tid {
    struct mt76_dev *dev;
    spinlock_t lock;
    int reorder_work;
    u16 id;
    u16 head;
    u16 size;
    u16 nframes;
    u8 num;
    u8 started:1, stopped:1, timer_pending:1;
    u8 hw_rro;
    u8 hw_rro_pn;
    struct sk_buff *reorder_buf[];
};

struct mt76_rx_group_pn {
    u8 key_mask;
    u8 pn[4][IEEE80211_NUM_TIDS][6];
};
struct mt76_rx_mgmt_pn { bool enabled; };

struct mt76_wcid {
    struct mt76_rx_tid *aggr[IEEE80211_NUM_TIDS];
    struct mt76_wcid *def_wcid;
    u8 rx_key_pn[IEEE80211_NUM_TIDS + 1][6];
    struct mt76_rx_group_pn *rx_group_pn;
    struct mt76_rx_mgmt_pn rx_mgmt_pn;
    u8 rx_check_pn;
    u8 sta;
    u16 idx;
    struct ieee80211_sta fake_sta;
};

static struct mt76_wcid *mt76_wcid_primary(struct mt76_wcid *w) {
    return w->def_wcid ? w->def_wcid : w;
}
static struct ieee80211_sta *wcid_to_sta(struct mt76_wcid *w) {
    return (w && w->sta) ? &w->fake_sta : NULL;
}

struct mtk_wed_device { int active; };
struct mt76_dev {
    void *dev;
    void *hw;
    struct { struct mtk_wed_device wed; } mmio;
    struct sk_buff_head rx_skb[__MT_RXQ_MAX];
    u8 hwrro_mode;
    u16 chip_id;
};
struct mt76_phy {
    struct mt76_dev *dev;
    struct {
        struct sk_buff *head;
        struct sk_buff **tail;
        u16 seqno;
        u16 wcid_idx;
    } rx_amsdu[__MT_RXQ_MAX];
};
struct napi_struct { int dummy; };
struct mt76_vif_link { int dummy; };

struct mt7996_wed_rro_session_id {
    u16 id;
    int list;
};
struct mt7996_dev {
    struct mt76_dev mt76;
    struct {
        spinlock_t lock;
        int poll_list;
        int work;
    } wed_rro;
    struct mt76_wcid *wcids[16];
    bool woe_rx_on;
};

static bool mt76_is_mmio(struct mt76_dev *d) { (void)d; return true; }
static bool mtk_wed_device_active(struct mtk_wed_device *w) { return w->active != 0; }
static bool mtk_wed_get_rx_capa(struct mtk_wed_device *w) { (void)w; return false; }
static bool mt76_npu_device_active(struct mt76_dev *d) { (void)d; return false; }
static bool is_mt7990(struct mt76_dev *d) { return d->chip_id == 0x7993; }
static bool mt7996_has_hwrro(struct mt7996_dev *d) { return d->mt76.hwrro_mode != MT76_HWRRO_OFF; }
static bool mt7996_zte_woe_rx_enabled(struct mt7996_dev *d) { return d->woe_rx_on; }
static struct mt76_wcid *mt76_wcid_ptr(struct mt7996_dev *d, u16 idx) {
    return idx < 16 ? d->wcids[idx] : NULL;
}

static u32 jiffies = 100;
static u32 mt76_aggr_tid_to_timeo(u8 tidno) { return tidno >= 4 ? 10 : 25; }
static void ieee80211_queue_delayed_work(void *hw, int *w, u32 d) { (void)hw; (void)w; (void)d; }
static void ieee80211_queue_work(void *hw, int *w) { (void)hw; (void)w; }
static void *mt76_hw(struct mt7996_dev *d) { return d->mt76.hw; }
static void list_add_tail(int *a, int *b) { (void)a; (void)b; }
static void *kzalloc(size_t sz, int flags) { (void)flags; return calloc(1, sz); }
#define dev_warn_ratelimited(dev, fmt, ...) ((void)0)

static u8 *mt76_rx_group_pn(struct mt76_rx_status *s, int idx) { (void)s; (void)idx; return NULL; }
static bool mt76_rx_mgmt_pn_check(struct mt76_rx_mgmt_pn *m, struct mt76_rx_status *s, u8 *pn) {
    (void)m; (void)s; (void)pn; return true;
}
static void mt76_check_sta(struct mt76_dev *dev, struct sk_buff *skb) { (void)dev; (void)skb; }

void mt76_check_ccmp_pn(struct sk_buff *skb);

static void mt76_rx_aggr_pn_check(struct sk_buff *skb) {
    struct mt76_rx_status *status = (struct mt76_rx_status *)skb->cb;
    mt76_check_ccmp_pn(skb);
    status->skip_pn_check = true;
}

static void mt76_aggr_release(struct mt76_rx_tid *tid, struct sk_buff_head *frames, int idx) {
    struct sk_buff *skb;
    tid->head = ieee80211_sn_inc(tid->head);
    skb = tid->reorder_buf[idx];
    if (!skb) return;
    tid->reorder_buf[idx] = NULL;
    tid->nframes--;
    mt76_rx_aggr_pn_check(skb);
    __skb_queue_tail(frames, skb);
}

static void mt76_rx_aggr_release_frames(struct mt76_rx_tid *tid, struct sk_buff_head *frames, u16 head) {
    while (ieee80211_sn_less(tid->head, head)) {
        mt76_aggr_release(tid, frames, tid->head % tid->size);
    }
}

static void mt76_rx_aggr_release_head(struct mt76_rx_tid *tid, struct sk_buff_head *frames) {
    int idx = tid->head % tid->size;
    while (tid->reorder_buf[idx]) {
        mt76_aggr_release(tid, frames, idx);
        idx = tid->head % tid->size;
    }
}

static void mt76_rx_release_amsdu(struct mt76_phy *phy, enum mt76_rxq_id q) {
    struct sk_buff *skb = phy->rx_amsdu[q].head;
    if (!skb) return;
    phy->rx_amsdu[q].head = NULL;
    phy->rx_amsdu[q].tail = NULL;
    __skb_queue_tail(&phy->dev->rx_skb[q], skb);
}

static struct sk_buff *g_delivered[64];
static int g_delivered_cnt = 0;
static int g_dropped_monitor_8023 = 0;

static void mt76_rx_complete(struct mt76_dev *dev, struct sk_buff_head *frames, struct napi_struct *napi) {
    struct sk_buff *skb;
    (void)dev; (void)napi;
    while ((skb = __skb_dequeue(frames)) != NULL) {
        struct mt76_rx_status *status = (struct mt76_rx_status *)skb->cb;
        struct sk_buff *nskb = skb_shinfo(skb)->frag_list;
        mt76_check_ccmp_pn(skb);
        if ((status->flag & RX_FLAG_ONLY_MONITOR) && (status->flag & RX_FLAG_8023)) {
            g_dropped_monitor_8023++;
            dev_kfree_skb(skb);
            continue;
        }
        skb_shinfo(skb)->frag_list = NULL;
        assert(g_delivered_cnt < 64);
        g_delivered[g_delivered_cnt++] = skb;
        while (nskb) {
            skb = nskb;
            nskb = nskb->next;
            skb->next = NULL;
            assert(g_delivered_cnt < 64);
            g_delivered[g_delivered_cnt++] = skb;
        }
    }
}

/* MCU STA_REC_BA + RRO event structs */
struct tlv { __le16 tag; __le16 len; } __packed;
struct sta_rec_ba_uni {
    __le16 tag; __le16 len;
    u8 tid; u8 ba_type; u8 amsdu; u8 ba_en;
    __le16 ssn; __le16 winsize;
    u8 ba_rdd_rro; u8 ba_pn_chk; u8 __rsv[2];
} __packed;
struct mt7996_mcu_rxd { u8 hdr[32]; } __packed;
struct mt7996_mcu_wed_rro_ba_event {
    __le16 tag; __le16 len;
    __le16 wlan_id; u8 tid; u8 rsv;
    __le32 status; __le16 id; u8 rsv2[2];
} __packed;
struct mt7996_mcu_wed_rro_ba_delete_event {
    __le16 tag; __le16 len;
    __le16 session_id; u8 rsv[6];
} __packed;

static struct sta_rec_ba_uni g_last_ba;
static struct sk_buff g_mcu_skb;
static struct sk_buff *__mt76_connac_mcu_alloc_sta_req(struct mt76_dev *d, struct mt76_vif_link *v,
                                                       struct mt76_wcid *w, int sz) {
    (void)d; (void)v; (void)w; (void)sz;
    memset(&g_last_ba, 0, sizeof(g_last_ba));
    return &g_mcu_skb;
}
static struct tlv *mt76_connac_mcu_add_tlv(struct sk_buff *s, int tag, int len) {
    (void)s;
    g_last_ba.tag = cpu_to_le16(tag);
    g_last_ba.len = cpu_to_le16(len);
    return (struct tlv *)&g_last_ba;
}
static int mt76_mcu_skb_send_msg(struct mt76_dev *d, struct sk_buff *s, int cmd, bool wait) {
    (void)d; (void)s; (void)cmd; (void)wait; return 0;
}

/* === REAL PATCHED FUNCTIONS FROM WORKTREE === */
""" + check_pn_fn + "\n" + check_ctl_fn + "\n" + aggr_reorder_fn + "\n" + release_burst_fn + "\n" + poll_complete_fn + "\n" + sta_ba_fn + "\n" + rro_evt_fn + r"""

/* Wrapper running the EXACT patched HDR_TRANS=1 block from mt7996_mac_fill_rx() */
static void run_real_fill_rx_8023(struct mt7996_dev *dev, enum mt76_rxq_id q,
                                  struct sk_buff *skb, struct mt76_wcid *wcid,
                                  bool unicast, bool has_group4, bool decrypted,
                                  bool icv_err, u8 basic_tid, u8 amsdu_info,
                                  u16 seqno, u64 pn) {
    struct mt76_rx_status *status = (struct mt76_rx_status *)skb->cb;
    u32 rxd1 = has_group4 ? MT_RXD1_NORMAL_GROUP_4 : 0;
    u32 rxd4 = FIELD_PREP(MT_RXD4_NORMAL_PAYLOAD_FORMAT, amsdu_info) |
               FIELD_PREP(MT_RXD4_NORMAL_TID, basic_tid);
    __le16 fc = has_group4 ? cpu_to_le16(0x0088) : 0; /* QoS Data when GROUP_4 present */
    u8 qos_ctl = has_group4 ? basic_tid : 0;

    memset(status, 0, sizeof(*status));
    status->wcid = wcid;
    status->group = !unicast;
    if (icv_err)
        status->flag |= RX_FLAG_ONLY_MONITOR;
    if (decrypted) {
        status->flag |= RX_FLAG_DECRYPTED | RX_FLAG_IV_STRIPPED;
        status->iv[0] = (pn >> 40) & 0xff;
        status->iv[1] = (pn >> 32) & 0xff;
        status->iv[2] = (pn >> 24) & 0xff;
        status->iv[3] = (pn >> 16) & 0xff;
        status->iv[4] = (pn >> 8) & 0xff;
        status->iv[5] = pn & 0xff;
    }
    status->amsdu = !!amsdu_info;
    if (status->amsdu) {
        status->first_amsdu = amsdu_info == MT_RXD4_FIRST_AMSDU_FRAME;
        status->last_amsdu = amsdu_info == MT_RXD4_LAST_AMSDU_FRAME;
    }

""" + real_fill_rx_8023_block + r"""

    if (!status->wcid || !ieee80211_is_data_qos(fc))
        return;

    status->qos_ctl = qos_ctl;
    status->aggr = unicast && !ieee80211_is_qos_nullfunc(fc);
    status->seqno = seqno;
}

static void set_pn(u8 dst[6], u64 val) {
    dst[0] = (val >> 40) & 0xff;
    dst[1] = (val >> 32) & 0xff;
    dst[2] = (val >> 24) & 0xff;
    dst[3] = (val >> 16) & 0xff;
    dst[4] = (val >> 8) & 0xff;
    dst[5] = val & 0xff;
}

static struct sk_buff *alloc_skb(int id) {
    struct sk_buff *s = calloc(1, sizeof(*s));
    s->id = id;
    return s;
}

static struct mt76_rx_tid *alloc_tid(struct mt76_dev *dev, u8 num, u16 ssn, u16 size,
                                     u8 hw_rro, u8 hw_rro_pn) {
    struct mt76_rx_tid *t = calloc(1, sizeof(*t) + size * sizeof(struct sk_buff *));
    t->dev = dev;
    t->num = num;
    t->head = ssn;
    t->size = size;
    t->hw_rro = hw_rro;
    t->hw_rro_pn = hw_rro_pn;
    return t;
}

int main(void) {
    struct mt7996_dev dev;
    memset(&dev, 0, sizeof(dev));
    dev.mt76.chip_id = 0x7993;
    dev.mt76.hwrro_mode = MT76_HWRRO_V3_1;
    dev.woe_rx_on = true;

    struct mt76_phy phy;
    memset(&phy, 0, sizeof(phy));
    phy.dev = &dev.mt76;

    struct mt76_wcid wcid;
    memset(&wcid, 0, sizeof(wcid));
    wcid.sta = 1;
    wcid.idx = 3;
    wcid.rx_check_pn = 1;
    dev.wcids[3] = &wcid;

    /* ---------------------------------------------------------------
     * PROOF 1: mt7996_mcu_sta_ba() sub-64 vs >=64 vs TX BA gating
     * --------------------------------------------------------------- */
    struct mt76_vif_link mvif = {0};
    struct ieee80211_ampdu_params p = { .tid = 5, .ssn = 0, .amsdu = true };

    p.buf_size = 32;
    assert(mt7996_mcu_sta_ba(&dev, &mvif, &p, &wcid, true, false) == 0);
    assert(g_last_ba.ba_rdd_rro == 0 && g_last_ba.ba_pn_chk == 0);
    assert(g_last_ba.ba_en == (1 << 5));

    p.buf_size = 64;
    assert(mt7996_mcu_sta_ba(&dev, &mvif, &p, &wcid, true, false) == 0);
    assert(g_last_ba.ba_rdd_rro == 1 && g_last_ba.ba_pn_chk == 1);

    p.buf_size = 256;
    assert(mt7996_mcu_sta_ba(&dev, &mvif, &p, &wcid, true, false) == 0);
    assert(g_last_ba.ba_rdd_rro == 1 && g_last_ba.ba_pn_chk == 1);

    /* TX BA (tx=true) -> NEVER sets ba_rdd_rro or ba_pn_chk */
    assert(mt7996_mcu_sta_ba(&dev, &mvif, &p, &wcid, true, true) == 0);
    assert(g_last_ba.ba_rdd_rro == 0 && g_last_ba.ba_pn_chk == 0);

    /* ---------------------------------------------------------------
     * PROOF 2: Issue #21 TID=5 HW RRO 3.1 (hw_rro=1, hw_rro_pn=1)
     *          wcid->rx_key_pn[0]=50000; TID=5 PN=213 (strictly < 50000).
     *          Both GROUP_4=1 and !GROUP_4 (MT_RXD4_NORMAL_TID=5) pass
     *          with RX_FLAG_PN_VALIDATED and ZERO pollution of rx_key_pn[0].
     * --------------------------------------------------------------- */
    set_pn(wcid.rx_key_pn[0], 50000);
    set_pn(wcid.rx_key_pn[5], 212);
    struct mt76_rx_tid *tid5_hw = alloc_tid(&dev.mt76, 5, 0, 256, 1, 1);
    wcid.aggr[5] = tid5_hw;

    g_delivered_cnt = 0; g_dropped_monitor_8023 = 0;
    struct sk_buff *sf1 = alloc_skb(1);
    struct sk_buff *sf2 = alloc_skb(2);
    struct sk_buff *ng4_hw = alloc_skb(3);
    run_real_fill_rx_8023(&dev, MT_RXQ_RRO_RXDMAD_C, sf1, &wcid, true, true, true, false, 5,
                          MT_RXD4_FIRST_AMSDU_FRAME, 213, 213);
    run_real_fill_rx_8023(&dev, MT_RXQ_RRO_RXDMAD_C, sf2, &wcid, true, true, true, false, 5,
                          MT_RXD4_LAST_AMSDU_FRAME, 213, 213);
    run_real_fill_rx_8023(&dev, MT_RXQ_RRO_RXDMAD_C, ng4_hw, &wcid, true, false, true, false, 5,
                          MT_RXD4_LAST_AMSDU_FRAME, 213, 213);
    /* Under WOE RX + hw_rro=1, amsdu is cleared (partial-trap safe) and qos_ctl==5 even for !GROUP_4 */
    assert(((struct mt76_rx_status *)sf1->cb)->amsdu == 0);
    assert(((struct mt76_rx_status *)sf2->cb)->amsdu == 0);
    assert(((struct mt76_rx_status *)ng4_hw->cb)->qos_ctl == 5);
    assert(((struct mt76_rx_status *)ng4_hw->cb)->skip_pn_check == 1);
    assert(((struct mt76_rx_status *)ng4_hw->cb)->flag & RX_FLAG_PN_VALIDATED);

    mt76_rx_release_burst(&phy, MT_RXQ_RRO_RXDMAD_C, sf1);
    mt76_rx_release_burst(&phy, MT_RXQ_RRO_RXDMAD_C, sf2);
    mt76_rx_release_burst(&phy, MT_RXQ_RRO_RXDMAD_C, ng4_hw);
    mt76_rx_poll_complete(&dev.mt76, MT_RXQ_RRO_RXDMAD_C, NULL);
    assert(g_dropped_monitor_8023 == 0);
    assert(g_delivered_cnt == 3);
    assert((((struct mt76_rx_status *)sf1->cb)->flag & (RX_FLAG_DUP_VALIDATED | RX_FLAG_PN_VALIDATED)) ==
           (RX_FLAG_DUP_VALIDATED | RX_FLAG_PN_VALIDATED));
    assert((((struct mt76_rx_status *)sf2->cb)->flag & (RX_FLAG_DUP_VALIDATED | RX_FLAG_PN_VALIDATED)) ==
           (RX_FLAG_DUP_VALIDATED | RX_FLAG_PN_VALIDATED));
    u8 expect50k[6]; set_pn(expect50k, 50000);
    assert(memcmp(wcid.rx_key_pn[0], expect50k, 6) == 0);

    /* ICV error or unencrypted frame on hw_rro_pn=1 MUST NEVER get RX_FLAG_PN_VALIDATED */
    g_delivered_cnt = 0; g_dropped_monitor_8023 = 0;
    struct sk_buff *icv_bad = alloc_skb(4);
    run_real_fill_rx_8023(&dev, MT_RXQ_RRO_RXDMAD_C, icv_bad, &wcid, true, false, true, true, 5,
                          MT_RXD4_LAST_AMSDU_FRAME, 214, 214);
    assert(!(((struct mt76_rx_status *)icv_bad->cb)->flag & RX_FLAG_PN_VALIDATED));
    assert(((struct mt76_rx_status *)icv_bad->cb)->skip_pn_check == 0);
    mt76_rx_release_burst(&phy, MT_RXQ_RRO_RXDMAD_C, icv_bad);
    mt76_rx_poll_complete(&dev.mt76, MT_RXQ_RRO_RXDMAD_C, NULL);
    assert(g_dropped_monitor_8023 == 1 && icv_bad->freed);

    struct sk_buff *unenc = alloc_skb(5);
    run_real_fill_rx_8023(&dev, MT_RXQ_RRO_RXDMAD_C, unenc, &wcid, true, false, false, false, 5,
                          MT_RXD4_LAST_AMSDU_FRAME, 215, 0);
    assert(!(((struct mt76_rx_status *)unenc->cb)->flag & RX_FLAG_PN_VALIDATED));
    assert(((struct mt76_rx_status *)unenc->cb)->skip_pn_check == 0);

    /* ---------------------------------------------------------------
     * PROOF 3 (P0-3 SECURITY): !GROUP_4 old-PN replay (PN=1 << 50000) MUST BE
     *          100% BLOCKED on:
     *          (a) evicted BA session (UNI_WED_RRO_BA_SESSION_STATUS status=1),
     *          (b) sub-64 BA session (hw_rro=0, hw_rro_pn=0),
     *          (c) non-BA TID (aggr[4]==NULL)!
     * --------------------------------------------------------------- */
    u8 evt_buf[sizeof(struct mt7996_mcu_rxd) + 4 + sizeof(struct mt7996_mcu_wed_rro_ba_event)];
    memset(evt_buf, 0, sizeof(evt_buf));
    struct mt7996_mcu_wed_rro_ba_event *ev =
        (void *)(evt_buf + sizeof(struct mt7996_mcu_rxd) + 4);
    ev->tag = cpu_to_le16(UNI_WED_RRO_BA_SESSION_STATUS);
    ev->len = cpu_to_le16(sizeof(*ev));
    ev->wlan_id = cpu_to_le16(3);
    ev->tid = 5;
    ev->status = 1; /* Evicted to SW BA */
    ev->id = cpu_to_le16(42);
    struct sk_buff evt_skb = { .data = evt_buf, .len = sizeof(evt_buf) };
    mt7996_mcu_wed_rro_event(&dev, &evt_skb);
    assert(tid5_hw->hw_rro == 0 && tid5_hw->hw_rro_pn == 0);

    /* (a) !GROUP_4 replay PN=1 on evicted TID=5 -> MUST DROP! */
    set_pn(wcid.rx_key_pn[5], 50000);
    g_delivered_cnt = 0; g_dropped_monitor_8023 = 0;
    struct sk_buff *rep_evict = alloc_skb(301);
    run_real_fill_rx_8023(&dev, MT_RXQ_RRO_RXDMAD_C, rep_evict, &wcid, true, false, true, false, 5,
                          MT_RXD4_LAST_AMSDU_FRAME, 0, 1);
    assert(((struct mt76_rx_status *)rep_evict->cb)->qos_ctl == 5);
    assert(((struct mt76_rx_status *)rep_evict->cb)->skip_pn_check == 0);
    assert(!(((struct mt76_rx_status *)rep_evict->cb)->flag & RX_FLAG_PN_VALIDATED));
    mt76_rx_release_burst(&phy, MT_RXQ_RRO_RXDMAD_C, rep_evict);
    mt76_rx_poll_complete(&dev.mt76, MT_RXQ_RRO_RXDMAD_C, NULL);
    assert(g_delivered_cnt == 0 && g_dropped_monitor_8023 == 1 && rep_evict->freed);

    /* (b) !GROUP_4 replay PN=1 on sub-64 BA TID=5 -> MUST DROP! */
    struct mt76_rx_tid *tid5_sw = alloc_tid(&dev.mt76, 5, 100, 32, 0, 0);
    wcid.aggr[5] = tid5_sw;
    g_delivered_cnt = 0; g_dropped_monitor_8023 = 0;
    struct sk_buff *rep_sub64 = alloc_skb(302);
    run_real_fill_rx_8023(&dev, MT_RXQ_RRO_RXDMAD_C, rep_sub64, &wcid, true, false, true, false, 5,
                          MT_RXD4_LAST_AMSDU_FRAME, 0, 1);
    assert(((struct mt76_rx_status *)rep_sub64->cb)->skip_pn_check == 0);
    assert(!(((struct mt76_rx_status *)rep_sub64->cb)->flag & RX_FLAG_PN_VALIDATED));
    mt76_rx_release_burst(&phy, MT_RXQ_RRO_RXDMAD_C, rep_sub64);
    mt76_rx_poll_complete(&dev.mt76, MT_RXQ_RRO_RXDMAD_C, NULL);
    assert(g_delivered_cnt == 0 && g_dropped_monitor_8023 == 1 && rep_sub64->freed);

    /* (c) !GROUP_4 replay PN=1 on non-BA TID=4 -> MUST DROP! */
    wcid.aggr[4] = NULL;
    set_pn(wcid.rx_key_pn[4], 50000);
    g_delivered_cnt = 0; g_dropped_monitor_8023 = 0;
    struct sk_buff *rep_nonba = alloc_skb(303);
    run_real_fill_rx_8023(&dev, MT_RXQ_RRO_RXDMAD_C, rep_nonba, &wcid, true, false, true, false, 4,
                          MT_RXD4_LAST_AMSDU_FRAME, 0, 1);
    assert(((struct mt76_rx_status *)rep_nonba->cb)->qos_ctl == 4);
    assert(((struct mt76_rx_status *)rep_nonba->cb)->skip_pn_check == 0);
    assert(!(((struct mt76_rx_status *)rep_nonba->cb)->flag & RX_FLAG_PN_VALIDATED));
    mt76_rx_release_burst(&phy, MT_RXQ_RRO_RXDMAD_C, rep_nonba);
    mt76_rx_poll_complete(&dev.mt76, MT_RXQ_RRO_RXDMAD_C, NULL);
    assert(g_delivered_cnt == 0 && g_dropped_monitor_8023 == 1 && rep_nonba->freed);

    /* Verify status=0 re-enables hw_rro + hw_rro_pn + stores seid */
    wcid.aggr[5] = tid5_hw;
    ev->status = 0;
    evt_skb.data = evt_buf; evt_skb.len = sizeof(evt_buf);
    mt7996_mcu_wed_rro_event(&dev, &evt_skb);
    assert(tid5_hw->hw_rro == 1 && tid5_hw->hw_rro_pn == 1 && tid5_hw->id == 42);

    /* ---------------------------------------------------------------
     * PROOF 4 (P0-4 SECURITY): Non-BA encrypted A-MSDU on TID=4:
     *   - Legitimate A-MSDU (SF1+SF2, PN=300 > 299) keeps status->amsdu=1
     *     in real mt7996_mac_fill_rx(), chains via frag_list, delivers BOTH!
     *   - Replaying that ENTIRE A-MSDU (SF1+SF2, PN=300 == rx_pn) -> 100% DROPPED!
     *   - Replaying an isolated SF2 (LAST_AMSDU, PN=300 == rx_pn) -> 100% DROPPED!
     *   - Replaying PN=299 < rx_pn -> 100% DROPPED!
     * --------------------------------------------------------------- */
    set_pn(wcid.rx_key_pn[4], 299);
    g_delivered_cnt = 0; g_dropped_monitor_8023 = 0;
    struct sk_buff *nb_sf1 = alloc_skb(401);
    struct sk_buff *nb_sf2 = alloc_skb(402);
    run_real_fill_rx_8023(&dev, MT_RXQ_RRO_RXDMAD_C, nb_sf1, &wcid, true, true, true, false, 4,
                          MT_RXD4_FIRST_AMSDU_FRAME, 10, 300);
    run_real_fill_rx_8023(&dev, MT_RXQ_RRO_RXDMAD_C, nb_sf2, &wcid, true, true, true, false, 4,
                          MT_RXD4_LAST_AMSDU_FRAME, 10, 300);
    assert(((struct mt76_rx_status *)nb_sf1->cb)->amsdu == 1);
    assert(((struct mt76_rx_status *)nb_sf2->cb)->amsdu == 1);
    mt76_rx_release_burst(&phy, MT_RXQ_RRO_RXDMAD_C, nb_sf1);
    mt76_rx_release_burst(&phy, MT_RXQ_RRO_RXDMAD_C, nb_sf2);
    mt76_rx_poll_complete(&dev.mt76, MT_RXQ_RRO_RXDMAD_C, NULL);
    assert(g_dropped_monitor_8023 == 0 && g_delivered_cnt == 2);
    assert(g_delivered[0]->id == 401 && g_delivered[1]->id == 402);

    /* Replay entire A-MSDU at PN=300 -> BOTH SF1 and chained SF2 dropped! */
    g_delivered_cnt = 0; g_dropped_monitor_8023 = 0;
    struct sk_buff *rep_a1 = alloc_skb(403);
    struct sk_buff *rep_a2 = alloc_skb(404);
    run_real_fill_rx_8023(&dev, MT_RXQ_RRO_RXDMAD_C, rep_a1, &wcid, true, true, true, false, 4,
                          MT_RXD4_FIRST_AMSDU_FRAME, 10, 300);
    run_real_fill_rx_8023(&dev, MT_RXQ_RRO_RXDMAD_C, rep_a2, &wcid, true, true, true, false, 4,
                          MT_RXD4_LAST_AMSDU_FRAME, 10, 300);
    mt76_rx_release_burst(&phy, MT_RXQ_RRO_RXDMAD_C, rep_a1);
    mt76_rx_release_burst(&phy, MT_RXQ_RRO_RXDMAD_C, rep_a2);
    mt76_rx_poll_complete(&dev.mt76, MT_RXQ_RRO_RXDMAD_C, NULL);
    assert(g_delivered_cnt == 0 && g_dropped_monitor_8023 == 1);
    assert(rep_a1->freed && rep_a2->freed);

    /* Replay isolated SF2 at PN=300 (strict > 0 MUST reject equal PN!) */
    g_delivered_cnt = 0; g_dropped_monitor_8023 = 0;
    struct sk_buff *rep_iso = alloc_skb(405);
    run_real_fill_rx_8023(&dev, MT_RXQ_RRO_RXDMAD_C, rep_iso, &wcid, true, true, true, false, 4,
                          MT_RXD4_LAST_AMSDU_FRAME, 10, 300);
    mt76_rx_release_burst(&phy, MT_RXQ_RRO_RXDMAD_C, rep_iso);
    mt76_rx_poll_complete(&dev.mt76, MT_RXQ_RRO_RXDMAD_C, NULL);
    assert(g_delivered_cnt == 0 && g_dropped_monitor_8023 == 1 && rep_iso->freed);

    /* ---------------------------------------------------------------
     * PROOF 5: Sub-64 SW-reordered TID=5 (!hw_rro):
     *   - Out-of-order SN=101 buffered -> retransmitted SN=100 arrives -> both in order!
     *   - BAR advances SW-reordered TID=5 window (and is ignored on hw_rro=1 TID).
     *   - 2-subframe A-MSDU (SN=106, PN=106) keeps status->amsdu=1 through real
     *     mt7996_mac_fill_rx(), chains via frag_list, delivers BOTH without dup-SN/PN drop!
     * --------------------------------------------------------------- */
    wcid.aggr[5] = tid5_sw;
    set_pn(wcid.rx_key_pn[5], 99);
    g_delivered_cnt = 0; g_dropped_monitor_8023 = 0;

    struct sk_buff *ooo101 = alloc_skb(101);
    run_real_fill_rx_8023(&dev, MT_RXQ_RRO_RXDMAD_C, ooo101, &wcid, true, true, true, false, 5, 0, 101, 101);
    mt76_rx_release_burst(&phy, MT_RXQ_RRO_RXDMAD_C, ooo101);
    mt76_rx_poll_complete(&dev.mt76, MT_RXQ_RRO_RXDMAD_C, NULL);
    assert(g_delivered_cnt == 0 && tid5_sw->nframes == 1);

    struct sk_buff *retx100 = alloc_skb(100);
    run_real_fill_rx_8023(&dev, MT_RXQ_RRO_RXDMAD_C, retx100, &wcid, true, true, true, false, 5, 0, 100, 100);
    mt76_rx_release_burst(&phy, MT_RXQ_RRO_RXDMAD_C, retx100);
    mt76_rx_poll_complete(&dev.mt76, MT_RXQ_RRO_RXDMAD_C, NULL);
    assert(g_dropped_monitor_8023 == 0 && g_delivered_cnt == 2);
    assert(g_delivered[0]->id == 100 && g_delivered[1]->id == 101);
    assert(tid5_sw->nframes == 0 && tid5_sw->head == 102);

    /* BAR frame advances SW-reordered TID=5 */
    struct sk_buff *ooo105 = alloc_skb(105);
    run_real_fill_rx_8023(&dev, MT_RXQ_RRO_RXDMAD_C, ooo105, &wcid, true, true, true, false, 5, 0, 105, 105);
    mt76_rx_release_burst(&phy, MT_RXQ_RRO_RXDMAD_C, ooo105);
    mt76_rx_poll_complete(&dev.mt76, MT_RXQ_RRO_RXDMAD_C, NULL);
    assert(tid5_sw->nframes == 1);

    struct ieee80211_bar bar = {
        .frame_control = cpu_to_le16(0x0084),
        .control = cpu_to_le16(5 << 12),
        .start_seq_num = cpu_to_le16(105 << 4),
    };
    struct sk_buff bar_skb;
    memset(&bar_skb, 0, sizeof(bar_skb));
    bar_skb.data = (u8 *)&bar;
    bar_skb.len = sizeof(bar);
    ((struct mt76_rx_status *)bar_skb.cb)->wcid = &wcid;
    __skb_queue_tail(&dev.mt76.rx_skb[MT_RXQ_RRO_RXDMAD_C], &bar_skb);
    mt76_rx_poll_complete(&dev.mt76, MT_RXQ_RRO_RXDMAD_C, NULL);
    assert(tid5_sw->nframes == 0 && tid5_sw->head == 106);

    /* 2-subframe A-MSDU on SW-reordered TID=5 (SN=106, PN=106) */
    g_delivered_cnt = 0; g_dropped_monitor_8023 = 0;
    struct sk_buff *sw_sf1 = alloc_skb(601);
    struct sk_buff *sw_sf2 = alloc_skb(602);
    run_real_fill_rx_8023(&dev, MT_RXQ_RRO_RXDMAD_C, sw_sf1, &wcid, true, true, true, false, 5,
                          MT_RXD4_FIRST_AMSDU_FRAME, 106, 106);
    run_real_fill_rx_8023(&dev, MT_RXQ_RRO_RXDMAD_C, sw_sf2, &wcid, true, true, true, false, 5,
                          MT_RXD4_LAST_AMSDU_FRAME, 106, 106);
    assert(((struct mt76_rx_status *)sw_sf1->cb)->amsdu == 1);
    assert(((struct mt76_rx_status *)sw_sf2->cb)->amsdu == 1);
    mt76_rx_release_burst(&phy, MT_RXQ_RRO_RXDMAD_C, sw_sf1);
    mt76_rx_release_burst(&phy, MT_RXQ_RRO_RXDMAD_C, sw_sf2);
    mt76_rx_poll_complete(&dev.mt76, MT_RXQ_RRO_RXDMAD_C, NULL);
    assert(g_dropped_monitor_8023 == 0 && g_delivered_cnt == 2);
    assert(g_delivered[0]->id == 601 && g_delivered[1]->id == 602);
    assert(tid5_sw->head == 107);

    free(sf1); free(sf2); free(ng4_hw); free(icv_bad); free(unenc);
    free(rep_evict); free(rep_sub64); free(rep_nonba);
    free(nb_sf1); free(nb_sf2); free(rep_a1); free(rep_a2); free(rep_iso);
    free(ooo101); free(retx100); free(ooo105); free(sw_sf1); free(sw_sf2);
    free(tid5_hw); free(tid5_sw);
    printf("ALL HARDENED SECURITY & FUNCTIONAL C PROOFS PASSED!\n");
    return 0;
}
"""
            mt76_source.compile_run(work, harness)


if __name__ == "__main__":
    unittest.main()
