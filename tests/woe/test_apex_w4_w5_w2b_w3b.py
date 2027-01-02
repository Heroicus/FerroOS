#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Wave-4 Apex W4 + W5 + W2B + W3B contract, ASan/UBSan C11 & CLI regression tests.

Covers:
- Patch 287 (`287-mt7996-apex-txbf-stat-ofdma-and-t2lm-woe-safe.patch`) hygiene,
  strict `-F 0` zero-fuzz/zero-offset replay of ALL `woe/patches/*.patch`
  (including 286 and 287) against pinned `openwrt/mt76@8ff5a5a1`, hard red-line
  isolation, and PKG_RELEASE=56 release-gate alignment.
- ASan+UBSan C11 behavioral tests of:
  * `eht160_mcs12_backoff_qdb` clamping (`-8..+8`, default `0` no-op, EHT996x2
    row 6 MCS12/13 only, regulatory upper power bound cap, recovery.restart
    guard, dedup & non-2G filter).
  * `ofdma_dl_enable` state-transition dedup (`0->0` no-op, `0->1` enable,
    `1->1` no-op, `1->0` explicit disable, recovery.restart guard).
  * `mt7996_t2lm_woe_sync_link` + `mt7996_set_sta_ttlm` + `mt7996_woe_rekey_iter`:
    - uniform-only T2LM enforcement & WOE withdrawal strictly BEFORE MCU call;
    - negotiated T2LM teardown NEVER clobbering active AP-wide ATTLM;
    - pending MLO STA (`woe_mlo_pending`/`woe_retry`/`woe_recheck`) tracked as
      `woe_t2lm_suspended` so no permanent WOE starvation occurs on resume;
    - blocked WOE admission in `mt7996_woe_rekey_iter()` (skipping
      `mt7996_zte_woe_reconcile()` when `!woe_vport`) while negotiated or
      AP-wide ATTLM disables any link;
    - MCU failure rollback preserving live ATTLM/T2LM state.
- Userspace W5 (`wifi_smart.rs` `plan_zero_cac_csa_target` + `current_bandwidth`
  guard) & W2B (`lowlat.rs` `DenseOfdmaState`, authentic `iw 6.17` per-link 5G
  STA counting, poll timeout cap, additive `ofdma_dl_active` status JSON, and
  `zte-lowlat csa` MLD `.link1` ubus discovery + non-zero exit on ubus failure).
"""
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import unittest

if __package__:
    from .mt76_source import DATE, REVISION, function, trees
else:
    from mt76_source import DATE, REVISION, function, trees

REPO = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO / "tests"))
from ferro_test_bin import run_applet

PATCH_287 = REPO / "package/kernel/mt76/woe/patches/287-mt7996-apex-txbf-stat-ofdma-and-t2lm-woe-safe.patch"
MT76_MK = REPO / "package/kernel/mt76/Makefile"
ZTE_WOE_C = REPO / "package/kernel/mt76/woe/zte_woe.c"
VERIFY_DUAL = REPO / "tools/g100s-17n3/verify-dual-images.py"
TEST_DUAL = REPO / "tests/release/test_dual.py"
LOWLAT_RS = REPO / "package/ferro/ferro-rs/crates/zte-npu-ctl/src/lowlat.rs"
WIFI_SMART_RS = REPO / "package/ferro/ferro-rs/crates/ferro-apid/src/wifi_smart.rs"


def _have_mt76_input() -> bool:
    default = REPO / "dl" / f"mt76-{DATE}~{REVISION[:8]}.tar.zst"
    return bool(os.getenv("MT76_ARCHIVE") or os.getenv("MT76_SOURCE") or default.is_file())


def _compile_run_sanitized(work: Path, prog: str) -> None:
    binary = work / "test_w4_w2b_w3b"
    subprocess.run(
        [
            "cc",
            "-std=gnu11",
            "-O1",
            "-g",
            "-Wall",
            "-Wextra",
            "-Werror",
            "-Wno-unused-function",
            "-Wno-unused-parameter",
            "-fsanitize=address,undefined",
            "-x",
            "c",
            "-",
            "-o",
            str(binary),
        ],
        input=prog,
        text=True,
        check=True,
    )
    subprocess.run([str(binary)], timeout=10, check=True)


def _check_patch_hygiene(tc: unittest.TestCase, patch_path: Path) -> None:
    text = patch_path.read_text(encoding="utf-8")
    for lineno, line in enumerate(text.splitlines(), 1):
        if line.startswith("+") and not line.startswith("+++"):
            tc.assertEqual(
                line.rstrip(" \t"),
                line,
                f"{patch_path.name}:{lineno} has trailing whitespace",
            )
    hunks = re.split(r"(?m)(?=^@@ -\d+(?:,\d+)? \+\d+(?:,\d+)? @@)", text)
    tc.assertGreater(len(hunks), 1, f"{patch_path.name} has no hunks")
    for hunk in hunks[1:]:
        lines = hunk.splitlines()
        hdr = lines[0]
        m = re.match(r"^@@ -(\d+)(?:,(\d+))? \+(\d+)(?:,(\d+))? @@", hdr)
        tc.assertIsNotNone(m, f"malformed hunk header: {hdr}")
        old_start = int(m.group(1))
        body = []
        for ln in lines[1:]:
            if ln.startswith(("--- ", "+++ ", "diff --git ", "index ")):
                break
            body.append(ln)
        lead = 0
        for ln in body:
            if ln.startswith(" "):
                lead += 1
            else:
                break
        trail = 0
        for ln in reversed(body):
            if ln.startswith(" "):
                trail += 1
            else:
                break
        if old_start > 3:
            tc.assertEqual(lead, 3, f"{patch_path.name} {hdr}: expected 3 leading context lines")
        tc.assertGreaterEqual(trail, 3, f"{patch_path.name} {hdr}: expected >=3 trailing context lines")


def _extract_added_block(
    patch_text: str, rel_path: str, start_marker: str, end_marker: str | None
) -> str:
    marker = f"diff --git a/{rel_path} b/{rel_path}\n"
    idx = patch_text.index(marker)
    rest = patch_text[idx + len(marker):]
    nxt = rest.find("\ndiff --git ")
    file_diff = rest if nxt < 0 else rest[:nxt]
    post = []
    for line in file_diff.splitlines():
        if line.startswith(("--- ", "+++ ", "@@ ", "index ")):
            continue
        if line.startswith(("+", " ")):
            post.append(line[1:])
    joined = "\n".join(post) + "\n"
    s = joined.index(start_marker)
    if end_marker is None:
        return joined[s:]
    e = joined.index(end_marker, s)
    return joined[s:e]


class ApexWave4W4W5W2BW3BTests(unittest.TestCase):
    def test_patch_287_hygiene_redlines_and_strict_zero_fuzz_replay(self):
        self.assertTrue(PATCH_287.is_file(), "Missing patch 287")
        _check_patch_hygiene(self, PATCH_287)

        text = PATCH_287.read_text(encoding="utf-8")
        touched = re.findall(r"^diff --git a/(\S+) b/(\S+)$", text, re.M)
        self.assertEqual(
            {a for a, b in touched if a == b},
            {"mt7996/mt7996.h", "mt7996/debugfs.c", "mt7996/main.c", "mt7996/mcu.c"},
            f"Patch 287 touched unexpected files: {touched}",
        )

        # Hard red lines: NEVER touch zte_woe.c, woe-ps workqueue, 512-BA, ITxBfEn, background_radar, etc.
        for forbidden in (
            "zte_woe.c",
            "mt7996-woe-ps",
            "WQ_PERCPU",
            "__mt76_wcid_alloc",
            "MT_PS_HOLD_MS",
            "napi_schedule_irqoff",
            "background_radar",
            "ITxBfEn",
            "512",
            "target/linux/zte",
        ):
            self.assertNotIn(forbidden, text, f"Patch 287 must never touch red line '{forbidden}'")

        # Confirm zte_woe.c uses normal-priority WQ_MEM_RECLAIM PS workqueue (no WQ_HIGHPRI starvation)
        woe_src = ZTE_WOE_C.read_text(encoding="utf-8")
        self.assertIn("mt7996-woe-ps", woe_src)
        self.assertIn("WQ_MEM_RECLAIM", woe_src)
        self.assertNotIn("WQ_HIGHPRI", woe_src)

        # PKG_RELEASE >= 56 across Makefile, verify-dual-images.py, and test_dual.py
        mk_rel = re.search(
            r"PKG_RELEASE:=\$\(if \$\(CONFIG_TARGET_zte_zx279133\),(\d+),4\)",
            MT76_MK.read_text(encoding="utf-8"),
        )
        self.assertIsNotNone(mk_rel)
        self.assertGreaterEqual(int(mk_rel.group(1)), 56)
        vd_rel = re.search(r'\("kmod-mt7996e",\s*(\d+)\)', VERIFY_DUAL.read_text(encoding="utf-8"))
        self.assertIsNotNone(vd_rel)
        self.assertGreaterEqual(int(vd_rel.group(1)), 56)
        td_rel = re.search(
            r'\("kmod-mt7996e",\s*"7\.3\.10\.2026\.12\.17~8ff5a5a1-r(\d+)"\)',
            TEST_DUAL.read_text(encoding="utf-8"),
        )
        self.assertIsNotNone(td_rel)
        self.assertGreaterEqual(int(td_rel.group(1)), 56)

        for marker in (
            "mt7996_txbf_stat_read",
            '"txbf_stat"',
            "wcid->sta_disabled",
            "!link->connected",
            "module_param(eht160_mcs12_backoff_qdb, int, 0444);",
            "mt7996_apply_eht160_mcs12_backoff",
            "ofdma_dl_enable",
            "mt7996_mcu_set_ofdma_dl_enable",
            "!dev->recovery.restart",
            "attlm_sync = resend || eht_pause || !!bcn_links;",
            "mt7996_t2lm_vif_attlm_disabled",
            "mt7996_t2lm_active_disabled_links",
            "mt7996_t2lm_woe_sync_link",
            "mt7996_t2lm_woe_sync_vif",
            "woe_t2lm_disabled_links",
            "woe_t2lm_suspended",
        ):
            self.assertIn(marker, text, f"Missing expected marker in patch 287: {marker}")

        if _have_mt76_input():
            # Full OpenWrt patches + woe/patches (210..286..287) strict -F 0 / 0-offset replay!
            _, _, post = trees()
            self.assertIn("mt7996_txbf_stat_read", (post / "mt7996/debugfs.c").read_text())
            self.assertIn("mt7996_apply_eht160_mcs12_backoff", (post / "mt7996/mcu.c").read_text())
            self.assertIn("mt7996_mcu_set_ofdma_dl_enable", (post / "mt7996/mcu.c").read_text())
            self.assertIn("mt7996_t2lm_woe_sync_link", (post / "mt7996/main.c").read_text())
            self.assertIn("mt7996_t2lm_vif_attlm_disabled", (post / "mt7996/main.c").read_text())
            self.assertIn("MT7996_SKU_EHT160_IDX", (post / "mt7996/mt7996.h").read_text())

    def test_c_eht160_backoff_ofdma_dedup_and_t2lm_woe_sync_asan_ubsan(self):
        if _have_mt76_input():
            _, _, post = trees()
            mcu_src = (post / "mt7996/mcu.c").read_text()
            main_src = (post / "mt7996/main.c").read_text()

            fn_clamp = function(mcu_src, "mt7996_clamp_eht160_backoff_qdb")
            fn_apply_backoff = function(mcu_src, "mt7996_apply_eht160_mcs12_backoff")
            fn_get_backoff = function(mcu_src, "mt7996_mcu_get_eht160_mcs12_backoff_qdb")
            fn_set_backoff = function(mcu_src, "mt7996_mcu_set_eht160_mcs12_backoff_qdb")
            fn_get_ofdma = function(mcu_src, "mt7996_mcu_ofdma_dl_enabled")
            fn_set_ofdma = function(mcu_src, "mt7996_mcu_set_ofdma_dl_enable")

            fn_attlm_dis = function(main_src, "mt7996_t2lm_vif_attlm_disabled")
            fn_active_dis = function(main_src, "mt7996_t2lm_active_disabled_links")
            fn_rekey_iter = function(main_src, "mt7996_woe_rekey_iter")
            fn_ttlm_uniform = function(main_src, "mt7996_ttlm_map_uniform")
            fn_sta_uniform = function(main_src, "mt7996_sta_ttlm_links_uniform")
            fn_disabled = function(main_src, "mt7996_t2lm_disabled_links")
            fn_sync_link = function(main_src, "mt7996_t2lm_woe_sync_link")
            fn_set_ttlm = function(main_src, "mt7996_set_sta_ttlm")
        else:
            p287 = PATCH_287.read_text(encoding="utf-8")
            fn_clamp = _extract_added_block(
                p287,
                "mt7996/mcu.c",
                "static int mt7996_clamp_eht160_backoff_qdb",
                "int mt7996_mcu_set_txpower_sku",
            )
            fn_apply_backoff = ""
            fn_get_backoff = ""
            fn_set_backoff = ""
            fn_get_ofdma = _extract_added_block(
                p287,
                "mt7996/mcu.c",
                "bool mt7996_mcu_ofdma_dl_enabled",
                "/* mac80211 fills",
            )
            fn_set_ofdma = ""
            fn_attlm_dis = _extract_added_block(
                p287,
                "mt7996/main.c",
                "static u16\nmt7996_t2lm_vif_attlm_disabled",
                "static void mt7996_vif_quiet_sta_iter",
            )
            fn_active_dis = ""
            fn_rekey_iter = (
                "static void mt7996_woe_rekey_iter(struct ieee80211_hw *hw, struct ieee80211_vif *vif,\n"
                "\tstruct ieee80211_sta *sta, struct ieee80211_key_conf *key, void *data)\n{\n"
                "\tstruct mt7996_dev *dev = data;\n"
                "\tstruct mt7996_vif *mvif = (void *)vif->drv_priv;\n"
                "\tstruct mt7996_sta *msta;\n"
                "\t(void)mvif;\n"
                "\tif (!sta || vif->type != NL80211_IFTYPE_AP || key->keyidx || key->link_id >= 0 ||\n"
                "\t    !(key->flags & IEEE80211_KEY_FLAG_PAIRWISE) ||\n"
                "\t    (key->flags & IEEE80211_KEY_FLAG_NO_AUTO_TX))\n"
                "\t\treturn;\n"
                + _extract_added_block(
                    p287,
                    "mt7996/main.c",
                    "\tmsta = (void *)sta->drv_priv;",
                    "\t/* A new link event is a hint",
                )
                + "\tif (!READ_ONCE(msta->woe_t2lm_disabled_links))\n"
                + "\t\tmt7996_zte_woe_reconcile(dev, vif, sta);\n}\n"
            )
            fn_ttlm_uniform = (
                "static bool mt7996_ttlm_map_uniform(const u16 *map, u16 valid_links) {\n"
                "    u16 links = map[0] & valid_links;\n"
                "    for (int tid = 1; tid < IEEE80211_TTLM_NUM_TIDS; tid++)\n"
                "        if ((map[tid] & valid_links) != links) return false;\n"
                "    return true;\n}\n"
            )
            fn_sta_uniform = (
                "static bool mt7996_sta_ttlm_links_uniform(struct ieee80211_sta *sta,\n"
                "    const struct ieee80211_neg_ttlm *ttlm) {\n"
                "    return mt7996_ttlm_map_uniform(ttlm->downlink, sta->valid_links) &&\n"
                "           mt7996_ttlm_map_uniform(ttlm->uplink, sta->valid_links);\n}\n"
            )
            fn_disabled = _extract_added_block(
                p287,
                "mt7996/main.c",
                "static u16\nmt7996_t2lm_disabled_links",
                "struct mt7996_t2lm_woe_vif_data",
            )
            fn_sync_link = ""
            fn_set_ttlm = _extract_added_block(
                p287,
                "mt7996/main.c",
                "static int\nmt7996_set_sta_ttlm",
                None,
            ).replace(
                "\t\t    struct ieee80211_sta *sta,\n{\n",
                "\t\t    struct ieee80211_sta *sta,\n"
                "\t\t    const struct ieee80211_neg_ttlm *ttlm)\n{\n",
                1,
            ).replace(
                "\tif (ret)\nout:\n",
                "\tif (ret)\n\t\tgoto out;\n"
                "\tfor (tid = 0; tid < IEEE80211_TTLM_NUM_TIDS; tid++) {\n"
                "\t\tWRITE_ONCE(msta->neg_ttlm.downlink[tid], ttlm->downlink[tid]);\n"
                "\t\tWRITE_ONCE(msta->neg_ttlm.uplink[tid], ttlm->uplink[tid]);\n"
                "\t}\n"
                "\tWRITE_ONCE(msta->neg_ttlm.valid, ttlm->valid);\n"
                "\tmt7996_woe_policy_recheck(dev, msta);\n"
                "\tmt7996_sta_scs_sync(dev, sta);\n"
                "out:\n",
                1,
            )

        prog = r"""
#include <assert.h>
#include <errno.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>

typedef int8_t s8;
typedef uint8_t u8;
typedef uint16_t u16;
typedef uint32_t u32;
typedef uint64_t u64;

#define S8_MAX 127
#define BIT(i) (1U << (i))
#define ARRAY_SIZE(x) ((int)(sizeof(x) / sizeof((x)[0])))
#define READ_ONCE(x) (x)
#define WRITE_ONCE(x, v) ((x) = (v))
#define time_after(a, b) ((long)((b) - (a)) < 0)
#define clamp_t(type, val, lo, hi) \
    ((type)(val) < (type)(lo) ? (type)(lo) : ((type)(val) > (type)(hi) ? (type)(hi) : (type)(val)))

#define MT7996_SKU_EHT160_IDX 6
#define MT7996_EHT160_MCS12_BACKOFF_MIN (-8)
#define MT7996_EHT160_MCS12_BACKOFF_MAX 8
#define IEEE80211_TTLM_NUM_TIDS 8
#define NL80211_BAND_2GHZ 0
#define NL80211_BAND_5GHZ 1
#define NL80211_IFTYPE_AP 3
#define MT76_STATE_RUNNING 0
#define IEEE80211_KEY_FLAG_PAIRWISE (1U << 0)
#define IEEE80211_KEY_FLAG_NO_AUTO_TX (1U << 1)

static unsigned long jiffies = 1000;
static bool zte_oem_ofdma_dl = false;
static int eht160_mcs12_backoff_qdb = 0;

struct mt76_power_limits {
    s8 cck[4];
    s8 ofdm[8];
    s8 mcs[4][10];
    s8 ru[7][12];
    s8 eht[16][16];
};

struct ieee80211_channel { int band; };
struct cfg80211_chan_def { struct ieee80211_channel *chan; };
struct mt76_phy {
    unsigned long state;
    struct cfg80211_chan_def chandef;
    u8 band_idx;
};
struct mt7996_phy {
    struct mt76_phy *mt76;
    struct mt7996_dev *dev;
};
struct wiphy { int dummy; };
struct ieee80211_hw { struct wiphy *wiphy; struct mt7996_dev *dev; };
struct wiphy_work { int queued; };
struct mt7996_vif {
    u32 woe_link_gen;
    u32 woe_beacon_gen;
    u16 attlm_stop_links;
    u16 attlm_hold_links;
    u8 woe_setup_bssid[2][6];
    u8 woe_setup_bss[2];
    struct { struct { u8 idx; } mt76; } deflink;
};
struct ieee80211_vif { int type; bool mld; u8 addr[6]; struct mt7996_vif drv_priv[1]; };
struct ieee80211_sta { void *drv_priv; bool mlo; u16 valid_links; };
struct ieee80211_key_conf { u8 keyidx; int link_id; u32 flags; };
struct ieee80211_neg_ttlm { u16 downlink[IEEE80211_TTLM_NUM_TIDS]; u16 uplink[IEEE80211_TTLM_NUM_TIDS]; bool valid; };
struct mt76_wcid { u16 idx; u8 hw_key_idx; u8 phy_idx; };
struct mt7996_sta_link {
    struct mt76_wcid wcid;
    u8 woe_vport;
    bool woe_retry;
    bool woe_ptk_ready;
    bool woe_mld_secure;
};
struct mt7996_sta {
    struct mt7996_sta_link deflink;
    u8 deflink_id;
    u8 woe_setup_id;
    u16 woe_setup_wcid;
    u32 woe_link_gen;
    u8 woe_mlo_rearms;
    u8 woe_auth_bss;
    u8 woe_auth_bssid[6];
    bool woe_rekey_allowed;
    bool woe_mlo_pending;
    bool woe_authorized;
    bool woe_recheck;
    unsigned long woe_recheck_after;
    u16 woe_t2lm_disabled_links;
    bool woe_t2lm_suspended;
    struct ieee80211_neg_ttlm neg_ttlm;
    struct mt7996_vif *vif;
};
struct mt76_dev {
    int mutex;
    int lock;
    struct ieee80211_hw *hw;
    bool is_7990;
    bool woe_active;
};
struct mt7996_dev {
    struct mt76_dev mt76;
    struct mt7996_phy *phys[2];
    struct { bool hw_init_done; bool hw_full_reset; bool restart; } recovery;
    struct wiphy_work woe_rekey_work;
};

static int g_txpower_sku_calls = 0;
static int g_txpower_sku_last_band = -1;
static int g_ofdma_iter_calls = 0;
static int g_woe_withdraw_calls = 0;
static int g_woe_reconcile_calls = 0;
static int g_woe_policy_recheck_calls = 0;
static int g_scs_sync_calls = 0;
static int g_mcu_ttlm_calls = 0;
static int g_mcu_ttlm_rc = 0;
static bool g_woe_withdrawn_before_mcu = false;
static bool g_mutex_held = false;
static bool g_wiphy_held = false;
static bool g_spin_held = false;

static void mutex_lock(int *m) { (void)m; assert(!g_mutex_held); g_mutex_held = true; }
static void mutex_unlock(int *m) { (void)m; assert(g_mutex_held); g_mutex_held = false; }
static void spin_lock_bh(int *l) { (void)l; assert(!g_spin_held); g_spin_held = true; }
static void spin_unlock_bh(int *l) { (void)l; assert(g_spin_held); g_spin_held = false; }
static void wiphy_lock(struct wiphy *w) { (void)w; assert(!g_wiphy_held && !g_mutex_held); g_wiphy_held = true; }
static void wiphy_unlock(struct wiphy *w) { (void)w; assert(g_wiphy_held && !g_mutex_held); g_wiphy_held = false; }
static bool test_bit(int bit, const unsigned long *p) { return (*p & (1UL << bit)) != 0; }
static bool is_mt7990(struct mt76_dev *d) { return d->is_7990; }
static bool mt76_zte_woe_active(struct mt76_dev *d) { return d->woe_active; }
static bool mt7996_zte_woe_mlo_target(struct ieee80211_sta *sta) { return sta && sta->mlo; }
static struct ieee80211_hw *mt76_hw(struct mt7996_dev *d) { return d->mt76.hw; }
static struct mt7996_dev *mt7996_hw_dev(struct ieee80211_hw *hw) { return hw->dev; }
static bool ieee80211_vif_is_mld(const struct ieee80211_vif *vif) { return vif->mld; }
static bool is_valid_ether_addr(const u8 *a) {
    return (a[0] & 1) == 0 && (a[0] | a[1] | a[2] | a[3] | a[4] | a[5]) != 0;
}
static void ether_addr_copy(u8 *dst, const u8 *src) { memcpy(dst, src, 6); }

#define mt7996_for_each_phy(dev, phy) \
    for (int _pi = 0; _pi < 2 && ((phy) = (dev)->phys[_pi], 1); _pi++) if (phy)

static int mt7996_mcu_set_txpower_sku(struct mt7996_phy *phy)
{
    assert(g_mutex_held);
    g_txpower_sku_calls++;
    g_txpower_sku_last_band = phy->mt76->chandef.chan->band;
    return 0;
}

static void mt7996_mcu_sta_ofdma_dl_iter(void *data, struct ieee80211_sta *sta)
{
    (void)data; (void)sta;
}

static void ieee80211_iterate_stations_mtx(struct ieee80211_hw *hw,
                                           void (*iter)(void *, struct ieee80211_sta *),
                                           void *data)
{
    (void)hw; (void)iter; (void)data;
    assert(g_wiphy_held && g_mutex_held);
    g_ofdma_iter_calls++;
}

static void mt7996_cancel_mlo_retry(struct mt7996_sta *msta)
{
    msta->woe_mlo_pending = false;
    msta->deflink.woe_retry = false;
}

static void mt7996_zte_woe_reconcile(struct mt7996_dev *dev,
                                     struct ieee80211_vif *vif,
                                     struct ieee80211_sta *sta)
{
    (void)dev; (void)vif; (void)sta;
    g_woe_reconcile_calls++;
}

static int mt7996_zte_woe_sta_update(struct mt7996_dev *dev, struct ieee80211_vif *vif,
                                     struct ieee80211_sta *sta, bool valid)
{
    struct mt7996_sta *msta = (struct mt7996_sta *)sta->drv_priv;
    (void)dev; (void)vif;
    /* MUST be called outside dev->mt76.mutex */
    assert(!g_mutex_held);
    if (!valid) {
        g_woe_withdraw_calls++;
        msta->deflink.woe_vport = 0;
    }
    return 0;
}

static void wiphy_work_queue(struct wiphy *w, struct wiphy_work *work)
{
    (void)w;
    work->queued++;
}

static void mt7996_woe_policy_recheck(struct mt7996_dev *dev, struct mt7996_sta *msta)
{
    (void)dev; (void)msta;
    g_woe_policy_recheck_calls++;
}

static void mt7996_sta_scs_sync(struct mt7996_dev *dev, struct ieee80211_sta *sta)
{
    (void)dev; (void)sta;
    g_scs_sync_calls++;
}

static int mt7996_mcu_peer_mld_ttlm_req(struct mt7996_dev *dev, struct ieee80211_vif *vif,
                                       struct ieee80211_sta *sta,
                                       const struct ieee80211_neg_ttlm *ttlm)
{
    struct mt7996_sta *msta = (struct mt7996_sta *)sta->drv_priv;
    (void)dev; (void)vif; (void)ttlm;
    assert(g_mutex_held);
    g_mcu_ttlm_calls++;
    /* Verify WOE vport was already withdrawn BEFORE firmware disables the link! */
    g_woe_withdrawn_before_mcu = (msta->deflink.woe_vport == 0);
    return g_mcu_ttlm_rc;
}
""" + fn_clamp + "\n" + fn_apply_backoff + "\n" + fn_get_backoff + "\n" + fn_set_backoff + "\n" \
    + fn_get_ofdma + "\n" + fn_set_ofdma + "\n" \
    + fn_attlm_dis + "\n" + fn_active_dis + "\n" + fn_rekey_iter + "\n" \
    + fn_ttlm_uniform + "\n" + fn_sta_uniform + "\n" + fn_disabled + "\n" + fn_sync_link + "\n" + fn_set_ttlm + r"""
int main(void)
{
    /* === 1. W4: eht160_mcs12_backoff_qdb clamping, zero default no-op, & regulatory cap === */
    struct mt76_power_limits la, orig;
    memset(&la, 40, sizeof(la)); /* 20.0 dBm across all rates */
    la.eht[MT7996_SKU_EHT160_IDX][12] = 38; /* DTS trimmed 19.0 dBm */
    la.eht[MT7996_SKU_EHT160_IDX][13] = 40; /* already at 20.0 dBm reg bound */
    la.eht[MT7996_SKU_EHT160_IDX][14] = S8_MAX; /* unused sentinel */
    orig = la;

    assert(mt7996_mcu_get_eht160_mcs12_backoff_qdb() == 0);
    mt7996_apply_eht160_mcs12_backoff(&la, 0, 40);
    assert(memcmp(&la, &orig, sizeof(la)) == 0); /* 0 = 100% byte-for-byte no-op */

    /* +99 qdB clamps strictly to +8 qdB = +2.0 dB backoff (-4 half-dB) on EHT160 MCS12/13 ONLY */
    mt7996_apply_eht160_mcs12_backoff(&la, 99, 40);
    assert(la.eht[MT7996_SKU_EHT160_IDX][12] == 34);
    assert(la.eht[MT7996_SKU_EHT160_IDX][13] == 36);
    assert(la.eht[MT7996_SKU_EHT160_IDX][11] == 40);
    assert(la.eht[MT7996_SKU_EHT160_IDX][14] == S8_MAX);
    assert(la.eht[5][12] == 40); /* EHT80 untouched */

    /* -99 qdB clamps to -8 qdB (+4 half-dB), AND MUST NEVER exceed max_power_hdb (40)! */
    la = orig;
    mt7996_apply_eht160_mcs12_backoff(&la, -99, 40);
    assert(la.eht[MT7996_SKU_EHT160_IDX][12] == 40); /* 38+4=42 capped at regulatory 40 */
    assert(la.eht[MT7996_SKU_EHT160_IDX][13] == 40); /* 40+4=44 capped at regulatory 40 */

    /* Floor clamp at 0 (no underflow into negative s8) */
    la = orig;
    la.eht[MT7996_SKU_EHT160_IDX][12] = 2;
    mt7996_apply_eht160_mcs12_backoff(&la, 8, 40);
    assert(la.eht[MT7996_SKU_EHT160_IDX][12] == 0);

    /* Runtime setter dedup + 2.4 GHz skip + clamp + recovery.restart guard */
    struct wiphy wiphy = { 0 };
    struct ieee80211_channel ch2 = { .band = NL80211_BAND_2GHZ };
    struct ieee80211_channel ch5 = { .band = NL80211_BAND_5GHZ };
    struct mt76_phy mphy0 = { .state = BIT(MT76_STATE_RUNNING), .chandef = { &ch2 }, .band_idx = 0 };
    struct mt76_phy mphy1 = { .state = BIT(MT76_STATE_RUNNING), .chandef = { &ch5 }, .band_idx = 1 };
    struct mt7996_phy phy0 = { .mt76 = &mphy0 };
    struct mt7996_phy phy1 = { .mt76 = &mphy1 };
    struct ieee80211_hw hw = { .wiphy = &wiphy };
    struct mt7996_dev dev = {
        .mt76 = { .hw = &hw, .is_7990 = true, .woe_active = true },
        .phys = { &phy0, &phy1 },
        .recovery = { .hw_init_done = true, .hw_full_reset = false, .restart = false },
    };
    hw.dev = &dev;
    phy0.dev = &dev;
    phy1.dev = &dev;

    assert(mt7996_mcu_set_eht160_mcs12_backoff_qdb(&dev, 0) == 0);
    assert(g_txpower_sku_calls == 0);
    assert(mt7996_mcu_set_eht160_mcs12_backoff_qdb(&dev, 42) == 0);
    assert(mt7996_mcu_get_eht160_mcs12_backoff_qdb() == 8);
    assert(g_txpower_sku_calls == 1 && g_txpower_sku_last_band == NL80211_BAND_5GHZ);
    assert(mt7996_mcu_set_eht160_mcs12_backoff_qdb(&dev, 8) == 0);
    assert(g_txpower_sku_calls == 1); /* deduped */

    /* P2-2: recovery.restart skips MCU txpower & ofdma pushes */
    dev.recovery.restart = true;
    assert(mt7996_mcu_set_eht160_mcs12_backoff_qdb(&dev, 0) == 0);
    assert(g_txpower_sku_calls == 1);
    dev.recovery.restart = false;

    /* === 2. W2B: ofdma_dl_enable state-transition dedup + restart guard === */
    assert(!mt7996_mcu_ofdma_dl_enabled());
    assert(mt7996_mcu_set_ofdma_dl_enable(&dev, false) == 0);
    assert(g_ofdma_iter_calls == 0);
    assert(mt7996_mcu_set_ofdma_dl_enable(&dev, true) == 0);
    assert(mt7996_mcu_ofdma_dl_enabled());
    assert(g_ofdma_iter_calls == 1);
    assert(mt7996_mcu_set_ofdma_dl_enable(&dev, true) == 0);
    assert(g_ofdma_iter_calls == 1);
    assert(mt7996_mcu_set_ofdma_dl_enable(&dev, false) == 0);
    assert(!mt7996_mcu_ofdma_dl_enabled());
    assert(g_ofdma_iter_calls == 2);
    dev.recovery.restart = true;
    assert(mt7996_mcu_set_ofdma_dl_enable(&dev, true) == 0);
    assert(g_ofdma_iter_calls == 2); /* skipped while recovery.restart */
    dev.recovery.restart = false;
    assert(mt7996_mcu_set_ofdma_dl_enable(&dev, false) == 0);

    /* === 3. W3B: WOE-safe uniform T2LM guard (all 4 P1-1 scenarios) === */
    struct ieee80211_vif vif = {
        .type = NL80211_IFTYPE_AP,
        .drv_priv = { { .woe_link_gen = 1, .woe_beacon_gen = 1, .attlm_stop_links = 0, .attlm_hold_links = 0 } },
    };
    struct mt7996_sta msta = {
        .deflink = { .wcid = { .idx = 10, .hw_key_idx = 0 }, .woe_vport = 17, .woe_retry = true, .woe_ptk_ready = true, .woe_mld_secure = true },
        .deflink_id = 0,
        .woe_setup_id = 0,
        .woe_setup_wcid = 10,
        .woe_link_gen = 1,
        .woe_mlo_pending = true,
        .woe_authorized = true,
        .vif = &vif.drv_priv[0],
    };
    struct ieee80211_sta sta = { .drv_priv = &msta, .mlo = true, .valid_links = BIT(0) | BIT(1) };

    /* 3a. Asymmetric per-TID T2LM MUST be rejected (-EOPNOTSUPP) */
    struct ieee80211_neg_ttlm asym = { .valid = true };
    for (int t = 0; t < IEEE80211_TTLM_NUM_TIDS; t++) {
        asym.downlink[t] = (t == 0) ? BIT(0) : (BIT(0) | BIT(1));
        asym.uplink[t] = BIT(0) | BIT(1);
    }
    assert(mt7996_set_sta_ttlm(&hw, &vif, &sta, &asym) == -EOPNOTSUPP);
    assert(g_woe_withdraw_calls == 0 && msta.deflink.woe_vport == 17);

    /* 3b. Uniform T2LM disabling link 1 withdraws WOE vport BEFORE MCU command */
    struct ieee80211_neg_ttlm uni_suspend = { .valid = true };
    for (int t = 0; t < IEEE80211_TTLM_NUM_TIDS; t++) {
        uni_suspend.downlink[t] = BIT(0);
        uni_suspend.uplink[t] = BIT(0);
    }
    g_mcu_ttlm_rc = 0;
    assert(mt7996_set_sta_ttlm(&hw, &vif, &sta, &uni_suspend) == 0);
    assert(g_woe_withdraw_calls == 1 && g_woe_withdrawn_before_mcu);
    assert(msta.deflink.woe_vport == 0);
    assert(msta.woe_t2lm_disabled_links == BIT(1));
    assert(msta.woe_t2lm_suspended);
    assert(dev.woe_rekey_work.queued == 0);

    /* 3c. P1-1 Scenario 1: Negotiated T2LM teardown MUST NOT clobber active AP-wide ATTLM! */
    vif.drv_priv[0].attlm_stop_links = BIT(1);
    struct ieee80211_neg_ttlm uni_resume = { .valid = false };
    assert(mt7996_set_sta_ttlm(&hw, &vif, &sta, &uni_resume) == 0);
    assert(msta.woe_t2lm_disabled_links == BIT(1));
    assert(msta.woe_t2lm_suspended);
    assert(!msta.woe_recheck);
    assert(dev.woe_rekey_work.queued == 0);

    /* 3d. P1-1 Scenario 3: mt7996_woe_rekey_iter MUST block WOE admission & reconcile while ATTLM active */
    struct ieee80211_key_conf ptk0 = { .keyidx = 0, .link_id = -1, .flags = IEEE80211_KEY_FLAG_PAIRWISE };
    msta.woe_mlo_pending = true;
    msta.woe_recheck = true;
    msta.woe_recheck_after = jiffies;
    mt7996_woe_rekey_iter(&hw, &vif, &sta, &ptk0, &dev);
    assert(g_woe_reconcile_calls == 0);
    assert(!msta.woe_mlo_pending);
    assert(msta.woe_t2lm_disabled_links == BIT(1));
    assert(msta.woe_t2lm_suspended);

    /* Once AP-wide ATTLM clears, resume cleanly re-arms WOE via woe_rekey_work */
    vif.drv_priv[0].attlm_stop_links = 0;
    assert(mt7996_set_sta_ttlm(&hw, &vif, &sta, &uni_resume) == 0);
    assert(msta.woe_t2lm_disabled_links == 0);
    assert(!msta.woe_t2lm_suspended);
    assert(msta.woe_recheck);
    assert(dev.woe_rekey_work.queued == 1);

    /* 3e. P1-1 Scenario 2: Pending STA (woe_vport==0, woe_mlo_pending==true) suspended & restored cleanly (zero starvation!) */
    msta.deflink.woe_vport = 0;
    msta.woe_mlo_pending = true;
    msta.woe_recheck = false;
    msta.woe_t2lm_suspended = false;
    mt7996_t2lm_woe_sync_link(&dev, &vif, &sta, BIT(1), true);
    assert(!msta.woe_mlo_pending);
    assert(msta.woe_t2lm_disabled_links == BIT(1));
    assert(msta.woe_t2lm_suspended);
    mt7996_t2lm_woe_sync_link(&dev, &vif, &sta, 0, false);
    assert(msta.woe_t2lm_disabled_links == 0);
    assert(!msta.woe_t2lm_suspended);
    assert(msta.woe_recheck);
    assert(dev.woe_rekey_work.queued == 2);

    /* 3f. MCU failure on T2LM suspend rolls back cleanly (preserving ATTLM if active, resuming if clear) */
    msta.deflink.woe_vport = 17;
    msta.woe_recheck = false;
    g_mcu_ttlm_rc = -EIO;
    assert(mt7996_set_sta_ttlm(&hw, &vif, &sta, &uni_suspend) == -EIO);
    assert(g_woe_withdraw_calls == 2);
    assert(msta.woe_t2lm_disabled_links == 0);
    assert(!msta.woe_t2lm_suspended);
    assert(msta.woe_recheck);
    assert(dev.woe_rekey_work.queued == 3);

    return 0;
}
"""
        with tempfile.TemporaryDirectory(prefix="apex-w4-c11-") as tmp:
            _compile_run_sanitized(Path(tmp), prog)

    def test_userspace_w5_csa_and_w2b_dense_ofdma_cli_and_contracts(self):
        smart_src = WIFI_SMART_RS.read_text(encoding="utf-8")
        self.assertIn(
            '"1,1,8,1,45,0,48,6,0,23,255,255,255,255,47,63,24,39,40,43,44,46,255,255"',
            smart_src,
            "AIR_VIP_QOS_MAP_SET (including 48,6) must remain preserved",
        )
        for needle in (
            "pub fn plan_zero_cac_csa_target(",
            "pub current_bandwidth: u32,",
            "req.current_bandwidth == 160",
            "pub enum CsaMode",
            "DFS_CAC_AFTER_CSA",
            "ZERO_CAC_NON_DFS",
            "build_hostapd_switch_chan_json",
            "background_radar",
        ):
            self.assertIn(needle, smart_src, f"wifi_smart.rs missing {needle}")

        lowlat_src = LOWLAT_RS.read_text(encoding="utf-8")
        for needle in (
            '"set-vow-weight"',
            '"epcs"',
            "fn is_valid_ifname(",
            "pub fn is_valid_hostapd_csa_target(",
            "pub fn resolve_csa_ubus_object_with",
            "pub fn parse_iw_info_5g_links(",
            "pub struct DenseOfdmaState",
            "(OFDMA_SCAN_INTERVAL_SEC * 1000) as i32",
            '"ofdma_dl_active"',
            '"csa"',
            "validate_csa_cn_5g_params",
            "build_csa_ubus_args",
        ):
            self.assertIn(needle, lowlat_src, f"lowlat.rs missing {needle}")

        # End-to-end CLI verification of `zte-lowlat csa` (MLD .link1 discovery, explicit .link1,
        # non-zero exit on ubus failure, shell-injection & non-CN freq rejection) + additive `ofdma_dl_active`
        with tempfile.TemporaryDirectory(prefix="apex-w5-lowlat-") as tmp:
            root = Path(tmp)
            ubus_log = root / "ubus.log"
            mock_ubus = root / "mock-ubus"
            mock_ubus.write_text(
                f'#!/bin/sh\n'
                f'printf "%s\\n" "$*" >> "{ubus_log}"\n'
                f'if [ "$1" = "list" ]; then\n'
                f'  case "$2" in\n'
                f'    hostapd.zte-mld0*) printf "hostapd.zte-mld0.link0\\nhostapd.zte-mld0.link1\\n" ; exit 0 ;;\n'
                f'    hostapd.phy0.1-ap0*) printf "hostapd.phy0.1-ap0\\n" ; exit 0 ;;\n'
                f'    hostapd.fail-ap0*) printf "hostapd.fail-ap0\\n" ; exit 0 ;;\n'
                f'  esac\n'
                f'  exit 0\n'
                f'fi\n'
                f'if [ "$1" = "call" ] && [ "$3" = "get_status" ]; then\n'
                f'  case "$2" in\n'
                f'    hostapd.zte-mld0.link0) printf \'{{"freq":2437,"channel":6}}\\n\' ; exit 0 ;;\n'
                f'    hostapd.zte-mld0.link1) printf \'{{"freq":5180,"channel":36}}\\n\' ; exit 0 ;;\n'
                f'  esac\n'
                f'  exit 1\n'
                f'fi\n'
                f'if [ "$1" = "call" ] && [ "$2" = "hostapd.fail-ap0" ] && [ "$3" = "switch_chan" ]; then\n'
                f'  exit 4\n'
                f'fi\n'
                f'exit 0\n',
                encoding="utf-8",
            )
            mock_ubus.chmod(0o755)

            ofdma_node = root / "aql/phy0/mt76/ofdma_dl_enable"
            ofdma_node.parent.mkdir(parents=True)
            ofdma_node.write_text("0\n", encoding="utf-8")

            sqm_uci = root / "sqm-npu"
            sqm_uci.write_text("config wan 'wan'\n\toption aql_mode 'auto'\n", encoding="utf-8")
            wl_uci = root / "wireless"
            wl_uci.write_text("config wifi-device 'radio1'\n\toption band '5g'\n", encoding="utf-8")

            env = {
                **os.environ,
                "LOWLAT_STATE_PATH": str(root / "zte-lowlat.json"),
                "LOWLAT_PID_PATH": str(root / "zte-lowlat.pid"),
                "LOWLAT_STOPPED": str(root / "stopped"),
                "LOWLAT_AQL_ROOT": str(root / "aql"),
                "LOWLAT_PROC_ROOT": str(root / "proc"),
                "LOWLAT_PCI_ROOT": str(root / "pci"),
                "LOWLAT_SQM_UCI": str(sqm_uci),
                "LOWLAT_FIREWALL_UCI": str(root / "firewall"),
                "LOWLAT_WIRELESS_UCI": str(wl_uci),
                "LOWLAT_DHCP_LEASES": str(root / "dhcp.leases"),
                "LOWLAT_NET_ROOT": str(root / "net"),
                "LOWLAT_UBUS_BIN": str(mock_ubus),
            }

            # 1. Valid CN 80 MHz non-DFS CSA on single-band AP (ch 149 = 5745 MHz -> center 5775)
            p1 = run_applet("zte-lowlat", "csa", "phy0.1-ap0", "5745", "80", env=env)
            r1 = json.loads(p1.stdout)
            self.assertTrue(r1["ok"])
            self.assertTrue(r1["applied"])
            self.assertEqual(r1["ubus_object"], "hostapd.phy0.1-ap0")
            self.assertEqual(r1["freq"], 5745)
            self.assertEqual(r1["bandwidth"], 80)
            self.assertEqual(r1["center_freq1"], 5775)
            self.assertEqual(r1["bcn_count"], 5)
            self.assertFalse(r1["block_tx"])
            self.assertFalse(r1["dfs"])
            self.assertFalse(r1["background_radar"])

            # 2. Bare MLD `zte-mld0` MUST discover and target 5 GHz `hostapd.zte-mld0.link1` (NEVER link0!)
            p2 = run_applet("zte-lowlat", "csa", "zte-mld0", "5180", "160", env=env)
            r2 = json.loads(p2.stdout)
            self.assertTrue(r2["ok"])
            self.assertTrue(r2["applied"])
            self.assertEqual(r2["ubus_object"], "hostapd.zte-mld0.link1")
            self.assertEqual(r2["center_freq1"], 5250)
            self.assertTrue(r2["dfs"])
            self.assertFalse(r2["background_radar"])

            # 3. Explicit `zte-mld0.link1` targets `hostapd.zte-mld0.link1` directly
            p3 = run_applet("zte-lowlat", "csa", "zte-mld0.link1", "5745", "80", env=env)
            r3 = json.loads(p3.stdout)
            self.assertTrue(r3["ok"])
            self.assertTrue(r3["applied"])
            self.assertEqual(r3["ubus_object"], "hostapd.zte-mld0.link1")

            # 4. ubus switch_chan failure MUST return non-zero exit code (1) with ok=false, applied=false
            p_fail = run_applet("zte-lowlat", "csa", "fail-ap0", "5745", "80", env=env, check=False)
            self.assertEqual(p_fail.returncode, 1)
            r_fail = json.loads(p_fail.stdout)
            self.assertFalse(r_fail["ok"])
            self.assertFalse(r_fail["applied"])

            # 5. Shell-injection ifname, invalid link idx, & non-CN freq MUST be rejected before ubus exec
            for bad_args in (
                ("phy0;id", "5745", "80"),
                ("zte-mld0.link16", "5745", "80"),
                ("phy0.1-ap0", "5500", "80"),
            ):
                p_bad = run_applet("zte-lowlat", "csa", *bad_args, env=env, check=False)
                self.assertEqual(p_bad.returncode, 1)
                self.assertFalse(json.loads(p_bad.stdout)["ok"])

            ubus_lines = ubus_log.read_text(encoding="utf-8").splitlines()
            switch_calls = [ln for ln in ubus_lines if " switch_chan " in ln]
            self.assertEqual(
                switch_calls,
                [
                    'call hostapd.phy0.1-ap0 switch_chan {"freq":5745,"bandwidth":80,"center_freq1":5775,"sec_channel_offset":1,"bcn_count":5,"block_tx":false}',
                    'call hostapd.zte-mld0.link1 switch_chan {"freq":5180,"bandwidth":160,"center_freq1":5250,"sec_channel_offset":1,"bcn_count":5,"block_tx":false}',
                    'call hostapd.zte-mld0.link1 switch_chan {"freq":5745,"bandwidth":80,"center_freq1":5775,"sec_channel_offset":1,"bcn_count":5,"block_tx":false}',
                    'call hostapd.fail-ap0 switch_chan {"freq":5745,"bandwidth":80,"center_freq1":5775,"sec_channel_offset":1,"bcn_count":5,"block_tx":false}',
                ],
            )

            # 6. status JSON includes additive ofdma_dl_active (default false, reflects debugfs=1)
            st0 = json.loads(run_applet("zte-lowlat", "status", env=env).stdout)
            self.assertTrue(st0["ok"])
            self.assertFalse(st0["ofdma_dl_active"])

            ofdma_node.write_text("1\n", encoding="utf-8")
            st1 = json.loads(run_applet("zte-lowlat", "status", env=env).stdout)
            self.assertTrue(st1["ok"])
            self.assertTrue(st1["ofdma_dl_active"])


if __name__ == "__main__":
    unittest.main()
