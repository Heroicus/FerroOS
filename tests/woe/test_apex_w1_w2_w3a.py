#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Wave-1 Apex W1 + W2A + W3A contract & C11 host regression tests.

Covers:
- Patch 286 (`286-mt7996-per-link-mlo-telemetry-and-sr-init.patch`) hygiene,
  zero-fuzz/zero-offset replay, hard red-line isolation, and PKG_RELEASE=54.
- Host C11 execution of per-link MLO telemetry (`mt7996_link_sta_statistics`)
  and SR scene-detection AP bringup guard (`mt7996_link_info_changed` / `mt7996_stop_phy`).
- `zte-lowlat` Per-STA HW VOW airtime weight, Wi-Fi 7 EPCS boost, Gaming BE TXOP,
  and backwards-compatible additive `status` JSON (including mock `iw`/`ubus` CLI run).
- `wifi_smart.rs` Air VIP QoS Map Set + BE TXOP cap and `ferro-apid` per-link
  MLO telemetry parsing (`ack_signal`, `tx_retries`, `tx_failed`).
"""
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import sys
import tempfile
import unittest

if __package__:
    from .mt76_source import DATE, REVISION, compile_run, function, trees
else:
    from mt76_source import DATE, REVISION, compile_run, function, trees

REPO = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO / "tests"))
from ferro_test_bin import run_applet

PATCH_286 = REPO / "package/kernel/mt76/woe/patches/286-mt7996-per-link-mlo-telemetry-and-sr-init.patch"
PATCH_292 = REPO / "package/kernel/mt76/woe/patches/292-mt7996-oem-sr-disable-when-obss-pd-off.patch"
MT76_MK = REPO / "package/kernel/mt76/Makefile"
ZTE_WOE_C = REPO / "package/kernel/mt76/woe/zte_woe.c"
LOWLAT_RS = REPO / "package/ferro/ferro-rs/crates/zte-npu-ctl/src/lowlat.rs"
WIFI_SMART_RS = REPO / "package/ferro/ferro-rs/crates/ferro-apid/src/wifi_smart.rs"
WIRELESS_RS = REPO / "package/ferro/ferro-rs/crates/ferro-apid/src/live_hw/wireless.rs"
DOCTOR_RS = REPO / "package/ferro/ferro-rs/crates/ferro-apid/src/domains_ops/doctor.rs"


def _have_mt76_input() -> bool:
    default = REPO / "dl" / f"mt76-{DATE}~{REVISION[:8]}.tar.zst"
    return bool(os.getenv("MT76_ARCHIVE") or os.getenv("MT76_SOURCE") or default.is_file())


def _extract_file_diff(patch_text: str, rel_path: str) -> str:
    marker = f"diff --git a/{rel_path} b/{rel_path}\n"
    idx = patch_text.index(marker)
    rest = patch_text[idx + len(marker):]
    nxt = rest.find("\ndiff --git ")
    return rest if nxt < 0 else rest[:nxt]


def _reconstruct_post_lines(file_diff: str) -> str:
    out = []
    for line in file_diff.splitlines():
        if line.startswith(("--- ", "+++ ", "@@ ", "index ")):
            continue
        if line.startswith("+"):
            out.append(line[1:])
        elif line.startswith(" "):
            out.append(line[1:])
    return "\n".join(out) + "\n"


def _check_patch_hygiene(tc: unittest.TestCase, patch_path: Path):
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


class ApexWave1W1W2W3ATests(unittest.TestCase):
    def test_patch_286_hygiene_scope_and_zero_fuzz_replay(self):
        self.assertTrue(PATCH_286.is_file(), "Missing patch 286")
        _check_patch_hygiene(self, PATCH_286)

        text = PATCH_286.read_text(encoding="utf-8")
        touched = re.findall(r"^diff --git a/(\S+) b/(\S+)$", text, re.M)
        self.assertEqual(
            {a for a, b in touched if a == b},
            {"mt7996/mt7996.h", "mt7996/mac.c", "mt7996/main.c", "mt7996/mcu.c"},
            f"Patch 286 touched unexpected files: {touched}",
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
            self.assertNotIn(forbidden, text, f"Patch 286 must never touch red line '{forbidden}'")

        # Confirm zte_woe.c uses normal-priority WQ_MEM_RECLAIM PS workqueue (no WQ_HIGHPRI starvation)
        woe_src = ZTE_WOE_C.read_text(encoding="utf-8")
        self.assertIn("mt7996-woe-ps", woe_src)
        self.assertIn("WQ_MEM_RECLAIM", woe_src)
        self.assertNotIn("WQ_HIGHPRI", woe_src)

        # PKG_RELEASE >= 54 (bumped to 55 in Wave-4)
        mk = MT76_MK.read_text(encoding="utf-8")
        m_rel = re.search(r"^PKG_RELEASE:=\$\(if \$\(CONFIG_TARGET_zte_zx279133\),(\d+),4\)$", mk, re.M)
        self.assertIsNotNone(m_rel, "Missing ZX279133 PKG_RELEASE in package/kernel/mt76/Makefile")
        self.assertGreaterEqual(int(m_rel.group(1)), 54)

        # Key telemetry & SR init markers present in patch 286
        for marker in (
            "atomic_t tx_retries;",
            "atomic_t tx_failed;",
            "atomic_add(tx_retries, &msta_link->tx_retries);",
            "atomic_add(tx_failed, &msta_link->tx_failed);",
            "NL80211_STA_INFO_ACK_SIGNAL",
            "NL80211_STA_INFO_ACK_SIGNAL_AVG",
            "NL80211_STA_INFO_RX_BYTES64",
            "NL80211_STA_INFO_RX_PACKETS",
            "NL80211_STA_INFO_TX_PACKETS",
            "mt7996_mcu_sr_scene_detect_enabled()",
            "phy->sr_sd_inited = true;",
            "phy->sr_sd_inited = false;",
        ):
            self.assertIn(marker, text, f"Missing expected marker in patch 286: {marker}")

        if _have_mt76_input():
            # Full OpenWrt 110 + 210..286 strict -F 0 / 0-offset replay.
            _, _, post = trees()
            self.assertIn("atomic_add(tx_retries, &msta_link->tx_retries);", (post / "mt7996/mac.c").read_text())
            self.assertIn("mt7996_mcu_sr_scene_detect_enabled()", (post / "mt7996/main.c").read_text())
            self.assertIn("bool sr_sd_inited;", (post / "mt7996/mt7996.h").read_text())

    def test_c_per_link_mlo_telemetry_and_sr_bringup_guard(self):
        if _have_mt76_input():
            _, _, post = trees()
            main_src = (post / "mt7996/main.c").read_text()
            link_stats_fn = function(main_src, "mt7996_link_sta_statistics")
            reset_fn = function(main_src, "mt7996_mac_sta_links_stats_reset")
        else:
            p286 = PATCH_286.read_text(encoding="utf-8")
            main_post = _reconstruct_post_lines(_extract_file_diff(p286, "mt7996/main.c"))
            body_start = main_post.index("\tstruct mt7996_dev *dev = mt7996_hw_dev(hw);")
            body_raw = main_post[body_start:]
            body_raw = body_raw.replace(
                "\trcu_read_lock();\n\n\tif (!msta_link)",
                "\trcu_read_lock();\n\n\tmsta_link = mt7996_sta_link(msta, link_sta->link_id);\n\tif (!msta_link)",
                1,
            )
            link_stats_fn = (
                "static void mt7996_link_sta_statistics(struct ieee80211_hw *hw,\n"
                "    struct ieee80211_vif *vif,\n"
                "    struct ieee80211_link_sta *link_sta,\n"
                "    struct link_station_info *link_sinfo)\n"
                "{\n"
                + body_raw
                + "\tlink_sinfo->filled |= BIT_ULL(NL80211_STA_INFO_TX_DURATION) |\n"
                + "\t\t\t      BIT_ULL(NL80211_STA_INFO_RX_DURATION);\n\n"
                + "out:\n\trcu_read_unlock();\n}\n"
            )
            reset_fn = (
                "static void mt7996_mac_sta_links_stats_reset(struct mt7996_dev *dev,\n"
                "    struct ieee80211_sta *sta, unsigned long links)\n"
                "{\n"
                "    struct mt7996_sta *msta = (struct mt7996_sta *)sta->drv_priv;\n"
                "    unsigned int link_id;\n"
                "    links &= ~sta->valid_links;\n"
                "    for_each_set_bit(link_id, &links, IEEE80211_MLD_MAX_NUM_LINKS) {\n"
                "        struct mt7996_sta_link *msta_link = mt7996_sta_link_protected(dev, msta, link_id);\n"
                "        if (msta_link) {\n"
                "            msta_link->tx_bytes_base = msta_link->tx_bytes_last;\n"
                "            msta_link->tx_failed_base = msta_link->tx_failed_last;\n"
                "            msta_link->tx_retries_base = msta_link->tx_retries_last;\n"
                "        }\n"
                "    }\n"
                "}\n"
            )

        prog = r"""
#include <assert.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>

typedef int8_t s8;
typedef uint8_t u8;
typedef uint16_t u16;
typedef uint32_t u32;
typedef uint64_t u64;
typedef struct { int v; } atomic_t;

#define BIT(i) (1UL << (i))
#define BIT_ULL(i) (1ULL << (i))
#define READ_ONCE(x) (x)
#define atomic_read(p) ((p)->v)
#define atomic_set(p, val) ((p)->v = (val))
#define atomic_add(n, p) ((p)->v += (n))
#define rcu_read_lock() do {} while (0)
#define rcu_read_unlock() do {} while (0)
#define spin_lock_bh(l) do { (void)(l); } while (0)
#define spin_unlock_bh(l) do { (void)(l); } while (0)
#define IEEE80211_MLD_MAX_NUM_LINKS 4
#define for_each_set_bit(i, p, n) for ((i) = 0; (i) < (n); (i)++) if (*(p) & BIT(i))

enum {
    NL80211_STA_INFO_TX_BITRATE = 8,
    NL80211_STA_INFO_RX_PACKETS = 9,
    NL80211_STA_INFO_TX_PACKETS = 10,
    NL80211_STA_INFO_TX_RETRIES = 11,
    NL80211_STA_INFO_TX_FAILED = 12,
    NL80211_STA_INFO_RX_BITRATE = 14,
    NL80211_STA_INFO_RX_BYTES64 = 23,
    NL80211_STA_INFO_TX_BYTES64 = 24,
    NL80211_STA_INFO_RX_DURATION = 32,
    NL80211_STA_INFO_ACK_SIGNAL = 34,
    NL80211_STA_INFO_ACK_SIGNAL_AVG = 35,
    NL80211_STA_INFO_TX_DURATION = 39,
};

struct rate_info { u16 legacy; u8 flags; };
struct ewma_avg_signal { unsigned long internal; };
static unsigned long ewma_avg_signal_read(const struct ewma_avg_signal *e) { return e->internal; }

struct mt76_sta_stats { u64 tx_bytes, rx_bytes; u32 tx_packets, rx_packets; };
struct mt76_wcid { struct rate_info rx_rate; struct mt76_sta_stats stats; bool has_txrate; };
struct mt7996_sta_link {
    struct mt76_wcid wcid;
    int ack_signal;
    struct ewma_avg_signal avg_ack_signal;
    u64 airtime_tx, airtime_rx;
    u64 tx_bytes_last, tx_bytes_base;
    atomic_t tx_retries, tx_failed;
    u32 tx_retries_last, tx_failed_last;
    u32 tx_retries_base, tx_failed_base;
};
struct mt7996_sta {
    struct mt7996_sta_link *link[IEEE80211_MLD_MAX_NUM_LINKS];
    u8 deflink_id;
    u32 tx_failed_last, tx_retries_last, tx_failed_base, tx_retries_base;
};
struct mt7996_dev { struct { int rx_lock; } mt76; bool woe_rx; };
struct ieee80211_hw { struct mt7996_dev *dev; };
struct ieee80211_vif { int dummy; };
struct ieee80211_sta { void *drv_priv; u16 valid_links; };
struct ieee80211_link_sta { struct ieee80211_sta *sta; u8 link_id; };
struct link_station_info {
    u64 filled;
    u64 rx_bytes, tx_bytes, tx_duration, rx_duration;
    struct rate_info txrate, rxrate;
    u32 rx_packets, tx_packets, tx_retries, tx_failed;
    s8 ack_signal, avg_ack_signal;
};

static struct mt7996_dev *mt7996_hw_dev(struct ieee80211_hw *hw) { return hw->dev; }
static struct mt7996_sta_link *mt7996_sta_link(struct mt7996_sta *m, u8 id) { return m->link[id]; }
static struct mt7996_sta_link *mt7996_sta_link_protected(struct mt7996_dev *d, struct mt7996_sta *m, u8 id) { (void)d; return m->link[id]; }
static bool mt7996_wcid_txrate_get(struct mt76_wcid *w, struct rate_info *r) { if (!w->has_txrate) return false; r->legacy = 540; return true; }
static bool mt7996_zte_woe_rx_enabled(struct mt7996_dev *d) { return d->woe_rx; }
""" + reset_fn + "\n" + link_stats_fn + r"""
int main(void)
{
    struct mt7996_dev dev = { .woe_rx = false };
    struct ieee80211_hw hw = { .dev = &dev };
    struct ieee80211_vif vif = { 0 };
    struct mt7996_sta_link l0 = {
        .wcid = { .stats = { .tx_bytes = 50000, .rx_bytes = 40000, .tx_packets = 120, .rx_packets = 95 }, .has_txrate = true },
        .ack_signal = -61, .avg_ack_signal = { 62 },
        .airtime_tx = 111, .airtime_rx = 222,
    };
    struct mt7996_sta_link l1 = {
        .wcid = { .stats = { .tx_bytes = 900000, .rx_bytes = 750000, .tx_packets = 2000, .rx_packets = 1800 }, .has_txrate = true },
        .ack_signal = -45, .avg_ack_signal = { 46 },
        .airtime_tx = 333, .airtime_rx = 444,
    };
    struct mt7996_sta_link l2 = { 0 }; /* uninitialized ack_signal == 0, zero counters */
    atomic_set(&l0.tx_retries, 12);
    atomic_set(&l0.tx_failed, 3);
    atomic_set(&l1.tx_retries, 40);
    atomic_set(&l1.tx_failed, 8);

    struct mt7996_sta msta = { .deflink_id = 0, .link = { &l0, &l1, &l2, NULL } };
    struct ieee80211_sta sta = { .drv_priv = &msta, .valid_links = BIT(0) | BIT(1) | BIT(2) };
    struct ieee80211_link_sta ls0 = { &sta, 0 }, ls1 = { &sta, 1 }, ls2 = { &sta, 2 };
    struct link_station_info s0 = { 0 }, s1 = { 0 }, s2 = { 0 };

    mt7996_link_sta_statistics(&hw, &vif, &ls0, &s0);
    mt7996_link_sta_statistics(&hw, &vif, &ls1, &s1);
    mt7996_link_sta_statistics(&hw, &vif, &ls2, &s2);

    /* Link 0 (deflink) and Link 1 (non-deflink!) BOTH report true per-link metrics! */
    assert((s0.filled & BIT_ULL(NL80211_STA_INFO_ACK_SIGNAL)) && s0.ack_signal == -61);
    assert((s0.filled & BIT_ULL(NL80211_STA_INFO_ACK_SIGNAL_AVG)) && s0.avg_ack_signal == -62);
    assert(s0.tx_retries == 12 && s0.tx_failed == 3);
    assert((s0.filled & BIT_ULL(NL80211_STA_INFO_RX_BYTES64)) && s0.rx_bytes == 40000);
    assert((s0.filled & BIT_ULL(NL80211_STA_INFO_RX_PACKETS)) && s0.rx_packets == 95);
    assert((s0.filled & BIT_ULL(NL80211_STA_INFO_TX_PACKETS)) && s0.tx_packets == 120);

    assert((s1.filled & BIT_ULL(NL80211_STA_INFO_ACK_SIGNAL)) && s1.ack_signal == -45);
    assert((s1.filled & BIT_ULL(NL80211_STA_INFO_ACK_SIGNAL_AVG)) && s1.avg_ack_signal == -46);
    assert(s1.tx_retries == 40 && s1.tx_failed == 8);
    assert((s1.filled & BIT_ULL(NL80211_STA_INFO_RX_BYTES64)) && s1.rx_bytes == 750000);
    assert((s1.filled & BIT_ULL(NL80211_STA_INFO_RX_PACKETS)) && s1.rx_packets == 1800);
    assert((s1.filled & BIT_ULL(NL80211_STA_INFO_TX_PACKETS)) && s1.tx_packets == 2000);

    /* Uninitialized link 2 MUST NOT emit bogus 0 dBm ACK_SIGNAL or zero packet counts */
    assert(!(s2.filled & BIT_ULL(NL80211_STA_INFO_ACK_SIGNAL)));
    assert(!(s2.filled & BIT_ULL(NL80211_STA_INFO_ACK_SIGNAL_AVG)));
    assert(!(s2.filled & BIT_ULL(NL80211_STA_INFO_RX_PACKETS)));
    assert(!(s2.filled & BIT_ULL(NL80211_STA_INFO_TX_PACKETS)));

    /* Link 1 removal reset advances per-link base so subsequent deltas don't double count */
    sta.valid_links = BIT(0);
    mt7996_mac_sta_links_stats_reset(&dev, &sta, BIT(1));
    atomic_add(5, &l1.tx_retries);
    atomic_add(1, &l1.tx_failed);
    memset(&s1, 0, sizeof(s1));
    mt7996_link_sta_statistics(&hw, &vif, &ls1, &s1);
    assert(s1.tx_retries == 5 && s1.tx_failed == 1);
    return 0;
}
"""
        with tempfile.TemporaryDirectory() as tmp:
            compile_run(Path(tmp), prog)

        # Also compile & run the real SR scene-detection bringup guard extracted from patch 286!
        p286 = PATCH_286.read_text(encoding="utf-8")
        main_post = _reconstruct_post_lines(_extract_file_diff(p286, "mt7996/main.c"))
        sr_start = main_post.index("if (changed & BSS_CHANGED_HE_OBSS_PD) {")
        sr_end = main_post.index("if (changed & BSS_CHANGED_HE_BSS_COLOR)", sr_start)
        sr_block = main_post[sr_start:sr_end]
        sr_prog = r"""
#include <assert.h>
#include <stdbool.h>
#include <stdint.h>

typedef uint64_t u64;
#define BSS_CHANGED_HE_OBSS_PD      (1ULL << 0)
#define BSS_CHANGED_BEACON_ENABLED  (1ULL << 1)
#define NL80211_IFTYPE_AP           3
#define NL80211_IFTYPE_STATION      2

struct ieee80211_he_obss_pd { bool enable; };
struct ieee80211_bss_conf { bool enable_beacon; struct ieee80211_he_obss_pd he_obss_pd; };
struct ieee80211_vif { int type; };
struct mt7996_vif_link { struct { bool offchannel; } mt76; };
struct mt7996_phy { bool sr_sd_inited; };

static int obss_spr_calls = 0;
static int obss_spr_rc = 0;
static bool sr_sd_param = true;
static bool mt7996_mcu_sr_scene_detect_enabled(void) { return sr_sd_param; }
static int mt7996_mcu_add_obss_spr(struct mt7996_phy *phy, struct mt7996_vif_link *link,
                                   struct ieee80211_he_obss_pd *pd)
{
    (void)phy; (void)link; (void)pd;
    obss_spr_calls++;
    return obss_spr_rc;
}

static void run_sr_guard(struct mt7996_phy *phy, struct ieee80211_vif *vif,
                         struct mt7996_vif_link *link, struct ieee80211_bss_conf *info,
                         u64 changed)
{
""" + sr_block + r"""
}

int main(void)
{
    struct mt7996_phy phy = { 0 };
    struct ieee80211_vif ap = { .type = NL80211_IFTYPE_AP };
    struct ieee80211_vif sta = { .type = NL80211_IFTYPE_STATION };
    struct mt7996_vif_link link = { 0 };
    struct ieee80211_bss_conf conf = { .enable_beacon = true };

    /* 1. STA vif or disabled beacon or offchannel does NOT trigger AP SR SD init */
    run_sr_guard(&phy, &sta, &link, &conf, BSS_CHANGED_BEACON_ENABLED);
    assert(obss_spr_calls == 0 && !phy.sr_sd_inited);
    conf.enable_beacon = false;
    run_sr_guard(&phy, &ap, &link, &conf, BSS_CHANGED_BEACON_ENABLED);
    assert(obss_spr_calls == 0 && !phy.sr_sd_inited);
    conf.enable_beacon = true;
    link.mt76.offchannel = true;
    run_sr_guard(&phy, &ap, &link, &conf, BSS_CHANGED_BEACON_ENABLED);
    assert(obss_spr_calls == 0 && !phy.sr_sd_inited);
    link.mt76.offchannel = false;

    /* 2. sr_scene_detect=0 skips AP beacon fallback */
    sr_sd_param = false;
    run_sr_guard(&phy, &ap, &link, &conf, BSS_CHANGED_BEACON_ENABLED);
    assert(obss_spr_calls == 0 && !phy.sr_sd_inited);

    /* 3. sr_scene_detect=1 fires EXACTLY ONCE on AP beacon bringup; 2nd VAP does NOT spam MCU */
    sr_sd_param = true;
    run_sr_guard(&phy, &ap, &link, &conf, BSS_CHANGED_BEACON_ENABLED);
    assert(obss_spr_calls == 1 && phy.sr_sd_inited);
    run_sr_guard(&phy, &ap, &link, &conf, BSS_CHANGED_BEACON_ENABLED);
    assert(obss_spr_calls == 1);

    /* 4. After phy stop / reset clears sr_sd_inited, next AP beacon bringup re-arms SR SD */
    phy.sr_sd_inited = false;
    run_sr_guard(&phy, &ap, &link, &conf, BSS_CHANGED_BEACON_ENABLED);
    assert(obss_spr_calls == 2 && phy.sr_sd_inited);

    /* 5. Explicit BSS_CHANGED_HE_OBSS_PD always runs and marks sr_sd_inited */
    phy.sr_sd_inited = false;
    run_sr_guard(&phy, &ap, &link, &conf, BSS_CHANGED_HE_OBSS_PD | BSS_CHANGED_BEACON_ENABLED);
    assert(obss_spr_calls == 3 && phy.sr_sd_inited);
    return 0;
}
"""
        with tempfile.TemporaryDirectory() as tmp:
            compile_run(Path(tmp), sr_prog)

    def test_lowlat_vow_epcs_txop_and_ferro_apid_contracts(self):
        lowlat_src = LOWLAT_RS.read_text(encoding="utf-8")
        for needle in (
            "pub const VOW_AIRTIME_WEIGHT_VIP: u16 = 1_024;",
            "pub const VOW_AIRTIME_WEIGHT_DEFAULT: u16 = 256;",
            "pub fn clamp_vow_airtime_weight(",
            '"set-vow-weight"',
            '"airtime_weight"',
            '"epcs"',
            '"epcs_request"',
            '"epcs_teardown"',
            '"vow_weights"',
            '"epcs_stas"',
            '"be_txop_burst"',
            "rewrite_gaming_be_txop_in_wireless_uci",
        ):
            self.assertIn(needle, lowlat_src, f"lowlat.rs missing {needle}")
        self.assertNotIn("bss_transition_request", lowlat_src)

        smart_src = WIFI_SMART_RS.read_text(encoding="utf-8")
        self.assertIn("pub const AIR_VIP_QOS_MAP_SET:", smart_src)
        self.assertIn('"tx_burst", "2.0"', smart_src)
        self.assertIn('"qos_map_set", AIR_VIP_QOS_MAP_SET', smart_src)

        wireless_src = WIRELESS_RS.read_text(encoding="utf-8")
        for needle in (
            "pub struct WifiLinkTelemetry",
            "NL80211_STA_INFO_TX_RETRIES",
            "NL80211_STA_INFO_TX_FAILED",
            "NL80211_STA_INFO_ACK_SIGNAL",
            "pub fn parse_iw_station_dump_links(",
        ):
            self.assertIn(needle, wireless_src, f"wireless.rs missing {needle}")

        doctor_src = DOCTOR_RS.read_text(encoding="utf-8")
        self.assertIn('line.starts_with("MLD link ")', doctor_src)

        # End-to-end CLI verification of `zte-lowlat` with mock `iw` & `ubus`
        with tempfile.TemporaryDirectory(prefix="apex-lowlat-") as tmp:
            root = Path(tmp)
            net_dir = root / "net"
            for ifn in ("zte-mld0", "phy0.1-ap0"):
                (net_dir / ifn).mkdir(parents=True)
            iw_log = root / "iw.log"
            ubus_log = root / "ubus.log"
            mock_iw = root / "mock-iw"
            mock_iw.write_text(
                f'#!/bin/sh\nprintf "%s\\n" "$*" >> "{iw_log}"\n'
                '[ "$2" = "phy0.1-ap0" ] && exit 0\nexit 1\n',
                encoding="utf-8",
            )
            mock_iw.chmod(0o755)
            mock_ubus = root / "mock-ubus"
            mock_ubus.write_text(
                f'#!/bin/sh\nprintf "%s\\n" "$*" >> "{ubus_log}"\nexit 0\n',
                encoding="utf-8",
            )
            mock_ubus.chmod(0o755)

            sqm_uci = root / "sqm-npu"
            sqm_uci.write_text("config wan 'wan'\n\toption aql_mode 'auto'\n", encoding="utf-8")
            wl_uci = root / "wireless"
            wl_uci.write_text(
                "config wifi-device 'radio1'\n\toption type 'mac80211'\n\toption band '5g'\n",
                encoding="utf-8",
            )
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
                "LOWLAT_NET_ROOT": str(net_dir),
                "LOWLAT_IW_BIN": str(mock_iw),
                "LOWLAT_UBUS_BIN": str(mock_ubus),
            }

            # 1. set-vow-weight clamps out-of-range weight and falls back from zte-mld0 -> phy0.1-ap0
            p_vow = run_applet("zte-lowlat", "set-vow-weight", "AA:BB:CC:DD:EE:01", "99999", env=env)
            r_vow = json.loads(p_vow.stdout)
            self.assertTrue(r_vow["ok"])
            self.assertEqual(r_vow["mac"], "aa:bb:cc:dd:ee:01")
            self.assertEqual(r_vow["weight"], 65535)
            self.assertTrue(r_vow["applied"])
            self.assertEqual(r_vow["iface"], "phy0.1-ap0")
            iw_lines = iw_log.read_text(encoding="utf-8").splitlines()
            self.assertEqual(
                iw_lines,
                [
                    "dev zte-mld0 station set aa:bb:cc:dd:ee:01 airtime_weight 65535",
                    "dev phy0.1-ap0 station set aa:bb:cc:dd:ee:01 airtime_weight 65535",
                ],
            )

            # 2. epcs enable -> ubus call hostapd.zte-mld0 epcs_request '{"addr":"..."}'
            p_epcs = run_applet("zte-lowlat", "epcs", "enable", "32:5A:17:4A:A1:6A", env=env)
            r_epcs = json.loads(p_epcs.stdout)
            self.assertTrue(r_epcs["ok"])
            self.assertEqual(r_epcs["method"], "epcs_request")
            self.assertEqual(r_epcs["iface"], "zte-mld0")
            self.assertTrue(r_epcs["applied"])

            # 3. set-aql gaming tightens BE TXOP burst to 2.0
            p_aql = run_applet("zte-lowlat", "set-aql", "gaming", env=env)
            r_aql = json.loads(p_aql.stdout)
            self.assertTrue(r_aql["ok"])
            self.assertEqual(r_aql["aql_mode"], "gaming")
            self.assertEqual(r_aql["be_txop_burst"], "2.0")
            self.assertIn("option tx_burst '2.0'", wl_uci.read_text(encoding="utf-8"))

            # 4. status JSON reports additive VOW/EPCS/TXOP fields alongside legacy keys
            p_st = run_applet("zte-lowlat", "status", env=env)
            st = json.loads(p_st.stdout)
            self.assertTrue(st["ok"])
            self.assertEqual(st["aql_mode"], "gaming")
            self.assertEqual(st["vow_weights"].get("aa:bb:cc:dd:ee:01"), 65535)
            self.assertIn("32:5a:17:4a:a1:6a", st["epcs_stas"])
            self.assertEqual(st["be_txop_burst"], "2.0")

            # 5. epcs disable tears down cleanly and removes from status
            p_dis = run_applet("zte-lowlat", "epcs", "disable", "32:5a:17:4a:a1:6a", "zte-mld0", env=env)
            r_dis = json.loads(p_dis.stdout)
            self.assertTrue(r_dis["ok"])
            self.assertEqual(r_dis["method"], "epcs_teardown")
            ubus_lines = ubus_log.read_text(encoding="utf-8").splitlines()
            self.assertEqual(
                ubus_lines,
                [
                    'call hostapd.zte-mld0 epcs_request {"addr":"32:5a:17:4a:a1:6a"}',
                    'call hostapd.zte-mld0 epcs_teardown {"addr":"32:5a:17:4a:a1:6a"}',
                ],
            )
            st2 = json.loads(run_applet("zte-lowlat", "status", env=env).stdout)
            self.assertEqual(st2["epcs_stas"], [])

    def test_patch_292_oem_sr_disable_when_obss_pd_off(self):
        self.assertTrue(PATCH_292.is_file(), "Missing patch 292")
        _check_patch_hygiene(self, PATCH_292)

        text = PATCH_292.read_text(encoding="utf-8")
        self.assertIn("static bool sr_scene_detect = false;", text)
        self.assertIn("UNI_CMD_SR_ENABLE_MODE", text)
        self.assertIn("UNI_CMD_SR_ENABLE_DPD", text)

        if _have_mt76_input():
            _, _, post = trees()
            mcu_src = (post / "mt7996/mcu.c").read_text()
            self.assertIn("static bool sr_scene_detect = false;", mcu_src)
            fn_body = function(mcu_src, "mt7996_mcu_add_obss_spr")
        else:
            mcu_post = _reconstruct_post_lines(_extract_file_diff(text, "mt7996/mcu.c"))
            # Reconstruct full function from patch 292 post lines
            fn_body = (
                "int mt7996_mcu_add_obss_spr(struct mt7996_phy *phy,\n"
                "    struct mt7996_vif_link *link,\n"
                "    struct ieee80211_he_obss_pd *he_obss_pd)\n{\n"
                "\tint ret;\n\n"
                "\tret = mt7996_mcu_enable_obss_spr(phy, UNI_CMD_SR_ENABLE_SD, sr_scene_detect);\n"
                + mcu_post[mcu_post.index("\tif (ret)"):]
                + "\treturn mt7996_mcu_set_obss_spr_bitmap(phy, he_obss_pd);\n}\n"
            )

        sr_prog = r"""
#include <assert.h>
#include <stdbool.h>
#include <stdint.h>

typedef uint8_t u8;
typedef uint16_t u16;
enum {
    UNI_CMD_SR_ENABLE = 0x1,
    UNI_CMD_SR_ENABLE_SD,
    UNI_CMD_SR_ENABLE_MODE,
    UNI_CMD_SR_ENABLE_DPD = 0x12,
    UNI_CMD_SR_ENABLE_TX,
};
struct mt7996_phy { int dummy; };
struct mt7996_vif_link { int dummy; };
struct ieee80211_he_obss_pd { bool enable; };

static bool sr_scene_detect = false;
struct sr_cmd { u16 action; u8 val; };
static struct sr_cmd log_cmds[16];
static int log_n = 0;

static int mt7996_mcu_enable_obss_spr(struct mt7996_phy *phy, u16 action, u8 val) {
    (void)phy;
    log_cmds[log_n++] = (struct sr_cmd){ action, val };
    return 0;
}
static int mt7996_mcu_set_obss_spr_pd(struct mt7996_phy *p, struct ieee80211_he_obss_pd *pd) {
    (void)p; (void)pd; return 0;
}
static int mt7996_mcu_set_obss_spr_siga(struct mt7996_phy *p, struct mt7996_vif_link *l, struct ieee80211_he_obss_pd *pd) {
    (void)p; (void)l; (void)pd; return 0;
}
static int mt7996_mcu_set_obss_spr_bitmap(struct mt7996_phy *p, struct ieee80211_he_obss_pd *pd) {
    (void)p; (void)pd; return 0;
}

""" + fn_body + r"""
int main(void) {
    struct mt7996_phy phy = {0};
    struct mt7996_vif_link link = {0};
    struct ieee80211_he_obss_pd pd = { .enable = false };

    /* 1. Default sr_scene_detect=false and OBSS-PD off: sends SD=0, ENABLE=0, MODE=0, DPD=0 */
    assert(!sr_scene_detect);
    log_n = 0;
    assert(mt7996_mcu_add_obss_spr(&phy, &link, &pd) == 0);
    assert(log_n == 4);
    assert(log_cmds[0].action == UNI_CMD_SR_ENABLE_SD && log_cmds[0].val == 0);
    assert(log_cmds[1].action == UNI_CMD_SR_ENABLE && log_cmds[1].val == 0);
    assert(log_cmds[2].action == UNI_CMD_SR_ENABLE_MODE && log_cmds[2].val == 0);
    assert(log_cmds[3].action == UNI_CMD_SR_ENABLE_DPD && log_cmds[3].val == 0);

    /* 2. Even if sr_scene_detect=true and OBSS-PD off, MUST still send ENABLE=0, MODE=0, DPD=0! */
    sr_scene_detect = true;
    log_n = 0;
    assert(mt7996_mcu_add_obss_spr(&phy, &link, &pd) == 0);
    assert(log_n == 4);
    assert(log_cmds[0].action == UNI_CMD_SR_ENABLE_SD && log_cmds[0].val == 1);
    assert(log_cmds[1].action == UNI_CMD_SR_ENABLE && log_cmds[1].val == 0);
    assert(log_cmds[2].action == UNI_CMD_SR_ENABLE_MODE && log_cmds[2].val == 0);
    assert(log_cmds[3].action == UNI_CMD_SR_ENABLE_DPD && log_cmds[3].val == 0);

    /* 3. OBSS-PD enabled + sr_scene_detect=false sends SD=0, ENABLE=1, ENABLE_TX=1 */
    sr_scene_detect = false;
    pd.enable = true;
    log_n = 0;
    assert(mt7996_mcu_add_obss_spr(&phy, &link, &pd) == 0);
    assert(log_n == 3);
    assert(log_cmds[0].action == UNI_CMD_SR_ENABLE_SD && log_cmds[0].val == 0);
    assert(log_cmds[1].action == UNI_CMD_SR_ENABLE && log_cmds[1].val == 1);
    assert(log_cmds[2].action == UNI_CMD_SR_ENABLE_TX && log_cmds[2].val == 1);
    return 0;
}
"""
        with tempfile.TemporaryDirectory() as tmp:
            compile_run(Path(tmp), sr_prog)


if __name__ == "__main__":
    unittest.main()
