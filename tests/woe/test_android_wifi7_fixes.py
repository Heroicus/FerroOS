# SPDX-License-Identifier: GPL-2.0-only
"""Regression tests for Android Wi-Fi 6/7 flagship fixes (P1-3, P1-4, P2-2)."""
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[2]
if __package__:
    from .mt76_source import LINUX_ERRNO_SHIM, kcore_link_args
else:
    from mt76_source import LINUX_ERRNO_SHIM, kcore_link_args
MT76 = ROOT / "package/kernel/mt76"
WOE = MT76 / "woe"
PATCH_233 = WOE / "patches/233-mt7996-woe-mlo-tx-ba-def-wcid.patch"
ZTE_WOE_C = WOE / "zte_woe.c"
ZTE_MRU_C = WOE / "zte_mru.c"
MT76_MAKEFILE = MT76 / "Makefile"
WIFI_DEVICE_SCHEMA = (
    ROOT
    / "package/network/config/wifi-scripts/files-ucode/usr/share/schema/wireless.wifi-device.json"
)
FERRO_MIGRATE_WIFI = ROOT / "package/ferro/ferro-rs/crates/ferro-migrate/src/wifi.rs"
MRU_HELPER = ROOT / "package/zte/luci-app-zte-sqm/root/usr/sbin/zte-mru"


def extract_c_function(src: str, name: str) -> str:
    match = re.search(
        r"^(?:static\s+)?(?:int|bool|void)\s+" + re.escape(name) + r"\(.*?^\}",
        src,
        re.M | re.S,
    )
    if not match:
        raise AssertionError(f"Function {name} not found")
    return match.group() + "\n"


def extract_modparams_mt7996e(makefile_text: str) -> list[str]:
    match = re.search(
        r"MODPARAMS\.mt7996e:=\$\(if\s+\$\(filter\s+y,.*?\),([^)]+)\)",
        makefile_text,
        re.S,
    )
    if not match:
        raise AssertionError("MODPARAMS.mt7996e definition not found in mt76/Makefile")
    return match.group(1).strip().split()


class AndroidWifi7FixesTests(unittest.TestCase):
    def test_p1_3_patch_233_structure_and_ordering(self):
        self.assertTrue(PATCH_233.is_file(), f"Missing {PATCH_233}")
        patches = sorted(p.name for p in (WOE / "patches").glob("*.patch"))
        self.assertIn(PATCH_233.name, patches)
        self.assertFalse(any(p.startswith("232-") for p in patches))
        self.assertLess(patches.index(PATCH_233.name),
                        patches.index(next(p for p in patches if p.startswith("273-"))))

        makefile = MT76_MAKEFILE.read_text()
        self.assertIn("$(call PatchDir,$(PKG_BUILD_DIR),$(CURDIR)/woe/patches,woe/)", makefile)

        patch_text = PATCH_233.read_text()
        self.assertIn("--- a/mt7996/mac.c", patch_text)
        self.assertIn("+++ b/mt7996/mac.c", patch_text)
        self.assertIn("+		struct mt76_wcid *def_wcid = READ_ONCE(wcid->def_wcid) ?: wcid;", patch_text)
        self.assertIn("-		if (!test_bit(0, &wcid->ampdu_state))", patch_text)
        self.assertIn("-			mt7996_zte_woe_check_tx_ba(dev, wcid, 0);", patch_text)
        self.assertIn("+		if (!test_bit(0, &def_wcid->ampdu_state))", patch_text)
        self.assertIn("+			mt7996_zte_woe_check_tx_ba(dev, def_wcid, 0);", patch_text)

    def test_p1_3_zte_woe_guardrails_static(self):
        src = ZTE_WOE_C.read_text()
        fn = extract_c_function(src, "mt7996_zte_woe_check_tx_ba")

        # Guardrail 1: def_wcid normalization across idx, ampdu_state, and Rust BA FFI
        self.assertIn("def_wcid = READ_ONCE(wcid->def_wcid) ?: wcid;", fn)
        self.assertIn("req.def_wcid_idx = READ_ONCE(wcid->def_wcid) ? def_wcid->idx : FWK_WCID_NONE;", fn)
        self.assertIn("req.ampdu_state_mask = (u16)(READ_ONCE(def_wcid->ampdu_state) & 0xffU);", fn)
        self.assertIn("ferro_wifi_ba_check_tid(ctx->kcore, &req,", fn)
        self.assertIn("dec != FWK_BA_DECISION_START_SESSION", fn)
        self.assertIn("test_and_set_bit(out_tid, &def_wcid->ampdu_state)", fn)
        self.assertIn("clear_bit(out_tid, &def_wcid->ampdu_state)", fn)
        self.assertNotIn("&wcid->ampdu_state", fn)
        self.assertNotIn("\tidx = wcid->idx;", fn)

        # Guardrail 2: NULL-safe sta check before drv_priv and strict STR MLO request fields
        sta_pos = fn.find("sta = wcid_to_sta(def_wcid);")
        msta_pos = fn.find("msta = sta ? (void *)sta->drv_priv : NULL;")
        self.assertNotEqual(sta_pos, -1)
        self.assertNotEqual(msta_pos, -1)
        self.assertLess(sta_pos, msta_pos)

        for marker in (
            "req.sta_wme = sta && sta->wme;",
            "req.is_mlo = sta && sta->mlo;",
            "req.mlo_target = sta && mt7996_zte_woe_mlo_target(sta);",
            "req.def_is_deflink = msta && def_wcid == &msta->deflink.wcid;",
            "req.woe_vport = msta ? READ_ONCE(msta->deflink.woe_vport) : 0;",
            "req.woe_mld_secure = msta && READ_ONCE(msta->deflink.woe_mld_secure);",
            "req.has_ht = sta && sta->deflink.ht_cap.ht_supported;",
            "req.has_he = sta && sta->deflink.he_cap.has_he;",
            "req.has_eht = sta && sta->deflink.eht_cap.has_eht;",
        ):
            self.assertIn(marker, fn)

    def test_p1_3_check_tx_ba_runtime_behavior(self):
        """Compile and run real mt7996_zte_woe_check_tx_ba() linked against host ferro-wifi-kcore."""
        src = ZTE_WOE_C.read_text()
        fn = extract_c_function(src, "mt7996_zte_woe_check_tx_ba")

        harness = r'''
#include <assert.h>
#include <errno.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include "ferro_wifi_kcore.h"
''' + LINUX_ERRNO_SHIM + r'''

typedef uint8_t u8;
typedef uint16_t u16;
typedef uint32_t u32;
typedef uint64_t u64;

#define MT7996_ZTE_WOE_WTBL_MAX FWK_WTBL_MAX
#define READ_ONCE(x) (x)
#define WRITE_ONCE(x, v) ((x) = (v))
#define spin_lock_irqsave(l, f) do { assert(!*(l)); *(l) = 1; (f) = 1; } while (0)
#define spin_unlock_irqrestore(l, f) do { assert(*(l) && (f)); *(l) = 0; } while (0)

static u64 mock_now_us = 5000000ULL;
static u64 mt7996_woe_now_us(void) { return mock_now_us; }
static int rcu_depth;
static void rcu_read_lock(void) { rcu_depth++; }
static void rcu_read_unlock(void) { assert(rcu_depth > 0); rcu_depth--; }

static bool test_bit(u8 nr, const unsigned long *addr)
{
	return ((*addr) & (1UL << nr)) != 0;
}

static bool test_and_set_bit(u8 nr, unsigned long *addr)
{
	unsigned long mask = 1UL << nr;
	bool old = ((*addr) & mask) != 0;
	*addr |= mask;
	return old;
}

static void clear_bit(u8 nr, unsigned long *addr)
{
	*addr &= ~(1UL << nr);
}

struct mt76_wcid {
	u16 idx;
	bool sta;
	bool sta_disabled;
	unsigned long ampdu_state;
	struct mt76_wcid *def_wcid;
};

struct mt7996_sta_link {
	struct mt76_wcid wcid;
	u8 woe_vport;
	bool woe_mld_secure;
};

struct mt7996_sta {
	struct mt7996_sta_link deflink;
};

struct ieee80211_sta_ht_cap { bool ht_supported; };
struct ieee80211_sta_he_cap { bool has_he; };
struct ieee80211_sta_eht_cap { bool has_eht; };

struct ieee80211_link_sta {
	struct ieee80211_sta_ht_cap ht_cap;
	struct ieee80211_sta_he_cap he_cap;
	struct ieee80211_sta_eht_cap eht_cap;
};

struct ieee80211_sta {
	bool wme;
	bool mlo;
	struct ieee80211_link_sta deflink;
	struct mt7996_sta drv_priv[1];
};

struct mt7996_zte_woe_ctx {
	bool active;
	struct ferro_wifi_ctx *kcore;
	int ba_lock;
};

struct mt7996_dev {
	struct {
		struct mt7996_zte_woe_ctx *woe;
	} mt76;
};

static struct ieee80211_sta *mock_sta;
static bool mock_mlo_target;
static int mock_start_ret;
static int mock_start_calls;
static struct ieee80211_sta *mock_last_sta;
static u8 mock_last_tid;

static struct ieee80211_sta *wcid_to_sta(struct mt76_wcid *wcid)
{
	(void)wcid;
	return mock_sta;
}

static bool mt7996_zte_woe_mlo_target(struct ieee80211_sta *sta)
{
	return sta && sta->mlo && mock_mlo_target;
}

static int ieee80211_start_tx_ba_session(struct ieee80211_sta *sta, u8 tid, u16 timeout)
{
	assert(rcu_depth == 1);
	(void)timeout;
	mock_start_calls++;
	mock_last_sta = sta;
	mock_last_tid = tid;
	return mock_start_ret;
}

''' + fn + r'''

struct test_fixture {
	struct mt7996_zte_woe_ctx ctx;
	struct mt7996_dev dev;
	struct ieee80211_sta sta;
	struct mt76_wcid sec_wcid;
	struct mt76_wcid stray_def;
};

static u8 *kcore_buf;
static size_t kcore_sz;

static void reset_fixture(struct test_fixture *f, bool mlo)
{
	struct fwk_config cfg;

	memset(f, 0, sizeof(*f));
	memset(kcore_buf, 0, kcore_sz);
	ferro_wifi_config_default(&cfg);
	assert(ferro_wifi_ctx_init(kcore_buf, kcore_sz, &cfg) == 0);
	f->ctx.kcore = (struct ferro_wifi_ctx *)kcore_buf;
	f->ctx.active = true;
	f->dev.mt76.woe = &f->ctx;
	f->sta.wme = true;
	f->sta.mlo = mlo;
	f->sta.deflink.he_cap.has_he = true;
	f->sta.deflink.eht_cap.has_eht = mlo;
	f->sta.drv_priv[0].deflink.wcid.idx = 42;
	f->sta.drv_priv[0].deflink.wcid.sta = true;
	f->sta.drv_priv[0].deflink.wcid.def_wcid = &f->sta.drv_priv[0].deflink.wcid;
	f->sta.drv_priv[0].deflink.woe_vport = mlo ? 20 : 16;
	f->sta.drv_priv[0].deflink.woe_mld_secure = mlo;
	f->sec_wcid.idx = 77;
	f->sec_wcid.sta = true;
	f->sec_wcid.def_wcid = &f->sta.drv_priv[0].deflink.wcid;
	f->stray_def.idx = 99;
	f->stray_def.sta = true;
	f->stray_def.def_wcid = &f->stray_def;
	mock_sta = &f->sta;
	mock_mlo_target = mlo;
	mock_start_ret = 0;
	mock_start_calls = 0;
	mock_last_sta = NULL;
	mock_last_tid = 0xff;
	mock_now_us = 5000000ULL;
}

int main(void)
{
	struct test_fixture f;

	kcore_sz = ferro_wifi_ctx_size();
	kcore_buf = calloc(1, kcore_sz);
	assert(kcore_buf != NULL);

	/* 1. Authorized STR MLO peer triggered via secondary link WCID */
	reset_fixture(&f, true);
	mt7996_zte_woe_check_tx_ba(&f.dev, &f.sec_wcid, 0);
	assert(mock_start_calls == 1);
	assert(mock_last_sta == &f.sta && mock_last_tid == 0);
	assert(test_bit(0, &f.sta.drv_priv[0].deflink.wcid.ampdu_state));
	assert(!test_bit(0, &f.sec_wcid.ampdu_state));
	assert(rcu_depth == 0 && f.ctx.ba_lock == 0);

	/* Repeated secondary TX_FREE does not re-trigger once def_wcid bit is set */
	mock_now_us += 5000000ULL;
	mt7996_zte_woe_check_tx_ba(&f.dev, &f.sec_wcid, 0);
	assert(mock_start_calls == 1);

	/* 2. Failed BA start clears def_wcid bit and honors def_wcid 1s rate-limit */
	reset_fixture(&f, true);
	mock_start_ret = -EBUSY;
	mt7996_zte_woe_check_tx_ba(&f.dev, &f.sec_wcid, 0);
	assert(mock_start_calls == 1);
	assert(!test_bit(0, &f.sta.drv_priv[0].deflink.wcid.ampdu_state));
	/* Within 1s backoff window: suppressed */
	mock_now_us += 100000ULL;
	mt7996_zte_woe_check_tx_ba(&f.dev, &f.sec_wcid, 0);
	assert(mock_start_calls == 1);
	/* After 1s backoff window: retried and succeeds */
	mock_now_us += 1000000ULL;
	mock_start_ret = 0;
	mt7996_zte_woe_check_tx_ba(&f.dev, &f.sec_wcid, 0);
	assert(mock_start_calls == 2);
	assert(test_bit(0, &f.sta.drv_priv[0].deflink.wcid.ampdu_state));

	/* 3. HE-only (without EHT flag) MLO deflink still permitted when all gates pass */
	reset_fixture(&f, true);
	f.sta.deflink.eht_cap.has_eht = false;
	f.sta.deflink.he_cap.has_he = true;
	mt7996_zte_woe_check_tx_ba(&f.dev, &f.sec_wcid, 0);
	assert(mock_start_calls == 1);

	/* 4. Guardrail 2 rejections for MLO peers */
	reset_fixture(&f, true);
	mock_mlo_target = false;
	mt7996_zte_woe_check_tx_ba(&f.dev, &f.sec_wcid, 0);
	assert(mock_start_calls == 0);

	reset_fixture(&f, true);
	f.sta.drv_priv[0].deflink.woe_vport = 0; /* unbound / EMLSR */
	mt7996_zte_woe_check_tx_ba(&f.dev, &f.sec_wcid, 0);
	assert(mock_start_calls == 0);

	reset_fixture(&f, true);
	f.sta.drv_priv[0].deflink.woe_mld_secure = false;
	mt7996_zte_woe_check_tx_ba(&f.dev, &f.sec_wcid, 0);
	assert(mock_start_calls == 0);

	reset_fixture(&f, true);
	f.sta.deflink.eht_cap.has_eht = false;
	f.sta.deflink.he_cap.has_he = false;
	mt7996_zte_woe_check_tx_ba(&f.dev, &f.sec_wcid, 0);
	assert(mock_start_calls == 0);

	reset_fixture(&f, true);
	f.sec_wcid.def_wcid = &f.stray_def; /* def_wcid != &msta->deflink.wcid */
	mt7996_zte_woe_check_tx_ba(&f.dev, &f.sec_wcid, 0);
	assert(mock_start_calls == 0);

	/* 5. Guardrail 1 bounds & NULL safety */
	reset_fixture(&f, true);
	mock_sta = NULL;
	mt7996_zte_woe_check_tx_ba(&f.dev, &f.sec_wcid, 0);
	assert(mock_start_calls == 0);

	reset_fixture(&f, true);
	f.sta.drv_priv[0].deflink.wcid.idx = MT7996_ZTE_WOE_WTBL_MAX;
	mt7996_zte_woe_check_tx_ba(&f.dev, &f.sec_wcid, 0);
	assert(mock_start_calls == 0);

	reset_fixture(&f, true);
	f.sta.drv_priv[0].deflink.wcid.sta_disabled = true;
	mt7996_zte_woe_check_tx_ba(&f.dev, &f.sec_wcid, 0);
	assert(mock_start_calls == 0);

	reset_fixture(&f, true);
	mt7996_zte_woe_check_tx_ba(&f.dev, &f.sec_wcid, 7);
	assert(mock_start_calls == 1 && mock_last_tid == 7);

	reset_fixture(&f, true);
	mt7996_zte_woe_check_tx_ba(&f.dev, &f.sec_wcid, 8);
	assert(mock_start_calls == 0);

	/* 6. Non-MLO single-link HT/HE peer unaffected */
	reset_fixture(&f, false);
	f.sta.deflink.he_cap.has_he = false;
	f.sta.deflink.ht_cap.ht_supported = true;
	f.sta.drv_priv[0].deflink.wcid.def_wcid = NULL;
	mt7996_zte_woe_check_tx_ba(&f.dev, &f.sta.drv_priv[0].deflink.wcid, 0);
	assert(mock_start_calls == 1);
	assert(test_bit(0, &f.sta.drv_priv[0].deflink.wcid.ampdu_state));

	/* Non-MLO legacy (non-HT, non-HE) peer rejected */
	reset_fixture(&f, false);
	f.sta.deflink.he_cap.has_he = false;
	f.sta.deflink.ht_cap.ht_supported = false;
	mt7996_zte_woe_check_tx_ba(&f.dev, &f.sta.drv_priv[0].deflink.wcid, 0);
	assert(mock_start_calls == 0);

	free(kcore_buf);
	return 0;
}
'''
        cflags, ldflags = kcore_link_args("ferro-wifi-kcore")
        with tempfile.TemporaryDirectory() as tmp:
            binary = Path(tmp) / "check_tx_ba_test"
            subprocess.run(
                [
                    "cc",
                    "-std=c11",
                    "-Wall",
                    "-Wextra",
                    "-Werror",
                    *cflags,
                    "-x",
                    "c",
                    "-",
                    "-x",
                    "none",
                    *ldflags,
                    "-o",
                    str(binary),
                ],
                input=harness,
                text=True,
                check=True,
            )
            subprocess.run([str(binary)], check=True)

    def test_p1_3_patch_233_zero_fuzz_zero_offset(self):
        if __package__:
            from .mt76_source import trees, function
        else:
            from mt76_source import trees, function
        mac = (trees()[2] / "mt7996/mac.c").read_text()
        count = function(mac, "mt7996_count_tx_free")
        self.assertIn("READ_ONCE(wcid->def_wcid) ?: wcid", count)
        self.assertIn("wmm_tids[] = { 1, 4, 5 }", count)
        self.assertNotIn("&wcid->ampdu_state", count)
        self.assertEqual(count.count("mt7996_zte_woe_check_tx_ba(dev, def_wcid,"), 2)

    def test_p1_4_he_mu_edca_schema_defaults_and_bounds(self):
        data = json.loads(WIFI_DEVICE_SCHEMA.read_text())
        props = data["properties"]

        # MU EDCA is opt-in. Never inject a global EDCA policy into all radios.
        renderer = (WIFI_DEVICE_SCHEMA.parents[1] / "ucode/wifi/hostapd.uc").read_text()
        gate = renderer.index("if (length(filter(he_mu_edca_ac_vars, (k) => config[k] != null)) > 0)")
        writer = renderer.index("append_vars(config, he_mu_edca_ac_vars);")
        self.assertLess(gate, writer)
        self.assertEqual(renderer.count("append_vars(config, he_mu_edca_ac_vars);"), 1)
        mesh_src = FERRO_MIGRATE_WIFI.read_text()
        # Check the exact legacy presets including legal bounds and priority order;
        # only a full signature match permits migration to driver defaults.
        expected_upstream = {
            "be": {"aci": 0, "aifsn": 8, "ecwmin": 9, "ecwmax": 10, "timer": 255},
            "bk": {"aci": 1, "aifsn": 15, "ecwmin": 9, "ecwmax": 10, "timer": 255},
            "vi": {"aci": 2, "aifsn": 5, "ecwmin": 5, "ecwmax": 7, "timer": 255},
            "vo": {"aci": 3, "aifsn": 5, "ecwmin": 5, "ecwmax": 7, "timer": 255},
        }
        for ac, exp in expected_upstream.items():
            for field, exp_val in exp.items():
                key = f"he_mu_edca_ac_{ac}_{field}"
                self.assertIn(key, props, f"Missing schema key {key}")
                self.assertEqual(props[key]["type"], "number")
                self.assertNotIn("default", props[key], f"global override: {key}")
                self.assertIn(f"'{key}'", renderer[renderer.index("let he_mu_edca_ac_vars"):gate])
                if field == "aci":
                    self.assertIn(f"set_default(config, '{key}', {exp_val});", renderer[gate:writer])

            # IEEE 802.11ax §9.4.2.251 legal bounds
            timer = exp["timer"]
            ecwmin = exp["ecwmin"]
            ecwmax = exp["ecwmax"]
            aifsn = exp["aifsn"]
            self.assertGreaterEqual(timer, 1, f"{ac} timer must be >= 1 (0 disables MU-EDCA)")
            self.assertLessEqual(timer, 255)
            self.assertGreaterEqual(ecwmin, 0)
            self.assertLessEqual(ecwmin, ecwmax)
            self.assertLessEqual(ecwmax, 15)
            self.assertTrue(aifsn == 0 or (2 <= aifsn <= 15))

        for field in ("aifsn", "ecwmin", "ecwmax", "timer"):
            vals = [expected_upstream[ac][field] for ac in ("vo", "vi", "be", "bk")]
            self.assertEqual(vals, sorted(vals), f"Global schema WMM inversion on {field}: {vals}")

        # Legacy preset belongs only in the cleanup allowlist.
        expected_g100 = {
            "vo": {"aifsn": 2, "ecwmin": 3, "ecwmax": 4, "timer": 2},
            "vi": {"aifsn": 3, "ecwmin": 4, "ecwmax": 5, "timer": 2},
            "be": {"aifsn": 3, "ecwmin": 4, "ecwmax": 7, "timer": 2},
            "bk": {"aifsn": 15, "ecwmin": 6, "ecwmax": 9, "timer": 8},
        }
        keys = re.findall(r'"(he_mu_edca_ac_\w+)"', mesh_src.split("const MU_EDCA_KEYS:", 1)[1].split("];", 1)[0])
        self.assertEqual(keys, [f"he_mu_edca_ac_{ac}_{field}" for ac in expected_g100
                                for field in expected_g100[ac]])
        presets = mesh_src.split("fn mu_edca_matches_legacy_preset(", 1)[1].split("\n}", 1)[0]
        for policy in (expected_upstream, expected_g100):
            signature = "/".join(str(policy[ac][field]) for ac in expected_g100
                                 for field in expected_g100[ac]) + "/"
            self.assertIn(f'"{signature}"', presets)
        self.assertIn("let clean_mu = mu_edca_matches_legacy_preset(s);", mesh_src)
        self.assertRegex(mesh_src, r'if clean_mu \{\s+for k in MU_EDCA_KEYS \{\s+changed \|= w.delete_option\(&spec, k\);')
        for ac, exp in expected_g100.items():
            self.assertGreaterEqual(exp["timer"], 1)
            self.assertLessEqual(exp["timer"], 255)
            self.assertLessEqual(exp["ecwmin"], exp["ecwmax"])
            self.assertLessEqual(exp["ecwmax"], 15)
            self.assertTrue(2 <= exp["aifsn"] <= 15)
        for field in ("aifsn", "ecwmin", "ecwmax", "timer"):
            vals = [expected_g100[ac][field] for ac in ("vo", "vi", "be", "bk")]
            self.assertEqual(vals, sorted(vals), f"Non-monotonic {field}: {vals}")
        ecwmax_vals = [expected_g100[ac]["ecwmax"] for ac in ("vo", "vi", "be", "bk")]
        self.assertTrue(ecwmax_vals[0] < ecwmax_vals[1] < ecwmax_vals[2] < ecwmax_vals[3])
        self.assertIn('w.set(dev, "he_twt_responder", target)', mesh_src)
        self.assertIn('extracted_twt.unwrap_or("1")', mesh_src)
        self.assertNotIn('w.set(dev, "tx_burst", "0")', mesh_src)
        self.assertNotIn('w.set(dev, "vht_txop_ps", "0")', mesh_src)
        self.assertNotIn('w.set(iface, "dtim_period", "1")', mesh_src)
        self.assertIn('w.set(iface, "uapsd", "1")', mesh_src)

    def test_target_build_preserves_firmware_and_woe_hooks(self):
        mk = MT76_MAKEFILE.read_text()
        mk_rel = re.search(
            r"PKG_RELEASE:=\$\(if \$\(CONFIG_TARGET_zte_zx279133\),(\d+),4\)", mk
        )
        self.assertIsNotNone(mk_rel)
        self.assertGreaterEqual(int(mk_rel.group(1)), 56)
        self.assertIn("PKG_SOURCE_DATE:=2026-12-17", mk)
        self.assertIn("PKG_SOURCE_VERSION:=8ff5a5a13ace9dc7156bd53644243b30d9ef7df9", mk)
        self.assertIn("PKG_MIRROR_HASH:=0d3830403a1e03c10671eedf0cce4ad17f71132f69377de5bc839f2c2fea5e21", mk)
        self.assertIn("+TARGET_zte_zx279133:kmod-zte-npu", mk)
        self.assertIn("-DG100_MLD_WOE_DIRECT", mk)
        prepare = mk.split("ifeq ($(CONFIG_TARGET_zte_zx279133),y)", 1)[1].split("endef", 1)[0]
        self.assertLess(prepare.index("Build/Prepare/Default"), prepare.index("woe/zte_woe.[ch]"))
        self.assertLess(prepare.index("woe/zte_mru.c"), prepare.index("woe/firmware/mt7990_rom_patch.bin"))
        self.assertLess(prepare.index("woe/firmware/mt7990_wm.bin"), prepare.index("woe/patches,woe/"))
        self.assertIn("$(PKG_BUILD_DIR)/firmware/mt7996/", prepare)
        install = mk.split("define KernelPackage/mt7990-firmware/install", 1)[1].split("endef", 1)[0]
        self.assertEqual(set(re.findall(r"mt7990_[a-z0-9_]+\.bin", install)), {
            "mt7990_eeprom.bin", "mt7990_eeprom_2i5i.bin", "mt7990_rom_patch.bin", "mt7990_wm.bin"})
        self.assertIn("$(eval $(call KernelPackage,mt7990-firmware))", mk)
        expected_fw = {
            "mt7990_rom_patch.bin": "a5478af9dc60b0595958ff2cbaac2b235e8d6a371f2daa0eb1e6c9297a61bbf3",
            "mt7990_wm.bin": "c73a47bb493ac6a989444b7728de0b049efc8d6835a1ec9d481fb9a8f27475a2",
        }
        for name, digest in expected_fw.items():
            raw = (WOE / "firmware" / name).read_bytes()
            self.assertIn(b"20261209", raw)
            self.assertEqual(hashlib.sha256(raw).hexdigest(), digest)
        if os.getenv("MT76_ARCHIVE") and os.getenv("MT76_ARCHIVE") != "-":
            if __package__:
                from .mt76_source import trees
            else:
                from mt76_source import trees
            fw = trees()[2] / "firmware/mt7996"
            for name, digest in expected_fw.items():
                raw = (fw / name).read_bytes()
                self.assertIn(b"20261209", raw)
                self.assertEqual(hashlib.sha256(raw).hexdigest(), digest)

    def test_p2_2_modparams_zte_mru_and_driver_default_consistency(self):
        params = extract_modparams_mt7996e(MT76_MAKEFILE.read_text())
        self.assertEqual(
            params,
            [
                "zte_woe_en=1",
                "zte_mld5_direct=1",
                "zte_mld5_all=1",
                "zte_mld5_mlo=1",
                "zte_mld2=1",
                "zte_mru=1",
            ],
        )
        self.assertEqual(sum(1 for p in params if p.startswith("zte_mru=")), 1)

        # Driver module default in zte_mru.c must remain mru_boot = -1
        mru_src = ZTE_MRU_C.read_text()
        self.assertIn("static int mru_boot = -1;", mru_src)
        self.assertIn("module_param_named(zte_mru, mru_boot, int, 0444);", mru_src)

    def test_p2_2_zte_mru_helper_with_default_modparams(self):
        """Verify zte-mru status & 1->0->1 toggle works cleanly with MODPARAMS.mt7996e."""
        params = " ".join(extract_modparams_mt7996e(MT76_MAKEFILE.read_text()))
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            node = root / "phy0/mt76/zte_mru"
            node.parent.mkdir(parents=True)
            node.write_text("1\n")
            conf = root / "mt7996e"
            conf.write_text(f"mt7996e {params}\n")
            exe = root / "zte-mru"
            exe.write_text(
                MRU_HELPER.read_text()
                .replace("/sys/kernel/debug/ieee80211", str(root))
                .replace("/etc/modules.d/mt7996e", str(conf))
                .replace("/var/lock/zte-mru.lock", str(root / "lock"))
                .replace("/etc/.zte-mru.", str(root / "temp."))
            )

            proc = subprocess.run(["sh", str(exe), "status"], capture_output=True, text=True, check=True)
            st = json.loads(proc.stdout)["mru"]
            self.assertTrue(st["supported"])
            self.assertTrue(st["configured"])
            self.assertTrue(st["active"])
            self.assertFalse(st["pending"])
            self.assertEqual(st["policy"], "1")

            proc = subprocess.run(["sh", str(exe), "set", "0"], capture_output=True, text=True, check=True)
            st0 = json.loads(proc.stdout)["mru"]
            self.assertFalse(st0["active"])
            self.assertFalse(st0["configured"])
            self.assertFalse(st0["pending"])
            tokens0 = conf.read_text().strip().split()
            self.assertEqual(tokens0.count("zte_mru=0"), 1)
            self.assertNotIn("zte_mru=1", tokens0)
            for keep in ("zte_woe_en=1", "zte_mld5_direct=1", "zte_mld5_all=1", "zte_mld5_mlo=1", "zte_mld2=1"):
                self.assertIn(keep, tokens0)

            proc = subprocess.run(["sh", str(exe), "set", "1"], capture_output=True, text=True, check=True)
            st1 = json.loads(proc.stdout)["mru"]
            self.assertTrue(st1["active"])
            self.assertTrue(st1["configured"])
            self.assertFalse(st1["pending"])
            tokens1 = conf.read_text().strip().split()
            self.assertEqual(tokens1.count("zte_mru=1"), 1)
            self.assertNotIn("zte_mru=0", tokens1)


if __name__ == "__main__":
    unittest.main()
