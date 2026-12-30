#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Fast offline verification for asymmetric schedutil (patch 103) and usteer zero-probe-IPC (patch 100)."""
from pathlib import Path
import re
import shutil
import subprocess
import tarfile
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[2]
PATCH_103 = ROOT / "target/linux/zte/patches-7.3/103-sched-cpufreq-schedutil-asymmetric-rate-limits.patch"
ZTE_MK = ROOT / "target/linux/zte/Makefile"
USTEER_100 = ROOT / "package/zte/usteer/patches/100-mld-steering.patch"
USTEER_101 = ROOT / "package/zte/usteer/patches/101-fttr-intelligent-roaming.patch"
USTEER_MK = ROOT / "package/zte/usteer/Makefile"

HUNK_RE = re.compile(r"^@@ -(\d+)(?:,(\d+))? \+(\d+)(?:,(\d+))? @@")


def _assert_unified_patch_hygiene(tc: unittest.TestCase, patch_path: Path, check_trailing_ws: bool = True) -> str:
    text = patch_path.read_text(encoding="utf-8")
    lines = text.splitlines()
    in_hunk = False
    exp_old = exp_new = got_old = got_new = 0
    hunk_hdr = ""
    hunks = 0

    for lineno, line in enumerate(lines, 1):
        m = HUNK_RE.match(line)
        if m:
            if in_hunk:
                tc.assertEqual((got_old, got_new), (exp_old, exp_new), f"{patch_path.name}: unbalanced hunk {hunk_hdr}")
            in_hunk = True
            hunks += 1
            hunk_hdr = f"line {lineno}: {line}"
            exp_old = int(m.group(2)) if m.group(2) is not None else 1
            exp_new = int(m.group(4)) if m.group(4) is not None else 1
            got_old = got_new = 0
            continue
        if not in_hunk:
            continue
        if line.startswith("--- ") or line.startswith("+++ ") or line.startswith("diff "):
            tc.assertEqual((got_old, got_new), (exp_old, exp_new), f"{patch_path.name}: unbalanced hunk {hunk_hdr}")
            in_hunk = False
            continue
        if line.startswith("\\ No newline at end of file"):
            continue
        if line.startswith("+"):
            got_new += 1
            if check_trailing_ws:
                tc.assertFalse(
                    line.endswith(" ") or line.endswith("\t"),
                    f"{patch_path.name}:{lineno}: trailing whitespace on added line: {line!r}",
                )
        elif line.startswith("-"):
            got_old += 1
        elif line.startswith(" ") or line == "":
            got_old += 1
            got_new += 1
        else:
            tc.assertEqual((got_old, got_new), (exp_old, exp_new), f"{patch_path.name}: unbalanced hunk {hunk_hdr}")
            in_hunk = False

    if in_hunk:
        tc.assertEqual((got_old, got_new), (exp_old, exp_new), f"{patch_path.name}: unbalanced hunk {hunk_hdr}")
    tc.assertGreater(hunks, 0, f"{patch_path.name}: no unified diff hunks found")
    return text


def _extract_file_section(patch_text: str, rel_path: str) -> str:
    marker = f"+++ b/{rel_path}\n"
    idx = patch_text.index(marker) + len(marker)
    rest = patch_text[idx:]
    end = rest.find("\n--- a/")
    return rest if end < 0 else rest[:end]


def _extract_new_lines_from_hunk(section: str, anchor: str) -> str:
    pos = section.index(anchor)
    hunk_start = section.rfind("@@ ", 0, pos)
    hunk_body = section[section.index("\n", hunk_start) + 1 :]
    next_hunk = hunk_body.find("\n@@ ")
    if next_hunk >= 0:
        hunk_body = hunk_body[:next_hunk]
    out = []
    for line in hunk_body.splitlines():
        if line.startswith("+"):
            out.append(line[1:])
        elif line.startswith(" "):
            out.append(line[1:])
    return "\n".join(out) + "\n"


def _find_local_tarball(patterns: tuple[str, ...]) -> Path | None:
    search_dirs = [
        ROOT / "dl",
        ROOT.parent / "dl",
        ROOT.parent.parent / "dl",
    ]
    for d in search_dirs:
        if not d.is_dir():
            continue
        for pat in patterns:
            matches = sorted(d.glob(pat))
            if matches:
                return matches[-1]
    return None


def _run_c(source: str) -> None:
    cc = shutil.which("cc") or shutil.which("gcc") or shutil.which("clang")
    if not cc:
        raise unittest.SkipTest("host C compiler not available")
    with tempfile.TemporaryDirectory(prefix="schedutil-asym-") as tmp:
        bin_path = Path(tmp) / "fixture"
        subprocess.run(
            [cc, "-std=gnu11", "-O2", "-Wall", "-Wextra", "-Werror", "-x", "c", "-", "-o", str(bin_path)],
            input=source,
            text=True,
            check=True,
        )
        subprocess.run([str(bin_path)], check=True)


SCHEDUTIL_PRELUDE = r"""
#include <assert.h>
#include <errno.h>
#include <limits.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

typedef uint64_t u64;
typedef int64_t s64;

#define NSEC_PER_USEC 1000LL
#define READ_ONCE(x) (*(volatile typeof(x) *)&(x))
#define WRITE_ONCE(x, v) (*(volatile typeof(x) *)&(x) = (v))
#define unlikely(x) __builtin_expect(!!(x), 0)
#define smp_mb() __sync_synchronize()
#define min(a, b) ({ typeof(a) _a = (a); typeof(b) _b = (b); _a < _b ? _a : _b; })
#define container_of(ptr, type, member) ((type *)((char *)(ptr) - offsetof(type, member)))

struct list_head { struct list_head *next, *prev; };
static inline void INIT_LIST_HEAD(struct list_head *h) { h->next = h; h->prev = h; }
static inline void list_add(struct list_head *n, struct list_head *h) {
	n->next = h->next; n->prev = h; h->next->prev = n; h->next = n;
}
#define list_for_each_entry(pos, head, member) \
	for (pos = container_of((head)->next, typeof(*pos), member); \
	     &pos->member != (head); \
	     pos = container_of(pos->member.next, typeof(*pos), member))

struct gov_attr_set { struct list_head policy_list; };
struct cpufreq_policy { unsigned int min, max, cur, transition_delay_us; };

#define CPUFREQ_NEED_UPDATE_LIMITS (1U << 0)
static unsigned int mock_driver_flags;
static bool cpufreq_this_cpu_can_update(struct cpufreq_policy *p) { (void)p; return true; }
static bool cpufreq_driver_test_flags(unsigned int f) { return (mock_driver_flags & f) != 0; }
static unsigned int cpufreq_policy_transition_delay_us(struct cpufreq_policy *p) {
	return p->transition_delay_us;
}
static unsigned int cpufreq_driver_resolve_freq(struct cpufreq_policy *p, unsigned int raw) {
	static const unsigned int opps[] = { 416000, 688128, 832000, 1000000, 1200000 };
	unsigned int clamped = raw < p->min ? p->min : (raw > p->max ? p->max : raw);
	for (size_t i = 0; i < sizeof(opps) / sizeof(opps[0]); i++) {
		if (opps[i] >= clamped && opps[i] <= p->max)
			return opps[i];
	}
	return p->max;
}
static int kstrtouint(const char *s, unsigned int base, unsigned int *res) {
	char *end = NULL;
	unsigned long v;
	if (!s || *s == '-' || *s == '\0')
		return -EINVAL;
	errno = 0;
	v = strtoul(s, &end, (int)base);
	if (errno || end == s || (*end != '\0' && *end != '\n') || v > UINT_MAX)
		return -EINVAL;
	*res = (unsigned int)v;
	return 0;
}
static ssize_t sysfs_emit(char *buf, const char *fmt, unsigned int val) {
	return (ssize_t)snprintf(buf, 64, fmt, val);
}
struct governor_attr { const char *name; };
#define __ATTR_RW(_name) { .name = #_name }
struct attribute { const char *name; };
"""

SCHEDUTIL_MAIN = r"""
static unsigned int sim_get_next_freq(struct sugov_policy *sg_policy, unsigned int raw_freq) {
	if (raw_freq == sg_policy->cached_raw_freq && !sg_policy->need_freq_update)
		return sg_policy->next_freq;
	sg_policy->cached_raw_freq = raw_freq;
	return cpufreq_driver_resolve_freq(sg_policy->policy, raw_freq);
}

static bool sim_tick(struct sugov_policy *sg_policy, u64 time_ns, unsigned int raw_freq, unsigned int *out_freq) {
	if (!sugov_should_update_freq(sg_policy, time_ns))
		return false;
	unsigned int next_f = sim_get_next_freq(sg_policy, raw_freq);
	if (!sugov_update_next_freq(sg_policy, time_ns, next_f))
		return false;
	*out_freq = next_f;
	return true;
}

int main(void) {
	struct cpufreq_policy pol = { .min = 416000, .max = 1200000, .cur = 416000, .transition_delay_us = 10000 };
	struct sugov_tunables tun = { 0 };
	struct sugov_policy sg = { 0 };
	char buf[64];
	unsigned int out_f = 0;

	INIT_LIST_HEAD(&tun.attr_set.policy_list);
	sg.policy = &pol;
	sg.tunables = &tun;
	list_add(&sg.tunables_hook, &tun.attr_set.policy_list);

	/* 1. Default init matches cpufreq_policy_transition_delay_us(policy) */
	tun.rate_limit_us = cpufreq_policy_transition_delay_us(&pol);
	tun.up_rate_limit_us = tun.rate_limit_us;
	tun.down_rate_limit_us = tun.rate_limit_us;
	sugov_update_rate_limit_us(&sg);
	assert(tun.up_rate_limit_us == 10000 && tun.down_rate_limit_us == 10000);
	assert(sg.up_rate_limit_ns == 10000000LL);
	assert(sg.down_rate_limit_ns == 10000000LL);
	assert(sg.min_rate_limit_ns == 10000000LL);
	assert(sg.freq_update_delay_ns == 10000000LL);

	/* 2. Legacy rate_limit_us updates BOTH up & down symmetrically and clamps */
	assert(rate_limit_us_store(&tun.attr_set, "5000\n", 5) == 5);
	assert(tun.rate_limit_us == 5000 && tun.up_rate_limit_us == 5000 && tun.down_rate_limit_us == 5000);
	assert(sg.up_rate_limit_ns == 5000000LL && sg.down_rate_limit_ns == 5000000LL);
	assert(rate_limit_us_store(&tun.attr_set, "99999999", 8) == 8);
	assert(tun.up_rate_limit_us == SUGOV_MAX_RATE_LIMIT_US && tun.down_rate_limit_us == SUGOV_MAX_RATE_LIMIT_US);
	assert(rate_limit_us_store(&tun.attr_set, "-1", 2) == -EINVAL);
	assert(up_rate_limit_us_store(&tun.attr_set, "bad", 3) == -EINVAL);
	assert(down_rate_limit_us_store(&tun.attr_set, "", 0) == -EINVAL);

	/* 3. Asymmetric tuning: up = 2ms (2000 us), down = 80ms (80000 us) */
	assert(up_rate_limit_us_store(&tun.attr_set, "2000", 4) == 4);
	assert(down_rate_limit_us_store(&tun.attr_set, "80000", 5) == 5);
	assert(up_rate_limit_us_show(&tun.attr_set, buf) > 0 && strcmp(buf, "2000\n") == 0);
	assert(down_rate_limit_us_show(&tun.attr_set, buf) > 0 && strcmp(buf, "80000\n") == 0);
	assert(rate_limit_us_show(&tun.attr_set, buf) > 0 && strcmp(buf, "2000\n") == 0);
	assert(sg.up_rate_limit_ns == 2000000LL);
	assert(sg.down_rate_limit_ns == 80000000LL);
	assert(sg.min_rate_limit_ns == 2000000LL);

	/* 4. Seed baseline at 416 MHz at t = 100ms, verify fast 2ms ramp-UP */
	sg.next_freq = 416000;
	sg.cached_raw_freq = 0;
	sg.last_freq_update_time = 100000000ULL;
	/* +1ms (< 2ms min_rate_limit_ns): blocked */
	assert(!sim_tick(&sg, 101000000ULL, 1200000, &out_f));
	assert(sg.next_freq == 416000);
	/* +2ms (== up_rate_limit_ns): ramps immediately to 1200 MHz */
	assert(sim_tick(&sg, 102000000ULL, 1200000, &out_f));
	assert(out_f == 1200000 && sg.next_freq == 1200000 && sg.last_freq_update_time == 102000000ULL);

	/* 5. Down-hold hysteresis: steady idle (raw_freq=0 -> 416 MHz) held for 80ms */
	assert(!sim_tick(&sg, 120000000ULL, 0, &out_f)); /* +18ms */
	assert(sg.next_freq == 1200000 && sg.cached_raw_freq == UINT_MAX);
	assert(!sim_tick(&sg, 150000000ULL, 0, &out_f)); /* +48ms */
	assert(sg.next_freq == 1200000 && sg.cached_raw_freq == UINT_MAX);
	assert(!sim_tick(&sg, 181999999ULL, 0, &out_f)); /* +79.999999ms */
	assert(sg.next_freq == 1200000 && sg.last_freq_update_time == 102000000ULL);
	/* +80ms exact: steady raw_freq=0 is NOT stuck behind stale cache -> drops to 416 MHz */
	assert(sim_tick(&sg, 182000000ULL, 0, &out_f));
	assert(out_f == 416000 && sg.next_freq == 416000 && sg.last_freq_update_time == 182000000ULL);
	/* Same freq no-op does not touch timestamp */
	assert(!sim_tick(&sg, 185000000ULL, 0, &out_f));
	assert(sg.last_freq_update_time == 182000000ULL);

	/* 6. Thermal throttle (limits_changed -> need_freq_update) bypasses BOTH min & down limits */
	assert(sim_tick(&sg, 186000000ULL, 1200000, &out_f));
	assert(out_f == 1200000 && sg.last_freq_update_time == 186000000ULL);
	pol.max = 832000;
	WRITE_ONCE(sg.limits_changed, true);
	/* Only +0.5ms elapsed (< 2ms min and < 80ms down), MUST throttle immediately! */
	assert(sim_tick(&sg, 186500000ULL, 1200000, &out_f));
	assert(out_f == 832000 && sg.next_freq == 832000 && !sg.limits_changed && !sg.need_freq_update);
	assert(sg.last_freq_update_time == 186500000ULL);

	/* 7. Inverted limits (up=50ms, down=2ms) enforce directional asymmetry cleanly */
	pol.max = 1200000;
	assert(up_rate_limit_us_store(&tun.attr_set, "50000", 5) == 5);
	assert(down_rate_limit_us_store(&tun.attr_set, "2000", 4) == 4);
	assert(sg.min_rate_limit_ns == 2000000LL);
	/* Down in 2ms succeeds */
	assert(sim_tick(&sg, 188500000ULL, 0, &out_f));
	assert(out_f == 416000);
	/* Up at +10ms (< 50ms) held; up at +50ms succeeds */
	assert(!sim_tick(&sg, 198500000ULL, 1200000, &out_f));
	assert(sg.next_freq == 416000);
	assert(sim_tick(&sg, 238500000ULL, 1200000, &out_f));
	assert(out_f == 1200000);

	return 0;
}
"""

USTEER_SYNC_PRELUDE = r"""
#include <assert.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

struct ubus_context { int dummy; };
struct blob_attr { uint32_t u32_val; uint8_t u8_val; const char *key; };
struct blob_buf { struct blob_attr head_attr; struct blob_attr *head; };
struct usteer_config {
	bool probe_steering;
	bool assoc_steering;
	int32_t min_snr;
	int32_t min_connect_snr;
	bool fttr_roam_enabled;
};
struct usteer_node { bool disabled; bool shared_ap; };
struct usteer_local_node {
	struct usteer_node node;
	uint32_t obj_id;
};

static inline bool usteer_shared_ap(struct usteer_node *node) {
	return node->shared_ap;
}

static struct usteer_config config;
static struct blob_buf b;

static int invoke_count;
static uint32_t last_notify_val = 99;
static int last_btq_answer = -1;
static uint32_t last_obj_id = 0;

static void blob_buf_init(struct blob_buf *buf, int id) {
	(void)id;
	memset(&buf->head_attr, 0, sizeof(buf->head_attr));
	buf->head = &buf->head_attr;
}
static void blobmsg_add_u32(struct blob_buf *buf, const char *name, uint32_t val) {
	buf->head_attr.key = name;
	buf->head_attr.u32_val = val;
}
static void blobmsg_add_u8(struct blob_buf *buf, const char *name, bool val) {
	buf->head_attr.key = name;
	buf->head_attr.u8_val = val ? 1 : 0;
}
static int ubus_invoke(struct ubus_context *ctx, uint32_t obj, const char *method,
		       struct blob_attr *msg, void *cb, void *priv, int timeout) {
	(void)ctx; (void)cb; (void)priv;
	assert(timeout == 1000);
	invoke_count++;
	last_obj_id = obj;
	if (!strcmp(method, "notify_response")) {
		assert(!strcmp(msg->key, "notify_response"));
		last_notify_val = msg->u32_val;
	} else if (!strcmp(method, "bss_transition_query_answer")) {
		assert(!strcmp(msg->key, "answer"));
		last_btq_answer = msg->u8_val;
	} else {
		assert(0 && "unexpected ubus method");
	}
	return 0;
}
"""

USTEER_SYNC_MAIN = r"""
int main(void) {
	struct ubus_context ctx = { 1 };
	struct usteer_local_node ln = { .node = { .disabled = false, .shared_ap = false }, .obj_id = 42 };
	struct usteer_local_node mld = { .node = { .disabled = false, .shared_ap = true }, .obj_id = 43 };

	/* 1. Default zero-probe-IPC on non-MLD AP: notify_response=0, bss_transition_query_answer=true */
	memset(&config, 0, sizeof(config));
	usteer_local_node_sync_notify(&ctx, &ln);
	assert(invoke_count == 2 && last_obj_id == 42);
	assert(last_notify_val == 0 && last_btq_answer == 1);

	/* 2. probe_steering enabled on non-MLD -> notify_response=1, btq_answer=false */
	config.probe_steering = true;
	usteer_local_node_sync_notify(&ctx, &ln);
	assert(last_notify_val == 1 && last_btq_answer == 0);
	config.probe_steering = false;

	/* 3. assoc_steering enabled on non-MLD -> notify_response=1, btq_answer=false */
	config.assoc_steering = true;
	usteer_local_node_sync_notify(&ctx, &ln);
	assert(last_notify_val == 1 && last_btq_answer == 0);
	config.assoc_steering = false;

	/* 4. min_snr != 0 (either positive SNR or negative dBm) -> notify_response=1, btq_answer=false */
	config.min_snr = 15;
	usteer_local_node_sync_notify(&ctx, &ln);
	assert(last_notify_val == 1 && last_btq_answer == 0);
	config.min_snr = -75;
	usteer_local_node_sync_notify(&ctx, &ln);
	assert(last_notify_val == 1 && last_btq_answer == 0);
	config.min_snr = 0;

	/* 5. min_connect_snr alone (with probe/assoc steering off & min_snr==0) does NOT enable notify_response */
	config.min_connect_snr = 20;
	usteer_local_node_sync_notify(&ctx, &ln);
	assert(last_notify_val == 0 && last_btq_answer == 1);
	config.min_connect_snr = 0;

	/* 6. Shared MLD AP (patch 100 default): notify_response=0 AND btq_answer=false (never blackhole BTM Queries!) */
	config.probe_steering = true;
	config.min_snr = 15;
	usteer_local_node_sync_notify(&ctx, &mld);
	assert(last_obj_id == 43 && last_notify_val == 0 && last_btq_answer == 0);
	config.probe_steering = false;
	config.min_snr = 0;

	/* 7. Disabled node (ssid_list filtered) -> notify_response=0, btq_answer=false */
	config.assoc_steering = true;
	ln.node.disabled = true;
	usteer_local_node_sync_notify(&ctx, &ln);
	assert(last_notify_val == 0 && last_btq_answer == 0);

	/* 8. NULL ctx is a safe no-op */
	int prev = invoke_count;
	usteer_local_node_sync_notify(NULL, &ln);
	assert(invoke_count == prev);

	return 0;
}
"""

USTEER_SYNC_101_MAIN = r"""
int main(void) {
	struct ubus_context ctx = { 1 };
	struct usteer_local_node mld = { .node = { .disabled = false, .shared_ap = true }, .obj_id = 43 };
	struct usteer_local_node ln = { .node = { .disabled = false, .shared_ap = false }, .obj_id = 42 };

	/* 1. Shared MLD AP with fttr_roam_enabled=false -> hostapd answers BTM Query (btq_answer=false) */
	memset(&config, 0, sizeof(config));
	usteer_local_node_sync_notify(&ctx, &mld);
	assert(last_notify_val == 0 && last_btq_answer == 0);

	/* 2. Shared MLD AP with fttr_roam_enabled=true -> usteer answers BTM Query (btq_answer=true), still notify_response=0 */
	config.fttr_roam_enabled = true;
	config.probe_steering = true;
	usteer_local_node_sync_notify(&ctx, &mld);
	assert(last_notify_val == 0 && last_btq_answer == 1);

	/* 3. Disabled shared MLD AP even with fttr_roam_enabled=true -> both off */
	mld.node.disabled = true;
	usteer_local_node_sync_notify(&ctx, &mld);
	assert(last_notify_val == 0 && last_btq_answer == 0);

	/* 4. Non-MLD AP with probe_steering=true & fttr_roam_enabled=true -> notify_response=1, btq_answer=false */
	usteer_local_node_sync_notify(&ctx, &ln);
	assert(last_notify_val == 1 && last_btq_answer == 0);

	return 0;
}
"""


class SchedutilAsymmetricAndUsteerIpcTest(unittest.TestCase):
    def test_patch_103_hygiene_and_optional_tarball_replay(self):
        text = _assert_unified_patch_hygiene(self, PATCH_103)
        self.assertIn("+++ b/kernel/sched/cpufreq_schedutil.c\n", text)
        self.assertIn("+	unsigned int		up_rate_limit_us;", text)
        self.assertIn("+	unsigned int		down_rate_limit_us;", text)
        self.assertIn("+	s64			up_rate_limit_ns;", text)
        self.assertIn("+	s64			down_rate_limit_ns;", text)
        self.assertIn("+	s64			min_rate_limit_ns;", text)
        self.assertIn("+	&up_rate_limit_us.attr,", text)
        self.assertIn("+	&down_rate_limit_us.attr,", text)
        self.assertIn("+	tunables->up_rate_limit_us = tunables->rate_limit_us;", text)
        self.assertIn("+	tunables->down_rate_limit_us = tunables->rate_limit_us;", text)

        mk = ZTE_MK.read_text(encoding="utf-8")
        self.assertRegex(mk, r"(?m)^LINUX_RELEASE:=41$")

        tarball = _find_local_tarball(("linux-7.3.10.tar.xz", "linux-7.3.10.tar.gz"))
        if tarball is not None:
            with tempfile.TemporaryDirectory(prefix="linux73-replay-") as tmp:
                dst = Path(tmp) / "kernel/sched/cpufreq_schedutil.c"
                dst.parent.mkdir(parents=True, exist_ok=True)
                with tarfile.open(tarball, "r:*") as tf:
                    member = tf.getmember("linux-7.3.10/kernel/sched/cpufreq_schedutil.c")
                    with tf.extractfile(member) as fh:
                        dst.write_bytes(fh.read())
                res = subprocess.run(
                    ["patch", "--dry-run", "-p1", "-f", "-F", "0"],
                    cwd=tmp,
                    input=text,
                    capture_output=True,
                    text=True,
                    check=False,
                )
                self.assertEqual(res.returncode, 0, f"103 dry-run failed:\n{res.stdout}\n{res.stderr}")
                self.assertNotIn("fuzz", res.stdout.lower())
                self.assertNotIn("offset", res.stdout.lower())

    def test_schedutil_asymmetric_c_behavior(self):
        patch_text = PATCH_103.read_text(encoding="utf-8")
        sec = _extract_file_section(patch_text, "kernel/sched/cpufreq_schedutil.c")

        # Extract the exact patched struct / rate-limit / sysfs snippets from patch 103
        macro_block = _extract_new_lines_from_hunk(sec, "#define SUGOV_MAX_RATE_LIMIT_US")
        max_macro = next(ln for ln in macro_block.splitlines() if ln.startswith("#define SUGOV_MAX_RATE_LIMIT_US"))
        tunables_struct = macro_block[macro_block.index("struct sugov_tunables {") : macro_block.index("};") + 2]

        update_fn = _extract_new_lines_from_hunk(sec, "static void sugov_update_rate_limit_us(")
        update_fn = update_fn[update_fn.index("static void sugov_update_rate_limit_us(") :]
        update_fn = update_fn[: update_fn.index("\nstatic void sugov_update_rate_limit_us_sync")]

        should_line = next(
            ln[1:] for ln in sec.splitlines() if ln.startswith("+\treturn delta_ns >= READ_ONCE(sg_policy->min_rate_limit_ns);")
        )
        next_freq_else = _extract_new_lines_from_hunk(sec, "s64 limit_ns = next_freq > sg_policy->next_freq ?")
        next_freq_else = next_freq_else[next_freq_else.index("\t} else if (sg_policy->next_freq == next_freq) {") :]
        next_freq_else = next_freq_else[: next_freq_else.index("\n\tsg_policy->next_freq = next_freq;")]

        sysfs_hunk = _extract_new_lines_from_hunk(sec, "up_rate_limit_us_store(")
        up_down_sysfs = sysfs_hunk[sysfs_hunk.index("static ssize_t up_rate_limit_us_show(") :]
        up_down_sysfs = up_down_sysfs[: up_down_sysfs.index("static struct governor_attr rate_limit_us")]

        rate_store_body = _extract_new_lines_from_hunk(sec, "tunables->up_rate_limit_us = rate_limit_us;")
        rate_store_body = rate_store_body[rate_store_body.index("\tif (kstrtouint(") :]
        if "\treturn count;" not in rate_store_body:
            rate_store_body = rate_store_body.rstrip("\n") + "\n\n\treturn count;\n}\n"

        c_src = (
            SCHEDUTIL_PRELUDE
            + "\n"
            + max_macro
            + "\n"
            + tunables_struct
            + """
struct sugov_policy {
	struct cpufreq_policy *policy;
	struct sugov_tunables *tunables;
	struct list_head tunables_hook;
	u64 last_freq_update_time;
	s64 freq_update_delay_ns;
	s64 up_rate_limit_ns;
	s64 down_rate_limit_ns;
	s64 min_rate_limit_ns;
	unsigned int next_freq;
	unsigned int cached_raw_freq;
	bool limits_changed;
	bool need_freq_update;
};

static inline struct sugov_tunables *to_sugov_tunables(struct gov_attr_set *attr_set)
{
	return container_of(attr_set, struct sugov_tunables, attr_set);
}
"""
            + "\n"
            + update_fn
            + """
static bool sugov_should_update_freq(struct sugov_policy *sg_policy, u64 time)
{
	s64 delta_ns;

	if (!cpufreq_this_cpu_can_update(sg_policy->policy))
		return false;
	if (unlikely(READ_ONCE(sg_policy->limits_changed))) {
		WRITE_ONCE(sg_policy->limits_changed, false);
		sg_policy->need_freq_update = true;
		smp_mb();
		return true;
	} else if (sg_policy->need_freq_update) {
		return true;
	}

	delta_ns = time - sg_policy->last_freq_update_time;
"""
            + should_line
            + """
}

static bool sugov_update_next_freq(struct sugov_policy *sg_policy, u64 time, unsigned int next_freq)
{
	if (sg_policy->need_freq_update) {
		sg_policy->need_freq_update = false;
		if (sg_policy->next_freq == next_freq &&
		    !cpufreq_driver_test_flags(CPUFREQ_NEED_UPDATE_LIMITS))
			return false;
"""
            + next_freq_else
            + """

	sg_policy->next_freq = next_freq;
	sg_policy->last_freq_update_time = time;
	return true;
}

static ssize_t rate_limit_us_show(struct gov_attr_set *attr_set, char *buf)
{
	struct sugov_tunables *tunables = to_sugov_tunables(attr_set);
	return sysfs_emit(buf, "%u\\n", tunables->rate_limit_us);
}

static ssize_t rate_limit_us_store(struct gov_attr_set *attr_set, const char *buf, size_t count)
{
	struct sugov_tunables *tunables = to_sugov_tunables(attr_set);
	struct sugov_policy *sg_policy;
	unsigned int rate_limit_us;
"""
            + rate_store_body
            + "\n"
            + up_down_sysfs
            + "\n"
            + SCHEDUTIL_MAIN
        )
        _run_c(c_src)

    def test_usteer_patches_hygiene_defaults_and_optional_replay(self):
        p100 = _assert_unified_patch_hygiene(self, USTEER_100, check_trailing_ws=False)
        p101 = _assert_unified_patch_hygiene(self, USTEER_101, check_trailing_ws=False)

        # Ensure our newly touched sections in 100-mld-steering.patch have 0 trailing whitespace
        for rel in ("main.c", "local_node.c"):
            sec = _extract_file_section(p100, rel)
            for ln in sec.splitlines():
                if ln.startswith("+"):
                    self.assertFalse(ln.endswith(" ") or ln.endswith("\t"), f"100 {rel}: trailing ws: {ln!r}")

        mk = USTEER_MK.read_text(encoding="utf-8")
        self.assertRegex(mk, r"(?m)^PKG_RELEASE:=8$")

        main_sec = _extract_file_section(p100, "main.c")
        self.assertIn("-\tconfig.remote_update_interval = 1000;", main_sec)
        self.assertIn("+\tconfig.remote_update_interval = 3000;", main_sec)
        self.assertIn(" \tconfig.remote_node_timeout = 10;", main_sec)

        ln_sec = _extract_file_section(p100, "local_node.c")
        self.assertIn('-\tblobmsg_add_u32(&b, "notify_response", 1);', ln_sec)
        self.assertIn("+\treturn config.probe_steering || config.assoc_steering ||", ln_sec)
        self.assertIn("+\t       config.min_snr != 0;", ln_sec)
        self.assertIn("+\tbool shared_ap = usteer_shared_ap(&ln->node);", ln_sec)
        self.assertIn("+\tbool want_notify = enabled && !shared_ap && usteer_want_notify_response();", ln_sec)
        self.assertIn("+\tbool answer_btq = enabled && !want_notify && !shared_ap;", ln_sec)
        self.assertIn('+\tblobmsg_add_u32(&b, "notify_response", want_notify ? 1 : 0);', ln_sec)
        self.assertIn('+\tblobmsg_add_u8(&b, "answer", answer_btq);', ln_sec)
        self.assertIn('+\tubus_invoke(ctx, ln->obj_id, "bss_transition_query_answer", b.head, NULL, NULL, 1000);', ln_sec)
        self.assertIn("+\tusteer_local_node_sync_notify(ctx, ln);", ln_sec)
        self.assertIn("+\t\tusteer_local_node_sync_notify(ubus_ctx, ln);", ln_sec)

        ln101_sec = _extract_file_section(p101, "local_node.c")
        self.assertIn("-\tbool answer_btq = enabled && !want_notify && !shared_ap;", ln101_sec)
        self.assertIn("+\tbool answer_btq = enabled && !want_notify && (!shared_ap || config.fttr_roam_enabled);", ln101_sec)

        tarball = _find_local_tarball(("usteer-2025.10.04*.tar.*", "usteer-*.tar.*"))
        if tarball is not None:
            with tempfile.TemporaryDirectory(prefix="usteer-replay-") as tmp:
                with tarfile.open(tarball, "r:*") as tf:
                    tf.extractall(tmp)
                src_dirs = [p for p in Path(tmp).iterdir() if p.is_dir()]
                self.assertEqual(len(src_dirs), 1)
                src_root = src_dirs[0]
                for label, ptext in (("100", p100), ("101", p101)):
                    res = subprocess.run(
                        ["patch", "-p1", "-f", "-F", "0"],
                        cwd=src_root,
                        input=ptext,
                        capture_output=True,
                        text=True,
                        check=False,
                    )
                    self.assertEqual(res.returncode, 0, f"usteer {label} failed:\n{res.stdout}\n{res.stderr}")
                    self.assertNotIn("fuzz", res.stdout.lower())
                    self.assertNotIn("offset", res.stdout.lower())

    def test_usteer_conditional_notify_c_behavior(self):
        p100 = USTEER_100.read_text(encoding="utf-8")
        ln_sec = _extract_file_section(p100, "local_node.c")
        hunk = _extract_new_lines_from_hunk(ln_sec, "usteer_want_notify_response(")
        helpers = hunk[hunk.index("static bool\nusteer_want_notify_response(") :]
        helpers = helpers[: helpers.index("\nstatic void node_list_cb(")]
        _run_c(USTEER_SYNC_PRELUDE + "\n" + helpers + "\n" + USTEER_SYNC_MAIN)

        # Also validate post-101 behavior where fttr_roam_enabled opts shared MLD APs into BTM answers
        p101 = USTEER_101.read_text(encoding="utf-8")
        ln101_sec = _extract_file_section(p101, "local_node.c")
        old_line = "\tbool answer_btq = enabled && !want_notify && !shared_ap;"
        new_line = "\tbool answer_btq = enabled && !want_notify && (!shared_ap || config.fttr_roam_enabled);"
        self.assertIn("-" + old_line, ln101_sec)
        self.assertIn("+" + new_line, ln101_sec)
        helpers_101 = helpers.replace(old_line, new_line, 1)
        _run_c(USTEER_SYNC_PRELUDE + "\n" + helpers_101 + "\n" + USTEER_SYNC_101_MAIN)


if __name__ == "__main__":
    unittest.main()
