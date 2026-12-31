# SPDX-License-Identifier: GPL-2.0-only
"""Compare the actual old and new mac80211 STA aqm callbacks on short reads."""
from pathlib import Path
import re
import subprocess
import tempfile
import unittest


PATCH_DIR = Path(__file__).resolve().parents[2] / "package/kernel/mac80211/patches/subsys"
if __package__:
    from .mt76_source import kcore_link_args
else:
    from mt76_source import kcore_link_args
SNAPSHOTS = list(PATCH_DIR.glob("382-*.patch"))
if SNAPSHOTS:
    PATCH, = SNAPSHOTS
    STA, PHY = PATCH.read_text().split("+++ b/net/mac80211/debugfs.c\n")
else:
    DRIVER = (PATCH_DIR.parents[2] / "mt76/woe/zte_woe.c").read_text()
    REPORT = DRIVER[DRIVER.rindex("if (ctx->kcore)", 0, DRIVER.index('"ps_gate:')):
                    DRIVER.index("return n;", DRIVER.index('"ps_gate:'))]



def image(hunk, sign):
    return "\n".join(line[1:] for line in hunk.splitlines()
                     if line.startswith((" ", sign)))


def callbacks():
    old = image(STA, "-").split("STA_OPS(aqm);")[0]
    old = old[old.index("#define AQM_TXQ_ENTRY_LEN"):]
    new = image(STA, "+").split("static ssize_t sta_airtime_read")[0]
    new = new[new.index("#define AQM_TXQ_ENTRY_LEN"):]
    return old.replace("sta_aqm_read(", "legacy_read(") + "\n#undef AQM_TXQ_ENTRY_LEN\n" + new


STUBS = r"""
#include <assert.h>
#include <errno.h>
#include <limits.h>
#include <stdarg.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/types.h>
#define loff_t int64_t
typedef uint8_t u8;
typedef uint32_t u32;
#define __user
#define GFP_KERNEL 0
#define IEEE80211_NUM_TIDS 16
#define ARRAY_SIZE(a) (sizeof(a) / sizeof((a)[0]))
#define test_bit(bit, addr) ((*(addr)) & (1UL << (bit)))
#define READ_ONCE(value) (assert(held), (value))
enum { IEEE80211_TXQ_STOP, IEEE80211_TXQ_AMPDU, IEEE80211_TXQ_NO_AMSDU,
       IEEE80211_TXQ_DIRTY };
struct inode { void *i_private; };
struct file { void *private_data; };
struct file_operations {
    int (*open)(struct inode *, struct file *);
    ssize_t (*read)(struct file *, char *, size_t, loff_t *);
    int (*release)(struct inode *, struct file *);
    int llseek;
};
enum { generic_file_llseek = 1 };
struct ieee80211_txq { u8 tid, ac; };
struct txq_info {
    struct { u32 backlog_bytes, backlog_packets, flows, overlimit, collisions,
                 tx_bytes, tx_packets; } tin;
    struct { u32 drop_count, ecn_mark; } cstats;
    unsigned long flags;
    struct ieee80211_txq txq;
};
struct ieee80211_local { struct { int lock; } fq; };
struct sta_info {
    struct ieee80211_local *local;
    struct { struct ieee80211_txq *txq[IEEE80211_NUM_TIDS + 1]; } sta;
};
static unsigned locks, held, formats, locked_formats, allocs, frees, fail;
#define spin_lock_bh(lockptr) do { assert(!held && !*(lockptr)); held=1; locks++; } while (0)
#define spin_unlock_bh(lockptr) do { assert(held && !*(lockptr)); held=0; } while (0)
#define to_txq_info(q) (assert(held), (struct txq_info *)((char *)(q) - offsetof(struct txq_info, txq)))
static void *kzalloc(size_t size, int flags)
{
    assert(!held && !flags && size <= 4096);
    if (fail) return NULL;
    allocs++;
    return calloc(1, size);
}
static void kfree(void *p)
{
    assert(!held && p);
    frees++;
    free(p);
}
static int __attribute__((format(printf, 3, 4)))
scnprintf(char *buf, size_t size, const char *format, ...)
{
    va_list args;
    formats++;
    locked_formats += held;
    va_start(args, format);
    int n = vsnprintf(buf, size, format, args);
    va_end(args);
    assert(n >= 0 && (size_t)n < size);
    return n;
}
static ssize_t simple_read_from_buffer(char *dst, size_t n, loff_t *pos,
                                       const void *src, size_t len)
{
    assert(!held);
    if (*pos < 0) return -EINVAL;
    if ((size_t)*pos >= len || !n) return 0;
    if (n > len - *pos) n = len - *pos;
    memcpy(dst, (const char *)src + *pos, n);
    *pos += n;
    return n;
}
"""

CHECK = r"""
int main(void)
{
    struct ieee80211_local local = {0};
    struct sta_info sta = {.local=&local};
    struct txq_info q[17] = {0};
    struct inode inode = {.i_private=&sta};
    struct file legacy = {.private_data=&sta}, first = {0}, second = {0};
    const struct file_operations *ops = &sta_aqm_ops;
    char expected[4096] = {0}, bytes[4096] = {0};
    loff_t off = 0;
    for (unsigned i = 0; i < 17; i++) {
        q[i].txq = (struct ieee80211_txq){i, i % 4};
        q[i].tin = (__typeof__(q[i].tin)){11+i, 22, 33, 66, 77, 88, 99};
        q[i].cstats.drop_count = 44;
        q[i].cstats.ecn_mark = 55;
        q[i].flags = i;
        sta.sta.txq[i] = &q[i].txq;
    }
    while (legacy_read(&legacy, expected + off, 1, &off) == 1) {}
    size_t len = strlen(expected);
    assert(len > 500 && locks == len + 1 && allocs == locks && frees == locks);
    assert(locked_formats == locks * 18);
    locks = allocs = frees = formats = locked_formats = 0;
    fail = 1;
    assert(ops->open(&inode, &first) == -ENOMEM);
    assert(!first.private_data && !locks && !allocs);
    fail = 0;
    assert(ops->llseek == generic_file_llseek);
    assert(!ops->open(&inode, &first) && locks == 1 && formats == 18);
    off = 0;
    assert(!ops->read(&first, bytes, 0, &off) && !off);
    while ((size_t)off < len) {
        assert(ops->read(&first, bytes + off, 1, &off) == 1);
        q[0].tin.backlog_bytes++;
        q[0].flags ^= 1;
    }
    assert(!ops->read(&first, bytes, 1, &off));
    assert(!strcmp(expected, bytes));
    assert(locks == 1 && allocs == 1 && formats == 18 && !locked_formats);

    /* A second descriptor sees the new state. Rewinding the first does not. */
    sta.sta.txq[1] = NULL;
    assert(!ops->open(&inode, &second));
    assert(locks == 2 && allocs == 2 && formats == 18 + 17);
    off = 0;
    ssize_t got = ops->read(&second, bytes, sizeof(bytes), &off);
    assert(got > 0 && (size_t)got < len);
    bytes[got] = 0;
    assert(!strstr(bytes, "\n1 1 ") && !strstr(bytes, "\n0 0 11 "));
    assert(!ops->release(&inode, &second));
    off = 0;
    assert(ops->read(&first, bytes, sizeof(bytes), &off) == (ssize_t)len);
    assert(!memcmp(expected, bytes, len) && locks == 2 && formats == 35);
    assert(!ops->release(&inode, &first));

    /* All TIDs, full-width counters, every flag. No truncation at the end. */
    for (unsigned i = 0; i < 17; i++) {
        memset(&q[i], 0xff, sizeof(q[i]));
        q[i].txq = (struct ieee80211_txq){i, i % 4};
        sta.sta.txq[i] = &q[i].txq;
    }
    assert(!ops->open(&inode, &first));
    off = 0;
    got = ops->read(&first, bytes, sizeof(bytes), &off);
    assert(got > 0 && (size_t)got < sizeof(bytes) && bytes[got-1] == '\n');
    bytes[got] = 0;
    assert(strstr(bytes, "\n16 0 4294967295 4294967295 "));
    assert(strstr(strstr(bytes, "\n16 0 "), "(STOP AMPDU NO-AMSDU DIRTY)\n"));
    /* debugfs can invoke release after removing the station. */
    inode.i_private = NULL;
    memset(&sta, 0, sizeof(sta));
    assert(!ops->release(&inode, &first));
    assert(allocs == frees && locks == 3 && !held && !locked_formats);
    return 0;
}
"""


# The private AQM callbacks are gone. Exercise the bounded, read-only
# counter snapshot that is actually exported by zte_woe.c (with ferro-wifi-kcore ABI).
NATIVE = r"""
#include <assert.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdarg.h>
#include <stdio.h>
#include <string.h>
#include "ferro_wifi_kcore.h"
typedef uint8_t u8;
typedef uint16_t u16;
typedef uint32_t u32;
typedef uint64_t u64;
typedef int64_t ktime_t;
typedef int spinlock_t;
struct work_struct { int queued; };
struct hrtimer { int armed; };
struct workqueue_struct { int unused; };
struct mutex { int busy; };
#define ETH_ALEN 6
#define MT7996_ZTE_WOE_WTBL_MAX FWK_WTBL_MAX
#define MT7996_PS_BASE FWK_PS_VPORT_BASE
#define DECLARE_BITMAP(name,n) bool name[n]
#define READ_ONCE(v) (*(volatile __typeof__(v) *)&(v))
#define atomic_read(p) (*(p))
#define ARRAY_SIZE(a) (sizeof(a)/sizeof((a)[0]))
#define spin_lock_irqsave(l, f) do { assert(!*(l)); *(l) = 1; (f) = 1; } while (0)
#define spin_unlock_irqrestore(l, f) do { assert(*(l) && (f)); *(l) = 0; } while (0)
struct mt7996_dev { struct { int ps_hold_on, ps_hold_wake, ps_hold_timeout; } mt76; };
struct ferro_wifi_ctx {
    struct fwk_ps_global_snap global;
    struct fwk_peer_debug_snap peers[FWK_MAX_PEERS];
};
u32 ferro_wifi_kcore_abi_version(void) { return FWK_KCORE_ABI_VERSION; }
bool ferro_wifi_ps_global_snapshot(const struct ferro_wifi_ctx *ctx,
                                   struct fwk_ps_global_snap *out) {
    *out = ctx->global;
    return true;
}
bool ferro_wifi_ps_peer_snapshot(const struct ferro_wifi_ctx *ctx,
                                 u8 port, struct fwk_peer_debug_snap *out) {
    if (port < FWK_PS_VPORT_BASE || port >= FWK_PS_VPORT_END)
        return false;
    *out = ctx->peers[port - FWK_PS_VPORT_BASE];
    return true;
}
@TYPES@
struct mt7996_zte_woe_ctx { struct ferro_wifi_ctx *kcore; struct mt7996_woe_ps ps; };
static int scnprintf(char *dst, size_t size, const char *fmt, ...) {
    va_list ap;
    va_start(ap, fmt);
    int n = vsnprintf(dst, size, fmt, ap);
    va_end(ap);
    assert(n >= 0 && size > 0);
    return (size_t)n < size ? n : (int)(size-1);
}
static unsigned report(struct mt7996_zte_woe_ctx *ctx, char *buf, unsigned PAGE_SIZE) {
    struct fwk_ps_global_snap gsnap = {0};
    unsigned n = 0, i;
    @REPORT@
    return n;
}
int main(void) {
    struct mt7996_dev dev = { .mt76 = { .ps_hold_on = 21, .ps_hold_wake = 20, .ps_hold_timeout = 1 } };
    struct ferro_wifi_ctx kcore = { .global = { .ser_epoch = 7, .doze_active = 1 } };
    struct mt7996_zte_woe_ctx ctx = {
        .kcore = &kcore,
        .ps = {
            .dev = &dev,
            .mcu=2,.updates=3,.stale=4,.errors=5,.capped=6,.clears=7,.deferred=8,
            .peak=9,.forced=10,.expired=11,.queue_us=12,.apply_us=13,.nodev=14,.reaped=15,
            .doze_enter=16,.doze_wake=17,.doze_expire=18,
            .doze_fuse_pending=19,.doze_fuse_r16=20,.doze_pending_peak=1234
        }
    };
    char bytes[8193], expected[512];
    unsigned n = report(&ctx, bytes, 8192);
    assert(n == strlen(bytes));
    snprintf(expected, sizeof(expected),
        "ps_gate: mcu=2 updates=3 stale=4 errors=5 kcore_abi=%u ser_epoch=7\n"
        "ps_drain: capped=6 clears=7 deferred=8 peak=9 forced=10 expired=11\n"
        "ps_timing: queue_max_us=12 apply_max_us=13 nodev=14 reaped=15\n"
        "ps_hold: on=21 wake=20 timeout=1\n"
        "tcf_doze: active=1 enter=16 wake=17 expire=18 fuse_pending=19 fuse_r16=20 pending_peak=1234\n"
        "ps_tcf: enabled=0\n", FWK_KCORE_ABI_VERSION);
    assert(!strcmp(bytes, expected));
    ctx.ps.tcf = true;
    kcore.peers[0] = (struct fwk_peer_debug_snap){
        .bound=1, .wcid=9, .tcf_cookie=UINT32_MAX, .mode_applied=3, .wanted_asleep=0,
        .ps_changes=14, .eram_writes=15, .tcf_doze_entries=16, .tcf_5g_hold_entries=1,
        .grace_cancels=2, .r16_backoff_level=3, .r16_recoveries=4,
        .rx_pm_stale_ignored=5, .rx_pm_ttl_expired=6, .cross_band_spill_prevented=7,
        .drain_last_us=88
    };
    kcore.peers[1].wcid=2;
    kcore.peers[30]=kcore.peers[0];
    n = report(&ctx, bytes, 8192);
    assert(n == strlen(bytes) && strstr(bytes, "ps_tcf: enabled=1\n"));
    assert(strstr(bytes, "tcf_peer: port=16 wcid=9 cookie=4294967295 mode=3 wanted=0 ps_chg=14 eram=15 doze=16 hold5g=1 grace_c=2 r16_lvl=3 r16_recov=4 rx_stale=5 rx_ttl=6 spill_prev=7 drain_us=88\n"));
    assert(strstr(bytes, "tcf_peer: port=46 wcid=9") && !strstr(bytes, "port=17"));
    for (unsigned size=1; size<=n+1; size++) {
        char shortbuf[8193];
        memset(shortbuf, 0x5a, sizeof(shortbuf));
        assert(report(&ctx, shortbuf, size) == size-1);
        assert(shortbuf[size-1] == 0 && shortbuf[size] == 0x5a);
        assert(!memcmp(bytes, shortbuf, size-1));
    }
    return 0;
}
"""


class Diagnostics(unittest.TestCase):
    def test_snapshot_and_short_reads(self):
        cflags = []
        if SNAPSHOTS:
            program = "\n".join((STUBS, callbacks(), CHECK))
        else:
            types = DRIVER[DRIVER.index("struct mt7996_woe_ps_peer_glue {"):DRIVER.index("struct mt7996_zte_woe_ctx {")]
            program = NATIVE.replace("@TYPES@", types).replace("@REPORT@", REPORT)
            cflags, _ = kcore_link_args("ferro-wifi-kcore")
        with tempfile.TemporaryDirectory() as tmp:
            exe = Path(tmp) / "aqm"
            subprocess.run(["cc", "-std=gnu11", "-O2", "-Wall", "-Werror",
                            "-Wno-sign-compare", *cflags, "-x", "c", "-", "-o", exe],
                           input=program,
                           text=True, check=True)
            subprocess.run([exe], timeout=5, check=True)

    def test_phy_counter_order(self):
        if not SNAPSHOTS:
            self.assertEqual(re.findall(r"READ_ONCE\(ctx->ps\.(\w+)\)", REPORT), [
                "mcu", "updates", "stale", "errors", "capped", "clears", "deferred",
                "peak", "forced", "expired", "queue_us", "apply_us", "nodev", "reaped",
                "doze_enter", "doze_wake", "doze_expire",
                "doze_fuse_pending", "doze_fuse_r16", "doze_pending_peak",
            ])
            self.assertIn("ferro_wifi_kcore_abi_version()", REPORT)
            self.assertIn("gsnap.ser_epoch", REPORT)
            self.assertIn("gsnap.doze_active", REPORT)
            self.assertEqual(re.findall(r"\bp\.(\w+)", REPORT), [
                "bound", "wcid", "tcf_cookie", "mode_applied", "wanted_asleep",
                "ps_changes", "eram_writes", "tcf_doze_entries", "tcf_5g_hold_entries",
                "grace_cancels", "r16_backoff_level", "r16_recoveries",
                "rx_pm_stale_ignored", "rx_pm_ttl_expired",
                "cross_band_spill_prevented", "drain_last_us",
            ])
            return
        self.assertEqual(re.findall(r"fq->(\w+),", image(PHY, "+")),
                         ["flows_cnt", "backlog", "overlimit", "overmemory",
                          "collisions", "memory_usage", "memory_limit"])


if __name__ == "__main__":
    unittest.main()
