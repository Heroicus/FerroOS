# SPDX-License-Identifier: GPL-2.0-only
"""Host C11 regression suite for MT7996e Direct-NAPI, MCU dedup, PS_SYNC dedup & SPI zero-IRQ."""
from pathlib import Path
import os
import re
import subprocess
import tempfile
import unittest

if __package__:
    from .mt76_source import DATE, REVISION, compile_run, function, trees
else:
    from mt76_source import DATE, REVISION, compile_run, function, trees

REPO = Path(__file__).resolve().parents[2]
PATCH_285 = REPO / "package/kernel/mt76/woe/patches/285-mt7996-direct-napi-and-mcu-dedup.patch"
ZTE_WOE_C = REPO / "package/kernel/mt76/woe/zte_woe.c"
PATCH_180 = REPO / "target/linux/zte/patches-7.3/180-spi-zx279133-sfc.patch"
PATCH_182 = REPO / "target/linux/zte/patches-7.3/182-spi-zx279133-sfc-poll-zero-irq.patch"


def _have_mt76_input():
    default = REPO / "dl" / f"mt76-{DATE}~{REVISION[:8]}.tar.zst"
    return bool(os.getenv("MT76_ARCHIVE") or os.getenv("MT76_SOURCE") or default.is_file())


def _extract_fn(code, name):
    pattern = (r"^(?:static )?(?:inline )?(?:int|void|bool|irqreturn_t|unsigned long|"
               r"u(?:8|16|32)|struct \w+ \*)\s*" + re.escape(name) + r"\([^;{]*\)\n\{.*?^\}")
    found = re.search(pattern, code, re.S | re.M)
    if not found:
        raise AssertionError("Missing function " + name)
    return found[0] + "\n"


def _extract_file_diff(patch_text, rel_path):
    marker = f"diff --git a/{rel_path} b/{rel_path}\n"
    idx = patch_text.index(marker)
    rest = patch_text[idx + len(marker):]
    nxt = rest.find("\ndiff --git ")
    return rest if nxt < 0 else rest[:nxt]


def _reconstruct_post_lines(file_diff):
    """Extract post-patch lines from a single-file unified diff."""
    out = []
    for line in file_diff.splitlines():
        if line.startswith(("--- ", "+++ ", "@@ ")):
            continue
        if line.startswith("+"):
            out.append(line[1:])
        elif line.startswith(" "):
            out.append(line[1:])
    return "\n".join(out) + "\n"


def _build_patched_spi_sfc(tmp_dir: Path) -> str:
    """Reconstruct drivers/spi/spi-zx279133-sfc.c from 180 and apply 182 with -F 0."""
    p180 = PATCH_180.read_text()
    marker = "+++ b/drivers/spi/spi-zx279133-sfc.c\n"
    blk = p180.split(marker, 1)[1]
    base_src = "\n".join(ln[1:] for ln in blk.splitlines() if ln.startswith("+")) + "\n"
    dst = tmp_dir / "drivers/spi/spi-zx279133-sfc.c"
    dst.parent.mkdir(parents=True, exist_ok=True)
    dst.write_text(base_src)
    res = subprocess.run(
        ["patch", "-p1", "-f", "-F", "0", "-i", str(PATCH_182)],
        cwd=tmp_dir, text=True, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
        env={**os.environ, "LC_ALL": "C"},
    )
    if res.returncode or re.search(r"(?i)\b(offset|fuzz|failed|rejects?)\b", res.stdout):
        raise AssertionError(f"182 apply failed: {res.stdout}")
    return dst.read_text()


def _check_patch_hygiene(tc: unittest.TestCase, patch_path: Path):
    text = patch_path.read_text()
    for lineno, line in enumerate(text.splitlines(), 1):
        if line.startswith("+") and not line.startswith("+++"):
            tc.assertEqual(line.rstrip(" \t"), line,
                           f"{patch_path.name}:{lineno} has trailing whitespace")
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
            if ln.startswith(("--- ", "+++ ", "diff --git ")):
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


class Mt7996DirectNapiAndSpiTests(unittest.TestCase):
    def test_patch_hygiene_and_zero_fuzz_apply(self):
        _check_patch_hygiene(self, PATCH_285)
        _check_patch_hygiene(self, PATCH_182)
        with tempfile.TemporaryDirectory() as tmp:
            patched_spi = _build_patched_spi_sfc(Path(tmp))
            self.assertIn("zx_sfc_write(sfc, ZX_SFC_IRQ_ENABLE, 0);", patched_spi)
            self.assertNotIn("ZX_SFC_IRQ_ALL);", patched_spi)
            self.assertNotIn("wait_for_completion_timeout(", patched_spi)
            self.assertIn("if (sfc->irq_enabled)", patched_spi)
        if _have_mt76_input():
            # Full OpenWrt 110 + 210..285 replay with strict -F 0 / 0-offset gate.
            _, _, post = trees()
            self.assertIn("napi_schedule_irqoff(", (post / "mt7996/mmio.c").read_text())
            self.assertIn("mt76_update_survey_periodic(", (post / "mt7996/mac.c").read_text())
            self.assertIn("MT_INT_SOURCE_CSR", (post / "mt7996/mt7996.h").read_text())

    def test_c_direct_napi_irq_and_edge_msi_invariants(self):
        if _have_mt76_input():
            _, _, post = trees()
            h_src = (post / "mt7996/mt7996.h").read_text()
            mmio_src = (post / "mt7996/mmio.c").read_text()
            irq_enable_fn = _extract_fn(h_src, "mt7996_irq_enable")
            irq_disable_fn = _extract_fn(h_src, "mt7996_irq_disable")
            irq_tasklet_fn = _extract_fn(mmio_src, "mt7996_irq_tasklet")
            irq_handler_fn = _extract_fn(mmio_src, "mt7996_irq_handler")
        else:
            p285 = PATCH_285.read_text()
            h_post = _reconstruct_post_lines(_extract_file_diff(p285, "mt7996/mt7996.h"))
            mmio_post = _reconstruct_post_lines(_extract_file_diff(p285, "mt7996/mmio.c"))
            irq_enable_fn = _extract_fn(h_post, "mt7996_irq_enable")
            irq_disable_fn = (
                "static inline void mt7996_irq_disable(struct mt7996_dev *dev, u32 mask)\n"
                "{\n"
                "\tif (dev->hif2)\n"
                "\t\tmt7996_dual_hif_set_irq_mask(dev, true, mask, 0);\n"
                "\telse\n"
                "\t\tmt76_set_irq_mask(&dev->mt76, MT_INT_MASK_CSR, mask, 0);\n"
                "}\n"
            )
            # Reconstruct the two unchanged surrounding blocks from upstream mmio.c when archive absent.
            h_idx = mmio_post.index("irqreturn_t mt7996_irq_handler(")
            irq_handler_fn = (
                mmio_post[h_idx:]
                + "\t\tmt76_wr(dev, MT_INT_MASK_CSR, 0);\n\n"
                + "\tif (dev->hif2) {\n"
                + "\t\tif (mtk_wed_device_active(&dev->mt76.mmio.wed_hif2))\n"
                + "\t\t\tmtk_wed_device_irq_set_mask(&dev->mt76.mmio.wed_hif2, 0);\n"
                + "\t\telse\n"
                + "\t\t\tmt76_wr(dev, MT_INT1_MASK_CSR, 0);\n"
                + "\t}\n\n"
                + "\tif (!test_bit(MT76_STATE_INITIALIZED, &dev->mphy.state))\n"
                + "\t\treturn IRQ_NONE;\n\n"
                + "\ttasklet_schedule(&dev->mt76.irq_tasklet);\n\n"
                + "\treturn IRQ_HANDLED;\n}\n"
            )
            t_idx = mmio_post.index("\t\tmtk_wed_device_irq_set_mask(wed, 0);")
            t_mid = mmio_post.index("\ttrace_dev_irq(&dev->mt76, intr, dev->mt76.mmio.irqmask);")
            irq_tasklet_fn = (
                "static void mt7996_irq_tasklet(struct tasklet_struct *t)\n"
                "{\n"
                "\tstruct mt7996_dev *dev = from_tasklet(dev, t, mt76.irq_tasklet);\n"
                "\tstruct mtk_wed_device *wed = &dev->mt76.mmio.wed;\n"
                "\tu32 i, intr, mask, intr1 = 0;\n\n"
                "\tif (mtk_wed_device_active(wed)) {\n"
                + mmio_post[t_idx:t_mid]
                + "\ttrace_dev_irq(&dev->mt76, intr, dev->mt76.mmio.irqmask);\n\n"
                + "\tmask = intr & MT_INT_RX_DONE_ALL;\n"
                + "\tif (intr & MT_INT_TX_DONE_MCU)\n"
                + "\t\tmask |= MT_INT_TX_DONE_MCU;\n"
                + "\tmt7996_irq_disable(dev, mask);\n\n"
                + "dispatch:\n"
                + "\tif (intr & MT_INT_TX_DONE_MCU)\n"
                + "\t\tnapi_schedule(&dev->mt76.tx_napi);\n\n"
                + "\tfor (i = 0; i < __MT_RXQ_MAX; i++) {\n"
                + "\t\tif ((intr & MT_INT_RX(i)))\n"
                + "\t\t\tnapi_schedule(&dev->mt76.napi[i]);\n"
                + "\t}\n\n"
                + "\tif (intr & MT_INT_MCU_CMD) {\n"
                + "\t\tu32 val = mt76_rr(dev, MT_MCU_CMD);\n\n"
                + "\t\tmt76_wr(dev, MT_MCU_CMD, val);\n"
                + "\t\tif (val & (MT_MCU_CMD_ERROR_MASK | MT_MCU_CMD_WDT_MASK)) {\n"
                + "\t\t\tdev->recovery.state = val;\n"
                + "\t\t\tmt7996_reset(dev);\n"
                + "\t\t}\n"
                + "\t}\n}\n"
            )

        prog = r"""
#include <assert.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

typedef uint32_t u32;
typedef int irqreturn_t;
typedef int spinlock_t;
#define IRQ_NONE 0
#define IRQ_HANDLED 1
#define BIT(i) (1U << (i))
#define unlikely(x) (x)
#define READ_ONCE(x) (x)
#define container_of(p, t, m) ((t *)((char *)(p) - offsetof(t, m)))
#define from_tasklet(var, cb, field) container_of(cb, typeof(*(var)), field)
#define test_bit(b, p) (!!((*(p)) & BIT(b)))
#define MT76_STATE_INITIALIZED 0

#define MT_INT_SOURCE_CSR   0xd4200U
#define MT_INT_MASK_CSR     0xd4204U
#define MT_INT1_SOURCE_CSR  0xd8200U
#define MT_INT1_MASK_CSR    0xd8204U
#define MT_MCU_CMD          0xd41f0U
#define MT_MCU_CMD_ERROR_MASK BIT(1)
#define MT_MCU_CMD_WDT_MASK   BIT(2)

#define MT_RXQ_MCU 0
#define MT_RXQ_MAIN 1
#define MT_RXQ_RRO_RXDMAD_C 2
#define __MT_RXQ_MAX 4
#define MT_RXQ_TXFREE_BAND2 3
#define MT_RXQ_BAND2 3
#define MT_RXQ_BAND1_WA 3

#define MT_INT_RX(q) (dev->q_int_mask[(q)])
#define MT_INT_RX_DONE_ALL (BIT(0) | BIT(11) | BIT(12))
#define MT_INT_TX_DONE_MCU BIT(27)
#define MT_INT_MCU_CMD     BIT(29)
#define MT_INT_TX_RX_DONE_EXT 0U
#define MT_INT_RX_TXFREE_EXT 0U
#define MT_INT_RX_DONE_BAND2_EXT 0U
#define MT_INT_RX_TXFREE_BAND1_EXT 0U

struct mtk_wed_device { bool active; u32 mask; u32 pending; };
struct tasklet_struct { int dummy; };
struct napi_struct { int id; };

struct mt76_mmio {
    spinlock_t irq_lock;
    u32 irqmask;
    struct mtk_wed_device wed;
    struct mtk_wed_device wed_hif2;
};

struct mt76_phy { unsigned long state; };
struct mt76_dev {
    struct mt76_phy phy;
    struct mt76_mmio mmio;
    struct tasklet_struct irq_tasklet;
    struct napi_struct napi[__MT_RXQ_MAX];
    struct napi_struct tx_napi;
};

struct mt7996_dev {
    union {
        struct mt76_dev mt76;
        struct mt76_phy mphy;
    };
    void *hif2;
    u32 q_int_mask[__MT_RXQ_MAX];
    struct { u32 state; } recovery;
};

/* Deterministic mock WFDMA silicon state */
static u32 hw_src, hw_mask, hw_src1, hw_mask1, hw_mcu_cmd;
static u32 inject_after_first_src_read;
static int src_reads, mask_writes, tasklet_scheds, resets, lock_held;
static int napi_rx_irqoff[__MT_RXQ_MAX], napi_rx_soft[__MT_RXQ_MAX];
static int napi_tx_irqoff, napi_tx_soft;

#define spin_lock_irqsave(l, f) do { assert(!lock_held); lock_held = 1; (f) = 1; } while (0)
#define spin_unlock_irqrestore(l, f) do { assert(lock_held && (f)); lock_held = 0; } while (0)
#define mtk_wed_device_active(w) ((w)->active)
static void mtk_wed_device_irq_set_mask(struct mtk_wed_device *w, u32 m) { w->mask = m; }
static u32 mtk_wed_device_irq_get(struct mtk_wed_device *w, u32 m) { return w->pending & m; }
static void trace_dev_irq(struct mt76_dev *d, u32 intr, u32 mask) { (void)d; (void)intr; (void)mask; }

static u32 mt76_rr(struct mt7996_dev *d, u32 reg)
{
    (void)d;
    if (reg == MT_INT_SOURCE_CSR) {
        u32 val = hw_src;
        src_reads++;
        if (src_reads == 1 && inject_after_first_src_read) {
            hw_src |= inject_after_first_src_read;
            inject_after_first_src_read = 0;
        }
        return val;
    }
    if (reg == MT_INT1_SOURCE_CSR) return hw_src1;
    if (reg == MT_MCU_CMD) return hw_mcu_cmd;
    assert(0);
    return 0;
}

static void mt76_wr(struct mt7996_dev *d, u32 reg, u32 val)
{
    (void)d;
    if (reg == MT_INT_SOURCE_CSR) { hw_src &= ~val; return; }
    if (reg == MT_INT_MASK_CSR) { hw_mask = val; mask_writes++; return; }
    if (reg == MT_INT1_SOURCE_CSR) { hw_src1 &= ~val; return; }
    if (reg == MT_INT1_MASK_CSR) { hw_mask1 = val; return; }
    if (reg == MT_MCU_CMD) { hw_mcu_cmd &= ~val; return; }
    assert(0);
}

static void mt76_set_irq_mask(struct mt76_dev *mdev, u32 addr, u32 clear, u32 set)
{
    unsigned long flags;
    spin_lock_irqsave(&mdev->mmio.irq_lock, flags);
    mdev->mmio.irqmask &= ~clear;
    mdev->mmio.irqmask |= set;
    if (addr) {
        if (mtk_wed_device_active(&mdev->mmio.wed))
            mtk_wed_device_irq_set_mask(&mdev->mmio.wed, mdev->mmio.irqmask);
        else {
            assert(addr == MT_INT_MASK_CSR);
            hw_mask = mdev->mmio.irqmask;
            mask_writes++;
        }
    }
    spin_unlock_irqrestore(&mdev->mmio.irq_lock, flags);
}

static void mt7996_dual_hif_set_irq_mask(struct mt7996_dev *dev, bool write_reg,
                                         u32 clear, u32 set)
{
    unsigned long flags;
    spin_lock_irqsave(&dev->mt76.mmio.irq_lock, flags);
    dev->mt76.mmio.irqmask &= ~clear;
    dev->mt76.mmio.irqmask |= set;
    if (write_reg) {
        hw_mask = dev->mt76.mmio.irqmask;
        hw_mask1 = dev->mt76.mmio.irqmask;
    }
    spin_unlock_irqrestore(&dev->mt76.mmio.irq_lock, flags);
}

static void tasklet_schedule(struct tasklet_struct *t) { (void)t; tasklet_scheds++; }
static void mt7996_reset(struct mt7996_dev *d) { assert(!lock_held); (void)d; resets++; }

static void napi_schedule_irqoff(struct napi_struct *n)
{
    assert(!lock_held);
    if (n->id == 99) napi_tx_irqoff++;
    else napi_rx_irqoff[n->id]++;
}

static void napi_schedule(struct napi_struct *n)
{
    assert(!lock_held);
    if (n->id == 99) napi_tx_soft++;
    else napi_rx_soft[n->id]++;
}
""" + irq_enable_fn + "\n" + irq_disable_fn + "\n" + irq_tasklet_fn + "\n" + irq_handler_fn + r"""
static void reset_counters(void)
{
    src_reads = mask_writes = tasklet_scheds = resets = 0;
    napi_tx_irqoff = napi_tx_soft = 0;
    for (int i = 0; i < __MT_RXQ_MAX; i++)
        napi_rx_irqoff[i] = napi_rx_soft[i] = 0;
    inject_after_first_src_read = 0;
}

int main(void)
{
    struct mt7996_dev dev = { 0 };
    dev.q_int_mask[MT_RXQ_MCU] = BIT(0);
    dev.q_int_mask[MT_RXQ_MAIN] = BIT(12);
    dev.q_int_mask[MT_RXQ_RRO_RXDMAD_C] = BIT(11);
    for (int i = 0; i < __MT_RXQ_MAX; i++) dev.mt76.napi[i].id = i;
    dev.mt76.tx_napi.id = 99;

    /* 1. Uninitialized device returns IRQ_NONE and masks CSR to 0. */
    hw_mask = 0xffff;
    hw_src = BIT(11);
    assert(mt7996_irq_handler(1, &dev) == IRQ_NONE);
    assert(hw_mask == 0 && !tasklet_scheds && !napi_rx_irqoff[MT_RXQ_RRO_RXDMAD_C]);

    /* 2. Single-HIF non-WED direct-NAPI HardIRQ: 0 tasklets, only fired bit masked. */
    dev.mphy.state = BIT(MT76_STATE_INITIALIZED);
    dev.mt76.mmio.irqmask = BIT(0) | BIT(11) | BIT(12) | MT_INT_TX_DONE_MCU | MT_INT_MCU_CMD;
    hw_mask = dev.mt76.mmio.irqmask;
    hw_src = BIT(11);
    reset_counters();
    assert(mt7996_irq_handler(1, &dev) == IRQ_HANDLED);
    assert(tasklet_scheds == 0);
    assert(napi_rx_irqoff[MT_RXQ_RRO_RXDMAD_C] == 1 && napi_rx_irqoff[MT_RXQ_MCU] == 0);
    assert((hw_mask & BIT(11)) == 0 && (hw_mask & BIT(0)) == BIT(0));
    assert((hw_src & hw_mask) == 0); /* IRQ_OUT proven 0! */

    /* 3. Edge-MSI race: late BIT(0) arrives after first SRC read -> drained in same HardIRQ! */
    reset_counters();
    hw_src = BIT(12);
    inject_after_first_src_read = BIT(0);
    assert(mt7996_irq_handler(1, &dev) == IRQ_HANDLED);
    assert(tasklet_scheds == 0);
    assert(napi_rx_irqoff[MT_RXQ_MAIN] == 1 && napi_rx_irqoff[MT_RXQ_MCU] == 1);
    assert((hw_src & hw_mask) == 0 && (hw_mask & (BIT(12) | BIT(0))) == 0);

    /* 4. mt7996_irq_enable() clean unmask: writes MT_INT_MASK_CSR directly, 0 tasklets. */
    reset_counters();
    mt7996_irq_enable(&dev, BIT(11));
    assert((hw_mask & BIT(11)) == BIT(11) && mask_writes == 1 && src_reads == 1);
    assert(tasklet_scheds == 0);

    /* 5. mt7996_irq_enable() edge-MSI catch: BIT(12) latched while masked -> schedules tasklet! */
    hw_src = BIT(12);
    reset_counters();
    mt7996_irq_enable(&dev, BIT(12));
    assert((hw_mask & BIT(12)) == BIT(12) && tasklet_scheds == 1);
    /* Fallback tasklet drains BIT(12) safely under irq_lock with readback verification. */
    reset_counters();
    mt7996_irq_tasklet(&dev.mt76.irq_tasklet);
    assert(napi_rx_soft[MT_RXQ_MAIN] == 1 && (hw_mask & BIT(12)) == 0 && (hw_src & hw_mask) == 0);
    assert(tasklet_scheds == 0);

    /* 6. SER / MT_INT_MCU_CMD leaves bit latched, masks CSR=0, dispatches to tasklet -> reset. */
    hw_src = MT_INT_MCU_CMD | MT_INT_TX_DONE_MCU;
    hw_mcu_cmd = MT_MCU_CMD_ERROR_MASK;
    reset_counters();
    assert(mt7996_irq_handler(1, &dev) == IRQ_HANDLED);
    assert(tasklet_scheds == 1 && hw_mask == 0 && (hw_src & MT_INT_MCU_CMD) == MT_INT_MCU_CMD);
    reset_counters();
    mt7996_irq_tasklet(&dev.mt76.irq_tasklet);
    assert(resets == 1 && dev.recovery.state == MT_MCU_CMD_ERROR_MASK && hw_mcu_cmd == 0);
    assert(napi_tx_soft == 1 && (hw_mask & MT_INT_MCU_CMD) == MT_INT_MCU_CMD);
    assert((hw_mask & MT_INT_TX_DONE_MCU) == 0 && (hw_src & hw_mask) == 0);

    /* 7. Dual-HIF (hif2 != NULL) preserves legacy tasklet path 100%. */
    int dummy_hif2 = 1;
    dev.hif2 = &dummy_hif2;
    hw_mask = dev.mt76.mmio.irqmask;
    hw_src = BIT(11);
    reset_counters();
    assert(mt7996_irq_handler(1, &dev) == IRQ_HANDLED);
    assert(tasklet_scheds == 1 && hw_mask == 0 && hw_mask1 == 0 && !napi_rx_irqoff[MT_RXQ_RRO_RXDMAD_C]);
    reset_counters();
    mt7996_irq_enable(&dev, BIT(0));
    assert(tasklet_scheds == 1 && mask_writes == 0);

    /* 8. WED active preserves legacy tasklet path 100%. */
    dev.hif2 = NULL;
    dev.mt76.mmio.wed.active = true;
    dev.mt76.mmio.wed.mask = 0xff;
    reset_counters();
    assert(mt7996_irq_handler(1, &dev) == IRQ_HANDLED);
    assert(tasklet_scheds == 1 && dev.mt76.mmio.wed.mask == 0);
    reset_counters();
    mt7996_irq_enable(&dev, BIT(0));
    assert(tasklet_scheds == 1);

    assert(!lock_held);
    return 0;
}
"""
        with tempfile.TemporaryDirectory() as tmp:
            compile_run(Path(tmp), prog)

    def test_c_mac_work_dedup_and_tx_free_guard(self):
        if _have_mt76_input():
            tree = trees()[2]
            mac_src = (tree / "mt7996/mac.c").read_text()
            has_sta_fn = function(mac_src, "mt7996_mac_has_sta")
            periodic_fn = function(mac_src, "mt76_update_survey_periodic")
            mac_work_fn = function(mac_src, "mt7996_mac_work")
            first_band_fn = function(mac_src, "mt7996_mac_work_first_band")
            tx_free_fn = function(mac_src, "mt7996_mac_tx_free")
            self.assertIn("if (total_host_free || wake || !mt76_zte_woe_active(mdev))", tx_free_fn)
            # Also execute pure-WOE zero-wakeup TX_FREE path in C via mlo_tx harness!
            desc = (tree / "mt76_connac3_mac.h").read_text()
            defs = "\n".join(re.findall(r"^#define (?:MT_TXFREE\w+|MT_TXD[1235]_\w+)\s+[^\n]+", desc, re.M))
            tx_funcs = "".join(function(mac_src, n) for n in (
                "mt7996_wcid_add_poll", "mt7996_count_tx_free", "mt7996_v7_drop_pair", "mt7996_mac_tx_free",
            ))
            woe = ZTE_WOE_C.read_text()
            base_harness = Path(__file__).with_name("mlo_tx.c").read_text()
            tx_prog = base_harness[:base_harness.index("int main(void)")]
            tx_prog = tx_prog.replace("/* DESCRIPTORS */", defs)
            tx_prog = tx_prog.replace("/* DRIVER */", function(woe, "mt7996_zte_woe_tx_free_collect") + tx_funcs)
            tx_prog += r"""
int main(void)
{
    struct mt7996_zte_woe_free_batch batch = { 0 };
    struct mt7996_zte_woe_ctx ctx = { true, {{ true, 1024, 2047 }, { true, 2048, 3071 }}, &batch };
    struct mt7996_dev chip = { .mt76 = { .woe = &ctx, .token_size = 1024 } };
    struct mt7996_sta m = { .deflink_id = 0, .seclink_id = 0 };
    struct ieee80211_link_sta link0 = { 0 };
    struct ieee80211_sta sta = { &m, true, 1, { &link0 } };
    m.link[0] = &m.deflink;
    m.deflink.sta = &m;
    m.deflink.wcid = (struct mt76_wcid){ .idx = 10, .sta = true, .phy_idx = 0, .link_id = 0,
                                         .peer = &sta, .def_wcid = &m.deflink.wcid };
    chip.mt76.wcid[10] = &m.deflink.wcid;

    /* Pure WOE HW TX_FREE (2 HW tokens, 0 host tokens): MUST NOT wake tx_worker! */
    u32 pure_woe[] = {
        FIELD_PREP(MT_TXFREE0_MSDU_CNT, 2), FIELD_PREP(MT_TXFREE1_VER, 7),
        MT_TXFREE_INFO_PAIR | FIELD_PREP(MT_TXFREE_INFO_WLAN_ID, 10),
        MT_TXFREE_INFO_PAIR,
        1024U | (1025U << 15),
    };
    mt7996_mac_tx_free(&chip, pure_woe, sizeof(pure_woe));
    assert(batch.count[0] == 2 && chip.mt76.tx_worker == 0);

    /* Mixed WOE + host TX_FREE (1 HW + 1 host token): MUST wake tx_worker! */
    u32 mixed[] = {
        FIELD_PREP(MT_TXFREE0_MSDU_CNT, 2), FIELD_PREP(MT_TXFREE1_VER, 7),
        MT_TXFREE_INFO_PAIR | FIELD_PREP(MT_TXFREE_INFO_WLAN_ID, 10),
        MT_TXFREE_INFO_PAIR,
        1026U | (42U << 15),
    };
    mt7996_mac_tx_free(&chip, mixed, sizeof(mixed));
    assert(batch.count[0] == 3 && host_tokens == 1 && chip.mt76.tx_worker == 1);
    return 0;
}
"""
            with tempfile.TemporaryDirectory() as tmp:
                compile_run(Path(tmp), tx_prog)
        else:
            mac_post = _reconstruct_post_lines(_extract_file_diff(PATCH_285.read_text(), "mt7996/mac.c"))
            self.assertIn("if (total_host_free || wake || !mt76_zte_woe_active(mdev))", mac_post)
            has_sta_fn = function(mac_post, "mt7996_mac_has_sta")
            periodic_fn = function(mac_post, "mt76_update_survey_periodic")
            mw_body_idx = mac_post.index("\tif (mphy->band_idx == MT_BAND1")
            mac_work_fn = (
                "void mt7996_mac_work(struct work_struct *work)\n"
                "{\n"
                "\tstruct mt7996_phy *phy;\n"
                "\tstruct mt76_phy *mphy;\n\n"
                "\tmphy = (struct mt76_phy *)container_of(work, struct mt76_phy,\n"
                "\t\t\t\t\t       mac_work.work);\n"
                "\tphy = mphy->priv;\n\n"
                "\tmutex_lock(&mphy->dev->mutex);\n\n"
                + mac_post[mw_body_idx:]
                + "\tmt76_beacon_mon_check(mphy);\n"
                + "\tmt76_tx_status_check(mphy->dev, false);\n\n"
                + "\tieee80211_queue_delayed_work(mphy->hw, &mphy->mac_work,\n"
                + "\t\t\t\t     MT7996_WATCHDOG_TIME);\n}\n"
            )
            first_band_fn = (
                "static bool mt7996_mac_work_first_band(struct mt7996_phy *phy)\n"
                "{\n"
                "\tstruct mt76_dev *mdev = &phy->dev->mt76;\n"
                "\tint i;\n"
                "\tfor (i = MT_BAND0; i < phy->mt76->band_idx; i++) {\n"
                "\t\tstruct mt76_phy *mphy = mdev->phys[i];\n"
                "\t\tif (mphy && test_bit(MT76_STATE_RUNNING, &mphy->state))\n"
                "\t\t\treturn false;\n"
                "\t}\n"
                "\treturn true;\n"
                "}\n"
            )

        prog = r"""
#include <assert.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

typedef uint8_t u8;
typedef uint16_t u16;
typedef uint64_t u64;
#define BIT(i) (1UL << (i))
#define ARRAY_SIZE(a) (sizeof(a) / sizeof((a)[0]))
#define container_of(p, t, m) ((t *)((char *)(p) - offsetof(t, m)))
#define test_bit(b, p) (!!((*(p)) & BIT(b)))
#define MT_BAND0 0
#define MT_BAND1 1
#define MT76_STATE_RUNNING 0
#define MT7996_WATCHDOG_TIME 25
#define UNI_ALL_STA_TXRX_RATE 1
#define UNI_ALL_STA_TXRX_ADM_STAT 2
#define UNI_ALL_STA_TXRX_MSDU_COUNT 3

struct work_struct { int dummy; };
struct delayed_work { struct work_struct work; };
struct mt7996_dev;
struct mt76_dev;
struct mt76_phy {
    void *hw;
    struct mt76_dev *dev;
    void *priv;
    unsigned long state;
    unsigned int num_sta;
    u8 band_idx;
    struct delayed_work mac_work;
    u8 mac_work_count;
};
struct mt76_dev {
    struct mt76_phy *phys[2];
    int mutex;
    u64 vif_mask;
    struct { bool wed; } mmio;
    bool woe;
};
struct mt7996_dev {
    struct mt76_dev mt76;
    bool zte_mru_pending;
};
struct mt7996_phy {
    struct mt76_phy *mt76;
    struct mt7996_dev *dev;
};

static int survey_cnt[2], stats_cnt[2], ple_cnt, rate_cnt, airtime_cnt;
static int sta_poll_cnt, adm_cnt, msdu_cnt, beacon_cnt[2], txs_cnt, requeue_cnt, mru_cnt;

#define mutex_lock(m) do { assert(!*(m)); *(m) = 1; } while (0)
#define mutex_unlock(m) do { assert(*(m)); *(m) = 0; } while (0)
#define mtk_wed_device_active(w) (*(w))
#define mt76_zte_woe_active(d) ((d)->woe)

static void mt7996_zte_mru_replay(struct mt7996_dev *d) { (void)d; mru_cnt++; }
static void mt76_update_survey(struct mt76_phy *m) { survey_cnt[m->band_idx]++; }
static void mt7996_mac_update_stats(struct mt7996_phy *p) { stats_cnt[p->mt76->band_idx]++; }
static void mt7996_mac_update_ple_stats(struct mt7996_dev *d) { (void)d; ple_cnt++; }
static void mt7996_mac_airtime_request(struct mt7996_phy *p) { (void)p; airtime_cnt++; }
static void mt7996_mac_sta_poll(struct mt7996_dev *d) { (void)d; sta_poll_cnt++; }
static void mt7996_mcu_get_all_sta_info(struct mt7996_phy *p, u16 tag)
{
    (void)p;
    if (tag == UNI_ALL_STA_TXRX_RATE) rate_cnt++;
    else if (tag == UNI_ALL_STA_TXRX_ADM_STAT) adm_cnt++;
    else if (tag == UNI_ALL_STA_TXRX_MSDU_COUNT) msdu_cnt++;
}
static void mt76_beacon_mon_check(struct mt76_phy *m) { beacon_cnt[m->band_idx]++; }
static void mt76_tx_status_check(struct mt76_dev *d, bool f) { (void)d; (void)f; txs_cnt++; }
static void ieee80211_queue_delayed_work(void *hw, struct delayed_work *w, int d)
{ (void)hw; (void)w; (void)d; requeue_cnt++; }
""" + first_band_fn + "\n" + has_sta_fn + "\n" + periodic_fn + "\n" + mac_work_fn + r"""
static void reset_counts(void)
{
    survey_cnt[0] = survey_cnt[1] = stats_cnt[0] = stats_cnt[1] = 0;
    beacon_cnt[0] = beacon_cnt[1] = 0;
    ple_cnt = rate_cnt = airtime_cnt = sta_poll_cnt = adm_cnt = msdu_cnt = 0;
    txs_cnt = requeue_cnt = mru_cnt = 0;
}

int main(void)
{
    struct mt7996_dev dev = { .mt76 = { .vif_mask = 1, .woe = true } };
    struct mt76_phy mp0 = { .dev = &dev.mt76, .band_idx = MT_BAND0, .state = BIT(MT76_STATE_RUNNING) };
    struct mt76_phy mp1 = { .dev = &dev.mt76, .band_idx = MT_BAND1, .state = BIT(MT76_STATE_RUNNING) };
    struct mt7996_phy p0 = { .mt76 = &mp0, .dev = &dev };
    struct mt7996_phy p1 = { .mt76 = &mp1, .dev = &dev };
    mp0.priv = &p0; mp1.priv = &p1;
    dev.mt76.phys[0] = &mp0; dev.mt76.phys[1] = &mp1;

    /* 1. Ticks 1..9: 0 survey/MCU polls, 100 ms beacon_mon + tx_status + MRU preserved. */
    dev.zte_mru_pending = true;
    for (int i = 0; i < 9; i++) {
        mt7996_mac_work(&mp0.mac_work.work);
        mt7996_mac_work(&mp1.mac_work.work);
    }
    assert(survey_cnt[0] == 0 && survey_cnt[1] == 0);
    assert(rate_cnt == 0 && airtime_cnt == 0 && sta_poll_cnt == 0 && adm_cnt == 0 && msdu_cnt == 0);
    assert(beacon_cnt[0] == 9 && beacon_cnt[1] == 9 && txs_cnt == 18 && mru_cnt == 9);

    /* 2. Tick 10 with 0 STAs: survey runs once/band, PLE once on band0, 0 STA MCU queries. */
    mt7996_mac_work(&mp0.mac_work.work);
    mt7996_mac_work(&mp1.mac_work.work);
    assert(survey_cnt[0] == 1 && survey_cnt[1] == 1);
    assert(stats_cnt[0] == 1 && stats_cnt[1] == 1 && ple_cnt == 1);
    assert(rate_cnt == 0 && airtime_cnt == 0 && sta_poll_cnt == 0 && adm_cnt == 0 && msdu_cnt == 0);

    /* 3. Next 10 ticks with 1 STA on band1: global STA queries run ONLY ONCE on band0! */
    reset_counts();
    mp1.num_sta = 1;
    for (int i = 0; i < 10; i++) {
        mt7996_mac_work(&mp0.mac_work.work);
        mt7996_mac_work(&mp1.mac_work.work);
    }
    assert(survey_cnt[0] == 1 && survey_cnt[1] == 1 && ple_cnt == 1);
    assert(rate_cnt == 1 && airtime_cnt == 1 && sta_poll_cnt == 1 && adm_cnt == 1 && msdu_cnt == 1);

    /* 4. If band0 is down and only band1 is running, band1 takes over global STA queries. */
    reset_counts();
    mp0.state = 0;
    for (int i = 0; i < 10; i++)
        mt7996_mac_work(&mp1.mac_work.work);
    assert(survey_cnt[1] == 1 && ple_cnt == 1 && rate_cnt == 1 && adm_cnt == 1 && msdu_cnt == 1);
    return 0;
}
"""
        with tempfile.TemporaryDirectory() as tmp:
            compile_run(Path(tmp), prog)

    def test_c_zte_woe_ps_event_noop_dedup(self):
        if __package__:
            from . import test_ps_dispatch as dispatch
        else:
            import test_ps_dispatch as dispatch
        dispatch.run_live_ps_glue(r"""
int main(void) {
    struct ieee80211_sta *sta = &stas[7];
    struct mt7996_sta *msta = sta->drv_priv;
    struct mt7996_sta_link *a = &msta->deflink;
    struct mt7996_vif mvif = { .woe_link_gen = 1 };

    init_live_ctx(true);
    memcpy(sta->addr, M1, 6);
    sta->wme = true;
    msta->vif = &mvif;
    msta->woe_authorized = true;
    a->sta = msta;
    a->wcid = (struct mt76_wcid){
        .idx = 7, .sta = true, .link_valid = true, .phy_idx = 1, .link_id = 1,
    };
    a->woe_vport = 17;
    a->woe_ptk_ready = true;
    a->woe_mld_secure = true;
    g_dev.mt76.wcid[7] = &a->wcid;
    mt7996_woe_ps_owner(&g_ctx, a, M1, 17, true);
    advance_us(10000);
    assert(!target_idm[17] && eram_writes == 0);

    /* 1. Non-MLO repeated awake PS_SYNC is a zero-work, zero-counter no-op. */
    mt7996_zte_woe_ps_event(&g_dev, a, false);
    mt7996_zte_woe_ps_event(&g_dev, a, false);
    assert(!g_ctx.ps.work.queued && !g_ctx.ps.timer.armed && g_ctx.ps.mcu == 0 && eram_writes == 0);

    /* 2. Real sleep transition arms grace hrtimer or work and applies to NPU. */
    a->wcid.flags |= BIT(MT_WCID_FLAG_PS);
    mt7996_zte_woe_ps_event(&g_dev, a, true);
    assert((g_ctx.ps.work.queued || g_ctx.ps.timer.armed) && g_ctx.ps.mcu == 1);
    advance_us(10000);
    assert(target_idm[17] && eram_writes == 1);

    /* 3. Repeated asleep PS_SYNC while settled is a no-op (0 work, unchanged PS_HOLD timer, 0 mcu bump). */
    bool timer_before = g_ctx.ps.timer.armed;
    u64 due_before = g_ctx.ps.timer.due_us;
    mt7996_zte_woe_ps_event(&g_dev, a, true);
    mt7996_zte_woe_ps_event(&g_dev, a, true);
    assert(!g_ctx.ps.work.queued && g_ctx.ps.timer.armed == timer_before &&
           g_ctx.ps.timer.due_us == due_before && g_ctx.ps.mcu == 1 && eram_writes == 1);

    /* 4. Real wake transition still wakes cleanly. */
    a->wcid.flags &= ~BIT(MT_WCID_FLAG_PS);
    mt7996_zte_woe_ps_event(&g_dev, a, false);
    assert((g_ctx.ps.work.queued || g_ctx.ps.timer.armed) && g_ctx.ps.mcu == 2);
    advance_us(10000);
    assert(!target_idm[17] && eram_writes == 2);

    /* 5. Repeated awake after wake is again a no-op. */
    mt7996_zte_woe_ps_event(&g_dev, a, false);
    assert(!g_ctx.ps.work.queued && !g_ctx.ps.timer.armed && g_ctx.ps.mcu == 2 && eram_writes == 2);

    mt7996_woe_ps_stop(&g_ctx.ps, 2);
    free(g_kcore_buf);
    return 0;
}
""")

    def test_c_spi_sfc_zero_irq_poll(self):
        with tempfile.TemporaryDirectory() as tmp:
            spi_src = _build_patched_spi_sfc(Path(tmp))
            defs = spi_src[spi_src.index("#define ZX_SFC_CTRL\t"):spi_src.index("static inline u32 zx_sfc_read")]
            funcs = "".join(function(spi_src, fn) for fn in (
                "zx_sfc_read", "zx_sfc_write", "zx_sfc_wait_idle_timeout",
                "zx_sfc_wait_idle", "zx_sfc_collect_irq_status", "zx_sfc_stop",
                "zx_sfc_select_chip", "zx_sfc_status_error", "zx_sfc_wait_fifo",
                "zx_sfc_tx_pio", "zx_sfc_rx_pio", "zx_sfc_supports_op",
                "zx_sfc_exec_op",
            ))
            prog = r"""
#include <assert.h>
#include <errno.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>

typedef uint8_t u8;
typedef uint32_t u32;
#define __iomem
#define BIT(i) (1U << (i))
#define GENMASK(h, l) ((UINT32_MAX >> (31 - (h))) & (UINT32_MAX << (l)))
#define FIELD_GET(m, v) (((v) & (m)) >> __builtin_ctz(m))
#define min_t(t, a, b) ((t)(a) < (t)(b) ? (t)(a) : (t)(b))
#define __ffs(x) (__builtin_ctz(x))

struct device { int dummy; };
struct clk { int dummy; };
struct reset_control { int resets; };
struct regmap { u32 last_val; };
struct completion { int dummy; };
struct mutex { int locked; };
struct spi_controller { void *priv; };
struct spi_device { struct spi_controller *controller; };
struct spi_mem { struct spi_device *spi; };
enum spi_mem_data_dir { SPI_MEM_NO_DATA, SPI_MEM_DATA_IN, SPI_MEM_DATA_OUT };
struct spi_mem_op {
    struct { u8 nbytes, buswidth, opcode; bool dtr; } cmd;
    struct { u8 nbytes, buswidth; u32 val; bool dtr; } addr;
    struct { u8 nbytes, buswidth; bool dtr; } dummy;
    struct { u8 buswidth; unsigned int nbytes; enum spi_mem_data_dir dir; bool dtr;
             union { void *in; const void *out; } buf; } data;
};

static u32 regs[64];
static int sync_irq_calls, cond_resched_calls, sleep_poll_calls, atomic_poll_calls;
static int ctrl_busy_polls_left, irq_enable_nonzero_writes;
static u32 pending_irq_status_on_start;

static u32 readl(void *addr)
{
    unsigned int off = (unsigned int)((uintptr_t)addr - (uintptr_t)regs);
    u32 val = regs[off / 4];
    if (off == 0x04 && (val & BIT(0))) {
        if (ctrl_busy_polls_left > 0)
            ctrl_busy_polls_left--;
        if (ctrl_busy_polls_left == 0)
            regs[0x04 / 4] &= ~BIT(0);
    }
    return val;
}

static void writel(u32 val, void *addr)
{
    unsigned int off = (unsigned int)((uintptr_t)addr - (uintptr_t)regs);
    if (off == 0x28 && val != 0)
        irq_enable_nonzero_writes++;
    if (off == 0x30) {
        regs[off / 4] &= ~val;
        return;
    }
    if (off == 0x04 && (val & BIT(0))) {
        regs[off / 4] = val;
        if (pending_irq_status_on_start) {
            regs[0x30 / 4] |= pending_irq_status_on_start;
            pending_irq_status_on_start = 0;
        }
        return;
    }
    regs[off / 4] = val;
}

#define readl_poll_timeout_atomic(addr, val, cond, delay_us, timeout_us) ({ \
    int __ret = -ETIMEDOUT; \
    atomic_poll_calls++; \
    for (int __i = 0; __i < 4; __i++) { \
        (val) = readl(addr); \
        if (cond) { __ret = 0; break; } \
    } \
    __ret; \
})

#define readl_poll_timeout(addr, val, cond, sleep_us, timeout_us) ({ \
    int __ret = -ETIMEDOUT; \
    sleep_poll_calls++; \
    for (int __i = 0; __i < 4; __i++) { \
        (val) = readl(addr); \
        if (cond) { __ret = 0; break; } \
    } \
    __ret; \
})

#define cond_resched() do { cond_resched_calls++; } while (0)
#define synchronize_irq(irq) do { (void)(irq); sync_irq_calls++; } while (0)
#define mutex_lock(m) do { assert(!(m)->locked); (m)->locked = 1; } while (0)
#define mutex_unlock(m) do { assert((m)->locked); (m)->locked = 0; } while (0)
#define reset_control_reset(r) ((r)->resets++, regs[0x04 / 4] = 0, 0)
#define dev_err_ratelimited(...) ((void)0)
#define spi_controller_get_devdata(c) ((c)->priv)
#define spi_get_chipselect(s, i) (0U)
#define spi_mem_default_supports_op(m, o) (true)
static int regmap_update_bits(struct regmap *m, u32 off, u32 mask, u32 val)
{ (void)off; (void)mask; m->last_val = val; return 0; }
""" + defs + "\n" + funcs + r"""
int main(void)
{
    struct reset_control rst = { 0 };
    struct regmap cs = { 0 };
    struct zx279133_sfc sfc = {
        .base = regs, .reset = &rst, .chipselect_map = &cs,
        .chipselect_offset = 0x2c, .chipselect_mask = 0x20000000U, .irq = 19,
    };
    struct spi_controller ctlr = { .priv = &sfc };
    struct spi_device spi = { .controller = &ctlr };
    struct spi_mem mem = { .spi = &spi };
    u8 rxbuf[4] = { 0 };
    struct spi_mem_op op = {
        .cmd = { .nbytes = 1, .buswidth = 1, .opcode = 0x0f },
        .addr = { .nbytes = 1, .buswidth = 1, .val = 0xc0 },
        .data = { .buswidth = 1, .nbytes = 4, .dir = SPI_MEM_DATA_IN, .buf.in = rxbuf },
    };

    /* 1. Fast PIO read completes with 0 IRQ_ENABLE writes, 0 synchronize_irq, 0 sleeping polls. */
    regs[0x34 / 4] = 1U << 8; /* RX FIFO has 1 word */
    regs[0x38 / 4] = 0x44332211U;
    ctrl_busy_polls_left = 1;
    assert(zx_sfc_exec_op(&mem, &op) == 0);
    assert(rxbuf[0] == 0x11 && rxbuf[3] == 0x44);
    assert(irq_enable_nonzero_writes == 0 && sync_irq_calls == 0);
    assert(sleep_poll_calls == 0 && cond_resched_calls == 0);

    /* 2. Slow op (>50 us spin) falls back through cond_resched() + readl_poll_timeout(). */
    struct spi_mem_op cmd_only = { .cmd = { .nbytes = 1, .buswidth = 1, .opcode = 0x06 } };
    ctrl_busy_polls_left = 6; /* exceeds 4 atomic spins, finishes in sleeping poll */
    assert(zx_sfc_exec_op(&mem, &cmd_only) == 0);
    assert(cond_resched_calls == 1 && sleep_poll_calls == 1);
    assert(irq_enable_nonzero_writes == 0 && sync_irq_calls == 0);

    /* 3. Hardware hang times out cleanly and triggers reset recovery. */
    ctrl_busy_polls_left = 100;
    assert(zx_sfc_exec_op(&mem, &cmd_only) == -ETIMEDOUT);
    assert(rst.resets == 1 && irq_enable_nonzero_writes == 0 && sync_irq_calls == 0);

    /* 4. ZX_SFC_IRQ_STATUS error bit is still collected and reported as -EIO. */
    ctrl_busy_polls_left = 1;
    pending_irq_status_on_start = 0x02; /* bit inside ZX_SFC_STATUS_ERROR (0x36) */
    assert(zx_sfc_exec_op(&mem, &cmd_only) == -EIO);
    assert(irq_enable_nonzero_writes == 0 && sync_irq_calls == 0);

    /* 5. ZX_SFC_STATUS error bit is also reported as -EIO. */
    regs[0x2c / 4] = 0x04;
    ctrl_busy_polls_left = 1;
    assert(zx_sfc_exec_op(&mem, &cmd_only) == -EIO);
    regs[0x2c / 4] = 0;

    return 0;
}
"""
            compile_run(Path(tmp), prog)


if __name__ == "__main__":
    unittest.main()
