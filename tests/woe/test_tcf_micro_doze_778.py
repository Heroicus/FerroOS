# SPDX-License-Identifier: GPL-2.0-only
"""Host C11 regression suite for 778-net-zx279133-bounded-tcf-micro-doze.patch.

Directly replays patch 778 on top of target/linux/zte/files + 001..777 and
exercises the actual C implementations of:
  1. Patch hygiene (0 trailing whitespace, 3/3 symmetric hunk context, 0-fuzz replay).
  2. zx133_tcf_shape_rate() + zx279133_tcf_doze_rate_locked():
     - default 10/4096, clamping [1, 64] / [2048, 16384], never writing fill=0;
     - live rate updates preserving original (saved_fill, saved_cap) & 0x23/0x32 order;
     - stricter pre-existing policies never relaxed;
     - Blocker #4: recoverable self-quarantine (doze_quarantine) on first-entry AND
       live-update partial-write + rollback failure (-EUCLEAN) -> clean recovery on
       doze=false and zx133_tcf_unpin(), while blocking live updates while quarantined
       and keeping non-quarantined foreign policy tampering strictly fail-closed.
  3. Blocker #3: zx279133_tcf_ser_locked() restoring all active o->doze queues
     (both normal and quarantined) to (saved_fill, saved_cap), clearing o->doze and
     o->doze_quarantine, and failing closed (w->tcf_fenced=true, 0 TX resets) on
     tampered or invalid QID.
  4. zte_wifi_mld_tcf_doze_rate_gen(), zte_wifi_mld_tcf_pending_gen(),
     zx279133_mld_ps_set() (D0I0 fast wake vs I1D0 escalation order), and
     zx279133_tcf_debugfs_show() fields.
"""
from pathlib import Path
import re
import shutil
import subprocess
import tempfile
import unittest

if __package__:
    from .mt76_source import LINUX_ERRNO_SHIM, kcore_link_args
    from .test_backend import HERE, PATCHES, body, build_sources
    from .test_ps_gate import FIXTURE as PS_FIXTURE, PREFIX as PS_PREFIX
    from .test_dual_readback import sources as dual_sources
else:
    from mt76_source import LINUX_ERRNO_SHIM, kcore_link_args
    from test_backend import HERE, PATCHES, body, build_sources
    from test_ps_gate import FIXTURE as PS_FIXTURE, PREFIX as PS_PREFIX
    from test_dual_readback import sources as dual_sources

REPO = HERE.parents[1]
ZTE_FILES = REPO / 'target/linux/zte/files'
ZTE_ETH = ZTE_FILES / 'drivers/net/ethernet/zte'
PATCH_778 = PATCHES / '778-net-zx279133-bounded-tcf-micro-doze.patch'


def build_tcf_headers(work: Path) -> None:
    """Copy TCF headers from files/ and replay all patches-7.3 hunks onto them."""
    for name in ('zx279133-tcf.h', 'zx279133-tcf-queue.h'):
        shutil.copy(ZTE_ETH / name, work / name)
    for path in sorted(PATCHES.glob('*.patch')):
        for block in re.split(r'(?m)(?=^--- (?:a/|/dev/null))',
                              path.read_text(errors='replace')):
            if not re.search(
                r'^\+\+\+ b/drivers/net/ethernet/zte/zx279133-tcf(?:-queue)?\.h$',
                block, re.M,
            ):
                continue
            res = subprocess.run(['patch', '-p5', '-f', '-F', '0'], cwd=work,
                                 input=block, text=True, capture_output=True)
            if res.returncode:
                raise AssertionError(f'{path.name}: {res.stdout} {res.stderr}')


class TcfMicroDoze778Tests(unittest.TestCase):
    def test_patch_778_format_and_zero_fuzz_replay(self):
        text = PATCH_778.read_text()
        # 1. Zero trailing whitespace on added/context lines.
        for lineno, line in enumerate(text.splitlines(), 1):
            if line.startswith('+') and not line.startswith('+++'):
                self.assertEqual(line.rstrip(' \t'), line,
                                 f'trailing whitespace at line {lineno}')
        # 2. Verify exact 3-line leading & trailing context on every hunk
        #    (unless bounded by BOF/EOF).
        hunks = re.split(r'(?m)(?=^@@ -\d+(?:,\d+)? \+\d+(?:,\d+)? @@)', text)
        self.assertGreater(len(hunks), 5, 'expected multiple hunks in 778')
        for hunk in hunks[1:]:
            lines = hunk.splitlines()
            hdr = lines[0]
            m = re.match(r'^@@ -(\d+)(?:,(\d+))? \+(\d+)(?:,(\d+))? @@', hdr)
            self.assertIsNotNone(m, f'malformed hunk header: {hdr}')
            old_start = int(m.group(1))
            body_lines = []
            for ln in lines[1:]:
                if ln.startswith(('--- ', '+++ ', 'diff --git ')):
                    break
                if ln == r'\ No newline at end of file':
                    continue
                body_lines.append(ln)
            lead = 0
            for ln in body_lines:
                if ln.startswith(' '):
                    lead += 1
                else:
                    break
            trail = 0
            for ln in reversed(body_lines):
                if ln.startswith(' '):
                    trail += 1
                else:
                    break
            if old_start > 3:
                self.assertEqual(lead, 3, f'expected 3 leading context lines in {hdr}')
            self.assertGreaterEqual(trail, 3, f'expected >=3 trailing context lines in {hdr}')

        # 3. Full zero-fuzz, zero-offset replay of 778 onto reconstructed post-777 tree.
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            tracked = [
                'include/linux/zte_woe.h',
                'drivers/net/ethernet/zte/zx279133-tcf.h',
                'drivers/net/ethernet/zte/zx279133-tcf-queue.h',
                'drivers/net/ethernet/zte/zx279133-wifi.h',
                'drivers/net/ethernet/zte/zx279133-woe.c',
                'drivers/net/ethernet/zte/zx279133-wifi.c',
            ]
            for rel in tracked:
                src_f = ZTE_FILES / rel
                if src_f.exists():
                    dst_f = root / rel
                    dst_f.parent.mkdir(parents=True, exist_ok=True)
                    shutil.copy(src_f, dst_f)
            target_re = re.compile(
                r'^\+\+\+ b/(' + '|'.join(re.escape(r) for r in tracked) + r')$',
                re.M,
            )
            for p in sorted(PATCHES.glob('*.patch')):
                if p.name >= PATCH_778.name:
                    break
                for block in re.split(r'(?m)(?=^--- (?:a/|/dev/null))',
                                      p.read_text(errors='replace')):
                    if not target_re.search(block):
                        continue
                    res = subprocess.run(['patch', '-p1', '-f', '-F', '0'],
                                         cwd=root, input=block, text=True,
                                         capture_output=True)
                    if res.returncode:
                        raise AssertionError(f'pre-778 {p.name}: {res.stdout} {res.stderr}')
            # Now apply 778 strictly with -F 0 and verify 0 offset / 0 fuzz.
            res = subprocess.run(['patch', '-p1', '--dry-run', '-F', '0'],
                                 cwd=root, input=text, text=True,
                                 capture_output=True)
            self.assertEqual(res.returncode, 0, f'778 dry-run failed: {res.stdout} {res.stderr}')
            self.assertNotIn('offset', res.stdout.lower(), f'unexpected offset:\n{res.stdout}')
            self.assertNotIn('fuzz', res.stdout.lower(), f'unexpected fuzz:\n{res.stdout}')

            # Verify Kconfig guard uses CONFIG_ZTE_ZX279133_ETH (never bogus CONFIG_NET_ZX279133).
            self.assertIn('#if IS_ENABLED(CONFIG_ZTE_ZX279133_ETH)', text)
            self.assertNotIn('CONFIG_NET_ZX279133', text)

    def test_c_shape_rate_quarantine_recovery_and_foreign_tamper(self):
        with tempfile.TemporaryDirectory() as tmp:
            d = Path(tmp)
            build_sources(d)
            build_tcf_headers(d)
            woe = (d / 'zx279133-woe.c').read_text()
            regs = (HERE / 'tcf_registers.c').read_text()
            regs = regs[:regs.index('static void compare(')]
            regs = regs.replace('W+0x5000', 'W+0x5100')
            shim = r'''
#include "ferro_npu_kcore.h"
''' + LINUX_ERRNO_SHIM + r'''
#define ETH_ALEN 6
#define READ_ONCE(x) (x)
#define ether_addr_equal(a,b) (memcmp((a),(b),ETH_ALEN) == 0)
#define ether_addr_copy(a,b) memcpy((a),(b),ETH_ALEN)
#define ZX279133_WIFI_MAX_STA_SLOTS 148U
#define ZX279133_WIFI_MC_TID_SLOT(b) ((b) ? 149U : 148U)
#define ZX279133_WIFI_VPORT_BASE 16U
#define ZX279133_WIFI_DYN_VPORT_MAX 46U
#define lockdep_assert_held(x) do { assert(*(x)); } while (0)
#define mutex_lock(x) do { assert(!*(x)); *(x) = true; } while (0)
#define mutex_unlock(x) do { assert(*(x)); *(x) = false; } while (0)

struct zx279133_wifi_sta_entry {
	u16 wcid, sta_slot;
	u8 vport, bss_idx, band_idx, mac[ETH_ALEN];
	bool valid, mld5;
};
#include "zx279133-tcf-queue.h"

struct zx279133_eth {
	bool datapath_lock, tcf_lock, np_ind_lock, hardware_prepared, qmg_prepared, woe_sch_prepared;
	struct zx133_tcf_book tcf;
	void *base;
};

static u32 zx279133_nppt_gate_get(struct zx279133_eth *eth, u32 mask)
{
	assert(eth->datapath_lock && eth->np_ind_lock && mask == BIT(6));
	u32 saved = WORD(GATE) & mask;
	WORD(GATE) &= ~mask;
	return saved;
}
static void zx279133_nppt_gate_put(struct zx279133_eth *eth, u32 gate)
{
	assert(eth->datapath_lock && eth->np_ind_lock);
	WORD(GATE) |= gate;
}
'''
            funcs = ''.join(body(woe, fn + '(') for fn in (
                'int zx279133_tcf_depth_tcf_locked',
                'int zx279133_tcf_depth_locked',
                'int zx279133_tcf_doze_rate_tcf_locked',
                'int zx279133_tcf_doze_rate_locked',
                'int zx279133_tcf_doze_locked',
                'int zx279133_tcf_hw_info_locked',
                'int zx279133_tcf_shape_read_locked',
            ))
            cases = r'''
static struct zx279133_eth e;
static struct zx279133_wifi_sta_entry sta;

static void init_shape_env(void)
{
	setup(BASE, 1, true);
	shaping = true;
	WORD(EXT) &= ~1U;
	WORD(0x2c800) = 0xa5a50001U;
	WORD(0x2c828) = 0x34000400U;
	for (u32 i = 0; i < 384; i++) {
		fill_ram[i] = 900U + i;
		cap_ram[i] = 200000U + i;
	}
	memset(&e, 0, sizeof(e));
	e.datapath_lock = true;
	e.hardware_prepared = e.qmg_prepared = e.woe_sch_prepared = true;
	e.tcf.enabled = true;
	e.base = NP;
	sta = (struct zx279133_wifi_sta_entry){
		.wcid = 520, .sta_slot = 5, .vport = 17,
		.bss_idx = 4, .band_idx = 1,
		.mac = {2, 1, 2, 3, 4, 5}, .valid = true, .mld5 = true,
	};
	assert(zx133_tcf_pin(&e.tcf, &sta) == 0);
	assert(e.tcf.owner[5].qid == 65);
}

int main(void)
{
	u32 cfg = 0, ft = 0, hf = 0, hc = 0;
	struct zx133_tcf_owner *o = &e.tcf.owner[5];

	/* 1. Default 10/4096, clamp bounds [1,64] / [2048,16384], never 0,
	 *    live updates preserve original (saved_fill, saved_cap) & order. */
	init_shape_env();
	assert(zx279133_tcf_hw_info_locked(&e, &cfg, &ft) == 0);
	assert(cfg == 0xa5a50001U && ft == 0x34000400U);

	shape_order = 0;
	assert(zx279133_tcf_doze_locked(&e, &sta, true) == 0);
	assert(o->doze && !o->doze_quarantine && o->pace_on == 1 && o->pace_off == 0);
	assert(o->saved_fill == 965 && o->saved_cap == 200065);
	assert(o->doze_fill == 10 && o->doze_cap == 4096);
	assert(fill_ram[65] == 10 && cap_ram[65] == 4096 && shape_order == 0x23);
	assert(zx279133_tcf_shape_read_locked(&e, 65, &hf, &hc) == 0 && hf == 10 && hc == 4096);

	/* Live loosen update: 10/4096 -> clamped(999=64, 99999=16384), order 0x32. */
	shape_order = 0;
	assert(zx279133_tcf_doze_rate_locked(&e, &sta, true, 999, 99999) == 0);
	assert(o->doze && !o->doze_quarantine && o->pace_on == 1);
	assert(o->saved_fill == 965 && o->saved_cap == 200065);
	assert(o->doze_fill == 64 && o->doze_cap == 16384);
	assert(fill_ram[65] == 64 && cap_ram[65] == 16384 && shape_order == 0x32);

	/* Live tighten update: 64/16384 -> clamped(1, 100=2048), order 0x23. */
	shape_order = 0;
	assert(zx279133_tcf_doze_rate_locked(&e, &sta, true, 1, 100) == 0);
	assert(o->saved_fill == 965 && o->saved_cap == 200065);
	assert(o->doze_fill == 1 && o->doze_cap == 2048);
	assert(fill_ram[65] == 1 && cap_ram[65] == 2048 && shape_order == 0x23);

	/* Identical live update is a zero-write no-op. */
	u32 sw_before = shape_writes;
	assert(zx279133_tcf_doze_rate_locked(&e, &sta, true, 1, 2048) == 0);
	assert(shape_writes == sw_before);

	/* Restore returns original (965, 200065) in 0x32 order & allows unpin. */
	shape_order = 0;
	assert(zx133_tcf_unpin(&e.tcf, &sta, true) == -EBUSY);
	assert(zx279133_tcf_doze_locked(&e, &sta, false) == 0);
	assert(!o->doze && !o->doze_quarantine && o->pace_off == 1);
	assert(o->doze_fill == 0 && o->doze_cap == 0);
	assert(fill_ram[65] == 965 && cap_ram[65] == 200065 && shape_order == 0x32);
	assert(zx133_tcf_unpin(&e.tcf, &sta, true) == 0);

	/* 2. Stricter pre-existing policy (4/3000) is never relaxed. */
	init_shape_env();
	fill_ram[65] = 4;
	cap_ram[65] = 3000;
	sw_before = shape_writes;
	assert(zx279133_tcf_doze_rate_locked(&e, &sta, true, 10, 4096) == 0);
	assert(shape_writes == sw_before);
	assert(o->saved_fill == 4 && o->saved_cap == 3000);
	assert(o->doze_fill == 4 && o->doze_cap == 3000);
	assert(zx279133_tcf_doze_rate_locked(&e, &sta, true, 2, 2048) == 0);
	assert(fill_ram[65] == 2 && cap_ram[65] == 2048);
	assert(zx279133_tcf_doze_locked(&e, &sta, false) == 0);
	assert(fill_ram[65] == 4 && cap_ram[65] == 3000);

	/* 3. Blocker #4a: First-entry partial-write + rollback failure ->
	 *    sets doze_quarantine=true, blocks live updates, recovers on doze=false. */
	init_shape_env();
	skip_shape = BIT(1) | BIT(3);
	assert(zx279133_tcf_doze_rate_locked(&e, &sta, true, 10, 4096) == -EUCLEAN);
	assert(o->doze && o->doze_quarantine && o->pace_errors == 1);
	assert(fill_ram[65] == 10 && cap_ram[65] == 200065);
	skip_shape = 0;
	/* Quarantined queue must refuse new doze/live-update until restored. */
	assert(zx279133_tcf_doze_rate_locked(&e, &sta, true, 20, 8192) == -EUCLEAN);
	assert(o->doze && o->doze_quarantine);
	assert(zx133_tcf_unpin(&e.tcf, &sta, true) == -EBUSY);
	/* Restore succeeds, clears quarantine, restores HW, unpins cleanly. */
	assert(zx279133_tcf_doze_locked(&e, &sta, false) == 0);
	assert(!o->doze && !o->doze_quarantine && o->doze_fill == 0 && o->doze_cap == 0);
	assert(fill_ram[65] == 965 && cap_ram[65] == 200065);
	assert(zx133_tcf_unpin(&e.tcf, &sta, true) == 0);

	/* 4. Blocker #4b: Live-update (10,4096)->(20,8192) partial-write + rollback
	 *    failure leaves HW in hybrid (10, 8192) state. Must quarantine and still
	 *    recover cleanly on doze=false (instead of permanently locking out unpin!). */
	init_shape_env();
	assert(zx279133_tcf_doze_rate_locked(&e, &sta, true, 10, 4096) == 0);
	shape_writes = 0;
	/* Loosen order is cap (write 0 -> 8192 succeeds), fill (write 1 -> skipped),
	 * rollback order is fill (write 2 -> 10 succeeds), cap (write 3 -> skipped).
	 * HW is left at (10, 8192) while saved=(965, 200065) and active=(10, 4096). */
	skip_shape = BIT(1) | BIT(3);
	assert(zx279133_tcf_doze_rate_locked(&e, &sta, true, 20, 8192) == -EUCLEAN);
	assert(o->doze && o->doze_quarantine);
	assert(fill_ram[65] == 10 && cap_ram[65] == 8192);
	/* Retry restore while write still fails stays quarantined. */
	shape_writes = 0;
	skip_shape = BIT(0);
	assert(zx279133_tcf_doze_locked(&e, &sta, false) == -EUCLEAN);
	assert(o->doze && o->doze_quarantine);
	/* Once HW responds again, quarantined restore forces (965, 200065) & clears! */
	skip_shape = 0;
	assert(zx279133_tcf_doze_locked(&e, &sta, false) == 0);
	assert(!o->doze && !o->doze_quarantine && o->doze_fill == 0 && o->doze_cap == 0);
	assert(fill_ram[65] == 965 && cap_ram[65] == 200065);
	assert(zx133_tcf_unpin(&e.tcf, &sta, true) == 0);

	/* 5. Blocker #4c: Non-quarantined foreign policy tamper MUST still fail
	 *    closed (-EUCLEAN) and NEVER overwrite the foreign register value! */
	init_shape_env();
	assert(zx279133_tcf_doze_rate_locked(&e, &sta, true, 10, 4096) == 0);
	assert(!o->doze_quarantine);
	fill_ram[65] = 77;
	sw_before = shape_writes;
	assert(zx279133_tcf_doze_rate_locked(&e, &sta, true, 20, 8192) == -EUCLEAN);
	assert(!o->doze_quarantine && shape_writes == sw_before && fill_ram[65] == 77);
	assert(zx279133_tcf_doze_locked(&e, &sta, false) == -EUCLEAN);
	assert(!o->doze_quarantine && shape_writes == sw_before && fill_ram[65] == 77);

	/* 6. Non-TCF / 256M disabled returns -EOPNOTSUPP for doze=true, 0 for false. */
	e.tcf.enabled = false;
	assert(zx279133_tcf_doze_rate_locked(&e, &sta, true, 10, 4096) == -EOPNOTSUPP);
	assert(zx279133_tcf_doze_rate_locked(&e, &sta, false, 0, 0) == 0);
	assert(zx279133_tcf_hw_info_locked(&e, &cfg, &ft) == -ENODEV);
	assert(zx279133_tcf_shape_read_locked(&e, 65, &hf, &hc) == -ENODEV);

	/* 7. RAM 1 depth query works without altering RAM 2/3. */
	init_shape_env();
	shaping = false;
	u32 depth = 0;
	assert(zx279133_tcf_depth_locked(&e, 65, &depth) == 0 && depth == 565);

	puts("PASS: 778 shape_rate clamp, live updates, quarantine recovery & foreign tamper");
	return 0;
}
'''
            unit = d / 'shape_rate.c'
            unit.write_text(regs + shim + funcs + cases)
            exe = d / 'shape_rate'
            cflags, ldflags = kcore_link_args('ferro-npu-kcore')
            subprocess.run(['cc', '-Wall', '-Wextra', '-Werror',
                            '-Wno-unused-function', '-std=gnu11', '-O2',
                            *cflags, '-I', d, '-I', ZTE_ETH, unit, *ldflags, '-o', exe], check=True)
            subprocess.run([exe], check=True, timeout=8)

    def test_c_tcf_ser_restores_doze_and_quarantined_and_fences_on_fault(self):
        with tempfile.TemporaryDirectory() as tmp:
            d = Path(tmp)
            build_sources(d)
            build_tcf_headers(d)
            woe = (d / 'zx279133-woe.c').read_text()
            regs = (HERE / 'tcf_registers.c').read_text()
            regs = regs[:regs.index('static void compare(')]
            regs = regs.replace('W+0x5000', 'W+0x5100')
            # Allow both RAM 0/1 (zx133_tcf_empty) and RAM 2/3 (zx133_tcf_shape_rate)
            # inside the single zx279133_tcf_ser_locked() call.
            regs = regs.replace('assert((t>=2) == shaping);', '(void)shaping;')
            regs = regs.replace('0x12340000U | (500U+command_qid)',
                                '(u32)(occupied == (int)command_qid)')
            regs = regs.replace('static u32 readl(void *p)\n{',
                                'static int occupied;\nstatic u32 readl(void *p)\n{')
            shim = r'''
#include "ferro_npu_kcore.h"
''' + LINUX_ERRNO_SHIM + r'''
#define ETH_ALEN 6
#define ZX279133_WIFI_MAX_STA_SLOTS 148U
#define lockdep_assert_held(x) do { assert(*(x)); } while (0)
#define mutex_lock(x) do { assert(!*(x)); *(x) = true; } while (0)
#define mutex_unlock(x) do { assert(*(x)); *(x) = false; } while (0)
#define READ_ONCE(x) (x)
#define WRITE_ONCE(x,v) ((x) = (v))
#define ZX133_WOE_TX_RING_EN 0x4754
#define ZX133_WOE_RX_RING_EN 0x5000
#define ZX133_WOE_CTRL 0x4000
#define ZX133_WOE_TX_SER_MODE 0x474c
#define ZX133_WOE_RX_RING_SER_EN 0x5004
#define ZX133_NPPT_WOE_TX_BAND_DROP 0x198
#define ZX279133_QMG_RAM_DONE 0x24004
#define ZX279133_QMG_RAM_MASK 31
#define dev_warn(...) ((void)0)
#define dev_info(...) ((void)0)
#define dma_wmb() ((void)0)
#define IS_ERR_OR_NULL(x) (!(x))
#define MEMREMAP_WC 1
''' + body((d / 'zx279133-tcf-queue.h').read_text(), 'struct zx133_tcf_owner {', '};') + \
                body((d / 'zx279133-tcf-queue.h').read_text(), 'struct zx133_tcf_book {', '};') + r'''
struct zte_woe_port_ctx { bool initialized, wifi_ops, enabled, ser_held, needs_tx_reset; u16 chip_id; };
struct soc { u32 num_ports; };
struct zte_woe_dev {
	bool tcf_fenced, tcf_enabled, lock, fmt_133_programmed, tkpla_initialized, pair_ready;
	u32 shared_irq_users;
	struct zte_woe_port_ctx ports[2];
	struct soc *soc;
	phys_addr_t tcf_pa;
	size_t tcf_size;
	void *tcf_virt, *base;
};
struct zx279133_eth {
	bool datapath_lock, tcf_lock, np_ind_lock, hardware_prepared, qmg_prepared, woe_sch_prepared, woe_ext_desc_32b;
	struct zx133_tcf_book tcf;
	void *base;
};
static struct zx279133_eth e;
static struct zte_woe_dev w, *g_zte_woe = &w;
static struct soc soc = { .num_ports = 2 };
static int resets;
static unsigned char pool[LEN];
static bool zx279133_wifi_woe_tables_empty(void) { return true; }
static void *mapping(phys_addr_t pa, size_t n) { (void)pa; (void)n; return pool; }
#define devm_memremap(dev,pa,n,type) mapping(pa,n)
static u32 zx279133_nppt_gate_get(struct zx279133_eth *eth, u32 mask)
{
	assert(eth->datapath_lock && eth->np_ind_lock && mask == BIT(6));
	u32 saved = WORD(GATE) & mask;
	WORD(GATE) &= ~mask;
	return saved;
}
static void zx279133_nppt_gate_put(struct zx279133_eth *eth, u32 gate)
{
	assert(eth->datapath_lock && eth->np_ind_lock);
	WORD(GATE) |= gate;
}
static int woe_get_ser_tx_ready(unsigned i) { (void)i; return 1; }
static int woe_set_ser_mode(unsigned i, int val)
{
	w.ports[i].ser_held = val;
	if (val)
		WORD(ZX133_NPPT_WOE_TX_BAND_DROP) |= BIT(i);
	else
		WORD(ZX133_NPPT_WOE_TX_BAND_DROP) &= ~BIT(i);
	return 0;
}
static int woe_ser_reset_tx(unsigned i)
{
	resets++;
	w.ports[i].needs_tx_reset = false;
	return 0;
}
'''
            funcs = ''.join(body(woe, fn + '(') for fn in (
                'static int zx133_tcf_verify_layout',
                'static bool zx133_tcf_ser_clear',
                'static int zx133_tcf_empty',
                'static bool zx133_tcf_owners_empty',
                'int zx279133_tcf_start_locked',
                'int zx279133_tcf_layout_locked',
                'int zx279133_tcf_ser_locked',
            ))
            cases = r'''
static void prep_ser(void)
{
	setup(BASE, 4, true);
	WORD(W + ZX133_WOE_RX_RING_EN) = 0;
	WORD(W + ZX133_WOE_CTRL) = 0;
	WORD(ZX279133_QMG_RAM_DONE) = 31;
	WORD(ZX133_NPPT_WOE_TX_BAND_DROP) = 0;
	WORD(W + ZX133_WOE_TX_SER_MODE) = 0;
	WORD(W + ZX133_WOE_RX_RING_SER_EN) = 0;
	WORD(0x2c800) = 0xa5a50001U;
	WORD(0x2c828) = 0x34000400U;
	for (u32 i = 0; i < 384; i++) {
		fill_ram[i] = 900U + i;
		cap_ram[i] = 200000U + i;
	}
	e = (struct zx279133_eth){
		.datapath_lock = true, .hardware_prepared = true,
		.qmg_prepared = true, .woe_sch_prepared = true, .base = NP,
	};
	w = (struct zte_woe_dev){
		.tcf_pa = BASE, .tcf_size = LEN, .soc = &soc, .base = WO,
		.fmt_133_programmed = true, .tkpla_initialized = true,
	};
	for (int i = 0; i < 2; i++)
		w.ports[i] = (struct zte_woe_port_ctx){
			.initialized = true, .wifi_ops = true, .chip_id = 0x7993,
		};
	occupied = -1;
	resets = 0;
	assert(zx279133_tcf_start_locked(&e, true) == 1);
	WORD(ZX133_NPPT_WOE_TX_BAND_DROP) = 3;
	for (int i = 0; i < 2; i++) {
		w.ports[i].wifi_ops = false;
		w.ports[i].ser_held = w.ports[i].needs_tx_reset = true;
	}
}

int main(void)
{
	/* Case 1 (Blocker #3): L1 SER restores both a normal active doze queue
	 * (qid=65) and a quarantined queue (qid=66, hybrid HW state 10/8192). */
	prep_ser();
	e.tcf.owner[0] = (struct zx133_tcf_owner){
		.qid = 65, .doze = true, .doze_quarantine = false,
		.saved_fill = 965, .saved_cap = 200065,
		.doze_fill = 10, .doze_cap = 4096,
	};
	fill_ram[65] = 10;
	cap_ram[65] = 4096;

	e.tcf.owner[1] = (struct zx133_tcf_owner){
		.qid = 66, .doze = true, .doze_quarantine = true,
		.saved_fill = 966, .saved_cap = 200066,
		.doze_fill = 10, .doze_cap = 4096,
	};
	fill_ram[66] = 10;
	cap_ram[66] = 8192;

	assert(zx279133_tcf_ser_locked(&e) == 0);
	assert(resets == 2 && !w.tcf_fenced);
	assert(!e.tcf.owner[0].doze && !e.tcf.owner[0].doze_quarantine);
	assert(e.tcf.owner[0].doze_fill == 0 && e.tcf.owner[0].doze_cap == 0);
	assert(e.tcf.owner[0].pace_off == 1 && fill_ram[65] == 965 && cap_ram[65] == 200065);
	assert(!e.tcf.owner[1].doze && !e.tcf.owner[1].doze_quarantine);
	assert(e.tcf.owner[1].doze_fill == 0 && e.tcf.owner[1].doze_cap == 0);
	assert(e.tcf.owner[1].pace_off == 1 && fill_ram[66] == 966 && cap_ram[66] == 200066);

	/* Case 2: Foreign policy tamper on non-quarantined doze queue causes
	 * SER to fail closed (-EUCLEAN, tcf_fenced=true, 0 TX resets). */
	prep_ser();
	e.tcf.owner[2] = (struct zx133_tcf_owner){
		.qid = 67, .doze = true, .doze_quarantine = false,
		.saved_fill = 967, .saved_cap = 200067,
		.doze_fill = 10, .doze_cap = 4096,
	};
	fill_ram[67] = 77;
	cap_ram[67] = 4096;
	assert(zx279133_tcf_ser_locked(&e) == -EUCLEAN);
	assert(w.tcf_fenced && resets == 0);
	assert(e.tcf.owner[2].doze && e.tcf.owner[2].pace_errors == 1);
	assert(fill_ram[67] == 77);

	/* Case 3: Corrupt/multicast QID (64) on o->doze fails closed (-EUCLEAN). */
	prep_ser();
	e.tcf.owner[3] = (struct zx133_tcf_owner){
		.qid = 64, .doze = true, .saved_fill = 964, .saved_cap = 200064,
		.doze_fill = 10, .doze_cap = 4096,
	};
	assert(zx279133_tcf_ser_locked(&e) == -EUCLEAN);
	assert(w.tcf_fenced && resets == 0 && e.tcf.owner[3].pace_errors == 1);

	puts("PASS: 778 L1 SER restores doze & quarantined queues, fences on tamper/bad QID");
	return 0;
}
'''
            unit = d / 'ser_doze.c'
            unit.write_text(regs + shim + funcs + cases)
            exe = d / 'ser_doze'
            cflags, ldflags = kcore_link_args('ferro-npu-kcore')
            subprocess.run(['cc', '-Wall', '-Wextra', '-Werror',
                            '-Wno-unused-function', '-std=gnu11', '-O2',
                            *cflags, '-I', d, '-I', ZTE_ETH, unit, *ldflags, '-o', exe], check=True)
            subprocess.run([exe], check=True, timeout=8)

    def test_c_mld_doze_rate_pending_gen_wake_and_escalation_order(self):
        with tempfile.TemporaryDirectory() as tmp:
            work = Path(tmp)
            build_sources(work)
            build_tcf_headers(work)
            wifi = (work / 'zx279133-wifi.c').read_text()
            hdr = (work / 'zx279133-wifi.h').read_text()
            woe = (work / 'zx279133-woe.c').read_text()
            stub = (HERE / 'hardware.h').read_text().split(
                'static int zx279133_np_wltbl_bssid_write_locked(')[0]
            tables = dual_sources(work / 'registers')
            tables = '\n'.join(
                line for line in tables.splitlines()
                if not line.startswith(('#define ZX279133_WIFI_VPORT_',
                                        '#define ZX279133_WIFI_DYN_'))
            )
            tcfq = (work / 'zx279133-tcf-queue.h').read_text()
            # Extend struct zx279133_eth and slot in hardware.h stub for 992 Race 4/6 fields.
            stub = stub.replace(
                'unsigned long dn_drop_packets, dn_xmit_packets, dn_xmit_bytes;',
                'unsigned long dn_drop_packets, dn_xmit_packets, dn_xmit_bytes, punt_enqueued, punt_completed;',
                1,
            )
            stub = stub.replace(
                'struct { bool enabled, initializing, reap_pending; } tcf;',
                'struct zx133_tcf_book tcf;\n\tint tcf_lock;\n\tbool qmg_prepared, woe_sch_prepared;',
                1,
            )
            stub = stub.replace('static int *lock_stack[3];', 'static int *lock_stack[4];', 1)
            stub = stub.replace('locked < 3', 'locked < 4', 1)
            extra_shims = r'''
#include <stdio.h>
#define ARRAY_SIZE(a) (sizeof(a) / sizeof((a)[0]))
#define lockdep_is_held(p) (locked > 0)
#define EXPORT_SYMBOL_GPL(x)
static char seq_log[64];
static int seq_pos;
static u32 last_fill, last_cap, mock_depth = 37;
static int mock_doze_ret;
static bool pending_saw_reg_lock, pending_saw_datapath_lock;
static void seq_push(const char *tag)
{
	while (*tag && seq_pos < (int)sizeof(seq_log) - 1)
		seq_log[seq_pos++] = *tag++;
	seq_log[seq_pos] = '\0';
}
static int mock_doze_apply(struct zx279133_eth *e,
			   const struct zx279133_wifi_sta_entry *s,
			   bool doze, u32 fill, u32 cap)
{
	last_fill = fill;
	last_cap = cap;
	seq_push(doze ? "D1" : "D0");
	if (!mock_doze_ret && s->sta_slot < ARRAY_SIZE(e->tcf.owner)) {
		struct zx133_tcf_owner *o = &e->tcf.owner[s->sta_slot];
		if (doze) {
			o->doze = true;
			o->saved_fill = 965;
			o->saved_cap = 200065;
			o->doze_fill = fill ? fill : 10;
			o->doze_cap = cap ? cap : 4096;
		} else {
			o->doze = false;
			o->doze_fill = 0;
			o->doze_cap = 0;
		}
	}
	return mock_doze_ret;
}
static int zx279133_tcf_doze_rate_tcf_locked(struct zx279133_eth *e,
					     const struct zx279133_wifi_sta_entry *s,
					     bool doze, u32 fill, u32 cap)
{
	assert(e == eth && !spinning && locked >= 2 && s->vport >= 17);
	return mock_doze_apply(e, s, doze, fill, cap);
}
static int zx279133_tcf_doze_rate_locked(struct zx279133_eth *e,
					 const struct zx279133_wifi_sta_entry *s,
					 bool doze, u32 fill, u32 cap)
{
	/* Both zx279133_mld5_program (datapath_lock + wifi_reg_lock => locked==2)
	 * and zx279133_mld_ps_set (+ wifi_retire_lock => locked==3) satisfy
	 * lockdep_assert_held(&eth->datapath_lock). */
	assert(e == eth && !spinning && locked >= 2 && s->vport >= 17);
	return mock_doze_apply(e, s, doze, fill, cap);
}
static int zx279133_tcf_doze_locked(struct zx279133_eth *e,
				    const struct zx279133_wifi_sta_entry *s,
				    bool doze)
{
	return zx279133_tcf_doze_rate_locked(e, s, doze, 0U, 0U);
}
static int zx279133_tcf_depth_tcf_locked(struct zx279133_eth *e, u16 qid, u32 *depth)
{
	assert(e == eth && !spinning && locked == 2 && qid == 65);
	for (int i = 0; i < locked; i++) {
		if (lock_stack[i] == &zx279133_wifi_reg_lock)
			pending_saw_reg_lock = true;
		if (lock_stack[i] == &eth->datapath_lock)
			pending_saw_datapath_lock = true;
	}
	*depth = mock_depth;
	return 0;
}
'''
            # Wrap zx279133_np_mld_ps_locked to record I1/I0 order vs D1/D0.
            mld_ps_fn = body(wifi, 'static int zx279133_mld_ps_set(')
            mld_ps_fn = mld_ps_fn.replace(
                'zx279133_np_mld_ps_locked(',
                'traced_np_mld_ps_locked(',
            )
            traced_wrapper = r'''
static int traced_np_mld_ps_locked(struct zx279133_eth *e, u8 vport,
				   const u8 *bssid, u8 bss_idx, u32 policy,
				   u8 band_idx, bool asleep)
{
	seq_push(asleep ? "I1" : "I0");
	return zx279133_np_mld_ps_locked(e, vport, bssid, bss_idx, policy,
					 band_idx, asleep);
}
'''
            pre_idm = wifi[:wifi.index('void zx279133_wifi_idm_egress_xmit(')]
            idm_fwds = pre_idm.rsplit('\n}\n', 1)[1]
            hdr_fwds = (
                'int zx279133_wifi_peer_port(struct zx279133_eth *eth, const u8 *mac, u16 *port);\n'
                'static struct net_device *zx279133_mtk_woe_vport_ndev_rcu(const struct zx279133_eth *eth, u8 vport);\n'
            )
            cases = r'''
static void setup_sta(bool tcf_on)
{
	memset(eth, 0, sizeof(*eth));
	memset(bss_rows, 0xa5, sizeof(bss_rows));
	memset(ssids, 0x3c, sizeof(ssids));
	for (int i = 0; i < ZX279133_WIFI_MAX_WCIDS; i++)
		eth->wifi_stas[i].sta_slot = ZX279133_WIFI_MAX_STA_SLOTS;
	individual_port = 1;
	eth->woe_ops = &zx279133_mtk_woe_ops;
	eth->hardware_prepared = eth->qmg_prepared = eth->woe_sch_prepared = true;
	eth->wifi_woe_hw_active = eth->wifi_woe_ppu_armed = true;
	eth->ppu_wifi_d17_loaded = true;
	eth->tcf.enabled = tcf_on;
	ap = (struct net_device){
		.ifindex = 8, .running = true, .carrier = true, .bridge = true,
		.flags = BR_HAIRPIN_MODE | BR_MULTICAST_TO_UNICAST,
		.dev_addr = {2, 1, 2, 3, 4, 5},
	};
	*parent = (struct zx279133_wifi_slot){
		.used = true, .up = true, .ndev = &ap, .ifindex = 8,
		.vport = 16, .hairpin_cpu = true, .mc2uc = true,
	};
	assert(zte_wifi_mld_add_ps(&ap, primary, 4, 1, first, true, 1, false) == 17);
	mutex_lock(&eth->datapath_lock);
	assert(!zx279133_mld5_program(eth, sta));
	mutex_unlock(&eth->datapath_lock);
	sta->zcam_valid = sta->hw_programmed = true;
	sta->dirty = false;
	if (tcf_on)
		assert(zx133_tcf_pin(&eth->tcf, sta) == 0);
	seq_pos = 0;
	seq_log[0] = '\0';
	mock_doze_ret = 0;
	pending_saw_reg_lock = false;
	pending_saw_datapath_lock = false;
}

int main(void)
{
	u32 pend = 999;

	/* 1. 256M / non-TCF fast exit: lockless -EOPNOTSUPP. */
	setup_sta(false);
	assert(zte_wifi_mld_tcf_doze_rate_gen(1, 17, first, out->mld_gen, 12, 4096) == -EOPNOTSUPP);
	assert(zte_wifi_mld_tcf_pending_gen(1, 17, first, out->mld_gen, &pend) == -EOPNOTSUPP);
	assert(pend == 0 && !locked && !spinning && !reading);

	/* 2. Active TCF: doze_rate_gen validates gen, passes fill/cap, updates live. */
	setup_sta(true);
	assert(zte_wifi_mld_tcf_doze_rate_gen(1, 17, first, 0, 12, 4096) == -ESTALE);
	assert(zte_wifi_mld_tcf_doze_rate_gen(1, 17, first, out->mld_gen + 1, 12, 4096) == -ESTALE);
	assert(zte_wifi_mld_tcf_doze_rate_gen(1, 17, first, out->mld_gen, 14, 8192) == 0);
	assert(last_fill == 14 && last_cap == 8192 && strcmp(seq_log, "D1") == 0);

	/* 3. pending_gen skips BOTH wifi_reg_lock and datapath_lock (Race 6) & returns RAM 1 depth. */
	assert(zte_wifi_mld_tcf_pending_gen(1, 17, first, 0, &pend) == -ESTALE && pend == 0);
	assert(zte_wifi_mld_tcf_pending_gen(1, 17, first, out->mld_gen, &pend) == 0);
	assert(pend == 37 && !pending_saw_reg_lock && !pending_saw_datapath_lock && !locked);

	/* 4. Fast wake from TCF micro-doze (r36[29] clear): D0 BEFORE I0 (D0I0). */
	seq_pos = 0;
	seq_log[0] = '\0';
	assert(zte_wifi_mld_ps_set_gen(1, 17, first, false, out->mld_gen) == 0);
	assert(strcmp(seq_log, "D0I0") == 0);

	/* 5. Iron Rule #4 escalation from active micro-doze to IDM PS (asleep=true): I1 BEFORE D0 (I1D0). */
	assert(zte_wifi_mld_tcf_doze_rate_gen(1, 17, first, out->mld_gen, 10, 4096) == 0);
	seq_pos = 0;
	seq_log[0] = '\0';
	assert(zte_wifi_mld_ps_set_gen(1, 17, first, true, out->mld_gen) == 0);
	assert(strcmp(seq_log, "I1D0") == 0);
	assert(sta->mld_ps && out->mld_ps_active);
	/* While IDM-fenced, doze_rate_gen returns -EOPNOTSUPP. */
	assert(zte_wifi_mld_tcf_doze_rate_gen(1, 17, first, out->mld_gen, 10, 4096) == -EOPNOTSUPP);

	/* 6. Wake from IDM PS (was_ps_active=true, WOESCH already restored): ERAM-only I0. */
	seq_pos = 0;
	seq_log[0] = '\0';
	assert(zte_wifi_mld_ps_set_gen(1, 17, first, false, out->mld_gen) == 0);
	assert(strcmp(seq_log, "I0") == 0);

	/* 7. Clean non-EUCLEAN error maps to -EOPNOTSUPP without retiring STA;
	 *    -EUCLEAN retires STA for quarantine/unpin path. */
	setup_sta(true);
	mock_doze_ret = -EIO;
	assert(zte_wifi_mld_tcf_doze_rate_gen(1, 17, first, out->mld_gen, 10, 4096) == -EOPNOTSUPP);
	assert(sta->valid && !sta->dirty);
	mock_doze_ret = -EUCLEAN;
	assert(zte_wifi_mld_tcf_doze_rate_gen(1, 17, first, out->mld_gen, 10, 4096) == -EUCLEAN);
	assert(!sta->valid && sta->dirty && out->mld_ps_errors == 1);

	assert(!locked && !reading && !spinning);
	puts("PASS: 778 doze_rate_gen, pending_gen, D0I0 fast wake & I1D0 escalation");
	return 0;
}
'''
            parts = [
                PS_PREFIX,
                body(hdr, 'struct zx279133_wifi_sta_entry {', '};'),
                body(hdr, 'struct zx279133_wifi_ta_alias {', '};')
                if 'struct zx279133_wifi_ta_alias {' in hdr else '',
                body(hdr, 'struct zx279133_wifi_ba_entry {', '};'),
                body(hdr, 'struct zx279133_mld_retire {', '};'),
                body(tcfq, 'struct zx133_tcf_owner {', '};'),
                body(tcfq, 'struct zx133_tcf_book {', '};'),
                stub, PS_FIXTURE,
                extra_shims,
                tables,
                body(tcfq, 'static inline u8 zx133_tcf_default('),
                body(tcfq, 'static inline bool\nzx133_tcf_matches('),
                body(tcfq, 'static inline int\nzx133_tcf_pin('),
                body(tcfq, 'static inline int zx133_tcf_route('),
                body(woe, 'bool zte_woe_any_enabled('),
                hdr_fwds, idm_fwds,
                body(wifi, 'void zx279133_wifi_idm_egress_xmit('),
                body(wifi, 'static inline u32\nzx279133_wifi_slot_policy_flags('),
                body(wifi, 'static bool zx279133_wifi_sta_ready('),
                body(wifi, 'static inline u32 zx279133_wifi_mac_hash('),
                body(wifi, 'static void zx279133_wifi_sta_hash_unlink_locked('),
                body(wifi, 'static void zx279133_wifi_sta_hash_link_locked('),
                body(wifi, 'static bool zx279133_wifi_sta_pending('),
                body(wifi, 'static bool zx279133_mld5_policy_ready('),
                body(wifi, 'static bool zx279133_mld5_eligible('),
                body(wifi, 'static void zx279133_wifi_ta_alias_invalidate_sta_locked(')
                if 'static void zx279133_wifi_ta_alias_invalidate_sta_locked(' in wifi else '',
                body(wifi[wifi.index('/* Shared by AP link removal'):],
                     'static void zx279133_mld5_retire('),
                body(wifi, 'int zte_wifi_mld_add_ps('),
                body(wifi, 'int zte_wifi_mld_add('),
                body(wifi, 'static int zx279133_mld5_program('),
                body(wifi, 'void zx279133_mld5_drain_complete('),
                body(wifi, 'static bool zx279133_mld_ps_owned('),
                body(wifi, 'int zte_wifi_mld_generation('),
                traced_wrapper,
                mld_ps_fn,
                body(wifi, 'int zte_wifi_mld_tcf_doze_gen('),
                body(wifi, 'int zte_wifi_mld_ps_set_gen('),
                body(wifi, 'int zte_wifi_mld_ps_set('),
                body(wifi, 'int zte_wifi_mld_tcf_doze_rate_gen('),
                body(wifi, 'int zte_wifi_mld_tcf_pending_gen('),
                body(wifi, 'int zx279133_wifi_peer_port('),
                body(wifi, 'static struct net_device *\nzx279133_mtk_woe_vport_ndev_rcu('),
                cases,
            ]
            # Verify debugfs fields present in patched zx279133_tcf_debugfs_show.
            dbg = body(wifi, 'static int zx279133_tcf_debugfs_show(')
            for field in ('woesch_cfg=0x%x', 'woesch_fill_time=0x%x',
                          'quarantine=%u', 'hw_fill=%u', 'hw_cap=%u',
                          'saved_fill=%u', 'saved_cap=%u',
                          'doze_fill=%u', 'doze_cap=%u'):
                self.assertIn(field, dbg)

            unit = work / 'mld_778.c'
            unit.write_text('\n'.join(parts))
            exe = work / 'mld_778'
            cflags, ldflags = kcore_link_args('ferro-npu-kcore')
            subprocess.run(['cc', '-std=c11', '-Wall', '-Wextra', '-Werror',
                            '-Wno-unused-function', '-Wno-unused-variable',
                            *cflags, unit, *ldflags, '-o', exe], check=True, cwd=work)
            subprocess.run([exe], check=True, cwd=work, timeout=8)


if __name__ == '__main__':
    unittest.main()
