#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Host verification for BTTL SEC 64B zero-copy, rfc4106 zc_inpl, and split-PD0 (patch 263)."""
from pathlib import Path
import re
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[2]
PATCH_DIR = ROOT / "target/linux/zte/patches-7.3"

SEC_PATCHES = (
    "257-crypto-zx279133-ipsec.patch",
    "258-crypto-zx279133-ipsec-ktls-opt.patch",
    "259-crypto-zx279133-ipsec-lazy-bpool.patch",
    "261-crypto-zx279133-ipsec-backlog.patch",
    "263-crypto-zx279133-ipsec-zerocopy-and-split-pd0.patch",
)

SEC_TARGETS = (
    "drivers/crypto/zte/zx279133-ipsec.c",
    "include/uapi/linux/zx279133_sec.h",
    "include/uapi/crypto/cryptodev.h",
)


def _extract_selected_hunks(patch_bytes: bytes, targets: tuple[str, ...]) -> list[bytes]:
    blocks = re.split(rb"(?m)(?=^--- (?:a/|/dev/null))", patch_bytes)
    return [
        b
        for b in blocks
        if any((f"+++ b/{t}\n").encode() in b for t in targets)
    ]


def _strip_c_comments_and_strings(src: str) -> str:
    out: list[str] = []
    i = 0
    n = len(src)
    while i < n:
        ch = src[i]
        if ch == "/" and i + 1 < n and src[i + 1] == "/":
            j = src.find("\n", i)
            if j == -1:
                break
            out.append("\n")
            i = j + 1
        elif ch == "/" and i + 1 < n and src[i + 1] == "*":
            j = src.find("*/", i + 2)
            if j == -1:
                raise AssertionError("unterminated C block comment")
            out.append("\n" * src[i : j + 2].count("\n"))
            i = j + 2
        elif ch in ('"', "'"):
            q = ch
            i += 1
            while i < n:
                if src[i] == "\\":
                    i += 2
                elif src[i] == q:
                    i += 1
                    break
                else:
                    i += 1
            out.append(" ")
        else:
            out.append(ch)
            i += 1
    return "".join(out)


def _extract_function(src: str, signature_prefix: str) -> str:
    start = src.index(signature_prefix)
    brace = src.index("{", start)
    depth = 0
    i = brace
    n = len(src)
    while i < n:
        ch = src[i]
        if ch == "/" and i + 1 < n and src[i + 1] == "/":
            j = src.find("\n", i)
            i = n if j == -1 else j + 1
            continue
        if ch == "/" and i + 1 < n and src[i + 1] == "*":
            j = src.find("*/", i + 2)
            if j == -1:
                raise AssertionError("unterminated block comment")
            i = j + 2
            continue
        if ch in ('"', "'"):
            q = ch
            i += 1
            while i < n:
                if src[i] == "\\":
                    i += 2
                elif src[i] == q:
                    i += 1
                    break
                else:
                    i += 1
            continue
        if ch == "{":
            depth += 1
        elif ch == "}":
            depth -= 1
            if depth == 0:
                return src[start : i + 1]
        i += 1
    raise AssertionError(f"unclosed function body for {signature_prefix}")


class BttlSecZeroCopyAndSplitPd0Test(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls._tmpdir = tempfile.TemporaryDirectory(prefix="bttl-sec-zc-")
        cls.addClassCleanup(cls._tmpdir.cleanup)
        cls.work = Path(cls._tmpdir.name)
        for rel in SEC_TARGETS:
            (cls.work / rel).parent.mkdir(parents=True, exist_ok=True)

        for idx, name in enumerate(SEC_PATCHES):
            patch_path = PATCH_DIR / name
            if not patch_path.is_file():
                raise AssertionError(f"missing patch: {patch_path}")
            raw = patch_path.read_bytes()
            selected = _extract_selected_hunks(raw, SEC_TARGETS)
            if not selected:
                raise AssertionError(f"no SEC hunks found in {name}")

            if idx > 0:
                dry = subprocess.run(
                    ["patch", "--dry-run", "-p1", "-f", "-F", "0"],
                    cwd=cls.work,
                    input=b"".join(selected),
                    capture_output=True,
                    check=False,
                )
                out = dry.stdout.decode(errors="replace")
                err = dry.stderr.decode(errors="replace")
                if dry.returncode != 0 or "fuzz" in out.lower() or "offset" in out.lower():
                    raise AssertionError(
                        f"{name} failed -F 0 zero-offset dry-run:\n"
                        f"rc={dry.returncode}\nstdout={out}\nstderr={err}"
                    )

            for block in selected:
                res = subprocess.run(
                    ["patch", "-p1", "-f", "-F", "0"],
                    cwd=cls.work,
                    input=block,
                    capture_output=True,
                    check=False,
                )
                if res.returncode != 0:
                    raise AssertionError(
                        f"{name} failed to apply:\n"
                        f"{res.stdout.decode(errors='replace')}\n"
                        f"{res.stderr.decode(errors='replace')}"
                    )

        cls.patch263 = (PATCH_DIR / SEC_PATCHES[-1]).read_text(encoding="utf-8")
        cls.src = (cls.work / "drivers/crypto/zte/zx279133-ipsec.c").read_text(encoding="utf-8")
        cls.clean = _strip_c_comments_and_strings(cls.src)

    def test_patch263_hygiene_and_c_balance(self):
        # No trailing whitespace on any added line in patch 263.
        for lineno, line in enumerate(self.patch263.splitlines(), 1):
            if line.startswith("+") and not line.startswith("+++"):
                self.assertFalse(
                    line.endswith(" ") or line.endswith("\t"),
                    f"trailing whitespace on added line {lineno}: {line!r}",
                )

        # Balanced braces, parens, and brackets across the entire post-263 driver.
        stack: list[tuple[str, int]] = []
        pairs = {"{": "}", "(": ")", "[": "]"}
        close_to_open = {v: k for k, v in pairs.items()}
        lineno = 1
        for ch in self.clean:
            if ch == "\n":
                lineno += 1
            elif ch in pairs:
                stack.append((ch, lineno))
            elif ch in close_to_open:
                self.assertTrue(stack, f"unmatched {ch} at line {lineno}")
                top, top_line = stack.pop()
                self.assertEqual(
                    top,
                    close_to_open[ch],
                    f"mismatch {top} (L{top_line}) vs {ch} (L{lineno})",
                )
        self.assertEqual(stack, [], f"unclosed delimiters: {stack}")

        # Verify every new/moved static helper is defined before its first use.
        for fn in (
            "zx_can_zerocopy_src",
            "zx_can_zerocopy_dst_hw",
            "zx_pd0_ring_lock",
            "zx_pd0_fifo_lock",
            "zx_pd0_backlog",
            "zx_pd0_mux_pending",
            "zx_pd0_mux_active",
            "zx_pd0_irq_needed",
            "zx_pd0_irq_kick_async",
            "zx_pd0_irq_sync_locked",
            "zx_pd0_irq_sync",
            "zx_pd0_max_inflight",
            "zx_slot_alloc_locked",
            "zx_slot_put_free_locked",
            "zx_slot_free_locked",
            "zx_drain_pd0_mux_ring_dir",
            "zx_gcm_aead_init",
            "zx_gcm_aead_exit",
            "zx_gcm_bpool_prewarm",
            "zx_hw_reset_sem_free_action",
        ):
            m_def = re.search(rf"^static [^\n]*\b{fn}\s*\(", self.src, re.M)
            self.assertIsNotNone(m_def, f"missing definition of {fn}")
            def_line = self.src.count("\n", 0, m_def.start()) + 1
            for m in re.finditer(rf"\b{fn}\b", self.clean):
                use_line = self.clean.count("\n", 0, m.start()) + 1
                self.assertGreaterEqual(
                    use_line,
                    def_line,
                    f"{fn} used at line {use_line} before definition at line {def_line}",
                )

    def test_true_64b_dcache_line_and_src_zerocopy_helper(self):
        self.assertIn("#include <linux/cache.h>", self.src)
        self.assertIn("unsigned int dcache_line;", self.src)

        probe_fn = _extract_function(self.src, "static int zx279133_ipsec_probe(")
        self.assertIn(
            "priv->dcache_line = max_t(unsigned int, cache_line_size(), 64U);",
            probe_fn,
        )

        dst_fn = _extract_function(self.src, "static inline bool zx_can_zerocopy_dst_hw(")
        self.assertIn("align = priv->dcache_line;", dst_fn)
        self.assertNotIn("dma_get_cache_alignment()", dst_fn)

        src_fn = _extract_function(self.src, "static inline bool zx_can_zerocopy_src(")
        self.assertIn("va && span > 0", src_fn)
        self.assertIn("IS_ALIGNED((unsigned long)va, 16U) || priv->hw_unaligned_dma_ok", src_fn)
        self.assertNotIn("dma_get_cache_alignment", src_fn)
        self.assertNotIn("zx_can_zerocopy_buf", self.clean)

    def test_rfc4106_zc_inplace_and_ktls_gcm_guard(self):
        gcm_fn = _extract_function(self.src, "static int zx_gcm_aes_crypt_common(")

        # rfc4106 zc_inpl requires all safety predicates and stays strictly under req->src == req->dst.
        self.assertIn("bool rfc4106_inpl_ok = is_rfc4106 && full_va &&", gcm_fn)
        self.assertIn("priv->hw_unaligned_dma_ok &&", gcm_fn)
        self.assertIn("priv->dcache_line <= SMP_CACHE_BYTES &&", gcm_fn)
        self.assertIn("total_span >= priv->dcache_line;", gcm_fn)
        self.assertIn("if (zx_can_zerocopy_dst_hw(priv, pay_va, pay_span,\n\t\t\t\t\t\t   pay_va) ||\n\t\t\t    rfc4106_inpl_ok)", gcm_fn)
        self.assertIn("atomic64_inc(&priv->gcm_zc_inplace);", gcm_fn)

        # Split-SG (req->src != req->dst) must never use rfc4106_inpl_ok.
        split_idx = gcm_fn.index("} else {\n\t\t\tvoid *src_pay_va = zx_sg_contiguous_ptr(")
        self.assertNotIn("rfc4106_inpl_ok", gcm_fn[split_idx:])

        # Read-only src paths use zx_can_zerocopy_src() (eliminating <128B pool bounces).
        self.assertIn("zx_can_zerocopy_src(priv, src_pay_va,\n\t\t\t\t\t\t       pay_in_len)", gcm_fn)
        self.assertIn("bool src_ok = zx_can_zerocopy_src(priv, src_pay_va,\n\t\t\t\t\t\t\t  pay_in_len);", gcm_fn)

        # Simulate DMA path classification for realistic XFRM ESP vs kTLS records.
        def classify(is_rfc4106: bool, same_sg: bool, va: int, sg_pay_off: int, pay_span: int,
                     dcache_line: int = 64, smp_cache: int = 64, unaligned_ok: bool = True) -> str:
            total_span = sg_pay_off + pay_span
            if same_sg and (va % dcache_line == 0) and (total_span % dcache_line == 0):
                return "zc_full"
            if same_sg:
                pay_va = va + sg_pay_off
                dst_aligned = (pay_va % dcache_line == 0) and (pay_span % dcache_line == 0)
                rfc_ok = (is_rfc4106 and unaligned_ok and dcache_line <= smp_cache
                          and total_span >= dcache_line)
                if dst_aligned or rfc_ok:
                    return "zc_inpl"
                if pay_span > 0 and unaligned_ok:
                    return "half_src"
            return "pool"

        # XFRM ESP unaligned IPv4 skb (+2B NET_IP_ALIGN + 20B IP + 16B ESP = unaligned), 1400B & 64B payloads
        self.assertEqual(classify(True, True, 0x80000016, 16, 1416), "zc_inpl")
        self.assertEqual(classify(True, True, 0x80000016, 16, 64), "zc_inpl")
        # Tiny XFRM ESP (<64B total_span) falls back safely to half_src (not zc_inpl, not pool)
        self.assertEqual(classify(True, True, 0x80000016, 16, 32), "half_src")
        # Shared-pfrag kTLS gcm(aes) at unaligned +5 / +16406 MUST NEVER take zc_inpl
        self.assertEqual(classify(False, True, 0x80000005, 13, 1400), "half_src")
        self.assertEqual(classify(False, True, 0x80004016, 13, 40), "half_src")
        # 64B-aligned gcm(aes) payload takes zc_inpl
        self.assertEqual(classify(False, True, 0x80000040 - 13, 13, 128), "zc_inpl")

    def test_bpool_prewarm_chunked_alloc_dedup_and_kmalloc_alignment(self):
        # Active GCM TFM tracking + sleepable setkey prewarm + idle reclaim suppression
        self.assertIn("atomic_t gcm_active_tfms;", self.src)
        init_fn = _extract_function(self.src, "static int zx_gcm_aead_init(")
        exit_fn = _extract_function(self.src, "static void zx_gcm_aead_exit(")
        prewarm_fn = _extract_function(self.src, "static void zx_gcm_bpool_prewarm(")
        self.assertIn("atomic_inc(&priv->gcm_active_tfms);", init_fn)
        self.assertIn("atomic_dec_and_test(&priv->gcm_active_tfms)", exit_fn)
        self.assertIn("zx_bpool_mark_idle_locked(priv);", exit_fn)
        self.assertIn("zx_bpool_ensure(priv, false);", prewarm_fn)

        for setkey_sig in (
            "static int zx_gcm_aes_setkey(",
            "static int zx_rfc4106_gcm_aes_setkey(",
        ):
            fn = _extract_function(self.src, setkey_sig)
            self.assertIn("zx_gcm_bpool_prewarm(READ_ONCE(zx_global_dev));", fn)

        for alg in ("zx_gcm_aead_alg", "zx_rfc4106_gcm_aead_alg"):
            idx = self.src.index(f"static struct aead_alg {alg} = {{")
            block = self.src[idx : idx + 600]
            self.assertIn(".init\t\t= zx_gcm_aead_init,", block)
            self.assertIn(".exit\t\t= zx_gcm_aead_exit,", block)

        mark_idle = _extract_function(self.src, "static void zx_bpool_mark_idle_locked(")
        rel_idle = _extract_function(self.src, "static int zx_bpool_release_idle(")
        self.assertIn("!atomic_read(&priv->gcm_active_tfms)", mark_idle)
        self.assertIn("atomic_read(&priv->gcm_active_tfms) > 0", rel_idle)

        # Chunked WC bpool_src (16-slot = 320 KiB chunks, no order-10 giant alloc) + cleanup
        self.assertRegex(self.src, r"#define\s+ZX_BOUNCE_SRC_CHUNK_SLOTS\s+16U\b")
        binit = _extract_function(self.src, "static int zx_bpool_init_locked(")
        bdest = _extract_function(self.src, "static void zx_bpool_destroy_locked(")
        self.assertIn("ZX_BOUNCE_SRC_CHUNK_SLOTS", binit)
        self.assertIn("bpool_src_chunks", binit)
        self.assertIn("bpool_src_chunks", bdest)
        self.assertIn("dma_free_wc(", bdest)
        self.assertNotIn("for (n = want; n >= 16U; n >>= 1)", binit)

        # Deduplicated zx_bpool_alloc() and ARCH_DMA_MINALIGN kmalloc fallbacks
        gcm_fn = _extract_function(self.src, "static int zx_gcm_aes_crypt_common(")
        self.assertIn("bool bpool_tried = false;", gcm_fn)
        self.assertIn("if (!zc_mapped && !bpool_tried && priv->gcm_dual_dma_ok &&", gcm_fn)
        self.assertIn("kmalloc(ALIGN(pay_span, ARCH_DMA_MINALIGN),", gcm_fn)
        self.assertIn("kmalloc(ALIGN(buf_len, ARCH_DMA_MINALIGN), gfp);", gcm_fn)
        self.assertNotIn("kmalloc(pay_span,", gcm_fn)
        self.assertNotIn("kmalloc(buf_len,", gcm_fn)

    def test_1q_mux_irq_gating_and_secmon_pd1_invariant(self):
        needed = _extract_function(self.src, "static inline bool zx_pd0_irq_needed(")
        kick = _extract_function(self.src, "static void zx_pd0_irq_kick_async(")
        max_inf = _extract_function(self.src, "static inline u32 zx_pd0_max_inflight(")
        reg = _extract_function(self.src, "static int zx279133_ipsec_register_algs(")
        sec_open = _extract_function(self.src, "static int zx_sec_dev_open(")
        sec_rel = _extract_function(self.src, "static int zx_sec_dev_release(")
        cdev_alloc = _extract_function(self.src, "static struct zx_cdev_file *zx_cdev_alloc_file(")
        cdev_free = _extract_function(self.src, "static void zx_cdev_free_file(")
        autoselect = _extract_function(self.src, "static void zx_sec_autoselect_queue(")

        self.assertIn("priv->sec_dedicated_q || !zx_pd0_mux_active(priv)", needed)
        self.assertIn("if (likely(priv->sec_dedicated_q || !zx_pd0_mux_active(priv)))", kick)
        self.assertIn("if (unlikely(zx_pd0_mux_active(priv)))", max_inf)
        self.assertIn("return priv->max_hw_inflight;", max_inf)

        # Clean IRQ transitions on alg registration and userspace fd open/release
        self.assertIn("zx_pd0_irq_sync(priv);", reg)
        self.assertIn("zx_pd0_irq_sync(priv);", sec_rel)
        self.assertIn("zx_pd0_irq_sync(priv);", cdev_free)

        # Ratchet: in 1Q-Mux open paths, zx_pd0_irq_sync_locked runs inside
        # tasklet_disable/enable and tasklet_schedule runs after percpu_up_write
        # so requests backlogged while hw_reset_sem was write-locked cannot hang.
        for name, fn_body in (("zx_sec_dev_open", sec_open), ("zx_cdev_alloc_file", cdev_alloc)):
            p_dw = fn_body.index("percpu_down_write(&priv->hw_reset_sem);")
            p_dis = fn_body.index("tasklet_disable(&priv->done_tasklet);", p_dw)
            p_sync = fn_body.index("zx_pd0_irq_sync_locked(priv);", p_dis)
            p_en = fn_body.index("tasklet_enable(&priv->done_tasklet);", p_sync)
            p_uw = fn_body.index("percpu_up_write(&priv->hw_reset_sem);", p_en)
            p_sch = fn_body.index("tasklet_schedule(&priv->done_tasklet);", p_uw)
            self.assertTrue(
                p_dw < p_dis < p_sync < p_en < p_uw < p_sch,
                f"{name}: unexpected 1Q-Mux open sync/backlog wakeup sequence",
            )

        # Hardware safety invariant: never enable PD1 on secmon silicon
        self.assertIn('"zte,zx279133-secmon"', autoselect)
        self.assertIn("bool force_mux = READ_ONCE(force_mux_pd0) || secmon;", autoselect)

    def test_split_pd0_locks_percpu_rwsem_drain_batch_and_barriers(self):
        # Split slot geometry + cacheline-aligned locks
        self.assertRegex(self.src, r"#define\s+ZX_DRAIN_BATCH\s+64U\b")
        self.assertRegex(self.src, r"#define\s+ZX_PD0_DIR_SLOTS\s+\(ZX_PD0_SLOTS / 2U\)")
        self.assertRegex(self.src, r"#define\s+ZX_PD0_ENC_BASE\s+0U\b")
        self.assertRegex(self.src, r"#define\s+ZX_PD0_DEC_BASE\s+ZX_PD0_DIR_SLOTS\b")

        for field in (
            "spinlock_t enc_ring_lock ____cacheline_aligned_in_smp;",
            "spinlock_t enc_fifo_lock ____cacheline_aligned_in_smp;",
            "spinlock_t dec_ring_lock ____cacheline_aligned_in_smp;",
            "spinlock_t dec_fifo_lock ____cacheline_aligned_in_smp;",
            "atomic_t pd0_async_inflight ____cacheline_aligned_in_smp;",
            "spinlock_t irq_mask_lock ____cacheline_aligned_in_smp;",
            "spinlock_t bpool_lock ____cacheline_aligned_in_smp;",
            "spinlock_t pd1_lock ____cacheline_aligned_in_smp;",
            "struct percpu_rw_semaphore hw_reset_sem;",
        ):
            self.assertIn(field, self.src)

        # Zero legacy rw_semaphore or global ring_lock / fifo0_lock / bare wmb() in code
        self.assertIn("#include <linux/percpu-rwsem.h>", self.src)
        self.assertNotIn("#include <linux/rwsem.h>", self.src)
        for forbidden in (
            r"\bfifo0_lock\b",
            r"\bpriv->ring_lock\b",
            r"\bpriv->free_(?:ring|head|tail|count)\b",
            r"\bpriv->backlog\b",
            r"\bpd0_mux_(?:ring|head|tail|count)\b",
            r"(?<!percpu_)down_read(?:_trylock)?\s*\(",
            r"(?<!percpu_)up_read\s*\(",
            r"(?<!percpu_)down_write\s*\(",
            r"(?<!percpu_)up_write\s*\(",
            r"\binit_rwsem\b",
            r"\brwsem_is_contended\b",
            r"(?<![A-Za-z0-9_])wmb\s*\(",
            r"\batomic_dec_if_positive\b",
        ):
            self.assertIsNone(
                re.search(forbidden, self.clean),
                f"forbidden legacy pattern remained in code: {forbidden}",
            )

        # percpu_rw_semaphore lifecycle paired with devm cleanup
        probe_fn = _extract_function(self.src, "static int zx279133_ipsec_probe(")
        free_fn = _extract_function(self.src, "static void zx_hw_reset_sem_free_action(")
        self.assertIn("percpu_init_rwsem(&priv->hw_reset_sem)", probe_fn)
        self.assertIn("devm_add_action_or_reset(dev, zx_hw_reset_sem_free_action, priv)", probe_fn)
        self.assertIn("percpu_free_rwsem(&priv->hw_reset_sem);", free_fn)

        # Drain loop uses readl_relaxed + single dma_rmb + batched atomic_sub outside ring_lock
        drain_fn = _extract_function(self.src, "static void zx_drain_fifo_dir(")
        self.assertIn("readl_relaxed(priv->fifo_base + pop_off)", drain_fn)
        self.assertNotIn("readl(priv->fifo_base + pop_off)", drain_fn)

        comp_fn = _extract_function(self.src, "static void zx_pd0_complete_hw_slots(")
        self.assertIn("dma_rmb();", comp_fn)
        unlock_pos = comp_fn.index("spin_unlock_irqrestore(rlock, flags);")
        sub_pos = comp_fn.index("atomic_sub((int)claimed, &priv->pd0_async_inflight);")
        self.assertGreater(sub_pos, unlock_pos, "batched atomic_sub must run outside ring lock")

        # WC descriptor doorbells use dma_wmb()
        stage_fn = _extract_function(self.src, "static u32 zx_ipsec_stage_desc(")
        self.assertIn("dma_wmb();", stage_fn)

        # Preserve zx-sec-ctl debugfs stats format compatibility
        stats_fn = _extract_function(self.src, "static int zx_dbg_stats_show(")
        self.assertIn("pd0_slots_free : %u / %u (sw_enc=%u sw_dec=%u)", stats_fn)
        self.assertIn("gcm_dma_paths  : zc_full=%lld zc_inpl=%lld zc_dual=%lld half_dst=%lld half_src=%lld pool=%lld kmalloc=%lld", stats_fn)
        self.assertIn("pd0_hw_fifo    : in_cnt=%u/%u done=%u/%u irqs=%lld tasklets=%lld full=%lld", stats_fn)


if __name__ == "__main__":
    unittest.main()
