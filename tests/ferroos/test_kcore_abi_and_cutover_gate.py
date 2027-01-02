#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""1-Second Automated Kernel ABI & Zero-C Cutover Ratchet Gate.

Fast, zero-network, deterministic invariants guarding the FerroOS Wi-Fi + NPU
full-stack Rust architecture:
  1. `package/zte/ferro-kcore`: zero external deps, exact 6-crate topology,
     kernel-safe release profile (opt-level=2, lto="fat", panic="abort", no strip="symbols").
  2. `scripts/zwrt/build-ferro-kcore.sh`: executable, bash -n clean, safe Cortex-A53
     softfloat RUSTFLAGS (never -fp-armv8 / -crypto), and all 5 fail-closed ELF ABI gates.
  3. Kbuild plumbing: mt76 Makefile builds ferro_wifi_kcore.o.prebuilt; target/linux/zte/Makefile
     hooks Ferro/CompileAllKcores (NPU, SEC, PON, FTTR) in Kernel/CompileModules &
     Kernel/CompileImage without polluting KERNEL_FILE_DEPENDS with ferro-kcore.
  4. `package/ferro/ferro-rs`: zero external deps + frozen 3,224-byte `struct zte_pon_shm`
     header + preserved `zx279133_sec.h` UAPI header.
  5. Dead legacy C files stay deleted and are never reintroduced.
  6. `sqm-npu.config` defaults prevent OLT overshoot and PLCR 4095 roller-coaster.
  7. GitHub workflow & mirror are byte-identical and exercise `ferro-kcore` + softfloat target.
"""
from __future__ import annotations

from pathlib import Path
import re
import shutil
import stat
import subprocess
import sys
import tomllib
import unittest

sys.dont_write_bytecode = True

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tests"))
from ferro_test_bin import parse_uci_file

FERRO_KCORE_DIR = ROOT / "package/zte/ferro-kcore"
FERRO_KCORE_TOML = FERRO_KCORE_DIR / "Cargo.toml"
FERRO_KCORE_LOCK = FERRO_KCORE_DIR / "Cargo.lock"
BUILD_KCORE_SH = ROOT / "scripts/zwrt/build-ferro-kcore.sh"
MT76_MK = ROOT / "package/kernel/mt76/Makefile"
ZTE_TARGET_MK = ROOT / "target/linux/zte/Makefile"
ZTE_RS_LOCK = ROOT / "package/ferro/ferro-rs/Cargo.lock"
PON_SHM_H = ROOT / "package/zte/zte-pon-tools/src/zte_pon_shm.h"
SEC_UAPI_H = ROOT / "package/zte/zx-sec-ctl/src/zx279133_sec.h"
SQM_NPU_CFG = ROOT / "package/zte/sqm-npu-policy/files/sqm-npu.config"
WORKFLOW_MAIN = ROOT / ".github/workflows/build-istoreos-g100s.yml"
WORKFLOW_MIRROR = ROOT / "tools/g100s-17n3/github-workflow-build-istoreos-g100s.yml"


def _assert_lock_zero_external_deps(tc: unittest.TestCase, lock_path: Path) -> list[dict]:
    tc.assertTrue(lock_path.is_file(), f"Missing Cargo.lock: {lock_path}")
    raw = lock_path.read_text(encoding="utf-8")
    tc.assertIsNone(
        re.search(r"(?m)^\s*source\s*=", raw),
        f"{lock_path} must have ZERO external `source =` entries",
    )
    parsed = tomllib.loads(raw)
    packages = parsed.get("package", [])
    tc.assertGreater(len(packages), 0, f"{lock_path} contains no packages")
    for pkg in packages:
        tc.assertNotIn(
            "source",
            pkg,
            f"External dependency detected in {lock_path}: {pkg.get('name')}",
        )
    return packages


class KcoreAbiAndCutoverGateTests(unittest.TestCase):
    def test_ferro_kcore_workspace_zero_external_deps_and_release_profile(self):
        expected_members = {
            "ferro-kcore-abi",
            "ferro-wifi-kcore",
            "ferro-npu-kcore",
            "ferro-sec-kcore",
            "ferro-pon-kcore",
            "ferro-fttr-kcore",
        }

        packages = _assert_lock_zero_external_deps(self, FERRO_KCORE_LOCK)
        lock_names = {pkg["name"] for pkg in packages}
        self.assertEqual(lock_names, expected_members)

        self.assertTrue(FERRO_KCORE_TOML.is_file(), f"Missing {FERRO_KCORE_TOML}")
        manifest = tomllib.loads(FERRO_KCORE_TOML.read_text(encoding="utf-8"))
        members = manifest.get("workspace", {}).get("members", [])
        self.assertEqual(len(members), 6)
        self.assertEqual({Path(m).name for m in members}, expected_members)
        for member in members:
            crate_toml = FERRO_KCORE_DIR / member / "Cargo.toml"
            self.assertTrue(crate_toml.is_file(), f"Missing workspace member manifest: {crate_toml}")

        release = manifest.get("profile", {}).get("release", {})
        self.assertEqual(release.get("opt-level"), 2)
        self.assertEqual(release.get("lto"), "fat")
        self.assertEqual(release.get("panic"), "abort")
        self.assertNotEqual(
            release.get("strip"),
            "symbols",
            "ferro-kcore relocatable .o must never set strip = 'symbols'",
        )
        self.assertNotIn("strip = \"symbols\"", FERRO_KCORE_TOML.read_text(encoding="utf-8"))

    def test_build_ferro_kcore_script_enforces_5_elf_gates_and_safe_rustflags(self):
        self.assertTrue(BUILD_KCORE_SH.is_file(), f"Missing {BUILD_KCORE_SH}")
        mode = stat.S_IMODE(BUILD_KCORE_SH.stat().st_mode)
        self.assertTrue(
            bool(mode & 0o111),
            f"{BUILD_KCORE_SH} must be executable, got {oct(mode)}",
        )
        subprocess.run(["bash", "-n", str(BUILD_KCORE_SH)], check=True)

        text = BUILD_KCORE_SH.read_text(encoding="utf-8")
        self.assertIn("aarch64-unknown-none-softfloat", text)
        self.assertIn("--target \"$RUST_TARGET\"", text)

        m_flags = re.search(r'(?m)^KCORE_RUSTFLAGS="([^"]+)"', text)
        self.assertIsNotNone(m_flags, "Missing KCORE_RUSTFLAGS definition")
        rustflags = m_flags.group(1)
        for required_flag in (
            "-C target-cpu=cortex-a53",
            "-C target-feature=-neon,-aes,-sha2",
            "-C relocation-model=static",
            "-C code-model=small",
            "-C panic=abort",
            "-C force-unwind-tables=no",
            "-C force-frame-pointers=yes",
            "-C no-redzone=yes",
        ):
            self.assertIn(required_flag, rustflags, f"Missing safe RUSTFLAG: {required_flag}")

        # rustc 1.97 rejects/warns on -fp-armv8 / -crypto on aarch64-unknown-none-softfloat
        for forbidden_flag in ("-fp-armv8", "-crypto"):
            self.assertNotIn(
                forbidden_flag,
                rustflags,
                f"Forbidden flag {forbidden_flag} found in KCORE_RUSTFLAGS",
            )
        # Also verify no other RUSTFLAGS assignment sneaks them in.
        for line in text.splitlines():
            stripped = line.lstrip()
            if stripped.startswith("#"):
                continue
            if "RUSTFLAGS" in stripped:
                self.assertNotIn("-fp-armv8", stripped)
                self.assertNotIn("-crypto", stripped)

        # Gate A: FP / NEON / Crypto instruction & SIMD/FP register ban
        for marker in (
            "Gate A",
            "forbidden_mnemonic_re",
            "fmov|fadd|fsub|fmul|fdiv",
            "aese|aesd|aesmc|aesimc",
            "sha256",
            "pmull2?",
            "fp_reg_re",
        ):
            self.assertIn(marker, text, f"Missing Gate A check: {marker}")

        # Gate B: GOT/TLS/PLT relocation ban + arm64 apply_relocate_add() whitelist
        for marker in (
            "Gate B",
            "forbidden_reloc_re",
            "_GOT_",
            "_TLS_",
            "_PLT_",
            "allowed_arm64_relocs",
            "R_AARCH64_CALL26",
        ):
            self.assertIn(marker, text, f"Missing Gate B check: {marker}")

        # Gate C: Undefined symbol whitelist
        for marker in (
            "Gate C",
            "allowed_undef",
            '"memcpy"',
            '"memmove"',
            '"memset"',
            '"memcmp"',
            '"bcmp"',
            "sym.startswith(export_prefix)",
        ):
            self.assertIn(marker, text, f"Missing Gate C check: {marker}")

        # Gate D: .eh_frame / .BTF / WAX section ban
        for marker in (
            "Gate D",
            '".eh_frame"',
            '".eh_frame_hdr"',
            '".BTF"',
            '"W" in flags and "X" in flags',
        ):
            self.assertIn(marker, text, f"Missing Gate D check: {marker}")

        # Gate E: <= 512 B stack frame limit (+ dynamic stack alloc ban)
        for marker in (
            "Gate E",
            "sub_sp_imm_re",
            "if alloc > 512:",
            "sub_sp_reg_re",
        ):
            self.assertIn(marker, text, f"Missing Gate E check: {marker}")

    def test_kbuild_plumbing_without_kernel_tree_wipe(self):
        mt76_mk = MT76_MK.read_text(encoding="utf-8")
        self.assertIn("PKG_FILE_DEPENDS += $(TOPDIR)/package/zte/ferro-kcore", mt76_mk)
        self.assertIn("scripts/zwrt/build-ferro-kcore.sh", mt76_mk)
        self.assertIn("ferro-wifi-kcore", mt76_mk)
        self.assertIn("ferro_wifi_", mt76_mk)
        self.assertIn("ferro_wifi_kcore.o.prebuilt", mt76_mk)

        zte_mk = ZTE_TARGET_MK.read_text(encoding="utf-8")
        self.assertIn("scripts/zwrt/build-ferro-kcore.sh", zte_mk)
        for define_name, crate_pkg, sym_prefix, prebuilt_rel in (
            (
                "Ferro/CompileNpuKcore",
                "ferro-npu-kcore",
                "ferro_npu_",
                "drivers/net/ethernet/zte/ferro_npu_kcore.o.prebuilt",
            ),
            (
                "Ferro/CompileSecKcore",
                "ferro-sec-kcore",
                "ferro_sec_",
                "drivers/crypto/zte/ferro_sec_kcore.o.prebuilt",
            ),
            (
                "Ferro/CompilePonKcore",
                "ferro-pon-kcore",
                "ferro_pon_",
                "drivers/net/ethernet/zte/ferro_pon_kcore.o.prebuilt",
            ),
            (
                "Ferro/CompileFttrKcore",
                "ferro-fttr-kcore",
                "ferro_fttr_",
                "drivers/mfd/ferro_fttr_kcore.o.prebuilt",
            ),
        ):
            self.assertIn(f"define {define_name}", zte_mk)
            self.assertIn(crate_pkg, zte_mk)
            self.assertIn(sym_prefix, zte_mk)
            self.assertIn(prebuilt_rel, zte_mk)

        m_all = re.search(r"define Ferro/CompileAllKcores\b(.*?)^endef", zte_mk, re.M | re.S)
        self.assertIsNotNone(m_all, "Missing Ferro/CompileAllKcores macro")
        for sub_macro in (
            "$(call Ferro/CompileNpuKcore)",
            "$(call Ferro/CompileSecKcore)",
            "$(call Ferro/CompilePonKcore)",
            "$(call Ferro/CompileFttrKcore)",
        ):
            self.assertIn(sub_macro, m_all.group(1))

        m_mods = re.search(r"define Kernel/CompileModules\b(.*?)^endef", zte_mk, re.M | re.S)
        m_img = re.search(r"define Kernel/CompileImage\b(.*?)^endef", zte_mk, re.M | re.S)
        self.assertIsNotNone(m_mods, "Missing Kernel/CompileModules override")
        self.assertIsNotNone(m_img, "Missing Kernel/CompileImage override")
        self.assertIn("$(call Ferro/CompileAllKcores)", m_mods.group(1))
        self.assertIn("$(call Ferro/CompileAllKcores)", m_img.group(1))

        # Byte-identical kernel header mirrors for all 4 Linux kcores
        for crate_pkg, hdr_name, dst_dir in (
            ("ferro-npu-kcore", "ferro_npu_kcore.h", "drivers/net/ethernet/zte"),
            ("ferro-sec-kcore", "ferro_sec_kcore.h", "drivers/crypto/zte"),
            ("ferro-pon-kcore", "ferro_pon_kcore.h", "drivers/net/ethernet/zte"),
            ("ferro-fttr-kcore", "ferro_fttr_kcore.h", "drivers/mfd"),
        ):
            src_hdr = FERRO_KCORE_DIR / "crates" / crate_pkg / "include" / hdr_name
            dst_hdr = ROOT / "target/linux/zte/files" / dst_dir / hdr_name
            self.assertTrue(src_hdr.is_file(), f"Missing master header: {src_hdr}")
            self.assertTrue(dst_hdr.is_file(), f"Missing kernel mirror header: {dst_hdr}")
            self.assertEqual(
                src_hdr.read_bytes(),
                dst_hdr.read_bytes(),
                f"Header mirror mismatch: {dst_hdr} != {src_hdr}",
            )

        # KERNEL_FILE_DEPENDS must NEVER reference ferro-kcore (would wipe LINUX_DIR on edit!)
        for line in zte_mk.splitlines():
            if "KERNEL_FILE_DEPENDS" in line:
                self.assertNotIn(
                    "ferro-kcore",
                    line,
                    "KERNEL_FILE_DEPENDS must NOT include ferro-kcore (causes kernel tree wipe)",
                )
                self.assertNotIn("build-ferro-kcore.sh", line)

    def test_zte_rs_zero_external_deps_and_frozen_pon_shm(self):
        packages = _assert_lock_zero_external_deps(self, ZTE_RS_LOCK)
        self.assertGreaterEqual(len(packages), 20, "Unexpectedly few workspace crates in zte-rs")

        self.assertTrue(PON_SHM_H.is_file(), f"Missing frozen PON SHM header: {PON_SHM_H}")
        shm_hdr = PON_SHM_H.read_text(encoding="utf-8")
        self.assertIn(
            '_Static_assert(sizeof(struct zte_pon_shm) == 3224 && _Alignof(struct zte_pon_shm) == 8, "zte_pon_shm");',
            shm_hdr,
        )
        cc = shutil.which("clang") or shutil.which("gcc") or shutil.which("cc")
        if cc:
            subprocess.run(
                [cc, "-std=c11", "-fsyntax-only", "-x", "c", str(PON_SHM_H)],
                check=True,
                capture_output=True,
            )

        self.assertTrue(SEC_UAPI_H.is_file(), f"Missing preserved BTTL SEC UAPI header: {SEC_UAPI_H}")
        for companion_hdr in ("zx_sec_sdk.h", "cryptodev.h"):
            self.assertTrue(
                (SEC_UAPI_H.parent / companion_hdr).is_file(),
                f"Missing preserved BTTL SEC header: {companion_hdr}",
            )

    def test_dead_legacy_c_deleted(self):
        # 1. Exact deleted legacy C source paths must stay absent
        deleted_files = [
            ROOT / "package/zte/zx-sec-ctl/src/zx_sec_ctl.c",
            ROOT / "package/zte/zte-wlan-caldata/src/zte-wlan-caldata.c",
            ROOT / "package/zte/sqm-npu-policy/src/sqm-npu-autorate.c",
            ROOT / "package/zte/zte-fwslot/src/zte-fwslot.c",
            ROOT / "package/ferro/ferro-core/src/cpupin.c",
            ROOT / "package/ferro/ferro-core/src/wan_ports.c",
            ROOT / "package/ferro/ferro-core/src/sqm_ctl.c",
            ROOT / "package/ferro/ferro-core/src/zte_core_main.c",
            ROOT / "package/ferro/ferro-core/src/npu_qos.c",
        ]
        for path in deleted_files:
            self.assertFalse(
                path.exists(),
                f"Dead legacy C file must stay deleted: {path.relative_to(ROOT)}",
            )

        # 2. Retired C source directories must contain zero resurrected *.c files
        retired_c_dirs = [
            ROOT / "package/ferro/ferro-core/src",
            ROOT / "package/zte/zx-sec-ctl/src",
            ROOT / "package/zte/zte-wlan-caldata/src",
            ROOT / "package/zte/sqm-npu-policy/src",
            ROOT / "package/zte/zte-fwslot/src",
            ROOT / "package/zte/zte-pon-tools/src",
        ]
        for d in retired_c_dirs:
            if d.is_dir():
                leftover = sorted(p.name for p in d.glob("*.c"))
                self.assertEqual(
                    leftover,
                    [],
                    f"Resurrected legacy C file(s) under {d.relative_to(ROOT)}: {leftover}",
                )

    def test_sqm_defaults_prevent_olt_overshoot_and_plcr_rollercoaster(self):
        self.assertTrue(SQM_NPU_CFG.is_file(), f"Missing {SQM_NPU_CFG}")
        cfg_text = SQM_NPU_CFG.read_text(encoding="utf-8")
        uci = parse_uci_file(SQM_NPU_CFG)
        self.assertIn("wan", uci)
        wan = uci["wan"]

        self.assertEqual(wan.get("ecn_ce_mark"), "1")
        self.assertEqual(wan.get("ecn_cir_pct"), "94")
        self.assertEqual(wan.get("elephant_mb"), "128")
        self.assertEqual(wan.get("autorate_max_pct"), "100")
        self.assertEqual(wan.get("dl_shaper_mode"), "hybrid_ecn")
        self.assertEqual(wan.get("allow_over_base"), "0")
        self.assertIn("114.114.114.114", str(wan.get("autorate_reflectors", "")))

        for line_marker in (
            "option ecn_ce_mark '1'",
            "option ecn_cir_pct '94'",
            "option elephant_mb '128'",
            "option autorate_max_pct '100'",
            "option dl_shaper_mode 'hybrid_ecn'",
            "114.114.114.114",
        ):
            self.assertIn(line_marker, cfg_text)

    def test_workflow_mirror_byte_identical_and_includes_ferro_kcore(self):
        self.assertTrue(WORKFLOW_MAIN.is_file(), f"Missing {WORKFLOW_MAIN}")
        self.assertTrue(WORKFLOW_MIRROR.is_file(), f"Missing {WORKFLOW_MIRROR}")

        main_bytes = WORKFLOW_MAIN.read_bytes()
        mirror_bytes = WORKFLOW_MIRROR.read_bytes()
        self.assertEqual(
            main_bytes,
            mirror_bytes,
            ".github/workflows/build-istoreos-g100s.yml and "
            "tools/g100s-17n3/github-workflow-build-istoreos-g100s.yml must be byte-identical",
        )

        wf_text = main_bytes.decode("utf-8")
        self.assertRegex(
            wf_text,
            r"rustup target add[^\n]*aarch64-unknown-none-softfloat",
            "Workflow must install aarch64-unknown-none-softfloat target",
        )
        self.assertIn(
            "cargo check --manifest-path package/zte/ferro-kcore/Cargo.toml --workspace --offline --locked",
            wf_text,
        )
        self.assertIn(
            "cargo test --manifest-path package/zte/ferro-kcore/Cargo.toml --workspace --offline --locked",
            wf_text,
        )


if __name__ == "__main__":
    unittest.main()
