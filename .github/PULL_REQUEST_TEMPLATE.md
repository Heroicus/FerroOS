## Summary / 变更摘要

<!-- Describe what this PR changes and why. / 简要说明本次 PR 的改动内容与动机。 -->

Closes #

### Change Type / 变更类型

- [ ] New board / SoC port (`BoardCapabilities` + `defconfig` + `ferro-ota`) / 新硬件平台适配
- [ ] Bug fix (non-breaking) / 缺陷修复
- [ ] Feature or hardware offload enhancement / 新功能或硬件卸载增强
- [ ] Web UI (`ferro-web`) / 前端界面变更
- [ ] CI, tooling, OTA manifest, or documentation / CI、工具、OTA 或文档

### Target Hardware & Verification / 验证范围

- **Tested platforms / 涉及平台**: <!-- e.g. host unit tests, QEMU x86_64, G100S-17N3 real hardware -->
- **Support tier / 支持状态** *(if board port)*: `🧪 Community Preview` / `🟢 Hardware Verified`

---

## Pre-Merge Quality & Red-Line Checklist / 合入前必检清单

- [ ] **Rust offline workspace**: `RUSTFLAGS="-D warnings" cargo test --manifest-path package/ferro/ferro-rs/Cargo.toml --workspace --offline --locked` passes with **0 failures, 0 warnings** (and zero external `crates.io` deps in `Cargo.lock`).
- [ ] **Frontend & 6/6 static gates** *(if `ferro-web` or contracts touched)*:
  - `node package/ferro/ferro-web/scripts/build.mjs`
  - `python3 -B tools/g100s-17n3/verify-ferro40-gates.py --require-dist` (**6/6 PASS**)
  - `node --test tests/ferroos/test_ferro_web.mjs` (**100% PASS**)
- [ ] **Clean diff hygiene**: `git diff --check` exits `0`; shell scripts pass `bash -n` / `sh -n`.
- [ ] **Zero LuCI & Zero AI/MCP**: No `CONFIG_PACKAGE_luci*` in any `configs/ferroos-*.defconfig`, and zero AI/MCP references.
- [ ] **Protected-path audit**: Zero unintended edits to `package/kernel/mt76/`, `package/network/services/hostapd/`, or existing `target/linux/zte/files/arch/arm64/boot/dts/zte/zx279133-zte-g100*.dts`.
- [ ] **Strict zero-secret & PII check**: Zero plaintext passwords, private keys, tokens, ONT SNs, LOIDs, real MACs, or private/VPS IPs anywhere in commits, tests, or screenshots.
- [ ] **New board checklist** *(if adding a board)*:
  - [ ] Added `BoardCapabilities` & sysroot unit test in `package/ferro/ferro-rs/crates/ferro-apid/src/snapshot.rs`
  - [ ] Added pure-FerroOS `configs/ferroos-<board>.defconfig` (zero LuCI)
  - [ ] Added `FlashTopology` / `compat_version` / anti-brick guards in `package/ferro/ferro-rs/crates/ferro-ota/src/board.rs` and `tools/multi-board/gen-multi-ota-manifest.py`

## Test Evidence / 实测输出

```text
# Paste concise cargo test / verify-ferro40-gates / node --test summary here (redacted).
```
