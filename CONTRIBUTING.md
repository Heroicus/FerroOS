# Contributing to FerroOS / 参与 FerroOS 开发指南

[中文指南](#中文指南) · [English Guide](#english-guide)

---

## 中文指南

欢迎为 **FerroOS**（开源全栈 C + Rust 多平台光猫与路由器操作系统）贡献代码、硬件适配、文档与测试！

### 1. 代码库结构速览

| 目录 | 职责 |
| :--- | :--- |
| `package/ferro/ferro-rs/` | 纯 Rust 控制面工作区（**零 crates.io 外部依赖**，`--offline --locked`）：`ferro-apid`、`ferro-ota`、`ferro-migrate`、`ferro-upgrade`、`ferro-ipsec`、`ferro-hal`、`ferro-core-bin` |
| `package/ferro/ferro-web/` | 零框架依赖 ES2022 工业级前端工作台（`node scripts/build.mjs` 编译至 `dist/`） |
| `package/ferro/ferro-ipsec-gw/` | strongSwan + XFRM + UDP-4500 防黑洞自愈网关脚本与配置 |
| `configs/ferroos-*.defconfig` | 各平台纯净 FerroOS 编译配置（**零 LuCI**） |
| `tools/multi-board/` | 多平台叠加构建脚本（`build-*.sh`）与统一 OTA 清单生成器（`gen-multi-ota-manifest.py`） |
| `tests/` | 前端、OTA、数据面、安全门禁离线单元测试 |

---

### 2. 三步为 FerroOS 新增一款机型（3-File Board Port Recipe）

为 FerroOS 适配新主板（ARM64 或 x86_64，且已有上游 OpenWrt / ZWRT / OpenONU DTS）核心只需改动 **3 个关键文件**（外加对应单元测试）：

#### 第 1 步：声明硬件真值 — `BoardCapabilities`
文件：`package/ferro/ferro-rs/crates/ferro-apid/src/snapshot.rs`

在 `BoardCapabilities` 中如实声明硬件能力（禁止伪造不存在的 PON/FTTR/Wi-Fi 7 或硬编码 `/dev/zx279133-ctl`），并在 `BoardCapabilities::detect()` 中匹配 `/proc/device-tree/compatible`（或 `/tmp/sysinfo/board_name`）：

```rust
// package/ferro/ferro-rs/crates/ferro-apid/src/snapshot.rs
impl BoardCapabilities {
    pub fn my_new_board() -> Self {
        Self {
            board_id: "vendor-my-board".to_string(),
            compatible: "vendor,my-board".to_string(),
            model: "Vendor MyBoard (SoC)".to_string(),
            soc_family: "mediatek_filogic",        // 或 "realtek_taurus" / "rockchip_armv8" / "x86_64"
            cpu_cores: 4,
            compat_version: "1.0".to_string(),
            flash_topology: FlashTopology::FitSysupgrade,
            has_pon: false,                        // 纯路由器填 false，光猫填 true
            has_fttr: false,
            has_wifi: true,                        // 纯有线机型填 false（前端自动隐藏无线模块）
            wifi_driver: "mt7996e",                // "mt7996e" | "mt7915e" | "rtw89" | "ath12k" | "none"
            wifi_mlo_supported: true,
            npu_backend: "mtk_wed",                // "zte_npu" | "rtl9617c_pe" | "mtk_wed" | "software_flowtable"
            crypto_backend: "armv8_ce",            // "zte_bttl_sec" | "armv8_ce" | "aes_ni" | "software"
            ..Self::non_zte_defaults()
        }
    }
}
```

> 同步检查：如该目标属于新 OpenWrt 子目标，需在 `package/ferro/ferro-core/Makefile` 放行对应 `TARGET_*` 并确保 ZTE 专属内核模块仅条件依赖 `+TARGET_zte_zx279133:kmod-zte-{npu,fnoffload}`。同时为模拟 sysroot（无 `/dev/zx279133-ctl`、无 `/dev/zte-pon`）补齐单元测试。

#### 第 2 步：添加纯净构建配置 — `defconfig`
文件：`configs/ferroos-<board>.defconfig`

基于目标平台的 OpenWrt 25.12 配置文件创建纯净 FerroOS `defconfig`（**严禁勾选任何 `luci*` 包**）：

```ini
# SPDX-License-Identifier: GPL-2.0-only
# Target & Device Profile
CONFIG_TARGET_mediatek=y
CONFIG_TARGET_mediatek_filogic=y
CONFIG_TARGET_mediatek_filogic_DEVICE_vendor_my-board=y

# FerroOS Native Control Plane & Web UI (Strictly ZERO LuCI)
CONFIG_PACKAGE_ferro-core=y
CONFIG_PACKAGE_ferro-web=y
CONFIG_PACKAGE_ferro-ipsec-gw=y
CONFIG_PACKAGE_uhttpd=y
# CONFIG_PACKAGE_luci is not set
# CONFIG_PACKAGE_luci-base is not set
# CONFIG_PACKAGE_luci-light is not set

# Platform Offload & Crypto Notes:
# - Filogic: keep kmod-crypto-hw-safexcel disabled by default (use ARMv8-CE)
# - Realtek Taurus / ZX279132 Syzygy: disable CONFIG_KERNEL_DEBUG_INFO & BTF
```

#### 第 3 步：注册防变砖 OTA 拓扑 — `ota`
文件：`package/ferro/ferro-rs/crates/ferro-ota/src/board.rs`（以及 `tools/multi-board/gen-multi-ota-manifest.py`）

1. 在 `ferro-ota/src/board.rs` 中注册：
   - `normalize_board()`：将别名（含下划线形式）归一化为规范 `vendor,model`；
   - `board_display_label()`：添加人类可读设备名称；
   - `FlashTopology` 与 `compat_version`：精确绑定闪存几何与镜像后缀护栏（防止把 `-transit.itb` / `-recovery.itb` / 跨机型镜像刷入日常 OTA！）：

| 平台家族 | `FlashTopology` | 合法日常 OTA 镜像 | 硬性防变砖护栏 |
| :--- | :--- | :--- | :--- |
| ZTE `ZX279133` | `SingleUbiNoRescue` | `*-sysupgrade.bin` / `FerroOS-G100-*.bin` | 严禁 `.itb`、严禁跨板、校验 `compat_version` |
| ZTE `ZX279132` | `SyzygyDualUbi104M` | `*-sysupgrade.bin` | 12 MiB kernel / 11.5 MiB FIT 上限；严禁 `cmcc`/`hx5-fm1pro` |
| Realtek `Taurus` | `FitblkSingleUbi` | `*-sysupgrade.itb` | 严格 `< 48 MiB` `.itb` 且未压缩 `Image < 16 MiB`；拒绝 `-recovery.itb` |
| MediaTek `Filogic` | `FitSysupgrade` / `EmmcGpt` / `NandSysupgrade` | `*-sysupgrade.itb` 或 `*-sysupgrade.bin` | 拒绝 `-recovery.itb` / `-factory.*` / `-sdcard.*` |
| Rockchip `ARMv8` | `BlockImageSdEmmc` | `*-squashfs-sysupgrade.img.gz` | 校验 gzip + `fwtool` 元数据 |
| Universal `x86_64` | `BlockImageEfi` | `*-combined-efi.img.gz` / `*-combined.img.gz` | 校验 gzip 头部与镜像大小上限 |

2. 在 `tools/multi-board/gen-multi-ota-manifest.py` 的 `BOARD_REGISTRY` 中补充该板型的元数据与单测用例。

---

### 3. 提交 PR 前本地必跑验证（与 CI 完全一致）

```bash
# 1. Rust 全工作区离线零警告测试
RUSTFLAGS="-D warnings" cargo test \
  --manifest-path package/ferro/ferro-rs/Cargo.toml \
  --workspace --offline --locked

# 2. ferro-web 零依赖构建 + 6/6 静态门禁 + 前端单测
node package/ferro/ferro-web/scripts/build.mjs
python3 -B tools/g100s-17n3/verify-ferro40-gates.py --require-dist
node --test tests/ferroos/test_ferro_web.mjs

# 3. 多平台 OTA 清单单测与格式卫生检查
python3 -B -m unittest discover -s tools/multi-board -p 'test_*.py' -v
git diff --check
```

### 4. 不可逾越的工程红线

1. **零 LuCI**：所有 `configs/ferroos-*.defconfig` 严禁引入 `luci*` 软件包。
2. **零 crates.io 外网依赖**：`package/ferro/ferro-rs/Cargo.lock` 必须保持纯离线零外部 crate。
3. **保护已验证主线**：非专门专项 PR 严禁修改 `package/kernel/mt76/`、`package/network/services/hostapd/` 及现有 `zx279133-zte-g100*.dts` 的 `reserved-memory`。
4. **绝对零明文凭据与隐私**：严禁提交任何密码、私钥（PEM/`usign`）、Token、光猫 SN、LOID、真实 MAC 或真实公网/VPS IP。
5. **诚实标注成熟度**：未经真机端到端完整实测的社区机型一律标记为 **🧪 社区编译尝鲜版（Community Preview）**，不得冒充 **🟢 真机实测正式版（Hardware Verified）**。

---

## English Guide

Thank you for contributing to **FerroOS** — the open-source full-stack C + Rust multi-platform optical modem & router OS built on OpenWrt 25.12!

### 1. Repository Layout

| Path | Purpose |
| :--- | :--- |
| `package/ferro/ferro-rs/` | Offline zero-external-crate Rust workspace (`ferro-apid`, `ferro-ota`, `ferro-migrate`, `ferro-upgrade`, `ferro-ipsec`, `ferro-hal`, `ferro-core-bin`) |
| `package/ferro/ferro-web/` | Zero-dependency ES2022 Web workbench (`node scripts/build.mjs` builds `dist/`) |
| `package/ferro/ferro-ipsec-gw/` | strongSwan + XFRM + UDP-4500 blackhole fail-open gateway scripts |
| `configs/ferroos-*.defconfig` | Pure FerroOS board defconfigs (**zero LuCI**) |
| `tools/multi-board/` | Multi-platform overlay build scripts (`build-*.sh`) and unified OTA manifest generator (`gen-multi-ota-manifest.py`) |
| `tests/` | Offline unit tests (Web UI, OTA, dataplane, static gates) |

---

### 2. The Exact 3-File Recipe to Add a New Board

To port a new ARM64 (`aarch64`) or `x86_64` board that already has upstream OpenWrt / ZWRT / OpenONU DTS support, touch these **3 core files** (plus unit tests):

1. **`BoardCapabilities` — `package/ferro/ferro-rs/crates/ferro-apid/src/snapshot.rs`**
   - Add a truthful constructor (accurate `soc_family`, `cpu_cores`, `has_pon`, `has_fttr`, `has_wifi`, `wifi_driver`, `npu_backend`, `crypto_backend`, dynamic ports) and match its DeviceTree `compatible` string in `BoardCapabilities::detect()`.
   - Guard all ZTE-only devices (`/dev/zx279133-ctl`, `/dev/zte-pon`) and add a sysroot unit test verifying zero panics when ZTE sysfs/MTD nodes are absent.
   - If adding a new OpenWrt subtarget, allow `TARGET_<target>_<subtarget>` in `package/ferro/ferro-core/Makefile` while keeping ZTE kernel modules conditional (`+TARGET_zte_zx279133:kmod-zte-{npu,fnoffload}`).

2. **Pure FerroOS Build Profile — `configs/ferroos-<board>.defconfig`**
   - Select the upstream OpenWrt 25.12 device profile (`CONFIG_TARGET_*=y`), enable `ferro-core`, `ferro-web`, `ferro-ipsec-gw`, `uhttpd`, and platform offload/Wi-Fi drivers.
   - Explicitly keep **zero LuCI** (`# CONFIG_PACKAGE_luci is not set`).
   - Observe platform safety caps: disable `kmod-crypto-hw-safexcel` on MediaTek Filogic (use built-in ARMv8-CE), and disable `CONFIG_KERNEL_DEBUG_INFO` / `BTF` on Realtek Taurus (`< 16 MiB` kernel `Image`, `< 48 MiB` `.itb`) and ZTE `ZX279132` Syzygy (`< 11.5 MiB` FIT).

3. **Anti-Brick OTA Support — `package/ferro/ferro-rs/crates/ferro-ota/src/board.rs` (+ `tools/multi-board/gen-multi-ota-manifest.py`)**
   - Add canonical board normalization in `normalize_board()`, a display label in `board_display_label()`, and map the board to its exact `FlashTopology` (`SingleUbiNoRescue`, `SyzygyDualUbi104M`, `FitblkSingleUbi`, `FitSysupgrade`, `EmmcGpt`, `NandSysupgrade`, `BlockImageSdEmmc`, or `BlockImageEfi`) with strict `compat_version` and recovery/transit image rejection guards.
   - Register the board in `BOARD_REGISTRY` inside `tools/multi-board/gen-multi-ota-manifest.py` and add a unit test in `tools/multi-board/test_gen_multi_ota_manifest.py`.

---

### 3. Local Pre-PR Verification (Mirrors CI)

```bash
RUSTFLAGS="-D warnings" cargo test \
  --manifest-path package/ferro/ferro-rs/Cargo.toml \
  --workspace --offline --locked

node package/ferro/ferro-web/scripts/build.mjs
python3 -B tools/g100s-17n3/verify-ferro40-gates.py --require-dist
node --test tests/ferroos/test_ferro_web.mjs
python3 -B -m unittest discover -s tools/multi-board -p 'test_*.py' -v
git diff --check
```

### 4. Engineering Guardrails

- **Zero LuCI**: No `CONFIG_PACKAGE_luci*` in any `configs/ferroos-*.defconfig`.
- **Zero External Rust Crates**: `package/ferro/ferro-rs/` builds 100% `--offline --locked`.
- **Protected Hardware Paths**: Do not touch `package/kernel/mt76/`, `package/network/services/hostapd/`, or existing `zx279133-zte-g100*.dts` `reserved-memory` nodes in unrelated PRs.
- **Zero Secrets or PII**: Never commit passwords, private keys, API tokens, ONT SNs, LOIDs, real MACs, or real public/VPS IPs. CI enforces an automated secret/PII scanner on every PR.
- **Honest Support Labels**: New community ports launch as `🧪 Community Preview` until hardware-verified on a physical device.
- **License**: All contributions are licensed under `GPL-2.0-only` (include `SPDX-License-Identifier: GPL-2.0-only` in new source files).
