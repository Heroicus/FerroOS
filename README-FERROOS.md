# FerroOS v7.1.0 — 全栈 Rust 通用光猫、硬路由与软路由操作系统

<p align="center">
  <strong>Zero-LuCI · 纯通用 <code>ferro-core</code> + 可选芯片插件 · 5 大 <code>#![no_std]</code> Rust 内核引擎 · 5 大 SoC 家族 / 19 款设备</strong><br/>
  基于 OpenWrt 25.12.x（Linux 6.12 / 7.3 LTS）深度重构：零厂商耦合的纯 Rust 控制面 <code>ferro-core</code>（<code>ferro-apid</code> / <code>ferro-ota</code> / <code>ferro-flight</code> / <code>ferro-migrate</code> / <code>ferro-mesh</code> / <code>ferro-gate</code> / <code>ferro-ipsec</code>）+ 按需编译期裁剪的芯片插件（如 <code>platform-zte</code>）+ 空气玻璃桌面与原生 App 级手机 Web 控制台。
</p>

> 开发者移植全新硬件（x86_64 软路由 / ARM 硬路由 / 第三方光猫）请直接参阅权威契约文档：**[`docs/architecture/board-porting-contract.md`](docs/architecture/board-porting-contract.md)**。

---

## 核心亮点与四大旗舰超能力

| 能力 | 技术实现 | 核心价值 |
| --- | --- | --- |
| **空气玻璃桌面 4 层 + 原生手机端 UI** | 零第三方框架 ES2022 + 统一能力层 `lib/caps.js`，冷蓝空气玻璃底色、100+ 流量应用矢量 SVG 图标 100% 覆盖与全站 22 文件字段级无闪烁就地刷新 | 彻底移除 LuCI，光猫、Wi-Fi 7 硬路由与多核纯有线 x86_64 软路由共用同一份前端产物，0 行前端改动自适应 |
| **v7.1.0 核心稳定性与社区修复** | 根治 `mt7996e` HW RRO 3.1 `TID=5` (AC_VI) 上行卡死与 `mt7996-woe-ps` 内核 PS 零延迟自旋（真机 `kworker` CPU 耗降 **98.9%**、恢复 500 MHz 空闲降频）、补齐 `zmesh-agent` WSC 2.0 M1/M2 与控制器 5G 凭据分频、合入 Extended OMCI (`0x0b`) 与 Realtek Taurus 原生 PON/WAN/DHCP 适配、修正 PPPoE IPv6 `auto`/`wan_6` 与多线 IPv6/PD 聚合展示、修复匿名静态 IP 绑定（`@host[2+]`）/匿名路由假索引撞车及终端抽屉定时规则「编辑/删除」按钮与拉黑同行排版、消除每 4s MT7993 查温尖峰与黑匣子 5s 断档、加固 Tailscale/TProxy 路由隔离与托管代理 DNS Fail-Open/恢复、加固 FTTR 1490nm 激光租约与 WAN/macvlan/DFS/日志检索导出 | 兼顾高负载 Wi-Fi 7 吞吐、跨平台光猫兼容、低功耗低延迟与零断网运维体验（致谢 `@dy0422` `@teeom` `@meetfut` `@jianihyd` `@tongzhengpingbiz` `@xm-s` `@1362426480` `@lanyaojin` `@hasibilige`） |
| **Ferro MCP（AI 运维协议）** | [`tools/ferro-mcp/`](tools/ferro-mcp/README.md) — 零依赖 Node.js 22 Stdio MCP Server（10 工具 + 6 资源），直连 Claude Desktop / Cursor / Windsurf / OpenClaw | 默认严格只读 + 全链路凭证脱敏（SN/LOID/PSK/Token 零回显）；仅显式 `FERRO_ALLOW_WRITE=1` 才放行受控写操作 |
| **Ferro Doctor（一键全链路体检）** | `GET /api/ops/doctor` + `GET /api/ops/doctor/bundle`（[`doctor.rs`](package/ferro/ferro-rs/crates/ferro-apid/src/domains_ops/doctor.rs)） | 12 项硬件/光路/NPU/无线/内存/安全评分（0–100）+ 一键导出已脱敏故障诊断包 |
| **Ferro Vault（跨硬件加密迁移）** | `POST /api/system/vault/{export,preview,import}`（[`ferro_vault.rs`](package/ferro/ferro-rs/crates/ferro-apid/src/ferro_vault.rs)） | 纯 Rust AES-256-GCM + PBKDF2-HMAC-SHA256 加密配置包，支持 `G100S → F7015TV3 / G7715V5 / BPI-R4 / NanoPi / x86_64` 跨平台无痛迁徙，自动剥离硬件 MAC/PCIe 路径并接入 90s 原子事务回滚 |
| **ARM64 GICv3 双核硬中断隔离 + Post-DFS 802.11v BTM** | `zte-lowlat` 实测分离 CPU0/CPU1 中断亲和（`mt76-tx*` 绑定 CPU1）+ 5G DFS 恢复后自动发送 IEEE 802.11v BTM 引导滞留 2.4G MLO 终端回归 5G/MLO | 高负载压测零抢核抖动，DFS 切换后无线终端自动满速回切 |
| **48 MiB WOE + MT7993 HW RRO 3.1 + 启动 Wi-Fi 联网门禁** | `woe_ddr` 48 MiB（7168/16384 Token）、原生 HW RRO 3.1 + L1 SER 恢复、`ferro-ops wifi-boot-gate` 联网后放行 Wi-Fi、网络总览双核主频直显与 FTTR 32 从猫扩容 | 高并发 Wi-Fi 7 MLO 零抖动、满速低 CPU，冷启动不暴露无网 Wi-Fi |
| **硬件加速 & IPsec UDP-4500 故障自愈** | ZX279133 NPU/ZCAM/BTTL SEC · MTK Filogic PPE/WED/ARMv8-CE · RTL9617C PE/WFO · x86_64 AES-NI + `nf_flowtable` | IPsec Gateway 默认开启 UDP-4500 NAT-T (`encap=1`)，支持黑洞检测 fail-open 自动切回直连，永不断网 |
| **多层防砖体系（Anti-Brick）** | `ferro-ota` 严格绑定 `board_id` + `compat_version` + `FlashTopology` + 48 MiB RAM 余量守卫 + 90s 网络失联自动回滚 | 严禁跨板刷写、严禁在常规 OTA 刷入 `transit/recovery/factory/initramfs`，保护原厂 Bootloader/Factory 分区 |

---

## 硬件支持矩阵（5 大 SoC 家族 · 19 款设备）

> **诚实成熟度分级说明**：
> - **🟢 真机实测正式版**：已完成真机多轮完整刷机、压力测试、OTA 升级与 90s 回滚验收，可直接用于主力生产环境。
> - **🧪 社区编译尝鲜版（欢迎实机反馈）**：已完成完整多平台 HAL 适配、防砖分区守卫、独立 defconfig 与主机单元测试验证，等待更多社区真机实测回报并持续完善。

### 1. 中兴 `ZX279133` 旗舰 10G 光猫家族（5 款）

| 型号 | 成熟度 | SoC / 内存 / 闪存 | 端口 & 无线 | 硬件加速 | Defconfig |
| --- | --- | --- | --- | --- | --- |
| **中兴 ZXEN G100S-17N3** | **🟢 真机实测正式版** | ZX279133 (2×A53@1.2G) · 512M · 512M/1G/2G NAND | 10G PON + FTTR + 2.5G SFP光电复用 + 4×1G + USB 3.0 · MT7993 Wi-Fi 7 BE7200 (MLO/MRU/WOE) | ZTE NPU + ZCAM + WOE + BTTL SEC | [`g100s-17n3-istoreos-25.12.defconfig`](configs/g100s-17n3-istoreos-25.12.defconfig) |
| **中兴 ZXEN G100P-17N6** | **🟢 真机实测正式版** | ZX279133 (2×A53@1.2G) · 512M · 512M+ NAND | 对称 10G PON + FTTR + 2.5G SFP光电复用 + 4×1G · MT7993 Wi-Fi 7 BE7200 | ZTE NPU + ZCAM + WOE + BTTL SEC | [`g100p-17n6-istoreos-25.12.defconfig`](configs/g100p-17n6-istoreos-25.12.defconfig) |
| **中兴 ZXEN G100P-17N3 (256M)** | **🟢 真机实测正式版** | ZX279133 (2×A53@1.2G) · 512M · 256M NAND | 10G PON + FTTR + 2.5G + 4×1G · MT7993 Wi-Fi 7 BE7200（含合扬 HYF2GQ4U 只读防砖保护） | ZTE NPU + ZCAM + WOE + BTTL SEC | [`g100p-17n3-256m-istoreos-25.12.defconfig`](configs/g100p-17n3-256m-istoreos-25.12.defconfig) |
| **中兴 ZXHN G7715V5** | **🧪 社区编译尝鲜版** | ZX279133 (2×A53@1.2G) · 512M · 256M NAND | 10G PON + FTTR + 1×2.5G + 3×1G · 高通 QCN9224 Wi-Fi 7 BE5000 (`ath12k` + MLO) | ZTE NPU + ZCAM + BTTL SEC | [`ferroos-g7715v5.defconfig`](configs/ferroos-g7715v5.defconfig) |
| **中兴 ZXHN F7015TV3** | **🧪 社区编译尝鲜版** | ZX279133 (2×A53@1.2G) · 512M · 256M NAND | 10G PON + 1×2.5G + 3×1G（纯有线、无 Wi-Fi/无 FTTR/无 USB） | ZTE NPU + ZCAM + BTTL SEC | [`ferroos-f7015tv3.defconfig`](configs/ferroos-f7015tv3.defconfig) |

### 2. 中兴 `ZX279132` 四核光猫家族（2 款）

| 型号 | 成熟度 | SoC / 内存 / 闪存 | 端口 & 无线 | 硬件加速 | Defconfig |
| --- | --- | --- | --- | --- | --- |
| **中兴 ZXHN G7615A (HW V1.5)** | **🧪 社区编译尝鲜版** | ZX279132 (4×A53@1.1G) · 512M · 256M 双 UBI (`prod-single-104`) | 10G PON + 1×2.5G + 3×1G · MT7916 Wi-Fi 6 AX3000 (`mt7915e`) | ZX279132 NPU + BTTL SEC | [`ferroos-g7615-132.defconfig`](configs/ferroos-g7615-132.defconfig) |
| **中兴 ZXHN G7615 (联通/电信版)** | **🧪 社区编译尝鲜版** | ZX279132 (4×A53@1.1G) · 512M · 256M 双 UBI (`prod-single-104`) | 10G PON + 1×2.5G + 3×1G · MT7916 Wi-Fi 6 AX3000（严格拦截 CMCC/HX5-FM1Pro 变砖版） | ZX279132 NPU + BTTL SEC | [`ferroos-g7615-132.defconfig`](configs/ferroos-g7615-132.defconfig) |

### 3. Realtek 螃蟹 `RTL9617C / RTL9607DM` Taurus 家族（4 款 · 免拆机 U-Boot `fitblk`）

> 所有 Taurus 机型均遵循 OpenWrt `fitblk` 单 UBI 架构，严格执行 `.itb < 48 MiB` 与未压缩内核 `Image < 16 MiB` 双红线，使用 `rtl9617c-uboot` 内置 1GE Web Failsafe 救砖。

| 型号 | 成熟度 | SoC / 内存 / 闪存 | 端口 & 无线 | 硬件加速 | Defconfig / 脚本 |
| --- | --- | --- | --- | --- | --- |
| **天邑 TYFZA1 2.5G (FPGA/ASIC)** | **🧪 社区编译尝鲜版** | RTL9617C (4×A55@1.2G + 2×MIPS PE) · 512M · 256M NAND | 10G PON + 2.5G FTTR + 1×2.5G + 3×1G · RTL8852CE+8192XBE Wi-Fi 6 (`rtw89`+WFO) | RTL9617C PE + WFO + ARMv8-CE | [`ferroos-tyfza1.defconfig`](configs/ferroos-tyfza1.defconfig) |
| **友华 PT1500-H10 / H01 (纯有线)** | **🧪 社区编译尝鲜版** | RTL9617C (4×A55@1.2G + 2×MIPS PE) · 512M · 256M NAND | 10G PON + 1×2.5G + 3×1G（纯有线、无 Wi-Fi，PE0/PE1 双空闲转发） | RTL9617C PE + ARMv8-CE | [`ferroos-pt1500.defconfig`](configs/ferroos-pt1500.defconfig) |
| **友华 PT1570-H10 / R10** | **🧪 社区编译尝鲜版** | RTL9617C (4×A55@1.2G + 2×MIPS PE) · 512M · 256M NAND | 10G PON + 1×2.5G+3×1G (或 4×1G) + USB 3.0 · Wi-Fi 6 (`rtw89`+WFO) | RTL9617C PE + WFO + ARMv8-CE | [`ferroos-pt1570.defconfig`](configs/ferroos-pt1570.defconfig) |
| **天邑 TYFCA1 2.5G (GPON/EPON)** | **🧪 社区编译尝鲜版** | RTL9607DM (4×A55@1.05G + PE) · 512M · 256M NAND | GPON/EPON + 1×2.5G + 1×1G · Wi-Fi 6 (`rtw89`+WFO) | RTL9607DM PE + WFO + ARMv8-CE | [`ferroos-tyfca1.defconfig`](configs/ferroos-tyfca1.defconfig) |

### 4. MediaTek Filogic 880 / 860 / 830 万兆 & Wi-Fi 7 硬路由家族（5 款）

| 型号 | 成熟度 | SoC / 内存 / 存储 | 端口 & 无线 | 硬件加速 | Defconfig / 脚本 |
| --- | --- | --- | --- | --- | --- |
| **Banana Pi BPI-R4 / R4 PoE** | **🧪 社区编译尝鲜版** | MT7988A Filogic 880 (4×A73@1.8G) · 4G/8G · SD/eMMC/NAND | 双 10G SFP+ + 4×1G (PoE 版 1×2.5G) · MT7996A BE19000 Wi-Fi 7 (`mt7996e`+MLO) | MTK PPE + WED + ARMv8-CE | [`ferroos-bpi-r4.defconfig`](configs/ferroos-bpi-r4.defconfig) |
| **ASUS ZenWiFi BT8 (原厂 / U-Boot mod)** | **🧪 社区编译尝鲜版** | MT7988D Filogic 880 (3×A73@1.8G) · 1G · 128M SPI-NAND | 2×2.5G + 2×1G · MT7996 BE14000 三频 Wi-Fi 7 (`mt7996e`+MLO) | MTK PPE + WED + ARMv8-CE | [`ferroos-zenwifi-bt8.defconfig`](configs/ferroos-zenwifi-bt8.defconfig) |
| **GL.iNet GL-MT3600BE (Slate 7)** | **🧪 社区编译尝鲜版** | MT7987A Filogic 860 (4×A53@2.0G) · 512M · 512M SPI-NAND | 双 2.5G (`eth0`/`eth1`) · MT7990 BE3600 双频 Wi-Fi 7 (`mt7996e`+MLO) | MTK PPE + WED + ARMv8-CE | [`ferroos-gl-mt3600be.defconfig`](configs/ferroos-gl-mt3600be.defconfig) |
| **GL.iNet GL-MT6000 (Flint 2)** | **🧪 社区编译尝鲜版** | MT7986A Filogic 830 (4×A53@2.0G) · 1G · 8G eMMC GPT | 2×2.5G + 4×1G · AX6000 Wi-Fi 6 (`mt7915e`) | MTK PPE + WED + ARMv8-CE | [`ferroos-gl-mt6000.defconfig`](configs/ferroos-gl-mt6000.defconfig) |
| **Redmi AX6000 (OpenWrt U-Boot Mod)** | **🧪 社区编译尝鲜版** | MT7986A Filogic 830 (4×A53@2.0G) · 512M · 128M SPI-NAND FIT | 4×1G · AX6000 Wi-Fi 6 (`mt7915e`，仅支持 U-Boot Mod 单 `ubi` 分区) | MTK PPE + WED + ARMv8-CE | [`ferroos-redmi-ax6000.defconfig`](configs/ferroos-redmi-ax6000.defconfig) |

### 5. Rockchip ARM64 & Universal `x86_64` 软路由家族（3 款）

| 型号 | 成熟度 | SoC / 架构 / 存储 | 端口 & 特性 | 硬件加速 | Defconfig / 脚本 |
| --- | --- | --- | --- | --- | --- |
| **友善 NanoPi R6S / R6C** | **🧪 社区编译尝鲜版** | RK3588S (4×A76@2.4G + 4×A55@1.8G) · 8G · 32G eMMC / SD | R6S: 2×2.5G + 1×1G / R6C: 1×2.5G + 1×1G + NVMe（支持热插拔 USB Wi-Fi） | Linux `nf_flowtable` + ARMv8-CE | [`ferroos-nanopi-r6s.defconfig`](configs/ferroos-nanopi-r6s.defconfig) |
| **友善 NanoPi R5S** | **🧪 社区编译尝鲜版** | RK3568 (4×A55@2.0G) · 4G · 16G/32G eMMC / SD | 2×2.5G + 1×1G + M.2 NVMe（无风扇金属机身） | Linux `nf_flowtable` + ARMv8-CE | [`ferroos-nanopi-r5s.defconfig`](configs/ferroos-nanopi-r5s.defconfig) |
| **Universal `x86_64` (N100/N150/PVE/QEMU)** | **🧪 社区编译尝鲜版** | Intel/AMD `x86_64` · UEFI GPT + Legacy BIOS Combined SquashFS | 动态发现全部物理 NIC（i225/i226/r8125/r8169/virtio/vmxnet3）+ 12B `epoll_event` ABI 修复 | Linux `nf_flowtable` + AES-NI | [`ferroos-x86-64.defconfig`](configs/ferroos-x86-64.defconfig) |

完整参数、刷机拓扑、分区防砖约束与恢复指南请参阅 **[`docs/SUPPORTED_DEVICES.md`](docs/SUPPORTED_DEVICES.md)**。

---

## 快速构建与本地测试

### 1. Rust 控制面离线自检与零厂商泄漏验证（零外部 crates.io 依赖）

```bash
RUSTFLAGS="-D warnings" cargo test --manifest-path package/ferro/ferro-rs/Cargo.toml --workspace --offline --locked
cargo tree --manifest-path package/ferro/ferro-rs/Cargo.toml -p ferro-core-bin --no-default-features --features production,ferro-api
```

### 2. Web 控制台构建与 6/6 发布门禁

```bash
node package/ferro/ferro-web/scripts/build.mjs
python3 -B tools/g100s-17n3/verify-ferro40-gates.py --require-dist
node --test tests/ferroos/test_ferro_web.mjs
node --test tools/ferro-mcp/test_ferro_mcp.mjs
python3 -B -m unittest discover -s tools/multi-board -p 'test_*.py' -v
```

### 3. 各平台镜像编译脚本

```bash
# MediaTek Filogic (BPI-R4 / GL-MT6000 / Redmi AX6000 / ZenWiFi BT8 / GL-MT3600BE)
bash tools/multi-board/build-bpi-r4.sh
bash tools/multi-board/build-filogic.sh gl-mt6000
bash tools/multi-board/build-filogic.sh redmi-ax6000

# Realtek Taurus (RTL9617C / RTL9607DM: TYFZA1 / PT1500 / PT1570 / TYFCA1)
bash tools/multi-board/build-taurus.sh tyfza1

# Rockchip ARM64 (NanoPi R6S / R6C / R5S)
bash tools/multi-board/build-rockchip.sh nanopi-r6s

# Universal x86_64 (UEFI + Combined SquashFS)
bash tools/multi-board/build-x86-64.sh

# 一键多平台 GCP/CI 编排（含 SHA256SUMS + 多板 OTA manifest）
bash tools/multi-board/run-gcp-multi.sh --help
```

---

## 仓库目录导览

- `package/ferro/ferro-core/` — FerroOS 统一控制面 OpenWrt 包（`ferro-core`，`PROVIDES:=zte-core`；非 ZTE 自动编译纯通用核心，ZTE 自动启用 `platform-zte` 插件）
- `package/ferro/ferro-rs/` — 纯 Rust 工作空间（20 个通用 Core crate：`ferro-core-bin`, `ferro-apid`, `ferro-sys`, `ferro-hal`, `ferro-ota`, `ferro-flight`, `ferro-fw`, `ferro-netd`, `ferro-iptv`, `ferro-mesh`, `ferro-roam`, `ferro-gate`, `ferro-migrate`, `ferro-ipsec`, `ferro-upgrade`, `ferro-ops` 等 + 可选 `platform-zte` 芯片插件 crate）
- `package/ferro/ferro-web/` — 空气玻璃桌面与原生 App 级手机端 UI 源码（零依赖 ES2022 + 能力驱动层 `src/lib/caps.js`）
- `package/ferro/ferro-ipsec-gw/` — 通用硬件加速 IPsec 网关套件
- `package/zte/ferro-kcore/` — 中兴 ZX279133/ZX279201 专属 5 大 `#![no_std]` Rust 内核引擎（`ferro-wifi-kcore`, `ferro-npu-kcore`, `ferro-sec-kcore`, `ferro-pon-kcore`, `ferro-fttr-kcore`）
- `package/zte/` — 中兴芯片专属硬件驱动与工具包（PON / OMCI / NPU / FTTR / 校准）
- `docs/architecture/board-porting-contract.md` — 跨平台板级适配与能力契约权威指南
- `configs/` — 全 19 款设备的独立 OpenWrt 25.12 defconfig（全部强制 Zero-LuCI）
- `tools/ferro-mcp/` — Ferro MCP AI 运维桥接器（零依赖 Node.js Stdio MCP Server）
- `tools/multi-board/` — 跨平台构建脚本、统一 OTA manifest 生成器与测试套件
- `.github/workflows/` — `ci-quality.yml`（含秘钥/SN/LOID/真实 MAC 零泄露扫描器）与 `build-matrix.yml`
- `CONTRIBUTING.md` — 新增板型适配规范与 PR 提交检查清单

## 开源许可

本仓库中 FerroOS 控制面、前端与脚本组件遵循 **GPL-2.0-only** 协议（详见各源文件 SPDX 头），与上游 OpenWrt 保持兼容。
