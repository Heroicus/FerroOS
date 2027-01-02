<!-- FerroOS 7.1.0 -->
<div align="center">

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/assets/ferroos-brand-dark.svg" />
  <source media="(prefers-color-scheme: light)" srcset="docs/assets/ferroos-brand-light.svg" />
  <img alt="FerroOS" src="docs/assets/ferroos-brand-light.svg" width="320" />
</picture>

<h3>The Full-Stack Rust Network OS · 下一代全栈 Rust 通用网络操作系统</h3>

<p>
  基于 OpenWrt 25.12 深度重构，彻底告别碎片化 Shell 胶水与陈旧 LuCI。<br />
  <strong>零厂商耦合的纯 Rust <code>ferro-core</code> 控制面 + 可插拔芯片插件 + 5 大 <code>#![no_std]</code> Rust 内核引擎</strong>，<br />
  一套系统横跨 <strong>10G 光猫 · Wi-Fi 7 硬路由 · 多核软路由</strong>，移植新硬件前端 <strong>0 行改动</strong>。
</p>

<p>
  <a href="https://github.com/Heroicus/FerroOS/releases/tag/v7.1.0"><img src="https://img.shields.io/badge/Release-v7.1.0-0c66e4?style=flat-square&logo=github" alt="FerroOS 7.1.0" /></a>
  <img src="https://img.shields.io/badge/OTA-seq%20710-087d72?style=flat-square" alt="OTA 710" />
  <img src="https://img.shields.io/badge/Full--Stack-Rust%20%2B%20C-e34c26?style=flat-square&logo=rust&logoColor=white" alt="Rust + C" />
  <a href="https://openwrt.org/"><img src="https://img.shields.io/badge/Base-OpenWrt%2025.12-007da5?style=flat-square&logo=openwrt&logoColor=white" alt="OpenWrt 25.12" /></a>
  <img src="https://img.shields.io/badge/UI-Zero--LuCI%20ES2022-2563eb?style=flat-square" alt="Zero-LuCI" />
  <a href="COPYING"><img src="https://img.shields.io/badge/License-GPL--2.0--only-475569?style=flat-square" alt="GPL-2.0-only" /></a>
</p>

<p>
  <a href="https://github.com/Heroicus/FerroOS/releases/tag/v7.1.0"><strong>⬇️ 下载固件</strong></a>
  &nbsp;·&nbsp;
  <a href="https://heroicus.github.io/FerroOS/">🌐 官网门户</a>
  &nbsp;·&nbsp;
  <a href="docs/architecture/board-porting-contract.md">🔌 0 改动移植新硬件</a>
  &nbsp;·&nbsp;
  <a href="docs/SUPPORTED_DEVICES.md">📱 19 款设备矩阵</a>
  &nbsp;·&nbsp;
  <a href="docs/FAQ_TROUBLESHOOTING_ZH.md">📖 排障速查</a>
  &nbsp;·&nbsp;
  <a href="README-FERROOS.md">🧭 架构导览</a>
</p>

<br />

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/assets/hero-showcase-dark.webp" />
  <source media="(prefers-color-scheme: light)" srcset="docs/assets/hero-showcase-light.webp" />
  <img alt="FerroOS 7.1.0 空气玻璃桌面与原生 App 级手机端控制台" src="docs/assets/hero-showcase-light.webp" width="100%" />
</picture>

<sub>空气玻璃 4 层桌面驾驶舱 + 独立重构的原生 App 级手机控制台 · 完整支持亮色 / 暗色自适应</sub>

</div>

<br />

---

## ✨ 为什么选择 FerroOS？

大多数路由与光猫系统陷在两个极端：原厂系统封闭黑盒，传统开源魔改又堆满祖传 Shell 与繁杂 LuCI 表单。**FerroOS 旨在把消费级 App 的直觉体验，与底层内核级的硬核掌控力合二为一。**

| 维度 | 传统 OpenWrt / 社区魔改 | **FerroOS 7.0** |
| :--- | :--- | :--- |
| **控制面底座** | 碎片化 Shell + Lua / ucode + 多个独立守护进程 | **单一静态 Rust 二进制 `ferro-core`**（纯通用 20 Crate 零外部依赖；芯片插件编译期按需裁剪） |
| **关键数据面** | 高度耦合厂商私有补丁与零散内核脚本 | **5 大 `#![no_std]` Rust 内核引擎**（Wi-Fi 7 / NPU / SEC / PON / FTTR） |
| **控制台体验** | 传统 LuCI 多层表单，手机端几乎不可用 | **零框架 ES2022 空气玻璃桌面 + 独立重构原生手机端**（首屏 ~197 KiB gzip） |
| **跨硬件移植** | 换一块板子就要大改前端页面与硬编码脚本 | **能力契约 `/api/capabilities` 驱动，移植新设备前端 0 行代码改动** |
| **故障定位** | 事后翻滚屏日志，现场早已被冲掉 | **17 分钟纯内存黑匣子**（0 闪存写入）+ **Ferro Doctor** 一键脱敏诊断 |
| **升级与迁移** | 手动备份容易丢配置或跨板刷砖 | **双签防砖 OTA + 90 秒失联自动回滚 + Ferro Vault AES-256 跨板迁徙** |

---

## 🚀 核心特性

<table>
  <tr>
    <td width="50%" valign="top">
      <h4>🦀 全栈 Rust，Core 与芯片插件编译期彻底解耦</h4>
      <code>package/ferro/</code> 承载 100% 厂商中立的 <code>ferro-core</code>（<code>ferro-apid</code> / <code>ferro-ota</code> / <code>ferro-flight</code> / <code>ferro-gate</code> / <code>ferro-mesh</code> / <code>ferro-ipsec</code> / <code>ferro-migrate</code>）；x86 / MTK / Rockchip / Realtek 编译<strong>零行中兴芯片代码</strong>，中兴平台按需开启 <code>platform-zte</code> 与 5 大 <code>#![no_std]</code> 内核引擎。
    </td>
    <td width="50%" valign="top">
      <h4>🧩 一套前端，适配任意网络硬件</h4>
      基于 <code>/api/capabilities</code>、<code>engines_list[]</code>、<code>thermal_sensors[]</code> 与动态 <strong>1–128 核频谱阵</strong>，自动裁剪光口 / FTTR / 无线模块。光猫、Wi-Fi 7 硬路由与 x86 软路由共用同一份前端产物。
    </td>
  </tr>
  <tr>
    <td width="50%" valign="top">
      <h4>🪶 小白 3 步上手，日常零心智负担</h4>
      3 步开箱向导（宽带 → Wi-Fi 改名改密 → 就绪体检）、直觉场景流控（均衡 / 电竞 / 观影 / 下载）、可视化光路与多 WAN 拓扑、人话健康评分（0–100），家人也能看懂。
    </td>
    <td width="50%" valign="top">
      <h4>🔬 极客四件套：黑匣子 · Doctor · Vault · MCP</h4>
      17 分钟内存环形波形回放、一键 12 项体检与脱敏包导出、纯 Rust AES-256-GCM 跨硬件无痛迁徙，以及直连 Claude / Cursor 的只读脱敏 <a href="tools/ferro-mcp/README.md"><strong>Ferro MCP</strong></a> AI 运维协议。
    </td>
  </tr>
  <tr>
    <td width="50%" valign="top">
      <h4>⚡ 硬件加速统一抽象 + Wi-Fi 7 低时延调优</h4>
      原生覆盖 ZTE NPU/WOE/BTTL、MTK PPE/WED、RTL9617C PE/WFO 与 x86 AES-NI/<code>nf_flowtable</code>；内置原生零依赖网关 <code>FerroGate</code>、UDP-4500 防断流硬件 IPsec、5GHz <code>ch149</code> 低尾延迟策略与诚实 SQM 整形。
    </td>
    <td width="50%" valign="top">
      <h4>🛡️ 多层防砖体系与 90 秒安全回滚</h4>
      OTA 强制校验 <code>board_id</code> + <code>compat_version</code> + 清单/镜像双签名 + 防降级序号 + 9 类 <code>FlashTopology</code>；改动管理端口、强制 HTTPS 或关键网络配置自带 90 秒防失联自动回退。
    </td>
  </tr>
</table>

---

## 🧩 一套前端，横跨异构硬件（0 行代码移植）

同一份 `ferro-web` 静态前端，无需任何条件编译或硬编码分支，自动识别底层硬件能力并变形：

<div align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/assets/platform-matrix-dark.webp" />
    <source media="(prefers-color-scheme: light)" srcset="docs/assets/platform-matrix-light.webp" />
    <img alt="FerroOS 跨平台自适应：10G 光猫、Wi-Fi 7 硬路由、12 核纯有线 x86_64 软路由" src="docs/assets/platform-matrix-light.webp" width="100%" />
  </picture>
</div>

目前已覆盖 **5 大 SoC 家族 · 19 款设备**（完整支持列表与成熟度分级见 **[多平台支持矩阵](docs/SUPPORTED_DEVICES.md)** 与 **[多平台架构导览](README-FERROOS.md)**）：

| 平台家族 | 代表设备 | 硬件加速引擎 | 前端与 OTA 自动适配 |
| :--- | :--- | :--- | :--- |
| **中兴 `ZX279133 / 132` 光猫** | **G100S-17N3 · G100P-17N6** *(🟢 正式版)*<br>G7715V5 · F7015TV3 · G7615A | ZTE NPU / ZCAM / WOE Wi-Fi 7 + BTTL SEC | 完整 10G 光路拓扑、FTTR 统一管理、双签 `.bin` OTA |
| **MediaTek Filogic 硬路由** | BPI-R4 · ZenWiFi BT8 · GL-MT3600BE · GL-MT6000 · Redmi AX6000 | MTK PPE 流表 / WED 无线直通 + ARMv8-CE | 自动隐藏光口与 FTTR，呈现通用拓扑、EasyMesh 与 `.itb` OTA |
| **Realtek Taurus 光猫** | 天邑 TYFZA1 · TYFCA1 · 友华 PT1500 · PT1570 | RTL9617C PE / WFO + ARMv8-CE | 自动适配 `fitblk_single_ubi` `.itb` 防砖升级与光口面板 |
| **`x86_64` / Rockchip 软路由** | 通用 `x86_64` (N100/HX470/PVE) · NanoPi R6S / R6C / R5S | Linux `nf_flowtable` + CAKE SQM + AES-NI / ARMv8-CE | 1–128 核频谱阵、真实 `k10temp`/`nvme` 探头、无无线自动裁剪、`.img.gz` OTA |

---

## 🔬 极客级可观测性 · 17 分钟纯内存黑匣子

网络抖动发生后再去翻日志往往为时已晚。FerroOS 内置 `ferro-flight` 环形内存黑匣子（**零闪存写入**），每秒记录 CPU / 软中断 / 内存 / 吞吐 / 光衰与硬件转发指标，随时拖动时间轴逐秒复盘、定格现场或导出脱敏诊断包：

<div align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/assets/blackbox-dark.webp" />
    <source media="(prefers-color-scheme: light)" srcset="docs/assets/blackbox-light.webp" />
    <img alt="FerroOS 17 分钟纯内存环形黑匣子逐秒波形回溯" src="docs/assets/blackbox-light.webp" width="96%" />
  </picture>
</div>

---

## 🏗️ 全栈 Rust 分层架构

```mermaid
graph TB
  subgraph UI["表现层 · package/ferro/ferro-web（零第三方框架 ES2022 · ~197 KiB gzip）"]
    W1["空气玻璃 4 层桌面控制台"]
    W2["独立原生 App 级手机端"]
    W3["统一能力驱动层 /api/capabilities"]
  end

  subgraph CTRL["纯通用控制面 · package/ferro/ferro-core（20 个通用 Rust Crate · 零厂商泄漏）"]
    C1["ferro-apid & ferro-hal<br/>REST / SSE / 跨平台 HAL"]
    C2["ferro-gate & ferro-ipsec<br/>原生网关 · UDP-4500 隧道"]
    C3["ferro-mesh & ferro-roam<br/>EasyMesh · Wi-Fi 7 漫游"]
    C4["ferro-ota & ferro-migrate<br/>双签防砖 · 90s 回滚"]
    C5["ferro-flight & Doctor / Vault<br/>17m 黑匣子 · AES-256 迁徙"]
  end

  subgraph PLUG["可选芯片插件 & 内核数据面 · 编译期按 Target 裁剪"]
    P1["platform-zte Feature（可选）<br/>仅在 ZTE 目标编入 · 非 ZTE 零依赖"]
    P2["ferro-kcore（5 大 #![no_std] 内核引擎）<br/>Wi-Fi 7 WOE · NPU · SEC · PON · FTTR"]
  end

  subgraph HW["底座 · OpenWrt 25.12 + Linux 7.3 / 6.12 LTS"]
    H1["ZTE ZX279133 / 132"]
    H2["MediaTek Filogic"]
    H3["Realtek Taurus"]
    H4["x86_64 & Rockchip"]
  end

  UI --> CTRL
  CTRL -.->|"仅 ZTE 目标按需启用"| PLUG
  CTRL --> HW
  PLUG --> H1
```

---

## 📦 获取镜像与快速上手

> **已有 FerroOS？** 直接在「系统设置 → 固件更新」一键在线 OTA 升级至 **`7.1.0`（`seq=710`）**。
> **仍在出厂系统？** 请先核对板型与闪存型号，按迁移指南完成首次过渡，**不要把日常 `.bin` 升级包直接写进出厂分区**。

### 中兴 G100 正式签名通道（`v7.1.0` · [SHA-256 校验清单][sums]）

**`17N3` 与 `17N6` 不可互刷**，即使闪存容量与兼容版本相同。下表容量指闪存而非运行内存。

| 机型与系统标识 | 日常升级 | 首次迁移与恢复 |
| :--- | :--- | :--- |
| **G100S-17N3**（512 MiB）及已统一布局的 **G100P-17N3**（256 MiB）<br>`zte,g100s-17n3` · 兼容 2.0 | [17N3 固件 .bin][n3-bin] · [软件清单][n3-pkgs] | [17N3 内存启动 .itb][n3-ram] · [512M 指南](docs/INSTALL_GUIDE_ZH.md) · [256M 指南](docs/G100P_256M_PORT_ZH.md) |
| **G100P-17N6**（512 MiB）<br>`zte,g100p-17n6` · 兼容 2.0 | [17N6 固件 .bin][n6-bin] · [软件清单][n6-pkgs] | [17N6 内存启动 .itb][n6-ram] · [17N6 指南](docs/INSTALL_GUIDE_ZH.md#n6-transit) |
| **旧布局 G100P-17N3**（256 MiB）<br>`zte,g100p-17n3-256m` · 兼容 1.0 | 仅用于旧布局过渡：[256M OTA 桥接包][bridge]，优先让 OTA 自动匹配 | 不用于原厂迁移；过渡后按系统报告的统一 17N3 板型升级。 |

> [!WARNING]
> **256M 机型刷机前务必核对闪存 ID。** Winbond W25N02GV（`ef,aa,22`）请严格按 [256M 移植指南](docs/G100P_256M_PORT_ZH.md) 操作；禾扬 HYF2GQ4UTACAE（`01,25,01,25`）仍受只读保护，仅限备份与临时内存启动，切勿擦写闪存、保存启动环境或刷入桥接包。

### 开发者本地验证与跨硬件移植

想把 FerroOS 移植到你手头的软路由、Wi-Fi 7 硬路由或第三方光猫？只需对接板级能力契约与构建配置，**前端 0 行代码改动**——直接阅读 **[跨平台板级适配与能力契约](docs/architecture/board-porting-contract.md)** 与 [`CONTRIBUTING.md`](CONTRIBUTING.md)：

```bash
# 1. Rust 工作区离线测试（零外部 crates.io 依赖，0 warnings）
RUSTFLAGS="-D warnings" cargo test --manifest-path package/ferro/ferro-rs/Cargo.toml --workspace --offline --locked

# 2. 验证纯通用 ferro-core 零厂商依赖（x86_64 / MTK / Rockchip / Realtek）
cargo tree --manifest-path package/ferro/ferro-rs/Cargo.toml -p ferro-core-bin --no-default-features --features production,ferro-api

# 3. 构建零框架前端并运行 6/6 发布门禁
node package/ferro/ferro-web/scripts/build.mjs
python3 -B tools/g100s-17n3/verify-ferro40-gates.py --require-dist

# 4. 编译其他平台（MediaTek / Realtek / Rockchip / x86_64）
bash tools/multi-board/build-x86-64.sh      # 通用 x86_64 (UEFI + Combined SquashFS)
bash tools/multi-board/build-bpi-r4.sh      # Banana Pi BPI-R4 (MT7988A + Wi-Fi 7)
bash tools/multi-board/build-rockchip.sh nanopi-r6s
```

---

## 📚 详细说明与完整文档索引

<details>
<summary><strong>📋 展开查看 v7.1.0 完整更新日志 & 512 MiB 内存分配说明</strong></summary>

<br />

| 模块 | 核心升级 | 入口 / 文档 |
| :--- | :--- | :--- |
| **真解耦 Core / 芯片物理分层 + 防级联防砖保护** | 将全部平台无关核心独立收拢至 `package/ferro/`（`ferro-core` / `ferro-rs` / `ferro-web` / `ferro-ipsec-gw` / `ddns-scripts-alidns` / `usteer`），并通过 Cargo `platform-zte` feature 编译期彻底隔离中兴芯片代码；非 ZTE 构建零中兴依赖；中兴机型通过 `PROVIDES:=zte-core` 与兼容软链无缝平滑 OTA。软件商店新增 APK 传递依赖闭包防砖拦截，彻底杜绝经由驱动/共享库级联卸载控制面。 | `package/ferro/` · `package/zte/ferro-kcore/` |
| **全排事件驱动面板指示灯系统（零轮询）** | 全面打通中兴 G100S / G100P 面板 13 颗物理指示灯（零常驻进程、零 20Hz I²C 轮询）：修复 mac80211 `phy0radio` 晚绑定 Wi-Fi 灯常灭问题；打通 `green:status` 联网、`green:vpn`（IPsec/WG/Tailscale/TUN）、`green:usb` 外设热插拔、`red:alarm` ≥85°C 高温告警与 `green:olt`/`green:fttr` 从猫灯统一静音协议；`ferro-migrate` 自动清理历史匿名 `default='0'` 脏灯配置，并开启 `G100P-17N6` 面板灯光开关。 | 系统设置 → 系统常规 → 面板指示灯 |
| **跨平台通用 Rust HAL 与真解耦** | `ferro-apid` 新增 `generic_linux()` 通用探测、`engines_list[]` / `thermal_sensors[]` 通用遥测与 sysfs 物理口实时速率采样；`ferro-migrate` 全面翻转为正向板级白名单；恢复通用 `aarch64` 原生 ARMv8-CE 硬加密指令；OTA 上传原生支持全 9 类 `FlashTopology`。已在旗舰光猫、12 核纯有线 x86_64 软路由、4 核 ARM Wi-Fi 7 硬路由三套异构画像下实测验证零泄露自适应。 | [跨平台板级适配与能力契约](docs/architecture/board-porting-contract.md) · [多平台支持矩阵](docs/SUPPORTED_DEVICES.md) |
| **空气玻璃桌面 4 层 + 原生手机端 UI** | 首页收束为精炼 4 层布局（通透悬浮拓扑 + 折叠多 WAN → 微圆环/1–128 核频谱 + 实时流量驾驶舱 → 物理端口 → 终端与活跃应用）；移动端（`<= 768px`）按原生路由 App 重构；新手向导 Step 2 解锁 Wi-Fi 改名改密、流控首屏置顶场景与带宽、软件商店焕新矢量图标、手机黑匣子改为 4 列紧凑表，并清理全仓死代码与冗余样式（首屏再减 ~10.6 KiB gzip）。 | 运行总览、流控与加速、软件商店、快速配置向导 |
| **多 WAN 聚合强化 + FTTR 原厂从猫同步** | 吸收并加固 PR #17 桌面多 WAN 表格布局、IPv6 配对与多线路吞吐聚合；对齐上游 `fxfall/ZWRT` 完善 EasyMesh-R1 原厂从猫 Wi-Fi 同步（恢复 `TLV 0x85` 优先级、补齐 180B `00:19:C6` `DevIdenExt`、同步实时无线/MLO 凭据与定期续期巡检）。 | 宽带与上联（光纤）→ 多线宽带、无线与组网 → 全屋组网 |
| **Wi-Fi 7 低时延对齐与诚实 SQM（继承 7.0.2）** | CN/HK/US/TW/AU/SG 地区 5GHz 80MHz 优先固定 `ch149`（对齐苹果 AWDL 社会信道，规避约 524ms 跨频跳切造成的 80ms+ 尾延迟尖峰），160MHz 保持 `36/44`；对齐原厂默认 `he_twt_responder=1`（`he_btwt_disabled=1`、`uAPSD=0`、`DTIM=1`）；上下行 SQM 诚实带宽整形与 `FerroGate` 原生网关完整保留。 | 无线与组网 → 无线设置、流控与加速 → 智能流控 |

> **512 MiB 内存透明度说明**：在 **512 MiB** 中兴 G100 机型上，约 **107 MiB** 由 NPU 与 48 MiB WOE 硬件引擎独占，Linux 可见约 **373 MiB**，其余为内核等系统开销；各平台（1G / 4G / 8G / 16G 硬路由与软路由）均按实际硬件动态检测显示。

</details>

<details>
<summary><strong>🛠️ 展开查看：从原厂迁移、在线升级与常用排障命令</strong></summary>

<br />

### 从原厂迁移

1. 按对应指南备份原厂分区和配置，确认串口恢复与有线管理可用。指南中保留了历史文件名，下载以本版机型表为准。
2. 从**同一次发布**取得对应的 `.bin`、`-transit.itb`、迁移工具和校验清单。17N3 的 512M、256M 分别使用 `g100s-migrate-464m.sh`、`g100p-migrate-256m.sh`；17N6 使用 `g100p-17n6-migrate.sh` 和配套 Python 工具。
3. 在电脑上核对 [SHA-256][sums]，用相应脚本的 `--check --dir <发布文件目录>` 离线检查。**过渡 .itb 只用于内存启动，不能上传到升级页面。** 分区或板型检查未通过时不要强刷。

全新安装后，17N3 默认访问 `http://192.168.100.1/`，17N6 默认访问 `http://192.168.1.1/`。保留配置升级沿用原管理地址，根路径自动进入 `/ferro/`。

### 在线升级与软件源

1. 先导出配置，单独备份自装应用数据，确认供电稳定。
2. 在「系统设置 → 固件更新」检查更新，核对目标版本、板型及保留配置选项，再下载升级。重启后检查版本、网络、无线和应用状态。
3. 本版稳定通道为 **`7.1.0` / `seq=710`**。客户端检查[更新清单][ota]、[清单签名][ota-sig]、镜像签名与防降级序号。离线升级只上传对应板型的固件包。
4. 安装内核模块时使用[本版签名软件源][kmods]。内核版本相同也要核对构建 ABI，勿混装其他版本的模块或强行忽略依赖。

### 常用命令

```sh
cat /tmp/sysinfo/board_name
cat /etc/zwrt_version /etc/zwrt_sequence /etc/zwrt_build
ferro-ota status      # 兼容旧命令 zte-ota status
ferro-ota check --force
npu-qos flow --help
```

命令行升级时，确认清单匹配并已备份后执行 `ferro-ota download`，再用 `ferro-ota verify` 验证；最后执行 `ferro-ota apply --keep-config` 会刷写并重启（老固件亦兼容 `zte-ota` 命令）。

</details>

<details>
<summary><strong>🗂️ 展开查看：完整源码目录、全部技术文档与历史 Runbook 索引</strong></summary>

<br />

| 主题 | 源码与文档 |
| :--- | :--- |
| 新手与排障 | **[常见问题与排障速查](docs/FAQ_TROUBLESHOOTING_ZH.md)** · [512M 安装与升级指南](docs/INSTALL_GUIDE_ZH.md) · [256M 移植指南](docs/G100P_256M_PORT_ZH.md) · **[内置硬件加速 IPsec 网关教程](docs/IPSEC_SEC_OFFLOAD_GUIDE_ZH.md)** |
| 跨平台与硬件 | **[跨平台板级适配与能力契约](docs/architecture/board-porting-contract.md)** · **[多平台支持矩阵](docs/SUPPORTED_DEVICES.md)** · [多平台架构导览](README-FERROOS.md) · [设备树与内核](target/linux/zte/) · [天邑 TYFZA1 适配](docs/boards/tyfza1.md) · [硬件档案](docs/HARDWARE_ROADMAP_ZH.md) · [01 NPU、流控与调频](docs/architecture/01-zx279133-npu-sqm-cpufreq.md) · [G100S 硬件与 Wi-Fi 7 调优记录](docs/architecture/03-g100s-oem-alignment-ledger.md) · [NPU 代理协议设计](docs/NPU_PROXY_BTTL_PHASE2_SPEC.md) |
| 无线与漫游 | [mt76 驱动](package/kernel/mt76/) · [Wi-Fi 7 开关](docs/WIFI7_SWITCHES_ZH.md) · [MLO 与 Mesh](docs/WIFI7_MLO_MESH_GUIDE_ZH.md) · [无线实测](docs/G100_WIFI_VALIDATION_ZH.md) · [02 无线卸载](docs/architecture/02-mt7993-woe-ps-and-wifi7-mlo.md) · [04 FTTR 漫游](docs/architecture/04-fttr-roaming.md) |
| 光口与控制面 | [纯通用 Rust 控制面 (`package/ferro/ferro-rs`)](package/ferro/ferro-rs/) · [原生前端 (`package/ferro/ferro-web`)](package/ferro/ferro-web/) · [5 大 Rust 内核引擎 (`package/zte/ferro-kcore`)](package/zte/ferro-kcore/) · [AI 运维桥接 (`ferro-mcp`)](tools/ferro-mcp/README.md) · [光猫功能验证](docs/PON_VALIDATION_ZH.md) · [03 Mini-OLT 与 10G-EPON](docs/architecture/03-zx279201-miniolt-and-10gepon.md) · [05 历史 LuCI 入口](docs/architecture/05-luci-single-entry-and-quickstart-card.md) · [09 多拨与页面审计](docs/architecture/09-multidial-and-ui-audit-zh.md) · [10 FTTR 发布报告](docs/architecture/10-fttr-zx279201-gm232-release-zh.md) · [11 上行 BWmap 授权](docs/architecture/11-upstream-bwmap-grant-and-rc-verification-zh.md) · [12 历史前端/rpcd Review](docs/architecture/12-frontend-rpcd-release-review-zh.md) |
| 升级与架构 | [07 OTA 接口](docs/architecture/07-zte-ota-api.md) · [08 升级、签名与遥测](docs/architecture/08-upgrade-and-telemetry-contracts.md) · [升级保留用户插件](docs/architecture/15-user-packages-preserve-zh.md) · [补丁与软件包索引](docs/architecture/PATCH-INDEX.md) |
| 开发与验证 | [构建与迁移工具](tools/g100s-17n3/) · [自动化测试](tests/) · [3.1.0 独立审计报告](docs/architecture/13-3.1.0-audit-zh.md) · [社区技术文章](docs/COMMUNITY-POST.md) |

**历史发版 Runbook 归档（v3.1.0 – v3.1.10）**：[3.1.10](docs/RELEASE_3.1.10_RUNBOOK_ZH.md) · [3.1.9](docs/RELEASE_3.1.9_RUNBOOK_ZH.md) · [3.1.8](docs/RELEASE_3.1.8_RUNBOOK_ZH.md) · [3.1.7](docs/RELEASE_3.1.7_RUNBOOK_ZH.md) · [3.1.6](docs/RELEASE_3.1.6_RUNBOOK_ZH.md) · [3.1.5](docs/RELEASE_3.1.5_RUNBOOK_ZH.md) · [3.1.4](docs/RELEASE_3.1.4_RUNBOOK_ZH.md) · [3.1.3](docs/RELEASE_3.1.3_RUNBOOK_ZH.md) · [3.1.2](docs/RELEASE_3.1.2_RUNBOOK_ZH.md) · [3.1.1](docs/RELEASE_3.1.1_RUNBOOK_ZH.md) · [3.1.0](docs/RELEASE_3.1.0_RUNBOOK_ZH.md)

</details>

---

## 🤝 社区、安全与致谢

- **社区交流**：技术交流与板级适配讨论 QQ 群 `828206147`，欢迎提交 Issue 与 [PR](CONTRIBUTING.md) 共同扩展硬件生态。
- **独立开源声明**：本项目由社区独立维护并免费开源，与中兴通讯、中兴微电子及运营商无任何隶属或合作关系。**禁止商业预刷、打包售卖或收费代刷**。
- **安全与隐私**：仅在自有或获授权设备上操作；反馈问题请使用 **Ferro Doctor** 导出脱敏诊断包，切勿公开 SN、LOID、宽带账密或原始抓包。本项目聚焦光接入、路由与无线，不支持模拟电话口（FXS / VoIP / RJ11）。
- **致谢**：项目基于 [OpenWrt](https://openwrt.org/)、[iStoreOS](https://github.com/istoreos/istoreos) 与 [ZWRT](https://github.com/fxfall/ZWRT)。感谢 [Allen-1002](https://github.com/Allen-1002)、[mayipashu](https://github.com/mayipashu)、[568379030](https://github.com/568379030) 及所有社区贡献者的支持。项目按 [GPL-2.0-only](COPYING) 协议开源。

<div align="center">

<br />

<a href="https://star-history.com/#Heroicus/FerroOS&Date">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="https://api.star-history.com/svg?repos=Heroicus/FerroOS&type=Date&theme=dark" />
    <source media="(prefers-color-scheme: light)" srcset="https://api.star-history.com/svg?repos=Heroicus/FerroOS&type=Date" />
    <img alt="Star History Chart" src="https://api.star-history.com/svg?repos=Heroicus/FerroOS&type=Date" width="680" />
  </picture>
</a>

<br />

**如果 FerroOS 让你的光猫或路由器焕发了新生，欢迎点一颗 ⭐ Star 支持开源！**

</div>

[release]: https://github.com/Heroicus/FerroOS/releases/tag/v7.1.0
[sums]: https://github.com/Heroicus/FerroOS/releases/download/v7.1.0/SHA256SUMS.txt
[bridge]: https://github.com/Heroicus/FerroOS/releases/download/v7.1.0/FerroOS-G100-17N3-7.1.0-256M-ota-bridge.bin
[n3-bin]: https://github.com/Heroicus/FerroOS/releases/download/v7.1.0/FerroOS-G100-17N3-7.1.0.bin
[n3-ram]: https://github.com/Heroicus/FerroOS/releases/download/v7.1.0/FerroOS-G100-17N3-7.1.0-transit.itb
[n3-pkgs]: https://github.com/Heroicus/FerroOS/releases/download/v7.1.0/FerroOS-G100-17N3-7.1.0.manifest
[n6-ram]: https://github.com/Heroicus/FerroOS/releases/download/v7.1.0/FerroOS-G100-17N6-7.1.0-transit.itb
[n6-bin]: https://github.com/Heroicus/FerroOS/releases/download/v7.1.0/FerroOS-G100-17N6-7.1.0.bin
[n6-pkgs]: https://github.com/Heroicus/FerroOS/releases/download/v7.1.0/FerroOS-G100-17N6-7.1.0.manifest
[kmods]: https://github.com/Heroicus/ZWRT-G100S-17N3/tree/gh-pages/kmods
[ota]: https://heroicus.github.io/ZWRT-G100S-17N3/ota/latest.json
[ota-sig]: https://heroicus.github.io/ZWRT-G100S-17N3/ota/latest.json.sig
