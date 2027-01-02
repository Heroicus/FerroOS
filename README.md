# FerroOS 7.0.3 · 全栈 Rust 通用网络操作系统

[![稳定版 7.0.3](https://img.shields.io/badge/FerroOS-7.0.3-0759c7)][release] ![稳定通道序号 703](https://img.shields.io/badge/OTA-703-087d72) [![Linux 7.3.10](https://img.shields.io/badge/Linux-7.3.10-273b52)][kmods] [![OpenWrt 25.12](https://img.shields.io/badge/OpenWrt-25.12-007da5)](https://openwrt.org/) ![Rust + C](https://img.shields.io/badge/Full--Stack-Rust%20%2B%20C-d9532f) [![GPL-2.0-only](https://img.shields.io/badge/license-GPL--2.0--only-536175)](COPYING)

**下一代全栈 Rust + C 开源网络操作系统**——基于 OpenWrt 25.12 深度重构，彻底告别碎片化 Shell 胶水与陈旧 LuCI，把控制面与内核关键数据面引擎统一收拢到 Rust 体系，面向 **10G 光猫、Wi-Fi 7 硬路由、多核 x86_64 / ARM 软路由** 提供“小白开箱即用、极客深度掌控、开发者 0 前端改动即可移植”的统一体验。

**[下载固件][release]** · [官网门户](https://heroicus.github.io/FerroOS/) · [跨平台移植契约](docs/architecture/board-porting-contract.md) · [多平台支持矩阵](docs/SUPPORTED_DEVICES.md) · [SHA-256 校验][sums] · [安装与迁移](docs/INSTALL_GUIDE_ZH.md) · [常见问题](docs/FAQ_TROUBLESHOOTING_ZH.md) · [历次发布](https://github.com/Heroicus/FerroOS/releases)

> **已有 FerroOS？** 直接在「系统设置 → 固件更新」在线 OTA 升级至 `7.0.3`。**仍在出厂系统？** 先看下方机型表与迁移指南，不要把日常升级包写进出厂分区。**想为自己的软路由 / 硬路由 / 光猫移植 FerroOS？** 直接查看 **[跨平台板级适配与能力契约](docs/architecture/board-porting-contract.md)** 与 [多平台架构导览](README-FERROOS.md)。

---

## 什么是 FerroOS？

传统网络设备系统往往困在两个极端里：原厂固件封闭难调、选项藏在黑盒里；而传统社区固件又堆满祖传 Shell 脚本和密密麻麻的 LuCI 表单，普通用户看不明白，硬核玩家排查性能瓶颈缺抓手，开发者想搬到新板子更是牵一发而动全身。

**FerroOS 选择从底座重写一套真正的现代网络操作系统：**

- **全栈 Rust 化，不止于壳**：将原本分散的守护进程、配置迁移、OTA 升级、网关代理、Mesh/FTTR 管理与遥测采集合并为单一静态二进制 `zte-core`（27 个 Rust crate，构建零外网 crates.io 依赖）；更进一步把 Wi-Fi 7 无线卸载调度、NPU 流表与 SQM、硬件加解密、PON 光口和 FTTR 复用拆分为 **5 大 `#![no_std]` Rust 内核引擎**（`ferro-kcore`），直接协作 Linux 内核与芯片硬件管线。
- **彻底解耦硬件与界面**：所有页面、指标和导航均由统一的能力契约 `/api/capabilities` 与通用遥测数组（`engines_list[]`、`thermal_sensors[]`、`ports[]`）驱动。不管是带 10G PON 与 FTTR 的旗舰光猫、Wi-Fi 7 硬路由，还是 12 核纯有线 x86_64 软路由，**共用同一套前端，移植新硬件前端 0 行代码改动**。
- **一套系统，两种深度**：日常首页克制直观，手机端按原生路由 App 心智打造；点进专业域和黑匣子，又能看到核级 CPU 频谱、硬件流表、空口/光路实时遥测、甚至通过 MCP 让 AI 助手直接协助只读排障。

```text
┌────────────────────────────────────────────────────────────────────────────┐
│  表现层 · ferro-web（零第三方框架 ES2022 · 空气玻璃桌面 + 原生 App 级手机端）  │
│  完全由 /api/capabilities 驱动 · 无光口/无线/FTTR 时自动裁剪 · 移植 0 前端改动 │
├────────────────────────────────────────────────────────────────────────────┤
│  控制面 · zte-core（27 个 Rust crate 多合一 · 离线可复现构建 · 90s 事务回滚） │
│  ferro-apid (REST/SSE) · ferro-gate (原生网关) · ferro-mesh · ferro-ipsec   │
│  zte-ota (双签防砖) · ferro-migrate (正向白名单迁移) · zwrt-flight (黑匣子)   │
├────────────────────────────────────────────────────────────────────────────┤
│  内核数据面 · ferro-kcore（5 大 #![no_std] Rust 内核引擎 + ferro-kcore-abi） │
│  ferro-wifi-kcore · ferro-npu-kcore · ferro-sec-kcore · ferro-pon/fttr     │
├────────────────────────────────────────────────────────────────────────────┤
│  底层底座 · OpenWrt 25.12 + Linux 7.3 / 6.12 LTS                            │
│  中兴 ZX279133/132 · MediaTek Filogic · Realtek Taurus · Rockchip · x86_64  │
└────────────────────────────────────────────────────────────────────────────┘
```

---

## 为两类人而生

### 给普通用户与家庭主力

- **3 步开箱向导**：首次进入按「宽带上网 → Wi-Fi 改名改密 → 就绪体检」走完即用，不用翻复杂菜单。
- **空气玻璃桌面 + 原生 App 级手机端**：桌面端以 4 层清晰信息架构呈现全链路光路/宽带拓扑、实时速度、物理口与在线设备；手机端独立重构为首屏驾驶舱、横向链路、折叠多 WAN 与横滑端口条，单手操作无压力。
- **场景化流控与人话体检**：流控首屏直接选「均衡 / 电竞 / 观影 / 下载」与宽带带宽；**Ferro Doctor** 用人话给出 12 项全链路体检评分（0–100）和排障建议。
- **双签防砖 OTA + 90 秒防失联回滚**：支持校验清单签名、镜像签名与防降级序号；修改管理端口、强制 HTTPS 或关键网络配置时带 90 秒自动回退保护，不怕改错失联。

### 给极客玩家与社区开发者

- **0 前端改动跨硬件移植**：通过 `generic_linux()` 通用硬件探测、`engines_list[]` 硬件引擎清单、动态多核频谱（1–128 核）与全 9 类 `FlashTopology`（`.bin` / `.itb` / `.img.gz`），只需对接板级能力和构建配置即可点亮新设备，详见 **[跨平台板级适配与能力契约](docs/architecture/board-porting-contract.md)**。
- **17 分钟纯内存黑匣子**：`zwrt-flight` 环形内存采样（不写闪存），记录逐秒 CPU / 软中断 / 内存 / 吞吐 / 光路与硬件卸载波形，卡顿或波动发生后随时回头定格取证。
- **Ferro Vault 跨板加密迁徙**：纯 Rust AES-256-GCM + PBKDF2-HMAC-SHA256 加密配置包，支持跨机型迁移核心网络与服务配置，自动剥离原机 MAC 与硬件路径，导入同样受 90 秒回滚保护。
- **Ferro MCP（AI 运维桥接）**：内置零依赖 Node.js Stdio MCP Server（[`tools/ferro-mcp/`](tools/ferro-mcp/README.md)），直连 Claude Desktop / Cursor / Windsurf，默认严格只读且全链路脱敏（SN / LOID / PSK / Token 绝不回显）。
- **原生套件与硬件加速**：集成自研原生 Rust 网关套件 `FerroGate`、支持 UDP-4500 NAT-T 与故障自动回切的硬件加速 IPsec，以及面向 Wi-Fi 7 MLO、SQM 诚实整形与多 WAN 聚合的深度调优。

---

## 跨平台支持与硬件加速抽象

FerroOS 以中兴 10G Wi-Fi 7 旗舰光猫为真机主力标杆，同时已完成 **5 大 SoC 家族、19 款设备**的独立 defconfig、HAL 适配与防砖守卫（完整列表与成熟度分级见 [多平台支持矩阵](docs/SUPPORTED_DEVICES.md) 与 [多平台架构导览](README-FERROOS.md)）：

| 平台家族 | 转发与无线加速引擎 | 加密加速引擎 | 前端与 OTA 自适应展现 |
| :-- | :-- | :-- | :-- |
| **中兴 ZX279133 / ZX279132 光猫**<br>*(G100S / G100P 为 🟢 真机正式版)* | ZTE NPU / ZCAM / WOE Wi-Fi 7 | BTTL SEC 硬件加解密 | 完整光路拓扑、FTTR 从猫统一管理、硬件流表诊断与双签 `.bin` OTA |
| **MediaTek Filogic 880/860/830 硬路由**<br>*(BPI-R4 / BT8 / MT6000 / AX6000 等)* | MTK PPE 流表 / WED 无线直通 | ARMv8-CE 指令集加速 | 自动隐藏光口与 FTTR，展示通用网络拓扑、EasyMesh 与 `.itb` OTA |
| **Realtek RTL9617C / RTL9607DM 光猫**<br>*(TYFZA1 / PT1500 / PT1570 / TYFCA1)* | RTL9617C PE / WFO | ARMv8-CE 指令集加速 | 自动适配 `fitblk_single_ubi` `.itb` 防砖升级与光口面板 |
| **x86_64 / Rockchip ARM64 软路由**<br>*(通用 x86_64 / NanoPi R6S / R5S)* | Linux `nf_flowtable` + CAKE SQM | AES-NI / ARMv8-CE | 1–128 核自适应频谱阵、真实 `k10temp`/`nvme` 探头、无无线自动裁剪无线域、`.img.gz` OTA |

---

## v7.0.3 核心更新

| 模块 | 核心升级 | 入口 / 文档 |
| :-- | :-- | :-- |
| **全栈 5 大 `#![no_std]` Rust 内核引擎（7.0 底座）** | Wi-Fi 7 无线卸载与 PS 调度（`ferro-wifi-kcore`）、NPU 流表与 SQM（`ferro-npu-kcore`）、BTTL 硬件加密（`ferro-sec-kcore`）、PON 光口（`ferro-pon-kcore`）与 FTTR/SFP 复用控制（`ferro-fttr-kcore`）统一收拢为独立 Rust 内核模块；用户态控制面全面纯 Rust 化。 | `package/zte/ferro-kcore/` · `package/zte/zte-rs/` |
| **跨平台通用 Rust HAL 与真解耦** | `ferro-apid` 新增 `generic_linux()` 通用探测、`engines_list[]` / `thermal_sensors[]` 通用遥测与 sysfs 物理口实时速率采样；`ferro-migrate` 全面翻转为正向板级白名单；恢复通用 `aarch64` 原生 ARMv8-CE 硬加密指令；OTA 上传原生支持全 9 类 `FlashTopology`。已在旗舰光猫、12 核纯有线 x86_64 软路由、4 核 ARM Wi-Fi 7 硬路由三套异构画像下实测验证零泄露自适应。 | [跨平台板级适配与能力契约](docs/architecture/board-porting-contract.md) · [多平台支持矩阵](docs/SUPPORTED_DEVICES.md) |
| **空气玻璃桌面 4 层 + 原生手机端 UI** | 首页收束为精炼 4 层布局（通透悬浮拓扑 + 折叠多 WAN → 微圆环/1–128 核频谱 + 实时流量驾驶舱 → 物理端口 → 终端与活跃应用）；移动端（`<= 768px`）按原生路由 App 重构；新手向导 Step 2 解锁 Wi-Fi 改名改密、流控首屏置顶场景与带宽、软件商店焕新矢量图标、手机黑匣子改为 4 列紧凑表，并清理全仓死代码与冗余样式（首屏再减 ~10.6 KiB gzip）。 | 运行总览、流控与加速、软件商店、快速配置向导 |
| **多 WAN 聚合强化 + FTTR 原厂从猫同步** | 吸收并加固 PR #17 桌面多 WAN 表格布局、IPv6 配对与多线路吞吐聚合；对齐上游 `fxfall/ZWRT` 完善 EasyMesh-R1 原厂从猫 Wi-Fi 同步（恢复 `TLV 0x85` 优先级、补齐 180B `00:19:C6` `DevIdenExt`、同步实时无线/MLO 凭据与定期续期巡检）。 | 宽带与上联（光纤）→ 多线宽带、无线与组网 → 全屋组网 |
| **Wi-Fi 7 低时延对齐与诚实 SQM（继承 7.0.2）** | CN/HK/US/TW/AU/SG 地区 5GHz 80MHz 优先固定 `ch149`（对齐苹果 AWDL 社会信道，规避约 524ms 跨频跳切造成的 80ms+ 尾延迟尖峰），160MHz 保持 `36/44`；对齐原厂默认 `he_twt_responder=1`（`he_btwt_disabled=1`、`uAPSD=0`、`DTIM=1`）；上下行 SQM 诚实带宽整形与 `FerroGate` 原生网关完整保留。 | 无线与组网 → 无线设置、流控与加速 → 智能流控 |

> **内存透明度说明**：在 **512 MiB** 中兴 G100 机型上，约 **107 MiB** 由 NPU 与 48 MiB WOE 硬件引擎独占，Linux 可见约 **373 MiB**，其余为内核等系统开销；各平台（1G / 4G / 8G / 16G 硬路由与软路由）均按实际硬件动态检测显示。

---

## 选对镜像（中兴 G100 正式签名通道）

先核对铭牌和系统报告的板型，再看闪存型号。**17N3 与 17N6 不可互刷**，即使容量和兼容版本相同。下表中的容量指闪存，不是运行内存。其他多平台设备（BPI-R4 / GL-MT6000 / Redmi AX6000 / TYFZA1 / NanoPi R6S / 通用 x86_64 等）构建方式见 [多平台支持矩阵](docs/SUPPORTED_DEVICES.md) 与 [多平台架构导览](README-FERROOS.md)。

| 机型与系统标识 | 日常升级 | 首次迁移与恢复 |
| :-- | :-- | :-- |
| **G100S-17N3**（512 MiB）及已统一布局的 **G100P-17N3**（256 MiB）<br>`zte,g100s-17n3` · 兼容 2.0 | [17N3 固件 .bin][n3-bin] · [软件清单][n3-pkgs] | [17N3 内存启动 .itb][n3-ram] · [512M 指南](docs/INSTALL_GUIDE_ZH.md) · [256M 指南](docs/G100P_256M_PORT_ZH.md) |
| **G100P-17N6**（512 MiB）<br>`zte,g100p-17n6` · 兼容 2.0 | [17N6 固件 .bin][n6-bin] · [软件清单][n6-pkgs] | [17N6 内存启动 .itb][n6-ram] · [17N6 指南](docs/INSTALL_GUIDE_ZH.md#n6-transit) |
| **旧布局 G100P-17N3**（256 MiB）<br>`zte,g100p-17n3-256m` · 兼容 1.0 | 仅用于旧布局过渡：[256M OTA 桥接包][bridge]，优先让 OTA 自动匹配 | 不用于原厂迁移；过渡后按系统报告的统一 17N3 板型升级。 |

> [!WARNING]
> **256M 先确认闪存。** Winbond W25N02GV（`ef,aa,22`）按专用指南操作。禾扬 HYF2GQ4UTACAE（`01,25,01,25`）仍受只读保护，仅限备份与临时内存启动。不要擦写闪存、保存启动环境或使用桥接包。型号不明时先停止迁移。

### 从原厂迁移

1. 按对应指南备份原厂分区和配置，确认串口恢复与有线管理可用。指南中保留了历史文件名，下载以本版机型表为准。
2. 从**同一次发布**取得对应的 `.bin`、`-transit.itb`、迁移工具和校验清单。17N3 的 512M、256M 分别使用 `g100s-migrate-464m.sh`、`g100p-migrate-256m.sh`；17N6 使用 `g100p-17n6-migrate.sh` 和配套 Python 工具。
3. 在电脑上核对 [SHA-256][sums]，用相应脚本的 `--check --dir <发布文件目录>` 离线检查。**过渡 .itb 只用于内存启动，不能上传到升级页面。** 分区或板型检查未通过时不要强刷。

全新安装后，17N3 默认访问 `http://192.168.100.1/`，17N6 默认访问 `http://192.168.1.1/`。保留配置升级沿用原管理地址，根路径自动进入 `/ferro/`。

### 在线升级与软件源

1. 先导出配置，单独备份自装应用数据，确认供电稳定。
2. 在「系统设置 → 固件更新」检查更新，核对目标版本、板型及保留配置选项，再下载升级。重启后检查版本、网络、无线和应用状态。
3. 本版稳定通道为 **`7.0.3` / `seq=703`**。客户端检查[更新清单][ota]、[清单签名][ota-sig]、镜像签名与防降级序号。离线升级只上传对应板型的固件包。
4. 安装内核模块时使用[本版签名软件源][kmods]。内核版本相同也要核对构建 ABI，勿混装其他版本的模块或强行忽略依赖。

### 常用命令

```sh
cat /tmp/sysinfo/board_name
cat /etc/zwrt_version /etc/zwrt_sequence /etc/zwrt_build
zte-ota status
zte-ota check --force
npu-qos flow --help
```

命令行升级时，确认清单匹配并已备份后执行 `zte-ota download`，再用 `zte-ota verify` 验证；最后执行 `zte-ota apply --keep-config` 会刷写并重启。

---

## 安全与社区

- 社区独立维护，免费开源；与中兴通讯、中兴微电子及运营商无隶属或合作关系。请勿商业预刷、打包售卖或收费代刷。
- 仅在自有或获授权的设备上操作。管理页面限可信网络访问，首次使用请设置独立的管理凭据。反馈时仅提供脱敏日志（推荐直接使用 **Ferro Doctor** 导出脱敏诊断包），勿公开设备标识、认证信息、备份或原始抓包。
- 本项目聚焦光接入、路由和无线功能，不支持模拟电话口（FXS / VoIP / RJ11）。欢迎参与多平台移植与贡献（见 [`CONTRIBUTING.md`](CONTRIBUTING.md)），技术交流 QQ 群：`828206147`。

---

## 开源源码与文档索引

| 主题 | 源码与文档 |
| --- | --- |
| 新手与排障 | **[常见问题与排障速查](docs/FAQ_TROUBLESHOOTING_ZH.md)** · [512M 安装与升级指南](docs/INSTALL_GUIDE_ZH.md) · [256M 移植指南](docs/G100P_256M_PORT_ZH.md) · **[内置硬件加速 IPsec 网关教程](docs/IPSEC_SEC_OFFLOAD_GUIDE_ZH.md)** |
| 跨平台与硬件 | **[跨平台板级适配与能力契约](docs/architecture/board-porting-contract.md)** · **[多平台支持矩阵](docs/SUPPORTED_DEVICES.md)** · [多平台架构导览](README-FERROOS.md) · [设备树与内核](target/linux/zte/) · [天邑 TYFZA1 适配](docs/boards/tyfza1.md) · [硬件档案](docs/HARDWARE_ROADMAP_ZH.md) · [01 NPU、流控与调频](docs/architecture/01-zx279133-npu-sqm-cpufreq.md) · [G100S 硬件与 Wi-Fi 7 调优记录](docs/architecture/03-g100s-oem-alignment-ledger.md) · [NPU 代理协议设计](docs/NPU_PROXY_BTTL_PHASE2_SPEC.md) |
| 无线与漫游 | [mt76 驱动](package/kernel/mt76/) · [Wi-Fi 7 开关](docs/WIFI7_SWITCHES_ZH.md) · [MLO 与 Mesh](docs/WIFI7_MLO_MESH_GUIDE_ZH.md) · [无线实测](docs/G100_WIFI_VALIDATION_ZH.md) · [02 无线卸载](docs/architecture/02-mt7993-woe-ps-and-wifi7-mlo.md) · [04 FTTR 漫游](docs/architecture/04-fttr-roaming.md) |
| 光口与控制面 | [Rust 控制面 (`zte-rs`)](package/zte/zte-rs/) · [5 大 Rust 内核引擎 (`ferro-kcore`)](package/zte/ferro-kcore/) · [原生前端 (`ferro-web`)](package/zte/ferro-web/) · [AI 运维桥接 (`ferro-mcp`)](tools/ferro-mcp/README.md) · [光猫功能验证](docs/PON_VALIDATION_ZH.md) · [03 Mini-OLT 与 10G-EPON](docs/architecture/03-zx279201-miniolt-and-10gepon.md) · [05 历史 LuCI 入口](docs/architecture/05-luci-single-entry-and-quickstart-card.md) · [09 多拨与页面审计](docs/architecture/09-multidial-and-ui-audit-zh.md) · [10 FTTR 发布报告](docs/architecture/10-fttr-zx279201-gm232-release-zh.md) · [11 上行 BWmap 授权](docs/architecture/11-upstream-bwmap-grant-and-rc-verification-zh.md) · [12 历史前端/rpcd Review](docs/architecture/12-frontend-rpcd-release-review-zh.md) |
| 升级与架构 | [07 OTA 接口](docs/architecture/07-zte-ota-api.md) · [08 升级、签名与遥测](docs/architecture/08-upgrade-and-telemetry-contracts.md) · [升级保留用户插件](docs/architecture/15-user-packages-preserve-zh.md) · [补丁与软件包索引](docs/architecture/PATCH-INDEX.md) |
| 开发与验证 | [构建与迁移工具](tools/g100s-17n3/) · [自动化测试](tests/) · [3.1.0 独立审计报告](docs/architecture/13-3.1.0-audit-zh.md) · [社区技术文章](docs/COMMUNITY-POST.md) |

<details>
<summary>历史发版 Runbook 归档（v3.1.0 – v3.1.10）</summary>

- [FerroOS 3.1.10](docs/RELEASE_3.1.10_RUNBOOK_ZH.md) · [3.1.9](docs/RELEASE_3.1.9_RUNBOOK_ZH.md) · [3.1.8](docs/RELEASE_3.1.8_RUNBOOK_ZH.md) · [3.1.7](docs/RELEASE_3.1.7_RUNBOOK_ZH.md) · [3.1.6](docs/RELEASE_3.1.6_RUNBOOK_ZH.md) · [3.1.5](docs/RELEASE_3.1.5_RUNBOOK_ZH.md) · [3.1.4](docs/RELEASE_3.1.4_RUNBOOK_ZH.md) · [3.1.3](docs/RELEASE_3.1.3_RUNBOOK_ZH.md) · [3.1.2](docs/RELEASE_3.1.2_RUNBOOK_ZH.md) · [3.1.1](docs/RELEASE_3.1.1_RUNBOOK_ZH.md) · [3.1.0](docs/RELEASE_3.1.0_RUNBOOK_ZH.md)

</details>

项目基于 [OpenWrt](https://openwrt.org/)、[iStoreOS](https://github.com/istoreos/istoreos) 和 [ZWRT](https://github.com/fxfall/ZWRT)。感谢 [Allen-1002](https://github.com/Allen-1002)、[mayipashu](https://github.com/mayipashu)、[568379030](https://github.com/568379030) 等社区贡献者对平台、FTTR、物理 WAN 与 Wi-Fi 转发的贡献。项目按 [GPL-2.0-only](COPYING) 发布，各组件遵循各自许可。

[release]: https://github.com/Heroicus/FerroOS/releases/tag/v7.0.3
[sums]: https://github.com/Heroicus/FerroOS/releases/download/v7.0.3/SHA256SUMS.txt
[bridge]: https://github.com/Heroicus/FerroOS/releases/download/v7.0.3/FerroOS-G100-17N3-7.0.3-256M-ota-bridge.bin
[n3-bin]: https://github.com/Heroicus/FerroOS/releases/download/v7.0.3/FerroOS-G100-17N3-7.0.3.bin
[n3-ram]: https://github.com/Heroicus/FerroOS/releases/download/v7.0.3/FerroOS-G100-17N3-7.0.3-transit.itb
[n3-pkgs]: https://github.com/Heroicus/FerroOS/releases/download/v7.0.3/FerroOS-G100-17N3-7.0.3.manifest
[n6-ram]: https://github.com/Heroicus/FerroOS/releases/download/v7.0.3/FerroOS-G100-17N6-7.0.3-transit.itb
[n6-bin]: https://github.com/Heroicus/FerroOS/releases/download/v7.0.3/FerroOS-G100-17N6-7.0.3.bin
[n6-pkgs]: https://github.com/Heroicus/FerroOS/releases/download/v7.0.3/FerroOS-G100-17N6-7.0.3.manifest
[kmods]: https://github.com/Heroicus/ZWRT-G100S-17N3/tree/gh-pages/kmods
[ota]: https://heroicus.github.io/ZWRT-G100S-17N3/ota/latest.json
[ota-sig]: https://heroicus.github.io/ZWRT-G100S-17N3/ota/latest.json.sig
