# FerroOS 跨平台板级适配与能力契约

> **文档定位**：本文档定义 FerroOS 作为**全栈 Rust 通用网络操作系统**的跨平台硬件抽象（HAL）、能力探测与遥测 JSON 契约，以及面向社区极客开发者的零前端改动板级移植规范。
> 无论目标是**运营商全光猫**（中兴 ZX279133/132、Realtek Taurus RTL9617C/9607DM、第三方光猫）、**通用 Wi-Fi 6/7 硬路由**（MediaTek Filogic 830/860/880、Qualcomm IPQ、Broadcom），还是**多核软路由**（x86_64 如 AMD HX470 / Intel N100–N305、Rockchip RK3588S/RK3568、通用 ARM64/RISC-V），只要遵循本文档的后端能力与遥测契约，即可实现**前端 `ferro-web` 0 行代码改动，桌面端与移动端 UI、多线 WAN、SQM 流控、安全 VPN、签名 OTA、17 分钟黑匣子与网络诊断中心全部开箱即用**。

### 与仓库现有文档的职责边界

| 文档 | 权威范围 |
| :--- | :--- |
| **本文档** (`docs/architecture/board-porting-contract.md`) | 厂商中立的 3 层解耦架构、`capabilities` / 遥测 JSON 契约、3 类硬件 UI 自动裁剪矩阵、新板卡 Step-by-Step 移植与门禁清单 |
| [`docs/SUPPORTED_DEVICES.md`](../SUPPORTED_DEVICES.md) | 当前 5 大 SoC 家族、19 款已支持设备的刷机防砖红线与 OTA 格式矩阵 |
| [`docs/ferroos/api/openapi.yaml`](../ferroos/api/openapi.yaml) | `ferro-apid` REST API 路径、认证/CSRF 规范、`ApiError` 与 5D `Receipt5D` 机器校验 Schema |
| [`docs/ferroos/route-registry.yaml`](../ferroos/route-registry.yaml) | FerroOS 47 条规范路由、菜单域与 API 前缀映射 |
| [`docs/ferroos/hw-capabilities.yaml`](../ferroos/hw-capabilities.yaml) | ZX279133 三板基线硬件物理不变量与内存预算账本 |
| [`docs/architecture/08-upgrade-and-telemetry-contracts.md`](08-upgrade-and-telemetry-contracts.md) | `zwrt-ota-manifest/v1` 签名规范、升级交接与 ZTE SHM v4 帧格式 |

---

## 一、三层架构分层与解耦边界

FerroOS 彻底摈弃“以某款光猫为中心、遇到其他设备打补丁隐藏”的厂商特判思维，采用**厂商中立、能力数组驱动（Capability-Driven OS）**的三层架构：

```mermaid
flowchart TD
    subgraph L1["Layer 1: Linux Kernel & Board HAL (sysfs / procfs / UCI / Optional Vendor Drivers)"]
        SYS["标准 Linux 内核面<br/>/proc/device-tree/compatible · /tmp/sysinfo/{board_name,model} · /etc/board.json<br/>DMI /sys/devices/virtual/dmi/id/* · /proc/{stat,cpuinfo,meminfo,crypto}<br/>/sys/class/{net,hwmon,thermal,ieee80211} · /proc/net/{nf_conntrack,nf_flowtable_summary}"]
        VND["可选厂商加速与光路层 (按板级能力自动加载/隔离)<br/>ZTE ZX279133 (SHM v4 / ZCAM / WOE / BTTL SEC / ZX279201)<br/>MTK Filogic (mtk_ppe / WED v2/v3 / ARMv8-CE)<br/>Realtek Taurus (L3FE / Taroko PE / WFO / 4f5500000.pon)<br/>Generic Linux / x86_64 (nftables flowtable / AES-NI / sch_cake)"]
        MIG["启动迁移与跨架构构建底座<br/>ferro-migrate (正向白名单 is_zte_board / is_zx279133_board)<br/>package/ferro/ferro-core/Makefile (aarch64 / x86_64 / arm / riscv64)"]
    end

    subgraph L2["Layer 2: Rust ferro-apid Capability & Telemetry Contract (HTTP-over-UDS /run/ferro/apid.sock)"]
        CAP["BoardCapabilities::detect() & write_json()<br/>GET /api/capabilities<br/>静态板表 + generic_linux() 零代码自动发现"]
        TEL["live_hw 零 Fork 进程内采集器<br/>GET /api/overview · SSE /api/stream<br/>home.{device,cpu,memory,thermal,thermal_sensors[],engines,engines_list[],ports[],wan,internet}"]
        WAN["多上联与网络业务域<br/>GET /api/wan/interfaces · /api/ops/doctor · /api/lab/hwdiag · /api/traffic/npu"]
        OTA["ferro-ota FlashTopology 防砖状态机<br/>9 类分区拓扑校验 + 内存余量守卫 + 签名验签"]
    end

    subgraph L3["Layer 3: Zero-Edit Universal ferro-web Shell (ES2022 零外部依赖)"]
        CAPSJS["唯一前端能力解析层<br/>src/lib/caps.js (hasPon/hasFttr/hasWifi/hasMlo/hasNpu/hasHwOffload/hasFlowOffload/hasBttlSec/hasHwCrypto/hasHwRateSlots)"]
        SHELL["自适应壳层与路由门控<br/>src/lib/router.js · src/shell/{sidebar,topbar,cmdk,route-topics,mobile-dock}.js"]
        VIEWS["能力数组驱动视图 (桌面 4 层 + 手机 390x844 原生布局)<br/>overview/{topology,mobile-hero,hardware,ports-card,health-audit} · wan · wireless · clients · traffic · security · services · system · lab"]
    end

    SYS --> CAP
    SYS --> TEL
    SYS --> WAN
    VND -.->|"仅对应能力为 true 时探针生效"| CAP
    VND -.->|"server.rs 隔离: 非 ZTE 零子进程污染"| TEL
    MIG --> SYS

    CAP --> CAPSJS
    TEL --> VIEWS
    WAN --> VIEWS
    OTA --> VIEWS
    CAPSJS --> SHELL
    CAPSJS --> VIEWS
```

### 四条不可破坏的架构不变量

1. **正向白名单，杜绝负向排除**：
   - `ferro-migrate`（`package/ferro/ferro-rs/crates/ferro-migrate/src/env.rs`）对中兴专属调优（`br-lan vlan_filtering='0'`、`cpufreq maxfreq=1200000`、`96-g100-conntrack.conf`、`flow_offloading_hw='1'`、`packet_steering='0'`）一律采用 `env.is_zte_board()` / `env.is_zx279133_board()` **正向白名单**；
   - `ferro-apid/src/server.rs` 仅在 `snap.board.is_zte()` 为真时采集 `npu_live` / `wifi7_live` / `lowlat_live` / `sqm_live`，确保非中兴平台零子进程 fork 污染。
2. **未知新板默认走通用 Linux HAL，绝不伪装成光猫**：
   - `BoardCapabilities::detect()`（`package/ferro/ferro-rs/crates/ferro-apid/src/snapshot.rs`）对未收录的任意新硬件自动回落至 `BoardCapabilities::generic_linux()`，实时探测型号、CPU 核数与最高主频、非 CMA 内存、物理网卡、IEEE 802.11 PHY 和密码学指令集，设 `soc_family: "generic_linux"`、`npu_backend: "software_flowtable"`、`hw_rate_slots_max: 0`。
3. **增量兼容（Additive-Only）演进**：
   - `home.engines_list[]` 与旧对象 `home.engines.{npu,woe,sec}` 同级共存；`home.thermal_sensors[]` 与旧对象 `home.thermal.{soc_c,wifi5_c,wifi24_c,optical_c}` 同级共存；`/api/capabilities` 保留全部历史键并增量补充布尔能力位，保证既有 OpenAPI 与全部单测零回归。
4. **前端能力门控单一真相源**：
   - 视图层禁止裸写 `caps.has_npu !== false`（防止缺失字段因 `undefined !== false` 被误判为 `true`），全部统一经由 `package/ferro/ferro-web/src/lib/caps.js` 解析。

---

## 二、核心能力与遥测 JSON 契约全表

> 所有 REST 端点由 `uhttpd` 经 `unix:/run/ferro/apid.sock` 代理，路径同时支持 `/api/*` 与 `/api/v2/*`；全部速率字段遵循规范单位 **`bit/s`**（`rx_bps` / `tx_bps`）；全部状态回执采用扁平 `Receipt5D`（见 [`docs/ferroos/api/openapi.yaml`](../ferroos/api/openapi.yaml)）。

### 2.1 `GET /api/capabilities`（板级能力矩阵）

源码真源：[`package/ferro/ferro-rs/crates/ferro-apid/src/snapshot.rs`](../../package/ferro/ferro-rs/crates/ferro-apid/src/snapshot.rs) (`BoardCapabilities::write_json`)。

| 字段路径 | 类型 | 语义与取值说明 |
| :--- | :--- | :--- |
| `board_id` | `string` | 规范短标识（如 `"g100s-17n3"`, `"bpi-r4"`, `"x86-64-generic"`, `"nanopi-r6s"`, 或自动提取的板卡 slug） |
| `compatible` | `string` | 设备树 `/proc/device-tree/compatible` 首项、`/tmp/sysinfo/board_name` 或 `"x86,generic"` / `"linux,generic"` |
| `model` / `board_name` | `string` | 人类可读型号名（如 `"ZTE ZXEN G100S-17N3"`, `"Banana Pi BPI-R4 (MT7988A)"`, DMI 型号）；`board_name` 与 `model` 同值输出，供壳层与总览统一读取 |
| `arch` | `string` | CPU 架构：`"aarch64"` \| `"x86_64"` \| `"armv7l"` \| `"arm"` \| `"riscv64"` |
| `soc_family` / `soc_model` | `string` | SoC 家族与型号（如 `"zx279133"` / `"ZX279133"`、`"mtk_filogic"` / `"MT7988A"`、`"realtek_taurus"` / `"RTL9617C"`、`"rk3588s"` / `"RK3588S"`、`"x86_64"` / `"x86_64"`、`"generic_linux"` / `"Generic Linux"`） |
| `target` | `string` | OpenWrt target/subtarget（如 `"zte/zx279133"`, `"mediatek/filogic"`, `"rockchip/armv8"`, `"x86/64"`, `"taurus/generic"`, `"generic/generic"`） |
| `board_vid` | `u16 \| null` | ZTE 引导参数 `vid`（非 ZTE 平台为 `null`） |
| `cpu_cores` / `cpu_opp_max_mhz` | `u32` | 实机逻辑核数与标称最高主频（MHz；无 `cpufreq` 且无法探频时为 `0`） |
| `ram_mib` / `non_cma_ram_mib` / `tcf_pool_mib` | `u32` / `f64` / `u32` | 物理/系统可见内存（MiB）、非 CMA 可用内存与无线 TCF 预留池（仅 G100S 非 0） |
| `flash_mib` / `ubi_mib` (`ubi_mb`) | `u32` | SPI-NAND 闪存与 UBI 卷容量（块设备/eMMC 平台为 `0`） |
| `compat_version` | `string` | OTA 分区兼容版本（如 `"1.0"`, `"1.1"`, `"2.0"`） |
| `flash_topology` | `string` | OTA 防砖闪存拓扑枚举（见 §4.2.5：`single_ubi_no_rescue`, `single_ubi_with_rescue`, `syzygy_dual_ubi_104m`, `emmc_gpt`, `fit_sysupgrade`, `block_image_efi`, `block_image_sd_emmc`, `fitblk_single_ubi`, `unsupported`） |
| `supports_automatic_slot_rollback` | `bool` | 仅存在独立物理 rescue 分区（`single_ubi_with_rescue`）时为 `true` |
| `kernel_partition_bytes` / `fit_hard_limit_bytes` | `u64` | 内核分区与 FIT/ITB 硬上限字节数 |
| `board_maturity` | `string` | `"Supported"` \| `"Experimental"` \| `"Unsupported"` |
| `npu_backend` | `string` | 数据面加速后端枚举：`"zx279133"` \| `"zx279132"` \| `"mtk_wed"` \| `"rtl9617c_pe"` \| `"software_flowtable"` \| `"none"` |
| `crypto_backend` | `string` | 密码学加速后端枚举：`"bttl_sec"` \| `"rtl9617c_pe_ipsec"` \| `"aes_ni"` \| `"armv8_ce"` \| `"mtk_eip197"` \| `"software"` |
| `aes_ni` | `bool` | 是否在 `/proc/cpuinfo` 或 `/proc/crypto` 检测到 x86 AES-NI 硬件指令 |
| `has_pon` | `bool` | 是否具备 PON 光口接入能力（`false` 时全局隐藏光口菜单、光路节点与收光指标） |
| `pon_modes[]` / `pon_supports_gpon` / `pon_netdev` / `pon_ifname` | `string[]` / `bool` / `string` | 支持的 PON 制式（`xgpon`/`xgspon`/`10gepon_asym`/`10gepon_sym`/`gpon`/`epon`）、是否含 GPON 与光口 netdev 名（非 PON 平台为空数组/空字符串） |
| `has_fttr` / `fttr_backend` / `fttr_uni56` | `bool` / `string` | 是否具备下行 FTTR Mini-OLT 能力、后端（`"zx279201"`/`"cane_fpga"`/`"umm1001m_asic"`/`"none"`）及支持等级 |
| `has_wifi` / `has_wifi7_mlo` | `bool` | 是否存在无线射频（支持通过 `/sys/class/ieee80211/phy*` 热插拔感知 USB Wi-Fi）及是否支持 Wi-Fi 7 MLO |
| `wifi_driver` / `wifi_offload` / `wifi_chipset` / `wifi_standard` | `string` | 无线驱动（`mt7996e`/`mt7915e`/`ath12k`/`rtw89`/`none`）、卸载方式（`zte_woe`/`mtk_wed`/`rtl9617c_wfo`/`none`）、芯片与代际 |
| `wifi_mlo_supported` / `wifi_woe_supported` / `wifi_wfo_supported` / `wifi_mru_supported` / `wifi_woe_ext_desc_32b` | `bool` | 无线细分能力位（同时镜像在嵌套对象 `wifi.{chipset,driver,standard,mlo_supported,woe_supported,mru_supported}` 中） |
| **`has_npu`** | `bool` | **是否存在专用硬件转发引擎**（与 `has_hw_offload` 等价：`!matches!(npu_backend, "none" \| "software_flowtable" \| "unknown" \| "")`） |
| **`has_hw_offload`** | `bool` | **是否支持真正硬件流表卸载**（ZTE NPU / MTK PPE-WED / Realtek PE 为 `true`；x86/Rockchip `software_flowtable` 为 **`false`**） |
| **`has_flow_offload`** | `bool` | **是否支持硬件或软件流表快转**（`!matches!(npu_backend, "none" \| "unknown" \| "")`；x86 `software_flowtable` 为 **`true`**） |
| **`has_bttl_sec`** | `bool` | **是否具备 ZTE BTTL SEC 硬件加解密引擎**（仅 `crypto_backend == "bttl_sec"` 为 `true`） |
| **`has_hw_crypto`** | `bool` | **是否具备任意硬件密码学加速**（BTTL SEC / Realtek PE / AES-NI / ARMv8-CE / EIP-197 任一可用即为 `true`） |
| **`has_hw_rate_limit`** | `bool` | **是否存在硬件限速槽位**（`hw_rate_slots_max > 0`；软件队列平台为 `false`） |
| **`has_sqm_cake`** | `bool` | **是否启用标准 Linux SQM CAKE 路径**（非 ZTE 且非 `unknown` 板卡为 `true`） |
| `hw_rate_slots_max` / `slot_33_policy` | `u32` / `string` | 硬件 MAC 限速槽上限（ZTE 为 `32` + `"reject_default"`；通用硬路由/软路由为 `0` + `"not_applicable"` 或 `"software_tc_cake"`） |
| `has_sfp_combo` / `has_usb` / `has_fxs` / `panel_led_supported` / `nand_read_only_guard` | `bool` | SFP 光电复用、USB 接口、FXS 语音口、面板 LED 控制及合扬 NAND 只读防砖守卫 |
| `eth_2p5g_ports` / `eth_1g_ports` / `lan_ifnames[]` | `u8` / `string[]` | 2.5G/1G 口数量与静态 LAN 接口列表 |
| `platform` | `object` | 嵌套多 SoC 摘要：`{ arch, soc_family, target, has_pon, has_fttr, has_wifi, features: { pon, fttr, wifi, wifi7_mlo }, npu_backend, crypto_backend, aes_ni, wifi_driver, cpu_cores, cpu_max_mhz }` |
| `ports[]` | `BoardPortInfo[]` | 静态或从物理网卡生成的端口能力描述：`{ id, ifname, label, kind, role, max_mbps, max_speed_mbps, speed_label, phy, hw_port_id, companion_tagged }` |
| `nics[]` | `DiscoveredNic[]` | 从 `/sys/class/net/*` 自动发现的物理以太网 NIC：`{ name, up, speed_mbps, cap, duplex, mac, driver }` |
| `usb_wan_d22` / `usb_wan_d22_detail` / `fttr_detail` / `receipt` | `string` / `object` | 历史兼容性探测细节与标准 5D `Receipt5D` 回执 |

> **关键语义区分（`has_hw_offload` vs `has_flow_offload`）**：
> - `has_hw_offload`（同 `has_npu`）= **硬件流表/芯片级直通**；在 x86_64 软路由上为 `false`，使后端 `TruthSnapshot::collect`、`lab/hwdiag` 与前端不再因 `conntrack_hw == 0` 触发“未命中硬件卸载”假红灯/黄框。
> - `has_flow_offload` = **内核流表快转可用**（包含 `nftables` 软件流表）；在 x86_64 软路由上为 `true`，首页第 3 枚微圆环切换为「流表快转」并正常展示内核转发指标。

---

### 2.2 `GET /api/overview` -> `home.device`（设备身份与存储）

源码真源：[`package/ferro/ferro-rs/crates/ferro-apid/src/live_hw/home.rs`](../../package/ferro/ferro-rs/crates/ferro-apid/src/live_hw/home.rs) & [`live_hw/system.rs`](../../package/ferro/ferro-rs/crates/ferro-apid/src/live_hw/system.rs)。

| 字段 | 类型 | 语义与数据来源 |
| :--- | :--- | :--- |
| `compatible` | `string` | `/proc/device-tree/compatible` -> `/tmp/sysinfo/board_name` -> `x86,generic` |
| `model` | `string` | 已知板卡规范名 -> `/tmp/sysinfo/model` -> `/proc/device-tree/model` -> `/etc/board.json` (`model.name`) -> DMI (`sys_vendor` + `product_name`) -> `/proc/cpuinfo` (`model name`) |
| `os` | `string` | `/etc/openwrt_release` (`DISTRIB_DESCRIPTION`) -> `/etc/zwrt_version` -> `"FerroOS"` |
| `kernel` | `string` | `/proc/sys/kernel/osrelease`（如 `"6.12.25"` / `"7.3.8"`） |
| `uptime_sec` | `u64` | `/proc/uptime` 整数秒（SHM 回退） |
| `overlay_free_kb` / `overlay_total_kb` | `u64` | `statvfs("/overlay")` 优先，失败回退 `statvfs("/")`，零 fork |

---

### 2.3 `GET /api/overview` -> `home.cpu`（1–128 核自适应多核遥测）

源码真源：[`live_hw/system.rs`](../../package/ferro/ferro-rs/crates/ferro-apid/src/live_hw/system.rs) (`CpuSampleState::update_from_stat` / `read_cpu_freq_telemetry_in`) & [`live_hw/home.rs`](../../package/ferro/ferro-rs/crates/ferro-apid/src/live_hw/home.rs) (`write_home_cpu_json_with_model`)。

| 字段 | 类型 | 语义与实现说明 |
| :--- | :--- | :--- |
| `core_count` | `u64` | 实机逻辑核心数：`max(/proc/stat cpuN 数, board.cpu_cores, 1)`，原生支持 **1–128 核** |
| `model_name` | `string` *(非空时输出)* | 从 `/proc/cpuinfo` 依次解析 `model name` / `Model` / `Processor` / `Hardware` / `cpu model` |
| `cpu0_khz` / `cpu1_khz` | `u64` | 兼容双核口径的核心 0/1 当前频率（kHz） |
| `per_core_khz[]` | `u64[]` | **核心频率数组**（长度 = `core_count`），每核读取链：`cpu{i}/cpufreq/scaling_cur_freq` -> `cpu{i}/cpufreq/cpuinfo_cur_freq` -> `/proc/cpuinfo` 对应行 `cpu MHz * 1000` -> `policy0` -> SHM |
| `min_khz` / `max_khz` | `u64` | 最低与全核最高主频（kHz）。`max_khz` 遍历**全部** `/sys/devices/system/cpu/cpufreq/policy*/{cpuinfo_max_freq,scaling_max_freq}` 取最大值，避免 RK3588S 等异构大小核只读到小核频率 |
| `governor` | `string` | 调频策略（如 `schedutil` / `performance` / `amd-pstate-epp`） |
| `cpu0_pct` / `cpu1_pct` | `u64` | 兼容双核口径的核心 0/1 占用（`0..=100`） |
| `per_core_pct[]` / `cores_pct[]` | `u64[]` | **每核占用率数组**（长度 = `core_count`，两者同值保证前后端兼容），基于 `/proc/stat` `cpu0..cpu127` 两次采样差分计算（最小采样间隔 `250 ms`） |
| `total_pct` / `usr_pct` / `sys_pct` / `irq_pct` / `sirq_pct` | `u64` | 总占用、用户态、内核态、硬中断、软中断占比（`0..=100`） |
| `load1` / `load5` / `load15` | `string` | `/proc/loadavg` 1/5/15 分钟系统负载字符串 |

> **前端多核自适应规则**（[`package/ferro/ferro-web/src/views/overview/sys-selectors.js`](../../package/ferro/ferro-web/src/views/overview/sys-selectors.js) & [`hardware.js`](../../package/ferro/ferro-web/src/views/overview/hardware.js)）：
> 前端从 `home.cpu.{core_count, per_core_pct[], per_core_khz[], max_khz}` 合成结构化核心数组 `cores: [{ id, pct, rawPct, khz, mhz }]` 并按 `cur/max` 计算满频等效占用：
> - **`1–2` 核**：双列条形布局（`data-layout="dual"`）；
> - **`3–4` 核**：四核紧凑网格布局（`data-layout="quad"`）；
> - **`5–128` 核**（如 8 核 RK3588S、12C/24T AMD HX470）：自动切换为**恒高频谱柱状图**（`data-layout="spectrum"`），底部一行汇总 `N 核 · 均频 X.XGHz · 峰 Y%`，每根柱子悬浮显示 `C{i} · 频率 · 占用%`，点击 CPU 环弹窗展开全部核心明细。

---

### 2.4 `GET /api/overview` -> `home.engines_list[]`（厂商中立加速引擎数组）

源码真源：[`live_hw/home.rs`](../../package/ferro/ferro-rs/crates/ferro-apid/src/live_hw/home.rs) (`build_engines_list_for_board` & `write_engines_list_json`)。旧对象 `home.engines.{npu,woe,sec}` 完整保留以确保既有单测零破坏。

| 字段 | 类型 | 语义说明 |
| :--- | :--- | :--- |
| `id` | `string` | 唯一引擎标识（如 `npu`, `woe`, `bttl_sec`, `mtk_ppe`, `mtk_wed`, `taurus_pe`, `taurus_wfo`, `flowtable`, `crypto_ce`, `crypto_isa`, `sqm_cake`） |
| `kind` | `string` | 能力类别：`npu` / `woe` / `sec`（所有密码学芯片统一用 `sec` 以复用加密盾牌图标）/ `flowtable` / `sqm` |
| `label` | `string` | 引擎中文主标题（前端直接展示） |
| `badge` | `string` | 硬件/协议短徽章（如 `ZX279133`, `WOE`, `BTTL SEC`, `PPE`, `WED`, `L3FE+PE`, `NFT`, `AES-NI`, `CE`, `CAKE`） |
| `value` | `string` | 芯片右侧紧凑状态读数（如 `"1248 流"`, `"加速 3510 流"`, `"指令就绪"`, `"运行中"`, `"待命"`），前端按 `value ?? metric_value ?? badge ?? status` 消费 |
| `status` | `string` | 标准化运行态：`"active"` \| `"ready"` \| `"standby"` |
| `tone` | `string` | 语义色彩（严格对齐 `.status-dot.is-*`）：`"ok"` \| `"info"` \| `"warn"` \| `"danger"` \| `"muted"` |
| `active` | `bool` | 当前是否处于活跃工作状态 |
| `metric_label` / `metric_value` | `string` | 主指标标签与读数（如 `硬件流表` / `24/24`、`流表条目` / `3510`、`挂载终端` / `7`） |
| `sub_label` / `sub_value` | `string` | 辅助指标标签与读数（如 `ZCAM` / `180/5120`、`硬件率` / `94%`、`指令集` / `x86_64`） |
| `load_pct` | `u8 \| null` | 引擎负载/命中率百分比（`0..=100`；不适用时为 `null`） |
| `route` | `string` | 点击芯片的跳转路由（`"traffic/qos"`、`"wireless/radios"`、`"security/proxy"`、`"lab/hwdiag"`） |

#### 四大平台家族 `home.engines_list[]` 自动生成矩阵

| 平台判定分支 (`BoardCapabilities`) | 槽位 1（转发面） | 槽位 2（无线 / 流控面） | 槽位 3（密码学面） |
| :--- | :--- | :--- | :--- |
| **`board.is_zte()`** (`zx279133` / `zx279132`) | `npu` (`NPU 硬件转发` · ZCAM/流表) | `woe` (`Wi-Fi WOE`，仅 `has_wifi && wifi_woe_supported` 时输出) | `bttl_sec` (`BTTL 加解密` · BTTL SEC) |
| **`board.is_mtk_wed()`** (`mtk_filogic`) | `mtk_ppe` (`MTK PPE 转发` · PPE 绑定流) | `mtk_wed` (`MTK WED 无线卸载`，仅 `has_wifi && wifi_woe_supported` 时输出) | `crypto_ce` (`ARMv8-CE 加密` 或 `EIP-197 IPsec`) |
| **`board.is_realtek_taurus()`** (`RTL9617C`/`9607DM`) | `taurus_pe` (`Taurus PE 流转发` · L3FE+PE) | `taurus_wfo` (`RTL8852 WFO`，仅 `has_wifi && wifi_wfo_supported` 时输出) | `crypto_ce` (`PE/ARMv8-CE 加密`) |
| **通用 Linux / `x86_64` / Rockchip** (`generic_linux` / `x86_64` / `rk3588s` / `rk3568`) | `flowtable` (`Linux Flowtable` · NFT 流表) | `sqm_cake` (`SQM CAKE 流控`，仅 `has_sqm_cake()` 为真时输出) | `crypto_isa` (`AES-NI 指令加密` / `硬件密码指令` / `软件加密引擎`) |

---

### 2.5 `GET /api/overview` -> `home.ports[]`（动态物理端口矩阵）

源码真源：[`live_hw/home.rs`](../../package/ferro/ferro-rs/crates/ferro-apid/src/live_hw/home.rs) (`collect_sysfs_ports` / `discover_home_ports_in` / `enrich_sysfs_ports_rates_and_roles`) & [`snapshot.rs`](../../package/ferro/ferro-rs/crates/ferro-apid/src/snapshot.rs) (`discover_physical_nics` / `infer_driver_max_mbps`)。

| 字段 | 类型 | 语义说明 |
| :--- | :--- | :--- |
| `name` | `string` | Linux netdev 名（ZTE：`pon`/`lan1..lan5`；Filogic：`wan`/`lan1..lan4`/`sfp-wan`/`sfp-lan`；x86_64：`eth0..ethN`/`enp*`） |
| `cap` | `string` | 端口能力标签（如 `"10G/2.5G"`, `"10G SFP+"`, `"5G"`, `"2.5G"`, `"1G"`, `"Auto"`） |
| `role` | `string` *(非 SHM 路径输出)* | 结合 `board.ports` 与 `/etc/config/network` 自动推断的角色：`"wan"` \| `"lan"` \| `"lan_or_wan"` \| `"pon"` \| `"fttr"` |
| `up` | `bool` | 物理链路载波状态（`/sys/class/net/<dev>/carrier == 1`，回退 `operstate == "up"`） |
| `speed` | `u64` | 实测协商速率（Mbps；链路断开时恒为 `0`，**严禁在未插线时把 `max_mbps` 伪装成协商速率**） |
| `duplex` | `string` | `"full"` \| `"half"` \| `"unknown"` |
| `rx_bps` / `tx_bps` | `u64` | 实时吞吐速率（**`bit/s`**）。ZTE 走 SHM；非 ZTE 经进程内 `PORT_RATE_CACHE` 对 `statistics/{rx_bytes,tx_bytes}` 做单调时钟字节差分实时计算 |
| `rx_bytes` / `tx_bytes` | `u64` | 累计收发字节数 |

- **物理网口过滤规则**（`discover_physical_nics`）：自动剔除 `lo`、VLAN 子接口（含 `.`）、`br-*`、桥接成员、无线口（含 `wireless`/`phy80211`）、`/sys/devices/virtual/net/*` 虚拟口、`tun*`/`tap*`/`wg*`/`xfrm*`/`veth*`/`docker*`/`ifb*`/`ppp*`/`macvlan*`/`bond*`，按自然数字序排列（`eth2` 在 `eth10` 之前）。
- **离线网卡速率上限推断**（`infer_driver_max_mbps`）：当物理网口未插线（`speed == -1`）时，依据驱动自动推断 `BoardCapabilities.ports[].max_mbps`：
  - **10G**：`ixgbe`, `ixgbevf`, `i40e`, `ice`, `mlx5_core`, `atlantic`, `aqc111`, `bnxt_en`
  - **5G**：`r8126`, `atlantic2`
  - **2.5G**：`igc`, `r8125`, `r8125b`, `r8156`, `r8156b`
  - **默认**：`1000` (1G)

---

### 2.6 `GET /api/overview` -> `home.thermal_sensors[]`（动态温度传感器数组）

源码真源：[`live_hw/system.rs`](../../package/ferro/ferro-rs/crates/ferro-apid/src/live_hw/system.rs) (`collect_thermal_sensors_in`) & [`live_hw/home.rs`](../../package/ferro/ferro-rs/crates/ferro-apid/src/live_hw/home.rs) (`write_thermal_sensors_json`)。旧对象 `home.thermal.{soc_c,wifi5_c,wifi24_c,optical_c}` 保留兼容。

| 字段 | 类型 | 语义说明 |
| :--- | :--- | :--- |
| `id` | `string` | 唯一传感器标识（如 `soc`, `hwmon_k10temp`, `hwmon_coretemp`, `nvme`, `wifi5`, `wifi24`, `wifi0`, `optical`） |
| `kind` | `string` | 类别：`"soc"` \| `"wifi"` \| `"optical"` \| `"nvme"` |
| `label` | `string` | 展示名称（如 `"SoC"`, `"CPU"`, `"Tctl"`, `"NVMe"`, `"5G"`, `"2.4G"`, `"光模块"`） |
| `temp_c` | `f64` | 温度读数（°C，合法区间 `(-100, 200)` °C，自动屏蔽无效值） |
| `precision` | `u8` | 小数精度（SoC/CPU/Wi-Fi/NVMe 为 `1`，光模块 DDM/SFP 为 `2`） |
| `warn_c` / `crit_c` | `f64` | 告警与临界阈值（°C；优先读 `hwmon/temp1_crit`，缺失时按类别给安全默认：CPU `75/95`、Wi-Fi `80/95`、NVMe `70/82`、光模块 `65/75`） |
| `source` | `string` | 采集来源标识（如 `"shm"`, `"ddm"`, `"hwmon:hwmon0/k10temp"`, `"hwmon:hwmon1/nvme"`, `"thermal:thermal_zone0/soc-thermal"`） |

**通用 Linux 温度自动扫描顺序**：
1. ZTE SHM 实测槽位（仅存在 SHM 时写入 `soc` / `wifi5` / `wifi24` / `optical`）；
2. `/sys/class/hwmon/hwmon*`：自动识别 `k10temp` / `coretemp` / `zenpower` / `x86_pkg_temp` / `acpitz`（CPU）、`nvme`（固态硬盘）、`mt7996*` / `mt7915*` / `ath12k*` / `ath11k*` / `iwlwifi*`（无线射频）、`sfp*`（SFP 光模块）；
3. `/sys/class/thermal/thermal_zone*`：若未命中 hwmon CPU/NVMe，自动兜底读取 `soc*`/`cpu*`/`pkg*`/`bigcore*` 与 `nvme*` 温区。

---

### 2.7 多上联 WAN 与多拨契约（`home.wan` + `home.internet` + `GET /api/wan/interfaces`）

FerroOS 采用**双端点互补契约**表达单/多上联状态（前端 `pickAllWanSnapshots()` 与 `aggregateMultiWanTraffic()` 自动融合，无需额外冗余数组）：

1. **实时主上联与连通裁决（`GET /api/overview` -> `home.wan` & `home.internet`）**：
   - `home.wan`：`{ ifname, up, default_route, rx_bytes, tx_bytes, rx_bps, tx_bps, rtt_ms }`
   - `home.internet`：`{ up, reason, wan_known, wan_up, pon_online, bridge_mode }`
     - `reason` 枚举：`"ok"` \| `"bridge"` \| `"bridge_down"` \| `"wan_down"` \| `"pon_offline"`（当 `board.has_pon == false` 时，断网原因绝不返回 `"pon_offline"`，统一返回 `"wan_down"`）。
2. **多线逻辑上联列表（`GET /api/wan/interfaces` -> `interfaces[]`）**：
   - 源码真源：[`package/ferro/ferro-rs/crates/ferro-apid/src/domains_net/wan/interfaces_get.rs`](../../package/ferro/ferro-rs/crates/ferro-apid/src/domains_net/wan/interfaces_get.rs)。
   - 每条上联对象包含：`name`（如 `wan`, `wan2`, `wan3`, `wan6`）、`proto`（`pppoe`/`dhcp`/`static`/`dhcpv6`）、`device`（L3 实时口如 `pppoe-wan` / `eth0`）、`config_device`（底层物理口如 `eth0` / `lan1` / `pon.100`）、`zone`、**`up`**、`pending`、`errors[]`、`ipaddr`、`ipv6addr`、`ipv6_pd`、`ipv6_prefixes[]`、`gateway`、`operstate`、`uptime`、`carrier`、`mtu`、`mac`、`rx_bytes`、`tx_bytes`、`dns_servers[]`、`metric`、`weight`。
   - 前端 `sys-selectors.js`（`pickAllWanSnapshots` + `aggregateMultiWanTraffic`）与 `lib/link-state.js`（已兼容 `wan*`/`lan*`/`eth*`/`en[opsx]*`/`sfp*`）据此自动渲染桌面折叠多 WAN 摘要条、手机端 `<details class="ov-mob-wan-row">` 列表与多物理口汇总速率。

---

## 三、三类典型硬件对照配置与 Zero-Edit UI 自动裁剪矩阵

### 3.1 三类典型硬件关键契约快照对照

| 契约维度 | 硬件类 A：旗舰全光猫<br/>**ZTE G100S-17N3** | 硬件类 B：通用 Wi-Fi 7 硬路由<br/>**Banana Pi BPI-R4** | 硬件类 C：多核纯有线 x86_64 软路由<br/>**AMD HX470 (12C/24T · 双 2.5G)** |
| :--- | :--- | :--- | :--- |
| `board_id` / `compatible` | `g100s-17n3` / `zte,g100s-17n3` | `bpi-r4` / `bananapi,bpi-r4` | `x86-64-generic` / `x86,generic` |
| `arch` / `soc_family` / `target` | `aarch64` / `zx279133` / `zte/zx279133` | `aarch64` / `mtk_filogic` / `mediatek/filogic` | `x86_64` / `x86_64` / `x86/64` |
| `cpu_cores` / `cpu_opp_max_mhz` | `2` / `1200` | `4` / `1800` | `24` / `5100` *(实机动态探测)* |
| `has_pon` / `has_fttr` / `has_wifi` | `true` / `true` / `true` | `false` / `false` / `true` | `false` / `false` / `false` *(插 USB Wi-Fi 自动变 `true`)* |
| `wifi_driver` / `wifi_mlo_supported` | `mt7996e` / `true` | `mt7996e` / `true` | `none` / `false` |
| `npu_backend` / `crypto_backend` | `zx279133` / `bttl_sec` | `mtk_wed` / `armv8_ce` | `software_flowtable` / `aes_ni` |
| `has_npu` (`has_hw_offload`) / `has_flow_offload` | `true` / `true` | `true` / `true` | **`false`** / **`true`** |
| `has_bttl_sec` / `has_hw_crypto` | `true` / `true` | `false` / `true` | `false` / `true` |
| `has_hw_rate_limit` (`hw_rate_slots_max`) | `true` (`32`) | `false` (`0`) | `false` (`0`) |
| `has_sqm_cake` | `false` *(走 NPU 8 队列 SQM)* | `true` | `true` |
| `flash_topology` & 本地 OTA 放行后缀 | `single_ubi_no_rescue` (`.bin`) | `fit_sysupgrade` (`.itb`, `.bin`) | `block_image_efi` (`.img.gz`, `.img`, `.bin`) |
| `home.engines_list[]` 自动输出 | `NPU 硬件转发` · `Wi-Fi WOE` · `BTTL 加解密` | `MTK PPE 转发` · `MTK WED 无线卸载` · `ARMv8-CE 加密` | `Linux Flowtable` · `AES-NI 指令加密` · `SQM CAKE 流控` |
| `home.thermal_sensors[]` 自动输出 | `SoC`, `5G`, `2.4G`, `光模块` | `SoC/CPU`, `5G`, `2.4G` *(+ SFP 模块)* | `CPU (k10temp)`, `NVMe` *(无任何 `未采集 —` 空槽)* |
| `home.ports[]` 动态布局 | `PON`, `FTTR`, `SFP`, `LAN1(2.5G)`, `LAN2..5(1G)` | `SFP-WAN(10G)`, `SFP-LAN(10G)`, `WAN`, `LAN1..3` | `ETH0 (WAN 2.5G)`, `ETH1 (LAN1 2.5G)` |

### 3.2 前端 Zero-Edit 自动裁剪矩阵（全站桌面 + 移动端 `390×844`）

全部门控规则均由 [`package/ferro/ferro-web/src/lib/caps.js`](../../package/ferro/ferro-web/src/lib/caps.js) 与 [`router.js`](../../package/ferro/ferro-web/src/lib/router.js) 驱动，无需为新硬件改写任何前端组件：

| 功能域 / 组件 | 旗舰全光猫 (A) | 通用 Wi-Fi 7 硬路由 (B) | 多核纯有线 x86_64 软路由 (C) |
| :--- | :--- | :--- | :--- |
| **侧边栏 & 手机底栏** (`sidebar.js`, `mobile-dock.js`, `router.js`) | 显示全部 10 域；宽带域名为「宽带与光纤」；含 `#wan/pon`、`#wireless/fttr` | 宽带域名自动切换为 **「宽带与上联」**；隐藏 `#wan/pon` 与 `#wireless/fttr`；保留完整无线与 EasyMesh | 宽带域名为 **「宽带与上联」**；整块隐藏 **「无线与组网」** 一级域；CmdK 自动过滤 PON/FTTR/NPU 隧道入口 |
| **顶栏状态** (`shell/topbar.js`) | 子页面显示 PON 注册状态与收光摘要 | 子页面自动切换为有线 WAN 状态与出口协议/接口（绝不出现 `PON · 注册待确认`） | 同 B，显示有线 WAN 接口与协议 |
| **首页拓扑 & 手机 Hero** (`overview/topology.js`, `mobile-hero.js`) | 标题「光路拓扑」；含光路节点 + 收光 KPI + 网关副标签「铁核直通」+ Wi-Fi 7/有线/IPsec 3 分支 | 标题自动切换为 **「网络拓扑」**；省略光路节点与光衰 KPI；网关核心副标签随硬件加速自适应；保留 Wi-Fi 7 + 二维码扫码 + 有线 + IPsec | 标题 **「网络拓扑」**；省略光路节点与 Wi-Fi 分支（手机快捷胶囊自适应 2 列）；核心副标签显 **「高速路由」** / **「软件转发」** |
| **首页硬件与引擎卡** (`overview/hardware.js`) | 标题「系统与铁核引擎」；双核条形；4 路温度；第 3 环「硬件转发」；NPU/WOE/BTTL 芯片 | 标题「系统与转发引擎」；4 核网格；真实温度探头；MTK PPE / WED / ARMv8-CE 芯片 | 标题「系统与转发引擎」；**24 核恒高频谱柱状图**；仅 CPU + NVMe 温度；第 3 环切为 **「流表快转」** 且零“未命中”告警；Flowtable / AES-NI / CAKE 芯片 |
| **一键健康体检** (`overview/health-audit.js`) | 评估光路 + 宽带 + NPU + WOE + BTTL + MLO + 内存（100 分制） | 自动跳过光路项与 ZTE 专属项，按剩余有效维度动态归一化 100 分 | 自动跳过光路/无线/NPU/WOE/BTTL，按上联 + 流表 + 加密 + 内存动态归一化 100 分 |
| **宽带与多线 / IPTV** (`views/wan/*`) | 显示 PON/电口上行向导、光猫桥接、`#wan/pon`、`1. 光口上联通道` | 隐藏光口上行向导条，新建宽带默认选物理 WAN 口，`1. 专网上联通道` | 同 B；候选网口与桥接白名单自动识别 `eth0..N`/`enp*` |
| **无线与组网** (`views/wireless/*`) | 完整 Wi-Fi 7 MLO + EasyMesh + FTTR 光纤直连/自动纳管/从光猫 | 纯净 EasyMesh + Wi-Fi 7 MLO（彻底隐藏 FTTR 配对、分光器、从光猫与光口重扫） | 整域隐藏，深链接自动重定向回 `#overview` |
| **终端管理** (`views/clients/*`) | 展示有线+无线 KPI、信号强度、MLO 筛选与「已限速设备（32 硬件槽）」 | 隐藏 32 槽上限，切为「带宽限速规则 · 软件队列不限槽」 | 额外隐藏「无线接入」KPI、Wi-Fi/MLO 筛选与「信号」排序列 |
| **流控与安全** (`views/traffic/*`, `views/security/*`) | 完整 NPU 8 队列 + AQL 空口 + NPU 硬件隧道 + IPsec BTTL | 展示 MTK PPE + ARMv8-CE 加速；隐藏 ZTE 专属 NPU 硬件隧道大卡 | 隐藏空口 AQL 与 NPU 隧道卡；展示 Linux Flowtable + AES-NI + SQM CAKE；防火墙隐藏无意义的硬件流表开关 |
| **向导 / OTA / 能效 / 商店** (`views/system/*`) | 3 步向导（含光路/LOID/Wi-Fi）；OTA 仅放行 `.bin`；完整 Wi-Fi 休眠 | 隐藏光纤项与关光口选项；OTA 原生放行 **`.itb` / `.bin`**；商店通用内核描述 | **自动跳过 Wi-Fi 步（精简为 2 步）**；OTA 原生放行 **`.img.gz` / `.img`**；能效页隐藏 Wi-Fi 定时休眠；商店隐藏 `prplmesh` |
| **诊断中心 & 黑匣子** (`views/lab/*`) | 全套 NPU/ZCAM/WOE/BTTL 诊断 + 黑匣子收光功率与流表槽位趋势 | 展示 MTK PPE/WED/ARMv8-CE；黑匣子自动隐藏光路收光功率 KPI 与波动空卡 | 展示 Linux Flowtable + AES-NI（零硬件未命中黄框）；隐藏 WOE 无线卡、光功率空卡与流表槽位 Tab |

---

## 四、社区极客新增一块新硬件的 Step-by-Step 最小接入清单

### 路径 A：零代码通用接入（Zero-Code Generic Bring-Up，10 分钟跑通）

如果目标设备**已受上游 OpenWrt 25.12 支持**（例如任意 x86_64 工控机/迷你主机、ARM64 软路由、Qualcomm IPQ / MediaTek / Rockchip 通用路由），且无需定制硬件 NPU/PON 驱动，**不需要修改一行 Rust 或前端代码**：

1. **准备 OpenWrt defconfig**：复制一份最接近架构的模板（如 [`configs/ferroos-x86-64.defconfig`](../../configs/ferroos-x86-64.defconfig) 或 [`configs/ferroos-nanopi-r6s.defconfig`](../../configs/ferroos-nanopi-r6s.defconfig)），替换 `CONFIG_TARGET_*` 与网卡/无线驱动 `kmod-*`，保留核心组合：
   ```makefile
   CONFIG_PACKAGE_ferro-core=y
   CONFIG_PACKAGE_ferro-web=y
   CONFIG_PACKAGE_ferro-ipsec-gw=y
   CONFIG_PACKAGE_uhttpd=y
   CONFIG_PACKAGE_kmod-nf-flow=y
   CONFIG_PACKAGE_kmod-nft-offload=y
   CONFIG_PACKAGE_kmod-sched-cake=y
   # CONFIG_PACKAGE_luci is not set
   ```
2. **引入本地 `ferroos` feed 并编译**（`package/ferro/ferro-core/Makefile` 已原生支持 `aarch64` / `x86_64` / `arm` / `riscv64`，且仅在 `CONFIG_TARGET_zte_zx279133=y` 时禁用 ARMv8-CE）：
   - 将 `package/ferro/{ferro-core,ferro-rs,ferro-web,ferro-ipsec-gw,ddns-scripts-alidns,usteer}` 软链到 OpenWrt `feeds.conf` 的 `src-link ferroos`；
   - 安装对应 Rust musl 目标（`rustup target add <triple>`）并传入 40 位十六进制 `ZWRT_BUILD_ID` 执行 `make`。
3. **开箱自动生效**：
   - `ferro-migrate` 识别为非 ZTE 板卡，自动跳过所有 ZTE 专属配置，默认开启 `flow_offloading='1'`（不误写 `flow_offloading_hw`、不锁频、不改 DSA `vlan_filtering`）；
   - `ferro-apid` 自动回落到 `BoardCapabilities::generic_linux()`，从 sysfs/procfs/DMI/`/etc/board.json` 自动组装机型名、多核 CPU、物理网卡与驱动速率、hwmon/thermal 温度、无线 PHY、AES-NI/ARMv8-CE 及 `engines_list[]`；
   - `ferro-web` 零改动自动裁剪 UI 并适配桌面+移动端。

---

### 路径 B：一级原生板级适配（First-Class Board Porting）

如需为新硬件提供**固定面板端口标签、硬件加速引擎遥测（如新 SoC NPU/PPE/Wi-Fi 卸载）、专属防砖 OTA 校验与 CI 多板构建支持**，按以下 **6 步** 精准落盘（全程 **0 行前端改动**）：

#### Step 1：新增编译配置与构建入口
- 在 `configs/` 新增 `configs/ferroos-<board>.defconfig`（参考 [`configs/ferroos-bpi-r4.defconfig`](../../configs/ferroos-bpi-r4.defconfig) / [`configs/ferroos-x86-64.defconfig`](../../configs/ferroos-x86-64.defconfig)）；
- 如属全新 SoC 家族，在 [`tools/multi-board/`](../../tools/multi-board/) 复用或新增构建脚本（参考 `build-filogic.sh` / `build-rockchip.sh` / `build-x86-64.sh`）；
- 确保目标架构对应 Rust musl target 已在 [`package/ferro/ferro-core/Makefile`](../../package/ferro/ferro-core/Makefile) 中声明（当前已覆盖 `x86_64-unknown-linux-musl`、`aarch64-unknown-linux-musl`、`armv7-unknown-linux-musleabi[hf]`、`arm-unknown-linux-musleabi[hf]`、`riscv64gc-unknown-linux-musl`）。

#### Step 2：注册板级能力画像（`ferro-apid`）
1. 在 [`package/ferro/ferro-rs/crates/ferro-apid/src/snapshot.rs`](../../package/ferro/ferro-rs/crates/ferro-apid/src/snapshot.rs)：
   - 新增板卡构造器（如 `pub fn my_board() -> Self`），精确声明 `board_id`, `compatible`, `model`, `soc_family`, `soc_model`, `target`, `arch`, `compat_version`, `flash_topology`, `npu_backend`, `crypto_backend`, `has_pon`, `has_fttr`, `has_wifi`, `wifi_driver`, `wifi_mlo_supported`, `hw_rate_slots_max`, `ports`；
   - 在 `BoardCapabilities::detect()` 的 `compatible` 匹配分支中注册新板（同时在 `capability_rev_u16()` 分配唯一短指纹 ID）；
   - 如使用了尚未收录的 2.5G/5G/10G 网卡驱动，可在 `infer_driver_max_mbps()` 补充驱动名映射。
2. 在 [`package/ferro/ferro-rs/crates/ferro-apid/src/live_hw/system.rs`](../../package/ferro/ferro-rs/crates/ferro-apid/src/live_hw/system.rs)：
   - 在 `read_device_compat_and_model_in()` 注册友好型号显示名（若 `/tmp/sysinfo/model` 或 `/etc/board.json` 已提供清晰名称，也可直接复用通用探测链）。
3. *(仅限 ZTE / Realtek Taurus 光猫需要硬件 GPIO/I2C/OPP 硬约束时)*：同步在 [`package/ferro/ferro-rs/crates/ferro-hal/src/boards.rs`](../../package/ferro/ferro-rs/crates/ferro-hal/src/boards.rs) 新增 `BoardProfile`。

#### Step 3：对接可选硬件加速引擎与专有传感器
1. **加速引擎芯片**：在 [`package/ferro/ferro-rs/crates/ferro-apid/src/live_hw/home.rs`](../../package/ferro/ferro-rs/crates/ferro-apid/src/live_hw/home.rs) 的 `build_engines_list_for_board()` 中为新 `npu_backend`（如 Qualcomm NSS/PPE 或 Broadcom Runner）新增分支，按 §2.4 的 14 字段 `EngineChipItem` 输出即可自动在首页与资源页渲染，前端无需新增任何代码；
2. **温度传感器**：若新板驱动暴露标准 `/sys/class/hwmon/hwmon*` 或 `/sys/class/thermal/thermal_zone*` 节点，通常无需改代码；若无线/光模块驱动名不在现行白名单中，在 [`live_hw/system.rs`](../../package/ferro/ferro-rs/crates/ferro-apid/src/live_hw/system.rs) `collect_thermal_sensors_in()` 追加驱动前缀匹配即可；
3. **硬件卸载健康度**：确保 `BoardCapabilities::has_hw_offload()` / `has_npu()` 语义准确，必要时在 `snapshot.rs::TruthSnapshot::collect()`、`domains_ops/lab.rs` 与 `domains_ops/npu.rs` 接入硬件计数源（避免 `hw_offload == 0` 误触发降级告警）。

#### Step 4：确认启动迁移安全边界（`ferro-migrate`）
- 检查 [`package/ferro/ferro-rs/crates/ferro-migrate/src/env.rs`](../../package/ferro/ferro-rs/crates/ferro-migrate/src/env.rs)：由于所有 ZTE 专属配置均受正向白名单 `is_zte_board()` / `is_zx279133_board()` 保护，**绝大多数新非中兴板卡无需修改 `ferro-migrate`**；
- 仅当新板需要在首次开机执行特定硬件初始化（如特殊无线模块参数或自定义默认配置）时，在 `env.rs` 新增板卡识别方法并在 `steps.rs` 增加显式正向白名单步骤，同时在 `ferro-migrate/src/tests.rs` 补充隔离单测。

#### Step 5：配置 OTA 防砖规则与多板清单（`ferro-ota`）
1. 在 [`package/ferro/ferro-rs/crates/ferro-ota/src/board.rs`](../../package/ferro/ferro-rs/crates/ferro-ota/src/board.rs)：
   - 在 `normalize_board()` 与 `board_display_label()` 注册规范 `compatible` 映射与别名归一化；
   - 在 `detect_device()` 绑定正确的 `FlashTopology`（如下表）与 `compat_version`；若同一硬件存在不兼容的分区变体（如原厂布局 vs U-Boot Mod），**必须分配独立 `compatible` 严防混刷**。

| `FlashTopology` 枚举值 | 适用硬件与存储介质 | 合法日常 OTA 后缀 | 防砖拦截红线 |
| :--- | :--- | :--- | :--- |
| `single_ubi_no_rescue` | ZTE ZX279133 / MTK 原厂 SPI-NAND UBI | `*-sysupgrade.bin` | 严禁 `.itb` / `*transit*`；FIT `< 15 MiB` |
| `single_ubi_with_rescue` | Legacy G100S (compat `3.0`) | `*-sysupgrade.bin` | 含独立 16 MiB `rescue` 分区 |
| `syzygy_dual_ubi_104m` | ZTE ZX279132 (`G7615`/`G7615A`) | `*-sysupgrade.bin` | 内核 `< 11.5 MiB`；硬拒 `g7615-cmcc` / `hx5-fm1pro` |
| `fitblk_single_ubi` | Realtek Taurus (`RTL9617C`/`9607DM`) | `*-sysupgrade.itb` | 仅放行 `-sysupgrade.itb` 且 `< 48 MiB`、未压缩 `Image < 16 MiB` |
| `fit_sysupgrade` | MediaTek Filogic FIT (BPI-R4 / AX6000 U-Boot Mod) | `*-sysupgrade.itb` | 严禁 `sdcard`/`recovery`/`preloader`/`u-boot`/`.fip` |
| `emmc_gpt` | OpenWrt eMMC GPT (GL-MT6000 等) | `*-sysupgrade.bin` | 严禁 `factory`/`preloader`/`u-boot`/`.fip` |
| `block_image_sd_emmc` | Rockchip ARM64 SD/eMMC (NanoPi R5S/R6S/R6C) | `*-squashfs-sysupgrade.img.gz` | 严禁 `.itb` / `recovery` / `initramfs` |
| `block_image_efi` | 通用 `x86_64` UEFI/BIOS 磁盘镜像 | `*-combined[-efi].img.gz` | 兼容 SquashFS combined EFI/BIOS 镜像 |
| `unsupported` | 未识别/高危分区布局 | *(全部拒绝)* | 拒绝 OTA 刷写 |

2. 在 [`tools/multi-board/gen-multi-ota-manifest.py`](../../tools/multi-board/gen-multi-ota-manifest.py) 注册新板卡发行清单校验条目，并在 [`docs/SUPPORTED_DEVICES.md`](../SUPPORTED_DEVICES.md) 登记设备状态与防砖红线。
3. **前端本地刷机自动适配**：[`package/ferro/ferro-web/src/views/system/ota-local.js`](../../package/ferro/ferro-web/src/views/system/ota-local.js) 已根据 `ota.flash_topology || caps.flash_topology` 自动放行对应后缀（`fitblk_single_ubi` 仅 `.itb`、`fit_sysupgrade` 为 `.itb` / `.bin`、`block_image_*` 为 `.img.gz` / `.img` / `.bin`、其余为 `.bin`），并全局拦截含 `transit` 的过渡引导镜像，无需改动前端代码。

#### Step 6：执行全栈验证门禁命令（PR 合入前必须 100% 绿灯）

在仓库根目录执行以下验证门禁，确保后端 0 警告、前端 0 泄露、契约 100% 完整：

```bash
# 1. Rust 后端零警告编译检查与核心 Crate 全量单测（含跨平台 HAL、OTA 与迁移隔离）
(cd package/ferro/ferro-rs && \
  RUSTFLAGS="-D warnings" cargo check -p ferro-apid -p ferro-mesh -p ferro-migrate -p ferro-ota --tests --offline --locked && \
  cargo test -p ferro-apid -p ferro-mesh -p ferro-migrate -p ferro-ota --offline --locked)

# 2. 生产多合一二进制 ferro-core-bin 零警告编译验证
(cd package/ferro/ferro-rs && \
  RUSTFLAGS="-D warnings" cargo build -p ferro-core-bin --no-default-features --features production,ferro-api --offline --locked)

# 3. 前端构建产物一致性 + 全量 UI / 能力门控 / 设计棘轮 Gate a-f 单测
node package/ferro/ferro-web/scripts/build.mjs
node --test tests/ui/*.mjs package/ferro/ferro-web/tests/*.test.mjs tests/ferroos/test_*.mjs

# 4. OpenAPI / 路由表 / 零 AI-MCP / 多板 OTA 清单自动化门禁
python3 -m unittest \
  tests/ferroos/test_registry_integrity.py \
  tests/ferroos/test_zero_ai_gate.py \
  tools/multi-board/test_gen_multi_ota_manifest.py
```

#### 新板首次上机 5 项冒烟验收（真机或 QEMU）

```bash
# 1. 核验板级身份、能力布尔门控与物理网卡发现
curl -sS --unix-socket /run/ferro/apid.sock http://localhost/api/capabilities | jq '{board_id,compatible,model,arch,soc_family,flash_topology,has_pon,has_fttr,has_wifi,has_npu,has_hw_offload,has_flow_offload,has_hw_crypto,has_sqm_cake,ports:(.ports|length)}'

# 2. 核验动态多核、引擎数组、真实温控数组与端口实时吞吐
curl -sS --unix-socket /run/ferro/apid.sock http://localhost/api/overview | jq '{cpu:{cores:.home.cpu.core_count,model:.home.cpu.model_name,max_khz:.home.cpu.max_khz},engines:(.home.engines_list|map({id,label,value,tone})),thermal:(.home.thermal_sensors|map({id,label,temp_c,source})),ports:(.home.ports|map({name,role,up,speed,rx_bps,tx_bps}))}'

# 3. 核验硬件诊断（非 NPU 平台 hw_offload_zero_warning 必须为 false）
curl -sS --unix-socket /run/ferro/apid.sock http://localhost/api/lab/hwdiag | jq '{board_id,npu_backend,crypto_backend,has_npu,has_flow_offload,hw_offload_zero_warning}'

# 4. 核验 3 秒网络医生（无 PON/Wi-Fi/NPU 不应报假红灯或光路故障）
curl -sS --unix-socket /run/ferro/apid.sock http://localhost/api/ops/doctor | jq '{score,grade,cards:(.cards|map({id,status,title}))}'

# 5. 核验管理面就绪探针与 OTA 拓扑
curl -sS --unix-socket /run/ferro/apid.sock http://localhost/api/healthz | jq '{status,board_id,compatible,head_valid}'
```
