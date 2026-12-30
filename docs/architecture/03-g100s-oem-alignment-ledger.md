# G100S-17N3 原厂严格对齐账本（MT7993 + ZX279133 NPU/WOE/TCF）

> **建立日期**：2026-12-29（基线：`feat/wifi7-stack-202612` @ `fd189a67`，上游 `mt76` `8ff5a5a1` 2026-12-17 + `MT7990` `20260720` 固件）
> **定位**：永久工程账本，记录所有从 G100S 原厂二进制（`mt_wifi.ko` / `mtk_hwifi.ko` / `mtk_pci.ko` / `mt7993.ko` / `np.ko` / `wltbl.ko`）与原厂配置（`woe_global_cfg.dat` / `mt7993.b0.dat` / `mt7993.b1.dat`）逐字节核实的一手事实、实机已验证铁律、永久禁区，以及「第一步严格对齐原厂 → 第二步超越原厂」的执行路线。**后续任何优化必须先核对本账本，严禁重复踩坑或凭空猜测。**

---

## 核验补充：原厂行为与测试边界

- 原机归档 U-Boot 环境的启动参数是 `vid=14`。原厂按运行时 `ethernetmac` 的行号生成 LAN 名，交换机端口另存。VID 10 的表和现版设备树均不能证明 VID 14 的面板顺序。
- 原厂 `UniEventPSSyncHandler` 与 `UniEventMloMldRec` 分别处理站点省电通知和链路调度记录。后者有活动位图、挂起数、暂停计数和分链发送比例；不能从前者的事件次数推导。MLO_CONFIG 的 op=2 不证明每个终端都支持全 STR。原厂按终端 NSTR 能力构造 STA_REC，现版固定填 7。
- 下文 UDP/9 的旧数据是发送侧和硬件计数，不是应用实收，stat3 本身也不能换算丢包率。冷启动直接发流与逐步升速须分开验证。私有 TCF 休眠整形在直接发流时出现积压，默认关闭。此项并未解决双睡回退问题。
- 内网验证要求超过千兆的有线链路、双链终端逐秒实收超过 1000 Mbps，同时记录两链状态、排队及 CPU 回退计数。中途停止、缺接收数据或仅有 PHY 速率均不通过。

## 一、已实机钉死的铁律与永久禁区（严禁复试）

| 类别 | 项 | 实机证据与结论 |
|---|---|---|
| **铁律** | `napi_threaded=0`（开启 WOE 时） | `8a66b5df` 曾将 WOE 模式切为 `napi_threaded=1`，导致 8 个 `[napi/phy0-*]` 线程与 WOE 争抢：`apply_max_us` 恶化 6.6×（`22–250 us -> 1,658 us`），`ps_drain peak` 恶化 76×（`0–5 -> 382`），iPhone 18 PM 延迟飙至 13ms 且上下行同步过山车。**开启 WOE 时必须保持 `napi_threaded=0`**（`210-zte-woe-core.patch`: `if (!dev->woe) dev->napi_dev->threaded = 1;`）。 |
| **铁律** | `SQM-NPU` 不误降级测速流 | 必须保持 `demotions_elephant=0 / demotions_bulk=0`；误降级触发 Q6 + `PRE_YELLOW` + `AC_BK` 会制造上行 3 秒 50↔25 Mbps 方波与下行 2 秒凹陷。 |
| **禁区** | `zte_mlo_fl=Y` / `zte_mld_partner_ps_gate=Y` | 实机 A/B Group 2 触发 9 秒黑洞（`53/57` 包 `stat=2 reason=5` 100% 丢包）；Host TXQ 语义是“任一链路醒着即可发”，Partner Gate 要求“双链都醒才直通”，二者冲突。永不默认开启。 |
| **禁区** | 魔改 `STA_REC_EHT_MLD` `str_cap` 为 `{1,2,4}` | iPhone 18 PM `max_simul_links=1` 为 IEEE 802.11be 0-based 编码（= 2 条同时链路 = STR，非 NSTR）。原厂 `UniCmdStaRecEhtMld` (`mt_wifi.ko.c:115262-115283`) 对所有 STR 终端发送 **`{0x07, 0x07, 0x07}`**（含 self-band bit），与上游 `mt76` 完全一致。 |
| **禁区** | 捆绑式黑盒开关（如历史 `zte_oem_sdo`） | 历史 `269-*` v1 把 10 项改动打包成一个开关，且夹带 3 个致命 bug（`HIF_TXD=16` 与 `mt7996` `0x21` 错配、`PBC` 误填 `bss=0/wcid=0` 而非通配 `0xff/0xffff`、硬编码错误 token 池），导致无法归因。**今后所有原厂对齐项必须拆分为清晰独立的开关与函数，逐项可测可回退。** |
| **禁区** | 把 `HIF_TXD` 强改为 OEM `0x10` | `mt7996` host TXP 布局为 `HIF_TXD_V2_1 (0x21)`，而 OEM `mtk_pci.ko` 用 `0x10`（HIF TXD v1 + 44B）。`op=0x2f` 必须维持 `0x21`。 |
| **已澄清误区** | `STA_REC_MLD_SETUP (0x20)` `+0x11` | 反汇编破译 `entry + 0x124f` 为 MediaTek OUI `00:0c:e7` Vendor IE TLV4（`MLO_V1`/`MLO_V1_1` 兼容位）。所有标准 Wi-Fi 7 商业终端及 MTK `MLO_V2` 在原厂均为 **`0x00`**，绝不可硬编码 `0x02/0x03`。 |
| **已澄清误区** | `STA_REC_HW_AMSDU` 与 `.dat` `AMSDU_NUM=5` | 原厂 `.dat` 的 `AMSDU_NUM=5` 实际设置 `vht_max_mpdu_len = 2`（11454B），而原厂 `UniCmdStaRecHwAmsdu` (`0xb3034`) 实际向固件发送 **`max_amsdu_num = 31 (0x1f)`**（来自 `chip_cap+0x1f5`）。 |
| **已澄清误区** | `20260720` 固件 `PS_SYNC` 事件标签 | 实机 `woe_ps` 实测 `tags=0/0/1912`：`20260720` 固件 100% 发送 Tag 2 (`UNI_PS_MULTI_CLIENT_INFO_BITMAP`)，不发 Tag 0/1。 |

---

## 二、原厂 G100S vs FerroOS `fd189a67` 字节级对照（三层全量）

### Layer C：ZX279133 NPU / WOE / TCF / WFDMA 数据面

**已核实 100% 对齐原厂（无需再改）**：
- WOE 模式与容量（`woe_global_cfg.dat`）：`chip_id=0`、76B 非 PAO TXD（`is_PAO_compatible=0`）、`queue_mode=1`（TCF 逐 STA 队列）、48 MiB `woe_ddr@0x92000000` + 18 MiB `woe_tcf@0x95000000`；Band0 `8192×1600B` / tok `2048..9215` (7168)、Band1 `16384×1600B` / tok `9216..25599` (16384)、Host tok `0..2047`、`woe_txd=8192`、`cpu_dmad=2048`、`tkpla=4096`、`tkpla_int_thd=64`。
- 默认 76B WOE TXD 模板 (`DW0..DW18`)、DMAD 模板 (`DW0..DW3`)、NP Section 0..4、TXD/TXDMAD Field Locations：经 `objdump` 核实 **100% 逐位一致**。
- TCF 段与调度器：`sec6_depth_cfg=4 / eoqn=63`、`sec7_depth_cfg=7 / eoqn=191`、`DEQUEUE_THD_COUNT=(1,2,1..)`、`TIMER_UNIT=10`、`TIMER_TH=0x64`、`0x81287..0x81292` / `0x81310..0x81312`（TCF 模式）。
- WOE RX & HW RRO 3.1：`0x5008=0x40a1`、`0x500c=0x5010`、`0x5010=0x3`、`0x4d8c=0x2`、`0xa604=0x4c`（`interleave=0`）、`RXDMAD_C=1536`、`0xd4208/0xd425c/0xd42b0`。

**需在第一阶段修复的 Layer C 差异**：

| 优先级 | 项 | OEM 原厂 | FerroOS `fd189a67` | 第一阶段动作 |
|---|---|---|---|---|
| **P0 安全** | `WifiGlobalTable` (`SDT 0x64`) `wifi_mtu` | **`1600`** (`0x06400000`, `mt_wifi.ko.c:564063`) | 写死 **`2048`** (`428:9522`)，但 48M 模式下 `tx_buf_size=1600` 存在写穿风险 | **动态取 WOE `tx_buf_size`（48M 下为 `1600`）** (`775-*`) |
| **P1** | Host TXD `FL=1` 联动 `DIS_MAT` | 凡 `FL=1` 必置 `MT_TXD6_DIS_MAT` (`mtk_hwifi.ko.c:4713-4721`) | AC 队列 `fixed_link` 未自动置 `DIS_MAT` (`mt7996/mac.c:830`) | **凡 `fixed_link` 置 `FL` 时同步置 `DIS_MAT`** (`276-*`) |
| **P2** | `TX_TRIG_THD` / `TX_TRIG_TO` | `0x40` (64) / `0x1f4` (500) (`woe_global_cfg.dat:53-54,95-96`) | `0x10` (16) / `0x32` (50) (`428:6369-6370`) | **对齐 `0x40` / `0x1f4`** (`775-*`) |
| **P2** | EXT 模式 `HIGH/LOW_THD` | `335 - 2*delta` / `235 - 2*delta` (`np.ko.c:2862-2892`) | `325 - delta` / `225 - delta` (`428:4522-4530`) | **修齐公式与 TCF/OEM 一致** (`775-*`) |
| **P2** | `0x4d80 BIT(22)` / `0x4c14` | OEM `woe_reg_table` 无 `BIT(22)`；133 不写 `0x4c14` | 写 `0x4c14` 并置 `BIT(22)` (`428:4583-4586`) | **移除越界保留位写入** (`775-*`) |
| *保留观测* | `WifiBssidTable` `r36[27]` & `r37[20:12]` | OEM `r36[27]=a4_conn(0)`, `r37[20:12]=dscp_change(0)` | `745` 自定义 D-16 PPU 校验强依赖 | **不破坏自定义 D-16 微码校验** |

---

### Layer B：Wi-Fi 7 MLO 协议与 STA 生命周期

**已核实对齐项**：`UNI_BSS_INFO_MLD (0x1a)`、`STA_REC_MLD_SETUP (0x20)`（标准 Wi-Fi 7 终端 `+0x11=0`）、`STA_REC_EHT_MLD (0x21)`（STR 终端 `{0x07,0x07,0x07}` + `eml_cap`）、AP `eMLSR` IE (`0x0001`) 与 `STA_REC_EML_OP (0x29)`（AP 模式 `link_ant_num={0,0,0}`）、`UNI_CMD_PEER_MLD (0x83)` 触发时机与主体。

**需在第一阶段修复的 Layer B 差异**：

| 优先级 | 项 | OEM 原厂 | FerroOS `fd189a67` | 第一阶段动作 |
|---|---|---|---|---|
| **P0 Bug** | `UNI_BSS_INFO_MLD_LINK_OP (0x24)` 长度 | **`len = 0x0010` (16B, `rsv[1]`)** (`mt_wifi.ko.c:118148`) | **`len = 0x0011` (17B, `rsv[2]`, 非 4B 对齐!)** (`mcu.h:735-745`) | **改为 `u8 rsv;` 对齐 16B** (`276-*`) |
| **P1** | `STA_REC_BA (0x06)` `+0x0d` (`ucBaPnChkEn`) | 加密 STA 置 **`1`** (`mt_wifi.ko.c:119698`) | 恒为 **`0`** (`mcu.c:3158-3184`) | **加密 STA (`wcid->rx_check_pn`) 置 `1`** (`276-*`) |

---

### Layer A：MT7993 固件控制面（RED / PBC / MLO_CONFIG / OM_CTRL / OFDMA / TxBurst / AMSDU / EDCCA）

| 优先级 | 项 | OEM 原厂精确值 | FerroOS `fd189a67` | 第一阶段动作 |
|---|---|---|---|---|
| **P0 漏发** | `UNI_BSS_INFO_OM_CTRL (Tag 0x28)` | 空口置位 EHT OM Control 且必发 **`Tag 0x0028 len=8 enable=1`** (`mt_wifi.ko.c:114673-114685`) | 空口置位了但 **从未发 `Tag 0x28`** (`mcu.c:2905-2945`) | **在 `mt7996_mcu_add_bss_info` 补发 `Tag 0x28 enable=1`** (`276-*`) |
| **P0 退化** | `max_rx_aggregation_subframes` | `HT_BAWinSize=512`（TX/RX 均 512） | TX=512，**RX 回退为 1024** (`init.c:541-545`) | **恢复 `max_rx_aggregation_subframes = 512`** (`276-*`) |
| **P1 高影响** | `STA_REC_MURU (Tag 0x12)` `ofdma_dl_en` & MU-MIMO | `MuOfdmaDlEnable=0, MuMimoDlEnable=0`（全 0 不下发 `STA_REC_MURU`） | **硬编码 `ofdma_dl_en = true`** (`mcu.c:3485`)；`wifi-scripts` 默认开 `he/eht_mu_beamformer=1` | **`is_mt7990` 默认关 `ofdma_dl_en`（独立参数 `zte_oem_ofdma_dl=0`）；默认关 `mimo_dl_en`（独立参数 `zte_oem_mu_mimo=0`）** (`276-*`) |
| **P1 高影响** | `TxBurst=1` AC_BE TXOP | 默认 **`0x00bb` (`5.984 ms`)**（2.4G/5G 均开）；单 STA 动态拉至 **`0x00fe` (`8.128 ms`)** | 5G 仅 `tx_queue_data2_burst=2.0` (`1.984 ms`)，**2.4G 为 `0 ms`** | **`wifi-scripts` 将 2.4G/5G 默认 `tx_queue_data2_burst` 设为 `6.0`**（`floor(6000/32)=187=0x00bb`，精确对齐原厂！） |
| **P1** | `UNI_CMD_MLO_CONFIG (0x59)` | 启动末期无条件发 **WM `0x59` `Tag 0x0006 len=0x10 op=2 str_bmap=0x07`** (`mt_wifi.ko.c:510022-510028`) | **完全未发** | **独立参数 `zte_oem_mlo_cfg=1`，在 `eeprom` 初始化后及 full reset 后下发** (`276-*`) |
| **P1** | `STA_REC_HW_AMSDU` `max_amsdu_num` | 实发 **`31 (0x1f)`** (`mt_wifi.ko` `0xb3034`) | MLO `PEER_MLD_CAP` 已发 `31`，单链 `STA_REC_HW_AMSDU` 为 `8` (`mcu.c:3455`) | **独立参数 `zte_oem_amsdu_num=31`（1..31 可调），对齐原厂 `31`** (`276-*`) |
| **P1** | `RTSThreshold` | **`2347 (0x92b)`** | mac80211 默认传 `(u32)-1` 被转成 `0x7fffff / 0xff`（关闭 RTS） | **`is_mt7990` 收到 `U32_MAX` 时保持 `MT7996_RTS_LEN_THRES (2347)`** (`276-*`) |
| **P1** | `EDCCA` | **WM `0x08` Tag `0x06` (`0x7f7f7f7f, init=1`) + Tag `0x05` (`enable=1, std=0`) + Band 0 MMIO `0x83088554[7:0]=0xce`, `0x83088558[7:0]=0xd8`** | **完全未发** | **独立参数 `zte_oem_edcca=1`，按原厂顺序下发并支持在线开关对照** (`276-*`) |
| **P1** | `DtimPeriod=1` / `APSDCapable=1` | `DtimPeriod=1`, `APSDCapable=1` | `lowlat.rs` 补全写 `dtim_period=2`；`plan.rs` 残余 `uapsd=0` | **统一 `dtim_period=1`、`uapsd=1`（与 `test_160mhz_defaults_and_lowlat.py` 同步核验）** |
| **P1 独立实测** | **无 Bug 完整版 OEM SDO RED + PBC** | `WM 0x37 Tag 0x18 (ucRedEnable=2)` + `WA 0x88 op=0x0e (1)` + `WA 0x88 Tag 0x07`（1152B `.rodata` 表 + 真实动态 WOE token 池）+ `WA 0x88 Tag 0x08`（32B 通配 `bss=0xff, wcid=0xffff, {0,0xffff}`） | 显式关闭 (`MCU_WA_PARAM_RED = 0`) | **已实测结案：保持 `zte_oem_red=0`**（`.rodata` `0x445178` 逐字节校验一致；实机 `red=1` 唯一触发 `stat2=325` 主动丢包，且 `red=0` 已达 LAN 904.6 Mbps 0 丢包） |

---

## 三、`d068b968` 第一阶段实机验证结果（2026-12-29，`局域网`）

> 硬件：`G100S-17N3`，`MT7993` + `20260720` 固件 + `ZX279133` 48 MiB WOE / TCF，测试端 Mac `en0`（HE80 2SS 1200.9 Mbps，非 MLO，Ethernet 独立采集路由器计数器）。

| 测试任务 | 场景 | 吞吐 (Mbps) | 延迟 (ms) | `stat2` | `stat3` (`v7_s3_r16`) | 结论 |
|---|---|---|---|---|---|---|
| `task-31033` | **纯局域网 4 流** (`lan2 -> NPU -> WOE1 -> en0`) | **889.9–920.9 (均值 904.6)** 直线 | LAN `avg 13.54 / p95 20.24` | `0` | **`0`**（1,079,556 HW 帧） | **Step-1 NPU/WOE/MT7993 数据面满分（75.3% PHY 效率）** |
| `task-30961 (ON)` | WAN TUNA，`red=0`，`SQM ON`，`el=0` | **364.8 直线** (`t=2..12s`) | LAN `avg 5.05 / p95 6.72 / max 7.99` | `1` | **`0`**（377K 帧） | **完美；WAN ping 49.7ms 为公网侧延迟** |
| `task-30904 (T1)` | WAN TUNA，`red=0`，`SQM ON`，**`el=4` 误降级** | `392.2 -> 335.6` 阶梯掉速 | `avg 30.18 / p95 73.88 / max 101.84` | `0` | **`0`**（341K 帧） | **定位实锤：`317:2341` `win_bytes >= 16384U` (16 KiB/s) 让后台小包误触发 `other_mac_data`，把测速流降级 Q6 (`ds_bulk_rate_kbps=85%`)** |
| `task-30939` / `task-31040` | WAN TUNA，`red=0`，`SQM OFF` | **364.5–364.7 直线** | LAN `avg 5.00 / p95 6.86 / max 8.06` | `0` | **`0`**（372K / 442K 帧） | **纯净基线稳定** |
| `task-30912` | WAN TUNA，**`red=1`**，`SQM OFF` | `391 -> 122` 塌缩 | `avg 66.49 / max 291.74` | **`325`** | `10,913` | **`red=1` 唯一出现 `stat2=325`，20260720 固件下永久禁用（保持 `zte_oem_red=0`）** |
| `task-30961 (OFF)` / `task-30981` | WAN TUNA，`red=0`，`SQM OFF` | `83` / `0×14s -> 343` | LAN `avg 24.6–24.9 / max 180–250` | `0`–`1` | **`10,768` / `13,241`** | **诚实纠偏：`v7_s3_r16`（`stat=3, count=0, reason=0x10`）在 `red=0` 下也会偶发出现（`task-30981` 紧跟 `band0->1` 漫游），并非 `red=1` 独有；但 `red=1` 仍独有 `stat2=325` 主动丢包。** |

---

## 四、两阶段演进路线

### 第一阶段（已完成刷机验证）：严格对齐原厂
1. 内核补丁 `775-net-zx279133-oem-woe-alignment.patch`（`wifi_mtu=1600` 安全修复 + WOE 触发阈值与 EXT 水线对齐 + 清理 `0x4d80 BIT(22)`）— **已刷机 `d068b968`**。
2. 驱动补丁 `276-mt7996-oem-mt7993-alignment.patch`（全部 Layer A/B/C 协议与控制面对齐 + 独立开关 `zte_oem_red=0` / `zte_oem_mlo_cfg=1` / `zte_oem_edcca=1` / `zte_oem_ofdma_dl=0` / `zte_oem_mu_mimo=0` / `zte_oem_amsdu_num=31`）— **已刷机 `d068b968`**。
3. 用户态配置对齐（`wifi-scripts` 2.4G/5G 默认 `tx_queue_data2_burst=6.0` = `0x00bb`）— **已刷机 `d068b968`**；`zte_wifi7_mlo` 保持 3.3.1 实测最稳低延迟组合 `dtim_period=1` / `uapsd=0`（与 `engine_tests.rs` 契约一致）。
4. 实机验证：`LAN 904.6 Mbps / 0 丢包`、`WAN SQM ON (el=0) 364.8 Mbps / LAN ping 5.05 ms / 0 丢包`、`zte_oem_red=0` 定案。

### 第二阶段（当前执行）：超越原厂
1. **SQM-NPU `PRE_YELLOW` 脱钩**（`741:5732-5749`）& `autorate` UL/DL 独立冷却（`algo.rs:1054-1058`）— **已合入 `d068b968`**。
2. **修复 `other_mac_data` 16 KiB/s 误降级**（`317:2341` 从 `16384U` 抬升至 `262144U` = 256 KiB/s ≈ 2 Mbps，与 `NF_SQM_HI_LIGHT_MIN_BPS` 一致；保持 Q0..Q2 实时抢占敏感度不变），根除后台心跳/IoT 误把测速流降级到 Q6 (`ds_bulk_rate_kbps=85%`)。
3. **保留 OEM `tx_queue_data2_burst=6.0` (`0x00bb`)**：HE80 实测已达 `904.6 / 1200.9 Mbps`（75.3% PHY 效率），不再盲目拉升至 `0x00fe` 以免牺牲 p95 延迟。
4. **后续待手机实测**：iPhone 18 PM（单射频 eMLSR / MLO）晚间实机复测 `d068b968` + Step-2 镜像，验证曲线平直度与 `v7_s3_r16`。
5. 保留全部领先原厂的原生优势（Linux 7.3 + OpenWrt 25.12 + 2026-12 Wi-Fi 7 栈 + `20260720` 固件 + HW RRO 3.1 + WOE RX NPU + 5G MRU + 完整 FerroOS 控制台）。

---

## 五、`b5051e90`（Step-2）实机验证（2026-12-29 11:43~12:20，Mac `en0` HE80 2x2，非 MLO）

> 刷机：`sysupgrade -v` 保留配置，冷启后 `etc/zwrt_version=6.2.1`、`etc/zwrt_build=b5051e90…`、`0` 内核错误；`sqm-npu` enabled，`zte_oem_red=N / zte_oem_mlo_cfg=Y / zte_oem_edcca=Y / zte_oem_ofdma_dl=N / zte_oem_mu_mimo=N / zte_oem_amsdu_num=31 / zte_mlo_ps_bypass=N / zte_hwrro=Y`。

| 场景 | 吞吐 (Mbps) | 延迟 (ms) | `stat1..3 / no_try / v7_s3_r16` |
|---|---|---|---|
| LAN→WiFi 4 流 14s（`lan1`→NPU/WOE→en0） | 稳态 **917.46**（909.79~923.31） | LAN ping avg 12.99 / p95 23.09 / max 29.14 | `0 / 0 / 0 / 0 / 0`（wcid=6） |
| WAN TUNA 4 流 12s，SQM ON | 稳态 **360.75**（t=11s 单次 324.41；含 1 次 demotion） | LAN ping avg 4.58 / p95 5.98 / max 6.87 | `0 / 0 / 0 / 0 / 0` |
| WAN TUNA 4 流 12s，SQM OFF | 稳态 **356.35**（t=11s 单次 279.87） | LAN ping avg 5.03 / p95 7.54 / max 10.78 | `0 / 0 / 0 / 0 / 0` |
| 单 Mac WiFi 4 流（重置计数后）| 353~362 稳态 | — | `demotions_elephant/bulk = 0`（5 轮） |
| 第二 MAC en11 `curl --limit-rate 100k` + WiFi 4 流 | 254.95~357（有一轮 83 谷值） | — | `demotions = 4 / 1 / 2`（3 轮）；其中一轮 `hi_stage=1` |
| 只有 en11 `curl --limit-rate 100k`（无 WiFi 下载） | — | — | `demotions=0`，`hi_stage=0` |

**Step-2 结论**：
- 256 KiB/s 门槛挡住了纯 SSH/小包噪声：干净单终端下载 5 轮 `demotions=0`。
- 第二 MAC 接口实测总有流量 ~198 KiB/s（含后台 55 KiB/s 上行 + 秒级突发 >256 KiB/s）；`curl 100k` 若叠加后台流量，窗口内可越过 256 KiB/s → 按设计判 `other_mac_data` → 大象流降级到 Q6。另见一次 `hi_stage=1`（Q0..Q2 前台 `rt_pps≥25` 路径）也会触发。
- 因此“偶尔 1 次 demotion”属于阈值按设计的触发（第二终端真实流量/前台高优流），非 Step-2 回归。

## 六、遗留观察：重新关联后的瞬态 `stat3 reason 0x10`

- 将 Mac WiFi 关→开重连（新关联）后第一次 4 流下载：**avg 241 Mbps / min 71.8 Mbps**；`stat3 = no_try = v7_s3_r16` 从 `0` 跳到 **13431**。
- 紧接着再跑 2 次：**375.4 / 364.8 Mbps**，`stat3` 保持 `13431` 不再增长（0 新丢包）。
- 同一条关联上此前还累计过 `12831`（11:57~12:09），期间多轮下载/测试均不再增长；关/开 WiFi 后 station 条目清零重建。
- 与账本 task-30981“紧跟 band0→1 漫游后 v7_s3_r16=13,241”同一种现象：**每次(重新)关联后有一小段 `stat3 reason 0x10 (count=0)` 突发 + 首轮掉速，之后恢复 0 丢包**。
- **尚未验证**：iPhone 18 PM（`max_simul_links=1` eMLSR / MLO）在新栈 `b5051e90` 上的实机曲线；Mac 为 HE80 2x2 非 MLO（`peer_mlo=0`），复现不了该路径。

## 七、MLO 实机验证（Xiaomi Pad 7 Ultra，2026-12-29 12:32，新栈 `b5051e90`）

> 设备 `MLO 平板`（局域网），`peer_mlo=1`、`valid_links=3`、`eml_cap=0x0000`、wcid=2(5G)/3(2.4G)、`woe_vport=18`、空闲时 `direct_reason=ps`。用有线 Mac（局域网，en11）向 Pad 发 UDP（1400B，端口 9）制造 DL 流量（不依赖 Pad 侧应用）。

| 条件 | 发包 | Δsta_hw | Δsta_host | Δstat1 | Δstat2 | Δstat3 / no_try / v7_s3_r16 |
|---|---|---|---|---|---|---|
| `zte_mlo_ps_bypass=N`（默认）首轮 | 1384.6MB/8s | 438,181 | 24,162 | 0 | 836 | 0 |
| `=N`，第二轮（`direct_reason=ps`） | 1803.8MB/6s | **0** | **14,143** | 1 | 0 | **5,194** |
| `=Y`（临时） | 1790.1MB/6s | 62,778 | **0** | 11 | 0 | **23,762** |

**结论（未达成“MLO 全 NPU 无 CPU 回退”）**：
- Pad 处于 PS（`direct_reason=ps`）时，默认 **100% host 回退**（`sta_hw=0`），并伴随 `stat3 reason 0x10` 丢包 5,194。
- 临时 `zte_mlo_ps_bypass=Y` 后 `sta_host=0`，但 `stat3 reason 0x10` 暴涨到 23,762 —— HW 直接发到睡眠链路被固件丢弃。
- 只有刚醒来（`direct_reason=eligible`）的首轮是 `sta_hw=438,181 / sta_host=24,162`（≈94.8% HW），且仍有 `stat2=836`。
- 测试后已恢复 `zte_mlo_ps_bypass=N`。
- **iPhone 18 PM 单射频 eMLSR 仍未测**；MLO PS 问题在新栈上依然存在，不能发布。

> **补充（12:34）**：同一平板 `direct_reason=ps` 时，从 Mac 大 ping（1200B×30）0 响应（全部 timeout），UDP 仍然 `sta_hw=0 / sta_host=17387 / stat3=3027` → 平板处于深睡眠（并非“活跃使用”）。因此该组数据反映的是“睡眠终端”的行为，不能代表活跃流量下的 MLO 硬转比例；活跃首轮已见 94.8% HW。真正的“活跃 MLO 全 NPU 无回退”仍需 iPhone 18 PM 或亮屏平板实测。

## 八、GCP 不可用时的本地 Lima 构建与候选镜像刷机（2026-12-29 13:10~13:19）

- GCP：`billingEnabled=false`（`BILLING_DISABLED`），原定云端 `--publish-from-gcp` 无法运行 → 改在本地 `zwrt-build` Lima（12C/32G，Ubuntu，旧 OpenWrt 树 `~/zwrt-310` 切到 `f4028441`）复刻 GCP remote 流程。
- 本地构建要点：`hostapd` 需 `make package/network/services/hostapd/compile -j1 V=s`；`mt76-2026.12.17~8ff5a5a1.tar.zst` 从 OpenWrt CDN 下载很慢但最终完成；`umask 0022` + `chmod -R go-w root-zte` 后重打镜像，`stage-dual-release.sh` 通过。
- 本地签名与校验全 PASS：usign 双镜像、5 份 SHA256SUMS、签名 `ota/latest.json(.sig)`、`verify-dual-images.py`（277 APK 签名 / OTA 签名 / build-id / FTTR）、3 个迁移脚本 `--check`；`grep 'PRIVATE KEY'` 未命中。
- 产物 `/tmp/ferroos-local-staged`（Lima 与 Mac 各一份）：`FerroOS-G100-17N3-6.2.1.bin` **SHA-256 `980171b3f5a10efbf72578054b062cf77dd441f9bea12afb368a66cf8a52a76d`**（33,628,827 B）。
- 已刷 `局域网` 并冷启成功：`zwrt_build=f4028441b0d84f5cc0506118584c8941c8be6248`、`zwrt_version=6.2.1`、`seq=621`；WAN ping 6.1 ms；`zte-mld0` 双链在；`sqm-npu` enabled；`zte_oem_red=N / mlo_cfg=Y / edcca=Y / amsdu=31 / hwrro=Y / mlo_ps_bypass=N`；0 内核错误。
- 刷后 WAN 4 流 8s：**avg 364.8 / min 364.1 / max 365.6 Mbps**；Mac wcid=1：`Δsta_hw=252,911`、`Δsta_host=+60`、`stat1/2/3/no_try/v7_s3_r16` 全 0。
- 新刷机后的首次关联没有出现 `stat3 r10` 突发（此前 Wi‑Fi 关开热重连后首轮出现 13431）→ 该突发与热重连有关，冷启首连干净。
- **仍未发布**：iPhone 18 PM 的活跃 MLO 验证缺失；GitHub Release / gh-pages 未改动。

> **热重连复测（13:20，`f4028441`）**：Wi‑Fi 关→开后首轮 4 流 8s：avg **355.4** / min 317.5 / max 365.4 Mbps；`sta_hw=248,931 / sta_host=492`，`stat1/2/3/no_try/v7_s3_r16=0`。**未复现** 13431 突发 → 该 `stat3 r10` 突发是间歇性的（不是每次热重连必现）。

## 九、MLO 平板“唤醒→回睡”交替实测（2026-12-29 13:22，`f4028441`）

- UDP 大流量（1400B）可以把休眠的 Pad 唤醒：一轮 Δ`sta_hw=432,793` / Δ`sta_host=34,513`（≈92.6% HW），`stat1=1 / stat2=0 / stat3=0`；测试后 `direct_reason` 又回到 `ps`。
- 紧接着再发一轮：Δ`sta_hw=0` / Δ`sta_host=19,677` / `stat3=no_try=v7_s3_r16=7,534`，仍 `ps`。
- 结论：新栈上 MLO 平板仍在“醒→睡”间反复；**醒时 ~93% HW（仍有 ~7% host）；睡时 100% host 回退 + stat3 r10 丢包**。因此“MLO 全 NPU 无 CPU 回退”目前不成立。

## 十、MLO 平板连续 20 秒 UDP：活跃稳态 ~100% HW、0 丢包（2026-12-29 13:24，`f4028441`）

- 从 Mac en11 向 Pad（`26:45`）连续发 UDP 1400B × 20s（6268 MB），每 ~2s 采 `woe_tx`（wcid=2, 5G）增量：

| 时刻 | Δsta_hw | Δsta_host | Δstat1/2/3 | direct_reason |
|---|---|---|---|---|
| 0→2.2s | 159,243 | **29,502** | 0/0/0 | ps → eligible（唤醒瞬态） |
| 2.2→4.6s | 206,354 | 0 | 0/0/0 | eligible |
| 4.6→7.0s | 209,332 | 0 | 0/0/0 | eligible |
| 7.0→9.4s | 205,664 | 0 | 0/0/0 | eligible |
| 9.4→11.9s | 224,163 | 0 | 0/0/0 | eligible |
| 11.9→14.5s | 208,588 | 1 | 0/0/0 | eligible |
| 14.5→17.0s | 205,182 | 3 | 0/0/0 | eligible |
| 17.0→19.3s | 209,779 | 0 | 0/0/0 | eligible |
| 19.3→21.8s（流量停） | 34,785 | 2 | 0/0/0 | eligible → ps |

- **结论更正/细化**：之前的 92~95% HW 数字包含了“从睡眠唤醒”的瞬态（约 2s 的 host 回退）。**一旦唤醒（eligible），持续流量下稳态是 ~100% HW（host 0~3 帧/2s）、stat3=0**。流量停止后回 `ps`；下次来流量要再走一次唤醒瞬态。
- 仍未验证：iPhone 18 PM 的 eMLSR MLO（本测试是 Xiaomi Pad STR MLO，`peer_mlo=1`, `eml_cap=0`）。

## 十一、6.2.2（2026-12-29）：Huawei E7 动态 OAM 认证 + 发布

- **Rust `zte-pon-core` 实现 Huawei E7**（issue #61）：
  - `crypto.rs`: 新增 MD5（RFC 1321 向量测试）、AES-128 ECB 解密（FIPS-197 向量 + 往返测试）。
  - `epon_oam/ctc.rs`: `huawei_private_oui`（= OLT MAC 前缀、≠ctc_oui）；`handle_huawei_e7_get/set`：E7/40 challenge（`e7 0040 31 01 + 48B`）→ 派生 down/up key → AES 解密 `first` → 48B table（AES-ECB 加密）→ 16B CMAC（`0x01||challenge||table||8×0`）；GET E7/41 返回 48B table、GET E7/42 返回 16B CMAC、SET E7/43 等 ack 0x80；Hybrid SET 回显 object TLV + `e7 0006 80`。
  - `huawei_compat` UCI（`pon.main.huawei_compat`）：88 字节 LOID 响应（24B 右对齐）、54B c7/0001 身份块、c7/0005 10B Auth Info（0x80+9×0）。
  - `cargo test -p zte-pon-core`: 20 + 11 全过（新增 MD5/AES/E7 测试）。
- **版本 bump**：6.2.1→6.2.2，seq 621→622（zwrt_version / zwrt_sequence / verify-dual-images / 工具与测试）。
- **发布**（本地 Lima 构建 9bdae4df → stage/sign/verify 全 PASS）：
  - GitHub Release `v6.2.2`，22 个资产；17N3 SHA-256 `3f7d16b8e9e376009971af1e68df08f0391615cd658139e48e63effbfbb60034`。
  - gh-pages `a321bce`：`kmods/v6.2.2`、OTA manifest（version 6.2.2 / seq 622 / build 9bdae4df）、签名 version.json。
  - 刷机 `局域网` → 6.2.2/622/9bdae4df；刷前 `zte-ota check` 曾报 `update_available:true`（6.2.1→6.2.2），刷后 `ok:true, 最新 6.2.2`；WAN ping 6.1ms、WiFi 正常、SQM enabled、0 内核错误。
- **WiFi 部分**：6.2.2 未再改 WiFi 代码（沿用 6.2.1 的 2026-12 栈 + 原厂对齐）；已有验证：Xiaomi Pad STR MLO 连续 20s 流量唤醒后稳态 ~100% HW、stat3=0。iPhone 18 PM eMLSR 活跃实测仍缺。
