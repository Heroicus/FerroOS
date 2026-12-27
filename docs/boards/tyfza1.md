# 天邑 TYFZA1 2.5G（Realtek RTL9617C Taurus）FerroOS 免拆机刷机与救砖指南

> 本文所有硬件参数、分区偏移、BL2/BL31 摘要与刷机/救砖步骤均直接核验自上游源码仓库：
> - [`crysister/rtl9617c-immortalwrt`](https://github.com/crysister/rtl9617c-immortalwrt) 与 [`OpenONU/OpenONU`](https://github.com/OpenONU/OpenONU)（`rtl9617c-tianyi-tyfza1-2p5g*.dts`）
> - [`lyq1996/rtl9617c-migration-tools`](https://github.com/lyq1996/rtl9617c-migration-tools)
> - [`lyq1996/rtl9617c-factory`](https://github.com/lyq1996/rtl9617c-factory)
> - [`lyq1996/rtl9617c-uboot`](https://github.com/lyq1996/rtl9617c-uboot)
> - [`crysister/openwrt-fttr`](https://github.com/crysister/openwrt-fttr)

---

## 1. 硬件规格与关键限制

| 项目 | 实测 / DTS 核验规格 |
| :--- | :--- |
| **SoC / CPU** | Realtek `RTL9617C`（Taurus），4× ARM64 Cortex-A55（OPP `400–1200 MHz`，出厂 `1.0 GHz`，固定 `0.92 V` 核心供电，热保护阈值 `105 °C` 警告 / `120 °C` 关机） |
| **硬件加速引擎** | L2/L3 FE + TE 硬件流表 + 双核 800 MHz Taroko RX5281 MIPS 协处理器（`PE0`/`PE1`，全源码构建）+ ARMv8-CE 硬件加解密（`armv8_ce`） |
| **内存 / 闪存** | **512 MiB DDR3** / **256 MiB SPI-NAND**（`128 KiB` PEB，单 UBI `ubi_device` = `0x0f5c0000` ≈ 245.75 MiB，`fitblk`） |
| **有线接口** | **1× 2.5G**（`lan1`，外置 `RTL8221B` PHY@7 + SerDes P4）+ **3× 1G**（`lan2`..`lan4`，内置 PHY@3..1） |
| **无线（Wi-Fi 6）** | `RTL8852CE`（5 GHz，`pci10ec,c852`）+ `RTL8192XBE`（2.4 GHz，`pci10ec,0192`），主线 `rtw89` + 开源 `rtl9617c-wfo` 双核卸载 |
| **下行 FTTR OLT** | `fttr0`（SerDes P6 `2500base-x` fixed-link），支持 **Pango Cane FPGA** 与 **UMM1001M ASIC** 两种 PCB 变体，使用纯 Rust `openwrt-fttr` 驱动 |
| **其他外设** | 1× USB 3.0（VBUS `gpio_bank3 4`）+ 原生 ARM64 `PEF31001` FXS 电话口（不占 PE 算力） |
| **FerroOS 软件栈** | 纯净无 LuCI：`zte-core`、`ferro-web`、`ferro-ipsec-gw`、`zte-ota`、`rtl9617c-pon-control`、`rtl9617c-pe-offload`、`openwrt-fttr` |

> [!CAUTION]
> **物理光口激光头硬限制（必读）**：天邑 `TYFZA1` 搭载 10G 非对称 BOSA 光前端（I2C `@0x51`），**物理上仅支持 `10G-EPON（非对称）` 与 `XG-PON`**，**不支持传统 GPON 线路**！如果你的运营商线路为 GPON，请改用天邑 `TYFCA1 2.5G`（`RTL9607DM`）或 VSOL `HG325AX30`（`RTL9607DQ`）。

> [!WARNING]
> **严禁混刷 FPGA 与 ASIC 变体，以及 2.5G 与 4GE 变体！**
> - **硬件变体识别**：`TYFZA1` V1.0.5+ 存在两种主板版本，U-Boot 启动时通过 **`GPIO113:111`** 硬件电阻跳线（strap）区分：原始读数为 `110`（`0x6`，仅 GPIO111 拉低）为 **UMM1001M ASIC 版**（`tianyi,tyfza1-2p5g-asic`），其余全部为 **Pango FPGA 版**（`tianyi,tyfza1-2p5g`）。
> - **主板差异**：ASIC 版的 `EPHY0..3` 网口指示灯与 FPGA 版**顺序完全相反**，且 `GPIO_006`/`GPIO_007` 被用作 `LED_USB1`/`LED_USB0`（不再接 SPI0）；混刷会导致指示灯错乱或 FTTR 异常。
> - **U-Boot 通用性**：`rtl9617c-uboot` 的 `tianyi-tyfza1` 镜像同时支持 4GE 与 2.5G，并自动识别 FPGA/ASIC；但 **Factory 镜像与 FerroOS `.itb` 固件必须严格匹配实际变体**。

---

## 2. 刷机前必查：原厂 BL2 / BL31 版本基线

`lyq1996/rtl9617c-migration-tools` 仅允许上传与本机 `mtd0` 中 **BL2 / BL31 逐字节一致** 的 U-Boot 镜像，避免破坏安全启动链：

| 批次 | 免拆迁移支持 | `BL2 (tb_fw)` SHA-256 | `BL31 (soc_fw)` SHA-256 |
| :--- | :---: | :--- | :--- |
| **TYFZA1 V1.0.4** | ✅ 支持 | `b04b7abaad152f5708d8aff216a0765b5bef4f726beeda1c5f199376c8434934` | `1f6444e2244fd19af655132aaaa1758a81798dd5c851fbe46e85567f915c7db9` |
| **TYFZA1 V1.0.5** | ✅ 支持 | `affb2547abd073c1474e6eb01e7ab9831565e98a384b8b9f9221b29f4a32a237` | `9ff891ae6a4ad59c48cc3a5e582f916b777a48a8d5a59e3f22b8b21567b2b905` |
| **TYFZA1 V1.0.3** | ❌ 拒绝 | 旧版缺陷 `BL31 v1.5 (Built: Feb 22 2023, g6ebaf080d)` | **必须先升级含新版 BL2/BL31 的完整 `boot` 镜像**，严禁直接迁移 |

### SPI-NAND 256 MiB 标准分区表（`rtl9617c-tianyi-tyfza1-2p5g*.dts`）

| 分区 | 标签 | 起始偏移 | 大小 | 说明 |
| :--- | :--- | ---: | ---: | :--- |
| `mtd0` | `boot` | `0x000000` | `0x200000` (2 MiB) | 双 FIP 槽：`Slot 0` (`0x040000..0x0fffff`)、`Slot 1` (`0x100000..0x1bffff`) |
| — | *(预留间隙)* | `0x200000` | `0x080000` (512 KiB) | 未分配间隙 |
| `mtd1` | `env` | `0x280000` | `0x040000` (256 KiB) | 主 U-Boot 环境变量 |
| `mtd2` | `env2` | `0x2c0000` | `0x040000` (256 KiB) | 冗余 U-Boot 环境变量 |
| `mtd3` | `static_conf` | `0x300000` | `0x040000` (256 KiB) | 原厂静态配置 |
| `mtd4` | `ubi_device` | `0x340000` | `0x0f5c0000` (245.75 MiB) | 承载 `fit`（固件）、`factory`（8 MiB static 身份/校准）、`rootfs_data`（动态 UBIFS） |

---

## 3. 免拆机 Web 刷入 FerroOS 完整流程

核心路径：**原厂开启 Shell → 运行 `:3333` 备份并写 U-Boot → 生成 8 MiB Factory → 1GE 网口进 `192.168.0.1` 刷入 Factory 与 FerroOS `.itb`**。

### 步骤 1：备份原厂分区并刷入开放 U-Boot（`rtl9617c-migration-tools`）

1. 在原厂系统开启 Telnet / SSH 后，从 [`lyq1996/rtl9617c-migration-tools` Release](https://github.com/lyq1996/rtl9617c-migration-tools/releases) 下载静态二进制上传到光猫 `/tmp` 并运行：
   ```sh
   chmod +x /tmp/rtl9617c-migration-tools
   /tmp/rtl9617c-migration-tools
   ```
2. 电脑浏览器打开 **`http://<光猫原厂IP>:3333/`**：
   - 页面会自动根据本机 `mtd0` 的 BL2/BL31/BL33 SHA-256 识别机型（显示 `TYFZA1 V1.0.4` 或 `TYFZA1 V1.0.5`）。
   - **必须先下载并妥善保存全部原厂分区备份**（至少保存 `mtd0(boot)`、`mtd1(env)`、`mtd2(env2)`、`mtd3(static_conf)` 与 `mtd4(ubi_device)`，后续制作 Factory 与回退原厂全靠它）。
3. 从 [`lyq1996/rtl9617c-uboot` Release](https://github.com/lyq1996/rtl9617c-uboot/releases) 下载对应批次（`tianyi-tyfza1-v1.0.4` 或 `tianyi-tyfza1-v1.0.5`）的 `*.boot.bin`（U-Boot 镜像），在 `:3333` 页面上传刷入：
   - 工具会**先校验 BL2/BL31 与本机 `mtd0` 逐字节完全一致**，随后先刷备用 FIP Slot 1 再刷主 FIP Slot 0 并回读核验；期间不触碰 `env`/`env2`/`ubi_device`。
   - 看到如下提示即表示 `mtd0` 刷写成功：
     ```text
     Both FIP slots rewritten in /dev/mtd0 (12 eraseblocks, standby first, readback verified); ...
     ```

### 步骤 2：在电脑端组装 8 MiB `factory.bin`（`rtl9617c-factory`）

使用 [`lyq1996/rtl9617c-factory`](https://github.com/lyq1996/rtl9617c-factory) 从步骤 1 备份的 `mtd4-ubi_device.bin` 中提取本机 MAC、PON SN、Wi-Fi 校准、上行 BOSA 校准（`rtkbosa_k.bin`）、下行 FTTR OLT 校准（`rtkoltbosa_k.bin` @ `0x4800`）以及 FPGA 比特流/密钥（仅 FPGA 版）：

```sh
# 1) Pango FPGA 版（TYFZA1 2.5G）
rtl9617c-factory build --model tianyi-tyfza1-2p5g \
  --device mtd4-ubi_device.bin -o tyfza1-factory.bin

# 2) UMM1001M ASIC 版（TYFZA1 2.5G ASIC）
rtl9617c-factory build --model tianyi-tyfza1-2p5g-asic \
  --device mtd4-ubi_device.bin -o tyfza1-asic-factory.bin

# 可选：核对提取到的字段摘要
rtl9617c-factory dump --model tianyi-tyfza1-2p5g --device mtd4-ubi_device.bin
```

> [!NOTE]
> - 无论 FPGA 还是 ASIC 变体，TYFZA1 生成的 `factory` 镜像大小均固定为 **8 MiB**（`0x800000`，匹配 `CONFIG_RTK_FACTORY_SIZE=0x800000`）。ASIC 版不会写入 `0x4C00` FPGA 密钥与 `0x10000` FPGA 比特流（保持 `0xFF`）。
> - `rtl9617c-factory` 仅提取产线身份与光/射频校准数据，**不收录**宽带账号、LOID/PLOAM 密码或默认 Wi-Fi 密码。

### 步骤 3：进入 U-Boot Web 恢复模式并刷入 FerroOS

> [!IMPORTANT]
> **必须插 1GE 网口（LAN2 / LAN3 / LAN4）！**
> `rtl9617c-uboot` 未包含稳定的外置 `RTL8221B` 2.5G PHY 驱动，**插在 2.5G LAN1 口无法访问 U-Boot 恢复页**。

1. 将电脑网线连接到光猫的 **1GE 网口（LAN2/3/4 任一）**。
2. 断电后，用卡针**按住 Reset 键（GPIO 8）不放再上电**，等待前面板指示灯呈**流水灯**循环点亮后松手。
3. 电脑网卡设为自动获取 IP（U-Boot 内置 DHCP 服务器）或手动设置 `192.168.0.2/24`，浏览器打开 **`http://192.168.0.1/`**（标题：**`RTL9617C 恢复模式`**）。
4. 严格按 U-Boot 恢复页内置指引依次操作：
   1. **「分区备份」**：建议先下载一份整片 256 MiB 完整备份留底。
   2. **「环境变量」**：点击 **「恢复默认」**。
   3. **「UBI 管理」**：点击 **「重建 UBI」**（整区擦除 `ubi_device` 并创建空的 8 MiB `factory` static 卷）。
   4. **「身份与校准」**：上传步骤 2 生成的 8 MiB `factory` 镜像。
   5. **「固件升级」**：上传与主板变体完全一致的 FerroOS FIT 镜像：
      - FPGA 版：`*-taurus-generic-tianyi_tyfza1_2p5g-squashfs-sysupgrade.itb`
      - ASIC 版：`*-taurus-generic-tianyi_tyfza1_2p5g_asic-squashfs-sysupgrade.itb`
      - 尺寸红线：`.itb` 必须 **`< 48 MiB`**（`0x05000000..0x08000000` 解压窗口），未压缩内核 `Image` 必须 **`< 16 MiB`**（低于 `0x09000000` NI 报文内存）。
   6. **「启动与重启」**：点击 **「启动系统」**（U-Boot 首次启动会自动创建 `rootfs_data` 动态 UBIFS 卷）。

### 步骤 4：首次进入 FerroOS（零 LuCI）

- 启动完成后，默认管理地址为 **`http://192.168.1.1/`**（由 `ferro-apid` + `ferro-web` 原生提供，不含任何 `luci-app-*`）。
- 核对板型识别与接口：
  ```sh
  cat /proc/device-tree/compatible
  # 期望输出：tianyi,tyfza1-2p5g（或 tianyi,tyfza1-2p5g-asic）
  ```
- **后续日常升级**：必须使用正式 `*-squashfs-sysupgrade.itb` 并先执行 `sysupgrade -T <image.itb>` 预检；`*-initramfs-recovery.itb` 仅用于 U-Boot 内存启动救砖，会被 `zte-ota` 与 `ferro-apid` 主动拦截。

---

## 4. 救砖与回退原厂

### 方式 A：U-Boot Web Failsafe 救砖（最常用）
- 只要 `mtd0` 中的 U-Boot 完好（绝大多数软件/配置变砖均属此类）：网线插 **1GE 口（LAN2/3/4）**，按住 Reset 键上电至**流水灯**（或在固件启动失败时 U-Boot 会自动进入恢复服务），访问 `http://192.168.0.1/` 重刷 FerroOS `.itb` 即可。

### 方式 B：一键刷回原厂系统（来自 U-Boot 恢复页官方流程）
1. 进入 `http://192.168.0.1/` → **「闪存管理」**；
2. 分别写回步骤 1 备份的原厂 `env`、`env2`、`ubi_device` 分区（或使用 **「整片恢复」** 写入本机完整 256 MiB NAND 备份）；
3. 重启即可回到原厂固件。

### 方式 C：极端救砖 — 串口 TTL BL2 XModem 恢复（仅当 `mtd0` FIP 损坏）
串口参数 **`115200 8N1`**，仅当 U-Boot 无法进入时使用：
1. 上电并在串口启动瞬间持续发送 **`?????`** 进入 BL2 恢复菜单；
2. 输入 **`M`**，再输入 **`F`**；
3. 使用终端的 **XModem** 协议上传对应机型的 `<board>.fip.bin`（写入 `fip0` 槽位）；
4. 等待设备自动重启进入 U-Boot Web Failsafe（若设备从 `fip1` 启动，请重新断电上电以切回 `fip0`）；
5. 打开 `http://192.168.0.1/` → **「更新 U-Boot」**，上传完整的 `<board>.boot.bin` 将双 FIP 槽补齐。
