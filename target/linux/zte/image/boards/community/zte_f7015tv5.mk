# SPDX-License-Identifier: GPL-2.0-only
# ZTE ZXHN F7015TV5 (vid=1): ZX279133L, 512 MiB DDR, 256 MiB SPI-NAND,
# 1x 2.5 GbE + 3x 1 GbE, GN28L97 XG-PON/10G-EPON BOSA, wired-only.

define Device/zte_f7015tv5
  $(Device/zte-xgpon-onu-nand-ubi)
  DEVICE_VENDOR := ZTE
  DEVICE_MODEL := ZXHN F7015TV5
  DEVICE_DTS := zx279133l-zte-f7015tv5
  DEVICE_COMPAT_VERSION := 1.0
  DEVICE_COMPAT_MESSAGE := ZX279133L 256 MiB SPI-NAND wired-only F7015TV5
  KERNEL_SIZE := 16384k
  # Pure wired-only FerroOS native stack: strip Wi-Fi, FTTR, USB storage, and BTTL IPsec tools.
  DEVICE_PACKAGES := $(filter-out zte-fttrd zte-wifi7-runtime kmod-usb-core kmod-usb-storage kmod-usb-storage-uas zx-sec-ctl,$(ZTE_ONU_COMMON_PACKAGES)) \
	kmod-i2c-gpio uboot-envtools jq mdio-tools i2c-tools
  SUPPORTED_DEVICES := zte,f7015tv5 zte,zxhn-f7015tv5
endef
TARGET_DEVICES += zte_f7015tv5
