# SPDX-License-Identifier: GPL-2.0-only
# ZTE ZXHN F7015TV3 (vid=1): ZX279133, 512 MiB DDR, 256 MiB SPI-NAND,
# RTL8221B 2.5 GbE + 3x 1 GbE, GN28L97 XG-PON BOSA, wired-only (no Wi-Fi,
# no FTTR, no external USB ports; POTS unsupported).
# Preserve the full 4 MiB factory parameter tags partition. The 16 MiB
# kernel at 0x00900000 and 230 MiB UBI at 0x01900000 replace stock data;
# the last 1 MiB is excluded. Factory backups are needed for recovery.

F7015TV3_IPSEC_PACKAGES := \
	strongswan \
	strongswan-charon \
	strongswan-swanctl \
	strongswan-mod-aes \
	strongswan-mod-attr \
	strongswan-mod-curve25519 \
	strongswan-mod-gcm \
	strongswan-mod-gmp \
	strongswan-mod-hmac \
	strongswan-mod-kdf \
	strongswan-mod-kernel-netlink \
	strongswan-mod-pem \
	strongswan-mod-pubkey \
	strongswan-mod-random \
	strongswan-mod-sha1 \
	strongswan-mod-sha2 \
	strongswan-mod-socket-default \
	strongswan-mod-vici \
	strongswan-mod-x509 \
	ferro-ipsec-gw

define Device/zte_f7015tv3
  $(Device/zte-xgpon-onu-nand-ubi)
  DEVICE_VENDOR := ZTE
  DEVICE_MODEL := ZXHN F7015TV3
  DEVICE_DTS := zx279133-zte-f7015tv3
  DEVICE_COMPAT_VERSION := 1.0
  DEVICE_COMPAT_MESSAGE := 256 MiB SPI-NAND wired-only single-UBI layout (16 MiB kernel @ 0x00900000 + 230 MiB ubi @ 0x01900000)
  KERNEL_SIZE := 16384k
  # Pure wired-only FerroOS native stack: strip Wi-Fi, FTTR, and USB storage packages.
  DEVICE_PACKAGES := $(filter-out zte-fttrd zte-wifi7-runtime kmod-usb-core kmod-usb-storage kmod-usb-storage-uas,$(ZTE_ONU_COMMON_PACKAGES)) \
	kmod-i2c-gpio uboot-envtools jq $(F7015TV3_IPSEC_PACKAGES)
  SUPPORTED_DEVICES := zte,f7015tv3 zte,zxhn-f7015tv3
endef
TARGET_DEVICES += zte_f7015tv3
