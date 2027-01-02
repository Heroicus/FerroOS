# SPDX-License-Identifier: GPL-2.0-only
# Pure FerroOS board profile definitions for Tianyi TYFZA1 2.5G (FPGA & UMM1001M ASIC).
# Grounded in upstream crysister/rtl9617c-immortalwrt (target/linux/taurus/image/Makefile)
# and OpenONU/OpenONU (target/linux/rtl9617c/image/Makefile), stripped of all LuCI packages.
#
# Physical laser capability: 10G-EPON (asym) / XG-PON ONLY — NO GPON!
# U-Boot memory-window caps: .itb < 48 MiB (0x05000000..0x08000000),
#                            uncompressed kernel Image < 16 MiB (below 0x09000000 NI RAM).

FERROOS_TAURUS_COMMON_PACKAGES := \
	fitblk ubi-utils nand-utils uboot-envtools omcproxy \
	rtl9617c-pon-control rtl9617c-pe-offload kmod-rtl9617c-pe \
	ferro-core ferro-web ferro-ipsec-gw

FERROOS_TAURUS_WIFI6_PACKAGES := \
	wpad-mbedtls kmod-rtw89-8852ce kmod-rtw89-8192xbe \
	kmod-rtl9617c-wfo rtl9617c-wfo-firmware

FERROOS_TAURUS_FXS_PACKAGES := \
	audio-support kmod-rtl9617c-fxs rtl9617c-fxs-tools

FERROOS_TYFZA1_FTTR_COMMON_PACKAGES := \
	openwrt-fttr kmod-tyfza1-cane-fpga

# Cane/Pango FPGA boards extract top.bin from factory SquashFS via sqfscat.
FERROOS_TYFZA1_FPGA_PACKAGES := \
	squashfs-tools-unsquashfs

define Device/tianyi_tyfza1_2p5g
  DEVICE_VENDOR := Tianyi
  DEVICE_MODEL := TYFZA1
  DEVICE_VARIANT := 2.5G (FPGA)
  SUPPORTED_DEVICES := tianyi,tyfza1-2p5g chinatelecom,tyfza1-2p5g tianyi,tyfza1
  DEVICE_DTS := rtl9617c-tianyi-tyfza1-2p5g
  DEVICE_COMPAT_VERSION := 1.0
  KERNEL_LOADADDR := 0x08000000
  KERNEL_ENTRY := 0x08000000
  KERNEL_INITRAMFS_SUFFIX := -recovery.itb
  IMAGES := sysupgrade.itb
  DEVICE_PACKAGES := \
	$(FERROOS_TAURUS_COMMON_PACKAGES) \
	$(FERROOS_TAURUS_WIFI6_PACKAGES) \
	$(FERROOS_TAURUS_FXS_PACKAGES) \
	$(FERROOS_TYFZA1_FTTR_COMMON_PACKAGES) \
	$(FERROOS_TYFZA1_FPGA_PACKAGES)
endef

define Device/tianyi_tyfza1_2p5g_asic
  DEVICE_VENDOR := Tianyi
  DEVICE_MODEL := TYFZA1
  DEVICE_VARIANT := 2.5G ASIC (UMM1001M)
  SUPPORTED_DEVICES := tianyi,tyfza1-2p5g-asic chinatelecom,tyfza1-2p5g-asic
  DEVICE_DTS := rtl9617c-tianyi-tyfza1-2p5g-asic
  DEVICE_COMPAT_VERSION := 1.0
  KERNEL_LOADADDR := 0x08000000
  KERNEL_ENTRY := 0x08000000
  KERNEL_INITRAMFS_SUFFIX := -recovery.itb
  IMAGES := sysupgrade.itb
  DEVICE_PACKAGES := \
	$(FERROOS_TAURUS_COMMON_PACKAGES) \
	$(FERROOS_TAURUS_WIFI6_PACKAGES) \
	$(FERROOS_TAURUS_FXS_PACKAGES) \
	$(FERROOS_TYFZA1_FTTR_COMMON_PACKAGES)
endef
