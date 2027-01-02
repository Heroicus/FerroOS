# SPDX-License-Identifier: GPL-2.0-only
include $(TOPDIR)/rules.mk

PKG_NAME:=zte-fttrd
PKG_VERSION:=1.0.0
PKG_RELEASE:=27
PKG_FILE_DEPENDS:=$(CURDIR)/files
PKG_LICENSE:=GPL-2.0-only

include $(INCLUDE_DIR)/package.mk

define Package/zte-fttrd
  SECTION:=net
  CATEGORY:=Network
  SUBMENU:=PON & Optical
  TITLE:=ZTE ZX279201 + UX3326/UX3326S Pure-Rust FTTR Downlink OLT Daemon
  DEPENDS:=@TARGET_zte +kmod-zte-zx279201 +kmod-i2c-gpio +ferro-core
endef

define Package/zte-fttrd/conffiles
/etc/config/zte_fttr
endef

define Build/Prepare
endef

define Build/Compile
endef

define Package/zte-fttrd/install
	$(INSTALL_DIR) $(1)/usr/sbin $(1)/etc/config $(1)/etc/init.d $(1)/etc/zte
	$(LN) ferro-core $(1)/usr/sbin/zte-fttrd
	$(INSTALL_DATA) ./files/UX3326.ini $(1)/etc/zte/UX3326.ini
	$(INSTALL_CONF) ./files/zte_fttr.config $(1)/etc/config/zte_fttr
	$(INSTALL_BIN) ./files/zte-fttrd.init $(1)/etc/init.d/zte-fttrd
endef

$(eval $(call BuildPackage,zte-fttrd))
