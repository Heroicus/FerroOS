# SPDX-License-Identifier: GPL-2.0-only

include $(TOPDIR)/rules.mk

PKG_NAME:=usteer
PKG_VERSION:=2.0
PKG_RELEASE:=9
PKG_LICENSE:=GPL-2.0-only
PKG_FILE_DEPENDS:=$(CURDIR)/files

include $(INCLUDE_DIR)/package.mk

define Package/usteer
  SECTION:=net
  CATEGORY:=Network
  DEPENDS:=+ferro-core
  TITLE:=FerroOS pure-Rust AP roaming & MLD steering daemon (usteerd shim)
endef

define Package/usteer/description
  Pure-Rust OpenWrt usteer replacement compiled into /usr/sbin/ferro-core
  (ferro-roam applet). Zero C sources, zero libubox/libubus/libnl-tiny
  runtime dependencies, 0 KB RAM on fresh boot when idle or yielded to zmeshd.
endef

define Package/usteer/conffiles
/etc/config/usteer
endef

define Build/Prepare
endef

define Build/Compile
endef

define Package/usteer/install
	$(INSTALL_DIR) $(1)/sbin $(1)/etc/init.d $(1)/etc/config
	printf '%s\n' \
		"config usteer" \
		"	option network 'lan'" \
		"	option syslog '1'" \
		"	option local_mode '0'" \
		"	option ipv6 '0'" \
		"	option debug_level '2'" \
		> $(1)/etc/config/usteer
	chmod 0644 $(1)/etc/config/usteer
	$(INSTALL_BIN) ./files/usteer.init $(1)/etc/init.d/usteer
	$(LN) /usr/sbin/ferro-core $(1)/sbin/usteerd
endef

$(eval $(call BuildPackage,usteer))
