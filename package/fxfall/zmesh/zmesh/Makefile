# SPDX-License-Identifier: GPL-2.0-only
include $(TOPDIR)/rules.mk

PKG_NAME:=zmesh
PKG_VERSION:=1.1.0
PKG_RELEASE:=27
PKG_LICENSE:=GPL-2.0-only
PKG_FILE_DEPENDS:=$(CURDIR)/files $(CURDIR)/src/profiles

include $(INCLUDE_DIR)/package.mk

define Package/zmesh/Default
  SECTION:=net
  CATEGORY:=Network
  SUBMENU:=Wireless
  URL:=https://github.com/fxfall/zmesh
endef

define Package/zmeshd-ir
  $(call Package/zmesh/Default)
  TITLE:=ZMesh Modular IR Protocol Translator (zte-core pure-Rust meta-package)
  DEPENDS:=+ferro-core
endef

define Package/zmeshd-ir/description
  Pure-Rust ZMesh IR protocol registry compatibility meta-package. All protocol
  translators (WFA EasyMesh R1-R3+, ZTE OEM, ZML2, ZMesh-Ext v1, TP-Link TPDS,
  OpenWrt ubus-HTTP, and ASUS AiMesh) are statically linked inside /usr/sbin/ferro-core
  (ferro-mesh); zero libzmeshd_ir.so or dlopen modules are built or installed.
endef

define Package/zmeshd
  $(call Package/zmesh/Default)
  TITLE:=ZMesh Controller Daemon (zte-core pure-Rust shim)
  DEPENDS:=+ferro-core
endef

define Package/zmeshd/description
  Pure-Rust Wi-Fi Mesh controller daemon (zmeshd), upgrade helper (zmesh-upgrade),
  and local Wi-Fi synchronizer (sync-local-wifi) provided as symlinks to
  /usr/sbin/ferro-core (ferro-mesh / ferro-wifi-ctl). Compiles zero C sources,
  drops all legacy C/ucode runtime dependencies, and stays idle at 0 KB RAM on
  fresh boot when zmesh.global.enabled=0.
endef

define Package/zmeshd/conffiles
/etc/config/zmesh
endef

define Package/zmesh-ctl
  $(call Package/zmesh/Default)
  TITLE:=ZMesh Cross-Platform JSON-RPC CLI (zte-core pure-Rust shim)
  DEPENDS:=+ferro-core
endef

define Package/zmesh-ctl/description
  Pure-Rust ZMesh Unix-socket JSON-RPC CLI (zmesh-ctl) provided as a symlink to
  /usr/sbin/ferro-core (ferro-mesh).
endef

define Build/Prepare
endef

define Build/Compile
endef

define Package/zmeshd-ir/install
	true
endef

define Package/zmeshd/install
	$(INSTALL_DIR) $(1)/usr/sbin \
		$(1)/usr/libexec/zmesh/hooks.d/roam.d \
		$(1)/usr/share/zmesh/profiles \
		$(1)/etc/config \
		$(1)/etc/init.d \
		$(1)/etc/hotplug.d/button \
		$(1)/etc/hotplug.d/ieee80211 \
		$(1)/lib/upgrade/keep.d
	$(LN) ferro-core $(1)/usr/sbin/zmeshd
	$(LN) ferro-core $(1)/usr/sbin/zmesh-upgrade
	$(LN) ../../sbin/ferro-core $(1)/usr/libexec/zmesh/sync-local-wifi
	$(INSTALL_CONF) ./files/zmesh.config $(1)/etc/config/zmesh
	chmod 0600 $(1)/etc/config/zmesh
	$(INSTALL_BIN) ./files/zmeshd.init $(1)/etc/init.d/zmeshd
	$(INSTALL_BIN) ./files/zmesh-backhaul.init $(1)/etc/init.d/zmesh-backhaul
	$(INSTALL_BIN) ./files/50-zmesh-wps $(1)/etc/hotplug.d/button/50-zmesh-wps
	$(INSTALL_BIN) ./files/20-zmesh-local-wifi $(1)/etc/hotplug.d/ieee80211/20-zmesh-local-wifi
	$(INSTALL_BIN) ./files/10-bridge-fdb.sh $(1)/usr/libexec/zmesh/hooks.d/roam.d/10-bridge-fdb.sh
	$(INSTALL_DATA) ./src/profiles/*.json $(1)/usr/share/zmesh/profiles/
	$(INSTALL_DATA) ./files/zmeshd.keep $(1)/lib/upgrade/keep.d/zmeshd
endef

define Package/zmesh-ctl/install
	$(INSTALL_DIR) $(1)/usr/bin
	$(LN) ../sbin/ferro-core $(1)/usr/bin/zmesh-ctl
endef

$(eval $(call BuildPackage,zmeshd-ir))
$(eval $(call BuildPackage,zmeshd))
$(eval $(call BuildPackage,zmesh-ctl))
