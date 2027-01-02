# SPDX-License-Identifier: GPL-2.0-only
include $(TOPDIR)/rules.mk

PKG_NAME:=zmesh-agent
PKG_VERSION:=1.2.0
PKG_RELEASE:=15
PKG_LICENSE:=GPL-2.0-only
PKG_FILE_DEPENDS:=$(CURDIR)/files

include $(INCLUDE_DIR)/package.mk

define Package/zmesh-agent
  SECTION:=net
  CATEGORY:=Network
  SUBMENU:=Wireless
  TITLE:=ZMesh Controlled Router Micro-Agent (zte-core pure-Rust shim)
  URL:=https://github.com/fxfall/zmesh-agent
  DEPENDS:=+ferro-core
endef

define Package/zmesh-agent/description
  Pure-Rust ZMesh controlled-node micro-agent (zmesh-agent) provided as a
  symlink to /usr/sbin/ferro-core (ferro-mesh). Compiles zero C sources, drops
  all legacy C library dependencies, and stays idle at 0 KB RAM on fresh boot
  when role=controller and zmesh.global.enabled=0.
endef

define Build/Prepare
endef

define Build/Compile
endef

define Package/zmesh-agent/install
	$(INSTALL_DIR) $(1)/usr/sbin $(1)/etc/init.d $(1)/lib/upgrade/keep.d
	$(LN) ferro-core $(1)/usr/sbin/zmesh-agent
	$(INSTALL_BIN) ./files/zmesh-agent.init $(1)/etc/init.d/zmesh-agent
	echo /etc/zmesh/backhaul > $(1)/lib/upgrade/keep.d/zmesh-agent
endef

$(eval $(call BuildPackage,zmesh-agent))
