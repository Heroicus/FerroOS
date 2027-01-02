# SPDX-License-Identifier: GPL-2.0-only
include $(TOPDIR)/rules.mk

PKG_NAME:=zte-meshd
PKG_VERSION:=3.0.0
PKG_RELEASE:=20
PKG_LICENSE:=GPL-2.0-only

include $(INCLUDE_DIR)/package.mk

define Package/zte-meshd
  SECTION:=net
  CATEGORY:=Network
  SUBMENU:=Wireless
  TITLE:=ZWRT Wi-Fi Mesh & EasyMesh Compat Meta-Package (superseded by ferro-mesh in zte-core)
  DEPENDS:=+ferro-core
endef

define Package/zte-meshd/description
  Deprecated compatibility meta-package superseded by pure-Rust ferro-mesh in
  zte-core (zmeshd / zmesh-agent / zmesh-ctl / zmesh-upgrade).
endef

define Build/Prepare
endef

define Build/Compile
endef

define Package/zte-meshd/install
	true
endef

$(eval $(call BuildPackage,zte-meshd))
