# SPDX-License-Identifier: GPL-2.0-only

# FerroOS publishes its own kernel modules. Only mirror release userspace
# indices; base-files substitutes the build's release (%V) and package ABI (%A).
ifeq ($(CONFIG_PACKAGE_ferro-base-defaults),y)
define FeedSourcesAppendAPK
	( $(foreach feed,base packages luci routing telephony,echo 'https://mirrors.ustc.edu.cn/openwrt/releases/%V/packages/%A/$(feed)/packages.adb';) ) > $(1)
endef
endif

define Package/base-files/postinst
#!/bin/sh

HOST_SED="$(subst ${STAGING_DIR_HOST},$${STAGING_DIR_HOST},$(SED))"

[ -n "$${IPKG_INSTROOT}" ] && [ -f "$${IPKG_INSTROOT}/etc/apk/repositories.d/distfeeds.list" ] && {
	$${HOST_SED} '/\/targets\/zte\/zx279133\//d' \
		"$${IPKG_INSTROOT}/etc/apk/repositories.d/distfeeds.list"
}
true

endef

define Package/base-files/install-target
	if [ -f "$(TOPDIR)/package/firmware/zte/flies/zx279133-npu.bin" ]; then \
		$(INSTALL_DIR) $(1)/etc/firmware/zte/zx279133 $(1)/lib/upgrade/keep.d; \
		$(INSTALL_DATA) $(TOPDIR)/package/firmware/zte/flies/zx279133-npu.bin \
			$(1)/etc/firmware/zte/zx279133/mcode_intel.bin; \
		printf '%s\n' '/etc/firmware/zte/zx279133/mcode_intel.bin' \
			> $(1)/lib/upgrade/keep.d/zte-npu-firmware; \
	fi
	if [ -f "$(TOPDIR)/package/firmware/zte/flies/zx279133l-npu.bin" ]; then \
		$(INSTALL_DIR) $(1)/etc/firmware/zte/zx279133 $(1)/lib/firmware/zte/zx279133; \
		$(INSTALL_DATA) $(TOPDIR)/package/firmware/zte/flies/zx279133l-npu.bin \
			$(1)/etc/firmware/zte/zx279133/mcode_133l.bin; \
		$(INSTALL_DATA) $(TOPDIR)/package/firmware/zte/flies/zx279133l-npu.bin \
			$(1)/lib/firmware/zte/zx279133/mcode_133l.bin; \
	fi
endef
