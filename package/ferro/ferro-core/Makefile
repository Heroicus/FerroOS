# SPDX-License-Identifier: GPL-2.0-only
include $(TOPDIR)/rules.mk

PKG_NAME:=ferro-core
PKG_VERSION:=7.1.1
PKG_RELEASE:=1
PKG_LICENSE:=GPL-2.0-only

FERRO_RS_DIR ?= $(if $(ZTE_RS_DIR),$(ZTE_RS_DIR),$(if $(wildcard $(CURDIR)/../ferro-rs/Cargo.toml),$(CURDIR)/../ferro-rs,$(TOPDIR)/package/ferro/ferro-rs))

PKG_FILE_DEPENDS := \
	$(FERRO_RS_DIR) \
	$(CURDIR)/files

include $(INCLUDE_DIR)/package.mk

define Package/ferro-core
  SECTION:=utils
  CATEGORY:=Utilities
  TITLE:=FerroOS unified pure-Rust multi-call control plane binary
  PROVIDES:=zte-core
  DEPENDS:=@(aarch64||x86_64||arm||riscv64) +TARGET_zte_zx279133:kmod-zte-npu +TARGET_zte_zx279133:kmod-zte-fnoffload +libgcc +usign +curl +ca-bundle
endef

define Package/ferro-core/description
  FerroOS 7.1.1 unified pure-Rust control plane, signed OTA engine, and
  ferro-apid deterministic HTTP-over-UDS daemon for OpenWrt (zero LuCI,
  zero AI/MCP). Compiles purely vendor-neutral on non-ZTE targets and enables
  the optional platform-zte silicon feature only on ZTE SoC targets.
endef

define Package/ferro-core/conffiles
/etc/config/zte_ota
/etc/config/ferroos
/etc/config/ferro_gate
/etc/ferro-gate/
/etc/config/socat
/etc/config/npu_proxy
/etc/npu-proxy/
endef

define Package/ferro-core/postinst
#!/bin/sh
[ -n "$${IPKG_INSTROOT}" ] || { [ -x /etc/init.d/rpcd ] && /etc/init.d/rpcd reload >/dev/null 2>&1; } || true
endef

define Build/Prepare
	rm -rf $(PKG_BUILD_DIR)/ferro-rs
	mkdir -p $(PKG_BUILD_DIR)/ferro-rs
	$(CP) $(FERRO_RS_DIR)/Cargo.toml $(PKG_BUILD_DIR)/ferro-rs/
	$(CP) $(FERRO_RS_DIR)/Cargo.lock $(PKG_BUILD_DIR)/ferro-rs/
	$(CP) $(FERRO_RS_DIR)/crates $(PKG_BUILD_DIR)/ferro-rs/
endef

define Build/Configure
endef

ifneq ($(filter x86_64,$(ARCH))$(filter y,$(CONFIG_x86_64))$(filter y,$(CONFIG_TARGET_x86_64)),)
  RUST_TARGET_TRIPLE := x86_64-unknown-linux-musl
  RUST_LINKER_VAR := CARGO_TARGET_X86_64_UNKNOWN_LINUX_MUSL_LINKER
else ifneq ($(filter riscv64,$(ARCH))$(filter y,$(CONFIG_riscv64)),)
  RUST_TARGET_TRIPLE := riscv64gc-unknown-linux-musl
  RUST_LINKER_VAR := CARGO_TARGET_RISCV64GC_UNKNOWN_LINUX_MUSL_LINKER
else ifneq ($(filter arm,$(ARCH))$(filter y,$(CONFIG_arm)),)
  ifeq ($(CONFIG_SOFT_FLOAT),y)
    ifeq ($(CONFIG_arm_v7),y)
      RUST_TARGET_TRIPLE := armv7-unknown-linux-musleabi
      RUST_LINKER_VAR := CARGO_TARGET_ARMV7_UNKNOWN_LINUX_MUSLEABI_LINKER
    else
      RUST_TARGET_TRIPLE := arm-unknown-linux-musleabi
      RUST_LINKER_VAR := CARGO_TARGET_ARM_UNKNOWN_LINUX_MUSLEABI_LINKER
    endif
  else
    ifeq ($(CONFIG_arm_v7),y)
      RUST_TARGET_TRIPLE := armv7-unknown-linux-musleabihf
      RUST_LINKER_VAR := CARGO_TARGET_ARMV7_UNKNOWN_LINUX_MUSLEABIHF_LINKER
    else
      RUST_TARGET_TRIPLE := arm-unknown-linux-musleabihf
      RUST_LINKER_VAR := CARGO_TARGET_ARM_UNKNOWN_LINUX_MUSLEABIHF_LINKER
    endif
  endif
else
  RUST_TARGET_TRIPLE := aarch64-unknown-linux-musl
  RUST_LINKER_VAR := CARGO_TARGET_AARCH64_UNKNOWN_LINUX_MUSL_LINKER
endif

RUST_BASE_FLAGS := -C target-feature=-crt-static -C force-unwind-tables=no -C link-arg=-Wl,--gc-sections -C link-arg=-Wl,--as-needed -C link-arg=-Wl,--no-eh-frame-hdr
ifeq ($(CONFIG_TARGET_zte_zx279133),y)
  # ZX279133 Cortex-A53 has NO ARMv8 Crypto Extensions (aes/pmull/sha1/sha2);
  # disable crypto, aes, and sha2 explicitly alongside cortex-a53 so LLVM
  # never emits SIGILL CE instructions while keeping Cortex-A53 scheduling + CRC32.
  RUST_TARGET_FLAGS := -C target-cpu=cortex-a53 -C target-feature=-crypto -C target-feature=-aes,-sha2 $(RUST_BASE_FLAGS)
else
  RUST_TARGET_FLAGS := $(RUST_BASE_FLAGS)
endif

ifneq ($(filter y,$(CONFIG_TARGET_zte) $(CONFIG_TARGET_zte_zx279133) $(CONFIG_TARGET_zte_zx279132)),)
  FERRO_CORE_FEATURES := production,ferro-api,platform-zte
  FERRO_APPLET_AWK_EXPR := ($$1=="production" || $$1=="ferro-api" || $$1=="platform-zte")
else
  FERRO_CORE_FEATURES := production,ferro-api
  FERRO_APPLET_AWK_EXPR := ($$1=="production" || $$1=="ferro-api")
endif

define Build/Compile
	env \
		PATH="$(HOME)/.cargo/bin:$(PATH)" \
		STAGING_DIR="$(STAGING_DIR)" \
		CARGO_TARGET_DIR="$(PKG_BUILD_DIR)/target" \
		$(RUST_LINKER_VAR)="$(TARGET_CC)" \
		RUSTFLAGS="$(RUST_TARGET_FLAGS)" \
		cargo build --release --offline --locked -p ferro-core-bin --no-default-features --features $(FERRO_CORE_FEATURES) \
			--manifest-path $(PKG_BUILD_DIR)/ferro-rs/Cargo.toml \
			--bin ferro-core \
			--target $(RUST_TARGET_TRIPLE)
	$(TARGET_CROSS)objcopy -R .eh_frame -R .eh_frame_hdr -R .gcc_except_table $(PKG_BUILD_DIR)/target/$(RUST_TARGET_TRIPLE)/release/ferro-core
endef

ZWRT_BUILD_ID ?= $(shell git -C "$(CURDIR)" rev-parse --verify HEAD 2>/dev/null || git -C "$(TOPDIR)" rev-parse --verify HEAD 2>/dev/null)
APPLET_TABLE := $(FERRO_RS_DIR)/crates/ferro-core-bin/applets.list
core_links = $(shell awk '$(FERRO_APPLET_AWK_EXPR) && $$4=="$(1)" {print $$2}' $(APPLET_TABLE))

define Package/ferro-core/install
	$(INSTALL_DIR) $(1)/sbin $(1)/usr/sbin $(1)/usr/libexec \
		$(1)/etc/config $(1)/lib/upgrade/keep.d \
		$(1)/etc/hotplug.d/dhcp $(1)/etc/hotplug.d/iface $(1)/etc/hotplug.d/net $(1)/etc/hotplug.d/ntp $(1)/etc/hotplug.d/usb $(1)/etc/uci-defaults
	$(INSTALL_BIN) $(PKG_BUILD_DIR)/target/$(RUST_TARGET_TRIPLE)/release/ferro-core $(1)/usr/sbin/ferro-core
	$(LN) ferro-core $(1)/usr/sbin/zte-core
	$(LN) /usr/sbin/ferro-core $(1)/sbin/zwrt-core
	$(foreach app,$(call core_links,sbin),$(LN) ferro-core $(1)/usr/sbin/$(app);)
	$(foreach app,$(call core_links,libexec),$(LN) ../sbin/ferro-core $(1)/usr/libexec/$(app);)
	[ -L $(1)/usr/sbin/zte-ota ] || $(LN) ferro-core $(1)/usr/sbin/zte-ota
	$(INSTALL_DIR) $(1)/etc/init.d $(1)/usr/share/zte-ota/keys $(1)/usr/share/ferro-ota/keys
	python3 -c 'import re, sys; sys.exit(0 if re.fullmatch(r"[0-9a-f]{40}", sys.argv[1]) else 1)' "$(ZWRT_BUILD_ID)"
	printf '%s\n' "$(ZWRT_BUILD_ID)" > $(1)/etc/zwrt_build
	$(INSTALL_BIN) ./files/etc/init.d/zte-ota-confirm $(1)/etc/init.d/zte-ota-confirm
	$(INSTALL_BIN) ./files/etc/init.d/ferro-apid $(1)/etc/init.d/ferro-apid
	$(INSTALL_BIN) ./files/etc/init.d/ferro-led $(1)/etc/init.d/ferro-led
	$(INSTALL_BIN) ./files/etc/init.d/ferro-wifi-gate $(1)/etc/init.d/ferro-wifi-gate
	$(INSTALL_BIN) ./files/etc/init.d/ferro-npu-proxy $(1)/etc/init.d/ferro-npu-proxy
	$(INSTALL_BIN) ./files/etc/init.d/ferro-gate $(1)/etc/init.d/ferro-gate
	$(INSTALL_BIN) ./files/etc/init.d/socat-fwd $(1)/etc/init.d/socat-fwd
	if [ -f ./files/usr/share/zte-ota/keys/release-current.pub ]; then \
		$(INSTALL_DATA) ./files/usr/share/zte-ota/keys/release-current.pub $(1)/usr/share/zte-ota/keys/; \
		$(INSTALL_DATA) ./files/usr/share/zte-ota/keys/release-current.pub $(1)/usr/share/ferro-ota/keys/; \
	fi
	$(INSTALL_CONF) ./files/etc/config/zte_ota $(1)/etc/config/zte_ota
	$(INSTALL_CONF) ./files/etc/config/ferroos $(1)/etc/config/ferroos
	$(INSTALL_CONF) ./files/etc/config/ferro_gate $(1)/etc/config/ferro_gate
	$(INSTALL_CONF) ./files/etc/config/socat $(1)/etc/config/socat
	$(INSTALL_DATA) ./files/etc/hotplug.d/iface/96-ferro-gate $(1)/etc/hotplug.d/iface/96-ferro-gate
	$(INSTALL_DATA) ./files/etc/hotplug.d/iface/97-ferro-wifi-gate $(1)/etc/hotplug.d/iface/97-ferro-wifi-gate
	$(INSTALL_DATA) ./files/etc/hotplug.d/iface/98-ferro-pkg-restore $(1)/etc/hotplug.d/iface/98-ferro-pkg-restore
	$(INSTALL_DATA) ./files/etc/hotplug.d/iface/98-npu-proxy $(1)/etc/hotplug.d/iface/98-npu-proxy
	$(INSTALL_DATA) ./files/etc/hotplug.d/iface/99-ferro-led $(1)/etc/hotplug.d/iface/99-ferro-led
	$(INSTALL_DATA) ./files/etc/hotplug.d/iface/99-zte-ota-check $(1)/etc/hotplug.d/iface/99-zte-ota-check
	$(INSTALL_DATA) ./files/etc/hotplug.d/net/21-ferro-led $(1)/etc/hotplug.d/net/21-ferro-led
	$(INSTALL_DATA) ./files/etc/hotplug.d/net/95-ferro-iface-limits $(1)/etc/hotplug.d/net/95-ferro-iface-limits
	$(INSTALL_DATA) ./files/etc/hotplug.d/ntp/98-ferro-pkg-restore $(1)/etc/hotplug.d/ntp/98-ferro-pkg-restore
	$(INSTALL_DATA) ./files/etc/hotplug.d/usb/99-ferro-led $(1)/etc/hotplug.d/usb/99-ferro-led
	$(INSTALL_BIN) ./files/etc/hotplug.d/dhcp/25-ferro-dhcp-fp $(1)/etc/hotplug.d/dhcp/25-ferro-dhcp-fp
	$(INSTALL_BIN) ./files/etc/uci-defaults/13-ferro-migrate-early $(1)/etc/uci-defaults/13-ferro-migrate-early
	$(INSTALL_BIN) ./files/etc/uci-defaults/95-ferro-migrate $(1)/etc/uci-defaults/95-ferro-migrate
	$(INSTALL_DATA) ./files/lib/upgrade/keep.d/ferro-core $(1)/lib/upgrade/keep.d/ferro-core
endef

$(eval $(call BuildPackage,ferro-core))
