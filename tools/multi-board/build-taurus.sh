#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-2.0-only
#
# FerroOS Multi-Board Overlay & Feed Build Script for Realtek Taurus
# (RTL9617C / RTL9615C / RTL9607DM, aarch64 4x Cortex-A55 + 2x 800 MHz Taroko MIPS PE)
#
# Integrates upstream open-source Realtek Taurus target trees:
#   - crysister/rtl9617c-immortalwrt (Linux 6.18.64, target/linux/taurus)   [default]
#   - OpenONU/OpenONU                (Linux 7.4,     target/linux/rtl9617c)
# with:
#   - crysister/rtl9617c-packages    (rtl9617c-pon-control, rtl9617c-pe-offload,
#                                     kmod-rtl9617c-wfo, openwrt-fttr — ZERO LuCI!)
#   - local FerroOS `ferroos` feed   (zte-core, ferro-web, ferro-ipsec-gw — ZERO LuCI!)
#
# Enforces Realtek Taurus U-Boot RAM window size caps after build:
#   - FIT image (.itb)          < 48 MiB (0x05000000 -> 0x08000000)
#   - Uncompressed kernel Image < 16 MiB (below 0x09000000 NI packet memory)

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
FERROOS_ROOT="$(cd "${SCRIPT_DIR}/../.." && pwd)"
FERROOS_FEED_DIR="${FERROOS_ROOT}/package/ferro"

# U-Boot staging caps verified against lyq1996/rtl9617c-uboot
readonly TAURUS_ITB_MAX_BYTES=$((48 * 1024 * 1024))
readonly TAURUS_IMAGE_MAX_BYTES=$((16 * 1024 * 1024))

UPSTREAM="crysister"
PROFILE="tianyi_tyfza1_2p5g"
WORKDIR="${FERROOS_ROOT}/build-taurus"
DEFCONFIG=""
JOBS="$(getconf _NPROCESSORS_ONLN 2>/dev/null || sysctl -n hw.ncpu 2>/dev/null || echo 4)"
DRY_RUN=0
PREPARE_ONLY=0
WITH_FTTR=0
WITH_WFO=1

usage() {
	cat <<'EOF'
Usage: build-taurus.sh [options]

Options:
  --upstream <crysister|openonu>  Upstream Taurus tree (default: crysister)
                                    crysister -> crysister/rtl9617c-immortalwrt (Linux 6.18, TARGET=taurus)
                                    openonu   -> OpenONU/OpenONU (Linux 7.4, TARGET=rtl9617c)
  --profile <device_profile>      Upstream board profile (default: tianyi_tyfza1_2p5g)
                                  Supported profiles:
                                    tianyi_tyfza1_2p5g, tianyi_tyfza1_2p5g_asic,
                                    tianyi_tyfza1_4ge, tianyi_tyfza1_4ge_asic,
                                    tianyi_tyfca1_2p5g,
                                    youhua_pt1500_h10_2p5g, youhua_pt1500_h01_2p5g,
                                    youhua_pt1570_h10_ct_2p5g, youhua_pt1570_h10_cu_2p5g,
                                    youhua_pt1570_r10_4ge
  --workdir <dir>                 Build workspace directory (default: <repo>/build-taurus)
  --defconfig <path>              Optional FerroOS board defconfig (e.g. configs/ferroos-tyfza1.defconfig)
  --with-fttr                     Include pure-Rust openwrt-fttr OLT package (for TYFZA1)
  --no-wfo                        Disable Wi-Fi WFO (auto-disabled for wired-only PT1500 profiles)
  -j, --jobs <N>                  Parallel make jobs
  --prepare-only                  Clone/update feeds, generate .config, stop before make
  --dry-run                       Print planned actions and generated config without network/build
  -h, --help                      Show this help
EOF
}

while [ "$#" -gt 0 ]; do
	case "$1" in
	--upstream)
		UPSTREAM="${2:?missing value for --upstream}"
		shift 2
		;;
	--profile)
		PROFILE="${2:?missing value for --profile}"
		shift 2
		;;
	--workdir)
		WORKDIR="${2:?missing value for --workdir}"
		shift 2
		;;
	--defconfig)
		DEFCONFIG="${2:?missing value for --defconfig}"
		shift 2
		;;
	--with-fttr)
		WITH_FTTR=1
		shift
		;;
	--no-wfo)
		WITH_WFO=0
		shift
		;;
	-j|--jobs)
		JOBS="${2:?missing value for --jobs}"
		shift 2
		;;
	--prepare-only)
		PREPARE_ONLY=1
		shift
		;;
	--dry-run)
		DRY_RUN=1
		shift
		;;
	-h|--help)
		usage
		exit 0
		;;
	*)
		echo "ERROR: unknown option: $1" >&2
		usage >&2
		exit 2
		;;
	esac
done

case "${UPSTREAM}" in
crysister)
	UPSTREAM_REPO="https://github.com/crysister/rtl9617c-immortalwrt.git"
	TARGET_NAME="taurus"
	;;
openonu)
	UPSTREAM_REPO="https://github.com/OpenONU/OpenONU.git"
	TARGET_NAME="rtl9617c"
	;;
*)
	echo "ERROR: unsupported --upstream '${UPSTREAM}' (expected crysister or openonu)" >&2
	exit 2
	;;
esac

case "${PROFILE}" in
youhua_pt1500_h10_2p5g|youhua_pt1500_h01_2p5g)
	WITH_WFO=0
	HAS_WIFI=0
	;;
tianyi_tyfza1_2p5g|tianyi_tyfza1_2p5g_asic|tianyi_tyfza1_4ge|tianyi_tyfza1_4ge_asic)
	HAS_WIFI=1
	;;
tianyi_tyfca1_2p5g|youhua_pt1570_h10_ct_2p5g|youhua_pt1570_h10_cu_2p5g|youhua_pt1570_r10_4ge)
	HAS_WIFI=1
	;;
*)
	echo "ERROR: unsupported Taurus profile '${PROFILE}'" >&2
	exit 2
	;;
esac

if [ ! -f "${FERROOS_FEED_DIR}/ferro-core/Makefile" ]; then
	echo "ERROR: FerroOS feed directory missing: ${FERROOS_FEED_DIR}" >&2
	exit 1
fi

check_host_prereqs() {
	local missing=()
	for tool in clang ld.lld llvm-objcopy python3 cargo; do
		if ! command -v "${tool}" >/dev/null 2>&1; then
			missing+=("${tool}")
		fi
	done
	if [ "${#missing[@]}" -gt 0 ]; then
		echo "WARN: missing host tools required for source-built Taurus PE firmware / zte-core: ${missing[*]}" >&2
		echo "      Install LLVM/Clang MIPS toolchain (clang, lld, llvm) + rustup target aarch64-unknown-linux-musl." >&2
	fi
	if command -v rustup >/dev/null 2>&1; then
		if ! rustup target list --installed 2>/dev/null | grep -qx 'aarch64-unknown-linux-musl'; then
			echo "WARN: rustup target 'aarch64-unknown-linux-musl' is not installed (run: rustup target add aarch64-unknown-linux-musl)" >&2
		fi
	fi
}

emit_ferroos_taurus_config() {
	cat <<EOF
# Auto-generated FerroOS Realtek Taurus (${TARGET_NAME}/generic) pure-FerroOS config (ZERO LuCI)
CONFIG_TARGET_${TARGET_NAME}=y
CONFIG_TARGET_${TARGET_NAME}_generic=y
CONFIG_TARGET_${TARGET_NAME}_generic_DEVICE_${PROFILE}=y

# Pure FerroOS control plane, workbench, and IPsec gateway (ZERO LuCI)
CONFIG_PACKAGE_ferro-core=y
CONFIG_PACKAGE_ferro-web=y
CONFIG_PACKAGE_ferro-ipsec-gw=y
CONFIG_PACKAGE_uhttpd=y
# CONFIG_PACKAGE_luci is not set
# CONFIG_PACKAGE_luci-base is not set
# CONFIG_PACKAGE_luci-light is not set
# CONFIG_PACKAGE_luci-app-rtl9617c-pon is not set
# CONFIG_PACKAGE_luci-app-rtl9617c-pe is not set
# CONFIG_PACKAGE_luci-app-rtl9617c-qos is not set
# CONFIG_PACKAGE_luci-app-rtl9617c-qos-v2 is not set
# CONFIG_PACKAGE_luci-app-rtl9617c-iptv-v2 is not set
# CONFIG_PACKAGE_luci-app-rtl9617c-multiwan is not set
# CONFIG_PACKAGE_luci-app-fttr is not set

# Core open-source Realtek Taurus PON + PE offload stack
CONFIG_PACKAGE_rtl9617c-pon-control=y
CONFIG_PACKAGE_rtl9617c-pe-offload=y
CONFIG_PACKAGE_fitblk=y
CONFIG_PACKAGE_ubi-utils=y
CONFIG_PACKAGE_nand-utils=y
CONFIG_PACKAGE_kmod-nf-flow=y
CONFIG_PACKAGE_kmod-nft-offload=y
CONFIG_PACKAGE_kmod-crypto-user=y
CONFIG_PACKAGE_kmod-ipsec=y
CONFIG_PACKAGE_kmod-ipsec4=y
CONFIG_PACKAGE_kmod-ipsec6=y
CONFIG_PACKAGE_kmod-nft-xfrm=y
CONFIG_PACKAGE_strongswan=y
CONFIG_PACKAGE_strongswan-charon=y
CONFIG_PACKAGE_strongswan-swanctl=y
CONFIG_PACKAGE_xfrm=y
CONFIG_PACKAGE_ip-full=y
CONFIG_PACKAGE_usign=y
CONFIG_PACKAGE_curl=y
CONFIG_PACKAGE_ca-bundle=y

# Keep uncompressed kernel Image strictly < 16 MiB (U-Boot NI packet-memory boundary 0x09000000)
# CONFIG_KERNEL_DEBUG_INFO is not set
# CONFIG_KERNEL_DEBUG_INFO_BTF is not set
EOF
	if [ "${HAS_WIFI}" -eq 1 ]; then
		cat <<'EOF'
CONFIG_PACKAGE_wpad-openssl=y
CONFIG_PACKAGE_kmod-rtw89-8852ce=y
CONFIG_PACKAGE_kmod-rtw89-8192xbe=y
EOF
		if [ "${WITH_WFO}" -eq 1 ]; then
			echo "CONFIG_PACKAGE_kmod-rtl9617c-wfo=y"
		else
			echo "# CONFIG_PACKAGE_kmod-rtl9617c-wfo is not set"
		fi
	else
		cat <<'EOF'
# Pure wired Taurus profile (PT1500): zero Wi-Fi stack, both PE0+PE1 free for wired offload
# CONFIG_PACKAGE_wpad-mbedtls is not set
# CONFIG_PACKAGE_wpad-openssl is not set
# CONFIG_PACKAGE_kmod-rtw89-8852ce is not set
# CONFIG_PACKAGE_kmod-rtw89-8192xbe is not set
# CONFIG_PACKAGE_kmod-rtl9617c-wfo is not set
EOF
	fi
	if [ "${WITH_FTTR}" -eq 1 ]; then
		echo "CONFIG_PACKAGE_openwrt-fttr=y"
	fi
}

verify_taurus_image_caps() {
	local out_dir="${1}"
	local src_root="${2}"
	local failed=0

	local img_path=""
	for cand in "${src_root}"/build_dir/target-aarch64_*_musl/linux-"${TARGET_NAME}"_generic/Image; do
		if [ -f "${cand}" ]; then
			img_path="${cand}"
			break
		fi
	done
	if [ -n "${img_path}" ]; then
		local img_bytes
		img_bytes="$(wc -c < "${img_path}" | tr -d ' ')"
		echo "[verify] Uncompressed kernel Image ($(basename "$(dirname "${img_path}")")/Image): ${img_bytes} bytes (cap < ${TAURUS_IMAGE_MAX_BYTES})"
		if [ "${img_bytes}" -ge "${TAURUS_IMAGE_MAX_BYTES}" ]; then
			echo "ERROR: uncompressed kernel Image (${img_bytes} B) >= 16 MiB U-Boot boundary!" >&2
			failed=1
		fi
	fi

	local found_itb=0
	for itb in "${out_dir}"/*"${PROFILE}"*sysupgrade.itb; do
		[ -f "${itb}" ] || continue
		found_itb=1
		local itb_bytes
		itb_bytes="$(wc -c < "${itb}" | tr -d ' ')"
		echo "[verify] FIT sysupgrade image $(basename "${itb}"): ${itb_bytes} bytes (cap < ${TAURUS_ITB_MAX_BYTES})"
		if [ "${itb_bytes}" -ge "${TAURUS_ITB_MAX_BYTES}" ]; then
			echo "ERROR: FIT image $(basename "${itb}") (${itb_bytes} B) >= 48 MiB U-Boot RAM window!" >&2
			failed=1
		fi
	done

	if [ "${found_itb}" -eq 0 ]; then
		echo "WARN: no *${PROFILE}*sysupgrade.itb found under ${out_dir}" >&2
	fi
	return "${failed}"
}

echo "=== FerroOS Realtek Taurus Build Plan ==="
echo "  Upstream tree : ${UPSTREAM} (${UPSTREAM_REPO})"
echo "  OpenWrt target: ${TARGET_NAME}/generic"
echo "  Board profile : ${PROFILE} (has_wifi=${HAS_WIFI}, wfo=${WITH_WFO}, fttr=${WITH_FTTR})"
echo "  FerroOS feed  : ${FERROOS_FEED_DIR}"
echo "  Workdir       : ${WORKDIR}"
echo "  U-Boot caps   : .itb < 48 MiB (${TAURUS_ITB_MAX_BYTES} B), Image < 16 MiB (${TAURUS_IMAGE_MAX_BYTES} B)"

if [ "${DRY_RUN}" -eq 1 ]; then
	check_host_prereqs
	echo ""
	echo "--- Planned feeds.conf additions ---"
	echo "src-git rtl9617c https://github.com/crysister/rtl9617c-packages.git"
	echo "src-link ferroos ${FERROOS_FEED_DIR}"
	echo ""
	echo "--- Planned FerroOS .config fragment ---"
	emit_ferroos_taurus_config
	exit 0
fi

check_host_prereqs
mkdir -p "${WORKDIR}"
SRC_DIR="${WORKDIR}/${UPSTREAM}-src"

if [ ! -d "${SRC_DIR}/.git" ]; then
	git clone --depth 1 "${UPSTREAM_REPO}" "${SRC_DIR}"
fi

cd "${SRC_DIR}"
cp -f feeds.conf.default feeds.conf
if ! grep -qE '^src-git[[:space:]]+rtl9617c[[:space:]]' feeds.conf; then
	echo "src-git rtl9617c https://github.com/crysister/rtl9617c-packages.git" >> feeds.conf
fi
grep -vE '^src-link[[:space:]]+ferroos[[:space:]]' feeds.conf > feeds.conf.tmp || true
mv feeds.conf.tmp feeds.conf
echo "src-link ferroos ${FERROOS_FEED_DIR}" >> feeds.conf

./scripts/feeds update -a
./scripts/feeds install -a
./scripts/feeds install -a -p rtl9617c
./scripts/feeds install -p ferroos -f ferro-core ferro-web ferro-ipsec-gw ddns-scripts-alidns usteer

if [ -n "${DEFCONFIG}" ]; then
	if [ ! -f "${DEFCONFIG}" ]; then
		echo "ERROR: --defconfig file not found: ${DEFCONFIG}" >&2
		exit 1
	fi
	cp -f "${DEFCONFIG}" .config
else
	emit_ferroos_taurus_config > .config
fi

make defconfig

# Guard: verify ZERO LuCI packages leaked into .config
if grep -qE '^CONFIG_PACKAGE_luci(-|=)' .config; then
	echo "ERROR: LuCI package detected in .config; FerroOS Taurus images must remain zero-LuCI!" >&2
	grep -E '^CONFIG_PACKAGE_luci(-|=)' .config >&2
	exit 1
fi

if [ "${PREPARE_ONLY}" -eq 1 ]; then
	echo "Prepare complete (--prepare-only): ${SRC_DIR}/.config ready."
	exit 0
fi

ZWRT_BUILD_ID="${ZWRT_BUILD_ID:-$(git -C "${FERROOS_ROOT}" rev-parse --verify HEAD 2>/dev/null || printf '%040d' 0)}"
make -j"${JOBS}" ZWRT_BUILD_ID="${ZWRT_BUILD_ID}" FERRO_RS_DIR="${FERROOS_FEED_DIR}/ferro-rs"
verify_taurus_image_caps \
	"${SRC_DIR}/bin/targets/${TARGET_NAME}/generic" \
	"${SRC_DIR}"
