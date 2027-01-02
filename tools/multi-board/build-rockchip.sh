#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-2.0-only
# ==============================================================================
# Build Pure FerroOS 6.5.0 for FriendlyElec Rockchip ARM64 Soft-Routers on top of
# stock upstream OpenWrt v25.12.6 (`rockchip/armv8`, Linux 6.12) via a clean
# additive local `ferroos` feed (zero edits to OpenWrt core, mt76, or hostapd).
#
# Supported boards:
#   - nanopi-r6s : RK3588S 8-core, 8GB RAM, Dual 2.5G + 1G (`friendlyarm_nanopi-r6s`)
#   - nanopi-r6c : RK3588S 8-core, 4/8GB RAM, 2.5G + 1G + M.2 NVMe (`friendlyarm_nanopi-r6c`)
#   - nanopi-r5s : RK3568  4-core, 2/4GB RAM, Dual 2.5G + 1G + M.2 NVMe (`friendlyarm_nanopi-r5s`)
#
# Usage:
#   ./tools/multi-board/build-rockchip.sh [--board nanopi-r6s|nanopi-r6c|nanopi-r5s] \
#       [--openwrt-dir DIR] [-j N] [--dry-run|--prepare-only]
#
# Environment variables:
#   BOARD        Target board slug (default: nanopi-r6s)
#   OPENWRT_DIR  Upstream OpenWrt v25.12.6 tree (default: ./build/openwrt-25.12.6)
#   OPENWRT_TAG  Git tag to clone if OPENWRT_DIR does not exist (default: v25.12.6)
#   FERRO_FEED   Local feed staging dir (default: <OPENWRT_DIR>/feeds-local/ferroos)
#   JOBS         Parallel build jobs (default: nproc / sysctl hw.ncpu)
# ==============================================================================
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
FERRO_ROOT="$(cd "${SCRIPT_DIR}/../.." && pwd)"

BOARD="${BOARD:-nanopi-r6s}"
OPENWRT_TAG="${OPENWRT_TAG:-v25.12.6}"
OPENWRT_DIR="${OPENWRT_DIR:-${FERRO_ROOT}/build/openwrt-${OPENWRT_TAG#v}}"
JOBS="${JOBS:-$(nproc 2>/dev/null || sysctl -n hw.ncpu 2>/dev/null || echo 4)}"

DRY_RUN=0
PREPARE_ONLY=0

usage() {
    sed -n '3,22p' "$0"
}

die() {
    echo "error: $*" >&2
    exit 1
}

while [ "$#" -gt 0 ]; do
    case "$1" in
        --board|-b)
            [ "$#" -ge 2 ] || die "--board requires a value"
            BOARD="$2"
            shift 2
            ;;
        --openwrt-dir)
            [ "$#" -ge 2 ] || die "--openwrt-dir requires a path"
            OPENWRT_DIR="$2"
            shift 2
            ;;
        -j|--jobs)
            [ "$#" -ge 2 ] || die "--jobs requires an integer"
            JOBS="$2"
            shift 2
            ;;
        --dry-run)
            DRY_RUN=1
            shift
            ;;
        --prepare-only)
            PREPARE_ONLY=1
            shift
            ;;
        -h|--help)
            usage
            exit 0
            ;;
        *)
            die "unknown option '$1' (run with --help)"
            ;;
    esac
done

case "${BOARD}" in
    nanopi-r6s)
        DEVICE_PROFILE="friendlyarm_nanopi-r6s"
        DEFCONFIG="${FERRO_ROOT}/configs/ferroos-nanopi-r6s.defconfig"
        SOC_DESC="RK3588S 8-core ARM64 (Dual 2.5G + 1G)"
        SWITCH_TO_R6C=0
        ;;
    nanopi-r6c)
        DEVICE_PROFILE="friendlyarm_nanopi-r6c"
        DEFCONFIG="${FERRO_ROOT}/configs/ferroos-nanopi-r6s.defconfig"
        SOC_DESC="RK3588S 8-core ARM64 (2.5G + 1G + M.2 NVMe)"
        SWITCH_TO_R6C=1
        ;;
    nanopi-r5s)
        DEVICE_PROFILE="friendlyarm_nanopi-r5s"
        DEFCONFIG="${FERRO_ROOT}/configs/ferroos-nanopi-r5s.defconfig"
        SOC_DESC="RK3568 4-core ARM64 (Dual 2.5G + 1G + M.2 NVMe)"
        SWITCH_TO_R6C=0
        ;;
    *)
        die "unsupported board '${BOARD}' (expected: nanopi-r6s, nanopi-r6c, nanopi-r5s)"
        ;;
esac

[ -f "${DEFCONFIG}" ] || die "missing defconfig: ${DEFCONFIG}"

# Additive local feed packages (zero modification to OpenWrt core, mt76, hostapd, or target/linux/zte)
FERRO_PKGS=(
    "package/ferro/ferro-core"
    "package/ferro/ferro-rs"
    "package/ferro/ferro-web"
    "package/ferro/ferro-ipsec-gw"
    "package/ferro/ddns-scripts-alidns"
    "package/ferro/usteer"
)

for rel in "${FERRO_PKGS[@]}"; do
    [ -d "${FERRO_ROOT}/${rel}" ] || die "missing FerroOS source path: ${FERRO_ROOT}/${rel}"
done

ZWRT_BUILD_ID="$(git -C "${FERRO_ROOT}" rev-parse --verify HEAD 2>/dev/null || true)"
if ! [[ "${ZWRT_BUILD_ID}" =~ ^[0-9a-f]{40}$ ]]; then
    die "could not determine 40-char git commit SHA from ${FERRO_ROOT}"
fi

# Validate defconfig invariants before touching OpenWrt
grep -qx 'CONFIG_TARGET_rockchip=y' "${DEFCONFIG}" || die "defconfig missing CONFIG_TARGET_rockchip=y"
grep -qx 'CONFIG_TARGET_rockchip_armv8=y' "${DEFCONFIG}" || die "defconfig missing CONFIG_TARGET_rockchip_armv8=y"
grep -qx 'CONFIG_TARGET_ROOTFS_SQUASHFS=y' "${DEFCONFIG}" || die "defconfig missing CONFIG_TARGET_ROOTFS_SQUASHFS=y"
grep -qx 'CONFIG_TARGET_IMAGES_GZIP=y' "${DEFCONFIG}" || die "defconfig missing CONFIG_TARGET_IMAGES_GZIP=y"
grep -qx 'CONFIG_PACKAGE_kmod-r8169=y' "${DEFCONFIG}" || die "defconfig missing kmod-r8169 (RTL8125 2.5G NIC)"
grep -qx 'CONFIG_PACKAGE_kmod-nft-offload=y' "${DEFCONFIG}" || die "defconfig missing kmod-nft-offload"
grep -qx 'CONFIG_PACKAGE_ferro-core=y' "${DEFCONFIG}" || die "defconfig missing zte-core"
grep -qx 'CONFIG_PACKAGE_ferro-web=y' "${DEFCONFIG}" || die "defconfig missing ferro-web"
grep -qx 'CONFIG_PACKAGE_ferro-ipsec-gw=y' "${DEFCONFIG}" || die "defconfig missing ferro-ipsec-gw"
if grep -Eq '^CONFIG_PACKAGE_luci(-|=)' "${DEFCONFIG}"; then
    die "defconfig must contain ZERO LuCI packages"
fi
if grep -Eq '^CONFIG_PACKAGE_zte-(pon|fttrd|miniolt)' "${DEFCONFIG}"; then
    die "defconfig must contain ZERO ZTE-only ONT/PON/FTTR packages"
fi

echo "==> FerroOS Rockchip ARM64 Build Recipe"
echo "    Board        : ${BOARD} (${DEVICE_PROFILE})"
echo "    Hardware     : ${SOC_DESC}"
echo "    FerroOS repo : ${FERRO_ROOT} (${ZWRT_BUILD_ID:0:12})"
echo "    OpenWrt base : ${OPENWRT_DIR} (${OPENWRT_TAG})"
echo "    Defconfig    : ${DEFCONFIG}"
echo "    Parallelism  : -j${JOBS}"

if [ "${DRY_RUN}" -eq 1 ]; then
    echo ""
    echo "[dry-run] Validated FerroOS sources, defconfig invariants (rockchip/armv8, SquashFS gzip, kmod-r8169, zero LuCI, zero ZTE-only ONT packages), and build ID."
    echo "[dry-run] Would execute:"
    echo "  1. Ensure OpenWrt ${OPENWRT_TAG} checkout at ${OPENWRT_DIR}"
    echo "  2. Stage additive local feed: ${FERRO_FEED:-${OPENWRT_DIR}/feeds-local/ferroos}"
    echo "     Packages: ${FERRO_PKGS[*]}"
    echo "  3. Register 'src-link ferroos <feed>' in ${OPENWRT_DIR}/feeds.conf"
    echo "  4. ./scripts/feeds update -a && ./scripts/feeds install -a && ./scripts/feeds install -p ferroos -f ferro-core ferro-web ferro-ipsec-gw ddns-scripts-alidns usteer"
    echo "  5. Apply ${DEFCONFIG} for ${DEVICE_PROFILE} (with /etc/zwrt_version + /etc/zwrt_build overlay) and run 'make defconfig'"
    echo "  6. Build FerroOS SD/eMMC SquashFS image: make -j${JOBS} ZWRT_BUILD_ID=${ZWRT_BUILD_ID} V=s"
    exit 0
fi

# 1. Clone or verify upstream OpenWrt 25.12.6
if [ ! -d "${OPENWRT_DIR}/.git" ]; then
    mkdir -p "$(dirname "${OPENWRT_DIR}")"
    echo "==> Cloning upstream OpenWrt ${OPENWRT_TAG}..."
    git clone --branch "${OPENWRT_TAG}" --depth 1 https://github.com/openwrt/openwrt.git "${OPENWRT_DIR}"
fi
[ -f "${OPENWRT_DIR}/target/linux/rockchip/image/armv8.mk" ] \
    || die "OpenWrt rockchip/armv8 target not found under ${OPENWRT_DIR}"

# 2. Verify required Rust cross-compilation target for zte-core (`aarch64-unknown-linux-musl`)
if ! rustup target list --installed 2>/dev/null | grep -qx 'aarch64-unknown-linux-musl'; then
    echo "==> Note: install Rust musl target before compiling zte-core:"
    echo "    rustup target add aarch64-unknown-linux-musl"
fi

# 3. Stage additive local `ferroos` feed
FERRO_FEED="${FERRO_FEED:-${OPENWRT_DIR}/feeds-local/ferroos}"
rm -rf "${FERRO_FEED}"
mkdir -p "${FERRO_FEED}"
for rel in "${FERRO_PKGS[@]}"; do
    ln -s "${FERRO_ROOT}/${rel}" "${FERRO_FEED}/$(basename "${rel}")"
done

# 4. Write feeds.conf combining upstream feeds.conf.default + local ferroos feed
cp "${OPENWRT_DIR}/feeds.conf.default" "${OPENWRT_DIR}/feeds.conf"
printf '\nsrc-link ferroos %s\n' "${FERRO_FEED}" >> "${OPENWRT_DIR}/feeds.conf"

# 5. Stage minimal rootfs version stamps
OVERLAY_FILES="${OPENWRT_DIR}/files"
mkdir -p "${OVERLAY_FILES}/etc"
printf '%s\n' "7.0.3" > "${OVERLAY_FILES}/etc/zwrt_version"
printf '%s\n' "${ZWRT_BUILD_ID}" > "${OVERLAY_FILES}/etc/zwrt_build"

cd "${OPENWRT_DIR}"
echo "==> Updating and installing OpenWrt + FerroOS feeds..."
./scripts/feeds update -a
./scripts/feeds install -a
./scripts/feeds install -p ferroos -f ferro-core ferro-web ferro-ipsec-gw ddns-scripts-alidns usteer

# 6. Apply defconfig (switching R6S -> R6C + kmod-nvme when --board nanopi-r6c)
cp "${DEFCONFIG}" .config
if [ "${SWITCH_TO_R6C}" -eq 1 ]; then
    sed -i.bak \
        -e 's/^CONFIG_TARGET_rockchip_armv8_DEVICE_friendlyarm_nanopi-r6s=y/# CONFIG_TARGET_rockchip_armv8_DEVICE_friendlyarm_nanopi-r6s is not set/' \
        .config
    printf 'CONFIG_TARGET_rockchip_armv8_DEVICE_friendlyarm_nanopi-r6c=y\n' >> .config
    printf 'CONFIG_PACKAGE_kmod-nvme=y\n' >> .config
    rm -f .config.bak
fi
make defconfig

# Post-defconfig safety guards
if grep -Eq '^CONFIG_PACKAGE_luci=' .config; then
    die "post-defconfig check failed: luci was re-enabled"
fi
grep -qx "CONFIG_TARGET_rockchip_armv8_DEVICE_${DEVICE_PROFILE}=y" .config \
    || die "post-defconfig check failed: ${DEVICE_PROFILE} is not selected"
grep -qx 'CONFIG_TARGET_ROOTFS_SQUASHFS=y' .config \
    || die "post-defconfig check failed: SquashFS rootfs not enabled"

if [ "${PREPARE_ONLY}" -eq 1 ]; then
    echo "==> Prepare-only complete. Ready to run inside ${OPENWRT_DIR}:"
    echo "    make -j${JOBS} ZWRT_BUILD_ID=${ZWRT_BUILD_ID} V=s"
    exit 0
fi

# 7. Download sources & build full FerroOS Rockchip SD/eMMC SquashFS image
echo "==> Downloading sources and building FerroOS for ${DEVICE_PROFILE}..."
make download -j"${JOBS}"
make -j"${JOBS}" ZWRT_BUILD_ID="${ZWRT_BUILD_ID}" V=s

OUT_DIR="${OPENWRT_DIR}/bin/targets/rockchip/armv8"
echo ""
echo "==> Build complete! Artifacts in ${OUT_DIR}:"
ls -lh "${OUT_DIR}"/*"${DEVICE_PROFILE}"* 2>/dev/null || ls -lh "${OUT_DIR}"
echo ""
echo "Flashing quick reference (${BOARD}):"
echo "  - Initial SD/eMMC write : gunzip -c *${DEVICE_PROFILE}-squashfs-sysupgrade.img.gz | sudo dd of=/dev/sdX bs=4M conv=fsync status=progress"
echo "  - Running sysupgrade    : sysupgrade -v *${DEVICE_PROFILE}-squashfs-sysupgrade.img.gz"
