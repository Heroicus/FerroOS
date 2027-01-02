#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-2.0-only
# Build FerroOS for Banana Pi BPI-R4 (MediaTek MT7988A Filogic 880) on top of
# stock upstream OpenWrt v25.12.6 using a clean additive local `ferroos` feed.
#
# Usage:
#   OPENWRT_DIR=/path/to/openwrt-25.12.6 ./tools/multi-board/build-bpi-r4.sh [--dry-run|--prepare-only]
#
# Environment variables:
#   OPENWRT_DIR   Path to upstream OpenWrt v25.12.6 checkout (default: ./build/openwrt-25.12.6)
#   OPENWRT_TAG   Git tag to clone if OPENWRT_DIR does not exist (default: v25.12.6)
#   FERRO_FEED    Staging directory for the additive FerroOS feed (default: <OPENWRT_DIR>/feeds-local/ferroos)
#   JOBS          Parallel make jobs (default: nproc / sysctl hw.ncpu)
#   BPI_PROFILE   Device profile: bananapi_bpi-r4 (default) or bananapi_bpi-r4-poe

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
FERRO_ROOT="$(cd "${SCRIPT_DIR}/../.." && pwd)"
DEFCONFIG="${FERRO_ROOT}/configs/ferroos-bpi-r4.defconfig"

OPENWRT_TAG="${OPENWRT_TAG:-v25.12.6}"
OPENWRT_DIR="${OPENWRT_DIR:-${FERRO_ROOT}/build/openwrt-${OPENWRT_TAG#v}}"
BPI_PROFILE="${BPI_PROFILE:-bananapi_bpi-r4}"
JOBS="${JOBS:-$(nproc 2>/dev/null || sysctl -n hw.ncpu 2>/dev/null || echo 4)}"

DRY_RUN=0
PREPARE_ONLY=0
for arg in "$@"; do
    case "$arg" in
        --dry-run) DRY_RUN=1 ;;
        --prepare-only) PREPARE_ONLY=1 ;;
        -h|--help)
            sed -n '2,18p' "$0"
            exit 0
            ;;
        *)
            echo "error: unknown option '$arg'" >&2
            exit 2
            ;;
    esac
done

die() {
    echo "error: $*" >&2
    exit 1
}

[ -f "${DEFCONFIG}" ] || die "missing defconfig: ${DEFCONFIG}"

# FerroOS packages overlaid cleanly via local src-link feed (zero edits to OpenWrt core/mt76/hostapd)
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

# Verify defconfig invariants before touching OpenWrt
grep -qx 'CONFIG_TARGET_mediatek_filogic=y' "${DEFCONFIG}" || die "defconfig missing mediatek/filogic target"
grep -qx 'CONFIG_PACKAGE_kmod-mt7996-firmware=y' "${DEFCONFIG}" || die "defconfig missing kmod-mt7996-firmware"
grep -qx 'CONFIG_PACKAGE_mt7988-wo-firmware=y' "${DEFCONFIG}" || die "defconfig missing mt7988-wo-firmware"
grep -qx 'CONFIG_PACKAGE_kmod-sfp=y' "${DEFCONFIG}" || die "defconfig missing kmod-sfp"
grep -qx '# CONFIG_PACKAGE_kmod-crypto-hw-safexcel is not set' "${DEFCONFIG}" \
    || die "defconfig must disable kmod-crypto-hw-safexcel by default (use ARMv8-CE)"
grep -qx 'CONFIG_PACKAGE_ferro-core=y' "${DEFCONFIG}" || die "defconfig missing zte-core"
grep -qx 'CONFIG_PACKAGE_ferro-web=y' "${DEFCONFIG}" || die "defconfig missing ferro-web"
grep -qx 'CONFIG_PACKAGE_ferro-ipsec-gw=y' "${DEFCONFIG}" || die "defconfig missing ferro-ipsec-gw"
if grep -Eq '^CONFIG_PACKAGE_luci(-|=)' "${DEFCONFIG}"; then
    die "defconfig must contain ZERO LuCI packages"
fi

echo "==> FerroOS Banana Pi BPI-R4 (MT7988A Filogic 880) Build Recipe"
echo "    FerroOS repo : ${FERRO_ROOT} (${ZWRT_BUILD_ID:0:12})"
echo "    OpenWrt base : ${OPENWRT_DIR} (${OPENWRT_TAG})"
echo "    Profile      : ${BPI_PROFILE}"
echo "    Defconfig    : ${DEFCONFIG}"
echo "    Parallelism  : -j${JOBS}"

if [ "${DRY_RUN}" -eq 1 ]; then
    echo ""
    echo "[dry-run] Validated FerroOS sources, defconfig invariants (zero LuCI, ARMv8-CE default, WED+mt7996e+SFP+), and build ID."
    echo "[dry-run] Would execute:"
    echo "  1. Ensure OpenWrt ${OPENWRT_TAG} checkout at ${OPENWRT_DIR}"
    echo "  2. Stage additive local feed: ${FERRO_FEED:-${OPENWRT_DIR}/feeds-local/ferroos}"
    echo "     Packages: ${FERRO_PKGS[*]}"
    echo "  3. Register 'src-link ferroos <feed>' in ${OPENWRT_DIR}/feeds.conf"
    echo "  4. ./scripts/feeds update -a && ./scripts/feeds install -a && ./scripts/feeds install -p ferroos -a"
    echo "  5. Apply ${DEFCONFIG} (+ mt7996e wed_enable=1 rootfs overlay) and run 'make defconfig'"
    echo "  6. Build FerroOS images: make -j${JOBS} ZWRT_BUILD_ID=${ZWRT_BUILD_ID} V=s"
    exit 0
fi

# 1. Clone or verify upstream OpenWrt 25.12.6
if [ ! -d "${OPENWRT_DIR}/.git" ]; then
    mkdir -p "$(dirname "${OPENWRT_DIR}")"
    echo "==> Cloning upstream OpenWrt ${OPENWRT_TAG}..."
    git clone --branch "${OPENWRT_TAG}" --depth 1 https://github.com/openwrt/openwrt.git "${OPENWRT_DIR}"
fi

# 2. Check required Rust cross-compilation target for zte-core (aarch64-unknown-linux-musl)
if ! rustup target list --installed 2>/dev/null | grep -qx 'aarch64-unknown-linux-musl'; then
    echo "==> Note: install Rust musl target before compiling zte-core:"
    echo "    rustup target add aarch64-unknown-linux-musl"
fi

# 3. Stage additive local `ferroos` feed (never modifies upstream OpenWrt mt76/hostapd/target!)
FERRO_FEED="${FERRO_FEED:-${OPENWRT_DIR}/feeds-local/ferroos}"
rm -rf "${FERRO_FEED}"
mkdir -p "${FERRO_FEED}"
for rel in "${FERRO_PKGS[@]}"; do
    ln -s "${FERRO_ROOT}/${rel}" "${FERRO_FEED}/$(basename "${rel}")"
done

# 4. Write feeds.conf combining upstream feeds.conf.default + local ferroos feed
cp "${OPENWRT_DIR}/feeds.conf.default" "${OPENWRT_DIR}/feeds.conf"
printf '\nsrc-link ferroos %s\n' "${FERRO_FEED}" >> "${OPENWRT_DIR}/feeds.conf"

# 5. Stage minimal BPI-R4 rootfs overlay (enables mt7996e WED v3 + FerroOS version stamps)
OVERLAY_FILES="${OPENWRT_DIR}/files"
mkdir -p "${OVERLAY_FILES}/etc/modules.d" "${OVERLAY_FILES}/etc"
printf 'mt7996e wed_enable=1\n' > "${OVERLAY_FILES}/etc/modules.d/99-ferro-mt7996-wed"
printf '%s\n' "7.0.3" > "${OVERLAY_FILES}/etc/zwrt_version"
printf '%s\n' "${ZWRT_BUILD_ID}" > "${OVERLAY_FILES}/etc/zwrt_build"

cd "${OPENWRT_DIR}"
echo "==> Updating and installing OpenWrt + FerroOS feeds..."
./scripts/feeds update -a
./scripts/feeds install -a
./scripts/feeds install -p ferroos -f ferro-core ferro-web ferro-ipsec-gw ddns-scripts-alidns usteer

# 6. Apply defconfig (and optional PoE profile switch)
cp "${DEFCONFIG}" .config
if [ "${BPI_PROFILE}" != "bananapi_bpi-r4" ]; then
    sed -i.bak \
        -e 's/^CONFIG_TARGET_mediatek_filogic_DEVICE_bananapi_bpi-r4=y/# CONFIG_TARGET_mediatek_filogic_DEVICE_bananapi_bpi-r4 is not set/' \
        .config
    printf 'CONFIG_TARGET_mediatek_filogic_DEVICE_%s=y\n' "${BPI_PROFILE}" >> .config
    rm -f .config.bak
fi
make defconfig

# Post-defconfig safety check: guarantee safexcel stays off & zero LuCI snuck in
if grep -qx 'CONFIG_PACKAGE_kmod-crypto-hw-safexcel=y' .config; then
    die "post-defconfig check failed: kmod-crypto-hw-safexcel was re-enabled"
fi
if grep -Eq '^CONFIG_PACKAGE_luci=' .config; then
    die "post-defconfig check failed: luci was re-enabled"
fi

if [ "${PREPARE_ONLY}" -eq 1 ]; then
    echo "==> Prepare-only complete. Ready to run inside ${OPENWRT_DIR}:"
    echo "    make -j${JOBS} ZWRT_BUILD_ID=${ZWRT_BUILD_ID} V=s"
    exit 0
fi

# 7. Download sources & build full FerroOS BPI-R4 images
echo "==> Downloading sources and building FerroOS for ${BPI_PROFILE}..."
make download -j"${JOBS}"
make -j"${JOBS}" ZWRT_BUILD_ID="${ZWRT_BUILD_ID}" V=s

OUT_DIR="${OPENWRT_DIR}/bin/targets/mediatek/filogic"
echo ""
echo "==> Build complete! Artifacts in ${OUT_DIR}:"
ls -lh "${OUT_DIR}"/*bpi-r4* 2>/dev/null || true
echo ""
echo "Flashing quick reference:"
echo "  - SD card initial boot : gunzip -c *${BPI_PROFILE}-sdcard.img.gz | sudo dd of=/dev/sdX bs=4M conv=fsync"
echo "  - Running sysupgrade   : sysupgrade -v *${BPI_PROFILE}-squashfs-sysupgrade.itb"
