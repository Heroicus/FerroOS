#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-2.0-only
# Build pure FerroOS (zero LuCI) images for MediaTek Filogic 830 (MT7986A) routers
# against upstream OpenWrt 25.12.6 with a local `ferroos` feed:
#   - gl-mt6000    : GL.iNet GL-MT6000 Flint 2 (1 GiB RAM, 8 GiB eMMC GPT, 2x2.5G + 4x1G)
#   - redmi-ax6000 : Xiaomi Redmi Router AX6000 OpenWrt U-Boot Mod (512 MiB RAM, 128 MiB NAND FIT, 4x1G)
#
# Usage:
#   tools/multi-board/build-filogic.sh --board gl-mt6000 [--prepare-only] [--openwrt-dir DIR] [-j N]
#   tools/multi-board/build-filogic.sh --board redmi-ax6000 [--prepare-only] [--openwrt-dir DIR] [-j N]
#   tools/multi-board/build-filogic.sh --board all [--openwrt-dir DIR] [-j N]

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
FERRO_ROOT="$(cd "${SCRIPT_DIR}/../.." && pwd)"

OPENWRT_TAG="${OPENWRT_TAG:-v25.12.6}"
OPENWRT_REPO="${OPENWRT_REPO:-https://github.com/openwrt/openwrt.git}"
OPENWRT_DIR="${OPENWRT_DIR:-${FERRO_ROOT}/../openwrt-filogic-build}"
BOARD="${BOARD:-gl-mt6000}"
JOBS="${JOBS:-$(getconf _NPROCESSORS_ONLN 2>/dev/null || nproc 2>/dev/null || echo 4)}"
PREPARE_ONLY=0
ZWRT_BUILD_ID="${ZWRT_BUILD_ID:-$(git -C "${FERRO_ROOT}" rev-parse --verify HEAD 2>/dev/null || printf '%040x' 0)}"

die() {
    echo "ERROR: $*" >&2
    exit 1
}

usage() {
    cat <<'EOF'
FerroOS MediaTek Filogic 830 (MT7986A) OpenWrt 25.12.6 Builder

Options:
  --board <name>        Target board: gl-mt6000 | redmi-ax6000 | all (default: gl-mt6000)
  --openwrt-dir <dir>   OpenWrt 25.12.6 checkout/build directory
  --openwrt-tag <tag>   OpenWrt git tag/branch to clone if missing (default: v25.12.6)
  --prepare-only        Prepare feeds, overlay, and .config via `make defconfig`, then stop
  --build-id <sha40>    Override 40-hex ZWRT_BUILD_ID stamped into /etc/zwrt_build
  -j, --jobs <N>        Parallel make jobs
  -h, --help            Show this help message

Examples:
  tools/multi-board/build-filogic.sh --board gl-mt6000 --prepare-only
  tools/multi-board/build-filogic.sh --board redmi-ax6000 -j 16
  tools/multi-board/build-filogic.sh --board all --openwrt-dir /srv/openwrt-25.12
EOF
}

while [ $# -gt 0 ]; do
    case "$1" in
        --board)
            [ $# -ge 2 ] || die "--board requires a value"
            BOARD="$2"
            shift 2
            ;;
        --openwrt-dir)
            [ $# -ge 2 ] || die "--openwrt-dir requires a path"
            OPENWRT_DIR="$2"
            shift 2
            ;;
        --openwrt-tag)
            [ $# -ge 2 ] || die "--openwrt-tag requires a tag"
            OPENWRT_TAG="$2"
            shift 2
            ;;
        --prepare-only)
            PREPARE_ONLY=1
            shift
            ;;
        --build-id)
            [ $# -ge 2 ] || die "--build-id requires a 40-hex SHA"
            ZWRT_BUILD_ID="$2"
            shift 2
            ;;
        -j|--jobs)
            [ $# -ge 2 ] || die "$1 requires an integer"
            JOBS="$2"
            shift 2
            ;;
        -h|--help)
            usage
            exit 0
            ;;
        *)
            die "Unknown option: $1 (use --help)"
            ;;
    esac
done

case "${BOARD}" in
    gl-mt6000|redmi-ax6000|all) ;;
    *) die "Unsupported --board '${BOARD}'. Expected: gl-mt6000 | redmi-ax6000 | all" ;;
esac

if ! [[ "${ZWRT_BUILD_ID}" =~ ^[0-9a-f]{40}$ ]]; then
    die "ZWRT_BUILD_ID must be a 40-character lowercase hex SHA (got '${ZWRT_BUILD_ID}')"
fi

# 1. Verify required FerroOS packages and Rust target prerequisites
FERRO_PKGS=(
    "package/ferro/ferro-core"
    "package/ferro/ferro-rs"
    "package/ferro/ferro-web"
    "package/ferro/ferro-ipsec-gw"
    "package/ferro/ddns-scripts-alidns"
    "package/ferro/usteer"
)
for rel in "${FERRO_PKGS[@]}"; do
    [ -d "${FERRO_ROOT}/${rel}" ] || die "Missing FerroOS source directory: ${FERRO_ROOT}/${rel}"
done

if [ "${PREPARE_ONLY}" -eq 0 ]; then
    command -v cargo >/dev/null 2>&1 || die "Rust cargo toolchain not found in PATH"
    if command -v rustup >/dev/null 2>&1; then
        if ! rustup target list --installed | grep -qx 'aarch64-unknown-linux-musl'; then
            die "Missing Rust target aarch64-unknown-linux-musl (run: rustup target add aarch64-unknown-linux-musl)"
        fi
    fi
fi

# 2. Ensure OpenWrt 25.12.6 build tree exists
if [ ! -d "${OPENWRT_DIR}/.git" ] && [ ! -f "${OPENWRT_DIR}/feeds.conf.default" ]; then
    echo "==> Cloning OpenWrt ${OPENWRT_TAG} into ${OPENWRT_DIR}..."
    mkdir -p "$(dirname "${OPENWRT_DIR}")"
    git clone --depth 1 --branch "${OPENWRT_TAG}" "${OPENWRT_REPO}" "${OPENWRT_DIR}"
fi
OPENWRT_DIR="$(cd "${OPENWRT_DIR}" && pwd)"
[ -f "${OPENWRT_DIR}/feeds.conf.default" ] || die "${OPENWRT_DIR} is not an OpenWrt source tree"

# 3. Assemble local `ferroos` feed (symlinks into this FerroOS repo; zero source duplication)
FERRO_FEED="${FERRO_FEED:-${OPENWRT_DIR}/.ferroos-feed}"
rm -rf "${FERRO_FEED}"
mkdir -p "${FERRO_FEED}"
for rel in "${FERRO_PKGS[@]}"; do
    ln -s "${FERRO_ROOT}/${rel}" "${FERRO_FEED}/$(basename "${rel}")"
done

# 4. Write feeds.conf combining upstream feeds.conf.default + local ferroos feed
cp "${OPENWRT_DIR}/feeds.conf.default" "${OPENWRT_DIR}/feeds.conf"
printf '\nsrc-link ferroos %s\n' "${FERRO_FEED}" >> "${OPENWRT_DIR}/feeds.conf"

# 5. Stage minimal Filogic 830 rootfs overlay (enables mt7915e WED v2 + FerroOS stamps)
OVERLAY_FILES="${OPENWRT_DIR}/files"
mkdir -p "${OVERLAY_FILES}/etc/modules.d" "${OVERLAY_FILES}/etc"
printf 'mt7915e wed_enable=Y\n' > "${OVERLAY_FILES}/etc/modules.d/99-ferro-mt7915-wed"
printf '%s\n' "7.0.3" > "${OVERLAY_FILES}/etc/zwrt_version"
printf '%s\n' "${ZWRT_BUILD_ID}" > "${OVERLAY_FILES}/etc/zwrt_build"

cd "${OPENWRT_DIR}"
echo "==> Updating and installing OpenWrt + local ferroos feeds..."
./scripts/feeds update -a
./scripts/feeds install -a
./scripts/feeds install -p ferroos -f ferro-core ferro-web ferro-ipsec-gw ddns-scripts-alidns usteer

build_one_board() {
    local b="$1"
    local defconfig=""
    local profile=""
    case "${b}" in
        gl-mt6000)
            defconfig="${FERRO_ROOT}/configs/ferroos-gl-mt6000.defconfig"
            profile="glinet_gl-mt6000"
            ;;
        redmi-ax6000)
            defconfig="${FERRO_ROOT}/configs/ferroos-redmi-ax6000.defconfig"
            profile="xiaomi_redmi-router-ax6000-ubootmod"
            ;;
        *)
            die "Internal error: unknown board ${b}"
            ;;
    esac

    [ -f "${defconfig}" ] || die "Missing defconfig: ${defconfig}"

    echo "==> Applying ${defconfig} (${profile})..."
    cp "${defconfig}" .config
    make defconfig

    # Post-defconfig hard safety assertions
    if grep -qx 'CONFIG_PACKAGE_kmod-crypto-hw-safexcel=y' .config; then
        die "post-defconfig check failed (${b}): kmod-crypto-hw-safexcel was re-enabled"
    fi
    if grep -Eq '^CONFIG_PACKAGE_luci(=|-light=|-base=)' .config; then
        die "post-defconfig check failed (${b}): LuCI was re-enabled"
    fi
    if grep -qx 'CONFIG_PACKAGE_kmod-mt7996e=y' .config; then
        die "post-defconfig check failed (${b}): kmod-mt7996e snuck into MT7986A Wi-Fi 6 build"
    fi
    for req_pkg in \
        CONFIG_PACKAGE_ferro-core=y \
        CONFIG_PACKAGE_ferro-web=y \
        CONFIG_PACKAGE_ferro-ipsec-gw=y \
        CONFIG_PACKAGE_kmod-mt7915e=y \
        CONFIG_PACKAGE_kmod-mt7986-firmware=y \
        CONFIG_PACKAGE_mt7986-wo-firmware=y; do
        grep -qx "${req_pkg}" .config || die "post-defconfig check failed (${b}): missing ${req_pkg}"
    done

    if [ "${PREPARE_ONLY}" -eq 1 ]; then
        echo "==> Prepare-only complete for ${b} (${profile}). Ready to run inside ${OPENWRT_DIR}:"
        echo "    make -j${JOBS} ZWRT_BUILD_ID=${ZWRT_BUILD_ID} V=s"
        return 0
    fi

    echo "==> Downloading sources and building FerroOS for ${b} (${profile})..."
    make download -j"${JOBS}"
    make -j"${JOBS}" ZWRT_BUILD_ID="${ZWRT_BUILD_ID}" V=s

    local out_dir="${OPENWRT_DIR}/bin/targets/mediatek/filogic"
    echo ""
    echo "==> Build complete for ${b}! Artifacts in ${out_dir}:"
    ls -lh "${out_dir}"/*"${profile}"* 2>/dev/null || true
    echo ""
    if [ "${b}" = "gl-mt6000" ]; then
        echo "GL.iNet GL-MT6000 Flint 2 flashing reference:"
        echo "  - Running OpenWrt/FerroOS : sysupgrade -v *${profile}-squashfs-sysupgrade.bin"
        echo "  - GL.iNet U-Boot WebUI    : flash *${profile}-squashfs-factory.bin (initial install)"
    else
        echo "Redmi Router AX6000 (OpenWrt U-Boot Mod) flashing reference:"
        echo "  - IMPORTANT: Requires OpenWrt U-Boot mod (single 122.5 MiB UBI) installed first!"
        echo "               NEVER flash onto stock Xiaomi dual-UBI NMBM bootloader!"
        echo "  - Running OpenWrt/FerroOS : sysupgrade -v *${profile}-squashfs-sysupgrade.itb"
    fi
}

if [ "${BOARD}" = "all" ]; then
    [ "${PREPARE_ONLY}" -eq 0 ] || die "--board all cannot be combined with --prepare-only (pick gl-mt6000 or redmi-ax6000)"
    build_one_board "gl-mt6000"
    build_one_board "redmi-ax6000"
else
    build_one_board "${BOARD}"
fi
