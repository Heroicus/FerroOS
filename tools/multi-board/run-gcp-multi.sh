#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-2.0-only
# ==============================================================================
# FerroOS Multi-Platform GCP Batch Builder (`ferroos-builder`, us-central1-b)
#
# Compiles ALL FerroOS multi-board platforms back-to-back on GCP with:
#   - Shared `dl/` download cache & per-family warm toolchains
#   - Zero GitHub push prerequisite (streams a compact git bundle over SSH)
#   - Strict per-target guards: zero-LuCI, zero-safexcel (Filogic),
#     Taurus fitblk size caps (.itb < 48 MiB, Image < 16 MiB),
#     Syzygy FIT cap (< 11.5 MiB), optional x86_64 QEMU boot smoke test
#   - Fast artifact pull via private temp draft + SSH tunnel (when configured via
#     FERRO_STAGE_REPO / FERRO_TUNNEL_HOST) OR direct rsync/SSH fallback
#   - Guaranteed `trap stop_vm EXIT` + triple `TERMINATED` billing protection
#
# Quick start:
#   # Dry-run preflight (zero GCP cost):
#   ./run-gcp-multi.sh --dry-run --preset wave1
#
#   # Build x86_64 + BPI-R4 + ZTE multi-boards right after release-v611:
#   ./run-gcp-multi.sh --preset fast
#
#   # Build ALL Wave 1 platforms (ZTE + x86_64 + Filogic + Taurus):
#   ./run-gcp-multi.sh --preset wave1
#
#   # Build full 17-profile catalog (incl. Wave 2 Filogic & Rockchip):
#   ./run-gcp-multi.sh --preset all
#
#   # Build a single platform (e.g., x86_64 only):
#   ./run-gcp-multi.sh --targets x86-64
# ==============================================================================
set -euo pipefail

# --- Defaults ---
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
VM="${GCP_VM:-ferroos-builder}"
ZONE="${GCP_ZONE:-us-central1-b}"
VERSION="${FERRO_VERSION:-6.5.0}"
SOURCE_REPO="${FERRO_SOURCE_REPO:-$(cd "${SCRIPT_DIR}/../.." && pwd)}"
SOURCE_REF="HEAD"
WEB_DIST_REF=""
OPENWRT_TAG="${OPENWRT_TAG:-v25.12.6}"
TAURUS_UPSTREAM="${TAURUS_UPSTREAM:-crysister}"
SCRATCH_ROOT="${FERRO_OUT_BASE:-${SOURCE_REPO}/out}"
OUT_LOCAL="${SCRATCH_ROOT}/ferroos-builds/v${VERSION}-multi"
PRIVATE_REPO="${FERRO_STAGE_REPO:-}"
TUNNEL_HOST="${FERRO_TUNNEL_HOST:-}"
TUNNEL_KEY="${FERRO_TUNNEL_KEY:-${HOME}/.ssh/id_rsa}"
PULL_MODE="${PULL_MODE:-direct}"   # direct | tunnel | none
PRESET=""
TARGETS_CSV=""
QEMU_SMOKE=1
CLEAN_INTERMEDIATE=1
STRICT_TARGETS=0
NO_STOP=0
DRY_RUN=0
JOBS_OVERRIDE=""

# Presets
readonly PRESET_FAST="x86-64,bpi-r4,f7015tv3,g7715v5,g7615,g7615a"
readonly PRESET_WAVE1="x86-64,bpi-r4,f7015tv3,g7715v5,g7615,g7615a,tyfza1,pt1500,pt1570,tyfca1"
readonly PRESET_ALL="x86-64,bpi-r4,gl-mt6000,redmi-ax6000,zenwifi-bt8,gl-mt3600be,nanopi-r6s,nanopi-r5s,f7015tv3,g7715v5,g7615,g7615a,tyfza1,tyfza1-asic,pt1500,pt1570,tyfca1"

usage() {
  cat <<EOF
FerroOS Multi-Platform GCP Batch Builder

Usage:
  $(basename "$0") [options]

Target selection (choose --preset or --targets; default: --preset wave1):
  --preset <fast|wave1|all>
      fast  : ${PRESET_FAST}
      wave1 : ${PRESET_WAVE1}
      all   : ${PRESET_ALL}
  --targets <csv>         Comma-separated target list. Supported targets:
                            ZTE ZX279133/132 : f7015tv3, g7715v5, g7615, g7615a, g100s-17n3, g100p-17n6
                            x86_64           : x86-64
                            MediaTek Filogic : bpi-r4, gl-mt6000, redmi-ax6000, zenwifi-bt8, gl-mt3600be
                            Rockchip ARM64   : nanopi-r6s, nanopi-r5s
                            Realtek Taurus   : tyfza1, tyfza1-asic, pt1500, pt1570, tyfca1

Source & build options:
  --source-repo DIR       Local FerroOS git repo/worktree (default: ${SOURCE_REPO})
  --ref GIT_REF           Git ref/commit inside --source-repo (default: HEAD)
  --web-dist-ref GIT_REF  Optional git ref to overlay Glacier Blue ferro-web/dist from (e.g. 512fc856)
  --version VER           FerroOS release version label (default: ${VERSION})
  --openwrt-tag TAG       Upstream OpenWrt tag for x86/Filogic/Rockchip (default: ${OPENWRT_TAG})
  --taurus-upstream SRC   crysister | openonu (default: ${TAURUS_UPSTREAM})
  -j, --jobs N            Override parallel make jobs on GCP (default: nproc on GCP)
  --strict                Fail immediately if a requested target defconfig is missing
  --no-qemu-smoke         Skip optional x86_64 QEMU boot smoke test on GCP
  --keep-build-dirs       Do not prune intermediate build_dir between SoC families

GCP & transfer options:
  --vm NAME               GCP instance name (default: ${VM})
  --zone ZONE             GCP zone (default: ${ZONE})
  --out DIR               Local output directory (default: ${OUT_LOCAL})
  --pull-mode MODE        direct (default) | tunnel (uses FERRO_STAGE_REPO + FERRO_TUNNEL_HOST) | none
  --no-stop               Leave GCP VM running on exit (NOT recommended; default auto-stops)
  --dry-run               Validate local inputs, matrix, and generated remote script without touching GCP
  -h, --help              Show this help
EOF
}

die() { echo "ERROR: $*" >&2; exit 1; }

while [[ $# -gt 0 ]]; do
  case "$1" in
    --preset)          PRESET="${2:?}"; shift 2 ;;
    --targets)         TARGETS_CSV="${2:?}"; shift 2 ;;
    --source-repo)     SOURCE_REPO="${2:?}"; shift 2 ;;
    --ref)             SOURCE_REF="${2:?}"; shift 2 ;;
    --web-dist-ref)    WEB_DIST_REF="${2:?}"; shift 2 ;;
    --version)         VERSION="${2:?}"; OUT_LOCAL="${SCRATCH_ROOT}/ferroos-builds/v${VERSION}-multi"; shift 2 ;;
    --openwrt-tag)     OPENWRT_TAG="${2:?}"; shift 2 ;;
    --taurus-upstream) TAURUS_UPSTREAM="${2:?}"; shift 2 ;;
    -j|--jobs)         JOBS_OVERRIDE="${2:?}"; shift 2 ;;
    --strict)          STRICT_TARGETS=1; shift ;;
    --no-qemu-smoke)   QEMU_SMOKE=0; shift ;;
    --keep-build-dirs) CLEAN_INTERMEDIATE=0; shift ;;
    --vm)              VM="${2:?}"; shift 2 ;;
    --zone)            ZONE="${2:?}"; shift 2 ;;
    --out)             OUT_LOCAL="${2:?}"; shift 2 ;;
    --pull-mode)       PULL_MODE="${2:?}"; shift 2 ;;
    --no-stop)         NO_STOP=1; shift ;;
    --dry-run)         DRY_RUN=1; shift ;;
    -h|--help)         usage; exit 0 ;;
    *)                 die "Unknown option: $1 (try --help)" ;;
  esac
done

# Resolve target list
if [[ -z "$TARGETS_CSV" ]]; then
  case "${PRESET:-wave1}" in
    fast)  TARGETS_CSV="$PRESET_FAST" ;;
    wave1) TARGETS_CSV="$PRESET_WAVE1" ;;
    all)   TARGETS_CSV="$PRESET_ALL" ;;
    *)     die "Unknown preset '${PRESET}' (expected: fast, wave1, all)" ;;
  esac
fi

case "$PULL_MODE" in
  tunnel|direct|none) ;;
  *) die "Unsupported --pull-mode '${PULL_MODE}' (expected: tunnel, direct, none)" ;;
esac

# Validate local source repo
[[ -d "$SOURCE_REPO" ]] || die "Source repo not found: $SOURCE_REPO"
BUILD_ID="$(git -C "$SOURCE_REPO" rev-parse --verify "${SOURCE_REF}^{commit}" 2>/dev/null)" \
  || die "Could not resolve commit '${SOURCE_REF}' in ${SOURCE_REPO}"
SHORT_ID="${BUILD_ID:0:8}"

# Map each target -> family | defconfig_rel | extra_mode
target_meta() {
  case "$1" in
    g100s-17n3)   echo "zte|configs/g100s-17n3-istoreos-25.12.defconfig|standard" ;;
    g100p-17n6)   echo "zte|configs/g100p-17n6-istoreos-25.12.defconfig|standard" ;;
    f7015tv3)     echo "zte|configs/ferroos-f7015tv3.defconfig|standard" ;;
    g7715v5)      echo "zte|configs/ferroos-g7715v5.defconfig|standard" ;;
    g7615)        echo "zte|configs/ferroos-g7615-132.defconfig|syzygy_g7615" ;;
    g7615a)       echo "zte|configs/ferroos-g7615-132.defconfig|syzygy_g7615a" ;;
    x86-64)       echo "x86|configs/ferroos-x86-64.defconfig|x86_64" ;;
    bpi-r4)       echo "filogic|configs/ferroos-bpi-r4.defconfig|bananapi_bpi-r4" ;;
    gl-mt6000)    echo "filogic|configs/ferroos-gl-mt6000.defconfig|glinet_gl-mt6000" ;;
    redmi-ax6000) echo "filogic|configs/ferroos-redmi-ax6000.defconfig|xiaomi_redmi-router-ax6000-ubootmod" ;;
    zenwifi-bt8)  echo "filogic|configs/ferroos-zenwifi-bt8.defconfig|asus_zenwifi-bt8" ;;
    gl-mt3600be)  echo "filogic|configs/ferroos-gl-mt3600be.defconfig|glinet_gl-mt3600be" ;;
    nanopi-r6s)   echo "rockchip|configs/ferroos-nanopi-r6s.defconfig|friendlyarm_nanopi-r6s" ;;
    nanopi-r5s)   echo "rockchip|configs/ferroos-nanopi-r5s.defconfig|friendlyarm_nanopi-r5s" ;;
    tyfza1)       echo "taurus|configs/ferroos-tyfza1.defconfig|tianyi_tyfza1_2p5g" ;;
    tyfza1-asic)  echo "taurus|configs/ferroos-tyfza1.defconfig|tianyi_tyfza1_2p5g_asic" ;;
    pt1500)       echo "taurus|configs/ferroos-pt1500.defconfig|youhua_pt1500_h10_2p5g" ;;
    pt1570)       echo "taurus|configs/ferroos-pt1570.defconfig|youhua_pt1570_h10_ct_2p5g" ;;
    tyfca1)       echo "taurus|configs/ferroos-tyfca1.defconfig|tianyi_tyfca1_2p5g" ;;
    *)            return 1 ;;
  esac
}

# Parse, validate, and group targets by family for optimal toolchain reuse
IFS=',' read -r -a RAW_TARGETS <<< "$TARGETS_CSV"
READY_TARGETS=()
SKIPPED_TARGETS=()

for t in "${RAW_TARGETS[@]}"; do
  t="$(printf '%s' "$t" | tr -d '[:space:]')"
  [[ -n "$t" ]] || continue
  meta="$(target_meta "$t")" || die "Unsupported target '$t'"
  IFS='|' read -r _ defcfg _ <<< "$meta"
  if git -C "$SOURCE_REPO" cat-file -e "${BUILD_ID}:${defcfg}" 2>/dev/null; then
    READY_TARGETS+=("${t}")
  else
    if [[ "$STRICT_TARGETS" -eq 1 ]]; then
      die "Defconfig '${defcfg}' for target '${t}' not found at ${SOURCE_REPO}@${SHORT_ID}"
    fi
    SKIPPED_TARGETS+=("${t}(missing:${defcfg})")
  fi
done

[[ "${#READY_TARGETS[@]}" -gt 0 ]] || die "No buildable targets found at ${SOURCE_REPO}@${SHORT_ID} (skipped: ${SKIPPED_TARGETS[*]:-none})"

# Reorder ready targets by SoC family: x86 -> filogic -> rockchip -> zte -> taurus
ORDERED_TARGETS=()
for want_fam in x86 filogic rockchip zte taurus; do
  for t in "${READY_TARGETS[@]}"; do
    IFS='|' read -r fam _ _ <<< "$(target_meta "$t")"
    if [[ "$fam" == "$want_fam" ]]; then
      ORDERED_TARGETS+=("$t")
    fi
  done
done

ORDERED_CSV="$(IFS=,; echo "${ORDERED_TARGETS[*]}")"

# Optional Glacier Blue ferro-web/dist check
WEB_DIST_HASH="from-source"
if [[ -n "$WEB_DIST_REF" ]]; then
  WEB_DIST_COMMIT="$(git -C "$SOURCE_REPO" rev-parse --verify "${WEB_DIST_REF}^{commit}" 2>/dev/null)" \
    || die "Could not resolve --web-dist-ref '${WEB_DIST_REF}'"
  WEB_DIST_HASH="$(git -C "$SOURCE_REPO" show "${WEB_DIST_COMMIT}:package/ferro/ferro-web/dist/build-manifest.json" \
    | python3 -B -c 'import json,sys; print(json.load(sys.stdin)["build_hash"])')"
else
  if git -C "$SOURCE_REPO" cat-file -e "${BUILD_ID}:package/ferro/ferro-web/dist/build-manifest.json" 2>/dev/null; then
    WEB_DIST_HASH="$(git -C "$SOURCE_REPO" show "${BUILD_ID}:package/ferro/ferro-web/dist/build-manifest.json" \
      | python3 -B -c 'import json,sys; print(json.load(sys.stdin)["build_hash"])')"
  fi
fi

echo "========================================================================"
echo " FerroOS Multi-Platform GCP Batch Build Plan"
echo "========================================================================"
echo "  GCP VM         : ${VM} (${ZONE})"
echo "  Source Repo    : ${SOURCE_REPO}"
echo "  Commit SHA     : ${BUILD_ID} (${SHORT_ID})"
echo "  Version Label  : FerroOS ${VERSION}"
echo "  Web Dist Hash  : ${WEB_DIST_HASH}${WEB_DIST_REF:+ (overlay from ${WEB_DIST_REF})}"
echo "  OpenWrt Base   : ${OPENWRT_TAG}"
echo "  Taurus Base    : ${TAURUS_UPSTREAM}"
echo "  Build Order    : ${ORDERED_CSV}"
if [[ "${#SKIPPED_TARGETS[@]}" -gt 0 ]]; then
  echo "  Skipped        : ${SKIPPED_TARGETS[*]}"
fi
echo "  Pull Mode      : ${PULL_MODE}"
echo "  Local Output   : ${OUT_LOCAL}"
echo "  QEMU Smoke     : ${QEMU_SMOKE} | Clean Intermediates: ${CLEAN_INTERMEDIATE} | Auto-Stop VM: $((1 - NO_STOP))"
echo "========================================================================"

TMP_STAGE="$(mktemp -d "${TMPDIR:-/tmp}/ferroos-gcp-multi.XXXXXX")"
REMOTE_SH="${TMP_STAGE}/remote-multi-build.sh"
BUNDLE_FILE="${TMP_STAGE}/ferroos-${SHORT_ID}.bundle"
WEBDIST_TAR="${TMP_STAGE}/ferro-web-dist.tar.gz"
RUN_TAG="tmp-multi-${VERSION}-${SHORT_ID}-$(date -u +%Y%m%d%H%M%S)"
TEMP_DRAFT_CREATED=0

# Generate the remote GCP orchestration script
cat > "$REMOTE_SH" <<'REMOTE_EOF'
#!/usr/bin/env bash
set -euo pipefail
umask 022

# Config injected via environment variables
BUILD_ID="${BUILD_ID:?}"
SHORT_ID="${SHORT_ID:?}"
VERSION="${VERSION:?}"
OPENWRT_TAG="${OPENWRT_TAG:?}"
TAURUS_UPSTREAM="${TAURUS_UPSTREAM:?}"
ORDERED_CSV="${ORDERED_CSV:?}"
QEMU_SMOKE="${QEMU_SMOKE:-1}"
CLEAN_INTERMEDIATE="${CLEAN_INTERMEDIATE:-1}"
PULL_MODE="${PULL_MODE:-direct}"
PRIVATE_REPO="${PRIVATE_REPO:-}"
RUN_TAG="${RUN_TAG:?}"
JOBS="${JOBS_OVERRIDE:-$(nproc)}"

WORK_ROOT="${HOME}/ferroos-multi"
SRC_DIR="${WORK_ROOT}/ferroos-src"
OUT_ROOT="${WORK_ROOT}/out/${RUN_TAG}"
LOG_DIR="${OUT_ROOT}/logs"
SHARED_DL="${HOME}/zwrt-310/dl"
mkdir -p "${WORK_ROOT}" "${OUT_ROOT}" "${LOG_DIR}" "${SHARED_DL}"

echo "=== [GCP PREFLIGHT] host=$(hostname) arch=$(uname -m) cpus=$(nproc) jobs=${JOBS} ==="
df -h / "${HOME}"
free -h

# Verify disk headroom (>= 35 GiB recommended for multi-family builds)
AVAIL_KB="$(df -Pk "${HOME}" | awk 'NR==2 {print $4}')"
AVAIL_GB="$((AVAIL_KB / 1024 / 1024))"
echo "GCP_DISK_FREE_GIB=${AVAIL_GB}"
if [[ "${AVAIL_GB}" -lt 25 ]]; then
  echo "ERROR: GCP free disk (${AVAIL_GB} GiB) < 25 GiB minimum! Free space before running multi-board batch." >&2
  exit 1
fi

# Unpack streamed FerroOS git bundle into clean SRC_DIR
echo "=== [GCP 1/4] Materializing FerroOS source @ ${SHORT_ID} ==="
rm -rf "${SRC_DIR}"
git clone --quiet "/tmp/ferroos-${SHORT_ID}.bundle" "${SRC_DIR}"
git -C "${SRC_DIR}" checkout -f -B ferroos-build "${BUILD_ID}"
rm -f "/tmp/ferroos-${SHORT_ID}.bundle"

# Optional Glacier Blue ferro-web/dist overlay
if [[ -f "/tmp/ferro-web-dist.tar.gz" ]]; then
  echo "==> Overlaying Glacier Blue ferro-web/dist/ ..."
  rm -rf "${SRC_DIR}/package/ferro/ferro-web/dist"
  mkdir -p "${SRC_DIR}/package/ferro/ferro-web/dist"
  tar -xzf "/tmp/ferro-web-dist.tar.gz" -C "${SRC_DIR}/package/ferro/ferro-web/dist"
  rm -f "/tmp/ferro-web-dist.tar.gz"
fi

# Ensure Rust targets for BOTH x86_64 and aarch64 musl are installed
export PATH="${HOME}/.cargo/bin:${PATH}"
if command -v rustup >/dev/null 2>&1; then
  rustup target add aarch64-unknown-linux-musl x86_64-unknown-linux-musl aarch64-unknown-none-softfloat >/dev/null
  echo "RUST_TARGETS=$(rustup target list --installed | tr '\n' ' ')"
fi

# Check clang/lld availability (required if any Taurus target is requested)
if [[ ",${ORDERED_CSV}," == *",tyfza1"* || ",${ORDERED_CSV}," == *",pt1500"* || ",${ORDERED_CSV}," == *",pt1570"* || ",${ORDERED_CSV}," == *",tyfca1"* ]]; then
  for tool in clang ld.lld llvm-objcopy; do
    if ! command -v "$tool" >/dev/null 2>&1; then
      echo "==> Installing LLVM/Clang/LLD for Realtek Taurus MIPS PE firmware..."
      sudo apt-get update -qq && sudo apt-get install -y -qq clang lld llvm
      break
    fi
  done
fi

# Guard helper: zero LuCI in expanded .config
assert_zero_luci() {
  local cfg="$1" target="$2"
  if grep -Eq '^CONFIG_PACKAGE_luci(-|=)' "$cfg"; then
    echo "ERROR [${target}]: LuCI package leaked into .config!" >&2
    grep -E '^CONFIG_PACKAGE_luci(-|=)' "$cfg" >&2
    return 1
  fi
}

# Prepare a clean upstream OpenWrt v25.12.6 checkout with shared dl/ and local ferroos feed
ensure_openwrt_tree() {
  local tree_dir="$1"
  local use_feed="${2:-1}"

  if [[ ! -d "${tree_dir}/.git" ]]; then
    echo "==> Cloning OpenWrt ${OPENWRT_TAG} into ${tree_dir} ..."
    git clone --branch "${OPENWRT_TAG}" --depth 1 https://github.com/openwrt/openwrt.git "${tree_dir}"
  fi
  if [[ ! -L "${tree_dir}/dl" ]]; then
    rm -rf "${tree_dir}/dl"
    ln -s "${SHARED_DL}" "${tree_dir}/dl"
  fi

  # Also copy package/ferro directly OR register src-link ferroos feed
  if [[ "${use_feed}" -eq 1 ]]; then
    local feed_dir="${tree_dir}/feeds-local/ferroos"
    rm -rf "${feed_dir}"
    mkdir -p "${feed_dir}" "${tree_dir}/package/ferro"
    for pkg in ferro-core ferro-rs ferro-web ferro-ipsec-gw ddns-scripts-alidns usteer; do
      ln -s "${SRC_DIR}/package/ferro/${pkg}" "${feed_dir}/${pkg}"
    done
    # Ensure $(TOPDIR)/package/ferro/ferro-rs resolves regardless of FERRO_RS_DIR override
    ln -sfn "${SRC_DIR}/package/ferro/ferro-rs" "${tree_dir}/package/ferro/ferro-rs"
    cp -f "${tree_dir}/feeds.conf.default" "${tree_dir}/feeds.conf"
    printf '\nsrc-link ferroos %s\n' "${feed_dir}" >> "${tree_dir}/feeds.conf"
    (
      cd "${tree_dir}"
      ./scripts/feeds update -a
      ./scripts/feeds install -a
      ./scripts/feeds install -p ferroos -f ferro-core ferro-web ferro-ipsec-gw ddns-scripts-alidns usteer
    )
  else
    mkdir -p "${tree_dir}/package/ferro"
    for pkg in ferro-core ferro-rs ferro-web ferro-ipsec-gw ddns-scripts-alidns usteer; do
      rm -rf "${tree_dir}/package/ferro/${pkg}"
      cp -a "${SRC_DIR}/package/ferro/${pkg}" "${tree_dir}/package/ferro/${pkg}"
    done
    (
      cd "${tree_dir}"
      ./scripts/feeds update -a
      ./scripts/feeds install -a
    )
  fi
}

# Track pass/fail summary across all targets
RESULTS_FILE="${OUT_ROOT}/results.tsv"
printf 'target\tfamily\tstatus\tduration_s\tartifacts\n' > "${RESULTS_FILE}"

record_result() {
  printf '%s\t%s\t%s\t%s\t%s\n' "$1" "$2" "$3" "$4" "$5" >> "${RESULTS_FILE}"
}

maybe_prune_tree() {
  local dir="$1"
  if [[ "${CLEAN_INTERMEDIATE}" -eq 1 ]]; then
    local free_gb
    free_gb="$(( $(df -Pk "${HOME}" | awk 'NR==2 {print $4}') / 1024 / 1024 ))"
    if [[ "${free_gb}" -lt 45 ]]; then
      echo "==> Disk free ${free_gb} GiB < 45 GiB; pruning ${dir}/build_dir & tmp ..."
      rm -rf "${dir}/build_dir" "${dir}/tmp"
    fi
  fi
}

# ------------------------------------------------------------------------------
# FAMILY 1: Universal x86_64 (OpenWrt v25.12.6)
# ------------------------------------------------------------------------------
build_x86_64() {
  local target="x86-64"
  local t0; t0="$(date +%s)"
  local tree="${WORK_ROOT}/openwrt-x86-64"
  local dest="${OUT_ROOT}/x86_64"
  mkdir -p "${dest}"

  echo "=== [BUILD] ${target} (OpenWrt ${OPENWRT_TAG}, x86/64 EFI + BIOS SquashFS) ==="
  ensure_openwrt_tree "${tree}" 0

  # Stamp FerroOS metadata into rootfs files/
  mkdir -p "${tree}/files/etc"
  printf '%s\n' "${VERSION}" > "${tree}/files/etc/zwrt_version"
  printf '%s\n' "${BUILD_ID}" > "${tree}/files/etc/zwrt_build"

  (
    cd "${tree}"
    cp -f "${SRC_DIR}/configs/ferroos-x86-64.defconfig" .config
    make defconfig
    assert_zero_luci .config "${target}"
    make download -j"${JOBS}"
    make -j"${JOBS}" ZWRT_BUILD_ID="${BUILD_ID}" V=s
  ) 2>&1 | tee "${LOG_DIR}/${target}.log"

  local bin_dir="${tree}/bin/targets/x86/64"
  local count=0
  for f in "${bin_dir}"/*generic-squashfs-combined-efi.img.gz \
           "${bin_dir}"/*generic-squashfs-combined.img.gz \
           "${bin_dir}"/*.manifest; do
    [[ -f "$f" ]] || continue
    local base; base="$(basename "$f")"
    local out_name
    if [[ "$base" == *.manifest ]]; then
      out_name="FerroOS-x86_64-${VERSION}.manifest"
    else
      out_name="FerroOS-x86_64-${VERSION}-${base##*-generic-squashfs-}"
    fi
    cp -f "$f" "${dest}/${out_name}"
    count=$((count + 1))
  done
  [[ "$count" -gt 0 ]] || { echo "ERROR: no x86_64 combined images produced!" >&2; return 1; }
  (cd "${dest}" && sha256sum -- * > SHA256SUMS.txt)

  # Optional headless QEMU boot smoke test on GCP x86_64
  if [[ "${QEMU_SMOKE}" -eq 1 ]] && command -v qemu-system-x86_64 >/dev/null 2>&1; then
    local efi_gz
    efi_gz="$(ls "${dest}"/*combined-efi.img.gz 2>/dev/null | head -n 1 || true)"
    if [[ -n "${efi_gz}" ]]; then
      echo "==> Running 45s headless QEMU boot smoke test on $(basename "${efi_gz}") ..."
      local qtmp; qtmp="$(mktemp -d)"
      gzip -dc "${efi_gz}" > "${qtmp}/disk.img"
      local accel="-cpu max"
      [[ -w /dev/kvm ]] && accel="-enable-kvm -cpu host"
      timeout 45s qemu-system-x86_64 \
        -M q35 ${accel} -smp 2 -m 1024 -nographic -no-reboot \
        -drive "file=${qtmp}/disk.img,format=raw,if=virtio" \
        -netdev user,id=wan0 -device virtio-net-pci,netdev=wan0 \
        > "${LOG_DIR}/x86-64-qemu-boot.log" 2>&1 || true
      rm -rf "${qtmp}"
      if grep -Eq 'procd:|Please press Enter to activate this console|OpenWrt|FerroOS|Linux version' "${LOG_DIR}/x86-64-qemu-boot.log"; then
        echo "QEMU_SMOKE_PASS (boot log saved to logs/x86-64-qemu-boot.log)"
      else
        echo "WARN: QEMU smoke log did not capture expected boot banner (see logs/x86-64-qemu-boot.log)"
      fi
    fi
  fi

  local dt=$(( $(date +%s) - t0 ))
  record_result "${target}" "x86" "PASS" "${dt}" "${count}"
  maybe_prune_tree "${tree}"
}

# ------------------------------------------------------------------------------
# FAMILY 2: MediaTek Filogic (bpi-r4, gl-mt6000, redmi-ax6000, zenwifi-bt8, gl-mt3600be)
# ------------------------------------------------------------------------------
FILOGIC_PREPARED=0
build_filogic_target() {
  local target="$1" defcfg="$2" profile="$3"
  local t0; t0="$(date +%s)"
  local tree="${WORK_ROOT}/openwrt-filogic"
  local dest="${OUT_ROOT}/filogic/${target}"
  mkdir -p "${dest}"

  echo "=== [BUILD] ${target} (Filogic ${profile}) ==="
  if [[ "${FILOGIC_PREPARED}" -eq 0 ]]; then
    ensure_openwrt_tree "${tree}" 1
    FILOGIC_PREPARED=1
  fi

  # Rootfs overlay: FerroOS version stamps + WED v3 for mt7996e Wi-Fi 7 boards
  rm -rf "${tree}/files"
  mkdir -p "${tree}/files/etc/modules.d"
  printf '%s\n' "${VERSION}" > "${tree}/files/etc/zwrt_version"
  printf '%s\n' "${BUILD_ID}" > "${tree}/files/etc/zwrt_build"
  if [[ "${target}" == "bpi-r4" || "${target}" == "zenwifi-bt8" || "${target}" == "gl-mt3600be" ]]; then
    printf 'mt7996e wed_enable=1\n' > "${tree}/files/etc/modules.d/99-ferro-mt7996-wed"
  fi

  (
    cd "${tree}"
    cp -f "${SRC_DIR}/${defcfg}" .config
    make defconfig
    assert_zero_luci .config "${target}"
    if grep -qx 'CONFIG_PACKAGE_kmod-crypto-hw-safexcel=y' .config; then
      echo "ERROR [${target}]: kmod-crypto-hw-safexcel must stay disabled (use ARMv8-CE)!" >&2
      exit 1
    fi
    make download -j"${JOBS}"
    make -j"${JOBS}" ZWRT_BUILD_ID="${BUILD_ID}" FERRO_RS_DIR="${SRC_DIR}/package/ferro/ferro-rs" V=s
  ) 2>&1 | tee "${LOG_DIR}/${target}.log"

  local bin_dir="${tree}/bin/targets/mediatek/filogic"
  local count=0
  for f in "${bin_dir}"/*"${profile}"*sysupgrade* \
           "${bin_dir}"/*"${profile}"*sdcard* \
           "${bin_dir}"/*"${profile}"*factory* \
           "${bin_dir}"/*.manifest; do
    [[ -f "$f" ]] || continue
    cp -f "$f" "${dest}/$(basename "$f")"
    count=$((count + 1))
  done
  [[ "$count" -gt 0 ]] || { echo "ERROR: no artifacts for ${target} (${profile})!" >&2; return 1; }
  (cd "${dest}" && sha256sum -- * > SHA256SUMS.txt)

  local dt=$(( $(date +%s) - t0 ))
  record_result "${target}" "filogic" "PASS" "${dt}" "${count}"
}

# ------------------------------------------------------------------------------
# FAMILY 3: Rockchip ARM64 (nanopi-r6s, nanopi-r5s)
# ------------------------------------------------------------------------------
ROCKCHIP_PREPARED=0
build_rockchip_target() {
  local target="$1" defcfg="$2" profile="$3"
  local t0; t0="$(date +%s)"
  local tree="${WORK_ROOT}/openwrt-rockchip"
  local dest="${OUT_ROOT}/rockchip/${target}"
  mkdir -p "${dest}"

  echo "=== [BUILD] ${target} (Rockchip ${profile}) ==="
  if [[ "${ROCKCHIP_PREPARED}" -eq 0 ]]; then
    ensure_openwrt_tree "${tree}" 1
    ROCKCHIP_PREPARED=1
  fi

  rm -rf "${tree}/files"
  mkdir -p "${tree}/files/etc"
  printf '%s\n' "${VERSION}" > "${tree}/files/etc/zwrt_version"
  printf '%s\n' "${BUILD_ID}" > "${tree}/files/etc/zwrt_build"

  (
    cd "${tree}"
    cp -f "${SRC_DIR}/${defcfg}" .config
    make defconfig
    assert_zero_luci .config "${target}"
    make download -j"${JOBS}"
    make -j"${JOBS}" ZWRT_BUILD_ID="${BUILD_ID}" FERRO_RS_DIR="${SRC_DIR}/package/ferro/ferro-rs" V=s
  ) 2>&1 | tee "${LOG_DIR}/${target}.log"

  local bin_dir="${tree}/bin/targets/rockchip/armv8"
  local count=0
  for f in "${bin_dir}"/*"${profile}"*squashfs-sysupgrade.img.gz \
           "${bin_dir}"/*"${profile}"*ext4-sysupgrade.img.gz \
           "${bin_dir}"/*.manifest; do
    [[ -f "$f" ]] || continue
    cp -f "$f" "${dest}/$(basename "$f")"
    count=$((count + 1))
  done
  [[ "$count" -gt 0 ]] || { echo "ERROR: no artifacts for ${target} (${profile})!" >&2; return 1; }
  (cd "${dest}" && sha256sum -- * > SHA256SUMS.txt)

  local dt=$(( $(date +%s) - t0 ))
  record_result "${target}" "rockchip" "PASS" "${dt}" "${count}"
}

# ------------------------------------------------------------------------------
# FAMILY 4: ZTE ZX279133 / ZX279132 (reuses warm ~/zwrt-310 toolchain & feeds!)
# ------------------------------------------------------------------------------
ZTE_PREPARED=0
ZTE_ORIG_HEAD=""
ZTE_ORIG_CFG=""
restore_zte_tree() {
  if [[ "${ZTE_PREPARED}" -eq 1 && -d "${HOME}/zwrt-310" ]]; then
    if [[ -n "${ZTE_ORIG_CFG}" && -f "${ZTE_ORIG_CFG}" ]]; then
      cp -f "${ZTE_ORIG_CFG}" "${HOME}/zwrt-310/.config"
      rm -f "${ZTE_ORIG_CFG}"
    fi
    if [[ -n "${ZTE_ORIG_HEAD}" ]]; then
      git -C "${HOME}/zwrt-310" checkout --force "${ZTE_ORIG_HEAD}" >/dev/null 2>&1 || true
    fi
  fi
}
trap restore_zte_tree EXIT

build_zte_target() {
  local target="$1" defcfg="$2" mode="$3"
  local t0; t0="$(date +%s)"
  local tree="${HOME}/zwrt-310"
  local dest="${OUT_ROOT}/zte/${target}"
  mkdir -p "${dest}"

  echo "=== [BUILD] ${target} (ZTE warm ~/zwrt-310, mode=${mode}) ==="
  if [[ "${ZTE_PREPARED}" -eq 0 ]]; then
    [[ -d "${tree}/.git" ]] || { echo "ERROR: warm ${tree} not found on GCP!" >&2; return 1; }
    ZTE_ORIG_HEAD="$(git -C "${tree}" rev-parse --verify HEAD)"
    if [[ -f "${tree}/.config" ]]; then
      ZTE_ORIG_CFG="/tmp/zwrt310-orig-config.$$"
      cp -f "${tree}/.config" "${ZTE_ORIG_CFG}"
    fi
    git -C "${tree}" fetch --force "${SRC_DIR}" refs/heads/ferroos-build
    git -C "${tree}" checkout --force FETCH_HEAD
    rm -f "${tree}/tmp/info/.targetinfo"*
    ZTE_PREPARED=1
  fi

  (
    cd "${tree}"
    cp -f "${defcfg}" .config
    if [[ "${mode}" == "syzygy_g7615a" ]]; then
      sed -i \
        -e 's/^CONFIG_TARGET_zte_zx279133_DEVICE_zte_g7615=y/# CONFIG_TARGET_zte_zx279133_DEVICE_zte_g7615 is not set/' \
        -e 's/^# CONFIG_TARGET_zte_zx279133_DEVICE_zte_g7615a is not set/CONFIG_TARGET_zte_zx279133_DEVICE_zte_g7615a=y/' \
        -e 's/^# CONFIG_PACKAGE_kmod-leds-zx279133-sr is not set/CONFIG_PACKAGE_kmod-leds-zx279133-sr=y/' \
        .config
      grep -qx 'CONFIG_TARGET_zte_zx279133_DEVICE_zte_g7615a=y' .config || echo 'CONFIG_TARGET_zte_zx279133_DEVICE_zte_g7615a=y' >> .config
      grep -qx 'CONFIG_PACKAGE_kmod-leds-zx279133-sr=y' .config || echo 'CONFIG_PACKAGE_kmod-leds-zx279133-sr=y' >> .config
    fi
    make defconfig
    assert_zero_luci .config "${target}"
    make download -j"${JOBS}"
    make -j"${JOBS}" ZWRT_BUILD_ID="${BUILD_ID}" V=s
  ) 2>&1 | tee "${LOG_DIR}/${target}.log"

  local bin_dir="${tree}/bin/targets/zte/zx279133"
  local dev_pat=""
  case "${target}" in
    g100s-17n3) dev_pat="zte_g100s-17n3" ;;
    g100p-17n6) dev_pat="zte_g100p-17n6" ;;
    f7015tv3)   dev_pat="zte_f7015tv3" ;;
    g7715v5)    dev_pat="zte_g7715v5" ;;
    g7615)      dev_pat="zte_g7615-" ;;
    g7615a)     dev_pat="zte_g7615a-" ;;
  esac

  local count=0
  for f in "${bin_dir}"/*"${dev_pat}"*sysupgrade* "${bin_dir}"/*"${dev_pat}"*factory* "${bin_dir}"/*.manifest; do
    [[ -f "$f" ]] || continue
    cp -f "$f" "${dest}/$(basename "$f")"
    count=$((count + 1))
  done
  [[ "$count" -gt 0 ]] || { echo "ERROR: no artifacts for ZTE ${target} (${dev_pat})!" >&2; return 1; }

  # Enforce Syzygy 11.5 MiB kernel FIT safety cap for ZX279132 G7615 / G7615A
  if [[ "${mode}" == syzygy_* ]]; then
    local kfit
    kfit="$(find "${tree}/build_dir" -maxdepth 4 -name "*${dev_pat}*kernel.bin" 2>/dev/null | head -n 1 || true)"
    if [[ -n "${kfit}" && -f "${kfit}" ]]; then
      local kbytes; kbytes="$(stat -c%s "${kfit}")"
      echo "[verify ${target}] Syzygy kernel FIT=${kbytes} B (cap < 12058624 B)"
      [[ "${kbytes}" -lt 12058624 ]] || { echo "ERROR [${target}]: Syzygy FIT (${kbytes} B) >= 11.5 MiB!" >&2; return 1; }
    fi
  fi

  (cd "${dest}" && sha256sum -- * > SHA256SUMS.txt)
  local dt=$(( $(date +%s) - t0 ))
  record_result "${target}" "zte" "PASS" "${dt}" "${count}"
}

# ------------------------------------------------------------------------------
# FAMILY 5: Realtek Taurus RTL9617C / RTL9607DM (tyfza1, tyfza1-asic, pt1500, pt1570, tyfca1)
# ------------------------------------------------------------------------------
TAURUS_PREPARED=0
build_taurus_target() {
  local target="$1" defcfg="$2" profile="$3"
  local t0; t0="$(date +%s)"
  local taurus_work="${WORK_ROOT}/taurus-work"
  local taurus_src="${taurus_work}/${TAURUS_UPSTREAM}-src"
  local taurus_target="taurus"
  local taurus_repo="https://github.com/crysister/rtl9617c-immortalwrt.git"
  if [[ "${TAURUS_UPSTREAM}" == "openonu" ]]; then
    taurus_target="rtl9617c"
    taurus_repo="https://github.com/OpenONU/OpenONU.git"
  fi
  local dest="${OUT_ROOT}/taurus/${target}"
  mkdir -p "${dest}" "${taurus_work}"

  echo "=== [BUILD] ${target} (Realtek Taurus ${TAURUS_UPSTREAM}/${profile}) ==="
  if [[ "${TAURUS_PREPARED}" -eq 0 ]]; then
    if [[ ! -d "${taurus_src}/.git" ]]; then
      git clone --depth 1 "${taurus_repo}" "${taurus_src}"
    fi
    if [[ ! -L "${taurus_src}/dl" ]]; then
      rm -rf "${taurus_src}/dl"
      ln -s "${SHARED_DL}" "${taurus_src}/dl"
    fi
    mkdir -p "${taurus_src}/package/ferro"
    ln -sfn "${SRC_DIR}/package/ferro/ferro-rs" "${taurus_src}/package/ferro/ferro-rs"
    (
      cd "${taurus_src}"
      cp -f feeds.conf.default feeds.conf
      grep -qE '^src-git[[:space:]]+rtl9617c[[:space:]]' feeds.conf \
        || echo "src-git rtl9617c https://github.com/crysister/rtl9617c-packages.git" >> feeds.conf
      grep -vE '^src-link[[:space:]]+ferroos[[:space:]]' feeds.conf > feeds.conf.tmp || true
      mv feeds.conf.tmp feeds.conf
      echo "src-link ferroos ${SRC_DIR}/package/ferro" >> feeds.conf
      ./scripts/feeds update -a
      ./scripts/feeds install -a
      ./scripts/feeds install -a -p rtl9617c
      ./scripts/feeds install -p ferroos -f ferro-core ferro-web ferro-ipsec-gw ddns-scripts-alidns usteer
    )
    TAURUS_PREPARED=1
  fi

  (
    cd "${taurus_src}"
    cp -f "${SRC_DIR}/${defcfg}" .config
    if [[ "${target}" == "tyfza1-asic" ]]; then
      sed -i \
        -e 's/^CONFIG_TARGET_taurus_generic_DEVICE_tianyi_tyfza1_2p5g=y/# CONFIG_TARGET_taurus_generic_DEVICE_tianyi_tyfza1_2p5g is not set/' \
        -e 's/^# CONFIG_TARGET_taurus_generic_DEVICE_tianyi_tyfza1_2p5g_asic is not set/CONFIG_TARGET_taurus_generic_DEVICE_tianyi_tyfza1_2p5g_asic=y/' \
        .config
    fi
    if [[ "${taurus_target}" == "rtl9617c" ]]; then
      sed -i 's/CONFIG_TARGET_taurus/CONFIG_TARGET_rtl9617c/g' .config
    fi
    make defconfig
    assert_zero_luci .config "${target}"
    make download -j"${JOBS}"
    make -j"${JOBS}" ZWRT_BUILD_ID="${BUILD_ID}" FERRO_RS_DIR="${SRC_DIR}/package/ferro/ferro-rs" V=s
  ) 2>&1 | tee "${LOG_DIR}/${target}.log"

  # Enforce Realtek Taurus U-Boot RAM caps: Image < 16 MiB & .itb < 48 MiB
  local img_bin
  img_bin="$(ls "${taurus_src}"/build_dir/target-aarch64_*_musl/linux-"${taurus_target}"_generic/Image 2>/dev/null | head -n 1 || true)"
  if [[ -n "${img_bin}" && -f "${img_bin}" ]]; then
    local ibytes; ibytes="$(stat -c%s "${img_bin}")"
    echo "[verify ${target}] Taurus uncompressed Image=${ibytes} B (cap < 16777216 B)"
    [[ "${ibytes}" -lt 16777216 ]] || { echo "ERROR [${target}]: kernel Image (${ibytes} B) >= 16 MiB!" >&2; return 1; }
  fi

  local bin_dir="${taurus_src}/bin/targets/${taurus_target}/generic"
  local count=0
  for f in "${bin_dir}"/*"${profile}"*sysupgrade.itb "${bin_dir}"/*.manifest; do
    [[ -f "$f" ]] || continue
    if [[ "$f" == *.itb ]]; then
      local fbytes; fbytes="$(stat -c%s "$f")"
      echo "[verify ${target}] Taurus FIT $(basename "$f")=${fbytes} B (cap < 50331648 B)"
      [[ "${fbytes}" -lt 50331648 ]] || { echo "ERROR [${target}]: FIT (${fbytes} B) >= 48 MiB!" >&2; return 1; }
    fi
    cp -f "$f" "${dest}/$(basename "$f")"
    count=$((count + 1))
  done
  [[ "$count" -gt 0 ]] || { echo "ERROR: no .itb artifacts for Taurus ${target} (${profile})!" >&2; return 1; }
  (cd "${dest}" && sha256sum -- * > SHA256SUMS.txt)

  local dt=$(( $(date +%s) - t0 ))
  record_result "${target}" "taurus" "PASS" "${dt}" "${count}"
}

# ------------------------------------------------------------------------------
# Execute requested targets in grouped family order
# ------------------------------------------------------------------------------
echo "=== [GCP 2/4] Executing batch build: ${ORDERED_CSV} ==="
IFS=',' read -r -a RUN_LIST <<< "${ORDERED_CSV}"
FAILURES=0
PREV_FAM=""

for t in "${RUN_LIST[@]}"; do
  case "$t" in
    x86-64)       fam="x86";      defcfg="configs/ferroos-x86-64.defconfig";      arg="x86_64" ;;
    bpi-r4)       fam="filogic";  defcfg="configs/ferroos-bpi-r4.defconfig";      arg="bananapi_bpi-r4" ;;
    gl-mt6000)    fam="filogic";  defcfg="configs/ferroos-gl-mt6000.defconfig";   arg="glinet_gl-mt6000" ;;
    redmi-ax6000) fam="filogic";  defcfg="configs/ferroos-redmi-ax6000.defconfig";arg="xiaomi_redmi-router-ax6000-ubootmod" ;;
    zenwifi-bt8)  fam="filogic";  defcfg="configs/ferroos-zenwifi-bt8.defconfig"; arg="asus_zenwifi-bt8" ;;
    gl-mt3600be)  fam="filogic";  defcfg="configs/ferroos-gl-mt3600be.defconfig"; arg="glinet_gl-mt3600be" ;;
    nanopi-r6s)   fam="rockchip"; defcfg="configs/ferroos-nanopi-r6s.defconfig";  arg="friendlyarm_nanopi-r6s" ;;
    nanopi-r5s)   fam="rockchip"; defcfg="configs/ferroos-nanopi-r5s.defconfig";  arg="friendlyarm_nanopi-r5s" ;;
    g100s-17n3)   fam="zte";      defcfg="configs/g100s-17n3-istoreos-25.12.defconfig"; arg="standard" ;;
    g100p-17n6)   fam="zte";      defcfg="configs/g100p-17n6-istoreos-25.12.defconfig"; arg="standard" ;;
    f7015tv3)     fam="zte";      defcfg="configs/ferroos-f7015tv3.defconfig";    arg="standard" ;;
    g7715v5)      fam="zte";      defcfg="configs/ferroos-g7715v5.defconfig";     arg="standard" ;;
    g7615)        fam="zte";      defcfg="configs/ferroos-g7615-132.defconfig";   arg="syzygy_g7615" ;;
    g7615a)       fam="zte";      defcfg="configs/ferroos-g7615-132.defconfig";   arg="syzygy_g7615a" ;;
    tyfza1)       fam="taurus";   defcfg="configs/ferroos-tyfza1.defconfig";      arg="tianyi_tyfza1_2p5g" ;;
    tyfza1-asic)  fam="taurus";   defcfg="configs/ferroos-tyfza1.defconfig";      arg="tianyi_tyfza1_2p5g_asic" ;;
    pt1500)       fam="taurus";   defcfg="configs/ferroos-pt1500.defconfig";      arg="youhua_pt1500_h10_2p5g" ;;
    pt1570)       fam="taurus";   defcfg="configs/ferroos-pt1570.defconfig";      arg="youhua_pt1570_h10_ct_2p5g" ;;
    tyfca1)       fam="taurus";   defcfg="configs/ferroos-tyfca1.defconfig";      arg="tianyi_tyfca1_2p5g" ;;
    *)            echo "ERROR: unknown target $t" >&2; exit 2 ;;
  esac

  # Prune previous non-ZTE family build_dir if switching families under tight disk
  if [[ -n "${PREV_FAM}" && "${PREV_FAM}" != "${fam}" ]]; then
    case "${PREV_FAM}" in
      filogic)  maybe_prune_tree "${WORK_ROOT}/openwrt-filogic" ;;
      rockchip) maybe_prune_tree "${WORK_ROOT}/openwrt-rockchip" ;;
      taurus)   maybe_prune_tree "${WORK_ROOT}/taurus-work/${TAURUS_UPSTREAM}-src" ;;
    esac
  fi
  PREV_FAM="${fam}"

  t_start="$(date +%s)"
  rc=0
  case "${fam}" in
    x86)      build_x86_64 || rc=$? ;;
    filogic)  build_filogic_target "$t" "$defcfg" "$arg" || rc=$? ;;
    rockchip) build_rockchip_target "$t" "$defcfg" "$arg" || rc=$? ;;
    zte)      build_zte_target "$t" "$defcfg" "$arg" || rc=$? ;;
    taurus)   build_taurus_target "$t" "$defcfg" "$arg" || rc=$? ;;
  esac
  if [[ "$rc" -ne 0 ]]; then
    dt=$(( $(date +%s) - t_start ))
    echo "FAILED target=${t} rc=${rc} duration=${dt}s (continuing remaining targets)" >&2
    record_result "${t}" "${fam}" "FAIL(rc=${rc})" "${dt}" "0"
    FAILURES=$((FAILURES + 1))
  fi
done

echo "=== [GCP 3/4] Generating global SHA256SUMS.txt, build-manifest.json & archive ==="
python3 -B - "${OUT_ROOT}" "${VERSION}" "${BUILD_ID}" "${RUN_TAG}" <<'PY'
import hashlib, json, pathlib, sys
out_root, version, build_id, run_tag = pathlib.Path(sys.argv[1]), sys.argv[2], sys.argv[3], sys.argv[4]
files = []
sha_lines = []
for p in sorted(out_root.rglob("*")):
    if not p.is_file():
        continue
    rel = p.relative_to(out_root).as_posix()
    if rel in ("SHA256SUMS.txt", "build-manifest.json") or rel.startswith("logs/"):
        continue
    if p.name == "SHA256SUMS.txt":
        continue
    h = hashlib.sha256()
    with p.open("rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    digest = h.hexdigest()
    sha_lines.append(f"{digest}  {rel}")
    files.append({"path": rel, "bytes": p.stat().st_size, "sha256": digest})
(out_root / "SHA256SUMS.txt").write_text("\n".join(sha_lines) + ("\n" if sha_lines else ""))
results = []
res_tsv = out_root / "results.tsv"
if res_tsv.is_file():
    for line in res_tsv.read_text().splitlines()[1:]:
        parts = line.split("\t")
        if len(parts) == 5:
            results.append({"target": parts[0], "family": parts[1], "status": parts[2], "duration_s": int(parts[3]), "artifacts": int(parts[4])})
manifest = {
    "version": version,
    "build_id": build_id,
    "run_tag": run_tag,
    "results": results,
    "files": files,
}
(out_root / "build-manifest.json").write_text(json.dumps(manifest, indent=2) + "\n")
print(f"MANIFEST_READY files={len(files)} targets={len(results)}")
PY

echo "--- BUILD MATRIX SUMMARY ---"
cat "${RESULTS_FILE}"

TARBALL="${WORK_ROOT}/${RUN_TAG}.tar"
tar -cf "${TARBALL}" -C "${WORK_ROOT}/out" "${RUN_TAG}"
sha256sum "${TARBALL}" > "${TARBALL}.sha256"
echo "STAGED_TARBALL=${TARBALL} bytes=$(stat -c%s "${TARBALL}") sha256=$(awk '{print $1}' "${TARBALL}.sha256")"

if [[ "${PULL_MODE}" == "tunnel" ]]; then
  echo "=== [GCP 4/4] Uploading staged bundle to temporary private draft (${PRIVATE_REPO}@${RUN_TAG}) ==="
  IFS= read -r GH_TOKEN
  export GH_TOKEN
  python3 -B - "${PRIVATE_REPO}" "${RUN_TAG}" "${TARBALL}" "${TARBALL}.sha256" <<'PY'
import json, os, pathlib, sys, urllib.request
repo, tag, tar_path, sha_path = sys.argv[1], sys.argv[2], pathlib.Path(sys.argv[3]), pathlib.Path(sys.argv[4])
token = os.environ["GH_TOKEN"]
headers = {
    "Authorization": f"Bearer {token}",
    "Accept": "application/vnd.github+json",
    "X-GitHub-Api-Version": "2022-11-28",
    "User-Agent": "ferroos-multi-builder",
}
def api(method, url, body=None, ct=None):
    h = dict(headers)
    data = None
    if body is not None:
        if isinstance(body, (dict, list)):
            data = json.dumps(body).encode()
            h["Content-Type"] = "application/json"
        else:
            data = body
            h["Content-Type"] = ct or "application/octet-stream"
    req = urllib.request.Request(url, data=data, headers=h, method=method)
    with urllib.request.urlopen(req, timeout=300) as r:
        raw = r.read()
        return json.loads(raw) if raw else {}

rel = api("POST", f"https://api.github.com/repos/{repo}/releases", {
    "tag_name": tag,
    "name": f"TEMP multi-board staging {tag}",
    "body": "Temporary transfer artifact — auto-deleted after tunnel pull.",
    "draft": True,
    "prerelease": True,
})
base = rel["upload_url"].split("{", 1)[0]
for p in (tar_path, sha_path):
    url = f"{base}?name={urllib.request.quote(p.name)}"
    api("POST", url, body=p.read_bytes(), ct="application/octet-stream")
    print(f"UPLOADED_DRAFT_ASSET={p.name} bytes={p.stat().st_size}")
print(f"TEMP_DRAFT_RELEASE_ID={rel['id']}")
PY
  unset GH_TOKEN
fi

echo "GCP_MULTI_BUILD_DONE failures=${FAILURES}"
exit "${FAILURES}"
REMOTE_EOF
chmod +x "$REMOTE_SH"

# Syntax check the generated remote script right now!
bash -n "$REMOTE_SH"

if [[ "$DRY_RUN" -eq 1 ]]; then
  echo ""
  echo "[dry-run] Validations PASSED:"
  echo "  - Source repo & commit : ${SOURCE_REPO} @ ${BUILD_ID}"
  echo "  - Targets resolved     : ${#ORDERED_TARGETS[@]} ready (${ORDERED_CSV})"
  echo "  - Skipped targets      : ${#SKIPPED_TARGETS[@]} (${SKIPPED_TARGETS[*]:-none})"
  echo "  - Remote script syntax : bash -n OK ($(wc -l < "$REMOTE_SH" | tr -d ' ') lines)"
  echo "  - GCP VM untouched     : zero gcloud/SSH commands executed."
  rm -rf "$TMP_STAGE"
  exit 0
fi

# ------------------------------------------------------------------------------
# Live GCP Execution & Guaranteed Cleanup Traps
# ------------------------------------------------------------------------------
delete_temp_draft() {
  if [[ "${TEMP_DRAFT_CREATED}" -eq 1 && -n "${TEMP_DRAFT_ID:-}" ]]; then
    echo "=== [CLEANUP] Deleting temporary private draft release id=${TEMP_DRAFT_ID} on ${PRIVATE_REPO} ==="
    gh api -X DELETE "repos/${PRIVATE_REPO}/releases/${TEMP_DRAFT_ID}" >/dev/null 2>&1 || true
    TEMP_DRAFT_CREATED=0
  fi
}

stop_vm() {
  delete_temp_draft
  if [[ "${NO_STOP}" -eq 0 ]]; then
    echo "=== [CLEANUP] Stopping GCP ${VM} (${ZONE}) ==="
    gcloud compute instances stop "${VM}" --zone="${ZONE}" --quiet || true
    for _ in $(seq 1 30); do
      st="$(gcloud compute instances describe "${VM}" --zone="${ZONE}" --format='value(status)' 2>/dev/null || echo "UNKNOWN")"
      echo "GCP_VM_STATUS=${st}"
      [[ "$st" == "TERMINATED" ]] && break
      sleep 5
    done
  else
    echo "=== [CLEANUP] --no-stop set; leaving GCP ${VM} as-is ==="
  fi
  rm -rf "${TMP_STAGE}"
}
trap stop_vm EXIT

echo "=== [LOCAL 1/5] Packing git bundle for ${SHORT_ID} ==="
BUNDLE_SPEC=""
if git -C "${SOURCE_REPO}" rev-parse --symbolic-full-name "${SOURCE_REF}" >/dev/null 2>&1; then
  SYM_NAME="$(git -C "${SOURCE_REPO}" rev-parse --symbolic-full-name "${SOURCE_REF}" 2>/dev/null || true)"
  [[ -n "${SYM_NAME}" ]] && BUNDLE_SPEC="${SOURCE_REF}"
fi
if [[ -z "${BUNDLE_SPEC}" ]]; then
  if [[ "$(git -C "${SOURCE_REPO}" rev-parse HEAD 2>/dev/null || true)" == "${BUILD_ID}" ]]; then
    BUNDLE_SPEC="HEAD"
  else
    BUNDLE_SPEC="$(git -C "${SOURCE_REPO}" for-each-ref --points-at="${BUILD_ID}" --format='%(refname)' | head -n 1 || true)"
  fi
fi
if [[ -z "${BUNDLE_SPEC}" ]]; then
  if git -C "${SOURCE_REPO}" merge-base --is-ancestor "${BUILD_ID}" HEAD 2>/dev/null; then
    BUNDLE_SPEC="HEAD"
  else
    die "Cannot bundle detached raw SHA ${BUILD_ID} not pointed to by HEAD or any ref. Pass a branch/tag/HEAD."
  fi
fi
git -C "${SOURCE_REPO}" bundle create "${BUNDLE_FILE}" "${BUNDLE_SPEC}"
echo "BUNDLE_BYTES=$(stat -f%z "${BUNDLE_FILE}" 2>/dev/null || stat -c%s "${BUNDLE_FILE}")"

if [[ -n "${WEB_DIST_REF}" ]]; then
  echo "=== Packing Glacier Blue ferro-web/dist overlay from ${WEB_DIST_REF} ==="
  git -C "${SOURCE_REPO}" archive --format=tar.gz "${WEB_DIST_COMMIT}:package/ferro/ferro-web/dist" > "${WEBDIST_TAR}"
fi

echo "=== [LOCAL 2/5] Starting GCP ${VM} (${ZONE}) ==="
CUR_ST="$(gcloud compute instances describe "${VM}" --zone="${ZONE}" --format='value(status)' 2>/dev/null || echo "UNKNOWN")"
echo "INITIAL_VM_STATUS=${CUR_ST}"
if [[ "${CUR_ST}" != "RUNNING" ]]; then
  gcloud compute instances start "${VM}" --zone="${ZONE}" --quiet
fi

SSH_READY=0
for i in $(seq 1 30); do
  if gcloud compute ssh "${VM}" --zone="${ZONE}" -- -o ConnectTimeout=5 -o BatchMode=yes true 2>/dev/null; then
    echo "SSH_READY_ATTEMPT=${i}"
    SSH_READY=1
    break
  fi
  sleep 5
done
[[ "${SSH_READY}" -eq 1 ]] || die "SSH did not become ready on ${VM}"

echo "=== [LOCAL 3/5] Uploading bundle & remote build script to ${VM} ==="
gcloud compute scp --zone="${ZONE}" "${BUNDLE_FILE}" "${REMOTE_SH}" "${VM}:/tmp/"
if [[ -f "${WEBDIST_TAR}" ]]; then
  gcloud compute scp --zone="${ZONE}" "${WEBDIST_TAR}" "${VM}:/tmp/ferro-web-dist.tar.gz"
fi

echo "=== [LOCAL 4/5] Running multi-platform batch build on ${VM} ==="
REMOTE_LOG="${TMP_STAGE}/remote-run.log"
REMOTE_ENV=(
  "BUILD_ID=${BUILD_ID}"
  "SHORT_ID=${SHORT_ID}"
  "VERSION=${VERSION}"
  "OPENWRT_TAG=${OPENWRT_TAG}"
  "TAURUS_UPSTREAM=${TAURUS_UPSTREAM}"
  "ORDERED_CSV=${ORDERED_CSV}"
  "QEMU_SMOKE=${QEMU_SMOKE}"
  "CLEAN_INTERMEDIATE=${CLEAN_INTERMEDIATE}"
  "PULL_MODE=${PULL_MODE}"
  "PRIVATE_REPO=${PRIVATE_REPO}"
  "RUN_TAG=${RUN_TAG}"
  "JOBS_OVERRIDE=${JOBS_OVERRIDE}"
)

REMOTE_RC=0
if [[ "${PULL_MODE}" == "tunnel" ]]; then
  gh auth token | gcloud compute ssh "${VM}" --zone="${ZONE}" -- -T \
    "env ${REMOTE_ENV[*]} bash /tmp/remote-multi-build.sh" | tee "${REMOTE_LOG}" || REMOTE_RC=$?
else
  gcloud compute ssh "${VM}" --zone="${ZONE}" -- -T \
    "env ${REMOTE_ENV[*]} bash /tmp/remote-multi-build.sh" < /dev/null | tee "${REMOTE_LOG}" || REMOTE_RC=$?
fi

TEMP_DRAFT_ID="$(grep -Eo 'TEMP_DRAFT_RELEASE_ID=[0-9]+' "${REMOTE_LOG}" | tail -n 1 | cut -d= -f2 || true)"
if [[ -n "${TEMP_DRAFT_ID}" ]]; then
  TEMP_DRAFT_CREATED=1
fi

echo "=== [LOCAL 5/5] Pulling artifacts (${PULL_MODE}) -> ${OUT_LOCAL} ==="
mkdir -p "${OUT_LOCAL}"

if [[ "${PULL_MODE}" == "tunnel" && -n "${TEMP_DRAFT_ID}" ]]; then
  python3 -B - "${PRIVATE_REPO}" "${TEMP_DRAFT_ID}" "${RUN_TAG}" "${OUT_LOCAL}" "${TUNNEL_HOST}" "${TUNNEL_KEY}" <<'PY'
import hashlib, json, os, pathlib, subprocess, sys, time

repo, rel_id, run_tag, out_dir, tunnel_host, tunnel_key = sys.argv[1:7]
out_path = pathlib.Path(out_dir)

rel = json.loads(subprocess.check_output(["gh", "api", f"repos/{repo}/releases/{rel_id}"]))
assets = {a["name"]: a for a in rel.get("assets", [])}
tar_name = f"{run_tag}.tar"
sha_name = f"{run_tag}.tar.sha256"
assert tar_name in assets and sha_name in assets, f"missing draft assets: {list(assets)}"

token = subprocess.check_output(["gh", "auth", "token"]).decode().strip()

def fetch_via_tunnel(asset_id: int, dst: pathlib.Path):
    t0 = time.monotonic()
    # Resolve signed redirect URL via GitHub API passing Bearer token via stdin config (never CLI args)
    curl_cfg = (
        f'url = {json.dumps(f"https://api.github.com/repos/{repo}/releases/assets/{asset_id}")}\n'
        f'header = {json.dumps(f"Authorization: Bearer {token}")}\n'
        f'header = "Accept: application/octet-stream"\n'
    ).encode()
    hdrs = subprocess.check_output(
        ["curl", "-sS", "-D", "-", "-o", "/dev/null", "--config", "-"],
        input=curl_cfg,
    ).decode("utf-8", "replace")
    signed_url = None
    for line in hdrs.splitlines():
        if line.lower().startswith("location:"):
            signed_url = line.split(":", 1)[1].strip()
            break
    assert signed_url, f"no redirect location for asset {asset_id}"

    cmd = [
        "ssh", "-o", "BatchMode=yes", "-o", "StrictHostKeyChecking=yes",
        "-o", "IdentitiesOnly=yes", "-i", tunnel_key, tunnel_host,
        "curl --proto '=https' -fsS --max-time 600 --config -",
    ]
    with dst.open("wb") as fh:
        p = subprocess.run(cmd, input=(f'url = {json.dumps(signed_url)}\n').encode(), stdout=fh, stderr=subprocess.PIPE)
    if p.returncode != 0:
        raise RuntimeError(f"tunnel curl failed rc={p.returncode}: {p.stderr.decode('utf-8', 'replace')}")
    print(f"TUNNEL_OK {dst.name} bytes={dst.stat().st_size} elapsed={time.monotonic()-t0:.1f}s")

tar_dst = out_path / tar_name
sha_dst = out_path / sha_name
fetch_via_tunnel(assets[sha_name]["id"], sha_dst)
fetch_via_tunnel(assets[tar_name]["id"], tar_dst)

exp_sha = sha_dst.read_text().split()[0]
h = hashlib.sha256()
with tar_dst.open("rb") as fh:
    for chunk in iter(lambda: fh.read(1 << 20), b""):
        h.update(chunk)
got_sha = h.hexdigest()
assert got_sha == exp_sha, f"SHA-256 mismatch: {got_sha} != {exp_sha}"
print(f"TARBALL_SHA256_OK {got_sha}")
PY
  delete_temp_draft
  tar -xf "${OUT_LOCAL}/${RUN_TAG}.tar" -C "${OUT_LOCAL}"
  rm -f "${OUT_LOCAL}/${RUN_TAG}.tar" "${OUT_LOCAL}/${RUN_TAG}.tar.sha256"
elif [[ "${PULL_MODE}" == "direct" ]]; then
  gcloud compute scp --zone="${ZONE}" "${VM}:ferroos-multi/${RUN_TAG}.tar" "${VM}:ferroos-multi/${RUN_TAG}.tar.sha256" "${OUT_LOCAL}/"
  (cd "${OUT_LOCAL}" && shasum -a 256 -c "${RUN_TAG}.tar.sha256")
  tar -xf "${OUT_LOCAL}/${RUN_TAG}.tar" -C "${OUT_LOCAL}"
  rm -f "${OUT_LOCAL}/${RUN_TAG}.tar" "${OUT_LOCAL}/${RUN_TAG}.tar.sha256"
fi

# Stop GCP VM & triple-verify TERMINATED
if [[ "${NO_STOP}" -eq 0 ]]; then
  stop_vm
  st1="$(gcloud compute instances describe "${VM}" --zone="${ZONE}" --format='value(status)')"
  st2="$(gcloud compute instances describe "${VM}" --zone="${ZONE}" --format='value(status)')"
  st3="$(gcloud compute instances describe "${VM}" --zone="${ZONE}" --format='value(status)')"
  echo "GCP_VM_CHECK_1=${st1} CHECK_2=${st2} CHECK_3=${st3}"
  [[ "$st1" == "TERMINATED" && "$st2" == "TERMINATED" && "$st3" == "TERMINATED" ]]
fi

if [[ "${PULL_MODE}" != "none" && -f "${OUT_LOCAL}/${RUN_TAG}/SHA256SUMS.txt" ]]; then
  echo "=== Local Global SHA-256 Verification ==="
  (cd "${OUT_LOCAL}/${RUN_TAG}" && shasum -a 256 -c SHA256SUMS.txt)
  echo "=== Build Matrix Results ==="
  cat "${OUT_LOCAL}/${RUN_TAG}/results.tsv"
fi

exit "${REMOTE_RC}"
