#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-2.0-only
# ==============================================================================
# FerroOS Universal x86_64 Build & 60-Second Instant QEMU Boot Recipe
#
# Targets:
#   - Intel N100 / N150 / N305 Mini PCs (i225-V / i226-V / RTL8125 / e1000e)
#   - AMD / x86_64 Soft-Routers (UEFI GPT + Legacy BIOS Combined SquashFS)
#   - Proxmox VE (PVE), VMware ESXi (vmxnet3), KVM/QEMU VMs (virtio-net)
#
# Usage:
#   tools/multi-board/build-x86-64.sh prepare   [--openwrt-dir DIR]
#   tools/multi-board/build-x86-64.sh build     [--openwrt-dir DIR] [-j N]
#   tools/multi-board/build-x86-64.sh qemu      [--image IMG] [--http-port 8080] [--ssh-port 2222]
#   tools/multi-board/build-x86-64.sh qemu-cmd  [--image IMG]
# ==============================================================================
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
FERRO_ROOT="$(cd "$SCRIPT_DIR/../.." && pwd)"
DEFCONFIG="$FERRO_ROOT/configs/ferroos-x86-64.defconfig"

OPENWRT_DIR="${OPENWRT_DIR:-$FERRO_ROOT/../upstream/openwrt}"
JOBS="${JOBS:-$(nproc 2>/dev/null || sysctl -n hw.ncpu 2>/dev/null || echo 4)}"
HTTP_PORT="${HTTP_PORT:-8080}"
SSH_PORT="${SSH_PORT:-2222}"
QEMU_RAM_MB="${QEMU_RAM_MB:-1024}"
QEMU_CPUS="${QEMU_CPUS:-2}"
IMAGE_PATH=""

FERRO_OVERLAY_PKGS=(
  "ferro-core"
  "ferro-rs"
  "ferro-web"
  "ferro-ipsec-gw"
  "ddns-scripts-alidns"
  "usteer"
)

usage() {
  cat <<EOF
FerroOS x86_64 Build & Instant QEMU Boot Helper

Commands:
  prepare   Overlay FerroOS packages into OpenWrt 25.12.6 and expand defconfig
  build     Full x86_64 build (combined-efi.img.gz + combined.img.gz)
  qemu      Boot the built x86_64 image immediately in QEMU (Web UI on :$HTTP_PORT)
  qemu-cmd  Print the copy-paste one-liner qemu-system-x86_64 command

Options:
  --openwrt-dir DIR   OpenWrt 25.12.6 build tree (default: \$OPENWRT_DIR or ../upstream/openwrt)
  --image PATH        Explicit combined[-efi].img[.gz] path for qemu/qemu-cmd
  --http-port PORT    Host port forwarded to FerroOS Web UI :80 (default: 8080)
  --ssh-port PORT     Host port forwarded to FerroOS SSH :22 (default: 2222)
  -j, --jobs N        Parallel build jobs (default: $JOBS)
  -h, --help          Show this help
EOF
}

CMD="${1:-help}"
if [[ $# -gt 0 ]]; then shift; fi

while [[ $# -gt 0 ]]; do
  case "$1" in
    --openwrt-dir) OPENWRT_DIR="$2"; shift 2 ;;
    --image)       IMAGE_PATH="$2"; shift 2 ;;
    --http-port)   HTTP_PORT="$2"; shift 2 ;;
    --ssh-port)    SSH_PORT="$2"; shift 2 ;;
    -j|--jobs)     JOBS="$2"; shift 2 ;;
    -h|--help)     usage; exit 0 ;;
    *) echo "Unknown argument: $1" >&2; usage; exit 2 ;;
  esac
done

overlay_ferro_packages() {
  if [[ ! -d "$OPENWRT_DIR/target/linux/x86/64" ]]; then
    echo "ERROR: OpenWrt 25.12 x86/64 tree not found at: $OPENWRT_DIR" >&2
    echo "Clone OpenWrt v25.12.6 or pass --openwrt-dir /path/to/openwrt" >&2
    exit 1
  fi
  echo "==> Overlaying FerroOS packages into $OPENWRT_DIR/package/ferro ..."
  mkdir -p "$OPENWRT_DIR/package/ferro"
  for pkg in "${FERRO_OVERLAY_PKGS[@]}"; do
    rm -rf "$OPENWRT_DIR/package/ferro/$pkg"
    cp -a "$FERRO_ROOT/package/ferro/$pkg" "$OPENWRT_DIR/package/ferro/$pkg"
  done
  # Inject git build SHA for zte-core /etc/zwrt_build verification
  local build_id
  build_id="$(git -C "$FERRO_ROOT" rev-parse --verify HEAD 2>/dev/null || printf '%040d' 0)"
  export ZWRT_BUILD_ID="$build_id"
}

prepare_tree() {
  overlay_ferro_packages
  if command -v rustup >/dev/null 2>&1; then
    echo "==> Ensuring Rust musl target x86_64-unknown-linux-musl is installed..."
    rustup target add x86_64-unknown-linux-musl >/dev/null 2>&1 || true
  fi
  echo "==> Updating OpenWrt feeds and applying $DEFCONFIG ..."
  (
    cd "$OPENWRT_DIR"
    ./scripts/feeds update -a
    ./scripts/feeds install -a
    cp "$DEFCONFIG" .config
    make defconfig
  )
  echo "==> Prepared $OPENWRT_DIR/.config for FerroOS x86_64."
}

build_image() {
  prepare_tree
  local build_id
  build_id="$(git -C "$FERRO_ROOT" rev-parse --verify HEAD 2>/dev/null || printf '%040d' 0)"
  echo "==> Building FerroOS x86_64 (jobs=$JOBS, build_id=${build_id:0:12}) ..."
  (
    cd "$OPENWRT_DIR"
    make -j"$JOBS" ZWRT_BUILD_ID="$build_id" V=s
  )
  local out_dir="$OPENWRT_DIR/bin/targets/x86/64"
  echo "==> Build complete! Artifacts in $out_dir:"
  ls -lh "$out_dir"/*combined*.img* 2>/dev/null || ls -lh "$out_dir"
  echo ""
  echo "Boot in 60 seconds with:"
  echo "  $0 qemu --openwrt-dir \"$OPENWRT_DIR\""
}

find_image() {
  if [[ -n "$IMAGE_PATH" ]]; then
    echo "$IMAGE_PATH"
    return 0
  fi
  local out_dir="$OPENWRT_DIR/bin/targets/x86/64"
  local cand
  for cand in \
    "$out_dir"/*generic-squashfs-combined-efi.img.gz \
    "$out_dir"/*generic-squashfs-combined-efi.img \
    "$out_dir"/*generic-squashfs-combined.img.gz \
    "$out_dir"/*generic-squashfs-combined.img; do
    if [[ -f "$cand" ]]; then
      echo "$cand"
      return 0
    fi
  done
  return 1
}

find_ovmf() {
  local p
  for p in \
    /usr/share/OVMF/OVMF_CODE_4M.fd \
    /usr/share/OVMF/OVMF_CODE.fd \
    /usr/share/edk2/ovmf/OVMF_CODE.fd \
    /usr/share/qemu/OVMF.fd \
    /opt/homebrew/share/qemu/edk2-x86_64-code.fd \
    /usr/local/share/qemu/edk2-x86_64-code.fd; do
    if [[ -f "$p" ]]; then
      echo "$p"
      return 0
    fi
  done
  return 1
}

print_qemu_oneliner() {
  local img="${1:-ferroos-x86-64-generic-squashfs-combined-efi.img}"
  local accel_flags="-cpu max"
  if [[ "$(uname -s)" == "Linux" && "$(uname -m)" == "x86_64" && -w /dev/kvm ]]; then
    accel_flags="-enable-kvm -cpu host"
  fi
  cat <<EOF
# Instant 60-Second FerroOS x86_64 QEMU Boot (Web UI: http://127.0.0.1:${HTTP_PORT} | SSH: ssh -p ${SSH_PORT} root@127.0.0.1)
# First decompress if .gz: gzip -dkc ${img}.gz > ferroos-x86-64-run.img
qemu-system-x86_64 \\
  -M q35 ${accel_flags} -smp ${QEMU_CPUS} -m ${QEMU_RAM_MB} \\
  -nographic \\
  -drive file="${img}",format=raw,if=virtio \\
  -netdev user,id=wan0,hostfwd=tcp:127.0.0.1:${HTTP_PORT}-:80,hostfwd=tcp:127.0.0.1:${SSH_PORT}-:22 \\
  -device virtio-net-pci,netdev=wan0,mac=52:54:00:fe:00:01 \\
  -netdev user,id=lan0 \\
  -device virtio-net-pci,netdev=lan0,mac=52:54:00:fe:00:02
EOF
}

run_qemu() {
  command -v qemu-system-x86_64 >/dev/null 2>&1 || {
    echo "ERROR: qemu-system-x86_64 not found in PATH." >&2
    exit 1
  }
  local src_img
  src_img="$(find_image)" || {
    echo "ERROR: No built x86/64 combined image found under $OPENWRT_DIR/bin/targets/x86/64" >&2
    echo "Pass --image /path/to/combined-efi.img.gz or run: $0 build" >&2
    exit 1
  }

  local work_dir run_img
  work_dir="$(mktemp -d "${TMPDIR:-/tmp}/ferroos-x86-64-qemu.XXXXXX")"
  trap 'rm -rf "$work_dir"' EXIT
  run_img="$work_dir/ferroos-x86-64.img"

  if [[ "$src_img" == *.gz ]]; then
    echo "==> Decompressing $src_img -> $run_img ..."
    gzip -dc "$src_img" > "$run_img"
  else
    cp "$src_img" "$run_img"
  fi

  local qemu_args=(
    -M q35
    -smp "$QEMU_CPUS"
    -m "$QEMU_RAM_MB"
    -nographic
    -drive "file=$run_img,format=raw,if=virtio"
    -netdev "user,id=wan0,hostfwd=tcp:127.0.0.1:${HTTP_PORT}-:80,hostfwd=tcp:127.0.0.1:${SSH_PORT}-:22"
    -device "virtio-net-pci,netdev=wan0,mac=52:54:00:fe:00:01"
    -netdev "user,id=lan0"
    -device "virtio-net-pci,netdev=lan0,mac=52:54:00:fe:00:02"
  )

  if [[ "$(uname -s)" == "Linux" && "$(uname -m)" == "x86_64" && -w /dev/kvm ]]; then
    qemu_args+=(-enable-kvm -cpu host)
  else
    qemu_args+=(-cpu max)
  fi

  if [[ "$src_img" == *efi* ]]; then
    if ovmf="$(find_ovmf)"; then
      echo "==> Using UEFI firmware: $ovmf"
      qemu_args+=(-drive "if=pflash,format=raw,readonly=on,file=$ovmf")
    else
      echo "WARN: OVMF firmware not found; booting via hybrid GRUB BIOS/GPT." >&2
    fi
  fi

  echo "==> Booting FerroOS x86_64 in QEMU (Ctrl-A X to exit)"
  echo "    Web UI: http://127.0.0.1:${HTTP_PORT}/"
  echo "    SSH:    ssh -p ${SSH_PORT} root@127.0.0.1"
  exec qemu-system-x86_64 "${qemu_args[@]}"
}

case "$CMD" in
  prepare)  prepare_tree ;;
  build)    build_image ;;
  qemu)     run_qemu ;;
  qemu-cmd) print_qemu_oneliner "${IMAGE_PATH:-$(find_image 2>/dev/null || echo 'ferroos-x86-64-generic-squashfs-combined-efi.img')}" ;;
  help|-h|--help) usage ;;
  *) echo "Unknown command: $CMD" >&2; usage; exit 2 ;;
esac
