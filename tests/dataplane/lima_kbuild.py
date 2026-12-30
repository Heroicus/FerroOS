# SPDX-License-Identifier: GPL-2.0-only
"""Read a configured ZX279133 build as one unit: flags, headers, GCC and sources."""
from functools import lru_cache
import os
from pathlib import Path
import re
import shlex
import subprocess
from typing import NamedTuple


LIMA_VM = os.environ.get("ZWRT_LIMA_VM", "zwrt-build")
LINUX = Path(__file__).resolve().parents[2] / "target/linux"


class Build(NamedTuple):
    kernel: str
    staging: str
    gcc: str
    tarball: str
    version: str


@lru_cache(maxsize=1)
def lima_build() -> Build:
    # Use the host checkout's pin. Never mix an old /tmp out-of-tree kbuild
    # with whatever kernel headers happen to exist on the guest.
    makefile = (LINUX / "zte/Makefile").read_text()
    series = re.search(r"^KERNEL_PATCHVER\s*:=\s*([0-9.]+)$", makefile, re.M)[1]
    pin = (LINUX / "generic" / ("kernel-" + series)).read_text()
    version = series + re.search(rf"^LINUX_VERSION-{re.escape(series)}\s*=\s*(\.\d+)$", pin, re.M)[1]
    digest = re.search(rf"^LINUX_KERNEL_HASH-{re.escape(version)}\s*=\s*([0-9a-f]{{64}})$", pin, re.M)[1]
    root = os.environ.get("ZWRT_LIMA_ROOT")
    probe = rf"""
set -euo pipefail
cd {shlex.quote(root) if root else '"$HOME/zwrt-310"'}
export STAGING_DIR="$PWD/staging_dir"
k="$PWD/build_dir/target-aarch64_cortex-a53_musl/linux-zte_zx279133/linux-{version}"
archive="$PWD/dl/linux-{version}.tar.xz"
test "$(cat "$k/include/config/kernel.release")" = "{version}"
grep -qx 'CONFIG_ARM64=y' "$k/.config"
test -s "$k/include/generated/autoconf.h"
test -s "$k/include/linux/compiler-version.h"
grep -q '^savedcmd_drivers/net/tun.o := aarch64-openwrt-linux-musl-gcc ' "$k/drivers/net/.tun.o.cmd"
cc=$(sed -n 's/^CONFIG_CC_VERSION_TEXT="\(.*\)"$/\1/p' "$k/.config")
gcc=
for candidate in "$STAGING_DIR"/toolchain-aarch64_cortex-a53_gcc-*_musl/bin/aarch64-openwrt-linux-musl-gcc; do
    test -x "$candidate" || continue
    test "$("$candidate" --version | sed -n '1p')" = "$cc" || continue
    test -z "$gcc" || exit 2
    gcc="$candidate"
done
test -n "$gcc"
printf '%s  %s\n' '{digest}' "$archive" | sha256sum -c --status -
printf '%s\n' "$k" "$STAGING_DIR" "$gcc" "$archive"
"""
    res = subprocess.run(["limactl", "shell", LIMA_VM, "bash", "-lc", probe],
                         text=True, capture_output=True)
    if res.returncode:
        raise RuntimeError(f"{LIMA_VM}: expected a matched ZX279133 Linux {version} "
                           f"build, compiler and source tarball: {res.stderr.strip()}")
    return Build(*res.stdout.splitlines(), version)
