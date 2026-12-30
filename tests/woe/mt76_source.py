# SPDX-License-Identifier: GPL-2.0-only
"""Read-only pinned input and exact OpenWrt/ZX279133 patch replay for host tests."""
import atexit
from functools import lru_cache
import hashlib
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[2]
MT76 = ROOT / "package/kernel/mt76"
PATCHES = MT76 / "woe/patches"
MAKEFILE = (MT76 / "Makefile").read_text()
REVISION = re.search(r"^PKG_SOURCE_VERSION:=(\w+)$", MAKEFILE, re.M)[1]
DATE = re.search(r"^PKG_SOURCE_DATE:=([0-9-]+)$", MAKEFILE, re.M)[1].replace("-", ".")
DIGEST = re.search(r"^PKG_MIRROR_HASH:=(\w+)$", MAKEFILE, re.M)[1]


def apply_patch(path, work):
    result = subprocess.run(["patch", "-p1", "-f", "-F", "0", "-i", str(path)],
                            cwd=work, text=True, stdout=subprocess.PIPE,
                            stderr=subprocess.STDOUT, env={**os.environ, "LC_ALL": "C"})
    if result.returncode or re.search(r"(?i)\b(offset|fuzz|failed|rejects?)\b", result.stdout):
        raise AssertionError(f"{path.name}: {result.stdout}")


@lru_cache(maxsize=1)
def trees():
    """Use MT76_ARCHIVE (including stdin) or a clean MT76_SOURCE checkout."""
    scratch = tempfile.TemporaryDirectory(prefix="woe-source-")
    atexit.register(scratch.cleanup)
    base = Path(scratch.name) / "base"
    post = base.parent / "post"
    default = ROOT / "dl" / f"mt76-{DATE}~{REVISION[:8]}.tar.zst"
    archive = os.getenv("MT76_ARCHIVE")
    src = os.getenv("MT76_SOURCE")
    if archive or (not src and default.is_file()):
        raw = sys.stdin.buffer.read() if archive == "-" else Path(archive or default).read_bytes()
        if hashlib.sha256(raw).hexdigest() != DIGEST:
            raise AssertionError("mt76 archive does not match PKG_MIRROR_HASH")
        base.mkdir()
        subprocess.run(["tar", "-xf", "-", "--strip-components=1"], cwd=base,
                       input=subprocess.check_output(["zstd", "-dc"], input=raw), check=True)
    elif src:
        head = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=src, text=True).strip()
        if head != REVISION:
            raise AssertionError(f"expected mt76 {REVISION}, got {head}")
        # Some checkouts are partial clones. Check each tracked non-firmware
        # blob locally rather than triggering a promisor fetch through git archive.
        tree = subprocess.check_output(["git", "ls-tree", "-rz", "HEAD"], cwd=src)
        for row in tree.rstrip(b"\0").split(b"\0"):
            meta, path = row.split(b"\t", 1)
            if path.startswith(b"firmware/"):
                continue
            name = os.fsdecode(path)
            data = (Path(src) / name).read_bytes()
            blob = b"blob %d\0" % len(data) + data
            if hashlib.sha1(blob).hexdigest() != meta.split()[2].decode():
                raise AssertionError(f"unverified mt76 input: {name}")
            (base / name).parent.mkdir(parents=True, exist_ok=True)
            (base / name).write_bytes(data)
    else:
        scratch.cleanup()
        raise unittest.SkipTest("set MT76_ARCHIVE or MT76_SOURCE for pinned driver replay")
    shutil.copytree(base, post, ignore=shutil.ignore_patterns("firmware"))
    for name in ("zte_mru.c", "zte_woe.c", "zte_woe.h"):
        shutil.copyfile(MT76 / "woe" / name, post / "mt7996" / name)
    (post / "firmware/mt7996").mkdir(parents=True, exist_ok=True)
    for name in ("mt7990_rom_patch.bin", "mt7990_wm.bin"):
        shutil.copyfile(MT76 / "woe/firmware" / name, post / "firmware/mt7996" / name)
    for folder in (MT76 / "patches", PATCHES):
        for path in sorted(folder.glob("*.patch")):
            apply_patch(path, post)
    if list(post.rglob("*.rej")) or list(post.rglob("*.orig")):
        raise AssertionError("patch left a reject or backup")
    return scratch, base, post


def prepare(work):
    shutil.copytree(trees()[2], work, dirs_exist_ok=True)


def function(code, name):
    pattern = (r"^(?:static )?(?:inline )?(?:int|void|bool|unsigned long|u(?:8|16|32)|"
               r"struct \w+ \*)\s*" + re.escape(name) + r"\([^;{]*\)\n\{.*?^\}")
    found = re.search(pattern, code, re.S | re.M)
    if not found:
        raise AssertionError("Missing function " + name)
    return found[0] + "\n"


def compile_run(work, prog):
    binary = work / "test"
    subprocess.run(["cc", "-std=gnu11", "-O2", "-Wall", "-Werror",
                    "-Wno-unused-function", "-Wno-unused-parameter",
                    "-x", "c", "-", "-o", binary], input=prog, text=True, check=True)
    subprocess.run([binary], timeout=8, check=True)
