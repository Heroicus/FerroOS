#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-2.0-only
# Build and fail-closed verify a FerroOS `#![no_std]` kernel Rust relocatable
# object (`ferro_wifi_kcore.o.prebuilt` / `ferro_npu_kcore.o.prebuilt`).
#
# Usage:
#   build-ferro-kcore.sh <crate_pkg> <export_prefix> <cargo_target_dir> <target_cross> <out_prebuilt_o>
set -euo pipefail

if [ "$#" -ne 5 ]; then
  echo "Usage: $0 <crate_pkg> <export_prefix> <cargo_target_dir> <target_cross> <out_prebuilt_o>" >&2
  exit 2
fi

CRATE_PKG="$1"
EXPORT_PREFIX="$2"
CARGO_TARGET_DIR="$3"
TARGET_CROSS="$4"
OUT_PREBUILT_O="$5"

if [ -z "$CRATE_PKG" ] || [ -z "$EXPORT_PREFIX" ] || [ -z "$CARGO_TARGET_DIR" ] || [ -z "$TARGET_CROSS" ] || [ -z "$OUT_PREBUILT_O" ]; then
  echo "ERROR: All 5 arguments must be non-empty." >&2
  exit 2
fi

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
TOPDIR="$(cd "$SCRIPT_DIR/../.." && pwd)"
MANIFEST_PATH="$TOPDIR/package/zte/ferro-kcore/Cargo.toml"
RUST_TARGET="aarch64-unknown-none-softfloat"

if [ ! -f "$MANIFEST_PATH" ]; then
  echo "ERROR: Missing workspace manifest: $MANIFEST_PATH" >&2
  exit 1
fi

if [ -n "${HOME:-}" ] && [ -d "$HOME/.cargo/bin" ]; then
  case ":$PATH:" in
    *":$HOME/.cargo/bin:"*) ;;
    *) export PATH="$HOME/.cargo/bin:$PATH" ;;
  esac
fi

for tool in cargo rustc python3; do
  command -v "$tool" >/dev/null 2>&1 || {
    echo "ERROR: Required host tool not found in PATH: $tool" >&2
    exit 1
  }
done

for cross_tool in ld nm objcopy objdump readelf; do
  command -v "${TARGET_CROSS}${cross_tool}" >/dev/null 2>&1 || {
    echo "ERROR: Required cross binutils tool not found: ${TARGET_CROSS}${cross_tool}" >&2
    exit 1
  }
done

if command -v rustup >/dev/null 2>&1; then
  if ! rustup target list --installed | grep -Fxq "$RUST_TARGET"; then
    echo "ERROR: Rust target '${RUST_TARGET}' is not installed." >&2
    echo "       Install it with: rustup target add ${RUST_TARGET}" >&2
    exit 1
  fi
else
  SYSROOT="$(rustc --print sysroot)"
  if [ ! -d "$SYSROOT/lib/rustlib/$RUST_TARGET/lib" ]; then
    echo "ERROR: Rust target '${RUST_TARGET}' sysroot missing under '${SYSROOT}/lib/rustlib/${RUST_TARGET}/lib'." >&2
    echo "       Install it with: rustup target add ${RUST_TARGET}" >&2
    exit 1
  fi
fi

KCORE_RUSTFLAGS="-C target-cpu=cortex-a53 -C target-feature=-neon,-aes,-sha2 -C relocation-model=static -C code-model=small -C panic=abort -C force-unwind-tables=no -C force-frame-pointers=yes -C no-redzone=yes -C debuginfo=0"

mkdir -p "$CARGO_TARGET_DIR"
env -u CARGO_ENCODED_RUSTFLAGS \
  CARGO_TARGET_DIR="$CARGO_TARGET_DIR" \
  RUSTFLAGS="$KCORE_RUSTFLAGS" \
  cargo rustc --release --offline --locked \
    --manifest-path "$MANIFEST_PATH" \
    -p "$CRATE_PKG" \
    --target "$RUST_TARGET" \
    --crate-type staticlib

CRATE_LIB="${CRATE_PKG//-/_}"
ARCHIVE="${CARGO_TARGET_DIR}/${RUST_TARGET}/release/lib${CRATE_LIB}.a"
if [ ! -s "$ARCHIVE" ]; then
  echo "ERROR: Expected staticlib archive not produced: $ARCHIVE" >&2
  exit 1
fi

WORK_DIR="$(mktemp -d "${TMPDIR:-/tmp}/ferro-kcore.XXXXXX")"
TMP_DST=""
cleanup() {
  rm -rf -- "$WORK_DIR"
  if [ -n "$TMP_DST" ]; then
    rm -f -- "$TMP_DST"
  fi
}
trap cleanup EXIT

RAW_OBJ="$WORK_DIR/${CRATE_LIB}.raw.o"
CLEAN_OBJ="$WORK_DIR/${CRATE_LIB}.clean.o"

# Discover all global defined ${EXPORT_PREFIX}* symbols for selective relocatable linking.
EXPORTS=()
while IFS= read -r sym; do
  if [ -n "$sym" ]; then
    EXPORTS+=(-u "$sym")
  fi
done < <(
  "${TARGET_CROSS}nm" -g --defined-only --format=posix "$ARCHIVE" \
    | awk -v pfx="$EXPORT_PREFIX" '
        $0 ~ /:$/ { next }
        NF >= 2 && $2 ~ /^[A-Za-z]$/ && substr($1, 1, length(pfx)) == pfx { print $1 }
      ' \
    | LC_ALL=C sort -u
)

if [ "${#EXPORTS[@]}" -eq 0 ]; then
  echo "ERROR: No global defined symbols matching prefix '${EXPORT_PREFIX}*' found in $ARCHIVE" >&2
  exit 1
fi

"${TARGET_CROSS}ld" -r -m aarch64linux "${EXPORTS[@]}" --start-group "$ARCHIVE" --end-group -o "$RAW_OBJ"

"${TARGET_CROSS}objcopy" \
  -R .eh_frame -R .eh_frame_hdr -R .gcc_except_table \
  -w --keep-global-symbol="${EXPORT_PREFIX}*" \
  "$RAW_OBJ" "$CLEAN_OBJ"

# Enforce all 5 fail-closed ELF ABI gates on $CLEAN_OBJ.
OBJDUMP_OUT="$WORK_DIR/objdump.txt"
READELF_R_OUT="$WORK_DIR/readelf_r.txt"
NM_U_OUT="$WORK_DIR/nm_u.txt"
NM_DEF_OUT="$WORK_DIR/nm_def.txt"
READELF_S_OUT="$WORK_DIR/readelf_s.txt"

"${TARGET_CROSS}objdump" -d "$CLEAN_OBJ" > "$OBJDUMP_OUT"
"${TARGET_CROSS}readelf" -rW "$CLEAN_OBJ" > "$READELF_R_OUT"
"${TARGET_CROSS}nm" -u --format=posix "$CLEAN_OBJ" > "$NM_U_OUT"
"${TARGET_CROSS}nm" --defined-only --format=posix "$CLEAN_OBJ" > "$NM_DEF_OUT"
"${TARGET_CROSS}readelf" -SW "$CLEAN_OBJ" > "$READELF_S_OUT"

python3 -B - "$CRATE_PKG" "$EXPORT_PREFIX" "$OBJDUMP_OUT" "$READELF_R_OUT" "$NM_U_OUT" "$NM_DEF_OUT" "$READELF_S_OUT" <<'PY'
import re
import sys
from pathlib import Path

crate_pkg, export_prefix, objdump_p, reloc_p, nm_u_p, nm_def_p, sec_p = sys.argv[1:8]

objdump_txt = Path(objdump_p).read_text(encoding="utf-8", errors="replace")
reloc_txt = Path(reloc_p).read_text(encoding="utf-8", errors="replace")
nm_u_txt = Path(nm_u_p).read_text(encoding="utf-8", errors="replace")
nm_def_txt = Path(nm_def_p).read_text(encoding="utf-8", errors="replace")
sec_txt = Path(sec_p).read_text(encoding="utf-8", errors="replace")

failures = []

# ---------------------------------------------------------------------------
# Gate A: ZERO FP/NEON/Crypto instructions and ZERO SIMD/FP register operands
# Gate E: Max stack allocation `sub sp, sp, #<imm>` <= 512 bytes (no dynamic sub sp)
# ---------------------------------------------------------------------------
func_re = re.compile(r"^[0-9a-fA-F]+\s+<([^>]+)>:\s*$")
insn_re = re.compile(
    r"^\s*[0-9a-fA-F]+:\s+[0-9a-fA-F]{4,8}(?:\s+[0-9a-fA-F]{4,8})*\s+([A-Za-z0-9_.]+)(?:\s+(.*))?$"
)
forbidden_mnemonic_re = re.compile(
    r"^(?:"
    r"fmov|fadd|fsub|fmul|fdiv|fcmp|fcmpe|fccmp|fccmpe|fcvt[a-z0-9]*|"
    r"scvtf|ucvtf|fmadd|fmsub|fnmadd|fnmsub|fabs|fneg|fsqrt|fcsel|"
    r"aese|aesd|aesmc|aesimc|sha1[a-z0-9]*|sha256[a-z0-9]*|sha512[a-z0-9]*|"
    r"pmull2?|sm3[a-z0-9]*|sm4[a-z0-9]*|ld[1-4]r?|st[1-4]|dup|umov|smov|"
    r"fpcr|fpsr"
    r")$"
)
branch_only_re = re.compile(r"^(?:b|bl|b\.[a-z]+)$")
fp_sysreg_re = re.compile(r"\b(?:fpcr|fpsr)\b", re.IGNORECASE)
# Matches SIMD/FP register operands v0..v31, q0..q31, d0..d31, h0..h31, s0..s31
# (with optional lane specifier like v0.16b) after stripping symbol targets/comments.
fp_reg_re = re.compile(
    r"(?:^|[,\s\[\{])[vqdhs](?:3[01]|[12][0-9]|[0-9])(?:\.[0-9a-z]+)?(?![A-Za-z0-9_])",
    re.IGNORECASE,
)
sub_sp_imm_re = re.compile(
    r"^sp\s*,\s*sp\s*,\s*#(0x[0-9a-fA-F]+|[0-9]+)(?:\s*,\s*lsl\s*#(0x[0-9a-fA-F]+|[0-9]+))?",
    re.IGNORECASE,
)
sub_sp_reg_re = re.compile(r"^sp\s*,\s*sp\s*,\s*[wx](?:30|[12]?[0-9]|zr)\b", re.IGNORECASE)

cur_func = "<unknown>"
insn_count = 0
max_stack_alloc = 0
max_stack_func = "<none>"

for raw_line in objdump_txt.splitlines():
    fm = func_re.match(raw_line)
    if fm:
        cur_func = fm.group(1)
        continue
    im = insn_re.match(raw_line)
    if not im:
        continue
    mnemonic = im.group(1).lower()
    if mnemonic in (".word", ".short", ".byte", ".quad"):
        continue
    insn_count += 1
    raw_ops = im.group(2) or ""
    # Strip trailing comments (`// ...` or `; ...`) and PC-relative `<sym+off>`
    # annotations (including the preceding bare hex target like `b.eq d0 <fn+0xd0>`).
    ops = re.sub(r"(?://|;).*$", "", raw_ops)
    ops = re.sub(r"(?:\b[0-9a-fA-F]+\s+)?<[^>]*>", "", ops).strip()

    if forbidden_mnemonic_re.match(mnemonic):
        failures.append(f"Gate A (forbidden insn) in {cur_func}: {raw_line.strip()}")
    elif fp_sysreg_re.search(ops):
        failures.append(f"Gate A (FP sysreg) in {cur_func}: {raw_line.strip()}")
    elif not branch_only_re.match(mnemonic) and fp_reg_re.search(ops):
        failures.append(f"Gate A (SIMD/FP reg) in {cur_func}: {raw_line.strip()}")

    if mnemonic == "sub":
        sm = sub_sp_imm_re.match(ops)
        if sm:
            imm = int(sm.group(1), 0)
            shift = int(sm.group(2), 0) if sm.group(2) else 0
            alloc = imm << shift
            if alloc > max_stack_alloc:
                max_stack_alloc = alloc
                max_stack_func = cur_func
            if alloc > 512:
                failures.append(
                    f"Gate E (stack alloc {alloc} B > 512 B) in {cur_func}: {raw_line.strip()}"
                )
        elif sub_sp_reg_re.match(ops):
            failures.append(
                f"Gate E (dynamic stack alloc) in {cur_func}: {raw_line.strip()}"
            )

if insn_count == 0:
    failures.append("Gate A/E: objdump disassembly contained 0 instructions")

# ---------------------------------------------------------------------------
# Gate B: Relocations strictly within Linux arm64 apply_relocate_add() whitelist
#         and ZERO GOT/TLS/PLT relocations.
# ---------------------------------------------------------------------------
forbidden_reloc_re = re.compile(r"(?:_GOT_|_TLS_|_TLSDESC_|JUMP_SLOT|GLOB_DAT|RELATIVE|_PLT_|PLT32)")
allowed_arm64_relocs = {
    "R_AARCH64_NONE",
    "R_AARCH64_ABS64",
    "R_AARCH64_ABS32",
    "R_AARCH64_ABS16",
    "R_AARCH64_PREL64",
    "R_AARCH64_PREL32",
    "R_AARCH64_PREL16",
    "R_AARCH64_MOVW_UABS_G0",
    "R_AARCH64_MOVW_UABS_G0_NC",
    "R_AARCH64_MOVW_UABS_G1",
    "R_AARCH64_MOVW_UABS_G1_NC",
    "R_AARCH64_MOVW_UABS_G2",
    "R_AARCH64_MOVW_UABS_G2_NC",
    "R_AARCH64_MOVW_UABS_G3",
    "R_AARCH64_MOVW_SABS_G0",
    "R_AARCH64_MOVW_SABS_G1",
    "R_AARCH64_MOVW_SABS_G2",
    "R_AARCH64_ADR_PREL_LO21",
    "R_AARCH64_ADR_PREL_PG_HI21",
    "R_AARCH64_ADR_PREL_PG_HI21_NC",
    "R_AARCH64_ADD_ABS_LO12_NC",
    "R_AARCH64_LDST8_ABS_LO12_NC",
    "R_AARCH64_LDST16_ABS_LO12_NC",
    "R_AARCH64_LDST32_ABS_LO12_NC",
    "R_AARCH64_LDST64_ABS_LO12_NC",
    "R_AARCH64_LDST128_ABS_LO12_NC",
    "R_AARCH64_TSTBR14",
    "R_AARCH64_CONDBR19",
    "R_AARCH64_JUMP26",
    "R_AARCH64_CALL26",
    "R_AARCH64_MOVW_PREL_G0",
    "R_AARCH64_MOVW_PREL_G0_NC",
    "R_AARCH64_MOVW_PREL_G1",
    "R_AARCH64_MOVW_PREL_G1_NC",
    "R_AARCH64_MOVW_PREL_G2",
    "R_AARCH64_MOVW_PREL_G2_NC",
    "R_AARCH64_MOVW_PREL_G3",
}
reloc_line_re = re.compile(r"^\s*[0-9a-fA-F]+\s+[0-9a-fA-F]+\s+(R_[A-Z0-9_]+)\b")
for raw_line in reloc_txt.splitlines():
    rm = reloc_line_re.match(raw_line)
    if not rm:
        continue
    rtype = rm.group(1)
    if forbidden_reloc_re.search(rtype) or rtype not in allowed_arm64_relocs:
        failures.append(f"Gate B (disallowed relocation {rtype}): {raw_line.strip()}")

# ---------------------------------------------------------------------------
# Gate C: Undefined symbols strictly within {memcpy, memmove, memset, memcmp,
#         bcmp, ${EXPORT_PREFIX}*}, rejecting ${EXPORT_PREFIX}kcore_panic
#         (undefined or defined panic symbol leakage).
# ---------------------------------------------------------------------------
panic_sym = f"{export_prefix}kcore_panic"
allowed_undef = {"memcpy", "memmove", "memset", "memcmp", "bcmp"}
for raw_line in nm_u_txt.splitlines():
    parts = raw_line.split()
    if not parts:
        continue
    sym = parts[0]
    if sym.endswith(":"):
        continue
    if sym == panic_sym:
        failures.append(f"Gate C (panic symbol leakage in undefined symbols): {sym}")
    elif sym not in allowed_undef and not sym.startswith(export_prefix):
        failures.append(f"Gate C (disallowed undefined symbol): {sym}")
for raw_line in nm_def_txt.splitlines():
    parts = raw_line.split()
    if not parts:
        continue
    sym = parts[0]
    if sym.endswith(":"):
        continue
    if sym == panic_sym:
        failures.append(f"Gate C (panic symbol leakage in defined symbols): {sym}")

# ---------------------------------------------------------------------------
# Gate D: ZERO .eh_frame, .eh_frame_hdr, .BTF, or WAX (writable+executable)
#         sections.
# ---------------------------------------------------------------------------
sec_line_re = re.compile(
    r"^\s*\[\s*(\d+)\]\s+(\S+)\s+\S+\s+[0-9a-fA-F]+\s+[0-9a-fA-F]+\s+[0-9a-fA-F]+\s+[0-9a-fA-F]+\s+(?:([A-Za-z]+)\s+)?\d+\s+\d+\s+\d+\s*$"
)
forbidden_sections = {".eh_frame", ".eh_frame_hdr", ".gcc_except_table", ".BTF", ".rela.eh_frame"}
sec_count = 0
for raw_line in sec_txt.splitlines():
    sm = sec_line_re.match(raw_line)
    if not sm:
        continue
    idx = int(sm.group(1))
    if idx == 0:
        continue
    sec_count += 1
    name = sm.group(2)
    flags = sm.group(3) or ""
    if (
        name in forbidden_sections
        or name.startswith(".eh_frame.")
        or name.startswith(".BTF.")
        or name.startswith(".rela.eh_frame")
    ):
        failures.append(f"Gate D (forbidden section {name}): {raw_line.strip()}")
    if "W" in flags and "X" in flags:
        failures.append(f"Gate D (writable+executable section {name} flags={flags}): {raw_line.strip()}")

if sec_count == 0:
    failures.append("Gate D: readelf -SW produced 0 parseable ELF sections")

if failures:
    sys.stderr.write(f"ERROR: ferro-kcore ELF ABI gate FAILED for {crate_pkg} ({len(failures)} issue(s)):\n")
    for item in failures[:40]:
        sys.stderr.write(f"  - {item}\n")
    if len(failures) > 40:
        sys.stderr.write(f"  ... and {len(failures) - 40} more\n")
    sys.exit(1)

print(
    f"ferro-kcore: ELF ABI gates A-E PASSED for {crate_pkg} "
    f"(insns={insn_count}, sections={sec_count}, max_stack={max_stack_alloc}B in {max_stack_func})"
)
PY

mkdir -p "$(dirname "$OUT_PREBUILT_O")"
if [ -f "$OUT_PREBUILT_O" ] && cmp -s "$CLEAN_OBJ" "$OUT_PREBUILT_O"; then
  echo "ferro-kcore: ${CRATE_PKG} unchanged (${OUT_PREBUILT_O})"
else
  TMP_DST="${OUT_PREBUILT_O}.tmp.$$"
  install -m 0644 "$CLEAN_OBJ" "$TMP_DST"
  mv -f "$TMP_DST" "$OUT_PREBUILT_O"
  TMP_DST=""
  echo "ferro-kcore: installed ${CRATE_PKG} -> ${OUT_PREBUILT_O}"
fi
