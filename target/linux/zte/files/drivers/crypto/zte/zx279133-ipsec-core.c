// SPDX-License-Identifier: GPL-2.0-only
/*
 * zx279133-ipsec-core.c — Kbuild multi-object bridge for `zx279133-ipsec`.
 *
 * Allows `zx279133-ipsec-y` to link the main BTTL SEC driver alongside
 * `zx279133-sec-kcore-shim.o` and `ferro_sec_kcore.o` for both built-in (`=y`)
 * and modular (`=m`) builds without triggering a recursive `zx279133-ipsec.o`
 * self-dependency in Kbuild while preserving `drivers/crypto/zte/zx279133-ipsec.c`
 * in place for patches 257..268 and 994.
 */

#include "zx279133-ipsec.c"
