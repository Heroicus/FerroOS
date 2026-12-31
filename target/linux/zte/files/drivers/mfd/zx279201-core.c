// SPDX-License-Identifier: GPL-2.0-only
/*
 * zx279201-core.c — Kbuild multi-object bridge for `zx279201.ko`.
 *
 * Allows `zx279201-y` to link the main companion MFD driver alongside
 * `zx279201-fttr-kcore-shim.o` and `ferro_fttr_kcore.o` while keeping the
 * exact `drivers/mfd/zx279201.ko` module filename required by
 * `kmod-zte-zx279201`, avoiding a recursive `zx279201.o` self-dependency in
 * Kbuild, and preserving `drivers/mfd/zx279201.c` in place for patches
 * 433..783 and 996.
 */

#include "zx279201.c"
