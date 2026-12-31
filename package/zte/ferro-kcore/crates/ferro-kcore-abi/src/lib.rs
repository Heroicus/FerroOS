// SPDX-License-Identifier: GPL-2.0-only
//! Shared `#![no_std]` ABI constants, bit-packing, ring-wrap, and monotonic
//! timestamp primitives for FerroOS kernel-space Rust crates (`ferro-wifi-kcore`
//! and `ferro-npu-kcore`).

#![no_std]

#[cfg(test)]
extern crate std;

/// Shared kernel-core ABI contract version.
pub const KCORE_ABI_VERSION: u32 = 1;

/// Linux negative `-errno` status codes (`asm-generic/errno*.h`) returned
/// directly across the C/Rust kernel FFI boundary.
pub mod errno {
    pub const OK: i32 = 0;
    pub const EPERM: i32 = -1;
    pub const ENOENT: i32 = -2;
    pub const EIO: i32 = -5;
    pub const EAGAIN: i32 = -11;
    pub const ENOMEM: i32 = -12;
    pub const EBUSY: i32 = -16;
    pub const EINVAL: i32 = -22;
    pub const ENOSPC: i32 = -28;
    pub const EOPNOTSUPP: i32 = -95;
    pub const ESTALE: i32 = -116;
    pub const EUCLEAN: i32 = -117;

    /// Returns `true` if `rc` represents a negative Linux errno value.
    #[inline]
    pub const fn is_err(rc: i32) -> bool {
        rc < 0
    }
}

pub use errno::*;

/// Panic-free bitfield packing/extraction and integer helpers mirroring
/// Linux `BIT()`, `GENMASK()`, `FIELD_GET()`, and `FIELD_PREP()`.
pub mod bits {
    /// Returns `1u32 << n`, or `0` if `n >= 32`.
    #[inline]
    pub const fn bit_u32(n: u32) -> u32 {
        if n >= 32 {
            0
        } else {
            1u32 << n
        }
    }

    /// Returns `1u64 << n`, or `0` if `n >= 64`.
    #[inline]
    pub const fn bit_u64(n: u32) -> u64 {
        if n >= 64 {
            0
        } else {
            1u64 << n
        }
    }

    /// Inclusive contiguous bitmask `[lo..=hi]`, returning `0` on invalid bounds.
    #[inline]
    pub const fn genmask_u32(hi: u32, lo: u32) -> u32 {
        if hi >= 32 || lo > hi {
            return 0;
        }
        let width = hi - lo + 1;
        let ones = if width == 32 {
            u32::MAX
        } else {
            (1u32 << width) - 1
        };
        ones << lo
    }

    /// Inclusive contiguous 64-bit bitmask `[lo..=hi]`, returning `0` on invalid bounds.
    #[inline]
    pub const fn genmask_u64(hi: u32, lo: u32) -> u64 {
        if hi >= 64 || lo > hi {
            return 0;
        }
        let width = hi - lo + 1;
        let ones = if width == 64 {
            u64::MAX
        } else {
            (1u64 << width) - 1
        };
        ones << lo
    }

    /// Extracts the bitfield covered by `mask` from `word` (`FIELD_GET`).
    #[inline]
    pub const fn field_get_u32(word: u32, mask: u32) -> u32 {
        if mask == 0 {
            0
        } else {
            (word & mask) >> mask.trailing_zeros()
        }
    }

    /// Shifts and masks `val` into the bitfield position of `mask` (`FIELD_PREP`).
    #[inline]
    pub const fn field_prep_u32(mask: u32, val: u32) -> u32 {
        if mask == 0 {
            0
        } else {
            val.wrapping_shl(mask.trailing_zeros()) & mask
        }
    }

    /// Replaces the bitfield covered by `mask` in `word` with `val`.
    #[inline]
    pub const fn field_put_u32(word: u32, mask: u32, val: u32) -> u32 {
        (word & !mask) | field_prep_u32(mask, val)
    }

    /// Extracts the 64-bit bitfield covered by `mask` from `word`.
    #[inline]
    pub const fn field_get_u64(word: u64, mask: u64) -> u64 {
        if mask == 0 {
            0
        } else {
            (word & mask) >> mask.trailing_zeros()
        }
    }

    /// Shifts and masks `val` into the 64-bit bitfield position of `mask`.
    #[inline]
    pub const fn field_prep_u64(mask: u64, val: u64) -> u64 {
        if mask == 0 {
            0
        } else {
            val.wrapping_shl(mask.trailing_zeros()) & mask
        }
    }

    /// Replaces the 64-bit bitfield covered by `mask` in `word` with `val`.
    #[inline]
    pub const fn field_put_u64(word: u64, mask: u64, val: u64) -> u64 {
        (word & !mask) | field_prep_u64(mask, val)
    }

    /// Clamps `val` to `[min, max]` (if `min > max`, returns `min`).
    #[inline]
    pub const fn clamp_u32(val: u32, min: u32, max: u32) -> u32 {
        if val < min {
            min
        } else if val > max {
            max
        } else {
            val
        }
    }

    /// Clamps `val` to `[min, max]` (if `min > max`, returns `min`).
    #[inline]
    pub const fn clamp_u64(val: u64, min: u64, max: u64) -> u64 {
        if val < min {
            min
        } else if val > max {
            max
        } else {
            val
        }
    }

    /// Overflow-safe ceiling division `ceil(n / d)`; returns `0` if `d == 0`.
    #[inline]
    pub const fn div_round_up_u32(n: u32, d: u32) -> u32 {
        if d == 0 || n == 0 {
            0
        } else {
            ((n - 1) / d) + 1
        }
    }

    /// Overflow-safe 64-bit ceiling division `ceil(n / d)`; returns `0` if `d == 0`.
    #[inline]
    pub const fn div_round_up_u64(n: u64, d: u64) -> u64 {
        if d == 0 || n == 0 {
            0
        } else {
            ((n - 1) / d) + 1
        }
    }

    /// Rounds `val` up to the next multiple of power-of-two `align`.
    /// Returns `val` unchanged if `align` is not a power of two.
    #[inline]
    pub const fn align_up_u32(val: u32, align: u32) -> u32 {
        if !align.is_power_of_two() {
            return val;
        }
        let mask = align - 1;
        val.saturating_add(mask) & !mask
    }

    /// Rounds 64-bit `val` up to the next multiple of power-of-two `align`.
    /// Returns `val` unchanged if `align` is not a power of two.
    #[inline]
    pub const fn align_up_u64(val: u64, align: u64) -> u64 {
        if !align.is_power_of_two() {
            return val;
        }
        let mask = align - 1;
        val.saturating_add(mask) & !mask
    }
}

/// Panic-free ring-buffer wrap arithmetic (both power-of-two and non-power-of-two
/// such as 7168-entry WOE pools) and modular sequence-number helpers.
pub mod ring {
    /// Next index in a power-of-two ring of `size` entries (`0` if `size == 0`).
    #[inline]
    pub const fn ring_next_pow2(idx: u32, size: u32) -> u32 {
        if size == 0 {
            0
        } else {
            idx.wrapping_add(1) & (size - 1)
        }
    }

    /// Advances `idx` by `delta` in a power-of-two ring (`0` if `size == 0`).
    #[inline]
    pub const fn ring_advance_pow2(idx: u32, delta: u32, size: u32) -> u32 {
        if size == 0 {
            0
        } else {
            idx.wrapping_add(delta) & (size - 1)
        }
    }

    /// Number of occupied slots between producer `prod` and consumer `cons`
    /// in a power-of-two ring.
    #[inline]
    pub const fn ring_used_pow2(prod: u32, cons: u32, size: u32) -> u32 {
        if size == 0 {
            0
        } else {
            prod.wrapping_sub(cons) & (size - 1)
        }
    }

    /// Number of free producer slots (keeping 1 sentinel slot) in a power-of-two ring.
    #[inline]
    pub const fn ring_free_pow2(prod: u32, cons: u32, size: u32) -> u32 {
        if size <= 1 {
            0
        } else {
            (size - 1).saturating_sub(ring_used_pow2(prod, cons, size))
        }
    }

    /// Division-free next index for arbitrary ring size (including non-power-of-two).
    #[inline]
    pub const fn ring_next(idx: u32, size: u32) -> u32 {
        if size == 0 {
            return 0;
        }
        let cur = if idx >= size { idx % size } else { idx };
        let next = cur + 1;
        if next >= size {
            0
        } else {
            next
        }
    }

    /// Division-free previous index for arbitrary ring size.
    #[inline]
    pub const fn ring_prev(idx: u32, size: u32) -> u32 {
        if size == 0 {
            return 0;
        }
        let cur = if idx >= size { idx % size } else { idx };
        if cur == 0 {
            size - 1
        } else {
            cur - 1
        }
    }

    /// Advances `idx` by `delta` modulo arbitrary `size` (`0` if `size == 0`).
    #[inline]
    pub const fn ring_advance(idx: u32, delta: u32, size: u32) -> u32 {
        if size == 0 {
            return 0;
        }
        let sum = (idx as u64) + (delta as u64);
        (sum % (size as u64)) as u32
    }

    /// Forward modular distance from `from` to `to` in a ring of `size` entries.
    #[inline]
    pub const fn ring_dist(from: u32, to: u32, size: u32) -> u32 {
        if size == 0 {
            return 0;
        }
        let f = if from >= size { from % size } else { from };
        let t = if to >= size { to % size } else { to };
        if t >= f {
            t - f
        } else {
            size - f + t
        }
    }

    /// Occupied slots between producer `prod` and consumer `cons` for arbitrary `size`.
    #[inline]
    pub const fn ring_used(prod: u32, cons: u32, size: u32) -> u32 {
        ring_dist(cons, prod, size)
    }

    /// Free producer slots (keeping 1 sentinel slot) for arbitrary `size`.
    #[inline]
    pub const fn ring_free(prod: u32, cons: u32, size: u32) -> u32 {
        if size <= 1 {
            0
        } else {
            (size - 1).saturating_sub(ring_used(prod, cons, size))
        }
    }

    /// Signed 12-bit modular difference `(a - b)` in `-2048..=2047`
    /// (for 802.11 Block-Ack / RRO sequence numbers).
    #[inline]
    pub const fn seq12_diff(a: u16, b: u16) -> i16 {
        let d = (a.wrapping_sub(b)) & 0x0fff;
        if d >= 0x0800 {
            (d as i16) - 0x1000
        } else {
            d as i16
        }
    }

    /// Returns `true` if 32-bit monotonic sequence/epoch `a` is strictly after `b`.
    #[inline]
    pub const fn seq32_after(a: u32, b: u32) -> bool {
        (b.wrapping_sub(a) as i32) < 0
    }

    /// Returns `true` if 32-bit monotonic sequence/epoch `a` is strictly before `b`.
    #[inline]
    pub const fn seq32_before(a: u32, b: u32) -> bool {
        seq32_after(b, a)
    }

    /// Returns `true` if 32-bit monotonic sequence/epoch `a` is at or after `b`.
    #[inline]
    pub const fn seq32_after_eq(a: u32, b: u32) -> bool {
        (a.wrapping_sub(b) as i32) >= 0
    }
}

/// Monotonic wrap-safe timestamp comparisons and unit conversions mirroring
/// Linux `time_after()` / `time_after64()`.
pub mod time {
    /// Returns `true` if monotonic timestamp `a` is strictly after `b` (wrap-safe).
    #[inline]
    pub const fn time_after_u64(a: u64, b: u64) -> bool {
        (b.wrapping_sub(a) as i64) < 0
    }

    /// Returns `true` if monotonic timestamp `a` is strictly before `b` (wrap-safe).
    #[inline]
    pub const fn time_before_u64(a: u64, b: u64) -> bool {
        time_after_u64(b, a)
    }

    /// Returns `true` if monotonic timestamp `a` is at or after `b` (wrap-safe).
    #[inline]
    pub const fn time_after_eq_u64(a: u64, b: u64) -> bool {
        (a.wrapping_sub(b) as i64) >= 0
    }

    /// Returns `true` if monotonic timestamp `a` is at or before `b` (wrap-safe).
    #[inline]
    pub const fn time_before_eq_u64(a: u64, b: u64) -> bool {
        time_after_eq_u64(b, a)
    }

    /// Wrap-safe elapsed ticks from `since` to `now`; returns `0` if `now` is before `since`.
    #[inline]
    pub const fn elapsed_u64(now: u64, since: u64) -> u64 {
        let diff = now.wrapping_sub(since) as i64;
        if diff <= 0 {
            0
        } else {
            diff as u64
        }
    }

    /// Returns `true` if at least `ttl` ticks have elapsed from `start` to `now`.
    #[inline]
    pub const fn expired_u64(now: u64, start: u64, ttl: u64) -> bool {
        elapsed_u64(now, start) >= ttl
    }

    /// Returns `true` if 32-bit monotonic timestamp `a` is strictly after `b` (wrap-safe).
    #[inline]
    pub const fn time_after_u32(a: u32, b: u32) -> bool {
        (b.wrapping_sub(a) as i32) < 0
    }

    /// Returns `true` if 32-bit monotonic timestamp `a` is strictly before `b` (wrap-safe).
    #[inline]
    pub const fn time_before_u32(a: u32, b: u32) -> bool {
        time_after_u32(b, a)
    }

    /// Returns `true` if 32-bit monotonic timestamp `a` is at or after `b` (wrap-safe).
    #[inline]
    pub const fn time_after_eq_u32(a: u32, b: u32) -> bool {
        (a.wrapping_sub(b) as i32) >= 0
    }

    /// Returns `true` if 32-bit monotonic timestamp `a` is at or before `b` (wrap-safe).
    #[inline]
    pub const fn time_before_eq_u32(a: u32, b: u32) -> bool {
        time_after_eq_u32(b, a)
    }

    /// Wrap-safe 32-bit elapsed ticks from `since` to `now`; returns `0` if `now` is before `since`.
    #[inline]
    pub const fn elapsed_u32(now: u32, since: u32) -> u32 {
        let diff = now.wrapping_sub(since) as i32;
        if diff <= 0 {
            0
        } else {
            diff as u32
        }
    }

    /// Returns `true` if at least `ttl` 32-bit ticks have elapsed from `start` to `now`.
    #[inline]
    pub const fn expired_u32(now: u32, start: u32, ttl: u32) -> bool {
        elapsed_u32(now, start) >= ttl
    }

    /// Converts nanoseconds to microseconds (truncating toward zero).
    #[inline]
    pub const fn ns_to_us(ns: u64) -> u64 {
        ns / 1_000
    }

    /// Converts microseconds to nanoseconds (saturating).
    #[inline]
    pub const fn us_to_ns(us: u64) -> u64 {
        us.saturating_mul(1_000)
    }

    /// Converts milliseconds to microseconds (saturating).
    #[inline]
    pub const fn ms_to_us(ms: u64) -> u64 {
        ms.saturating_mul(1_000)
    }

    /// Converts milliseconds to nanoseconds (saturating).
    #[inline]
    pub const fn ms_to_ns(ms: u64) -> u64 {
        ms.saturating_mul(1_000_000)
    }
}

#[cfg(test)]
mod tests {
    use super::bits::*;
    use super::errno::*;
    use super::ring::*;
    use super::time::*;
    use super::KCORE_ABI_VERSION;

    #[test]
    fn errno_values_match_linux_asm_generic() {
        assert_eq!(KCORE_ABI_VERSION, 1);
        assert_eq!(OK, 0);
        assert!(!is_err(OK));
        assert_eq!(EPERM, -1);
        assert_eq!(ENOENT, -2);
        assert_eq!(EIO, -5);
        assert_eq!(EAGAIN, -11);
        assert_eq!(ENOMEM, -12);
        assert_eq!(EBUSY, -16);
        assert_eq!(EINVAL, -22);
        assert_eq!(ENOSPC, -28);
        assert_eq!(EOPNOTSUPP, -95);
        assert_eq!(ESTALE, -116);
        assert_eq!(EUCLEAN, -117);
        assert!(is_err(EINVAL));
        assert!(is_err(EUCLEAN));
    }

    #[test]
    fn bit_packing_and_edge_cases() {
        assert_eq!(bit_u32(0), 1);
        assert_eq!(bit_u32(31), 0x8000_0000);
        assert_eq!(bit_u32(32), 0);
        assert_eq!(bit_u64(63), 1u64 << 63);
        assert_eq!(bit_u64(64), 0);

        assert_eq!(genmask_u32(31, 0), u32::MAX);
        assert_eq!(genmask_u32(7, 4), 0x0000_00f0);
        assert_eq!(genmask_u32(4, 7), 0);
        assert_eq!(genmask_u32(32, 0), 0);

        assert_eq!(genmask_u64(63, 0), u64::MAX);
        assert_eq!(genmask_u64(39, 32), 0x0000_00ff_0000_0000);
        assert_eq!(genmask_u64(64, 0), 0);

        let mask = genmask_u32(15, 8);
        assert_eq!(field_prep_u32(mask, 0x1ab), 0x0000_ab00);
        assert_eq!(field_get_u32(0x1234_ab56, mask), 0xab);
        assert_eq!(field_put_u32(0x1234_0056, mask, 0xcd), 0x1234_cd56);
        assert_eq!(field_get_u32(0xffff_ffff, 0), 0);
        assert_eq!(field_prep_u32(0, 0x55), 0);

        let mask64 = genmask_u64(47, 40);
        assert_eq!(field_prep_u64(mask64, 0x3f), 0x0000_3f00_0000_0000);
        assert_eq!(field_get_u64(0x0012_3f00_0000_0000, mask64), 0x3f);
        assert_eq!(
            field_put_u64(0x0012_0000_0000_0001, mask64, 0xaa),
            0x0012_aa00_0000_0001
        );

        assert_eq!(clamp_u32(5, 10, 20), 10);
        assert_eq!(clamp_u32(25, 10, 20), 20);
        assert_eq!(clamp_u64(15, 10, 20), 15);
        assert_eq!(div_round_up_u32(0, 8), 0);
        assert_eq!(div_round_up_u32(10, 0), 0);
        assert_eq!(div_round_up_u32(17, 8), 3);
        assert_eq!(div_round_up_u64(u64::MAX, 2), (1u64 << 63));
        assert_eq!(align_up_u32(13, 8), 16);
        assert_eq!(align_up_u32(13, 6), 13);
        assert_eq!(align_up_u64(65, 64), 128);
    }

    #[test]
    fn ring_wrap_pow2_and_non_pow2() {
        assert_eq!(ring_next_pow2(15, 16), 0);
        assert_eq!(ring_advance_pow2(14, 5, 16), 3);
        assert_eq!(ring_used_pow2(2, 14, 16), 4);
        assert_eq!(ring_free_pow2(2, 14, 16), 11);
        assert_eq!(ring_free_pow2(0, 0, 16), 15);

        // Non-power-of-two WOE pool size (7168)
        assert_eq!(ring_next(7167, 7168), 0);
        assert_eq!(ring_prev(0, 7168), 7167);
        assert_eq!(ring_advance(7165, 10, 7168), 7);
        assert_eq!(ring_dist(7160, 5, 7168), 13);
        assert_eq!(ring_used(5, 7160, 7168), 13);
        assert_eq!(ring_free(5, 7160, 7168), 7167 - 13);
        assert_eq!(ring_next(0, 0), 0);
        assert_eq!(ring_free(0, 0, 1), 0);

        // 12-bit 802.11 SN wraparound
        assert_eq!(seq12_diff(2, 4094), 4);
        assert_eq!(seq12_diff(4094, 2), -4);
        assert_eq!(seq12_diff(2047, 0), 2047);
        assert_eq!(seq12_diff(2048, 0), -2048);

        // 32-bit epoch wraparound
        assert!(seq32_after(1, u32::MAX));
        assert!(seq32_before(u32::MAX, 1));
        assert!(seq32_after_eq(u32::MAX, u32::MAX));
    }

    #[test]
    fn monotonic_timestamps_handle_wraparound() {
        let near_max_64 = u64::MAX - 50;
        let wrapped_64 = 49u64;
        assert!(time_after_u64(wrapped_64, near_max_64));
        assert!(time_before_u64(near_max_64, wrapped_64));
        assert!(time_after_eq_u64(wrapped_64, wrapped_64));
        assert!(time_before_eq_u64(near_max_64, wrapped_64));
        assert_eq!(elapsed_u64(wrapped_64, near_max_64), 100);
        assert_eq!(elapsed_u64(near_max_64, wrapped_64), 0);
        assert!(expired_u64(wrapped_64, near_max_64, 100));
        assert!(!expired_u64(wrapped_64, near_max_64, 101));

        let near_max_32 = u32::MAX - 9;
        let wrapped_32 = 5u32;
        assert!(time_after_u32(wrapped_32, near_max_32));
        assert!(time_before_u32(near_max_32, wrapped_32));
        assert_eq!(elapsed_u32(wrapped_32, near_max_32), 15);
        assert_eq!(elapsed_u32(near_max_32, wrapped_32), 0);
        assert!(expired_u32(wrapped_32, near_max_32, 15));
        assert!(!expired_u32(wrapped_32, near_max_32, 16));

        assert_eq!(ns_to_us(15_999), 15);
        assert_eq!(us_to_ns(15), 15_000);
        assert_eq!(ms_to_us(24), 24_000);
        assert_eq!(ms_to_ns(4), 4_000_000);
    }
}
