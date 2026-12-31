// SPDX-License-Identifier: GPL-2.0-only
//! Hardware SA / session slot allocator with monotonic `epoch` + refcounting
//! UAF fence, 20-algorithm BTTL SEC `[PD | KHB]` hardware descriptor encoder
//! matching `zx279133-ipsec.c`, and explicit volatile key zeroization.
//!
//! Strictly `#![no_std]`, zero heap allocation, zero panicking indexing, and
//! zero ARMv8 Crypto/NEON intrinsics.

use core::ptr;
use core::sync::atomic::{compiler_fence, Ordering};

use crate::pd_sched::{
    PD_DIR_DEC, PD_DIR_ENC, ZX_CTX_AAD_MAX, ZX_CTX_AAD_OFFSET, ZX_CTX_DYNAMIC_OFFSET,
    ZX_CTX_DYNAMIC_SIZE, ZX_CTX_KEY_MAX, ZX_CTX_STATIC_OFFSET, ZX_CTX_STATIC_SIZE, ZX_DESC_STRIDE,
    ZX_MAX_PKT_LEN, ZX_PD1_BASE, ZX_PD_SIZE, ZX_RING_SLOTS,
};
use crate::{
    FERRO_SEC_EBUSY, FERRO_SEC_EINVAL, FERRO_SEC_ENOENT, FERRO_SEC_ENOSPC, FERRO_SEC_EOPNOTSUPP,
    FERRO_SEC_ESTALE, FERRO_SEC_OK,
};

// ---------------------------------------------------------------------------
// Hardware Cipher / Auth / KHB Constants (matching zx279133-ipsec.c verbatim)
// ---------------------------------------------------------------------------

pub const ZX_CIPHER_NONE: u8 = 0x00;
pub const ZX_CIPHER_AES_CTR: u8 = 0x11;
pub const ZX_CIPHER_AES_CBC: u8 = 0x12;
pub const ZX_CIPHER_AES_GCM: u8 = 0x14;

pub const ZX_AUTH_NONE: u8 = 0x00;
pub const ZX_AUTH_HMAC_SHA1: u8 = 0x41;
pub const ZX_AUTH_HMAC_SHA224: u8 = 0x42;
pub const ZX_AUTH_HMAC_SHA256: u8 = 0x44;
pub const ZX_AUTH_HMAC_SHA384: u8 = 0x45;
pub const ZX_AUTH_HMAC_SHA512: u8 = 0x46;

pub const ZX_KHB_CIPHER_ONLY_ENC: u8 = 0x40;
pub const ZX_KHB_CIPHER_ONLY_DEC: u8 = 0x41;
pub const ZX_KHB_AUTHENC_ENC: u8 = 0x60;
pub const ZX_KHB_AUTHENC_DEC: u8 = 0x91;
pub const ZX_KHB_HASH_ONLY: u8 = 0x80;

// ---------------------------------------------------------------------------
// 20-Algorithm Registry IDs
// ---------------------------------------------------------------------------

pub const SA_ALG_NONE: u8 = 0;
pub const SA_ALG_AES_128_GCM: u8 = 1;
pub const SA_ALG_AES_192_GCM: u8 = 2;
pub const SA_ALG_AES_256_GCM: u8 = 3;
pub const SA_ALG_AES_128_CBC: u8 = 4;
pub const SA_ALG_AES_192_CBC: u8 = 5;
pub const SA_ALG_AES_256_CBC: u8 = 6;
pub const SA_ALG_AES_128_CTR: u8 = 7;
pub const SA_ALG_AES_192_CTR: u8 = 8;
pub const SA_ALG_AES_256_CTR: u8 = 9;
pub const SA_ALG_CHACHA20_POLY1305: u8 = 10;
pub const SA_ALG_SHA1: u8 = 11;
pub const SA_ALG_SHA256: u8 = 12;
pub const SA_ALG_SHA512: u8 = 13;
pub const SA_ALG_HMAC_SHA1: u8 = 14;
pub const SA_ALG_HMAC_SHA224: u8 = 15;
pub const SA_ALG_HMAC_SHA256: u8 = 16;
pub const SA_ALG_HMAC_SHA384: u8 = 17;
pub const SA_ALG_HMAC_SHA512: u8 = 18;
pub const SA_ALG_AUTHENC_HMAC_SHA1_AES_CBC: u8 = 19;
pub const SA_ALG_AUTHENC_HMAC_SHA256_AES_CBC: u8 = 20;
pub const SA_ALG_COUNT: u8 = 20;

/// Algorithm capability flags (`FerroSecAlgInfo::flags`).
pub const SA_ALG_F_HW_NATIVE: u16 = 1 << 0;
pub const SA_ALG_F_SW_FALLBACK: u16 = 1 << 1;
pub const SA_ALG_F_AEAD: u16 = 1 << 2;
pub const SA_ALG_F_AUTHENC: u16 = 1 << 3;
pub const SA_ALG_F_HASH_ONLY: u16 = 1 << 4;
pub const SA_ALG_F_USE_DEC_CSTAT: u16 = 1 << 5;
pub const SA_ALG_F_UNKEYED_HASH: u16 = 1 << 6;

/// SA slot lifecycle states (`FerroSecSaSnap::state`).
pub const SA_STATE_FREE: u8 = 0;
pub const SA_STATE_ACTIVE: u8 = 1;
pub const SA_STATE_REVOKING: u8 = 2;

/// SA direction modes (`FerroSecSaAllocReq::dir`).
pub const SA_DIR_ENC: u8 = 0;
pub const SA_DIR_DEC: u8 = 1;
pub const SA_DIR_BIDIR: u8 = 2;

/// Hardware SA table capacity (matching `ZX_SEC_MAX_SESSIONS = 256`).
pub const SA_MAX_SLOTS: usize = 256;
pub const SA_MAX_CIPHER_KEY: usize = 32;
pub const SA_MAX_AUTH_KEY: usize = 64;

/// Descriptor encode flags (`FerroSecDescEncodeReq::flags`).
pub const SA_DESC_F_INLINE_AAD: u32 = 1 << 0;
pub const SA_DESC_F_USE_DEC_KEY: u32 = 1 << 1;

// ---------------------------------------------------------------------------
// Explicit Volatile Zeroization (cannot be optimized away by LLVM)
// ---------------------------------------------------------------------------

/// Zeroizes a byte buffer using volatile writes + SeqCst compiler fence.
#[inline(never)]
pub fn volatile_zeroize_slice(buf: &mut [u8]) {
    let len = buf.len();
    let ptr = buf.as_mut_ptr();
    let mut i = 0usize;
    while i < len {
        unsafe {
            ptr::write_volatile(ptr.add(i), 0u8);
        }
        i += 1;
    }
    compiler_fence(Ordering::SeqCst);
}

/// Zeroizes raw memory `[buf, buf + len)` using volatile byte stores.
#[inline(never)]
pub unsafe fn volatile_zeroize_raw(buf: *mut u8, len: usize) {
    if buf.is_null() || len == 0 {
        return;
    }
    let mut i = 0usize;
    while i < len {
        ptr::write_volatile(buf.add(i), 0u8);
        i += 1;
    }
    compiler_fence(Ordering::SeqCst);
}

// ---------------------------------------------------------------------------
// #[repr(C)] FFI Structures
// ---------------------------------------------------------------------------

/// Descriptor metadata for one of the 20 supported algorithms.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FerroSecAlgInfo {
    pub alg_id: u8,
    pub hw_cipher_id: u8,
    pub hw_auth_id: u8,
    pub cipher_key_min: u8,
    pub cipher_key_max: u8,
    pub auth_key_min: u8,
    pub auth_key_max: u8,
    pub iv_len: u8,
    pub icv_len: u8,
    pub block_size: u8,
    pub flags: u16,
}

/// Session / SA allocation request.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FerroSecSaAllocReq {
    pub alg_id: u8,
    pub dir: u8,
    pub cipher_key_len: u8,
    pub auth_key_len: u8,
    pub icv_len: u8,
    pub key_id: u8,
    pub _pad: u16,
    pub spi: u32,
    pub owner_tag: u32,
    pub cipher_key: [u8; SA_MAX_CIPHER_KEY],
    pub dec_key: [u8; SA_MAX_CIPHER_KEY],
    pub auth_key: [u8; SA_MAX_AUTH_KEY],
    pub salt: [u8; 4],
    pub _pad2: u32,
}

/// Diagnostic snapshot of a live or revoking SA slot.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FerroSecSaSnap {
    pub handle: u64,
    pub epoch: u32,
    pub refcnt: u32,
    pub spi: u32,
    pub owner_tag: u32,
    pub cstat_enc_phys: u32,
    pub cstat_dec_phys: u32,
    pub cstat_enc_slot: u16,
    pub cstat_dec_slot: u16,
    pub slot_idx: u16,
    pub alg_flags: u16,
    pub alg_id: u8,
    pub state: u8,
    pub dir: u8,
    pub cipher_key_len: u8,
    pub auth_key_len: u8,
    pub icv_len: u8,
    pub hw_cipher_id: u8,
    pub hw_auth_id: u8,
}

/// Parameters for encoding a 128-byte BTTL SEC `[PD (64B) | KHB (64B)]` descriptor.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FerroSecDescEncodeReq {
    pub sa_handle: u64,
    pub hw_slot: u16,
    pub plain_len: u16,
    pub aad_len: u16,
    pub icv_len: u16,
    pub dir: u8,
    pub _pad: [u8; 3],
    pub flags: u32,
    pub src_phys: u32,
    pub src2_phys: u32,
    pub dst_phys: u32,
    pub cstat_override_phys: u32,
}

/// Internal per-SA slot storage inside `FerroSecSaTable`.
#[repr(C)]
pub struct FerroSecSaSlot {
    pub epoch: u32,
    pub refcnt: u32,
    pub spi: u32,
    pub owner_tag: u32,
    pub cstat_enc_phys: u32,
    pub cstat_dec_phys: u32,
    pub cstat_enc_slot: u16,
    pub cstat_dec_slot: u16,
    pub alg_flags: u16,
    pub alg_id: u8,
    pub state: u8,
    pub dir: u8,
    pub hw_cipher_id: u8,
    pub hw_auth_id: u8,
    pub cipher_key_len: u8,
    pub auth_key_len: u8,
    pub iv_len: u8,
    pub icv_len: u8,
    pub block_size: u8,
    pub key_id: u8,
    pub _pad: u8,
    pub enc_key: [u8; SA_MAX_CIPHER_KEY],
    pub dec_key: [u8; SA_MAX_CIPHER_KEY],
    pub auth_key: [u8; SA_MAX_AUTH_KEY],
    pub salt: [u8; 4],
    pub _pad2: u32,
}

/// Caller-owned 256-slot hardware SA / session lifecycle table.
#[repr(C)]
pub struct FerroSecSaTable {
    pub ring_phys_base: u32,
    pub next_epoch: u32,
    pub alloc_cursor: u16,
    pub active_count: u16,
    pub revoking_count: u16,
    pub _pad: u16,
    pub total_allocs: u64,
    pub total_frees: u64,
    pub total_rekeys: u64,
    pub stale_handle_rejects: u64,
    pub zeroized_slots: u64,
    pub slots: [FerroSecSaSlot; SA_MAX_SLOTS],
}

// ---------------------------------------------------------------------------
// 20-Algorithm Lookup Table
// ---------------------------------------------------------------------------

pub const fn alg_info(alg_id: u8) -> Option<FerroSecAlgInfo> {
    match alg_id {
        SA_ALG_AES_128_GCM => Some(FerroSecAlgInfo {
            alg_id,
            hw_cipher_id: ZX_CIPHER_AES_GCM,
            hw_auth_id: ZX_AUTH_NONE,
            cipher_key_min: 16,
            cipher_key_max: 16,
            auth_key_min: 0,
            auth_key_max: 0,
            iv_len: 12,
            icv_len: 16,
            block_size: 1,
            flags: SA_ALG_F_HW_NATIVE | SA_ALG_F_AEAD,
        }),
        SA_ALG_AES_192_GCM => Some(FerroSecAlgInfo {
            alg_id,
            hw_cipher_id: ZX_CIPHER_AES_GCM,
            hw_auth_id: ZX_AUTH_NONE,
            cipher_key_min: 24,
            cipher_key_max: 24,
            auth_key_min: 0,
            auth_key_max: 0,
            iv_len: 12,
            icv_len: 16,
            block_size: 1,
            flags: SA_ALG_F_HW_NATIVE | SA_ALG_F_AEAD,
        }),
        SA_ALG_AES_256_GCM => Some(FerroSecAlgInfo {
            alg_id,
            hw_cipher_id: ZX_CIPHER_AES_GCM,
            hw_auth_id: ZX_AUTH_NONE,
            cipher_key_min: 32,
            cipher_key_max: 32,
            auth_key_min: 0,
            auth_key_max: 0,
            iv_len: 12,
            icv_len: 16,
            block_size: 1,
            flags: SA_ALG_F_HW_NATIVE | SA_ALG_F_AEAD,
        }),
        SA_ALG_AES_128_CBC => Some(FerroSecAlgInfo {
            alg_id,
            hw_cipher_id: ZX_CIPHER_AES_CBC,
            hw_auth_id: ZX_AUTH_NONE,
            cipher_key_min: 16,
            cipher_key_max: 16,
            auth_key_min: 0,
            auth_key_max: 0,
            iv_len: 16,
            icv_len: 0,
            block_size: 16,
            flags: SA_ALG_F_HW_NATIVE | SA_ALG_F_USE_DEC_CSTAT,
        }),
        SA_ALG_AES_192_CBC => Some(FerroSecAlgInfo {
            alg_id,
            hw_cipher_id: ZX_CIPHER_AES_CBC,
            hw_auth_id: ZX_AUTH_NONE,
            cipher_key_min: 24,
            cipher_key_max: 24,
            auth_key_min: 0,
            auth_key_max: 0,
            iv_len: 16,
            icv_len: 0,
            block_size: 16,
            flags: SA_ALG_F_HW_NATIVE | SA_ALG_F_USE_DEC_CSTAT,
        }),
        SA_ALG_AES_256_CBC => Some(FerroSecAlgInfo {
            alg_id,
            hw_cipher_id: ZX_CIPHER_AES_CBC,
            hw_auth_id: ZX_AUTH_NONE,
            cipher_key_min: 32,
            cipher_key_max: 32,
            auth_key_min: 0,
            auth_key_max: 0,
            iv_len: 16,
            icv_len: 0,
            block_size: 16,
            flags: SA_ALG_F_HW_NATIVE | SA_ALG_F_USE_DEC_CSTAT,
        }),
        SA_ALG_AES_128_CTR => Some(FerroSecAlgInfo {
            alg_id,
            hw_cipher_id: ZX_CIPHER_AES_CTR,
            hw_auth_id: ZX_AUTH_NONE,
            cipher_key_min: 16,
            cipher_key_max: 16,
            auth_key_min: 0,
            auth_key_max: 0,
            iv_len: 16,
            icv_len: 0,
            block_size: 1,
            flags: SA_ALG_F_HW_NATIVE,
        }),
        SA_ALG_AES_192_CTR => Some(FerroSecAlgInfo {
            alg_id,
            hw_cipher_id: ZX_CIPHER_AES_CTR,
            hw_auth_id: ZX_AUTH_NONE,
            cipher_key_min: 24,
            cipher_key_max: 24,
            auth_key_min: 0,
            auth_key_max: 0,
            iv_len: 16,
            icv_len: 0,
            block_size: 1,
            flags: SA_ALG_F_HW_NATIVE,
        }),
        SA_ALG_AES_256_CTR => Some(FerroSecAlgInfo {
            alg_id,
            hw_cipher_id: ZX_CIPHER_AES_CTR,
            hw_auth_id: ZX_AUTH_NONE,
            cipher_key_min: 32,
            cipher_key_max: 32,
            auth_key_min: 0,
            auth_key_max: 0,
            iv_len: 16,
            icv_len: 0,
            block_size: 1,
            flags: SA_ALG_F_HW_NATIVE,
        }),
        SA_ALG_CHACHA20_POLY1305 => Some(FerroSecAlgInfo {
            alg_id,
            hw_cipher_id: ZX_CIPHER_NONE,
            hw_auth_id: ZX_AUTH_NONE,
            cipher_key_min: 32,
            cipher_key_max: 32,
            auth_key_min: 0,
            auth_key_max: 0,
            iv_len: 12,
            icv_len: 16,
            block_size: 1,
            flags: SA_ALG_F_SW_FALLBACK | SA_ALG_F_AEAD,
        }),
        SA_ALG_SHA1 => Some(FerroSecAlgInfo {
            alg_id,
            hw_cipher_id: ZX_CIPHER_NONE,
            hw_auth_id: ZX_AUTH_HMAC_SHA1,
            cipher_key_min: 0,
            cipher_key_max: 0,
            auth_key_min: 0,
            auth_key_max: 0,
            iv_len: 0,
            icv_len: 20,
            block_size: 64,
            flags: SA_ALG_F_HW_NATIVE | SA_ALG_F_HASH_ONLY | SA_ALG_F_UNKEYED_HASH,
        }),
        SA_ALG_SHA256 => Some(FerroSecAlgInfo {
            alg_id,
            hw_cipher_id: ZX_CIPHER_NONE,
            hw_auth_id: ZX_AUTH_HMAC_SHA256,
            cipher_key_min: 0,
            cipher_key_max: 0,
            auth_key_min: 0,
            auth_key_max: 0,
            iv_len: 0,
            icv_len: 32,
            block_size: 64,
            flags: SA_ALG_F_HW_NATIVE | SA_ALG_F_HASH_ONLY | SA_ALG_F_UNKEYED_HASH,
        }),
        SA_ALG_SHA512 => Some(FerroSecAlgInfo {
            alg_id,
            hw_cipher_id: ZX_CIPHER_NONE,
            hw_auth_id: ZX_AUTH_HMAC_SHA512,
            cipher_key_min: 0,
            cipher_key_max: 0,
            auth_key_min: 0,
            auth_key_max: 0,
            iv_len: 0,
            icv_len: 64,
            block_size: 128,
            flags: SA_ALG_F_HW_NATIVE | SA_ALG_F_HASH_ONLY | SA_ALG_F_UNKEYED_HASH,
        }),
        SA_ALG_HMAC_SHA1 => Some(FerroSecAlgInfo {
            alg_id,
            hw_cipher_id: ZX_CIPHER_NONE,
            hw_auth_id: ZX_AUTH_HMAC_SHA1,
            cipher_key_min: 0,
            cipher_key_max: 0,
            auth_key_min: 1,
            auth_key_max: 64,
            iv_len: 0,
            icv_len: 20,
            block_size: 64,
            flags: SA_ALG_F_HW_NATIVE | SA_ALG_F_HASH_ONLY,
        }),
        SA_ALG_HMAC_SHA224 => Some(FerroSecAlgInfo {
            alg_id,
            hw_cipher_id: ZX_CIPHER_NONE,
            hw_auth_id: ZX_AUTH_HMAC_SHA224,
            cipher_key_min: 0,
            cipher_key_max: 0,
            auth_key_min: 1,
            auth_key_max: 64,
            iv_len: 0,
            icv_len: 28,
            block_size: 64,
            flags: SA_ALG_F_HW_NATIVE | SA_ALG_F_HASH_ONLY,
        }),
        SA_ALG_HMAC_SHA256 => Some(FerroSecAlgInfo {
            alg_id,
            hw_cipher_id: ZX_CIPHER_NONE,
            hw_auth_id: ZX_AUTH_HMAC_SHA256,
            cipher_key_min: 0,
            cipher_key_max: 0,
            auth_key_min: 1,
            auth_key_max: 64,
            iv_len: 0,
            icv_len: 32,
            block_size: 64,
            flags: SA_ALG_F_HW_NATIVE | SA_ALG_F_HASH_ONLY,
        }),
        SA_ALG_HMAC_SHA384 => Some(FerroSecAlgInfo {
            alg_id,
            hw_cipher_id: ZX_CIPHER_NONE,
            hw_auth_id: ZX_AUTH_HMAC_SHA384,
            cipher_key_min: 0,
            cipher_key_max: 0,
            auth_key_min: 1,
            auth_key_max: 64,
            iv_len: 0,
            icv_len: 48,
            block_size: 128,
            flags: SA_ALG_F_HW_NATIVE | SA_ALG_F_HASH_ONLY,
        }),
        SA_ALG_HMAC_SHA512 => Some(FerroSecAlgInfo {
            alg_id,
            hw_cipher_id: ZX_CIPHER_NONE,
            hw_auth_id: ZX_AUTH_HMAC_SHA512,
            cipher_key_min: 0,
            cipher_key_max: 0,
            auth_key_min: 1,
            auth_key_max: 64,
            iv_len: 0,
            icv_len: 64,
            block_size: 128,
            flags: SA_ALG_F_HW_NATIVE | SA_ALG_F_HASH_ONLY,
        }),
        SA_ALG_AUTHENC_HMAC_SHA1_AES_CBC => Some(FerroSecAlgInfo {
            alg_id,
            hw_cipher_id: ZX_CIPHER_AES_CBC,
            hw_auth_id: ZX_AUTH_HMAC_SHA1,
            cipher_key_min: 16,
            cipher_key_max: 32,
            auth_key_min: 1,
            auth_key_max: 64,
            iv_len: 16,
            icv_len: 20,
            block_size: 16,
            flags: SA_ALG_F_HW_NATIVE | SA_ALG_F_AEAD | SA_ALG_F_AUTHENC | SA_ALG_F_USE_DEC_CSTAT,
        }),
        SA_ALG_AUTHENC_HMAC_SHA256_AES_CBC => Some(FerroSecAlgInfo {
            alg_id,
            hw_cipher_id: ZX_CIPHER_AES_CBC,
            hw_auth_id: ZX_AUTH_HMAC_SHA256,
            cipher_key_min: 16,
            cipher_key_max: 32,
            auth_key_min: 1,
            auth_key_max: 64,
            iv_len: 16,
            icv_len: 32,
            block_size: 16,
            flags: SA_ALG_F_HW_NATIVE | SA_ALG_F_AEAD | SA_ALG_F_AUTHENC | SA_ALG_F_USE_DEC_CSTAT,
        }),
        _ => None,
    }
}

// ---------------------------------------------------------------------------
// Handle & Byte-Order Helpers
// ---------------------------------------------------------------------------

#[inline]
pub const fn pack_sa_handle(epoch: u32, slot_idx: u16) -> u64 {
    ((epoch as u64) << 32) | (slot_idx as u64)
}

#[inline]
pub const fn unpack_sa_handle(handle: u64) -> (u32, u16) {
    ((handle >> 32) as u32, (handle & 0xffff) as u16)
}

#[inline]
fn put_be16(buf: &mut [u8], off: usize, val: u16) {
    let [b0, b1] = val.to_be_bytes();
    if let Some(b) = buf.get_mut(off) {
        *b = b0;
    }
    if let Some(b) = buf.get_mut(off + 1) {
        *b = b1;
    }
}

#[inline]
fn put_be32(buf: &mut [u8], off: usize, val: u32) {
    let [b0, b1, b2, b3] = val.to_be_bytes();
    if let Some(b) = buf.get_mut(off) {
        *b = b0;
    }
    if let Some(b) = buf.get_mut(off + 1) {
        *b = b1;
    }
    if let Some(b) = buf.get_mut(off + 2) {
        *b = b2;
    }
    if let Some(b) = buf.get_mut(off + 3) {
        *b = b3;
    }
}

#[inline]
fn copy_bytes(dst: &mut [u8], src: &[u8], len: usize) {
    let mut n = len;
    if n > dst.len() {
        n = dst.len();
    }
    if n > src.len() {
        n = src.len();
    }
    let mut i = 0usize;
    while i < n {
        if let (Some(d), Some(&s)) = (dst.get_mut(i), src.get(i)) {
            *d = s;
        }
        i += 1;
    }
}

#[inline]
fn validate_alloc_req(req: &FerroSecSaAllocReq) -> Result<FerroSecAlgInfo, i32> {
    if req.dir > SA_DIR_BIDIR {
        return Err(FERRO_SEC_EINVAL);
    }
    let info = match alg_info(req.alg_id) {
        Some(v) => v,
        None => return Err(FERRO_SEC_EOPNOTSUPP),
    };

    if req.cipher_key_len < info.cipher_key_min || req.cipher_key_len > info.cipher_key_max {
        return Err(FERRO_SEC_EINVAL);
    }
    if (info.flags & SA_ALG_F_AUTHENC) != 0
        && req.cipher_key_len != 16
        && req.cipher_key_len != 24
        && req.cipher_key_len != 32
    {
        return Err(FERRO_SEC_EINVAL);
    }
    if req.auth_key_len < info.auth_key_min || req.auth_key_len > info.auth_key_max {
        return Err(FERRO_SEC_EINVAL);
    }
    let total_key = (req.cipher_key_len as u32) + (req.auth_key_len as u32);
    if total_key > ZX_CTX_KEY_MAX {
        return Err(FERRO_SEC_EINVAL);
    }

    if info.icv_len > 0 && req.icv_len > info.icv_len {
        return Err(FERRO_SEC_EINVAL);
    }
    Ok(info)
}

// ---------------------------------------------------------------------------
// FerroSecSaSlot & FerroSecSaTable Lifecycle Methods
// ---------------------------------------------------------------------------

impl FerroSecSaSlot {
    /// Explicitly zeroizes all sensitive key material using volatile byte writes
    /// and clears metadata while preserving/bumping `epoch` (caller bumps epoch).
    fn wipe_keys_and_reset(&mut self) {
        volatile_zeroize_slice(&mut self.enc_key);
        volatile_zeroize_slice(&mut self.dec_key);
        volatile_zeroize_slice(&mut self.auth_key);
        volatile_zeroize_slice(&mut self.salt);

        self.refcnt = 0;
        self.spi = 0;
        self.owner_tag = 0;
        self.cstat_enc_phys = 0;
        self.cstat_dec_phys = 0;
        self.cstat_enc_slot = 0;
        self.cstat_dec_slot = 0;
        self.alg_flags = 0;
        self.alg_id = SA_ALG_NONE;
        self.state = SA_STATE_FREE;
        self.dir = 0;
        self.hw_cipher_id = ZX_CIPHER_NONE;
        self.hw_auth_id = ZX_AUTH_NONE;
        self.cipher_key_len = 0;
        self.auth_key_len = 0;
        self.iv_len = 0;
        self.icv_len = 0;
        self.block_size = 0;
        self.key_id = 0;
    }
}

impl FerroSecSaTable {
    /// Initializes a caller-owned `FerroSecSaTable` in-place (zero large stack frames).
    pub unsafe fn init_in_place(dst: *mut Self, ring_phys_base: u32) -> i32 {
        if dst.is_null() || (ring_phys_base & 0x07ffff) != 0 {
            return FERRO_SEC_EINVAL;
        }
        ptr::write_bytes(dst, 0, 1);
        let tbl = &mut *dst;
        tbl.ring_phys_base = ring_phys_base;
        tbl.next_epoch = 1;
        FERRO_SEC_OK
    }

    #[inline]
    fn bump_epoch(&mut self) -> u32 {
        let ep = self.next_epoch;
        let mut next = ep.wrapping_add(1);
        if next == 0 {
            next = 1;
        }
        self.next_epoch = next;
        ep
    }

    fn slot_index_from_handle(&self, handle: u64) -> Result<(usize, u32), i32> {
        let (ep, idx) = unpack_sa_handle(handle);
        if ep == 0 || (idx as usize) >= SA_MAX_SLOTS {
            return Err(FERRO_SEC_EINVAL);
        }
        Ok((idx as usize, ep))
    }

    /// Allocates a free SA slot with a strictly monotonic `epoch`, installs key
    /// material and DDR `ctxStatic` slot addresses, and sets `refcnt = 1`.
    pub fn alloc(&mut self, req: &FerroSecSaAllocReq) -> Result<(u64, u32, u32), i32> {
        let info = validate_alloc_req(req)?;

        // Scan from alloc_cursor so recently freed slots are not immediately reused.
        let mut found: Option<usize> = None;
        let mut step = 0usize;
        while step < SA_MAX_SLOTS {
            let cand = ((self.alloc_cursor as usize) + step) & (SA_MAX_SLOTS - 1);
            if let Some(slot) = self.slots.get(cand) {
                if slot.state == SA_STATE_FREE && slot.refcnt == 0 {
                    found = Some(cand);
                    break;
                }
            }
            step += 1;
        }

        let idx = match found {
            Some(i) => i,
            None => return Err(FERRO_SEC_ENOSPC),
        };

        let epoch = self.bump_epoch();
        self.alloc_cursor = ((idx + 1) & (SA_MAX_SLOTS - 1)) as u16;

        let enc_slot = ZX_PD1_BASE.wrapping_add((idx as u16) * 2);
        let dec_slot = enc_slot.wrapping_add(1);
        let cstat_enc_phys = self
            .ring_phys_base
            .wrapping_add(ZX_CTX_STATIC_OFFSET)
            .wrapping_add((enc_slot as u32) * ZX_CTX_STATIC_SIZE);
        let cstat_dec_phys = self
            .ring_phys_base
            .wrapping_add(ZX_CTX_STATIC_OFFSET)
            .wrapping_add((dec_slot as u32) * ZX_CTX_STATIC_SIZE);

        let slot = match self.slots.get_mut(idx) {
            Some(s) => s,
            None => return Err(FERRO_SEC_EINVAL),
        };

        slot.wipe_keys_and_reset();
        slot.epoch = epoch;
        slot.refcnt = 1;
        slot.spi = req.spi;
        slot.owner_tag = req.owner_tag;
        slot.cstat_enc_phys = cstat_enc_phys;
        slot.cstat_dec_phys = cstat_dec_phys;
        slot.cstat_enc_slot = enc_slot;
        slot.cstat_dec_slot = dec_slot;
        slot.alg_flags = info.flags;
        slot.alg_id = info.alg_id;
        slot.state = SA_STATE_ACTIVE;
        slot.dir = req.dir;
        slot.hw_cipher_id = info.hw_cipher_id;
        slot.hw_auth_id = info.hw_auth_id;
        slot.cipher_key_len = req.cipher_key_len;
        slot.auth_key_len = req.auth_key_len;
        slot.iv_len = info.iv_len;
        slot.icv_len = if req.icv_len > 0 {
            req.icv_len
        } else {
            info.icv_len
        };
        slot.block_size = info.block_size;
        slot.key_id = req.key_id;

        if req.cipher_key_len > 0 {
            copy_bytes(&mut slot.enc_key, &req.cipher_key, req.cipher_key_len as usize);
            if (info.flags & SA_ALG_F_USE_DEC_CSTAT) != 0 {
                copy_bytes(&mut slot.dec_key, &req.dec_key, req.cipher_key_len as usize);
            }
        }
        if req.auth_key_len > 0 {
            copy_bytes(&mut slot.auth_key, &req.auth_key, req.auth_key_len as usize);
        }
        copy_bytes(&mut slot.salt, &req.salt, 4);

        self.active_count = self.active_count.saturating_add(1);
        self.total_allocs = self.total_allocs.saturating_add(1);

        let handle = pack_sa_handle(epoch, idx as u16);
        Ok((handle, cstat_enc_phys, cstat_dec_phys))
    }

    /// Acquires an in-flight hardware reference for `handle`.
    /// Rejects stale epochs, freed slots, and revoking slots with `-ESTALE`.
    pub fn acquire(&mut self, handle: u64) -> i32 {
        let (idx, ep) = match self.slot_index_from_handle(handle) {
            Ok(v) => v,
            Err(e) => return e,
        };
        let slot = match self.slots.get_mut(idx) {
            Some(s) => s,
            None => return FERRO_SEC_EINVAL,
        };
        if slot.epoch != ep || slot.state != SA_STATE_ACTIVE || slot.refcnt == 0 {
            self.stale_handle_rejects = self.stale_handle_rejects.saturating_add(1);
            return FERRO_SEC_ESTALE;
        }
        if slot.refcnt == u32::MAX {
            return FERRO_SEC_EBUSY;
        }
        slot.refcnt += 1;
        FERRO_SEC_OK
    }

    /// Releases an in-flight hardware reference on IRQ completion.
    /// Safe across delayed completions after revoke/rekey: when the final ref
    /// drops to 0, performs explicit volatile key zeroization and bumps `epoch`
    /// so any subsequent stale reference is fenced with `-ESTALE`.
    pub fn release(&mut self, handle: u64) -> Result<bool, i32> {
        let (idx, ep) = self.slot_index_from_handle(handle)?;
        let slot = match self.slots.get_mut(idx) {
            Some(s) => s,
            None => return Err(FERRO_SEC_EINVAL),
        };
        if slot.epoch != ep || slot.state == SA_STATE_FREE || slot.refcnt == 0 {
            self.stale_handle_rejects = self.stale_handle_rejects.saturating_add(1);
            return Err(FERRO_SEC_ESTALE);
        }

        slot.refcnt -= 1;
        if slot.refcnt == 0 {
            let was_revoking = slot.state == SA_STATE_REVOKING;
            slot.wipe_keys_and_reset();
            let retired_ep = self.bump_epoch();
            if let Some(s) = self.slots.get_mut(idx) {
                s.epoch = retired_ep;
            }
            if was_revoking {
                self.revoking_count = self.revoking_count.saturating_sub(1);
            } else {
                self.active_count = self.active_count.saturating_sub(1);
            }
            self.total_frees = self.total_frees.saturating_add(1);
            self.zeroized_slots = self.zeroized_slots.saturating_add(1);
            return Ok(true);
        }

        Ok(false)
    }

    /// Revokes `handle` (control-plane teardown / delete), dropping the owner
    /// reference. If no hardware ops remain in flight (`refcnt` hits 0), wipes
    /// keys immediately and frees the slot; otherwise transitions to
    /// `SA_STATE_REVOKING` until the last IRQ completion calls `release`.
    pub fn revoke(&mut self, handle: u64) -> Result<bool, i32> {
        let (idx, ep) = self.slot_index_from_handle(handle)?;
        let slot = match self.slots.get_mut(idx) {
            Some(s) => s,
            None => return Err(FERRO_SEC_EINVAL),
        };
        if slot.epoch != ep || slot.state != SA_STATE_ACTIVE || slot.refcnt == 0 {
            self.stale_handle_rejects = self.stale_handle_rejects.saturating_add(1);
            return Err(FERRO_SEC_ESTALE);
        }

        self.active_count = self.active_count.saturating_sub(1);
        slot.refcnt -= 1;

        if slot.refcnt == 0 {
            slot.wipe_keys_and_reset();
            let retired_ep = self.bump_epoch();
            if let Some(s) = self.slots.get_mut(idx) {
                s.epoch = retired_ep;
            }
            self.total_frees = self.total_frees.saturating_add(1);
            self.zeroized_slots = self.zeroized_slots.saturating_add(1);
            Ok(true)
        } else {
            slot.state = SA_STATE_REVOKING;
            self.revoking_count = self.revoking_count.saturating_add(1);
            Ok(false)
        }
    }

    /// Make-before-break concurrent rekey: allocates a fresh slot with a strictly
    /// newer `epoch`, then revokes `old_handle` so in-flight descriptors finish
    /// cleanly under the old key before volatile zeroization.
    pub fn rekey(
        &mut self,
        old_handle: u64,
        new_req: &FerroSecSaAllocReq,
    ) -> Result<(u64, bool), i32> {
        let (old_idx, old_ep) = self.slot_index_from_handle(old_handle)?;
        match self.slots.get(old_idx) {
            Some(s) if s.epoch == old_ep && s.state == SA_STATE_ACTIVE && s.refcnt > 0 => {}
            _ => {
                self.stale_handle_rejects = self.stale_handle_rejects.saturating_add(1);
                return Err(FERRO_SEC_ESTALE);
            }
        }

        // Allocate new SA first so failure leaves old_handle untouched.
        let (new_handle, _, _) = self.alloc(new_req)?;
        let old_freed_now = match self.revoke(old_handle) {
            Ok(freed) => freed,
            Err(e) => {
                // Roll back newly allocated slot if revoke somehow failed.
                let _ = self.revoke(new_handle);
                return Err(e);
            }
        };
        self.total_rekeys = self.total_rekeys.saturating_add(1);
        Ok((new_handle, old_freed_now))
    }

    /// Queries an SA slot snapshot (accepts both `ACTIVE` and `REVOKING` matching `epoch`).
    pub fn query(&self, handle: u64) -> Result<FerroSecSaSnap, i32> {
        let (idx, ep) = self.slot_index_from_handle(handle)?;
        let slot = match self.slots.get(idx) {
            Some(s) => s,
            None => return Err(FERRO_SEC_EINVAL),
        };
        if slot.epoch != ep || slot.state == SA_STATE_FREE {
            return Err(FERRO_SEC_ENOENT);
        }
        Ok(FerroSecSaSnap {
            handle,
            epoch: slot.epoch,
            refcnt: slot.refcnt,
            spi: slot.spi,
            owner_tag: slot.owner_tag,
            cstat_enc_phys: slot.cstat_enc_phys,
            cstat_dec_phys: slot.cstat_dec_phys,
            cstat_enc_slot: slot.cstat_enc_slot,
            cstat_dec_slot: slot.cstat_dec_slot,
            slot_idx: idx as u16,
            alg_flags: slot.alg_flags,
            alg_id: slot.alg_id,
            state: slot.state,
            dir: slot.dir,
            cipher_key_len: slot.cipher_key_len,
            auth_key_len: slot.auth_key_len,
            icv_len: slot.icv_len,
            hw_cipher_id: slot.hw_cipher_id,
            hw_auth_id: slot.hw_auth_id,
        })
    }

    /// Encodes a 128-byte BTTL SEC `[PD (64B) | KHB (64B)]` hardware descriptor
    /// directly into `out_desc` matching `zx_format_pd_khb()` bit-for-bit!
    pub fn encode_desc(&self, req: &FerroSecDescEncodeReq, out_desc: &mut [u8; 128]) -> i32 {
        if req.dir > PD_DIR_DEC || req.hw_slot >= ZX_RING_SLOTS {
            return FERRO_SEC_EINVAL;
        }
        let (idx, ep) = match self.slot_index_from_handle(req.sa_handle) {
            Ok(v) => v,
            Err(e) => return e,
        };
        let slot = match self.slots.get(idx) {
            Some(s) => s,
            None => return FERRO_SEC_EINVAL,
        };
        if slot.epoch != ep || slot.state == SA_STATE_FREE || slot.refcnt == 0 {
            return FERRO_SEC_ESTALE;
        }
        if (slot.alg_flags & SA_ALG_F_SW_FALLBACK) != 0
            || (slot.alg_flags & SA_ALG_F_HW_NATIVE) == 0
        {
            return FERRO_SEC_EOPNOTSUPP;
        }

        // Direction check unless SA is bidirectional or hash-only.
        if slot.dir != SA_DIR_BIDIR
            && (slot.alg_flags & SA_ALG_F_HASH_ONLY) == 0
            && slot.dir != req.dir
        {
            return FERRO_SEC_EINVAL;
        }

        // Block-size alignment check for CBC modes.
        if slot.block_size > 1 && (slot.alg_flags & SA_ALG_F_HASH_ONLY) == 0 {
            let mask = (slot.block_size - 1) as u16;
            if (req.plain_len & mask) != 0 {
                return FERRO_SEC_EINVAL;
            }
        }

        let icv_len = if req.icv_len > 0 {
            req.icv_len
        } else {
            slot.icv_len as u16
        };
        if (slot.alg_flags & (SA_ALG_F_AEAD | SA_ALG_F_HASH_ONLY)) != 0
            && (icv_len == 0 || icv_len > (slot.icv_len as u16))
        {
            return FERRO_SEC_EINVAL;
        }

        let total_span = (req.aad_len as u32)
            .saturating_add(req.plain_len as u32)
            .saturating_add(icv_len as u32);
        if total_span > ZX_MAX_PKT_LEN {
            return FERRO_SEC_EINVAL;
        }

        let inline_aad = (req.flags & SA_DESC_F_INLINE_AAD) != 0;
        if inline_aad && (req.aad_len as u32) > ZX_CTX_AAD_MAX {
            return FERRO_SEC_EINVAL;
        }

        // Compute exact DDR physical addresses for this hw_slot.
        let slot_u32 = req.hw_slot as u32;
        let pd_phys = self
            .ring_phys_base
            .wrapping_add(slot_u32 * ZX_DESC_STRIDE);
        let cdyn_phys = self
            .ring_phys_base
            .wrapping_add(ZX_CTX_DYNAMIC_OFFSET)
            .wrapping_add(slot_u32 * ZX_CTX_DYNAMIC_SIZE);
        let cstat_phys = if req.cstat_override_phys != 0 {
            req.cstat_override_phys
        } else if (slot.alg_flags & SA_ALG_F_USE_DEC_CSTAT) != 0
            && (req.dir == PD_DIR_DEC || (req.flags & SA_DESC_F_USE_DEC_KEY) != 0)
        {
            slot.cstat_dec_phys
        } else {
            slot.cstat_enc_phys
        };

        let is_hash = (slot.alg_flags & SA_ALG_F_HASH_ONLY) != 0;
        let is_authenc = (slot.alg_flags & SA_ALG_F_AUTHENC) != 0;
        let is_gcm = slot.hw_cipher_id == ZX_CIPHER_AES_GCM;

        let (
            khb_flags,
            khb_dir,
            src1_phys,
            src2_phys,
            src1_len,
            src2_len,
            cipher_off,
            cipher_len,
            auth_off,
            auth_len,
            icv_off,
            khb_icv_len,
        ) = if is_hash {
            (
                ZX_KHB_HASH_ONLY,
                PD_DIR_ENC,
                req.src_phys,
                0u32,
                req.plain_len,
                0u16,
                0u16,
                req.plain_len,
                0u16,
                0u16,
                0xffffu16,
                icv_len,
            )
        } else if is_authenc {
            let auth_span = req.aad_len.saturating_add(req.plain_len);
            let in_len = if req.dir == PD_DIR_DEC {
                auth_span.saturating_add(icv_len)
            } else {
                auth_span
            };
            (
                if req.dir == PD_DIR_DEC {
                    ZX_KHB_AUTHENC_DEC
                } else {
                    ZX_KHB_AUTHENC_ENC
                },
                req.dir,
                req.src_phys,
                0u32,
                in_len,
                0u16,
                req.aad_len,
                req.plain_len,
                0u16,
                req.aad_len,
                if req.dir == PD_DIR_DEC {
                    auth_span
                } else {
                    0xffffu16
                },
                icv_len,
            )
        } else if is_gcm {
            let aad_phys = if inline_aad || req.aad_len == 0 {
                self.ring_phys_base
                    .wrapping_add(ZX_CTX_STATIC_OFFSET)
                    .wrapping_add(slot_u32 * ZX_CTX_STATIC_SIZE)
                    .wrapping_add(ZX_CTX_AAD_OFFSET)
            } else {
                req.src_phys
            };
            let pay_in = if req.dir == PD_DIR_DEC {
                req.plain_len.saturating_add(icv_len)
            } else {
                req.plain_len
            };
            let icv_offset = if req.dir == PD_DIR_DEC {
                req.aad_len.saturating_add(req.plain_len)
            } else {
                req.plain_len
            };
            (
                if req.dir == PD_DIR_DEC {
                    ZX_KHB_CIPHER_ONLY_DEC
                } else {
                    ZX_KHB_CIPHER_ONLY_ENC
                },
                req.dir,
                aad_phys,
                req.src2_phys,
                req.aad_len,
                pay_in,
                req.aad_len,
                req.plain_len,
                0u16,
                req.aad_len,
                icv_offset,
                icv_len,
            )
        } else {
            // Cipher-only (AES-CBC / AES-CTR).
            (
                if req.dir == PD_DIR_DEC {
                    ZX_KHB_CIPHER_ONLY_DEC
                } else {
                    ZX_KHB_CIPHER_ONLY_ENC
                },
                req.dir,
                req.src_phys,
                0u32,
                req.plain_len,
                0u16,
                0u16,
                req.plain_len,
                0u16,
                0u16,
                0xffffu16,
                0u16,
            )
        };

        // Zero output descriptor cleanly in-place, then write PD + KHB fields.
        let mut i = 0usize;
        while i < 128 {
            if let Some(b) = out_desc.get_mut(i) {
                *b = 0;
            }
            i += 1;
        }

        // PD header (bytes 0x00..0x3f)
        put_be32(out_desc, 0x24, pd_phys.wrapping_add(ZX_PD_SIZE));
        put_be16(out_desc, 0x38, khb_dir as u16);

        // KHB body (bytes 0x40..0x7f)
        const KHB: usize = 64;
        if let Some(b) = out_desc.get_mut(KHB + 0x00) {
            *b = khb_flags;
        }
        if let Some(b) = out_desc.get_mut(KHB + 0x01) {
            *b = slot.hw_cipher_id;
        }
        if let Some(b) = out_desc.get_mut(KHB + 0x02) {
            *b = slot.hw_auth_id;
        }
        if let Some(b) = out_desc.get_mut(KHB + 0x05) {
            *b = slot.cipher_key_len;
        }
        if let Some(b) = out_desc.get_mut(KHB + 0x06) {
            *b = slot.auth_key_len;
        }

        put_be32(out_desc, KHB + 0x08, src1_phys);
        put_be32(out_desc, KHB + 0x0c, src2_phys);
        put_be16(out_desc, KHB + 0x10, src1_len);
        put_be16(out_desc, KHB + 0x12, src2_len);
        put_be16(out_desc, KHB + 0x14, cipher_off);
        put_be16(out_desc, KHB + 0x16, cipher_len);
        put_be16(out_desc, KHB + 0x18, auth_off);
        put_be16(out_desc, KHB + 0x1a, auth_len);
        put_be16(out_desc, KHB + 0x28, icv_off);
        put_be16(out_desc, KHB + 0x2a, khb_icv_len);
        put_be32(out_desc, KHB + 0x30, cstat_phys);
        put_be32(out_desc, KHB + 0x34, cdyn_phys);
        put_be32(out_desc, KHB + 0x38, req.dst_phys);
        // KHB + 0x3c (dstdataoff) remains 0.

        FERRO_SEC_OK
    }

    /// Force-wipes all slots with explicit volatile zeroization on driver teardown.
    pub fn teardown_all(&mut self) -> u16 {
        let mut wiped = 0u16;
        let mut i = 0usize;
        while i < SA_MAX_SLOTS {
            let need_wipe = match self.slots.get(i) {
                Some(s) => s.state != SA_STATE_FREE || s.refcnt != 0,
                None => false,
            };
            if need_wipe {
                let retired_ep = self.bump_epoch();
                if let Some(s) = self.slots.get_mut(i) {
                    s.wipe_keys_and_reset();
                    s.epoch = retired_ep;
                }
                self.zeroized_slots = self.zeroized_slots.saturating_add(1);
                wiped += 1;
            }
            i += 1;
        }
        self.active_count = 0;
        self.revoking_count = 0;
        wiped
    }
}
