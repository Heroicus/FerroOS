// SPDX-License-Identifier: GPL-2.0-only
//! Zero-dependency, 100% portable scalar Rust cryptography primitives for `ferro-mesh`.
//!
//! # Silicon Safety (ZTE ZX279133 / ARM Cortex-A53)
//! Cortex-A53 on ZX279133 ships **WITHOUT ARMv8 Cryptography Extensions** (`-aes,-sha2`).
//! Every primitive here is pure scalar Rust with ZERO hardware crypto intrinsics.
//!
//! Primitives provided:
//! - [`zeroize_slice`] (`write_volatile` + compiler fence) & constant-time [`ct_eq`]
//! - SHA-256 (reusing [`ferro_common::sha256`]) & multi-span [`hmac_sha256_spans`]
//! - FIPS 180-4 SHA-1, RFC 2104 HMAC-SHA1 (oneshot & multi-span), RFC 2898 PBKDF2-HMAC-SHA1
//! - RFC 1321 MD5
//! - IEEE 802.3 [`crc32`] & uninverted [`crc32_raw0`] (`0xEDB88320`, for AiMesh `cfg_mnt`)
//! - FIPS 197 AES-128-CBC (PKCS#7), RFC 3610 AES-128-CCM AEAD, FIPS 197 AES-256-ECB (PKCS#7)
//! - RFC 3526 Group 5 MODP-1536 Diffie-Hellman (`[u64; 24]` CIOS Montgomery)
//! - WFA WSC 2.0 §6.4 Key Derivation Function ([`wsc_kdf_keys`])
//! - RSA-2048 (`e = 65537`) CIOS Montgomery keygen, X.509 SPKI PEM codec, PKCS#1 v1.5
//! - Standalone LZMA1 (`.lzma` FORMAT_ALONE) literal range encoder ([`lzma1_compress`])
//! - Non-blocking `/dev/urandom` + monotonic clock CSPRNG ([`rng_fill`], [`rng_mix_seed`])
//! - Deterministic zero-wire-key FT-SAE key holder derivation ([`derive_ft_kh_key`])

use std::fmt;
use std::fs::File;
use std::io::Read;
use std::sync::atomic::{compiler_fence, Ordering};
use std::sync::{Mutex, OnceLock};

pub use ferro_common::sha256::{hex_encode, sha256_bytes as sha256, Sha256};

pub const MD5_BYTES: usize = 16;
pub const SHA1_BYTES: usize = 20;
pub const SHA256_BYTES: usize = 32;
pub const AES_BLOCK_BYTES: usize = 16;
pub const MODP1536_BYTES: usize = 192;
pub const RSA2048_BYTES: usize = 256;
pub const RSA_EXP_E: u32 = 65537;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CryptoError {
    InvalidInput,
    InvalidPadding,
    AuthFailed,
    KeyGenFailed,
    PemDecode,
    TrivialPeerKey,
}

impl fmt::Display for CryptoError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidInput => write!(f, "invalid crypto input"),
            Self::InvalidPadding => write!(f, "invalid PKCS padding"),
            Self::AuthFailed => write!(f, "authentication tag mismatch"),
            Self::KeyGenFailed => write!(f, "key generation failed"),
            Self::PemDecode => write!(f, "invalid PEM/DER key encoding"),
            Self::TrivialPeerKey => write!(f, "trivial DH peer public key rejected"),
        }
    }
}

impl std::error::Error for CryptoError {}

// ============================================================================
// 1. Secret Zeroization & Constant-Time Comparison
// ============================================================================

/// Explicitly zeroizes secret bytes using volatile writes and a compiler fence so
/// the optimizer cannot elide dead stores.
#[inline(never)]
pub fn zeroize_slice(buf: &mut [u8]) {
    for b in buf.iter_mut() {
        unsafe {
            std::ptr::write_volatile(b as *mut u8, 0);
        }
    }
    compiler_fence(Ordering::SeqCst);
}

#[inline(never)]
fn zeroize_u64_slice(buf: &mut [u64]) {
    for w in buf.iter_mut() {
        unsafe {
            std::ptr::write_volatile(w as *mut u64, 0);
        }
    }
    compiler_fence(Ordering::SeqCst);
}

/// Constant-time equality comparison over equal-length byte slices.
#[inline(never)]
pub fn ct_eq(lhs: &[u8], rhs: &[u8]) -> bool {
    if lhs.len() != rhs.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&a, &b) in lhs.iter().zip(rhs.iter()) {
        diff |= a ^ b;
    }
    // Volatile read prevents branch-folding optimizations across secret comparisons.
    let v = unsafe { std::ptr::read_volatile(&diff) };
    v == 0
}

// ============================================================================
// 2. HMAC-SHA256 (Single & Multi-Span, reusing ferro_common::sha256)
// ============================================================================

pub fn hmac_sha256_spans(key: &[u8], spans: &[&[u8]]) -> [u8; SHA256_BYTES] {
    let mut kpad = [0u8; 64];
    if key.len() > 64 {
        let d = sha256(key);
        kpad[..32].copy_from_slice(&d);
    } else {
        kpad[..key.len()].copy_from_slice(key);
    }

    let mut pad = [0u8; 64];
    for i in 0..64 {
        pad[i] = kpad[i] ^ 0x36;
    }
    let mut inner = Sha256::new();
    inner.update(&pad);
    for sp in spans {
        if !sp.is_empty() {
            inner.update(sp);
        }
    }
    let mut inner_hash = inner.finalize();

    for i in 0..64 {
        pad[i] = kpad[i] ^ 0x5c;
    }
    let mut outer = Sha256::new();
    outer.update(&pad);
    outer.update(&inner_hash);
    let tag = outer.finalize();

    zeroize_slice(&mut kpad);
    zeroize_slice(&mut pad);
    zeroize_slice(&mut inner_hash);
    tag
}

pub fn hmac_sha256(key: &[u8], msg: &[u8]) -> [u8; SHA256_BYTES] {
    hmac_sha256_spans(key, &[msg])
}

/// Deterministic zero-wire-key FT-SAE wildcard R0KH/R1KH key derivation:
/// `LowerHex32(Trunc128(HMAC-SHA256(passphrase, "ZMESH-FT-KH-v1:<mdid4>:<ssid>")))`.
pub fn derive_ft_kh_key(passphrase: &str, mdid: u16, ssid: &str) -> Option<String> {
    if passphrase.is_empty() || ssid.is_empty() {
        return None;
    }
    let eff_mdid = if mdid == 0 { 0x5a4d } else { mdid };
    let hdr = format!("ZMESH-FT-KH-v1:{eff_mdid:04x}:");
    let mut tag = hmac_sha256_spans(passphrase.as_bytes(), &[hdr.as_bytes(), ssid.as_bytes()]);
    let hex = hex_encode(&tag[..16]);
    zeroize_slice(&mut tag);
    Some(hex)
}

// ============================================================================
// 3. FIPS 180-4 SHA-1, RFC 2104 HMAC-SHA1, RFC 2898 PBKDF2-HMAC-SHA1
// ============================================================================

#[derive(Clone)]
pub struct Sha1 {
    h: [u32; 5],
    total_len: u64,
    buf: [u8; 64],
    buf_len: usize,
}

impl Default for Sha1 {
    fn default() -> Self {
        Self::new()
    }
}

impl Sha1 {
    pub fn new() -> Self {
        Self {
            h: [
                0x6745_2301, 0xefcd_ab89, 0x98ba_dcfe, 0x1032_5476, 0xc3d2_e1f0,
            ],
            total_len: 0,
            buf: [0u8; 64],
            buf_len: 0,
        }
    }

    fn compress(&mut self, blk: &[u8; 64]) {
        let mut w = [0u32; 80];
        for i in 0..16 {
            w[i] = u32::from_be_bytes([blk[i * 4], blk[i * 4 + 1], blk[i * 4 + 2], blk[i * 4 + 3]]);
        }
        for i in 16..80 {
            w[i] = (w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16]).rotate_left(1);
        }

        let mut a = self.h[0];
        let mut b = self.h[1];
        let mut c = self.h[2];
        let mut d = self.h[3];
        let mut e = self.h[4];

        for (i, &wi) in w.iter().enumerate() {
            let (f, k) = match i {
                0..=19 => ((b & c) | ((!b) & d), 0x5a82_7999u32),
                20..=39 => (b ^ c ^ d, 0x6ed9_eba1u32),
                40..=59 => ((b & c) | (b & d) | (c & d), 0x8f1b_bcdcu32),
                _ => (b ^ c ^ d, 0xca62_c1d6u32),
            };
            let tmp = a
                .rotate_left(5)
                .wrapping_add(f)
                .wrapping_add(e)
                .wrapping_add(k)
                .wrapping_add(wi);
            e = d;
            d = c;
            c = b.rotate_left(30);
            b = a;
            a = tmp;
        }

        self.h[0] = self.h[0].wrapping_add(a);
        self.h[1] = self.h[1].wrapping_add(b);
        self.h[2] = self.h[2].wrapping_add(c);
        self.h[3] = self.h[3].wrapping_add(d);
        self.h[4] = self.h[4].wrapping_add(e);
    }

    pub fn update(&mut self, mut data: &[u8]) {
        if data.is_empty() {
            return;
        }
        self.total_len = self.total_len.wrapping_add(data.len() as u64);
        if self.buf_len > 0 {
            let take = (64 - self.buf_len).min(data.len());
            self.buf[self.buf_len..self.buf_len + take].copy_from_slice(&data[..take]);
            self.buf_len += take;
            data = &data[take..];
            if self.buf_len == 64 {
                let blk = self.buf;
                self.compress(&blk);
                self.buf_len = 0;
            }
        }
        while data.len() >= 64 {
            let mut blk = [0u8; 64];
            blk.copy_from_slice(&data[..64]);
            self.compress(&blk);
            data = &data[64..];
        }
        if !data.is_empty() {
            self.buf[..data.len()].copy_from_slice(data);
            self.buf_len = data.len();
        }
    }

    pub fn finalize(mut self) -> [u8; SHA1_BYTES] {
        let bits = self.total_len.wrapping_mul(8);
        self.update(&[0x80]);
        while self.buf_len != 56 {
            self.update(&[0x00]);
        }
        self.update(&bits.to_be_bytes());
        let mut out = [0u8; SHA1_BYTES];
        for (i, &word) in self.h.iter().enumerate() {
            out[i * 4..i * 4 + 4].copy_from_slice(&word.to_be_bytes());
        }
        zeroize_slice(&mut self.buf);
        out
    }
}

pub fn sha1(data: &[u8]) -> [u8; SHA1_BYTES] {
    let mut st = Sha1::new();
    st.update(data);
    st.finalize()
}

pub fn hmac_sha1_spans(key: &[u8], spans: &[&[u8]]) -> [u8; SHA1_BYTES] {
    let mut kpad = [0u8; 64];
    if key.len() > 64 {
        let d = sha1(key);
        kpad[..SHA1_BYTES].copy_from_slice(&d);
    } else {
        kpad[..key.len()].copy_from_slice(key);
    }

    let mut pad = [0u8; 64];
    for i in 0..64 {
        pad[i] = kpad[i] ^ 0x36;
    }
    let mut inner = Sha1::new();
    inner.update(&pad);
    for sp in spans {
        if !sp.is_empty() {
            inner.update(sp);
        }
    }
    let mut inner_hash = inner.finalize();

    for i in 0..64 {
        pad[i] = kpad[i] ^ 0x5c;
    }
    let mut outer = Sha1::new();
    outer.update(&pad);
    outer.update(&inner_hash);
    let tag = outer.finalize();

    zeroize_slice(&mut kpad);
    zeroize_slice(&mut pad);
    zeroize_slice(&mut inner_hash);
    tag
}

pub fn hmac_sha1(key: &[u8], msg: &[u8]) -> [u8; SHA1_BYTES] {
    hmac_sha1_spans(key, &[msg])
}

pub fn pbkdf2_hmac_sha1(pwd: &[u8], salt: &[u8], iterations: u32, dk: &mut [u8]) {
    if dk.is_empty() || iterations == 0 {
        return;
    }
    let mut off = 0usize;
    let mut blk = 1u32;
    let mut u = [0u8; SHA1_BYTES];
    let mut t = [0u8; SHA1_BYTES];
    while off < dk.len() {
        let ctr_be = blk.to_be_bytes();
        u = hmac_sha1_spans(pwd, &[salt, &ctr_be]);
        t = u;
        for _ in 1..iterations {
            u = hmac_sha1(pwd, &u);
            for j in 0..SHA1_BYTES {
                t[j] ^= u[j];
            }
        }
        let take = (dk.len() - off).min(SHA1_BYTES);
        dk[off..off + take].copy_from_slice(&t[..take]);
        off += take;
        blk = blk.wrapping_add(1);
    }
    zeroize_slice(&mut u);
    zeroize_slice(&mut t);
}

// ============================================================================
// 4. RFC 1321 MD5
// ============================================================================

fn md5_compress(st: &mut [u32; 4], blk: &[u8; 64]) {
    const K: [u32; 64] = [
        0xd76a_a478, 0xe8c7_b756, 0x2420_70db, 0xc1bd_ceee, 0xf57c_0faf, 0x4787_c62a, 0xa830_4613,
        0xfd46_9501, 0x6980_98d8, 0x8b44_f7af, 0xffff_5bb1, 0x895c_d7be, 0x6b90_1122, 0xfd98_7193,
        0xa679_438e, 0x49b4_0821, 0xf61e_2562, 0xc040_b340, 0x265e_5a51, 0xe9b6_c7aa, 0xd62f_105d,
        0x0244_1453, 0xd8a1_e681, 0xe7d3_fbc8, 0x21e1_cde6, 0xc337_07d6, 0xf4d5_0d87, 0x455a_14ed,
        0xa9e3_e905, 0xfcef_a3f8, 0x676f_02d9, 0x8d2a_4c8a, 0xfffa_3942, 0x8771_f681, 0x6d9d_6122,
        0xfde5_380c, 0xa4be_ea44, 0x4bde_cfa9, 0xf6bb_4b60, 0xbebf_bc70, 0x289b_7ec6, 0xeaa1_27fa,
        0xd4ef_3085, 0x0488_1d05, 0xd9d4_d039, 0xe6db_99e5, 0x1fa2_7cf8, 0xc4ac_5665, 0xf429_2244,
        0x432a_ff97, 0xab94_23a7, 0xfc93_a039, 0x655b_59c3, 0x8f0c_cc92, 0xffef_f47d, 0x8584_5dd1,
        0x6fa8_7e4f, 0xfe2c_e6e0, 0xa301_4314, 0x4e08_11a1, 0xf753_7e82, 0xbd3a_f235, 0x2ad7_d2bb,
        0xeb86_d391,
    ];
    const S: [u32; 64] = [
        7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 5, 9, 14, 20, 5, 9, 14, 20, 5,
        9, 14, 20, 5, 9, 14, 20, 4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23, 6, 10,
        15, 21, 6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21,
    ];

    let mut m = [0u32; 16];
    for i in 0..16 {
        m[i] = u32::from_le_bytes([blk[i * 4], blk[i * 4 + 1], blk[i * 4 + 2], blk[i * 4 + 3]]);
    }

    let (mut a, mut b, mut c, mut d) = (st[0], st[1], st[2], st[3]);
    for i in 0..64 {
        let (f, g) = match i {
            0..=15 => ((b & c) | ((!b) & d), i),
            16..=31 => ((d & b) | ((!d) & c), (5 * i + 1) & 15),
            32..=47 => (b ^ c ^ d, (3 * i + 5) & 15),
            _ => (c ^ (b | (!d)), (7 * i) & 15),
        };
        let tmp = d;
        d = c;
        c = b;
        b = b.wrapping_add(
            a.wrapping_add(f)
                .wrapping_add(K[i])
                .wrapping_add(m[g])
                .rotate_left(S[i]),
        );
        a = tmp;
    }

    st[0] = st[0].wrapping_add(a);
    st[1] = st[1].wrapping_add(b);
    st[2] = st[2].wrapping_add(c);
    st[3] = st[3].wrapping_add(d);
}

pub fn md5(data: &[u8]) -> [u8; MD5_BYTES] {
    let mut st = [0x6745_2301u32, 0xefcd_ab89, 0x98ba_dcfe, 0x1032_5476];
    let mut off = 0usize;
    while off + 64 <= data.len() {
        let mut blk = [0u8; 64];
        blk.copy_from_slice(&data[off..off + 64]);
        md5_compress(&mut st, &blk);
        off += 64;
    }

    let rem = data.len() - off;
    let mut blk = [0u8; 64];
    if rem > 0 {
        blk[..rem].copy_from_slice(&data[off..]);
    }
    blk[rem] = 0x80;
    if rem >= 56 {
        md5_compress(&mut st, &blk);
        blk.fill(0);
    }
    let bits = (data.len() as u64).wrapping_mul(8);
    blk[56..64].copy_from_slice(&bits.to_le_bytes());
    md5_compress(&mut st, &blk);

    let mut out = [0u8; MD5_BYTES];
    for (i, &w) in st.iter().enumerate() {
        out[i * 4..i * 4 + 4].copy_from_slice(&w.to_le_bytes());
    }
    zeroize_slice(&mut blk);
    out
}

// ============================================================================
// 5. IEEE 802.3 CRC-32 & Raw Uninverted CRC-32 (0xEDB88320, AiMesh cfg_mnt)
// ============================================================================

/// Standard IEEE 802.3 CRC-32 (empty slice returns 0 matching `zmesh_crc32`).
pub fn crc32(data: &[u8]) -> u32 {
    if data.is_empty() {
        return 0;
    }
    !crc32_raw0(0xffff_ffff, data)
}

/// Raw reflected CRC-32 (polynomial `0xEDB88320`) with caller-supplied initial seed
/// and NO initial/final bitwise inversion (exact match for AiMesh `cfg_mnt` 12B TLV headers).
pub fn crc32_raw0(seed: u32, data: &[u8]) -> u32 {
    let mut crc = seed;
    for &byte in data {
        crc ^= byte as u32;
        for _ in 0..8 {
            crc = if (crc & 1) != 0 {
                (crc >> 1) ^ 0xedb8_8320
            } else {
                crc >> 1
            };
        }
    }
    crc
}

// ============================================================================
// 6. Portable Algebraic AES-128 & AES-256 (ZERO ARMv8 AES Intrinsics)
// ============================================================================

struct AesTables {
    sbox: [u8; 256],
    isbox: [u8; 256],
}

#[inline]
const fn gf256_xtime(x: u8) -> u8 {
    (x << 1) ^ if (x & 0x80) != 0 { 0x1b } else { 0x00 }
}

#[inline]
const fn gf256_mul(mut a: u8, mut b: u8) -> u8 {
    let mut res = 0u8;
    let mut i = 0;
    while i < 8 {
        if (b & 1) != 0 {
            res ^= a;
        }
        a = gf256_xtime(a);
        b >>= 1;
        i += 1;
    }
    res
}

const fn build_aes_tables() -> AesTables {
    let mut sbox = [0u8; 256];
    let mut isbox = [0u8; 256];
    let mut i = 0usize;
    while i < 256 {
        let inv = if i == 0 {
            0u8
        } else {
            let mut base = i as u8;
            let mut acc = 1u8;
            let mut exp = 254u32;
            while exp > 0 {
                if (exp & 1) != 0 {
                    acc = gf256_mul(acc, base);
                }
                base = gf256_mul(base, base);
                exp >>= 1;
            }
            acc
        };
        let s = inv
            ^ inv.rotate_left(1)
            ^ inv.rotate_left(2)
            ^ inv.rotate_left(3)
            ^ inv.rotate_left(4)
            ^ 0x63;
        sbox[i] = s;
        isbox[s as usize] = i as u8;
        i += 1;
    }
    AesTables { sbox, isbox }
}

static AES_TBL: AesTables = build_aes_tables();

fn aes128_expand_key(key: &[u8; 16]) -> [u8; 176] {
    let mut rk = [0u8; 176];
    rk[..16].copy_from_slice(key);
    let mut rcon = 0x01u8;
    let mut i = 16usize;
    while i < 176 {
        let mut tmp = [rk[i - 4], rk[i - 3], rk[i - 2], rk[i - 1]];
        if (i & 15) == 0 {
            let t = tmp[0];
            tmp[0] = AES_TBL.sbox[tmp[1] as usize] ^ rcon;
            tmp[1] = AES_TBL.sbox[tmp[2] as usize];
            tmp[2] = AES_TBL.sbox[tmp[3] as usize];
            tmp[3] = AES_TBL.sbox[t as usize];
            rcon = gf256_xtime(rcon);
        }
        for j in 0..4 {
            rk[i + j] = rk[i - 16 + j] ^ tmp[j];
        }
        i += 4;
    }
    rk
}

fn aes128_enc_blk(rk: &[u8; 176], s: &mut [u8; 16]) {
    for i in 0..16 {
        s[i] ^= rk[i];
    }
    for r in 1..=10 {
        for b in s.iter_mut() {
            *b = AES_TBL.sbox[*b as usize];
        }
        // ShiftRows
        let t = s[1];
        s[1] = s[5];
        s[5] = s[9];
        s[9] = s[13];
        s[13] = t;
        s.swap(2, 10);
        s.swap(6, 14);
        let t = s[15];
        s[15] = s[11];
        s[11] = s[7];
        s[7] = s[3];
        s[3] = t;

        if r < 10 {
            for c in (0..16).step_by(4) {
                let (a0, a1, a2, a3) = (s[c], s[c + 1], s[c + 2], s[c + 3]);
                let xr = a0 ^ a1 ^ a2 ^ a3;
                s[c] ^= xr ^ gf256_xtime(a0 ^ a1);
                s[c + 1] ^= xr ^ gf256_xtime(a1 ^ a2);
                s[c + 2] ^= xr ^ gf256_xtime(a2 ^ a3);
                s[c + 3] ^= xr ^ gf256_xtime(a3 ^ a0);
            }
        }
        for i in 0..16 {
            s[i] ^= rk[r * 16 + i];
        }
    }
}

fn aes128_dec_blk(rk: &[u8; 176], s: &mut [u8; 16]) {
    for i in 0..16 {
        s[i] ^= rk[160 + i];
    }
    for r in (1..=10).rev() {
        // InvShiftRows
        let t = s[13];
        s[13] = s[9];
        s[9] = s[5];
        s[5] = s[1];
        s[1] = t;
        s.swap(2, 10);
        s.swap(6, 14);
        let t = s[3];
        s[3] = s[7];
        s[7] = s[11];
        s[11] = s[15];
        s[15] = t;

        for b in s.iter_mut() {
            *b = AES_TBL.isbox[*b as usize];
        }
        for i in 0..16 {
            s[i] ^= rk[(r - 1) * 16 + i];
        }
        if r > 1 {
            for c in (0..16).step_by(4) {
                let (a0, a1, a2, a3) = (s[c], s[c + 1], s[c + 2], s[c + 3]);
                s[c] = gf256_mul(a0, 0x0e)
                    ^ gf256_mul(a1, 0x0b)
                    ^ gf256_mul(a2, 0x0d)
                    ^ gf256_mul(a3, 0x09);
                s[c + 1] = gf256_mul(a0, 0x09)
                    ^ gf256_mul(a1, 0x0e)
                    ^ gf256_mul(a2, 0x0b)
                    ^ gf256_mul(a3, 0x0d);
                s[c + 2] = gf256_mul(a0, 0x0d)
                    ^ gf256_mul(a1, 0x09)
                    ^ gf256_mul(a2, 0x0e)
                    ^ gf256_mul(a3, 0x0b);
                s[c + 3] = gf256_mul(a0, 0x0b)
                    ^ gf256_mul(a1, 0x0d)
                    ^ gf256_mul(a2, 0x09)
                    ^ gf256_mul(a3, 0x0e);
            }
        }
    }
}

pub fn aes128_cbc_encrypt_pkcs7(key: &[u8; 16], iv: &[u8; 16], pt: &[u8]) -> Vec<u8> {
    let mut rk = aes128_expand_key(key);
    let mut chain = *iv;
    let pad_len = 16 - (pt.len() & 15);
    let mut out = Vec::with_capacity(pt.len() + pad_len);
    let mut blk = [0u8; 16];
    let mut off = 0usize;

    while off + 16 <= pt.len() {
        for i in 0..16 {
            blk[i] = pt[off + i] ^ chain[i];
        }
        aes128_enc_blk(&rk, &mut blk);
        out.extend_from_slice(&blk);
        chain = blk;
        off += 16;
    }

    blk.fill(pad_len as u8);
    if off < pt.len() {
        let rem = pt.len() - off;
        blk[..rem].copy_from_slice(&pt[off..]);
    }
    for i in 0..16 {
        blk[i] ^= chain[i];
    }
    aes128_enc_blk(&rk, &mut blk);
    out.extend_from_slice(&blk);

    zeroize_slice(&mut rk);
    zeroize_slice(&mut blk);
    out
}

pub fn aes128_cbc_decrypt_pkcs7(
    key: &[u8; 16],
    iv: &[u8; 16],
    ct: &[u8],
) -> Result<Vec<u8>, CryptoError> {
    if ct.is_empty() || (ct.len() & 15) != 0 {
        return Err(CryptoError::InvalidInput);
    }
    let mut rk = aes128_expand_key(key);
    let mut prev = *iv;
    let mut out = Vec::with_capacity(ct.len());
    let mut blk = [0u8; 16];

    for chunk in ct.chunks_exact(16) {
        let mut cur_ct = [0u8; 16];
        cur_ct.copy_from_slice(chunk);
        blk = cur_ct;
        aes128_dec_blk(&rk, &mut blk);
        for i in 0..16 {
            blk[i] ^= prev[i];
        }
        prev = cur_ct;
        out.extend_from_slice(&blk);
    }

    // Constant-time PKCS#7 unpad on final block
    let last_start = out.len() - 16;
    let mut pad_val = out[out.len() - 1];
    let mut bad = 0u8;
    if pad_val == 0 || pad_val > 16 {
        bad = 1;
        pad_val = 16;
    }
    let pad_start = 16 - pad_val as usize;
    for i in 0..16 {
        if i >= pad_start {
            bad |= out[last_start + i] ^ pad_val;
        }
    }
    zeroize_slice(&mut rk);
    zeroize_slice(&mut blk);
    let bad_v = unsafe { std::ptr::read_volatile(&bad) };
    if bad_v != 0 {
        zeroize_slice(&mut out);
        return Err(CryptoError::InvalidPadding);
    }
    out.truncate(out.len() - pad_val as usize);
    Ok(out)
}

// ---- AES-256-ECB (FIPS 197, Nk=8 extra SubWord) ----

fn aes256_expand_key(key: &[u8; 32]) -> [u8; 240] {
    let mut rk = [0u8; 240];
    rk[..32].copy_from_slice(key);
    let mut rcon = 0x01u8;
    let mut i = 32usize;
    while i < 240 {
        let mut tmp = [rk[i - 4], rk[i - 3], rk[i - 2], rk[i - 1]];
        if (i & 31) == 0 {
            let t = tmp[0];
            tmp[0] = AES_TBL.sbox[tmp[1] as usize] ^ rcon;
            tmp[1] = AES_TBL.sbox[tmp[2] as usize];
            tmp[2] = AES_TBL.sbox[tmp[3] as usize];
            tmp[3] = AES_TBL.sbox[t as usize];
            rcon = gf256_xtime(rcon);
        } else if (i & 31) == 16 {
            for b in tmp.iter_mut() {
                *b = AES_TBL.sbox[*b as usize];
            }
        }
        for j in 0..4 {
            rk[i + j] = rk[i - 32 + j] ^ tmp[j];
        }
        i += 4;
    }
    rk
}

fn aes256_enc_blk(rk: &[u8; 240], s: &mut [u8; 16]) {
    for i in 0..16 {
        s[i] ^= rk[i];
    }
    for r in 1..=14 {
        for b in s.iter_mut() {
            *b = AES_TBL.sbox[*b as usize];
        }
        let t = s[1];
        s[1] = s[5];
        s[5] = s[9];
        s[9] = s[13];
        s[13] = t;
        s.swap(2, 10);
        s.swap(6, 14);
        let t = s[15];
        s[15] = s[11];
        s[11] = s[7];
        s[7] = s[3];
        s[3] = t;

        if r < 14 {
            for c in (0..16).step_by(4) {
                let (a0, a1, a2, a3) = (s[c], s[c + 1], s[c + 2], s[c + 3]);
                let xr = a0 ^ a1 ^ a2 ^ a3;
                s[c] ^= xr ^ gf256_xtime(a0 ^ a1);
                s[c + 1] ^= xr ^ gf256_xtime(a1 ^ a2);
                s[c + 2] ^= xr ^ gf256_xtime(a2 ^ a3);
                s[c + 3] ^= xr ^ gf256_xtime(a3 ^ a0);
            }
        }
        for i in 0..16 {
            s[i] ^= rk[r * 16 + i];
        }
    }
}

fn aes256_dec_blk(rk: &[u8; 240], s: &mut [u8; 16]) {
    for i in 0..16 {
        s[i] ^= rk[224 + i];
    }
    for r in (1..=14).rev() {
        let t = s[13];
        s[13] = s[9];
        s[9] = s[5];
        s[5] = s[1];
        s[1] = t;
        s.swap(2, 10);
        s.swap(6, 14);
        let t = s[3];
        s[3] = s[7];
        s[7] = s[11];
        s[11] = s[15];
        s[15] = t;

        for b in s.iter_mut() {
            *b = AES_TBL.isbox[*b as usize];
        }
        for i in 0..16 {
            s[i] ^= rk[(r - 1) * 16 + i];
        }
        if r > 1 {
            for c in (0..16).step_by(4) {
                let (a0, a1, a2, a3) = (s[c], s[c + 1], s[c + 2], s[c + 3]);
                s[c] = gf256_mul(a0, 0x0e)
                    ^ gf256_mul(a1, 0x0b)
                    ^ gf256_mul(a2, 0x0d)
                    ^ gf256_mul(a3, 0x09);
                s[c + 1] = gf256_mul(a0, 0x09)
                    ^ gf256_mul(a1, 0x0e)
                    ^ gf256_mul(a2, 0x0b)
                    ^ gf256_mul(a3, 0x0d);
                s[c + 2] = gf256_mul(a0, 0x0d)
                    ^ gf256_mul(a1, 0x09)
                    ^ gf256_mul(a2, 0x0e)
                    ^ gf256_mul(a3, 0x0b);
                s[c + 3] = gf256_mul(a0, 0x0b)
                    ^ gf256_mul(a1, 0x0d)
                    ^ gf256_mul(a2, 0x09)
                    ^ gf256_mul(a3, 0x0e);
            }
        }
    }
}

pub fn aes256_ecb_encrypt_pkcs7(key: &[u8; 32], pt: &[u8]) -> Vec<u8> {
    let mut rk = aes256_expand_key(key);
    let pad_len = 16 - (pt.len() & 15);
    let mut out = Vec::with_capacity(pt.len() + pad_len);
    let mut blk = [0u8; 16];
    let mut off = 0usize;

    while off + 16 <= pt.len() {
        blk.copy_from_slice(&pt[off..off + 16]);
        aes256_enc_blk(&rk, &mut blk);
        out.extend_from_slice(&blk);
        off += 16;
    }

    blk.fill(pad_len as u8);
    if off < pt.len() {
        let rem = pt.len() - off;
        blk[..rem].copy_from_slice(&pt[off..]);
    }
    aes256_enc_blk(&rk, &mut blk);
    out.extend_from_slice(&blk);

    zeroize_slice(&mut rk);
    zeroize_slice(&mut blk);
    out
}

pub fn aes256_ecb_decrypt_pkcs7(key: &[u8; 32], ct: &[u8]) -> Result<Vec<u8>, CryptoError> {
    if ct.is_empty() || (ct.len() & 15) != 0 {
        return Err(CryptoError::InvalidInput);
    }
    let mut rk = aes256_expand_key(key);
    let mut out = Vec::with_capacity(ct.len());
    let mut blk = [0u8; 16];

    for chunk in ct.chunks_exact(16) {
        blk.copy_from_slice(chunk);
        aes256_dec_blk(&rk, &mut blk);
        out.extend_from_slice(&blk);
    }

    let last_start = out.len() - 16;
    let mut pad_val = out[out.len() - 1];
    let mut bad = 0u8;
    if pad_val == 0 || pad_val > 16 {
        bad = 1;
        pad_val = 16;
    }
    let pad_start = 16 - pad_val as usize;
    for i in 0..16 {
        if i >= pad_start {
            bad |= out[last_start + i] ^ pad_val;
        }
    }
    zeroize_slice(&mut rk);
    zeroize_slice(&mut blk);
    let bad_v = unsafe { std::ptr::read_volatile(&bad) };
    if bad_v != 0 {
        zeroize_slice(&mut out);
        return Err(CryptoError::InvalidPadding);
    }
    out.truncate(out.len() - pad_val as usize);
    Ok(out)
}

// ============================================================================
// 7. RFC 3610 AES-128-CCM AEAD
// ============================================================================

fn ccm_params_valid(nonce_len: usize, tag_len: usize, msg_len: usize) -> bool {
    if !(7..=13).contains(&nonce_len) {
        return false;
    }
    if !(4..=16).contains(&tag_len) || (tag_len & 1) != 0 {
        return false;
    }
    let l = 15 - nonce_len;
    if l < 8 && ((msg_len as u64) >> (l * 8)) != 0 {
        return false;
    }
    true
}

fn ccm_compute_mac(
    rk: &[u8; 176],
    nonce: &[u8],
    aad: &[u8],
    pt: &[u8],
    tag_len: usize,
) -> [u8; 16] {
    let l = 15 - nonce.len();
    let mut blk = [0u8; 16];
    blk[0] = (if !aad.is_empty() { 0x40 } else { 0x00 })
        | ((((tag_len - 2) / 2) as u8) << 3)
        | ((l - 1) as u8);
    blk[1..1 + nonce.len()].copy_from_slice(nonce);
    let mut rem_len = pt.len() as u64;
    for i in 0..l {
        blk[15 - i] = (rem_len & 0xff) as u8;
        rem_len >>= 8;
    }
    aes128_enc_blk(rk, &mut blk);

    if !aad.is_empty() {
        let mut ablk = [0u8; 16];
        let a64 = aad.len() as u64;
        let mut pos = if a64 < 0xff00 {
            ablk[0] = (a64 >> 8) as u8;
            ablk[1] = (a64 & 0xff) as u8;
            2usize
        } else if a64 <= 0xffff_ffff {
            ablk[0] = 0xff;
            ablk[1] = 0xfe;
            ablk[2..6].copy_from_slice(&(a64 as u32).to_be_bytes());
            6usize
        } else {
            ablk[0] = 0xff;
            ablk[1] = 0xff;
            ablk[2..10].copy_from_slice(&a64.to_be_bytes());
            10usize
        };
        let mut aoff = 0usize;
        while aoff < aad.len() {
            let take = (aad.len() - aoff).min(16 - pos);
            ablk[pos..pos + take].copy_from_slice(&aad[aoff..aoff + take]);
            aoff += take;
            pos += take;
            if pos == 16 || aoff == aad.len() {
                for i in 0..16 {
                    blk[i] ^= ablk[i];
                }
                aes128_enc_blk(rk, &mut blk);
                ablk.fill(0);
                pos = 0;
            }
        }
        zeroize_slice(&mut ablk);
    }

    for chunk in pt.chunks(16) {
        for (i, &b) in chunk.iter().enumerate() {
            blk[i] ^= b;
        }
        aes128_enc_blk(rk, &mut blk);
    }
    blk
}

fn ccm_ctr_crypt(rk: &[u8; 176], nonce: &[u8], input: &[u8], out: &mut [u8]) -> [u8; 16] {
    let l = 15 - nonce.len();
    let mut ctr = [0u8; 16];
    ctr[0] = (l - 1) as u8;
    ctr[1..1 + nonce.len()].copy_from_slice(nonce);

    let mut s0 = ctr;
    aes128_enc_blk(rk, &mut s0);

    let mut ks = [0u8; 16];
    for (idx, (in_c, out_c)) in input.chunks(16).zip(out.chunks_mut(16)).enumerate() {
        let mut v = (idx as u64) + 1;
        for i in 0..l {
            ctr[15 - i] = (v & 0xff) as u8;
            v >>= 8;
        }
        ks = ctr;
        aes128_enc_blk(rk, &mut ks);
        for i in 0..in_c.len() {
            out_c[i] = in_c[i] ^ ks[i];
        }
    }
    zeroize_slice(&mut ctr);
    zeroize_slice(&mut ks);
    s0
}

pub fn aes128_ccm_encrypt(
    key: &[u8; 16],
    nonce: &[u8],
    aad: &[u8],
    pt: &[u8],
    tag_len: usize,
) -> Result<(Vec<u8>, Vec<u8>), CryptoError> {
    if !ccm_params_valid(nonce.len(), tag_len, pt.len()) {
        return Err(CryptoError::InvalidInput);
    }
    let mut rk = aes128_expand_key(key);
    let mut mac = ccm_compute_mac(&rk, nonce, aad, pt, tag_len);
    let mut ct = vec![0u8; pt.len()];
    let mut s0 = ccm_ctr_crypt(&rk, nonce, pt, &mut ct);
    let mut tag = vec![0u8; tag_len];
    for i in 0..tag_len {
        tag[i] = mac[i] ^ s0[i];
    }
    zeroize_slice(&mut rk);
    zeroize_slice(&mut mac);
    zeroize_slice(&mut s0);
    Ok((ct, tag))
}

pub fn aes128_ccm_decrypt(
    key: &[u8; 16],
    nonce: &[u8],
    aad: &[u8],
    ct: &[u8],
    tag: &[u8],
) -> Result<Vec<u8>, CryptoError> {
    if !ccm_params_valid(nonce.len(), tag.len(), ct.len()) {
        return Err(CryptoError::InvalidInput);
    }
    let mut rk = aes128_expand_key(key);
    let mut pt = vec![0u8; ct.len()];
    let mut s0 = ccm_ctr_crypt(&rk, nonce, ct, &mut pt);
    let mut mac = ccm_compute_mac(&rk, nonce, aad, &pt, tag.len());
    let mut exp_tag = [0u8; 16];
    for i in 0..tag.len() {
        exp_tag[i] = mac[i] ^ s0[i];
    }
    let ok = ct_eq(&exp_tag[..tag.len()], tag);
    zeroize_slice(&mut rk);
    zeroize_slice(&mut mac);
    zeroize_slice(&mut s0);
    zeroize_slice(&mut exp_tag);
    if !ok {
        zeroize_slice(&mut pt);
        return Err(CryptoError::AuthFailed);
    }
    Ok(pt)
}

// ============================================================================
// 8. RFC 3526 Group 5 MODP-1536 Diffie-Hellman ([u64; 24] CIOS Montgomery)
// ============================================================================

/// 1536-bit big unsigned integer in little-endian `u64` limbs (`limbs[0]` = LSW).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BigUint1536(pub [u64; 24]);

/// RFC 3526 §2 Group 5 1536-bit prime (big-endian 64-bit words, MSW first).
const MODP1536_P_BE: [u64; 24] = [
    0xffff_ffff_ffff_ffff,
    0xc90f_daa2_2168_c234,
    0xc4c6_628b_80dc_1cd1,
    0x2902_4e08_8a67_cc74,
    0x020b_bea6_3b13_9b22,
    0x514a_0879_8e34_04dd,
    0xef95_19b3_cd3a_431b,
    0x302b_0a6d_f25f_1437,
    0x4fe1_356d_6d51_c245,
    0xe485_b576_625e_7ec6,
    0xf44c_42e9_a637_ed6b,
    0x0bff_5cb6_f406_b7ed,
    0xee38_6bfb_5a89_9fa5,
    0xae9f_2411_7c4b_1fe6,
    0x4928_6651_ece4_5b3d,
    0xc200_7cb8_a163_bf05,
    0x98da_4836_1c55_d39a,
    0x6916_3fa8_fd24_cf5f,
    0x8365_5d23_dca3_ad96,
    0x1c62_f356_2085_52bb,
    0x9ed5_2907_7096_966d,
    0x670c_354e_4abc_9804,
    0xf174_6c08_ca23_7327,
    0xffff_ffff_ffff_ffff,
];

const fn modp1536_p_le() -> [u64; 24] {
    let mut out = [0u64; 24];
    let mut i = 0;
    while i < 24 {
        out[i] = MODP1536_P_BE[23 - i];
        i += 1;
    }
    out
}

const MODP1536_P_LE: [u64; 24] = modp1536_p_le();

impl BigUint1536 {
    pub const ZERO: Self = Self([0u64; 24]);

    pub fn from_be_bytes(src: &[u8; MODP1536_BYTES]) -> Self {
        let mut limbs = [0u64; 24];
        for i in 0..24 {
            let off = (23 - i) * 8;
            limbs[i] = u64::from_be_bytes([
                src[off],
                src[off + 1],
                src[off + 2],
                src[off + 3],
                src[off + 4],
                src[off + 5],
                src[off + 6],
                src[off + 7],
            ]);
        }
        Self(limbs)
    }

    pub fn to_be_bytes(&self) -> [u8; MODP1536_BYTES] {
        let mut dst = [0u8; MODP1536_BYTES];
        for i in 0..24 {
            let off = (23 - i) * 8;
            dst[off..off + 8].copy_from_slice(&self.0[i].to_be_bytes());
        }
        dst
    }
}

fn limbs64_cmp(a: &[u64], b: &[u64]) -> std::cmp::Ordering {
    for i in (0..a.len()).rev() {
        if a[i] != b[i] {
            return a[i].cmp(&b[i]);
        }
    }
    std::cmp::Ordering::Equal
}

fn limbs64_sub_in_place(a: &mut [u64], b: &[u64]) {
    let mut borrow = 0u128;
    for i in 0..a.len() {
        let ai = a[i] as u128;
        let sub = (b[i] as u128) + borrow;
        a[i] = ai.wrapping_sub(sub) as u64;
        borrow = u128::from(ai < sub);
    }
}

fn limbs64_dbl_mod(r: &mut [u64], m: &[u64]) {
    let mut carry = 0u64;
    for w in r.iter_mut() {
        let next_c = *w >> 63;
        *w = (*w << 1) | carry;
        carry = next_c;
    }
    if carry != 0 || limbs64_cmp(r, m) != std::cmp::Ordering::Less {
        limbs64_sub_in_place(r, m);
    }
}

fn mont_inv64(m0: u64) -> u64 {
    let mut x = 1u64;
    for _ in 0..6 {
        x = x.wrapping_mul(2u64.wrapping_sub(m0.wrapping_mul(x)));
    }
    0u64.wrapping_sub(x)
}

fn mont_mul_u64<const N: usize>(
    a: &[u64; N],
    b: &[u64; N],
    m: &[u64; N],
    n0: u64,
) -> [u64; N] {
    let mut t = [0u64; N];
    let mut t_hi0 = 0u64;

    for &bi in b.iter() {
        let mut carry = 0u128;
        for j in 0..N {
            let uv = (t[j] as u128) + (a[j] as u128) * (bi as u128) + carry;
            t[j] = uv as u64;
            carry = uv >> 64;
        }
        let sum = (t_hi0 as u128) + carry;
        t_hi0 = sum as u64;
        let t_hi1 = (sum >> 64) as u64;

        let q = t[0].wrapping_mul(n0);
        let mut c2 = ((t[0] as u128) + (q as u128) * (m[0] as u128)) >> 64;
        for j in 1..N {
            let uv = (t[j] as u128) + (q as u128) * (m[j] as u128) + c2;
            t[j - 1] = uv as u64;
            c2 = uv >> 64;
        }
        let sum2 = (t_hi0 as u128) + c2;
        t[N - 1] = sum2 as u64;
        t_hi0 = t_hi1.wrapping_add((sum2 >> 64) as u64);
    }

    if t_hi0 != 0 || limbs64_cmp(&t, m) != std::cmp::Ordering::Less {
        limbs64_sub_in_place(&mut t, m);
    }
    t
}

fn mont_modexp_u64<const N: usize>(
    base_in: &[u64; N],
    exp_be: &[u8],
    m: &[u64; N],
) -> [u64; N] {
    let n0 = mont_inv64(m[0]);
    let mut rr = [0u64; N];
    rr[0] = 1;
    for _ in 0..(128 * N) {
        limbs64_dbl_mod(&mut rr, m);
    }
    let mut one = [0u64; N];
    one[0] = 1;

    let mut base = *base_in;
    if limbs64_cmp(&base, m) != std::cmp::Ordering::Less {
        limbs64_sub_in_place(&mut base, m);
    }

    let mut acc = mont_mul_u64(&one, &rr, m, n0);
    let mut base_m = mont_mul_u64(&base, &rr, m, n0);
    let mut started = false;

    for &eb in exp_be {
        for bit in (0..8).rev() {
            let b = (eb >> bit) & 1;
            if !started {
                if b == 0 {
                    continue;
                }
                started = true;
                acc = base_m;
                continue;
            }
            acc = mont_mul_u64(&acc, &acc, m, n0);
            if b != 0 {
                acc = mont_mul_u64(&acc, &base_m, m, n0);
            }
        }
    }

    let res = mont_mul_u64(&acc, &one, m, n0);
    zeroize_u64_slice(&mut acc);
    zeroize_u64_slice(&mut base_m);
    zeroize_u64_slice(&mut base);
    res
}

fn is_trivial_dh1536_peer(peer: &[u64; 24]) -> bool {
    let mut one = [0u64; 24];
    one[0] = 1;
    if limbs64_cmp(peer, &one) != std::cmp::Ordering::Greater {
        return true;
    }
    let mut p_minus_1 = MODP1536_P_LE;
    limbs64_sub_in_place(&mut p_minus_1, &one);
    limbs64_cmp(peer, &p_minus_1) != std::cmp::Ordering::Less
}

pub fn dh1536_pubkey(secret: &[u8; MODP1536_BYTES]) -> Result<[u8; MODP1536_BYTES], CryptoError> {
    if secret.iter().all(|&b| b == 0) {
        return Err(CryptoError::InvalidInput);
    }
    let mut g = [0u64; 24];
    g[0] = 2;
    let res = mont_modexp_u64(&g, secret, &MODP1536_P_LE);
    Ok(BigUint1536(res).to_be_bytes())
}

pub fn dh1536_shared(
    secret: &[u8; MODP1536_BYTES],
    peer_pub: &[u8; MODP1536_BYTES],
) -> Result<[u8; MODP1536_BYTES], CryptoError> {
    let peer = BigUint1536::from_be_bytes(peer_pub);
    if is_trivial_dh1536_peer(&peer.0) {
        return Err(CryptoError::TrivialPeerKey);
    }
    let mut res = mont_modexp_u64(&peer.0, secret, &MODP1536_P_LE);
    let out = BigUint1536(res).to_be_bytes();
    zeroize_u64_slice(&mut res);
    Ok(out)
}

// ============================================================================
// 9. WFA WSC 2.0 §6.4 Key Derivation Function
// ============================================================================

/// Derives `(AuthKey[32], KeyWrapKey[16])` per WFA WSC 2.0 §6.4.
pub fn wsc_kdf_keys(
    dh_shared: &[u8; MODP1536_BYTES],
    nonce_e: &[u8; 16],
    mac_e: &[u8; 6],
    nonce_r: &[u8; 16],
) -> ([u8; 32], [u8; 16]) {
    const LABEL: &[u8] = b"Wi-Fi Easy and Secure Key Derivation";
    const TOTAL_BITS_BE: [u8; 4] = [0x00, 0x00, 0x02, 0x80]; // 640 bits

    let mut dh_key = sha256(dh_shared);
    let mut kdk = hmac_sha256_spans(&dh_key, &[nonce_e, mac_e, nonce_r]);
    let mut prf = [0u8; 96];
    for iter in 1u32..=3 {
        let i_be = iter.to_be_bytes();
        let blk = hmac_sha256_spans(&kdk, &[&i_be, LABEL, &TOTAL_BITS_BE]);
        let off = ((iter - 1) as usize) * 32;
        prf[off..off + 32].copy_from_slice(&blk);
    }

    let mut auth_key = [0u8; 32];
    let mut wrap_key = [0u8; 16];
    auth_key.copy_from_slice(&prf[..32]);
    wrap_key.copy_from_slice(&prf[32..48]);

    zeroize_slice(&mut dh_key);
    zeroize_slice(&mut kdk);
    zeroize_slice(&mut prf);
    (auth_key, wrap_key)
}

// ============================================================================
// 10. Non-Blocking CSPRNG (/dev/urandom + CLOCK_MONOTONIC + HMAC-SHA256 CTR)
// ============================================================================

struct RngState {
    pool: [u8; 32],
    ctr: u64,
    seeded: bool,
}

static RNG: OnceLock<Mutex<RngState>> = OnceLock::new();

fn rng_state() -> &'static Mutex<RngState> {
    RNG.get_or_init(|| {
        Mutex::new(RngState {
            pool: [0u8; 32],
            ctr: 0,
            seeded: false,
        })
    })
}

fn mix_seed_locked(st: &mut RngState, seed: &[u8]) {
    let mut urand = [0u8; 32];
    if let Ok(mut f) = File::open("/dev/urandom") {
        let _ = f.read(&mut urand);
    }
    let ns = ferro_sys::libc_ffi::monotonic_ns().to_le_bytes();
    let pid = std::process::id().to_le_bytes();

    let mut h = Sha256::new();
    h.update(&st.pool);
    h.update(&urand);
    h.update(&ns);
    h.update(&pid);
    if !seed.is_empty() {
        h.update(seed);
    }
    st.pool = h.finalize();
    st.seeded = true;
    zeroize_slice(&mut urand);
}

pub fn rng_mix_seed(seed: &[u8]) {
    if let Ok(mut st) = rng_state().lock() {
        mix_seed_locked(&mut st, seed);
    }
}

pub fn rng_fill(dst: &mut [u8]) {
    let Ok(mut st) = rng_state().lock() else {
        return;
    };
    if !st.seeded {
        mix_seed_locked(&mut st, &[]);
    }
    let mut off = 0usize;
    let mut block = [0u8; 32];
    while off < dst.len() {
        st.ctr = st.ctr.wrapping_add(1);
        let ctr_be = st.ctr.to_be_bytes();
        block = hmac_sha256(&st.pool, &ctr_be);
        let take = (dst.len() - off).min(32);
        dst[off..off + take].copy_from_slice(&block[..take]);
        off += take;
    }
    // Forward secrecy ratchet
    mix_seed_locked(&mut st, &block);
    zeroize_slice(&mut block);
}

// ============================================================================
// 11. RSA-2048 (e = 65537) PKCS#1 v1.5 & X.509 SPKI PEM Codec
// ============================================================================

#[derive(Clone)]
pub struct Rsa2048Key {
    pub n: [u8; RSA2048_BYTES],
    pub d: [u8; RSA2048_BYTES],
    pub e: u32,
}

impl Drop for Rsa2048Key {
    fn drop(&mut self) {
        zeroize_slice(&mut self.d);
    }
}

fn limbs64_from_be<const N: usize>(src: &[u8]) -> [u64; N] {
    let mut out = [0u64; N];
    for i in 0..N {
        let off = (N - 1 - i) * 8;
        out[i] = u64::from_be_bytes([
            src[off],
            src[off + 1],
            src[off + 2],
            src[off + 3],
            src[off + 4],
            src[off + 5],
            src[off + 6],
            src[off + 7],
        ]);
    }
    out
}

fn limbs64_to_be<const N: usize>(src: &[u64; N], dst: &mut [u8]) {
    for i in 0..N {
        let off = (N - 1 - i) * 8;
        dst[off..off + 8].copy_from_slice(&src[i].to_be_bytes());
    }
}

fn limbs64_mod_u64(a: &[u64], modulus: u64) -> u64 {
    let m = modulus as u128;
    let mut rem = 0u128;
    for &w in a.iter().rev() {
        rem = ((rem << 64) | (w as u128)) % m;
    }
    rem as u64
}

fn mul_1024x1024(a: &[u64; 16], b: &[u64; 16]) -> [u64; 32] {
    let mut out = [0u64; 32];
    for i in 0..16 {
        let mut carry = 0u128;
        for j in 0..16 {
            let uv = (out[i + j] as u128) + (a[i] as u128) * (b[j] as u128) + carry;
            out[i + j] = uv as u64;
            carry = uv >> 64;
        }
        out[i + 16] = carry as u64;
    }
    out
}

fn small_odd_primes() -> [u16; 256] {
    let mut out = [0u16; 256];
    let mut cnt = 0usize;
    let mut cand = 3u32;
    while cnt < 256 {
        let mut prime = true;
        let mut d = 3u32;
        while d * d <= cand {
            if cand % d == 0 {
                prime = false;
                break;
            }
            d += 2;
        }
        if prime {
            out[cnt] = cand as u16;
            cnt += 1;
        }
        cand += 2;
    }
    out
}

fn prime1024_miller_rabin(cand: &[u64; 16]) -> bool {
    const BASES: [u64; 8] = [2, 3, 5, 7, 11, 13, 17, 19];
    let mut nm1 = *cand;
    nm1[0] &= !1u64;
    let mut d_odd = nm1;
    let mut s = 0u32;
    while (d_odd[0] & 1) == 0 {
        let mut carry = 0u64;
        for w in d_odd.iter_mut().rev() {
            let next_c = *w & 1;
            *w = (*w >> 1) | (carry << 63);
            carry = next_c;
        }
        s += 1;
    }
    let mut exp_be = [0u8; 128];
    limbs64_to_be(&d_odd, &mut exp_be);

    let n0 = mont_inv64(cand[0]);
    let mut rr = [0u64; 16];
    rr[0] = 1;
    for _ in 0..(128 * 16) {
        limbs64_dbl_mod(&mut rr, cand);
    }
    let mut one = [0u64; 16];
    one[0] = 1;

    for &b in &BASES {
        let mut wit = [0u64; 16];
        wit[0] = b;
        wit = mont_modexp_u64(&wit, &exp_be, cand);
        if wit == one || wit == nm1 {
            continue;
        }
        let mut acc = mont_mul_u64(&wit, &rr, cand, n0);
        let mut passed = false;
        for _ in 1..s {
            acc = mont_mul_u64(&acc, &acc, cand, n0);
            wit = mont_mul_u64(&acc, &one, cand, n0);
            if wit == nm1 {
                passed = true;
                break;
            }
            if wit == one {
                return false;
            }
        }
        if !passed {
            return false;
        }
    }
    true
}

fn gen_prime1024(small: &[u16; 256]) -> Result<[u64; 16], CryptoError> {
    let mut raw = [0u8; 128];
    for _ in 0..8192 {
        rng_fill(&mut raw);
        raw[0] |= 0xc0;
        raw[127] |= 0x01;
        let cand: [u64; 16] = limbs64_from_be(&raw);
        if limbs64_mod_u64(&cand, RSA_EXP_E as u64) == 1 {
            continue;
        }
        if small
            .iter()
            .any(|&p| limbs64_mod_u64(&cand, p as u64) == 0)
        {
            continue;
        }
        if prime1024_miller_rabin(&cand) {
            zeroize_slice(&mut raw);
            return Ok(cand);
        }
    }
    zeroize_slice(&mut raw);
    Err(CryptoError::KeyGenFailed)
}

fn modinv_65537(a: u32) -> u32 {
    let mut base = (a % RSA_EXP_E) as u64;
    let mut res = 1u64;
    let mut exp = RSA_EXP_E - 2;
    while exp > 0 {
        if (exp & 1) != 0 {
            res = (res * base) % (RSA_EXP_E as u64);
        }
        base = (base * base) % (RSA_EXP_E as u64);
        exp >>= 1;
    }
    res as u32
}

pub fn rsa2048_keygen() -> Result<Rsa2048Key, CryptoError> {
    let small = small_odd_primes();
    let mut p = gen_prime1024(&small)?;
    let mut q;
    let mut guard = 0u32;
    loop {
        q = gen_prime1024(&small)?;
        guard += 1;
        if p[15] != q[15] {
            break;
        }
        if guard > 16 {
            zeroize_u64_slice(&mut p);
            zeroize_u64_slice(&mut q);
            return Err(CryptoError::KeyGenFailed);
        }
    }

    let n = mul_1024x1024(&p, &q);
    let mut pm1 = p;
    let mut qm1 = q;
    pm1[0] &= !1u64;
    qm1[0] &= !1u64;
    let mut phi = mul_1024x1024(&pm1, &qm1);

    let phi_r = limbs64_mod_u64(&phi, RSA_EXP_E as u64) as u32;
    if phi_r == 0 || (n[31] & (1u64 << 63)) == 0 {
        zeroize_u64_slice(&mut p);
        zeroize_u64_slice(&mut q);
        zeroize_u64_slice(&mut phi);
        return Err(CryptoError::KeyGenFailed);
    }
    let inv_phi = modinv_65537(phi_r);
    let k_mult = (RSA_EXP_E - inv_phi) as u128;

    let mut kphi1 = [0u64; 33];
    let mut carry = 1u128;
    for i in 0..32 {
        let prod = (phi[i] as u128) * k_mult + carry;
        kphi1[i] = prod as u64;
        carry = prod >> 64;
    }
    kphi1[32] = carry as u64;

    let mut d = [0u64; 32];
    let mut rem = 0u128;
    for i in (0..33).rev() {
        let cur = (rem << 64) | (kphi1[i] as u128);
        let qw = cur / (RSA_EXP_E as u128);
        rem = cur % (RSA_EXP_E as u128);
        if i < 32 {
            d[i] = qw as u64;
        }
    }

    zeroize_u64_slice(&mut p);
    zeroize_u64_slice(&mut q);
    zeroize_u64_slice(&mut pm1);
    zeroize_u64_slice(&mut qm1);
    zeroize_u64_slice(&mut phi);
    zeroize_u64_slice(&mut kphi1);

    if rem != 0 {
        zeroize_u64_slice(&mut d);
        return Err(CryptoError::KeyGenFailed);
    }

    let mut n_be = [0u8; RSA2048_BYTES];
    let mut d_be = [0u8; RSA2048_BYTES];
    limbs64_to_be(&n, &mut n_be);
    limbs64_to_be(&d, &mut d_be);
    zeroize_u64_slice(&mut d);

    Ok(Rsa2048Key {
        n: n_be,
        d: d_be,
        e: RSA_EXP_E,
    })
}

fn b64_encode_pem_lines(input: &[u8]) -> String {
    const TBL: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(input.len() * 4 / 3 + 16);
    let mut col = 0usize;
    for chunk in input.chunks(3) {
        let v = ((chunk[0] as u32) << 16)
            | ((chunk.get(1).copied().unwrap_or(0) as u32) << 8)
            | (chunk.get(2).copied().unwrap_or(0) as u32);
        let quad = [
            TBL[((v >> 18) & 63) as usize] as char,
            TBL[((v >> 12) & 63) as usize] as char,
            if chunk.len() > 1 {
                TBL[((v >> 6) & 63) as usize] as char
            } else {
                '='
            },
            if chunk.len() > 2 {
                TBL[(v & 63) as usize] as char
            } else {
                '='
            },
        ];
        for ch in quad {
            out.push(ch);
            col += 1;
            if col == 64 {
                out.push('\n');
                col = 0;
            }
        }
    }
    if col > 0 {
        out.push('\n');
    }
    out
}

fn b64_decode_pem(s: &str) -> Result<Vec<u8>, CryptoError> {
    let mut acc = 0u32;
    let mut bits = 0u32;
    let mut out = Vec::with_capacity(s.len() * 3 / 4);
    for b in s.bytes() {
        if b == b'=' || b == b'-' {
            break;
        }
        if matches!(b, b' ' | b'\t' | b'\r' | b'\n') {
            continue;
        }
        let v = match b {
            b'A'..=b'Z' => (b - b'A') as u32,
            b'a'..=b'z' => (26 + b - b'a') as u32,
            b'0'..=b'9' => (52 + b - b'0') as u32,
            b'+' => 62,
            b'/' => 63,
            _ => return Err(CryptoError::PemDecode),
        };
        acc = (acc << 6) | v;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push(((acc >> bits) & 0xff) as u8);
        }
    }
    Ok(out)
}

fn der_read_tlv<'a>(buf: &'a [u8], off: &mut usize) -> Option<(u8, &'a [u8])> {
    if *off + 2 > buf.len() {
        return None;
    }
    let tag = buf[*off];
    let lb = buf[*off + 1];
    *off += 2;
    let vlen = if (lb & 0x80) == 0 {
        lb as usize
    } else {
        let nb = (lb & 0x7f) as usize;
        if nb == 0 || nb > 3 || *off + nb > buf.len() {
            return None;
        }
        let mut l = 0usize;
        for _ in 0..nb {
            l = (l << 8) | (buf[*off] as usize);
            *off += 1;
        }
        l
    };
    if *off + vlen > buf.len() {
        return None;
    }
    let val = &buf[*off..*off + vlen];
    *off += vlen;
    Some((tag, val))
}

pub fn rsa2048_export_spki_pem(kp: &Rsa2048Key) -> Result<String, CryptoError> {
    const SPKI_HDR: [u8; 33] = [
        0x30, 0x82, 0x01, 0x22, 0x30, 0x0d, 0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01,
        0x01, 0x01, 0x05, 0x00, 0x03, 0x82, 0x01, 0x0f, 0x00, 0x30, 0x82, 0x01, 0x0a, 0x02, 0x82,
        0x01, 0x01, 0x00,
    ];
    const SPKI_TAIL: [u8; 5] = [0x02, 0x03, 0x01, 0x00, 0x01];

    if kp.e != RSA_EXP_E || (kp.n[0] & 0x80) == 0 {
        return Err(CryptoError::InvalidInput);
    }
    let mut der = [0u8; 294];
    der[..33].copy_from_slice(&SPKI_HDR);
    der[33..289].copy_from_slice(&kp.n);
    der[289..294].copy_from_slice(&SPKI_TAIL);

    let mut pem = String::with_capacity(460);
    pem.push_str("-----BEGIN PUBLIC KEY-----\n");
    pem.push_str(&b64_encode_pem_lines(&der));
    pem.push_str("-----END PUBLIC KEY-----\n");
    Ok(pem)
}

pub fn rsa2048_import_spki_pem(pem: &str) -> Result<([u8; RSA2048_BYTES], u32), CryptoError> {
    let beg_hdr = pem.find("-----BEGIN ").ok_or(CryptoError::PemDecode)?;
    let nl = pem[beg_hdr..].find('\n').ok_or(CryptoError::PemDecode)?;
    let body_start = beg_hdr + nl + 1;
    let end_rel = pem[body_start..]
        .find("-----END ")
        .ok_or(CryptoError::PemDecode)?;
    let der = b64_decode_pem(&pem[body_start..body_start + end_rel])?;
    if der.len() < 264 {
        return Err(CryptoError::PemDecode);
    }

    let mut off = 0usize;
    let (tag, seq_val) = der_read_tlv(&der, &mut off).ok_or(CryptoError::PemDecode)?;
    if tag != 0x30 {
        return Err(CryptoError::PemDecode);
    }

    let mut inner_off = 0usize;
    let (t1, _) = der_read_tlv(seq_val, &mut inner_off).ok_or(CryptoError::PemDecode)?;
    let rsa_seq = if t1 == 0x30 {
        let (t2, v2) = der_read_tlv(seq_val, &mut inner_off).ok_or(CryptoError::PemDecode)?;
        if t2 != 0x03 || v2.len() < 260 || v2[0] != 0x00 {
            return Err(CryptoError::PemDecode);
        }
        let mut bs_off = 1usize;
        let (rt, rv) = der_read_tlv(v2, &mut bs_off).ok_or(CryptoError::PemDecode)?;
        if rt != 0x30 {
            return Err(CryptoError::PemDecode);
        }
        rv
    } else if t1 == 0x02 {
        seq_val
    } else {
        return Err(CryptoError::PemDecode);
    };

    let mut roff = 0usize;
    let (nt, mut nv) = der_read_tlv(rsa_seq, &mut roff).ok_or(CryptoError::PemDecode)?;
    let (et, ev) = der_read_tlv(rsa_seq, &mut roff).ok_or(CryptoError::PemDecode)?;
    if nt != 0x02 || et != 0x02 {
        return Err(CryptoError::PemDecode);
    }
    while nv.len() > RSA2048_BYTES && nv[0] == 0x00 {
        nv = &nv[1..];
    }
    if nv.len() != RSA2048_BYTES || (nv[0] & 0x80) == 0 || (nv[255] & 1) == 0 {
        return Err(CryptoError::PemDecode);
    }
    if ev.is_empty() || ev.len() > 4 {
        return Err(CryptoError::PemDecode);
    }
    let mut e_val = 0u32;
    for &b in ev {
        e_val = (e_val << 8) | (b as u32);
    }
    if e_val < 3 || (e_val & 1) == 0 {
        return Err(CryptoError::PemDecode);
    }
    let mut n = [0u8; RSA2048_BYTES];
    n.copy_from_slice(nv);
    Ok((n, e_val))
}

pub fn rsa2048_pub_encrypt_pkcs1(
    n_be: &[u8; RSA2048_BYTES],
    e: u32,
    pt: &[u8],
) -> Result<[u8; RSA2048_BYTES], CryptoError> {
    if pt.len() > RSA2048_BYTES - 11
        || (n_be[0] & 0x80) == 0
        || (n_be[255] & 1) == 0
        || e < 3
        || (e & 1) == 0
    {
        return Err(CryptoError::InvalidInput);
    }

    let mut em = [0u8; RSA2048_BYTES];
    let ps_len = RSA2048_BYTES - 3 - pt.len();
    em[0] = 0x00;
    em[1] = 0x02;
    rng_fill(&mut em[2..2 + ps_len]);
    for b in &mut em[2..2 + ps_len] {
        while *b == 0 {
            let mut one = [0u8; 1];
            rng_fill(&mut one);
            *b = one[0];
        }
    }
    em[2 + ps_len] = 0x00;
    em[3 + ps_len..].copy_from_slice(pt);

    let m_le: [u64; 32] = limbs64_from_be(n_be);
    let mut msg_le: [u64; 32] = limbs64_from_be(&em);
    let ct_le = mont_modexp_u64(&msg_le, &e.to_be_bytes(), &m_le);

    let mut out = [0u8; RSA2048_BYTES];
    limbs64_to_be(&ct_le, &mut out);
    zeroize_slice(&mut em);
    zeroize_u64_slice(&mut msg_le);
    Ok(out)
}

pub fn rsa2048_priv_decrypt_pkcs1(
    kp: &Rsa2048Key,
    ct: &[u8; RSA2048_BYTES],
) -> Result<Vec<u8>, CryptoError> {
    if (kp.n[0] & 0x80) == 0 || (kp.n[255] & 1) == 0 || ct >= &kp.n {
        return Err(CryptoError::InvalidInput);
    }

    let m_le: [u64; 32] = limbs64_from_be(&kp.n);
    let ct_le: [u64; 32] = limbs64_from_be(ct);
    let mut pt_le = mont_modexp_u64(&ct_le, &kp.d, &m_le);

    let mut em = [0u8; RSA2048_BYTES];
    limbs64_to_be(&pt_le, &mut em);
    zeroize_u64_slice(&mut pt_le);

    // Constant-time PKCS#1 v1.5 block type 2 unpadding
    let mut bad = (em[0] as u32) | ((em[1] ^ 0x02) as u32);
    let mut sep_idx = 0usize;
    let mut found_sep = 0u32;
    for (i, &b) in em.iter().enumerate().skip(2) {
        let is_zero = u32::from(b == 0);
        let first_zero = is_zero & (1 - found_sep);
        sep_idx |= i * (first_zero as usize);
        found_sep |= is_zero;
    }
    if found_sep == 0 || sep_idx < 10 {
        bad |= 1;
    }
    let bad_v = unsafe { std::ptr::read_volatile(&bad) };
    if bad_v != 0 {
        zeroize_slice(&mut em);
        return Err(CryptoError::InvalidPadding);
    }
    let out = em[sep_idx + 1..].to_vec();
    zeroize_slice(&mut em);
    Ok(out)
}

// ============================================================================
// 12. Standalone LZMA1 (.lzma FORMAT_ALONE) Literal Range Encoder
// ============================================================================

struct LzmaRc {
    out: Vec<u8>,
    low: u64,
    range: u32,
    cache_size: u32,
    cache: u8,
}

impl LzmaRc {
    fn shift_low(&mut self) {
        if (self.low as u32) < 0xff00_0000 || (self.low >> 32) != 0 {
            let mut tmp = self.cache;
            let carry = (self.low >> 32) as u8;
            loop {
                self.out.push(tmp.wrapping_add(carry));
                tmp = 0xff;
                self.cache_size -= 1;
                if self.cache_size == 0 {
                    break;
                }
            }
            self.cache = ((self.low as u32) >> 24) as u8;
        }
        self.cache_size += 1;
        self.low = ((self.low as u32) << 8) as u64;
    }

    fn bit(&mut self, prob: &mut u16, bit: u32) {
        let bound = (self.range >> 11).wrapping_mul(*prob as u32);
        if bit == 0 {
            self.range = bound;
            *prob = prob.wrapping_add(((2048u32 - (*prob as u32)) >> 5) as u16);
        } else {
            self.low = self.low.wrapping_add(bound as u64);
            self.range = self.range.wrapping_sub(bound);
            *prob = prob.wrapping_sub(((*prob as u32) >> 5) as u16);
        }
        if self.range < 0x0100_0000 {
            self.range <<= 8;
            self.shift_low();
        }
    }
}

/// Standalone LZMA1 (`.lzma` FORMAT_ALONE) literal range encoder.
/// Writes a 13-byte `.lzma` header (`props=0x00 [lc=0, lp=0, pb=0]`, `dict_size=4096 LE32`,
/// `uncompressed_size=input.len() LE64`) + literal range-coded bitstream + 5-byte flush.
pub fn lzma1_compress(input: &[u8]) -> Vec<u8> {
    let mut rc = LzmaRc {
        out: Vec::with_capacity(18 + input.len() + input.len() / 8),
        low: 0,
        range: 0xffff_ffff,
        cache_size: 1,
        cache: 0,
    };

    // Standard 13-byte .lzma header
    rc.out.push(0x00); // lc=0, lp=0, pb=0
    rc.out.extend_from_slice(&4096u32.to_le_bytes());
    rc.out.extend_from_slice(&(input.len() as u64).to_le_bytes());

    let mut is_match0 = 1024u16;
    let mut lit_probs = [1024u16; 256];

    for &b in input {
        rc.bit(&mut is_match0, 0);
        let mut sym = 1usize;
        for bit_idx in (0..8).rev() {
            let bit = ((b >> bit_idx) & 1) as u32;
            rc.bit(&mut lit_probs[sym], bit);
            sym = (sym << 1) | (bit as usize);
        }
    }
    for _ in 0..5 {
        rc.shift_low();
    }
    rc.out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn decode_hex(s: &str) -> Vec<u8> {
        let mut out = Vec::with_capacity(s.len() / 2);
        let bytes = s.as_bytes();
        for i in (0..bytes.len()).step_by(2) {
            let hi = (bytes[i] as char).to_digit(16).unwrap();
            let lo = (bytes[i + 1] as char).to_digit(16).unwrap();
            out.push(((hi << 4) | lo) as u8);
        }
        out
    }

    #[test]
    fn zeroize_and_ct_eq() {
        let mut secret = [0xaa, 0xbb, 0xcc, 0xdd];
        assert!(ct_eq(&secret, &[0xaa, 0xbb, 0xcc, 0xdd]));
        assert!(!ct_eq(&secret, &[0xaa, 0xbb, 0xcc, 0xde]));
        assert!(!ct_eq(&secret, &[0xaa, 0xbb]));
        zeroize_slice(&mut secret);
        assert_eq!(secret, [0, 0, 0, 0]);
    }

    #[test]
    fn sha256_and_hmac_sha256_rfc4231_vectors() {
        // FIPS 180-4 SHA-256("abc")
        assert_eq!(
            hex_encode(&sha256(b"abc")),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        // RFC 4231 Test Case 1
        let key = [0x0bu8; 20];
        let tag = hmac_sha256(&key, b"Hi There");
        assert_eq!(
            hex_encode(&tag),
            "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7"
        );
        // Multi-span matches single-span
        let tag_sp = hmac_sha256_spans(&key, &[b"Hi ", b"There"]);
        assert_eq!(tag, tag_sp);
        // RFC 4231 Test Case 6 (key > 64 bytes)
        let key131 = [0xaau8; 131];
        let tag6 = hmac_sha256(
            &key131,
            b"Test Using Larger Than Block-Size Key - Hash Key First",
        );
        assert_eq!(
            hex_encode(&tag6),
            "60e431591ee0b67f0d8a26aacbf5b77f8e0bc6213728c5140546040f0ee37f54"
        );
    }

    #[test]
    fn sha1_hmac_sha1_and_pbkdf2_rfc_vectors() {
        // FIPS 180-4 SHA-1("abc")
        assert_eq!(
            hex_encode(&sha1(b"abc")),
            "a9993e364706816aba3e25717850c26c9cd0d89d"
        );
        // RFC 2202 HMAC-SHA1 Test Case 2
        let tag = hmac_sha1(b"Jefe", b"what do ya want for nothing?");
        assert_eq!(
            hex_encode(&tag),
            "effcdf6ae5eb2fa2d27416d5f184df9c259a7c79"
        );
        // RFC 6070 PBKDF2-HMAC-SHA1 ("password", "salt", c=1, dkLen=20)
        let mut dk = [0u8; 20];
        pbkdf2_hmac_sha1(b"password", b"salt", 1, &mut dk);
        assert_eq!(
            hex_encode(&dk),
            "0c60c80f961f0e71f3a9b524af6012062fe037a6"
        );
        // RFC 6070 ("password", "salt", c=2, dkLen=20)
        pbkdf2_hmac_sha1(b"password", b"salt", 2, &mut dk);
        assert_eq!(
            hex_encode(&dk),
            "ea6c014dc72d6f8ccd1ed92ace1d41f0d8de8957"
        );
        // IEEE 802.11 WPA2 PMK derivation ("password", "IEEE", c=4096, dkLen=32)
        let mut pmk = [0u8; 32];
        pbkdf2_hmac_sha1(b"password", b"IEEE", 4096, &mut pmk);
        assert_eq!(
            hex_encode(&pmk),
            "f42c6fc52df0ebef9ebb4b90b38a5f902e83fe1b135a70e23aed762e9710a12e"
        );
    }

    #[test]
    fn md5_rfc1321_and_crc32_vectors() {
        assert_eq!(hex_encode(&md5(b"")), "d41d8cd98f00b204e9800998ecf8427e");
        assert_eq!(hex_encode(&md5(b"abc")), "900150983cd24fb0d6963f7d28e17f72");
        assert_eq!(
            hex_encode(&md5(b"message digest")),
            "f96b697d7cb7938d525a2f31aaf161d0"
        );
        // IEEE 802.3 CRC-32("123456789") = 0xCBF43926
        assert_eq!(crc32(b"123456789"), 0xcbf4_3926);
        assert_eq!(crc32(b""), 0);
        // Raw uninverted CRC-32 (seed=0) differs from inverted standard CRC-32
        let r0 = crc32_raw0(0, b"123456789");
        assert_ne!(r0, 0xcbf4_3926);
        // Chained streaming crc32_raw0 equals oneshot
        let r_part = crc32_raw0(crc32_raw0(0, b"1234"), b"56789");
        assert_eq!(r0, r_part);
    }

    #[test]
    fn aes128_cbc_and_aes256_ecb_nist_fips197_vectors() {
        // FIPS 197 Appendix B AES-128 block vector
        let key128: [u8; 16] = decode_hex("2b7e151628aed2a6abf7158809cf4f3c")
            .try_into()
            .unwrap();
        let iv = [0u8; 16];
        let pt16 = decode_hex("3243f6a8885a308d313198a2e0370734");
        let ct = aes128_cbc_encrypt_pkcs7(&key128, &iv, &pt16);
        assert_eq!(ct.len(), 32);
        assert_eq!(
            hex_encode(&ct[..16]),
            "3925841d02dc09fbdc118597196a0b32"
        );
        let dec = aes128_cbc_decrypt_pkcs7(&key128, &iv, &ct).unwrap();
        assert_eq!(dec, pt16);
        // Tampered padding rejected
        let mut bad_ct = ct.clone();
        bad_ct[31] ^= 0x01;
        assert_eq!(
            aes128_cbc_decrypt_pkcs7(&key128, &iv, &bad_ct),
            Err(CryptoError::InvalidPadding)
        );

        // FIPS 197 Appendix C.3 AES-256 block vector
        let key256: [u8; 32] =
            decode_hex("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f")
                .try_into()
                .unwrap();
        let pt256 = decode_hex("00112233445566778899aabbccddeeff");
        let ct256 = aes256_ecb_encrypt_pkcs7(&key256, &pt256);
        assert_eq!(ct256.len(), 32);
        assert_eq!(
            hex_encode(&ct256[..16]),
            "8ea2b7ca516745bfeafc49904b496089"
        );
        let dec256 = aes256_ecb_decrypt_pkcs7(&key256, &ct256).unwrap();
        assert_eq!(dec256, pt256);
    }

    #[test]
    fn aes128_ccm_rfc3610_packet_vector1() {
        // RFC 3610 Section 8 Packet Vector #1
        let key: [u8; 16] = decode_hex("C0C1C2C3C4C5C6C7C8C9CACBCCCDCECF")
            .try_into()
            .unwrap();
        let nonce = decode_hex("00000003020100A0A1A2A3A4A5");
        let aad = decode_hex("0001020304050607");
        let pt = decode_hex("08090A0B0C0D0E0F101112131415161718191A1B1C1D1E");
        let exp_ct = decode_hex("588C979A61C663D2F066D0C2C0F989806D5F6B61DAC384");
        let exp_tag = decode_hex("17E8D12CFDF926E0");

        let (ct, tag) = aes128_ccm_encrypt(&key, &nonce, &aad, &pt, 8).unwrap();
        assert_eq!(ct, exp_ct);
        assert_eq!(tag, exp_tag);

        let dec = aes128_ccm_decrypt(&key, &nonce, &aad, &ct, &tag).unwrap();
        assert_eq!(dec, pt);

        let mut bad_tag = tag.clone();
        bad_tag[0] ^= 0x80;
        assert_eq!(
            aes128_ccm_decrypt(&key, &nonce, &aad, &ct, &bad_tag),
            Err(CryptoError::AuthFailed)
        );
    }

    #[test]
    fn dh1536_key_agreement_and_wsc_kdf() {
        let mut priv_a = [0u8; MODP1536_BYTES];
        let mut priv_b = [0u8; MODP1536_BYTES];
        priv_a[191] = 0x25;
        priv_a[190] = 0x13;
        priv_b[191] = 0x47;
        priv_b[190] = 0x89;

        let pub_a = dh1536_pubkey(&priv_a).unwrap();
        let pub_b = dh1536_pubkey(&priv_b).unwrap();
        assert_ne!(pub_a, pub_b);

        let sh_a = dh1536_shared(&priv_a, &pub_b).unwrap();
        let sh_b = dh1536_shared(&priv_b, &pub_a).unwrap();
        assert_eq!(sh_a, sh_b);

        // Reject trivial peer keys (0, 1, p-1)
        let zero = [0u8; MODP1536_BYTES];
        let mut one = [0u8; MODP1536_BYTES];
        one[191] = 1;
        assert_eq!(dh1536_shared(&priv_a, &zero), Err(CryptoError::TrivialPeerKey));
        assert_eq!(dh1536_shared(&priv_a, &one), Err(CryptoError::TrivialPeerKey));

        // WSC 2.0 KDF deterministic derivation
        let ne = [0x11u8; 16];
        let mac = [0x02, 0x5a, 0x4d, 0xaa, 0xbb, 0xcc];
        let nr = [0x22u8; 16];
        let (ak1, wk1) = wsc_kdf_keys(&sh_a, &ne, &mac, &nr);
        let (ak2, wk2) = wsc_kdf_keys(&sh_b, &ne, &mac, &nr);
        assert_eq!(ak1, ak2);
        assert_eq!(wk1, wk2);
        assert_ne!(ak1, [0u8; 32]);
        assert_ne!(wk1, [0u8; 16]);
    }

    #[test]
    fn rsa2048_spki_pem_and_pkcs1_roundtrip() {
        let kp = rsa2048_keygen().expect("rsa2048 keygen");
        let pem = rsa2048_export_spki_pem(&kp).expect("spki export");
        assert!(pem.starts_with("-----BEGIN PUBLIC KEY-----\n"));
        assert!(pem.ends_with("-----END PUBLIC KEY-----\n"));

        let (n, e) = rsa2048_import_spki_pem(&pem).expect("spki import");
        assert_eq!(n, kp.n);
        assert_eq!(e, RSA_EXP_E);

        let msg = b"FerroOS-AiMesh-Session-Key-2026!";
        let ct = rsa2048_pub_encrypt_pkcs1(&n, e, msg).expect("rsa enc");
        let pt = rsa2048_priv_decrypt_pkcs1(&kp, &ct).expect("rsa dec");
        assert_eq!(pt, msg);

        let mut bad = ct;
        bad[10] ^= 0xff;
        assert!(rsa2048_priv_decrypt_pkcs1(&kp, &bad).is_err());
    }

    #[test]
    fn lzma1_header_and_stream_structure() {
        let payload = b"{\"ssid\":\"FerroHome\",\"channel\":36}";
        let comp = lzma1_compress(payload);
        assert!(comp.len() >= 18);
        assert_eq!(comp[0], 0x00); // lc=0, lp=0, pb=0
        assert_eq!(&comp[1..5], &4096u32.to_le_bytes());
        assert_eq!(&comp[5..13], &(payload.len() as u64).to_le_bytes());
        // Deterministic output
        assert_eq!(comp, lzma1_compress(payload));
        // Empty input produces valid 18-byte stream (13B header + 5B flush)
        let empty = lzma1_compress(b"");
        assert_eq!(empty.len(), 18);
    }

    #[test]
    fn derive_ft_kh_key_matches_ferro_wifi_ctl_exactly() {
        let k1 = derive_ft_kh_key("SuperSecretPass!", 0x5a4d, "Ferro7").unwrap();
        let k2 = ferro_wifi_ctl::sync_local_wifi::derive_ft_kh_key(
            "SuperSecretPass!",
            Some("5a4d"),
            "Ferro7",
        );
        assert_eq!(k1.len(), 32);
        assert_eq!(k1, k2);
        assert!(derive_ft_kh_key("", 0x5a4d, "Ferro7").is_none());
    }
}
