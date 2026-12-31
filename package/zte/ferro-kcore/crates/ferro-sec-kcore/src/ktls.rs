// SPDX-License-Identifier: GPL-2.0-only
//! kTLS (`258` / `263`) TLS 1.2 / 1.3 AES-GCM & ChaCha20-Poly1305 record
//! framing validator, RFC 5288 / 7905 / 8446 nonce/IV + BTTL SEC J0
//! construction, max-record-length & 64-bit sequence-wrap safety guard, and
//! clean SW fallback decision engine.
//!
//! Strictly `#![no_std]`, zero heap allocation, zero panicking indexing, and
//! zero ARMv8 Crypto/NEON intrinsics.

use crate::pd_sched::{
    classify_zc_path, FerroSecZcInput, PD_BPOOL_NONE, PD_DIR_DEC, PD_DIR_ENC,
    PD_ZC_PATH_KMALLOC_BOUNCE, ZX_MAX_PKT_LEN,
};
use crate::{FERRO_SEC_EBADMSG, FERRO_SEC_EKEYEXPIRED, FERRO_SEC_EINVAL, FERRO_SEC_OK};

// ---------------------------------------------------------------------------
// TLS 1.2 / 1.3 Protocol Constants
// ---------------------------------------------------------------------------

pub const KTLS_VER_1_2: u16 = 0x0303;
pub const KTLS_VER_1_3: u16 = 0x0304;

pub const KTLS_CIPHER_AES_128_GCM: u8 = 1;
pub const KTLS_CIPHER_AES_256_GCM: u8 = 2;
pub const KTLS_CIPHER_CHACHA20_POLY1305: u8 = 3;
pub const KTLS_CIPHER_AES_128_CCM: u8 = 4;

pub const KTLS_CT_CHANGE_CIPHER_SPEC: u8 = 20;
pub const KTLS_CT_ALERT: u8 = 21;
pub const KTLS_CT_HANDSHAKE: u8 = 22;
pub const KTLS_CT_APPLICATION_DATA: u8 = 23;

pub const KTLS_HEADER_LEN: u16 = 5;
pub const KTLS_TAG_LEN: u16 = 16;
pub const KTLS_GCM_EXPLICIT_IV_LEN: u16 = 8;
pub const KTLS_TLS12_AAD_LEN: u8 = 13;
pub const KTLS_TLS13_AAD_LEN: u8 = 5;
pub const KTLS_MAX_PLAINTEXT_LEN: u32 = 16384;
/// RFC 8446 §5.2: TLSCiphertext.length <= 2^14 + 256 = 16640 (inner content + tag + pad).
pub const KTLS_TLS13_MAX_CIPHERTEXT_EXPANSION: u32 = 256;
pub const KTLS_TLS13_MAX_RECORD_LEN: u32 = KTLS_MAX_PLAINTEXT_LEN + KTLS_TLS13_MAX_CIPHERTEXT_EXPANSION;
/// RFC 5288: TLS 1.2 AES-GCM record body <= 16384 + 8 (explicit IV) + 16 (tag) = 16408.
pub const KTLS_TLS12_GCM_MAX_RECORD_LEN: u32 =
    KTLS_MAX_PLAINTEXT_LEN + (KTLS_GCM_EXPLICIT_IV_LEN as u32) + (KTLS_TAG_LEN as u32);
/// RFC 7905: TLS 1.2 ChaCha20-Poly1305 record body <= 16384 + 16 (tag) = 16400.
pub const KTLS_TLS12_CHACHA_MAX_RECORD_LEN: u32 = KTLS_MAX_PLAINTEXT_LEN + (KTLS_TAG_LEN as u32);

/// BTTL SEC hardware GCM IV modes (matching `priv->gcm_iv_mode` in `257`).
pub const KTLS_GCM_IV_MODE_J0_16B: u8 = 1;
pub const KTLS_GCM_IV_MODE_RAW_12B: u8 = 2;

/// Record execution route (`FerroSecKtlsRecordPlan::route`).
pub const KTLS_ROUTE_HW_OFFLOAD: u8 = 0;
pub const KTLS_ROUTE_SW_FALLBACK: u8 = 1;
pub const KTLS_ROUTE_REJECT: u8 = 2;

/// Explicit SW fallback / rejection reason codes (`FerroSecKtlsRecordPlan::reason`).
pub const KTLS_REASON_OK_HW: u8 = 0;
pub const KTLS_REASON_SW_UNSUPPORTED_CIPHER: u8 = 1;
pub const KTLS_REASON_SW_HW_UNAVAILABLE: u8 = 2;
pub const KTLS_REASON_SW_EMPTY_PAYLOAD: u8 = 3;
pub const KTLS_REASON_SW_SMALL_RECORD: u8 = 4;
pub const KTLS_REASON_SW_EXCEEDS_HW_LIMIT: u8 = 5;
pub const KTLS_REASON_ERR_BAD_VERSION: u8 = 6;
pub const KTLS_REASON_ERR_BAD_CONTENT_TYPE: u8 = 7;
pub const KTLS_REASON_ERR_RECORD_TOO_LARGE: u8 = 8;
pub const KTLS_REASON_ERR_RECORD_TOO_SHORT: u8 = 9;
pub const KTLS_REASON_ERR_SEQ_EXHAUSTED: u8 = 10;

/// Hardware capability bitflags (`FerroSecKtlsRecordReq::hw_caps`).
pub const KTLS_HW_CAP_GCM: u32 = 1 << 0;
pub const KTLS_HW_CAP_CCM: u32 = 1 << 1;
pub const KTLS_HW_CAP_RING_AAD: u32 = 1 << 2;
pub const KTLS_HW_CAP_DUAL_DMA: u32 = 1 << 3;
pub const KTLS_HW_CAP_UNALIGNED_DMA: u32 = 1 << 4;
pub const KTLS_HW_CAP_BPOOL_READY: u32 = 1 << 5;

// ---------------------------------------------------------------------------
// #[repr(C)] FFI Structures
// ---------------------------------------------------------------------------

/// Per-connection 64-bit TLS sequence-number wrap safety guard.
///
/// Guarantees a TLS record sequence number NEVER wraps from `u64::MAX` to `0`
/// (which would catastrophically reuse an AEAD nonce).
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FerroSecKtlsSeqGuard {
    pub seq_num: u64,
    pub hard_limit: u64,
    pub rekey_warn_limit: u64,
    pub wrapped_blocked: u8,
    pub rekey_required: u8,
    pub _pad: [u8; 6],
}

/// Nonce/IV construction request for TLS 1.2/1.3 AES-GCM & ChaCha20-Poly1305.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FerroSecKtlsNonceReq {
    pub seq_num: u64,
    pub tls_version: u16,
    pub cipher: u8,
    pub gcm_iv_mode: u8,
    pub _pad: u32,
    /// For TLS 1.2 AES-GCM: `static_iv[0..4]` is 4-byte implicit salt.
    /// For TLS 1.2 ChaCha20-Poly1305 & all TLS 1.3: `static_iv[0..12]` is 12-byte base IV.
    pub static_iv: [u8; 12],
    /// For TLS 1.2 AES-GCM: 8-byte explicit nonce (on TX, caller passes `explicit_iv`
    /// or `use_seq_as_explicit = 1`). Ignored for ChaCha20 / TLS 1.3.
    pub explicit_iv: [u8; 8],
    pub use_seq_as_explicit: u8,
    pub _pad2: [u8; 3],
}

/// Full kTLS record validation, framing, and HW/SW routing request.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FerroSecKtlsRecordReq {
    pub seq_num: u64,
    pub src_va: u64,
    pub dst_va: u64,
    pub full_va: u64,
    /// For TX (`dir=0`): plaintext length (excluding TLS 1.3 inner content type & tag).
    /// For RX (`dir=1`): wire record body length (after the 5-byte TLS record header).
    pub input_len: u32,
    pub min_hw_offload_len: u32,
    pub hw_caps: u32,
    pub dcache_line: u32,
    pub tls_version: u16,
    pub cipher: u8,
    pub dir: u8,
    pub content_type: u8,
    pub same_src_dst: u8,
    pub seq_exhausted: u8,
    pub gcm_iv_mode: u8,
}

/// Output of `ferro_sec_ktls_plan_record`: framing lengths, exact AAD bytes,
/// HW/SW routing decision, and cacheline-safe DMA zero-copy path.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FerroSecKtlsRecordPlan {
    pub route: u8,
    pub reason: u8,
    pub dma_path: u8,
    pub bpool_flags: u8,
    pub aad_len: u8,
    pub explicit_iv_len: u8,
    pub tag_len: u8,
    pub inner_ct_overhead: u8,
    pub crypt_plain_len: u16,
    pub wire_body_len: u16,
    pub pay_in_len: u16,
    pub pay_out_len: u16,
    pub aad_bytes: [u8; 16],
}

// ---------------------------------------------------------------------------
// Sequence-Wrap Safety Guard
// ---------------------------------------------------------------------------

impl FerroSecKtlsSeqGuard {
    /// Initializes the sequence guard with wrap-proof bounds.
    /// If `hard_limit == 0`, defaults to `u64::MAX`.
    /// If `rekey_warn_limit == 0` or `> hard_limit`, defaults to `hard_limit.saturating_sub(65536)`.
    pub fn init(&mut self, initial_seq: u64, hard_limit: u64, rekey_warn_limit: u64) -> i32 {
        let hlim = if hard_limit == 0 { u64::MAX } else { hard_limit };
        let wlim = if rekey_warn_limit == 0 || rekey_warn_limit > hlim {
            hlim.saturating_sub(65536)
        } else {
            rekey_warn_limit
        };

        self.seq_num = initial_seq;
        self.hard_limit = hlim;
        self.rekey_warn_limit = wlim;
        self.wrapped_blocked = if initial_seq >= hlim { 1 } else { 0 };
        self.rekey_required = if initial_seq >= wlim { 1 } else { 0 };
        self._pad = [0; 6];
        FERRO_SEC_OK
    }

    /// Allocates the next TLS record sequence number while strictly forbidding
    /// wraparound (`u64::MAX -> 0`) or exceeding `hard_limit`.
    pub fn advance(&mut self) -> Result<(u64, bool), i32> {
        if self.wrapped_blocked != 0 || self.seq_num >= self.hard_limit {
            self.wrapped_blocked = 1;
            self.rekey_required = 1;
            return Err(FERRO_SEC_EKEYEXPIRED);
        }

        let current = self.seq_num;
        match current.checked_add(1) {
            Some(next) => {
                self.seq_num = next;
                if next >= self.hard_limit {
                    self.wrapped_blocked = 1;
                }
            }
            None => {
                // Should never happen because current < hard_limit <= u64::MAX,
                // but fail closed anyway.
                self.wrapped_blocked = 1;
            }
        }

        if current >= self.rekey_warn_limit || self.seq_num >= self.rekey_warn_limit {
            self.rekey_required = 1;
        }

        Ok((current, self.rekey_required != 0))
    }
}

// ---------------------------------------------------------------------------
// Nonce / IV & BTTL SEC J0 Construction
// ---------------------------------------------------------------------------

#[inline]
const fn is_valid_cipher(cipher: u8) -> bool {
    cipher == KTLS_CIPHER_AES_128_GCM
        || cipher == KTLS_CIPHER_AES_256_GCM
        || cipher == KTLS_CIPHER_CHACHA20_POLY1305
        || cipher == KTLS_CIPHER_AES_128_CCM
}

#[inline]
const fn is_valid_content_type(ct: u8) -> bool {
    ct >= KTLS_CT_CHANGE_CIPHER_SPEC && ct <= KTLS_CT_APPLICATION_DATA
}

/// Constructs the exact 12-byte AEAD nonce (RFC 5288 / RFC 7905 / RFC 8446 §5.3)
/// and optional 16-byte BTTL SEC hardware J0 block (`gcm_iv_mode == 1` appends `be32(1)`).
pub fn build_nonce(
    req: &FerroSecKtlsNonceReq,
    out_nonce12: &mut [u8; 12],
    out_j0_16: Option<&mut [u8; 16]>,
) -> i32 {
    if !is_valid_cipher(req.cipher) {
        return FERRO_SEC_EINVAL;
    }
    if req.tls_version != KTLS_VER_1_2 && req.tls_version != KTLS_VER_1_3 {
        return FERRO_SEC_EINVAL;
    }

    let seq_be = req.seq_num.to_be_bytes();

    if req.tls_version == KTLS_VER_1_2
        && (req.cipher == KTLS_CIPHER_AES_128_GCM
            || req.cipher == KTLS_CIPHER_AES_256_GCM
            || req.cipher == KTLS_CIPHER_AES_128_CCM)
    {
        // RFC 5288 / RFC 6655: nonce = 4-byte implicit salt || 8-byte explicit IV.
        let mut i = 0usize;
        while i < 4 {
            if let (Some(d), Some(&s)) = (out_nonce12.get_mut(i), req.static_iv.get(i)) {
                *d = s;
            }
            i += 1;
        }
        let exp_src = if req.use_seq_as_explicit != 0 {
            &seq_be
        } else {
            &req.explicit_iv
        };
        let mut j = 0usize;
        while j < 8 {
            if let (Some(d), Some(&s)) = (out_nonce12.get_mut(4 + j), exp_src.get(j)) {
                *d = s;
            }
            j += 1;
        }
    } else {
        // RFC 7905 (TLS 1.2 ChaCha20-Poly1305) & RFC 8446 §5.3 (all TLS 1.3):
        // nonce = static_iv[0..12] XOR (0x00000000 || seq_num_be[0..8]).
        let mut i = 0usize;
        while i < 4 {
            if let (Some(d), Some(&s)) = (out_nonce12.get_mut(i), req.static_iv.get(i)) {
                *d = s;
            }
            i += 1;
        }
        let mut j = 0usize;
        while j < 8 {
            if let (Some(d), Some(&s), Some(&sb)) = (
                out_nonce12.get_mut(4 + j),
                req.static_iv.get(4 + j),
                seq_be.get(j),
            ) {
                *d = s ^ sb;
            }
            j += 1;
        }
    }

    if let Some(j0) = out_j0_16 {
        let mut i = 0usize;
        while i < 12 {
            if let (Some(d), Some(&s)) = (j0.get_mut(i), out_nonce12.get(i)) {
                *d = s;
            }
            i += 1;
        }
        if let Some(b) = j0.get_mut(12) {
            *b = 0;
        }
        if let Some(b) = j0.get_mut(13) {
            *b = 0;
        }
        if let Some(b) = j0.get_mut(14) {
            *b = 0;
        }
        if let Some(b) = j0.get_mut(15) {
            *b = if req.gcm_iv_mode == KTLS_GCM_IV_MODE_J0_16B {
                1
            } else {
                0
            };
        }
    }

    FERRO_SEC_OK
}

// ---------------------------------------------------------------------------
// Record Framing Validator & Clean SW Fallback Planner
// ---------------------------------------------------------------------------

/// Validates TLS 1.2/1.3 framing, builds the exact AAD (13B TLS 1.2 or 5B TLS 1.3),
/// checks max-record-length and sequence exhaustion, and emits either a
/// cacheline-safe BTTL SEC HW offload plan or a clean SW fallback decision.
pub fn plan_record(req: &FerroSecKtlsRecordReq, out: &mut FerroSecKtlsRecordPlan) -> i32 {
    *out = FerroSecKtlsRecordPlan {
        route: KTLS_ROUTE_REJECT,
        reason: KTLS_REASON_ERR_BAD_VERSION,
        dma_path: PD_ZC_PATH_KMALLOC_BOUNCE,
        bpool_flags: PD_BPOOL_NONE,
        aad_len: 0,
        explicit_iv_len: 0,
        tag_len: KTLS_TAG_LEN as u8,
        inner_ct_overhead: 0,
        crypt_plain_len: 0,
        wire_body_len: 0,
        pay_in_len: 0,
        pay_out_len: 0,
        aad_bytes: [0; 16],
    };

    if req.dir > PD_DIR_DEC || !is_valid_cipher(req.cipher) {
        out.reason = KTLS_REASON_ERR_BAD_VERSION;
        return FERRO_SEC_EINVAL;
    }
    if req.tls_version != KTLS_VER_1_2 && req.tls_version != KTLS_VER_1_3 {
        out.reason = KTLS_REASON_ERR_BAD_VERSION;
        return FERRO_SEC_EINVAL;
    }
    if !is_valid_content_type(req.content_type) {
        out.reason = KTLS_REASON_ERR_BAD_CONTENT_TYPE;
        return FERRO_SEC_EBADMSG;
    }
    if req.seq_exhausted != 0 {
        out.reason = KTLS_REASON_ERR_SEQ_EXHAUSTED;
        return FERRO_SEC_EKEYEXPIRED;
    }

    let is_tls13 = req.tls_version == KTLS_VER_1_3;
    let explicit_iv_len: u32 = if !is_tls13 && req.cipher != KTLS_CIPHER_CHACHA20_POLY1305 {
        KTLS_GCM_EXPLICIT_IV_LEN as u32
    } else {
        0
    };
    let tag_len: u32 = KTLS_TAG_LEN as u32;
    let inner_ct_overhead: u32 = if is_tls13 { 1 } else { 0 };

    // Validate record framing lengths for TX (ENC) vs RX (DEC).
    let (crypt_plain_len, wire_body_len) = if req.dir == PD_DIR_ENC {
        if req.input_len > KTLS_MAX_PLAINTEXT_LEN {
            out.reason = KTLS_REASON_ERR_RECORD_TOO_LARGE;
            return FERRO_SEC_EINVAL;
        }
        let crypt_plain = req.input_len + inner_ct_overhead;
        let wire_body = explicit_iv_len + crypt_plain + tag_len;
        (crypt_plain, wire_body)
    } else {
        // RX: input_len is TLSCiphertext.length (wire body after 5B header).
        let min_body = explicit_iv_len + inner_ct_overhead + tag_len;
        if req.input_len < min_body {
            out.reason = KTLS_REASON_ERR_RECORD_TOO_SHORT;
            return FERRO_SEC_EBADMSG;
        }
        let max_body = if is_tls13 {
            KTLS_TLS13_MAX_RECORD_LEN
        } else if req.cipher == KTLS_CIPHER_CHACHA20_POLY1305 {
            KTLS_TLS12_CHACHA_MAX_RECORD_LEN
        } else {
            KTLS_TLS12_GCM_MAX_RECORD_LEN
        };
        if req.input_len > max_body {
            out.reason = KTLS_REASON_ERR_RECORD_TOO_LARGE;
            return FERRO_SEC_EBADMSG;
        }
        let crypt_plain = req.input_len - explicit_iv_len - tag_len;
        // For TLS 1.2, decrypted plaintext itself cannot exceed 16384.
        if !is_tls13 && crypt_plain > KTLS_MAX_PLAINTEXT_LEN {
            out.reason = KTLS_REASON_ERR_RECORD_TOO_LARGE;
            return FERRO_SEC_EBADMSG;
        }
        (crypt_plain, req.input_len)
    };

    // Build exact AAD bytes (13 bytes for TLS 1.2, 5 bytes for TLS 1.3).
    let aad_len = if is_tls13 {
        // RFC 8446 §5.2: outer record header [0x17, 0x03, 0x03, len_hi, len_lo]
        let [l0, l1] = (wire_body_len as u16).to_be_bytes();
        out.aad_bytes = [
            KTLS_CT_APPLICATION_DATA,
            0x03,
            0x03,
            l0,
            l1,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
        ];
        KTLS_TLS13_AAD_LEN
    } else {
        // RFC 5246 §6.2.3.3: seq_num[8 BE] || content_type[1] || version[2 BE] || plain_len[2 BE]
        let [s0, s1, s2, s3, s4, s5, s6, s7] = req.seq_num.to_be_bytes();
        let [v0, v1] = KTLS_VER_1_2.to_be_bytes();
        let [p0, p1] = (crypt_plain_len as u16).to_be_bytes();
        out.aad_bytes = [
            s0,
            s1,
            s2,
            s3,
            s4,
            s5,
            s6,
            s7,
            req.content_type,
            v0,
            v1,
            p0,
            p1,
            0,
            0,
            0,
        ];
        KTLS_TLS12_AAD_LEN
    };

    let pay_in_len = if req.dir == PD_DIR_ENC {
        crypt_plain_len
    } else {
        crypt_plain_len + tag_len
    };
    let pay_out_len = if req.dir == PD_DIR_ENC {
        crypt_plain_len + tag_len
    } else {
        crypt_plain_len
    };

    out.aad_len = aad_len;
    out.explicit_iv_len = explicit_iv_len as u8;
    out.tag_len = tag_len as u8;
    out.inner_ct_overhead = inner_ct_overhead as u8;
    out.crypt_plain_len = crypt_plain_len as u16;
    out.wire_body_len = wire_body_len as u16;
    out.pay_in_len = pay_in_len as u16;
    out.pay_out_len = pay_out_len as u16;

    // Decide HW offload vs clean SW fallback.
    if req.cipher == KTLS_CIPHER_CHACHA20_POLY1305 {
        out.route = KTLS_ROUTE_SW_FALLBACK;
        out.reason = KTLS_REASON_SW_UNSUPPORTED_CIPHER;
        return FERRO_SEC_OK;
    }

    let hw_alg_ok = if req.cipher == KTLS_CIPHER_AES_128_CCM {
        (req.hw_caps & KTLS_HW_CAP_CCM) != 0
    } else {
        (req.hw_caps & KTLS_HW_CAP_GCM) != 0
    };
    if !hw_alg_ok {
        out.route = KTLS_ROUTE_SW_FALLBACK;
        out.reason = KTLS_REASON_SW_HW_UNAVAILABLE;
        return FERRO_SEC_OK;
    }

    if crypt_plain_len == 0 {
        // BTTL SEC empty-payload GMAC runs via SW fallback (257).
        out.route = KTLS_ROUTE_SW_FALLBACK;
        out.reason = KTLS_REASON_SW_EMPTY_PAYLOAD;
        return FERRO_SEC_OK;
    }

    if req.min_hw_offload_len > 0 && crypt_plain_len < req.min_hw_offload_len {
        out.route = KTLS_ROUTE_SW_FALLBACK;
        out.reason = KTLS_REASON_SW_SMALL_RECORD;
        return FERRO_SEC_OK;
    }

    let max_pay = if pay_in_len >= pay_out_len {
        pay_in_len
    } else {
        pay_out_len
    };
    if (aad_len as u32) + max_pay > ZX_MAX_PKT_LEN {
        out.route = KTLS_ROUTE_SW_FALLBACK;
        out.reason = KTLS_REASON_SW_EXCEEDS_HW_LIMIT;
        return FERRO_SEC_OK;
    }

    // Classify cacheline-safe split-PD0 zero-copy DMA path (`258`/`263`).
    // Always pass `is_rfc4106 = 0` so kTLS shared `sk_page_frag` destinations
    // strictly obey `dcache_line` alignment and NEVER suffer DC CIVAC clobber!
    let zc_in = FerroSecZcInput {
        full_va: req.full_va,
        src_va: req.src_va,
        dst_va: req.dst_va,
        pay_in_len,
        pay_out_len,
        total_span: (aad_len as u32) + max_pay,
        aad_len: aad_len as u32,
        dcache_line: req.dcache_line,
        dir: req.dir,
        is_rfc4106: 0,
        same_src_dst: req.same_src_dst,
        hw_unaligned_dma_ok: if (req.hw_caps & KTLS_HW_CAP_UNALIGNED_DMA) != 0 {
            1
        } else {
            0
        },
        gcm_dual_dma_ok: if (req.hw_caps & KTLS_HW_CAP_DUAL_DMA) != 0 {
            1
        } else {
            0
        },
        gcm_ring_aad_ok: if (req.hw_caps & KTLS_HW_CAP_RING_AAD) != 0 {
            1
        } else {
            0
        },
        bpool_ready: if (req.hw_caps & KTLS_HW_CAP_BPOOL_READY) != 0 {
            1
        } else {
            0
        },
        _pad: [0; 5],
    };

    match classify_zc_path(&zc_in) {
        Ok(zc) => {
            out.route = KTLS_ROUTE_HW_OFFLOAD;
            out.reason = KTLS_REASON_OK_HW;
            out.dma_path = zc.path;
            out.bpool_flags = zc.bpool_flags;
            FERRO_SEC_OK
        }
        Err(_) => {
            out.route = KTLS_ROUTE_SW_FALLBACK;
            out.reason = KTLS_REASON_SW_EXCEEDS_HW_LIMIT;
            FERRO_SEC_OK
        }
    }
}
