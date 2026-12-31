// SPDX-License-Identifier: GPL-2.0-only
//! MT7993 Control-Plane Policy Engine (`ferro-wifi-kcore`).
//!
//! Replaces:
//! - EHT160 MCS12/13 quarter-dB TX power backoff clamp (`-8..+8`, regulatory max-power bound cap) (`287`),
//! - dense-STA DL-OFDMA admission & `STA_REC_MURU` transition gate (`276`, `287`),
//! - VHT `<= 80 MHz` 7991B A-MSDU cap & MT7993 `max_amsdu_num` (`276`, `279`),
//! - **explicit `oem_red_en = false` default** (fixing commit `c302d42e` regression in `276:97`!)
//!   and dynamic WOE RED token pool computation (`get_red_tokens`, `zte_woe.c:2299-2320`),
//! - OEM RTS threshold (`2347`) and `UNI_CMD_MLO_CONFIG` (20B) descriptor (`276`).
//!
//! Strict `#![no_std]` kernel module: `core` only, zero heap allocation,
//! zero floating-point, zero panicking indexing, stack frames <= 512 B.

/// Row index for EHT160 (EHT996x2) in Connac3 SKU power limit table (`MT7996_SKU_EHT160_IDX`).
pub const MT7996_SKU_EHT160_IDX: usize = 6;

/// Minimum allowed EHT160 MCS12/13 quarter-dB backoff (`-8` = +2.0 dB max boost before regulatory cap).
pub const EHT160_MCS12_BACKOFF_MIN_QDB: i8 = -8;
/// Maximum allowed EHT160 MCS12/13 quarter-dB backoff (`+8` = -2.0 dB max trim).
pub const EHT160_MCS12_BACKOFF_MAX_QDB: i8 = 8;

/// Sentinel for an unset/unconstrained SKU rate limit entry (`S8_MAX - 1 = 126`).
pub const SKU_LIMIT_UNSET: i8 = i8::MAX - 1;

/// OEM MT7993 `STA_REC_HW_AMSDU.max_amsdu_num` limits (`276:151`).
pub const OEM_AMSDU_NUM_MIN: u8 = 1;
pub const OEM_AMSDU_NUM_MAX: u8 = 31;
pub const NON_MT7990_AMSDU_NUM_DEFAULT: u8 = 8;

/// IEEE 802.11 maximum MPDU lengths for A-MSDU classification.
pub const IEEE80211_MAX_MPDU_LEN_HT_3839: u16 = 3839;
pub const IEEE80211_MAX_MPDU_LEN_HT_7935: u16 = 7935;
pub const IEEE80211_MAX_MPDU_LEN_VHT_3895: u16 = 3895;
pub const IEEE80211_MAX_MPDU_LEN_VHT_7991: u16 = 7991;
pub const IEEE80211_MAX_MPDU_LEN_VHT_11454: u16 = 11454;

/// `STA_REC_HW_AMSDU.max_mpdu_size` wire encodings (`IEEE80211_VHT_CAP_MAX_MPDU_LENGTH_*`).
pub const VHT_CAP_MAX_MPDU_3895: u8 = 0;
pub const VHT_CAP_MAX_MPDU_7991: u8 = 1;
pub const VHT_CAP_MAX_MPDU_11454: u8 = 2;

/// Default OEM RTS threshold (`0x92b = 2347`, `276:412`).
pub const MT7996_OEM_RTS_LEN_THRES: u32 = 2347;

/// Default WOE RED token pool constants (`zte_woe.c:2305-2320`).
pub const RED_HW_TOKEN_DEFAULT: u16 = 0x4000;
pub const RED_SW_TOKEN_DEFAULT: u16 = 0x2000;

/// Dense-STA heuristic threshold for recommending DL-OFDMA activation.
pub const DENSE_STA_OFDMA_MIN_HE_STAS: u16 = 4;

/// STA RX channel bandwidth (`IEEE80211_STA_RX_BW_*`).
#[repr(u8)]
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug)]
pub enum StaBandwidth {
    Bw20 = 0,
    Bw40 = 1,
    Bw80 = 2,
    Bw160 = 3,
    Bw320 = 4,
}

/// Wireless frequency band (`NL80211_BAND_*`).
#[repr(u8)]
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum RadioBand {
    Band2GHz = 0,
    Band5GHz = 1,
    Band6GHz = 2,
}

/// MT7993 control-plane policy state.
#[repr(C)]
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct CtrlPolicyConfig {
    /// **CRITICAL**: Explicitly `false` by default (fixing commit `c302d42e` regression
    /// in Patch `276:97` where `zte_oem_red = true` triggered MT7993 SDO RED drops).
    pub oem_red_en: bool,
    /// Runtime DL-OFDMA toggle in `STA_REC_MURU` (OEM `MuOfdmaDlEnable=0`, default `false`).
    pub oem_ofdma_dl_en: bool,
    /// Runtime DL MU-MIMO toggle in `STA_REC_MURU` (OEM `MuMimoDlEnable=0`, default `false`).
    pub oem_mu_mimo_en: bool,
    /// Send OEM `UNI_CMD_MLO_CONFIG` (`0x59` Tag 6 OP2 `str_bmap=0x07`, default `true`).
    pub oem_mlo_cfg_en: bool,
    /// `STA_REC_HW_AMSDU.max_amsdu_num` (`1..=31`, default `31`).
    pub oem_amsdu_num: u8,
    /// EHT160 MCS12/13 quarter-dB backoff (`-8..=+8`, default `0` = stock EEPROM unchanged).
    pub eht160_mcs12_backoff_qdb: i8,
    /// Dense-STA HE client threshold for automatic DL-OFDMA admission hint (default `4`).
    pub dense_ofdma_sta_threshold: u16,
}

impl CtrlPolicyConfig {
    /// Verified safe default policy (`oem_red_en == false`, `oem_ofdma_dl_en == false`,
    /// `eht160_mcs12_backoff_qdb == 0`, `oem_amsdu_num == 31`).
    pub const DEFAULT: Self = Self {
        oem_red_en: false,
        oem_ofdma_dl_en: false,
        oem_mu_mimo_en: false,
        oem_mlo_cfg_en: true,
        oem_amsdu_num: OEM_AMSDU_NUM_MAX,
        eht160_mcs12_backoff_qdb: 0,
        dense_ofdma_sta_threshold: DENSE_STA_OFDMA_MIN_HE_STAS,
    };

    #[inline]
    pub const fn new() -> Self {
        Self::DEFAULT
    }

    /// Updates `eht160_mcs12_backoff_qdb` with strict `-8..=+8` clamp (`287:709-740`).
    pub fn set_eht160_backoff_qdb(
        &mut self,
        qdb: i32,
        hw_init_done: bool,
        hw_full_reset: bool,
        restart: bool,
    ) -> BackoffUpdateAction {
        let clamped = clamp_eht160_backoff_qdb(qdb);
        if self.eht160_mcs12_backoff_qdb == clamped {
            return BackoffUpdateAction::NoChange;
        }
        self.eht160_mcs12_backoff_qdb = clamped;
        if !hw_init_done || hw_full_reset || restart {
            BackoffUpdateAction::StoredDeferred { qdb: clamped }
        } else {
            BackoffUpdateAction::ApplyNon2gPhys { qdb: clamped }
        }
    }

    /// Transitions `oem_ofdma_dl_en` and decides whether `STA_REC_MURU` updates must
    /// be pushed to all connected HE AP stations (`287:638-660`).
    pub fn set_ofdma_dl_enable(
        &mut self,
        enable: bool,
        is_mt7990: bool,
        hw_init_done: bool,
        hw_full_reset: bool,
        restart: bool,
    ) -> OfdmaTransitionAction {
        if self.oem_ofdma_dl_en == enable {
            return OfdmaTransitionAction::NoChange;
        }
        self.oem_ofdma_dl_en = enable;
        if is_mt7990 && hw_init_done && !hw_full_reset && !restart {
            OfdmaTransitionAction::PushStaRecMuruAllConnectedHe {
                enable,
                force_tlv: true,
            }
        } else {
            OfdmaTransitionAction::StoredDeferred { enable }
        }
    }
}

// ---------------------------------------------------------------------------
// 1. EHT160 MCS12/13 Quarter-dB Backoff Clamp (`287:670-760`)
// ---------------------------------------------------------------------------

/// Action returned when changing `eht160_mcs12_backoff_qdb`.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum BackoffUpdateAction {
    NoChange,
    StoredDeferred { qdb: i8 },
    ApplyNon2gPhys { qdb: i8 },
}

/// Strictly clamps quarter-dB backoff to `[-8, +8]` (`MT7996_EHT160_MCS12_BACKOFF_*`).
#[inline]
pub const fn clamp_eht160_backoff_qdb(qdb: i32) -> i8 {
    if qdb < (EHT160_MCS12_BACKOFF_MIN_QDB as i32) {
        EHT160_MCS12_BACKOFF_MIN_QDB
    } else if qdb > (EHT160_MCS12_BACKOFF_MAX_QDB as i32) {
        EHT160_MCS12_BACKOFF_MAX_QDB
    } else {
        qdb as i8
    }
}

/// Converts quarter-dB backoff (`-8..=+8`) into Connac3 0.5 dBm (`hdb`) delta,
/// rounding away from zero identically to `287:692`:
/// `qdb > 0 ? (qdb + 1) / 2 : (qdb - 1) / 2`.
#[inline]
pub const fn backoff_qdb_to_delta_hdb(qdb: i8) -> i32 {
    let q = clamp_eht160_backoff_qdb(qdb as i32) as i32;
    if q > 0 {
        (q + 1) / 2
    } else if q < 0 {
        (q - 1) / 2
    } else {
        0
    }
}

/// Applies EHT160 MCS12/13 quarter-dB backoff to a 2-element `[mcs12, mcs13]`
/// half-dBm SKU power limit pair (`287:676-702`).
///
/// - No-op on 2.4 GHz or when `backoff_qdb == 0`.
/// - Leaves unset entries (`cur >= 126`) untouched.
/// - Clamps result strictly to `[0, clamp(max_power_hdb, 0, 126)]` so negative
///   backoff NEVER exceeds the regulatory/user `mt76_get_power_bound()` ceiling.
#[inline]
pub fn apply_eht160_mcs12_13_backoff(
    band: RadioBand,
    mcs12_13_hdb: &mut [i8; 2],
    backoff_qdb: i32,
    max_power_hdb: i32,
) {
    if band == RadioBand::Band2GHz {
        return;
    }
    let qdb = clamp_eht160_backoff_qdb(backoff_qdb);
    if qdb == 0 {
        return;
    }
    let upper = if max_power_hdb < 0 {
        0
    } else if max_power_hdb > (SKU_LIMIT_UNSET as i32) {
        SKU_LIMIT_UNSET as i32
    } else {
        max_power_hdb
    };
    let delta_hdb = backoff_qdb_to_delta_hdb(qdb);

    for slot in mcs12_13_hdb.iter_mut() {
        let cur = *slot;
        if cur >= SKU_LIMIT_UNSET {
            continue;
        }
        let adjusted = (cur as i32) - delta_hdb;
        let bounded = if adjusted < 0 {
            0
        } else if adjusted > upper {
            upper
        } else {
            adjusted
        };
        *slot = bounded as i8;
    }
}

// ---------------------------------------------------------------------------
// 2. Dense-STA DL-OFDMA Admission & `STA_REC_MURU` Transition Gate (`276`, `287`)
// ---------------------------------------------------------------------------

/// Action returned when changing runtime `ofdma_dl_enable`.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum OfdmaTransitionAction {
    /// State unchanged; suppress redundant MCU updates.
    NoChange,
    /// Updated in config; HW not ready or resetting, so defer live STA push.
    StoredDeferred { enable: bool },
    /// Push `STA_REC_MURU` (with `force_tlv = true`) to all connected HE AP STAs.
    PushStaRecMuruAllConnectedHe { enable: bool, force_tlv: bool },
}

/// Inputs for `evaluate_sta_muru_tlv` (`mt7996_mcu_sta_muru_tlv_ext`, `287:578-606`).
#[repr(C)]
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct StaMuruInput {
    pub is_mt7990: bool,
    pub vif_is_ap: bool,
    pub sta_has_he: bool,
    pub ap_mu_beamformer_cap: bool,
    /// Set `true` when pushing a live state transition so firmware disables OFDMA cleanly.
    pub force_tlv: bool,
}

/// Decision for emitting `STA_REC_MURU` TLV.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum StaMuruDecision {
    /// Omit `STA_REC_MURU` TLV completely.
    Omit,
    /// Emit `STA_REC_MURU` TLV with these exact DL capability flags.
    Emit { mimo_dl_en: bool, ofdma_dl_en: bool },
}

/// Evaluates whether `STA_REC_MURU` should be emitted and with what flags (`276`, `287`).
#[inline]
pub const fn evaluate_sta_muru_tlv(
    cfg: &CtrlPolicyConfig,
    input: StaMuruInput,
) -> StaMuruDecision {
    if !input.sta_has_he || !input.vif_is_ap {
        return StaMuruDecision::Omit;
    }

    let mut mimo_dl_en = input.ap_mu_beamformer_cap;
    let mut ofdma_dl_en = true;

    if input.is_mt7990 {
        ofdma_dl_en = cfg.oem_ofdma_dl_en;
        if !cfg.oem_mu_mimo_en {
            mimo_dl_en = false;
        }
        if !input.force_tlv && !mimo_dl_en && !ofdma_dl_en {
            return StaMuruDecision::Omit;
        }
    }

    StaMuruDecision::Emit {
        mimo_dl_en,
        ofdma_dl_en,
    }
}

/// Checks whether a specific STA link is eligible to receive a live `STA_REC_MURU`
/// push during an OFDMA transition (`mt7996_mcu_sta_ofdma_dl_iter`, `287:616-617`).
#[inline]
pub const fn is_sta_muru_push_eligible(
    vif_is_ap: bool,
    sta_has_he: bool,
    link_connected: bool,
) -> bool {
    vif_is_ap && sta_has_he && link_connected
}

/// Dense-STA DL-OFDMA admission evaluator: returns `true` when connected HE AP STA count
/// meets or exceeds `cfg.dense_ofdma_sta_threshold` (with hysteresis optional by caller).
#[inline]
pub const fn recommend_dense_sta_ofdma(cfg: &CtrlPolicyConfig, connected_he_ap_stas: u16) -> bool {
    cfg.dense_ofdma_sta_threshold > 0 && connected_he_ap_stas >= cfg.dense_ofdma_sta_threshold
}

// ---------------------------------------------------------------------------
// 3. VHT <=80 MHz 7991B A-MSDU Cap (`276:150-154`, `279:156-167`)
// ---------------------------------------------------------------------------

/// Input for computing `STA_REC_HW_AMSDU` parameters.
#[repr(C)]
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct StaAmsduInput {
    pub is_mt7990: bool,
    pub vht_supported: bool,
    pub has_he: bool,
    pub bandwidth: StaBandwidth,
    /// `link_sta->agg.max_amsdu_len` (`0`, `3839`, `3895`, `7935`, `7991`, `11454`).
    pub max_amsdu_len: u16,
}

/// Computed `STA_REC_HW_AMSDU` TLV fields.
#[repr(C)]
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct StaAmsduPolicy {
    pub max_amsdu_num: u8,
    /// Wire encoding (`0 = 3895B`, `1 = 7991B`, `2 = 11454B`).
    pub max_mpdu_size_code: u8,
    /// Effective byte cap (`3895`, `7991`, or `11454`).
    pub effective_max_bytes: u16,
    /// True if the MT7990 VHT `<= 80 MHz` 7991B cap clamped an advertised 11454B peer.
    pub vht_capped_to_7991: bool,
}

/// Computes `STA_REC_HW_AMSDU` policy, enforcing the MT7990 VHT `<= 80 MHz` 7991B cap (`279`).
pub const fn compute_sta_amsdu_policy(
    cfg: &CtrlPolicyConfig,
    input: StaAmsduInput,
) -> Option<StaAmsduPolicy> {
    if input.max_amsdu_len == 0 {
        return None;
    }

    let max_amsdu_num = if input.is_mt7990 {
        if cfg.oem_amsdu_num < OEM_AMSDU_NUM_MIN {
            OEM_AMSDU_NUM_MIN
        } else if cfg.oem_amsdu_num > OEM_AMSDU_NUM_MAX {
            OEM_AMSDU_NUM_MAX
        } else {
            cfg.oem_amsdu_num
        }
    } else {
        NON_MT7990_AMSDU_NUM_DEFAULT
    };

    match input.max_amsdu_len {
        IEEE80211_MAX_MPDU_LEN_VHT_11454 => {
            if input.is_mt7990
                && input.vht_supported
                && !input.has_he
                && (input.bandwidth as u8) <= (StaBandwidth::Bw80 as u8)
            {
                Some(StaAmsduPolicy {
                    max_amsdu_num,
                    max_mpdu_size_code: VHT_CAP_MAX_MPDU_7991,
                    effective_max_bytes: IEEE80211_MAX_MPDU_LEN_VHT_7991,
                    vht_capped_to_7991: true,
                })
            } else {
                Some(StaAmsduPolicy {
                    max_amsdu_num,
                    max_mpdu_size_code: VHT_CAP_MAX_MPDU_11454,
                    effective_max_bytes: IEEE80211_MAX_MPDU_LEN_VHT_11454,
                    vht_capped_to_7991: false,
                })
            }
        }
        IEEE80211_MAX_MPDU_LEN_HT_7935 | IEEE80211_MAX_MPDU_LEN_VHT_7991 => Some(StaAmsduPolicy {
            max_amsdu_num,
            max_mpdu_size_code: VHT_CAP_MAX_MPDU_7991,
            effective_max_bytes: IEEE80211_MAX_MPDU_LEN_VHT_7991,
            vht_capped_to_7991: false,
        }),
        _ => Some(StaAmsduPolicy {
            max_amsdu_num,
            max_mpdu_size_code: VHT_CAP_MAX_MPDU_3895,
            effective_max_bytes: IEEE80211_MAX_MPDU_LEN_VHT_3895,
            vht_capped_to_7991: false,
        }),
    }
}

// ---------------------------------------------------------------------------
// 4. Dynamic WOE RED Token Pool Computation & OEM Helpers (`zte_woe.c:2299-2320`, `276`)
// ---------------------------------------------------------------------------

/// Output of `get_red_tokens` (`mt7996_zte_woe_get_red_tokens`).
#[repr(C)]
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct RedTokenPools {
    pub hw_tkn: [u16; 4],
    pub sw_tkn: u16,
    pub _pad: u16,
}

/// Computes dynamic WOE RED hardware and software token pool limits
/// (`mt7996_zte_woe_get_red_tokens`, `zte_woe.c:2299-2320`).
///
/// - Baseline defaults: `hw_tkn = [0x4000; 4]`, `sw_tkn = 0x2000` (8192).
/// - When `woe_active`: overlays `band_token_counts[i]` (up to 3 bands) when
///   `1..=0x4000`, and overlays `hw_tkn[3] = host_token_size` when `1..=0x4000`.
pub fn get_red_tokens(
    woe_active: bool,
    band_token_counts: &[u32],
    host_token_size: u32,
) -> RedTokenPools {
    let mut pools = RedTokenPools {
        hw_tkn: [RED_HW_TOKEN_DEFAULT; 4],
        sw_tkn: RED_SW_TOKEN_DEFAULT,
        _pad: 0,
    };
    if !woe_active {
        return pools;
    }

    let n = band_token_counts.len().min(3);
    for i in 0..n {
        if let (Some(&cnt), Some(dst)) = (band_token_counts.get(i), pools.hw_tkn.get_mut(i)) {
            if cnt > 0 && cnt <= (RED_HW_TOKEN_DEFAULT as u32) {
                *dst = cnt as u16;
            }
        }
    }
    if host_token_size > 0 && host_token_size <= (RED_HW_TOKEN_DEFAULT as u32) {
        pools.hw_tkn[3] = host_token_size as u16;
    }
    pools
}

/// Preserves OEM RTS threshold `2347` (`0x92b`) when mac80211 passes `u32::MAX` (`276:411-413`).
#[inline]
pub const fn effective_rts_threshold(is_mt7990: bool, requested: u32) -> u32 {
    if is_mt7990 && requested == u32::MAX {
        MT7996_OEM_RTS_LEN_THRES
    } else {
        requested
    }
}

/// Builds the exact 20-byte `UNI_CMD_MLO_CONFIG` (`0x59` Tag 6 OP2 `str_bmap=0x07`, `276:345-360`).
#[inline]
pub const fn build_oem_mlo_config_cmd() -> [u8; 20] {
    [
        0, 0, 0, 0, // _rsv[4]
        0x06, 0x00, // tag = 0x0006
        0x10, 0x00, // len = 0x0010
        0x02, // op = 2
        0x07, // str_bmap = 0x07
        0x00, // sync_tx = 0
        0x00, // mlo_v1 = 0
        0, 0, 0, 0, 0, 0, 0, 0, // _rsv2[8]
    ]
}
