// SPDX-License-Identifier: GPL-2.0-only
//! 5 GHz Punctured Preamble / MRU Policy Engine (`ferro-wifi-kcore`).
//!
//! Exact `#![no_std]` Rust replacement of `package/kernel/mt76/woe/zte_mru.c` (148 LOC)
//! plus the `MCU_WM_UNI_CMD(PP)` reply check (`211`) and punctuation bitmap guard (`279`).
//!
//! Stock `MRUEnable` maps to `PP_EN_CTRL` (WM UNI `0x38`, tag `0`), never `STA_REC_MURU`.
//! Only a matching firmware `MCU_UNI_EVENT_RESULT` acknowledges a mode.
//!
//! Strict `#![no_std]` kernel module: `core` only, zero heap allocation,
//! zero floating-point, zero panicking indexing, stack frames <= 512 B.

/// MT7993 5 GHz radio band index (`MT_BAND1`).
pub const MT_BAND1: u8 = 1;

/// Exact wire size of `MCU_WM_UNI_CMD(PP)` tag 0 command payload (`static_assert(sizeof(cmd) == 16)`).
pub const PP_EN_CTRL_CMD_LEN: usize = 16;

/// `PP_EN_CTRL` TLV tag (`0`).
pub const UNI_PP_EN_CTRL_TAG: u16 = 0;

/// `PP_EN_CTRL` TLV length (`sizeof(cmd) - 4 = 12`).
pub const UNI_PP_EN_CTRL_TLV_LEN: u16 = 12;

/// Boot parameter value meaning "leave firmware default untouched" (`mru_boot = -1`).
pub const MRU_BOOT_FW_DEFAULT: i8 = -1;
/// Boot parameter value meaning "force MRU/PP automatic off" (`0`).
pub const MRU_BOOT_OFF: i8 = 0;
/// Boot parameter value meaning "enable MRU/PP automatic mode" (`1`).
pub const MRU_BOOT_AUTO: i8 = 1;

/// Debugfs read sentinel: no policy acknowledgement from current firmware instance.
pub const MRU_DEBUGFS_UNACKED: u64 = 2;
/// Debugfs read sentinel: no active 5 GHz EHT BSS.
pub const MRU_DEBUGFS_NO_BSS: u64 = 3;

/// Linux `-errno` codes returned by `zte_mru.c`.
pub const MRU_OK: i32 = 0;
pub const MRU_EINVAL: i32 = -22;
pub const MRU_EPROTO: i32 = -71;
pub const MRU_EOPNOTSUPP: i32 = -95;
pub const MRU_ENETDOWN: i32 = -100;
pub const MRU_EREMOTEIO: i32 = -121;

/// Hardware readiness snapshot supplied by the C driver shim.
#[repr(C)]
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct MruHwEnv {
    /// True iff `is_mt7990 && has_eht && supported ZTE G100S/G100P board`.
    pub supported: bool,
    /// True iff Band 1 5 GHz PHY is `MT76_STATE_RUNNING`, `!MT76_MCU_RESET`,
    /// and `!(recovery.state & MT_MCU_CMD_WDT_MASK)`.
    pub ready: bool,
}

/// Builds the byte-exact 16-byte `MCU_WM_UNI_CMD(PP)` tag 0 payload (`zte_mru.c:36-46`).
///
/// Layout:
/// - `[0..4]`: `reserved = [0, 0, 0, 0]`
/// - `[4..6]`: `tag = 0u16.to_le_bytes()`
/// - `[6..8]`: `len = 12u16.to_le_bytes()` (`sizeof(cmd) - 4`)
/// - `[8]`: `management = !enable`
/// - `[9]`: `band = MT_BAND1 (1)`
/// - `[10]`: `forced_bitmap = 0`
/// - `[11]`: `automatic = enable`
/// - `[12..14]`: `bitmap = 0u16.to_le_bytes()`
/// - `[14]`: `csa = 0`
/// - `[15]`: `pad = 0`
#[inline]
pub const fn build_pp_mru_cmd(enable: bool) -> [u8; PP_EN_CTRL_CMD_LEN] {
    let tag = UNI_PP_EN_CTRL_TAG.to_le_bytes();
    let len = UNI_PP_EN_CTRL_TLV_LEN.to_le_bytes();
    [
        0,
        0,
        0,
        0,
        tag[0],
        tag[1],
        len[0],
        len[1],
        if enable { 0 } else { 1 },
        MT_BAND1,
        0,
        if enable { 1 } else { 0 },
        0,
        0,
        0,
        0,
    ]
}

/// Builds the 16-byte `MCU_WM_UNI_CMD(PP)` punctuation payload with the
/// `openwrt/mt76#1229` guard (`279:175-184`): `force_bitmap_ctrl = punctured != 0 ? 2 : 0`.
#[inline]
pub const fn build_pp_punct_cmd(band_idx: u8, punctured: u16) -> [u8; PP_EN_CTRL_CMD_LEN] {
    let tag = UNI_PP_EN_CTRL_TAG.to_le_bytes();
    let len = UNI_PP_EN_CTRL_TLV_LEN.to_le_bytes();
    let bmap = punctured.to_le_bytes();
    [
        0,
        0,
        0,
        0,
        tag[0],
        tag[1],
        len[0],
        len[1],
        1,
        band_idx,
        if punctured != 0 { 2 } else { 0 },
        0,
        bmap[0],
        bmap[1],
        0,
        0,
    ]
}

/// Validates a `MCU_WM_UNI_CMD(PP)` response header (`211:550-555`).
///
/// Requires `(option & mcu_uni_cmd_event_bit) != 0`, `eid == mcu_uni_event_result`,
/// and `skb_len >= min_len`; otherwise returns `-EPROTO` (`-71`).
#[inline]
pub const fn validate_pp_mcu_reply(
    rxd_option: u8,
    mcu_uni_cmd_event_bit: u8,
    rxd_eid: u8,
    mcu_uni_event_result: u8,
    skb_len: usize,
    min_len: usize,
) -> i32 {
    if (rxd_option & mcu_uni_cmd_event_bit) == 0
        || rxd_eid != mcu_uni_event_result
        || skb_len < min_len
    {
        MRU_EPROTO
    } else {
        MRU_OK
    }
}

/// Replay action produced by `prepare_replay()` / `on_bss_change()`.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum MruReplayAction {
    /// No active 5 GHz EHT BSS or no valid mode requested (`boot_mode == -1` and `request == 0`).
    NoOp,
    /// Hardware not ready (or unsupported); `pending` updated when `!ready`, no MCU send.
    Deferred(i32),
    /// Ready to transmit this exact 16-byte `MCU_WM_UNI_CMD(PP)` command for `enable`.
    SendCmd {
        enable: bool,
        cmd: [u8; PP_EN_CTRL_CMD_LEN],
    },
}

/// Stateful 5 GHz MRU/PP controller replacing `dev->zte_mru_*` in `zte_mru.c`.
#[repr(C)]
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct MruPolicyState {
    /// 64-bit mask of active 5 GHz EHT AP BSS indices (`dev->zte_mru_bss`).
    pub bss_mask: u64,
    /// Last accepted mode: `0` = none, `1` = off, `2` = auto (`dev->zte_mru_request`).
    pub request: u8,
    /// Firmware-acknowledged mode: `0` = unacked, `1` = off, `2` = auto (`dev->zte_mru_ack`).
    pub ack: u8,
    /// True if a replay/apply was deferred while Band 1 was not ready (`dev->zte_mru_pending`).
    pub pending: bool,
    /// Boot-time default (`-1` = fw default, `0` = off, `1` = auto).
    pub boot_mode: i8,
    pub _pad: [u8; 4],
}

impl MruPolicyState {
    /// Creates a new MRU policy state with the given `zte_mru` boot parameter (`-1`, `0`, or `1`).
    #[inline]
    pub const fn new(boot_mode: i8) -> Self {
        Self {
            bss_mask: 0,
            request: 0,
            ack: 0,
            pending: false,
            boot_mode,
            _pad: [0; 4],
        }
    }

    /// Resets state cleanly (preserving `boot_mode`).
    pub fn reset(&mut self) {
        self.bss_mask = 0;
        self.request = 0;
        self.ack = 0;
        self.pending = false;
    }

    /// Phase 1 of `zte_mru_apply(dev, enable)` (`zte_mru.c:34-63`).
    ///
    /// Returns `Ok([u8; 16])` when the caller should send `MCU_WM_UNI_CMD(PP)`
    /// and follow up with `finish_apply(enable, mcu_ret, still_ready)`.
    pub fn begin_apply(
        &mut self,
        env: MruHwEnv,
        enable: bool,
    ) -> Result<[u8; PP_EN_CTRL_CMD_LEN], i32> {
        if !env.supported {
            return Err(MRU_EOPNOTSUPP);
        }
        /* Only an ACK from this firmware instance may publish a mode. */
        self.ack = 0;
        if self.bss_mask == 0 {
            return Err(MRU_ENETDOWN);
        }
        /* A failed debugfs write must not become the next requested mode. */
        if !env.ready {
            self.pending = true;
            return Err(MRU_ENETDOWN);
        }
        self.pending = false;
        Ok(build_pp_mru_cmd(enable))
    }

    /// Phase 2 of `zte_mru_apply(dev, enable)` after `mt76_mcu_send_msg` returns (`zte_mru.c:64-73`).
    pub fn finish_apply(&mut self, enable: bool, mcu_ret: i32, still_ready: bool) -> i32 {
        if mcu_ret != 0 {
            return if mcu_ret < 0 { mcu_ret } else { MRU_EREMOTEIO };
        }
        /* Reset can be signalled by the IRQ while this thread waits for WM. */
        if !still_ready {
            return MRU_ENETDOWN;
        }
        let encoded = if enable { 2 } else { 1 };
        self.ack = encoded;
        self.request = encoded;
        MRU_OK
    }

    /// Computes effective replay target (`mt7996_zte_mru_replay`, `zte_mru.c:76-89`).
    pub fn prepare_replay(&mut self, env: MruHwEnv) -> MruReplayAction {
        self.pending = false;
        let mode: i8 = if self.request != 0 {
            (self.request - 1) as i8
        } else {
            self.boot_mode
        };
        if self.bss_mask == 0 || (mode != 0 && mode != 1) {
            return MruReplayAction::NoOp;
        }
        let enable = mode == 1;
        match self.begin_apply(env, enable) {
            Ok(cmd) => MruReplayAction::SendCmd { enable, cmd },
            Err(rc) => MruReplayAction::Deferred(rc),
        }
    }

    /// Updates the 64-bit active 5 GHz EHT BSS mask (`mt7996_zte_mru_bss`, `zte_mru.c:91-111`).
    pub fn on_bss_change(
        &mut self,
        env: MruHwEnv,
        band_idx: u8,
        bss_idx: u8,
        active: bool,
    ) -> MruReplayAction {
        if !env.supported || band_idx != MT_BAND1 || bss_idx >= 64 {
            return MruReplayAction::NoOp;
        }
        let bit = 1u64 << (bss_idx as u32);
        if !active {
            self.bss_mask &= !bit;
            if self.bss_mask == 0 {
                self.ack = 0;
                self.pending = false;
            }
            return MruReplayAction::NoOp;
        }

        self.bss_mask |= bit;
        self.prepare_replay(env)
    }

    /// L1 SER entry (`211:437-438`): clears `ack` and `pending`, preserving `bss_mask`
    /// and `request` so `prepare_replay()` restores the policy after recovery.
    #[inline]
    pub fn on_ser_reset_enter(&mut self) {
        self.ack = 0;
        self.pending = false;
    }

    /// Full hardware restart (`211:417-420`): mac80211 rebuilds AP links with fresh BSS
    /// indices, so `bss_mask`, `ack`, and `pending` all clear while preserving `request`.
    #[inline]
    pub fn on_full_restart(&mut self) {
        self.bss_mask = 0;
        self.ack = 0;
        self.pending = false;
    }

    /// Debugfs `zte_mru` read value (`zte_mru.c:113-123`):
    /// - `0`: off (acked & ready)
    /// - `1`: auto (acked & ready)
    /// - `2`: no policy acknowledgement
    /// - `3`: no active 5 GHz EHT BSS
    #[inline]
    pub const fn debugfs_get(&self, ready: bool) -> u64 {
        if self.bss_mask == 0 {
            MRU_DEBUGFS_NO_BSS
        } else if self.ack != 0 && ready {
            (self.ack - 1) as u64
        } else {
            MRU_DEBUGFS_UNACKED
        }
    }

    /// Validates a debugfs `zte_mru` write value (`zte_mru.c:125-136`).
    #[inline]
    pub const fn debugfs_parse_set(val: u64) -> Result<bool, i32> {
        if val > 1 {
            Err(MRU_EINVAL)
        } else {
            Ok(val == 1)
        }
    }
}
