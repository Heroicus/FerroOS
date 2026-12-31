// SPDX-License-Identifier: GPL-2.0-only
//! Board-aware ZX279201 SFP/RJ45 combo mux, host-mode selector, GPIO direction
//! controller, safe mux-switch sequencing FSM, and `780` PVT/SFP adaptive poll
//! throttle (`750`–`756`, `780`, `783`).
//!
//! Hardware invariants:
//! - PCA9535 @ `0x22` output port 0 (`reg 0x02`) carries Wi-Fi power rails and
//!   MUST NEVER be written; port 1 bit 0 (`P1_0`, `0x01`) powers MT7993 and MUST
//!   NEVER be altered on any board or transition (`756`).
//! - `G100S-17N3` (VID 14), `G100P-17N3-256M` (VID 10), and `G100S-17N6` (VID 13)
//!   use `P1_2` as active-high `SEL` (`1 = SFP`, `0 = RJ45`) and `P1_1` as
//!   active-low `SERDES_EN` (`0 = enabled`, e.g. `0xff -> 0xfd`).
//! - `G100P-17N6` (VID 11) uses `P1_1` as active-high `SEL` (`1 = SFP`,
//!   `0 = RJ45`) and does NOT have `SERDES_EN` on `P1_1` — preventing the
//!   inverted mux / forced-clear bug (`756`).
//! - ZX279201 `ZX201_GPIO_OUT_REG` (`0x000038`) direction bits `[23:16]` use
//!   `1 = INPUT`, `0 = OUTPUT` (`783`). Stock FTTR GPIO init (`0xffa7_0018`,
//!   preserving `GPIO6` data bit) applies to `G100S-17N3`, `G100P-17N3-256M`,
//!   and `G100P-17N6` (`783`).
//! - Safe mux switching enforces `TX-disable -> wait -> switch -> verify` so
//!   I2C faults or readback mismatches never corrupt copper/SFP link ownership.
//! - Adaptive poll throttle (`780`): `250 ms` while debouncing or switching,
//!   `1500 ms` steady-state; PVT conversion poll `50 us` with `500_000 us`
//!   timeout.

use crate::errno::{EINVAL, EIO, OK};
use crate::laser_lease::{ZX201_GPIO_BOB_CHIP_RESET, ZX201_REG_GPIO_DIR_OUT};
use crate::time::elapsed_u64;

/// Supported ZTE companion FTTR/SFP board identities.
pub const FERRO_FTTR_BOARD_UNKNOWN: u8 = 0;
pub const FERRO_FTTR_BOARD_G100S_17N3: u8 = 1;
pub const FERRO_FTTR_BOARD_G100P_17N3_256M: u8 = 2;
pub const FERRO_FTTR_BOARD_G100P_17N6: u8 = 3;
pub const FERRO_FTTR_BOARD_G100S_17N6: u8 = 4;

/// Bootargs `vid=` bitmask flags for live VID resolution (`756`).
pub const FERRO_FTTR_VID_BIT_10: u32 = 1u32 << 10; // G100P-17N3-256M
pub const FERRO_FTTR_VID_BIT_11: u32 = 1u32 << 11; // G100P-17N6
pub const FERRO_FTTR_VID_BIT_13: u32 = 1u32 << 13; // G100S-17N6
pub const FERRO_FTTR_VID_BIT_14: u32 = 1u32 << 14; // G100S-17N3

/// PCA9535 SFP/RJ45 combo mux fixed hardware addresses & protection mask.
pub const ZX201_SFP_MUX_DEFAULT_ADDR: u16 = 0x22;
pub const ZX201_SFP_MUX_PORT1_REG: u8 = 0x03;
pub const ZX201_SFP_MUX_WIFI_PWR_MASK: u8 = 1u8 << 0; // P1_0: MT7993 Wi-Fi power!

/// ZX279201 GPIO constants (`743` / `783`).
pub const ZX201_GPIO_MAX_PIN: u8 = 7;
pub const ZX201_GPIO_DIR_SHIFT: u32 = 16;
pub const ZX201_GPIO_PON_ABS_SFP: u8 = 2; // Active-low input (0 = inserted)
pub const ZX201_GPIO_G100_STOCK_INIT: u32 = 0xffa7_0018;
pub const ZX201_GPIO_G100_STOCK_MASK: u32 = !(1u32 << ZX201_GPIO_BOB_CHIP_RESET);
pub const ZX201_INNERPORT_XMAC3_LINK: u32 = 1u32 << 1;

/// SFP combo host modes (`750` / `752`).
pub const FERRO_FTTR_SFP_MODE_AUTO: u8 = 0;
pub const FERRO_FTTR_SFP_MODE_ETH: u8 = 1;
pub const FERRO_FTTR_SFP_MODE_SFP_2500X: u8 = 2;
pub const FERRO_FTTR_SFP_MODE_HSGMII: u8 = 3;
pub const FERRO_FTTR_SFP_MODE_HSGMII_AN: u8 = 4;
pub const FERRO_FTTR_SFP_MODE_SGMII_1G_AN: u8 = 5;
pub const FERRO_FTTR_SFP_MODE_SGMII_1G: u8 = 6;
pub const FERRO_FTTR_SFP_MODE_1000X_AN: u8 = 7;
pub const FERRO_FTTR_SFP_MODE_2500X_AN: u8 = 8;
pub const FERRO_FTTR_SFP_MODE_USXGMII: u8 = 9;
pub const FERRO_FTTR_SFP_MODE_USXGMII_NOAN: u8 = 10;
pub const FERRO_FTTR_SFP_MODE_SFP_1G: u8 = 11;

/// Resolved PHY/PCS host interface kinds (`752`).
pub const FERRO_FTTR_IFACE_NONE: u8 = 0;
pub const FERRO_FTTR_IFACE_2500BASEX: u8 = 1;
pub const FERRO_FTTR_IFACE_1000BASEX: u8 = 2;
pub const FERRO_FTTR_IFACE_SGMII: u8 = 3;
pub const FERRO_FTTR_IFACE_USXGMII: u8 = 4;

/// Safe mux-switch sequencing phases (`TX-disable -> wait -> switch -> verify`).
pub const FERRO_FTTR_MUX_PHASE_IDLE: u8 = 0;
pub const FERRO_FTTR_MUX_PHASE_TX_DISABLE: u8 = 1;
pub const FERRO_FTTR_MUX_PHASE_WAIT_SETTLE: u8 = 2;
pub const FERRO_FTTR_MUX_PHASE_SWITCH_MUX: u8 = 3;
pub const FERRO_FTTR_MUX_PHASE_VERIFY_MUX: u8 = 4;
pub const FERRO_FTTR_MUX_PHASE_FAULTED: u8 = 5;

/// Commands emitted by [`FerroFttrSfpMuxState::step`].
pub const FERRO_FTTR_MUX_CMD_NONE: u8 = 0;
pub const FERRO_FTTR_MUX_CMD_ASSERT_TX_DISABLE: u8 = 1;
pub const FERRO_FTTR_MUX_CMD_WAIT_US: u8 = 2;
pub const FERRO_FTTR_MUX_CMD_WRITE_MUX_RMW: u8 = 3;
pub const FERRO_FTTR_MUX_CMD_READ_VERIFY_MUX: u8 = 4;
pub const FERRO_FTTR_MUX_CMD_COMMIT_RECONFIG: u8 = 5;

/// Timing & retry constants (`750` / `752` / `780`).
pub const ZX201_SFP_DEBOUNCE_TICKS: u8 = 2;
pub const ZX201_SFP_REARM_RETRY_LIMIT: u8 = 80;
pub const ZX201_SFP_MUX_SETTLE_US: u16 = 2_000;
pub const ZX201_SFP_MUX_MAX_SEQ_RETRIES: u8 = 3;
pub const ZX201_SFP_POLL_FAST_MS: u32 = 250;
pub const ZX201_SFP_POLL_STEADY_MS: u32 = 1_500;
pub const ZX279133_PVT_POLL_US: u32 = 50;
pub const ZX279133_PVT_TIMEOUT_US: u32 = 500_000;

/// Static per-board SFP combo mux and FTTR GPIO descriptor (`#[repr(C)]`, 20 B).
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FerroFttrBoardMuxProfile {
    pub mux_addr: u16,
    pub mux_reg: u8,
    pub sel_bit: u8,
    pub sel_active_low: u8,
    pub has_serdes_en: u8,
    pub serdes_en_bit: u8,
    pub serdes_en_active_low: u8,
    pub protected_mask: u8,
    pub fttr_gpio_init_supported: u8,
    pub board: u8,
    pub _pad: u8,
    pub gpio_stock_init: u32,
    pub gpio_stock_mask: u32,
}

/// Single-byte PCA9535 output port 1 RMW transaction plan (`#[repr(C)]`, 8 B).
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FerroFttrMuxRmwPlan {
    pub mux_addr: u16,
    pub mux_reg: u8,
    pub orig_latch: u8,
    pub new_latch: u8,
    pub verify_mask: u8,
    pub protected_mask: u8,
    pub need_write: u8,
}

/// ZX279201 `0x000038` masked register update plan (`#[repr(C)]`, 12 B).
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FerroFttrGpioRegPlan {
    pub reg: u32,
    pub mask: u32,
    pub value: u32,
}

/// Resolved SFP/RJ45 host interface plan (`#[repr(C)]`, 8 B).
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FerroFttrHostModePlan {
    pub target_speed_mbps: u16,
    pub target_iface: u8,
    pub target_an: u8,
    pub want_sfp: u8,
    pub use_usxgmii_profile: u8,
    pub is_hsgmii: u8,
    pub mode: u8,
}

/// Stateful SFP combo presence debounce + safe mux-switch FSM (`#[repr(C)]`, 48 B).
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FerroFttrSfpMuxState {
    pub phase_start_us: u64,
    pub profile: FerroFttrBoardMuxProfile,
    pub mode: u8,
    pub present: u8,
    pub present_cand: u8,
    pub debounce_cnt: u8,
    pub sfp_active: u8,
    pub sfp_link_up: u8,
    pub sfp_notified: u8,
    pub retry_cnt: u8,
    pub seq_phase: u8,
    pub seq_target_sfp: u8,
    pub seq_expected_latch: u8,
    pub seq_verify_mask: u8,
    pub seq_retries: u8,
    pub cur_iface: u8,
    pub cur_an: u8,
    pub tx_disabled: u8,
    pub cur_speed_mbps: u16,
    pub settle_us: u16,
}

/// Hardware observation inputs to one poll/sequence step (`#[repr(C)]`, 24 B).
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FerroFttrSfpStepInput {
    pub now_us: u64,
    pub gpio_in_reg: u32,
    pub innerport_status: u32,
    pub mux_latch_read: u8,
    pub mux_io_ok: u8,
    pub tx_disable_ack: u8,
    pub reconfig_ok: u8,
    pub has_gpio_in: u8,
    pub has_innerport: u8,
    pub _pad: [u8; 2],
}

/// Action emitted by one poll/sequence step (`#[repr(C)]`, 28 B).
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FerroFttrSfpStepAction {
    pub next_poll_ms: u32,
    pub wait_us: u32,
    pub mux_addr: u16,
    pub target_speed_mbps: u16,
    pub cmd: u8,
    pub seq_phase: u8,
    pub mux_reg: u8,
    pub mux_new_latch: u8,
    pub mux_verify_mask: u8,
    pub target_iface: u8,
    pub target_an: u8,
    pub present_changed: u8,
    pub need_xmac_rearm: u8,
    pub invalidate_rj45_cache: u8,
    pub notify_netdev: u8,
    pub notify_sfp_active: u8,
    pub notify_link_up: u8,
    pub debouncing: u8,
    pub _pad: [u8; 2],
}

/// Adaptive SFP & PVT poll throttle output (`780`, `#[repr(C)]`, 16 B).
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FerroFttrPollPlan {
    pub sfp_poll_ms: u32,
    pub pvt_poll_us: u32,
    pub pvt_timeout_us: u32,
    pub pvt_timed_out: u8,
    pub sfp_fast_mode: u8,
    pub _pad: [u8; 2],
}

/// Resolves the effective board identity, giving live bootargs `vid=` precedence
/// over Device Tree compatible strings (`756` `zx201_sfp_is_g100p_17n6()`).
///
/// VID 10/13/14 take precedence over duplicate VID 11.
#[inline]
pub const fn resolve_board(dt_board: u8, vid_mask: u32) -> u8 {
    if (vid_mask & FERRO_FTTR_VID_BIT_14) != 0 {
        FERRO_FTTR_BOARD_G100S_17N3
    } else if (vid_mask & FERRO_FTTR_VID_BIT_10) != 0 {
        FERRO_FTTR_BOARD_G100P_17N3_256M
    } else if (vid_mask & FERRO_FTTR_VID_BIT_13) != 0 {
        FERRO_FTTR_BOARD_G100S_17N6
    } else if (vid_mask & FERRO_FTTR_VID_BIT_11) != 0 {
        FERRO_FTTR_BOARD_G100P_17N6
    } else {
        dt_board
    }
}

/// Returns the exact hardware SFP mux & FTTR GPIO profile for a supported board.
pub const fn board_profile(board: u8) -> Result<FerroFttrBoardMuxProfile, i32> {
    match board {
        FERRO_FTTR_BOARD_G100S_17N3
        | FERRO_FTTR_BOARD_G100P_17N3_256M
        | FERRO_FTTR_BOARD_G100S_17N6 => Ok(FerroFttrBoardMuxProfile {
            mux_addr: ZX201_SFP_MUX_DEFAULT_ADDR,
            mux_reg: ZX201_SFP_MUX_PORT1_REG,
            sel_bit: 2,          // P1_2 = SEL (high = SFP, low = RJ45)
            sel_active_low: 0,   // active-high selects SFP (755/756)
            has_serdes_en: 1,    // P1_1 = active-low SERDES_EN (756)
            serdes_en_bit: 1,
            serdes_en_active_low: 1,
            protected_mask: ZX201_SFP_MUX_WIFI_PWR_MASK, // P1_0 MT7993 power!
            fttr_gpio_init_supported: if board == FERRO_FTTR_BOARD_G100S_17N6 {
                0
            } else {
                1
            },
            board,
            _pad: 0,
            gpio_stock_init: ZX201_GPIO_G100_STOCK_INIT,
            gpio_stock_mask: ZX201_GPIO_G100_STOCK_MASK,
        }),
        FERRO_FTTR_BOARD_G100P_17N6 => Ok(FerroFttrBoardMuxProfile {
            mux_addr: ZX201_SFP_MUX_DEFAULT_ADDR,
            mux_reg: ZX201_SFP_MUX_PORT1_REG,
            sel_bit: 1,          // P1_1 = SEL (high = SFP, low = RJ45)
            sel_active_low: 0,   // active-high selects SFP (756)
            has_serdes_en: 0,    // NO SERDES_EN on P1_1! (prevents 17N6 bug)
            serdes_en_bit: 0xff,
            serdes_en_active_low: 0,
            protected_mask: ZX201_SFP_MUX_WIFI_PWR_MASK, // P1_0 MT7993 power!
            fttr_gpio_init_supported: 1, // Added in patch 783!
            board,
            _pad: 0,
            gpio_stock_init: ZX201_GPIO_G100_STOCK_INIT,
            gpio_stock_mask: ZX201_GPIO_G100_STOCK_MASK,
        }),
        _ => Err(EINVAL),
    }
}

/// Validates a mux profile and computes the exact PCA9535 Port 1 RMW latch
/// value (`755`/`756`), strictly protecting `P1_0` (MT7993 Wi-Fi power) and
/// comparing against the unmodified original latch.
pub fn compute_mux_rmw(
    profile: &FerroFttrBoardMuxProfile,
    orig_latch: u8,
    enable_sfp: bool,
    out: &mut FerroFttrMuxRmwPlan,
) -> i32 {
    if profile.mux_addr > 0x3ff
        || profile.mux_reg != ZX201_SFP_MUX_PORT1_REG
        || profile.sel_bit == 0
        || profile.sel_bit > 7
    {
        return EINVAL;
    }

    let sel_mask = 1u8 << profile.sel_bit;
    let protected = profile.protected_mask | ZX201_SFP_MUX_WIFI_PWR_MASK;
    if (sel_mask & protected) != 0 {
        return EINVAL;
    }

    let mut serdes_mask = 0u8;
    if profile.has_serdes_en != 0 {
        if profile.serdes_en_bit == 0 || profile.serdes_en_bit > 7 {
            return EINVAL;
        }
        serdes_mask = 1u8 << profile.serdes_en_bit;
        if (serdes_mask & protected) != 0 || (serdes_mask & sel_mask) != 0 {
            return EINVAL;
        }
    }

    let drive_high = enable_sfp ^ (profile.sel_active_low != 0);
    let mut new_val = if drive_high {
        orig_latch | sel_mask
    } else {
        orig_latch & !sel_mask
    };

    if serdes_mask != 0 {
        if profile.serdes_en_active_low != 0 {
            new_val &= !serdes_mask;
        } else {
            new_val |= serdes_mask;
        }
    }

    // Never change P1_0 (MT7993 power) or any protected rail bit.
    new_val = (new_val & !protected) | (orig_latch & protected);

    let verify_mask = sel_mask | serdes_mask | protected;
    *out = FerroFttrMuxRmwPlan {
        mux_addr: profile.mux_addr,
        mux_reg: profile.mux_reg,
        orig_latch,
        new_latch: new_val,
        verify_mask,
        protected_mask: protected,
        // Compare against the UNMODIFIED original latch (756: e.g. 0xff -> 0xfd).
        need_write: if new_val != orig_latch { 1 } else { 0 },
    };
    OK
}

/// Computes the stock FTTR GPIO init register update (`743` + `783`), setting
/// GPIO 0,1,2,5,7 as inputs (`dir=1`), GPIO 3,4 as output HIGH (`dir=0`), and
/// GPIO 6 as output (`dir=0`) while preserving GPIO6 (`RST_N`) data bit.
pub fn gpio_fttr_init_plan(board: u8, out: &mut FerroFttrGpioRegPlan) -> i32 {
    let profile = match board_profile(board) {
        Ok(p) => p,
        Err(rc) => return rc,
    };
    if profile.fttr_gpio_init_supported == 0 {
        *out = FerroFttrGpioRegPlan {
            reg: ZX201_REG_GPIO_DIR_OUT,
            mask: 0,
            value: 0,
        };
        return OK;
    }
    *out = FerroFttrGpioRegPlan {
        reg: ZX201_REG_GPIO_DIR_OUT,
        mask: profile.gpio_stock_mask,
        value: profile.gpio_stock_init,
    };
    OK
}

/// Encodes ZX279201 GPIO direction/output update for `ZX201_GPIO_OUT_REG`
/// (`0x000038`), fixing the `783` bug by always updating direction bit
/// `[16 + pin]` (`1 = input`, `0 = output`).
pub fn gpio_dir_plan(
    pin: u8,
    is_output: bool,
    value: bool,
    out: &mut FerroFttrGpioRegPlan,
) -> i32 {
    if pin > ZX201_GPIO_MAX_PIN {
        return EINVAL;
    }
    let dir_bit = 1u32 << (ZX201_GPIO_DIR_SHIFT + pin as u32);
    let data_bit = 1u32 << (pin as u32);
    if is_output {
        // Clear dir bit (0 = output) so the pin actually drives `value`!
        *out = FerroFttrGpioRegPlan {
            reg: ZX201_REG_GPIO_DIR_OUT,
            mask: dir_bit | data_bit,
            value: if value { data_bit } else { 0 },
        };
    } else {
        // Set dir bit (1 = input); do not disturb output latch bit.
        *out = FerroFttrGpioRegPlan {
            reg: ZX201_REG_GPIO_DIR_OUT,
            mask: dir_bit,
            value: dir_bit,
        };
    }
    OK
}

/// Samples a ZX279201 GPIO pin level and direction (`743` / `783`).
#[inline]
pub const fn gpio_sample(dir_out_reg: u32, in_reg: u32, pin: u8) -> Result<(u8, u8), i32> {
    if pin > ZX201_GPIO_MAX_PIN {
        return Err(EINVAL);
    }
    let dir_bit = 1u32 << (ZX201_GPIO_DIR_SHIFT + pin as u32);
    let data_bit = 1u32 << (pin as u32);
    let is_input = (dir_out_reg & dir_bit) != 0;
    let level = if is_input {
        (in_reg & data_bit) != 0
    } else {
        (dir_out_reg & data_bit) != 0
    };
    Ok((if level { 1 } else { 0 }, if is_input { 1 } else { 0 }))
}

/// Resolves an SFP combo host mode (`750`/`752`) into exact PCS/SerDes/speed
/// parameters and whether the SFP cage is desired.
pub fn resolve_host_mode(
    mode: u8,
    sfp_present: bool,
    out: &mut FerroFttrHostModePlan,
) -> i32 {
    let plan = match mode {
        FERRO_FTTR_SFP_MODE_AUTO => FerroFttrHostModePlan {
            target_speed_mbps: if sfp_present { 2500 } else { 0 },
            target_iface: if sfp_present {
                FERRO_FTTR_IFACE_2500BASEX
            } else {
                FERRO_FTTR_IFACE_NONE
            },
            target_an: 0,
            want_sfp: if sfp_present { 1 } else { 0 },
            use_usxgmii_profile: 0,
            is_hsgmii: 0,
            mode,
        },
        FERRO_FTTR_SFP_MODE_ETH => FerroFttrHostModePlan {
            target_speed_mbps: 0,
            target_iface: FERRO_FTTR_IFACE_NONE,
            target_an: 0,
            want_sfp: 0,
            use_usxgmii_profile: 0,
            is_hsgmii: 0,
            mode,
        },
        FERRO_FTTR_SFP_MODE_SFP_2500X => FerroFttrHostModePlan {
            target_speed_mbps: 2500,
            target_iface: FERRO_FTTR_IFACE_2500BASEX,
            target_an: 0,
            want_sfp: 1,
            use_usxgmii_profile: 0,
            is_hsgmii: 0,
            mode,
        },
        FERRO_FTTR_SFP_MODE_HSGMII => FerroFttrHostModePlan {
            target_speed_mbps: 2500,
            target_iface: FERRO_FTTR_IFACE_SGMII,
            target_an: 0,
            want_sfp: 1,
            use_usxgmii_profile: 0,
            is_hsgmii: 1,
            mode,
        },
        FERRO_FTTR_SFP_MODE_HSGMII_AN => FerroFttrHostModePlan {
            target_speed_mbps: 2500,
            target_iface: FERRO_FTTR_IFACE_SGMII,
            target_an: 1,
            want_sfp: 1,
            use_usxgmii_profile: 0,
            is_hsgmii: 1,
            mode,
        },
        FERRO_FTTR_SFP_MODE_SGMII_1G_AN => FerroFttrHostModePlan {
            target_speed_mbps: 1000,
            target_iface: FERRO_FTTR_IFACE_SGMII,
            target_an: 1,
            want_sfp: 1,
            use_usxgmii_profile: 0,
            is_hsgmii: 0,
            mode,
        },
        FERRO_FTTR_SFP_MODE_SGMII_1G => FerroFttrHostModePlan {
            target_speed_mbps: 1000,
            target_iface: FERRO_FTTR_IFACE_SGMII,
            target_an: 0,
            want_sfp: 1,
            use_usxgmii_profile: 0,
            is_hsgmii: 0,
            mode,
        },
        FERRO_FTTR_SFP_MODE_1000X_AN => FerroFttrHostModePlan {
            target_speed_mbps: 1000,
            target_iface: FERRO_FTTR_IFACE_1000BASEX,
            target_an: 1,
            want_sfp: 1,
            use_usxgmii_profile: 0,
            is_hsgmii: 0,
            mode,
        },
        FERRO_FTTR_SFP_MODE_2500X_AN => FerroFttrHostModePlan {
            target_speed_mbps: 2500,
            target_iface: FERRO_FTTR_IFACE_2500BASEX,
            target_an: 1,
            want_sfp: 1,
            use_usxgmii_profile: 0,
            is_hsgmii: 0,
            mode,
        },
        FERRO_FTTR_SFP_MODE_USXGMII => FerroFttrHostModePlan {
            target_speed_mbps: 2500,
            target_iface: FERRO_FTTR_IFACE_USXGMII,
            target_an: 1,
            want_sfp: 1,
            use_usxgmii_profile: 1,
            is_hsgmii: 0,
            mode,
        },
        FERRO_FTTR_SFP_MODE_USXGMII_NOAN => FerroFttrHostModePlan {
            target_speed_mbps: 2500,
            target_iface: FERRO_FTTR_IFACE_USXGMII,
            target_an: 0,
            want_sfp: 1,
            use_usxgmii_profile: 1,
            is_hsgmii: 0,
            mode,
        },
        FERRO_FTTR_SFP_MODE_SFP_1G => FerroFttrHostModePlan {
            target_speed_mbps: 1000,
            target_iface: FERRO_FTTR_IFACE_1000BASEX,
            target_an: 0,
            want_sfp: 1,
            use_usxgmii_profile: 0,
            is_hsgmii: 0,
            mode,
        },
        _ => return EINVAL,
    };
    *out = plan;
    OK
}

/// Adaptive SFP & PVT poll cadence planner (`780`).
#[inline]
pub const fn compute_poll_plan(
    debouncing: bool,
    mux_busy: bool,
    elapsed_pvt_us: u32,
) -> FerroFttrPollPlan {
    let fast = debouncing || mux_busy;
    FerroFttrPollPlan {
        sfp_poll_ms: if fast {
            ZX201_SFP_POLL_FAST_MS
        } else {
            ZX201_SFP_POLL_STEADY_MS
        },
        pvt_poll_us: ZX279133_PVT_POLL_US,
        pvt_timeout_us: ZX279133_PVT_TIMEOUT_US,
        pvt_timed_out: if elapsed_pvt_us >= ZX279133_PVT_TIMEOUT_US {
            1
        } else {
            0
        },
        sfp_fast_mode: if fast { 1 } else { 0 },
        _pad: [0; 2],
    }
}

impl FerroFttrSfpMuxState {
    /// Initializes SFP combo & mux-switch FSM in-place for `board` and `mode`.
    pub fn init_in_place(&mut self, board: u8, mode: u8) -> i32 {
        let profile = match board_profile(board) {
            Ok(p) => p,
            Err(rc) => return rc,
        };
        let mut probe_mode = FerroFttrHostModePlan {
            target_speed_mbps: 0,
            target_iface: 0,
            target_an: 0,
            want_sfp: 0,
            use_usxgmii_profile: 0,
            is_hsgmii: 0,
            mode: 0,
        };
        let rc = resolve_host_mode(mode, false, &mut probe_mode);
        if rc != OK {
            return rc;
        }

        self.phase_start_us = 0;
        self.profile = profile;
        self.mode = mode;
        self.present = 0;
        self.present_cand = 0;
        self.debounce_cnt = 0;
        self.sfp_active = 0;
        self.sfp_link_up = 0;
        self.sfp_notified = 0;
        self.retry_cnt = 0;
        self.seq_phase = FERRO_FTTR_MUX_PHASE_IDLE;
        self.seq_target_sfp = 0;
        self.seq_expected_latch = 0;
        self.seq_verify_mask = 0;
        self.seq_retries = 0;
        self.cur_iface = FERRO_FTTR_IFACE_NONE;
        self.cur_an = 0;
        self.tx_disabled = 0;
        self.cur_speed_mbps = 0;
        self.settle_us = ZX201_SFP_MUX_SETTLE_US;
        OK
    }

    /// Executes one poll/sequence step of the SFP presence debounce + safe
    /// mux-switch FSM (`TX-disable -> wait -> switch -> verify`) and computes
    /// the adaptive `780` next-poll cadence (`250 ms` vs `1500 ms`).
    pub fn step(&mut self, inp: &FerroFttrSfpStepInput, out: &mut FerroFttrSfpStepAction) -> i32 {
        *out = FerroFttrSfpStepAction {
            next_poll_ms: ZX201_SFP_POLL_STEADY_MS,
            wait_us: 0,
            mux_addr: self.profile.mux_addr,
            target_speed_mbps: 0,
            cmd: FERRO_FTTR_MUX_CMD_NONE,
            seq_phase: self.seq_phase,
            mux_reg: self.profile.mux_reg,
            mux_new_latch: 0,
            mux_verify_mask: 0,
            target_iface: FERRO_FTTR_IFACE_NONE,
            target_an: 0,
            present_changed: 0,
            need_xmac_rearm: 0,
            invalidate_rj45_cache: 0,
            notify_netdev: 0,
            notify_sfp_active: self.sfp_active,
            notify_link_up: self.sfp_link_up,
            debouncing: 0,
            _pad: [0; 2],
        };

        // 1. Debounce PON_ABS_SFP (GPIO pin 2, active-low: 0 = inserted).
        if inp.has_gpio_in != 0 {
            let raw_present: u8 = if (inp.gpio_in_reg & (1u32 << ZX201_GPIO_PON_ABS_SFP)) == 0 {
                1
            } else {
                0
            };
            if raw_present != self.present_cand {
                self.present_cand = raw_present;
                self.debounce_cnt = 0;
            } else if self.present_cand != self.present {
                self.debounce_cnt = self.debounce_cnt.saturating_add(1);
                if self.debounce_cnt >= ZX201_SFP_DEBOUNCE_TICKS {
                    self.present = self.present_cand;
                    self.debounce_cnt = 0;
                    out.present_changed = 1;
                }
            }
        }

        let debouncing = self.debounce_cnt > 0 || self.present_cand != self.present;
        out.debouncing = if debouncing { 1 } else { 0 };

        let mut hplan = FerroFttrHostModePlan {
            target_speed_mbps: 0,
            target_iface: 0,
            target_an: 0,
            want_sfp: 0,
            use_usxgmii_profile: 0,
            is_hsgmii: 0,
            mode: 0,
        };
        let rc = resolve_host_mode(self.mode, self.present != 0, &mut hplan);
        if rc != OK {
            return rc;
        }
        out.target_iface = hplan.target_iface;
        out.target_speed_mbps = hplan.target_speed_mbps;
        out.target_an = hplan.target_an;

        // 2. If idle (or recovering from prior fault) and desired path differs
        //    from active path, start safe mux switch: TX-disable -> wait -> switch -> verify.
        if (self.seq_phase == FERRO_FTTR_MUX_PHASE_IDLE
            || self.seq_phase == FERRO_FTTR_MUX_PHASE_FAULTED)
            && hplan.want_sfp != self.sfp_active
        {
            self.seq_phase = FERRO_FTTR_MUX_PHASE_TX_DISABLE;
            self.seq_target_sfp = hplan.want_sfp;
            self.phase_start_us = inp.now_us;
            self.tx_disabled = 0;
            self.seq_retries = 0;

            out.cmd = FERRO_FTTR_MUX_CMD_ASSERT_TX_DISABLE;
            out.seq_phase = self.seq_phase;
            out.next_poll_ms = ZX201_SFP_POLL_FAST_MS;
            return OK;
        }

        // 3. Advance active mux-switch sequence.
        match self.seq_phase {
            FERRO_FTTR_MUX_PHASE_TX_DISABLE => {
                if inp.tx_disable_ack == 0 {
                    out.cmd = FERRO_FTTR_MUX_CMD_ASSERT_TX_DISABLE;
                    out.seq_phase = self.seq_phase;
                    out.next_poll_ms = ZX201_SFP_POLL_FAST_MS;
                    return OK;
                }
                self.tx_disabled = 1;
                self.seq_phase = FERRO_FTTR_MUX_PHASE_WAIT_SETTLE;
                self.phase_start_us = inp.now_us;
                out.cmd = FERRO_FTTR_MUX_CMD_WAIT_US;
                out.wait_us = self.settle_us as u32;
                out.seq_phase = self.seq_phase;
                out.next_poll_ms = ZX201_SFP_POLL_FAST_MS;
                return OK;
            }
            FERRO_FTTR_MUX_PHASE_WAIT_SETTLE => {
                let waited = elapsed_u64(inp.now_us, self.phase_start_us);
                let need = self.settle_us as u64;
                if waited < need {
                    out.cmd = FERRO_FTTR_MUX_CMD_WAIT_US;
                    out.wait_us = (need - waited) as u32;
                    out.seq_phase = self.seq_phase;
                    out.next_poll_ms = ZX201_SFP_POLL_FAST_MS;
                    return OK;
                }
                if inp.mux_io_ok == 0 {
                    // Caller has not yet supplied the current PCA9535 latch; stay in
                    // SwitchMux phase and request read+RMW.
                    self.seq_phase = FERRO_FTTR_MUX_PHASE_SWITCH_MUX;
                    out.cmd = FERRO_FTTR_MUX_CMD_WRITE_MUX_RMW;
                    out.seq_phase = self.seq_phase;
                    out.next_poll_ms = ZX201_SFP_POLL_FAST_MS;
                    return OK;
                }
                let mut rmw = FerroFttrMuxRmwPlan {
                    mux_addr: 0,
                    mux_reg: 0,
                    orig_latch: 0,
                    new_latch: 0,
                    verify_mask: 0,
                    protected_mask: 0,
                    need_write: 0,
                };
                let rmw_rc = compute_mux_rmw(
                    &self.profile,
                    inp.mux_latch_read,
                    self.seq_target_sfp != 0,
                    &mut rmw,
                );
                if rmw_rc != OK {
                    self.seq_phase = FERRO_FTTR_MUX_PHASE_FAULTED;
                    out.seq_phase = self.seq_phase;
                    return rmw_rc;
                }
                self.seq_expected_latch = rmw.new_latch;
                self.seq_verify_mask = rmw.verify_mask;
                self.seq_phase = FERRO_FTTR_MUX_PHASE_SWITCH_MUX;
                out.cmd = FERRO_FTTR_MUX_CMD_WRITE_MUX_RMW;
                out.mux_new_latch = rmw.new_latch;
                out.mux_verify_mask = rmw.verify_mask;
                out.seq_phase = self.seq_phase;
                out.next_poll_ms = ZX201_SFP_POLL_FAST_MS;
                return OK;
            }
            FERRO_FTTR_MUX_PHASE_SWITCH_MUX => {
                if inp.mux_io_ok == 0 {
                    // I2C read/write failed: DO NOT flip `sfp_active`! Keep previous
                    // link ownership intact (`750`) and retry up to limit.
                    self.seq_retries = self.seq_retries.saturating_add(1);
                    if self.seq_retries >= ZX201_SFP_MUX_MAX_SEQ_RETRIES {
                        self.seq_phase = FERRO_FTTR_MUX_PHASE_FAULTED;
                        out.seq_phase = self.seq_phase;
                        out.next_poll_ms = ZX201_SFP_POLL_FAST_MS;
                        return EIO;
                    }
                    out.cmd = FERRO_FTTR_MUX_CMD_WRITE_MUX_RMW;
                    out.mux_new_latch = self.seq_expected_latch;
                    out.mux_verify_mask = self.seq_verify_mask;
                    out.seq_phase = self.seq_phase;
                    out.next_poll_ms = ZX201_SFP_POLL_FAST_MS;
                    return OK;
                }
                // If RMW target has not been computed yet, compute from `mux_latch_read`
                // and stay in SWITCH_MUX so the caller performs the actual I2C write first.
                if self.seq_verify_mask == 0 {
                    let mut rmw = FerroFttrMuxRmwPlan {
                        mux_addr: 0,
                        mux_reg: 0,
                        orig_latch: 0,
                        new_latch: 0,
                        verify_mask: 0,
                        protected_mask: 0,
                        need_write: 0,
                    };
                    let rmw_rc = compute_mux_rmw(
                        &self.profile,
                        inp.mux_latch_read,
                        self.seq_target_sfp != 0,
                        &mut rmw,
                    );
                    if rmw_rc != OK {
                        self.seq_phase = FERRO_FTTR_MUX_PHASE_FAULTED;
                        out.seq_phase = self.seq_phase;
                        return rmw_rc;
                    }
                    self.seq_expected_latch = rmw.new_latch;
                    self.seq_verify_mask = rmw.verify_mask;
                    out.cmd = FERRO_FTTR_MUX_CMD_WRITE_MUX_RMW;
                    out.mux_new_latch = rmw.new_latch;
                    out.mux_verify_mask = rmw.verify_mask;
                    out.seq_phase = self.seq_phase;
                    out.next_poll_ms = ZX201_SFP_POLL_FAST_MS;
                    return OK;
                }
                self.seq_phase = FERRO_FTTR_MUX_PHASE_VERIFY_MUX;
                out.cmd = FERRO_FTTR_MUX_CMD_READ_VERIFY_MUX;
                out.mux_new_latch = self.seq_expected_latch;
                out.mux_verify_mask = self.seq_verify_mask;
                out.seq_phase = self.seq_phase;
                out.next_poll_ms = ZX201_SFP_POLL_FAST_MS;
                return OK;
            }
            FERRO_FTTR_MUX_PHASE_VERIFY_MUX => {
                let verified = inp.mux_io_ok != 0
                    && ((inp.mux_latch_read & self.seq_verify_mask)
                        == (self.seq_expected_latch & self.seq_verify_mask));
                if !verified {
                    self.seq_retries = self.seq_retries.saturating_add(1);
                    if self.seq_retries >= ZX201_SFP_MUX_MAX_SEQ_RETRIES {
                        self.seq_phase = FERRO_FTTR_MUX_PHASE_FAULTED;
                        out.seq_phase = self.seq_phase;
                        out.next_poll_ms = ZX201_SFP_POLL_FAST_MS;
                        return EIO;
                    }
                    self.seq_phase = FERRO_FTTR_MUX_PHASE_SWITCH_MUX;
                    out.cmd = FERRO_FTTR_MUX_CMD_WRITE_MUX_RMW;
                    out.mux_new_latch = self.seq_expected_latch;
                    out.mux_verify_mask = self.seq_verify_mask;
                    out.seq_phase = self.seq_phase;
                    out.next_poll_ms = ZX201_SFP_POLL_FAST_MS;
                    return OK;
                }

                // Mux verified! Commit new ownership and invalidate cached RJ45 target (`750`).
                self.sfp_active = self.seq_target_sfp;
                self.sfp_link_up = 0;
                self.retry_cnt = 0;
                self.sfp_notified = 0;
                self.cur_iface = FERRO_FTTR_IFACE_NONE;
                self.cur_speed_mbps = 0;
                self.cur_an = 0;
                self.seq_phase = FERRO_FTTR_MUX_PHASE_IDLE;
                self.seq_verify_mask = 0;
                self.seq_retries = 0;

                out.cmd = FERRO_FTTR_MUX_CMD_COMMIT_RECONFIG;
                out.seq_phase = self.seq_phase;
                out.need_xmac_rearm = self.sfp_active;
                out.invalidate_rj45_cache = 1;
                out.notify_netdev = 1;
                out.notify_sfp_active = self.sfp_active;
                out.notify_link_up = 0;
                out.next_poll_ms = ZX201_SFP_POLL_FAST_MS;
                return OK;
            }
            _ => {}
        }

        // 4. Steady-state SFP / RJ45 link monitoring & XMAC3 rearm (`750`/`752`).
        if self.sfp_active != 0 {
            let mut need_rearm = self.cur_iface != hplan.target_iface
                || self.cur_speed_mbps != hplan.target_speed_mbps
                || self.cur_an != hplan.target_an;

            if need_rearm {
                self.retry_cnt = 0;
                self.sfp_notified = 0;
            }

            let link: u8 = if inp.has_innerport != 0
                && (inp.innerport_status & ZX201_INNERPORT_XMAC3_LINK) != 0
            {
                1
            } else {
                0
            };

            if link != 0 {
                self.retry_cnt = 0;
            } else if !need_rearm {
                self.retry_cnt = self.retry_cnt.saturating_add(1);
                if self.retry_cnt >= ZX201_SFP_REARM_RETRY_LIMIT {
                    self.retry_cnt = 0;
                    need_rearm = true;
                }
            }

            if need_rearm {
                if inp.reconfig_ok != 0 {
                    self.cur_iface = hplan.target_iface;
                    self.cur_speed_mbps = hplan.target_speed_mbps;
                    self.cur_an = hplan.target_an;
                } else {
                    out.need_xmac_rearm = 1;
                }
            }

            if link != self.sfp_link_up {
                self.sfp_link_up = link;
                self.sfp_notified = 0;
            }
            out.notify_netdev = if self.sfp_notified == 0 { 1 } else { 0 };
            out.notify_sfp_active = 1;
            out.notify_link_up = self.sfp_link_up;
        } else {
            out.notify_netdev = if self.sfp_notified == 0 { 1 } else { 0 };
            out.notify_sfp_active = 0;
            out.notify_link_up = 0;
        }

        let poll = compute_poll_plan(debouncing, self.seq_phase != FERRO_FTTR_MUX_PHASE_IDLE, 0);
        out.next_poll_ms = poll.sfp_poll_ms;
        OK
    }
}
