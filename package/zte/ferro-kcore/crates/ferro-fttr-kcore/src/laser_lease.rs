// SPDX-License-Identifier: GPL-2.0-only
//! ZX279201 companion 1490nm FTTR laser-lease watchdog and SPI register ioctl
//! allowlist validator (`433` / `743`).
//!
//! Hardware invariants:
//! - Lease timeout is clamped to `500..=30_000 ms`; `0` disarms immediately and
//!   commands immediate 1490nm laser shutoff (`ForceLaserOff`).
//! - Monotonic deadline comparison is wrap-safe across `u64::MAX` in both
//!   microsecond (`_us`) and millisecond (`_ms`) clock domains.
//! - On ZX279201 (`0x201d`), TOP `0x000000..=0x00000a` and legacy `0x004400`
//!   alias 4-byte-aligned SYSCTRL/CRM (`0x000003` aliases `0x000000` and hangs
//!   the chip), so they MUST stay read-only; laser shutoff asserts the real FPP
//!   bit `ZX201_REG_GPON_DTX_TX_CFG` (`0x030400`) BIT(0) (`pondis_soft`).
//! - Writes to `ZX201_REG_GPIO_DIR_OUT` (`0x000038`) are strictly masked to
//!   GPIO6 (`UX3326S RST_N`: `dir` bit 22 forced `0` = output, data bit 6 only).
//! - GPON/URSM/4-TPID registers (`0x030000..=0x030fff`, `0x040000..=0x041fff`,
//!   `0x440000..=0x441fff`, `0x050000..=0x050fff`) require the PON SerDes PLL
//!   to be powered on; accessing them while off wedges the SPI-APB bridge.

use crate::errno::{EBUSY, EINVAL, EIO, ENETDOWN, EPERM, ETIMEDOUT, OK};
use crate::time::time_before_u64;

/// Minimum non-zero laser lease duration (ms).
pub const ZX201_LASER_LEASE_MIN_MS: u32 = 500;
/// Maximum laser lease duration (ms).
pub const ZX201_LASER_LEASE_MAX_MS: u32 = 30_000;

/// Companion mini-OLT SPI ioctl commands (`433`/`743`).
pub const ZX201_IOC_READ: u32 = 0x35;
pub const ZX201_IOC_WRITE: u32 = 0x36;
pub const ZX201_IOC_LASER_LEASE_NR: u32 = 0x37;

/// Key ZX279201 (`0x201d`) register addresses.
pub const ZX201_REG_MINIOLT_STATUS: u32 = 0x000000;
pub const ZX201_REG_OPTICAL_STATE: u32 = 0x00000a;
pub const ZX201_REG_GPIO_DIR_OUT: u32 = 0x000038;
pub const ZX201_REG_GPIO_IN: u32 = 0x00003c;
pub const ZX201_ID_REG: u32 = 0x00004c;
pub const ZX201_ID_VAL: u32 = 0x201d;
pub const ZX201_REG_MINIOLT_TX_DIS: u32 = 0x004400;

pub const ZX201_REG_GPON_START: u32 = 0x030000;
pub const ZX201_REG_GPON_END: u32 = 0x030fff;
pub const ZX201_REG_GPON_DTX_TX_CFG: u32 = 0x030400;
pub const ZX201_GPON_DTX_PONDIS_SOFT: u32 = 1u32 << 0;

pub const ZX201_REG_URSM0_START: u32 = 0x040000;
pub const ZX201_REG_URSM0_END: u32 = 0x041fff;
pub const ZX201_REG_URSM1_START: u32 = 0x440000;
pub const ZX201_REG_URSM1_END: u32 = 0x441fff;
pub const ZX201_REG_BRIDGE_START: u32 = 0x050000;
pub const ZX201_REG_BRIDGE_END: u32 = 0x050fff;

pub const ZX201_REG_PON_SERDES_START: u32 = 0x060000;
pub const ZX201_REG_PON_SERDES_END: u32 = 0x060134;

pub const ZX201_INNERPORT_MAC: u32 = 0x090000;
pub const ZX201_RJ45_MAC: u32 = 0x0a0000;
pub const ZX201_MAC_CNT_START: u32 = 0x81c;
pub const ZX201_MAC_CNT_END: u32 = 0x9a0;

pub const ZX201_INNERPORT_STATUS: u32 = 0x0b0021;
pub const ZX201_INNERPORT_XMAC0_ERR: u32 = 0x0b0035;
pub const ZX201_INNERPORT_XMAC1_ERR: u32 = 0x0b0036;

/// GPIO6 (`UX3326S RST_N`) direction (`BIT(22)`) and data (`BIT(6)`) bits.
pub const ZX201_GPIO_BOB_CHIP_RESET: u8 = 6;
pub const ZX201_GPIO6_DIR_BIT: u32 = 1u32 << (16 + ZX201_GPIO_BOB_CHIP_RESET);
pub const ZX201_GPIO6_DATA_BIT: u32 = 1u32 << ZX201_GPIO_BOB_CHIP_RESET;
pub const ZX201_GPIO6_WRITE_MASK: u32 = ZX201_GPIO6_DIR_BIT | ZX201_GPIO6_DATA_BIT;

/// Laser-lease watchdog actions emitted to the kernel driver.
pub const FERRO_FTTR_LASER_ACT_NOOP: u8 = 0;
pub const FERRO_FTTR_LASER_ACT_ARM_TIMER: u8 = 1;
pub const FERRO_FTTR_LASER_ACT_CANCEL_TIMER: u8 = 2;
pub const FERRO_FTTR_LASER_ACT_FORCE_LASER_OFF: u8 = 3;

/// SPI ioctl operation kinds emitted by [`validate_ioctl`].
pub const FERRO_FTTR_IOCTL_OP_NONE: u8 = 0;
pub const FERRO_FTTR_IOCTL_OP_READ: u8 = 1;
pub const FERRO_FTTR_IOCTL_OP_WRITE_FULL: u8 = 2;
pub const FERRO_FTTR_IOCTL_OP_WRITE_MASKED: u8 = 3;

/// Kernel hardware laser-lease watchdog state (`#[repr(C)]`, 40 B).
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FerroFttrLaserLease {
    pub owner_id: u64,
    pub deadline_ticks: u64,
    pub lease_ms: u32,
    pub forced_off_count: u32,
    pub expiries: u32,
    pub renew_count: u32,
    pub armed: u8,
    pub tick_is_us: u8,
    pub laser_lit: u8,
    pub forced_off_latched: u8,
    pub laser_allowed: u8,
    pub shutdown_failed: u8,
    pub _pad: [u8; 2],
}

/// Output action and snapshot produced by laser-lease state transitions (`#[repr(C)]`, 24 B).
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FerroFttrLaserEvent {
    pub deadline_ticks: u64,
    pub effective_lease_ms: u32,
    pub forced_off_count: u32,
    pub action: u8,
    pub forced_off_latched: u8,
    pub armed: u8,
    pub _pad: [u8; 5],
}

/// Userspace SPI register ioctl validation input (`#[repr(C)]`, 20 B).
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FerroFttrIoctlReq {
    pub cmd: u32,
    pub bus: u8,
    pub mode: u8,
    pub reserved: [u8; 2],
    pub address: [u8; 4],
    pub data: [u8; 4],
    pub has_cap_sys_rawio: u8,
    pub pon_serdes_on: u8,
    pub laser_allowed: u8,
    pub shutdown_failed: u8,
}

/// Sanitized register read/write plan produced by [`validate_ioctl`] (`#[repr(C)]`, 16 B).
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FerroFttrIoctlPlan {
    pub reg: u32,
    pub write_mask: u32,
    pub sanitized_val: u32,
    pub op_kind: u8,
    pub needs_pon_serdes: u8,
    pub laser_claim: u8,
    pub laser_release: u8,
}

/// Clamps a requested laser lease timeout: `0` stays `0` (disarm + immediate
/// laser-off); any non-zero value is clamped to `500..=30_000 ms`.
#[inline]
pub const fn clamp_lease_ms(req_ms: u32) -> u32 {
    if req_ms == 0 {
        0
    } else if req_ms < ZX201_LASER_LEASE_MIN_MS {
        ZX201_LASER_LEASE_MIN_MS
    } else if req_ms > ZX201_LASER_LEASE_MAX_MS {
        ZX201_LASER_LEASE_MAX_MS
    } else {
        req_ms
    }
}

/// Returns `true` if accessing `reg` requires the ZX279201 2.5G GPON SerDes
/// PLL (`0x060054`) to be enabled (`433`/`743`).
#[inline]
pub const fn reg_needs_pon_serdes(reg: u32) -> bool {
    (reg >= ZX201_REG_GPON_START && reg <= ZX201_REG_GPON_END)
        || (reg >= ZX201_REG_URSM0_START && reg <= ZX201_REG_URSM0_END)
        || (reg >= ZX201_REG_URSM1_START && reg <= ZX201_REG_URSM1_END)
        || (reg >= ZX201_REG_BRIDGE_START && reg <= ZX201_REG_BRIDGE_END)
}

/// Strict ZX279201 (`0x201d`) register allowlist matching patch `743`.
#[inline]
pub const fn reg_allowed(reg: u32, write: bool) -> bool {
    // GPON OLT MAC, URSM rsm_des_0/1, 4-TPID bridge, XMAC0 err, masked GPIO6.
    if reg_needs_pon_serdes(reg)
        || reg == ZX201_INNERPORT_XMAC0_ERR
        || reg == ZX201_REG_GPIO_DIR_OUT
    {
        return true;
    }

    if write {
        return false;
    }

    // Read-only allowlist: TOP status/IRQ/LED/optical (0x000000..=0x00000a),
    // GPIO_IN, chip ID, legacy TX_DIS status, PON SerDes status, innerport
    // link/err, and XMAC0/XMAC3 MAC + counter registers.
    reg <= ZX201_REG_OPTICAL_STATE
        || reg == ZX201_REG_GPIO_IN
        || reg == ZX201_ID_REG
        || reg == ZX201_REG_MINIOLT_TX_DIS
        || (reg >= ZX201_REG_PON_SERDES_START && reg <= ZX201_REG_PON_SERDES_END)
        || reg == ZX201_INNERPORT_STATUS
        || reg == ZX201_INNERPORT_XMAC1_ERR
        || reg == ZX201_INNERPORT_MAC
        || reg == ZX201_INNERPORT_MAC + 1
        || reg == ZX201_INNERPORT_MAC + 9
        || (reg >= ZX201_INNERPORT_MAC + ZX201_MAC_CNT_START
            && reg <= ZX201_INNERPORT_MAC + ZX201_MAC_CNT_END)
        || (reg >= ZX201_RJ45_MAC + ZX201_MAC_CNT_START
            && reg <= ZX201_RJ45_MAC + ZX201_MAC_CNT_END)
}

/// Checks whether a register access is permitted given `write` and
/// `pon_serdes_on`. Returns `0` (`OK`), `-EPERM` if disallowed by the
/// allowlist, or `-ENETDOWN` if PON SerDes is off for a PON-clocked block.
#[inline]
pub const fn check_reg_access(reg: u32, write: bool, pon_serdes_on: bool) -> i32 {
    if !reg_allowed(reg, write) {
        return EPERM;
    }
    if reg_needs_pon_serdes(reg) && !pon_serdes_on {
        return ENETDOWN;
    }
    OK
}

/// Validates a userspace SPI ioctl request (`ZX201_IOC_READ` / `ZX201_IOC_WRITE`)
/// and produces the sanitized register transaction plan (`743`).
pub fn validate_ioctl(req: &FerroFttrIoctlReq, out: &mut FerroFttrIoctlPlan) -> i32 {
    *out = FerroFttrIoctlPlan {
        reg: 0,
        write_mask: 0,
        sanitized_val: 0,
        op_kind: FERRO_FTTR_IOCTL_OP_NONE,
        needs_pon_serdes: 0,
        laser_claim: 0,
        laser_release: 0,
    };

    if req.has_cap_sys_rawio == 0 {
        return EPERM;
    }

    let write = match req.cmd {
        ZX201_IOC_READ => false,
        ZX201_IOC_WRITE => true,
        _ => return EINVAL,
    };

    // Match 433/743 framing check: bus=0, mode=0, reserved=0, and low 7 bits
    // of big-endian address encode the SPI write flag (BIT(6) for write, 0 for read).
    let expected_low7 = if write { 1u8 << 6 } else { 0u8 };
    if req.bus != 0
        || req.mode != 0
        || req.reserved[0] != 0
        || req.reserved[1] != 0
        || (req.address[3] & 0x7f) != expected_low7
    {
        return EINVAL;
    }

    let raw_addr = u32::from_be_bytes(req.address);
    let reg = raw_addr >> 7;
    let needs_pon = reg_needs_pon_serdes(reg);

    let rc = check_reg_access(reg, write, req.pon_serdes_on != 0);
    if rc != OK {
        return rc;
    }

    out.reg = reg;
    out.needs_pon_serdes = if needs_pon { 1 } else { 0 };

    if !write {
        out.op_kind = FERRO_FTTR_IOCTL_OP_READ;
        return OK;
    }

    let mut wval = u32::from_be_bytes(req.data);

    if reg == ZX201_REG_GPIO_DIR_OUT {
        // Strict GPIO6-only masked update: force dir bit 22 = 0 (output) and
        // pass only data bit 6 (UX3326S RST_N), leaving all other GPIOs intact.
        out.op_kind = FERRO_FTTR_IOCTL_OP_WRITE_MASKED;
        out.write_mask = ZX201_GPIO6_WRITE_MASK;
        out.sanitized_val = wval & ZX201_GPIO6_DATA_BIT;
        return OK;
    }

    // Interlock enforcement on GPON DTX_TX_CFG (`0x030400`): unless `fttr_ctrl`
    // permits emission and prior laser shutoff succeeded, force `pondis_soft=1`.
    if reg == ZX201_REG_GPON_DTX_TX_CFG {
        if req.laser_allowed == 0 || req.shutdown_failed != 0 {
            wval |= ZX201_GPON_DTX_PONDIS_SOFT;
        }
        if (wval & ZX201_GPON_DTX_PONDIS_SOFT) != 0 {
            out.laser_release = 1;
        } else {
            out.laser_claim = 1;
        }
    }

    out.op_kind = FERRO_FTTR_IOCTL_OP_WRITE_FULL;
    out.write_mask = u32::MAX;
    out.sanitized_val = wval;
    OK
}

impl FerroFttrLaserLease {
    /// Initializes watchdog state in-place to cold-boot-safe dark defaults.
    pub fn init_in_place(&mut self) {
        self.owner_id = 0;
        self.deadline_ticks = 0;
        self.lease_ms = 0;
        self.forced_off_count = 0;
        self.expiries = 0;
        self.renew_count = 0;
        self.armed = 0;
        self.tick_is_us = 0;
        self.laser_lit = 0;
        self.forced_off_latched = 0;
        self.laser_allowed = 0;
        self.shutdown_failed = 0;
        self._pad = [0; 2];
    }

    /// Arms, renews, or disarms the laser lease in either ms (`is_us = false`)
    /// or µs (`is_us = true`) wrap-safe monotonic time.
    ///
    /// - `req_ms == 0` disarms and commands immediate `ForceLaserOff`.
    /// - Non-zero `req_ms` is clamped to `500..=30_000 ms`.
    pub fn arm(
        &mut self,
        owner_id: u64,
        req_ms: u32,
        now_ticks: u64,
        is_us: bool,
        out: &mut FerroFttrLaserEvent,
    ) -> i32 {
        *out = FerroFttrLaserEvent {
            deadline_ticks: 0,
            effective_lease_ms: 0,
            forced_off_count: self.forced_off_count,
            action: FERRO_FTTR_LASER_ACT_NOOP,
            forced_off_latched: self.forced_off_latched,
            armed: self.armed,
            _pad: [0; 5],
        };

        if owner_id == 0 {
            return EINVAL;
        }
        if self.owner_id != 0 && self.owner_id != owner_id {
            return EBUSY;
        }

        let clamped_ms = clamp_lease_ms(req_ms);
        if clamped_ms == 0 {
            // Explicit 0 ms lease: disarm and command immediate laser-off.
            self.owner_id = 0;
            self.deadline_ticks = 0;
            self.lease_ms = 0;
            self.armed = 0;
            self.laser_lit = 0;
            self.laser_allowed = 0;
            self.forced_off_latched = 0;
            out.action = FERRO_FTTR_LASER_ACT_FORCE_LASER_OFF;
            out.effective_lease_ms = 0;
            out.armed = 0;
            out.forced_off_latched = 0;
            out.forced_off_count = self.forced_off_count;
            return OK;
        }

        if self.shutdown_failed != 0 {
            out.action = FERRO_FTTR_LASER_ACT_FORCE_LASER_OFF;
            return EIO;
        }
        if self.forced_off_latched != 0 {
            return ETIMEDOUT;
        }

        // Prevent accidental mixing of ms/us clock units on an already-armed lease.
        let want_us = if is_us { 1u8 } else { 0u8 };
        if self.armed != 0 && self.tick_is_us != want_us {
            return EINVAL;
        }

        let delta_ticks = if is_us {
            (clamped_ms as u64).wrapping_mul(1_000)
        } else {
            clamped_ms as u64
        };
        let deadline = now_ticks.wrapping_add(delta_ticks);

        self.owner_id = owner_id;
        self.lease_ms = clamped_ms;
        self.deadline_ticks = deadline;
        self.armed = 1;
        self.tick_is_us = want_us;
        self.renew_count = self.renew_count.saturating_add(1);

        out.deadline_ticks = deadline;
        out.effective_lease_ms = clamped_ms;
        out.forced_off_count = self.forced_off_count;
        out.action = FERRO_FTTR_LASER_ACT_ARM_TIMER;
        out.forced_off_latched = self.forced_off_latched;
        out.armed = 1;
        OK
    }

    /// Checks monotonic deadline expiration (wrap-safe across `u64::MAX`).
    /// When expired, disarms the lease, increments `forced_off_count` and
    /// `expiries`, latches `forced_off_latched` if the laser was lit, and emits
    /// `FERRO_FTTR_LASER_ACT_FORCE_LASER_OFF`.
    pub fn poll(
        &mut self,
        now_ticks: u64,
        is_us: bool,
        hw_laser_lit: bool,
        out: &mut FerroFttrLaserEvent,
    ) -> i32 {
        *out = FerroFttrLaserEvent {
            deadline_ticks: self.deadline_ticks,
            effective_lease_ms: self.lease_ms,
            forced_off_count: self.forced_off_count,
            action: FERRO_FTTR_LASER_ACT_NOOP,
            forced_off_latched: self.forced_off_latched,
            armed: self.armed,
            _pad: [0; 5],
        };

        if self.armed == 0 || self.lease_ms == 0 {
            return OK;
        }
        let want_us = if is_us { 1u8 } else { 0u8 };
        if self.tick_is_us != want_us {
            return EINVAL;
        }

        // Renewed before expiry: not yet due.
        if time_before_u64(now_ticks, self.deadline_ticks) {
            return OK;
        }

        // Expired: force laser off and disarm.
        let was_lit = hw_laser_lit || self.laser_lit != 0;
        self.owner_id = 0;
        self.deadline_ticks = 0;
        self.lease_ms = 0;
        self.armed = 0;
        self.laser_lit = 0;
        self.laser_allowed = 0;
        self.expiries = self.expiries.saturating_add(1);
        self.forced_off_count = self.forced_off_count.saturating_add(1);
        if was_lit {
            self.forced_off_latched = 1;
        }

        out.deadline_ticks = 0;
        out.effective_lease_ms = 0;
        out.forced_off_count = self.forced_off_count;
        out.action = FERRO_FTTR_LASER_ACT_FORCE_LASER_OFF;
        out.forced_off_latched = self.forced_off_latched;
        out.armed = 0;
        OK
    }

    /// Handles laser owner fd close/release (`433`/`743` `zx201_miniolt_release`).
    /// Forces the laser off immediately if `owner_id` owns it.
    pub fn on_owner_release(
        &mut self,
        owner_id: u64,
        hw_laser_lit: bool,
        out: &mut FerroFttrLaserEvent,
    ) -> i32 {
        *out = FerroFttrLaserEvent {
            deadline_ticks: self.deadline_ticks,
            effective_lease_ms: self.lease_ms,
            forced_off_count: self.forced_off_count,
            action: FERRO_FTTR_LASER_ACT_NOOP,
            forced_off_latched: self.forced_off_latched,
            armed: self.armed,
            _pad: [0; 5],
        };

        if owner_id == 0 {
            return EINVAL;
        }
        if self.owner_id == 0 || self.owner_id != owner_id {
            return OK;
        }

        let had_lease = self.lease_ms != 0;
        let was_lit = hw_laser_lit || self.laser_lit != 0;
        self.owner_id = 0;
        self.deadline_ticks = 0;
        self.lease_ms = 0;
        self.armed = 0;
        self.laser_lit = 0;
        self.laser_allowed = 0;
        if was_lit && had_lease {
            self.forced_off_latched = 1;
        }
        self.forced_off_count = self.forced_off_count.saturating_add(1);

        out.deadline_ticks = 0;
        out.effective_lease_ms = 0;
        out.forced_off_count = self.forced_off_count;
        out.action = FERRO_FTTR_LASER_ACT_FORCE_LASER_OFF;
        out.forced_off_latched = self.forced_off_latched;
        out.armed = 0;
        OK
    }
}
