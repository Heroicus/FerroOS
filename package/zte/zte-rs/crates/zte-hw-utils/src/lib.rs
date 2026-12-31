// SPDX-License-Identifier: GPL-2.0-only
//! Pure-Rust hardware utilities for ZTE ZX279133/ZX279132:
//! - `zte-fwslot`: SR1010 dual-slot & single-slot NAND firmware flasher/selector
//! - `zte-wlan-caldata`: Read-only MT7993/MT7916/MT7915/QCN9274 raw/JFFS2 factory EEPROM extractor
//! - `zx-sec-ctl`: BTTL SEC zero-copy WC arena, `/dev/crypto`, kTLS, and Patch 268/785 control plane

pub mod caldata;
pub mod fwslot;
pub mod sec_ctl;

pub use caldata::main_zte_wlan_caldata;
pub use fwslot::main_zte_fwslot;
pub use sec_ctl::{
    main_zx_sec_ctl, parse_sec_udp_status, read_sec_udp_status, read_sec_udp_status_from,
    SecUdpSlot, SecUdpStatus,
};
