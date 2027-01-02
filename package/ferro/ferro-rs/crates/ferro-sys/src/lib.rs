// SPDX-License-Identifier: GPL-2.0-only
//! Shared zero-dependency Linux/musl FFI, UAPI structs, SeqLock SHM,
//! fast JSON encoder, native UCI parser, and sysfs/procfs helpers for ZTE ZX279133.

pub mod json;
pub mod libc_ffi;
#[cfg(feature = "platform-zte")]
pub mod pon;
pub mod sysfs;
#[cfg(feature = "platform-zte")]
pub mod uapi_npu;
#[cfg(feature = "platform-zte")]
pub mod uapi_pon;
#[cfg(feature = "platform-zte")]
pub mod uapi_sec;
#[cfg(feature = "platform-zte")]
pub mod uapi_shm;
pub mod uci;
