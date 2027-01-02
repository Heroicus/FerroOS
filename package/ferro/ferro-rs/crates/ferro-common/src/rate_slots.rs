// SPDX-License-Identifier: GPL-2.0-only
//! Pure Rust 32-slot hardware MAC rate-limit slot state machine (P0-06).
//!
//! Hardware- and UCI-parser-agnostic: callers feed platform-neutral
//! [`HostLimitRule`] and [`HwClientReadback`] slices so core control-plane
//! crates (`ferro-apid`) have zero dependency on chip-specific UAPI structs.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use crate::json::JsonValue;
use crate::net::format_mac_colon;

/// Hardware capacity ceiling for NPU per-MAC rate-limit meters.
pub const MAX_HW_RATE_SLOTS: usize = 32;

/// Explicit rate conversion: UI/UCI `kbit/s` -> canonical API `bit/s` (`* 1000`).
pub fn kbps_to_bit_s(kbps: u32) -> u64 {
    (kbps as u64).saturating_mul(1000)
}

/// Explicit rate conversion: canonical API `bit/s` -> NPU UAPI `bytes/s` (`/ 8`).
pub fn bit_s_to_npu_bytes_per_sec(bit_s: u64) -> u64 {
    bit_s / 8
}

/// Explicit rate conversion: UI/UCI `kbit/s` -> NPU UAPI `bytes/s` (`* 125`).
///
/// Note: kernel UAPI struct fields `upload_bps` / `download_bps` carry bytes/sec
/// (`1 kbit/s = 1000 bit/s = 125 bytes/s`).
pub fn kbps_to_npu_bytes_per_sec(kbps: u32) -> u64 {
    (kbps as u64).saturating_mul(125)
}

/// Explicit rate conversion: NPU UAPI `bytes/s` -> UI/UCI `kbit/s` (`* 8 / 1000`).
pub fn npu_bytes_per_sec_to_kbps(bytes_per_sec: u64) -> u64 {
    bytes_per_sec.saturating_mul(8) / 1000
}

/// Platform-neutral persisted host rate-limit rule (e.g. from UCI `host_limit`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HostLimitRule {
    pub mac: [u8; 6],
    pub up_kbps: u32,
    pub down_kbps: u32,
}

/// Platform-neutral live hardware client rate-limit readback entry.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HwClientReadback {
    pub mac: [u8; 6],
    pub slot: u8,
    pub programmed: bool,
    pub error: i32,
    pub burst_bytes: u32,
    pub upload_bps: u64,
    pub download_bps: u64,
}

/// Five-state lifecycle for a hardware MAC rate-limit slot (GPT Review §2.2.1).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HwSlotState {
    /// Rule saved, client MAC is currently offline (slot stays reserved, never auto-freed).
    ConfiguredOffline,
    /// Slot allocated in NPU table, waiting for hardware host entry (`programmed=false`).
    AllocatedPendingHw,
    /// Hardware MAC meter programmed (`programmed=true, error=0`).
    HwProgrammed,
    /// Hardware programmed AND active metered traffic evidence observed.
    HwEnforcedObserved,
    /// Kernel reported a hardware programming error.
    HwError { errno: i32 },
}

impl HwSlotState {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::ConfiguredOffline => "configured_offline",
            Self::AllocatedPendingHw => "allocated_pending_hw",
            Self::HwProgrammed => "hw_programmed",
            Self::HwEnforcedObserved => "hw_enforced_observed",
            Self::HwError { .. } => "hw_error",
        }
    }
}

/// Single managed hardware rate-limit slot entry.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HwRateSlotEntry {
    pub mac: [u8; 6],
    pub slot: Option<u8>,
    pub up_kbps: u32,
    pub down_kbps: u32,
    pub burst_bytes: u32,
    pub online: bool,
    pub programmed: bool,
    pub error: i32,
    pub observed_metered: bool,
}

impl HwRateSlotEntry {
    pub fn state(&self) -> HwSlotState {
        if self.error != 0 {
            HwSlotState::HwError { errno: self.error }
        } else if self.programmed && self.observed_metered {
            HwSlotState::HwEnforcedObserved
        } else if self.programmed {
            HwSlotState::HwProgrammed
        } else if !self.online {
            HwSlotState::ConfiguredOffline
        } else {
            HwSlotState::AllocatedPendingHw
        }
    }
}

/// Separated online / offline / hardware-programmed capacity counters.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HwSlotCounts {
    pub used: usize,
    pub max: usize,
    pub online: usize,
    pub offline: usize,
    pub programmed: usize,
    pub pending_hw: usize,
    pub failed_hw: usize,
}

impl HwSlotCounts {
    pub fn remaining(&self) -> usize {
        self.max.saturating_sub(self.used)
    }

    pub fn to_json(&self) -> String {
        JsonValue::Object(vec![
            ("used".into(), JsonValue::Uint(self.used as u64)),
            ("max".into(), JsonValue::Uint(self.max as u64)),
            ("remaining".into(), JsonValue::Uint(self.remaining() as u64)),
            ("online".into(), JsonValue::Uint(self.online as u64)),
            ("offline".into(), JsonValue::Uint(self.offline as u64)),
            ("programmed".into(), JsonValue::Uint(self.programmed as u64)),
            ("pending_hw".into(), JsonValue::Uint(self.pending_hw as u64)),
            ("failed_hw".into(), JsonValue::Uint(self.failed_hw as u64)),
        ])
        .to_json_string()
    }
}

/// Outcome of a successful slot allocation or in-place update.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SlotMutationOutcome {
    AllocatedNew { used: usize, max: usize },
    UpdatedExisting { used: usize, max: usize },
}

/// Structured error returned when hardware rate-limit slot allocation fails.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SlotAllocationError {
    /// All 32 hardware MAC rate-limit slots are occupied.
    /// Default policy: REJECT 33rd rule; never auto-evict, never silently fall back
    /// to software shaping, and never auto-release offline client slots.
    HardwareSlotsExhausted {
        used: usize,
        max: usize,
        online: usize,
        offline: usize,
        programmed: usize,
    },
    /// Unicast MAC address validation failed (zero, broadcast, or multicast).
    InvalidMac(String),
    /// Both upload and download rates were zero (use explicit `release` instead).
    ZeroRateLimit,
    /// Underlying kernel ioctl returned a non-ENOSPC error.
    KernelError { errno: i32, message: String },
}

impl SlotAllocationError {
    pub fn error_code(&self) -> &'static str {
        match self {
            Self::HardwareSlotsExhausted { .. } => "HARDWARE_SLOTS_EXHAUSTED",
            Self::InvalidMac(_) => "INVALID_MAC",
            Self::ZeroRateLimit => "ZERO_RATE_LIMIT",
            Self::KernelError { .. } => "KERNEL_ERROR",
        }
    }

    pub fn to_json(&self) -> String {
        let mut pairs = vec![
            ("ok".into(), JsonValue::Bool(false)),
            ("error_code".into(), JsonValue::Str(self.error_code().into())),
            ("message".into(), JsonValue::Str(self.to_string())),
        ];
        match self {
            Self::HardwareSlotsExhausted {
                used,
                max,
                online,
                offline,
                programmed,
            } => {
                pairs.push(("used".into(), JsonValue::Uint(*used as u64)));
                pairs.push(("max".into(), JsonValue::Uint(*max as u64)));
                pairs.push(("online".into(), JsonValue::Uint(*online as u64)));
                pairs.push(("offline".into(), JsonValue::Uint(*offline as u64)));
                pairs.push(("programmed".into(), JsonValue::Uint(*programmed as u64)));
                pairs.push(("auto_evict".into(), JsonValue::Bool(false)));
                pairs.push(("silent_sw_fallback".into(), JsonValue::Bool(false)));
                pairs.push(("auto_release_offline".into(), JsonValue::Bool(false)));
                pairs.push((
                    "available_actions".into(),
                    JsonValue::Array(vec![
                        JsonValue::Str("manage_existing_rules".into()),
                        JsonValue::Str("cancel".into()),
                    ]),
                ));
            }
            Self::InvalidMac(raw) => {
                pairs.push(("mac".into(), JsonValue::Str(raw.clone())));
            }
            Self::ZeroRateLimit => {}
            Self::KernelError { errno, message } => {
                pairs.push(("errno".into(), JsonValue::Int(*errno as i64)));
                pairs.push(("kernel_message".into(), JsonValue::Str(message.clone())));
            }
        }
        JsonValue::Object(pairs).to_json_string()
    }
}

impl fmt::Display for SlotAllocationError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::HardwareSlotsExhausted {
                used,
                max,
                online,
                offline,
                programmed,
            } => write!(
                f,
                "hardware rate-limit slots exhausted ({used}/{max}; online={online}, offline={offline}, programmed={programmed}): \
                 refusing 33rd rule without auto-eviction, silent software fallback, or offline slot release"
            ),
            Self::InvalidMac(m) => write!(f, "invalid unicast MAC address '{m}'"),
            Self::ZeroRateLimit => {
                write!(f, "cannot allocate hardware rate-limit slot with 0/0 kbps")
            }
            Self::KernelError { errno, message } => {
                write!(f, "kernel hardware rate-limit error (errno={errno}): {message}")
            }
        }
    }
}

impl std::error::Error for SlotAllocationError {}

/// Strict 32-slot hardware rate-limit slot manager.
#[derive(Clone, Debug, Default)]
pub struct HwRateSlotManager {
    entries: BTreeMap<[u8; 6], HwRateSlotEntry>,
}

impl HwRateSlotManager {
    pub fn new() -> Self {
        Self {
            entries: BTreeMap::new(),
        }
    }

    /// Reconstruct current slot occupancy from platform-neutral persisted host-limit
    /// rules, live hardware client readbacks, and currently online MACs.
    pub fn from_rules_and_hw(
        rules: &[HostLimitRule],
        hw_clients: &[HwClientReadback],
        online_macs: &[[u8; 6]],
    ) -> Self {
        let online_set: BTreeSet<[u8; 6]> = online_macs.iter().copied().collect();
        let mut mgr = Self::new();

        // 1. Persisted rules (covers offline devices whose slots stay reserved)
        for r in rules {
            if r.mac == [0u8; 6] || (r.mac[0] & 0x01) != 0 {
                continue;
            }
            if r.up_kbps == 0 && r.down_kbps == 0 {
                continue;
            }
            mgr.entries.insert(
                r.mac,
                HwRateSlotEntry {
                    mac: r.mac,
                    slot: None,
                    up_kbps: r.up_kbps,
                    down_kbps: r.down_kbps,
                    burst_bytes: 0,
                    online: online_set.contains(&r.mac),
                    programmed: false,
                    error: 0,
                    observed_metered: false,
                },
            );
        }

        // 2. Merge live hardware client-limit table (`programmed`, `slot`, `error`)
        for ce in hw_clients.iter().take(MAX_HW_RATE_SLOTS) {
            if ce.mac == [0u8; 6] || (ce.mac[0] & 0x01) != 0 {
                continue;
            }
            if ce.upload_bps == 0 && ce.download_bps == 0 {
                continue;
            }
            let up_kbps = npu_bytes_per_sec_to_kbps(ce.upload_bps).min(u32::MAX as u64) as u32;
            let down_kbps =
                npu_bytes_per_sec_to_kbps(ce.download_bps).min(u32::MAX as u64) as u32;
            let is_online = online_set.contains(&ce.mac);
            let programmed = ce.programmed && ce.error == 0;
            mgr.entries
                .entry(ce.mac)
                .and_modify(|e| {
                    e.slot = Some(ce.slot);
                    e.burst_bytes = ce.burst_bytes;
                    e.programmed = programmed;
                    e.error = ce.error;
                    e.online = is_online;
                    if e.up_kbps == 0 && e.down_kbps == 0 {
                        e.up_kbps = up_kbps;
                        e.down_kbps = down_kbps;
                    }
                })
                .or_insert(HwRateSlotEntry {
                    mac: ce.mac,
                    slot: Some(ce.slot),
                    up_kbps,
                    down_kbps,
                    burst_bytes: ce.burst_bytes,
                    online: is_online,
                    programmed,
                    error: ce.error,
                    observed_metered: false,
                });
        }

        mgr
    }

    /// Compute separated `used`, `online`, `offline`, `programmed`, `pending_hw`, `failed_hw` counts.
    pub fn counts(&self) -> HwSlotCounts {
        let used = self.entries.len();
        let mut online = 0usize;
        let mut offline = 0usize;
        let mut programmed = 0usize;
        let mut pending_hw = 0usize;
        let mut failed_hw = 0usize;

        for e in self.entries.values() {
            if e.online {
                online += 1;
            } else {
                offline += 1;
            }
            if e.error != 0 {
                failed_hw += 1;
            } else if e.programmed {
                programmed += 1;
            } else {
                pending_hw += 1;
            }
        }

        HwSlotCounts {
            used,
            max: MAX_HW_RATE_SLOTS,
            online,
            offline,
            programmed,
            pending_hw,
            failed_hw,
        }
    }

    pub fn contains(&self, mac: &[u8; 6]) -> bool {
        self.entries.contains_key(mac)
    }

    pub fn get(&self, mac: &[u8; 6]) -> Option<&HwRateSlotEntry> {
        self.entries.get(mac)
    }

    pub fn entries(&self) -> Vec<&HwRateSlotEntry> {
        self.entries.values().collect()
    }

    /// Allocate a new hardware rate-limit slot or update an existing slot in-place.
    pub fn allocate_or_update(
        &mut self,
        mac: [u8; 6],
        up_kbps: u32,
        down_kbps: u32,
        burst_bytes: u32,
        is_online: bool,
    ) -> Result<SlotMutationOutcome, SlotAllocationError> {
        if mac == [0u8; 6] || (mac[0] & 0x01) != 0 {
            return Err(SlotAllocationError::InvalidMac(format_mac_colon(&mac)));
        }
        if up_kbps == 0 && down_kbps == 0 {
            return Err(SlotAllocationError::ZeroRateLimit);
        }

        if let Some(existing) = self.entries.get_mut(&mac) {
            existing.up_kbps = up_kbps;
            existing.down_kbps = down_kbps;
            existing.burst_bytes = burst_bytes;
            existing.online = is_online;
            return Ok(SlotMutationOutcome::UpdatedExisting {
                used: self.entries.len(),
                max: MAX_HW_RATE_SLOTS,
            });
        }

        if self.entries.len() >= MAX_HW_RATE_SLOTS {
            let c = self.counts();
            return Err(SlotAllocationError::HardwareSlotsExhausted {
                used: c.used,
                max: MAX_HW_RATE_SLOTS,
                online: c.online,
                offline: c.offline,
                programmed: c.programmed,
            });
        }

        self.entries.insert(
            mac,
            HwRateSlotEntry {
                mac,
                slot: None,
                up_kbps,
                down_kbps,
                burst_bytes,
                online: is_online,
                programmed: false,
                error: 0,
                observed_metered: false,
            },
        );

        Ok(SlotMutationOutcome::AllocatedNew {
            used: self.entries.len(),
            max: MAX_HW_RATE_SLOTS,
        })
    }

    /// Update hardware programming readback status for an existing slot.
    pub fn mark_hw_readback(
        &mut self,
        mac: &[u8; 6],
        slot: u8,
        programmed: bool,
        error: i32,
        observed_metered: bool,
    ) -> bool {
        if let Some(entry) = self.entries.get_mut(mac) {
            entry.slot = Some(slot);
            entry.programmed = programmed && error == 0;
            entry.error = error;
            entry.observed_metered = observed_metered && entry.programmed;
            true
        } else {
            false
        }
    }

    /// Explicit operator-initiated release of a slot. Offline slots are ONLY freed here.
    pub fn release(&mut self, mac: &[u8; 6]) -> bool {
        self.entries.remove(mac).is_some()
    }

    /// Serialize full capacity counts and per-slot states as compact JSON.
    pub fn to_json(&self) -> String {
        let c = self.counts();
        let slots: Vec<JsonValue> = self
            .entries
            .values()
            .map(|e| {
                JsonValue::Object(vec![
                    ("mac".into(), JsonValue::Str(format_mac_colon(&e.mac))),
                    (
                        "slot".into(),
                        match e.slot {
                            Some(s) => JsonValue::Uint(s as u64),
                            None => JsonValue::Null,
                        },
                    ),
                    ("up_kbps".into(), JsonValue::Uint(e.up_kbps as u64)),
                    ("down_kbps".into(), JsonValue::Uint(e.down_kbps as u64)),
                    (
                        "upload_bit_s".into(),
                        JsonValue::Uint(kbps_to_bit_s(e.up_kbps)),
                    ),
                    (
                        "download_bit_s".into(),
                        JsonValue::Uint(kbps_to_bit_s(e.down_kbps)),
                    ),
                    (
                        "upload_bytes_per_sec".into(),
                        JsonValue::Uint(kbps_to_npu_bytes_per_sec(e.up_kbps)),
                    ),
                    (
                        "download_bytes_per_sec".into(),
                        JsonValue::Uint(kbps_to_npu_bytes_per_sec(e.down_kbps)),
                    ),
                    ("burst_bytes".into(), JsonValue::Uint(e.burst_bytes as u64)),
                    ("online".into(), JsonValue::Bool(e.online)),
                    ("programmed".into(), JsonValue::Bool(e.programmed)),
                    ("error".into(), JsonValue::Int(e.error as i64)),
                    ("state".into(), JsonValue::Str(e.state().as_str().into())),
                ])
            })
            .collect();

        JsonValue::Object(vec![
            ("used".into(), JsonValue::Uint(c.used as u64)),
            ("max".into(), JsonValue::Uint(c.max as u64)),
            ("remaining".into(), JsonValue::Uint(c.remaining() as u64)),
            ("online".into(), JsonValue::Uint(c.online as u64)),
            ("offline".into(), JsonValue::Uint(c.offline as u64)),
            ("programmed".into(), JsonValue::Uint(c.programmed as u64)),
            ("pending_hw".into(), JsonValue::Uint(c.pending_hw as u64)),
            ("failed_hw".into(), JsonValue::Uint(c.failed_hw as u64)),
            (
                "overflow_policy".into(),
                JsonValue::Str("reject_default".into()),
            ),
            ("slots".into(), JsonValue::Array(slots)),
        ])
        .to_json_string()
    }
}
