// SPDX-License-Identifier: GPL-2.0-only
//! Pure-Rust Wi-Fi roaming, MLD link guard & steering decision engine.
//!
//! Exported publicly as `ferro_roam::core` so both `ferro-roam` (`usteerd`) and `ferro-mesh`
//! (`zmeshd`) share a single audited, zero-float, zero-I/O decision core:
//! - MLD link freshness & usability guard (`link_usable`, shared-AP safety invariant)
//! - Zero-probe-IPC `notify_response` / `bss_transition_query_answer` policy
//! - Bidirectional FTTR roaming (2.4G deadband, 2.4G->5G upgrade, 5G->2.4G downgrade, cross-AP)
//! - 802.11k beacon measurement (`Active -> Passive -> Table`, peer op_class/channel grouping,
//!   1500 ms wait, exponential backoff to 300 s, standalone weak-link scan suppression, Apple RCPI)
//! - Gentle -> Imminent 802.11v BTM escalation + exponential reject backoff + anti-bounce ring
//! - 3-factor FDB + `nl80211` inactivity stale-STA eviction + 12 `roam_stats` counters + 32-entry log
//! - Zero-float Q4 fixed-point EWMA (`Q4Ewma`), per-500ms token bucket (`SteerTokenBucket`),
//!   and client pinning (`ClientPinTable`) for shared `ferro-mesh` use.

use std::collections::BTreeMap;

use ferro_common::json::JsonValue;

use crate::config::UsteerConfig;

/// Binary & ubus marker preserved for release verification (`verify-dual-images.py`).
pub const LINK_USABLE_KEY: &str = "link_usable";

/// Sentinel RSSI matching upstream `usteer` `NO_SIGNAL` (`0xff`).
pub const NO_SIGNAL: i32 = 0xff;

/// Invalid RSSI sentinel matching `zmeshd_roam` (`ZMESH_RSSI_INVALID`).
pub const RSSI_INVALID: i8 = -127;

/// Ring buffer capacities matching `101-fttr-intelligent-roaming.patch`.
pub const USTEER_BOUNCE_HIST_MAX: usize = 8;
pub const USTEER_ROAM_LOG_MAX: usize = 32;

/// Bounded MLD 2.4G -> 5G soft-BTM retry cap and maximum exponential backoff per association.
pub const MLD_BAND_STEER_MAX_ATTEMPTS: u8 = 3;
pub const MLD_BAND_STEER_MAX_BACKOFF_MS: u64 = 300_000;

/// Shared `ferro-mesh` token-bucket and client-pin limits.
pub const STEER_BUCKET_WINDOW_MS: u64 = 500;
pub const STEER_BUCKET_MAX_GLOBAL: u8 = 2;
pub const STEER_BUCKET_MAX_PER_SLOT: u8 = 1;
pub const STEER_BUCKET_SLOTS: usize = 17; // slot 0 = controller, 1..=16 = mesh nodes
pub const MAX_CLIENT_PINS: usize = 64;

// ============================================================================
// Shared Primitives (preserved Wave 1 skeleton + shared `ferro-mesh` core)
// ============================================================================

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BandKind {
    Band2g,
    Band5g,
    Band6g,
}

impl BandKind {
    pub fn from_freq_mhz(freq: u32) -> Self {
        if freq >= 5925 {
            Self::Band6g
        } else if freq >= 4000 {
            Self::Band5g
        } else {
            Self::Band2g
        }
    }

    pub fn is_5g_or_6g(self) -> bool {
        matches!(self, Self::Band5g | Self::Band6g)
    }

    pub fn as_u8(self) -> u8 {
        match self {
            Self::Band2g => 0,
            Self::Band5g => 1,
            Self::Band6g => 2,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RoamPolicy {
    pub roam_scan_snr: i32,
    pub roam_trigger_snr: i32,
    pub min_snr_diff: i32,
    pub steer_cooldown_ms: u64,
    pub mld_preserve_primary_5g: bool,
}

impl Default for RoamPolicy {
    fn default() -> Self {
        Self {
            roam_scan_snr: 20,
            roam_trigger_snr: 15,
            min_snr_diff: 8,
            steer_cooldown_ms: 15_000,
            mld_preserve_primary_5g: true,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ClientObservation {
    pub mac: [u8; 6],
    pub mld_addr: Option<[u8; 6]>,
    pub rssi_dbm: i32,
    pub inactive_ms: u32,
    pub connected_sec: u32,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NodeCandidate {
    pub bssid: [u8; 6],
    pub channel: u16,
    pub op_class: u8,
    pub band: BandKind,
    pub load_pct: u8,
    pub est_rssi_dbm: i32,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SteerDecision {
    Hold,
    SoftBtm { target_bssid: [u8; 6] },
    HardBtm { target_bssid: [u8; 6], disassoc_timer: u16 },
}

/// Sanitize a raw dBm RSSI sample with an optional per-node calibration offset.
/// Rejects `0`, `> -10`, `<= -105`, and `-127` (matching `zmeshd_roam` invariant).
pub fn sanitize_rssi_dbm(raw_dbm: i32, offset_db: i32) -> Option<i8> {
    if raw_dbm == 0 || raw_dbm == RSSI_INVALID as i32 {
        return None;
    }
    let adj = raw_dbm.saturating_add(offset_db);
    if adj > -10 || adj <= -105 {
        return None;
    }
    Some(adj as i8)
}

/// Convert an 802.11k RCPI byte (`0..220`) to integer dBm, rejecting invalid `>= 220` / `0xff`.
pub fn sanitize_rcpi_to_dbm(rcpi: u8) -> Option<i8> {
    if rcpi >= 220 {
        return None;
    }
    let dbm = (rcpi as i32 / 2) - 110;
    sanitize_rssi_dbm(dbm, 0)
}

/// Zero-floating-point Q4 fixed-point EWMA (`1 dBm == 16` Q4 units).
///
/// Exact integer weighting matching `zmeshd_roam.c`:
/// - First valid sample seeds `rssi_q4 = sample * 16`
/// - Steep cliff plunge (`sample <= eff_thr - 6 && prev_q4 - sample_q4 >= 128`): fast `7/8`
/// - Fast walk drop (`sample <= eff_thr && prev_q4 - sample_q4 >= 128`): asymmetric `6/8`
/// - Steady tracking: `(5 * prev_q4 + 3 * sample_q4) / 8` with symmetric rounding
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Q4Ewma {
    has_rssi: bool,
    rssi_q4: i16,
    last_norm_dbm: i8,
}

impl Q4Ewma {
    pub const fn new() -> Self {
        Self {
            has_rssi: false,
            rssi_q4: 0,
            last_norm_dbm: RSSI_INVALID,
        }
    }

    pub fn reset(&mut self) {
        self.has_rssi = false;
        self.rssi_q4 = 0;
        self.last_norm_dbm = RSSI_INVALID;
    }

    pub fn has_value(&self) -> bool {
        self.has_rssi
    }

    pub fn raw_q4(&self) -> Option<i16> {
        self.has_rssi.then_some(self.rssi_q4)
    }

    pub fn last_sample_dbm(&self) -> Option<i8> {
        self.has_rssi.then_some(self.last_norm_dbm)
    }

    /// Rounded smoothed RSSI in integer dBm (or `None` before the first valid sample).
    pub fn smoothed_dbm(&self) -> Option<i8> {
        if !self.has_rssi {
            return None;
        }
        let q4 = self.rssi_q4 as i32;
        let rounded = if q4 < 0 {
            (q4 - 8) / 16
        } else {
            (q4 + 8) / 16
        };
        Some(rounded as i8)
    }

    /// Feed a raw RSSI sample (with optional calibration offset) and effective weak threshold.
    /// Returns the new rounded smoothed dBm, or `None` if the sample was invalid.
    pub fn push_raw(&mut self, raw_dbm: i32, offset_db: i32, eff_weak_thr_dbm: i8) -> Option<i8> {
        let norm = sanitize_rssi_dbm(raw_dbm, offset_db)?;
        Some(self.push_sanitized(norm, eff_weak_thr_dbm))
    }

    /// Feed a pre-sanitized dBm sample into the Q4 EWMA filter.
    pub fn push_sanitized(&mut self, norm_dbm: i8, eff_weak_thr_dbm: i8) -> i8 {
        let sample_q4 = (norm_dbm as i32) * 16;
        self.last_norm_dbm = norm_dbm;
        if !self.has_rssi {
            self.rssi_q4 = sample_q4 as i16;
            self.has_rssi = true;
        } else {
            let prev_q4 = self.rssi_q4 as i32;
            let eff_thr = eff_weak_thr_dbm as i32;
            let norm_i = norm_dbm as i32;
            let num = if norm_i <= eff_thr - 6 && prev_q4 - sample_q4 >= 128 {
                prev_q4 + 7 * sample_q4
            } else if norm_i <= eff_thr && prev_q4 - sample_q4 >= 128 {
                2 * prev_q4 + 6 * sample_q4
            } else {
                5 * prev_q4 + 3 * sample_q4
            };
            let next_q4 = if num < 0 { (num - 4) / 8 } else { (num + 4) / 8 };
            self.rssi_q4 = next_q4 as i16;
        }
        self.smoothed_dbm().unwrap_or(norm_dbm)
    }
}

/// Per-500ms steering token bucket (`max 2` global, `max 1` per source slot).
/// Shared between `ferro-roam` and `ferro-mesh` to prevent simultaneous BTM storms.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SteerTokenBucket {
    window_start_ms: u64,
    global_used: u8,
    slot_used: [u8; STEER_BUCKET_SLOTS],
}

impl Default for SteerTokenBucket {
    fn default() -> Self {
        Self::new()
    }
}

impl SteerTokenBucket {
    pub const fn new() -> Self {
        Self {
            window_start_ms: 0,
            global_used: 0,
            slot_used: [0; STEER_BUCKET_SLOTS],
        }
    }

    pub fn reset(&mut self) {
        self.window_start_ms = 0;
        self.global_used = 0;
        self.slot_used = [0; STEER_BUCKET_SLOTS];
    }

    fn refresh(&mut self, now_ms: u64) {
        if self.window_start_ms == 0
            || now_ms < self.window_start_ms
            || now_ms - self.window_start_ms >= STEER_BUCKET_WINDOW_MS
        {
            self.window_start_ms = now_ms;
            self.global_used = 0;
            self.slot_used = [0; STEER_BUCKET_SLOTS];
        }
    }

    pub fn can_take(&self, slot: usize, now_ms: u64) -> bool {
        if slot >= STEER_BUCKET_SLOTS {
            return false;
        }
        if self.window_start_ms == 0
            || now_ms < self.window_start_ms
            || now_ms - self.window_start_ms >= STEER_BUCKET_WINDOW_MS
        {
            return true;
        }
        self.global_used < STEER_BUCKET_MAX_GLOBAL && self.slot_used[slot] < STEER_BUCKET_MAX_PER_SLOT
    }

    pub fn try_take(&mut self, slot: usize, now_ms: u64) -> bool {
        if slot >= STEER_BUCKET_SLOTS {
            return false;
        }
        self.refresh(now_ms);
        if self.global_used >= STEER_BUCKET_MAX_GLOBAL
            || self.slot_used[slot] >= STEER_BUCKET_MAX_PER_SLOT
        {
            return false;
        }
        self.global_used += 1;
        self.slot_used[slot] += 1;
        true
    }

    pub fn global_used(&self) -> u8 {
        self.global_used
    }

    pub fn slot_used(&self, slot: usize) -> u8 {
        self.slot_used.get(slot).copied().unwrap_or(0)
    }
}

/// Client pinning rule binding a STA MAC to a specific node AL-MAC and/or band.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ClientPin {
    pub mac: [u8; 6],
    pub node_al: Option<[u8; 6]>,
    pub band: Option<BandKind>,
}

impl ClientPin {
    pub fn matches(&self, node_al: Option<&[u8; 6]>, band: BandKind) -> bool {
        if let Some(ref pinned_node) = self.node_al {
            match node_al {
                Some(cand_node) if cand_node == pinned_node => {}
                _ => return false,
            }
        }
        if let Some(pinned_band) = self.band {
            if pinned_band != band {
                return false;
            }
        }
        true
    }
}

/// Bounded table of up to 64 client pinning rules (shared with `ferro-mesh`).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ClientPinTable {
    pins: Vec<ClientPin>,
}

impl ClientPinTable {
    pub fn new() -> Self {
        Self { pins: Vec::new() }
    }

    pub fn set(&mut self, pin: ClientPin) -> bool {
        if let Some(existing) = self.pins.iter_mut().find(|p| p.mac == pin.mac) {
            *existing = pin;
            return true;
        }
        if self.pins.len() >= MAX_CLIENT_PINS {
            return false;
        }
        self.pins.push(pin);
        true
    }

    pub fn remove(&mut self, mac: &[u8; 6]) -> bool {
        let before = self.pins.len();
        self.pins.retain(|p| &p.mac != mac);
        self.pins.len() != before
    }

    pub fn find(&self, mac: &[u8; 6]) -> Option<&ClientPin> {
        self.pins.iter().find(|p| &p.mac == mac)
    }

    pub fn allows(&self, mac: &[u8; 6], node_al: Option<&[u8; 6]>, band: BandKind) -> bool {
        match self.find(mac) {
            Some(pin) => pin.matches(node_al, band),
            None => true,
        }
    }

    pub fn clear(&mut self) {
        self.pins.clear();
    }

    pub fn len(&self) -> usize {
        self.pins.len()
    }

    pub fn is_empty(&self) -> bool {
        self.pins.is_empty()
    }

    pub fn iter(&self) -> impl Iterator<Item = &ClientPin> {
        self.pins.iter()
    }
}

// ============================================================================
// MAC / Hex Helpers
// ============================================================================

pub fn parse_mac_str(s: &str) -> Option<[u8; 6]> {
    if s.len() != 17 {
        return None;
    }
    let mut out = [0u8; 6];
    for (i, part) in s.split(':').enumerate() {
        if i >= 6 || part.len() != 2 {
            return None;
        }
        out[i] = u8::from_str_radix(part, 16).ok()?;
    }
    Some(out)
}

pub fn format_mac_str(mac: &[u8; 6]) -> String {
    format!(
        "{:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}",
        mac[0], mac[1], mac[2], mac[3], mac[4], mac[5]
    )
}

// ============================================================================
// MLD Link Identity, Usability Guard & Zero-Probe-IPC Notify Policy (Patch 100)
// ============================================================================

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct LinkIdentity {
    pub ssid: String,
    pub ifname: String,
    pub bssid: [u8; 6],
    pub id: u8,
    pub mld: bool,
    pub enabled: bool,
    pub invalid: bool,
    pub replied: bool,
    pub unclassified_mld: bool,
    pub clients_ready: bool,
    pub status_ready: bool,
    pub nr_ready: bool,
    pub last_complete: u64,
}

fn is_valid_ifname(name: &str) -> bool {
    !name.is_empty()
        && name.len() < 16
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'-'))
}

/// Exact port of `read_link_identity()` from `100-mld-steering.patch`.
pub fn read_link_identity(msg: &JsonValue) -> LinkIdentity {
    let mut link = LinkIdentity::default();
    let status = msg.get_str("status");
    let bssid_str = msg.get_str("bssid");
    let ssid_str = msg.get_str("ssid");
    link.replied = status.is_some() && bssid_str.is_some() && ssid_str.is_some();

    let Some(id_raw) = msg.get_i64("mld_link_id") else {
        return link;
    };

    link.invalid = true;
    if !(0..15).contains(&id_raw) {
        return link;
    }
    let Some(name) = msg.get_str("ifname") else {
        return link;
    };
    let Some(mac_s) = bssid_str else {
        return link;
    };
    if !is_valid_ifname(name) {
        return link;
    }
    let Some(bssid) = parse_mac_str(mac_s) else {
        return link;
    };
    if (bssid[0] & 1) != 0 || bssid == [0u8; 6] {
        return link;
    }
    let Some(ssid) = ssid_str else {
        return link;
    };
    if ssid.is_empty() || ssid.len() > 32 {
        return link;
    }

    link.bssid = bssid;
    link.ssid = ssid.to_string();
    link.ifname = name.to_string();
    link.id = id_raw as u8;
    link.enabled = status == Some("ENABLED");
    link.mld = true;
    link.invalid = false;
    link
}

/// Exact port of `link_name_matches()` from `100-mld-steering.patch`.
pub fn link_name_matches(link: &LinkIdentity, ubus_name: &str) -> bool {
    if !link.mld || link.invalid {
        return false;
    }
    let expected = if link.id > 0 {
        format!("hostapd.{}.link{}", link.ifname, link.id)
    } else {
        format!("hostapd.{}", link.ifname)
    };
    ubus_name == expected
}

/// Validate a 3-element RRM Neighbor Report `[bssid, ssid, nr_hex]` for an MLD AP link.
pub fn validate_mld_rrm_nr(
    link: &LinkIdentity,
    channel: u32,
    op_class: u32,
    nr: &[String; 3],
) -> bool {
    if !link.status_ready || channel == 0 || op_class == 0 {
        return false;
    }
    if nr[1] != link.ssid {
        return false;
    }
    let Some(mac) = parse_mac_str(&nr[0]) else {
        return false;
    };
    if mac != link.bssid {
        return false;
    }
    let hex = nr[2].as_str();
    let len = hex.len();
    if !(26..=510).contains(&len) || (len & 1) != 0 || !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
        return false;
    }
    let prefix = format!(
        "{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
        link.bssid[0], link.bssid[1], link.bssid[2], link.bssid[3], link.bssid[4], link.bssid[5]
    );
    let chan_hex = format!("{:02x}{:02x}", op_class & 0xff, channel & 0xff);
    hex[0..12].eq_ignore_ascii_case(&prefix) && hex[20..24].eq_ignore_ascii_case(&chan_hex)
}

/// Exact zero-probe-IPC notify & BTM query answer policy (`test_schedutil_asymmetric.py`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NotifyPolicy {
    pub notify_response: bool,
    pub bss_transition_query_answer: bool,
}

pub fn want_notify_response(cfg: &UsteerConfig) -> bool {
    cfg.probe_steering || cfg.assoc_steering || cfg.min_snr != 0
}

pub fn compute_notify_policy(
    cfg: &UsteerConfig,
    node_disabled: bool,
    shared_ap: bool,
) -> NotifyPolicy {
    let enabled = !node_disabled;
    let notify = enabled && !shared_ap && want_notify_response(cfg);
    let answer_btq = enabled && !notify && (!shared_ap || cfg.fttr_roam_enabled);
    NotifyPolicy {
        notify_response: notify,
        bss_transition_query_answer: answer_btq,
    }
}

// ============================================================================
// Nodes, Stations, 802.11k Beacon Measurement, Stats & Log
// ============================================================================

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RrmNeighborReport {
    pub bssid_str: String,
    pub ssid: String,
    pub nr_hex: String,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct NodeCommon {
    pub name: String,
    pub ssid: String,
    pub bssid: [u8; 6],
    pub freq: u32,
    pub channel: u32,
    pub op_class: u32,
    pub n_assoc: u32,
    pub max_assoc: u32,
    pub noise: i32,
    pub load: i32,
    pub disabled: bool,
    pub rrm_nr: Option<RrmNeighborReport>,
}

impl NodeCommon {
    pub fn below_max_assoc(&self) -> bool {
        self.max_assoc == 0 || self.n_assoc < self.max_assoc
    }

    pub fn is_5g(&self) -> bool {
        self.freq >= 4000
    }

    pub fn band(&self) -> BandKind {
        BandKind::from_freq_mhz(self.freq)
    }

    pub fn snr_to_signal(&self, snr: i32) -> i32 {
        let mut noise = -95;
        if snr < 0 {
            return snr;
        }
        if self.noise < 0 {
            noise = self.noise;
        }
        noise + snr
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct LocalNode {
    pub node: NodeCommon,
    pub obj_id: u32,
    pub iface: String,
    pub ifindex: i32,
    pub wiphy: u32,
    pub nl80211_present: bool,
    pub link: LinkIdentity,
    pub poll_in_progress: bool,
}

impl LocalNode {
    /// Exact port of `usteer_shared_ap()` from `100-mld-steering.patch`.
    pub fn shared_ap(&self) -> bool {
        self.link.mld || self.link.unclassified_mld
    }

    /// Exact port of `usteer_link_usable()` from `100-mld-steering.patch`.
    pub fn link_usable(&self, now_ms: u64, local_sta_update: u32, live_ifindex: u32) -> bool {
        if self.link.unclassified_mld {
            return false;
        }
        if !self.link.mld {
            return true;
        }
        self.link.enabled
            && self.link.last_complete > 0
            && self.node.rrm_nr.is_some()
            && self.nl80211_present
            && self.ifindex > 0
            && (self.ifindex as u32) == live_ifindex
            && now_ms >= self.link.last_complete
            && now_ms - self.link.last_complete <= 2u64 * (local_sta_update as u64)
    }

    /// Begin a new hostapd `get_clients -> get_status -> rrm_nr_get_own` poll cycle.
    pub fn poll_start(&mut self) {
        self.link.clients_ready = false;
        self.link.status_ready = false;
        self.link.nr_ready = false;
        self.poll_in_progress = true;
    }

    /// Handle `get_clients` reply frequency check (Patch 100 overlapping-poll guard).
    pub fn on_clients_freq(&mut self, freq: u32) {
        if self.link.mld && freq != self.node.freq {
            self.link.last_complete = 0;
            self.node.rrm_nr = None;
        }
        self.node.freq = freq;
        self.link.clients_ready = true;
    }

    /// Handle `get_status` reply during poll cycle (Patch 100 MLD freshness & channel change guard).
    pub fn on_status_update(&mut self, status_json: &JsonValue) {
        let freq = status_json.get_u64("freq").map(|v| v as u32);
        let channel = status_json.get_u64("channel").map(|v| v as u32);
        let op_class = status_json.get_u64("op_class").map(|v| v as u32);

        if self.link.mld {
            let id = read_link_identity(status_json);
            self.link.enabled = id.replied
                && id.enabled
                && freq == Some(self.node.freq)
                && self.link.clients_ready
                && channel.is_some()
                && op_class.is_some()
                && link_name_matches(&id, &self.node.name)
                && id.bssid == self.link.bssid
                && id.ssid == self.link.ssid;
            self.link.status_ready = self.link.enabled;
            if !self.link.enabled
                || channel != Some(self.node.channel)
                || op_class != Some(self.node.op_class)
            {
                self.link.last_complete = 0;
                self.node.rrm_nr = None;
            }
        }
        if let Some(f) = freq {
            self.node.freq = f;
        }
        if let Some(c) = channel {
            self.node.channel = c;
        }
        if let Some(o) = op_class {
            self.node.op_class = o;
        }
    }

    /// Handle `rrm_nr_get_own` reply during poll cycle.
    pub fn on_rrm_nr_update(&mut self, nr: Option<[String; 3]>) {
        let Some(parts) = nr else {
            return;
        };
        if self.link.mld
            && !validate_mld_rrm_nr(&self.link, self.node.channel, self.node.op_class, &parts)
        {
            self.node.rrm_nr = None;
            return;
        }
        self.node.rrm_nr = Some(RrmNeighborReport {
            bssid_str: parts[0].clone(),
            ssid: parts[1].clone(),
            nr_hex: parts[2].clone(),
        });
        self.link.nr_ready = true;
    }

    /// Finish the `rrm_nr_get_own` step of a poll cycle.
    pub fn on_poll_complete(&mut self, now_ms: u64, ok: bool) {
        self.poll_in_progress = false;
        if self.link.mld {
            if !ok {
                self.link.clients_ready = false;
                self.link.last_complete = 0;
                self.node.rrm_nr = None;
                return;
            }
            if self.link.clients_ready && self.link.status_ready && self.link.nr_ready {
                self.link.last_complete = now_ms;
            } else {
                self.link.last_complete = 0;
                self.node.rrm_nr = None;
            }
        }
    }

    /// Abort an incomplete poll (never steer from a partially answered or aborted poll).
    pub fn abort_incomplete_poll(&mut self) {
        if self.link.mld && self.poll_in_progress {
            self.link.last_complete = 0;
            self.link.enabled = false;
            self.node.rrm_nr = None;
        }
        self.poll_in_progress = false;
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RemoteNode {
    pub host_addr: String,
    pub host_id: u32,
    pub last_seen_ms: u64,
    pub node: NodeCommon,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StaConnState {
    NotConnected = 0,
    Connected = 1,
    Disconnected = 2,
}

impl Default for StaConnState {
    fn default() -> Self {
        Self::NotConnected
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BeaconMeasurementMode {
    Passive = 0,
    Active = 1,
    Table = 2,
}

/// Bit check matching upstream `usteer`: bit `(4 + mode)` of RRM capability byte 0.
pub fn sta_supports_beacon_mode(rrm: u8, mode: BeaconMeasurementMode) -> bool {
    (rrm & (1u8 << (4 + mode as u8))) != 0
}

/// Exact port of `usteer_sta_select_beacon_measurement_mode()` (`Active -> Passive -> Table`).
pub fn select_beacon_measurement_mode(rrm: u8) -> Option<BeaconMeasurementMode> {
    if sta_supports_beacon_mode(rrm, BeaconMeasurementMode::Active) {
        Some(BeaconMeasurementMode::Active)
    } else if sta_supports_beacon_mode(rrm, BeaconMeasurementMode::Passive) {
        Some(BeaconMeasurementMode::Passive)
    } else if sta_supports_beacon_mode(rrm, BeaconMeasurementMode::Table) {
        Some(BeaconMeasurementMode::Table)
    } else {
        None
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct MeasurementReport {
    pub node_key: String,
    pub timestamp: u64,
    pub rcpi: u8,
    pub rsni: u8,
}

/// Exact 802.11k RCPI -> dBm conversion including Apple `rsni == 0` quirk (`rcpi - 255`).
pub fn measurement_get_rssi(rcpi: u8, rsni: u8) -> i32 {
    if rsni == 0 {
        (rcpi as i32) - 255
    } else {
        (rcpi as i32 / 2) - 110
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StaNodeInfo {
    pub node_key: String,
    pub is_local: bool,
    pub connected: StaConnState,
    pub signal: i32,
    pub seen: u64,
    pub last_connected: u64,
    pub connected_since: u64,
    pub inactive_ms: u32,
    pub remote_connected_age: u32,
    pub has_remote_connected_age: bool,

    pub rrm: u8,
    pub bss_transition: bool,
    pub mbo: bool,
    pub mld_sta: bool,

    // Band steering (Patch 100 + bounded retry / single-link-2.4G MLO fix)
    pub below_snr: bool,
    pub legacy_authorized: bool,
    pub mld_authorized: bool,
    pub dual_band_capable: bool,
    pub link_confirmed: bool,
    pub mld_steer_attempts: u8,
    pub below_snr_count: u32,

    // FTTR roaming state (Patch 101)
    pub roam_kick: u64,
    pub kick_time: u64,
    pub kick_count: u32,
    pub fttr_scan_req_time: u64,
    pub btm_gentle_tries: u8,
    pub btm_reject_streak: u8,
    pub fttr_scan_empty_streak: u8,
    pub fttr_scan_pending: bool,
    pub scan_band: bool,

    pub btm_resp_status_code: u8,
    pub btm_resp_timestamp: u64,
}

impl StaNodeInfo {
    pub fn new(node_key: impl Into<String>, is_local: bool) -> Self {
        Self {
            node_key: node_key.into(),
            is_local,
            connected: StaConnState::NotConnected,
            signal: NO_SIGNAL,
            seen: 0,
            last_connected: 0,
            connected_since: 0,
            inactive_ms: 0,
            remote_connected_age: 0,
            has_remote_connected_age: false,
            rrm: 0,
            bss_transition: false,
            mbo: false,
            mld_sta: false,
            below_snr: false,
            legacy_authorized: false,
            mld_authorized: false,
            dual_band_capable: false,
            link_confirmed: false,
            mld_steer_attempts: 0,
            below_snr_count: 0,
            roam_kick: 0,
            kick_time: 0,
            kick_count: 0,
            fttr_scan_req_time: 0,
            btm_gentle_tries: 0,
            btm_reject_streak: 0,
            fttr_scan_empty_streak: 0,
            fttr_scan_pending: false,
            scan_band: false,
            btm_resp_status_code: 0,
            btm_resp_timestamp: 0,
        }
    }

    /// Protocol/capability check for 2.4G -> 5G band-steering eligibility (never MAC/vendor-based).
    pub fn has_band_steer_capability(&self, seen_5ghz: bool) -> bool {
        self.mld_sta || self.dual_band_capable || seen_5ghz || self.bss_transition
    }

    /// Exact port of `usteer_sta_disconnected()` (Patches 100 + 101).
    pub fn mark_disconnected(&mut self) {
        self.connected = StaConnState::NotConnected;
        self.legacy_authorized = false;
        self.mld_authorized = false;
        self.dual_band_capable = false;
        self.link_confirmed = false;
        self.mld_steer_attempts = 0;
        self.mld_sta = false;
        self.below_snr = false;
        self.below_snr_count = 0;
        self.inactive_ms = 0;
        self.btm_gentle_tries = 0;
        self.btm_reject_streak = 0;
        self.fttr_scan_empty_streak = 0;
        self.fttr_scan_pending = false;
        self.fttr_scan_req_time = 0;
        self.kick_time = 0;
        self.connected_since = 0;
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StaRecord {
    pub addr: [u8; 6],
    pub nodes: BTreeMap<String, StaNodeInfo>,
    pub measurements: BTreeMap<String, MeasurementReport>,
    pub mld_steer_after: u64,
    pub roam_hist: [u64; USTEER_BOUNCE_HIST_MAX],
    pub roam_hist_count: usize,
    pub bounce_until: u64,
    pub steer_tx_count: u32,
    pub steer_reject_count: u32,
    pub fdb_evict_count: u32,
    pub seen_2ghz: bool,
    pub seen_5ghz: bool,
    pub ewma: Q4Ewma,
}

impl StaRecord {
    pub fn new(addr: [u8; 6]) -> Self {
        Self {
            addr,
            nodes: BTreeMap::new(),
            measurements: BTreeMap::new(),
            mld_steer_after: 0,
            roam_hist: [0; USTEER_BOUNCE_HIST_MAX],
            roam_hist_count: 0,
            bounce_until: 0,
            steer_tx_count: 0,
            steer_reject_count: 0,
            fdb_evict_count: 0,
            seen_2ghz: false,
            seen_5ghz: false,
            ewma: Q4Ewma::new(),
        }
    }

    pub fn bounce_blocked(&self, now_ms: u64) -> bool {
        self.bounce_until > 0 && now_ms < self.bounce_until
    }

    /// Exact port of `usteer_sta_record_roam_event()`.
    pub fn record_roam_event(&mut self, now_ms: u64, cfg: &UsteerConfig) {
        let mut kept = 0usize;
        for i in 0..self.roam_hist_count {
            let ts = self.roam_hist[i];
            if now_ms >= ts && now_ms - ts <= cfg.bounce_window_ms as u64 {
                self.roam_hist[kept] = ts;
                kept += 1;
            }
        }
        if kept >= USTEER_BOUNCE_HIST_MAX {
            self.roam_hist.copy_within(1..USTEER_BOUNCE_HIST_MAX, 0);
            kept = USTEER_BOUNCE_HIST_MAX - 1;
        }
        self.roam_hist[kept] = now_ms;
        kept += 1;
        self.roam_hist_count = kept;

        if cfg.bounce_limit > 0 && kept >= cfg.bounce_limit as usize {
            self.bounce_until = now_ms.saturating_add(cfg.bounce_dwell_ms as u64);
        }
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum RoamReason {
    #[default]
    None = 0,
    BandUp = 1,
    BandDown = 2,
    CrossAp = 3,
    BtmQuery = 4,
    LegacyKick = 5,
    FdbEvict = 6,
    BounceBlock = 7,
}

impl RoamReason {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::None => "none",
            Self::BandUp => "band_2g_to_5g",
            Self::BandDown => "band_5g_to_2g",
            Self::CrossAp => "cross_ap",
            Self::BtmQuery => "btm_query",
            Self::LegacyKick => "legacy_kick",
            Self::FdbEvict => "fdb_evict",
            Self::BounceBlock => "bounce_block",
        }
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct RoamLogEntry {
    pub timestamp: u64,
    pub sta: [u8; 6],
    pub from_bssid: [u8; 6],
    pub to_bssid: [u8; 6],
    pub reason: RoamReason,
    pub cur_rssi: i16,
    pub target_rssi: i16,
    pub from_11k: bool,
    pub disassoc_imminent: bool,
}

/// Exact 12 `roam_stats` counters + 32-entry circular event log (`101-fttr-intelligent-roaming.patch`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RoamStats {
    pub btm_2g_to_5g: u32,
    pub btm_5g_to_2g: u32,
    pub btm_cross_ap: u32,
    pub btm_escalated: u32,
    pub btm_rejected: u32,
    pub beacon_req_tx: u32,
    pub beacon_report_rx: u32,
    pub bounce_suppressed: u32,
    pub legacy_kick_tx: u32,
    pub fdb_evict_ok: u32,
    pub fdb_evict_denied_fdb: u32,
    pub fdb_evict_denied_active: u32,
    log_head: usize,
    log_count: usize,
    log: [RoamLogEntry; USTEER_ROAM_LOG_MAX],
}

impl Default for RoamStats {
    fn default() -> Self {
        Self {
            btm_2g_to_5g: 0,
            btm_5g_to_2g: 0,
            btm_cross_ap: 0,
            btm_escalated: 0,
            btm_rejected: 0,
            beacon_req_tx: 0,
            beacon_report_rx: 0,
            bounce_suppressed: 0,
            legacy_kick_tx: 0,
            fdb_evict_ok: 0,
            fdb_evict_denied_fdb: 0,
            fdb_evict_denied_active: 0,
            log_head: 0,
            log_count: 0,
            log: [RoamLogEntry::default(); USTEER_ROAM_LOG_MAX],
        }
    }
}

impl RoamStats {
    #[allow(clippy::too_many_arguments)]
    pub fn record_event(
        &mut self,
        timestamp: u64,
        sta: [u8; 6],
        from_bssid: [u8; 6],
        to_bssid: [u8; 6],
        reason: RoamReason,
        cur_rssi: i32,
        target_rssi: i32,
        from_11k: bool,
        disassoc_imminent: bool,
    ) {
        self.log[self.log_head] = RoamLogEntry {
            timestamp,
            sta,
            from_bssid,
            to_bssid,
            reason,
            cur_rssi: cur_rssi as i16,
            target_rssi: target_rssi as i16,
            from_11k,
            disassoc_imminent,
        };
        self.log_head = (self.log_head + 1) % USTEER_ROAM_LOG_MAX;
        if self.log_count < USTEER_ROAM_LOG_MAX {
            self.log_count += 1;
        }
    }

    pub fn log_len(&self) -> usize {
        self.log_count
    }

    pub fn ordered_events(&self) -> Vec<RoamLogEntry> {
        let start = if self.log_count == USTEER_ROAM_LOG_MAX {
            self.log_head
        } else {
            0
        };
        (0..self.log_count)
            .map(|i| self.log[(start + i) % USTEER_ROAM_LOG_MAX])
            .collect()
    }
}

// ============================================================================
// 802.11k Beacon Scan Channel Grouping Plan
// ============================================================================

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ScanOpGroup {
    pub op_class: u8,
    pub channels: Vec<u8>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BeaconScanPlan {
    pub mode: BeaconMeasurementMode,
    pub duration: u32,
    pub op_class: u8,
    pub channel: u8,
    pub channel_reports: Vec<ScanOpGroup>,
}

/// Group peer `(op_class, channel)` pairs up to 8 op-class groups × 16 channels,
/// matching `usteer_ubus_trigger_client_scan()` in `101-fttr-intelligent-roaming.patch`.
pub fn build_beacon_scan_plan(
    cur_ssid: &str,
    cur_node_key: &str,
    peers: &[(String, &NodeCommon)],
    rrm: u8,
    cfg: &UsteerConfig,
    scan_band: &mut bool,
) -> Option<BeaconScanPlan> {
    let mode = select_beacon_measurement_mode(rrm)?;
    let mut groups: Vec<ScanOpGroup> = Vec::new();

    for (key, peer) in peers {
        if key == cur_node_key || peer.ssid.is_empty() || peer.ssid != cur_ssid {
            continue;
        }
        if peer.op_class == 0 || peer.op_class > 255 || peer.channel == 0 || peer.channel > 255 {
            continue;
        }
        let op = peer.op_class as u8;
        let ch = peer.channel as u8;
        if let Some(g) = groups.iter_mut().find(|g| g.op_class == op) {
            if !g.channels.contains(&ch) && g.channels.len() < 16 {
                g.channels.push(ch);
            }
        } else if groups.len() < 8 {
            groups.push(ScanOpGroup {
                op_class: op,
                channels: vec![ch],
            });
        }
    }

    let duration = if cfg.fttr_roam_enabled {
        100
    } else {
        cfg.roam_scan_interval / 100
    };

    if groups.len() == 1 && groups[0].channels.len() == 1 {
        Some(BeaconScanPlan {
            mode,
            duration,
            op_class: groups[0].op_class,
            channel: groups[0].channels[0],
            channel_reports: Vec::new(),
        })
    } else if !groups.is_empty() {
        let op_class = groups[0].op_class;
        Some(BeaconScanPlan {
            mode,
            duration,
            op_class,
            channel: 255,
            channel_reports: groups,
        })
    } else {
        *scan_band = !*scan_band;
        Some(BeaconScanPlan {
            mode,
            duration,
            op_class: if *scan_band { 81 } else { 115 },
            channel: 0,
            channel_reports: Vec::new(),
        })
    }
}

// ============================================================================
// Pure Action Outputs & Full Deterministic Roaming Engine
// ============================================================================

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum EngineAction {
    SendBtm {
        node_name: String,
        obj_id: u32,
        sta_mac: [u8; 6],
        dialog_token: u8,
        disassoc_imminent: bool,
        abridged: bool,
        validity_period: u8,
        disassoc_timer: u32,
        target_node_key: Option<String>,
        target_bssid: Option<[u8; 6]>,
        neighbors: Vec<String>,
    },
    TriggerBeaconScan {
        node_name: String,
        obj_id: u32,
        sta_mac: [u8; 6],
        ssid: String,
        plan: BeaconScanPlan,
    },
    KickClientBan {
        node_name: String,
        obj_id: u32,
        sta_mac: [u8; 6],
        reason: u32,
        deauth: bool,
        ban_time_ms: u32,
    },
    EvictStaleClient {
        node_name: String,
        obj_id: u32,
        sta_mac: [u8; 6],
    },
    SyncNotify {
        node_name: String,
        obj_id: u32,
        policy: NotifyPolicy,
    },
}

/// Fixed load comparison matching Patch 101 `policy.c:65,110`.
pub fn below_load_threshold(cfg: &UsteerConfig, node: &NodeCommon) -> bool {
    node.n_assoc >= cfg.load_kick_min_clients && node.load > cfg.load_kick_threshold as i32
}

pub fn has_better_load(cfg: &UsteerConfig, node_cur: &NodeCommon, node_new: &NodeCommon) -> bool {
    below_load_threshold(cfg, node_cur) && !below_load_threshold(cfg, node_new)
}

#[derive(Clone, Debug)]
pub struct CandidateEval {
    pub node_key: String,
    pub is_local: bool,
    pub bssid: [u8; 6],
    pub nr_hex: String,
    pub score: i32,
    pub rssi: i32,
    pub from_11k: bool,
    pub reason: RoamReason,
}

#[derive(Clone, Debug, Default)]
pub struct RoamEngine {
    pub config: UsteerConfig,
    pub local_nodes: BTreeMap<String, LocalNode>,
    pub remote_nodes: BTreeMap<String, RemoteNode>,
    pub stas: BTreeMap<[u8; 6], StaRecord>,
    pub stats: RoamStats,
    pub host_info: BTreeMap<String, JsonValue>,
    pub token_bucket: SteerTokenBucket,
    pub pins: ClientPinTable,
}

impl RoamEngine {
    pub fn new(config: UsteerConfig) -> Self {
        Self {
            config,
            ..Default::default()
        }
    }

    pub fn sta_mut(&mut self, addr: [u8; 6]) -> &mut StaRecord {
        self.stas.entry(addr).or_insert_with(|| StaRecord::new(addr))
    }

    pub fn sta_info_mut(&mut self, addr: [u8; 6], node_key: &str, is_local: bool) -> &mut StaNodeInfo {
        let sta = self.sta_mut(addr);
        sta.nodes
            .entry(node_key.to_string())
            .or_insert_with(|| StaNodeInfo::new(node_key, is_local))
    }

    pub fn check_node_enabled(&mut self, node_name: &str) {
        let ssid_list = &self.config.ssid_list;
        if let Some(ln) = self.local_nodes.get_mut(node_name) {
            if ssid_list.is_empty() {
                ln.node.disabled = false;
            } else {
                ln.node.disabled = !ssid_list.iter().any(|s| s == &ln.node.ssid);
            }
        }
    }

    pub fn sync_all_notify_actions(&mut self) -> Vec<EngineAction> {
        let keys: Vec<String> = self.local_nodes.keys().cloned().collect();
        let mut actions = Vec::with_capacity(keys.len());
        for k in keys {
            self.check_node_enabled(&k);
            if let Some(ln) = self.local_nodes.get(&k) {
                let policy = compute_notify_policy(&self.config, ln.node.disabled, ln.shared_ap());
                actions.push(EngineAction::SyncNotify {
                    node_name: ln.node.name.clone(),
                    obj_id: ln.obj_id,
                    policy,
                });
            }
        }
        actions
    }

    /// Shared-AP safety invariant (Patch 100): probe/assoc steering never blocks on shared MLD APs.
    pub fn allow_probe_or_assoc(
        &self,
        node_name: &str,
        sta_mac: &[u8; 6],
        is_probe: bool,
        signal: i32,
    ) -> bool {
        let Some(ln) = self.local_nodes.get(node_name) else {
            return true;
        };
        if ln.shared_ap() {
            return true;
        }
        if is_probe && !self.config.probe_steering {
            return true;
        }
        if !is_probe && !self.config.assoc_steering {
            return true;
        }
        let min_connect = ln.node.snr_to_signal(self.config.min_connect_snr);
        if self.config.min_connect_snr != 0 && signal < min_connect {
            return false;
        }
        let _ = sta_mac;
        true
    }

    /// Effective RSSI from fresh 802.11k measurement report or fallback `seen_policy_timeout` signal.
    pub fn effective_rssi(&self, sta_mac: &[u8; 6], node_key: &str, now_ms: u64) -> (i32, bool) {
        let Some(sta) = self.stas.get(sta_mac) else {
            return (NO_SIGNAL, false);
        };
        if let Some(mr) = sta.measurements.get(node_key) {
            if now_ms >= mr.timestamp
                && now_ms - mr.timestamp <= self.config.measurement_report_timeout as u64
            {
                let rssi = measurement_get_rssi(mr.rcpi, mr.rsni);
                if (-110..0).contains(&rssi) {
                    return (rssi, true);
                }
            }
        }
        if let Some(si) = sta.nodes.get(node_key) {
            if si.signal != NO_SIGNAL
                && (-120..0).contains(&si.signal)
                && now_ms >= si.seen
                && now_ms - si.seen <= self.config.seen_policy_timeout as u64
            {
                return (si.signal, false);
            }
        }
        (NO_SIGNAL, false)
    }

    /// Handle incoming 802.11v BTM response (`bss-transition-response`).
    pub fn handle_btm_response(
        &mut self,
        node_name: &str,
        sta_mac: [u8; 6],
        status_code: u8,
        now_ms: u64,
    ) {
        let steer_reject_timeout = self.config.steer_reject_timeout;
        let sta = self.sta_mut(sta_mac);
        let si = sta
            .nodes
            .entry(node_name.to_string())
            .or_insert_with(|| StaNodeInfo::new(node_name, true));
        si.btm_resp_status_code = status_code;
        si.btm_resp_timestamp = now_ms;
        if status_code != 0 {
            si.kick_time = 0;
            if si.btm_reject_streak < 8 {
                si.btm_reject_streak += 1;
            }
            let shift = u32::from(si.btm_reject_streak.saturating_sub(1).min(3));
            let reject_backoff =
                (u64::from(steer_reject_timeout) << shift).min(MLD_BAND_STEER_MAX_BACKOFF_MS);
            let after = now_ms.saturating_add(reject_backoff);
            if after > sta.mld_steer_after {
                sta.mld_steer_after = after;
            }
            sta.steer_reject_count += 1;
            self.stats.btm_rejected += 1;
        } else {
            si.btm_reject_streak = 0;
        }
    }

    /// Update `si.below_snr` when a station's RSSI is refreshed (fixes `band_steering_sta_update` port).
    pub fn band_steering_sta_update(&mut self, sta_mac: &[u8; 6], node_name: &str) {
        let Some(min_sig) = self
            .local_nodes
            .get(node_name)
            .map(|ln| ln.node.snr_to_signal(self.config.band_steering_min_snr))
        else {
            return;
        };
        if let Some(si) = self
            .stas
            .get_mut(sta_mac)
            .and_then(|s| s.nodes.get_mut(node_name))
        {
            if si.signal == NO_SIGNAL || si.signal >= 0 || si.signal < min_sig {
                si.below_snr = true;
            }
        }
    }

    /// Returns true iff `sta` is currently connected on any 5G/6G link of the same MLD AP as `ln`.
    pub fn sta_present_on_same_mld_5g(&self, ln: &LocalNode, sta: &StaRecord) -> bool {
        if !ln.link.mld {
            return false;
        }
        for (other_name, other) in &self.local_nodes {
            if other_name == &ln.node.name {
                continue;
            }
            if !other.link.mld
                || other.ifindex != ln.ifindex
                || other.link.id == ln.link.id
                || other.node.freq < 4000
            {
                continue;
            }
            if let Some(other_si) = sta.nodes.get(other_name) {
                if other_si.connected == StaConnState::Connected {
                    return true;
                }
            }
        }
        false
    }

    /// Returns true iff `sta` is a single-link-2.4G MLO STA (associated + authorized + confirmed
    /// on 2.4G `link0`, and NOT present on any 5G link of the same MLD).
    pub fn is_single_link_2g_mlo_sta(
        &self,
        ln: &LocalNode,
        sta: &StaRecord,
        si: &StaNodeInfo,
    ) -> bool {
        ln.link.mld
            && !ln.node.is_5g()
            && si.mld_sta
            && si.mld_authorized
            && si.link_confirmed
            && !self.sta_present_on_same_mld_5g(ln, sta)
    }

    /// Handle incoming 802.11k beacon measurement report (`beacon-report`).
    pub fn handle_beacon_report(
        &mut self,
        sta_mac: [u8; 6],
        bssid: [u8; 6],
        rcpi: u8,
        rsni: u8,
        now_ms: u64,
    ) {
        let target_key = self
            .local_nodes
            .iter()
            .find(|(_, ln)| ln.node.bssid == bssid)
            .map(|(k, _)| k.clone())
            .or_else(|| {
                self.remote_nodes
                    .iter()
                    .find(|(_, rn)| rn.node.bssid == bssid)
                    .map(|(k, _)| k.clone())
            });

        if let Some(key) = target_key {
            let sta = self.sta_mut(sta_mac);
            sta.measurements.insert(
                key.clone(),
                MeasurementReport {
                    node_key: key,
                    timestamp: now_ms,
                    rcpi,
                    rsni,
                },
            );
        }
        self.stats.beacon_report_rx += 1;
    }

    /// Non-FTTR band-steering target check (Patch 100 exact MLD safety rules).
    pub fn band_steering_is_target<F>(
        &self,
        ln: &LocalNode,
        other: &LocalNode,
        now_ms: u64,
        live_ifindex_fn: &F,
    ) -> bool
    where
        F: Fn(&str) -> u32,
    {
        if ln.node.name == other.node.name {
            return false;
        }
        if ln.node.ssid != other.node.ssid {
            return false;
        }
        if !ln.link_usable(now_ms, self.config.local_sta_update, live_ifindex_fn(&ln.iface)) {
            return false;
        }
        if other.link.mld != ln.link.mld
            || !other.link_usable(
                now_ms,
                self.config.local_sta_update,
                live_ifindex_fn(&other.iface),
            )
        {
            return false;
        }
        if ln.link.mld
            && (!self.config.mld_band_steering
                || ln.ifindex != other.ifindex
                || ln.link.id == other.link.id
                || other.node.ssid.is_empty()
                || ln.node.bssid == other.node.bssid)
        {
            return false;
        }
        if other.node.freq < 4000 {
            return false;
        }
        other.node.below_max_assoc()
    }

    /// Non-FTTR single-BSS & MLD 2.4G -> 5G gentle BTM band steering tick.
    ///
    /// Steers BOTH legacy dual-band STAs (`!mld_sta`) AND single-link-2.4G MLO STAs (`mld_sta`
    /// absent from any 5G link of the same MLD), with:
    /// - `si.below_snr` properly resetting consecutive good-RSSI ticks on low/invalid RSSI
    /// - Responsive post-DFS-CAC trigger (`min_ticks = clamp(interval / update, 2, 5)`, ~6-15s)
    /// - Bounded exponential backoff retries per association (`1x -> 2x -> 4x`, cap 300s, max 3)
    /// - Always gentle BTM (`disassoc_imminent: false`) so IoT/unwilling STAs are never dropped.
    pub fn band_steering_perform_steer<F>(
        &mut self,
        node_name: &str,
        now_ms: u64,
        live_ifindex_fn: F,
    ) -> Vec<EngineAction>
    where
        F: Fn(&str) -> u32,
    {
        let mut actions = Vec::new();
        if self.config.band_steering_interval == 0 || self.config.local_sta_update == 0 {
            return actions;
        }
        let Some(ln_snap) = self.local_nodes.get(node_name).cloned() else {
            return actions;
        };
        if !ln_snap.link_usable(
            now_ms,
            self.config.local_sta_update,
            live_ifindex_fn(&ln_snap.iface),
        ) {
            return actions;
        }
        if ln_snap.link.mld
            && (!self.config.mld_band_steering
                || !ln_snap.link.enabled
                || !ln_snap.nl80211_present
                || ln_snap.node.freq == 0)
        {
            return actions;
        }
        if ln_snap.node.freq >= 4000 {
            return actions;
        }

        let min_ticks = self
            .config
            .band_steering_interval
            .div_ceil(self.config.local_sta_update)
            .clamp(2, 5);
        let min_sig = ln_snap.node.snr_to_signal(self.config.band_steering_min_snr);
        let is_mld = ln_snap.link.mld;
        let obj_id = ln_snap.obj_id;

        let mut neighbors = Vec::new();
        let mut target_bssid: Option<[u8; 6]> = None;
        let mut target_node_key: Option<String> = None;
        for (other_key, other) in &self.local_nodes {
            if self.band_steering_is_target(&ln_snap, other, now_ms, &live_ifindex_fn) {
                if let Some(ref nr) = other.node.rrm_nr {
                    if target_bssid.is_none() {
                        target_bssid = Some(other.node.bssid);
                        target_node_key = Some(other_key.clone());
                    }
                    neighbors.push(nr.nr_hex.clone());
                }
            }
        }
        if ln_snap.shared_ap() && neighbors.is_empty() {
            return actions;
        }

        let macs: Vec<[u8; 6]> = self.stas.keys().copied().collect();
        for mac in macs {
            let on_same_mld_5g = self
                .stas
                .get(&mac)
                .is_some_and(|sta| self.sta_present_on_same_mld_5g(&ln_snap, sta));
            let Some(sta) = self.stas.get_mut(&mac) else {
                continue;
            };
            let seen_5ghz = sta.seen_5ghz;
            let mld_steer_after = sta.mld_steer_after;
            let Some(si) = sta.nodes.get_mut(node_name) else {
                continue;
            };
            if si.connected != StaConnState::Connected {
                continue;
            }
            if on_same_mld_5g {
                si.below_snr = false;
                si.below_snr_count = 0;
                continue;
            }
            if si.signal == NO_SIGNAL || si.signal >= 0 || si.signal < min_sig {
                si.below_snr = true;
            }
            if si.below_snr {
                si.below_snr = false;
                si.below_snr_count = 0;
                continue;
            }

            if is_mld {
                let legacy_ok = !si.mld_sta && si.legacy_authorized && si.link_confirmed;
                let single_link_mlo_ok = si.mld_sta && si.mld_authorized && si.link_confirmed;
                if (!legacy_ok && !single_link_mlo_ok)
                    || !si.has_band_steer_capability(seen_5ghz)
                    || si.mld_steer_attempts >= MLD_BAND_STEER_MAX_ATTEMPTS
                {
                    continue;
                }
            } else if !si.has_band_steer_capability(seen_5ghz)
                || si.mld_steer_attempts >= MLD_BAND_STEER_MAX_ATTEMPTS
            {
                continue;
            }

            if si.below_snr_count < min_ticks {
                si.below_snr_count += 1;
            }
            if si.below_snr_count < min_ticks {
                continue;
            }
            if now_ms < mld_steer_after {
                continue;
            }
            si.below_snr_count = 0;

            if si.bss_transition {
                let shift = u32::from(si.mld_steer_attempts.min(2));
                let backoff_ms = (u64::from(self.config.band_steering_interval) << shift)
                    .min(MLD_BAND_STEER_MAX_BACKOFF_MS);
                si.mld_steer_attempts = si.mld_steer_attempts.saturating_add(1);
                let dialog_token = si.mld_steer_attempts.max(1);
                let cur_rssi = si.signal;
                sta.mld_steer_after = now_ms.saturating_add(backoff_ms);
                sta.steer_tx_count = sta.steer_tx_count.saturating_add(1);

                self.stats.btm_2g_to_5g = self.stats.btm_2g_to_5g.saturating_add(1);
                self.stats.record_event(
                    now_ms,
                    mac,
                    ln_snap.node.bssid,
                    target_bssid.unwrap_or([0; 6]),
                    RoamReason::BandUp,
                    cur_rssi,
                    NO_SIGNAL,
                    false,
                    false,
                );

                actions.push(EngineAction::SendBtm {
                    node_name: node_name.to_string(),
                    obj_id,
                    sta_mac: mac,
                    dialog_token,
                    disassoc_imminent: false,
                    abridged: true,
                    validity_period: 100,
                    disassoc_timer: 0,
                    target_node_key: target_node_key.clone(),
                    target_bssid,
                    neighbors: neighbors.clone(),
                });
            }
        }
        actions
    }

    /// Non-FTTR local kick (SNR/load kick) — strictly disabled on shared MLD APs (Patch 100).
    pub fn local_node_kick(&mut self, node_name: &str) -> Vec<EngineAction> {
        let Some(ln) = self.local_nodes.get(node_name) else {
            return Vec::new();
        };
        if ln.shared_ap() {
            return Vec::new();
        }
        let mut actions = Vec::new();
        if self.config.load_kick_enabled
            && ln.node.n_assoc >= self.config.load_kick_min_clients
            && ln.node.load >= self.config.load_kick_threshold as i32
        {
            let obj_id = ln.obj_id;
            let reason = self.config.load_kick_reason_code;
            let mut worst: Option<([u8; 6], i32)> = None;
            for (mac, sta) in &self.stas {
                if let Some(si) = sta.nodes.get(node_name) {
                    if si.connected == StaConnState::Connected && si.signal < 0 {
                        if worst.is_none_or(|(_, sig)| si.signal < sig) {
                            worst = Some((*mac, si.signal));
                        }
                    }
                }
            }
            if let Some((mac, _)) = worst {
                actions.push(EngineAction::KickClientBan {
                    node_name: node_name.to_string(),
                    obj_id,
                    sta_mac: mac,
                    reason,
                    deauth: true,
                    ban_time_ms: 0,
                });
            }
        }
        actions
    }

    // ------------------------------------------------------------------------
    // Bidirectional FTTR Roaming Engine (Patch 101 — 100% behavioral parity)
    // ------------------------------------------------------------------------

    fn fttr_sta_eligible(
        &self,
        ln: &LocalNode,
        sta: &StaRecord,
        si: &StaNodeInfo,
        now_ms: u64,
    ) -> bool {
        if si.connected != StaConnState::Connected || si.kick_time != 0 {
            return false;
        }
        if si.signal == NO_SIGNAL || si.signal >= 0 || si.signal < -120 {
            return false;
        }
        if ln.link.mld {
            if si.mld_sta {
                if !self.config.mld_sta_roam && !self.is_single_link_2g_mlo_sta(ln, sta, si) {
                    return false;
                }
            } else if !si.legacy_authorized || !si.link_confirmed {
                return false;
            }
        }
        if si.connected_since > 0
            && now_ms >= si.connected_since
            && now_ms - si.connected_since < self.config.initial_connect_delay as u64
        {
            return false;
        }
        if si.roam_kick > 0
            && now_ms >= si.roam_kick
            && now_ms - si.roam_kick < self.config.roam_trigger_interval as u64
        {
            return false;
        }
        if si.btm_resp_status_code != 0 && now_ms >= si.btm_resp_timestamp {
            let shift = if si.btm_reject_streak > 1 {
                if si.btm_reject_streak > 4 {
                    3
                } else {
                    si.btm_reject_streak - 1
                }
            } else {
                0
            };
            let backoff = ((self.config.steer_reject_timeout as u64) << shift).min(300_000);
            if now_ms - si.btm_resp_timestamp < backoff {
                return false;
            }
        }
        true
    }

    #[allow(clippy::too_many_arguments)]
    fn fttr_eval_candidate<F>(
        &self,
        ln: &LocalNode,
        sta_mac: &[u8; 6],
        si: &StaNodeInfo,
        cand_key: &str,
        cand_node: &NodeCommon,
        cand_local: Option<&LocalNode>,
        now_ms: u64,
        live_ifindex_fn: &F,
        best: &mut Option<CandidateEval>,
    ) where
        F: Fn(&str) -> u32,
    {
        let same_ap = cand_local.is_some();
        let cur_5g = ln.node.is_5g();
        let cand_5g = cand_node.is_5g();
        let overloaded =
            self.config.roam_load_limit > 0 && ln.node.load >= self.config.roam_load_limit as i32;

        let Some(ref nr) = cand_node.rrm_nr else {
            return;
        };
        if cand_key == ln.node.name || cand_node.ssid.is_empty() || cand_node.ssid != ln.node.ssid {
            return;
        }
        if ln.node.bssid == cand_node.bssid {
            return;
        }
        if !self.pins.allows(sta_mac, None, cand_node.band()) {
            return;
        }

        if let Some(other_ln) = cand_local {
            if !other_ln.link_usable(
                now_ms,
                self.config.local_sta_update,
                live_ifindex_fn(&other_ln.iface),
            ) {
                return;
            }
            // Never intra-AP band-steer a dual-link/5G MLO STA or unconfirmed legacy link;
            // allow single-link-2.4G MLO STAs to upgrade 2.4G -> 5G cleanly.
            if si.mld_sta {
                let allow_single_link_2g_upgrade = !cur_5g
                    && cand_5g
                    && self
                        .stas
                        .get(sta_mac)
                        .is_some_and(|sta| self.is_single_link_2g_mlo_sta(ln, sta, si));
                if !allow_single_link_2g_upgrade {
                    return;
                }
            } else if ln.link.mld && (!si.legacy_authorized || !si.link_confirmed) {
                return;
            }
            if cur_5g == cand_5g {
                return;
            }
        } else if si.mld_sta && !self.config.mld_sta_roam {
            return;
        }

        if !cand_node.below_max_assoc() {
            return;
        }
        if self.config.roam_load_limit > 0 && cand_node.load >= self.config.roam_load_limit as i32 {
            return;
        }

        let (mut cand_rssi, from_11k) = self.effective_rssi(sta_mac, cand_key, now_ms);
        let allow_fallback = select_beacon_measurement_mode(si.rrm).is_none()
            || (si.fttr_scan_req_time > 0
                && now_ms >= si.fttr_scan_req_time
                && now_ms - si.fttr_scan_req_time >= 1500);

        let (score, reason) = if !cur_5g && cand_5g {
            // 2.4G -> 5G upgrade
            if same_ap
                && cand_rssi == NO_SIGNAL
                && allow_fallback
                && si.signal >= self.config.roam_rssi_2g
            {
                cand_rssi = si.signal - 6;
            }
            if cand_rssi == NO_SIGNAL || cand_rssi < self.config.roam_rssi_5g {
                return;
            }
            if same_ap {
                if si.signal < self.config.roam_rssi_2g && !overloaded {
                    return;
                }
            } else if cand_rssi + self.config.band_steer_5g_bonus
                < si.signal + self.config.roam_rssi_delta
            {
                return;
            }
            (
                cand_rssi + self.config.band_steer_5g_bonus,
                if same_ap {
                    RoamReason::BandUp
                } else {
                    RoamReason::CrossAp
                },
            )
        } else if cur_5g && !cand_5g {
            // 5G -> 2.4G weak-signal downgrade
            if si.signal >= self.config.roam_rssi_5g && !overloaded {
                return;
            }
            if same_ap
                && cand_rssi == NO_SIGNAL
                && allow_fallback
                && si.signal <= self.config.roam_rssi_5g - 4
            {
                cand_rssi = si.signal + self.config.band_steer_2g_margin;
            }
            if cand_rssi == NO_SIGNAL {
                return;
            }
            if !overloaded && cand_rssi - si.signal < self.config.band_steer_2g_margin {
                return;
            }
            (
                cand_rssi,
                if same_ap {
                    RoamReason::BandDown
                } else {
                    RoamReason::CrossAp
                },
            )
        } else {
            // Same-band cross-AP roaming: separate weak-signal floor on 2.4G (`roam_rssi_5g - 5`)
            let trigger_rssi = if cur_5g {
                self.config.roam_rssi_5g
            } else {
                self.config.roam_rssi_5g - 5
            };
            if si.signal >= trigger_rssi && !overloaded {
                return;
            }
            if cand_rssi == NO_SIGNAL {
                return;
            }
            if cand_rssi - si.signal < self.config.roam_rssi_delta {
                return;
            }
            (
                cand_rssi + if cand_5g { self.config.band_steer_5g_bonus } else { 0 },
                RoamReason::CrossAp,
            )
        };

        let replace = match best {
            None => true,
            Some(prev) => score > prev.score,
        };
        if replace {
            *best = Some(CandidateEval {
                node_key: cand_key.to_string(),
                is_local: same_ap,
                bssid: cand_node.bssid,
                nr_hex: nr.nr_hex.clone(),
                score,
                rssi: cand_rssi,
                from_11k,
                reason,
            });
        }
    }

    pub fn fttr_find_best_target<F>(
        &self,
        ln: &LocalNode,
        sta_mac: &[u8; 6],
        si: &StaNodeInfo,
        now_ms: u64,
        live_ifindex_fn: &F,
    ) -> Option<CandidateEval>
    where
        F: Fn(&str) -> u32,
    {
        let mut best: Option<CandidateEval> = None;
        for (k, other) in &self.local_nodes {
            self.fttr_eval_candidate(
                ln,
                sta_mac,
                si,
                k,
                &other.node,
                Some(other),
                now_ms,
                live_ifindex_fn,
                &mut best,
            );
        }
        for (k, rn) in &self.remote_nodes {
            self.fttr_eval_candidate(
                ln,
                sta_mac,
                si,
                k,
                &rn.node,
                None,
                now_ms,
                live_ifindex_fn,
                &mut best,
            );
        }
        best
    }

    fn fttr_has_fresh_11k(&self, sta_mac: &[u8; 6], cur_node_key: &str, scan_req_time: u64) -> bool {
        if scan_req_time == 0 {
            return false;
        }
        let Some(sta) = self.stas.get(sta_mac) else {
            return false;
        };
        sta.measurements
            .values()
            .any(|mr| mr.node_key != cur_node_key && mr.timestamp >= scan_req_time)
    }

    fn fttr_has_usable_5g_peer<F>(&self, ln: &LocalNode, now_ms: u64, live_ifindex_fn: &F) -> bool
    where
        F: Fn(&str) -> u32,
    {
        for (k, other) in &self.local_nodes {
            if k == &ln.node.name || !other.node.is_5g() || other.node.rrm_nr.is_none() {
                continue;
            }
            if other.node.ssid.is_empty() || other.node.ssid != ln.node.ssid {
                continue;
            }
            if !other.link_usable(
                now_ms,
                self.config.local_sta_update,
                live_ifindex_fn(&other.iface),
            ) || !other.node.below_max_assoc()
            {
                continue;
            }
            if self.config.roam_load_limit > 0
                && other.node.load >= self.config.roam_load_limit as i32
            {
                continue;
            }
            return true;
        }
        for rn in self.remote_nodes.values() {
            if !rn.node.is_5g() || rn.node.rrm_nr.is_none() {
                continue;
            }
            if rn.node.ssid.is_empty() || rn.node.ssid != ln.node.ssid {
                continue;
            }
            if !rn.node.below_max_assoc() {
                continue;
            }
            if self.config.roam_load_limit > 0
                && rn.node.load >= self.config.roam_load_limit as i32
            {
                continue;
            }
            return true;
        }
        false
    }

    fn fttr_has_usable_remote_peer(&self, ln: &LocalNode, si: &StaNodeInfo) -> bool {
        if si.mld_sta && !self.config.mld_sta_roam {
            return false;
        }
        for rn in self.remote_nodes.values() {
            if rn.node.ssid.is_empty() || rn.node.rrm_nr.is_none() {
                continue;
            }
            if rn.node.ssid != ln.node.ssid || rn.node.bssid == ln.node.bssid {
                continue;
            }
            if !rn.node.below_max_assoc() {
                continue;
            }
            if self.config.roam_load_limit > 0
                && rn.node.load >= self.config.roam_load_limit as i32
            {
                continue;
            }
            return true;
        }
        false
    }

    fn fttr_has_usable_local_peer<F>(
        &self,
        ln: &LocalNode,
        sta: &StaRecord,
        si: &StaNodeInfo,
        now_ms: u64,
        live_ifindex_fn: &F,
    ) -> bool
    where
        F: Fn(&str) -> u32,
    {
        let cur_5g = ln.node.is_5g();
        if si.mld_sta && !self.is_single_link_2g_mlo_sta(ln, sta, si) {
            return false;
        }
        if !si.mld_sta && ln.link.mld && (!si.legacy_authorized || !si.link_confirmed) {
            return false;
        }
        for (k, other) in &self.local_nodes {
            if k == &ln.node.name || other.node.ssid.is_empty() || other.node.rrm_nr.is_none() {
                continue;
            }
            if other.node.ssid != ln.node.ssid || other.node.bssid == ln.node.bssid {
                continue;
            }
            if other.node.is_5g() == cur_5g {
                continue;
            }
            if !other.link_usable(
                now_ms,
                self.config.local_sta_update,
                live_ifindex_fn(&other.iface),
            ) || !other.node.below_max_assoc()
            {
                continue;
            }
            if self.config.roam_load_limit > 0
                && other.node.load >= self.config.roam_load_limit as i32
            {
                continue;
            }
            return true;
        }
        false
    }

    /// Exact port of `usteer_fttr_roam_check()` from `101-fttr-intelligent-roaming.patch`.
    pub fn fttr_roam_check<F>(
        &mut self,
        node_name: &str,
        now_ms: u64,
        live_ifindex_fn: F,
    ) -> Vec<EngineAction>
    where
        F: Fn(&str) -> u32,
    {
        let mut actions = Vec::new();
        if !self.config.fttr_roam_enabled {
            return actions;
        }
        let Some(ln_snap) = self.local_nodes.get(node_name).cloned() else {
            return actions;
        };
        if !ln_snap.link_usable(
            now_ms,
            self.config.local_sta_update,
            live_ifindex_fn(&ln_snap.iface),
        ) {
            return actions;
        }

        let cur_5g = ln_snap.node.is_5g();
        let weak_2g = self.config.roam_rssi_5g - 5;
        let has_5g_peer = if !cur_5g {
            self.fttr_has_usable_5g_peer(&ln_snap, now_ms, &live_ifindex_fn)
        } else {
            false
        };

        let macs: Vec<[u8; 6]> = self.stas.keys().copied().collect();
        for mac in macs {
            let Some((sta_snap, si_snap)) = self
                .stas
                .get(&mac)
                .and_then(|s| s.nodes.get(node_name).map(|si| (s.clone(), si.clone())))
            else {
                continue;
            };
            if !self.fttr_sta_eligible(&ln_snap, &sta_snap, &si_snap, now_ms) {
                continue;
            }

            let overloaded = self.config.roam_load_limit > 0
                && ln_snap.node.load >= self.config.roam_load_limit as i32;
            let single_link_2g_mlo = self.is_single_link_2g_mlo_sta(&ln_snap, &sta_snap, &si_snap);
            let upgrade_2g = !cur_5g
                && has_5g_peer
                && (!si_snap.mld_sta || single_link_2g_mlo)
                && si_snap.signal >= self.config.roam_rssi_2g;
            let weak_link = if cur_5g {
                si_snap.signal < self.config.roam_rssi_5g
            } else {
                si_snap.signal < weak_2g
            };
            let needs_eval = upgrade_2g || weak_link || overloaded;
            if !needs_eval {
                if let Some(si) = self.stas.get_mut(&mac).and_then(|s| s.nodes.get_mut(node_name)) {
                    si.btm_gentle_tries = 0;
                    si.fttr_scan_empty_streak = 0;
                    si.fttr_scan_pending = false;
                }
                continue;
            }

            if self
                .stas
                .get(&mac)
                .is_some_and(|s| s.bounce_blocked(now_ms))
            {
                self.stats.bounce_suppressed += 1;
                continue;
            }

            let has_remote_peer = self.fttr_has_usable_remote_peer(&ln_snap, &si_snap);
            let allow_11k_scan = has_remote_peer
                || upgrade_2g
                || (overloaded
                    && self.fttr_has_usable_local_peer(
                        &ln_snap,
                        &sta_snap,
                        &si_snap,
                        now_ms,
                        &live_ifindex_fn,
                    ));
            let backoff_scan = (upgrade_2g || weak_link) && !overloaded;
            let mut scan_checked = false;

            if allow_11k_scan && select_beacon_measurement_mode(si_snap.rrm).is_some() {
                let mut scan_int = if self.config.roam_scan_interval > 0 {
                    self.config.roam_scan_interval as u64
                } else {
                    10_000
                };
                if backoff_scan && si_snap.fttr_scan_empty_streak > 0 {
                    let shift = si_snap.fttr_scan_empty_streak.min(5);
                    scan_int = (scan_int << shift).min(300_000);
                }
                if !si_snap.fttr_scan_pending
                    && (si_snap.fttr_scan_req_time == 0
                        || now_ms.saturating_sub(si_snap.fttr_scan_req_time) >= scan_int)
                {
                    let mut peers: Vec<(String, &NodeCommon)> = self
                        .local_nodes
                        .iter()
                        .map(|(k, v)| (k.clone(), &v.node))
                        .collect();
                    peers.extend(
                        self.remote_nodes
                            .iter()
                            .map(|(k, v)| (k.clone(), &v.node)),
                    );
                    let mut scan_band = si_snap.scan_band;
                    if let Some(plan) = build_beacon_scan_plan(
                        &ln_snap.node.ssid,
                        node_name,
                        &peers,
                        si_snap.rrm,
                        &self.config,
                        &mut scan_band,
                    ) {
                        self.stats.beacon_req_tx += 1;
                        if let Some(si) =
                            self.stas.get_mut(&mac).and_then(|s| s.nodes.get_mut(node_name))
                        {
                            si.scan_band = scan_band;
                            si.fttr_scan_req_time = now_ms;
                            si.fttr_scan_pending = true;
                        }
                        actions.push(EngineAction::TriggerBeaconScan {
                            node_name: node_name.to_string(),
                            obj_id: ln_snap.obj_id,
                            sta_mac: mac,
                            ssid: ln_snap.node.ssid.clone(),
                            plan,
                        });
                    }
                    continue;
                }
                if si_snap.fttr_scan_pending {
                    if now_ms.saturating_sub(si_snap.fttr_scan_req_time) < 1500
                        && !self.fttr_has_fresh_11k(&mac, node_name, si_snap.fttr_scan_req_time)
                    {
                        continue;
                    }
                    if let Some(si) =
                        self.stas.get_mut(&mac).and_then(|s| s.nodes.get_mut(node_name))
                    {
                        si.fttr_scan_pending = false;
                    }
                    scan_checked = true;
                } else if backoff_scan && si_snap.fttr_scan_empty_streak > 0 {
                    continue;
                }
            } else if let Some(si) =
                self.stas.get_mut(&mac).and_then(|s| s.nodes.get_mut(node_name))
            {
                si.fttr_scan_pending = false;
            }

            let si_fresh = match self.stas.get(&mac).and_then(|s| s.nodes.get(node_name)) {
                Some(s) => s.clone(),
                None => continue,
            };
            let Some(target) =
                self.fttr_find_best_target(&ln_snap, &mac, &si_fresh, now_ms, &live_ifindex_fn)
            else {
                if scan_checked && backoff_scan {
                    if let Some(si) =
                        self.stas.get_mut(&mac).and_then(|s| s.nodes.get_mut(node_name))
                    {
                        if si.fttr_scan_empty_streak < 5 {
                            si.fttr_scan_empty_streak += 1;
                        }
                        si.fttr_scan_req_time = now_ms;
                    }
                }
                continue;
            };

            if let Some(si) = self.stas.get_mut(&mac).and_then(|s| s.nodes.get_mut(node_name)) {
                si.fttr_scan_empty_streak = 0;
            }

            let crit_rssi = (if cur_5g {
                self.config.roam_rssi_5g
            } else {
                weak_2g
            }) - 8;

            if si_fresh.bss_transition {
                let escalate = self.config.auto_disassoc_imminent
                    && si_fresh.btm_gentle_tries >= 2
                    && si_fresh.signal < crit_rssi;
                let da_timer = if escalate {
                    self.config.btm_disassoc_timer
                } else {
                    0
                };

                let cfg_clone = self.config.clone();
                if let Some(sta) = self.stas.get_mut(&mac) {
                    if let Some(si) = sta.nodes.get_mut(node_name) {
                        si.roam_kick = now_ms;
                        si.btm_gentle_tries = si.btm_gentle_tries.saturating_add(1);
                    }
                    sta.steer_tx_count += 1;
                    sta.record_roam_event(now_ms, &cfg_clone);
                }
                match target.reason {
                    RoamReason::BandUp => self.stats.btm_2g_to_5g += 1,
                    RoamReason::BandDown => self.stats.btm_5g_to_2g += 1,
                    _ => self.stats.btm_cross_ap += 1,
                }
                if escalate {
                    self.stats.btm_escalated += 1;
                }
                self.stats.record_event(
                    now_ms,
                    mac,
                    ln_snap.node.bssid,
                    target.bssid,
                    target.reason,
                    si_fresh.signal,
                    target.rssi,
                    target.from_11k,
                    escalate,
                );
                actions.push(EngineAction::SendBtm {
                    node_name: node_name.to_string(),
                    obj_id: ln_snap.obj_id,
                    sta_mac: mac,
                    dialog_token: 1,
                    disassoc_imminent: escalate,
                    abridged: true,
                    validity_period: 100,
                    disassoc_timer: da_timer,
                    target_node_key: Some(target.node_key),
                    target_bssid: Some(target.bssid),
                    neighbors: vec![target.nr_hex],
                });
                // At most one active steer per node per tick
                return actions;
            } else if self.config.legacy_sta_roam
                && !si_fresh.mld_sta
                && si_fresh.signal < crit_rssi
                && target.rssi != NO_SIGNAL
                && target.rssi - si_fresh.signal >= self.config.roam_rssi_delta
            {
                let cfg_clone = self.config.clone();
                if let Some(sta) = self.stas.get_mut(&mac) {
                    if let Some(si) = sta.nodes.get_mut(node_name) {
                        si.mark_disconnected();
                        si.kick_count += 1;
                        si.roam_kick = now_ms;
                    }
                    sta.record_roam_event(now_ms, &cfg_clone);
                }
                self.stats.legacy_kick_tx += 1;
                self.stats.record_event(
                    now_ms,
                    mac,
                    ln_snap.node.bssid,
                    target.bssid,
                    RoamReason::LegacyKick,
                    si_fresh.signal,
                    target.rssi,
                    target.from_11k,
                    true,
                );
                actions.push(EngineAction::KickClientBan {
                    node_name: node_name.to_string(),
                    obj_id: ln_snap.obj_id,
                    sta_mac: mac,
                    reason: self.config.load_kick_reason_code,
                    deauth: true,
                    ban_time_ms: 5000,
                });
                return actions;
            }
        }
        actions
    }

    /// Handle incoming `bss-transition-query` from `hostapd` (Patches 100 + 101).
    pub fn handle_btm_query<F>(
        &mut self,
        node_name: &str,
        sta_mac: [u8; 6],
        dialog_token: u8,
        now_ms: u64,
        live_ifindex_fn: F,
    ) -> Option<EngineAction>
    where
        F: Fn(&str) -> u32,
    {
        let ln_snap = self.local_nodes.get(node_name)?.clone();
        if ln_snap.shared_ap() && !self.config.fttr_roam_enabled {
            return None;
        }
        let si_snap = self.stas.get(&sta_mac)?.nodes.get(node_name)?.clone();
        let validity_period = 100u8;

        if self.config.fttr_roam_enabled {
            if !ln_snap.link_usable(
                now_ms,
                self.config.local_sta_update,
                live_ifindex_fn(&ln_snap.iface),
            ) {
                return None;
            }
            if si_snap.mld_sta && !self.config.mld_sta_roam {
                return None;
            }
            let target =
                self.fttr_find_best_target(&ln_snap, &sta_mac, &si_snap, now_ms, &live_ifindex_fn);
            let neighbors = match &target {
                Some(t) => vec![t.nr_hex.clone()],
                None => self.collect_neighbor_nrs(&ln_snap),
            };
            if ln_snap.shared_ap() && neighbors.is_empty() {
                return None;
            }
            if let Some(ref t) = target {
                self.stats.record_event(
                    now_ms,
                    sta_mac,
                    ln_snap.node.bssid,
                    t.bssid,
                    RoamReason::BtmQuery,
                    si_snap.signal,
                    t.rssi,
                    t.from_11k,
                    false,
                );
            }
            return Some(EngineAction::SendBtm {
                node_name: node_name.to_string(),
                obj_id: ln_snap.obj_id,
                sta_mac,
                dialog_token,
                disassoc_imminent: false,
                abridged: true,
                validity_period,
                disassoc_timer: 0,
                target_node_key: target.as_ref().map(|t| t.node_key.clone()),
                target_bssid: target.as_ref().map(|t| t.bssid),
                neighbors,
            });
        }

        let neighbors = self.collect_neighbor_nrs(&ln_snap);
        Some(EngineAction::SendBtm {
            node_name: node_name.to_string(),
            obj_id: ln_snap.obj_id,
            sta_mac,
            dialog_token,
            disassoc_imminent: false,
            abridged: false,
            validity_period,
            disassoc_timer: 0,
            target_node_key: None,
            target_bssid: None,
            neighbors,
        })
    }

    fn collect_neighbor_nrs(&self, ln: &LocalNode) -> Vec<String> {
        let limit = self.config.max_neighbor_reports.max(1) as usize;
        let mut out = Vec::new();
        for (k, other) in &self.local_nodes {
            if out.len() >= limit {
                break;
            }
            if k == &ln.node.name || other.node.ssid != ln.node.ssid {
                continue;
            }
            if let Some(ref nr) = other.node.rrm_nr {
                out.push(nr.nr_hex.clone());
            }
        }
        for rn in self.remote_nodes.values() {
            if out.len() >= limit {
                break;
            }
            if rn.node.ssid != ln.node.ssid {
                continue;
            }
            if let Some(ref nr) = rn.node.rrm_nr {
                out.push(nr.nr_hex.clone());
            }
        }
        out
    }

    /// Exact port of 3-factor `usteer_try_fdb_evict_stale_sta()` from `101-fttr-intelligent-roaming.patch`.
    ///
    /// Factor 1: `remote_connected_age + 500 < local_age` (remote association strictly newer)
    /// Factor 2: Kernel bridge FDB confirms MAC moved off all local Wi-Fi AP ifindexes
    /// Factor 3: Fresh `nl80211` `GET_STATION` confirms `inactive_ms >= fdb_evict_inactive_ms`
    pub fn try_fdb_evict_stale_sta<F1, F2>(
        &mut self,
        sta_mac: [u8; 6],
        remote_ssid: &str,
        remote_bssid: [u8; 6],
        remote_connected_age: u32,
        now_ms: u64,
        mut fdb_moved_off_local_wifi: F1,
        mut nl80211_sta_inactive_ms: F2,
    ) -> Vec<EngineAction>
    where
        F1: FnMut(&[u8; 6]) -> Option<i32>,
        F2: FnMut(&LocalNode, &[u8; 6]) -> Option<u32>,
    {
        let mut actions = Vec::new();
        if !self.config.fdb_evict_enabled {
            return actions;
        }
        let local_keys: Vec<String> = self.local_nodes.keys().cloned().collect();
        for key in local_keys {
            let Some(ln) = self.local_nodes.get(&key).cloned() else {
                continue;
            };
            if ln.node.ssid != remote_ssid {
                continue;
            }
            let Some((connected, connected_since, signal)) = self
                .stas
                .get(&sta_mac)
                .and_then(|s| s.nodes.get(&key))
                .map(|si| (si.connected, si.connected_since, si.signal))
            else {
                continue;
            };
            if connected != StaConnState::Connected {
                continue;
            }

            // Factor 1: remote association must be strictly newer than local
            if connected_since == 0 || now_ms < connected_since {
                continue;
            }
            let local_age = now_ms - connected_since;
            if (remote_connected_age as u64) + 500 >= local_age {
                continue;
            }

            // Factor 2: kernel bridge FDB must confirm MAC moved off all local Wi-Fi APs
            if fdb_moved_off_local_wifi(&sta_mac).is_none() {
                self.stats.fdb_evict_denied_fdb += 1;
                continue;
            }

            // Factor 3: fresh nl80211 query must confirm local air inactivity
            let Some(inactive_ms) = nl80211_sta_inactive_ms(&ln, &sta_mac) else {
                self.stats.fdb_evict_denied_active += 1;
                continue;
            };
            if inactive_ms < self.config.fdb_evict_inactive_ms {
                self.stats.fdb_evict_denied_active += 1;
                continue;
            }

            if let Some(sta) = self.stas.get_mut(&sta_mac) {
                if let Some(si) = sta.nodes.get_mut(&key) {
                    si.mark_disconnected();
                }
                sta.fdb_evict_count += 1;
            }
            self.stats.fdb_evict_ok += 1;
            self.stats.record_event(
                now_ms,
                sta_mac,
                ln.node.bssid,
                remote_bssid,
                RoamReason::FdbEvict,
                signal,
                NO_SIGNAL,
                false,
                false,
            );
            actions.push(EngineAction::EvictStaleClient {
                node_name: key,
                obj_id: ln.obj_id,
                sta_mac,
            });
        }
        actions
    }

    /// Run one periodic local-node evaluation tick (FTTR or legacy single-BSS mode).
    pub fn tick_local_node<F>(
        &mut self,
        node_name: &str,
        now_ms: u64,
        live_ifindex_fn: F,
    ) -> Vec<EngineAction>
    where
        F: Fn(&str) -> u32,
    {
        if self.config.fttr_roam_enabled {
            self.fttr_roam_check(node_name, now_ms, live_ifindex_fn)
        } else {
            let mut actions = self.local_node_kick(node_name);
            actions.extend(self.band_steering_perform_steer(node_name, now_ms, live_ifindex_fn));
            actions
        }
    }
}
