// SPDX-License-Identifier: GPL-2.0-only
//! 802.11s wireless backhaul state machine (`Off -> Wired -> Listen -> Active`),
//! EtherType `0x88B6` loop-detection probes, Linux bridge `isolated` port guard,
//! and 5 GHz coexistence / zero-runtime-CAC safety invariants.
//!
//! Enforced invariants:
//! 1. Wired backhaul suppresses `mesh0` (`Wired` mode, or `Auto` with wired path).
//! 2. Never stacks 802.11s `mesh0` + `zmesh_bh_ap` (4-addr WDS AP) on 5 GHz.
//! 3. Never triggers DFS CAC on runtime `mesh0` creation (strictly non-DFS channels
//!    and DFS-aware runtime bandwidth clamping).
//! 4. Loop-free Linux bridge `isolated` port guard: `mesh0` is always closed/isolated
//!    before opening wired ports, and wired ports stay isolated until `0x88B6` probes
//!    complete an echo-free window.

use std::fs;
use std::io;
#[cfg(target_os = "linux")]
use std::os::raw::{c_int, c_void};
use std::path::{Path, PathBuf};
use std::process::Command;

#[cfg(target_os = "linux")]
use zte_sys::libc_ffi::{
    close, ifname_to_index, sendto, socket, sockaddr_ll, socklen_t, AF_PACKET, SOCK_CLOEXEC,
    SOCK_NONBLOCK, SOCK_RAW,
};
use zwrt_netd::netlink::{read_brforward_file, read_bridge_fdb};

use super::core::{format_mac, parse_mac};

pub const BH_IFNAME: &str = "mesh0";
pub const BH_WDS_AP_IFNAME: &str = "zmesh_bh_ap";
pub const BH_HELPER_PATH: &str = "/usr/libexec/zmesh-backhaul";
pub const BH_CONF_PATH: &str = "/etc/zmesh/backhaul";
pub const BH_ETHERTYPE: u16 = 0x88B6;
pub const BH_PROBE_MAGIC: [u8; 4] = *b"ZMBH";
pub const BH_PROBE_LEN: usize = 60;
pub const BH_MAX_PORTS: usize = 24;

pub const PROBE_F_UPLINK: u8 = 0x01;
pub const PROBE_F_WIRED: u8 = 0x02;

// Timing constants (matching zmesh_backhaul.h)
pub const BH_LOST_MS: u64 = 35_000;
pub const BH_CARRIER_MS: u64 = 5_000;
pub const BH_WINDOW_MS: u64 = 3_000;
pub const BH_PROBE_MS: u64 = 500;
pub const BH_ENSURE_MS: u64 = 10_000;
pub const BH_STEP_MS: u64 = 3_000;
pub const BH_PATH_MS: u64 = 12_000;
pub const BH_HOLD_MIN_MS: u64 = 60_000;
pub const BH_HOLD_MAX_MS: u64 = 600_000;

// ----------------------------------------------------------------------------
// Issue #24 & DFS Channel Safety Invariants
// ----------------------------------------------------------------------------

/// Returns `true` iff `ch` is a non-DFS 5 GHz channel safe for 802.11s backhaul.
/// Rejects ALL DFS/radar channels (`52..=144`) so `mesh0` never triggers CAC or
/// leaves the air on a radar pulse.
pub fn is_non_dfs_5g_channel(ch: u8) -> bool {
    (matches!(ch, 36 | 40 | 44 | 48)) || (matches!(ch, 149 | 153 | 157 | 161 | 165))
}

/// NL80211 DFS availability state for a 20 MHz sub-channel.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DfsChannelState {
    NonRadar,
    Available,
    UsableNeedsCac,
    Unavailable,
}

/// Selects the widest runtime bandwidth (`<= desired_width_mhz`) for `mesh0` on
/// `primary_channel` that will NEVER initiate a DFS CAC.
///
/// For example, on channel `36` with `160 MHz` (`36..64`), sub-channels `52..64`
/// are radar channels; if any of them are `UsableNeedsCac` or `Unavailable`, runtime
/// `mesh0` creation clamps down to `80 MHz` (`36..48`, all non-DFS) so no CAC runs!
pub fn select_no_cac_mesh0_width<F>(
    primary_channel: u8,
    desired_width_mhz: u16,
    mut dfs_state_of: F,
) -> Option<u16>
where
    F: FnMut(u8) -> DfsChannelState,
{
    if !is_non_dfs_5g_channel(primary_channel) {
        return None;
    }
    let candidates: &[u16] = match desired_width_mhz {
        160..=u16::MAX => &[160, 80, 40, 20],
        80..=159 => &[80, 40, 20],
        40..=79 => &[40, 20],
        _ => &[20],
    };

    for &w in candidates {
        let covered = covered_5g_channels(primary_channel, w);
        if covered.is_empty() {
            continue;
        }
        let triggers_cac = covered.iter().any(|&ch| {
            matches!(
                dfs_state_of(ch),
                DfsChannelState::UsableNeedsCac | DfsChannelState::Unavailable
            )
        });
        if !triggers_cac {
            return Some(w);
        }
    }
    None
}

/// Returns the 20 MHz 5 GHz sub-channels covered by `(primary_channel, width_mhz)`.
pub fn covered_5g_channels(primary_channel: u8, width_mhz: u16) -> Vec<u8> {
    let count = (width_mhz / 20) as u8;
    if !matches!(count, 1 | 2 | 4 | 8) {
        return Vec::new();
    }
    let base = if primary_channel >= 149 {
        149u8
    } else if primary_channel >= 100 {
        100u8
    } else if primary_channel >= 36 {
        36u8
    } else {
        return Vec::new();
    };
    let span = count * 4;
    let offset = (primary_channel - base) / span;
    let start = base + offset * span;
    // UNII-3 (149..165) only supports up to 80 MHz (149..161) without extending past band edge
    if primary_channel >= 149 && width_mhz >= 160 {
        return Vec::new();
    }
    if primary_channel == 165 && width_mhz > 20 {
        return Vec::new();
    }
    (0..count).map(|i| start + i * 4).collect()
}

/// Backhaul operating mode received via WSC M2 / UCI.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum BackhaulMode {
    Wired = 0,
    Auto = 1,
    Wireless = 2,
}

impl BackhaulMode {
    pub fn from_u8(v: u8) -> Option<Self> {
        match v {
            0 => Some(Self::Wired),
            1 => Some(Self::Auto),
            2 => Some(Self::Wireless),
            _ => None,
        }
    }

    pub fn from_str_name(s: &str) -> Option<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "wired" => Some(Self::Wired),
            "auto" => Some(Self::Auto),
            "wireless" => Some(Self::Wireless),
            _ => None,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Wired => "wired",
            Self::Auto => "auto",
            Self::Wireless => "wireless",
        }
    }
}

/// 5 GHz coexistence violation reasons preventing `mesh0` creation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BackhaulGuardViolation {
    WiredModeSuppressesMesh0,
    WiredPathActiveSuppressesMesh0,
    StackedWithZmeshBhAp5g,
    DfsChannelNotAllowed,
    RuntimeCacWouldTrigger,
}

/// Evaluates 5 GHz coexistence and zero-CAC invariants before creating/activating `mesh0`.
pub fn validate_mesh0_activation<F>(
    mode: BackhaulMode,
    has_wired_path: bool,
    has_zmesh_bh_ap_5g: bool,
    channel: u8,
    desired_width_mhz: u16,
    dfs_state_of: F,
) -> Result<u16, BackhaulGuardViolation>
where
    F: FnMut(u8) -> DfsChannelState,
{
    if mode == BackhaulMode::Wired {
        return Err(BackhaulGuardViolation::WiredModeSuppressesMesh0);
    }
    if mode == BackhaulMode::Auto && has_wired_path {
        return Err(BackhaulGuardViolation::WiredPathActiveSuppressesMesh0);
    }
    if has_zmesh_bh_ap_5g {
        return Err(BackhaulGuardViolation::StackedWithZmeshBhAp5g);
    }
    if !is_non_dfs_5g_channel(channel) {
        return Err(BackhaulGuardViolation::DfsChannelNotAllowed);
    }
    select_no_cac_mesh0_width(channel, desired_width_mhz, dfs_state_of)
        .ok_or(BackhaulGuardViolation::RuntimeCacWouldTrigger)
}

// ----------------------------------------------------------------------------
// Backhaul Configuration & Persistence (`/etc/zmesh/backhaul`)
// ----------------------------------------------------------------------------

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BackhaulConfig {
    pub mode: BackhaulMode,
    pub channel: u8,
    pub controller: [u8; 6],
    pub mesh_id: String,
    pub key: String,
}

impl Default for BackhaulConfig {
    fn default() -> Self {
        Self {
            mode: BackhaulMode::Wired,
            channel: 36,
            controller: [0u8; 6],
            mesh_id: String::new(),
            key: String::new(),
        }
    }
}

impl BackhaulConfig {
    pub fn is_valid(&self) -> bool {
        if self.mode == BackhaulMode::Wired {
            return true;
        }
        is_non_dfs_5g_channel(self.channel)
            && !self.mesh_id.is_empty()
            && self.mesh_id.len() <= 32
            && self.key.len() >= 8
            && self.key.len() <= 63
            && !has_unsafe_conf_chars(&self.mesh_id)
            && !has_unsafe_conf_chars(&self.key)
    }

    pub fn load(path: &Path) -> io::Result<Self> {
        let raw = fs::read_to_string(path)?;
        let mut cfg = Self::default();
        for line in raw.lines() {
            let line = line.trim();
            if let Some(v) = line.strip_prefix("mode=") {
                if let Some(m) = BackhaulMode::from_str_name(v) {
                    cfg.mode = m;
                }
            } else if let Some(v) = line.strip_prefix("channel=") {
                if let Ok(ch) = v.parse::<u8>() {
                    cfg.channel = ch;
                }
            } else if let Some(v) = line.strip_prefix("controller=") {
                if let Some(mac) = parse_mac(v) {
                    cfg.controller = mac;
                }
            } else if let Some(v) = line.strip_prefix("mesh_id=") {
                cfg.mesh_id = v.to_string();
            } else if let Some(v) = line.strip_prefix("mesh_key=") {
                cfg.key = v.to_string();
            }
        }
        Ok(cfg)
    }

    pub fn save(&self, path: &Path) -> io::Result<()> {
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)?;
        }
        let body = format!(
            "mode={}\nchannel={}\ncontroller={}\nmesh_id={}\nmesh_key={}\n",
            self.mode.as_str(),
            self.channel,
            format_mac(self.controller),
            self.mesh_id,
            self.key
        );
        let tmp = path.with_extension("bh.tmp");
        fs::write(&tmp, body.as_bytes())?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(&tmp, fs::Permissions::from_mode(0o600));
        }
        fs::rename(&tmp, path)?;
        Ok(())
    }
}

fn has_unsafe_conf_chars(s: &str) -> bool {
    s.bytes()
        .any(|b| b < 0x20 || b == 0x7f || b == b'"' || b == b'\\')
}

// ----------------------------------------------------------------------------
// EtherType 0x88B6 Loop-Detection Probe Codec
// ----------------------------------------------------------------------------

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ProbePacket {
    pub sender_id: [u8; 6],
    pub nonce: u32,
    pub port_ifindex: i32,
    pub flags: u8,
}

/// Builds a 60-byte IEEE 802 local-experimental (`0x88B6`) loop-detection probe frame.
pub fn build_probe_frame(
    sender_id: [u8; 6],
    nonce: u32,
    port_ifindex: i32,
    flags: u8,
) -> [u8; BH_PROBE_LEN] {
    let mut f = [0u8; BH_PROBE_LEN];
    // Broadcast destination
    f[0..6].fill(0xFF);
    // LAA source MAC (never our AL-MAC so upstream switches never move our MAC entry)
    f[6] = 0x02;
    f[7] = 0x5A;
    f[8] = 0x4D;
    f[9..12].copy_from_slice(&sender_id[3..6]);
    f[12..14].copy_from_slice(&BH_ETHERTYPE.to_be_bytes());
    f[14..18].copy_from_slice(&BH_PROBE_MAGIC);
    f[18..24].copy_from_slice(&sender_id);
    f[24..28].copy_from_slice(&nonce.to_le_bytes());
    f[28..32].copy_from_slice(&port_ifindex.to_le_bytes());
    f[32] = flags;
    f
}

/// Parses an EtherType `0x88B6` `ZMBH` loop-detection probe frame.
pub fn parse_probe_frame(frame: &[u8]) -> Option<ProbePacket> {
    if frame.len() < 33 {
        return None;
    }
    let ethertype = u16::from_be_bytes([frame[12], frame[13]]);
    if ethertype != BH_ETHERTYPE {
        return None;
    }
    if frame[14..18] != BH_PROBE_MAGIC {
        return None;
    }
    let sender_id: [u8; 6] = frame[18..24].try_into().ok()?;
    let nonce = u32::from_le_bytes(frame[24..28].try_into().ok()?);
    let port_ifindex = i32::from_le_bytes(frame[28..32].try_into().ok()?);
    let flags = frame[32];
    Some(ProbePacket {
        sender_id,
        nonce,
        port_ifindex,
        flags,
    })
}

// ----------------------------------------------------------------------------
// Bridge & Mesh System Abstraction
// ----------------------------------------------------------------------------

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BridgeWiredPort {
    pub name: String,
    pub ifindex: i32,
    pub carrier: bool,
    pub carrier_changes: u32,
    pub isolated: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub struct MeshLinkState {
    pub ifindex: i32,
    pub running: bool,
    pub attached: bool,
    pub isolated: bool,
}

/// System operations required by `BackhaulEngine` (implemented for Linux sysfs & test mocks).
pub trait BackhaulOps {
    fn list_wired_ports(&mut self) -> Vec<BridgeWiredPort>;
    fn inspect_mesh0(&mut self) -> MeshLinkState;
    fn set_port_isolated(&mut self, port: &str, isolated: bool) -> bool;
    fn set_mesh0_attached(&mut self, attached: bool) -> bool;
    fn send_probe(&mut self, ifindex: i32, frame: &[u8]);
    fn run_helper(&mut self, up: bool, channel: u8) -> bool;
    fn detect_uplink_port(&mut self, ctrl: [u8; 6]) -> Option<String>;
    fn has_zmesh_bh_ap_5g(&mut self) -> bool;
    fn check_dfs_state(&mut self, ch: u8) -> DfsChannelState {
        if is_non_dfs_5g_channel(ch) {
            DfsChannelState::NonRadar
        } else {
            DfsChannelState::UsableNeedsCac
        }
    }
    fn on_path_moved(&mut self) {}
}

/// Parses a Linux bridge sysfs `brif/<port>/port_no` value (`0x1`, `0x1a`, or decimal `1`).
pub fn parse_sysfs_port_no(raw: &str) -> Option<u16> {
    let s = raw.trim();
    if let Some(hex) = s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")) {
        u16::from_str_radix(hex, 16).ok()
    } else {
        s.parse::<u16>().ok()
    }
}

/// Resolves the wired bridge slave port where `ctrl_mac` was learned by reading
/// `/sys/class/net/<bridge>/brforward` (zero-fork via `zwrt_netd::netlink`) and
/// matching `port_no` against `/sys/class/net/<bridge>/brif/*/port_no`.
pub fn resolve_uplink_port_from_sysfs(
    root_prefix: &Path,
    bridge: &str,
    ctrl_mac: [u8; 6],
) -> Option<String> {
    if ctrl_mac == [0u8; 6] || bridge.is_empty() {
        return None;
    }
    let entries = if root_prefix == Path::new("/") {
        read_bridge_fdb(bridge).ok()?
    } else {
        let brforward_path = root_prefix
            .join("sys/class/net")
            .join(bridge)
            .join("brforward");
        read_brforward_file(&brforward_path).ok()?
    };

    let target = entries
        .iter()
        .filter(|e| !e.is_local && e.mac == ctrl_mac)
        .min_by_key(|e| e.ageing_timer_value)?;

    let brif_dir = root_prefix
        .join("sys/class/net")
        .join(bridge)
        .join("brif");
    let rd = fs::read_dir(&brif_dir).ok()?;
    for entry in rd.flatten() {
        let name = entry.file_name().to_string_lossy().to_string();
        if name == BH_IFNAME
            || name == BH_WDS_AP_IFNAME
            || name.starts_with("phy")
            || name.starts_with("wlan")
        {
            continue;
        }
        // Skip wireless ports if sysfs marks them as IEEE 802.11
        if root_prefix
            .join("sys/class/net")
            .join(&name)
            .join("phy80211")
            .exists()
        {
            continue;
        }
        let Ok(raw_pno) = fs::read_to_string(entry.path().join("port_no")) else {
            continue;
        };
        if parse_sysfs_port_no(&raw_pno) == Some(target.port_no) {
            return Some(name);
        }
    }
    None
}

/// Live Linux sysfs + `/usr/libexec/zmesh-backhaul` implementation.
pub struct SysBackhaulOps {
    pub root_prefix: PathBuf,
    pub bridge: String,
    pub helper_path: PathBuf,
    pub conf_path: PathBuf,
    pub dry_run: bool,
    #[cfg(target_os = "linux")]
    probe_tx_fd: c_int,
}

impl SysBackhaulOps {
    pub fn new(root_prefix: impl Into<PathBuf>, bridge: impl Into<String>, dry_run: bool) -> Self {
        Self {
            root_prefix: root_prefix.into(),
            bridge: bridge.into(),
            helper_path: PathBuf::from(BH_HELPER_PATH),
            conf_path: PathBuf::from(BH_CONF_PATH),
            dry_run,
            #[cfg(target_os = "linux")]
            probe_tx_fd: -1,
        }
    }

    fn net_read_u32(&self, ifname: &str, attr: &str) -> Option<u32> {
        let p = self
            .root_prefix
            .join("sys/class/net")
            .join(ifname)
            .join(attr);
        fs::read_to_string(p).ok()?.trim().parse::<u32>().ok()
    }

    /// Sends a raw Ethernet `0x88B6` loop-detection probe frame directly out `ifname`.
    pub fn send_probe_on_ifname(&mut self, ifname: &str, frame: &[u8]) -> io::Result<()> {
        if frame.len() < 14 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "probe frame shorter than 14 bytes",
            ));
        }
        let idx = {
            let sysfs_idx = self.net_read_u32(ifname, "ifindex").unwrap_or(0);
            #[cfg(target_os = "linux")]
            {
                if sysfs_idx == 0 && self.root_prefix == Path::new("/") {
                    ifname_to_index(ifname)
                } else {
                    sysfs_idx
                }
            }
            #[cfg(not(target_os = "linux"))]
            {
                sysfs_idx
            }
        };
        if idx == 0 {
            return Err(io::Error::new(
                io::ErrorKind::NotFound,
                format!("interface '{}' ifindex not found", ifname),
            ));
        }
        self.send_probe_raw(idx as i32, frame)
    }

    fn send_probe_raw(&mut self, ifindex: i32, frame: &[u8]) -> io::Result<()> {
        if self.dry_run || self.root_prefix != Path::new("/") || ifindex <= 0 || frame.len() < 14 {
            return Ok(());
        }
        #[cfg(target_os = "linux")]
        {
            if self.probe_tx_fd < 0 {
                // Protocol 0 = TX-only AF_PACKET socket (registers no kernel RX hook).
                let fd = unsafe { socket(AF_PACKET, SOCK_RAW | SOCK_NONBLOCK | SOCK_CLOEXEC, 0) };
                if fd < 0 {
                    return Err(io::Error::last_os_error());
                }
                self.probe_tx_fd = fd;
            }
            let mut sll = sockaddr_ll {
                sll_family: AF_PACKET as u16,
                sll_protocol: BH_ETHERTYPE.to_be(),
                sll_ifindex: ifindex as c_int,
                sll_hatype: 0,
                sll_pkttype: 0,
                sll_halen: 6,
                sll_addr: [0; 8],
            };
            sll.sll_addr[..6].copy_from_slice(&frame[..6]);
            let n = unsafe {
                sendto(
                    self.probe_tx_fd,
                    frame.as_ptr() as *const c_void,
                    frame.len(),
                    0,
                    &sll as *const sockaddr_ll as *const c_void,
                    std::mem::size_of::<sockaddr_ll>() as socklen_t,
                )
            };
            if n < 0 {
                return Err(io::Error::last_os_error());
            }
            Ok(())
        }
        #[cfg(not(target_os = "linux"))]
        {
            let _ = (ifindex, frame);
            Ok(())
        }
    }
}

impl Drop for SysBackhaulOps {
    fn drop(&mut self) {
        #[cfg(target_os = "linux")]
        if self.probe_tx_fd >= 0 {
            unsafe {
                let _ = close(self.probe_tx_fd);
            }
            self.probe_tx_fd = -1;
        }
    }
}

impl BackhaulOps for SysBackhaulOps {
    fn list_wired_ports(&mut self) -> Vec<BridgeWiredPort> {
        let brif = self
            .root_prefix
            .join("sys/class/net")
            .join(&self.bridge)
            .join("brif");
        let mut out = Vec::new();
        let Ok(rd) = fs::read_dir(brif) else {
            return out;
        };
        for entry in rd.flatten() {
            let name = entry.file_name().to_string_lossy().to_string();
            if name == BH_IFNAME
                || name == BH_WDS_AP_IFNAME
                || name.starts_with("phy")
                || name.starts_with("wlan")
            {
                continue;
            }
            let ifindex = self.net_read_u32(&name, "ifindex").unwrap_or(0) as i32;
            let carrier = self.net_read_u32(&name, "carrier").unwrap_or(0) == 1;
            let carrier_changes = self.net_read_u32(&name, "carrier_changes").unwrap_or(0);
            let isolated = self.net_read_u32(&name, "brport/isolated").unwrap_or(0) == 1;
            if ifindex > 0 {
                out.push(BridgeWiredPort {
                    name,
                    ifindex,
                    carrier,
                    carrier_changes,
                    isolated,
                });
            }
            if out.len() >= BH_MAX_PORTS {
                break;
            }
        }
        out.sort_by(|a, b| a.name.cmp(&b.name));
        out
    }

    fn inspect_mesh0(&mut self) -> MeshLinkState {
        let ifindex = self.net_read_u32(BH_IFNAME, "ifindex").unwrap_or(0) as i32;
        if ifindex <= 0 {
            return MeshLinkState::default();
        }
        let carrier = self.net_read_u32(BH_IFNAME, "carrier").unwrap_or(0) == 1;
        let isolated = self.net_read_u32(BH_IFNAME, "brport/isolated").unwrap_or(0) == 1;
        let state = self.net_read_u32(BH_IFNAME, "brport/state").unwrap_or(0);
        MeshLinkState {
            ifindex,
            running: carrier,
            attached: state == 3,
            isolated,
        }
    }

    fn set_port_isolated(&mut self, port: &str, isolated: bool) -> bool {
        if self.dry_run {
            return true;
        }
        let path = self
            .root_prefix
            .join("sys/class/net")
            .join(port)
            .join("brport/isolated");
        fs::write(path, if isolated { "1\n" } else { "0\n" }).is_ok()
    }

    fn set_mesh0_attached(&mut self, attached: bool) -> bool {
        if self.dry_run {
            return true;
        }
        let _ = self.set_port_isolated(BH_IFNAME, true);
        let path = self
            .root_prefix
            .join("sys/class/net")
            .join(BH_IFNAME)
            .join("brport/locked");
        fs::write(path, if attached { "0\n" } else { "1\n" }).is_ok()
    }

    fn send_probe(&mut self, ifindex: i32, frame: &[u8]) {
        let _ = self.send_probe_raw(ifindex, frame);
    }

    fn run_helper(&mut self, up: bool, _channel: u8) -> bool {
        if self.dry_run || self.root_prefix != Path::new("/") {
            return true;
        }
        let mut cmd = Command::new(&self.helper_path);
        if up {
            cmd.arg("up").arg(&self.conf_path).arg(&self.bridge);
        } else {
            cmd.arg("down");
        }
        cmd.status().map(|s| s.success()).unwrap_or(false)
    }

    fn detect_uplink_port(&mut self, ctrl: [u8; 6]) -> Option<String> {
        resolve_uplink_port_from_sysfs(&self.root_prefix, &self.bridge, ctrl)
    }

    fn has_zmesh_bh_ap_5g(&mut self) -> bool {
        self.root_prefix
            .join("sys/class/net")
            .join(BH_WDS_AP_IFNAME)
            .exists()
    }
}

// ----------------------------------------------------------------------------
// Backhaul State Machine (`Off -> Wired -> Listen -> Active`)
// ----------------------------------------------------------------------------

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BackhaulState {
    Off,
    Wired,
    Listen,
    Active,
}

impl BackhaulState {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Off => "off",
            Self::Wired => "wired",
            Self::Listen => "listen",
            Self::Active => "active",
        }
    }
}

#[derive(Clone, Debug)]
struct PortSlot {
    port: BridgeWiredPort,
    open: bool,
    shut: bool,
    uplink: bool,
    user_isolated: bool,
    since_ms: u64,
    echo_ms: u64,
    peer_ms: u64,
    first_ms: u64,
}

impl PortSlot {
    fn is_free(&self, now: u64) -> bool {
        self.port.carrier
            && !self.uplink
            && !self.user_isolated
            && since(now, self.since_ms, BH_WINDOW_MS)
            && since(now, self.echo_ms, BH_WINDOW_MS)
            && since(now, self.first_ms, BH_PATH_MS)
    }

    fn is_trunk(&self, now: u64) -> bool {
        !since(now, self.peer_ms, BH_PATH_MS)
    }
}

fn since(now: u64, then: u64, ms: u64) -> bool {
    then == 0 || now >= then.saturating_add(ms)
}

pub struct BackhaulEngine {
    pub id: [u8; 6],
    pub nonce: u32,
    pub cfg: BackhaulConfig,
    pub state: BackhaulState,
    slots: Vec<PortSlot>,
    pub mesh_ifindex: i32,
    pub uplink_name: String,
    pub uplink_down_ms: u64,
    pub base_ms: u64,
    pub heard_mesh_ms: u64,
    pub probe_ms: u64,
    pub ensure_ms: u64,
    pub hold_ms: u64,
    pub hold_until_ms: u64,
    pub foreign_ms: u64,
    pub guard: bool,
    pub want_down: bool,
    pub coex_blocks: u64,
    pub last_violation: Option<BackhaulGuardViolation>,
    pub last_selected_width_mhz: u16,
    pub last_reason: String,
}

impl BackhaulEngine {
    pub fn new(id: [u8; 6], nonce: u32) -> Self {
        Self {
            id,
            nonce,
            cfg: BackhaulConfig::default(),
            state: BackhaulState::Off,
            slots: Vec::new(),
            mesh_ifindex: 0,
            uplink_name: String::new(),
            uplink_down_ms: 0,
            base_ms: 0,
            heard_mesh_ms: 0,
            probe_ms: 0,
            ensure_ms: 0,
            hold_ms: BH_HOLD_MIN_MS,
            hold_until_ms: 0,
            foreign_ms: 0,
            guard: false,
            want_down: false,
            coex_blocks: 0,
            last_violation: None,
            last_selected_width_mhz: 80,
            last_reason: String::new(),
        }
    }

    pub fn is_port_isolated(&self, name: &str) -> Option<bool> {
        self.slots
            .iter()
            .find(|s| s.port.name == name)
            .map(|s| s.port.isolated)
    }

    pub fn is_port_open(&self, name: &str) -> Option<bool> {
        self.slots
            .iter()
            .find(|s| s.port.name == name)
            .map(|s| s.open)
    }

    /// Updates the known controller AL-MAC used for FDB uplink detection and frame attribution.
    pub fn set_controller_mac(&mut self, ctrl_mac: [u8; 6]) {
        if ctrl_mac != [0u8; 6] {
            self.cfg.controller = ctrl_mac;
        }
    }

    /// Feeds an incoming raw `0x88B6` loop-detection probe captured on `rx_ifname`.
    pub fn on_probe(
        &mut self,
        ops: &mut dyn BackhaulOps,
        rx_ifname: &str,
        frame: &[u8],
        now: u64,
    ) {
        if self.state == BackhaulState::Off {
            return;
        }
        let ifindex = if rx_ifname == BH_IFNAME {
            if self.mesh_ifindex > 0 {
                self.mesh_ifindex
            } else {
                let m = ops.inspect_mesh0();
                if m.ifindex > 0 {
                    self.mesh_ifindex = m.ifindex;
                }
                m.ifindex
            }
        } else {
            if self.slots.is_empty() {
                let _ = self.sync_ports(ops, now, self.guard);
            }
            self.slots
                .iter()
                .find(|s| s.port.name == rx_ifname)
                .map(|s| s.port.ifindex)
                .unwrap_or(0)
        };
        if ifindex > 0 {
            self.rx_frame(ops, now, ifindex, frame);
        }
    }

    fn slot_mut_by_index(&mut self, ifindex: i32) -> Option<&mut PortSlot> {
        self.slots.iter_mut().find(|s| s.port.ifindex == ifindex)
    }

    fn set_slot_shut(ops: &mut dyn BackhaulOps, s: &mut PortSlot, shut: bool) -> bool {
        if s.user_isolated {
            return true;
        }
        if !ops.set_port_isolated(&s.port.name, shut) {
            return false;
        }
        s.shut = shut;
        s.port.isolated = shut;
        true
    }

    fn close_slot(ops: &mut dyn BackhaulOps, s: &mut PortSlot, now: u64) -> bool {
        s.open = false;
        s.since_ms = now;
        Self::set_slot_shut(ops, s, true)
    }

    /// Synchronizes wired bridge ports; enforces bridge `isolated` flag on any
    /// newly discovered or carrier-flapped port while `mesh0` or `guard` is active.
    fn sync_ports(&mut self, ops: &mut dyn BackhaulOps, now: u64, active: bool) -> bool {
        let cur = ops.list_wired_ports();
        let mut new_slots = Vec::with_capacity(cur.len().min(BH_MAX_PORTS));
        let mut all_ok = true;

        for p in cur.into_iter().take(BH_MAX_PORTS) {
            let existing = self.slots.iter().find(|s| s.port.ifindex == p.ifindex);
            let mut slot = if let Some(old) = existing {
                let mut s = old.clone();
                let flapped = p.carrier != old.port.carrier
                    || p.carrier_changes != old.port.carrier_changes;
                s.port = p;
                if flapped {
                    s.echo_ms = 0;
                    if active && !s.user_isolated {
                        if !Self::close_slot(ops, &mut s, now) {
                            all_ok = false;
                        }
                    } else if !s.port.carrier {
                        s.since_ms = now;
                    }
                }
                s
            } else {
                let user_iso = !active && p.isolated;
                let mut s = PortSlot {
                    port: p,
                    open: !active && !user_iso,
                    shut: false,
                    uplink: false,
                    user_isolated: user_iso,
                    since_ms: now,
                    echo_ms: 0,
                    peer_ms: 0,
                    first_ms: 0,
                };
                if active && !s.user_isolated {
                    if !Self::close_slot(ops, &mut s, now) {
                        all_ok = false;
                    }
                }
                s
            };

            if active && !slot.open && !slot.port.isolated && !slot.user_isolated {
                if !Self::set_slot_shut(ops, &mut slot, true) {
                    all_ok = false;
                }
            }
            new_slots.push(slot);
        }

        self.slots = new_slots;
        all_ok
    }

    fn send_probes(&mut self, ops: &mut dyn BackhaulOps, now: u64) {
        if self.probe_ms != 0 && now < self.probe_ms.saturating_add(BH_PROBE_MS) {
            return;
        }
        self.probe_ms = now;

        let has_wired_elsewhere = self.state == BackhaulState::Wired
            && self.slots.iter().any(|s| {
                s.port.carrier && !s.is_trunk(now) && !since(now, s.echo_ms, BH_PATH_MS)
            });

        for s in &self.slots {
            let tell_wired = self.state == BackhaulState::Wired && s.is_trunk(now);
            if !s.port.carrier || (tell_wired && !has_wired_elsewhere) {
                continue;
            }
            let flags = if tell_wired {
                PROBE_F_WIRED
            } else if s.uplink || s.user_isolated {
                PROBE_F_UPLINK
            } else {
                0
            };
            let frame = build_probe_frame(self.id, self.nonce, s.port.ifindex, flags);
            ops.send_probe(s.port.ifindex, &frame);
        }
    }

    /// Evaluates Linux bridge `isolated` guard for wired ports while `mesh0` is closed.
    fn apply_guard(&mut self, ops: &mut dyn BackhaulOps, now: u64) {
        let peer_active = !since(now, self.foreign_ms, BH_PATH_MS);
        for s in &mut self.slots {
            if s.user_isolated {
                continue;
            }
            if !peer_active {
                s.open = true;
                if s.shut {
                    let _ = Self::set_slot_shut(ops, s, false);
                }
            } else {
                let deferred_to_lower_peer = !since(now, s.first_ms, BH_PATH_MS);
                let keep_open = !deferred_to_lower_peer
                    && !s.uplink
                    && (s.is_trunk(now) || s.is_free(now));
                s.open = keep_open;
                let need_shut = !keep_open;
                if s.shut != need_shut || (need_shut && !s.port.isolated) {
                    let _ = Self::set_slot_shut(ops, s, need_shut);
                }
            }
        }
        self.guard = peer_active;
    }

    /// **Loop-Free Ordering**: Always closes `mesh0` FIRST, and only THEN un-isolates wired ports!
    fn close_mesh_first(&mut self, ops: &mut dyn BackhaulOps, now: u64) {
        let _ = ops.set_mesh0_attached(false);
        self.guard = true;
        self.apply_guard(ops, now);
    }

    fn enter_state(&mut self, next: BackhaulState, now: u64, reason: &str) {
        if self.state != next {
            self.state = next;
            self.base_ms = now;
        }
        self.last_reason = reason.to_string();
    }

    fn go_wired(&mut self, ops: &mut dyn BackhaulOps, now: u64, reason: &str) {
        let was_active = self.state == BackhaulState::Active;
        self.close_mesh_first(ops, now);
        self.want_down = true;
        if was_active {
            self.hold_until_ms = now.saturating_add(self.hold_ms);
            self.hold_ms = (self.hold_ms.saturating_mul(2)).min(BH_HOLD_MAX_MS);
            ops.on_path_moved();
        }
        self.enter_state(BackhaulState::Wired, now, reason);
        if self.want_down && ops.run_helper(false, self.cfg.channel) {
            self.want_down = false;
            self.mesh_ifindex = 0;
        }
    }

    fn go_listen(&mut self, ops: &mut dyn BackhaulOps, now: u64, reason: &str) {
        let was_active = self.state == BackhaulState::Active;
        self.close_mesh_first(ops, now);
        self.heard_mesh_ms = 0;
        if was_active {
            ops.on_path_moved();
        }
        self.enter_state(BackhaulState::Listen, now, reason);
    }

    /// Updates backhaul configuration (mode, channel, controller, mesh_id, key).
    /// Enforces 5 GHz coexistence and zero-DFS-CAC invariants immediately.
    pub fn set_config(&mut self, ops: &mut dyn BackhaulOps, cfg: BackhaulConfig, now: u64) {
        self.last_violation = None;

        if cfg.mode == BackhaulMode::Wired {
            self.cfg = cfg;
            self.stop(ops, now);
            self.last_reason = "wired backhaul suppresses mesh0".into();
            return;
        }

        if !cfg.is_valid() {
            self.last_violation = if !is_non_dfs_5g_channel(cfg.channel) {
                Some(BackhaulGuardViolation::DfsChannelNotAllowed)
            } else {
                None
            };
            self.stop(ops, now);
            self.last_reason = "rejected invalid/DFS backhaul config".into();
            return;
        }

        if ops.has_zmesh_bh_ap_5g() {
            self.coex_blocks += 1;
            self.last_violation = Some(BackhaulGuardViolation::StackedWithZmeshBhAp5g);
            self.stop(ops, now);
            self.last_reason = "5 GHz WDS backhaul AP (zmesh_bh_ap) active; mesh0 suppressed".into();
            return;
        }

        self.cfg = cfg;
        self.hold_ms = BH_HOLD_MIN_MS;
        self.hold_until_ms = 0;
        match self.cfg.mode {
            BackhaulMode::Wired => self.stop(ops, now),
            BackhaulMode::Auto => {
                if self.state == BackhaulState::Off {
                    self.enter_state(BackhaulState::Wired, now, "auto mode starts wired");
                }
            }
            BackhaulMode::Wireless => {
                if self.state == BackhaulState::Off || self.state == BackhaulState::Wired {
                    self.enter_state(BackhaulState::Listen, now, "wireless mode listen");
                }
            }
        }
    }

    /// Stops backhaul: closes `mesh0` FIRST, restores wired ports, and removes `mesh0`.
    pub fn stop(&mut self, ops: &mut dyn BackhaulOps, now: u64) {
        let _ = ops.set_mesh0_attached(false);
        for s in &mut self.slots {
            if s.shut && !s.user_isolated {
                let _ = Self::set_slot_shut(ops, s, false);
            }
            s.open = !s.user_isolated;
            s.uplink = false;
        }
        let _ = ops.run_helper(false, self.cfg.channel);
        self.mesh_ifindex = 0;
        self.guard = false;
        self.want_down = false;
        self.heard_mesh_ms = 0;
        self.enter_state(BackhaulState::Off, now, "stopped");
    }

    fn path_found(&mut self, ops: &mut dyn BackhaulOps, slot_idx: usize, now: u64, reason: &str) {
        if let Some(s) = self.slots.get_mut(slot_idx) {
            s.echo_ms = now;
        }
        if self.cfg.mode == BackhaulMode::Auto && self.state != BackhaulState::Wired {
            self.go_wired(ops, now, reason);
        } else if let Some(s) = self.slots.get_mut(slot_idx) {
            s.uplink = true;
            let _ = Self::close_slot(ops, s, now);
        }
    }

    /// Processes an incoming `0x88B6` probe, 1905.1a frame, or controller frame on `ifindex`.
    pub fn rx_frame(&mut self, ops: &mut dyn BackhaulOps, now: u64, ifindex: i32, frame: &[u8]) {
        if self.state == BackhaulState::Off || frame.len() < 14 {
            return;
        }
        let on_mesh = self.mesh_ifindex != 0 && ifindex == self.mesh_ifindex;
        let slot_idx = if on_mesh {
            None
        } else {
            self.slots.iter().position(|s| s.port.ifindex == ifindex)
        };
        let from_ctrl = frame[6..12] == self.cfg.controller && self.cfg.controller != [0u8; 6];
        let ethertype = u16::from_be_bytes([frame[12], frame[13]]);

        if ethertype != BH_ETHERTYPE {
            if !from_ctrl {
                return;
            }
            if on_mesh {
                self.heard_mesh_ms = now;
            } else if let Some(idx) = slot_idx {
                if !(self.state == BackhaulState::Wired && self.slots[idx].is_trunk(now)) {
                    self.path_found(ops, idx, now, "controller heard on wired port");
                }
            }
            return;
        }

        let Some(pkt) = parse_probe_frame(frame) else {
            return;
        };

        // Case 1: Echo of our OWN probe -> wired loop or wired path to mesh!
        if pkt.sender_id == self.id {
            if pkt.nonce != self.nonce {
                return;
            }
            let via_mesh_or_trunk = on_mesh
                || slot_idx
                    .map(|idx| self.state == BackhaulState::Wired && self.slots[idx].is_trunk(now))
                    .unwrap_or(false);
            if !via_mesh_or_trunk {
                return;
            }
            if pkt.port_ifindex != ifindex {
                if let Some(src_idx) = self
                    .slots
                    .iter()
                    .position(|s| s.port.ifindex == pkt.port_ifindex)
                {
                    self.path_found(ops, src_idx, now, "0x88B6 probe loop/wired path detected");
                }
            }
            return;
        }

        // Case 2: Another slave announces it already has a wired path elsewhere
        if (pkt.flags & PROBE_F_WIRED) != 0 {
            if let Some(idx) = slot_idx {
                if matches!(self.state, BackhaulState::Listen | BackhaulState::Active) {
                    self.path_found(ops, idx, now, "wired peer slave discovered");
                }
            }
            return;
        }

        // Case 3: Peer slave with mesh0 on this wire -> tie-break by lower 6-byte ID!
        self.foreign_ms = now;
        let Some(idx) = slot_idx else {
            return;
        };
        if (pkt.flags & PROBE_F_UPLINK) != 0 {
            return;
        }
        let local_id = self.id;
        if let Some(s) = self.slot_mut_by_index(ifindex) {
            s.peer_ms = now;
            if pkt.sender_id < local_id {
                // Lower ID goes first; we defer opening this port to prevent L2 loop
                s.first_ms = now;
                let _ = Self::close_slot(ops, s, now);
            }
        }
        if self.state != BackhaulState::Active {
            self.apply_guard(ops, now);
        }
        let _ = idx;
    }

    fn try_activate_mesh0(&mut self, ops: &mut dyn BackhaulOps, now: u64) -> bool {
        // Re-check Issue #24 coexistence & zero-CAC guards right before activation!
        let has_bh_ap = ops.has_zmesh_bh_ap_5g();
        match validate_mesh0_activation(
            self.cfg.mode,
            false,
            has_bh_ap,
            self.cfg.channel,
            160,
            |ch| ops.check_dfs_state(ch),
        ) {
            Ok(safe_width) => {
                self.last_selected_width_mhz = safe_width;
                self.last_violation = None;
            }
            Err(v) => {
                self.coex_blocks += 1;
                self.last_violation = Some(v);
                self.stop(ops, now);
                self.last_reason = format!("blocked mesh0 activation: {:?}", v);
                return false;
            }
        }

        // Ensure ALL non-user-isolated wired ports are isolated BEFORE opening mesh0!
        if !self.sync_ports(ops, now, true) {
            return false;
        }
        for s in &mut self.slots {
            if !s.user_isolated && !Self::close_slot(ops, s, now) {
                return false;
            }
        }
        if !ops.set_port_isolated(BH_IFNAME, true) {
            return false;
        }
        if !ops.set_mesh0_attached(true) {
            return false;
        }
        self.enter_state(BackhaulState::Active, now, "no wired path; mesh0 active");
        ops.on_path_moved();
        true
    }

    /// Periodic tick advancing `Off -> Wired -> Listen -> Active` and loop probes.
    pub fn tick(&mut self, ops: &mut dyn BackhaulOps, now: u64, ctrl_seen_wired_ms: u64) {
        if self.state == BackhaulState::Off {
            return;
        }

        // Continuous Issue #24 check: if zmesh_bh_ap appeared on 5 GHz, tear down mesh0 immediately!
        if ops.has_zmesh_bh_ap_5g() {
            self.coex_blocks += 1;
            self.last_violation = Some(BackhaulGuardViolation::StackedWithZmeshBhAp5g);
            self.stop(ops, now);
            self.last_reason = "5 GHz WDS backhaul AP (zmesh_bh_ap) detected; tore down mesh0".into();
            return;
        }

        match self.state {
            BackhaulState::Off => {}
            BackhaulState::Wired => {
                if self.want_down && ops.run_helper(false, self.cfg.channel) {
                    self.want_down = false;
                    self.mesh_ifindex = 0;
                }
                let _ = self.sync_ports(ops, now, self.guard);
                self.apply_guard(ops, now);
                if self.guard {
                    self.send_probes(ops, now);
                }

                if self.cfg.mode == BackhaulMode::Wired {
                    return;
                }

                // Track wired uplink port
                if let Some(up) = ops.detect_uplink_port(self.cfg.controller) {
                    self.uplink_name = up;
                }
                let uplink_carrier_down = !self.uplink_name.is_empty()
                    && self
                        .slots
                        .iter()
                        .find(|s| s.port.name == self.uplink_name)
                        .map(|s| !s.port.carrier)
                        .unwrap_or(false);
                if uplink_carrier_down {
                    if self.uplink_down_ms == 0 {
                        self.uplink_down_ms = now;
                    }
                } else {
                    self.uplink_down_ms = 0;
                }

                let last_ctrl = ctrl_seen_wired_ms.max(self.base_ms);
                let hold_ok = self.hold_until_ms == 0 || now >= self.hold_until_ms;
                let lost_by_timeout = now >= last_ctrl.saturating_add(BH_LOST_MS);
                let lost_by_carrier = self.uplink_down_ms != 0
                    && now >= self.uplink_down_ms.saturating_add(BH_CARRIER_MS)
                    && now >= ctrl_seen_wired_ms.saturating_add(BH_CARRIER_MS);

                if hold_ok && (lost_by_timeout || lost_by_carrier) {
                    // Mark old uplink port so it stays closed while wireless backhaul runs
                    let old_up = self.uplink_name.clone();
                    for s in &mut self.slots {
                        if !old_up.is_empty() && s.port.name == old_up {
                            s.uplink = true;
                        }
                    }
                    self.enter_state(BackhaulState::Listen, now, "wired path lost");
                }
            }
            BackhaulState::Listen => {
                // While mesh0 is closed, any frame heard through br-lan came by wire!
                if self.cfg.mode == BackhaulMode::Auto && ctrl_seen_wired_ms > self.base_ms {
                    self.go_wired(ops, now, "controller heard by wire");
                    return;
                }

                let _ = self.sync_ports(ops, now, self.guard);
                self.apply_guard(ops, now);

                // Validate zero-CAC / Issue #24 before bringing helper up
                if let Err(v) = validate_mesh0_activation(
                    self.cfg.mode,
                    false,
                    false,
                    self.cfg.channel,
                    160,
                    |ch| ops.check_dfs_state(ch),
                ) {
                    self.coex_blocks += 1;
                    self.last_violation = Some(v);
                    self.stop(ops, now);
                    return;
                }

                let m = ops.inspect_mesh0();
                if m.running && m.ifindex > 0 {
                    self.mesh_ifindex = m.ifindex;
                    self.send_probes(ops, now);
                    // Wait until controller heard over mesh0 (or wireless mode after window)
                    let heard = self.heard_mesh_ms >= self.base_ms && self.heard_mesh_ms > 0;
                    if heard {
                        let _ = self.try_activate_mesh0(ops, now);
                    }
                } else if self.ensure_ms == 0
                    || now >= self.ensure_ms.saturating_add(BH_STEP_MS)
                {
                    self.ensure_ms = now;
                    let _ = ops.run_helper(true, self.cfg.channel);
                }
            }
            BackhaulState::Active => {
                let m = ops.inspect_mesh0();
                if !m.running || !m.attached || !m.isolated || m.ifindex != self.mesh_ifindex {
                    self.go_listen(ops, now, "mesh0 state changed");
                    return;
                }
                if self.heard_mesh_ms > 0
                    && now >= self.heard_mesh_ms.saturating_add(BH_LOST_MS)
                {
                    self.go_listen(ops, now, "controller lost on mesh0");
                    return;
                }

                let _ = self.sync_ports(ops, now, true);
                self.send_probes(ops, now);

                // Open wired ports ONLY after echo-free BH_WINDOW_MS (3000 ms)
                for s in &mut self.slots {
                    if s.user_isolated {
                        continue;
                    }
                    if !s.open && s.is_free(now) {
                        if Self::set_slot_shut(ops, s, false) {
                            s.open = true;
                        }
                    } else if s.open && !s.is_free(now) {
                        let _ = Self::close_slot(ops, s, now);
                    }
                }
            }
        }
    }
}
