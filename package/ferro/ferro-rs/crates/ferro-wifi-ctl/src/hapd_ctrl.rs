// SPDX-License-Identifier: GPL-2.0-only
//! Pure-Rust non-blocking `AF_UNIX SOCK_DGRAM` control client for `/var/run/hostapd/<ifname>`.
//!
//! Supports `STATUS`, `STA-FIRST`, `STA-NEXT`, `ATTACH`/`DETACH`, `SET_NEIGHBOR` (hex SSID),
//! `REMOVE_NEIGHBOR`, `BSS_TM_REQ`, `REQ_BEACON`, `CHAN_SWITCH`, `DEAUTHENTICATE`, and
//! `DISASSOCIATE`, with automatic client socket cleanup on [`Drop`].

use std::collections::{BTreeMap, VecDeque};
use std::fs;
use std::io;
use std::os::unix::fs::{lchown, MetadataExt, PermissionsExt};
use std::os::unix::io::{AsRawFd, RawFd};
use std::os::unix::net::UnixDatagram;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use ferro_sys::libc_ffi::{poll, pollfd, EINTR, POLLIN};

pub const DEFAULT_HAPD_CTRL_DIRS: &[&str] =
    &["/var/run/hostapd", "/tmp/run/hostapd", "/run/hostapd"];
pub const DEFAULT_HAPD_CLIENT_DIR: &str = "/tmp";
const DEFAULT_TIMEOUT_MS: u64 = 1000;

static CLIENT_SEQ: AtomicU64 = AtomicU64::new(0);

/// Lowercase hex encoding for 802.11 SSIDs (immune to spaces, quotes, and UTF-8 bytes in `SET_NEIGHBOR`).
pub fn ssid_to_hex(ssid: &str) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let bytes = ssid.as_bytes();
    let n = bytes.len().min(32);
    let mut out = String::with_capacity(n * 2);
    for &b in &bytes[..n] {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

/// Neighbor candidate entry for `BSS_TM_REQ`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BtmNeighbor {
    pub bssid: String,
    pub bssid_info: u32,
    pub op_class: u8,
    pub channel: u8,
    pub phy_type: u8,
}

/// Format a 13+ byte raw 802.11k Neighbor Report hex body (`6B BSSID + 4B LE bssid_info + 1B op_class +
/// 1B channel + 1B phy_type + optional subelements`) into hostapd `ctrl_iface` `BSS_TM_REQ` syntax:
/// `<bssid>,0x<info:08x>,<op_class>,<channel>,<phy_type>[,<subelems>]`.
pub fn format_btm_neighbor_from_nr_hex(nr_hex: &str) -> Option<String> {
    let trimmed = nr_hex.trim();
    if trimmed.len() < 26 || (trimmed.len() & 1) != 0 || !trimmed.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    let mut bytes = [0u8; 13];
    for (i, slot) in bytes.iter_mut().enumerate() {
        *slot = u8::from_str_radix(&trimmed[i * 2..i * 2 + 2], 16).ok()?;
    }
    let bssid_info = u32::from_le_bytes([bytes[6], bytes[7], bytes[8], bytes[9]]);
    let op_class = bytes[10];
    let channel = bytes[11];
    let phy_type = bytes[12];
    let subelems = trimmed[26..].to_ascii_lowercase();
    let mut out = format!(
        "{:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x},0x{bssid_info:08x},{op_class},{channel},{phy_type}",
        bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5]
    );
    if !subelems.is_empty() {
        out.push(',');
        out.push_str(&subelems);
    }
    Some(out)
}

/// Parameters for an 802.11v `BSS_TM_REQ` command.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BssTmRequest {
    pub sta_mac: String,
    pub disassoc_imminent: bool,
    pub disassoc_timer: u16,
    pub abridged: bool,
    pub pref: bool,
    pub neighbors: Vec<BtmNeighbor>,
}

/// Non-blocking `AF_UNIX SOCK_DGRAM` client connected to a single `hostapd` control socket.
pub struct HapdCtrlClient {
    sock: UnixDatagram,
    local_path: Option<PathBuf>,
    ifname: String,
    attached: bool,
    timeout_ms: u64,
    pending_events: VecDeque<String>,
}

impl HapdCtrlClient {
    /// Connect to an explicit `hostapd` control socket path, binding a unique temporary client
    /// socket under `client_dir` (automatically unlinked on [`Drop`]).
    pub fn connect(ctrl_path: &Path, client_dir: &Path) -> io::Result<Self> {
        let ifname = ctrl_path
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("unknown")
            .to_string();
        fs::create_dir_all(client_dir)?;
        let seq = CLIENT_SEQ.fetch_add(1, Ordering::Relaxed);
        let local_path = client_dir.join(format!("ferro-hapd-{}-{seq}.sock", std::process::id()));
        let _ = fs::remove_file(&local_path);
        let sock = UnixDatagram::bind(&local_path)?;
        configure_client_socket_permissions(&local_path, ctrl_path);
        if let Err(e) = sock.connect(ctrl_path) {
            let _ = fs::remove_file(&local_path);
            return Err(e);
        }
        sock.set_nonblocking(true)?;
        Ok(Self {
            sock,
            local_path: Some(local_path),
            ifname,
            attached: false,
            timeout_ms: DEFAULT_TIMEOUT_MS,
            pending_events: VecDeque::new(),
        })
    }

    /// Connect to `/var/run/hostapd/<ifname>` (checking OpenWrt `/var/run`, `/tmp/run`, `/run`).
    pub fn connect_ifname(ifname: &str) -> io::Result<Self> {
        let mut last_err = None;
        for dir in DEFAULT_HAPD_CTRL_DIRS {
            let p = Path::new(dir).join(ifname);
            if p.exists() {
                match Self::connect(&p, Path::new(DEFAULT_HAPD_CLIENT_DIR)) {
                    Ok(c) => return Ok(c),
                    Err(e) => last_err = Some(e),
                }
            }
        }
        Err(last_err.unwrap_or_else(|| {
            io::Error::new(
                io::ErrorKind::NotFound,
                format!("hostapd control socket for '{ifname}' not found"),
            )
        }))
    }

    /// Wrap an already-connected `UnixDatagram` (e.g. from `UnixDatagram::pair()` in unit tests).
    pub fn from_datagram(ifname: impl Into<String>, sock: UnixDatagram) -> io::Result<Self> {
        sock.set_nonblocking(true)?;
        Ok(Self {
            sock,
            local_path: None,
            ifname: ifname.into(),
            attached: false,
            timeout_ms: DEFAULT_TIMEOUT_MS,
            pending_events: VecDeque::new(),
        })
    }

    pub fn ifname(&self) -> &str {
        &self.ifname
    }

    pub fn local_socket_path(&self) -> Option<&Path> {
        self.local_path.as_deref()
    }

    pub fn set_timeout_ms(&mut self, timeout_ms: u64) {
        self.timeout_ms = timeout_ms.max(10);
    }

    fn wait_readable(&self, timeout_ms: u64) -> io::Result<bool> {
        let mut pfd = pollfd {
            fd: self.sock.as_raw_fd(),
            events: POLLIN,
            revents: 0,
        };
        let timeout_i32 = timeout_ms.min(i32::MAX as u64) as i32;
        loop {
            let rc = unsafe { poll(&mut pfd, 1, timeout_i32) };
            if rc < 0 {
                let err = io::Error::last_os_error();
                if err.raw_os_error() == Some(EINTR) {
                    continue;
                }
                return Err(err);
            }
            return Ok(rc > 0 && (pfd.revents & POLLIN) != 0);
        }
    }

    /// Send a raw command and wait up to `timeout_ms` for its non-event response.
    /// Any unsolicited `<N>...` event messages received while waiting are buffered in
    /// `pending_events` so callers can retrieve them via [`Self::poll_events`].
    pub fn request(&mut self, cmd: &str) -> io::Result<String> {
        self.sock.send(cmd.as_bytes())?;
        let mut buf = [0u8; 4096];
        let deadline_ms = ferro_sys::libc_ffi::monotonic_ms().saturating_add(self.timeout_ms);
        loop {
            match self.sock.recv(&mut buf) {
                Ok(n) => {
                    let text = String::from_utf8_lossy(&buf[..n]).into_owned();
                    if is_unsolicited_event(&text) {
                        self.pending_events.push_back(text);
                        continue;
                    }
                    return Ok(text);
                }
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                    let now = ferro_sys::libc_ffi::monotonic_ms();
                    if now >= deadline_ms {
                        return Err(io::Error::new(
                            io::ErrorKind::TimedOut,
                            format!("hostapd command '{cmd}' timed out"),
                        ));
                    }
                    let rem = deadline_ms - now;
                    if !self.wait_readable(rem)? {
                        return Err(io::Error::new(
                            io::ErrorKind::TimedOut,
                            format!("hostapd command '{cmd}' timed out"),
                        ));
                    }
                }
                Err(e) => return Err(e),
            }
        }
    }

    fn expect_ok(&mut self, cmd: &str) -> io::Result<()> {
        let resp = self.request(cmd)?;
        if resp.trim_start().starts_with("OK") {
            Ok(())
        } else {
            Err(io::Error::other(format!(
                "hostapd '{cmd}' returned: {}",
                resp.trim()
            )))
        }
    }

    pub fn attach(&mut self) -> io::Result<()> {
        self.expect_ok("ATTACH")?;
        self.attached = true;
        Ok(())
    }

    pub fn detach(&mut self) -> io::Result<()> {
        if !self.attached {
            return Ok(());
        }
        let res = self.expect_ok("DETACH");
        self.attached = false;
        res
    }

    /// Drain all currently queued and non-blocking readable unsolicited hostapd events.
    pub fn poll_events(&mut self) -> io::Result<Vec<String>> {
        let mut out: Vec<String> = self.pending_events.drain(..).collect();
        let mut buf = [0u8; 4096];
        loop {
            match self.sock.recv(&mut buf) {
                Ok(n) if n > 0 => {
                    out.push(String::from_utf8_lossy(&buf[..n]).into_owned());
                }
                Ok(_) => break,
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
                Err(e) => return Err(e),
            }
        }
        Ok(out)
    }

    pub fn status(&mut self) -> io::Result<BTreeMap<String, String>> {
        let raw = self.request("STATUS")?;
        Ok(parse_kv_lines(&raw))
    }

    pub fn sta_first(&mut self) -> io::Result<Option<(String, BTreeMap<String, String>)>> {
        let raw = self.request("STA-FIRST")?;
        Ok(parse_sta_reply(&raw))
    }

    pub fn sta_next(
        &mut self,
        prev_mac: &str,
    ) -> io::Result<Option<(String, BTreeMap<String, String>)>> {
        let raw = self.request(&format!("STA-NEXT {prev_mac}"))?;
        Ok(parse_sta_reply(&raw))
    }

    pub fn all_stations(&mut self) -> io::Result<Vec<(String, BTreeMap<String, String>)>> {
        let mut out = Vec::new();
        let Some((mut cur_mac, cur_kv)) = self.sta_first()? else {
            return Ok(out);
        };
        out.push((cur_mac.clone(), cur_kv));
        for _ in 0..512 {
            let Some((next_mac, next_kv)) = self.sta_next(&cur_mac)? else {
                break;
            };
            if next_mac == cur_mac || out.iter().any(|(m, _)| m == &next_mac) {
                break;
            }
            cur_mac = next_mac.clone();
            out.push((next_mac, next_kv));
        }
        Ok(out)
    }

    /// Push an 802.11k neighbor report (`SET_NEIGHBOR <bssid> ssid=<hex_ssid> nr=<nr_hex>`).
    pub fn set_neighbor(&mut self, bssid: &str, ssid: &str, nr_hex: &str) -> io::Result<()> {
        let hex_ssid = ssid_to_hex(ssid);
        let cmd = format!("SET_NEIGHBOR {bssid} ssid={hex_ssid} nr={nr_hex}");
        self.expect_ok(&cmd)
    }

    pub fn remove_neighbor(&mut self, bssid: &str) -> io::Result<()> {
        let cmd = format!("REMOVE_NEIGHBOR {bssid}");
        self.expect_ok(&cmd)
    }

    pub fn bss_tm_req(&mut self, req: &BssTmRequest) -> io::Result<()> {
        let mut cmd = format!(
            "BSS_TM_REQ {} disassoc_imminent={} disassoc_timer={} abridged={} pref={}",
            req.sta_mac,
            u8::from(req.disassoc_imminent),
            if req.disassoc_imminent {
                req.disassoc_timer
            } else {
                0
            },
            u8::from(req.abridged),
            u8::from(req.pref),
        );
        for n in &req.neighbors {
            cmd.push_str(&format!(
                " neighbor={},0x{:08x},{},{},{}",
                n.bssid, n.bssid_info, n.op_class, n.channel, n.phy_type
            ));
        }
        self.expect_ok(&cmd)
    }

    /// Send an active 802.11k Beacon Request (`REQ_BEACON`), returning the dialog token (`1..=255`).
    pub fn req_beacon(
        &mut self,
        sta_mac: &str,
        op_class: u8,
        channel: u8,
        ssid: &str,
    ) -> io::Result<u8> {
        let hex_ssid = ssid_to_hex(ssid);
        let ssid_len = hex_ssid.len() / 2;
        let cmd = format!(
            "REQ_BEACON {sta_mac} {op_class:02x}{channel:02x}0000640001ffffffffffff00{ssid_len:02x}{hex_ssid}020100"
        );
        let resp = self.request(&cmd)?;
        let tok: u32 = resp.trim().parse().map_err(|_| {
            io::Error::other(format!("REQ_BEACON rejected: {}", resp.trim()))
        })?;
        if (1..=255).contains(&tok) {
            Ok(tok as u8)
        } else {
            Err(io::Error::other(format!(
                "REQ_BEACON returned invalid token: {tok}"
            )))
        }
    }

    /// Trigger an 802.11h Channel Switch Announcement (`CHAN_SWITCH`).
    pub fn chan_switch(
        &mut self,
        cs_count: u8,
        freq_mhz: u32,
        bandwidth_mhz: Option<u32>,
        center_freq1: Option<u32>,
        mode_flag: Option<&str>,
    ) -> io::Result<()> {
        let mut cmd = format!("CHAN_SWITCH {cs_count} {freq_mhz}");
        if let Some(bw) = bandwidth_mhz {
            cmd.push_str(&format!(" bandwidth={bw}"));
        }
        if let Some(cf1) = center_freq1 {
            cmd.push_str(&format!(" center_freq1={cf1}"));
        }
        if let Some(flag) = mode_flag {
            if !flag.is_empty() {
                cmd.push(' ');
                cmd.push_str(flag);
            }
        }
        self.expect_ok(&cmd)
    }

    pub fn deauthenticate(&mut self, sta_mac: &str, reason: u16) -> io::Result<()> {
        let cmd = format!("DEAUTHENTICATE {sta_mac} reason={reason}");
        self.expect_ok(&cmd)
    }

    pub fn disassociate(&mut self, sta_mac: &str, reason: u16) -> io::Result<()> {
        let cmd = format!("DISASSOCIATE {sta_mac} reason={reason}");
        self.expect_ok(&cmd)
    }
}

impl AsRawFd for HapdCtrlClient {
    fn as_raw_fd(&self) -> RawFd {
        self.sock.as_raw_fd()
    }
}

impl Drop for HapdCtrlClient {
    fn drop(&mut self) {
        if self.attached {
            let _ = self.sock.send(b"DETACH");
            self.attached = false;
        }
        if let Some(ref p) = self.local_path {
            let _ = fs::remove_file(p);
        }
    }
}

fn is_unsolicited_event(msg: &str) -> bool {
    let b = msg.as_bytes();
    b.len() >= 3 && b[0] == b'<' && b[1].is_ascii_digit() && b[2] == b'>'
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct SocketPermPlan {
    chgrp_gid: Option<u32>,
    mode: u32,
    fallback_mode: u32,
}

/// Decide group ownership and permissions for a local client datagram socket so a peer
/// `hostapd` running under another uid/gid (e.g. OpenWrt `ujail` `network:network`) can
/// send replies and unsolicited monitor events back without `EACCES`, while keeping
/// `0o600` when both endpoints run under the same uid.
fn plan_client_socket_permissions(
    local_uid: u32,
    local_gid: u32,
    remote_uid: Option<u32>,
    remote_gid: Option<u32>,
) -> SocketPermPlan {
    let Some(r_uid) = remote_uid else {
        return SocketPermPlan {
            chgrp_gid: None,
            mode: 0o600,
            fallback_mode: 0o600,
        };
    };
    let r_gid = remote_gid.unwrap_or(0);

    if r_uid == local_uid {
        return SocketPermPlan {
            chgrp_gid: None,
            mode: 0o600,
            fallback_mode: 0o600,
        };
    }

    if r_gid != 0 {
        if r_gid == local_gid {
            SocketPermPlan {
                chgrp_gid: None,
                mode: 0o660,
                fallback_mode: 0o660,
            }
        } else if local_uid == 0 {
            SocketPermPlan {
                chgrp_gid: Some(r_gid),
                mode: 0o660,
                fallback_mode: 0o666,
            }
        } else {
            SocketPermPlan {
                chgrp_gid: None,
                mode: 0o666,
                fallback_mode: 0o666,
            }
        }
    } else {
        SocketPermPlan {
            chgrp_gid: None,
            mode: 0o666,
            fallback_mode: 0o666,
        }
    }
}

fn apply_client_socket_plan<F>(local_path: &Path, plan: SocketPermPlan, chgrp_fn: F)
where
    F: FnOnce(&Path, u32) -> io::Result<()>,
{
    let effective_mode = match plan.chgrp_gid {
        Some(gid) => match chgrp_fn(local_path, gid) {
            Ok(()) => plan.mode,
            Err(_) => plan.fallback_mode,
        },
        None => plan.mode,
    };
    let _ = fs::set_permissions(local_path, fs::Permissions::from_mode(effective_mode));
}

fn configure_client_socket_permissions(local_path: &Path, ctrl_path: &Path) {
    let Ok(local_meta) = fs::symlink_metadata(local_path) else {
        let _ = fs::set_permissions(local_path, fs::Permissions::from_mode(0o600));
        return;
    };
    let remote_meta = fs::metadata(ctrl_path).ok();
    let plan = plan_client_socket_permissions(
        local_meta.uid(),
        local_meta.gid(),
        remote_meta.as_ref().map(MetadataExt::uid),
        remote_meta.as_ref().map(MetadataExt::gid),
    );
    apply_client_socket_plan(local_path, plan, |p, gid| lchown(p, None, Some(gid)));
}

pub fn parse_kv_lines(raw: &str) -> BTreeMap<String, String> {
    let mut map = BTreeMap::new();
    for line in raw.lines() {
        if let Some((k, v)) = line.split_once('=') {
            map.insert(k.trim().to_string(), v.trim().to_string());
        }
    }
    map
}

fn parse_sta_reply(raw: &str) -> Option<(String, BTreeMap<String, String>)> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.starts_with("FAIL") || trimmed.starts_with("UNKNOWN") {
        return None;
    }
    let mut lines = trimmed.lines();
    let mac = lines.next()?.trim().to_ascii_lowercase();
    if mac.len() != 17 || mac.matches(':').count() != 5 {
        return None;
    }
    let mut kv = BTreeMap::new();
    for line in lines {
        if let Some((k, v)) = line.split_once('=') {
            kv.insert(k.trim().to_string(), v.trim().to_string());
        }
    }
    Some((mac, kv))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::thread;

    #[test]
    fn ssid_hex_encoding_handles_spaces_and_utf8() {
        assert_eq!(ssid_to_hex("Ferro 7"), "466572726f2037");
        assert_eq!(ssid_to_hex("家WiFi"), "e5aeb657694669");
    }

    #[test]
    fn hapd_ctrl_socketpair_all_commands_and_event_buffering() {
        let (cli_sock, srv_sock) = UnixDatagram::pair().expect("socketpair");
        let server = thread::spawn(move || {
            let mut buf = [0u8; 4096];
            loop {
                let Ok(n) = srv_sock.recv(&mut buf) else {
                    break;
                };
                if n == 0 {
                    break;
                }
                let cmd = std::str::from_utf8(&buf[..n]).unwrap();
                if cmd == "STATUS" {
                    let _ = srv_sock.send(b"state=ENABLED\nfreq=5180\nchannel=36\n");
                } else if cmd == "STA-FIRST" {
                    let _ = srv_sock.send(
                        b"a6:b0:4d:f6:ae:e0\nsignal=-52\nrx_bytes=12345\nconnected_time=99\n",
                    );
                } else if cmd == "STA-NEXT a6:b0:4d:f6:ae:e0" {
                    let _ = srv_sock.send(b"");
                } else if cmd == "ATTACH" {
                    // Inject an unsolicited event right before OK!
                    let _ = srv_sock.send(b"<3>AP-STA-CONNECTED a6:b0:4d:f6:ae:e0");
                    let _ = srv_sock.send(b"OK\n");
                } else if cmd.starts_with("SET_NEIGHBOR ") {
                    assert!(cmd.contains("ssid=466572726f2037"));
                    assert!(cmd.contains("nr=0211223344550608260080240e"));
                    let _ = srv_sock.send(b"OK\n");
                } else if cmd == "REMOVE_NEIGHBOR 02:11:22:33:44:55" {
                    let _ = srv_sock.send(b"OK\n");
                } else if cmd.starts_with("BSS_TM_REQ a6:b0:4d:f6:ae:e0 ") {
                    assert!(cmd.contains("disassoc_imminent=0 disassoc_timer=0 abridged=1 pref=1"));
                    assert!(cmd.contains("neighbor=02:11:22:33:44:55,0x00260806,128,36,14"));
                    let _ = srv_sock.send(b"OK\n");
                } else if cmd.starts_with("REQ_BEACON a6:b0:4d:f6:ae:e0 ") {
                    let _ = srv_sock.send(b"7\n");
                } else if cmd.starts_with("CHAN_SWITCH 5 5200") {
                    assert!(cmd.contains("bandwidth=160"));
                    assert!(cmd.contains("center_freq1=5250"));
                    let _ = srv_sock.send(b"OK\n");
                } else if cmd == "DEAUTHENTICATE a6:b0:4d:f6:ae:e0 reason=5" {
                    let _ = srv_sock.send(b"OK\n");
                } else if cmd == "DISASSOCIATE a6:b0:4d:f6:ae:e0 reason=8" {
                    let _ = srv_sock.send(b"OK\n");
                } else if cmd == "DETACH" {
                    let _ = srv_sock.send(b"OK\n");
                    break;
                } else {
                    panic!("unexpected hostapd command: {cmd}");
                }
            }
        });

        let mut cli = HapdCtrlClient::from_datagram("zte-mld0", cli_sock).unwrap();
        let st = cli.status().unwrap();
        assert_eq!(st.get("state").map(String::as_str), Some("ENABLED"));
        assert_eq!(st.get("freq").map(String::as_str), Some("5180"));

        let stas = cli.all_stations().unwrap();
        assert_eq!(stas.len(), 1);
        assert_eq!(stas[0].0, "a6:b0:4d:f6:ae:e0");
        assert_eq!(stas[0].1.get("signal").map(String::as_str), Some("-52"));

        cli.attach().unwrap();
        let evs = cli.poll_events().unwrap();
        assert_eq!(evs, vec!["<3>AP-STA-CONNECTED a6:b0:4d:f6:ae:e0"]);

        cli.set_neighbor("02:11:22:33:44:55", "Ferro 7", "0211223344550608260080240e")
            .unwrap();
        cli.remove_neighbor("02:11:22:33:44:55").unwrap();

        cli.bss_tm_req(&BssTmRequest {
            sta_mac: "a6:b0:4d:f6:ae:e0".into(),
            disassoc_imminent: false,
            disassoc_timer: 100,
            abridged: true,
            pref: true,
            neighbors: vec![BtmNeighbor {
                bssid: "02:11:22:33:44:55".into(),
                bssid_info: 0x0026_0806,
                op_class: 128,
                channel: 36,
                phy_type: 14,
            }],
        })
        .unwrap();

        let tok = cli.req_beacon("a6:b0:4d:f6:ae:e0", 128, 36, "Ferro 7").unwrap();
        assert_eq!(tok, 7);

        cli.chan_switch(5, 5200, Some(160), Some(5250), Some("eht"))
            .unwrap();
        cli.deauthenticate("a6:b0:4d:f6:ae:e0", 5).unwrap();
        cli.disassociate("a6:b0:4d:f6:ae:e0", 8).unwrap();
        cli.detach().unwrap();

        server.join().unwrap();
    }

    #[test]
    fn hapd_ctrl_drop_unlinks_client_socket_file() {
        let dir = std::env::temp_dir().join(format!(
            "ferro-hapd-drop-{}-{}",
            std::process::id(),
            CLIENT_SEQ.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir_all(&dir).unwrap();
        let srv_path = dir.join("phy0.1-ap0");
        let _srv = UnixDatagram::bind(&srv_path).unwrap();

        let local_path = {
            let cli = HapdCtrlClient::connect(&srv_path, &dir).unwrap();
            let lp = cli.local_socket_path().unwrap().to_path_buf();
            assert!(lp.exists(), "client socket file must exist while connected");
            lp
        };
        assert!(
            !local_path.exists(),
            "client socket file must be unlinked automatically on Drop"
        );
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn hapd_ctrl_client_socket_permissions_and_mode_selection() {
        // 1. Root zmeshd (0:0) -> ujail hostapd network:network (101:101):
        //    chgrp to 101 + 0o660 (falling back to 0o666 if lchown fails)
        assert_eq!(
            plan_client_socket_permissions(0, 0, Some(101), Some(101)),
            SocketPermPlan {
                chgrp_gid: Some(101),
                mode: 0o660,
                fallback_mode: 0o666,
            }
        );

        // 2. Root (0:0) -> remote non-root uid with gid 0 (101:0): 0o666 fallback
        assert_eq!(
            plan_client_socket_permissions(0, 0, Some(101), Some(0)),
            SocketPermPlan {
                chgrp_gid: None,
                mode: 0o666,
                fallback_mode: 0o666,
            }
        );

        // 3. Same uid (root->root or test user->self): least-privileged 0o600
        assert_eq!(
            plan_client_socket_permissions(0, 0, Some(0), Some(0)),
            SocketPermPlan {
                chgrp_gid: None,
                mode: 0o600,
                fallback_mode: 0o600,
            }
        );
        assert_eq!(
            plan_client_socket_permissions(501, 20, Some(501), Some(20)),
            SocketPermPlan {
                chgrp_gid: None,
                mode: 0o600,
                fallback_mode: 0o600,
            }
        );

        // 4. Non-root already sharing remote's non-zero gid: 0o660 without chown
        assert_eq!(
            plan_client_socket_permissions(1000, 101, Some(101), Some(101)),
            SocketPermPlan {
                chgrp_gid: None,
                mode: 0o660,
                fallback_mode: 0o660,
            }
        );

        // 5. Non-root with different uid & gid: cannot chown -> 0o666
        assert_eq!(
            plan_client_socket_permissions(1000, 1000, Some(101), Some(101)),
            SocketPermPlan {
                chgrp_gid: None,
                mode: 0o666,
                fallback_mode: 0o666,
            }
        );

        // 6. Remote metadata unavailable: conservative 0o600
        assert_eq!(
            plan_client_socket_permissions(0, 0, None, None),
            SocketPermPlan {
                chgrp_gid: None,
                mode: 0o600,
                fallback_mode: 0o600,
            }
        );

        // 7. Live filesystem check: same-uid connect keeps 0o600, and apply_client_socket_plan
        //    sets 0o660 when chgrp succeeds vs 0o666 when chgrp fails.
        let dir = std::env::temp_dir().join(format!(
            "ferro-hapd-perm-{}-{}",
            std::process::id(),
            CLIENT_SEQ.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir_all(&dir).unwrap();
        let srv_path = dir.join("zte-mld0");
        let _srv = UnixDatagram::bind(&srv_path).unwrap();

        let cli = HapdCtrlClient::connect(&srv_path, &dir).unwrap();
        let lp = cli.local_socket_path().unwrap().to_path_buf();
        let mode_same_uid = fs::symlink_metadata(&lp).unwrap().mode() & 0o777;
        assert_eq!(mode_same_uid, 0o600);

        let root_to_network = plan_client_socket_permissions(0, 0, Some(101), Some(101));
        let mut chgrp_called_gid = None;
        apply_client_socket_plan(&lp, root_to_network, |_, gid| {
            chgrp_called_gid = Some(gid);
            Ok(())
        });
        assert_eq!(chgrp_called_gid, Some(101));
        assert_eq!(fs::symlink_metadata(&lp).unwrap().mode() & 0o777, 0o660);

        apply_client_socket_plan(&lp, root_to_network, |_, _| {
            Err(io::Error::new(io::ErrorKind::PermissionDenied, "EPERM"))
        });
        assert_eq!(fs::symlink_metadata(&lp).unwrap().mode() & 0o777, 0o666);

        drop(cli);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn btm_neighbor_from_nr_hex_formats_13_bytes_and_subelems() {
        assert_eq!(
            format_btm_neighbor_from_nr_hex("0211223344550608260080240e").as_deref(),
            Some("02:11:22:33:44:55,0x00260806,128,36,14")
        );
        assert_eq!(
            format_btm_neighbor_from_nr_hex("AABBCCDDEEFF010203047324070301FF").as_deref(),
            Some("aa:bb:cc:dd:ee:ff,0x04030201,115,36,7,0301ff")
        );
        assert_eq!(format_btm_neighbor_from_nr_hex("deadbeef"), None);
        assert_eq!(format_btm_neighbor_from_nr_hex("zz11223344550608260080240e"), None);
    }
}
