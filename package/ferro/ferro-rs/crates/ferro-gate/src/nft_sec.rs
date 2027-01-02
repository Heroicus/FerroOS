// SPDX-License-Identifier: GPL-2.0-only
//! 100% kernel-native `nftables` IPS & multi-stage Port Knocking (0 resident daemon,
//! 0 NFLOG/netlink dependency).
//!
//! OpenWrt `fw4` layout:
//! - `/etc/nftables.d/96-ferro-gate-sec.nft`:
//!   Included by `fw4` INSIDE `table inet fw4 { ... }` — declares sets ONLY (no outer
//!   `table inet fw4` wrapper). Always seeds permanent LAN/loopback/link-local allowlists
//!   so LAN self-lockout is structurally impossible.
//! - `/usr/share/nftables.d/chain-pre/input_wan/96-ferro-gate-sec.nft`:
//!   Included by `fw4` at the head of `chain input_wan` BEFORE default WAN drop. Guards
//!   every IPS drop/meter rule with `ip saddr != @ferro_ips_allow_v4` (never `return`s out
//!   of `input_wan`!). Processes multi-stage Port Knocking in strictly REVERSE order so a
//!   single packet can never advance multiple stages.
//! - `/usr/share/nftables.d/chain-pre/forward_wan/96-ferro-gate-sec.nft`:
//!   Written only when `ips_enabled` is true; drops already-banned WAN IPs before DNAT
//!   forwarding to LAN hosts.

use std::collections::BTreeSet;
use std::fs;
use std::io::{self, Read};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::os::raw::c_int;
use std::os::unix::io::AsRawFd;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Mutex;
use std::time::{Duration, Instant};

use ferro_common::atomic_io::write_atomic;
use ferro_common::json::JsonValue;
use ferro_common::tx::resolve_sysroot_path;
use ferro_sys::json::JsonWriter;
use ferro_sys::libc_ffi::{
    fcntl, poll, pollfd, EINTR, F_GETFL, F_SETFL, O_NONBLOCK, POLLERR, POLLHUP, POLLIN,
};

use crate::config::{GateConfig, SecConfig};

pub const NFT_SETS_SNIPPET_PATH: &str = "/etc/nftables.d/96-ferro-gate-sec.nft";
pub const NFT_INPUT_WAN_SNIPPET_PATH: &str =
    "/usr/share/nftables.d/chain-pre/input_wan/96-ferro-gate-sec.nft";
pub const NFT_FORWARD_WAN_SNIPPET_PATH: &str =
    "/usr/share/nftables.d/chain-pre/forward_wan/96-ferro-gate-sec.nft";

/// Permanent RFC1918 + loopback IPv4 allowlist — makes LAN self-lockout impossible.
pub const BUILTIN_ALLOW_V4: &[&str] = &[
    "127.0.0.0/8",
    "10.0.0.0/8",
    "172.16.0.0/12",
    "192.168.0.0/16",
];

/// Permanent loopback + link-local + ULA IPv6 allowlist — makes LAN self-lockout impossible.
pub const BUILTIN_ALLOW_V6: &[&str] = &["::1/128", "fe80::/10", "fc00::/7"];

const CMD_TIMEOUT_MS: u64 = 15_000;
const SHORT_CMD_TIMEOUT_MS: u64 = 5_000;
const MAX_BAN_TTL_SEC: u32 = 86_400 * 7;
const DEFAULT_BAN_TTL_SEC: u32 = 3600;

static APPLY_LOCK: Mutex<()> = Mutex::new(());
static CHK_SEQ: AtomicU64 = AtomicU64::new(1);

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct NftEntry {
    pub ip: String,
    pub family: String,
    pub expires_sec: u64,
    pub packets: u64,
    pub bytes: u64,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SecLiveStatus {
    pub ips_active: bool,
    pub knock_active: bool,
    pub banned: Vec<NftEntry>,
    pub knocked: Vec<NftEntry>,
}

// ============================================================================
// Pure snippet rendering (zero I/O, deterministic, injection-free)
// ============================================================================

/// Partition validated user allowlist entries into canonical IPv4 and IPv6 strings,
/// always prefixed with permanent built-in loopback/RFC1918/link-local/ULA CIDRs.
fn build_allowlists(allowlist: &[String]) -> (Vec<String>, Vec<String>) {
    let mut v4: Vec<String> = BUILTIN_ALLOW_V4.iter().map(|s| (*s).to_string()).collect();
    let mut v6: Vec<String> = BUILTIN_ALLOW_V6.iter().map(|s| (*s).to_string()).collect();
    let mut seen4: BTreeSet<String> = v4.iter().cloned().collect();
    let mut seen6: BTreeSet<String> = v6.iter().cloned().collect();

    for raw in allowlist {
        let t = raw.trim();
        if t.is_empty() {
            continue;
        }
        if let Some((ip_s, pfx_s)) = t.split_once('/') {
            let Ok(pfx) = pfx_s.trim().parse::<u8>() else {
                continue;
            };
            if let Ok(ip4) = ip_s.trim().parse::<Ipv4Addr>() {
                if pfx <= 32 {
                    let norm = format!("{ip4}/{pfx}");
                    if seen4.insert(norm.clone()) {
                        v4.push(norm);
                    }
                }
            } else if let Ok(ip6) = ip_s.trim().parse::<Ipv6Addr>() {
                if pfx <= 128 {
                    let norm = format!("{ip6}/{pfx}");
                    if seen6.insert(norm.clone()) {
                        v6.push(norm);
                    }
                }
            }
        } else if let Ok(ip4) = t.parse::<Ipv4Addr>() {
            let norm = ip4.to_string();
            if seen4.insert(norm.clone()) {
                v4.push(norm);
            }
        } else if let Ok(ip6) = t.parse::<Ipv6Addr>() {
            let norm = ip6.to_string();
            if seen6.insert(norm.clone()) {
                v6.push(norm);
            }
        }
    }

    (v4, v6)
}

fn format_port_set_expr(ports: &[u16]) -> String {
    let mut uniq = BTreeSet::new();
    for &p in ports {
        if p > 0 {
            uniq.insert(p);
        }
    }
    let joined = uniq
        .into_iter()
        .map(|p| p.to_string())
        .collect::<Vec<_>>()
        .join(", ");
    format!("{{ {joined} }}")
}

/// Render `/etc/nftables.d/96-ferro-gate-sec.nft` (included INSIDE `table inet fw4` — sets ONLY).
pub fn render_sets_snippet(sec: &SecConfig) -> String {
    let (allow_v4, allow_v6) = build_allowlists(&sec.allowlist);
    let ban_ttl = sec.ban_ttl_sec.clamp(60, MAX_BAN_TTL_SEC);
    let stage_ttl = sec.knock_stage_ttl_sec.clamp(3, 120);
    let open_ttl = sec.knock_open_ttl_sec.clamp(30, 86_400);

    let mut out = String::with_capacity(2048);
    out.push_str("# FerroOS FerroGate kernel-native IPS & Port Knocking sets (fw4 table inet snippet)\n");
    out.push_str("# Managed atomically by ferro-gate — NO outer table wrapper.\n\n");

    out.push_str("set ferro_ips_allow_v4 {\n");
    out.push_str("\ttype ipv4_addr;\n");
    out.push_str("\tflags interval;\n");
    out.push_str("\tauto-merge;\n");
    out.push_str(&format!("\telements = {{ {} }};\n", allow_v4.join(", ")));
    out.push_str("}\n\n");

    out.push_str("set ferro_ips_allow_v6 {\n");
    out.push_str("\ttype ipv6_addr;\n");
    out.push_str("\tflags interval;\n");
    out.push_str("\tauto-merge;\n");
    out.push_str(&format!("\telements = {{ {} }};\n", allow_v6.join(", ")));
    out.push_str("}\n\n");

    out.push_str("set ferro_ips_ban_v4 {\n");
    out.push_str("\ttype ipv4_addr;\n");
    out.push_str("\tflags dynamic, timeout;\n");
    out.push_str("\tsize 4096;\n");
    out.push_str(&format!("\ttimeout {ban_ttl}s;\n"));
    out.push_str("\tcounter;\n");
    out.push_str("}\n\n");

    out.push_str("set ferro_ips_ban_v6 {\n");
    out.push_str("\ttype ipv6_addr;\n");
    out.push_str("\tflags dynamic, timeout;\n");
    out.push_str("\tsize 4096;\n");
    out.push_str(&format!("\ttimeout {ban_ttl}s;\n"));
    out.push_str("\tcounter;\n");
    out.push_str("}\n");

    if sec.ips_enabled {
        let web_ports_present = sec.protected_ports.iter().any(|&p| p > 0 && p != 22);
        let rate_sets: [(&str, &str, bool); 3] = [
            ("ferro_ips_ssh_m4", "ferro_ips_ssh_m6", sec.ssh_bruteforce_limit > 0),
            (
                "ferro_ips_web_m4",
                "ferro_ips_web_m6",
                sec.web_bruteforce_limit > 0 && web_ports_present,
            ),
            ("ferro_ips_scan_m4", "ferro_ips_scan_m6", sec.port_scan_limit > 0),
        ];
        for (name4, name6, active) in rate_sets {
            if !active {
                continue;
            }
            out.push_str(&format!(
                "\nset {name4} {{\n\ttype ipv4_addr;\n\tflags dynamic, timeout;\n\tsize 4096;\n\ttimeout 2m;\n}}\n"
            ));
            out.push_str(&format!(
                "\nset {name6} {{\n\ttype ipv6_addr;\n\tflags dynamic, timeout;\n\tsize 4096;\n\ttimeout 2m;\n}}\n"
            ));
        }
    }

    if sec.knock_enabled && (2..=3).contains(&sec.knock_sequence.len()) {
        out.push_str("\nset ferro_knock_s1_v4 {\n");
        out.push_str("\ttype ipv4_addr;\n");
        out.push_str("\tflags dynamic, timeout;\n");
        out.push_str("\tsize 1024;\n");
        out.push_str(&format!("\ttimeout {stage_ttl}s;\n"));
        out.push_str("}\n\n");

        out.push_str("set ferro_knock_s1_v6 {\n");
        out.push_str("\ttype ipv6_addr;\n");
        out.push_str("\tflags dynamic, timeout;\n");
        out.push_str("\tsize 1024;\n");
        out.push_str(&format!("\ttimeout {stage_ttl}s;\n"));
        out.push_str("}\n");

        if sec.knock_sequence.len() == 3 {
            out.push_str("\nset ferro_knock_s2_v4 {\n");
            out.push_str("\ttype ipv4_addr;\n");
            out.push_str("\tflags dynamic, timeout;\n");
            out.push_str("\tsize 1024;\n");
            out.push_str(&format!("\ttimeout {stage_ttl}s;\n"));
            out.push_str("}\n\n");

            out.push_str("set ferro_knock_s2_v6 {\n");
            out.push_str("\ttype ipv6_addr;\n");
            out.push_str("\tflags dynamic, timeout;\n");
            out.push_str("\tsize 1024;\n");
            out.push_str(&format!("\ttimeout {stage_ttl}s;\n"));
            out.push_str("}\n");
        }

        out.push_str("\nset ferro_knock_allow_v4 {\n");
        out.push_str("\ttype ipv4_addr;\n");
        out.push_str("\tflags dynamic, timeout;\n");
        out.push_str("\tsize 1024;\n");
        out.push_str(&format!("\ttimeout {open_ttl}s;\n"));
        out.push_str("}\n\n");

        out.push_str("set ferro_knock_allow_v6 {\n");
        out.push_str("\ttype ipv6_addr;\n");
        out.push_str("\tflags dynamic, timeout;\n");
        out.push_str("\tsize 1024;\n");
        out.push_str(&format!("\ttimeout {open_ttl}s;\n"));
        out.push_str("}\n");
    }

    out
}

/// Render `/usr/share/nftables.d/chain-pre/input_wan/96-ferro-gate-sec.nft`
/// (bare rules included inside `chain input_wan` BEFORE default WAN drop).
pub fn render_input_wan_snippet(sec: &SecConfig) -> String {
    let ban_ttl = sec.ban_ttl_sec.clamp(60, MAX_BAN_TTL_SEC);
    let stage_ttl = sec.knock_stage_ttl_sec.clamp(3, 120);
    let open_ttl = sec.knock_open_ttl_sec.clamp(30, 86_400);

    let mut out = String::with_capacity(2048);
    out.push_str("# FerroOS FerroGate kernel-native IPS & Port Knocking (chain-pre input_wan)\n");
    out.push_str("# Guarded with != @ferro_ips_allow_v{4,6}; NEVER returns out of input_wan.\n\n");

    if sec.ips_enabled {
        // 1. Immediately drop banned IPs (guarded against allowlist so LAN self-lockout is impossible)
        out.push_str(
            "ip saddr != @ferro_ips_allow_v4 ip saddr @ferro_ips_ban_v4 counter drop comment \"ferro-ips-drop-v4\"\n",
        );
        out.push_str(
            "ip6 saddr != @ferro_ips_allow_v6 ip6 saddr @ferro_ips_ban_v6 counter drop comment \"ferro-ips-drop-v6\"\n",
        );

        // 2. SSH brute-force bounded dynamic rate set (port 22)
        if sec.ssh_bruteforce_limit > 0 {
            let n = sec.ssh_bruteforce_limit;
            out.push_str(&format!(
                "tcp dport 22 ct state new ip saddr != @ferro_ips_allow_v4 add @ferro_ips_ssh_m4 {{ ip saddr limit rate over {n}/minute burst {n} packets }} add @ferro_ips_ban_v4 {{ ip saddr timeout {ban_ttl}s }} counter drop comment \"ferro-ips-ssh-v4\"\n"
            ));
            out.push_str(&format!(
                "tcp dport 22 ct state new ip6 saddr != @ferro_ips_allow_v6 add @ferro_ips_ssh_m6 {{ ip6 saddr limit rate over {n}/minute burst {n} packets }} add @ferro_ips_ban_v6 {{ ip6 saddr timeout {ban_ttl}s }} counter drop comment \"ferro-ips-ssh-v6\"\n"
            ));
        }

        // 3. Web / protected non-22 ports bounded dynamic rate set
        let web_ports: Vec<u16> = sec
            .protected_ports
            .iter()
            .copied()
            .filter(|&p| p > 0 && p != 22)
            .collect();
        if sec.web_bruteforce_limit > 0 && !web_ports.is_empty() {
            let n = sec.web_bruteforce_limit;
            let pset = format_port_set_expr(&web_ports);
            out.push_str(&format!(
                "tcp dport {pset} ct state new ip saddr != @ferro_ips_allow_v4 add @ferro_ips_web_m4 {{ ip saddr limit rate over {n}/minute burst {n} packets }} add @ferro_ips_ban_v4 {{ ip saddr timeout {ban_ttl}s }} counter drop comment \"ferro-ips-web-v4\"\n"
            ));
            out.push_str(&format!(
                "tcp dport {pset} ct state new ip6 saddr != @ferro_ips_allow_v6 add @ferro_ips_web_m6 {{ ip6 saddr limit rate over {n}/minute burst {n} packets }} add @ferro_ips_ban_v6 {{ ip6 saddr timeout {ban_ttl}s }} counter drop comment \"ferro-ips-web-v6\"\n"
            ));
        }
    }

    // 4. Multi-stage Port Knocking (placed BEFORE port-scan meter so knocking never trips scan ban)
    if sec.knock_enabled
        && (2..=3).contains(&sec.knock_sequence.len())
        && !sec.knock_target_ports.is_empty()
    {
        let tgt_set = format_port_set_expr(&sec.knock_target_ports);
        out.push_str(&format!(
            "ip saddr @ferro_knock_allow_v4 tcp dport {tgt_set} ct state new counter accept comment \"ferro-knock-accept-v4\"\n"
        ));
        out.push_str(&format!(
            "ip6 saddr @ferro_knock_allow_v6 tcp dport {tgt_set} ct state new counter accept comment \"ferro-knock-accept-v6\"\n"
        ));

        // Process stages strictly in REVERSE order so one packet can never advance multiple stages!
        if sec.knock_sequence.len() == 3 {
            let p1 = sec.knock_sequence[0];
            let p2 = sec.knock_sequence[1];
            let p3 = sec.knock_sequence[2];
            // Final stage (p3): s2 -> allow
            out.push_str(&format!(
                "tcp dport {p3} ct state new ip saddr @ferro_knock_s2_v4 add @ferro_knock_allow_v4 {{ ip saddr timeout {open_ttl}s }} delete @ferro_knock_s2_v4 {{ ip saddr }} counter drop comment \"ferro-knock-s3-v4\"\n"
            ));
            out.push_str(&format!(
                "tcp dport {p3} ct state new ip6 saddr @ferro_knock_s2_v6 add @ferro_knock_allow_v6 {{ ip6 saddr timeout {open_ttl}s }} delete @ferro_knock_s2_v6 {{ ip6 saddr }} counter drop comment \"ferro-knock-s3-v6\"\n"
            ));
            // Middle stage (p2): s1 -> s2
            out.push_str(&format!(
                "tcp dport {p2} ct state new ip saddr @ferro_knock_s1_v4 add @ferro_knock_s2_v4 {{ ip saddr timeout {stage_ttl}s }} delete @ferro_knock_s1_v4 {{ ip saddr }} counter drop comment \"ferro-knock-s2-v4\"\n"
            ));
            out.push_str(&format!(
                "tcp dport {p2} ct state new ip6 saddr @ferro_knock_s1_v6 add @ferro_knock_s2_v6 {{ ip6 saddr timeout {stage_ttl}s }} delete @ferro_knock_s1_v6 {{ ip6 saddr }} counter drop comment \"ferro-knock-s2-v6\"\n"
            ));
            // Stage 1 (p1): -> s1 (explicit meta nfproto for table inet)
            out.push_str(&format!(
                "meta nfproto ipv4 tcp dport {p1} ct state new add @ferro_knock_s1_v4 {{ ip saddr timeout {stage_ttl}s }} counter drop comment \"ferro-knock-s1-v4\"\n"
            ));
            out.push_str(&format!(
                "meta nfproto ipv6 tcp dport {p1} ct state new add @ferro_knock_s1_v6 {{ ip6 saddr timeout {stage_ttl}s }} counter drop comment \"ferro-knock-s1-v6\"\n"
            ));
        } else {
            let p1 = sec.knock_sequence[0];
            let p2 = sec.knock_sequence[1];
            // Final stage (p2): s1 -> allow
            out.push_str(&format!(
                "tcp dport {p2} ct state new ip saddr @ferro_knock_s1_v4 add @ferro_knock_allow_v4 {{ ip saddr timeout {open_ttl}s }} delete @ferro_knock_s1_v4 {{ ip saddr }} counter drop comment \"ferro-knock-s2-v4\"\n"
            ));
            out.push_str(&format!(
                "tcp dport {p2} ct state new ip6 saddr @ferro_knock_s1_v6 add @ferro_knock_allow_v6 {{ ip6 saddr timeout {open_ttl}s }} delete @ferro_knock_s1_v6 {{ ip6 saddr }} counter drop comment \"ferro-knock-s2-v6\"\n"
            ));
            // Stage 1 (p1): -> s1
            out.push_str(&format!(
                "meta nfproto ipv4 tcp dport {p1} ct state new add @ferro_knock_s1_v4 {{ ip saddr timeout {stage_ttl}s }} counter drop comment \"ferro-knock-s1-v4\"\n"
            ));
            out.push_str(&format!(
                "meta nfproto ipv6 tcp dport {p1} ct state new add @ferro_knock_s1_v6 {{ ip6 saddr timeout {stage_ttl}s }} counter drop comment \"ferro-knock-s1-v6\"\n"
            ));
        }
    }

    // 5. Port-scan SYN bounded dynamic rate set (placed after knock stages)
    if sec.ips_enabled && sec.port_scan_limit > 0 {
        let n = sec.port_scan_limit;
        out.push_str(&format!(
            "ct state new tcp flags syn / fin,syn,rst,ack ip saddr != @ferro_ips_allow_v4 add @ferro_ips_scan_m4 {{ ip saddr limit rate over {n}/minute burst {n} packets }} add @ferro_ips_ban_v4 {{ ip saddr timeout {ban_ttl}s }} counter drop comment \"ferro-ips-scan-v4\"\n"
        ));
        out.push_str(&format!(
            "ct state new tcp flags syn / fin,syn,rst,ack ip6 saddr != @ferro_ips_allow_v6 add @ferro_ips_scan_m6 {{ ip6 saddr limit rate over {n}/minute burst {n} packets }} add @ferro_ips_ban_v6 {{ ip6 saddr timeout {ban_ttl}s }} counter drop comment \"ferro-ips-scan-v6\"\n"
        ));
    }

    out
}

/// Render `/usr/share/nftables.d/chain-pre/forward_wan/96-ferro-gate-sec.nft`
/// (only emitted when `ips_enabled` is true).
pub fn render_forward_wan_snippet(sec: &SecConfig) -> Option<String> {
    if !sec.ips_enabled {
        return None;
    }
    let mut out = String::with_capacity(256);
    out.push_str("# FerroOS FerroGate kernel-native IPS (chain-pre forward_wan)\n");
    out.push_str(
        "ip saddr != @ferro_ips_allow_v4 ip saddr @ferro_ips_ban_v4 counter drop comment \"ferro-ips-fwd-drop-v4\"\n",
    );
    out.push_str(
        "ip6 saddr != @ferro_ips_allow_v6 ip6 saddr @ferro_ips_ban_v6 counter drop comment \"ferro-ips-fwd-drop-v6\"\n",
    );
    Some(out)
}

/// Wrap sets + `input_wan` + `forward_wan` snippets in a temporary `table inet ferro_gate_chk`
/// suitable for `nft -c -f` dry-run syntax/semantic verification before live commit.
pub fn render_nft_check_wrapper(sec: &SecConfig) -> String {
    let sets = render_sets_snippet(sec);
    let input_wan = render_input_wan_snippet(sec);
    let forward_wan = render_forward_wan_snippet(sec);

    let mut out = String::with_capacity(sets.len() + input_wan.len() + 256);
    out.push_str("table inet ferro_gate_chk {\n");
    for line in sets.lines() {
        if !line.is_empty() {
            out.push('\t');
            out.push_str(line);
        }
        out.push('\n');
    }
    out.push_str("\n\tchain input_wan {\n");
    for line in input_wan.lines() {
        if !line.is_empty() {
            out.push_str("\t\t");
            out.push_str(line);
        }
        out.push('\n');
    }
    out.push_str("\t}\n");
    if let Some(fwd) = forward_wan {
        out.push_str("\n\tchain forward_wan {\n");
        for line in fwd.lines() {
            if !line.is_empty() {
                out.push_str("\t\t");
                out.push_str(line);
            }
            out.push('\n');
        }
        out.push_str("\t}\n");
    }
    out.push_str("}\n");
    out
}

// ============================================================================
// Direct binary execution helpers (ZERO shell-interpreter spawns)
// ============================================================================

fn find_bin(candidates: &[&'static str]) -> Option<&'static str> {
    candidates.iter().copied().find(|p| Path::new(p).exists())
}

fn set_fd_nonblock(fd: c_int) {
    unsafe {
        let flags = fcntl(fd, F_GETFL);
        if flags >= 0 {
            let _ = fcntl(fd, F_SETFL, flags | O_NONBLOCK);
        }
    }
}

fn drain_pipe_nonblocking<R: Read>(pipe: &mut R, dst: &mut Vec<u8>) -> bool {
    let mut chunk = [0u8; 4096];
    loop {
        match pipe.read(&mut chunk) {
            Ok(0) => return true,
            Ok(n) => dst.extend_from_slice(&chunk[..n]),
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => return false,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(_) => return true,
        }
    }
}

fn run_cmd_capture(bin: &str, args: &[&str], timeout_ms: u64) -> Result<(i32, String, String), String> {
    let mut child = Command::new(bin)
        .args(args)
        .env_remove("LD_PRELOAD")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| format!("failed spawning {bin}: {e}"))?;

    let mut out_pipe = child.stdout.take();
    let mut err_pipe = child.stderr.take();
    if let Some(ref p) = out_pipe {
        set_fd_nonblock(p.as_raw_fd());
    }
    if let Some(ref p) = err_pipe {
        set_fd_nonblock(p.as_raw_fd());
    }

    let mut out_buf = Vec::new();
    let mut err_buf = Vec::new();
    let deadline = Instant::now() + Duration::from_millis(timeout_ms.max(100));

    loop {
        let mut pfds = [
            pollfd {
                fd: out_pipe.as_ref().map(|p| p.as_raw_fd()).unwrap_or(-1),
                events: POLLIN,
                revents: 0,
            },
            pollfd {
                fd: err_pipe.as_ref().map(|p| p.as_raw_fd()).unwrap_or(-1),
                events: POLLIN,
                revents: 0,
            },
        ];

        let now = Instant::now();
        if now >= deadline {
            let _ = child.kill();
            let _ = child.wait();
            return Err(format!("{bin} timed out after {timeout_ms}ms"));
        }
        let rem_ms = (deadline - now).as_millis().min(50) as c_int;

        if pfds[0].fd >= 0 || pfds[1].fd >= 0 {
            let rc = unsafe { poll(pfds.as_mut_ptr(), 2, rem_ms) };
            if rc < 0 && io::Error::last_os_error().raw_os_error() == Some(EINTR) {
                continue;
            }
            if let Some(ref mut p) = out_pipe {
                if (pfds[0].revents & (POLLIN | POLLHUP | POLLERR)) != 0
                    && drain_pipe_nonblocking(p, &mut out_buf)
                {
                    out_pipe = None;
                }
            }
            if let Some(ref mut p) = err_pipe {
                if (pfds[1].revents & (POLLIN | POLLHUP | POLLERR)) != 0
                    && drain_pipe_nonblocking(p, &mut err_buf)
                {
                    err_pipe = None;
                }
            }
        } else {
            std::thread::sleep(Duration::from_millis(10));
        }

        match child.try_wait() {
            Ok(Some(status)) => {
                if let Some(ref mut p) = out_pipe {
                    let _ = drain_pipe_nonblocking(p, &mut out_buf);
                }
                if let Some(ref mut p) = err_pipe {
                    let _ = drain_pipe_nonblocking(p, &mut err_buf);
                }
                let code = status.code().unwrap_or(-1);
                let stdout = String::from_utf8_lossy(&out_buf).into_owned();
                let stderr = String::from_utf8_lossy(&err_buf).into_owned();
                return Ok((code, stdout, stderr));
            }
            Ok(None) => {}
            Err(e) => {
                let _ = child.kill();
                let _ = child.wait();
                return Err(format!("wait error on {bin}: {e}"));
            }
        }
    }
}

fn is_live_runtime(sysroot: Option<&Path>) -> bool {
    sysroot.is_none() && !cfg!(test) && cfg!(target_os = "linux")
}

fn nft_precheck_live(sec: &SecConfig) -> Result<(), String> {
    let nft_bin = find_bin(&["/usr/sbin/nft", "/sbin/nft"])
        .ok_or_else(|| "nft binary not found (/usr/sbin/nft)".to_string())?;
    let wrapper = render_nft_check_wrapper(sec);
    let seq = CHK_SEQ.fetch_add(1, Ordering::Relaxed);
    let tmp = PathBuf::from(format!(
        "/tmp/.ferro-gate-sec-chk-{}-{seq}.nft",
        std::process::id()
    ));
    write_atomic(&tmp, wrapper.as_bytes(), 0o600)
        .map_err(|e| format!("failed creating nft check temp file: {e}"))?;
    let tmp_s = tmp.to_string_lossy().into_owned();
    let res = run_cmd_capture(nft_bin, &["-c", "-f", &tmp_s], CMD_TIMEOUT_MS);
    let _ = fs::remove_file(&tmp);
    match res {
        Ok((0, _, _)) => Ok(()),
        Ok((code, stdout, stderr)) => {
            let detail = if !stderr.trim().is_empty() {
                stderr.trim()
            } else {
                stdout.trim()
            };
            Err(format!("nft -c -f pre-check failed (exit {code}): {detail}"))
        }
        Err(e) => Err(e),
    }
}

fn fw4_reload_live() -> Result<(), String> {
    if let Some(fw4) = find_bin(&["/sbin/fw4", "/usr/sbin/fw4"]) {
        let (code, stdout, stderr) = run_cmd_capture(fw4, &["reload"], CMD_TIMEOUT_MS)?;
        if code == 0 {
            return Ok(());
        }
        let detail = if !stderr.trim().is_empty() {
            stderr.trim()
        } else {
            stdout.trim()
        };
        return Err(format!("{fw4} reload exited {code}: {detail}"));
    }
    if Path::new("/etc/init.d/firewall").exists() {
        let (code, stdout, stderr) =
            run_cmd_capture("/etc/init.d/firewall", &["reload"], CMD_TIMEOUT_MS)?;
        if code == 0 {
            return Ok(());
        }
        let detail = if !stderr.trim().is_empty() {
            stderr.trim()
        } else {
            stdout.trim()
        };
        return Err(format!("/etc/init.d/firewall reload exited {code}: {detail}"));
    }
    Err("neither /sbin/fw4 nor /etc/init.d/firewall found on live system".to_string())
}

fn snapshot_file(path: &Path) -> Option<Vec<u8>> {
    fs::read(path).ok()
}

fn restore_snapshot(path: &Path, prev: Option<Vec<u8>>) {
    match prev {
        Some(bytes) => {
            let _ = write_atomic(path, &bytes, 0o644);
        }
        None => {
            let _ = fs::remove_file(path);
        }
    }
}

fn remove_if_exists(path: &Path) -> Result<bool, String> {
    if !path.exists() {
        return Ok(false);
    }
    fs::remove_file(path).map_err(|e| format!("failed removing {}: {e}", path.display()))?;
    Ok(true)
}

// ============================================================================
// Apply / Remove with atomic snapshot & rollback
// ============================================================================

/// Render, pre-validate (`nft -c -f` on live Linux), atomically install or remove the
/// three `fw4` snippets, and run `fw4 reload` with full rollback on any failure.
pub fn apply_nft_sec(cfg: &GateConfig, sysroot: Option<&Path>) -> Result<(), String> {
    cfg.validate()?;

    let _guard = APPLY_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let sets_path = resolve_sysroot_path(sysroot, NFT_SETS_SNIPPET_PATH);
    let input_path = resolve_sysroot_path(sysroot, NFT_INPUT_WAN_SNIPPET_PATH);
    let fwd_path = resolve_sysroot_path(sysroot, NFT_FORWARD_WAN_SNIPPET_PATH);

    let live = is_live_runtime(sysroot);

    // Pre-validate with `nft -c -f` BEFORE touching live files.
    if live && cfg.needs_nft_sec() {
        nft_precheck_live(&cfg.sec)?;
    }

    let snap_sets = snapshot_file(&sets_path);
    let snap_input = snapshot_file(&input_path);
    let snap_fwd = snapshot_file(&fwd_path);
    let had_any_before = snap_sets.is_some() || snap_input.is_some() || snap_fwd.is_some();

    let write_res: Result<(), String> = if !cfg.needs_nft_sec() {
        remove_if_exists(&sets_path)
            .and_then(|_| remove_if_exists(&input_path))
            .and_then(|_| remove_if_exists(&fwd_path))
            .map(|_| ())
    } else {
        let sets_text = render_sets_snippet(&cfg.sec);
        let input_text = render_input_wan_snippet(&cfg.sec);
        let fwd_opt = render_forward_wan_snippet(&cfg.sec);

        write_atomic(&sets_path, sets_text.as_bytes(), 0o644)
            .map_err(|e| format!("failed writing {}: {e}", sets_path.display()))
            .and_then(|()| {
                write_atomic(&input_path, input_text.as_bytes(), 0o644)
                    .map_err(|e| format!("failed writing {}: {e}", input_path.display()))
            })
            .and_then(|()| match fwd_opt {
                Some(fwd_text) => write_atomic(&fwd_path, fwd_text.as_bytes(), 0o644)
                    .map_err(|e| format!("failed writing {}: {e}", fwd_path.display())),
                None => remove_if_exists(&fwd_path).map(|_| ()),
            })
    };

    if let Err(err) = write_res {
        restore_snapshot(&sets_path, snap_sets);
        restore_snapshot(&input_path, snap_input);
        restore_snapshot(&fwd_path, snap_fwd);
        return Err(err);
    }

    // On live system, reload fw4 (only skip reload when both before and after had zero snippets).
    if live && (cfg.needs_nft_sec() || had_any_before) {
        if let Err(reload_err) = fw4_reload_live() {
            restore_snapshot(&sets_path, snap_sets);
            restore_snapshot(&input_path, snap_input);
            restore_snapshot(&fwd_path, snap_fwd);
            let _ = fw4_reload_live();
            return Err(format!("fw4 reload failed (rolled back): {reload_err}"));
        }
    }

    Ok(())
}

// ============================================================================
// Live nft set parsers (JSON primary + text fallback) & duration decoder
// ============================================================================

/// Parse an `nftables` duration token like `42m10s`, `1d2h3m4s`, `59m12s345ms`, `1h`, or `120`
/// into whole seconds. Checks `ms` before `m` so milliseconds are never misread as minutes.
pub fn parse_nft_duration_secs(raw: &str) -> u64 {
    let s = raw.trim();
    if s.is_empty() {
        return 0;
    }
    if let Ok(plain) = s.parse::<u64>() {
        return plain;
    }
    let bytes = s.as_bytes();
    let mut i = 0usize;
    let mut total: u64 = 0;

    while i < bytes.len() {
        let num_start = i;
        while i < bytes.len() && bytes[i].is_ascii_digit() {
            i += 1;
        }
        if i == num_start {
            break;
        }
        let Ok(val) = s[num_start..i].parse::<u64>() else {
            break;
        };
        let unit_start = i;
        while i < bytes.len() && bytes[i].is_ascii_alphabetic() {
            i += 1;
        }
        let unit = &s[unit_start..i];
        match unit {
            "d" | "D" => total = total.saturating_add(val.saturating_mul(86_400)),
            "h" | "H" => total = total.saturating_add(val.saturating_mul(3_600)),
            "ms" | "MS" => {
                // Sub-second remainder; ignore or round down to 0 whole seconds.
            }
            "m" | "M" => total = total.saturating_add(val.saturating_mul(60)),
            "s" | "S" | "" => total = total.saturating_add(val),
            _ => {}
        }
    }
    total
}

fn extract_json_elem_ip(val: &JsonValue) -> Option<String> {
    if let Some(s) = val.as_str() {
        return Some(s.trim().to_string());
    }
    if let Some(pfx) = val.get("prefix") {
        let addr = pfx.get_str("addr")?;
        let len = pfx.get_u64("len")?;
        return Some(format!("{addr}/{len}"));
    }
    None
}

fn extract_json_elem_counter(elem_obj: &JsonValue) -> (u64, u64) {
    if let Some(ctr) = elem_obj.get("counter") {
        let p = ctr.get_u64("packets").unwrap_or(0);
        let b = ctr.get_u64("bytes").unwrap_or(0);
        return (p, b);
    }
    if let Some(stmts) = elem_obj.get_array("stmt") {
        for st in stmts {
            if let Some(ctr) = st.get("counter") {
                let p = ctr.get_u64("packets").unwrap_or(0);
                let b = ctr.get_u64("bytes").unwrap_or(0);
                return (p, b);
            }
        }
    } else if let Some(st) = elem_obj.get("stmt") {
        if let Some(ctr) = st.get("counter") {
            let p = ctr.get_u64("packets").unwrap_or(0);
            let b = ctr.get_u64("bytes").unwrap_or(0);
            return (p, b);
        }
    }
    (0, 0)
}

fn extract_json_expires_sec(elem_obj: &JsonValue) -> u64 {
    let Some(v) = elem_obj.get("expires") else {
        return 0;
    };
    if let Some(u) = v.as_u64() {
        return u;
    }
    if let Some(f) = v.as_f64() {
        if f.is_finite() && f > 0.0 {
            return f as u64;
        }
    }
    if let Some(s) = v.as_str() {
        return parse_nft_duration_secs(s);
    }
    0
}

/// Parse `nft -j list set inet fw4 <set_name>` JSON output into `Vec<NftEntry>`.
pub fn parse_nft_set_json(raw: &str, family: &str) -> Result<Vec<NftEntry>, String> {
    let root = JsonValue::parse(raw)?;
    let arr = root
        .get_array("nftables")
        .ok_or_else(|| "missing 'nftables' array in nft JSON output".to_string())?;

    let mut out = Vec::new();
    for item in arr {
        let Some(set_obj) = item.get("set") else {
            continue;
        };
        let Some(elems) = set_obj.get_array("elem") else {
            continue;
        };
        for el in elems {
            if let Some(inner) = el.get("elem") {
                let Some(val) = inner.get("val") else {
                    continue;
                };
                let Some(ip) = extract_json_elem_ip(val) else {
                    continue;
                };
                let expires_sec = extract_json_expires_sec(inner);
                let (packets, bytes) = extract_json_elem_counter(inner);
                out.push(NftEntry {
                    ip,
                    family: family.to_string(),
                    expires_sec,
                    packets,
                    bytes,
                });
            } else if let Some(ip) = extract_json_elem_ip(el) {
                out.push(NftEntry {
                    ip,
                    family: family.to_string(),
                    expires_sec: 0,
                    packets: 0,
                    bytes: 0,
                });
            }
        }
    }
    Ok(out)
}

/// Fallback text parser for `nft list set inet fw4 <set_name>`:
/// parses `elements = { 1.2.3.4 timeout 1h expires 42m10s, 2001:db8::1 expires 30s counter packets 4 bytes 240 }`.
pub fn parse_nft_set_text(raw: &str, family: &str) -> Vec<NftEntry> {
    let Some(el_pos) = raw.find("elements") else {
        return Vec::new();
    };
    let rest = &raw[el_pos..];
    let Some(open_rel) = rest.find('{') else {
        return Vec::new();
    };
    let after_open = &rest[open_rel + 1..];
    let Some(close_rel) = after_open.find('}') else {
        return Vec::new();
    };
    let inner = &after_open[..close_rel];

    let mut out = Vec::new();
    for chunk in inner.split(',') {
        let toks: Vec<&str> = chunk.split_ascii_whitespace().collect();
        if toks.is_empty() {
            continue;
        }
        let ip_tok = toks[0].trim();
        let valid_ip = ip_tok.parse::<IpAddr>().is_ok()
            || ip_tok
                .split_once('/')
                .map(|(a, p)| a.parse::<IpAddr>().is_ok() && p.parse::<u8>().is_ok())
                .unwrap_or(false);
        if !valid_ip {
            continue;
        }
        let mut expires_sec = 0u64;
        let mut packets = 0u64;
        let mut bytes = 0u64;

        let mut idx = 1usize;
        while idx < toks.len() {
            match toks[idx] {
                "expires" if idx + 1 < toks.len() => {
                    expires_sec = parse_nft_duration_secs(toks[idx + 1]);
                    idx += 2;
                }
                "packets" if idx + 1 < toks.len() => {
                    packets = toks[idx + 1].parse::<u64>().unwrap_or(0);
                    idx += 2;
                }
                "bytes" if idx + 1 < toks.len() => {
                    bytes = toks[idx + 1].parse::<u64>().unwrap_or(0);
                    idx += 2;
                }
                _ => {
                    idx += 1;
                }
            }
        }
        out.push(NftEntry {
            ip: ip_tok.to_string(),
            family: family.to_string(),
            expires_sec,
            packets,
            bytes,
        });
    }
    out
}

/// Query a single `inet fw4` set on a live system; returns `(set_exists, entries)`.
fn query_live_set(nft_bin: &str, set_name: &str, family: &str) -> (bool, Vec<NftEntry>) {
    if let Ok((0, stdout, _)) = run_cmd_capture(
        nft_bin,
        &["-j", "list", "set", "inet", "fw4", set_name],
        SHORT_CMD_TIMEOUT_MS,
    ) {
        if let Ok(entries) = parse_nft_set_json(&stdout, family) {
            return (true, entries);
        }
    }
    if let Ok((0, stdout, _)) = run_cmd_capture(
        nft_bin,
        &["list", "set", "inet", "fw4", set_name],
        SHORT_CMD_TIMEOUT_MS,
    ) {
        return (true, parse_nft_set_text(&stdout, family));
    }
    (false, Vec::new())
}

/// Query live IPS & Port Knocking status (banned IPs, knocked IPs, and active state).
pub fn query_live_status(cfg: &GateConfig, sysroot: Option<&Path>) -> SecLiveStatus {
    if is_live_runtime(sysroot) {
        let Some(nft_bin) = find_bin(&["/usr/sbin/nft", "/sbin/nft"]) else {
            return SecLiveStatus::default();
        };
        let (b4_ok, mut banned) = query_live_set(nft_bin, "ferro_ips_ban_v4", "ipv4");
        let (b6_ok, banned_v6) = query_live_set(nft_bin, "ferro_ips_ban_v6", "ipv6");
        banned.extend(banned_v6);

        let (k4_ok, mut knocked) = query_live_set(nft_bin, "ferro_knock_allow_v4", "ipv4");
        let (k6_ok, knocked_v6) = query_live_set(nft_bin, "ferro_knock_allow_v6", "ipv6");
        knocked.extend(knocked_v6);

        return SecLiveStatus {
            ips_active: cfg.sec.ips_enabled && (b4_ok || b6_ok),
            knock_active: cfg.sec.knock_enabled && (k4_ok || k6_ok),
            banned,
            knocked,
        };
    }

    // Sysroot / test mode: derive active flags from rendered snippet files cleanly without touching host nft.
    let sets_path = resolve_sysroot_path(sysroot, NFT_SETS_SNIPPET_PATH);
    let input_path = resolve_sysroot_path(sysroot, NFT_INPUT_WAN_SNIPPET_PATH);
    let input_raw = fs::read_to_string(&input_path).unwrap_or_default();
    let sets_present = sets_path.is_file();

    SecLiveStatus {
        ips_active: cfg.sec.ips_enabled
            && sets_present
            && input_raw.contains("@ferro_ips_ban_v4"),
        knock_active: cfg.sec.knock_enabled
            && sets_present
            && input_raw.contains("@ferro_knock_allow_v4"),
        banned: Vec::new(),
        knocked: Vec::new(),
    }
}

// ============================================================================
// Manual ban / unban with strict IP validation & loopback guard
// ============================================================================

/// Validate an IP to ban (rejects invalid syntax, loopback `127.0.0.0/8` / `::1`, and
/// unspecified `0.0.0.0` / `::`) and resolve the matching `inet fw4` ban set name.
pub fn validate_ban_target_ip(ip: &str) -> Result<(IpAddr, &'static str, String), String> {
    let trimmed = ip.trim();
    let addr: IpAddr = trimmed
        .parse()
        .map_err(|_| format!("invalid IP address '{trimmed}'"))?;
    if addr.is_loopback() {
        return Err(format!("refusing to ban loopback address '{addr}'"));
    }
    if addr.is_unspecified() {
        return Err(format!("refusing to ban unspecified address '{addr}'"));
    }
    let set_name = match addr {
        IpAddr::V4(_) => "ferro_ips_ban_v4",
        IpAddr::V6(_) => "ferro_ips_ban_v6",
    };
    Ok((addr, set_name, addr.to_string()))
}

/// Validate an IP to unban and resolve the matching `inet fw4` ban set name.
pub fn validate_unban_target_ip(ip: &str) -> Result<(IpAddr, &'static str, String), String> {
    let trimmed = ip.trim();
    let addr: IpAddr = trimmed
        .parse()
        .map_err(|_| format!("invalid IP address '{trimmed}'"))?;
    let set_name = match addr {
        IpAddr::V4(_) => "ferro_ips_ban_v4",
        IpAddr::V6(_) => "ferro_ips_ban_v6",
    };
    Ok((addr, set_name, addr.to_string()))
}

/// Manually insert an IPv4 or IPv6 address into `inet fw4 ferro_ips_ban_v{4,6}` with timeout.
pub fn ban_ip(ip: &str, ttl_sec: u32, sysroot: Option<&Path>) -> Result<(), String> {
    let (_addr, set_name, canonical) = validate_ban_target_ip(ip)?;
    let ttl = if ttl_sec == 0 {
        DEFAULT_BAN_TTL_SEC
    } else {
        ttl_sec.clamp(10, MAX_BAN_TTL_SEC)
    };

    if !is_live_runtime(sysroot) {
        return Ok(());
    }

    let nft_bin = find_bin(&["/usr/sbin/nft", "/sbin/nft"])
        .ok_or_else(|| "nft binary not found (/usr/sbin/nft)".to_string())?;
    let elem = format!("{{ {canonical} timeout {ttl}s }}");
    let (code, stdout, stderr) = run_cmd_capture(
        nft_bin,
        &["add", "element", "inet", "fw4", set_name, &elem],
        SHORT_CMD_TIMEOUT_MS,
    )?;
    if code != 0 {
        let detail = if !stderr.trim().is_empty() {
            stderr.trim()
        } else {
            stdout.trim()
        };
        return Err(format!("nft add element {set_name} failed (exit {code}): {detail}"));
    }
    Ok(())
}

/// Remove an IPv4 or IPv6 address from `inet fw4 ferro_ips_ban_v{4,6}`.
pub fn unban_ip(ip: &str, sysroot: Option<&Path>) -> Result<(), String> {
    let (_addr, set_name, canonical) = validate_unban_target_ip(ip)?;

    if !is_live_runtime(sysroot) {
        return Ok(());
    }

    let nft_bin = find_bin(&["/usr/sbin/nft", "/sbin/nft"])
        .ok_or_else(|| "nft binary not found (/usr/sbin/nft)".to_string())?;
    let elem = format!("{{ {canonical} }}");
    let (code, stdout, stderr) = run_cmd_capture(
        nft_bin,
        &["delete", "element", "inet", "fw4", set_name, &elem],
        SHORT_CMD_TIMEOUT_MS,
    )?;
    if code != 0 {
        let detail = if !stderr.trim().is_empty() {
            stderr.trim()
        } else {
            stdout.trim()
        };
        return Err(format!(
            "nft delete element {set_name} failed (exit {code}): {detail}"
        ));
    }
    Ok(())
}

// ============================================================================
// CLI entrypoint (`ferro-gate sec <apply|status|ban|unban>`)
// ============================================================================

fn format_status_json(status: &SecLiveStatus) -> String {
    let mut w = JsonWriter::with_capacity(512);
    w.begin_obj();
    w.kv_bool("ok", true);
    w.kv_bool("ips_active", status.ips_active);
    w.kv_bool("knock_active", status.knock_active);
    w.key_arr("banned");
    for e in &status.banned {
        w.begin_obj();
        w.kv_str("ip", &e.ip);
        w.kv_str("family", &e.family);
        w.kv_u64("expires_sec", e.expires_sec);
        w.kv_u64("packets", e.packets);
        w.kv_u64("bytes", e.bytes);
        w.end_obj();
    }
    w.end_arr();
    w.key_arr("knocked");
    for e in &status.knocked {
        w.begin_obj();
        w.kv_str("ip", &e.ip);
        w.kv_str("family", &e.family);
        w.kv_u64("expires_sec", e.expires_sec);
        w.kv_u64("packets", e.packets);
        w.kv_u64("bytes", e.bytes);
        w.end_obj();
    }
    w.end_arr();
    w.end_obj();
    w.into_string()
}

pub fn run_sec_cli(args: &[String], sysroot: Option<&Path>) -> i32 {
    let sub = args.first().map(String::as_str).unwrap_or("");
    match sub {
        "apply" => match GateConfig::load(sysroot).and_then(|cfg| apply_nft_sec(&cfg, sysroot)) {
            Ok(()) => 0,
            Err(e) => {
                eprintln!("ferro-gate sec apply failed: {e}");
                1
            }
        },
        "status" => match GateConfig::load(sysroot) {
            Ok(cfg) => {
                let st = query_live_status(&cfg, sysroot);
                println!("{}", format_status_json(&st));
                0
            }
            Err(e) => {
                eprintln!("ferro-gate sec status failed: {e}");
                1
            }
        },
        "ban" => {
            let Some(ip) = args.get(1) else {
                eprintln!("Usage: ferro-gate sec ban <ip> [ttl_sec]");
                return 2;
            };
            let ttl = match args.get(2) {
                Some(raw) => match raw.parse::<u32>() {
                    Ok(v) if v > 0 => v,
                    _ => {
                        eprintln!("ferro-gate sec ban: invalid ttl_sec '{raw}'");
                        return 2;
                    }
                },
                None => GateConfig::load(sysroot)
                    .map(|c| c.sec.ban_ttl_sec)
                    .unwrap_or(DEFAULT_BAN_TTL_SEC),
            };
            match ban_ip(ip, ttl, sysroot) {
                Ok(()) => 0,
                Err(e) => {
                    eprintln!("ferro-gate sec ban failed: {e}");
                    1
                }
            }
        }
        "unban" => {
            let Some(ip) = args.get(1) else {
                eprintln!("Usage: ferro-gate sec unban <ip>");
                return 2;
            };
            match unban_ip(ip, sysroot) {
                Ok(()) => 0,
                Err(e) => {
                    eprintln!("ferro-gate sec unban failed: {e}");
                    1
                }
            }
        }
        _ => {
            eprintln!("Usage: ferro-gate sec <apply|status|ban <ip> [ttl]|unban <ip>>");
            2
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_sysroot(tag: &str) -> PathBuf {
        let seq = CHK_SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "ferro_gate_nft_sec_{tag}_{}_{seq}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn sets_snippet_enforces_rfc1918_and_ula_self_lockout_guard_without_table_wrapper() {
        let mut sec = SecConfig::default();
        sec.ips_enabled = true;
        sec.ban_ttl_sec = 7200;
        sec.allowlist = vec![
            "203.0.113.5".to_string(),
            "198.51.100.0/24".to_string(),
            "2001:db8:cafe::/48".to_string(),
        ];

        let sets = render_sets_snippet(&sec);
        assert!(!sets.contains("table inet fw4"), "sets snippet must NOT wrap table inet fw4");
        assert!(sets.contains("set ferro_ips_allow_v4"));
        assert!(sets.contains("127.0.0.0/8"));
        assert!(sets.contains("10.0.0.0/8"));
        assert!(sets.contains("172.16.0.0/12"));
        assert!(sets.contains("192.168.0.0/16"));
        assert!(sets.contains("203.0.113.5"));
        assert!(sets.contains("198.51.100.0/24"));
        assert!(sets.contains("set ferro_ips_allow_v6"));
        assert!(sets.contains("::1/128"));
        assert!(sets.contains("fe80::/10"));
        assert!(sets.contains("fc00::/7"));
        assert!(sets.contains("2001:db8:cafe::/48"));
        assert!(sets.contains("set ferro_ips_ban_v4"));
        assert!(sets.contains("size 4096;"));
        assert!(sets.contains("timeout 7200s;"));
        assert!(sets.contains("\tcounter;\n"), "ban sets must track per-IP packet/byte counters");
        assert!(sets.contains("set ferro_ips_ssh_m4"));
        assert!(sets.contains("set ferro_ips_ssh_m6"));
        assert!(sets.contains("set ferro_ips_web_m4"));
        assert!(sets.contains("set ferro_ips_web_m6"));
        assert!(sets.contains("set ferro_ips_scan_m4"));
        assert!(sets.contains("set ferro_ips_scan_m6"));
        assert!(sets.contains("timeout 2m;"));
        assert!(!sets.contains("ferro_knock_s1_v4"));
    }

    #[test]
    fn input_wan_never_returns_out_of_chain_and_guards_all_ips_rules() {
        let mut sec = SecConfig::default();
        sec.ips_enabled = true;
        sec.ssh_bruteforce_limit = 5;
        sec.web_bruteforce_limit = 30;
        sec.port_scan_limit = 12;
        sec.protected_ports = vec![22, 80, 443, 8443];

        let input = render_input_wan_snippet(&sec);
        assert!(
            !input.contains("counter return"),
            "must NEVER return out of input_wan (would bypass fw4 WAN drop!)"
        );
        assert!(
            !input.contains("meter "),
            "legacy unbounded nft meter must NOT be emitted (use bounded timeout dynamic sets)"
        );
        assert!(input.contains("ip saddr != @ferro_ips_allow_v4 ip saddr @ferro_ips_ban_v4 counter drop"));
        assert!(input.contains("ip6 saddr != @ferro_ips_allow_v6 ip6 saddr @ferro_ips_ban_v6 counter drop"));
        assert!(input.contains("tcp dport 22 ct state new ip saddr != @ferro_ips_allow_v4 add @ferro_ips_ssh_m4 { ip saddr limit rate over 5/minute burst 5 packets } add @ferro_ips_ban_v4"));
        assert!(input.contains("tcp dport 22 ct state new ip6 saddr != @ferro_ips_allow_v6 add @ferro_ips_ssh_m6 { ip6 saddr limit rate over 5/minute burst 5 packets } add @ferro_ips_ban_v6"));
        assert!(input.contains("tcp dport { 80, 443, 8443 } ct state new ip saddr != @ferro_ips_allow_v4 add @ferro_ips_web_m4 { ip saddr limit rate over 30/minute burst 30 packets }"));
        assert!(input.contains("ct state new tcp flags syn / fin,syn,rst,ack ip saddr != @ferro_ips_allow_v4 add @ferro_ips_scan_m4 { ip saddr limit rate over 12/minute burst 12 packets }"));

        let fwd = render_forward_wan_snippet(&sec).expect("forward_wan emitted when ips_enabled");
        assert!(fwd.contains("ip saddr != @ferro_ips_allow_v4 ip saddr @ferro_ips_ban_v4 counter drop"));
        assert!(fwd.contains("ip6 saddr != @ferro_ips_allow_v6 ip6 saddr @ferro_ips_ban_v6 counter drop"));
    }

    #[test]
    fn ban_sets_enable_counters_and_rate_sets_are_bounded_without_legacy_meters() {
        let mut sec = SecConfig::default();
        sec.ips_enabled = true;
        sec.ban_ttl_sec = 900;
        sec.ssh_bruteforce_limit = 4;
        sec.web_bruteforce_limit = 0; // disabled -> must NOT declare ferro_ips_web_m{4,6}
        sec.port_scan_limit = 20;

        let sets = render_sets_snippet(&sec);
        let ban4_start = sets.find("set ferro_ips_ban_v4").unwrap();
        let ban6_start = sets.find("set ferro_ips_ban_v6").unwrap();
        let ban4_block = &sets[ban4_start..ban6_start];
        let ban6_block = &sets[ban6_start..sets.find("set ferro_ips_ssh_m4").unwrap()];
        assert!(ban4_block.contains("counter;"));
        assert!(ban6_block.contains("counter;"));
        assert!(sets.contains("set ferro_ips_ssh_m4"));
        assert!(sets.contains("set ferro_ips_scan_m6"));
        assert!(!sets.contains("set ferro_ips_web_m4"));
        assert!(!sets.contains("set ferro_ips_web_m6"));

        let input = render_input_wan_snippet(&sec);
        assert!(!input.contains("meter "));
        assert!(input.contains("add @ferro_ips_ssh_m4"));
        assert!(input.contains("add @ferro_ips_scan_m6"));
        assert!(!input.contains("ferro_ips_web_m4"));
    }

    #[test]
    fn knock_2stage_and_3stage_emit_reverse_order_rules_and_matching_sets() {
        // 3-stage knock
        let mut sec3 = SecConfig::default();
        sec3.knock_enabled = true;
        sec3.knock_sequence = vec![11111, 22222, 33333];
        sec3.knock_stage_ttl_sec = 12;
        sec3.knock_open_ttl_sec = 300;
        sec3.knock_target_ports = vec![22, 8443];

        let sets3 = render_sets_snippet(&sec3);
        assert!(sets3.contains("set ferro_knock_s1_v4"));
        assert!(sets3.contains("set ferro_knock_s1_v6"));
        assert!(sets3.contains("set ferro_knock_s2_v4"));
        assert!(sets3.contains("set ferro_knock_s2_v6"));
        assert!(sets3.contains("set ferro_knock_allow_v4"));
        assert!(sets3.contains("timeout 12s;"));
        assert!(sets3.contains("timeout 300s;"));

        let in3 = render_input_wan_snippet(&sec3);
        let pos_accept = in3.find("@ferro_knock_allow_v4 tcp dport { 22, 8443 }").unwrap();
        let pos_s3 = in3.find("tcp dport 33333 ct state new ip saddr @ferro_knock_s2_v4").unwrap();
        let pos_s2 = in3.find("tcp dport 22222 ct state new ip saddr @ferro_knock_s1_v4").unwrap();
        let pos_s1 = in3.find("meta nfproto ipv4 tcp dport 11111 ct state new add @ferro_knock_s1_v4").unwrap();
        assert!(pos_accept < pos_s3 && pos_s3 < pos_s2 && pos_s2 < pos_s1, "3-stage knock must be in reverse order!");
        assert!(in3.contains("delete @ferro_knock_s2_v4 { ip saddr } counter drop"));
        assert!(in3.contains("delete @ferro_knock_s1_v6 { ip6 saddr } counter drop"));
        assert!(render_forward_wan_snippet(&sec3).is_none());

        // 2-stage knock
        let mut sec2 = sec3.clone();
        sec2.knock_sequence = vec![41000, 42000];
        let sets2 = render_sets_snippet(&sec2);
        assert!(sets2.contains("set ferro_knock_s1_v4"));
        assert!(!sets2.contains("set ferro_knock_s2_v4"), "2-stage knock must NOT create s2 set");
        let in2 = render_input_wan_snippet(&sec2);
        let pos2_s2 = in2.find("tcp dport 42000 ct state new ip saddr @ferro_knock_s1_v4 add @ferro_knock_allow_v4").unwrap();
        let pos2_s1 = in2.find("meta nfproto ipv4 tcp dport 41000 ct state new add @ferro_knock_s1_v4").unwrap();
        assert!(pos2_s2 < pos2_s1, "2-stage knock must be in reverse order!");
        assert!(in2.contains("tcp dport 42000 ct state new ip6 saddr @ferro_knock_s1_v6 add @ferro_knock_allow_v6"));
    }

    #[test]
    fn apply_and_disable_writes_and_cleans_all_three_files_in_sysroot() {
        let root = test_sysroot("apply_clean");
        let mut cfg = GateConfig::default();
        cfg.sec.ips_enabled = true;
        cfg.sec.knock_enabled = true;

        apply_nft_sec(&cfg, Some(&root)).unwrap();
        let p_sets = resolve_sysroot_path(Some(&root), NFT_SETS_SNIPPET_PATH);
        let p_in = resolve_sysroot_path(Some(&root), NFT_INPUT_WAN_SNIPPET_PATH);
        let p_fwd = resolve_sysroot_path(Some(&root), NFT_FORWARD_WAN_SNIPPET_PATH);
        assert!(p_sets.is_file());
        assert!(p_in.is_file());
        assert!(p_fwd.is_file());

        let live = query_live_status(&cfg, Some(&root));
        assert!(live.ips_active);
        assert!(live.knock_active);

        // Disable IPS only -> forward_wan removed, sets + input_wan kept for knock
        cfg.sec.ips_enabled = false;
        apply_nft_sec(&cfg, Some(&root)).unwrap();
        assert!(p_sets.is_file());
        assert!(p_in.is_file());
        assert!(!p_fwd.exists());
        let live2 = query_live_status(&cfg, Some(&root));
        assert!(!live2.ips_active);
        assert!(live2.knock_active);

        // Disable BOTH -> all 3 files removed cleanly!
        cfg.sec.knock_enabled = false;
        apply_nft_sec(&cfg, Some(&root)).unwrap();
        assert!(!p_sets.exists());
        assert!(!p_in.exists());
        assert!(!p_fwd.exists());

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn nft_json_and_text_set_parsers_decode_entries_counters_and_durations() {
        assert_eq!(parse_nft_duration_secs("42m10s"), 2530);
        assert_eq!(parse_nft_duration_secs("1d2h3m4s"), 93_784);
        assert_eq!(parse_nft_duration_secs("59m12s345ms"), 3_552);
        assert_eq!(parse_nft_duration_secs("300ms"), 0);
        assert_eq!(parse_nft_duration_secs("180"), 180);

        let json_sample = r#"{
            "nftables": [
                {"metainfo": {"version": "1.0.9", "json_schema_version": 1}},
                {"set": {
                    "family": "inet", "name": "ferro_ips_ban_v4", "table": "fw4", "type": "ipv4_addr",
                    "elem": [
                        {"elem": {"val": "203.0.113.42", "timeout": 3600, "expires": 2530, "stmt": [{"counter": {"packets": 14, "bytes": 840}}]}},
                        {"elem": {"val": "198.51.100.7", "expires": 120.75, "counter": {"packets": 3, "bytes": 180}}},
                        "192.0.2.9"
                    ]
                }}
            ]
        }"#;
        let parsed_j = parse_nft_set_json(json_sample, "ipv4").unwrap();
        assert_eq!(parsed_j.len(), 3);
        assert_eq!(parsed_j[0], NftEntry { ip: "203.0.113.42".into(), family: "ipv4".into(), expires_sec: 2530, packets: 14, bytes: 840 });
        assert_eq!(parsed_j[1], NftEntry { ip: "198.51.100.7".into(), family: "ipv4".into(), expires_sec: 120, packets: 3, bytes: 180 });
        assert_eq!(parsed_j[2].ip, "192.0.2.9");

        let text_sample = r#"table inet fw4 {
            set ferro_ips_ban_v4 {
                type ipv4_addr
                flags dynamic,timeout
                elements = { 1.2.3.4 timeout 1h expires 42m10s,
                             203.0.113.5 timeout 1h expires 59m12s345ms counter packets 10 bytes 600 }
            }
        }"#;
        let parsed_t = parse_nft_set_text(text_sample, "ipv4");
        assert_eq!(parsed_t.len(), 2);
        assert_eq!(parsed_t[0].ip, "1.2.3.4");
        assert_eq!(parsed_t[0].expires_sec, 2530);
        assert_eq!(parsed_t[1].ip, "203.0.113.5");
        assert_eq!(parsed_t[1].expires_sec, 3552);
        assert_eq!(parsed_t[1].packets, 10);
        assert_eq!(parsed_t[1].bytes, 600);
    }

    #[test]
    fn ban_ip_validates_strictly_and_blocks_loopback_while_selecting_family_set() {
        let root = test_sysroot("ban_guard");
        assert!(ban_ip("not-an-ip", 600, Some(&root)).is_err());
        assert!(ban_ip("127.0.0.1", 600, Some(&root)).is_err());
        assert!(ban_ip("127.1.2.3", 600, Some(&root)).is_err());
        assert!(ban_ip("::1", 600, Some(&root)).is_err());
        assert!(ban_ip("0.0.0.0", 600, Some(&root)).is_err());

        let (_, set4, ip4) = validate_ban_target_ip("203.0.113.99").unwrap();
        assert_eq!(set4, "ferro_ips_ban_v4");
        assert_eq!(ip4, "203.0.113.99");
        let (_, set6, ip6) = validate_ban_target_ip("2001:0db8::0001").unwrap();
        assert_eq!(set6, "ferro_ips_ban_v6");
        assert_eq!(ip6, "2001:db8::1");

        assert!(ban_ip("203.0.113.99", 600, Some(&root)).is_ok());
        assert!(unban_ip("203.0.113.99", Some(&root)).is_ok());
        assert!(unban_ip("bad-ip", Some(&root)).is_err());

        // CLI round-trip in sysroot
        let mut cfg = GateConfig::default();
        cfg.sec.ips_enabled = true;
        cfg.save(Some(&root)).unwrap();
        assert_eq!(run_sec_cli(&["apply".to_string()], Some(&root)), 0);
        assert_eq!(run_sec_cli(&["status".to_string()], Some(&root)), 0);
        assert_eq!(run_sec_cli(&["ban".to_string(), "203.0.113.9".to_string(), "300".to_string()], Some(&root)), 0);
        assert_eq!(run_sec_cli(&["ban".to_string(), "127.0.0.1".to_string()], Some(&root)), 1);
        assert_eq!(run_sec_cli(&["unban".to_string(), "203.0.113.9".to_string()], Some(&root)), 0);
        assert_eq!(run_sec_cli(&["unknown".to_string()], Some(&root)), 2);

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn check_wrapper_contains_table_and_both_chains() {
        let mut sec = SecConfig::default();
        sec.ips_enabled = true;
        sec.knock_enabled = true;
        let chk = render_nft_check_wrapper(&sec);
        assert!(chk.starts_with("table inet ferro_gate_chk {"));
        assert!(chk.contains("chain input_wan {"));
        assert!(chk.contains("chain forward_wan {"));
        assert!(chk.contains("set ferro_ips_ban_v4"));
        assert!(chk.contains("set ferro_knock_allow_v6"));
    }

    #[test]
    fn run_cmd_capture_drains_large_stdout_and_stderr_without_deadlock() {
        // Generate ~160 KB stdout + stderr concurrently (exceeds 64 KB pipe buffer)
        let script = "i=0; while [ $i -lt 5000 ]; do printf '0123456789abcdef0123456789abcdef\\n'; i=$((i+1)); done; printf 'err_line\\n' >&2";
        let (code, stdout, stderr) =
            run_cmd_capture("/bin/sh", &["-c", script], 5_000).unwrap();
        assert_eq!(code, 0);
        assert_eq!(stdout.len(), 5000 * 33);
        assert_eq!(stderr, "err_line\n");
    }
}
