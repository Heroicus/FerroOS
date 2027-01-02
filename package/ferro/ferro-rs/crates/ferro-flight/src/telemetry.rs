// SPDX-License-Identifier: GPL-2.0-only
//! Bounded, address-free details accompanying the fixed 128-byte flight frames.
//! No subprocesses, persistent writes or synthesized samples. Raw device names,
//! peer addresses and WCIDs never enter the history or its JSON representation.

use std::collections::BTreeMap;
use std::fs::{self, File};
use std::io::{BufRead, BufReader, Read};
use std::path::{Path, PathBuf};

use ferro_sys::json::JsonWriter;

use crate::blackbox::{RawBlackboxInput, RESET_MLD_PS, RESET_PPU_RED, RESET_WOE_PUNT};

const MAX_CORES: usize = 8;
const MAX_PATHS: usize = 12;
const MAX_LINKS: usize = 4;
const MAX_WCIDS: usize = 128;
const MAX_SLOTS: usize = 32;
const Q_COUNTERS: [(&str, &str, &str); 5] = [
    ("ps_gate:", "errors", "ps_gate_error_delta"),
    ("ps_gate:", "stale", "ps_gate_stale_delta"),
    ("ps_drain:", "deferred", "ps_deferred_delta"),
    ("ps_drain:", "expired", "ps_expired_delta"),
    ("ps_drain:", "forced", "ps_forced_delta"),
];
const MAX_SAMPLE_GAP_MS: u64 = 12_000;
const RESET_SOURCE: u32 = 1 << 7;
const RESET_STATION: u32 = 1 << 8;
const RESET_NETDEV: u32 = 1 << 9;
const RESET_CORE: u32 = 1 << 10;
const REASONS: [&str; 11] = [
    "none",
    "eligible",
    "ps",
    "drain",
    "wait_link",
    "wait_key",
    "wait_slot",
    "stale",
    "retry",
    "disabled",
    "other",
];

fn opt(w: &mut JsonWriter, name: &str, value: Option<u64>) {
    if let Some(n) = value {
        w.kv_u64(name, n);
    } else {
        w.kv_null(name);
    }
}

fn field<'a>(line: &'a str, name: &str) -> Option<&'a str> {
    line.split_ascii_whitespace().find_map(|tok| {
        let (k, v) = tok.split_once('=')?;
        (k == name).then_some(v)
    })
}

fn number(line: &str, name: &str) -> Option<u64> {
    field(line, name)?.parse().ok()
}

fn bit(line: &str, name: &str) -> Option<bool> {
    match field(line, name)? {
        "0" => Some(false),
        "1" => Some(true),
        _ => None,
    }
}

/// One missed, reversed, oversized or incomplete observation starts a fresh
/// baseline. A zero is only meaningful between two comparable observations.
fn diff(now: Option<u64>, old: Option<u64>, mask: &mut u32, flag: u32) -> Option<u64> {
    let n = now?;
    let p = old?;
    if n < p {
        *mask |= flag;
    }
    n.checked_sub(p)
}

fn rate(bytes: Option<u64>, ms: Option<u64>) -> Option<u64> {
    Some(bytes?.saturating_mul(8) / ms?)
}

fn add(sum: &mut Option<u64>, val: Option<u64>) {
    *sum = sum.zip(val).and_then(|(s, n)| s.checked_add(n));
}

fn bounded_read<'a>(path: &Path, limit: usize, buf: &'a mut String) -> Option<&'a str> {
    buf.clear();
    File::open(path)
        .ok()?
        .take((limit + 1) as u64)
        .read_to_string(buf)
        .ok()?;
    (!buf.is_empty() && buf.len() <= limit).then_some(buf.as_str())
}

#[derive(Default, Clone, Copy)]
struct CpuTicks {
    total: u64,
    idle: u64,
    sirq: u64,
}

fn ticks(line: &str) -> Option<CpuTicks> {
    // guest and guest_nice are already included in user/nice.
    let mut a = [0u64; 8];
    let mut n = 0;
    for (i, tok) in line.split_ascii_whitespace().skip(1).take(8).enumerate() {
        a[i] = tok.parse().ok()?;
        n += 1;
    }
    if n < 7 {
        return None;
    }
    Some(CpuTicks {
        total: a.iter().try_fold(0u64, |x, v| x.checked_add(*v))?,
        idle: a[3].checked_add(a[4])?,
        sirq: a[6],
    })
}

#[derive(Clone, Debug)]
struct CpuLoad {
    index: usize,
    busy: u16,
    soft: u16,
}

fn cpu_load(index: usize, n: CpuTicks, p: CpuTicks, mask: &mut u32) -> Option<CpuLoad> {
    if n.total < p.total || n.idle < p.idle || n.sirq < p.sirq {
        *mask |= RESET_CORE;
        return None;
    }
    let t = n.total - p.total;
    if t == 0 {
        return None;
    }
    let pct = |a: u64| (a.saturating_mul(1000) / t).min(1000) as u16;
    Some(CpuLoad {
        index,
        busy: pct(t.saturating_sub(n.idle - p.idle)),
        soft: pct(n.sirq - p.sirq),
    })
}

#[derive(Clone, Debug)]
struct NetRate {
    slot: usize,
    primary: bool,
    kind: &'static str,
    rx: Option<u64>,
    tx: Option<u64>,
}

#[derive(Default, Clone, Copy)]
struct Output {
    id: u16,
    generation: Option<u64>,
    wcid: Option<u16>,
    programmed: bool,
    ps: Option<bool>,
    punt: Option<u64>,
    bytes: Option<u64>,
    drops: Option<u64>,
    ps_errors: Option<u64>,
}

#[derive(Default)]
struct Wifi {
    enabled: Option<bool>,
    mode: Option<&'static str>,
    trap: Option<u64>,
    outputs: Vec<Output>,
}

fn parse_wifi(text: &str) -> Option<Wifi> {
    let mut info = Wifi::default();
    for line in text.lines().map(str::trim) {
        if line.starts_with("mld_output=") {
            if info.outputs.len() >= MAX_SLOTS {
                return None;
            }
            let id = number(line, "mld_output")?.try_into().ok()?;
            if info.outputs.iter().any(|o| o.id == id) {
                return None;
            }
            info.outputs.push(Output {
                id,
                generation: number(line, "gen"),
                wcid: number(line, "wcid")
                    .and_then(|v| u16::try_from(v).ok())
                    .filter(|v| *v != u16::MAX),
                programmed: bit(line, "programmed")?,
                ps: bit(line, "ps"),
                punt: number(line, "punt_tx"),
                bytes: number(line, "punt_bytes"),
                drops: number(line, "dropped"),
                ps_errors: number(line, "ps_errors"),
            });
        } else if let Some(on) = bit(line, "woe_enabled") {
            info.enabled = Some(on);
            info.trap = number(line, "trap64_tx");
            let allowed = [
                "woe-hw-d16",
                "idm-direct-d15",
                "linux-sw-only",
                "zfp-idm-direct",
                "zfp-woe-mtk",
                "zfp-woe-qca",
                "zfp-wifi",
            ];
            info.mode = allowed
                .into_iter()
                .find(|&m| Some(m) == field(line, "mode"));
        }
    }
    (info.enabled.is_some() || !info.outputs.is_empty()).then_some(info)
}

fn red(text: &str) -> Option<[u64; 2]> {
    let line = text
        .lines()
        .map(str::trim)
        .find(|l| l.starts_with("red "))?;
    let (_, right) = line.split_once("c0=")?;
    let (_, counts) = right.split_once("(dn=")?;
    let (dn, rest) = counts.split_once(",up=")?;
    let (up, _) = rest.split_once(')')?;
    Some([
        dn.parse::<u16>().ok()? as u64,
        up.parse::<u16>().ok()? as u64,
    ])
}

fn sec(text: &str) -> Option<[u64; 3]> {
    // rfc4106(gcm(aes)) enqueued completed bytes errors fallbacks ...
    let mut row = text
        .lines()
        .map(str::split_ascii_whitespace)
        .find(|r| r.clone().next() == Some("rfc4106(gcm(aes))"))?
        .skip(1);
    let _queued = row.next()?.parse::<u64>().ok()?;
    let complete = row.next()?.parse().ok()?;
    let _bytes = row.next()?.parse::<u64>().ok()?;
    Some([
        complete,
        row.next()?.parse().ok()?,
        row.next()?.parse().ok()?,
    ])
}

const STA_COUNTERS: [&str; 8] = [
    "sta_hw",
    "sta_host",
    "ps_sync_sleep",
    "ps_sync_wake",
    "stat2",
    "no_try",
    "data_txs",
    "hw_cross_band",
];
const STA_DELTAS: [&str; 8] = [
    "hw_free_delta",
    "host_free_delta",
    "sleep_delta",
    "wake_delta",
    "stat2_delta",
    "no_try_delta",
    "data_txs_delta",
    "hw_cross_band_delta",
];

#[derive(Clone, Copy)]
struct Station {
    band: u8,
    link: u8,
    counters: [Option<u64>; 8],
}

#[derive(Debug, Clone, Default)]
struct Link {
    band: u8,
    link: u8,
    stations: u16,
    setup: Option<u64>,
    powersave: Option<u64>,
    requested: Option<u64>,
    programmed: Option<u64>,
    reason_counts: [u16; REASONS.len()],
    delta: [Option<u64>; 8],
}

#[derive(Default, Clone, Debug)]
pub struct FrameDetails {
    span_ms: Option<u64>,
    source_changed: u32,
    counter_decreased: u32,
    observation_gap: bool,
    cores: Vec<CpuLoad>,
    paths: Vec<NetRate>,
    paths_truncated: bool,
    woe: Option<bool>,
    mode: Option<&'static str>,
    outputs: Option<u64>,
    hardware_slots: Option<u64>,
    ps_slots: Option<u64>,
    trap_delta: Option<u64>,
    punt_bytes_delta: Option<u64>,
    mld_drop_delta: Option<u64>,
    sec_error_delta: Option<u64>,
    red_delta: [Option<u64>; 2],
    queue_delta: [Option<u64>; 5],
    queue_lag: Option<u64>,
    tcf_pending: Option<u64>,
    members: Option<Vec<Link>>,
}

impl FrameDetails {
    pub(crate) fn add_counter_flags(&mut self, mask: u32) {
        self.counter_decreased |= mask & !self.source_changed;
    }
    pub fn write_json(&self, w: &mut JsonWriter) {
        w.key_obj("detail");
        w.kv_u64("version", 1);
        opt(w, "interval_ms", self.span_ms);
        w.kv_bool("observation_gap", self.observation_gap);
        w.kv_u64("source_changed_mask", self.source_changed as u64);
        w.kv_u64("counter_decreased_mask", self.counter_decreased as u64);
        w.key_arr("cpu");
        for c in &self.cores {
            w.begin_obj();
            w.kv_u64("core", c.index as u64);
            w.kv_f64("busy_pct", c.busy as f64 / 10.0, 1);
            w.kv_f64("softirq_pct", c.soft as f64 / 10.0, 1);
            w.end_obj();
        }
        w.end_arr();
        w.kv_bool("interfaces_truncated", self.paths_truncated);
        w.key_arr("interfaces");
        for n in &self.paths {
            w.begin_obj();
            w.kv_u64("slot", n.slot as u64);
            w.kv_bool("primary", n.primary);
            w.kv_str("kind", n.kind);
            opt(w, "rx_kbps", n.rx);
            opt(w, "tx_kbps", n.tx);
            w.end_obj();
        }
        w.end_arr();
        if let Some(b) = self.woe {
            w.kv_bool("woe_enabled", b);
        } else {
            w.kv_null("woe_enabled");
        }
        w.kv_opt_str("wifi_path", self.mode);
        opt(w, "mld_outputs", self.outputs);
        opt(w, "mld_programmed", self.hardware_slots);
        opt(w, "mld_ps_active", self.ps_slots);
        opt(w, "idm_trap64_tx_delta", self.trap_delta);
        opt(w, "idm_punt_bytes_delta", self.punt_bytes_delta);
        opt(w, "mld_drop_delta", self.mld_drop_delta);
        opt(w, "sec_error_delta", self.sec_error_delta);
        opt(w, "red_down_delta", self.red_delta[0]);
        opt(w, "red_up_delta", self.red_delta[1]);
        opt(w, "lagging_queues", self.queue_lag);
        opt(w, "tcf_pending", self.tcf_pending);
        for ((_, _, name), delta) in Q_COUNTERS.iter().zip(self.queue_delta) {
            opt(w, name, delta);
        }
        if let Some(links) = &self.members {
            w.key_arr("mlo_links");
            for l in links {
                w.begin_obj();
                w.kv_u64("link_id", l.link as u64);
                w.kv_u64("band_index", l.band as u64);
                w.kv_u64("members", l.stations as u64);
                opt(w, "setup_members", l.setup);
                opt(w, "ps_members", l.powersave);
                opt(w, "direct_requested", l.requested);
                opt(w, "direct_programmed", l.programmed);
                for (key, delta) in STA_DELTAS.iter().zip(l.delta) {
                    opt(w, key, delta);
                }
                w.key_obj("direct_reasons");
                for (&name, count) in REASONS.iter().zip(l.reason_counts) {
                    if count > 0 {
                        w.kv_u64(name, count as u64);
                    }
                }
                w.end_obj();
                // WOE TX_FREE completions and TXS samples are neither ACKs nor byte counters.
                w.kv_null("tx_kbps");
                w.kv_null("rx_kbps");
                w.end_obj();
            }
            w.end_arr();
        } else {
            w.kv_null("mlo_links");
        }
        w.end_obj();
    }
}

// Temporary state contains interface names only for matching consecutive samples.
// Permanent output uses session-local numerical slots, never interface names.
#[derive(Default)]
pub struct LiveSampler {
    root: PathBuf,
    buf: String,
    last_ms: Option<u64>,
    cpu: [Option<CpuTicks>; MAX_CORES + 1],
    ports: BTreeMap<String, (usize, u64, u64)>,
    next_slot: usize,
    red: Option<[u64; 2]>,
    wifi: Option<Wifi>,
    sec_error: Option<u64>,
    queue: [Option<u64>; 5],
    stations: BTreeMap<u16, Station>,
    phy_tx: Option<PathBuf>,
    last_phy_lookup: Option<u64>,
}

impl LiveSampler {
    pub fn new(root: &Path) -> Self {
        Self {
            root: root.to_owned(),
            ..Self::default()
        }
    }

    fn cpu_sample(&mut self, raw: &mut RawBlackboxInput, d: &mut FrameDetails, detailed: bool) {
        let old = std::mem::take(&mut self.cpu);
        let Ok(f) = File::open(self.root.join("proc/stat")) else {
            return;
        };
        let mut r = BufReader::with_capacity(2048, f.take(4096));
        for _ in 0..=MAX_CORES {
            self.buf.clear();
            if !matches!(r.read_line(&mut self.buf), Ok(n) if n>0) {
                break;
            }
            let Some(id) = self
                .buf
                .split_ascii_whitespace()
                .next()
                .and_then(|s| s.strip_prefix("cpu"))
            else {
                break;
            };
            let idx = if id.is_empty() {
                MAX_CORES
            } else {
                let Ok(k) = id.parse::<usize>() else { continue };
                if k >= MAX_CORES {
                    continue;
                }
                k
            };
            let Some(n) = ticks(&self.buf) else { continue };
            self.cpu[idx] = Some(n);
            let Some(prev) = old[idx] else { continue };
            if let Some(load) = cpu_load(idx, n, prev, &mut d.counter_decreased) {
                if idx == MAX_CORES {
                    raw.cpu_total_x10 = Some(load.busy);
                    raw.cpu_softirq_x10 = Some(load.soft);
                } else if detailed {
                    d.cores.push(load);
                }
            }
        }
    }

    fn paths(&mut self, primary: Option<&str>, d: &mut FrameDetails) {
        let prev = std::mem::take(&mut self.ports);
        let Some(text) = bounded_read(&self.root.join("proc/net/dev"), 65536, &mut self.buf) else {
            return;
        };
        // Show each dial separately. Never sum a PPP device and its carrier.
        for line in text.lines() {
            let Some((name, row)) = line.trim().split_once(':') else {
                continue;
            };
            if name.is_empty() || name.len() > 15 {
                continue;
            }
            let main = Some(name) == primary;
            let kind = if name == "zte-mld0" {
                "mld"
            } else if name.starts_with("pppoe-")
                || name
                    .strip_prefix("ppp")
                    .is_some_and(|x| !x.is_empty() && x.bytes().all(|c| c.is_ascii_digit()))
            {
                "ppp"
            } else if main
                || name
                    .strip_prefix("wan")
                    .is_some_and(|x| x.bytes().all(|c| c.is_ascii_digit()))
            {
                "wan"
            } else {
                continue;
            };
            if self.ports.len() >= MAX_PATHS {
                d.paths_truncated = true;
                continue;
            }
            let mut parts = row.split_ascii_whitespace();
            let Some(rx) = parts.next().and_then(|v| v.parse::<u64>().ok()) else {
                continue;
            };
            let Some(tx) = parts.nth(7).and_then(|v| v.parse::<u64>().ok()) else {
                continue;
            };
            let prior = prev.get(name);
            let slot = prior.map(|v| v.0).unwrap_or_else(|| {
                self.next_slot = self.next_slot.saturating_add(1);
                self.next_slot
            });
            let down = diff(
                Some(rx),
                prior.map(|v| v.1),
                &mut d.counter_decreased,
                RESET_NETDEV,
            );
            let up = diff(
                Some(tx),
                prior.map(|v| v.2),
                &mut d.counter_decreased,
                RESET_NETDEV,
            );
            d.paths.push(NetRate {
                slot,
                primary: main,
                kind,
                rx: rate(down, d.span_ms),
                tx: rate(up, d.span_ms),
            });
            self.ports.insert(name.to_string(), (slot, rx, tx));
        }
        if !prev.is_empty() && self.ports.keys().ne(prev.keys()) {
            d.source_changed |= RESET_NETDEV;
        }
    }

    fn wifi_sample(&mut self, raw: &mut RawBlackboxInput, d: &mut FrameDetails) {
        let prev = self.wifi.take();
        self.wifi = bounded_read(
            &self.root.join("sys/kernel/debug/zx279133_wifi"),
            32768,
            &mut self.buf,
        )
        .and_then(parse_wifi);
        let Some(cur) = &self.wifi else { return };
        d.woe = cur.enabled;
        d.mode = cur.mode;
        d.trap_delta = diff(
            cur.trap,
            prev.as_ref().and_then(|v| v.trap),
            &mut d.counter_decreased,
            RESET_SOURCE,
        );
        let slots = &cur.outputs;
        d.outputs = Some(slots.len() as u64);
        d.hardware_slots = Some(slots.iter().filter(|s| s.programmed).count() as u64);
        if slots.is_empty() {
            return;
        }
        d.ps_slots = slots
            .iter()
            .filter(|s| s.programmed)
            .try_fold(0u64, |n, s| s.ps.map(|v| n + v as u64));
        raw.woe_punt_total = slots.iter().try_fold(0u64, |n, s| n.checked_add(s.punt?));
        raw.mld_ps_err_total = slots
            .iter()
            .try_fold(0u64, |n, s| n.checked_add(s.ps_errors?));
        let Some(old) = prev else { return };
        let changed = RESET_WOE_PUNT | RESET_MLD_PS;
        if slots.len() != old.outputs.len() {
            d.source_changed |= changed;
            return;
        }
        let mut bytes = Some(0);
        let mut drops = Some(0);
        for s in slots {
            let Some(p) = old
                .outputs
                .iter()
                .find(|p| (p.id, p.generation, p.wcid) == (s.id, s.generation, s.wcid))
            else {
                d.source_changed |= changed;
                return;
            };
            // Detect per-slot resets even when other stations mask the decrease in the sum.
            diff(s.punt, p.punt, &mut d.counter_decreased, RESET_WOE_PUNT);
            diff(
                s.ps_errors,
                p.ps_errors,
                &mut d.counter_decreased,
                RESET_MLD_PS,
            );
            add(
                &mut bytes,
                diff(s.bytes, p.bytes, &mut d.counter_decreased, RESET_SOURCE),
            );
            add(
                &mut drops,
                diff(s.drops, p.drops, &mut d.counter_decreased, RESET_SOURCE),
            );
        }
        d.punt_bytes_delta = bytes;
        d.mld_drop_delta = drops;
    }

    // Queue lag is a sampled gauge, not packet loss. tx_ok etc. are shared
    // between bands, so must not be added across the per-band rows.
    fn queues(&mut self, d: &mut FrameDetails) {
        let prev = std::mem::take(&mut self.queue);
        let Some(text) = bounded_read(
            &self.root.join("sys/module/mt7996e/parameters/zte_qidx"),
            8192,
            &mut self.buf,
        ) else {
            return;
        };
        for line in text.lines().map(str::trim) {
            if line.starts_with("woe") {
                if let (Some(cpu), Some(dma)) = (number(line, "cpu_idx"), number(line, "dma_idx")) {
                    if cpu != u32::MAX as u64 && dma != u32::MAX as u64 {
                        *d.queue_lag.get_or_insert(0) += u64::from(cpu != dma);
                    }
                }
            } else if line.starts_with("ps_tcf:") && bit(line, "enabled") == Some(true) {
                d.tcf_pending = Some(0);
            } else if line.starts_with("tcf_peer:") {
                add(
                    &mut d.tcf_pending,
                    number(line, "applied")
                        .zip(number(line, "wanted"))
                        .map(|(a, b)| u64::from(a != b)),
                );
            } else {
                for (i, (scope, key, _)) in Q_COUNTERS.iter().enumerate() {
                    if line.starts_with(scope) {
                        self.queue[i] = number(line, key);
                        d.queue_delta[i] = diff(
                            self.queue[i],
                            prev[i],
                            &mut d.counter_decreased,
                            RESET_SOURCE,
                        );
                    }
                }
            }
        }
    }

    fn phy(&mut self, now_ms: u64) -> Option<PathBuf> {
        if self
            .last_phy_lookup
            .is_some_and(|p| now_ms.saturating_sub(p) < 10000)
        {
            return self.phy_tx.clone();
        }
        self.last_phy_lookup = Some(now_ms);
        self.phy_tx = None;
        let entries = fs::read_dir(self.root.join("sys/kernel/debug/ieee80211")).ok()?;
        for e in entries.take(32).flatten() {
            if !e.file_name().to_string_lossy().starts_with("phy") {
                continue;
            }
            let path = e.path().join("mt76/woe_tx");
            if !path.is_file() {
                continue;
            }
            // Never combine unrelated PHYs or guess which physical radio is the MLD.
            if self.phy_tx.is_some() {
                self.phy_tx = None;
                return None;
            }
            self.phy_tx = Some(path);
        }
        self.phy_tx.clone()
    }

    fn links(&mut self, now_ms: u64, d: &mut FrameDetails) -> Option<Vec<Link>> {
        let prev = std::mem::take(&mut self.stations);
        let path = self.phy(now_ms)?;
        let text = bounded_read(&path, 65536, &mut self.buf)?;
        let mut current = BTreeMap::new();
        let mut groups: BTreeMap<(u8, u8), Link> = BTreeMap::new();
        let outputs = self.wifi.as_ref().map(|w| &w.outputs);
        let mut seen = false;
        for line in text.lines() {
            if field(line, "peer_mlo").is_none() {
                continue;
            }
            seen = true;
            if !bit(line, "peer_mlo")? || !bit(line, "link_valid")? {
                continue;
            }
            if current.len() >= MAX_WCIDS {
                return None;
            }
            let id: u16 = number(line, "wcid")?.try_into().ok()?;
            let band: u8 = number(line, "band")?.try_into().ok()?;
            let link: u8 = number(line, "link_id")?.try_into().ok()?;
            if link > 15 || band > 15 || current.contains_key(&id) {
                return None;
            }
            let c = Station {
                band,
                link,
                counters: STA_COUNTERS.map(|k| number(line, k)),
            };
            let g = groups.entry((band, link)).or_insert_with(|| Link {
                band,
                link,
                setup: Some(0),
                powersave: Some(0),
                requested: Some(0),
                programmed: Some(0),
                delta: [Some(0); 8],
                ..Link::default()
            });
            g.stations += 1;
            let setup = number(line, "setup_id")
                .filter(|n| *n <= 15)
                .map(|v| v == link as u64);
            add(&mut g.setup, setup.map(u64::from));
            add(&mut g.powersave, bit(line, "ps_active").map(u64::from));
            add(
                &mut g.requested,
                number(line, "direct_wcid")
                    .zip(number(line, "direct_id"))
                    .map(|(wc, dl)| u64::from(wc == id as u64 && dl == link as u64)),
            );
            // setup_id and selection are shared by all WCIDs for one peer.
            if setup == Some(true) {
                if let Some(v) = field(line, "direct_reason") {
                    let idx = REASONS
                        .iter()
                        .position(|s| *s == v)
                        .unwrap_or(REASONS.len() - 1);
                    g.reason_counts[idx] += 1;
                }
            }
            let hardware = outputs.and_then(|slots| {
                let mut unknown = false;
                for s in slots.iter().filter(|s| s.programmed) {
                    match s.wcid {
                        Some(v) if v == id => return Some(1),
                        None => unknown = true,
                        _ => {}
                    }
                }
                (!unknown).then_some(0)
            });
            add(&mut g.programmed, hardware);
            let old = prev.get(&id).filter(|s| s.link == link && s.band == band);
            for (i, val) in c.counters.iter().enumerate() {
                add(
                    &mut g.delta[i],
                    diff(
                        *val,
                        old.and_then(|p| p.counters[i]),
                        &mut d.counter_decreased,
                        RESET_STATION,
                    ),
                );
            }
            current.insert(id, c);
        }
        if !seen || groups.len() > MAX_LINKS {
            return None;
        }
        if !prev.is_empty()
            && (prev.keys().ne(current.keys())
                || current.iter().any(|(id, n)| {
                    prev.get(id)
                        .is_none_or(|o| (o.link, o.band) != (n.link, n.band))
                }))
        {
            d.source_changed |= RESET_STATION;
            for l in groups.values_mut() {
                l.delta = [None; 8];
            }
        }
        self.stations = current;
        Some(groups.into_values().collect())
    }

    /// Piggyback on the existing flight tick. The three bounded hardware
    /// summaries preserve pre-trigger counters. Per-WCID details and device
    /// lists are read only while someone is watching or a capture is active.
    pub fn sample(
        &mut self,
        raw: &mut RawBlackboxInput,
        detailed: bool,
        primary: Option<&str>,
    ) -> Option<FrameDetails> {
        let now = raw.uptime_ms;
        let mut d = FrameDetails::default();
        d.span_ms = self
            .last_ms
            .and_then(|n| now.checked_sub(n))
            .filter(|v| (1..=MAX_SAMPLE_GAP_MS).contains(v));
        if self.last_ms.is_some() && d.span_ms.is_none() {
            d.observation_gap = true;
            self.cpu = [None; MAX_CORES + 1];
            self.stations.clear();
            self.ports.clear();
            self.red = None;
            self.sec_error = None;
            self.queue = [None; 5];
            self.wifi = None;
            raw.observation_gap = true;
        }
        self.last_ms = Some(now);
        self.cpu_sample(raw, &mut d, detailed);
        let tm = bounded_read(
            &self.root.join("sys/kernel/debug/zx279133-tm"),
            8192,
            &mut self.buf,
        )
        .and_then(red);
        if let Some(r) = tm {
            raw.ppu_red_drop_total = Some(r[0] + r[1]);
            for (i, n) in r.into_iter().enumerate() {
                d.red_delta[i] = diff(
                    Some(n),
                    self.red.map(|p| p[i]),
                    &mut d.counter_decreased,
                    RESET_PPU_RED,
                );
            }
        }
        self.red = tm;
        let stats = bounded_read(
            &self.root.join("sys/kernel/debug/zx279133-ipsec/stats"),
            16384,
            &mut self.buf,
        )
        .and_then(sec);
        raw.sec_hw_pkts_total = stats.map(|s| s[0]);
        raw.sec_fallback_total = stats.map(|s| s[2]);
        d.sec_error_delta = diff(
            stats.map(|s| s[1]),
            self.sec_error,
            &mut d.counter_decreased,
            RESET_SOURCE,
        );
        self.sec_error = stats.map(|s| s[1]);
        self.wifi_sample(raw, &mut d);
        if detailed {
            self.queues(&mut d);
            self.paths(primary, &mut d);
            d.members = self.links(now, &mut d);
        } else {
            self.ports.clear();
            self.stations.clear();
            self.queue = [None; 5];
        }
        raw.reset_hint = d.source_changed | d.counter_decreased;
        detailed.then_some(d)
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    use crate::blackbox::{
        BlackboxEngine, VALID_MLD_PS, VALID_PPU_RED, VALID_SEC_HW, VALID_WOE_PUNT,
    };
    use crate::ring::parse_json;
    struct Fixture(PathBuf);
    impl Drop for Fixture {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    impl Fixture {
        fn new(tag: &str) -> Self {
            let p =
                std::env::temp_dir().join(format!("flight-detail-{}-{tag}", std::process::id()));
            fs::create_dir(&p).unwrap();
            for sub in [
                "proc/net",
                "sys/kernel/debug/ieee80211/phy0/mt76",
                "sys/kernel/debug/zx279133-ipsec",
            ] {
                fs::create_dir_all(p.join(sub)).unwrap();
            }
            Self(p)
        }

        fn tick(
            &self,
            sampler: &mut LiveSampler,
            engine: &mut BlackboxEngine,
            n: u64,
            generation: u64,
        ) -> crate::FlightFrame128 {
            let put = |p: &str, s: String| fs::write(self.0.join(p), s).unwrap();
            put("proc/stat",format!("cpu {} 0 0 {} 0 0 {} 0 0 0\ncpu0 {} 0 0 {} 0 0 {} 0\ncpu1 0 0 0 {} 0 0 0 0\nintr 0\n",
                n*40,n*150,n*10,n*40,n*50,n*10,n*100));
            put("proc/net/dev",format!("pppoe-PRIVATE: {} 0 0 0 0 0 0 0 {} 0 0 0 0 0 0 0\nppp2: {} 0 0 0 0 0 0 0 {} 0 0 0 0 0 0 0\nzte-mld0: {} 0 0 0 0 0 0 0 {} 0 0 0 0 0 0 0\n",
                n*125000,n*1000,n*2000,n*3000,n*4000,n*8000));
            put(
                "sys/kernel/debug/zx279133-tm",
                format!(
                    "red cfg=0 c0=00000000(dn={},up={}) bc=0(omci_drop=999)\n",
                    n * 5,
                    n * 2
                ),
            );
            put(
                "sys/kernel/debug/zx279133-ipsec/stats",
                format!("rfc4106(gcm(aes)) 1000 {} 2345 {} {}\n", n * 9, n * 3, n),
            );
            put("sys/kernel/debug/zx279133_wifi",format!("soc=zx279133 mode=zfp-woe-mtk woe_enabled=1 trap64_tx={}\nmld_output=18 parent=16 programmed=1 draining=0 punt_tx={} dropped={} ps=0 ps_errors={} gen={} punt_bytes={} wcid=42 band=1\n",n*8,n*6,n*5,n,generation,n*256));
            fs::create_dir_all(self.0.join("sys/module/mt7996e/parameters")).unwrap();
            put("sys/module/mt7996e/parameters/zte_qidx",format!("woe0: cpu_idx=1 dma_idx=0 LAG\nps_gate: errors={} stale={}\nps_drain: deferred={} expired=0 forced=0\nps_tcf: enabled=1\ntcf_peer: applied=1 wanted=0\n",n,n,n*3));
            let mut peer = String::new();
            for (wcid, link) in [(41, 0), (42, 1)] {
                peer.push_str(&format!("02:00:00:00:11:22 wcid={wcid} link_id={link} band={link} link_valid=1 setup_id=0 peer_mlo=1 direct_id=1 direct_wcid=42 direct_reason=eligible ps_active=0 sta_hw={} sta_host={} stat2=0 no_try=0 ps_sync_sleep={} ps_sync_wake={} data_txs={} hw_cross_band=0\n",n*7,n*4,n,n,n*2));
            }
            put("sys/kernel/debug/ieee80211/phy0/mt76/woe_tx", peer);
            let mut raw = RawBlackboxInput {
                ts_sec: 1000000 + n,
                uptime_ms: n * 1000,
                ..Default::default()
            };
            let detail = sampler.sample(&mut raw, true, Some("pppoe-PRIVATE"));
            engine.record_with_detail(raw, 1, detail)
        }
    }

    #[test]
    fn flight_details_follow_seq_and_legacy_binary_survives() {
        let root = Fixture::new("freeze");
        let mut live = LiveSampler::new(&root.0);
        let mut bb = BlackboxEngine::new();
        let cold = root.tick(&mut live, &mut bb, 1, 1);
        assert!(!cold.has_field(VALID_WOE_PUNT));
        let f = root.tick(&mut live, &mut bb, 2, 1);
        assert_eq!(
            (
                f.ppu_red_drop_delta,
                f.woe_punt_delta,
                f.mld_ps_err_delta,
                f.sec_hw_pkts_delta,
                f.sec_fallback_delta
            ),
            (7, 6, 1, 9, 1)
        );
        assert_eq!((f.cpu_total_x10, f.cpu_softirq_x10), (250, 50));
        for bit in [VALID_PPU_RED, VALID_WOE_PUNT, VALID_MLD_PS, VALID_SEC_HW] {
            assert!(f.has_field(bit));
        }
        let meta = bb.trigger_freeze("manual_freeze", 60);
        assert_eq!(meta.trigger_seq, 2);
        root.tick(&mut live, &mut bb, 3, 1);
        let export = bb.export_json_source(0, 0, true);
        assert!(
            !export.contains("PRIVATE") && !export.contains("02:00") && !export.contains("wcid")
        );
        let doc = parse_json(&export).unwrap();
        let obj = doc.as_obj().unwrap();
        assert_eq!(
            obj["freeze"].as_obj().unwrap()["final_ready"].as_bool(),
            Some(false)
        );
        let row = obj["frames"].as_arr().unwrap()[1].as_obj().unwrap();
        assert_eq!(row["seq"].as_u64(), Some(2));
        let info = row["detail"].as_obj().unwrap();
        assert_eq!(info["idm_trap64_tx_delta"].as_u64(), Some(8));
        assert_eq!(info["ps_deferred_delta"].as_u64(), Some(3));
        assert_eq!(info["lagging_queues"].as_u64(), Some(1));
        assert_eq!(info["tcf_pending"].as_u64(), Some(1));
        assert_eq!(info["idm_punt_bytes_delta"].as_u64(), Some(256));
        assert_eq!(info["cpu"].as_arr().unwrap().len(), 2);
        let net = info["interfaces"].as_arr().unwrap();
        assert_eq!(net.len(), 3);
        assert_eq!(net[0].as_obj().unwrap()["rx_kbps"].as_u64(), Some(1000));
        assert_eq!(net[0].as_obj().unwrap()["tx_kbps"].as_u64(), Some(8));
        let links = info["mlo_links"].as_arr().unwrap();
        assert_eq!(
            links[0].as_obj().unwrap()["setup_members"].as_u64(),
            Some(1)
        );
        assert_eq!(
            links[1].as_obj().unwrap()["direct_programmed"].as_u64(),
            Some(1)
        );
        assert_eq!(
            links[1].as_obj().unwrap()["hw_free_delta"].as_u64(),
            Some(7)
        );
        assert!(export.contains("\"tx_kbps\":null,\"rx_kbps\":null"));
        for n in 4..=62 {
            let raw = RawBlackboxInput {
                uptime_ms: n * 1000,
                ..Default::default()
            };
            bb.record_raw(raw, 0);
        }
        assert!(bb.freeze().metadata().sealed);
        let complete = bb.export_json_source(0, 0, true);
        assert!(complete.contains("\"final_ready\":true"));
        for _ in 0..1050 {
            bb.record_raw(RawBlackboxInput::default(), 0);
        }
        let frozen = bb.export_json_source(0, 0, true);
        assert_eq!(
            complete.split("\"frames\":").last(),
            frozen.split("\"frames\":").last()
        );
        let bytes = bb.export_binary_source(true);
        assert_eq!(bytes.len(), 8 + 62 * 128);
        assert_eq!(BlackboxEngine::decode_binary_export(&bytes).unwrap()[1], f);
    }

    #[test]
    fn missing_reset_and_source_change_are_not_healthy_zeros() {
        let root = Fixture::new("missing");
        let mut live = LiveSampler::new(&root.0);
        let mut bb = BlackboxEngine::new();
        root.tick(&mut live, &mut bb, 1, 1);
        let changed = root.tick(&mut live, &mut bb, 2, 7);
        assert_ne!(changed.counter_reset_mask & RESET_WOE_PUNT, 0);
        assert!(!changed.has_field(VALID_WOE_PUNT));
        fs::write(
            root.0.join("sys/kernel/debug/zx279133_wifi"),
            "mld_output=18 programmed=1 punt_tx=0 ps_errors=bad gen=7 wcid=42",
        )
        .unwrap();
        fs::write(
            root.0.join("sys/kernel/debug/zx279133-tm"),
            "red c0=0(dn=2,up=230)",
        )
        .unwrap();
        fs::write(
            root.0.join("sys/kernel/debug/zx279133-ipsec/stats"),
            "rfc4106(gcm(aes)) 1 2",
        )
        .unwrap();
        let mut raw = RawBlackboxInput {
            uptime_ms: 3000,
            ..Default::default()
        };
        let detail = live.sample(&mut raw, true, None);
        let f = bb.record_with_detail(raw, 1, detail);
        assert_ne!(f.counter_reset_mask & RESET_PPU_RED, 0);
        assert_ne!(f.counter_reset_mask & RESET_WOE_PUNT, 0);
        let text = bb.export_json(0, 1);
        for name in [
            "ppu_red_drop_delta",
            "woe_punt_delta",
            "mld_ps_err_delta",
            "sec_hw_pkts_delta",
            "sec_fallback_delta",
        ] {
            assert!(text.contains(&format!("\"{name}\":null")), "{name}");
        }
        assert!(!root.tick(&mut live, &mut bb, 4, 7).has_field(VALID_SEC_HW));
        assert!(root.tick(&mut live, &mut bb, 5, 7).has_field(VALID_SEC_HW));
        let f = root.tick(&mut live, &mut bb, 20, 7);
        assert!(!f.has_field(VALID_SEC_HW));
        assert!(bb.export_json(0, 1).contains("\"observation_gap\":true"));
    }

    #[test]
    fn unattended_5s_jitter_stays_continuous_and_15s_triggers_gap() {
        let root = Fixture::new("gap-12s");
        let mut live = LiveSampler::new(&root.0);
        let mut bb = BlackboxEngine::new();

        let write_sample = |step: u64| {
            fs::write(
                root.0.join("proc/stat"),
                format!(
                    "cpu {} 0 0 {} 0 0 {} 0 0 0\ncpu0 {} 0 0 {} 0 0 {} 0\ncpu1 0 0 0 {} 0 0 0 0\nintr 0\n",
                    step * 40,
                    step * 150,
                    step * 10,
                    step * 40,
                    step * 50,
                    step * 10,
                    step * 100
                ),
            )
            .unwrap();
            fs::write(
                root.0.join("sys/kernel/debug/zx279133-ipsec/stats"),
                format!("rfc4106(gcm(aes)) 1000 {} 2345 0 {}\n", step * 9, step),
            )
            .unwrap();
        };

        // 1. Cold baseline at t = 10_000 ms
        write_sample(1);
        let mut raw1 = RawBlackboxInput {
            ts_sec: 1_000_010,
            uptime_ms: 10_000,
            ..Default::default()
        };
        let d1 = live.sample(&mut raw1, true, None);
        let _ = bb.record_with_detail(raw1, 1, d1);

        // 2. Unattended 5s sleep jitter (+5050 ms -> t = 15_050 ms): MUST stay continuous, NO gap!
        write_sample(2);
        let mut raw2 = RawBlackboxInput {
            ts_sec: 1_000_015,
            uptime_ms: 15_050,
            ..Default::default()
        };
        let d2 = live.sample(&mut raw2, true, None).unwrap();
        assert!(!d2.observation_gap);
        assert_eq!(d2.span_ms, Some(5_050));
        assert!(!raw2.observation_gap);
        assert_eq!(raw2.cpu_total_x10, Some(250));
        assert_eq!(raw2.cpu_softirq_x10, Some(50));
        let f2 = bb.record_with_detail(raw2, 1, Some(d2));
        assert!(f2.has_field(VALID_SEC_HW));
        assert_eq!((f2.cpu_total_x10, f2.cpu_softirq_x10), (250, 50));

        // 3. Real 15_000 ms stall (-> t = 30_050 ms > 12_000 ms): MUST flag observation_gap & reset baseline
        write_sample(3);
        let mut raw3 = RawBlackboxInput {
            ts_sec: 1_000_030,
            uptime_ms: 30_050,
            ..Default::default()
        };
        let d3 = live.sample(&mut raw3, true, None).unwrap();
        assert!(d3.observation_gap);
        assert_eq!(d3.span_ms, None);
        assert!(raw3.observation_gap);
        assert_eq!(raw3.cpu_total_x10, None);
        let f3 = bb.record_with_detail(raw3, 1, Some(d3));
        assert!(!f3.has_field(VALID_SEC_HW));
        assert!(bb.export_json(0, 1).contains("\"observation_gap\":true"));
    }
}
