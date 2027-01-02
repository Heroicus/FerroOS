// SPDX-License-Identifier: GPL-2.0-only
//! Fixed-size 60-second ring buffer + top-64 active visitor table exposed over `/run/ferro/gate.sock`.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::{self, Read, Write};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::io::AsRawFd;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Duration;

use ferro_sys::json::JsonWriter;
use ferro_sys::libc_ffi::{monotonic_ms, poll, pollfd, realtime_sec, POLLIN};

use crate::config::GateConfig;

pub const RING_SECONDS: usize = 60;
pub const MAX_VISITORS: usize = 64;
const MINI_RING_SECONDS: usize = 10;
const VISITOR_BUCKETS: usize = 12; // 12 * 5s = 60s rolling window
const VISITOR_BUCKET_SECS: u64 = 5;
const MAX_UDS_JSON_BYTES: u64 = 128 * 1024;
const UDS_THREAD_STACK_BYTES: usize = 64 * 1024;

#[derive(Debug, Clone, Copy, Default)]
struct RingSlot {
    qps: u64,
    rx_bytes: u64,
    tx_bytes: u64,
    status_2xx: u64,
    status_4xx: u64,
    status_5xx: u64,
    waf_blocked: u64,
}

#[derive(Debug, Clone, Copy, Default)]
struct MiniSlot {
    reqs: u64,
    rx_bytes: u64,
    tx_bytes: u64,
}

#[derive(Debug, Clone)]
struct MiniRing {
    slots: [MiniSlot; MINI_RING_SECONDS],
    last_sec: u64,
}

impl MiniRing {
    fn new(now_sec: u64) -> Self {
        Self {
            slots: [MiniSlot::default(); MINI_RING_SECONDS],
            last_sec: now_sec,
        }
    }

    fn advance(&mut self, now_sec: u64) {
        if now_sec <= self.last_sec {
            return;
        }
        let diff = now_sec - self.last_sec;
        if diff >= MINI_RING_SECONDS as u64 {
            self.slots = [MiniSlot::default(); MINI_RING_SECONDS];
        } else {
            for s in (self.last_sec + 1)..=now_sec {
                self.slots[(s % MINI_RING_SECONDS as u64) as usize] = MiniSlot::default();
            }
        }
        self.last_sec = now_sec;
    }

    fn cur_slot_mut(&mut self, now_sec: u64) -> &mut MiniSlot {
        self.advance(now_sec);
        &mut self.slots[(now_sec % MINI_RING_SECONDS as u64) as usize]
    }

    fn stats(&mut self, now_sec: u64) -> (f64, u64, u64) {
        self.advance(now_sec);
        let req_sum: u64 = self.slots.iter().map(|s| s.reqs).sum();
        let cur = &self.slots[(now_sec % MINI_RING_SECONDS as u64) as usize];
        let prev = &self.slots[(now_sec.saturating_sub(1) % MINI_RING_SECONDS as u64) as usize];
        let rx_bps = cur.rx_bytes.max(prev.rx_bytes).saturating_mul(8);
        let tx_bps = cur.tx_bytes.max(prev.tx_bytes).saturating_mul(8);
        (req_sum as f64 / MINI_RING_SECONDS as f64, rx_bps, tx_bps)
    }
}

#[derive(Debug, Clone)]
struct ListenerMetrics {
    in_flight: u64,
    total_reqs: u64,
    waf_blocked: u64,
    ring: MiniRing,
}

impl ListenerMetrics {
    fn new(now_sec: u64) -> Self {
        Self {
            in_flight: 0,
            total_reqs: 0,
            waf_blocked: 0,
            ring: MiniRing::new(now_sec),
        }
    }
}

#[derive(Debug, Clone)]
struct SiteMetrics {
    in_flight: u64,
    total_reqs: u64,
    ring: MiniRing,
    upstream_health: BTreeMap<String, bool>,
}

impl SiteMetrics {
    fn new(now_sec: u64) -> Self {
        Self {
            in_flight: 0,
            total_reqs: 0,
            ring: MiniRing::new(now_sec),
            upstream_health: BTreeMap::new(),
        }
    }
}

#[derive(Debug, Clone, Copy, Default)]
struct VisitorBucket {
    reqs: u64,
    bytes: u64,
}

#[derive(Debug, Clone)]
struct VisitorEntry {
    in_flight: u64,
    last_seen_mono_sec: u64,
    last_seen_epoch: u64,
    last_bucket_tick: u64,
    buckets: [VisitorBucket; VISITOR_BUCKETS],
}

impl VisitorEntry {
    fn new(now_sec: u64, epoch_sec: u64) -> Self {
        Self {
            in_flight: 0,
            last_seen_mono_sec: now_sec,
            last_seen_epoch: epoch_sec,
            last_bucket_tick: now_sec / VISITOR_BUCKET_SECS,
            buckets: [VisitorBucket::default(); VISITOR_BUCKETS],
        }
    }

    fn advance(&mut self, now_sec: u64) {
        let tick = now_sec / VISITOR_BUCKET_SECS;
        if tick <= self.last_bucket_tick {
            return;
        }
        let diff = tick - self.last_bucket_tick;
        if diff >= VISITOR_BUCKETS as u64 {
            self.buckets = [VisitorBucket::default(); VISITOR_BUCKETS];
        } else {
            for t in (self.last_bucket_tick + 1)..=tick {
                self.buckets[(t % VISITOR_BUCKETS as u64) as usize] = VisitorBucket::default();
            }
        }
        self.last_bucket_tick = tick;
    }

    fn touch(&mut self, now_sec: u64, epoch_sec: u64) -> &mut VisitorBucket {
        self.advance(now_sec);
        self.last_seen_mono_sec = now_sec;
        self.last_seen_epoch = epoch_sec;
        let idx = ((now_sec / VISITOR_BUCKET_SECS) % VISITOR_BUCKETS as u64) as usize;
        &mut self.buckets[idx]
    }

    fn totals_60s(&mut self, now_sec: u64) -> (u64, u64) {
        self.advance(now_sec);
        let mut reqs = 0u64;
        let mut bytes = 0u64;
        for b in &self.buckets {
            reqs = reqs.saturating_add(b.reqs);
            bytes = bytes.saturating_add(b.bytes);
        }
        (reqs, bytes)
    }
}

struct MetricsInner {
    ring: [RingSlot; RING_SECONDS],
    current_sec: u64,
    in_flight: u64,
    total_requests: u64,
    total_waf_blocked: u64,
    listeners: BTreeMap<String, ListenerMetrics>,
    sites: BTreeMap<String, SiteMetrics>,
    visitors: BTreeMap<String, VisitorEntry>,
}

impl MetricsInner {
    fn new(now_sec: u64) -> Self {
        Self {
            ring: [RingSlot::default(); RING_SECONDS],
            current_sec: now_sec,
            in_flight: 0,
            total_requests: 0,
            total_waf_blocked: 0,
            listeners: BTreeMap::new(),
            sites: BTreeMap::new(),
            visitors: BTreeMap::new(),
        }
    }

    fn advance(&mut self, now_sec: u64) {
        if now_sec <= self.current_sec {
            return;
        }
        let diff = now_sec - self.current_sec;
        if diff >= RING_SECONDS as u64 {
            self.ring = [RingSlot::default(); RING_SECONDS];
        } else {
            for s in (self.current_sec + 1)..=now_sec {
                self.ring[(s % RING_SECONDS as u64) as usize] = RingSlot::default();
            }
        }
        self.current_sec = now_sec;
    }

    fn cur_slot_mut(&mut self, now_sec: u64) -> &mut RingSlot {
        self.advance(now_sec);
        &mut self.ring[(now_sec % RING_SECONDS as u64) as usize]
    }

    fn visitor_mut(&mut self, ip: &str, now_sec: u64, epoch_sec: u64) -> &mut VisitorEntry {
        if !self.visitors.contains_key(ip) {
            if self.visitors.len() >= MAX_VISITORS {
                // Prefer evicting an idle visitor with oldest `last_seen_mono_sec`.
                let evict_key = self
                    .visitors
                    .iter()
                    .min_by_key(|(_, v)| (v.in_flight > 0, v.last_seen_mono_sec))
                    .map(|(k, _)| k.clone());
                if let Some(k) = evict_key {
                    self.visitors.remove(&k);
                }
            }
            self.visitors
                .insert(ip.to_string(), VisitorEntry::new(now_sec, epoch_sec));
        }
        // Safe because we just inserted `ip` if missing.
        self.visitors
            .entry(ip.to_string())
            .or_insert_with(|| VisitorEntry::new(now_sec, epoch_sec))
    }
}

/// Shared real-time telemetry hub for FerroGate daemon & UDS metrics endpoint.
pub struct MetricsHub {
    inner: Mutex<MetricsInner>,
}

impl Default for MetricsHub {
    fn default() -> Self {
        Self::new()
    }
}

impl MetricsHub {
    pub fn new() -> Self {
        let now_sec = monotonic_ms() / 1000;
        Self {
            inner: Mutex::new(MetricsInner::new(now_sec)),
        }
    }

    /// Synchronize configured listeners, sites, and upstream keys (preserves live counters & health).
    pub fn sync_config(&self, cfg: &GateConfig) {
        let now_sec = monotonic_ms() / 1000;
        let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());

        let active_lids: BTreeSet<&str> = cfg.listeners.iter().map(|l| l.id.as_str()).collect();
        inner.listeners.retain(|k, _| active_lids.contains(k.as_str()));
        for l in &cfg.listeners {
            inner
                .listeners
                .entry(l.id.clone())
                .or_insert_with(|| ListenerMetrics::new(now_sec));
        }

        let active_sids: BTreeSet<&str> = cfg.sites.iter().map(|s| s.id.as_str()).collect();
        inner.sites.retain(|k, _| active_sids.contains(k.as_str()));
        for s in &cfg.sites {
            let entry = inner
                .sites
                .entry(s.id.clone())
                .or_insert_with(|| SiteMetrics::new(now_sec));
            let valid_ups: BTreeSet<&str> = s
                .upstreams
                .iter()
                .chain(s.backup_upstreams.iter())
                .map(|u| u.as_str())
                .collect();
            entry
                .upstream_health
                .retain(|k, _| valid_ups.contains(k.as_str()));
            for u in valid_ups {
                entry.upstream_health.entry(u.to_string()).or_insert(true);
            }
        }
    }

    pub fn on_conn_open(&self, listener_id: &str, ip: &str) {
        let now_sec = monotonic_ms() / 1000;
        let epoch = realtime_sec();
        let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        inner.advance(now_sec);
        inner.in_flight = inner.in_flight.saturating_add(1);
        let lm = inner
            .listeners
            .entry(listener_id.to_string())
            .or_insert_with(|| ListenerMetrics::new(now_sec));
        lm.in_flight = lm.in_flight.saturating_add(1);
        if !ip.is_empty() {
            let v = inner.visitor_mut(ip, now_sec, epoch);
            v.in_flight = v.in_flight.saturating_add(1);
            v.last_seen_mono_sec = now_sec;
            v.last_seen_epoch = epoch;
        }
    }

    pub fn on_conn_close(&self, listener_id: &str, ip: &str) {
        let now_sec = monotonic_ms() / 1000;
        let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        inner.advance(now_sec);
        inner.in_flight = inner.in_flight.saturating_sub(1);
        if let Some(lm) = inner.listeners.get_mut(listener_id) {
            lm.in_flight = lm.in_flight.saturating_sub(1);
        }
        if let Some(v) = inner.visitors.get_mut(ip) {
            v.in_flight = v.in_flight.saturating_sub(1);
        }
    }

    pub fn on_site_open(&self, site_id: &str) {
        let now_sec = monotonic_ms() / 1000;
        let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let sm = inner
            .sites
            .entry(site_id.to_string())
            .or_insert_with(|| SiteMetrics::new(now_sec));
        sm.in_flight = sm.in_flight.saturating_add(1);
    }

    pub fn on_site_close(&self, site_id: &str) {
        let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(sm) = inner.sites.get_mut(site_id) {
            sm.in_flight = sm.in_flight.saturating_sub(1);
        }
    }

    pub fn record_request(
        &self,
        listener_id: &str,
        site_id: Option<&str>,
        ip: &str,
        status: u16,
        waf_blocked: bool,
    ) {
        self.record_request_at(
            listener_id,
            site_id,
            ip,
            status,
            waf_blocked,
            monotonic_ms() / 1000,
            realtime_sec(),
        );
    }

    #[allow(clippy::too_many_arguments)]
    pub fn record_request_at(
        &self,
        listener_id: &str,
        site_id: Option<&str>,
        ip: &str,
        status: u16,
        waf_blocked: bool,
        now_sec: u64,
        epoch_sec: u64,
    ) {
        let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        inner.total_requests = inner.total_requests.saturating_add(1);
        if waf_blocked {
            inner.total_waf_blocked = inner.total_waf_blocked.saturating_add(1);
        }
        {
            let slot = inner.cur_slot_mut(now_sec);
            slot.qps = slot.qps.saturating_add(1);
            if waf_blocked {
                slot.waf_blocked = slot.waf_blocked.saturating_add(1);
            }
            match status {
                200..=299 => slot.status_2xx = slot.status_2xx.saturating_add(1),
                400..=499 => slot.status_4xx = slot.status_4xx.saturating_add(1),
                500..=599 => slot.status_5xx = slot.status_5xx.saturating_add(1),
                _ => {}
            }
        }
        {
            let lm = inner
                .listeners
                .entry(listener_id.to_string())
                .or_insert_with(|| ListenerMetrics::new(now_sec));
            lm.total_reqs = lm.total_reqs.saturating_add(1);
            if waf_blocked {
                lm.waf_blocked = lm.waf_blocked.saturating_add(1);
            }
            let ms = lm.ring.cur_slot_mut(now_sec);
            ms.reqs = ms.reqs.saturating_add(1);
        }
        if let Some(sid) = site_id {
            if !sid.is_empty() {
                let sm = inner
                    .sites
                    .entry(sid.to_string())
                    .or_insert_with(|| SiteMetrics::new(now_sec));
                sm.total_reqs = sm.total_reqs.saturating_add(1);
                let ms = sm.ring.cur_slot_mut(now_sec);
                ms.reqs = ms.reqs.saturating_add(1);
            }
        }
        if !ip.is_empty() {
            let v = inner.visitor_mut(ip, now_sec, epoch_sec);
            let b = v.touch(now_sec, epoch_sec);
            b.reqs = b.reqs.saturating_add(1);
        }
    }

    pub fn record_bytes(
        &self,
        listener_id: &str,
        site_id: Option<&str>,
        ip: &str,
        rx_bytes: u64,
        tx_bytes: u64,
    ) {
        self.record_bytes_at(
            listener_id,
            site_id,
            ip,
            rx_bytes,
            tx_bytes,
            monotonic_ms() / 1000,
            realtime_sec(),
        );
    }

    #[allow(clippy::too_many_arguments)]
    pub fn record_bytes_at(
        &self,
        listener_id: &str,
        site_id: Option<&str>,
        ip: &str,
        rx_bytes: u64,
        tx_bytes: u64,
        now_sec: u64,
        epoch_sec: u64,
    ) {
        if rx_bytes == 0 && tx_bytes == 0 {
            return;
        }
        let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        {
            let slot = inner.cur_slot_mut(now_sec);
            slot.rx_bytes = slot.rx_bytes.saturating_add(rx_bytes);
            slot.tx_bytes = slot.tx_bytes.saturating_add(tx_bytes);
        }
        {
            let lm = inner
                .listeners
                .entry(listener_id.to_string())
                .or_insert_with(|| ListenerMetrics::new(now_sec));
            let ms = lm.ring.cur_slot_mut(now_sec);
            ms.rx_bytes = ms.rx_bytes.saturating_add(rx_bytes);
            ms.tx_bytes = ms.tx_bytes.saturating_add(tx_bytes);
        }
        if let Some(sid) = site_id {
            if !sid.is_empty() {
                let sm = inner
                    .sites
                    .entry(sid.to_string())
                    .or_insert_with(|| SiteMetrics::new(now_sec));
                let ms = sm.ring.cur_slot_mut(now_sec);
                ms.rx_bytes = ms.rx_bytes.saturating_add(rx_bytes);
                ms.tx_bytes = ms.tx_bytes.saturating_add(tx_bytes);
            }
        }
        if !ip.is_empty() {
            let v = inner.visitor_mut(ip, now_sec, epoch_sec);
            let b = v.touch(now_sec, epoch_sec);
            b.bytes = b.bytes.saturating_add(rx_bytes.saturating_add(tx_bytes));
        }
    }

    pub fn set_upstream_health(&self, site_id: &str, upstream: &str, healthy: bool) {
        let now_sec = monotonic_ms() / 1000;
        let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let sm = inner
            .sites
            .entry(site_id.to_string())
            .or_insert_with(|| SiteMetrics::new(now_sec));
        sm.upstream_health.insert(upstream.to_string(), healthy);
    }

    pub fn is_upstream_healthy(&self, site_id: &str, upstream: &str) -> bool {
        let inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        inner
            .sites
            .get(site_id)
            .and_then(|s| s.upstream_health.get(upstream))
            .copied()
            .unwrap_or(true)
    }

    pub fn render_metrics_json(&self) -> String {
        self.render_metrics_json_at(monotonic_ms() / 1000)
    }

    pub fn render_metrics_json_at(&self, now_sec: u64) -> String {
        let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        inner.advance(now_sec);

        let cur = inner.ring[(now_sec % RING_SECONDS as u64) as usize];
        let prev = inner.ring[(now_sec.saturating_sub(1) % RING_SECONDS as u64) as usize];
        let qps = cur.qps.max(prev.qps);
        let rx_bps = cur.rx_bytes.max(prev.rx_bytes).saturating_mul(8);
        let tx_bps = cur.tx_bytes.max(prev.tx_bytes).saturating_mul(8);

        let mut status_2xx_60s = 0u64;
        let mut status_4xx_60s = 0u64;
        let mut status_5xx_60s = 0u64;
        let mut waf_blocked_60s = 0u64;
        for s in &inner.ring {
            status_2xx_60s = status_2xx_60s.saturating_add(s.status_2xx);
            status_4xx_60s = status_4xx_60s.saturating_add(s.status_4xx);
            status_5xx_60s = status_5xx_60s.saturating_add(s.status_5xx);
            waf_blocked_60s = waf_blocked_60s.saturating_add(s.waf_blocked);
        }

        // Snapshot active visitors (active within last 60s or currently in-flight).
        let mut visitor_rows: Vec<(String, u64, u64, u64, u64)> = Vec::new();
        for (ip, v) in inner.visitors.iter_mut() {
            let (reqs_60s, bytes_60s) = v.totals_60s(now_sec);
            let recent = now_sec.saturating_sub(v.last_seen_mono_sec) <= RING_SECONDS as u64;
            if v.in_flight > 0 || (recent && (reqs_60s > 0 || bytes_60s > 0)) {
                visitor_rows.push((
                    ip.clone(),
                    v.in_flight,
                    v.last_seen_epoch,
                    reqs_60s,
                    bytes_60s,
                ));
            }
        }
        visitor_rows.sort_by(|a, b| {
            (b.1 > 0)
                .cmp(&(a.1 > 0))
                .then_with(|| b.3.cmp(&a.3))
                .then_with(|| b.4.cmp(&a.4))
                .then_with(|| b.2.cmp(&a.2))
        });

        let mut w = JsonWriter::with_capacity(4096);
        w.begin_obj();
        w.kv_u64("qps", qps);
        w.kv_u64("in_flight", inner.in_flight);
        w.kv_u64("total_requests", inner.total_requests);
        w.kv_u64("rx_bps", rx_bps);
        w.kv_u64("tx_bps", tx_bps);
        w.kv_u64("status_2xx_60s", status_2xx_60s);
        w.kv_u64("status_4xx_60s", status_4xx_60s);
        w.kv_u64("status_5xx_60s", status_5xx_60s);
        w.kv_u64("waf_blocked_60s", waf_blocked_60s);
        w.kv_u64("waf_blocked_total", inner.total_waf_blocked);
        w.kv_u64("active_ip_count", visitor_rows.len() as u64);

        // Chronological 60-second sparklines (index 0 = now-59s, index 59 = now).
        let oldest_sec = now_sec.saturating_sub((RING_SECONDS - 1) as u64);
        w.key_arr("sparkline_qps_60s");
        for i in 0..RING_SECONDS {
            let s = oldest_sec.saturating_add(i as u64);
            let slot = inner.ring[(s % RING_SECONDS as u64) as usize];
            w.val_u64(slot.qps);
        }
        w.end_arr();

        w.key_arr("sparkline_rx_bps_60s");
        for i in 0..RING_SECONDS {
            let s = oldest_sec.saturating_add(i as u64);
            let slot = inner.ring[(s % RING_SECONDS as u64) as usize];
            w.val_u64(slot.rx_bytes.saturating_mul(8));
        }
        w.end_arr();

        w.key_arr("sparkline_tx_bps_60s");
        for i in 0..RING_SECONDS {
            let s = oldest_sec.saturating_add(i as u64);
            let slot = inner.ring[(s % RING_SECONDS as u64) as usize];
            w.val_u64(slot.tx_bytes.saturating_mul(8));
        }
        w.end_arr();

        w.key_obj("listeners");
        for (id, lm) in inner.listeners.iter_mut() {
            let (qps_10s, l_rx, l_tx) = lm.ring.stats(now_sec);
            w.key_obj(id);
            w.kv_u64("in_flight", lm.in_flight);
            w.kv_u64("total_reqs", lm.total_reqs);
            w.kv_f64("qps_10s", qps_10s, 2);
            w.kv_u64("rx_bps", l_rx);
            w.kv_u64("tx_bps", l_tx);
            w.kv_u64("waf_blocked", lm.waf_blocked);
            w.end_obj();
        }
        w.end_obj();

        w.key_obj("sites");
        for (id, sm) in inner.sites.iter_mut() {
            let (qps_10s, s_rx, s_tx) = sm.ring.stats(now_sec);
            w.key_obj(id);
            w.kv_u64("in_flight", sm.in_flight);
            w.kv_u64("total_reqs", sm.total_reqs);
            w.kv_f64("qps_10s", qps_10s, 2);
            w.kv_u64("rx_bps", s_rx);
            w.kv_u64("tx_bps", s_tx);
            w.key_obj("upstream_health");
            for (u, &healthy) in &sm.upstream_health {
                w.kv_bool(u, healthy);
            }
            w.end_obj();
            w.end_obj();
        }
        w.end_obj();

        w.key_arr("visitors");
        for (ip, in_flight, last_seen_sec, reqs_60s, bytes_60s) in visitor_rows {
            w.begin_obj();
            w.kv_str("ip", &ip);
            w.kv_u64("in_flight", in_flight);
            w.kv_u64("last_seen_sec", last_seen_sec);
            w.kv_u64("reqs_60s", reqs_60s);
            w.kv_u64("bytes_60s", bytes_60s);
            w.end_obj();
        }
        w.end_arr();

        w.end_obj();
        w.into_string()
    }
}

/// Spawn the `0600` Unix domain socket metrics server serving 1-line JSON snapshots per connection.
/// Uses non-blocking `poll(2)` with 250ms wakeups for instant clean shutdown.
pub fn spawn_metrics_uds_server(
    sock_path: PathBuf,
    hub: Arc<MetricsHub>,
    stop: Arc<AtomicBool>,
) -> io::Result<thread::JoinHandle<()>> {
    if let Some(parent) = sock_path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent)?;
        }
    }
    let _ = fs::remove_file(&sock_path);
    let listener = UnixListener::bind(&sock_path)?;
    let _ = fs::set_permissions(&sock_path, fs::Permissions::from_mode(0o600));
    listener.set_nonblocking(true)?;

    thread::Builder::new()
        .name("fg-metrics-uds".to_string())
        .stack_size(UDS_THREAD_STACK_BYTES)
        .spawn(move || {
            let fd = listener.as_raw_fd();
            while !stop.load(Ordering::Relaxed) {
                let mut pfd = pollfd {
                    fd,
                    events: POLLIN,
                    revents: 0,
                };
                let prc = unsafe { poll(&mut pfd, 1, 250) };
                if prc <= 0 {
                    continue;
                }
                loop {
                    match listener.accept() {
                        Ok((mut stream, _)) => {
                            let _ = stream.set_nonblocking(false);
                            let _ = stream.set_write_timeout(Some(Duration::from_millis(500)));
                            let mut payload = hub.render_metrics_json();
                            payload.push('\n');
                            let _ = stream.write_all(payload.as_bytes());
                            let _ = stream.flush();
                        }
                        Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
                        Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                        Err(_) => break,
                    }
                }
            }
            let _ = fs::remove_file(&sock_path);
        })
        .map_err(|e| io::Error::new(io::ErrorKind::Other, format!("uds spawn failed: {e}")))
}

/// Query live metrics JSON from the FerroGate daemon over its Unix domain socket
/// (500ms timeout, bounded 128 KiB read).
pub fn query_daemon_metrics_json(sock_path: &Path) -> Option<String> {
    let mut stream = UnixStream::connect(sock_path).ok()?;
    let _ = stream.set_read_timeout(Some(Duration::from_millis(500)));
    let _ = stream.set_write_timeout(Some(Duration::from_millis(500)));
    let mut buf = Vec::with_capacity(2048);
    Read::take(&mut stream, MAX_UDS_JSON_BYTES)
        .read_to_end(&mut buf)
        .ok()?;
    let s = String::from_utf8(buf).ok()?;
    let trimmed = s.trim();
    if trimmed.is_empty() {
        None
    } else {
        Some(trimmed.to_string())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ferro_common::json::JsonValue;

    #[test]
    fn ring_buffer_advances_and_bounds_visitors_to_64() {
        let hub = MetricsHub::new();
        let t0 = 10_000u64;
        hub.record_request_at("main", Some("nas"), "10.1.1.1", 200, false, t0, 1_700_000_000);
        hub.record_request_at("main", Some("nas"), "10.1.1.1", 403, true, t0, 1_700_000_000);
        hub.record_bytes_at("main", Some("nas"), "10.1.1.1", 100, 250, t0, 1_700_000_000);
        hub.set_upstream_health("nas", "http://127.0.0.1:5000", true);

        // Advance 3 seconds and record one more request.
        hub.record_request_at(
            "main",
            Some("nas"),
            "10.1.1.2",
            502,
            false,
            t0 + 3,
            1_700_000_003,
        );

        let raw = hub.render_metrics_json_at(t0 + 3);
        let parsed = JsonValue::parse(&raw).expect("valid JSON");
        assert_eq!(parsed.get_u64("total_requests"), Some(3));
        assert_eq!(parsed.get_u64("qps"), Some(1));
        assert_eq!(parsed.get_u64("status_2xx_60s"), Some(1));
        assert_eq!(parsed.get_u64("status_4xx_60s"), Some(1));
        assert_eq!(parsed.get_u64("status_5xx_60s"), Some(1));
        assert_eq!(parsed.get_u64("waf_blocked_60s"), Some(1));

        let sp = parsed.get_array("sparkline_qps_60s").unwrap();
        assert_eq!(sp.len(), 60);
        assert_eq!(sp[59].as_u64(), Some(1));
        assert_eq!(sp[56].as_u64(), Some(2));

        // Add 100 distinct visitors -> strictly capped at 64.
        for i in 0..100u32 {
            let ip = format!("198.51.100.{}", i);
            hub.record_request_at("main", None, &ip, 200, false, t0 + 4, 1_700_000_004);
        }
        let raw2 = hub.render_metrics_json_at(t0 + 4);
        let parsed2 = JsonValue::parse(&raw2).unwrap();
        let visitors = parsed2.get_array("visitors").unwrap();
        assert!(visitors.len() <= MAX_VISITORS);
        assert_eq!(visitors.len(), MAX_VISITORS);
    }

    #[test]
    fn uds_metrics_server_roundtrip() {
        let hub = Arc::new(MetricsHub::new());
        hub.on_conn_open("http_80", "127.0.0.1");
        hub.record_request("http_80", Some("app"), "127.0.0.1", 200, false);
        hub.record_bytes("http_80", Some("app"), "127.0.0.1", 512, 1024);
        hub.set_upstream_health("app", "http://127.0.0.1:8080", true);

        let sock = PathBuf::from(format!(
            "/tmp/fg-metrics-{}-{}.sock",
            std::process::id(),
            monotonic_ms()
        ));
        let stop = Arc::new(AtomicBool::new(false));
        let handle = spawn_metrics_uds_server(sock.clone(), hub.clone(), stop.clone()).unwrap();

        let json_str = query_daemon_metrics_json(&sock).expect("should read metrics from UDS");
        let v = JsonValue::parse(&json_str).expect("UDS output must be valid JSON");
        assert_eq!(v.get_u64("total_requests"), Some(1));
        assert_eq!(v.get_u64("in_flight"), Some(1));
        assert_eq!(v.get_u64("active_ip_count"), Some(1));
        assert_eq!(v.get_array("sparkline_qps_60s").unwrap().len(), 60);
        assert_eq!(v.get_array("sparkline_rx_bps_60s").unwrap().len(), 60);
        assert_eq!(v.get_array("sparkline_tx_bps_60s").unwrap().len(), 60);
        assert!(v.get("listeners").and_then(|o| o.get("http_80")).is_some());
        assert!(v.get("sites").and_then(|o| o.get("app")).is_some());

        stop.store(true, Ordering::Relaxed);
        handle.join().unwrap();
        assert!(!sock.exists());
    }
}
