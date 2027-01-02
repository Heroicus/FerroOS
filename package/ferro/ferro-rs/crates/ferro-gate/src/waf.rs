// SPDX-License-Identifier: GPL-2.0-only
//! Bounded 1024-entry LRU per-IP token bucket, traversal/probe path blocklist & client header guard.

use std::collections::HashMap;
use std::sync::Mutex;

use ferro_sys::libc_ffi::monotonic_ms;

use crate::config::ListenerConfig;

pub const MAX_WAF_BUCKETS: usize = 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WafDecision {
    Allow,
    RateLimited,
    BlockedPath,
    BlockedClient,
}

const BLOCKED_PATH_PATTERNS: &[&str] = &[
    "/.env",
    "/.git",
    "/wp-login.php",
    "/wp-admin",
    "/cgi-bin/",
    "/phpmyadmin",
    "/actuator",
];

/// Fast traversal, null-byte, and common scanner/probe path check (case-insensitive, percent-decoded).
pub fn inspect_path_quick(path: &str) -> WafDecision {
    if path.is_empty() {
        return WafDecision::Allow;
    }

    // Raw check catches encoded null bytes and traversal before decoding.
    let raw_lower = path.to_ascii_lowercase();
    if raw_lower.contains('\0')
        || raw_lower.contains("%00")
        || raw_lower.contains("..")
        || raw_lower.contains("%2e%2e")
        || raw_lower.contains("%2e.")
        || raw_lower.contains(".%2e")
    {
        return WafDecision::BlockedPath;
    }

    // Decode up to 2 passes to catch double-encoded probes (e.g. `%252e%252e`, `%252f.git`).
    let path_only = path.split('?').next().unwrap_or(path);
    let pass1 = percent_decode_lossy(path_only);
    let pass2 = percent_decode_lossy(&pass1);
    let normalized = pass2.replace('\\', "/").to_ascii_lowercase();

    if normalized.contains('\0') || normalized.contains("..") {
        return WafDecision::BlockedPath;
    }

    for &pat in BLOCKED_PATH_PATTERNS {
        if normalized.contains(pat) {
            return WafDecision::BlockedPath;
        }
    }

    // Also reject `/cgi-bin` exact without trailing slash.
    if normalized == "/cgi-bin" {
        return WafDecision::BlockedPath;
    }

    WafDecision::Allow
}

fn percent_decode_lossy(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let (Some(hi), Some(lo)) = (hex_val(bytes[i + 1]), hex_val(bytes[i + 2])) {
                out.push((hi << 4) | lo);
                i += 3;
                continue;
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

#[derive(Debug, Clone)]
struct IpBucket {
    /// Scaled tokens where 1000 milli-tokens == 1 request token.
    tokens_milli: u64,
    last_refill_ms: u64,
    last_seen_ms: u64,
}

#[derive(Debug, Default)]
struct WafState {
    buckets: HashMap<String, IpBucket>,
}

impl WafState {
    fn check_rate_limit(&mut self, ip: &str, rps: u32, burst: u32, now_ms: u64) -> WafDecision {
        if rps == 0 && burst == 0 {
            return WafDecision::Allow;
        }
        let eff_burst = burst.max(rps).max(1) as u64;
        let max_milli = eff_burst.saturating_mul(1000);

        if let Some(bucket) = self.buckets.get_mut(ip) {
            let elapsed_ms = now_ms.saturating_sub(bucket.last_refill_ms);
            // `elapsed_ms * rps` equals exact milli-tokens refilled at `rps` tokens/sec.
            let refill = elapsed_ms.saturating_mul(rps as u64);
            bucket.tokens_milli = bucket.tokens_milli.saturating_add(refill).min(max_milli);
            bucket.last_refill_ms = now_ms;
            bucket.last_seen_ms = now_ms;
            if bucket.tokens_milli >= 1000 {
                bucket.tokens_milli -= 1000;
                return WafDecision::Allow;
            }
            return WafDecision::RateLimited;
        }

        // Enforce strict bounded RAM cap (1024 entries): evict oldest `last_seen_ms` on overflow.
        if self.buckets.len() >= MAX_WAF_BUCKETS {
            if let Some(oldest_key) = self
                .buckets
                .iter()
                .min_by_key(|(_, b)| b.last_seen_ms)
                .map(|(k, _)| k.clone())
            {
                self.buckets.remove(&oldest_key);
            }
        }

        let initial_after_one = max_milli.saturating_sub(1000);
        self.buckets.insert(
            ip.to_string(),
            IpBucket {
                tokens_milli: initial_after_one,
                last_refill_ms: now_ms,
                last_seen_ms: now_ms,
            },
        );
        WafDecision::Allow
    }
}

/// Thread-safe bounded WAF engine (path blocker + client UA filter + 1024-entry LRU token bucket).
pub struct WafEngine {
    state: Mutex<WafState>,
}

impl Default for WafEngine {
    fn default() -> Self {
        Self::new()
    }
}

impl WafEngine {
    pub fn new() -> Self {
        Self {
            state: Mutex::new(WafState {
                buckets: HashMap::with_capacity(64),
            }),
        }
    }

    pub fn check_request(
        &self,
        ip: &str,
        path: &str,
        client_header: Option<&str>,
        listener_cfg: &ListenerConfig,
    ) -> WafDecision {
        self.check_request_at(ip, path, client_header, listener_cfg, monotonic_ms())
    }

    pub fn check_request_at(
        &self,
        ip: &str,
        path: &str,
        client_header: Option<&str>,
        listener_cfg: &ListenerConfig,
        now_ms: u64,
    ) -> WafDecision {
        if !listener_cfg.waf_enabled {
            return WafDecision::Allow;
        }

        let path_dec = inspect_path_quick(path);
        if path_dec != WafDecision::Allow {
            return path_dec;
        }

        if let Some(ua) = client_header {
            if !listener_cfg.waf_block_ua.is_empty() {
                let ua_lower = ua.to_ascii_lowercase();
                for pat in &listener_cfg.waf_block_ua {
                    let p = pat.trim();
                    if !p.is_empty() && ua_lower.contains(&p.to_ascii_lowercase()) {
                        return WafDecision::BlockedClient;
                    }
                }
            }
        }

        let mut guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
        guard.check_rate_limit(ip, listener_cfg.waf_rps, listener_cfg.waf_burst, now_ms)
    }

    pub fn bucket_count(&self) -> usize {
        self.state
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .buckets
            .len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn inspect_path_blocks_traversal_null_and_common_probes() {
        for bad in [
            "/../etc/passwd",
            "/static/%2e%2e/secret",
            "/static/%252e%252e/secret",
            "/index.html%00.png",
            "/foo\0bar",
            "/.env",
            "/.ENV.local",
            "/.git/config",
            "/WP-LOGIN.PHP",
            "/wp-admin/install.php",
            "/cgi-bin/luci",
            "/phpMyAdmin/index.php",
            "/actuator/env",
            "/%2e%65nv",
        ] {
            assert_eq!(
                inspect_path_quick(bad),
                WafDecision::BlockedPath,
                "expected BlockedPath for {bad}"
            );
        }

        for good in [
            "/",
            "/index.html",
            "/api/v1/status?ok=1",
            "/assets/app.min.js",
            "/docs/env-guide.html",
        ] {
            assert_eq!(
                inspect_path_quick(good),
                WafDecision::Allow,
                "expected Allow for {good}"
            );
        }
    }

    #[test]
    fn waf_enforces_ua_block_rate_limit_and_1024_lru_cap() {
        let waf = WafEngine::new();
        let mut lcfg = ListenerConfig::default();
        lcfg.waf_enabled = true;
        lcfg.waf_rps = 2;
        lcfg.waf_burst = 3;
        lcfg.waf_block_ua = vec!["sqlmap".to_string(), "nikto".to_string()];

        // UA blocking (case-insensitive)
        assert_eq!(
            waf.check_request_at("10.0.0.1", "/", Some("Mozilla/5.0 SQLMap/1.8"), &lcfg, 1000),
            WafDecision::BlockedClient
        );

        // Burst of 3 allowed at t=1000, 4th rate limited
        assert_eq!(
            waf.check_request_at("10.0.0.2", "/", Some("curl/8.0"), &lcfg, 1000),
            WafDecision::Allow
        );
        assert_eq!(
            waf.check_request_at("10.0.0.2", "/", Some("curl/8.0"), &lcfg, 1000),
            WafDecision::Allow
        );
        assert_eq!(
            waf.check_request_at("10.0.0.2", "/", Some("curl/8.0"), &lcfg, 1000),
            WafDecision::Allow
        );
        assert_eq!(
            waf.check_request_at("10.0.0.2", "/", Some("curl/8.0"), &lcfg, 1000),
            WafDecision::RateLimited
        );

        // After 500ms at 2 rps -> 1 token refilled
        assert_eq!(
            waf.check_request_at("10.0.0.2", "/", Some("curl/8.0"), &lcfg, 1500),
            WafDecision::Allow
        );
        assert_eq!(
            waf.check_request_at("10.0.0.2", "/", Some("curl/8.0"), &lcfg, 1500),
            WafDecision::RateLimited
        );

        // Flood 1500 unique IPs -> LRU cap strictly bounded at 1024
        for i in 0..1500u32 {
            let ip = format!("192.0.{}.{}", (i / 256) % 256, i % 256);
            assert_eq!(
                waf.check_request_at(&ip, "/ok", None, &lcfg, 2000 + i as u64),
                WafDecision::Allow
            );
            assert!(waf.bucket_count() <= MAX_WAF_BUCKETS);
        }
        assert_eq!(waf.bucket_count(), MAX_WAF_BUCKETS);
    }
}
