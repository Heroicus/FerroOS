// SPDX-License-Identifier: GPL-2.0-only
//! FerroOS 6.5「FerroGate」— Zero-bloat native gateway suite.
//!
//! Strictly 0 external crates.io dependencies, 0 background RAM/CPU when disabled:
//! - `config`: lossless `/etc/config/ferro_gate` UCI parser/serializer & strict validators
//! - `nft_sec`: 100% kernel-native `nftables` dynamic-set IPS + multi-stage Port Knocking
//! - `tls_dyn`: lazy `dlopen("libssl.so.3")` / `dlopen("libcrypto.so.3")` TLS 1.2/1.3 & SNI store
//! - `sni_mux`: `MSG_PEEK` zero-replay single-port TLS SNI / SSH / HTTP protocol multiplexer
//! - `proxy`: bounded HTTP/1.1 + WebSocket reverse proxy, static confinement & health probes
//! - `waf`: bounded 1024-entry LRU per-IP rate limiter, probe path & client header guard
//! - `metrics`: 60-second ring buffer + top-64 visitor table exposed over `/run/ferro/gate.sock`
//! - `daemon`: on-demand `procd` multi-listener daemon with `SIGHUP` zero-drop reload
//! - `dns_providers`: AliDNS / Cloudflare / DNSPod / DNSPod-v3 drivers reusing `/etc/config/ddns`
//! - `acme`: pure-Rust RFC 8555 ACME v2 DNS-01 issuance/renewal & `uhttpd` HTTPS auto-wire
//! - `stun`: pure-Rust RFC 5389 STUN NAT1 hole-punching, keepalive, `fw4`/DNS/webhook sync
//! - `cli`: `ferro-gate` applet command dispatcher (`daemon`, `acme`, `stun`, `sec`, `validate`, `needs-daemon`)

pub mod acme;
pub mod cli;
pub mod config;
pub mod daemon;
pub mod dns_providers;
pub mod metrics;
pub mod nft_sec;
pub mod proxy;
pub mod sni_mux;
pub mod stun;
pub mod tls_dyn;
pub mod waf;

pub use cli::run_cli;
