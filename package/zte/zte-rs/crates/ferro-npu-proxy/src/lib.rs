// SPDX-License-Identifier: GPL-2.0-only
//! FerroOS zero-CPU NPU hardware VPS tunnel (`ferro-npu-proxy`) + Clash/Mihomo
//! Split-Brain control plane.
//!
//! Coexists cleanly with `ferro_tproxy` / Mihomo (zero `409 CONFLICT` mutual exclusion):
//! - Uses `meta mark` `[15:8]` = `0x0300` (`META_PROXY_NPU_VPS`), leaving `ct mark`
//!   exclusively to Patch 317 SQM and passing all `006-fw4` flowtable guards into `@ft`.
//! - Enforces mutual exclusion against `ferro-ipsec-gw` so `/etc/config/dhcp` snapshots
//!   (`dns.pre.json`) never collide.
//! - Supports both `fou`/`gue` (UDP-over-IPv4 via PPU Patch `773`) and `ip6tnl`
//!   (IPv4-in-IPv6 40B fixed header, 100% HW offloaded TODAY via `319`+`340`+`380`).

pub mod clash;
pub mod config;
pub mod daemon;
pub mod dataplane;
pub mod dns;
pub mod heartbeat;
pub mod status;
pub mod sys;
pub mod uri;

#[cfg(test)]
mod tests;

use std::fs;
use std::net::IpAddr;
use std::path::{Path, PathBuf};

use ferro_common::atomic_io;
use ferro_common::json::JsonValue;
use ferro_common::locks::{acquire_under, FERRO_NPU_PROXY_LOCK};
use ferro_common::sha256::Sha256;
use zte_sys::libc_ffi::{SIGTERM, SIGUSR1};

pub use config::{
    load_config, render_uci_config, save_config, save_config_locked, sec_udp_uses_ipv6_outer,
    validate_config, validate_for_bringup, CarrierMode, NpuProxyConfig,
};
pub use status::{collect_alert_json, status_json_with, NpuHwTunnelStats, RuntimeHeartbeatState};
pub use uri::{apply_import_uri, encode_import_uri, URI_PREFIX};

use clash::{build_split_brain_plan, SplitBrainPlan};
use daemon::{
    cmd_event, run_watch_loop, signal_watch_daemon, WanProbe, WatchMachine, WatchOps,
};
use dataplane::{
    apply_fw_zone_with_wan, apply_nft_rules_preserving_dyn_with_wan, apply_nft_rules_with_wan,
    bind_fou_port_for, clear_routes, discover_wan_info, inspect_tunnel_dev_for, remove_fw_zone,
    remove_nft_rules, resolve_effective_carrier, restore_policy_rule, setup_routes,
    setup_tunnel_dev, teardown_tunnel_dev, unbind_fou_port_for, update_tunnel_local_inplace,
    withdraw_policy_rule, WanInfo,
};
use dns::{
    apply_dhcp_dns_state, apply_failopen_dns_state, restore_dhcp_dns_state,
    write_split_brain_dns_files,
};
use heartbeat::{
    send_heartbeat_udp_with_nat_port, unix_now_sec, HeartbeatAck, OP_PING, OP_UPDATE,
};
use status::{format_status_text, ENABLED_FLAG};
use sys::{is_live_root, resolve_root, CmdRunner, OfflineSysrootRunner, RealCmdRunner};

const IPSEC_GW_ENABLED_FLAG: &str = "/etc/ipsec-gw/enabled";
const INIT_SCRIPT: &str = "/etc/init.d/ferro-npu-proxy";

fn local_ip_for_carrier(
    cfg: &NpuProxyConfig,
    effective: CarrierMode,
    wan: &WanInfo,
) -> Option<IpAddr> {
    match effective {
        CarrierMode::Ip6Tnl => wan.local_v6.map(IpAddr::V6),
        CarrierMode::Fou | CarrierMode::Gue => wan.local_v4.map(IpAddr::V4),
        CarrierMode::SecUdp => {
            if sec_udp_uses_ipv6_outer(cfg) {
                wan.local_v6.map(IpAddr::V6)
            } else {
                wan.local_v4.map(IpAddr::V4)
            }
        }
    }
}

fn effective_hb_config(cfg: &NpuProxyConfig, effective: CarrierMode) -> NpuProxyConfig {
    let mut hb = cfg.clone();
    hb.carrier = effective;
    hb
}

/// Prevent `/etc/config/dhcp` snapshot (`dns.pre.json`) & routing collision with `ferro-ipsec-gw`.
pub fn check_ipsec_gw_conflict(root: &Path) -> Result<(), String> {
    if resolve_root(root, IPSEC_GW_ENABLED_FLAG).exists() {
        return Err(
            "CONFLICT: 硬件加速 IPsec 分流网关正在运行，请先关闭 IPsec 分流网关再开启 NPU 硬件隧道（避免 /etc/config/dhcp 规则冲突）"
                .to_string(),
        );
    }
    Ok(())
}

/// Deterministic SHA-256 fingerprint over `(uci_config, clash_yaml, compiled_plan, failover)`
/// so `LiveWatchOps::sync_clash_if_changed()` performs ZERO work on steady-state 25s ticks.
pub fn compute_sync_fingerprint(
    root: &Path,
    cfg: &NpuProxyConfig,
    plan: &SplitBrainPlan,
    failover_active: bool,
) -> [u8; 32] {
    let mut h = Sha256::new();
    if let Ok(uci) = fs::read(resolve_root(root, config::CONFIG_PATH)) {
        h.update(&uci);
    }
    h.update(&[0xff]);
    if let Ok(yaml) = fs::read(resolve_root(root, &cfg.clash_config_path)) {
        h.update(&yaml);
    }
    h.update(&[0xfe, if failover_active { 1 } else { 0 }]);
    h.update(&[if plan.mihomo_dns_ready { 1 } else { 0 }]);
    h.update(&plan.effective_mihomo_dns_port.to_be_bytes());
    h.update(&[match plan.default_match {
        None => 0,
        Some(clash::RuleTarget::NpuVps) => 1,
        Some(clash::RuleTarget::Direct) => 2,
        Some(clash::RuleTarget::Airport) => 3,
        Some(clash::RuleTarget::Reject) => 4,
    }]);
    for list in [
        &plan.vps_domains,
        &plan.airport_domains,
        &plan.direct_domains,
        &plan.vps_cidrs_v4,
        &plan.airport_cidrs_v4,
        &plan.direct_cidrs_v4,
    ] {
        h.update(&[0xfd]);
        for s in list {
            h.update(s.as_bytes());
            h.update(&[0]);
        }
    }
    h.finalize()
}

/// Bring up `ferro-npu-proxy` acquiring `FERRO_NPU_PROXY_LOCK`.
pub fn cmd_up(root: &Path) -> Result<String, String> {
    let _lock = acquire_under(root, FERRO_NPU_PROXY_LOCK)
        .map_err(|e| format!("failed acquiring npu-proxy lock: {e}"))?;
    cmd_up_locked(root)
}

pub fn cmd_up_locked(root: &Path) -> Result<String, String> {
    if is_live_root(root) {
        cmd_up_locked_with(root, &RealCmdRunner, true)
    } else {
        cmd_up_locked_with(root, &OfflineSysrootRunner::new(root), false)
    }
}

pub fn cmd_up_locked_with(
    root: &Path,
    runner: &dyn CmdRunner,
    live_net: bool,
) -> Result<String, String> {
    check_ipsec_gw_conflict(root)?;
    let cfg = load_config(root)?;
    validate_for_bringup(&cfg)?;

    let wan = discover_wan_info(&cfg, runner);
    let plan = build_split_brain_plan(root, &cfg, live_net);

    let rollback = || {
        let _ = fs::remove_file(resolve_root(root, ENABLED_FLAG));
        let _ = config::set_uci_enabled_locked(root, false);
        remove_nft_rules(runner);
        clear_routes(root, &cfg, runner);
        teardown_tunnel_dev(root, &cfg, runner);
        let _ = remove_fw_zone(root, &cfg.dev_name, runner);
    };

    // For FOU/GUE (or SecUdp fallback to FOU) under live net + PSK: before `ip fou add`
    // binds `local_udp_port`, tear down any stale FOU socket and send an initial `OP_UPDATE`
    // directly from `local_udp_port` so port-remapping CGNAT exposes the external UDP port!
    // Active `SecUdp` uses `zx_sec_udp` without `ip fou add`, so zero `EADDRINUSE` conflict.
    let effective = resolve_effective_carrier(root, &cfg, &wan);
    let hb_cfg = effective_hb_config(&cfg, effective);
    let mut pre_ack: Option<HeartbeatAck> = None;
    if live_net && !cfg.psk.is_empty() && matches!(effective, CarrierMode::Fou | CarrierMode::Gue)
    {
        teardown_tunnel_dev(root, &cfg, runner);
        if let Ok(ack) = send_heartbeat_udp_with_nat_port(
            &hb_cfg,
            OP_UPDATE,
            wan.local_v4.map(IpAddr::V4),
            None,
            2_000,
        ) {
            pre_ack = Some(ack);
        }
    }

    if let Err(e) = setup_tunnel_dev(root, &cfg, &wan, runner) {
        rollback();
        return Err(e);
    }
    if let Err(e) = setup_routes(root, &cfg, runner, true) {
        rollback();
        return Err(e);
    }
    // Always force fw4 reload when recreating `npu0` so flowtable `@ft` binds the fresh ifindex!
    if let Err(e) = apply_fw_zone_with_wan(root, &cfg, &wan, runner, true) {
        rollback();
        return Err(e);
    }
    if let Err(e) = apply_nft_rules_with_wan(root, &cfg, &wan, &plan, runner) {
        rollback();
        return Err(e);
    }
    // Commit-last DNS mutation!
    if let Err(e) = apply_dhcp_dns_state(root, &cfg, &plan, runner) {
        rollback();
        let _ = restore_dhcp_dns_state(root, &cfg, runner);
        return Err(e);
    }

    atomic_io::write_atomic_str(&resolve_root(root, ENABLED_FLAG), "", 0o644)
        .map_err(|e| format!("failed writing {ENABLED_FLAG}: {e}"))?;
    let _ = config::set_uci_enabled_locked(root, true);

    // Record Split-Brain counts & send immediate roaming heartbeat if not already sent above.
    let mut rt = RuntimeHeartbeatState::load(root);
    rt.failover_active = false;
    rt.failover_reason.clear();
    rt.clash_vps_domains = plan.vps_domains.len() as u64;
    rt.clash_airport_domains = plan.airport_domains.len() as u64;
    rt.clash_direct_domains = plan.direct_domains.len() as u64;
    rt.clash_api_synced = plan.mihomo_api_synced;

    let final_ack = if pre_ack.is_some() {
        pre_ack
    } else if live_net && !cfg.psk.is_empty() {
        let local_ip = local_ip_for_carrier(&cfg, effective, &wan);
        send_heartbeat_udp_with_nat_port(&hb_cfg, OP_UPDATE, local_ip, None, 2_000).ok()
    } else {
        None
    };
    if let Some(ack) = final_ack {
        rt.last_ok_ts = unix_now_sec();
        rt.last_rtt_ms = Some(ack.rtt_ms);
        rt.observed_ip = ack.observed_ip.map(|ip| ip.to_string()).unwrap_or_default();
        rt.observed_port = ack.observed_port;
    }
    let _ = rt.save(root);

    // Enable & start procd `ferro-npu-proxy watch` supervisor on real OpenWrt targets.
    if resolve_root(root, INIT_SCRIPT).exists() {
        let _ = runner.run(INIT_SCRIPT, &["enable"], 5_000);
        if !signal_watch_daemon(root, SIGUSR1) {
            let _ = runner.run(INIT_SCRIPT, &["start"], 5_000);
        }
    }

    Ok(format!(
        "npu-proxy up (carrier={}, dev={}, vps_domains={}, airport_domains={})",
        cfg.carrier.as_str(),
        cfg.dev_name,
        plan.vps_domains.len(),
        plan.airport_domains.len()
    ))
}

/// Tear down `ferro-npu-proxy` cleanly, restoring `/etc/config/dhcp` & `fw4`.
pub fn cmd_down(root: &Path) -> Result<String, String> {
    let _lock = acquire_under(root, FERRO_NPU_PROXY_LOCK)
        .map_err(|e| format!("failed acquiring npu-proxy lock: {e}"))?;
    cmd_down_locked(root)
}

pub fn cmd_down_locked(root: &Path) -> Result<String, String> {
    if is_live_root(root) {
        cmd_down_locked_with(root, &RealCmdRunner)
    } else {
        cmd_down_locked_with(root, &OfflineSysrootRunner::new(root))
    }
}

pub fn cmd_down_locked_with(root: &Path, runner: &dyn CmdRunner) -> Result<String, String> {
    let cfg = load_config(root).unwrap_or_default();
    let _ = fs::remove_file(resolve_root(root, ENABLED_FLAG));
    let _ = config::set_uci_enabled_locked(root, false);
    let _ = signal_watch_daemon(root, SIGTERM);
    if resolve_root(root, INIT_SCRIPT).exists() {
        let _ = runner.run(INIT_SCRIPT, &["stop"], 5_000);
        let _ = runner.run(INIT_SCRIPT, &["disable"], 5_000);
    }
    remove_nft_rules(runner);
    clear_routes(root, &cfg, runner);
    teardown_tunnel_dev(root, &cfg, runner);
    let _ = remove_fw_zone(root, &cfg.dev_name, runner);
    let _ = restore_dhcp_dns_state(root, &cfg, runner);
    let _ = fs::remove_file(resolve_root(root, status::RUNTIME_STATE_JSON));
    Ok("npu-proxy down".to_string())
}

pub fn cmd_restart_locked(root: &Path) -> Result<String, String> {
    if is_live_root(root) {
        cmd_down_locked_with(root, &RealCmdRunner)?;
        cmd_up_locked_with(root, &RealCmdRunner, true)
    } else {
        let r = OfflineSysrootRunner::new(root);
        cmd_down_locked_with(root, &r)?;
        cmd_up_locked_with(root, &r, false)
    }
}

/// Hot-reload `table inet ferro_npu_proxy` (preserving `@vps_dyn_v4`) and Clash Split-Brain
/// `dnsmasq.d` without dropping `npu0` or overwriting degraded fail-open DNS.
pub fn cmd_sync_clash_locked(root: &Path) -> Result<String, String> {
    if is_live_root(root) {
        cmd_sync_clash_locked_with(root, &RealCmdRunner, true)
    } else {
        cmd_sync_clash_locked_with(root, &OfflineSysrootRunner::new(root), false)
    }
}

pub fn cmd_sync_clash_locked_with(
    root: &Path,
    runner: &dyn CmdRunner,
    live_net: bool,
) -> Result<String, String> {
    let cfg = load_config(root)?;
    validate_config(&cfg)?;
    let plan = build_split_brain_plan(root, &cfg, live_net);
    let mut rt = RuntimeHeartbeatState::load(root);

    // Do NOT rewrite or reload split-brain DNS while in fail-open DegradedBypass!
    if !rt.failover_active {
        write_split_brain_dns_files(root, &cfg, &plan)?;
    }
    if resolve_root(root, ENABLED_FLAG).exists() {
        let wan = discover_wan_info(&cfg, runner);
        apply_nft_rules_preserving_dyn_with_wan(root, &cfg, &wan, &plan, runner)?;
        if !rt.failover_active {
            let _ = runner.run("/etc/init.d/dnsmasq", &["reload"], 5_000);
        }
    }
    rt.clash_vps_domains = plan.vps_domains.len() as u64;
    rt.clash_airport_domains = plan.airport_domains.len() as u64;
    rt.clash_direct_domains = plan.direct_domains.len() as u64;
    rt.clash_api_synced = plan.mihomo_api_synced;
    let _ = rt.save(root);
    Ok(format!(
        "clash split-brain synced (vps={}, airport={}, direct={}, api={})",
        plan.vps_domains.len(),
        plan.airport_domains.len(),
        plan.direct_domains.len(),
        plan.mihomo_api_synced
    ))
}

/// Send an authenticated roaming heartbeat immediately, persist RTT/observed endpoint,
/// and if recovering from fail-open `DegradedBypass`, atomically restore `ip rule` + DNS!
pub fn cmd_heartbeat_locked(root: &Path, update_peer: bool) -> Result<HeartbeatAck, String> {
    let cfg = load_config(root)?;
    validate_for_bringup(&cfg)?;
    let runner = RealCmdRunner;
    let wan = discover_wan_info(&cfg, &runner);
    let effective = resolve_effective_carrier(root, &cfg, &wan);
    let hb_cfg = effective_hb_config(&cfg, effective);
    let local_ip = local_ip_for_carrier(&cfg, effective, &wan);
    let mut rt = RuntimeHeartbeatState::load(root);
    let cached_port = (rt.observed_port > 0).then_some(rt.observed_port);
    let op = if update_peer { OP_UPDATE } else { OP_PING };
    let ack = send_heartbeat_udp_with_nat_port(&hb_cfg, op, local_ip, cached_port, 2_500)?;

    rt.last_ok_ts = unix_now_sec();
    rt.last_rtt_ms = Some(ack.rtt_ms);
    rt.observed_ip = ack.observed_ip.map(|ip| ip.to_string()).unwrap_or_default();
    if ack.observed_port > 0 {
        rt.observed_port = ack.observed_port;
    }

    if rt.failover_active && resolve_root(root, ENABLED_FLAG).exists() {
        let plan = build_split_brain_plan(root, &cfg, true);
        restore_policy_rule(&cfg, &runner)?;
        apply_dhcp_dns_state(root, &cfg, &plan, &runner)?;
        rt.failover_active = false;
        rt.failover_reason.clear();
    }
    let _ = rt.save(root);
    Ok(ack)
}

pub fn cmd_status_json(root: &Path) -> Result<JsonValue, String> {
    if is_live_root(root) {
        status_json_with(root, &RealCmdRunner)
    } else {
        status_json_with(root, &OfflineSysrootRunner::new(root))
    }
}

/// Execute a watch heartbeat probe with CGNAT port-remapping hygiene:
/// - When `refresh_cgnat_port` is true on `Fou`/`Gue`: clears any stale pre-redial
///   `rt.observed_port = 0` BEFORE probing, temporarily unbinds the kernel FOU receive port
///   so `probe_fn` can bind `(local_v4, cfg.local_udp_port)` (`FLAG_USE_OBS_PORT`) without
///   `EADDRINUSE`, and **unconditionally rebinds FOU** when `rebind_fou_after` is true
///   even if the probe fails/times out!
pub fn execute_watch_heartbeat_with<F>(
    root: &Path,
    cfg: &NpuProxyConfig,
    wan: &dataplane::WanInfo,
    runner: &dyn CmdRunner,
    force_update: bool,
    refresh_cgnat_port: bool,
    rebind_fou_after: bool,
    probe_fn: F,
) -> Option<u64>
where
    F: FnOnce(&NpuProxyConfig, u8, Option<IpAddr>, Option<u16>, u64) -> Result<HeartbeatAck, String>,
{
    if cfg.psk.is_empty() {
        return Some(0);
    }
    let mut rt = RuntimeHeartbeatState::load(root);
    let eff = resolve_effective_carrier(root, cfg, wan);
    let hb_cfg = effective_hb_config(cfg, eff);
    let lip = local_ip_for_carrier(cfg, eff, wan);
    let is_fou_gue = matches!(eff, CarrierMode::Fou | CarrierMode::Gue);
    let need_fou_cycle = is_fou_gue && refresh_cgnat_port;

    let cached_port = if need_fou_cycle {
        // Erase stale pre-redial CGNAT port before probing so it can never be reused!
        if rt.observed_port != 0 {
            rt.observed_port = 0;
            let _ = rt.save(root);
        }
        unbind_fou_port_for(eff, cfg, runner);
        None
    } else {
        (rt.observed_port > 0).then_some(rt.observed_port)
    };

    let op = if force_update { OP_UPDATE } else { OP_PING };
    let res = probe_fn(&hb_cfg, op, lip, cached_port, 2_000);

    // Guarantee kernel FOU receive port is restored even on probe timeout/error!
    if need_fou_cycle && rebind_fou_after {
        let _ = bind_fou_port_for(eff, cfg, runner);
    }

    match res {
        Ok(ack) => {
            rt.last_ok_ts = unix_now_sec();
            rt.last_rtt_ms = Some(ack.rtt_ms);
            rt.observed_ip = ack.observed_ip.map(|i| i.to_string()).unwrap_or_default();
            if ack.observed_port > 0 {
                rt.observed_port = ack.observed_port;
            }
            let _ = rt.save(root);
            Some(ack.rtt_ms)
        }
        Err(_) => None,
    }
}

struct LiveWatchOps<'a> {
    root: &'a Path,
    runner: RealCmdRunner,
    last_sync_hash: Option<[u8; 32]>,
}

impl<'a> LiveWatchOps<'a> {
    fn new(root: &'a Path) -> Self {
        let mut ops = Self {
            root,
            runner: RealCmdRunner,
            last_sync_hash: None,
        };
        if let Ok(cfg) = load_config(root) {
            let plan = build_split_brain_plan(root, &cfg, false);
            let rt = RuntimeHeartbeatState::load(root);
            ops.last_sync_hash = Some(compute_sync_fingerprint(
                root,
                &cfg,
                &plan,
                rt.failover_active,
            ));
        }
        ops
    }
}

impl<'a> WatchOps for LiveWatchOps<'a> {
    fn check_wan(&mut self) -> WanProbe {
        let enabled = resolve_root(self.root, ENABLED_FLAG).exists();
        if !enabled {
            return WanProbe {
                enabled: false,
                wan_ready: false,
                wan_v4: None,
                wan_v6: None,
                tunnel_present: false,
            };
        }
        let Ok(cfg) = load_config(self.root) else {
            return WanProbe {
                enabled: true,
                wan_ready: false,
                wan_v4: None,
                wan_v6: None,
                tunnel_present: false,
            };
        };
        let wan = discover_wan_info(&cfg, &self.runner);
        let eff = resolve_effective_carrier(self.root, &cfg, &wan);
        let wan_ready = local_ip_for_carrier(&cfg, eff, &wan).is_some();
        let (tunnel_present, _, _) = inspect_tunnel_dev_for(&cfg.dev_name, eff, &self.runner);
        WanProbe {
            enabled: true,
            wan_ready,
            wan_v4: wan.local_v4,
            wan_v6: wan.local_v6,
            tunnel_present,
        }
    }

    fn update_tunnel_endpoint(&mut self) -> Result<(), String> {
        let _lock = acquire_under(self.root, FERRO_NPU_PROXY_LOCK)
            .map_err(|e| format!("lock error: {e}"))?;
        let cfg = load_config(self.root)?;
        let wan = discover_wan_info(&cfg, &self.runner);
        let _recreated = update_tunnel_local_inplace(self.root, &cfg, &wan, &self.runner)?;
        let rt = RuntimeHeartbeatState::load(self.root);
        setup_routes(self.root, &cfg, &self.runner, !rt.failover_active)?;
        // Cold-boot reconciliation: if nft table is missing after reboot, bring up full rules + DNS.
        let nft_exists = self
            .runner
            .run("nft", &["list", "table", "inet", "ferro_npu_proxy"], 3_000)
            .ok()
            .is_some_and(|o| o.code == 0);
        if !nft_exists {
            let plan = build_split_brain_plan(self.root, &cfg, true);
            let _ = apply_fw_zone_with_wan(self.root, &cfg, &wan, &self.runner, true);
            apply_nft_rules_with_wan(self.root, &cfg, &wan, &plan, &self.runner)?;
            if !rt.failover_active {
                apply_dhcp_dns_state(self.root, &cfg, &plan, &self.runner)?;
            }
        }
        Ok(())
    }

    fn send_heartbeat(&mut self, force_update: bool, refresh_cgnat_port: bool) -> Option<u64> {
        let cfg = load_config(self.root).ok()?;
        let wan = discover_wan_info(&cfg, &self.runner);
        let eff = resolve_effective_carrier(self.root, &cfg, &wan);
        let (tunnel_present, _, _) = inspect_tunnel_dev_for(&cfg.dev_name, eff, &self.runner);
        // Serialize FOU port unbind/rebind against concurrent API/CLI operations when cycling FOU.
        let _lock = if refresh_cgnat_port && matches!(eff, CarrierMode::Fou | CarrierMode::Gue) {
            acquire_under(self.root, FERRO_NPU_PROXY_LOCK).ok()
        } else {
            None
        };
        execute_watch_heartbeat_with(
            self.root,
            &cfg,
            &wan,
            &self.runner,
            force_update,
            refresh_cgnat_port,
            tunnel_present,
            send_heartbeat_udp_with_nat_port,
        )
    }

    fn enter_degraded_bypass(&mut self, reason: &str) -> Result<(), String> {
        let _lock = acquire_under(self.root, FERRO_NPU_PROXY_LOCK)
            .map_err(|e| format!("lock error: {e}"))?;
        let cfg = load_config(self.root)?;
        withdraw_policy_rule(&cfg, &self.runner);
        let _ = apply_failopen_dns_state(self.root, &cfg, &self.runner);
        let mut rt = RuntimeHeartbeatState::load(self.root);
        rt.failover_active = true;
        rt.failover_reason = reason.to_string();
        let _ = rt.save(self.root);
        Ok(())
    }

    fn exit_degraded_bypass(&mut self) -> Result<(), String> {
        let _lock = acquire_under(self.root, FERRO_NPU_PROXY_LOCK)
            .map_err(|e| format!("lock error: {e}"))?;
        let cfg = load_config(self.root)?;
        let plan = build_split_brain_plan(self.root, &cfg, true);
        restore_policy_rule(&cfg, &self.runner)?;
        let _ = apply_dhcp_dns_state(self.root, &cfg, &plan, &self.runner);
        let mut rt = RuntimeHeartbeatState::load(self.root);
        rt.failover_active = false;
        rt.failover_reason.clear();
        let _ = rt.save(self.root);
        Ok(())
    }

    fn sync_clash_if_changed(&mut self) {
        let Ok(cfg) = load_config(self.root) else {
            return;
        };
        let plan = build_split_brain_plan(self.root, &cfg, true);
        let rt = RuntimeHeartbeatState::load(self.root);
        let fp = compute_sync_fingerprint(self.root, &cfg, &plan, rt.failover_active);
        if self.last_sync_hash == Some(fp) {
            return;
        }
        if let Ok(_lock) = acquire_under(self.root, FERRO_NPU_PROXY_LOCK) {
            if cmd_sync_clash_locked_with(self.root, &self.runner, true).is_ok() {
                self.last_sync_hash = Some(fp);
            }
        }
    }
}

/// CLI entrypoint registered in `zte-core-bin` as `ferro-npu-proxy`.
pub fn run_cli(args: &[String]) -> i32 {
    let mut root = PathBuf::from("/");
    let mut pos: Vec<&str> = Vec::new();
    let mut action_flag = String::new();
    let mut iface_flag = String::new();
    let mut i = if args
        .first()
        .map(|s| s.rsplit('/').next() == Some("ferro-npu-proxy"))
        .unwrap_or(false)
    {
        1usize
    } else if args.len() > 1
        && !matches!(
            args[0].as_str(),
            "up" | "down"
                | "restart"
                | "status"
                | "sync-clash"
                | "heartbeat"
                | "import"
                | "export-uri"
                | "event"
                | "watch"
                | "--root"
                | "-h"
                | "--help"
        )
    {
        1usize
    } else {
        0usize
    };
    while i < args.len() {
        match args[i].as_str() {
            "--root" if i + 1 < args.len() => {
                root = PathBuf::from(&args[i + 1]);
                i += 2;
            }
            "--action" if i + 1 < args.len() => {
                action_flag = args[i + 1].clone();
                i += 2;
            }
            "--iface" if i + 1 < args.len() => {
                iface_flag = args[i + 1].clone();
                i += 2;
            }
            other => {
                pos.push(other);
                i += 1;
            }
        }
    }

    let Some(&cmd) = pos.first() else {
        eprintln!(
            "Usage: ferro-npu-proxy [--root DIR] <up|down|restart|status [--json]|sync-clash|heartbeat|import <uri>|export-uri|event|watch>"
        );
        return 2;
    };

    match cmd {
        "-h" | "--help" => {
            println!(
                "ferro-npu-proxy — FerroOS Zero-CPU NPU Hardware VPS Tunnel + Clash Split-Brain\n\
                 Subcommands: up | down | restart | status [--json] | sync-clash | heartbeat | import <uri> | export-uri | event | watch"
            );
            0
        }
        "up" => match cmd_up(&root) {
            Ok(msg) => {
                println!("{msg}");
                0
            }
            Err(e) => {
                eprintln!("error: {e}");
                1
            }
        },
        "down" => match cmd_down(&root) {
            Ok(msg) => {
                println!("{msg}");
                0
            }
            Err(e) => {
                eprintln!("error: {e}");
                1
            }
        },
        "restart" => {
            let _lock = match acquire_under(&root, FERRO_NPU_PROXY_LOCK) {
                Ok(g) => g,
                Err(e) => {
                    eprintln!("error: {e}");
                    return 1;
                }
            };
            match cmd_restart_locked(&root) {
                Ok(msg) => {
                    println!("{msg}");
                    0
                }
                Err(e) => {
                    eprintln!("error: {e}");
                    1
                }
            }
        }
        "status" => {
            let want_json = pos.iter().any(|&a| a == "--json");
            match cmd_status_json(&root) {
                Ok(val) => {
                    if want_json {
                        println!("{}", val.to_json_pretty());
                    } else {
                        let cfg = load_config(&root).unwrap_or_default();
                        print!("{}", format_status_text(&cfg, &val));
                    }
                    0
                }
                Err(e) => {
                    eprintln!("error: {e}");
                    1
                }
            }
        }
        "sync-clash" => {
            let _lock = match acquire_under(&root, FERRO_NPU_PROXY_LOCK) {
                Ok(g) => g,
                Err(e) => {
                    eprintln!("error: {e}");
                    return 1;
                }
            };
            match cmd_sync_clash_locked(&root) {
                Ok(msg) => {
                    println!("{msg}");
                    0
                }
                Err(e) => {
                    eprintln!("error: {e}");
                    1
                }
            }
        }
        "heartbeat" => {
            let _lock = match acquire_under(&root, FERRO_NPU_PROXY_LOCK) {
                Ok(g) => g,
                Err(e) => {
                    eprintln!("error: {e}");
                    return 1;
                }
            };
            match cmd_heartbeat_locked(&root, true) {
                Ok(ack) => {
                    println!(
                        "heartbeat ok rtt_ms={} observed_ip={} observed_port={}",
                        ack.rtt_ms,
                        ack.observed_ip
                            .map(|ip| ip.to_string())
                            .unwrap_or_else(|| "-".to_string()),
                        ack.observed_port
                    );
                    0
                }
                Err(e) => {
                    eprintln!("error: {e}");
                    1
                }
            }
        }
        "import" => {
            let Some(&raw_uri) = pos.get(1) else {
                eprintln!("error: missing ferro-npu:// URI");
                return 2;
            };
            let base = load_config(&root).unwrap_or_default();
            match apply_import_uri(&base, raw_uri).and_then(|c| save_config(&root, &c)) {
                Ok(()) => {
                    println!("imported ferro-npu config cleanly");
                    0
                }
                Err(e) => {
                    eprintln!("error: {e}");
                    1
                }
            }
        }
        "export-uri" => match load_config(&root).and_then(|c| encode_import_uri(&c)) {
            Ok(uri) => {
                println!("{uri}");
                0
            }
            Err(e) => {
                eprintln!("error: {e}");
                1
            }
        },
        "event" => match cmd_event(&root, &action_flag, &iface_flag) {
            Ok(msg) => {
                println!("{msg}");
                0
            }
            Err(e) => {
                eprintln!("error: {e}");
                1
            }
        },
        "watch" => {
            if !resolve_root(&root, ENABLED_FLAG).exists() {
                return 0;
            }
            let runner = RealCmdRunner;
            let (seed_v4, seed_v6, initial_active) = match load_config(&root) {
                Ok(cfg) => {
                    let wan = discover_wan_info(&cfg, &runner);
                    let eff = resolve_effective_carrier(&root, &cfg, &wan);
                    let (carrier_ok, lv4, lv6) =
                        inspect_tunnel_dev_for(&cfg.dev_name, eff, &runner);
                    (lv4, lv6, carrier_ok)
                }
                Err(_) => (None, None, false),
            };
            let mut wm = WatchMachine::new_seeded(seed_v4, seed_v6, initial_active);
            let mut ops = LiveWatchOps::new(&root);
            match run_watch_loop(&root, &mut wm, &mut ops) {
                Ok(()) => 0,
                Err(e) => {
                    eprintln!("error: {e}");
                    1
                }
            }
        }
        other => {
            eprintln!("ferro-npu-proxy: unknown subcommand '{other}'");
            2
        }
    }
}
