// SPDX-License-Identifier: GPL-2.0-only
//! Dual Pure-Rust IPC Transport for `ferro-fttr` (ZERO `libubus` / `libubox`):
//! 1. Primary root-only `0600` UDS server `/var/run/ferro-fttr.sock` speaking line-delimited JSON-RPC 2.0
//! 2. Drop-in pure-Rust `"zte.fttr"` ubus object via `ferro_wifi_ctl::ubus_wire`
//!
//! Preserves 100% JSON schema parity for `status`, `onu_stats`, `mib_dump`, `action` (all 16 commands),
//! and `reload` (with `urx_profile` startup-only `UBUS_STATUS_NOT_SUPPORTED` guard).

use std::fs;
use std::io::{self, BufRead, BufReader, Write};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::io::{AsRawFd, RawFd};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::time::Duration;

use ferro_common::json::JsonValue;
use ferro_wifi_ctl::ubus_wire::{
    UbusClient, UbusEvent, UbusMethodSpec, UbusObjectSpec, BLOBMSG_TYPE_BOOL, BLOBMSG_TYPE_INT32,
    BLOBMSG_TYPE_STRING, UBUS_STATUS_INVALID_ARGUMENT, UBUS_STATUS_METHOD_NOT_FOUND,
    UBUS_STATUS_NOT_FOUND, UBUS_STATUS_NOT_SUPPORTED, UBUS_STATUS_NO_DATA,
    UBUS_STATUS_SYSTEM_ERROR,
};
use zwrt_olt::bus::LaserLeaseState;

use crate::config;
use crate::omci::{self, encode_hex_lower, select_mib_entries_for_rpc};
use crate::types::{
    err, errno_str, log_err, DriftMode, FttrContext, OmciProvPhase, OnuState, UrxProfile,
    DEFAULT_UDS_SOCK, FTTR_DISCOVERY_BOOST_SEC, FTTR_LASER_LEASE_MS, FTTR_MAX_ONUS, FTTR_MAX_UNIS,
};
use crate::zx201;

const MAX_UDS_LINE_BYTES: usize = 64 * 1024;
const MAX_UDS_RESP_BYTES: usize = 512 * 1024;

/// Structured RPC error mapped cleanly to both ubus status codes and JSON-RPC 2.0 errors.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RpcError {
    pub ubus_status: u32,
    pub message: String,
}

impl RpcError {
    pub fn new(ubus_status: u32, message: impl Into<String>) -> Self {
        Self {
            ubus_status,
            message: message.into(),
        }
    }
}

// ============================================================================
// Exact `zte.fttr` JSON Builders & Method Dispatcher
// ============================================================================

pub fn build_status_json(ctx: &FttrContext) -> JsonValue {
    let mono_now = ctx.mono_sec();
    let drift_str = if ctx.hw_ready && !ctx.urx_ind_ok {
        "unavailable"
    } else {
        match ctx.effective_drift_mode() {
            DriftMode::On => "on",
            DriftMode::Monitor => "monitor",
            DriftMode::Off | DriftMode::Auto => "off",
        }
    };
    let urx_prof_str = if !ctx.hw_ready {
        "none"
    } else if !ctx.urx_2x {
        "native"
    } else if ctx.urx_prof == UrxProfile::Stock {
        "stock"
    } else {
        "legacy"
    };

    let mut pairs: Vec<(String, JsonValue)> = Vec::with_capacity(32);
    pairs.push(("hw_ready".into(), JsonValue::Bool(ctx.hw_ready)));
    pairs.push(("bip_errors".into(), JsonValue::Uint(ctx.bip_watch_total as u64)));
    pairs.push((
        "bip_last_delta".into(),
        JsonValue::Uint(ctx.bip_watch_last_delta as u64),
    ));
    pairs.push(("relocks".into(), JsonValue::Uint(ctx.relocks as u64)));
    pairs.push((
        "relocks_since_sync".into(),
        JsonValue::Uint(ctx.relocks_since_sync as u64),
    ));
    pairs.push((
        "relight_fail_streak".into(),
        JsonValue::Uint(ctx.relight_fail_streak as u64),
    ));
    pairs.push((
        "garbled_relights".into(),
        JsonValue::Uint(ctx.garbled_relight_total as u64),
    ));
    pairs.push(("drift_control".into(), JsonValue::Str(drift_str.into())));
    pairs.push(("urx_profile".into(), JsonValue::Str(urx_prof_str.into())));
    pairs.push(("laser_on".into(), JsonValue::Bool(ctx.laser_on)));
    pairs.push((
        "laser_guard".into(),
        JsonValue::Str(zx201::laser_lease_name(ctx).into()),
    ));
    pairs.push((
        "laser_lease_ms".into(),
        JsonValue::Uint(if ctx.lease_state == LaserLeaseState::Armed {
            FTTR_LASER_LEASE_MS as u64
        } else {
            0
        }),
    ));
    pairs.push((
        "laser_forced_off".into(),
        JsonValue::Uint(ctx.lease_forced as u64),
    ));
    if ctx.lease_state == LaserLeaseState::Error {
        pairs.push((
            "laser_guard_error".into(),
            JsonValue::Str(errno_str(ctx.lease_err).into()),
        ));
    }
    pairs.push(("calibrated".into(), JsonValue::Bool(ctx.bosa.calibrated)));
    pairs.push(("cal_crc32".into(), JsonValue::Uint(ctx.bosa.cal_crc32 as u64)));
    pairs.push((
        "bob_chip".into(),
        JsonValue::Str(if ctx.bosa.is_ux3326s { "UX3326S" } else { "UX3326" }.into()),
    ));
    if ctx.bosa.is_ux3326s {
        pairs.push((
            "cal_verify_errors".into(),
            JsonValue::Uint(ctx.bosa.verify_errors as u64),
        ));
        pairs.push((
            "olt_bosa_rx_dbm".into(),
            JsonValue::Float(ctx.bosa.rx_power_dbm),
        ));
    }
    pairs.push((
        "olt_rx_supported".into(),
        JsonValue::Bool(ctx.bosa.olt_rx_supported),
    ));
    pairs.push(("olt_tx_dbm".into(), JsonValue::Float(ctx.bosa.tx_power_dbm)));
    pairs.push(("olt_bias_ma".into(), JsonValue::Float(ctx.bosa.bias_ma)));
    pairs.push(("olt_temp_c".into(), JsonValue::Float(ctx.bosa.temp_c)));
    pairs.push(("olt_vcc_v".into(), JsonValue::Float(ctx.bosa.vcc_v)));
    pairs.push(("rogue_alarm".into(), JsonValue::Bool(ctx.rogue_alarm)));
    pairs.push((
        "rogue_slot".into(),
        JsonValue::Uint(ctx.rogue_slot as u32 as u64),
    ));
    pairs.push((
        "us_data_grant_bytes".into(),
        JsonValue::Uint(ctx.us_data_grant_bytes as u64),
    ));
    pairs.push((
        "us_data_grant_mbps".into(),
        JsonValue::Float((ctx.us_data_grant_bytes as f64) * 0.064),
    ));
    pairs.push(("qw_period_s".into(), JsonValue::Uint(ctx.qw_period_s as u64)));

    let mut online_cnt = 0u64;
    let mut onu_items = Vec::new();
    for o in &ctx.onus {
        if !o.present {
            continue;
        }
        let mut up_s = 0u64;
        if o.online {
            online_cnt += 1;
            if o.online_since_mono > 0 && mono_now >= o.online_since_mono {
                up_s = (mono_now - o.online_since_mono) as u64;
            }
        }
        let mut op: Vec<(String, JsonValue)> = Vec::with_capacity(38);
        op.push(("onu_id".into(), JsonValue::Uint(o.onu_id as u64)));
        op.push(("sn".into(), JsonValue::Str(o.sn.clone())));
        op.push((
            "alias".into(),
            JsonValue::Str(if o.alias.is_empty() {
                o.sn.clone()
            } else {
                o.alias.clone()
            }),
        ));
        op.push(("model".into(), JsonValue::Str(o.model.clone())));
        op.push(("vendor_id".into(), JsonValue::Str(o.vendor_id.clone())));
        op.push(("hw_ver".into(), JsonValue::Str(o.hw_ver.clone())));
        op.push(("omcc_ver".into(), JsonValue::Uint(o.omcc_ver as u64)));
        op.push(("fw_ver".into(), JsonValue::Str(o.fw_ver.clone())));
        op.push(("fw_ver_active".into(), JsonValue::Str(o.fw_ver_active.clone())));
        op.push((
            "fw_ver_standby".into(),
            JsonValue::Str(o.fw_ver_standby.clone()),
        ));
        op.push(("online".into(), JsonValue::Bool(o.online)));
        let omci_ready = o.online
            && !o.blocked
            && (o.state == OnuState::OmciSynced
                || o.omcc_ver > 0
                || !o.mib_entries.is_empty()
                || o.uni_count > 0);
        op.push(("omci_ready".into(), JsonValue::Bool(omci_ready)));
        op.push(("blocked".into(), JsonValue::Bool(o.blocked)));
        op.push(("whitelisted".into(), JsonValue::Bool(o.whitelisted)));
        op.push(("state".into(), JsonValue::Str(o.state.as_str().into())));
        op.push((
            "offline_reason".into(),
            JsonValue::Str(o.offline_why.as_str(o.online).into()),
        ));
        op.push(("distance_m".into(), JsonValue::Float(o.distance_m)));
        op.push((
            "eqd_bits".into(),
            JsonValue::Uint(o.eqd_bits.wrapping_add(o.eqd_adj as u32) as u64),
        ));
        op.push(("eqd_adj".into(), JsonValue::Uint(o.eqd_adj as u64)));
        op.push((
            "drift_net_bits".into(),
            JsonValue::Uint(o.drift_net as u32 as u64),
        ));
        op.push(("drift_steps".into(), JsonValue::Uint(o.drift_steps as u64)));
        op.push((
            "drift_no_dowi".into(),
            JsonValue::Uint(o.drift_no_dowi as u64),
        ));
        op.push(("drift_both".into(), JsonValue::Uint(o.drift_both as u64)));
        op.push((
            "drift_avg_pos".into(),
            JsonValue::Uint(o.drift_avg_pos as u64),
        ));
        op.push((
            "drift_avg_neg".into(),
            JsonValue::Uint(o.drift_avg_neg as u64),
        ));
        op.push(("dowi".into(), JsonValue::Bool(o.drift_dowi)));
        op.push((
            "olt_rx_supported".into(),
            JsonValue::Bool(o.olt_rx_supported),
        ));
        if o.olt_rx_supported {
            op.push(("olt_rx_dbm".into(), JsonValue::Float(o.olt_rx_dbm)));
        }
        op.push(("onu_rx_dbm".into(), JsonValue::Float(o.onu_rx_dbm)));
        op.push(("onu_tx_dbm".into(), JsonValue::Float(o.onu_tx_dbm)));
        op.push(("data_gem".into(), JsonValue::Uint(o.data_gem as u64)));
        op.push(("uptime_s".into(), JsonValue::Uint(up_s)));
        op.push((
            "mib_me_count".into(),
            JsonValue::Uint(o.mib_entries.len() as u64),
        ));
        op.push((
            "mib_vendor_me_count".into(),
            JsonValue::Uint(o.mib_vendor_count as u64),
        ));
        op.push((
            "rate_limit_us_kbps".into(),
            JsonValue::Uint(o.rate_limit_us_kbps as u64),
        ));
        op.push((
            "rate_limit_ds_kbps".into(),
            JsonValue::Uint(o.rate_limit_ds_kbps as u64),
        ));

        let alarm_items: Vec<JsonValue> = o
            .alarms
            .iter()
            .map(|a| {
                JsonValue::Object(vec![
                    ("me_class".into(), JsonValue::Uint(a.me_class as u64)),
                    ("me_inst".into(), JsonValue::Uint(a.me_inst as u64)),
                    ("bitmap_hex".into(), JsonValue::Str(encode_hex_lower(&a.bitmap))),
                ])
            })
            .collect();
        op.push(("alarms".into(), JsonValue::Array(alarm_items)));

        let mut uni_items = Vec::new();
        let ucnt = (o.uni_count as usize).min(FTTR_MAX_UNIS);
        for (p, u) in o.unis.iter().take(ucnt).enumerate() {
            uni_items.push(JsonValue::Object(vec![
                ("port".into(), JsonValue::Uint((p + 1) as u64)),
                ("me_inst".into(), JsonValue::Uint(u.me_inst as u64)),
                ("link".into(), JsonValue::Bool(u.link_up)),
                ("admin_locked".into(), JsonValue::Bool(u.admin_locked)),
                ("speed_mbps".into(), JsonValue::Uint(u.speed_mbps as u64)),
                (
                    "max_speed_mbps".into(),
                    JsonValue::Uint(if u.max_speed_mbps != 0 {
                        u.max_speed_mbps as u64
                    } else {
                        1000
                    }),
                ),
                ("duplex".into(), JsonValue::Str(u.duplex.clone())),
                (
                    "speed_mode".into(),
                    JsonValue::Str(if u.speed_mode.is_empty() {
                        "auto".into()
                    } else {
                        u.speed_mode.clone()
                    }),
                ),
                ("vlan_id".into(), JsonValue::Uint(u.vlan_id as u64)),
                ("rx_bytes".into(), JsonValue::Uint(u.rx_bytes)),
                ("tx_bytes".into(), JsonValue::Uint(u.tx_bytes)),
                ("rx_packets".into(), JsonValue::Uint(u.rx_packets)),
                ("tx_packets".into(), JsonValue::Uint(u.tx_packets)),
                ("crc_errors".into(), JsonValue::Uint(u.crc_errors)),
                ("drop_events".into(), JsonValue::Uint(u.drop_events)),
            ]));
        }
        op.push(("unis".into(), JsonValue::Array(uni_items)));
        onu_items.push(JsonValue::Object(op));
    }

    pairs.push(("onus".into(), JsonValue::Array(onu_items)));
    pairs.push(("online_count".into(), JsonValue::Uint(online_cnt)));

    let rx = &ctx.omci_rx;
    pairs.push((
        "omci_rx".into(),
        JsonValue::Object(vec![
            ("socket_open".into(), JsonValue::Bool(ctx.omci.is_some())),
            ("socket_errors".into(), JsonValue::Uint(rx.socket_errors)),
            ("socket_frames".into(), JsonValue::Uint(rx.socket_frames)),
            ("short_frames".into(), JsonValue::Uint(rx.short_frames)),
            ("other_tpid".into(), JsonValue::Uint(rx.other_tpid)),
            ("bad_format".into(), JsonValue::Uint(rx.bad_format)),
            ("non_response".into(), JsonValue::Uint(rx.non_response)),
            ("unknown_gem".into(), JsonValue::Uint(rx.unknown_gem)),
            ("responses".into(), JsonValue::Uint(rx.responses)),
            (
                "provision_matches".into(),
                JsonValue::Uint(rx.provision_matches),
            ),
        ]),
    ));

    let tx = &ctx.omci_tx;
    pairs.push((
        "omci_tx".into(),
        JsonValue::Object(vec![
            (
                "provision_attempts".into(),
                JsonValue::Uint(tx.provision_attempts),
            ),
            (
                "provision_errors".into(),
                JsonValue::Uint(tx.provision_errors),
            ),
            ("last_errno".into(), JsonValue::Uint(tx.last_errno as u64)),
        ]),
    ));

    JsonValue::Object(pairs)
}

pub fn handle_onu_stats_rpc(ctx: &mut FttrContext, args: &JsonValue) -> Result<JsonValue, RpcError> {
    let Some(id_i64) = args.get_i64("onu_id") else {
        return Err(RpcError::new(
            UBUS_STATUS_INVALID_ARGUMENT,
            "onu_id is required",
        ));
    };
    if id_i64 < 0 {
        return Err(RpcError::new(
            UBUS_STATUS_INVALID_ARGUMENT,
            "onu_id must be non-negative",
        ));
    }
    let id = id_i64 as u32;
    let stats = zx201::olt_onu_stats(ctx, id).map_err(|rc| {
        let status = match rc {
            err::EINVAL => UBUS_STATUS_INVALID_ARGUMENT,
            err::ENOENT => UBUS_STATUS_NOT_FOUND,
            err::ENETDOWN => UBUS_STATUS_NO_DATA,
            err::EOPNOTSUPP => UBUS_STATUS_NOT_SUPPORTED,
            _ => UBUS_STATUS_SYSTEM_ERROR,
        };
        RpcError::new(status, errno_str(rc))
    })?;

    Ok(JsonValue::Object(vec![
        ("onu_id".into(), JsonValue::Uint(id as u64)),
        ("up_ploam_valid".into(), JsonValue::Uint(stats.up_ploam_valid as u64)),
        ("up_ploam_errors".into(), JsonValue::Uint(stats.up_ploam_errors as u64)),
        (
            "up_ploam_fifo_full".into(),
            JsonValue::Uint(stats.up_ploam_fifo_full as u64),
        ),
        (
            "up_fec_error_blocks".into(),
            JsonValue::Uint(stats.up_fec_error_blocks as u64),
        ),
        (
            "up_fec_error_bits".into(),
            JsonValue::Uint(stats.up_fec_error_bits as u64),
        ),
        (
            "up_fec_corrected_blocks".into(),
            JsonValue::Uint(stats.up_fec_corrected_blocks as u64),
        ),
        (
            "up_fec_code_blocks".into(),
            JsonValue::Uint(stats.up_fec_code_blocks as u64),
        ),
        ("up_burst_detected".into(), JsonValue::Uint(stats.up_burst_detected)),
        ("up_burst_lost".into(), JsonValue::Uint(stats.up_burst_lost)),
        ("up_bip_errors".into(), JsonValue::Uint(stats.up_bip_errors)),
        ("up_gem_ocg".into(), JsonValue::Uint(stats.up_gem_ocg as u64)),
        ("up_gem_ogsl".into(), JsonValue::Uint(stats.up_gem_ogsl as u64)),
        ("up_gem_bytes".into(), JsonValue::Uint(stats.up_gem_bytes as u64)),
        (
            "down_gem_frames".into(),
            JsonValue::Uint(stats.down_gem_frames as u64),
        ),
        (
            "down_payload_bytes".into(),
            JsonValue::Uint(stats.down_payload_bytes as u64),
        ),
    ]))
}

pub fn handle_mib_dump_rpc(ctx: &FttrContext, args: &JsonValue) -> Result<JsonValue, RpcError> {
    let onu_id = args.get_i64("onu_id").unwrap_or(0);
    if !(0..FTTR_MAX_ONUS as i64).contains(&onu_id) {
        return Err(RpcError::new(
            UBUS_STATUS_INVALID_ARGUMENT,
            "onu_id out of range",
        ));
    }
    let o = &ctx.onus[onu_id as usize];
    let (selected, truncated) = select_mib_entries_for_rpc(&o.mib_entries);

    let entries_json: Vec<JsonValue> = selected
        .iter()
        .map(|e| {
            JsonValue::Object(vec![
                ("me_class".into(), JsonValue::Uint(e.me_class as u64)),
                ("me_inst".into(), JsonValue::Uint(e.me_inst as u64)),
                (
                    "attr_mask".into(),
                    JsonValue::Str(format!("0x{:04x}", e.attr_mask)),
                ),
                ("data_hex".into(), JsonValue::Str(encode_hex_lower(&e.data))),
                ("vendor".into(), JsonValue::Bool(e.me_class >= 65280)),
            ])
        })
        .collect();
    let returned = entries_json.len() as u64;

    Ok(JsonValue::Object(vec![
        ("onu_id".into(), JsonValue::Uint(onu_id as u64)),
        (
            "sn".into(),
            JsonValue::Str(if o.present { o.sn.clone() } else { String::new() }),
        ),
        (
            "model".into(),
            JsonValue::Str(if o.present {
                o.model.clone()
            } else {
                String::new()
            }),
        ),
        (
            "total_entries".into(),
            JsonValue::Uint(o.mib_entries.len() as u64),
        ),
        (
            "vendor_count".into(),
            JsonValue::Uint(o.mib_vendor_count as u64),
        ),
        (
            "snapshot_path".into(),
            JsonValue::Str(o.mib_snapshot_path.clone()),
        ),
        ("truncated".into(), JsonValue::Bool(truncated)),
        (
            "uploading".into(),
            JsonValue::Bool(o.prov_phase != OmciProvPhase::Idle),
        ),
        ("entries".into(), JsonValue::Array(entries_json)),
        ("returned_entries".into(), JsonValue::Uint(returned)),
    ]))
}

fn json_bool_flex(args: &JsonValue, key: &str) -> Option<bool> {
    match args.get(key)? {
        JsonValue::Bool(b) => Some(*b),
        JsonValue::Int(n) => Some(*n != 0),
        JsonValue::Uint(n) => Some(*n != 0),
        _ => None,
    }
}

pub fn handle_action_rpc(ctx: &mut FttrContext, args: &JsonValue) -> Result<JsonValue, RpcError> {
    let cmd = args.get_str("cmd").unwrap_or("");
    let onu_id = args.get_i64("onu_id").unwrap_or(-1) as i32;
    let valid_onu = (0..FTTR_MAX_ONUS as i32).contains(&onu_id);

    ctx.idle_ticks = 0;

    let rc: Result<(), i32> = match cmd {
        "laser_on" => {
            let was_lit = ctx.laser_on;
            ctx.cancel_pending_relight();
            if ctx.bosa.i2c_fault {
                ctx.bosa.i2c_fault_lit = true;
            }
            if !ctx.hw_ready || ctx.bus.is_none() {
                Err(err::ENODEV)
            } else if !ctx.bosa.calibrated {
                Err(err::EINVAL)
            } else {
                let res = zx201::olt_set_laser(ctx, true);
                if !was_lit && ctx.laser_on {
                    zx201::olt_relock_reset(ctx);
                }
                if res.is_ok() {
                    ctx.request_poll_in(500);
                }
                res
            }
        }
        "laser_off" => {
            ctx.cancel_pending_relight();
            ctx.bosa.i2c_fault_lit = false;
            zx201::olt_set_laser(ctx, false)
        }
        "rescan" => {
            ctx.garbled_relights = 0;
            ctx.garbled_streak = 0;
            ctx.relocks_since_sync = 0;
            ctx.relock_cap_logged = false;
            ctx.relight_fail_streak = 0;
            ctx.lease_recover_streak = 0;
            ctx.force_rescan = true;
            ctx.discovery_boost_until_mono = ctx.mono_sec() + FTTR_DISCOVERY_BOOST_SEC;
            if ctx.hw_ready
                && ctx.cfg.enabled
                && ctx.bosa.calibrated
                && !ctx.laser_on
                && !ctx.relight_pending
            {
                let _ = zx201::olt_set_laser(ctx, true);
            }
            let _ = zx201::olt_poll_ploam_and_ranging(ctx);
            ctx.request_poll_in(1000);
            Ok(())
        }
        "eqd_nudge" if onu_id >= 0 && args.get_i64("value").is_some() => {
            let val = args.get_i64("value").unwrap_or(0) as i32;
            if ctx.hw_ready {
                zx201::olt_eqd_nudge(ctx, onu_id, val)
            } else {
                Err(err::ENODEV)
            }
        }
        "reboot_onu" if valid_onu => zx201::olt_reboot_onu(ctx, onu_id as u8),
        "isolate_onu" if valid_onu => zx201::olt_isolate_onu(ctx, onu_id as u8, true),
        "unisolate_onu" if valid_onu => {
            ctx.rogue_alarm = false;
            zx201::olt_isolate_onu(ctx, onu_id as u8, false)
        }
        "omci_reboot" if valid_onu => omci::reboot_onu(ctx, onu_id as usize),
        "mib_reset" if valid_onu => {
            let slot = onu_id as usize;
            if !ctx.onus[slot].present || !ctx.onus[slot].online {
                Err(err::ENOLINK)
            } else if ctx.omci.is_none() {
                Err(err::EBADF)
            } else {
                ctx.onus[slot].state = OnuState::O5Operation;
                ctx.onus[slot].prov_tries = 0;
                omci::provision_onu(ctx, slot)
            }
        }
        "mib_upload_ro" if valid_onu => omci::mib_upload_ro(ctx, onu_id as usize),
        "uni_admin" if valid_onu => match (args.get_i64("port"), json_bool_flex(args, "enable")) {
            (Some(port), Some(enable)) if (1..=FTTR_MAX_UNIS as i64).contains(&port) => {
                omci::set_uni_admin(ctx, onu_id as usize, port as u8, enable)
            }
            _ => Err(err::EINVAL),
        },
        "uni_config" if valid_onu => match args.get_i64("port") {
            Some(port) if (1..=FTTR_MAX_UNIS as i64).contains(&port) => {
                let spd = args.get_str("speed_mode");
                let vlan_raw = args.get_i64("vlan_id");
                if let Some(v) = vlan_raw {
                    if v < 0 {
                        Err(err::EINVAL)
                    } else {
                        omci::config_uni(ctx, onu_id as usize, port as u8, spd, Some(v as i32))
                    }
                } else {
                    omci::config_uni(ctx, onu_id as usize, port as u8, spd, None)
                }
            }
            _ => Err(err::EINVAL),
        },
        "onu_rate_limit" if valid_onu => {
            let us = args.get_i64("rate_us_kbps");
            let ds = args.get_i64("rate_ds_kbps");
            if us.is_some_and(|v| v < 0) || ds.is_some_and(|v| v < 0) {
                Err(err::EINVAL)
            } else {
                omci::set_rate_limit(
                    ctx,
                    onu_id as usize,
                    us.map(|v| v as i32),
                    ds.map(|v| v as i32),
                )
            }
        }
        "refresh_alarms" if valid_onu => omci::refresh_alarms(ctx, onu_id as usize),
        "poe_control" if valid_onu => {
            let en = json_bool_flex(args, "enabled").or_else(|| json_bool_flex(args, "enable"));
            match (args.get_i64("port"), en) {
                (Some(port), Some(enable)) if (1..=FTTR_MAX_UNIS as i64).contains(&port) => {
                    let me_inst = args.get_i64("me_inst").unwrap_or(-1) as i32;
                    let max_mw = args.get_i64("max_power_mw").unwrap_or(-1) as i32;
                    omci::set_poe_control(
                        ctx,
                        onu_id as usize,
                        port as u8,
                        enable,
                        me_inst,
                        max_mw,
                    )
                }
                _ => Err(err::EINVAL),
            }
        }
        "led_control" if valid_onu => {
            let en = json_bool_flex(args, "enabled").or_else(|| json_bool_flex(args, "enable"));
            match en {
                Some(enable) => {
                    let me_class = args.get_i64("me_class").unwrap_or(-1) as i32;
                    let me_inst = args.get_i64("me_inst").unwrap_or(-1) as i32;
                    omci::set_led_control(ctx, onu_id as usize, enable, me_class, me_inst)
                }
                None => Err(err::EINVAL),
            }
        }
        _ => Err(err::EINVAL),
    };

    let mut pairs = Vec::with_capacity(3);
    match rc {
        Ok(()) => {
            pairs.push(("ok".into(), JsonValue::Bool(true)));
            pairs.push(("code".into(), JsonValue::Uint(0)));
        }
        Err(code) => {
            pairs.push(("ok".into(), JsonValue::Bool(false)));
            pairs.push(("code".into(), JsonValue::Uint(code as u64)));
            pairs.push(("error".into(), JsonValue::Str(errno_str(code).into())));
        }
    }
    Ok(JsonValue::Object(pairs))
}

pub fn handle_reload_rpc(ctx: &mut FttrContext) -> Result<JsonValue, RpcError> {
    let root = ctx.sysfs.sysroot().to_path_buf();
    let restart = config::reload_uci_config(&root, ctx);
    ctx.cancel_pending_relight();
    ctx.idle_ticks = 0;

    if !ctx.cfg.enabled {
        for o in &mut ctx.onus {
            o.online = false;
        }
        ctx.us_data_grant_bytes = 0;
        ctx.qw_period_s = 0;
    } else {
        ctx.discovery_boost_until_mono = ctx.mono_sec() + FTTR_DISCOVERY_BOOST_SEC;
    }
    zx201::sync_datapath_sysfs(ctx, true);
    if ctx.bosa.i2c_fault {
        ctx.bosa.i2c_fault_lit = ctx.cfg.enabled;
    }
    if ctx.hw_ready {
        let was_lit = ctx.laser_on;
        let _ = zx201::olt_set_laser(ctx, ctx.cfg.enabled && ctx.bosa.calibrated);
        if !was_lit && ctx.laser_on {
            zx201::olt_relock_reset(ctx);
        }
    }
    ctx.request_poll_in(500);
    if restart {
        log_err("receiver setup changed, a restart is needed");
        return Err(RpcError::new(
            UBUS_STATUS_NOT_SUPPORTED,
            "urx_profile changed, restart required",
        ));
    }
    Ok(JsonValue::Object(vec![("ok".into(), JsonValue::Bool(true))]))
}

pub fn dispatch_method(
    ctx: &mut FttrContext,
    method: &str,
    params: &JsonValue,
) -> Result<JsonValue, RpcError> {
    match method {
        "status" => Ok(build_status_json(ctx)),
        "onu_stats" => handle_onu_stats_rpc(ctx, params),
        "mib_dump" => handle_mib_dump_rpc(ctx, params),
        "action" => handle_action_rpc(ctx, params),
        "reload" => handle_reload_rpc(ctx),
        _ => Err(RpcError::new(
            UBUS_STATUS_METHOD_NOT_FOUND,
            format!("unknown method '{method}'"),
        )),
    }
}

// ============================================================================
// Pure-Rust `"zte.fttr"` ubus Object Adapter (`ferro_wifi_ctl::ubus_wire`)
// ============================================================================

pub fn ubus_object_spec() -> UbusObjectSpec {
    UbusObjectSpec {
        path: "zte.fttr".to_string(),
        methods: vec![
            UbusMethodSpec::new("status", vec![]),
            UbusMethodSpec::new("onu_stats", vec![("onu_id", BLOBMSG_TYPE_INT32)]),
            UbusMethodSpec::new("mib_dump", vec![("onu_id", BLOBMSG_TYPE_INT32)]),
            UbusMethodSpec::new(
                "action",
                vec![
                    ("onu_id", BLOBMSG_TYPE_INT32),
                    ("cmd", BLOBMSG_TYPE_STRING),
                    ("value", BLOBMSG_TYPE_INT32),
                    ("port", BLOBMSG_TYPE_INT32),
                    ("enable", BLOBMSG_TYPE_BOOL),
                    ("enabled", BLOBMSG_TYPE_BOOL),
                    ("vlan_id", BLOBMSG_TYPE_INT32),
                    ("speed_mode", BLOBMSG_TYPE_STRING),
                    ("rate_us_kbps", BLOBMSG_TYPE_INT32),
                    ("rate_ds_kbps", BLOBMSG_TYPE_INT32),
                    ("me_class", BLOBMSG_TYPE_INT32),
                    ("me_inst", BLOBMSG_TYPE_INT32),
                    ("max_power_mw", BLOBMSG_TYPE_INT32),
                ],
            ),
            UbusMethodSpec::new("reload", vec![]),
        ],
    }
}

pub struct UbusFttrAdapter {
    client: UbusClient,
    obj_id: u32,
}

impl UbusFttrAdapter {
    pub fn connect_and_register(sock_path: &Path) -> io::Result<Self> {
        let mut client = UbusClient::connect(sock_path)?;
        let spec = ubus_object_spec();
        let (obj_id, _obj_type) = client.add_object(&spec)?;
        client.set_nonblocking(true)?;
        Ok(Self { client, obj_id })
    }

    pub fn raw_fd(&self) -> RawFd {
        self.client.as_raw_fd()
    }

    pub fn obj_id(&self) -> u32 {
        self.obj_id
    }

    /// Drains all readable incoming ubus invokes; returns `Err` when `ubusd` disconnected.
    pub fn handle_readable(&mut self, ctx: &mut FttrContext) -> io::Result<()> {
        loop {
            match self.client.read_event() {
                Ok(UbusEvent::Invoke(req)) => {
                    let reply = dispatch_method(ctx, &req.method, &req.data);
                    let _ = self.client.set_nonblocking(false);
                    let res = match reply {
                        Ok(val) => self.client.reply_invoke(&req, Ok(Some(&val))),
                        Err(e) => self.client.reply_invoke(&req, Err(e.ubus_status)),
                    };
                    let _ = self.client.set_nonblocking(true);
                    res?;
                }
                Ok(_) => {}
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => return Ok(()),
                Err(e) => return Err(e),
            }
        }
    }
}

impl Drop for UbusFttrAdapter {
    fn drop(&mut self) {
        let _ = self.client.set_nonblocking(false);
        let _ = self.client.remove_object(self.obj_id);
    }
}

// ============================================================================
// Primary Root-Only `0600` UDS JSON-RPC 2.0 Server (`/var/run/ferro-fttr.sock`)
// ============================================================================

pub struct UdsRpcServer {
    listener: UnixListener,
    sock_path: PathBuf,
}

impl UdsRpcServer {
    pub fn bind(sock_path: impl Into<PathBuf>) -> io::Result<Self> {
        let sock_path = sock_path.into();
        if let Some(parent) = sock_path.parent() {
            let _ = fs::create_dir_all(parent);
        }
        let _ = fs::remove_file(&sock_path);
        // Restrict umask to 0o077 before bind so the socket is never momentarily
        // group/world-accessible (and never strips +x from concurrent mkdirs).
        let prev_mask = unsafe { ferro_sys::libc_ffi::umask(0o077) };
        let bind_res = UnixListener::bind(&sock_path);
        unsafe {
            ferro_sys::libc_ffi::umask(prev_mask);
        }
        let listener = bind_res?;
        let _ = fs::set_permissions(&sock_path, fs::Permissions::from_mode(0o600));
        listener.set_nonblocking(true)?;
        Ok(Self {
            listener,
            sock_path,
        })
    }

    pub fn bind_default() -> io::Result<Self> {
        Self::bind(DEFAULT_UDS_SOCK)
    }

    pub fn raw_fd(&self) -> RawFd {
        self.listener.as_raw_fd()
    }

    pub fn sock_path(&self) -> &Path {
        &self.sock_path
    }

    /// Accepts and handles all pending UDS connections non-blockingly.
    pub fn accept_and_serve(&self, ctx: &mut FttrContext) {
        loop {
            match self.listener.accept() {
                Ok((stream, _)) => {
                    let _ = handle_uds_client(stream, ctx);
                }
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
                Err(_) => break,
            }
        }
    }
}

impl Drop for UdsRpcServer {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.sock_path);
    }
}

pub fn handle_jsonrpc_line(ctx: &mut FttrContext, line: &str) -> String {
    let parsed = match JsonValue::parse(line.trim()) {
        Ok(v) => v,
        Err(e) => {
            return JsonValue::Object(vec![
                ("jsonrpc".into(), JsonValue::Str("2.0".into())),
                ("id".into(), JsonValue::Null),
                (
                    "error".into(),
                    JsonValue::Object(vec![
                        ("code".into(), JsonValue::Int(-32700)),
                        ("message".into(), JsonValue::Str(format!("parse error: {e}"))),
                    ]),
                ),
            ])
            .to_json_string();
        }
    };

    let id = parsed.get("id").cloned().unwrap_or(JsonValue::Uint(1));
    let Some(method) = parsed.get_str("method") else {
        return JsonValue::Object(vec![
            ("jsonrpc".into(), JsonValue::Str("2.0".into())),
            ("id".into(), id),
            (
                "error".into(),
                JsonValue::Object(vec![
                    ("code".into(), JsonValue::Int(-32600)),
                    ("message".into(), JsonValue::Str("missing method".into())),
                ]),
            ),
        ])
        .to_json_string();
    };
    let empty_obj = JsonValue::Object(Vec::new());
    let params = parsed.get("params").unwrap_or(&empty_obj);

    match dispatch_method(ctx, method, params) {
        Ok(result) => JsonValue::Object(vec![
            ("jsonrpc".into(), JsonValue::Str("2.0".into())),
            ("id".into(), id),
            ("result".into(), result),
        ])
        .to_json_string(),
        Err(e) => JsonValue::Object(vec![
            ("jsonrpc".into(), JsonValue::Str("2.0".into())),
            ("id".into(), id),
            (
                "error".into(),
                JsonValue::Object(vec![
                    ("code".into(), JsonValue::Uint(e.ubus_status as u64)),
                    ("message".into(), JsonValue::Str(e.message)),
                ]),
            ),
        ])
        .to_json_string(),
    }
}

fn handle_uds_client(stream: UnixStream, ctx: &mut FttrContext) -> io::Result<()> {
    let _ = stream.set_nonblocking(false);
    // Keep read timeout short so a stalled UDS client can never starve the
    // 5000ms kernel laser lease watchdog in the single-threaded event loop.
    let _ = stream.set_read_timeout(Some(Duration::from_millis(250)));
    let _ = stream.set_write_timeout(Some(Duration::from_millis(1000)));
    let mut writer = stream.try_clone()?;
    let mut reader = BufReader::new(stream);
    let mut buf = Vec::with_capacity(256);

    for _ in 0..16 {
        buf.clear();
        let n = reader.read_until(b'\n', &mut buf)?;
        if n == 0 {
            break;
        }
        if buf.len() > MAX_UDS_LINE_BYTES {
            let err_resp = r#"{"jsonrpc":"2.0","id":null,"error":{"code":-32600,"message":"request too large"}}"#;
            let _ = writer.write_all(err_resp.as_bytes());
            let _ = writer.write_all(b"\n");
            break;
        }
        let line = String::from_utf8_lossy(&buf);
        if line.trim().is_empty() {
            continue;
        }
        let mut resp = handle_jsonrpc_line(ctx, &line);
        resp.push('\n');
        writer.write_all(resp.as_bytes())?;
        writer.flush()?;
        zx201::laser_lease_feed(ctx);
    }
    Ok(())
}

/// Client helper: invoke one JSON-RPC 2.0 method on `/var/run/ferro-fttr.sock` and return `"result"`.
pub fn uds_rpc_call(
    sock_path: &Path,
    method: &str,
    params: &JsonValue,
    timeout_ms: u64,
) -> Result<JsonValue, String> {
    let mut stream = UnixStream::connect(sock_path)
        .map_err(|e| format!("ferro-fttr socket unavailable ({}): {e}", sock_path.display()))?;
    let dur = Duration::from_millis(timeout_ms.clamp(250, 15_000));
    let _ = stream.set_read_timeout(Some(dur));
    let _ = stream.set_write_timeout(Some(dur));

    let req = JsonValue::Object(vec![
        ("jsonrpc".into(), JsonValue::Str("2.0".into())),
        ("id".into(), JsonValue::Uint(1)),
        ("method".into(), JsonValue::Str(method.into())),
        ("params".into(), params.clone()),
    ]);
    let mut wire = req.to_json_string();
    wire.push('\n');
    stream
        .write_all(wire.as_bytes())
        .map_err(|e| format!("ferro-fttr socket write failed: {e}"))?;
    let _ = stream.flush();

    let mut reader = BufReader::new(stream);
    let mut resp_bytes = Vec::new();
    let n = reader
        .read_until(b'\n', &mut resp_bytes)
        .map_err(|e| format!("ferro-fttr socket read failed: {e}"))?;
    if n == 0 {
        return Err("ferro-fttr closed connection without response".into());
    }
    if resp_bytes.len() > MAX_UDS_RESP_BYTES {
        return Err("ferro-fttr response exceeded 512 KiB safety cap".into());
    }
    let text = String::from_utf8_lossy(&resp_bytes);
    let val = JsonValue::parse(text.trim())
        .map_err(|e| format!("invalid JSON-RPC response from ferro-fttr: {e}"))?;
    if let Some(err_obj) = val.get("error") {
        let code = err_obj.get_i64("code").unwrap_or(-1);
        let msg = err_obj
            .get_str("message")
            .unwrap_or("ferro-fttr returned RPC error");
        return Err(format!("{msg} (code={code})"));
    }
    val.get("result")
        .cloned()
        .ok_or_else(|| "ferro-fttr JSON-RPC response missing result".into())
}
