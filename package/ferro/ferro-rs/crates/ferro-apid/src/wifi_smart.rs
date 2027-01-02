// SPDX-License-Identifier: GPL-2.0-only
//! OEM Parity Track 7: Wi-Fi Intuitive Power Presets + Throughput Booster +
//! `usteer` Wireless Load Balancing (`GET/POST /api/wireless/smart-tuning`).
//!
//! Zero fake switches — every field maps 1:1 to real OpenWrt UCI configs:
//! - Power presets & exact dBm: `/etc/config/wireless` `wifi-device` (`txpower` deleted for
//!   `wall`/`auto`, or numeric `1..=30` dBm for `standard`=20 / `balanced`=17 / `eco`=14 / `custom`).
//! - Throughput booster (`off` | `level1` | `level2`): real `wifi-device` (`he_bss_color_enabled`,
//!   `tx_burst`, `he_su_beamformer`, `he_su_beamformee`, `eht_su_beamformer`, `eht_su_beamformee`,
//!   `mu_beamformer='0'`, `he_mu_beamformer='0'`, `eht_mu_beamformer='0'`, `max_amsdu`) and AP
//!   `wifi-iface` (`uapsd`), strictly preserving v6.1.5 Wi-Fi 7 MLO compatibility (NEVER injecting
//!   `gcmp256`, `sae_ext_key`, `beacon_prot`, or `11r`) and G100S OEM `MuMimoDlEnable=0` parity.
//! - Wireless load balancing: real `/etc/config/usteer` `@usteer[0]` options
//!   (`load_balancing_threshold`, `load_kick_enabled`, `load_kick_threshold`,
//!   `band_steering_threshold`, `band_steering_interval`, `min_connect_snr`).
//! - Mutations execute atomically under `WIFI7_LOCK_PATH` via Class A [`commit_timed_tx`]
//!   (validated by [`validate_wireless_uci`]) when `/etc/config/wireless` changes, or Class B
//!   [`apply_sync_bundle`] when only `/etc/config/usteer` changes.

use std::collections::BTreeMap;
use std::path::Path;

use ferro_common::json::JsonValue;
use ferro_common::uci::{validate_uci_strict, UciPackage};
use ferro_sys::json::JsonWriter;

use crate::domains_net::{
    build_read_receipt, build_write_receipt, spawn_full_wifi_restart, try_lock_wifi_write,
    write_board_header, WIFI7_LOCK_PATH,
};
use crate::http::{HttpRequest, HttpResponse};
use crate::infra::sys::{is_live_openwrt_host, is_live_openwrt_sysroot, spawn_detached};
use crate::infra::tx::{
    apply_sync_bundle, commit_timed_tx, ReloadHook, TxBundle, TxCommitResult, TxError,
    TxFileChange, DEFAULT_MIN_CONFIRM_MS,
};
use crate::infra::tx_schema::validate_wireless_uci;
use crate::receipt::{HwProgrammed, SupportLevel};
use crate::snapshot::{resolve_in_sysroot, BoardCapabilities};

pub const MIN_TXPOWER_DBM: u32 = 1;
pub const MAX_TXPOWER_DBM: u32 = 30;
pub const PRESET_STANDARD_DBM: u32 = 20;
pub const PRESET_BALANCED_DBM: u32 = 17;
pub const PRESET_ECO_DBM: u32 = 14;

pub const DEFAULT_LOAD_BALANCING_THRESHOLD: u64 = 5;
pub const DEFAULT_LOAD_KICK_THRESHOLD: u64 = 75;
pub const MIN_LOAD_KICK_THRESHOLD: u64 = 50;
pub const MAX_LOAD_KICK_THRESHOLD: u64 = 95;
pub const DEFAULT_BAND_STEERING_THRESHOLD: u64 = 5;
pub const ACTIVE_BAND_STEERING_INTERVAL_MS: u64 = 60_000;
pub const MLO_BAND_STEERING_INTERVAL_MS: u64 = 30_000;
pub const PASSIVE_BAND_STEERING_INTERVAL_MS: u64 = 120_000;
pub const MIN_BAND_STEERING_INTERVAL_MS: u64 = 10_000;
pub const MAX_BAND_STEERING_INTERVAL_MS: u64 = 600_000;
pub const MAX_MIN_CONNECT_SNR: u64 = 40;
pub const MAX_LOAD_BALANCING_THRESHOLD: u64 = 50;
pub const MAX_BAND_STEERING_THRESHOLD: u64 = 100;

/// 0-CPU Air VIP 802.11 QoS Map Set (`hostapd` `qos_map_set`):
/// - Exceptions: DSCP 1 (LE) -> UP 1 (AC_BK), DSCP 8 (CS1) -> UP 1 (AC_BK),
///   DSCP 45 -> UP 0 (AC_BE), DSCP 48 (CS6, matched to PPU D-17b `zfp-wmm`
///   `q0/q1 -> 0x30`) -> UP 6 (AC_VO)
/// - UP 0 (AC_BE): 0..=23, UP 1/2 (AC_BK): unused (covered by exceptions),
///   UP 3 (AC_BE): 47..=63 (prevents untrusted 47, CS7=56, and 49..=63 from
///   hijacking AC_VO while preserving PPU D-17b CS6=48 parity!),
///   UP 4 (AC_VI): 24..=39, UP 5 (AC_VI): 40..=43,
///   UP 6 (AC_VO): 44..=46 (VA=44 & EF=46, plus exception CS6=48), UP 7 (AC_VO): disabled.
pub const AIR_VIP_QOS_MAP_SET: &str =
    "1,1,8,1,45,0,48,6,0,23,255,255,255,255,47,63,24,39,40,43,44,46,255,255";

/// Default beacon countdown for validated `hostapd` ubus `switch_chan` CSA requests.
pub const CSA_DEFAULT_BCN_COUNT: u32 = 5;

/// CN regdomain non-DFS 5 GHz channels (UNII-1 + UNII-3 80 MHz blocks, 0s-CAC).
pub const CN_NON_DFS_5G_CHANNELS: &[u32] = &[36, 40, 44, 48, 149, 153, 157, 161];

/// CN regdomain DFS 5 GHz channels (UNII-2A).
pub const CN_DFS_5G_CHANNELS: &[u32] = &[52, 56, 60, 64];

/// Channel Switch Announcement execution mode planned by W5.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CsaMode {
    /// Instant 0-second CAC switch on non-DFS channels (or within an already-cleared
    /// 160 MHz center-50 block).
    ZeroCacNonDfs,
    /// Post-CSA CAC (`DFS_CAC_AFTER_CSA`) coordinated on Wi-Fi 7 MLO while the
    /// 2.4 GHz link stays alive to keep MLO clients connected during CAC.
    DfsCacAfterCsa,
}

impl CsaMode {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::ZeroCacNonDfs => "ZERO_CAC_NON_DFS",
            Self::DfsCacAfterCsa => "DFS_CAC_AFTER_CSA",
        }
    }
}

/// Per-channel interference telemetry sample for W5 dynamic CSA planning.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ChannelInterference {
    pub channel: u32,
    pub busy_pct: u8,
    pub noise_dbm: i16,
    pub bss_count: u16,
    pub radar_blocked: bool,
}

impl ChannelInterference {
    /// Deterministic interference score (lower is cleaner).
    pub fn score(self) -> u32 {
        let busy = u32::from(self.busy_pct.min(100)) * 10;
        let bss = u32::from(self.bss_count) * 15;
        let noise = (self.noise_dbm.clamp(-100, -40) + 100) as u32;
        busy + bss + noise
    }
}

/// Input parameters for W5 0s-CAC Non-DFS / MLO Post-CSA DFS channel-switch planner.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ZeroCacCsaRequest {
    pub country: String,
    pub current_channel: u32,
    /// Current operating channel width in MHz (`20 | 40 | 80 | 160`, or `0` if unknown).
    /// Only `160` on ch `36..64` qualifies as already cleared for 160 MHz center-50 0s-CAC.
    pub current_bandwidth: u32,
    pub requested_bandwidth: u32,
    pub mlo_2g_link_alive: bool,
    /// Must remain `false` on MT7993 (no dedicated background radar chain).
    pub background_radar: bool,
    pub candidates: Vec<ChannelInterference>,
}

/// Validated W5 CSA switch target and ready-to-dispatch `hostapd` ubus `switch_chan` JSON.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ZeroCacCsaPlan {
    pub channel: u32,
    pub freq: u32,
    pub bandwidth: u32,
    pub center_freq1: u32,
    pub sec_channel_offset: i32,
    pub bcn_count: u32,
    pub block_tx: bool,
    pub dfs_required: bool,
    pub background_radar: bool,
    pub mode: CsaMode,
    pub ubus_switch_chan_json: String,
}

/// Convert a strict CN regdomain 5 GHz channel number to its primary frequency in MHz.
pub fn cn_5g_channel_to_freq(channel: u32) -> Option<u32> {
    match channel {
        36 | 40 | 44 | 48 | 52 | 56 | 60 | 64 | 149 | 153 | 157 | 161 | 165 => {
            Some(5000 + channel * 5)
        }
        _ => None,
    }
}

pub fn cn_5g_is_dfs_channel(channel: u32) -> bool {
    matches!(channel, 52 | 56 | 60 | 64)
}

/// Validate `(channel, bandwidth)` under strict CN 5 GHz regdomain rules and return
/// `(center_freq1, sec_channel_offset, spans_dfs)`.
pub fn cn_5g_center_freq1(channel: u32, bandwidth: u32) -> Result<(u32, i32, bool), String> {
    let freq = cn_5g_channel_to_freq(channel)
        .ok_or_else(|| format!("信道 {channel} 不在 CN 5G 合法信道范围内"))?;
    let sec_offset = match channel {
        36 | 44 | 52 | 60 | 149 | 157 => 1,
        40 | 48 | 56 | 64 | 153 | 161 => -1,
        _ => 0,
    };
    match bandwidth {
        20 => Ok((freq, 0, cn_5g_is_dfs_channel(channel))),
        40 => match channel {
            36 | 40 => Ok((5190, sec_offset, false)),
            44 | 48 => Ok((5230, sec_offset, false)),
            52 | 56 => Ok((5270, sec_offset, true)),
            60 | 64 => Ok((5310, sec_offset, true)),
            149 | 153 => Ok((5755, sec_offset, false)),
            157 | 161 => Ok((5795, sec_offset, false)),
            _ => Err(format!("CN 5G 信道 {channel} 不支持 40 MHz 频宽")),
        },
        80 => match channel {
            36 | 40 | 44 | 48 => Ok((5210, sec_offset, false)),
            52 | 56 | 60 | 64 => Ok((5290, sec_offset, true)),
            149 | 153 | 157 | 161 => Ok((5775, sec_offset, false)),
            _ => Err(format!("CN 5G 信道 {channel} 不支持 80 MHz 频宽")),
        },
        160 => match channel {
            // CN 160 MHz center ch 50 (5250 MHz) spans ch 36..64 (upper 80 MHz is DFS 52..64).
            36 | 40 | 44 | 48 | 52 | 56 | 60 | 64 => Ok((5250, sec_offset, true)),
            _ => Err(format!(
                "CN 5G 信道 {channel} 不支持 160 MHz 频宽（仅支持 ch 36..64 center 50 / 5250 MHz）"
            )),
        },
        other => Err(format!(
            "不支持的 5G CSA 频宽 {other} MHz（仅支持 20 / 40 / 80 / 160）"
        )),
    }
}

/// Build validated `hostapd` ubus `switch_chan` JSON payload (`freq`, `bandwidth`,
/// `center_freq1`, `sec_channel_offset`, `bcn_count`, `block_tx`).
/// Never emits `background_radar=1`.
pub fn build_hostapd_switch_chan_json(
    freq: u32,
    bandwidth: u32,
    center_freq1: u32,
    sec_channel_offset: i32,
    bcn_count: u32,
    block_tx: bool,
) -> String {
    let mut w = JsonWriter::with_capacity(160);
    w.begin_obj();
    w.kv_u64("freq", u64::from(freq));
    w.kv_u64("bandwidth", u64::from(bandwidth));
    w.kv_u64("center_freq1", u64::from(center_freq1));
    w.kv_i64("sec_channel_offset", i64::from(sec_channel_offset));
    w.kv_u64("bcn_count", u64::from(bcn_count));
    w.kv_bool("block_tx", block_tx);
    w.end_obj();
    w.into_string()
}

fn csa_tie_break_rank(channel: u32) -> u32 {
    match channel {
        36 => 0,
        149 => 1,
        44 => 2,
        157 => 3,
        40 => 4,
        153 => 5,
        48 => 6,
        161 => 7,
        52 => 8,
        60 => 9,
        56 => 10,
        64 => 11,
        _ => 99,
    }
}

fn select_best_channel(
    allowed: &[u32],
    candidates: &[ChannelInterference],
    current_channel: u32,
) -> Option<u32> {
    let mut scored: Vec<(u32, u32, u32)> = Vec::new();
    for &ch in allowed {
        if let Some(sample) = candidates.iter().find(|c| c.channel == ch) {
            if sample.radar_blocked {
                continue;
            }
            scored.push((sample.score(), csa_tie_break_rank(ch), ch));
        } else if candidates.is_empty() {
            scored.push((0, csa_tie_break_rank(ch), ch));
        }
    }
    scored.sort_unstable();
    // Prefer switching away from `current_channel` when an alternate clean target exists.
    scored
        .iter()
        .find(|&&(_, _, ch)| ch != current_channel)
        .or_else(|| scored.first())
        .map(|&(_, _, ch)| ch)
}

fn finalize_csa_plan(
    channel: u32,
    bandwidth: u32,
    dfs_required: bool,
    mode: CsaMode,
) -> Result<ZeroCacCsaPlan, String> {
    let freq = cn_5g_channel_to_freq(channel)
        .ok_or_else(|| format!("无效的 CN 5G 信道: {channel}"))?;
    let (center_freq1, sec_channel_offset, _) = cn_5g_center_freq1(channel, bandwidth)?;
    let bcn_count = CSA_DEFAULT_BCN_COUNT;
    let block_tx = false;
    let ubus_switch_chan_json = build_hostapd_switch_chan_json(
        freq,
        bandwidth,
        center_freq1,
        sec_channel_offset,
        bcn_count,
        block_tx,
    );
    Ok(ZeroCacCsaPlan {
        channel,
        freq,
        bandwidth,
        center_freq1,
        sec_channel_offset,
        bcn_count,
        block_tx,
        dfs_required,
        background_radar: false,
        mode,
        ubus_switch_chan_json,
    })
}

/// W5 0s-CAC Non-DFS Dynamic CSA + MLO Post-CSA DFS Planner.
///
/// - Enforces strict CN 5 GHz regdomain bounds and MT7993 `background_radar=0` safety
///   (refuses `background_radar=true` so off-chain radar is never enabled).
/// - Prefers lowest-interference non-DFS 5 GHz channels (`36/40/44/48/149/153/157/161`)
///   for instant `ZERO_CAC_NON_DFS` switches (`80 MHz`: ch 36..48 center 5210 / ch 149..161
///   center 5775; `160 MHz`: center 50 / 5250 -> primary ch 36..48).
/// - Coordinates `DFS_CAC_AFTER_CSA` ONLY when Wi-Fi 7 MLO keeps the 2.4 GHz link alive
///   to maintain uninterrupted client connectivity during post-CSA CAC; otherwise falls
///   back to 80 MHz non-DFS `ZERO_CAC_NON_DFS`.
pub fn plan_zero_cac_csa_target(req: &ZeroCacCsaRequest) -> Result<ZeroCacCsaPlan, String> {
    if !req.country.trim().eq_ignore_ascii_case("CN") {
        return Err(format!(
            "W5 CSA 仅支持 CN 法规域（收到 country='{}'）",
            req.country.trim()
        ));
    }
    if req.background_radar {
        return Err(
            "MT7993 无独立后台雷达链，禁止启用 background_radar=1（必须保持 background_radar=0）"
                .to_string(),
        );
    }
    if !matches!(req.requested_bandwidth, 20 | 40 | 80 | 160) {
        return Err(format!(
            "不支持的 CSA 目标频宽: {} MHz（可选 20 / 40 / 80 / 160）",
            req.requested_bandwidth
        ));
    }
    if !matches!(req.current_bandwidth, 0 | 20 | 40 | 80 | 160) {
        return Err(format!(
            "不支持的当前工作频宽: {} MHz（可选 0 / 20 / 40 / 80 / 160）",
            req.current_bandwidth
        ));
    }
    for sample in &req.candidates {
        if cn_5g_channel_to_freq(sample.channel).is_none() {
            return Err(format!(
                "候选信道 {} 超出 CN 5G 合法范围（36..64 / 149..165）",
                sample.channel
            ));
        }
    }

    let dfs_upper_blocked = req
        .candidates
        .iter()
        .any(|c| cn_5g_is_dfs_channel(c.channel) && c.radar_blocked);

    if req.requested_bandwidth == 160 {
        if !dfs_upper_blocked {
            if let Some(ch) =
                select_best_channel(&[36, 40, 44, 48], &req.candidates, req.current_channel)
            {
                let already_in_160_block = req.current_bandwidth == 160
                    && matches!(
                        req.current_channel,
                        36 | 40 | 44 | 48 | 52 | 56 | 60 | 64
                    );
                if already_in_160_block {
                    return finalize_csa_plan(ch, 160, false, CsaMode::ZeroCacNonDfs);
                }
                if req.mlo_2g_link_alive {
                    return finalize_csa_plan(ch, 160, true, CsaMode::DfsCacAfterCsa);
                }
                // Without MLO 2.4G survivability, avoid 60s CAC outage by falling back to 80 MHz non-DFS.
            }
        }
        if let Some(ch) =
            select_best_channel(CN_NON_DFS_5G_CHANNELS, &req.candidates, req.current_channel)
        {
            return finalize_csa_plan(ch, 80, false, CsaMode::ZeroCacNonDfs);
        }
        return Err("160 MHz DFS 段受雷达占用且无可用 80 MHz 非 DFS 信道".to_string());
    }

    // 20 / 40 / 80 MHz: always prefer non-DFS 0s-CAC channels first.
    if let Some(ch) =
        select_best_channel(CN_NON_DFS_5G_CHANNELS, &req.candidates, req.current_channel)
    {
        return finalize_csa_plan(ch, req.requested_bandwidth, false, CsaMode::ZeroCacNonDfs);
    }

    // All non-DFS candidates unavailable: allow DFS fallback ONLY with MLO 2.4G link alive.
    if req.mlo_2g_link_alive {
        if let Some(ch) =
            select_best_channel(CN_DFS_5G_CHANNELS, &req.candidates, req.current_channel)
        {
            return finalize_csa_plan(ch, req.requested_bandwidth, true, CsaMode::DfsCacAfterCsa);
        }
    }

    Err(
        "无可用非 DFS 5G 信道且 MLO 2.4G 兜底链路未就绪，拒绝触发 DFS 断流".to_string(),
    )
}

fn resolve_hostapd_csa_object(
    cli: &mut ferro_wifi_ctl::ubus_wire::UbusClient,
    ifname: &str,
) -> String {
    let prefix = format!("hostapd.{ifname}.link");
    if let Ok(entries) = cli.lookup(Some(&format!("{prefix}*"))) {
        let mut links: Vec<_> = entries
            .into_iter()
            .filter(|e| e.path.starts_with(&prefix))
            .collect();
        links.sort_by(|a, b| a.path.cmp(&b.path));
        if !links.is_empty() {
            let empty_args = JsonValue::Object(Vec::new());
            for entry in &links {
                if let Ok(st) = cli.call(&entry.path, "get_status", &empty_args) {
                    if st.get_u64("freq").unwrap_or(0) >= 5000 {
                        return entry.path.clone();
                    }
                }
            }
            if let Some(link1) = links
                .iter()
                .find(|e| e.path == format!("hostapd.{ifname}.link1"))
            {
                return link1.path.clone();
            }
        }
    }
    if ifname.starts_with("zte-mld") {
        let link1 = format!("hostapd.{ifname}.link1");
        let empty_args = JsonValue::Object(Vec::new());
        if cli.call(&link1, "get_status", &empty_args).is_ok() {
            return link1;
        }
    }
    format!("hostapd.{ifname}")
}

fn resolve_hostapd_csa_object_cli(ifname: &str) -> String {
    let prefix = format!("hostapd.{ifname}.link");
    if let Ok((0, out, _)) =
        crate::live_hw::run_cmd_capture_timeout("ubus", &["list", &format!("{prefix}*")], 1500)
    {
        let mut links: Vec<String> = out
            .lines()
            .map(str::trim)
            .filter(|l| l.starts_with(&prefix))
            .map(str::to_string)
            .collect();
        links.sort();
        for obj in &links {
            if let Ok((0, st_raw, _)) =
                crate::live_hw::run_cmd_capture_timeout("ubus", &["call", obj, "get_status"], 1500)
            {
                if let Ok(st) = JsonValue::parse(&st_raw) {
                    if st.get_u64("freq").unwrap_or(0) >= 5000 {
                        return obj.clone();
                    }
                }
            }
        }
        let default_link1 = format!("hostapd.{ifname}.link1");
        if links.iter().any(|l| l == &default_link1) {
            return default_link1;
        }
    }
    if ifname.starts_with("zte-mld") {
        format!("hostapd.{ifname}.link1")
    } else {
        format!("hostapd.{ifname}")
    }
}

/// Dispatch a validated W5 CSA `ZeroCacCsaPlan` to `hostapd.<ifname> switch_chan`
/// (or the 5 GHz MLD link `hostapd.<ifname>.link1` on MLO)
/// in-process via `ferro_wifi_ctl::ubus_wire`, guarding CN `EHT160` (`background_radar=0`)
/// and falling back cleanly to `ubus call` only when the UDS socket is unavailable.
pub fn dispatch_hostapd_switch_chan_with<F>(
    ubus_sock: &Path,
    ifname: &str,
    plan: &ZeroCacCsaPlan,
    cli_fallback: F,
) -> Result<(), String>
where
    F: FnOnce(&str, &str) -> Result<(), String>,
{
    let htmode = format!("EHT{}", plan.bandwidth);
    let ch_s = plan.channel.to_string();
    let bg_s = if plan.background_radar { "1" } else { "0" };
    ferro_wifi_ctl::guard::validate_radio_params("5g", "CN", Some(&ch_s), &htmode, None, Some(bg_s))
        .map_err(|(_, msg)| msg)?;

    let mut resolved_obj: Option<String> = None;
    if let Ok(mut cli) = ferro_wifi_ctl::ubus_wire::UbusClient::connect(ubus_sock) {
        let _ = cli.set_timeout(Some(std::time::Duration::from_millis(2000)));
        let obj = resolve_hostapd_csa_object(&mut cli, ifname);
        let args = JsonValue::parse(&plan.ubus_switch_chan_json)
            .map_err(|e| format!("invalid switch_chan JSON: {e}"))?;
        if cli.call(&obj, "switch_chan", &args).is_ok() {
            return Ok(());
        }
        resolved_obj = Some(obj);
    }
    let obj = resolved_obj.unwrap_or_else(|| resolve_hostapd_csa_object_cli(ifname));
    cli_fallback(&obj, &plan.ubus_switch_chan_json)
}

/// Intuitive TX power preset aligned with OEM `net_11n_conf_t.gch` (200%/100%/80%/60%)
/// plus explicit custom dBm mode.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PowerPreset {
    Wall,
    Standard,
    Balanced,
    Eco,
    Custom,
}

impl PowerPreset {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Wall => "wall",
            Self::Standard => "standard",
            Self::Balanced => "balanced",
            Self::Eco => "eco",
            Self::Custom => "custom",
        }
    }

    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "wall" | "200%" | "200" | "max" => Some(Self::Wall),
            "standard" | "100%" | "100" => Some(Self::Standard),
            "balanced" | "80%" | "80" => Some(Self::Balanced),
            "eco" | "60%" | "60" => Some(Self::Eco),
            "custom" => Some(Self::Custom),
            _ => None,
        }
    }

    pub fn percent(self) -> Option<u32> {
        match self {
            Self::Wall => Some(200),
            Self::Standard => Some(100),
            Self::Balanced => Some(80),
            Self::Eco => Some(60),
            Self::Custom => None,
        }
    }

    pub fn target(self) -> Option<TxPowerTarget> {
        match self {
            Self::Wall => Some(TxPowerTarget::Auto),
            Self::Standard => Some(TxPowerTarget::Dbm(PRESET_STANDARD_DBM)),
            Self::Balanced => Some(TxPowerTarget::Dbm(PRESET_BALANCED_DBM)),
            Self::Eco => Some(TxPowerTarget::Dbm(PRESET_ECO_DBM)),
            Self::Custom => None,
        }
    }

    pub fn from_uci_txpower(raw: Option<&str>) -> Self {
        match raw.map(str::trim) {
            None | Some("") => Self::Wall,
            Some(s) if s.eq_ignore_ascii_case("auto") => Self::Wall,
            Some(s) => match s.parse::<u32>() {
                Ok(PRESET_STANDARD_DBM) => Self::Standard,
                Ok(PRESET_BALANCED_DBM) => Self::Balanced,
                Ok(PRESET_ECO_DBM) => Self::Eco,
                _ => Self::Custom,
            },
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TxPowerTarget {
    Auto,
    Dbm(u32),
}

impl TxPowerTarget {
    pub fn parse_json_value(val: &JsonValue, field: &str) -> Result<Self, String> {
        match val {
            JsonValue::Str(s) => Self::parse_str(s, field),
            JsonValue::Int(n) => {
                if *n < MIN_TXPOWER_DBM as i64 || *n > MAX_TXPOWER_DBM as i64 {
                    return Err(format!(
                        "{field} 发射功率必须在 {MIN_TXPOWER_DBM}..={MAX_TXPOWER_DBM} dBm 之间（或使用 \"auto\"），收到 {n}"
                    ));
                }
                Ok(Self::Dbm(*n as u32))
            }
            JsonValue::Uint(n) => {
                if *n < MIN_TXPOWER_DBM as u64 || *n > MAX_TXPOWER_DBM as u64 {
                    return Err(format!(
                        "{field} 发射功率必须在 {MIN_TXPOWER_DBM}..={MAX_TXPOWER_DBM} dBm 之间（或使用 \"auto\"），收到 {n}"
                    ));
                }
                Ok(Self::Dbm(*n as u32))
            }
            _ => Err(format!(
                "{field} 必须为 \"auto\" 或 {MIN_TXPOWER_DBM}..={MAX_TXPOWER_DBM} 整数 dBm"
            )),
        }
    }

    pub fn parse_str(raw: &str, field: &str) -> Result<Self, String> {
        let t = raw.trim();
        if t.is_empty() || t.eq_ignore_ascii_case("auto") {
            return Ok(Self::Auto);
        }
        let n = t.parse::<u32>().map_err(|_| {
            format!(
                "{field} 发射功率值 '{t}' 无效（仅支持 \"auto\" 或 {MIN_TXPOWER_DBM}..={MAX_TXPOWER_DBM} dBm）"
            )
        })?;
        if !(MIN_TXPOWER_DBM..=MAX_TXPOWER_DBM).contains(&n) {
            return Err(format!(
                "{field} 发射功率必须在 {MIN_TXPOWER_DBM}..={MAX_TXPOWER_DBM} dBm 之间，收到 {n}"
            ));
        }
        Ok(Self::Dbm(n))
    }
}

/// Throughput booster level aligned with OEM `net_wlan_smart_t.gch` (`PefEhanceLevel` 0/1/2).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BoosterLevel {
    Off,
    Level1,
    Level2,
}

impl BoosterLevel {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Off => "off",
            Self::Level1 => "level1",
            Self::Level2 => "level2",
        }
    }

    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "off" | "0" | "none" | "disabled" => Some(Self::Off),
            "level1" | "1" => Some(Self::Level1),
            "level2" | "2" => Some(Self::Level2),
            _ => None,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct RadioSmartState {
    name: String,
    uci_ref: String,
    band: String,
    disabled: bool,
    channel: String,
    htmode: String,
    txpower: String,
    txpower_dbm: Option<u32>,
    live_txpower_dbm: Option<i64>,
    power_preset: PowerPreset,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
struct BoosterParamsSnapshot {
    he_bss_color_enabled: bool,
    tx_burst: String,
    uapsd: bool,
    qos_map_set: String,
    mu_beamformer: bool,
    he_su_beamformer: bool,
    he_mu_beamformer: bool,
    he_su_beamformee: bool,
    eht_su_beamformer: bool,
    eht_su_beamformee: bool,
    eht_mu_beamformer: bool,
    max_amsdu: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct LoadBalanceState {
    count_balance_enabled: bool,
    traffic_balance_enabled: bool,
    mld_band_steering: bool,
    load_balancing_threshold: u64,
    load_kick_enabled: bool,
    load_kick_threshold: u64,
    band_steering_threshold: u64,
    band_steering_interval: u64,
    min_connect_snr: u64,
    usteer_present: bool,
}

#[derive(Clone, Debug)]
struct SmartTuningSnapshot {
    radios: Vec<RadioSmartState>,
    power_preset: PowerPreset,
    power_preset_2g: Option<PowerPreset>,
    power_preset_5g: Option<PowerPreset>,
    txpower_2g: Option<String>,
    txpower_5g: Option<String>,
    booster_level: BoosterLevel,
    booster_params: BoosterParamsSnapshot,
    load_balance: LoadBalanceState,
    mlo_active: bool,
    zmesh_controller_active: bool,
    has_wireless_cfg: bool,
}

#[derive(Clone, Debug, Default)]
struct ParsedSmartPost {
    power_preset: Option<PowerPreset>,
    power_preset_2g: Option<PowerPreset>,
    power_preset_5g: Option<PowerPreset>,
    txpower_2g: Option<TxPowerTarget>,
    txpower_5g: Option<TxPowerTarget>,
    radio_overrides: BTreeMap<String, Option<TxPowerTarget>>,
    booster_level: Option<BoosterLevel>,
    count_balance_enabled: Option<bool>,
    traffic_balance_enabled: Option<bool>,
    mld_band_steering: Option<bool>,
    load_balancing_threshold: Option<u64>,
    load_kick_threshold: Option<u64>,
    band_steering_threshold: Option<u64>,
    band_steering_interval: Option<u64>,
    min_connect_snr: Option<u64>,
}

fn is_truthy(val: Option<&str>) -> bool {
    matches!(
        val.map(str::trim),
        Some("1" | "true" | "TRUE" | "yes" | "YES" | "on" | "ON")
    )
}

fn normalize_band(radio_name: &str, band_opt: Option<&str>, channel_opt: Option<&str>) -> String {
    if let Some(raw) = band_opt.map(str::trim).filter(|s| !s.is_empty()) {
        let lower = raw.to_ascii_lowercase();
        if lower == "2g" || lower == "2.4g" || lower.contains("2.4") {
            return "2g".to_string();
        }
        if lower == "5g" || lower.contains('5') {
            return "5g".to_string();
        }
        if lower == "6g" || lower.contains('6') {
            return "6g".to_string();
        }
        return lower;
    }
    if let Some(ch) = channel_opt.and_then(|s| s.trim().parse::<u32>().ok()) {
        if (1..=14).contains(&ch) {
            return "2g".to_string();
        }
        if ch >= 36 {
            return "5g".to_string();
        }
    }
    if radio_name.ends_with('0') || radio_name.contains("2g") {
        "2g".to_string()
    } else {
        "5g".to_string()
    }
}

fn parse_iw_txpower_dbm(output: &str) -> Option<i64> {
    for line in output.lines() {
        let trimmed = line.trim();
        if let Some(rest) = trimmed.strip_prefix("txpower") {
            let tok = rest.split_ascii_whitespace().next()?;
            if let Ok(val) = tok.parse::<f64>() {
                if val.is_finite() && (0.0..=40.0).contains(&val) {
                    return Some(val.round() as i64);
                }
            }
        }
    }
    None
}

fn probe_live_radio_txpower_dbm(
    sysroot: Option<&Path>,
    radio_name: &str,
    band: &str,
    w_pkg: &UciPackage,
) -> Option<i64> {
    if !is_live_openwrt_sysroot(sysroot) {
        return None;
    }
    let band_idx = if band == "2g" {
        0usize
    } else if band == "5g" {
        1usize
    } else if let Some(rest) = radio_name.strip_prefix("radio") {
        rest.parse::<usize>().unwrap_or(0)
    } else {
        0
    };
    let mut candidates: Vec<String> = Vec::new();
    for iface in w_pkg.sections_of_type("wifi-iface") {
        if is_truthy(iface.get("disabled")) {
            continue;
        }
        let matches_dev = iface.get("device") == Some(radio_name)
            || iface.get_list("device").contains(&radio_name);
        if matches_dev {
            if let Some(ifn) = iface.get("ifname").filter(|s| !s.is_empty()) {
                if !candidates.iter().any(|c| c == ifn) {
                    candidates.push(ifn.to_string());
                }
            }
        }
    }
    for cand in [
        format!("phy0.{band_idx}-ap0"),
        format!("phy{band_idx}-ap0"),
        "zte-mld0".to_string(),
    ] {
        if !candidates.contains(&cand) {
            candidates.push(cand);
        }
    }
    for ifn in candidates {
        if !Path::new(&format!("/sys/class/net/{ifn}")).exists() {
            continue;
        }
        if let Ok((0, stdout, _)) =
            crate::live_hw::run_cmd_capture_timeout("iw", &["dev", &ifn, "info"], 500)
        {
            if let Some(dbm) = parse_iw_txpower_dbm(&stdout) {
                return Some(dbm);
            }
        }
    }
    None
}

fn is_mlo_active_in_pkg(pkg: &UciPackage) -> bool {
    pkg.sections_of_type("wifi-iface").iter().any(|sec| {
        !is_truthy(sec.get("disabled"))
            && (is_truthy(sec.get("mlo"))
                || sec.get("mld").is_some_and(|m| !m.is_empty())
                || sec.get_list("device").len() > 1
                || sec.name() == Some("zte_wifi7_mlo"))
    })
}

fn is_zmesh_controller_active(sysroot: Option<&Path>) -> bool {
    let root = sysroot.unwrap_or_else(|| Path::new("/"));
    let Ok(pkg) = UciPackage::load(root, "zmesh") else {
        return false;
    };
    let Some(sec) = pkg
        .section_by_name("global")
        .or_else(|| pkg.sections().first())
    else {
        return false;
    };
    is_truthy(sec.get("enabled"))
        && sec.get("role").unwrap_or("controller") != "agent"
        && !is_truthy(sec.get("fttr_slave"))
        && sec.get("arch_mode").unwrap_or("zmesh_hybrid") != "prplmesh"
}

fn detect_booster_state(pkg: &UciPackage) -> (BoosterLevel, BoosterParamsSnapshot) {
    let radios = pkg.sections_of_type("wifi-device");
    let ap_ifaces: Vec<_> = pkg
        .sections_of_type("wifi-iface")
        .into_iter()
        .filter(|s| s.get("mode").unwrap_or("ap") == "ap")
        .collect();

    let mut any_l1 = false;
    let mut any_l2 = false;
    let mut all_l2 = !radios.is_empty();
    let mut params = BoosterParamsSnapshot::default();

    for r in &radios {
        let color = is_truthy(r.get("he_bss_color_enabled"));
        let burst_raw = r
            .get("tx_burst")
            .or_else(|| r.get("tx_queue_data2_burst"))
            .map(str::trim)
            .unwrap_or("");
        let has_burst = burst_raw == "2.0" || burst_raw == "2";
        let mu_bf = is_truthy(r.get("mu_beamformer"));
        let he_su_bf = is_truthy(r.get("he_su_beamformer"));
        let he_mu_bf = is_truthy(r.get("he_mu_beamformer"));
        let he_su_be = is_truthy(r.get("he_su_beamformee"));
        let eht_su_bf = is_truthy(r.get("eht_su_beamformer"));
        let eht_su_be = is_truthy(r.get("eht_su_beamformee"));
        let eht_mu_bf = is_truthy(r.get("eht_mu_beamformer"));
        let max_amsdu = is_truthy(r.get("max_amsdu"));

        params.he_bss_color_enabled |= color;
        if params.tx_burst.is_empty() && !burst_raw.is_empty() {
            params.tx_burst = burst_raw.to_string();
        }
        params.mu_beamformer |= mu_bf;
        params.he_su_beamformer |= he_su_bf;
        params.he_mu_beamformer |= he_mu_bf;
        params.he_su_beamformee |= he_su_be;
        params.eht_su_beamformer |= eht_su_bf;
        params.eht_su_beamformee |= eht_su_be;
        params.eht_mu_beamformer |= eht_mu_bf;
        params.max_amsdu |= max_amsdu;

        let is_l2 = color && has_burst && he_su_bf && he_su_be && max_amsdu;
        let is_l1 = color && has_burst;
        if is_l2 {
            any_l2 = true;
        } else {
            all_l2 = false;
        }
        if is_l1 {
            any_l1 = true;
        }
    }

    params.uapsd = ap_ifaces.iter().any(|s| {
        if s.get("uapsd_advertisement_enabled").is_some() {
            is_truthy(s.get("uapsd_advertisement_enabled"))
        } else {
            is_truthy(s.get("uapsd"))
        }
    });
    if let Some(qmap) = ap_ifaces
        .iter()
        .find_map(|s| s.get("qos_map_set").map(str::trim).filter(|v| !v.is_empty()))
    {
        params.qos_map_set = qmap.to_string();
    }

    let level = if all_l2 || any_l2 {
        BoosterLevel::Level2
    } else if any_l1 {
        BoosterLevel::Level1
    } else {
        BoosterLevel::Off
    };
    (level, params)
}

fn is_usteer_present(sysroot: Option<&Path>) -> bool {
    if resolve_in_sysroot(sysroot, "/etc/config/usteer").exists() {
        return true;
    }
    // Keep `usteer_present` true when either `/sbin/usteerd` (real binary or symlink)
    // OR the pure-Rust multicall `/usr/sbin/zte-core` (`usteerd` applet) is installed.
    for rel in ["/sbin/usteerd", "/usr/sbin/usteerd"] {
        if std::fs::symlink_metadata(resolve_in_sysroot(sysroot, rel)).is_ok() {
            return true;
        }
    }
    resolve_in_sysroot(sysroot, "/usr/sbin/ferro-core").exists()
        || resolve_in_sysroot(sysroot, "/usr/sbin/zte-core").exists()
        || resolve_in_sysroot(sysroot, "/sbin/zwrt-core").exists()
}

fn read_load_balance_state(sysroot: Option<&Path>) -> LoadBalanceState {
    let root = sysroot.unwrap_or_else(|| Path::new("/"));
    let present = is_usteer_present(sysroot);
    let pkg = UciPackage::load_or_empty(root, "usteer").ok();
    let sec = pkg
        .as_ref()
        .and_then(|p| p.section_by_index("usteer", 0));

    let load_balancing_threshold = sec
        .and_then(|s| s.get("load_balancing_threshold"))
        .and_then(|v| v.trim().parse::<u64>().ok())
        .unwrap_or(0);
    let load_kick_enabled = sec.is_some_and(|s| is_truthy(s.get("load_kick_enabled")));
    let mld_band_steering = sec.is_some_and(|s| is_truthy(s.get("mld_band_steering")));
    let load_kick_threshold = sec
        .and_then(|s| s.get("load_kick_threshold"))
        .and_then(|v| v.trim().parse::<u64>().ok())
        .filter(|v| (MIN_LOAD_KICK_THRESHOLD..=MAX_LOAD_KICK_THRESHOLD).contains(v))
        .unwrap_or(DEFAULT_LOAD_KICK_THRESHOLD);
    let band_steering_threshold = sec
        .and_then(|s| s.get("band_steering_threshold"))
        .and_then(|v| v.trim().parse::<u64>().ok())
        .unwrap_or(0);
    let band_steering_interval = sec
        .and_then(|s| s.get("band_steering_interval"))
        .and_then(|v| v.trim().parse::<u64>().ok())
        .unwrap_or(PASSIVE_BAND_STEERING_INTERVAL_MS);
    let min_connect_snr = sec
        .and_then(|s| s.get("min_connect_snr"))
        .and_then(|v| v.trim().parse::<u64>().ok())
        .unwrap_or(0);

    LoadBalanceState {
        count_balance_enabled: load_balancing_threshold > 0,
        traffic_balance_enabled: load_kick_enabled,
        mld_band_steering,
        load_balancing_threshold,
        load_kick_enabled,
        load_kick_threshold,
        band_steering_threshold,
        band_steering_interval,
        min_connect_snr,
        usteer_present: present,
    }
}

fn collect_smart_tuning_snapshot(sysroot: Option<&Path>) -> SmartTuningSnapshot {
    let root = sysroot.unwrap_or_else(|| Path::new("/"));
    let wireless_path = resolve_in_sysroot(sysroot, "/etc/config/wireless");
    let has_wireless_cfg = wireless_path.exists();
    let w_pkg = UciPackage::load_or_empty(root, "wireless")
        .unwrap_or_else(|_| UciPackage::parse(""));

    let mut radios = Vec::new();
    for (idx, sec) in w_pkg.sections_of_type("wifi-device").iter().enumerate() {
        let name = sec
            .name()
            .map(str::to_string)
            .unwrap_or_else(|| format!("radio{idx}"));
        let uci_ref = sec
            .name()
            .map(str::to_string)
            .unwrap_or_else(|| format!("@wifi-device[{idx}]"));
        let band = normalize_band(&name, sec.get("band"), sec.get("channel"));
        let raw_pwr = sec.get("txpower").map(str::trim).filter(|s| !s.is_empty());
        let preset = PowerPreset::from_uci_txpower(raw_pwr);
        let txpower = raw_pwr.unwrap_or("auto").to_string();
        let txpower_dbm = raw_pwr.and_then(|s| s.parse::<u32>().ok());
        let live_txpower_dbm = probe_live_radio_txpower_dbm(sysroot, &name, &band, &w_pkg);

        radios.push(RadioSmartState {
            name,
            uci_ref,
            band,
            disabled: is_truthy(sec.get("disabled")),
            channel: sec.get("channel").unwrap_or("auto").to_string(),
            htmode: sec.get("htmode").unwrap_or("").to_string(),
            txpower,
            txpower_dbm,
            live_txpower_dbm,
            power_preset: preset,
        });
    }

    let power_preset = if radios.is_empty() {
        PowerPreset::Wall
    } else {
        let first = radios[0].power_preset;
        if first != PowerPreset::Custom && radios.iter().all(|r| r.power_preset == first) {
            first
        } else {
            PowerPreset::Custom
        }
    };
    let r2g = radios.iter().find(|r| r.band == "2g");
    let r5g = radios.iter().find(|r| r.band == "5g");
    let (booster_level, booster_params) = detect_booster_state(&w_pkg);
    let mlo_active = is_mlo_active_in_pkg(&w_pkg);
    let load_balance = read_load_balance_state(sysroot);
    let zmesh_controller_active = is_zmesh_controller_active(sysroot);

    SmartTuningSnapshot {
        power_preset_2g: r2g.map(|r| r.power_preset),
        power_preset_5g: r5g.map(|r| r.power_preset),
        txpower_2g: r2g.map(|r| r.txpower.clone()),
        txpower_5g: r5g.map(|r| r.txpower.clone()),
        radios,
        power_preset,
        booster_level,
        booster_params,
        load_balance,
        mlo_active,
        zmesh_controller_active,
        has_wireless_cfg,
    }
}

fn write_snapshot_fields(w: &mut JsonWriter, snap: &SmartTuningSnapshot, board: &BoardCapabilities) {
    w.kv_bool("has_wifi", true);
    w.kv_bool("supported", true);
    w.kv_bool("wifi_mlo_supported", board.wifi_mlo_supported);
    w.kv_bool("mlo_active", snap.mlo_active);
    w.kv_bool("zmesh_controller_active", snap.zmesh_controller_active);

    w.kv_str("power_preset", snap.power_preset.as_str());
    match snap.power_preset_2g {
        Some(p) => w.kv_str("power_preset_2g", p.as_str()),
        None => w.kv_null("power_preset_2g"),
    }
    match snap.power_preset_5g {
        Some(p) => w.kv_str("power_preset_5g", p.as_str()),
        None => w.kv_null("power_preset_5g"),
    }
    match snap.txpower_2g.as_deref() {
        Some(v) => w.kv_str("txpower_2g", v),
        None => w.kv_null("txpower_2g"),
    }
    match snap.txpower_5g.as_deref() {
        Some(v) => w.kv_str("txpower_5g", v),
        None => w.kv_null("txpower_5g"),
    }

    w.key_arr("radios");
    for r in &snap.radios {
        w.begin_obj();
        w.kv_str("name", &r.name);
        w.kv_str("band", &r.band);
        w.kv_bool("disabled", r.disabled);
        w.kv_str("channel", &r.channel);
        w.kv_str("htmode", &r.htmode);
        w.kv_str("txpower", &r.txpower);
        match r.txpower_dbm {
            Some(dbm) => w.kv_u64("txpower_dbm", dbm as u64),
            None => w.kv_null("txpower_dbm"),
        }
        match r.live_txpower_dbm {
            Some(dbm) => w.kv_i64("live_txpower_dbm", dbm),
            None => w.kv_null("live_txpower_dbm"),
        }
        w.kv_str("power_preset", r.power_preset.as_str());
        match r.power_preset.percent() {
            Some(pct) => w.kv_u64("preset_percent", pct as u64),
            None => w.kv_null("preset_percent"),
        }
        w.end_obj();
    }
    w.end_arr();

    w.kv_str("booster_level", snap.booster_level.as_str());
    w.key_obj("booster_params");
    w.kv_bool("he_bss_color_enabled", snap.booster_params.he_bss_color_enabled);
    w.kv_str("tx_burst", &snap.booster_params.tx_burst);
    w.kv_bool("uapsd", snap.booster_params.uapsd);
    w.kv_str("qos_map_set", &snap.booster_params.qos_map_set);
    w.kv_bool("mu_beamformer", snap.booster_params.mu_beamformer);
    w.kv_bool("he_su_beamformer", snap.booster_params.he_su_beamformer);
    w.kv_bool("he_mu_beamformer", snap.booster_params.he_mu_beamformer);
    w.kv_bool("he_su_beamformee", snap.booster_params.he_su_beamformee);
    w.kv_bool("eht_su_beamformer", snap.booster_params.eht_su_beamformer);
    w.kv_bool("eht_su_beamformee", snap.booster_params.eht_su_beamformee);
    w.kv_bool("eht_mu_beamformer", snap.booster_params.eht_mu_beamformer);
    w.kv_bool("max_amsdu", snap.booster_params.max_amsdu);
    w.end_obj();

    // Flat & nested load-balance fields for ergonomic frontend/CLI consumption
    let lb = &snap.load_balance;
    w.kv_bool("count_balance_enabled", lb.count_balance_enabled);
    w.kv_bool("traffic_balance_enabled", lb.traffic_balance_enabled);
    w.kv_bool("mld_band_steering", lb.mld_band_steering);
    w.kv_u64("load_balancing_threshold", lb.load_balancing_threshold);
    w.kv_bool("load_kick_enabled", lb.load_kick_enabled);
    w.kv_u64("load_kick_threshold", lb.load_kick_threshold);
    w.kv_u64("band_steering_threshold", lb.band_steering_threshold);
    w.kv_u64("band_steering_interval", lb.band_steering_interval);
    w.kv_u64("min_connect_snr", lb.min_connect_snr);

    w.key_obj("load_balance");
    w.kv_bool("count_balance_enabled", lb.count_balance_enabled);
    w.kv_bool("traffic_balance_enabled", lb.traffic_balance_enabled);
    w.kv_bool("mld_band_steering", lb.mld_band_steering);
    w.kv_u64("load_balancing_threshold", lb.load_balancing_threshold);
    w.kv_bool("load_kick_enabled", lb.load_kick_enabled);
    w.kv_u64("load_kick_threshold", lb.load_kick_threshold);
    w.kv_u64("band_steering_threshold", lb.band_steering_threshold);
    w.kv_u64("band_steering_interval", lb.band_steering_interval);
    w.kv_u64("min_connect_snr", lb.min_connect_snr);
    w.kv_bool("usteer_present", lb.usteer_present);
    w.end_obj();
}

fn parse_bool_strict(val: &JsonValue, field: &str) -> Result<bool, String> {
    match val {
        JsonValue::Bool(b) => Ok(*b),
        JsonValue::Int(0) | JsonValue::Uint(0) => Ok(false),
        JsonValue::Int(1) | JsonValue::Uint(1) => Ok(true),
        JsonValue::Str(s) => match s.trim().to_ascii_lowercase().as_str() {
            "1" | "true" | "yes" | "on" => Ok(true),
            "0" | "false" | "no" | "off" => Ok(false),
            _ => Err(format!("{field} 必须为布尔值")),
        },
        _ => Err(format!("{field} 必须为布尔值")),
    }
}

fn parse_u64_range(val: &JsonValue, field: &str, lo: u64, hi: u64) -> Result<u64, String> {
    let n = match val {
        JsonValue::Uint(u) => *u,
        JsonValue::Int(i) if *i >= 0 => *i as u64,
        JsonValue::Int(i) => {
            return Err(format!("{field} 必须在 {lo}..={hi} 范围内，收到 {i}"));
        }
        JsonValue::Str(s) => s
            .trim()
            .parse::<u64>()
            .map_err(|_| format!("{field} 必须为 {lo}..={hi} 之间的整数"))?,
        _ => return Err(format!("{field} 必须为 {lo}..={hi} 之间的整数")),
    };
    if !(lo..=hi).contains(&n) {
        return Err(format!("{field} 必须在 {lo}..={hi} 范围内，收到 {n}"));
    }
    Ok(n)
}

fn lookup_lb_field<'a>(root: &'a JsonValue, key: &str) -> Option<&'a JsonValue> {
    root.get(key)
        .or_else(|| root.get("load_balance").and_then(|lb| lb.get(key)))
}

fn parse_smart_post(body: &str) -> Result<ParsedSmartPost, (u16, &'static str, String)> {
    let trimmed = body.trim();
    if trimmed.is_empty() {
        return Err((400, "VALIDATION_ERROR", "请求体不能为空".to_string()));
    }
    let root = JsonValue::parse(trimmed)
        .map_err(|e| (400, "VALIDATION_ERROR", format!("JSON 格式无效: {e}")))?;
    if root.as_obj().is_none() {
        return Err((400, "VALIDATION_ERROR", "请求体必须为 JSON 对象".to_string()));
    }

    let mut out = ParsedSmartPost::default();

    if let Some(v) = root.get("power_preset").filter(|v| !v.is_null()) {
        let s = v
            .as_str()
            .ok_or_else(|| (400, "VALIDATION_ERROR", "power_preset 必须为字符串".to_string()))?;
        let preset = PowerPreset::parse(s).ok_or_else(|| {
            (
                400,
                "VALIDATION_ERROR",
                format!(
                    "无效的功率档位 '{s}'（仅支持 wall/standard/balanced/eco/custom）"
                ),
            )
        })?;
        out.power_preset = Some(preset);
    }
    if let Some(v) = root.get("power_preset_2g").filter(|v| !v.is_null()) {
        let s = v.as_str().ok_or_else(|| {
            (400, "VALIDATION_ERROR", "power_preset_2g 必须为字符串".to_string())
        })?;
        out.power_preset_2g = Some(PowerPreset::parse(s).ok_or_else(|| {
            (
                400,
                "VALIDATION_ERROR",
                format!("无效的 2.4G 功率档位 '{s}'"),
            )
        })?);
    }
    if let Some(v) = root.get("power_preset_5g").filter(|v| !v.is_null()) {
        let s = v.as_str().ok_or_else(|| {
            (400, "VALIDATION_ERROR", "power_preset_5g 必须为字符串".to_string())
        })?;
        out.power_preset_5g = Some(PowerPreset::parse(s).ok_or_else(|| {
            (
                400,
                "VALIDATION_ERROR",
                format!("无效的 5G 功率档位 '{s}'"),
            )
        })?);
    }
    if let Some(v) = root.get("txpower_2g").filter(|v| !v.is_null()) {
        out.txpower_2g = Some(
            TxPowerTarget::parse_json_value(v, "txpower_2g")
                .map_err(|e| (400, "VALIDATION_ERROR", e))?,
        );
    }
    if let Some(v) = root.get("txpower_5g").filter(|v| !v.is_null()) {
        out.txpower_5g = Some(
            TxPowerTarget::parse_json_value(v, "txpower_5g")
                .map_err(|e| (400, "VALIDATION_ERROR", e))?,
        );
    }

    if let Some(radios_val) = root.get("radios").filter(|v| !v.is_null()) {
        if let Some(arr) = radios_val.as_array() {
            for item in arr {
                let rname = item
                    .get_str("name")
                    .or_else(|| item.get_str("device"))
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .ok_or_else(|| {
                        (400, "INVALID_RADIO", "radios 数组项缺少 name 字段".to_string())
                    })?;
                if let Some(tv) = item.get("txpower").filter(|v| !v.is_null()) {
                    let target = TxPowerTarget::parse_json_value(tv, rname)
                        .map_err(|e| (400, "VALIDATION_ERROR", e))?;
                    out.radio_overrides.insert(rname.to_string(), Some(target));
                } else if let Some(pv) = item.get("power_preset").filter(|v| !v.is_null()) {
                    let ps = pv.as_str().ok_or_else(|| {
                        (400, "VALIDATION_ERROR", format!("{rname}.power_preset 必须为字符串"))
                    })?;
                    let preset = PowerPreset::parse(ps).ok_or_else(|| {
                        (
                            400,
                            "VALIDATION_ERROR",
                            format!("射频 '{rname}' 功率档位 '{ps}' 无效"),
                        )
                    })?;
                    out.radio_overrides.insert(rname.to_string(), preset.target());
                }
            }
        } else if let Some(pairs) = radios_val.as_obj() {
            for (rname, val) in pairs {
                if val.as_obj().is_some() {
                    if let Some(tv) = val.get("txpower").filter(|v| !v.is_null()) {
                        let target = TxPowerTarget::parse_json_value(tv, rname)
                            .map_err(|e| (400, "VALIDATION_ERROR", e))?;
                        out.radio_overrides.insert(rname.clone(), Some(target));
                    } else if let Some(pv) = val.get("power_preset").filter(|v| !v.is_null()) {
                        let ps = pv.as_str().ok_or_else(|| {
                            (
                                400,
                                "VALIDATION_ERROR",
                                format!("{rname}.power_preset 必须为字符串"),
                            )
                        })?;
                        let preset = PowerPreset::parse(ps).ok_or_else(|| {
                            (
                                400,
                                "VALIDATION_ERROR",
                                format!("射频 '{rname}' 功率档位 '{ps}' 无效"),
                            )
                        })?;
                        out.radio_overrides.insert(rname.clone(), preset.target());
                    }
                } else if let Some(s) = val.as_str() {
                    if let Some(preset) = PowerPreset::parse(s) {
                        out.radio_overrides.insert(rname.clone(), preset.target());
                    } else {
                        let target = TxPowerTarget::parse_str(s, rname)
                            .map_err(|e| (400, "VALIDATION_ERROR", e))?;
                        out.radio_overrides.insert(rname.clone(), Some(target));
                    }
                } else {
                    let target = TxPowerTarget::parse_json_value(val, rname)
                        .map_err(|e| (400, "VALIDATION_ERROR", e))?;
                    out.radio_overrides.insert(rname.clone(), Some(target));
                }
            }
        } else {
            return Err((
                400,
                "VALIDATION_ERROR",
                "radios 必须为数组或对象".to_string(),
            ));
        }
    }

    if let Some(v) = root.get("booster_level").filter(|v| !v.is_null()) {
        let s = match v {
            JsonValue::Str(s) => s.as_str(),
            JsonValue::Int(0) | JsonValue::Uint(0) => "off",
            JsonValue::Int(1) | JsonValue::Uint(1) => "level1",
            JsonValue::Int(2) | JsonValue::Uint(2) => "level2",
            _ => {
                return Err((
                    400,
                    "VALIDATION_ERROR",
                    "booster_level 必须为 off / level1 / level2".to_string(),
                ));
            }
        };
        out.booster_level = Some(BoosterLevel::parse(s).ok_or_else(|| {
            (
                400,
                "VALIDATION_ERROR",
                format!("无效的吞吐量助推器档位 '{s}'（仅支持 off / level1 / level2）"),
            )
        })?);
    }

    if let Some(v) = lookup_lb_field(&root, "count_balance_enabled").filter(|v| !v.is_null()) {
        out.count_balance_enabled = Some(
            parse_bool_strict(v, "count_balance_enabled")
                .map_err(|e| (400, "VALIDATION_ERROR", e))?,
        );
    }
    if let Some(v) = lookup_lb_field(&root, "traffic_balance_enabled").filter(|v| !v.is_null()) {
        out.traffic_balance_enabled = Some(
            parse_bool_strict(v, "traffic_balance_enabled")
                .map_err(|e| (400, "VALIDATION_ERROR", e))?,
        );
    }
    if let Some(v) = lookup_lb_field(&root, "mld_band_steering").filter(|v| !v.is_null()) {
        out.mld_band_steering = Some(
            parse_bool_strict(v, "mld_band_steering")
                .map_err(|e| (400, "VALIDATION_ERROR", e))?,
        );
    }
    if let Some(v) = lookup_lb_field(&root, "load_balancing_threshold").filter(|v| !v.is_null()) {
        out.load_balancing_threshold = Some(
            parse_u64_range(
                v,
                "load_balancing_threshold",
                0,
                MAX_LOAD_BALANCING_THRESHOLD,
            )
            .map_err(|e| (400, "VALIDATION_ERROR", e))?,
        );
    }
    if let Some(v) = lookup_lb_field(&root, "load_kick_threshold").filter(|v| !v.is_null()) {
        out.load_kick_threshold = Some(
            parse_u64_range(
                v,
                "load_kick_threshold",
                MIN_LOAD_KICK_THRESHOLD,
                MAX_LOAD_KICK_THRESHOLD,
            )
            .map_err(|e| (400, "VALIDATION_ERROR", e))?,
        );
    }
    if let Some(v) = lookup_lb_field(&root, "band_steering_threshold").filter(|v| !v.is_null()) {
        out.band_steering_threshold = Some(
            parse_u64_range(
                v,
                "band_steering_threshold",
                0,
                MAX_BAND_STEERING_THRESHOLD,
            )
            .map_err(|e| (400, "VALIDATION_ERROR", e))?,
        );
    }
    if let Some(v) = lookup_lb_field(&root, "band_steering_interval").filter(|v| !v.is_null()) {
        let raw_int = parse_u64_range(v, "band_steering_interval", 0, MAX_BAND_STEERING_INTERVAL_MS)
            .map_err(|e| (400, "VALIDATION_ERROR", e))?;
        if raw_int != 0 && raw_int < MIN_BAND_STEERING_INTERVAL_MS {
            return Err((
                400,
                "VALIDATION_ERROR",
                format!(
                    "band_steering_interval 必须为 0 或 {MIN_BAND_STEERING_INTERVAL_MS}..={MAX_BAND_STEERING_INTERVAL_MS} ms，收到 {raw_int}"
                ),
            ));
        }
        out.band_steering_interval = Some(raw_int);
    }
    if let Some(v) = lookup_lb_field(&root, "min_connect_snr").filter(|v| !v.is_null()) {
        out.min_connect_snr = Some(
            parse_u64_range(v, "min_connect_snr", 0, MAX_MIN_CONNECT_SNR)
                .map_err(|e| (400, "VALIDATION_ERROR", e))?,
        );
    }

    Ok(out)
}

fn validate_smart_bundle(
    files: &[TxFileChange],
    wireless_changed: bool,
    usteer_changed: bool,
) -> Result<(), TxError> {
    if wireless_changed {
        validate_wireless_uci(files)?;
    }
    if usteer_changed {
        let change = files
            .iter()
            .find(|f| f.path.to_string_lossy().ends_with("/etc/config/usteer"))
            .ok_or_else(|| TxError::validation("smart-tuning bundle missing /etc/config/usteer"))?;
        let raw = change
            .content
            .as_deref()
            .and_then(|b| std::str::from_utf8(b).ok())
            .ok_or_else(|| TxError::validation("/etc/config/usteer 内容非有效 UTF-8"))?;
        validate_uci_strict(raw)
            .map_err(|e| TxError::validation(format!("usteer UCI 语法错误: {e}")))?;
        let pkg = UciPackage::parse(raw);
        if pkg.section_by_index("usteer", 0).is_none() {
            return Err(TxError::validation("/etc/config/usteer 缺少 config usteer 配置节"));
        }
    }
    Ok(())
}

fn apply_wireless_mutations(
    pkg: &mut UciPackage,
    parsed: &ParsedSmartPost,
    board: &BoardCapabilities,
) -> Result<bool, (u16, &'static str, String)> {
    // Collect immutable metadata of existing wifi-device and wifi-iface sections first
    let radio_meta: Vec<(String, String, String, String)> = pkg
        .sections_of_type("wifi-device")
        .iter()
        .enumerate()
        .map(|(idx, sec)| {
            let name = sec
                .name()
                .map(str::to_string)
                .unwrap_or_else(|| format!("radio{idx}"));
            let uci_ref = sec
                .name()
                .map(str::to_string)
                .unwrap_or_else(|| format!("@wifi-device[{idx}]"));
            let band = normalize_band(&name, sec.get("band"), sec.get("channel"));
            let htmode = sec.get("htmode").unwrap_or("").to_string();
            (name, uci_ref, band, htmode)
        })
        .collect();

    // Validate all explicit per-radio override names refer to real wifi-device sections
    for rname in parsed.radio_overrides.keys() {
        if !radio_meta.iter().any(|(n, _, _, _)| n == rname) {
            if pkg
                .section_by_name(rname)
                .is_some_and(|s| s.stype() != "wifi-device")
            {
                return Err((
                    400,
                    "INVALID_RADIO",
                    format!("'{rname}' 不是有效的 wifi-device 射频节"),
                ));
            }
            return Err((
                404,
                "RADIO_NOT_FOUND",
                format!("未找到射频设备 '{rname}'"),
            ));
        }
    }

    let mut changed = false;

    // 1. Apply power presets & exact dBm per radio
    for (rname, uci_ref, band, _) in &radio_meta {
        let mut target: Option<TxPowerTarget> = parsed.power_preset.and_then(PowerPreset::target);
        if band == "2g" {
            if let Some(p2) = parsed.power_preset_2g {
                target = p2.target();
            }
            if let Some(t2) = parsed.txpower_2g {
                target = Some(t2);
            }
        } else if band == "5g" {
            if let Some(p5) = parsed.power_preset_5g {
                target = p5.target();
            }
            if let Some(t5) = parsed.txpower_5g {
                target = Some(t5);
            }
        }
        if let Some(&ov) = parsed.radio_overrides.get(rname) {
            target = ov;
        }
        if let Some(tgt) = target {
            match tgt {
                TxPowerTarget::Auto => {
                    if pkg.delete_option(uci_ref, "txpower") {
                        changed = true;
                    }
                }
                TxPowerTarget::Dbm(dbm) => {
                    let country = pkg.get(uci_ref, "country").unwrap_or("CN");
                    let ch = pkg.get(uci_ref, "channel").and_then(|c| c.trim().parse::<u32>().ok());
                    let ht = pkg.get(uci_ref, "htmode").unwrap_or("");
                    let cap = crate::domains_net::max_txpower_dbm(band, country, ch, ht);
                    let safe_dbm = dbm.min(cap);
                    if pkg.set(uci_ref, "txpower", &safe_dbm.to_string()) {
                        changed = true;
                    }
                }
            }
        }
    }

    // 2. Apply Throughput Booster (`off` | `level1` | `level2`) — strictly preserving MLO
    //    compatibility and G100S OEM `MuMimoDlEnable=0` (`mu_beamformer=0`, `he_mu_beamformer=0`,
    //    `eht_mu_beamformer=0` while keeping SU beamformer/beamformee enabled).
    if let Some(level) = parsed.booster_level {
        const LEVEL2_SU_KEYS: &[&str] = &[
            "he_su_beamformer",
            "he_su_beamformee",
            "eht_su_beamformer",
            "eht_su_beamformee",
            "max_amsdu",
        ];
        const MU_BF_KEYS: &[&str] = &["mu_beamformer", "he_mu_beamformer", "eht_mu_beamformer"];
        let keep_oem_mu_off = board.wifi_chipset.eq_ignore_ascii_case("MT7993");
        for (_, uci_ref, _, htmode) in &radio_meta {
            let enable_eht_bf =
                board.wifi_mlo_supported || htmode.to_ascii_uppercase().starts_with("EHT");
            match level {
                BoosterLevel::Off => {
                    for key in ["he_bss_color_enabled", "tx_burst"] {
                        if pkg.delete_option(uci_ref, key) {
                            changed = true;
                        }
                    }
                    for key in LEVEL2_SU_KEYS {
                        if pkg.delete_option(uci_ref, key) {
                            changed = true;
                        }
                    }
                    for key in MU_BF_KEYS {
                        if keep_oem_mu_off {
                            if pkg.get(uci_ref, key) == Some("1") && pkg.set(uci_ref, key, "0") {
                                changed = true;
                            }
                        } else if pkg.delete_option(uci_ref, key) {
                            changed = true;
                        }
                    }
                }
                BoosterLevel::Level1 => {
                    if pkg.set(uci_ref, "he_bss_color_enabled", "1") {
                        changed = true;
                    }
                    if pkg.set(uci_ref, "tx_burst", "2.0") {
                        changed = true;
                    }
                    for key in LEVEL2_SU_KEYS {
                        if pkg.delete_option(uci_ref, key) {
                            changed = true;
                        }
                    }
                    for key in MU_BF_KEYS {
                        if keep_oem_mu_off {
                            if pkg.get(uci_ref, key) == Some("1") && pkg.set(uci_ref, key, "0") {
                                changed = true;
                            }
                        } else if pkg.delete_option(uci_ref, key) {
                            changed = true;
                        }
                    }
                }
                BoosterLevel::Level2 => {
                    for (k, v) in [
                        ("he_bss_color_enabled", "1"),
                        ("tx_burst", "2.0"),
                        ("mu_beamformer", "0"),
                        ("he_su_beamformer", "1"),
                        ("he_mu_beamformer", "0"),
                        ("he_su_beamformee", "1"),
                        ("max_amsdu", "1"),
                    ] {
                        if pkg.set(uci_ref, k, v) {
                            changed = true;
                        }
                    }
                    if enable_eht_bf {
                        for (k, v) in [
                            ("eht_su_beamformer", "1"),
                            ("eht_su_beamformee", "1"),
                            ("eht_mu_beamformer", "0"),
                        ] {
                            if pkg.set(uci_ref, k, v) {
                                changed = true;
                            }
                        }
                    } else {
                        for key in ["eht_su_beamformer", "eht_su_beamformee", "eht_mu_beamformer"] {
                            if pkg.delete_option(uci_ref, key) {
                                changed = true;
                            }
                        }
                    }
                }
            }
        }

        // Keep the original option with its AP, including the distinction between unset and "".
        const LONG: &str = "uapsd_advertisement_enabled";
        const SAVED_KEY: &str = "ferro_booster_uapsd_key";
        const SAVED_VALUE: &str = "ferro_booster_uapsd_value";
        const QOS_MANAGED: &str = "ferro_booster_qos_map_managed";
        const QOS_SAVED_VALUE: &str = "ferro_booster_qos_map_value";
        for idx in 0..pkg.sections_of_type("wifi-iface").len() {
            let ap = format!("@wifi-iface[{idx}]");
            let saved = match pkg.get(&ap, SAVED_KEY) {
                Some(LONG) => Some(LONG),
                Some("uapsd") => Some("uapsd"),
                _ => None,
            };
            let qos_managed = is_truthy(pkg.get(&ap, QOS_MANAGED));
            if level == BoosterLevel::Off {
                if let Some(key) = saved {
                    match pkg.get(&ap, SAVED_VALUE).map(str::to_owned) {
                        Some(value) => pkg.set(&ap, key, &value),
                        None => pkg.delete_option(&ap, key),
                    };
                    pkg.delete_option(&ap, SAVED_VALUE);
                    changed |= pkg.delete_option(&ap, SAVED_KEY);
                }
                if qos_managed {
                    match pkg.get(&ap, QOS_SAVED_VALUE).map(str::to_owned) {
                        Some(value) => pkg.set(&ap, "qos_map_set", &value),
                        None => pkg.delete_option(&ap, "qos_map_set"),
                    };
                    pkg.delete_option(&ap, QOS_SAVED_VALUE);
                    changed |= pkg.delete_option(&ap, QOS_MANAGED);
                }
            } else if pkg.get(&ap, "mode").unwrap_or("ap") == "ap" {
                let key = saved.unwrap_or_else(|| if pkg.get(&ap, LONG).is_some() { LONG } else { "uapsd" });
                if saved.is_none() {
                    if let Some(value) = pkg.get(&ap, key).map(str::to_owned) {
                        pkg.set(&ap, SAVED_VALUE, &value);
                    }
                    changed |= pkg.set(&ap, SAVED_KEY, key);
                }
                changed |= pkg.set(&ap, key, "1");

                if !qos_managed {
                    if let Some(value) = pkg.get(&ap, "qos_map_set").map(str::to_owned) {
                        pkg.set(&ap, QOS_SAVED_VALUE, &value);
                    }
                    changed |= pkg.set(&ap, QOS_MANAGED, "1");
                }
                changed |= pkg.set(&ap, "qos_map_set", AIR_VIP_QOS_MAP_SET);
            }
        }
    }

    Ok(changed)
}

fn is_zte_mesh_enabled(sysroot: Option<&Path>) -> bool {
    let root = sysroot.unwrap_or_else(|| Path::new("/"));
    UciPackage::load_or_empty(root, "zte_mesh")
        .ok()
        .is_some_and(|p| is_truthy(p.get("global", "enabled")))
}

/// Mirror `package/zte/usteer/files/usteer.init`'s `usteer_has_active_role()`.
/// Returns `true` iff `usteerd` owns at least one active steering/roaming role
/// and does not yield to an active ZMesh controller (Issue #56).
pub(crate) fn usteer_has_active_role_in_sysroot(sysroot: Option<&Path>) -> bool {
    if is_zmesh_controller_active(sysroot) {
        return false;
    }
    let root = sysroot.unwrap_or_else(|| Path::new("/"));
    if UciPackage::load_or_empty(root, "zte_roam")
        .ok()
        .is_some_and(|p| is_truthy(p.get("global", "enabled")))
    {
        return true;
    }
    if is_zte_mesh_enabled(sysroot) {
        return true;
    }
    let Ok(pkg) = UciPackage::load_or_empty(root, "usteer") else {
        return false;
    };
    let Some(sec) = pkg.section_by_index("usteer", 0) else {
        return false;
    };
    if let Some(en) = sec.get("enabled") {
        if en.trim() == "0" || en.trim().eq_ignore_ascii_case("false") {
            return false;
        }
    }
    for opt in [
        "assoc_steering",
        "probe_steering",
        "load_kick_enabled",
        "mld_band_steering",
        "fttr_roam_enabled",
        "mld_sta_roam",
        "legacy_sta_roam",
    ] {
        if is_truthy(sec.get(opt)) {
            return true;
        }
    }
    for opt in [
        "min_snr",
        "min_connect_snr",
        "roam_scan_snr",
        "roam_trigger_snr",
        "load_balancing_threshold",
    ] {
        if sec
            .get(opt)
            .map(str::trim)
            .is_some_and(|v| !v.is_empty() && v != "0")
        {
            return true;
        }
    }
    false
}

/// Synchronize `/etc/init.d/usteer` enable/disable + restart/stop with its active roles
/// so enabling roaming or MLO band-steering survives reboot despite `95-ferro-mem-slim`.
pub(crate) fn sync_usteer_service_with<F>(
    sysroot: Option<&Path>,
    init_exists: bool,
    mut run_step: F,
) where
    F: FnMut(&str, &[&str], bool),
{
    if !init_exists {
        return;
    }
    if usteer_has_active_role_in_sysroot(sysroot) {
        run_step("/etc/init.d/usteer", &["enable"], true);
        run_step("/etc/init.d/usteer", &["restart"], false);
    } else {
        run_step("/etc/init.d/usteer", &["disable"], true);
        run_step("/etc/init.d/usteer", &["stop"], false);
    }
}

pub(crate) fn sync_usteer_service(sysroot: Option<&Path>) {
    sync_usteer_service_with(
        sysroot,
        Path::new("/etc/init.d/usteer").exists(),
        |prog, args, sync| {
            if sync {
                let _ = crate::live_hw::run_cmd_capture_timeout(prog, args, 5_000);
            } else {
                spawn_detached(prog, args);
            }
        },
    );
}

fn apply_usteer_mutations(
    pkg: &mut UciPackage,
    parsed: &ParsedSmartPost,
    mlo_active: bool,
    standalone: bool,
) -> bool {
    let wants_usteer = parsed.count_balance_enabled.is_some()
        || parsed.traffic_balance_enabled.is_some()
        || parsed.mld_band_steering.is_some()
        || parsed.load_balancing_threshold.is_some()
        || parsed.load_kick_threshold.is_some()
        || parsed.band_steering_threshold.is_some()
        || parsed.band_steering_interval.is_some()
        || parsed.min_connect_snr.is_some();
    if !wants_usteer {
        return false;
    }

    let mut changed = false;
    if pkg.resolve_section("@usteer[0]").is_none() {
        pkg.add_unnamed_section("usteer");
        pkg.set("@usteer[0]", "enabled", "1");
        pkg.set("@usteer[0]", "network", "lan");
        changed = true;
    }
    if pkg.get("@usteer[0]", "network").is_none() {
        if pkg.set("@usteer[0]", "network", "lan") {
            changed = true;
        }
    }

    let existing_lb = pkg
        .get("@usteer[0]", "load_balancing_threshold")
        .and_then(|s| s.trim().parse::<u64>().ok())
        .unwrap_or(0);
    let existing_kick_thr = pkg
        .get("@usteer[0]", "load_kick_threshold")
        .and_then(|s| s.trim().parse::<u64>().ok())
        .filter(|v| (MIN_LOAD_KICK_THRESHOLD..=MAX_LOAD_KICK_THRESHOLD).contains(v))
        .unwrap_or(DEFAULT_LOAD_KICK_THRESHOLD);
    let existing_bs_thr = pkg
        .get("@usteer[0]", "band_steering_threshold")
        .and_then(|s| s.trim().parse::<u64>().ok())
        .unwrap_or(0);
    let existing_bs_int = pkg
        .get("@usteer[0]", "band_steering_interval")
        .and_then(|s| s.trim().parse::<u64>().ok())
        .unwrap_or(PASSIVE_BAND_STEERING_INTERVAL_MS);

    let default_active_interval = if mlo_active {
        MLO_BAND_STEERING_INTERVAL_MS
    } else {
        ACTIVE_BAND_STEERING_INTERVAL_MS
    };

    let mut any_activating = false;
    let mut enabling_mld_steer = false;

    if let Some(count_en) = parsed.count_balance_enabled {
        let next_lb = if count_en {
            any_activating = true;
            if mlo_active {
                enabling_mld_steer = true;
            }
            parsed
                .load_balancing_threshold
                .filter(|&v| v > 0)
                .unwrap_or_else(|| {
                    if existing_lb > 0 {
                        existing_lb
                    } else {
                        DEFAULT_LOAD_BALANCING_THRESHOLD
                    }
                })
        } else {
            0
        };
        if pkg.set("@usteer[0]", "load_balancing_threshold", &next_lb.to_string()) {
            changed = true;
        }
    } else if let Some(lb) = parsed.load_balancing_threshold {
        if lb > 0 {
            any_activating = true;
            if mlo_active {
                enabling_mld_steer = true;
            }
        }
        if pkg.set("@usteer[0]", "load_balancing_threshold", &lb.to_string()) {
            changed = true;
        }
    }

    if let Some(traffic_en) = parsed.traffic_balance_enabled {
        if traffic_en {
            any_activating = true;
            if mlo_active {
                enabling_mld_steer = true;
            }
            if pkg.set("@usteer[0]", "load_kick_enabled", "1") {
                changed = true;
            }
            let kick_thr = parsed.load_kick_threshold.unwrap_or(existing_kick_thr);
            if pkg.set("@usteer[0]", "load_kick_threshold", &kick_thr.to_string()) {
                changed = true;
            }
            let bs_thr = parsed
                .band_steering_threshold
                .filter(|&v| v > 0)
                .unwrap_or_else(|| {
                    if existing_bs_thr > 0 {
                        existing_bs_thr
                    } else {
                        DEFAULT_BAND_STEERING_THRESHOLD
                    }
                });
            if pkg.set("@usteer[0]", "band_steering_threshold", &bs_thr.to_string()) {
                changed = true;
            }
            let bs_int = parsed.band_steering_interval.unwrap_or_else(|| {
                if existing_bs_int >= MIN_BAND_STEERING_INTERVAL_MS
                    && existing_bs_int != PASSIVE_BAND_STEERING_INTERVAL_MS
                {
                    existing_bs_int
                } else {
                    default_active_interval
                }
            });
            if pkg.set("@usteer[0]", "band_steering_interval", &bs_int.to_string()) {
                changed = true;
            }
        } else {
            if pkg.set("@usteer[0]", "load_kick_enabled", "0") {
                changed = true;
            }
            if let Some(kick_thr) = parsed.load_kick_threshold {
                if pkg.set("@usteer[0]", "load_kick_threshold", &kick_thr.to_string()) {
                    changed = true;
                }
            }
            let bs_thr = parsed.band_steering_threshold.unwrap_or(0);
            if pkg.set("@usteer[0]", "band_steering_threshold", &bs_thr.to_string()) {
                changed = true;
            }
            let bs_int = parsed
                .band_steering_interval
                .unwrap_or(PASSIVE_BAND_STEERING_INTERVAL_MS);
            if pkg.set("@usteer[0]", "band_steering_interval", &bs_int.to_string()) {
                changed = true;
            }
        }
    } else {
        if let Some(kick_thr) = parsed.load_kick_threshold {
            if pkg.set("@usteer[0]", "load_kick_threshold", &kick_thr.to_string()) {
                changed = true;
            }
        }
        if let Some(bs_thr) = parsed.band_steering_threshold {
            if bs_thr > 0 && mlo_active {
                any_activating = true;
                enabling_mld_steer = true;
            }
            if pkg.set("@usteer[0]", "band_steering_threshold", &bs_thr.to_string()) {
                changed = true;
            }
        }
        if let Some(bs_int) = parsed.band_steering_interval {
            if pkg.set("@usteer[0]", "band_steering_interval", &bs_int.to_string()) {
                changed = true;
            }
        }
    }

    if let Some(mld_steer) = parsed.mld_band_steering {
        if mld_steer {
            any_activating = true;
            enabling_mld_steer = true;
        } else {
            enabling_mld_steer = false;
            if pkg.set("@usteer[0]", "mld_band_steering", "0") {
                changed = true;
            }
        }
    }

    // On MLO (`zte-mld0`), enable MLD-safe non-MLO 2.4G->5G gentle steering
    // (`mld_band_steering=1`, NEVER `mld_sta_roam=1` per commit 5e95c616 red line),
    // set `local_mode=1` on standalone routers, and shorten passive 120s interval to 30s.
    if enabling_mld_steer {
        if pkg.set("@usteer[0]", "mld_band_steering", "1") {
            changed = true;
        }
        if standalone && !is_truthy(pkg.get("@usteer[0]", "local_mode")) {
            if pkg.set("@usteer[0]", "local_mode", "1") {
                changed = true;
            }
        }
        if parsed.band_steering_interval.is_none() {
            let cur_int = pkg
                .get("@usteer[0]", "band_steering_interval")
                .and_then(|s| s.trim().parse::<u64>().ok())
                .unwrap_or(PASSIVE_BAND_STEERING_INTERVAL_MS);
            if cur_int == PASSIVE_BAND_STEERING_INTERVAL_MS
                || cur_int < MIN_BAND_STEERING_INTERVAL_MS
            {
                if pkg.set(
                    "@usteer[0]",
                    "band_steering_interval",
                    &MLO_BAND_STEERING_INTERVAL_MS.to_string(),
                ) {
                    changed = true;
                }
            }
        }
    } else if parsed.mld_band_steering.is_none()
        && parsed.traffic_balance_enabled == Some(false)
        && parsed.count_balance_enabled != Some(true)
        && pkg
            .get("@usteer[0]", "load_balancing_threshold")
            .and_then(|s| s.trim().parse::<u64>().ok())
            .unwrap_or(0)
            == 0
        && is_truthy(pkg.get("@usteer[0]", "mld_band_steering"))
    {
        if pkg.set("@usteer[0]", "mld_band_steering", "0") {
            changed = true;
        }
    }

    if let Some(snr) = parsed.min_connect_snr {
        if snr > 0 {
            any_activating = true;
        }
        if pkg.set("@usteer[0]", "min_connect_snr", &snr.to_string()) {
            changed = true;
        }
    }

    if any_activating && !is_truthy(pkg.get("@usteer[0]", "enabled")) {
        if pkg.set("@usteer[0]", "enabled", "1") {
            changed = true;
        }
    }

    changed
}

/// `GET /api/wireless/smart-tuning` — reads real `/etc/config/wireless` power/booster state
/// and `/etc/config/usteer` `@usteer[0]` load-balancing state.
pub fn handle_wireless_smart_tuning_get(
    sysroot: Option<&Path>,
    board: &BoardCapabilities,
) -> HttpResponse {
    if !board.has_wifi {
        let mut receipt = build_read_receipt(
            board,
            true,
            HwProgrammed::NotApplicable,
            "wired-only board has no Wi-Fi hardware (has_wifi=false)",
        );
        receipt.support = SupportLevel::Unsupported;
        let mut w = JsonWriter::with_capacity(512);
        w.begin_obj();
        write_board_header(&mut w, board);
        w.kv_bool("has_wifi", false);
        w.kv_bool("supported", false);
        w.kv_bool("wifi_mlo_supported", false);
        w.kv_bool("mlo_active", false);
        w.kv_bool("zmesh_controller_active", false);
        w.kv_str("power_preset", "wall");
        w.kv_null("power_preset_2g");
        w.kv_null("power_preset_5g");
        w.kv_null("txpower_2g");
        w.kv_null("txpower_5g");
        w.key_arr("radios");
        w.end_arr();
        w.kv_str("booster_level", "off");
        w.kv_bool("count_balance_enabled", false);
        w.kv_bool("traffic_balance_enabled", false);
        w.kv_bool("mld_band_steering", false);
        w.kv_u64("load_balancing_threshold", 0);
        w.kv_bool("load_kick_enabled", false);
        w.kv_u64("load_kick_threshold", DEFAULT_LOAD_KICK_THRESHOLD);
        w.kv_u64("band_steering_threshold", 0);
        w.kv_u64("band_steering_interval", PASSIVE_BAND_STEERING_INTERVAL_MS);
        w.kv_u64("min_connect_snr", 0);
        w.key("receipt");
        receipt.write_json(&mut w);
        w.end_obj();
        return HttpResponse::json(200, w.into_string());
    }

    let snap = collect_smart_tuning_snapshot(sysroot);
    let has_direct = snap.has_wireless_cfg || snap.load_balance.usteer_present;
    let receipt = build_read_receipt(
        board,
        has_direct,
        HwProgrammed::NotApplicable,
        "Wi-Fi power presets, throughput booster & usteer load-balancing state",
    );
    let mut w = JsonWriter::with_capacity(1024);
    w.begin_obj();
    write_board_header(&mut w, board);
    write_snapshot_fields(&mut w, &snap, board);
    w.key("receipt");
    receipt.write_json(&mut w);
    w.end_obj();
    HttpResponse::json(200, w.into_string())
}

/// `POST /api/wireless/smart-tuning` — atomically applies power presets / exact dBm,
/// throughput booster (`off`|`level1`|`level2`), and `usteer` load-balancing options.
pub fn handle_wireless_smart_tuning_post(
    req: &HttpRequest,
    sysroot: Option<&Path>,
    tx_state_dir: &Path,
    board: &BoardCapabilities,
    request_id: &str,
) -> HttpResponse {
    if !board.has_wifi {
        return HttpResponse::error_json_reason(
            409,
            "BOARD_CAPABILITY_UNSUPPORTED",
            "当前板型为纯有线机型（无无线硬件），不支持无线智能调优操作",
            request_id,
            "wired_only_board_no_wifi",
        );
    }

    let body = std::str::from_utf8(&req.body).unwrap_or("");
    let parsed = match parse_smart_post(body) {
        Ok(p) => p,
        Err((status, code, msg)) => {
            return HttpResponse::error_json(status, code, &msg, request_id);
        }
    };

    let lock_path = resolve_in_sysroot(sysroot, WIFI7_LOCK_PATH);
    let _wifi_lock = match try_lock_wifi_write(&lock_path, 250) {
        Ok(g) => g,
        Err(e) => return HttpResponse::error_json(409, "WIFI_BUSY", &e, request_id),
    };

    let root = sysroot.unwrap_or_else(|| Path::new("/"));
    let live = sysroot.is_none() && is_live_openwrt_host(tx_state_dir);

    let wants_wireless = parsed.power_preset.is_some()
        || parsed.power_preset_2g.is_some()
        || parsed.power_preset_5g.is_some()
        || parsed.txpower_2g.is_some()
        || parsed.txpower_5g.is_some()
        || !parsed.radio_overrides.is_empty()
        || parsed.booster_level.is_some();

    let mut wireless_pkg: Option<UciPackage> = None;
    let mut wireless_changed = false;
    if wants_wireless {
        let mut pkg = match UciPackage::load(root, "wireless") {
            Ok(p) => p,
            Err(e) => {
                return HttpResponse::error_json(
                    500,
                    "UCI_READ_ERROR",
                    &format!("读取 /etc/config/wireless 失败: {e}"),
                    request_id,
                );
            }
        };
        match apply_wireless_mutations(&mut pkg, &parsed, board) {
            Ok(ch) => {
                wireless_changed = ch;
                if ch {
                    wireless_pkg = Some(pkg);
                }
            }
            Err((status, code, msg)) => {
                return HttpResponse::error_json(status, code, &msg, request_id);
            }
        }
    }

    let mlo_active = if let Some(ref wp) = wireless_pkg {
        is_mlo_active_in_pkg(wp)
    } else {
        UciPackage::load_or_empty(root, "wireless")
            .ok()
            .is_some_and(|wp| is_mlo_active_in_pkg(&wp))
    };
    let standalone = !is_zmesh_controller_active(sysroot) && !is_zte_mesh_enabled(sysroot);

    let mut usteer_pkg = match UciPackage::load_or_empty(root, "usteer") {
        Ok(p) => p,
        Err(e) => {
            return HttpResponse::error_json(
                500,
                "UCI_READ_ERROR",
                &format!("读取 /etc/config/usteer 失败: {e}"),
                request_id,
            );
        }
    };
    let usteer_changed = apply_usteer_mutations(&mut usteer_pkg, &parsed, mlo_active, standalone);

    let mut tx_commit: Option<TxCommitResult> = None;
    let mut applied_live = false;

    if wireless_changed || usteer_changed {
        let mut bundle = TxBundle::new("wireless_core")
            .with_min_confirm_ms(if live { DEFAULT_MIN_CONFIRM_MS } else { 0 });
        if let Some(wp) = wireless_pkg {
            bundle = bundle
                .with_file(TxFileChange::uci(
                    "wireless",
                    "/etc/config/wireless",
                    wp.render(),
                    0,
                ))
                .with_hook(ReloadHook::Wireless);
        }
        if usteer_changed {
            bundle = bundle
                .with_file(TxFileChange::uci(
                    "usteer",
                    "/etc/config/usteer",
                    usteer_pkg.render(),
                    0,
                ))
                .with_hook(ReloadHook::Roaming);
        }

        let reload_fn = || -> Result<(), String> {
            if live {
                if wireless_changed {
                    crate::live_hw::invalidate_live_caches_for_pkg("wireless");
                    spawn_full_wifi_restart();
                }
                if usteer_changed {
                    sync_usteer_service(sysroot);
                }
            }
            Ok(())
        };

        if wireless_changed {
            match commit_timed_tx(
                sysroot,
                &bundle,
                |files| validate_smart_bundle(files, true, usteer_changed),
                reload_fn,
            ) {
                Ok(res) => {
                    tx_commit = Some(res);
                }
                Err(e) => return e.to_http_response(request_id),
            }
        } else {
            if let Err(e) = apply_sync_bundle(
                sysroot,
                &bundle,
                |files| validate_smart_bundle(files, false, true),
                reload_fn,
            ) {
                return e.to_http_response(request_id);
            }
            applied_live = live;
        }
    }

    let snap = collect_smart_tuning_snapshot(sysroot);
    let mut receipt = build_write_receipt(
        board,
        if applied_live {
            HwProgrammed::True
        } else {
            HwProgrammed::Unknown
        },
        if tx_commit.is_some() {
            "Wi-Fi smart-tuning committed under 90s auto-rollback transaction"
        } else if usteer_changed {
            "usteer load-balancing configuration saved atomically"
        } else {
            "Wi-Fi smart-tuning unchanged (already matches requested state)"
        },
    );
    if tx_commit.is_some() {
        receipt.runtime_applied = false;
    }

    let mut w = JsonWriter::with_capacity(1280);
    w.begin_obj();
    write_board_header(&mut w, board);
    w.kv_bool("ok", true);
    w.kv_bool("saved", true);
    w.kv_bool("changed", wireless_changed || usteer_changed);
    w.kv_bool("wireless_changed", wireless_changed);
    w.kv_bool("usteer_changed", usteer_changed);
    w.kv_bool("applied_live", applied_live);
    if let Some(ref tx) = tx_commit {
        tx.to_json_fields(&mut w);
    }
    write_snapshot_fields(&mut w, &snap, board);
    w.key("receipt");
    receipt.write_json(&mut w);
    w.end_obj();
    HttpResponse::json(200, w.into_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicU64, Ordering};

    static TEST_SEQ: AtomicU64 = AtomicU64::new(0);

    fn make_sysroot(tag: &str, wireless: &str, usteer: Option<&str>) -> PathBuf {
        let seq = TEST_SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = PathBuf::from(format!(
            "/tmp/ferro_wifi_smart_{}_{}_{}",
            std::process::id(),
            tag,
            seq
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(dir.join("etc/config")).unwrap();
        fs::create_dir_all(dir.join("var/run/zte-wifi7")).unwrap();
        fs::write(dir.join("etc/config/wireless"), wireless).unwrap();
        if let Some(u) = usteer {
            fs::write(dir.join("etc/config/usteer"), u).unwrap();
        }
        dir
    }

    fn test_board(has_wifi: bool, mlo: bool) -> BoardCapabilities {
        let mut b = BoardCapabilities::g100s_17n3();
        b.board_id = if has_wifi {
            "g100s-17n3".to_string()
        } else {
            "wired-only".to_string()
        };
        b.compatible = "zte,g100s-17n3".to_string();
        b.has_wifi = has_wifi;
        b.wifi_mlo_supported = mlo;
        b
    }

    fn post_req(body: &str) -> HttpRequest {
        HttpRequest {
            method: "POST".to_string(),
            target: "/api/wireless/smart-tuning".to_string(),
            path: "/api/wireless/smart-tuning".to_string(),
            query: String::new(),
            headers: BTreeMap::new(),
            body: body.as_bytes().to_vec(),
        }
    }

    const SAMPLE_WIRELESS_MLO: &str = "\
config wifi-device 'radio0'
\toption type 'mac80211'
\toption band '2g'
\toption channel '6'
\toption htmode 'EHT40'
\toption country 'CN'

config wifi-device 'radio1'
\toption type 'mac80211'
\toption band '5g'
\toption channel '36'
\toption htmode 'EHT160'
\toption country 'CN'

config wifi-iface 'zte_wifi7_mlo'
\toption zte_owner 'zte-wifi7-v2'
\toption ifname 'zte-mld0'
\toption mode 'ap'
\toption network 'lan'
\toption ssid 'FerroWiFi7'
\toption encryption 'sae-mixed'
\toption key 'Password1234'
\toption ieee80211w '1'
\toption mlo '1'
\tlist device 'radio0'
\tlist device 'radio1'
";

    const SAMPLE_USTEER: &str = "\
config usteer
\toption enabled '1'
\toption network 'lan'
\toption syslog '1'
\toption load_kick_enabled '0'
\toption load_balancing_threshold '0'
\toption band_steering_interval '120000'
\toption min_connect_snr '0'
";

    #[test]
    fn get_defaults_and_power_preset_classification() {
        let sr = make_sysroot("get_def", SAMPLE_WIRELESS_MLO, Some(SAMPLE_USTEER));
        let board = test_board(true, true);

        let resp = handle_wireless_smart_tuning_get(Some(&sr), &board);
        assert_eq!(resp.status, 200);
        let body = String::from_utf8(resp.body).unwrap();
        let json = JsonValue::parse(&body).unwrap();

        assert_eq!(json.get_bool("has_wifi"), Some(true));
        assert_eq!(json.get_bool("mlo_active"), Some(true));
        assert_eq!(json.get_str("power_preset"), Some("wall"));
        assert_eq!(json.get_str("txpower_2g"), Some("auto"));
        assert_eq!(json.get_str("txpower_5g"), Some("auto"));
        assert_eq!(json.get_str("booster_level"), Some("off"));
        assert_eq!(json.get_bool("count_balance_enabled"), Some(false));
        assert_eq!(json.get_bool("traffic_balance_enabled"), Some(false));
        assert_eq!(json.get_u64("load_kick_threshold"), Some(75));
        assert_eq!(json.get_u64("min_connect_snr"), Some(0));

        assert_eq!(PowerPreset::from_uci_txpower(None), PowerPreset::Wall);
        assert_eq!(PowerPreset::from_uci_txpower(Some("auto")), PowerPreset::Wall);
        assert_eq!(PowerPreset::from_uci_txpower(Some("20")), PowerPreset::Standard);
        assert_eq!(PowerPreset::from_uci_txpower(Some("17")), PowerPreset::Balanced);
        assert_eq!(PowerPreset::from_uci_txpower(Some("14")), PowerPreset::Eco);
        assert_eq!(PowerPreset::from_uci_txpower(Some("18")), PowerPreset::Custom);

        let _ = fs::remove_dir_all(&sr);
    }

    #[test]
    fn power_presets_dual_band_per_band_and_custom_dbm_roundtrip() {
        let sr = make_sysroot("pwr", SAMPLE_WIRELESS_MLO, Some(SAMPLE_USTEER));
        let tx_dir = sr.join("tx");
        let board = test_board(true, true);

        // 1. Unified dual-band balanced (80% = 17 dBm)
        let r1 = handle_wireless_smart_tuning_post(
            &post_req(r#"{"power_preset":"balanced"}"#),
            Some(&sr),
            &tx_dir,
            &board,
            "req-1",
        );
        assert_eq!(r1.status, 200);
        let j1 = JsonValue::parse(&String::from_utf8(r1.body).unwrap()).unwrap();
        assert_eq!(j1.get_str("power_preset"), Some("balanced"));
        assert_eq!(j1.get_str("txpower_2g"), Some("17"));
        assert_eq!(j1.get_str("txpower_5g"), Some("17"));
        assert_eq!(j1.get_bool("confirm_required"), Some(true));

        let wl1 = UciPackage::load(&sr, "wireless").unwrap();
        assert_eq!(wl1.get("radio0", "txpower"), Some("17"));
        assert_eq!(wl1.get("radio1", "txpower"), Some("17"));

        // 2. Per-band custom dBm (`txpower_2g` = 14 eco, `txpower_5g` = 19 custom)
        let r2 = handle_wireless_smart_tuning_post(
            &post_req(r#"{"power_preset":"custom","txpower_2g":"14","txpower_5g":19}"#),
            Some(&sr),
            &tx_dir,
            &board,
            "req-2",
        );
        assert_eq!(r2.status, 200);
        let j2 = JsonValue::parse(&String::from_utf8(r2.body).unwrap()).unwrap();
        assert_eq!(j2.get_str("power_preset"), Some("custom"));
        assert_eq!(j2.get_str("power_preset_2g"), Some("eco"));
        assert_eq!(j2.get_str("power_preset_5g"), Some("custom"));
        assert_eq!(j2.get_str("txpower_2g"), Some("14"));
        assert_eq!(j2.get_str("txpower_5g"), Some("19"));

        // 3. `power_preset: "custom"` without overrides preserves exact user dBm!
        let r3 = handle_wireless_smart_tuning_post(
            &post_req(r#"{"power_preset":"custom"}"#),
            Some(&sr),
            &tx_dir,
            &board,
            "req-3",
        );
        assert_eq!(r3.status, 200);
        let j3 = JsonValue::parse(&String::from_utf8(r3.body).unwrap()).unwrap();
        assert_eq!(j3.get_bool("changed"), Some(false));
        assert_eq!(j3.get_str("txpower_2g"), Some("14"));
        assert_eq!(j3.get_str("txpower_5g"), Some("19"));

        // 4. `wall` (穿墙 200%) deletes txpower option cleanly -> "auto"
        let r4 = handle_wireless_smart_tuning_post(
            &post_req(r#"{"power_preset":"wall"}"#),
            Some(&sr),
            &tx_dir,
            &board,
            "req-4",
        );
        assert_eq!(r4.status, 200);
        let wl4 = UciPackage::load(&sr, "wireless").unwrap();
        assert_eq!(wl4.get("radio0", "txpower"), None);
        assert_eq!(wl4.get("radio1", "txpower"), None);

        let _ = fs::remove_dir_all(&sr);
    }

    #[test]
    fn booster_restores_each_ap_original_uapsd_without_touching_dtim() {
        let mut pkg = UciPackage::parse("config wifi-device 'radio0'\n\
            config wifi-iface 'short'\n option uapsd '0'\n option dtim_period '3'\n\
            config wifi-iface 'long'\n option uapsd_advertisement_enabled '0'\n\
            config wifi-iface 'both'\n option uapsd '0'\n option uapsd_advertisement_enabled 'yes'\n\
            config wifi-iface\n option mode 'ap'\n\
            config wifi-iface 'sta'\n option mode 'sta'\n option uapsd '0'\n");
        let board = test_board(true, true);
        for level in [BoosterLevel::Level1, BoosterLevel::Level2, BoosterLevel::Off] {
            let post = ParsedSmartPost { booster_level: Some(level), ..Default::default() };
            apply_wireless_mutations(&mut pkg, &post, &board).unwrap();
            pkg = UciPackage::parse(&pkg.render());
            assert_eq!(pkg.get("short", "dtim_period"), Some("3"));
            assert_eq!(pkg.get("sta", "uapsd"), Some("0"));
            assert_eq!(pkg.get("both", "uapsd"), Some("0"));
            if level != BoosterLevel::Off {
                assert_eq!(pkg.get("long", "uapsd_advertisement_enabled"), Some("1"));
                assert_eq!(pkg.get("@wifi-iface[3]", "uapsd"), Some("1"));
            }
        }
        assert_eq!(pkg.get("short", "uapsd"), Some("0"));
        assert_eq!(pkg.get("long", "uapsd_advertisement_enabled"), Some("0"));
        assert_eq!(pkg.get("both", "uapsd_advertisement_enabled"), Some("yes"));
        assert_eq!(pkg.get("@wifi-iface[3]", "uapsd"), None);
        assert!(!pkg.render().contains("ferro_booster_"));
    }

    #[test]
    fn booster_levels_write_real_uci_and_never_break_mlo_v615_compat() {
        let sr = make_sysroot("boost", SAMPLE_WIRELESS_MLO, Some(SAMPLE_USTEER));
        let tx_dir = sr.join("tx");
        let board = test_board(true, true);

        // 1. Level 1
        let r1 = handle_wireless_smart_tuning_post(
            &post_req(r#"{"booster_level":"level1"}"#),
            Some(&sr),
            &tx_dir,
            &board,
            "req-b1",
        );
        assert_eq!(r1.status, 200);
        let wl1 = UciPackage::load(&sr, "wireless").unwrap();
        for radio in ["radio0", "radio1"] {
            assert_eq!(wl1.get(radio, "he_bss_color_enabled"), Some("1"));
            assert_eq!(wl1.get(radio, "tx_burst"), Some("2.0"));
            assert_eq!(wl1.get(radio, "he_su_beamformer"), None);
            assert_eq!(wl1.get(radio, "max_amsdu"), None);
        }
        assert_eq!(wl1.get("zte_wifi7_mlo", "uapsd"), Some("1"));

        // 2. Level 2
        let r2 = handle_wireless_smart_tuning_post(
            &post_req(r#"{"booster_level":"level2"}"#),
            Some(&sr),
            &tx_dir,
            &board,
            "req-b2",
        );
        assert_eq!(r2.status, 200);
        let raw2 = fs::read_to_string(sr.join("etc/config/wireless")).unwrap();
        // STRICT v6.1.5 MLO compatibility invariant: NEVER inject gcmp256/sae_ext_key/beacon_prot/11r!
        assert!(!raw2.contains("gcmp256"), "must never add gcmp256: {raw2}");
        assert!(!raw2.contains("sae_ext_key"), "must never add sae_ext_key: {raw2}");
        assert!(!raw2.contains("beacon_prot"), "must never add beacon_prot: {raw2}");
        assert!(!raw2.contains("ieee80211r"), "must never add ieee80211r: {raw2}");

        let wl2 = UciPackage::load(&sr, "wireless").unwrap();
        for radio in ["radio0", "radio1"] {
            assert_eq!(wl2.get(radio, "he_bss_color_enabled"), Some("1"));
            assert_eq!(wl2.get(radio, "tx_burst"), Some("2.0"));
            assert_eq!(wl2.get(radio, "mu_beamformer"), Some("0"));
            assert_eq!(wl2.get(radio, "he_su_beamformer"), Some("1"));
            assert_eq!(wl2.get(radio, "he_mu_beamformer"), Some("0"));
            assert_eq!(wl2.get(radio, "he_su_beamformee"), Some("1"));
            assert_eq!(wl2.get(radio, "eht_su_beamformer"), Some("1"));
            assert_eq!(wl2.get(radio, "eht_su_beamformee"), Some("1"));
            assert_eq!(wl2.get(radio, "eht_mu_beamformer"), Some("0"));
            assert_eq!(wl2.get(radio, "max_amsdu"), Some("1"));
        }
        let get2 = handle_wireless_smart_tuning_get(Some(&sr), &board);
        let j2 = JsonValue::parse(&String::from_utf8(get2.body).unwrap()).unwrap();
        assert_eq!(j2.get_str("booster_level"), Some("level2"));
        let bp2 = j2.get("booster_params").expect("booster_params");
        assert_eq!(bp2.get_bool("he_su_beamformer"), Some(true));
        assert_eq!(bp2.get_bool("he_su_beamformee"), Some(true));
        assert_eq!(bp2.get_bool("eht_su_beamformer"), Some(true));
        assert_eq!(bp2.get_bool("eht_su_beamformee"), Some(true));
        assert_eq!(bp2.get_bool("mu_beamformer"), Some(false));
        assert_eq!(bp2.get_bool("he_mu_beamformer"), Some(false));
        assert_eq!(bp2.get_bool("eht_mu_beamformer"), Some(false));

        // 3. Downgrade back to off cleanly removes SU booster overrides while preserving
        //    MT7993 OEM `MuMimoDlEnable=0` guards (`'0'`) so hostapd never re-advertises MU-BF.
        let r3 = handle_wireless_smart_tuning_post(
            &post_req(r#"{"booster_level":"off"}"#),
            Some(&sr),
            &tx_dir,
            &board,
            "req-b3",
        );
        assert_eq!(r3.status, 200);
        let wl3 = UciPackage::load(&sr, "wireless").unwrap();
        for radio in ["radio0", "radio1"] {
            assert_eq!(wl3.get(radio, "he_bss_color_enabled"), None);
            assert_eq!(wl3.get(radio, "tx_burst"), None);
            assert_eq!(wl3.get(radio, "he_su_beamformer"), None);
            assert_eq!(wl3.get(radio, "he_su_beamformee"), None);
            assert_eq!(wl3.get(radio, "eht_su_beamformer"), None);
            assert_eq!(wl3.get(radio, "eht_su_beamformee"), None);
            assert_eq!(wl3.get(radio, "max_amsdu"), None);
            assert_eq!(wl3.get(radio, "mu_beamformer"), Some("0"));
            assert_eq!(wl3.get(radio, "he_mu_beamformer"), Some("0"));
            assert_eq!(wl3.get(radio, "eht_mu_beamformer"), Some("0"));
        }

        let _ = fs::remove_dir_all(&sr);
    }

    #[test]
    fn usteer_load_balancing_uses_class_b_sync_and_writes_real_options() {
        let sr = make_sysroot("usteer", SAMPLE_WIRELESS_MLO, Some(SAMPLE_USTEER));
        let tx_dir = sr.join("tx");
        let board = test_board(true, true);

        // Enable both count & traffic load balancing with custom thresholds
        let r1 = handle_wireless_smart_tuning_post(
            &post_req(
                r#"{"count_balance_enabled":true,"traffic_balance_enabled":true,"load_kick_threshold":82,"min_connect_snr":15}"#,
            ),
            Some(&sr),
            &tx_dir,
            &board,
            "req-u1",
        );
        assert_eq!(r1.status, 200);
        let j1 = JsonValue::parse(&String::from_utf8(r1.body).unwrap()).unwrap();
        assert_eq!(j1.get_bool("wireless_changed"), Some(false));
        assert_eq!(j1.get_bool("usteer_changed"), Some(true));
        // Class B sync bundle MUST NOT require 90s confirmation banner!
        assert_eq!(j1.get_bool("confirm_required"), None);
        assert_eq!(j1.get_bool("count_balance_enabled"), Some(true));
        assert_eq!(j1.get_bool("traffic_balance_enabled"), Some(true));
        assert_eq!(j1.get_u64("load_kick_threshold"), Some(82));
        assert_eq!(j1.get_u64("min_connect_snr"), Some(15));

        let u1 = UciPackage::load(&sr, "usteer").unwrap();
        assert_eq!(u1.get("@usteer[0]", "load_balancing_threshold"), Some("5"));
        assert_eq!(u1.get("@usteer[0]", "load_kick_enabled"), Some("1"));
        assert_eq!(u1.get("@usteer[0]", "load_kick_threshold"), Some("82"));
        assert_eq!(u1.get("@usteer[0]", "band_steering_threshold"), Some("5"));
        assert_eq!(u1.get("@usteer[0]", "band_steering_interval"), Some("30000"));
        assert_eq!(u1.get("@usteer[0]", "mld_band_steering"), Some("1"));
        assert_eq!(u1.get("@usteer[0]", "local_mode"), Some("1"));
        assert_ne!(u1.get("@usteer[0]", "mld_sta_roam"), Some("1"));
        assert_eq!(u1.get("@usteer[0]", "min_connect_snr"), Some("15"));

        // Disable both restores clean passive defaults
        let r2 = handle_wireless_smart_tuning_post(
            &post_req(
                r#"{"count_balance_enabled":false,"traffic_balance_enabled":false,"min_connect_snr":0}"#,
            ),
            Some(&sr),
            &tx_dir,
            &board,
            "req-u2",
        );
        assert_eq!(r2.status, 200);
        let u2 = UciPackage::load(&sr, "usteer").unwrap();
        assert_eq!(u2.get("@usteer[0]", "load_balancing_threshold"), Some("0"));
        assert_eq!(u2.get("@usteer[0]", "load_kick_enabled"), Some("0"));
        assert_eq!(u2.get("@usteer[0]", "mld_band_steering"), Some("0"));
        assert_eq!(u2.get("@usteer[0]", "band_steering_threshold"), Some("0"));
        assert_eq!(u2.get("@usteer[0]", "band_steering_interval"), Some("120000"));
        assert_eq!(u2.get("@usteer[0]", "min_connect_snr"), Some("0"));

        let _ = fs::remove_dir_all(&sr);
    }

    #[test]
    fn usteer_service_sync_enables_on_roam_or_mld_steer_and_disables_when_idle_or_zmesh_active() {
        let sr = make_sysroot("usteer_sync", SAMPLE_WIRELESS_MLO, Some(SAMPLE_USTEER));

        let run_sync = |root: &Path| -> Vec<(String, Vec<String>, bool)> {
            let mut calls = Vec::new();
            sync_usteer_service_with(Some(root), true, |prog, args, sync| {
                calls.push((
                    prog.to_string(),
                    args.iter().map(|s| s.to_string()).collect(),
                    sync,
                ));
            });
            calls
        };

        // 1. Passive default usteer + no zte_roam -> disable + stop
        assert!(!usteer_has_active_role_in_sysroot(Some(&sr)));
        assert_eq!(
            run_sync(&sr),
            vec![
                ("/etc/init.d/usteer".into(), vec!["disable".into()], true),
                ("/etc/init.d/usteer".into(), vec!["stop".into()], false),
            ]
        );

        // 2. Enabling roaming (zte_roam.global.enabled=1) -> enable + restart (survives 95-ferro-mem-slim!)
        fs::write(
            sr.join("etc/config/zte_roam"),
            "config roam 'global'\n\toption enabled '1'\n\toption profile 'balanced'\n",
        )
        .unwrap();
        assert!(usteer_has_active_role_in_sysroot(Some(&sr)));
        assert_eq!(
            run_sync(&sr),
            vec![
                ("/etc/init.d/usteer".into(), vec!["enable".into()], true),
                ("/etc/init.d/usteer".into(), vec!["restart".into()], false),
            ]
        );

        // 3. Disabling roaming while mld_band_steering=1 stays enabled & restarted
        fs::write(
            sr.join("etc/config/zte_roam"),
            "config roam 'global'\n\toption enabled '0'\n",
        )
        .unwrap();
        fs::write(
            sr.join("etc/config/usteer"),
            "config usteer\n\toption enabled '1'\n\toption network 'lan'\n\toption mld_band_steering '1'\n\toption local_mode '1'\n\toption band_steering_interval '30000'\n",
        )
        .unwrap();
        assert!(usteer_has_active_role_in_sysroot(Some(&sr)));
        assert_eq!(
            run_sync(&sr),
            vec![
                ("/etc/init.d/usteer".into(), vec!["enable".into()], true),
                ("/etc/init.d/usteer".into(), vec!["restart".into()], false),
            ]
        );

        // 4. Active ZMesh controller strictly preempts usteer (Issue #56)
        fs::write(
            sr.join("etc/config/zmesh"),
            "config zmesh 'global'\n\toption enabled '1'\n\toption role 'controller'\n",
        )
        .unwrap();
        assert!(!usteer_has_active_role_in_sysroot(Some(&sr)));
        assert_eq!(
            run_sync(&sr),
            vec![
                ("/etc/init.d/usteer".into(), vec!["disable".into()], true),
                ("/etc/init.d/usteer".into(), vec!["stop".into()], false),
            ]
        );

        let _ = fs::remove_dir_all(&sr);
    }

    #[test]
    fn validation_rejects_out_of_range_and_wired_only_boards() {
        let sr = make_sysroot("val", SAMPLE_WIRELESS_MLO, Some(SAMPLE_USTEER));
        let tx_dir = sr.join("tx");
        let board = test_board(true, true);

        for bad in [
            r#"{"power_preset":"turbo"}"#,
            r#"{"txpower_2g":0}"#,
            r#"{"txpower_5g":35}"#,
            r#"{"txpower_2g":"abc"}"#,
            r#"{"booster_level":"level9"}"#,
            r#"{"load_kick_threshold":49}"#,
            r#"{"load_kick_threshold":96}"#,
            r#"{"min_connect_snr":-1}"#,
            r#"{"min_connect_snr":41}"#,
            r#"{"radios":[{"name":"zte_wifi7_mlo","txpower":20}]}"#,
        ] {
            let r = handle_wireless_smart_tuning_post(&post_req(bad), Some(&sr), &tx_dir, &board, "req-bad");
            assert_eq!(r.status, 400, "expected 400 for payload {bad}, got {}", r.status);
        }

        // Unknown radio -> 404
        let r404 = handle_wireless_smart_tuning_post(
            &post_req(r#"{"radios":[{"name":"radio99","txpower":20}]}"#),
            Some(&sr),
            &tx_dir,
            &board,
            "req-404",
        );
        assert_eq!(r404.status, 404);

        // Wired-only board -> GET reports has_wifi=false, POST rejects 409
        let wired = test_board(false, false);
        let gw = handle_wireless_smart_tuning_get(Some(&sr), &wired);
        assert_eq!(gw.status, 200);
        let jw = JsonValue::parse(&String::from_utf8(gw.body).unwrap()).unwrap();
        assert_eq!(jw.get_bool("has_wifi"), Some(false));
        let pw = handle_wireless_smart_tuning_post(
            &post_req(r#"{"power_preset":"eco"}"#),
            Some(&sr),
            &tx_dir,
            &wired,
            "req-wired",
        );
        assert_eq!(pw.status, 409);

        let _ = fs::remove_dir_all(&sr);
    }

    #[test]
    fn iw_txpower_parser_handles_real_openwrt_output() {
        let sample = "\
Interface phy0.1-ap0
\tifindex 14
\twdev 0x2
\taddr 02:5a:4d:00:00:02
\ttype AP
\tchannel 36 (5180 MHz), width: 160 MHz, center1: 5250 MHz
\ttxpower 23.00 dBm
";
        assert_eq!(parse_iw_txpower_dbm(sample), Some(23));
        assert_eq!(parse_iw_txpower_dbm("no power line"), None);
    }

    #[test]
    fn creates_missing_usteer_config_and_handles_wifi6_and_canonical_uapsd() {
        let wifi6_cfg = "\
config wifi-device 'radio0'
\toption type 'mac80211'
\toption band '2g'
\toption channel '6'
\toption htmode 'HE20'
\toption country 'CN'

config wifi-device 'radio1'
\toption type 'mac80211'
\toption band '5g'
\toption channel '149'
\toption htmode 'HE80'
\toption country 'CN'

config wifi-iface 'default_radio1'
\toption device 'radio1'
\toption mode 'ap'
\toption network 'lan'
\toption ssid 'WiFi6Home'
\toption encryption 'psk2'
\toption key 'Password1234'
\toption uapsd_advertisement_enabled '0'
";
        let sr = make_sysroot("wifi6_nousteer", wifi6_cfg, None);
        let tx_dir = sr.join("tx");
        let board = test_board(true, false);

        // Missing /etc/config/usteer should be created cleanly with @usteer[0], and
        // Wi-Fi 6 board booster level2 sets HE beamformers + max_amsdu without EHT beamformers,
        // and updates canonical uapsd_advertisement_enabled without injecting duplicate uapsd!
        let r = handle_wireless_smart_tuning_post(
            &post_req(
                r#"{"radios":{"radio0":"eco","radio1":{"txpower":18}},"booster_level":"level2","load_balance":{"count_balance_enabled":true,"traffic_balance_enabled":true,"load_kick_threshold":70,"min_connect_snr":10}}"#,
            ),
            Some(&sr),
            &tx_dir,
            &board,
            "req-w6",
        );
        assert_eq!(r.status, 200);
        let wl = UciPackage::load(&sr, "wireless").unwrap();
        assert_eq!(wl.get("radio0", "txpower"), Some("14"));
        assert_eq!(wl.get("radio1", "txpower"), Some("18"));
        assert_eq!(wl.get("radio1", "mu_beamformer"), Some("0"));
        assert_eq!(wl.get("radio1", "he_su_beamformer"), Some("1"));
        assert_eq!(wl.get("radio1", "he_mu_beamformer"), Some("0"));
        assert_eq!(wl.get("radio1", "he_su_beamformee"), Some("1"));
        assert_eq!(wl.get("radio1", "max_amsdu"), Some("1"));
        assert_eq!(wl.get("radio1", "eht_su_beamformer"), None);
        assert_eq!(wl.get("radio1", "eht_su_beamformee"), None);
        assert_eq!(wl.get("radio1", "eht_mu_beamformer"), None);
        assert_eq!(wl.get("default_radio1", "uapsd_advertisement_enabled"), Some("1"));
        assert_eq!(wl.get("default_radio1", "uapsd"), None);

        let us = UciPackage::load(&sr, "usteer").unwrap();
        assert_eq!(us.get("@usteer[0]", "enabled"), Some("1"));
        assert_eq!(us.get("@usteer[0]", "network"), Some("lan"));
        assert_eq!(us.get("@usteer[0]", "load_balancing_threshold"), Some("5"));
        assert_eq!(us.get("@usteer[0]", "load_kick_enabled"), Some("1"));
        assert_eq!(us.get("@usteer[0]", "load_kick_threshold"), Some("70"));
        assert_eq!(us.get("@usteer[0]", "band_steering_interval"), Some("60000"));
        assert_eq!(us.get("@usteer[0]", "mld_band_steering"), None);
        assert_eq!(us.get("@usteer[0]", "min_connect_snr"), Some("10"));

        let _ = fs::remove_dir_all(&sr);
    }

    #[test]
    fn explicit_mld_band_steering_toggles_cleanly_without_enabling_mld_sta_roam() {
        let sr = make_sysroot("mld_bs_only", SAMPLE_WIRELESS_MLO, Some(SAMPLE_USTEER));
        let tx_dir = sr.join("tx");
        let board = test_board(true, true);

        let r1 = handle_wireless_smart_tuning_post(
            &post_req(r#"{"mld_band_steering":true}"#),
            Some(&sr),
            &tx_dir,
            &board,
            "req-mld-bs-1",
        );
        assert_eq!(r1.status, 200);
        let j1 = JsonValue::parse(&String::from_utf8(r1.body).unwrap()).unwrap();
        assert_eq!(j1.get_bool("mld_band_steering"), Some(true));
        let u1 = UciPackage::load(&sr, "usteer").unwrap();
        assert_eq!(u1.get("@usteer[0]", "mld_band_steering"), Some("1"));
        assert_eq!(u1.get("@usteer[0]", "local_mode"), Some("1"));
        assert_eq!(u1.get("@usteer[0]", "band_steering_interval"), Some("30000"));
        assert_eq!(u1.get("@usteer[0]", "load_kick_enabled"), Some("0"));
        assert_ne!(u1.get("@usteer[0]", "mld_sta_roam"), Some("1"));
        assert!(usteer_has_active_role_in_sysroot(Some(&sr)));

        let r2 = handle_wireless_smart_tuning_post(
            &post_req(r#"{"mld_band_steering":false}"#),
            Some(&sr),
            &tx_dir,
            &board,
            "req-mld-bs-2",
        );
        assert_eq!(r2.status, 200);
        let u2 = UciPackage::load(&sr, "usteer").unwrap();
        assert_eq!(u2.get("@usteer[0]", "mld_band_steering"), Some("0"));
        assert!(!usteer_has_active_role_in_sysroot(Some(&sr)));

        let _ = fs::remove_dir_all(&sr);
    }

    #[test]
    fn uds_server_wires_get_and_post_smart_tuning_with_auth_and_csrf() {
        use std::io::{Read, Write};
        use std::os::unix::net::UnixStream;
        use std::time::Duration;
        use crate::auth::AuthConfig;
        use crate::http::extract_json_string;
        use crate::server::{ApidConfig, ApidServer};

        let sr = make_sysroot("uds_e2e", SAMPLE_WIRELESS_MLO, Some(SAMPLE_USTEER));
        fs::create_dir_all(sr.join("proc/device-tree")).unwrap();
        fs::write(
            sr.join("proc/device-tree/compatible"),
            b"zte,g100s-17n3\0zte,zx279133\0",
        )
        .unwrap();
        let sock_dir = PathBuf::from(format!("/tmp/fws_{}", std::process::id()));
        let _ = fs::remove_dir_all(&sock_dir);
        fs::create_dir_all(&sock_dir).unwrap();
        let sock = sock_dir.join("a.sock");

        let cfg = ApidConfig {
            socket_path: sock.clone(),
            sysroot: Some(sr.clone()),
            tx_state_dir: Some(sr.join("tx_state")),
            auth: AuthConfig::for_test_only("root", "SmartTest#7"),
            blackbox_interval_ms: 5000,
            ..ApidConfig::default()
        };
        let handle = ApidServer::start(cfg).expect("start apid");

        let send = |raw: &str| -> String {
            let mut s = UnixStream::connect(&sock).expect("connect");
            s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
            s.write_all(raw.as_bytes()).unwrap();
            s.flush().unwrap();
            let mut out = String::new();
            s.read_to_string(&mut out).unwrap();
            out
        };

        // 1. Unauthenticated GET rejected (401)
        let r401 = send("GET /api/wireless/smart-tuning HTTP/1.1\r\nHost: 192.168.100.1\r\n\r\n");
        assert!(r401.starts_with("HTTP/1.1 401 "), "{r401}");

        // 2. Login
        let login_body = r#"{"username":"root","password":"SmartTest#7"}"#;
        let login_resp = send(&format!(
            "POST /api/auth/login HTTP/1.1\r\nHost: 192.168.100.1\r\nOrigin: https://192.168.100.1\r\nX-Forwarded-Proto: https\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{}",
            login_body.len(),
            login_body
        ));
        assert!(login_resp.starts_with("HTTP/1.1 200 OK"), "{login_resp}");
        let cookie = login_resp
            .lines()
            .find(|l| l.to_ascii_lowercase().starts_with("set-cookie:"))
            .unwrap()
            .split_once(':')
            .unwrap()
            .1
            .trim()
            .split(';')
            .next()
            .unwrap()
            .to_string();
        let csrf = extract_json_string(login_resp.split_once("\r\n\r\n").unwrap().1, "csrf_token")
            .unwrap();

        // 3. Authenticated GET succeeds
        let get_resp = send(&format!(
            "GET /api/wireless/smart-tuning HTTP/1.1\r\nHost: 192.168.100.1\r\nCookie: {cookie}\r\n\r\n"
        ));
        assert!(get_resp.starts_with("HTTP/1.1 200 OK"), "{get_resp}");
        assert!(get_resp.contains("\"power_preset\":\"wall\""));

        // 4. POST without CSRF blocked (403)
        let post_body = r#"{"count_balance_enabled":true,"load_kick_threshold":80}"#;
        let no_csrf = send(&format!(
            "POST /api/wireless/smart-tuning HTTP/1.1\r\nHost: 192.168.100.1\r\nOrigin: https://192.168.100.1\r\nX-Forwarded-Proto: https\r\nCookie: {cookie}\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{}",
            post_body.len(),
            post_body
        ));
        assert!(no_csrf.starts_with("HTTP/1.1 403 "), "{no_csrf}");

        // 5. Authenticated POST with CSRF succeeds and updates /etc/config/usteer
        let post_resp = send(&format!(
            "POST /api/wireless/smart-tuning HTTP/1.1\r\nHost: 192.168.100.1\r\nOrigin: https://192.168.100.1\r\nX-Forwarded-Proto: https\r\nCookie: {cookie}\r\nX-Ferro-CSRF: {csrf}\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{}",
            post_body.len(),
            post_body
        ));
        assert!(post_resp.starts_with("HTTP/1.1 200 OK"), "{post_resp}");
        assert!(post_resp.contains("\"count_balance_enabled\":true"));
        assert!(post_resp.contains("\"load_kick_threshold\":80"));

        handle.stop();
        let _ = fs::remove_dir_all(&sr);
        let _ = fs::remove_dir_all(&sock_dir);
    }

    #[test]
    fn booster_sets_air_vip_qos_map_blocking_untrusted_ac_vo_and_restores_cleanly() {
        // Verify AIR_VIP_QOS_MAP_SET obeys hostapd/nl80211 encoding and cfg80211_classify8021d()
        // semantics for ALL 64 DSCP values (0..=63): VA(44), EF(46), and PPU D-17b CS6(48) reach
        // AC_VO (UP 6); untrusted 45, 47, CS7(56), and 49..=63 are mapped into AC_BE (UP 0/3).
        let bytes: Vec<u8> = AIR_VIP_QOS_MAP_SET
            .split(',')
            .map(|s| s.parse::<u8>().expect("valid u8"))
            .collect();
        assert!(bytes.len() >= 16 && bytes.len() <= 58 && bytes.len() % 2 == 0);
        let exc_len = bytes.len() - 16;
        let exceptions: Vec<(u8, u8)> = bytes[..exc_len]
            .chunks_exact(2)
            .map(|c| (c[0], c[1]))
            .collect();
        let up_ranges: Vec<(u8, u8)> = bytes[exc_len..]
            .chunks_exact(2)
            .map(|c| (c[0], c[1]))
            .collect();
        assert_eq!(up_ranges.len(), 8);
        for &(_, up) in &exceptions {
            assert!(up <= 7);
        }

        let classify = |dscp: u8| -> u8 {
            for &(ex_dscp, ex_up) in &exceptions {
                if dscp == ex_dscp {
                    return ex_up;
                }
            }
            for (up, &(lo, hi)) in up_ranges.iter().enumerate() {
                if dscp >= lo && dscp <= hi {
                    return up as u8;
                }
            }
            panic!("DSCP {dscp} fell through qos_map_set without explicit mapping!");
        };

        for dscp in 0..=63u8 {
            let up = classify(dscp);
            if matches!(dscp, 44 | 46 | 48) {
                assert_eq!(
                    up, 6,
                    "VA(44)/EF(46)/PPU D-17b CS6(48) must map to UP 6 (AC_VO), dscp={dscp}"
                );
            } else {
                assert!(
                    up < 6,
                    "untrusted DSCP {dscp} must NOT hijack AC_VO (got UP {up})"
                );
            }
        }
        // Specific sanity checks: PPU D-17b CS6(48) -> UP 6 (AC_VO); untrusted 47 & CS7(56) -> UP 3 (AC_BE);
        // 45 -> UP 0 (AC_BE); CS1(8)/LE(1) -> UP 1 (AC_BK).
        assert_eq!(classify(48), 6);
        assert_eq!(classify(47), 3);
        assert_eq!(classify(56), 3);
        assert_eq!(classify(45), 0);
        assert_eq!(classify(1), 1);
        assert_eq!(classify(8), 1);

        // Verify Booster Level1 sets tx_burst=2.0 + AIR_VIP_QOS_MAP_SET on APs only,
        // and Booster Off restores pre-existing custom qos_map_set without leaking metadata.
        let mut pkg = UciPackage::parse(
            "config wifi-device 'radio1'\n\toption band '5g'\n\
             config wifi-iface 'ap_default'\n\toption mode 'ap'\n\
             config wifi-iface 'ap_custom'\n\toption mode 'ap'\n\toption qos_map_set '0,0,2,63,255,255,255,255,255,255,255,255,255,255,255,255,255,255'\n\
             config wifi-iface 'sta_if'\n\toption mode 'sta'\n",
        );
        let board = test_board(true, true);
        let p_on = ParsedSmartPost {
            booster_level: Some(BoosterLevel::Level1),
            ..Default::default()
        };
        apply_wireless_mutations(&mut pkg, &p_on, &board).unwrap();
        assert_eq!(pkg.get("radio1", "tx_burst"), Some("2.0"));
        assert_eq!(pkg.get("ap_default", "qos_map_set"), Some(AIR_VIP_QOS_MAP_SET));
        assert_eq!(pkg.get("ap_custom", "qos_map_set"), Some(AIR_VIP_QOS_MAP_SET));
        assert_eq!(pkg.get("sta_if", "qos_map_set"), None);

        let p_off = ParsedSmartPost {
            booster_level: Some(BoosterLevel::Off),
            ..Default::default()
        };
        apply_wireless_mutations(&mut pkg, &p_off, &board).unwrap();
        assert_eq!(pkg.get("radio1", "tx_burst"), None);
        assert_eq!(pkg.get("ap_default", "qos_map_set"), None);
        assert_eq!(
            pkg.get("ap_custom", "qos_map_set"),
            Some("0,0,2,63,255,255,255,255,255,255,255,255,255,255,255,255,255,255")
        );
        assert!(!pkg.render().contains("ferro_booster_"));
    }

    #[test]
    fn w5_zero_cac_csa_selects_cleanest_non_dfs_and_validates_cn_bounds() {
        // 80 MHz: picks lowest-interference CN non-DFS channel (149 beats busy 36) with 0s-CAC.
        let req_80 = ZeroCacCsaRequest {
            country: "CN".into(),
            current_channel: 36,
            current_bandwidth: 80,
            requested_bandwidth: 80,
            mlo_2g_link_alive: true,
            background_radar: false,
            candidates: vec![
                ChannelInterference { channel: 36, busy_pct: 62, noise_dbm: -86, bss_count: 6, radar_blocked: false },
                ChannelInterference { channel: 44, busy_pct: 48, noise_dbm: -88, bss_count: 4, radar_blocked: false },
                ChannelInterference { channel: 149, busy_pct: 9, noise_dbm: -94, bss_count: 1, radar_blocked: false },
                ChannelInterference { channel: 157, busy_pct: 22, noise_dbm: -91, bss_count: 2, radar_blocked: false },
            ],
        };
        let plan_80 = plan_zero_cac_csa_target(&req_80).expect("plan 80 MHz non-DFS");
        assert_eq!(plan_80.channel, 149);
        assert_eq!(plan_80.freq, 5745);
        assert_eq!(plan_80.bandwidth, 80);
        assert_eq!(plan_80.center_freq1, 5775);
        assert_eq!(plan_80.sec_channel_offset, 1);
        assert_eq!(plan_80.bcn_count, 5);
        assert!(!plan_80.block_tx);
        assert!(!plan_80.dfs_required);
        assert!(!plan_80.background_radar);
        assert_eq!(plan_80.mode, CsaMode::ZeroCacNonDfs);
        assert_eq!(
            plan_80.ubus_switch_chan_json,
            r#"{"freq":5745,"bandwidth":80,"center_freq1":5775,"sec_channel_offset":1,"bcn_count":5,"block_tx":false}"#
        );
        assert!(!plan_80.ubus_switch_chan_json.contains("background_radar"));

        // 160 MHz in-block (already on ch 36 @ 160 MHz -> switch primary to cleanest ch 44, center 50 = 5250): 0s-CAC.
        let req_160_in = ZeroCacCsaRequest {
            country: "CN".into(),
            current_channel: 36,
            current_bandwidth: 160,
            requested_bandwidth: 160,
            mlo_2g_link_alive: true,
            background_radar: false,
            candidates: vec![
                ChannelInterference { channel: 36, busy_pct: 55, noise_dbm: -87, bss_count: 5, radar_blocked: false },
                ChannelInterference { channel: 44, busy_pct: 12, noise_dbm: -93, bss_count: 1, radar_blocked: false },
                ChannelInterference { channel: 149, busy_pct: 5, noise_dbm: -95, bss_count: 0, radar_blocked: false },
            ],
        };
        let plan_160 = plan_zero_cac_csa_target(&req_160_in).expect("plan 160 MHz center 50");
        assert_eq!(plan_160.channel, 44);
        assert_eq!(plan_160.freq, 5220);
        assert_eq!(plan_160.bandwidth, 160);
        assert_eq!(plan_160.center_freq1, 5250);
        assert_eq!(plan_160.mode, CsaMode::ZeroCacNonDfs);
        assert!(!plan_160.dfs_required);

        // P1-3: ch 36 @ 80 MHz -> 160 MHz is NOT yet CAC-cleared on upper 80 MHz (52..64)!
        // With mlo_2g_link_alive=false, MUST downgrade cleanly to 80 MHz non-DFS (0s-CAC).
        let req_80_to_160_no_mlo = ZeroCacCsaRequest {
            country: "CN".into(),
            current_channel: 36,
            current_bandwidth: 80,
            requested_bandwidth: 160,
            mlo_2g_link_alive: false,
            background_radar: false,
            candidates: vec![
                ChannelInterference { channel: 36, busy_pct: 55, noise_dbm: -87, bss_count: 5, radar_blocked: false },
                ChannelInterference { channel: 44, busy_pct: 12, noise_dbm: -93, bss_count: 1, radar_blocked: false },
                ChannelInterference { channel: 149, busy_pct: 5, noise_dbm: -95, bss_count: 0, radar_blocked: false },
            ],
        };
        let plan_downgraded = plan_zero_cac_csa_target(&req_80_to_160_no_mlo)
            .expect("downgrade 80->160 without MLO 2.4G survivability");
        assert_eq!(plan_downgraded.channel, 149);
        assert_eq!(plan_downgraded.bandwidth, 80);
        assert_eq!(plan_downgraded.center_freq1, 5775);
        assert_eq!(plan_downgraded.mode, CsaMode::ZeroCacNonDfs);
        assert!(!plan_downgraded.dfs_required);

        // P1-3: ch 36 @ 80 MHz -> 160 MHz WITH mlo_2g_link_alive=true uses DfsCacAfterCsa (dfs_required=true).
        let mut req_80_to_160_mlo = req_80_to_160_no_mlo.clone();
        req_80_to_160_mlo.mlo_2g_link_alive = true;
        let plan_80_to_160 = plan_zero_cac_csa_target(&req_80_to_160_mlo)
            .expect("80->160 with MLO 2.4G link alive uses DfsCacAfterCsa");
        assert_eq!(plan_80_to_160.channel, 44);
        assert_eq!(plan_80_to_160.bandwidth, 160);
        assert_eq!(plan_80_to_160.center_freq1, 5250);
        assert_eq!(plan_80_to_160.mode, CsaMode::DfsCacAfterCsa);
        assert!(plan_80_to_160.dfs_required);
        assert!(!plan_80_to_160.background_radar);

        // 160 MHz when DFS upper-80 (52..64) has radar hit: safely downgrades to 80 MHz non-DFS ch 149!
        let req_160_radar = ZeroCacCsaRequest {
            country: "CN".into(),
            current_channel: 36,
            current_bandwidth: 160,
            requested_bandwidth: 160,
            mlo_2g_link_alive: true,
            background_radar: false,
            candidates: vec![
                ChannelInterference { channel: 36, busy_pct: 30, noise_dbm: -90, bss_count: 3, radar_blocked: false },
                ChannelInterference { channel: 52, busy_pct: 0, noise_dbm: -95, bss_count: 0, radar_blocked: true },
                ChannelInterference { channel: 149, busy_pct: 10, noise_dbm: -94, bss_count: 1, radar_blocked: false },
            ],
        };
        let plan_radar = plan_zero_cac_csa_target(&req_160_radar).expect("downgrade on radar");
        assert_eq!(plan_radar.channel, 149);
        assert_eq!(plan_radar.bandwidth, 80);
        assert_eq!(plan_radar.center_freq1, 5775);
        assert_eq!(plan_radar.mode, CsaMode::ZeroCacNonDfs);

        // MLO post-CSA DFS fallback when all non-DFS candidates are unavailable and 2.4G link stays alive.
        let req_dfs_mlo = ZeroCacCsaRequest {
            country: "CN".into(),
            current_channel: 36,
            current_bandwidth: 80,
            requested_bandwidth: 80,
            mlo_2g_link_alive: true,
            background_radar: false,
            candidates: vec![
                ChannelInterference { channel: 52, busy_pct: 18, noise_dbm: -92, bss_count: 1, radar_blocked: false },
                ChannelInterference { channel: 60, busy_pct: 6, noise_dbm: -95, bss_count: 0, radar_blocked: false },
            ],
        };
        let plan_dfs = plan_zero_cac_csa_target(&req_dfs_mlo).expect("DFS_CAC_AFTER_CSA on MLO");
        assert_eq!(plan_dfs.channel, 60);
        assert_eq!(plan_dfs.freq, 5300);
        assert_eq!(plan_dfs.center_freq1, 5290);
        assert_eq!(plan_dfs.mode, CsaMode::DfsCacAfterCsa);
        assert_eq!(plan_dfs.mode.as_str(), "DFS_CAC_AFTER_CSA");
        assert!(plan_dfs.dfs_required);
        assert!(!plan_dfs.background_radar);

        // Without MLO 2.4G survivability, DFS-only fallback is refused.
        let mut req_dfs_no_mlo = req_dfs_mlo.clone();
        req_dfs_no_mlo.mlo_2g_link_alive = false;
        assert!(plan_zero_cac_csa_target(&req_dfs_no_mlo).is_err());

        // Strict red-line rejections: background_radar=true, non-CN country, UNII-2C ch 100.
        let mut req_bg = req_80.clone();
        req_bg.background_radar = true;
        assert!(plan_zero_cac_csa_target(&req_bg).is_err());

        let mut req_us = req_80.clone();
        req_us.country = "US".into();
        assert!(plan_zero_cac_csa_target(&req_us).is_err());

        let mut req_unii2c = req_80.clone();
        req_unii2c.candidates.push(ChannelInterference {
            channel: 100,
            busy_pct: 1,
            noise_dbm: -96,
            bss_count: 0,
            radar_blocked: false,
        });
        assert!(plan_zero_cac_csa_target(&req_unii2c).is_err());

        // In-process ubus_wire dispatch for hostapd.* switch_chan + guard rejection of background_radar=true
        let mut bad_plan = plan_80.clone();
        bad_plan.bandwidth = 160;
        bad_plan.background_radar = true;
        assert!(dispatch_hostapd_switch_chan_with(
            Path::new("/nonexistent/ubus.sock"),
            "phy0.1-ap0",
            &bad_plan,
            |_, _| Ok(()),
        )
        .is_err());

        let sock = std::env::temp_dir().join(format!(
            "ferro-csa-ubus-{}.sock",
            std::process::id()
        ));
        let _ = fs::remove_file(&sock);
        let listener = std::os::unix::net::UnixListener::bind(&sock).unwrap();
        let srv = std::thread::spawn(move || {
            use ferro_wifi_ctl::ubus_wire::*;
            let (mut conn, _) = listener.accept().unwrap();
            UbusFrame::new(UBUS_MSG_HELLO, 0, 0x0010_0003, Vec::new())
                .write_to(&mut conn)
                .unwrap();
            while let Ok(frame) = UbusFrame::read_from(&mut conn) {
                match frame.hdr.msg_type {
                    UBUS_MSG_LOOKUP => {
                        let mut d = BlobBuf::new();
                        d.put_str(UBUS_ATTR_OBJPATH, "hostapd.phy0.1-ap0");
                        d.put_u32(UBUS_ATTR_OBJID, 0x5151);
                        d.put_u32(UBUS_ATTR_OBJTYPE, 0x5152);
                        UbusFrame::new(UBUS_MSG_DATA, frame.hdr.seq, 0, d.into_bytes())
                            .write_to(&mut conn)
                            .unwrap();
                        let mut s = BlobBuf::new();
                        s.put_u32(UBUS_ATTR_STATUS, UBUS_STATUS_OK);
                        UbusFrame::new(UBUS_MSG_STATUS, frame.hdr.seq, 0, s.into_bytes())
                            .write_to(&mut conn)
                            .unwrap();
                    }
                    UBUS_MSG_INVOKE => {
                        let method = frame
                            .find_attr(UBUS_ATTR_METHOD)
                            .and_then(|a| a.as_str())
                            .unwrap_or("");
                        assert_eq!(method, "switch_chan");
                        let mut s = BlobBuf::new();
                        s.put_u32(UBUS_ATTR_STATUS, UBUS_STATUS_OK);
                        UbusFrame::new(UBUS_MSG_STATUS, frame.hdr.seq, 0, s.into_bytes())
                            .write_to(&mut conn)
                            .unwrap();
                        break;
                    }
                    _ => break,
                }
            }
        });
        let mut fallback_hits = 0usize;
        dispatch_hostapd_switch_chan_with(&sock, "phy0.1-ap0", &plan_80, |_, _| {
            fallback_hits += 1;
            Ok(())
        })
        .expect("in-process ubus_wire switch_chan");
        assert_eq!(fallback_hits, 0);
        srv.join().unwrap();
        let _ = fs::remove_file(&sock);
    }

    #[test]
    fn usteer_present_stays_true_for_sbin_symlink_and_zte_core_applet() {
        // 1. Neither config nor binaries -> false
        let sr_empty = make_sysroot("usteer_present_empty", SAMPLE_WIRELESS_MLO, None);
        assert!(!read_load_balance_state(Some(&sr_empty)).usteer_present);

        // 2. `/sbin/usteerd` symlink present (even without /etc/config/usteer) -> true
        fs::create_dir_all(sr_empty.join("sbin")).unwrap();
        std::os::unix::fs::symlink("/usr/sbin/zte-core", sr_empty.join("sbin/usteerd")).unwrap();
        assert!(read_load_balance_state(Some(&sr_empty)).usteer_present);
        let _ = fs::remove_dir_all(&sr_empty);

        // 3. `/usr/sbin/zte-core` multicall binary present (without /sbin/usteerd or config) -> true
        let sr_core = make_sysroot("usteer_present_core", SAMPLE_WIRELESS_MLO, None);
        fs::create_dir_all(sr_core.join("usr/sbin")).unwrap();
        fs::write(sr_core.join("usr/sbin/zte-core"), b"elf").unwrap();
        assert!(read_load_balance_state(Some(&sr_core)).usteer_present);
        let _ = fs::remove_dir_all(&sr_core);
    }

    #[test]
    fn hostapd_switch_chan_targets_5ghz_mld_link_for_zte_mld0() {
        let plan = plan_zero_cac_csa_target(&ZeroCacCsaRequest {
            country: "CN".into(),
            current_channel: 48,
            current_bandwidth: 80,
            requested_bandwidth: 80,
            mlo_2g_link_alive: true,
            background_radar: false,
            candidates: vec![
                ChannelInterference { channel: 48, busy_pct: 55, noise_dbm: -88, bss_count: 4, radar_blocked: false },
                ChannelInterference { channel: 149, busy_pct: 8, noise_dbm: -95, bss_count: 1, radar_blocked: false },
            ],
        })
        .unwrap();

        // 1. Over ubus_wire, lookup hostapd.zte-mld0.link* selects 5 GHz link1 (freq >= 5000)
        let sock = std::env::temp_dir().join(format!("ferro-csa-mld-{}.sock", std::process::id()));
        let _ = fs::remove_file(&sock);
        let listener = std::os::unix::net::UnixListener::bind(&sock).unwrap();
        let srv = std::thread::spawn(move || {
            use ferro_wifi_ctl::ubus_wire::*;
            let (mut conn, _) = listener.accept().unwrap();
            UbusFrame::new(UBUS_MSG_HELLO, 0, 0x0010_0004, Vec::new())
                .write_to(&mut conn)
                .unwrap();
            let mut invoked_on_link1 = false;
            while let Ok(frame) = UbusFrame::read_from(&mut conn) {
                match frame.hdr.msg_type {
                    UBUS_MSG_LOOKUP => {
                        let path_pat = frame.find_attr(UBUS_ATTR_OBJPATH).and_then(|a| a.as_str()).unwrap_or("");
                        if path_pat.contains(".link") {
                            for (p, id) in [
                                ("hostapd.zte-mld0.link0", 0x6001u32),
                                ("hostapd.zte-mld0.link1", 0x6002u32),
                            ] {
                                let mut d = BlobBuf::new();
                                d.put_str(UBUS_ATTR_OBJPATH, p);
                                d.put_u32(UBUS_ATTR_OBJID, id);
                                d.put_u32(UBUS_ATTR_OBJTYPE, id);
                                UbusFrame::new(UBUS_MSG_DATA, frame.hdr.seq, 0, d.into_bytes())
                                    .write_to(&mut conn)
                                    .unwrap();
                            }
                        } else if path_pat == "hostapd.zte-mld0.link0" {
                            let mut d = BlobBuf::new();
                            d.put_str(UBUS_ATTR_OBJPATH, "hostapd.zte-mld0.link0");
                            d.put_u32(UBUS_ATTR_OBJID, 0x6001);
                            d.put_u32(UBUS_ATTR_OBJTYPE, 0x6001);
                            UbusFrame::new(UBUS_MSG_DATA, frame.hdr.seq, 0, d.into_bytes()).write_to(&mut conn).unwrap();
                        } else if path_pat == "hostapd.zte-mld0.link1" {
                            let mut d = BlobBuf::new();
                            d.put_str(UBUS_ATTR_OBJPATH, "hostapd.zte-mld0.link1");
                            d.put_u32(UBUS_ATTR_OBJID, 0x6002);
                            d.put_u32(UBUS_ATTR_OBJTYPE, 0x6002);
                            UbusFrame::new(UBUS_MSG_DATA, frame.hdr.seq, 0, d.into_bytes()).write_to(&mut conn).unwrap();
                        }
                        let mut s = BlobBuf::new();
                        s.put_u32(UBUS_ATTR_STATUS, UBUS_STATUS_OK);
                        UbusFrame::new(UBUS_MSG_STATUS, frame.hdr.seq, 0, s.into_bytes()).write_to(&mut conn).unwrap();
                    }
                    UBUS_MSG_INVOKE => {
                        let method = frame.find_attr(UBUS_ATTR_METHOD).and_then(|a| a.as_str()).unwrap_or("");
                        let objid = frame.find_attr(UBUS_ATTR_OBJID).and_then(|a| a.as_u32()).unwrap_or(0);
                        if method == "get_status" {
                            let mut d = BlobBuf::new();
                            d.put_blobmsg_i32("freq", if objid == 0x6001 { 2437 } else { 5180 });
                            UbusFrame::new(UBUS_MSG_DATA, frame.hdr.seq, 0, d.into_bytes()).write_to(&mut conn).unwrap();
                            let mut s = BlobBuf::new();
                            s.put_u32(UBUS_ATTR_STATUS, UBUS_STATUS_OK);
                            UbusFrame::new(UBUS_MSG_STATUS, frame.hdr.seq, 0, s.into_bytes()).write_to(&mut conn).unwrap();
                        } else if method == "switch_chan" {
                            assert_eq!(objid, 0x6002, "switch_chan must target 5 GHz MLD link1");
                            invoked_on_link1 = true;
                            let mut s = BlobBuf::new();
                            s.put_u32(UBUS_ATTR_STATUS, UBUS_STATUS_OK);
                            UbusFrame::new(UBUS_MSG_STATUS, frame.hdr.seq, 0, s.into_bytes()).write_to(&mut conn).unwrap();
                            break;
                        }
                    }
                    _ => break,
                }
            }
            assert!(invoked_on_link1);
        });
        dispatch_hostapd_switch_chan_with(&sock, "zte-mld0", &plan, |obj, _| {
            panic!("unexpected cli fallback for {obj}")
        })
        .unwrap();
        srv.join().unwrap();
        let _ = fs::remove_file(&sock);

        // 2. Fallback path when UDS is absent still targets hostapd.zte-mld0.link1
        let mut seen_obj = String::new();
        dispatch_hostapd_switch_chan_with(
            Path::new("/nonexistent/mld-ubus.sock"),
            "zte-mld0",
            &plan,
            |obj, _| {
                seen_obj = obj.to_string();
                Ok(())
            },
        )
        .unwrap();
        assert_eq!(seen_obj, "hostapd.zte-mld0.link1");
    }
}
