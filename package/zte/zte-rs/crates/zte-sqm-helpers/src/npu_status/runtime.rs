// SPDX-License-Identifier: GPL-2.0-only
//! Linux sysfs/procfs/debugfs/UCI/nft/iw I/O adapters and mutating commands for `zte-npu-status`.

use std::fs;
use std::path::PathBuf;
use std::sync::{Mutex, OnceLock};
use zte_sys::json::JsonWriter;
use zte_sys::libc_ffi::monotonic_ms;

use crate::common::{
    collapse_whitespace, command_exists, is_writable_regular_file, list_dir_prefixed,
    read_first_line, read_text, read_trimmed, resolve_path, run_cmd_status_code, run_cmd_stdout,
    run_cmd_timeout,
};
use crate::npu_status::parsers::{
    awk_i64, format_mdeg, has_ws_adjacent, nft_flowtables_has_ft, parse_bridge_snapshot,
    parse_conntrack, parse_eth_telemetry, parse_flow_debug, parse_fw_bool, parse_fw_fullcone,
    parse_hostapd_status, parse_iw_inventory, parse_iw_stations, parse_kv, parse_loadavg,
    parse_mcast_debug, parse_meminfo_swaps, parse_uptime, parse_wifi_telemetry,
    update_sysctl_tcp_cc_conf, BridgeStatus, ConntrackStats, EthTelemetry, FlowDebugStats,
    McastOffloadStats, MemStats, RadioRow, WifiTelemetry,
};
use crate::uci_compat::{
    require_clean_uci_config, uci_cli_commit, uci_cli_delete_quiet, uci_cli_get_quiet,
    uci_cli_set, UciReadHandle,
};

pub const ETH_SYS: &str = "/sys/devices/platform/soc/19000000.ethernet";
pub const FLOW_DBG: &str = "/sys/kernel/debug/zx279133-flows-19000000.ethernet";
pub const L2BR_DBG: &str = "/sys/kernel/debug/zx279133-l2br";
pub const MCAST_DBG: &str = "/sys/kernel/debug/zx279133-mcast";
pub const MCAST_PARAM: &str = "/sys/module/npu/parameters/mcast_offload";
pub const CPU_POL: &str = "/sys/devices/system/cpu/cpufreq/policy0";
pub const TCP_CFG: &str = "/etc/sysctl.d/95-g100s-opt.conf";
pub const FW_INIT: &str = "/etc/init.d/firewall";

const WIFI_DBG: &str = "/sys/kernel/debug/zx279133_wifi";
const WOE_DBG: &str = "/sys/kernel/debug/zx279133_woe";
const QIDX_PARAM: &str = "/sys/module/mt7996e/parameters/zte_qidx";

#[derive(Clone, Debug)]
pub struct CpuConfigKeys {
    pub section: &'static str,
    pub gov_opt: &'static str,
    pub min_opt: &'static str,
    pub max_opt: &'static str,
    pub gov_key: &'static str,
    pub min_key: &'static str,
    pub max_key: &'static str,
    pub speed_key: &'static str,
}

pub fn detect_cpu_config(uci: &UciReadHandle) -> Option<CpuConfigKeys> {
    if uci.has_section("cpufreq", "global") {
        Some(CpuConfigKeys {
            section: "global",
            gov_opt: "governor0",
            min_opt: "minfreq0",
            max_opt: "maxfreq0",
            gov_key: "cpufreq.global.governor0",
            min_key: "cpufreq.global.minfreq0",
            max_key: "cpufreq.global.maxfreq0",
            speed_key: "cpufreq.global.speed0",
        })
    } else if uci.has_section("cpufreq", "@cpufreq[0]") {
        Some(CpuConfigKeys {
            section: "@cpufreq[0]",
            gov_opt: "governor",
            min_opt: "minfreq",
            max_opt: "maxfreq",
            gov_key: "cpufreq.@cpufreq[0].governor",
            min_key: "cpufreq.@cpufreq[0].minfreq",
            max_key: "cpufreq.@cpufreq[0].maxfreq",
            speed_key: "cpufreq.@cpufreq[0].speed",
        })
    } else {
        None
    }
}

pub fn detect_cpu_config_cli() -> Option<CpuConfigKeys> {
    if uci_cli_get_quiet("cpufreq.global").is_some() {
        Some(CpuConfigKeys {
            section: "global",
            gov_opt: "governor0",
            min_opt: "minfreq0",
            max_opt: "maxfreq0",
            gov_key: "cpufreq.global.governor0",
            min_key: "cpufreq.global.minfreq0",
            max_key: "cpufreq.global.maxfreq0",
            speed_key: "cpufreq.global.speed0",
        })
    } else if uci_cli_get_quiet("cpufreq.@cpufreq[0]").is_some() {
        Some(CpuConfigKeys {
            section: "@cpufreq[0]",
            gov_opt: "governor",
            min_opt: "minfreq",
            max_opt: "maxfreq",
            gov_key: "cpufreq.@cpufreq[0].governor",
            min_key: "cpufreq.@cpufreq[0].minfreq",
            max_key: "cpufreq.@cpufreq[0].maxfreq",
            speed_key: "cpufreq.@cpufreq[0].speed",
        })
    } else {
        None
    }
}

/// Read sysctl value directly from `/proc/sys/...` when present (zero-fork on router),
/// falling back to `sysctl -n` when running against mock `sysctl` fixtures.
pub fn read_sysctl(key: &str) -> String {
    let proc_path = format!("/proc/sys/{}", key.replace('.', "/"));
    if let Some(val) = read_trimmed(&proc_path) {
        return val;
    }
    run_cmd_stdout("sysctl", &["-n", key])
        .map(|s| s.trim().to_string())
        .unwrap_or_default()
}

pub fn write_sysctl(key: &str, val: &str) -> bool {
    let proc_path = resolve_path(&format!("/proc/sys/{}", key.replace('.', "/")));
    if proc_path.exists() {
        return fs::write(&proc_path, format!("{val}\n")).is_ok();
    }
    run_cmd_status_code("sysctl", &["-w", &format!("{key}={val}")]) == 0
}

pub fn read_hwmon_temps() -> (Option<String>, Option<String>, Option<String>) {
    let mut t_cpu: Option<String> = None;
    let mut t_w24: Option<String> = None;
    let mut t_w5: Option<String> = None;

    for dir in list_dir_prefixed("/sys/class/hwmon", "hwmon") {
        let name_path = dir.join("name");
        let temp_path = dir.join("temp1_input");
        let Some(name) = read_first_line(&name_path) else {
            continue;
        };
        match name.as_str() {
            "zx279133_pvt"
            | "zx279132_pvt"
            | "mt7996_phy0.0"
            | "mt7996_phy0.1"
            | "mt7915_phy0"
            | "mt7915_phy1"
            | "ath12k_hwmon" => {
                let Some(raw) = read_first_line(&temp_path) else {
                    continue;
                };
                match name.as_str() {
                    "zx279133_pvt" | "zx279132_pvt" if t_cpu.is_none() => t_cpu = format_mdeg(&raw),
                    "mt7996_phy0.0" | "mt7915_phy0" if t_w24.is_none() => t_w24 = format_mdeg(&raw),
                    "mt7996_phy0.1" | "mt7915_phy1" if t_w5.is_none() => t_w5 = format_mdeg(&raw),
                    "ath12k_hwmon" => {
                        if t_w24.is_none() {
                            t_w24 = format_mdeg(&raw);
                        } else if t_w5.is_none() {
                            t_w5 = format_mdeg(&raw);
                        }
                    }
                    _ => {}
                }
            }
            _ => {}
        }
    }

    if t_cpu.is_none() {
        let tz = resolve_path("/sys/class/thermal/thermal_zone0/temp");
        if let Some(raw) = read_first_line(&tz) {
            if !raw.is_empty() {
                t_cpu = format_mdeg(&raw);
            }
        }
    }

    (t_cpu, t_w24, t_w5)
}

pub fn read_bridge_status() -> BridgeStatus {
    let mut spi = false;
    let mut snapshot = String::new();
    let mut chip_id = String::new();

    for dev in list_dir_prefixed("/sys/bus/spi/devices", "spi") {
        let links = dev.join("ethernet_links");
        let compat = dev.join("of_node/compatible");
        let Ok(compat_bytes) = fs::read(&compat) else {
            continue;
        };
        let is_zx279201 = compat_bytes
            .split(|&b| b == 0)
            .any(|part| part == b"zte,zx279201");
        if !is_zx279201 {
            continue;
        }
        if let Ok(text) = fs::read_to_string(&links) {
            if !text.is_empty() {
                snapshot = text;
                spi = true;
                break;
            }
        }
    }

    if snapshot.is_empty() {
        let legacy = format!("{ETH_SYS}/zx279201_status");
        if let Some(text) = read_text(&legacy) {
            if let Some(cid) = parse_kv(&text, "chip_id") {
                chip_id = cid.to_string();
            }
            snapshot = text;
        }
    }

    parse_bridge_snapshot(&snapshot, chip_id, spi)
}

fn find_unique_woe_tx() -> Option<PathBuf> {
    let mut matches = Vec::new();
    for phy in list_dir_prefixed("/sys/kernel/debug/ieee80211", "phy") {
        let tx = phy.join("mt76/woe_tx");
        if tx.exists() {
            matches.push(tx);
        }
    }
    if matches.len() == 1 {
        let path = matches.pop().unwrap();
        if fs::File::open(&path).is_ok() {
            return Some(path);
        }
    }
    None
}

const NFT_PROBE_CACHE_TTL_MS: u64 = 30_000;
const RADIO_ROWS_CACHE_TTL_MS: u64 = 15_000;

struct CachedNftProbe {
    fetched_ms: u64,
    valid: bool,
    fullcone_active: Option<bool>,
    flowtable_hw: Option<bool>,
}

struct CachedRadioRows {
    fetched_ms: u64,
    valid: bool,
    rows: [Option<RadioRow>; 2],
}

static NFT_PROBE_CACHE: OnceLock<Mutex<CachedNftProbe>> = OnceLock::new();
static RADIO_ROWS_CACHE: OnceLock<Mutex<CachedRadioRows>> = OnceLock::new();

fn invalidate_nft_probe_cache() {
    if let Some(mtx) = NFT_PROBE_CACHE.get() {
        let mut g = mtx.lock().unwrap_or_else(|e| e.into_inner());
        g.valid = false;
        g.fetched_ms = 0;
    }
}

fn probe_nft_runtime_uncached() -> (Option<bool>, Option<bool>) {
    if !command_exists("nft") {
        return (None, None);
    }
    let fc = run_cmd_stdout("nft", &["list", "chain", "inet", "fw4", "srcnat_wan"])
        .map(|out| has_ws_adjacent(&out, "masquerade", "fullcone"));
    let ft = if let Some(out) = run_cmd_stdout("nft", &["list", "flowtable", "inet", "fw4", "ft"]) {
        Some(has_ws_adjacent(&out, "flags", "offload"))
    } else if let Some(out) = run_cmd_stdout("nft", &["list", "flowtables", "inet"]) {
        if !nft_flowtables_has_ft(&out) {
            Some(false)
        } else {
            None
        }
    } else {
        None
    };
    (fc, ft)
}

fn probe_nft_runtime_cached() -> (Option<bool>, Option<bool>) {
    if std::env::var_os("ZTE_SYSROOT").is_some() {
        return probe_nft_runtime_uncached();
    }
    let mtx = NFT_PROBE_CACHE.get_or_init(|| {
        Mutex::new(CachedNftProbe {
            fetched_ms: 0,
            valid: false,
            fullcone_active: None,
            flowtable_hw: None,
        })
    });
    let mut g = mtx.lock().unwrap_or_else(|e| e.into_inner());
    let now = monotonic_ms();
    if g.valid && now.saturating_sub(g.fetched_ms) < NFT_PROBE_CACHE_TTL_MS {
        return (g.fullcone_active, g.flowtable_hw);
    }
    let (fc, ft) = probe_nft_runtime_uncached();
    g.fullcone_active = fc;
    g.flowtable_hw = ft;
    g.fetched_ms = monotonic_ms();
    g.valid = true;
    (fc, ft)
}

fn collect_radio_rows_uncached() -> [Option<RadioRow>; 2] {
    if !command_exists("iw") {
        return [None, None];
    }
    let Some(inv_out) = run_cmd_timeout("iw", &["dev"], 1000) else {
        return [None, None];
    };
    let inv = parse_iw_inventory(&inv_out);
    let mut out: [Option<RadioRow>; 2] = [None, None];

    for (b, item) in inv.into_iter().enumerate() {
        let Some(rec) = item else { continue };
        let state = if rec.link_id == "-" {
            run_cmd_timeout("hostapd_cli", &["-i", &rec.dev, "status"], 1000)
                .and_then(|s| parse_hostapd_status(&s, &rec.dev, "-", rec.channel, rec.freq))
        } else {
            run_cmd_timeout(
                "hostapd_cli",
                &["-i", &rec.dev, "-l", &rec.link_id, "status"],
                1000,
            )
            .and_then(|s| parse_hostapd_status(&s, &rec.dev, &rec.link_id, rec.channel, rec.freq))
        };

        let mld = rec.link_id != "-";
        let rates = if !mld && state.as_deref() == Some("ENABLED") {
            run_cmd_timeout("iw", &["dev", &rec.dev, "station", "dump"], 1000)
                .and_then(|s| parse_iw_stations(&s, &rec.dev))
        } else {
            None
        };

        out[b] = Some(RadioRow {
            band: b,
            channel: rec.channel,
            width_mhz: rec.width_mhz,
            ap_state: state,
            mld,
            rates,
        });
    }
    out
}

fn collect_radio_rows() -> [Option<RadioRow>; 2] {
    if std::env::var_os("ZTE_SYSROOT").is_some() {
        return collect_radio_rows_uncached();
    }
    let mtx = RADIO_ROWS_CACHE.get_or_init(|| {
        Mutex::new(CachedRadioRows {
            fetched_ms: 0,
            valid: false,
            rows: [None, None],
        })
    });
    let mut g = mtx.lock().unwrap_or_else(|e| e.into_inner());
    let now = monotonic_ms();
    if g.valid && now.saturating_sub(g.fetched_ms) < RADIO_ROWS_CACHE_TTL_MS {
        return g.rows.clone();
    }
    let fresh = collect_radio_rows_uncached();
    g.rows = fresh.clone();
    g.fetched_ms = monotonic_ms();
    g.valid = true;
    fresh
}

pub fn collect_wifi_telemetry() -> WifiTelemetry {
    let tx_path = find_unique_woe_tx();
    let snap1 = tx_path
        .as_ref()
        .and_then(|p| fs::read_to_string(p).ok());
    let radio_rows = collect_radio_rows();
    let wifi_line = read_first_line(&resolve_path(WIFI_DBG));
    let woe_text = read_text(WOE_DBG);
    let qidx_text = read_text(QIDX_PARAM);
    let snap2 = tx_path
        .as_ref()
        .and_then(|p| fs::read_to_string(p).ok());

    parse_wifi_telemetry(
        wifi_line.as_deref(),
        woe_text.as_deref(),
        qidx_text.as_deref(),
        radio_rows,
        snap1.as_deref(),
        snap2.as_deref(),
    )
}

#[derive(Clone, Debug)]
pub struct PortInfo {
    pub name: &'static str,
    pub role: &'static str,
    pub cap: &'static str,
    pub up: Option<bool>,
    pub speed: i64,
    pub duplex: String,
    pub operstate: String,
    pub rx_bytes: u64,
    pub tx_bytes: u64,
}

pub fn collect_ports(bridge: &BridgeStatus) -> Vec<PortInfo> {
    const DEFS: [(&str, &str, &str); 6] = [
        ("pon", "XG-PON 万兆光口", "10G/2.5G"),
        ("lan1", "2.5G 高速电口", "2.5G"),
        ("lan2", "千兆网口 LAN2", "1G"),
        ("lan3", "千兆网口 LAN3", "1G"),
        ("lan4", "千兆网口 LAN4", "1G"),
        ("lan5", "千兆网口 LAN5", "1G"),
    ];

    let mut ports = Vec::with_capacity(6);
    for (dev, role, cap) in DEFS {
        let net_dir = resolve_path(&format!("/sys/class/net/{dev}"));
        if !net_dir.is_dir() {
            continue;
        }
        let car = read_first_line(&net_dir.join("carrier"))
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| "0".to_string());
        let mut speed = read_first_line(&net_dir.join("speed"))
            .and_then(|s| s.trim().parse::<i64>().ok())
            .unwrap_or(-1);
        let mut duplex = read_first_line(&net_dir.join("duplex"))
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| "unknown".to_string());
        let operstate = read_first_line(&net_dir.join("operstate"))
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| "down".to_string());
        let rx_bytes = read_first_line(&net_dir.join("statistics/rx_bytes"))
            .and_then(|s| s.trim().parse::<u64>().ok())
            .unwrap_or(0);
        let tx_bytes = read_first_line(&net_dir.join("statistics/tx_bytes"))
            .and_then(|s| s.trim().parse::<u64>().ok())
            .unwrap_or(0);

        let up = if dev == "lan1" && bridge.spi_override {
            speed = bridge.speed_mbps.map(|v| v as i64).unwrap_or(-1);
            duplex = bridge
                .duplex
                .clone()
                .unwrap_or_else(|| "unknown".to_string());
            bridge.phy_link
        } else {
            Some(car.trim() == "1")
        };

        ports.push(PortInfo {
            name: dev,
            role,
            cap,
            up,
            speed,
            duplex,
            operstate,
            rx_bytes,
            tx_bytes,
        });
    }
    ports
}

#[derive(Clone, Debug)]
pub struct StatusSnapshot {
    pub wifi: WifiTelemetry,
    pub fw_valid: bool,
    pub fw_sw: bool,
    pub fw_hw: bool,
    pub fw_fc: u64,
    pub fullcone_active: Option<bool>,
    pub eth: EthTelemetry,
    pub flows: FlowDebugStats,
    pub mcast: McastOffloadStats,
    pub flowtable_hw: Option<bool>,
    pub conntrack: Option<ConntrackStats>,
    pub wan_ports: String,
    pub l2br_armed: bool,
    pub tcp_cc: String,
    pub tcp_avail: String,
    pub bridge: BridgeStatus,
    pub cpu_configurable: bool,
    pub cpu_saved_gov: String,
    pub cpu_saved_min: String,
    pub cpu_saved_max: String,
    pub cpu_cur_khz: i64,
    pub cpu_min_khz: i64,
    pub cpu_max_khz: i64,
    pub cpu_gov: String,
    pub cpu_avail_govs: String,
    pub cpu_avail_freqs: String,
    pub temp_cpu_c: Option<String>,
    pub temp_wifi24_c: Option<String>,
    pub temp_wifi5_c: Option<String>,
    pub mem: MemStats,
    pub load1: String,
    pub uptime_sec: u64,
    pub ports: Vec<PortInfo>,
}

pub fn collect_status() -> StatusSnapshot {
    // 1. Firewall UCI
    let fw_uci = UciReadHandle::open("firewall");
    let mut fw_valid = fw_uci.has_section("firewall", "@defaults[0]");
    let fw_sw_raw = fw_uci
        .get("firewall", "@defaults[0]", "flow_offloading")
        .unwrap_or_else(|| "0".to_string());
    let fw_hw_raw = fw_uci
        .get("firewall", "@defaults[0]", "flow_offloading_hw")
        .unwrap_or_else(|| "0".to_string());
    let fw_fc_raw = fw_uci
        .get("firewall", "@defaults[0]", "fullcone")
        .unwrap_or_else(|| "0".to_string());
    let fw_sw = match parse_fw_bool(&fw_sw_raw) {
        Some(b) => b,
        None => {
            fw_valid = false;
            false
        }
    };
    let fw_hw = match parse_fw_bool(&fw_hw_raw) {
        Some(b) => b,
        None => {
            fw_valid = false;
            false
        }
    };
    let fw_fc = match parse_fw_fullcone(&fw_fc_raw) {
        Some(v) => v,
        None => {
            fw_valid = false;
            0
        }
    };

    // 2. nft runtime probes (cached 30s in-process; invalidated on offload/fullcone writes)
    let (fullcone_active, flowtable_hw) = probe_nft_runtime_cached();

    // 3. Direct sysfs/debugfs/procfs reads (zero forks)
    let eth = parse_eth_telemetry(
        read_text(&format!("{ETH_SYS}/offload_info")).as_deref(),
        read_text(&format!("{ETH_SYS}/npu_qos")).as_deref(),
        read_text(&format!("{ETH_SYS}/npu_esp_rss")).as_deref(),
    );
    let wan_ports = read_text(&format!("{ETH_SYS}/wan_ports"))
        .map(|s| collapse_whitespace(&s))
        .unwrap_or_default();
    let mut flows = read_text(FLOW_DBG)
        .map(|s| parse_flow_debug(&s))
        .unwrap_or_default();
    if let Some(sum) = read_text(&format!("{ETH_SYS}/offload_summary")) {
        if let Some(u) = parse_kv(&sum, "zcam_used").and_then(|v| v.parse::<i64>().ok()) {
            if flows.zcam_used == 0 {
                flows.zcam_used = u;
            }
        }
        if let Some(c) = parse_kv(&sum, "zcam_capacity").and_then(|v| v.parse::<u64>().ok()) {
            flows.zcam_capacity = Some(c);
        }
    }
    let mcast = parse_mcast_debug(read_text(MCAST_DBG).as_deref(), read_trimmed(MCAST_PARAM).as_deref());
    let l2br_armed = read_text(L2BR_DBG)
        .and_then(|s| parse_kv(&s, "ppu_armed").map(|v| v == "1"))
        .unwrap_or(false);
    let conntrack = read_text("/proc/net/nf_conntrack").map(|s| parse_conntrack(&s));
    // Under ZFP V4.0, zx279133-flows-* may return EAGAIN at high flow counts while conntrack
    // [HW_OFFLOAD] remains accurate; NEVER fabricate hw_flows from zcam_used when hw_flows == 0.
    if flows.hw_flows == 0 {
        let ct_hw = conntrack.as_ref().map(|c| c.hw as i64).unwrap_or(0);
        if ct_hw > 0 {
            flows.hw_flows = ct_hw;
        }
    }

    // 4. TCP CC & cpufreq UCI/sysfs
    let tcp_avail = if is_writable_regular_file(&resolve_path(TCP_CFG)) {
        read_sysctl("net.ipv4.tcp_available_congestion_control")
    } else {
        String::new()
    };
    let cpu_uci = UciReadHandle::open("cpufreq");
    let (cpu_configurable, cpu_saved_gov, cpu_saved_min, cpu_saved_max) =
        if let Some(cfg) = detect_cpu_config(&cpu_uci) {
            (
                true,
                cpu_uci
                    .get("cpufreq", cfg.section, cfg.gov_opt)
                    .unwrap_or_default(),
                cpu_uci
                    .get("cpufreq", cfg.section, cfg.min_opt)
                    .unwrap_or_default(),
                cpu_uci
                    .get("cpufreq", cfg.section, cfg.max_opt)
                    .unwrap_or_default(),
            )
        } else {
            (false, String::new(), String::new(), String::new())
        };
    let tcp_cc = read_sysctl("net.ipv4.tcp_congestion_control");

    let cpu_cur_khz = read_trimmed(&format!("{CPU_POL}/scaling_cur_freq"))
        .map(|s| awk_i64(Some(&s)))
        .unwrap_or(0);
    let cpu_min_khz = read_trimmed(&format!("{CPU_POL}/scaling_min_freq"))
        .map(|s| awk_i64(Some(&s)))
        .unwrap_or(0);
    let cpu_max_khz = read_trimmed(&format!("{CPU_POL}/scaling_max_freq"))
        .map(|s| awk_i64(Some(&s)))
        .unwrap_or(0);
    let cpu_gov = read_first_line(&resolve_path(&format!("{CPU_POL}/scaling_governor")))
        .unwrap_or_default();
    let cpu_avail_govs =
        read_first_line(&resolve_path(&format!("{CPU_POL}/scaling_available_governors")))
            .map(|s| collapse_whitespace(&s))
            .unwrap_or_default();
    let cpu_avail_freqs =
        read_first_line(&resolve_path(&format!("{CPU_POL}/scaling_available_frequencies")))
            .map(|s| collapse_whitespace(&s))
            .unwrap_or_default();

    // 5. Hwmon temps, memory, loadavg, uptime
    let (temp_cpu_c, temp_wifi24_c, temp_wifi5_c) = read_hwmon_temps();
    let mem = parse_meminfo_swaps(
        read_text("/proc/meminfo").as_deref(),
        read_text("/proc/swaps").as_deref(),
    );
    let load1 = read_first_line(&resolve_path("/proc/loadavg"))
        .map(|s| parse_loadavg(&s))
        .unwrap_or_else(|| "0.00".to_string());
    let uptime_sec = read_first_line(&resolve_path("/proc/uptime"))
        .map(|s| parse_uptime(&s))
        .unwrap_or(0);

    // 6. Wi-Fi & WOE (bracketed around radio queries)
    let wifi = collect_wifi_telemetry();

    // 7. ZX279201 companion bridge & net ports
    let bridge = read_bridge_status();
    let ports = collect_ports(&bridge);

    StatusSnapshot {
        wifi,
        fw_valid,
        fw_sw,
        fw_hw,
        fw_fc,
        fullcone_active,
        eth,
        flows,
        mcast,
        flowtable_hw,
        conntrack,
        wan_ports,
        l2br_armed,
        tcp_cc,
        tcp_avail,
        bridge,
        cpu_configurable,
        cpu_saved_gov,
        cpu_saved_min,
        cpu_saved_max,
        cpu_cur_khz,
        cpu_min_khz,
        cpu_max_khz,
        cpu_gov,
        cpu_avail_govs,
        cpu_avail_freqs,
        temp_cpu_c,
        temp_wifi24_c,
        temp_wifi5_c,
        mem,
        load1,
        uptime_sec,
        ports,
    }
}

pub fn cmd_set_offload(val: &str) -> i32 {
    if val != "0" && val != "1" {
        eprintln!(r#"{{"ok":false,"error":"invalid value"}}"#);
        return 1;
    }
    if let Err(msg) = require_clean_uci_config("firewall") {
        if !msg.is_empty() {
            eprintln!("{msg}");
        }
        return 1;
    }
    let rc = uci_cli_set(&format!("firewall.@defaults[0].flow_offloading={val}"));
    if rc != 0 {
        return rc;
    }
    let rc = uci_cli_set(&format!("firewall.@defaults[0].flow_offloading_hw={val}"));
    if rc != 0 {
        return rc;
    }
    let rc = uci_cli_commit("firewall");
    if rc != 0 {
        return rc;
    }
    let fw_bin = resolve_path(FW_INIT);
    let fw_rc = run_cmd_status_code(&fw_bin.to_string_lossy(), &["reload"]);
    invalidate_nft_probe_cache();
    if fw_rc != 0 {
        return fw_rc;
    }
    let b = val == "1";
    println!(r#"{{"ok":true,"flow_offloading":{b},"flow_offloading_hw":{b}}}"#);
    0
}

pub fn cmd_set_fullcone(raw: &str) -> i32 {
    let val: u64 = match raw {
        "0" => 0,
        "1" | "2" => 2,
        _ => {
            eprintln!(r#"{{"ok":false,"error":"invalid fullcone mode"}}"#);
            return 1;
        }
    };
    if let Err(msg) = require_clean_uci_config("firewall") {
        if !msg.is_empty() {
            eprintln!("{msg}");
        }
        return 1;
    }
    if val == 0 {
        if !uci_cli_delete_quiet("firewall.@defaults[0].fullcone") {
            let rc = uci_cli_set("firewall.@defaults[0].fullcone=0");
            if rc != 0 {
                return rc;
            }
        }
    } else {
        let rc = uci_cli_set(&format!("firewall.@defaults[0].fullcone={val}"));
        if rc != 0 {
            return rc;
        }
    }
    let rc = uci_cli_commit("firewall");
    if rc != 0 {
        return rc;
    }
    let fw_bin = resolve_path(FW_INIT);
    let fw_rc = run_cmd_status_code(&fw_bin.to_string_lossy(), &["reload"]);
    invalidate_nft_probe_cache();
    if fw_rc != 0 {
        return fw_rc;
    }
    let active = run_cmd_stdout("nft", &["list", "chain", "inet", "fw4", "srcnat_wan"])
        .map(|s| s.contains("masquerade fullcone"))
        .unwrap_or(false);
    println!(r#"{{"ok":true,"fullcone":{val},"fullcone_active":{active}}}"#);
    0
}

fn is_valid_token_ident(s: &str) -> bool {
    !s.is_empty()
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
}

pub fn cmd_set_tcp_cc(cc: &str) -> i32 {
    if !is_valid_token_ident(cc) {
        return 1;
    }
    let avail = read_sysctl("net.ipv4.tcp_available_congestion_control");
    if !avail.split_ascii_whitespace().any(|t| t == cc) {
        eprintln!(r#"{{"ok":false,"error":"unsupported tcp congestion control"}}"#);
        return 1;
    }
    let cfg_path = resolve_path(TCP_CFG);
    if !is_writable_regular_file(&cfg_path) {
        return 1;
    }
    let _ = write_sysctl("net.ipv4.tcp_congestion_control", cc);
    if read_sysctl("net.ipv4.tcp_congestion_control") != cc {
        return 1;
    }
    let Ok(existing) = fs::read_to_string(&cfg_path) else {
        return 1;
    };
    let updated = update_sysctl_tcp_cc_conf(&existing, cc);
    if fs::write(&cfg_path, &updated).is_err() {
        return 1;
    }
    let expected_line = format!("net.ipv4.tcp_congestion_control={cc}");
    let Ok(verify) = fs::read_to_string(&cfg_path) else {
        return 1;
    };
    if !verify.lines().any(|l| l == expected_line) {
        return 1;
    }
    let mut w = JsonWriter::with_capacity(64);
    w.begin_obj();
    w.kv_bool("ok", true);
    w.kv_str("tcp_cc", cc);
    w.end_obj();
    println!("{}", w.as_str());
    0
}

fn is_cpufreq_thermal_ceiling(got: u32) -> bool {
    list_dir_prefixed("/sys/class/thermal", "cooling_device")
        .iter()
        .any(|dir| {
            read_first_line(&dir.join("type")).as_deref() == Some("cpufreq-cpu0")
                && read_first_line(&dir.join("max_state")).as_deref() == Some("5")
                && matches!(
                    (read_first_line(&dir.join("cur_state")).as_deref(), got),
                    (Some("1"), 1_100_000)
                        | (Some("2"), 1_000_000)
                        | (Some("3"), 900_000)
                        | (Some("4"), 688_128)
                        | (Some("5"), 500_000)
                )
        })
}

fn read_trimmed_in(sys_root: Option<&std::path::Path>, abs_path: &str) -> Option<String> {
    match sys_root {
        Some(root) => read_first_line(&root.join(abs_path.trim_start_matches('/'))),
        None => read_trimmed(abs_path),
    }
}

fn write_and_verify_sysfs_in(sys_root: Option<&std::path::Path>, abs_path: &str, val: &str) -> bool {
    let p = match sys_root {
        Some(root) => root.join(abs_path.trim_start_matches('/')),
        None => resolve_path(abs_path),
    };
    if fs::write(&p, format!("{val}\n")).is_err() {
        return false;
    }
    let is_freq = abs_path.ends_with("_freq");
    // Bounded 10 x 5ms retry waiting for Linux kernel `system_wq` asynchronous
    // `policy->update` work (`store_scaling_min_freq`) to commit.
    for attempt in 0..=10 {
        if let Some(actual) = read_trimmed_in(sys_root, abs_path) {
            if actual == val {
                return true;
            }
            // A thermal QoS ceiling is reflected in both effective scaling limits.
            // Never retry against it or persist the temporary limit as user policy.
            if is_freq && sys_root.is_none() {
                if let (Ok(got), Ok(requested)) = (actual.parse::<u32>(), val.parse::<u32>()) {
                    if got < requested && is_cpufreq_thermal_ceiling(got) {
                        return true;
                    }
                }
            }
        }
        if attempt < 10 {
            std::thread::sleep(std::time::Duration::from_millis(5));
        }
    }
    false
}

trait CpufreqUciOps {
    fn get(&mut self, key: &str) -> Option<String>;
    fn set(&mut self, kv: &str) -> i32;
    fn delete(&mut self, key: &str) -> bool;
    fn commit(&mut self, pkg: &str) -> i32;
}

struct RealCpufreqUci;

impl CpufreqUciOps for RealCpufreqUci {
    fn get(&mut self, key: &str) -> Option<String> {
        uci_cli_get_quiet(key)
    }

    fn set(&mut self, kv: &str) -> i32 {
        uci_cli_set(kv)
    }

    fn delete(&mut self, key: &str) -> bool {
        uci_cli_delete_quiet(key)
    }

    fn commit(&mut self, pkg: &str) -> i32 {
        uci_cli_commit(pkg)
    }
}

pub fn cmd_set_cpufreq(gov: &str, max_arg: &str, min_arg: &str) -> i32 {
    let Some(cfg) = detect_cpu_config_cli() else {
        return 1;
    };
    if let Err(msg) = require_clean_uci_config("cpufreq") {
        if !msg.is_empty() {
            eprintln!("{msg}");
        }
        return 1;
    }
    let mut uci = RealCpufreqUci;
    cmd_set_cpufreq_with(gov, max_arg, min_arg, &cfg, None, &mut uci)
}

fn cmd_set_cpufreq_with(
    gov: &str,
    max_arg: &str,
    min_arg: &str,
    cfg: &CpuConfigKeys,
    sys_root: Option<&std::path::Path>,
    uci: &mut dyn CpufreqUciOps,
) -> i32 {
    let max_khz = if max_arg == "-" { "" } else { max_arg };
    let min_khz = if min_arg == "-" { "" } else { min_arg };

    if gov == "-" {
        if max_khz.is_empty() && min_khz.is_empty() {
            return 1;
        }
    } else {
        if !is_valid_token_ident(gov) {
            return 1;
        }
        let Some(avail_govs) =
            read_trimmed_in(sys_root, &format!("{CPU_POL}/scaling_available_governors"))
        else {
            return 1;
        };
        if !avail_govs.split_ascii_whitespace().any(|t| t == gov) {
            eprintln!("unsupported governor");
            return 1;
        }
    }

    let Some(avail_freqs) =
        read_trimmed_in(sys_root, &format!("{CPU_POL}/scaling_available_frequencies"))
    else {
        return 1;
    };
    let Some(cur_min) = read_trimmed_in(sys_root, &format!("{CPU_POL}/scaling_min_freq"))
        .and_then(|s| s.parse::<u64>().ok())
    else {
        return 1;
    };
    let Some(cur_max) = read_trimmed_in(sys_root, &format!("{CPU_POL}/scaling_max_freq"))
        .and_then(|s| s.parse::<u64>().ok())
    else {
        return 1;
    };

    let mut eff_min = cur_min;
    let mut eff_max = cur_max;
    let mut min_val: Option<u64> = None;
    let mut max_val: Option<u64> = None;

    if !min_khz.is_empty() {
        if !min_khz.bytes().all(|b| b.is_ascii_digit()) {
            return 1;
        }
        let Ok(v) = min_khz.parse::<u64>() else {
            return 1;
        };
        if v > 1_200_000 {
            return 1;
        }
        if !avail_freqs.split_ascii_whitespace().any(|t| t == min_khz) {
            eprintln!("unsupported frequency");
            return 1;
        }
        eff_min = v;
        min_val = Some(v);
    }
    if !max_khz.is_empty() {
        if !max_khz.bytes().all(|b| b.is_ascii_digit()) {
            return 1;
        }
        let Ok(v) = max_khz.parse::<u64>() else {
            return 1;
        };
        if v > 1_200_000 {
            return 1;
        }
        if !avail_freqs.split_ascii_whitespace().any(|t| t == max_khz) {
            eprintln!("unsupported frequency");
            return 1;
        }
        eff_max = v;
        max_val = Some(v);
    }
    if eff_min > eff_max {
        eprintln!("min frequency exceeds max");
        return 1;
    }

    let min_path = format!("{CPU_POL}/scaling_min_freq");
    let max_path = format!("{CPU_POL}/scaling_max_freq");
    let gov_path = format!("{CPU_POL}/scaling_governor");
    let setspeed_path = format!("{CPU_POL}/scaling_setspeed");
    let cur_speed = read_trimmed_in(sys_root, &setspeed_path)
        .and_then(|s| s.parse::<u64>().ok())
        .or_else(|| {
            (gov == "-")
                .then(|| uci.get(cfg.speed_key).and_then(|s| s.parse::<u64>().ok()))
                .flatten()
        });

    // Apply governor first so thermal capping (e.g. state 5: 500000 kHz < minfreq) never
    // blocks governor transitions, and `scaling_setspeed` exists when switching to `userspace`.
    if gov != "-" && !write_and_verify_sysfs_in(sys_root, &gov_path, gov) {
        return 1;
    }

    if let Some(mv) = max_val {
        if mv > cur_max {
            if !write_and_verify_sysfs_in(sys_root, &max_path, max_khz) {
                return 1;
            }
            if min_val.is_some() && !write_and_verify_sysfs_in(sys_root, &min_path, min_khz) {
                return 1;
            }
        } else {
            if min_val.is_some() && !write_and_verify_sysfs_in(sys_root, &min_path, min_khz) {
                return 1;
            }
            if !write_and_verify_sysfs_in(sys_root, &max_path, max_khz) {
                return 1;
            }
        }
    } else if min_val.is_some() && !write_and_verify_sysfs_in(sys_root, &min_path, min_khz) {
        return 1;
    }

    let eff_gov = if gov != "-" {
        gov.to_string()
    } else {
        read_trimmed_in(sys_root, &gov_path).unwrap_or_default()
    };
    let target_speed: Option<u64> = if gov == "userspace" {
        Some(eff_max)
    } else if eff_gov == "userspace" {
        if !max_khz.is_empty() {
            Some(eff_max)
        } else {
            // Min-only update in userspace mode: preserve current speed unless clamping to [min, max] is needed.
            cur_speed.and_then(|spd| {
                let clamped = spd.clamp(eff_min, eff_max);
                (clamped != spd).then_some(clamped)
            })
        }
    } else {
        None
    };

    if let Some(spd) = target_speed {
        let spd_str = spd.to_string();
        if !write_and_verify_sysfs_in(sys_root, &setspeed_path, &spd_str) {
            return 1;
        }
    }

    if gov != "-" {
        let rc = uci.set(&format!("{}={gov}", cfg.gov_key));
        if rc != 0 {
            return rc;
        }
        if gov != "userspace" {
            let _ = uci.delete(cfg.speed_key);
        }
    }
    if let Some(spd) = target_speed {
        let rc = uci.set(&format!("{}={spd}", cfg.speed_key));
        if rc != 0 {
            return rc;
        }
    }
    if !min_khz.is_empty() {
        let rc = uci.set(&format!("{}={min_khz}", cfg.min_key));
        if rc != 0 {
            return rc;
        }
    }
    if !max_khz.is_empty() {
        let rc = uci.set(&format!("{}={max_khz}", cfg.max_key));
        if rc != 0 {
            return rc;
        }
    }
    let rc = uci.commit("cpufreq");
    if rc != 0 {
        return rc;
    }
    if gov != "-" && uci.get(cfg.gov_key).as_deref() != Some(gov) {
        return 1;
    }
    if let Some(spd) = target_speed {
        let spd_str = spd.to_string();
        if uci.get(cfg.speed_key).as_deref() != Some(spd_str.as_str()) {
            return 1;
        }
    }
    if !min_khz.is_empty() && uci.get(cfg.min_key).as_deref() != Some(min_khz) {
        return 1;
    }
    if !max_khz.is_empty() && uci.get(cfg.max_key).as_deref() != Some(max_khz) {
        return 1;
    }

    let final_gov = read_trimmed_in(sys_root, &gov_path).unwrap_or_else(|| "unknown".to_string());
    let final_min = read_trimmed_in(sys_root, &min_path)
        .and_then(|s| s.parse::<u64>().ok())
        .unwrap_or(0);
    let final_max = read_trimmed_in(sys_root, &max_path)
        .and_then(|s| s.parse::<u64>().ok())
        .unwrap_or(0);

    let mut w = JsonWriter::with_capacity(96);
    w.begin_obj();
    w.kv_bool("ok", true);
    w.kv_str("governor", &final_gov);
    w.kv_u64("min_khz", final_min);
    w.kv_u64("max_khz", final_max);
    w.end_obj();
    println!("{}", w.as_str());
    0
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;
    use std::env;
    use std::sync::atomic::{AtomicU64, Ordering};

    static SEQ: AtomicU64 = AtomicU64::new(0);

    #[derive(Default)]
    struct MockUci {
        kv: BTreeMap<String, String>,
    }

    impl CpufreqUciOps for MockUci {
        fn get(&mut self, key: &str) -> Option<String> {
            self.kv.get(key).cloned()
        }

        fn set(&mut self, kv: &str) -> i32 {
            let Some((k, v)) = kv.split_once('=') else {
                return 1;
            };
            self.kv.insert(k.to_string(), v.to_string());
            0
        }

        fn delete(&mut self, key: &str) -> bool {
            self.kv.remove(key).is_some()
        }

        fn commit(&mut self, _pkg: &str) -> i32 {
            0
        }
    }

    struct CpuFixture {
        root: PathBuf,
        uci: MockUci,
        cfg: CpuConfigKeys,
    }

    impl CpuFixture {
        fn new(tag: &str) -> Self {
            let root = env::temp_dir().join(format!(
                "ferro-cpufreq-{tag}-{}-{}",
                std::process::id(),
                SEQ.fetch_add(1, Ordering::Relaxed)
            ));
            let _ = fs::remove_dir_all(&root);
            let pol = root.join(CPU_POL.trim_start_matches('/'));
            fs::create_dir_all(&pol).unwrap();

            fs::write(
                pol.join("scaling_available_governors"),
                "performance schedutil userspace\n",
            )
            .unwrap();
            fs::write(
                pol.join("scaling_available_frequencies"),
                "500000 688128 900000 1000000 1100000 1200000\n",
            )
            .unwrap();
            fs::write(pol.join("scaling_governor"), "userspace\n").unwrap();
            fs::write(pol.join("scaling_min_freq"), "500000\n").unwrap();
            fs::write(pol.join("scaling_max_freq"), "1200000\n").unwrap();
            fs::write(pol.join("scaling_setspeed"), "900000\n").unwrap();

            let cfg = CpuConfigKeys {
                section: "global",
                gov_opt: "governor0",
                min_opt: "minfreq0",
                max_opt: "maxfreq0",
                gov_key: "cpufreq.global.governor0",
                min_key: "cpufreq.global.minfreq0",
                max_key: "cpufreq.global.maxfreq0",
                speed_key: "cpufreq.global.speed0",
            };
            let mut uci = MockUci::default();
            uci.kv.insert(cfg.speed_key.into(), "900000".into());

            Self { root, uci, cfg }
        }

        fn pol_file(&self, name: &str) -> PathBuf {
            self.root.join(CPU_POL.trim_start_matches('/')).join(name)
        }
    }

    impl Drop for CpuFixture {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.root);
        }
    }

    #[test]
    fn userspace_min_only_preserves_speed_clamps_when_needed_and_verifies_setspeed_before_uci() {
        let mut fx = CpuFixture::new("userspace-min");

        // 1. Min-only update where current speed (900000) is inside [688128, 1200000]
        //    MUST preserve scaling_setspeed=900000 and UCI speed0=900000!
        assert_eq!(
            cmd_set_cpufreq_with("-", "-", "688128", &fx.cfg, Some(&fx.root), &mut fx.uci),
            0
        );
        assert_eq!(
            fs::read_to_string(fx.pol_file("scaling_setspeed"))
                .unwrap()
                .trim(),
            "900000"
        );
        assert_eq!(
            fx.uci.kv.get("cpufreq.global.speed0").map(String::as_str),
            Some("900000")
        );
        assert_eq!(
            fx.uci.kv.get("cpufreq.global.minfreq0").map(String::as_str),
            Some("688128")
        );

        // 2. Min-only update raising min above current speed (900000 -> min 1000000)
        //    MUST clamp scaling_setspeed to 1000000, verify it, and update UCI speed0=1000000!
        assert_eq!(
            cmd_set_cpufreq_with("-", "-", "1000000", &fx.cfg, Some(&fx.root), &mut fx.uci),
            0
        );
        assert_eq!(
            fs::read_to_string(fx.pol_file("scaling_setspeed"))
                .unwrap()
                .trim(),
            "1000000"
        );
        assert_eq!(
            fx.uci.kv.get("cpufreq.global.speed0").map(String::as_str),
            Some("1000000")
        );

        // 3. If scaling_setspeed write fails (e.g. EISDIR/unwritable), cmd_set_cpufreq MUST fail
        //    and MUST NOT persist the unapplied speed to UCI!
        let setspeed = fx.pol_file("scaling_setspeed");
        fs::remove_file(&setspeed).unwrap();
        fs::create_dir(&setspeed).unwrap();
        assert_ne!(
            cmd_set_cpufreq_with(
                "userspace",
                "1200000",
                "500000",
                &fx.cfg,
                Some(&fx.root),
                &mut fx.uci
            ),
            0
        );
        assert_eq!(
            fx.uci.kv.get("cpufreq.global.speed0").map(String::as_str),
            Some("1000000"),
            "UCI speed0 must NOT be overwritten when scaling_setspeed write fails"
        );
    }
}
