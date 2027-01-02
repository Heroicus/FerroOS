// SPDX-License-Identifier: GPL-2.0-only
//! In-process per-link Wi-Fi 7 MLO telemetry aggregator (`nl80211` + `hapd_ctrl` + `ubus_wire`).

use std::collections::BTreeMap;

use ferro_common::json::JsonValue;
use ferro_sys::json::JsonWriter;
use ferro_netd::netlink::{
    format_mac, GenlSocket, Nl80211Interface, Nl80211Station, Nl80211Survey, NL80211_IFTYPE_AP,
};

use crate::hapd_ctrl::HapdCtrlClient;
use crate::ubus_wire::UbusClient;

#[derive(Clone, Debug, Default, PartialEq)]
pub struct MloLinkTelemetry {
    pub link_id: u8,
    pub bssid: Option<String>,
    pub freq_mhz: Option<u32>,
    pub width_mhz: Option<u32>,
    pub signal_dbm: Option<i32>,
    pub ack_signal_dbm: Option<i32>,
    pub rx_rate_mbps: Option<f64>,
    pub tx_rate_mbps: Option<f64>,
    pub tx_retries: Option<u32>,
    pub tx_failed: Option<u32>,
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct StationTelemetry {
    pub mac: String,
    pub mld_addr: Option<String>,
    pub ifname: String,
    pub signal_dbm: Option<i32>,
    pub signal_avg_dbm: Option<i32>,
    pub noise_dbm: Option<i32>,
    pub snr_db: Option<i32>,
    pub inactive_ms: Option<u32>,
    pub connected_sec: Option<u32>,
    pub rx_rate_mbps: Option<f64>,
    pub tx_rate_mbps: Option<f64>,
    pub tx_retries: Option<u32>,
    pub tx_failed: Option<u32>,
    pub wifi_standard: String,
    pub mlo: bool,
    pub links: Vec<MloLinkTelemetry>,
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct RadioTelemetry {
    pub ifname: String,
    pub ifindex: u32,
    pub ssid: Option<String>,
    pub freq_mhz: Option<u32>,
    pub width_mhz: Option<u32>,
    pub noise_dbm: Option<i32>,
    pub busy_pct: Option<u8>,
    pub hostapd_state: Option<String>,
    pub mlo_links: Vec<MloLinkTelemetry>,
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct TelemetrySnapshot {
    pub radios: Vec<RadioTelemetry>,
    pub stations: Vec<StationTelemetry>,
}

impl TelemetrySnapshot {
    pub fn to_json(&self) -> String {
        let mut w = JsonWriter::with_capacity(1024);
        w.begin_obj();
        w.key_arr("radios");
        for r in &self.radios {
            w.begin_obj();
            w.kv_str("ifname", &r.ifname);
            w.kv_u64("ifindex", r.ifindex as u64);
            w.kv_opt_str("ssid", r.ssid.as_deref());
            match r.freq_mhz {
                Some(f) => w.kv_u64("freq_mhz", f as u64),
                None => w.kv_null("freq_mhz"),
            }
            match r.width_mhz {
                Some(wm) => w.kv_u64("width_mhz", wm as u64),
                None => w.kv_null("width_mhz"),
            }
            match r.noise_dbm {
                Some(n) => w.kv_i64("noise_dbm", n as i64),
                None => w.kv_null("noise_dbm"),
            }
            match r.busy_pct {
                Some(b) => w.kv_u64("busy_pct", b as u64),
                None => w.kv_null("busy_pct"),
            }
            w.kv_opt_str("hostapd_state", r.hostapd_state.as_deref());
            w.key_arr("mlo_links");
            for l in &r.mlo_links {
                write_link_json(&mut w, l);
            }
            w.end_arr();
            w.end_obj();
        }
        w.end_arr();

        w.key_arr("stations");
        for s in &self.stations {
            w.begin_obj();
            w.kv_str("mac", &s.mac);
            w.kv_opt_str("mld_addr", s.mld_addr.as_deref());
            w.kv_str("ifname", &s.ifname);
            w.kv_bool("mlo", s.mlo);
            w.kv_str("wifi_standard", &s.wifi_standard);
            match s.signal_dbm {
                Some(v) => w.kv_i64("signal_dbm", v as i64),
                None => w.kv_null("signal_dbm"),
            }
            match s.signal_avg_dbm {
                Some(v) => w.kv_i64("signal_avg_dbm", v as i64),
                None => w.kv_null("signal_avg_dbm"),
            }
            match s.noise_dbm {
                Some(v) => w.kv_i64("noise_dbm", v as i64),
                None => w.kv_null("noise_dbm"),
            }
            match s.snr_db {
                Some(v) => w.kv_i64("snr_db", v as i64),
                None => w.kv_null("snr_db"),
            }
            match s.inactive_ms {
                Some(v) => w.kv_u64("inactive_ms", v as u64),
                None => w.kv_null("inactive_ms"),
            }
            match s.connected_sec {
                Some(v) => w.kv_u64("connected_sec", v as u64),
                None => w.kv_null("connected_sec"),
            }
            match s.rx_rate_mbps {
                Some(v) => w.kv_f64("rx_rate_mbps", v, 1),
                None => w.kv_null("rx_rate_mbps"),
            }
            match s.tx_rate_mbps {
                Some(v) => w.kv_f64("tx_rate_mbps", v, 1),
                None => w.kv_null("tx_rate_mbps"),
            }
            match s.tx_retries {
                Some(v) => w.kv_u64("tx_retries", v as u64),
                None => w.kv_null("tx_retries"),
            }
            match s.tx_failed {
                Some(v) => w.kv_u64("tx_failed", v as u64),
                None => w.kv_null("tx_failed"),
            }
            w.key_arr("links");
            for l in &s.links {
                write_link_json(&mut w, l);
            }
            w.end_arr();
            w.end_obj();
        }
        w.end_arr();
        w.end_obj();
        w.into_string()
    }
}

fn write_link_json(w: &mut JsonWriter, l: &MloLinkTelemetry) {
    w.begin_obj();
    w.kv_u64("link_id", l.link_id as u64);
    w.kv_opt_str("bssid", l.bssid.as_deref());
    match l.freq_mhz {
        Some(v) => w.kv_u64("freq_mhz", v as u64),
        None => w.kv_null("freq_mhz"),
    }
    match l.width_mhz {
        Some(v) => w.kv_u64("width_mhz", v as u64),
        None => w.kv_null("width_mhz"),
    }
    match l.signal_dbm {
        Some(v) => w.kv_i64("signal_dbm", v as i64),
        None => w.kv_null("signal_dbm"),
    }
    match l.ack_signal_dbm {
        Some(v) => w.kv_i64("ack_signal_dbm", v as i64),
        None => w.kv_null("ack_signal_dbm"),
    }
    match l.rx_rate_mbps {
        Some(v) => w.kv_f64("rx_rate_mbps", v, 1),
        None => w.kv_null("rx_rate_mbps"),
    }
    match l.tx_rate_mbps {
        Some(v) => w.kv_f64("tx_rate_mbps", v, 1),
        None => w.kv_null("tx_rate_mbps"),
    }
    match l.tx_retries {
        Some(v) => w.kv_u64("tx_retries", v as u64),
        None => w.kv_null("tx_retries"),
    }
    match l.tx_failed {
        Some(v) => w.kv_u64("tx_failed", v as u64),
        None => w.kv_null("tx_failed"),
    }
    w.end_obj();
}

/// Pure telemetry aggregator merging `nl80211` interfaces/stations/surveys with optional
/// hostapd control status maps and ubus JSON status snapshots.
pub fn aggregate_telemetry(
    ifaces: &[Nl80211Interface],
    stations_by_ifindex: &BTreeMap<u32, Vec<Nl80211Station>>,
    surveys_by_ifindex: &BTreeMap<u32, Vec<Nl80211Survey>>,
    hapd_status_by_ifname: &BTreeMap<String, BTreeMap<String, String>>,
    ubus_status_by_ifname: &BTreeMap<String, JsonValue>,
) -> TelemetrySnapshot {
    let mut radios = Vec::new();
    let mut sta_map: BTreeMap<String, StationTelemetry> = BTreeMap::new();

    for iface in ifaces {
        if iface.iftype != NL80211_IFTYPE_AP {
            continue;
        }
        let in_use_survey = surveys_by_ifindex
            .get(&iface.ifindex)
            .and_then(|list| list.iter().find(|s| s.in_use).or_else(|| list.first()));
        let noise_dbm = in_use_survey.and_then(|s| s.noise_dbm).map(i32::from);
        let busy_pct = in_use_survey.and_then(|s| s.busy_pct);

        let hapd_state = hapd_status_by_ifname
            .get(&iface.name)
            .and_then(|m| m.get("state").cloned())
            .or_else(|| {
                ubus_status_by_ifname
                    .get(&iface.name)
                    .and_then(|j| j.get_str("status").or_else(|| j.get_str("state")))
                    .map(str::to_string)
            });

        let link_meta: BTreeMap<u8, (Option<String>, Option<u32>, Option<u32>)> = iface
            .mlo_links
            .iter()
            .map(|l| {
                (
                    l.link_id,
                    (l.mac.as_ref().map(format_mac), l.freq_mhz, l.width_mhz),
                )
            })
            .collect();

        let radio_links: Vec<MloLinkTelemetry> = iface
            .mlo_links
            .iter()
            .map(|l| MloLinkTelemetry {
                link_id: l.link_id,
                bssid: l.mac.as_ref().map(format_mac),
                freq_mhz: l.freq_mhz,
                width_mhz: l.width_mhz,
                ..Default::default()
            })
            .collect();

        radios.push(RadioTelemetry {
            ifname: iface.name.clone(),
            ifindex: iface.ifindex,
            ssid: iface.ssid.clone(),
            freq_mhz: iface
                .freq_mhz
                .or_else(|| in_use_survey.map(|s| s.freq_mhz))
                .or_else(|| iface.mlo_links.first().and_then(|l| l.freq_mhz)),
            width_mhz: iface
                .width_mhz
                .or_else(|| iface.mlo_links.iter().filter_map(|l| l.width_mhz).max()),
            noise_dbm,
            busy_pct,
            hostapd_state: hapd_state,
            mlo_links: radio_links,
        });

        if let Some(stas) = stations_by_ifindex.get(&iface.ifindex) {
            for st in stas {
                let key_mac = format_mac(&st.mld_addr.unwrap_or(st.mac));
                let mlo = st.mld_addr.is_some() || !st.mlo_links.is_empty() || !iface.mlo_links.is_empty();
                let mut links: Vec<MloLinkTelemetry> = st
                    .mlo_links
                    .iter()
                    .map(|l| {
                        let (fb_bssid, freq, width) = link_meta
                            .get(&l.link_id)
                            .cloned()
                            .unwrap_or((None, None, None));
                        MloLinkTelemetry {
                            link_id: l.link_id,
                            bssid: l.bssid.as_ref().map(format_mac).or(fb_bssid),
                            freq_mhz: freq,
                            width_mhz: width,
                            signal_dbm: l.signal_dbm.or(l.signal_avg_dbm).map(i32::from),
                            ack_signal_dbm: l.ack_signal_dbm.or(l.ack_signal_avg_dbm).map(i32::from),
                            rx_rate_mbps: l.rx_bitrate.as_ref().map(|r| r.bitrate_mbps()),
                            tx_rate_mbps: l.tx_bitrate.as_ref().map(|r| r.bitrate_mbps()),
                            tx_retries: l.tx_retries,
                            tx_failed: l.tx_failed,
                        }
                    })
                    .collect();

                if links.is_empty() {
                    if let Some(lid) = st.mlo_link_id {
                        let (fb_bssid, freq, width) =
                            link_meta.get(&lid).cloned().unwrap_or((None, None, None));
                        links.push(MloLinkTelemetry {
                            link_id: lid,
                            bssid: fb_bssid,
                            freq_mhz: freq,
                            width_mhz: width,
                            signal_dbm: st.signal_dbm.or(st.signal_avg_dbm).map(i32::from),
                            ack_signal_dbm: st.ack_signal_dbm.map(i32::from),
                            rx_rate_mbps: st.rx_bitrate.as_ref().map(|r| r.bitrate_mbps()),
                            tx_rate_mbps: st.tx_bitrate.as_ref().map(|r| r.bitrate_mbps()),
                            tx_retries: st.tx_retries,
                            tx_failed: st.tx_failed,
                        });
                    }
                }

                let sig = st
                    .signal_dbm
                    .or(st.signal_avg_dbm)
                    .map(i32::from)
                    .or_else(|| links.iter().filter_map(|l| l.signal_dbm).max());
                let snr = match (sig, noise_dbm) {
                    (Some(s), Some(n)) => Some(s - n),
                    _ => None,
                };
                let std_name = st
                    .tx_bitrate
                    .as_ref()
                    .and_then(|r| r.standard)
                    .or_else(|| st.rx_bitrate.as_ref().and_then(|r| r.standard))
                    .unwrap_or(if mlo { "Wi-Fi 7" } else { "Wi-Fi" });
                let wifi_standard = if mlo && !std_name.contains("MLO") {
                    format!("{std_name} MLO")
                } else {
                    std_name.to_string()
                };

                let incoming = StationTelemetry {
                    mac: key_mac.clone(),
                    mld_addr: st.mld_addr.as_ref().map(format_mac),
                    ifname: iface.name.clone(),
                    signal_dbm: sig,
                    signal_avg_dbm: st.signal_avg_dbm.map(i32::from),
                    noise_dbm,
                    snr_db: snr,
                    inactive_ms: st.inactive_time_ms,
                    connected_sec: st.connected_time_sec,
                    rx_rate_mbps: st
                        .rx_bitrate
                        .as_ref()
                        .map(|r| r.bitrate_mbps())
                        .or_else(|| links.iter().filter_map(|l| l.rx_rate_mbps).reduce(f64::max)),
                    tx_rate_mbps: st
                        .tx_bitrate
                        .as_ref()
                        .map(|r| r.bitrate_mbps())
                        .or_else(|| links.iter().filter_map(|l| l.tx_rate_mbps).reduce(f64::max)),
                    tx_retries: st.tx_retries,
                    tx_failed: st.tx_failed,
                    wifi_standard,
                    mlo,
                    links,
                };

                if let Some(cur) = sta_map.get_mut(&key_mac) {
                    cur.mlo |= incoming.mlo;
                    if incoming.signal_dbm > cur.signal_dbm {
                        cur.signal_dbm = incoming.signal_dbm;
                        cur.snr_db = incoming.snr_db.or(cur.snr_db);
                    }
                    if incoming.tx_rate_mbps > cur.tx_rate_mbps {
                        cur.tx_rate_mbps = incoming.tx_rate_mbps;
                    }
                    if incoming.rx_rate_mbps > cur.rx_rate_mbps {
                        cur.rx_rate_mbps = incoming.rx_rate_mbps;
                    }
                    for l in incoming.links {
                        if !cur.links.iter().any(|x| x.link_id == l.link_id) {
                            cur.links.push(l);
                        }
                    }
                    cur.links.sort_by_key(|l| l.link_id);
                } else {
                    sta_map.insert(key_mac, incoming);
                }
            }
        }
    }

    TelemetrySnapshot {
        radios,
        stations: sta_map.into_values().collect(),
    }
}

/// Collect live telemetry directly from kernel `nl80211`, `hostapd` control sockets, and `ubus`.
pub fn collect_live_telemetry() -> TelemetrySnapshot {
    let mut ifaces = Vec::new();
    let mut stations_by_if = BTreeMap::new();
    let mut surveys_by_if = BTreeMap::new();

    if let Ok((mut genl, fam)) = GenlSocket::open_nl80211() {
        if let Ok(list) = genl.dump_interfaces(fam) {
            for iface in &list {
                if iface.iftype == NL80211_IFTYPE_AP {
                    if let Ok(stas) = genl.dump_stations(fam, iface.ifindex) {
                        stations_by_if.insert(iface.ifindex, stas);
                    }
                    if let Ok(survs) = genl.dump_surveys(fam, iface.ifindex) {
                        surveys_by_if.insert(iface.ifindex, survs);
                    }
                }
            }
            ifaces = list;
        }
    }

    let mut hapd_status = BTreeMap::new();
    let mut ubus_status = BTreeMap::new();
    let mut ubus_cli = UbusClient::connect_default().ok();

    for iface in &ifaces {
        if iface.iftype != NL80211_IFTYPE_AP {
            continue;
        }
        if let Ok(mut hc) = HapdCtrlClient::connect_ifname(&iface.name) {
            if let Ok(st) = hc.status() {
                hapd_status.insert(iface.name.clone(), st);
            }
        }
        if let Some(ref mut uc) = ubus_cli {
            let obj = format!("hostapd.{}", iface.name);
            if let Ok(val) = uc.call(&obj, "get_status", &JsonValue::Object(Vec::new())) {
                ubus_status.insert(iface.name.clone(), val);
            }
        }
    }

    aggregate_telemetry(
        &ifaces,
        &stations_by_if,
        &surveys_by_if,
        &hapd_status,
        &ubus_status,
    )
}

pub fn run_cli(args: &[String]) -> i32 {
    let mut json_out = false;
    for a in args {
        match a.as_str() {
            "--json" => json_out = true,
            "-h" | "--help" => {
                println!("Usage: ferro-wifi-ctl telemetry [--json]");
                return 0;
            }
            other => {
                eprintln!("telemetry: unknown argument '{other}'");
                return 2;
            }
        }
    }

    let snap = collect_live_telemetry();
    if json_out {
        println!("{}", snap.to_json());
    } else {
        println!(
            "Radios: {}, Stations: {}",
            snap.radios.len(),
            snap.stations.len()
        );
        for r in &snap.radios {
            println!(
                "  radio {} freq={}MHz width={}MHz busy={}% state={}",
                r.ifname,
                r.freq_mhz.unwrap_or(0),
                r.width_mhz.unwrap_or(0),
                r.busy_pct.unwrap_or(0),
                r.hostapd_state.as_deref().unwrap_or("unknown")
            );
        }
        for s in &snap.stations {
            println!(
                "  sta {} on {} {} rssi={}dBm snr={}dB tx={:.1}Mbps links={}",
                s.mac,
                s.ifname,
                s.wifi_standard,
                s.signal_dbm.unwrap_or(0),
                s.snr_db.unwrap_or(0),
                s.tx_rate_mbps.unwrap_or(0.0),
                s.links.len()
            );
        }
    }
    0
}

#[cfg(test)]
mod tests {
    use super::*;
    use ferro_netd::netlink::{Nl80211MloLink, Nl80211RateInfo, Nl80211StaLinkInfo};

    #[test]
    fn aggregate_per_link_mlo_telemetry_and_json() {
        let ifaces = vec![Nl80211Interface {
            ifindex: 10,
            wiphy: 0,
            name: "zte-mld0".into(),
            iftype: NL80211_IFTYPE_AP,
            mac: Some([0x02, 0x00, 0x00, 0x00, 0x00, 0x10]),
            ssid: Some("Ferro7".into()),
            freq_mhz: Some(5180),
            width_mhz: Some(160),
            center_freq1: Some(5250),
            mlo_links: vec![
                Nl80211MloLink {
                    link_id: 0,
                    mac: Some([0x02, 0x00, 0x00, 0x00, 0x00, 0x11]),
                    freq_mhz: Some(2437),
                    width_mhz: Some(20),
                    center_freq1: Some(2437),
                },
                Nl80211MloLink {
                    link_id: 1,
                    mac: Some([0x02, 0x00, 0x00, 0x00, 0x00, 0x12]),
                    freq_mhz: Some(5180),
                    width_mhz: Some(160),
                    center_freq1: Some(5250),
                },
            ],
        }];

        let mut stas = BTreeMap::new();
        stas.insert(
            10,
            vec![Nl80211Station {
                ifindex: 10,
                mac: [0xa6, 0xb0, 0x4d, 0xf6, 0xae, 0xe0],
                mld_addr: Some([0xa6, 0xb0, 0x4d, 0xf6, 0xae, 0xe0]),
                signal_dbm: Some(-50),
                signal_avg_dbm: Some(-52),
                inactive_time_ms: Some(40),
                connected_time_sec: Some(600),
                tx_bitrate: Some(Nl80211RateInfo {
                    bitrate_100kbps: 28823,
                    standard: Some("Wi-Fi 7"),
                }),
                rx_bitrate: Some(Nl80211RateInfo {
                    bitrate_100kbps: 24019,
                    standard: Some("Wi-Fi 7"),
                }),
                mlo_links: vec![
                    Nl80211StaLinkInfo {
                        link_id: 0,
                        signal_dbm: Some(-58),
                        tx_bitrate: Some(Nl80211RateInfo {
                            bitrate_100kbps: 2868,
                            standard: Some("Wi-Fi 7"),
                        }),
                        ..Default::default()
                    },
                    Nl80211StaLinkInfo {
                        link_id: 1,
                        signal_dbm: Some(-50),
                        tx_bitrate: Some(Nl80211RateInfo {
                            bitrate_100kbps: 28823,
                            standard: Some("Wi-Fi 7"),
                        }),
                        ..Default::default()
                    },
                ],
                ..Default::default()
            }],
        );

        let mut survs = BTreeMap::new();
        survs.insert(
            10,
            vec![Nl80211Survey {
                ifindex: 10,
                freq_mhz: 5180,
                in_use: true,
                noise_dbm: Some(-92),
                busy_pct: Some(12),
                ..Default::default()
            }],
        );

        let mut hapd = BTreeMap::new();
        let mut kv = BTreeMap::new();
        kv.insert("state".into(), "ENABLED".into());
        hapd.insert("zte-mld0".into(), kv);

        let snap = aggregate_telemetry(&ifaces, &stas, &survs, &hapd, &BTreeMap::new());
        assert_eq!(snap.radios.len(), 1);
        assert_eq!(snap.radios[0].hostapd_state.as_deref(), Some("ENABLED"));
        assert_eq!(snap.stations.len(), 1);
        let sta = &snap.stations[0];
        assert!(sta.mlo);
        assert_eq!(sta.wifi_standard, "Wi-Fi 7 MLO");
        assert_eq!(sta.snr_db, Some(42));
        assert_eq!(sta.links.len(), 2);
        assert_eq!(sta.links[1].freq_mhz, Some(5180));
        assert_eq!(sta.links[1].width_mhz, Some(160));

        let parsed = JsonValue::parse(&snap.to_json()).expect("valid telemetry JSON");
        assert_eq!(parsed.get_array("stations").unwrap().len(), 1);
    }
}
