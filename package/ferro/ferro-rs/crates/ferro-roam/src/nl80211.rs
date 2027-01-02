// SPDX-License-Identifier: GPL-2.0-only
//! Pure-Rust `nl80211` (`GET_INTERFACE`/`MLO_LINKS`, `GET_STATION`, `GET_SURVEY`) and
//! `AF_BRIDGE` FDB verification / flush built directly on `ferro_netd::netlink`.

use std::io;

use ferro_netd::netlink::{
    build_nl80211_get_interface, build_nl80211_get_station, parse_nl80211_interfaces,
    parse_nl80211_stations, read_bridge_fdb, BrFdbEntry, GenlSocket, NeighborInfo,
    Nl80211Interface, Nl80211Station, Nl80211Survey, RtNetlinkSocket, AF_BRIDGE, NUD_FAILED,
    NUD_NOARP, NUD_PERMANENT,
};

use crate::core::{LocalNode, StaNodeInfo, NO_SIGNAL};

/// Outcome of matching an `nl80211` `GET_STATION` record against a local BSS / MLD link.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StationMatchKind {
    NonMld,
    LegacyMldLink,
    MldSta,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct StationUpdate {
    pub kind: StationMatchKind,
    pub signal_dbm: i32,
    pub inactive_ms: Option<u32>,
    pub connected_time_sec: Option<u32>,
    pub link_confirmed: bool,
}

/// Exact port of `station_matches_link()` from `100-mld-steering.patch`:
/// Top-level `NL80211_ATTR_MLO_LINK_ID` distinguishes non-MLD clients on a shared MLD AP.
/// Never infer link 0 from a missing attribute.
pub fn station_matches_link(
    ln: &LocalNode,
    sta_mac: &[u8; 6],
    si: &StaNodeInfo,
    st: &Nl80211Station,
) -> bool {
    si.legacy_authorized
        && st.mlo_link_id == Some(ln.link.id)
        && st.mld_addr.is_none()
        && ln.ifindex > 0
        && st.ifindex == ln.ifindex as u32
        && &st.mac == sta_mac
}

/// Match an MLO STA (`mld_addr == Some(sta_mac)`) on a shared MLD AP netdev.
pub fn station_matches_mld_sta(
    ln: &LocalNode,
    sta_mac: &[u8; 6],
    si: &StaNodeInfo,
    st: &Nl80211Station,
) -> bool {
    si.mld_sta
        && st.mld_addr == Some(*sta_mac)
        && ln.ifindex > 0
        && st.ifindex == ln.ifindex as u32
}

fn valid_rssi_i8(v: Option<i8>) -> Option<i32> {
    v.map(|x| x as i32).filter(|x| (-127..0).contains(x))
}

fn extract_4level_rssi(
    signal_avg_dbm: Option<i8>,
    signal_dbm: Option<i8>,
    ack_signal_avg_dbm: Option<i8>,
    ack_signal_dbm: Option<i8>,
) -> Option<i32> {
    valid_rssi_i8(signal_avg_dbm)
        .or_else(|| valid_rssi_i8(signal_dbm))
        .or_else(|| valid_rssi_i8(ack_signal_avg_dbm))
        .or_else(|| valid_rssi_i8(ack_signal_dbm))
}

/// Classify and extract signal/inactivity/connected_time from an `Nl80211Station`
/// using the MLD safety guards from patches `100` & `101`, extended to confirm
/// single-link-2.4G MLO STAs whose only active link is `ln.link.id`.
pub fn evaluate_nl80211_station(
    ln: &LocalNode,
    sta_mac: &[u8; 6],
    si: &StaNodeInfo,
    st: &Nl80211Station,
) -> Option<StationUpdate> {
    if ln.link.unclassified_mld {
        return None;
    }

    let kind = if ln.link.mld {
        if station_matches_link(ln, sta_mac, si, st) {
            StationMatchKind::LegacyMldLink
        } else if station_matches_mld_sta(ln, sta_mac, si, st) {
            StationMatchKind::MldSta
        } else {
            return None;
        }
    } else {
        if ln.ifindex > 0 && st.ifindex != 0 && st.ifindex != ln.ifindex as u32 {
            return None;
        }
        if &st.mac != sta_mac {
            return None;
        }
        StationMatchKind::NonMld
    };

    let st_sig = || {
        extract_4level_rssi(
            st.signal_avg_dbm,
            st.signal_dbm,
            st.ack_signal_avg_dbm,
            st.ack_signal_dbm,
        )
    };

    let (mut signal, inactive_ms, connected_time_sec, mld_single_link_ok) =
        if kind == StationMatchKind::MldSta {
            if !st.mlo_links.is_empty() {
                let link_info = st.mlo_links.iter().find(|l| l.link_id == ln.link.id)?;
                let sig = extract_4level_rssi(
                    link_info.signal_avg_dbm,
                    link_info.signal_dbm,
                    link_info.ack_signal_avg_dbm,
                    link_info.ack_signal_dbm,
                )
                .or_else(st_sig)
                .unwrap_or(NO_SIGNAL);
                let inact = link_info.inactive_time_ms.or(st.inactive_time_ms);
                let conn = link_info.connected_time_sec.or(st.connected_time_sec);
                (sig, inact, conn, st.mlo_links.len() == 1)
            } else {
                let link_ok = st.mlo_link_id.is_none_or(|id| id == ln.link.id);
                let sig = st_sig().unwrap_or(NO_SIGNAL);
                (sig, st.inactive_time_ms, st.connected_time_sec, link_ok)
            }
        } else {
            let sig = st_sig().unwrap_or(NO_SIGNAL);
            (sig, st.inactive_time_ms, st.connected_time_sec, false)
        };

    let mut link_confirmed = false;
    if kind == StationMatchKind::LegacyMldLink {
        if signal >= 0 || signal < -127 || connected_time_sec.is_none() {
            return None;
        }
        link_confirmed = true;
    }
    if kind == StationMatchKind::MldSta {
        if signal >= 0 || signal < -127 {
            signal = NO_SIGNAL;
        } else if mld_single_link_ok && connected_time_sec.is_some() {
            // Single-link MLO STA confirmed on this link by nl80211 (caller also verifies
            // absence from any 5G link of the same MLD before steering).
            link_confirmed = true;
        }
    }

    Some(StationUpdate {
        kind,
        signal_dbm: signal,
        inactive_ms,
        connected_time_sec,
        link_confirmed,
    })
}

/// Apply `GET_INTERFACE` metadata to a [`LocalNode`] (Patch 100 `unclassified_mld` guard).
pub fn apply_nl80211_interface(ln: &mut LocalNode, iface: &Nl80211Interface) {
    ln.wiphy = iface.wiphy;
    ln.nl80211_present = true;
    if !iface.mlo_links.is_empty() && !ln.link.mld {
        ln.link.unclassified_mld = true;
    }
    // GET_INTERFACE returns the MLD MAC, not each AP link's BSSID.
    if !ln.link.mld {
        if let Some(mac) = iface.mac {
            ln.node.bssid = mac;
        }
        if let Some(ref ssid) = iface.ssid {
            if !ssid.is_empty() && ssid.len() <= 32 {
                ln.node.ssid = ssid.clone();
            }
        }
    }
}

/// Pure Factor-2 bridge FDB verification over RTNETLINK `AF_BRIDGE` neighbor entries.
/// Returns `Some(moved_ifindex)` iff `addr` appears on at least one non-local-Wi-Fi bridge port
/// and does NOT appear on any local AP ifindex.
pub fn check_fdb_moved_off_local_wifi(
    addr: &[u8; 6],
    local_ap_ifindexes: &[i32],
    entries: &[NeighborInfo],
) -> Option<i32> {
    let mut on_local_wifi = false;
    let mut off_local_wifi = false;
    let mut moved_ifindex = 0i32;

    for e in entries {
        if e.family != AF_BRIDGE || e.ifindex <= 0 {
            continue;
        }
        if (e.state & (NUD_FAILED | NUD_NOARP | NUD_PERMANENT)) != 0 {
            continue;
        }
        if e.lladdr.as_ref() != Some(addr) {
            continue;
        }
        if local_ap_ifindexes.contains(&e.ifindex) {
            on_local_wifi = true;
        } else {
            off_local_wifi = true;
            moved_ifindex = e.ifindex;
        }
    }

    if off_local_wifi && !on_local_wifi {
        Some(moved_ifindex)
    } else {
        None
    }
}

/// Pure fallback FDB check over `/sys/class/net/<bridge>/brforward` binary entries
/// given the set of bridge port numbers belonging to local Wi-Fi AP interfaces.
pub fn check_brforward_moved_off_local_wifi(
    addr: &[u8; 6],
    local_ap_ports: &[u16],
    entries: &[BrFdbEntry],
) -> Option<u16> {
    let mut on_local_wifi = false;
    let mut off_local_wifi = false;
    let mut moved_port = 0u16;

    for e in entries {
        if e.is_local || &e.mac != addr {
            continue;
        }
        if local_ap_ports.contains(&e.port_no) {
            on_local_wifi = true;
        } else {
            off_local_wifi = true;
            moved_port = e.port_no;
        }
    }

    if off_local_wifi && !on_local_wifi {
        Some(moved_port)
    } else {
        None
    }
}

/// Live Linux `nl80211` + `AF_BRIDGE` kernel client (gracefully disabled on non-Linux hosts).
pub struct Nl80211Client {
    genl: Option<(GenlSocket, u16)>,
}

impl Default for Nl80211Client {
    fn default() -> Self {
        Self::new()
    }
}

impl Nl80211Client {
    pub fn new() -> Self {
        Self {
            genl: GenlSocket::open_nl80211().ok(),
        }
    }

    pub fn is_available(&self) -> bool {
        self.genl.is_some()
    }

    pub fn get_interface(&mut self, ifindex: u32) -> io::Result<Option<Nl80211Interface>> {
        let Some((ref mut sock, fam)) = self.genl else {
            return Ok(None);
        };
        let all = sock.dump_interfaces(fam)?;
        Ok(all.into_iter().find(|i| i.ifindex == ifindex))
    }

    pub fn dump_stations(&mut self, ifindex: u32) -> io::Result<Vec<Nl80211Station>> {
        let Some((ref mut sock, fam)) = self.genl else {
            return Ok(Vec::new());
        };
        sock.dump_stations(fam, ifindex)
    }

    /// Fresh single-station inactivity query (`GET_STATION` -> `NL80211_STA_INFO_INACTIVE_TIME`).
    pub fn get_sta_inactive_ms(&mut self, ifindex: u32, mac: &[u8; 6]) -> Option<u32> {
        let stas = self.dump_stations(ifindex).ok()?;
        stas.into_iter()
            .find(|s| s.ifindex == ifindex && &s.mac == mac)
            .and_then(|s| s.inactive_time_ms)
    }

    pub fn get_survey_for_freq(
        &mut self,
        ifindex: u32,
        freq_mhz: u32,
    ) -> io::Result<Option<Nl80211Survey>> {
        let Some((ref mut sock, fam)) = self.genl else {
            return Ok(None);
        };
        let surveys = sock.dump_surveys(fam, ifindex)?;
        Ok(surveys
            .into_iter()
            .find(|s| s.in_use || (freq_mhz > 0 && s.freq_mhz == freq_mhz)))
    }

    /// Live Factor-2 check: dump kernel bridge FDB via `RTNETLINK` (`AF_BRIDGE`).
    pub fn fdb_moved_off_local_wifi(
        &self,
        addr: &[u8; 6],
        local_ap_ifindexes: &[i32],
    ) -> Option<i32> {
        fdb_moved_off_local_wifi_live(addr, local_ap_ifindexes)
    }

    /// Optional zero-fork bridge FDB entry deletion via `RTM_DELNEIGH`.
    pub fn flush_fdb_entry(&self, port_ifindex: i32, mac: [u8; 6]) -> io::Result<()> {
        let mut rt = RtNetlinkSocket::open()?;
        rt.del_fdb_entry(port_ifindex, mac, None)
    }

    /// Zero-fork `/sys/class/net/<bridge>/brforward` read helper.
    pub fn read_brforward(&self, bridge: &str) -> io::Result<Vec<BrFdbEntry>> {
        read_bridge_fdb(bridge)
    }
}

/// Live Factor-2 bridge FDB check over `RTNETLINK` (`AF_BRIDGE`).
pub fn fdb_moved_off_local_wifi_live(addr: &[u8; 6], local_ap_ifindexes: &[i32]) -> Option<i32> {
    let mut rt = RtNetlinkSocket::open().ok()?;
    let entries = rt.dump_fdb().ok()?;
    check_fdb_moved_off_local_wifi(addr, local_ap_ifindexes, &entries)
}

/// Expose netlink request builders for testing & verification without duplicating wire encoders.
pub fn encode_get_interface_request(family_id: u16, seq: u32, ifindex: u32) -> Vec<u8> {
    build_nl80211_get_interface(family_id, seq, Some(ifindex))
}

pub fn encode_get_station_request(
    family_id: u16,
    seq: u32,
    ifindex: u32,
    mac: [u8; 6],
) -> Vec<u8> {
    build_nl80211_get_station(family_id, seq, ifindex, Some(mac))
}

pub fn decode_interfaces_reply(buf: &[u8]) -> (Vec<Nl80211Interface>, bool) {
    parse_nl80211_interfaces(buf)
}

pub fn decode_stations_reply(buf: &[u8]) -> (Vec<Nl80211Station>, bool) {
    parse_nl80211_stations(buf)
}
