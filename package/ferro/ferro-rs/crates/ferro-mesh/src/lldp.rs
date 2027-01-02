// SPDX-License-Identifier: GPL-2.0-only
//! IEEE 802.1AB LLDP (`0x88CC`) zero-panic RX/TX codec (including ASUS AiMesh OUI `F8:32:E4`).

use crate::ir::{is_valid_unicast_mac, MeshError};

pub const LLDP_MCAST_MAC: [u8; 6] = [0x01, 0x80, 0xc2, 0x00, 0x00, 0x0e];
pub const AIMESH_OUI: [u8; 3] = [0xf8, 0x32, 0xe4];

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct LldpInfo {
    pub chassis_mac: Option<[u8; 6]>,
    pub port_mac: Option<[u8; 6]>,
    pub port_ifname: String,
    pub ttl_sec: Option<u16>,
    pub sys_name: String,
    pub sys_descr: String,
    pub mgmt_ipv4: String,
    pub mgmt_ipv6: String,
    pub has_aimesh_oui: bool,
    pub aimesh_subtype: u8,
    pub aimesh_info: Vec<u8>,
}

fn copy_printable_ascii(src: &[u8], max_len: usize) -> String {
    let mut out = String::with_capacity(src.len().min(max_len));
    for &b in src {
        if b == 0 || out.len() >= max_len {
            break;
        }
        if (0x20..=0x7e).contains(&b) {
            out.push(b as char);
        }
    }
    out
}

/// Strictly bounds-checked IEEE 802.1AB LLDP parser (zero panics on any 0..4096B slice).
pub fn lldp_parse(buf: &[u8]) -> Result<LldpInfo, MeshError> {
    if buf.len() < 14 {
        return Err(MeshError::Parse);
    }
    let mut out = LldpInfo::default();
    let mut off = 0usize;

    while off + 2 <= buf.len() {
        let hdr = u16::from_be_bytes([buf[off], buf[off + 1]]);
        let ty = ((hdr >> 9) & 0x7f) as u8;
        let tlen = (hdr & 0x01ff) as usize;
        off += 2;
        if off.checked_add(tlen).is_none_or(|end| end > buf.len()) {
            return Err(MeshError::Parse);
        }
        let val = &buf[off..off + tlen];
        off += tlen;

        match ty {
            0 => break,
            1 if tlen >= 2 => {
                if val[0] == 4 && tlen == 7 {
                    let mut m = [0u8; 6];
                    m.copy_from_slice(&val[1..7]);
                    if is_valid_unicast_mac(&m) {
                        out.chassis_mac = Some(m);
                    }
                }
            }
            2 if tlen >= 2 => {
                if val[0] == 3 && tlen == 7 {
                    let mut m = [0u8; 6];
                    m.copy_from_slice(&val[1..7]);
                    if is_valid_unicast_mac(&m) {
                        out.port_mac = Some(m);
                    }
                } else if val[0] == 5 || val[0] == 7 {
                    out.port_ifname = copy_printable_ascii(&val[1..], 31);
                }
            }
            3 if tlen == 2 => {
                out.ttl_sec = Some(u16::from_be_bytes([val[0], val[1]]));
            }
            5 if tlen > 0 => {
                out.sys_name = copy_printable_ascii(val, 63);
            }
            6 if tlen > 0 => {
                out.sys_descr = copy_printable_ascii(val, 127);
            }
            8 if tlen >= 6 => {
                let alen = val[0];
                let sub = val[1];
                if sub == 1 && alen == 5 && tlen >= 6 && out.mgmt_ipv4.is_empty() {
                    out.mgmt_ipv4 = format!("{}.{}.{}.{}", val[2], val[3], val[4], val[5]);
                } else if sub == 2 && alen == 17 && tlen >= 18 && out.mgmt_ipv6.is_empty() {
                    out.mgmt_ipv6 = format!(
                        "{:02x}{:02x}:{:02x}{:02x}:{:02x}{:02x}:{:02x}{:02x}:{:02x}{:02x}:{:02x}{:02x}:{:02x}{:02x}:{:02x}{:02x}",
                        val[2], val[3], val[4], val[5], val[6], val[7], val[8], val[9],
                        val[10], val[11], val[12], val[13], val[14], val[15], val[16], val[17]
                    );
                }
            }
            127 if tlen >= 4 => {
                if val[..3] == AIMESH_OUI {
                    out.has_aimesh_oui = true;
                    out.aimesh_subtype = val[3];
                    let blen = (tlen - 4).min(64);
                    out.aimesh_info = val[4..4 + blen].to_vec();
                }
            }
            _ => {}
        }
    }

    if (out.chassis_mac.is_none() && out.port_mac.is_none()) || out.ttl_sec.is_none() {
        return Err(MeshError::Parse);
    }
    Ok(out)
}

fn lldp_put_tlv(out: &mut Vec<u8>, ty: u8, val: &[u8]) -> Result<(), MeshError> {
    if val.len() > 511 {
        return Err(MeshError::NoSpc);
    }
    let hdr = (((ty & 0x7f) as u16) << 9) | (val.len() as u16);
    out.extend_from_slice(&hdr.to_be_bytes());
    out.extend_from_slice(val);
    Ok(())
}

/// Builds an IEEE 802.1AB LLDPDU payload (without Ethernet header).
#[allow(clippy::too_many_arguments)]
pub fn lldp_build(
    chassis_mac: &[u8; 6],
    port_ifname: Option<&str>,
    ttl_sec: u16,
    sys_name: Option<&str>,
    sys_descr: Option<&str>,
    opt_ipv4: Option<[u8; 4]>,
    opt_org: Option<([u8; 3], u8, &[u8])>,
) -> Result<Vec<u8>, MeshError> {
    let mut out = Vec::with_capacity(128);

    // TLV 1: Chassis ID (MAC address, subtype 4)
    let mut c = [0u8; 7];
    c[0] = 4;
    c[1..7].copy_from_slice(chassis_mac);
    lldp_put_tlv(&mut out, 1, &c)?;

    // TLV 2: Port ID
    if let Some(ifn) = port_ifname.filter(|s| !s.is_empty()) {
        let b = ifn.as_bytes();
        let take = b.len().min(31);
        let mut p = Vec::with_capacity(1 + take);
        p.push(5); // Interface name
        p.extend_from_slice(&b[..take]);
        lldp_put_tlv(&mut out, 2, &p)?;
    } else {
        let mut p = [0u8; 7];
        p[0] = 3; // MAC address
        p[1..7].copy_from_slice(chassis_mac);
        lldp_put_tlv(&mut out, 2, &p)?;
    }

    // TLV 3: TTL
    lldp_put_tlv(&mut out, 3, &ttl_sec.to_be_bytes())?;

    if let Some(name) = sys_name.filter(|s| !s.is_empty()) {
        let b = name.as_bytes();
        lldp_put_tlv(&mut out, 5, &b[..b.len().min(63)])?;
    }
    if let Some(descr) = sys_descr.filter(|s| !s.is_empty()) {
        let b = descr.as_bytes();
        lldp_put_tlv(&mut out, 6, &b[..b.len().min(127)])?;
    }
    if let Some(ip4) = opt_ipv4 {
        let mut m = [0u8; 12];
        m[0] = 5;
        m[1] = 1; // IPv4
        m[2..6].copy_from_slice(&ip4);
        m[6] = 2; // ifIndex
        m[10] = 1;
        lldp_put_tlv(&mut out, 8, &m)?;
    }
    if let Some((oui, subtype, body)) = opt_org {
        if body.len() > 64 {
            return Err(MeshError::NoSpc);
        }
        let mut v = Vec::with_capacity(4 + body.len());
        v.extend_from_slice(&oui);
        v.push(subtype);
        v.extend_from_slice(body);
        lldp_put_tlv(&mut out, 127, &v)?;
    }

    // End of LLDPDU
    lldp_put_tlv(&mut out, 0, &[])?;
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lldp_build_parse_roundtrip_with_aimesh_org_tlv() {
        let mac = [0x02, 0x5a, 0x4d, 0x10, 0x20, 0x30];
        let pdu = lldp_build(
            &mac,
            Some("br-lan"),
            120,
            Some("FerroOS-G100S"),
            Some("FerroOS ZMesh Controller"),
            Some([192, 168, 10, 1]),
            Some((AIMESH_OUI, 0x01, b"RT-AX88U")),
        )
        .unwrap();

        let info = lldp_parse(&pdu).unwrap();
        assert_eq!(info.chassis_mac, Some(mac));
        assert_eq!(info.port_ifname, "br-lan");
        assert_eq!(info.ttl_sec, Some(120));
        assert_eq!(info.sys_name, "FerroOS-G100S");
        assert_eq!(info.sys_descr, "FerroOS ZMesh Controller");
        assert_eq!(info.mgmt_ipv4, "192.168.10.1");
        assert!(info.has_aimesh_oui);
        assert_eq!(info.aimesh_subtype, 0x01);
        assert_eq!(info.aimesh_info, b"RT-AX88U");
    }

    #[test]
    fn lldp_fuzz_and_truncation_zero_panics() {
        let mac = [0x02, 0x5a, 0x4d, 0x10, 0x20, 0x30];
        let valid = lldp_build(&mac, None, 120, Some("A"), None, None, None).unwrap();
        for cut in 0..valid.len() {
            let _ = lldp_parse(&valid[..cut]);
        }
        let mut lcg = 0xfeed_face_cafe_beefu64;
        for len in [0usize, 1, 13, 14, 15, 64, 512, 4096] {
            let mut buf = vec![0u8; len];
            for b in &mut buf {
                lcg = lcg.wrapping_mul(6364136223846793005).wrapping_add(1);
                *b = (lcg >> 56) as u8;
            }
            let _ = lldp_parse(&buf);
        }
    }
}
