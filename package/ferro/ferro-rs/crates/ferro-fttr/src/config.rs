// SPDX-License-Identifier: GPL-2.0-only
//! Pure-Rust UCI configuration parser for `/etc/config/zte_fttr` (zero `libuci`).

use std::path::Path;

use ferro_common::uci::UciPackage;

use crate::types::{DriftMode, FttrConfig, FttrContext, UrxProfile, FTTR_MAX_ONUS};
use crate::zx201::parse_gpon_sn;

/// C `atoi`-compatible prefix integer parser matching `zte_fttrd.c`.
fn parse_c_int(s: &str) -> i32 {
    let t = s.trim_start();
    let (neg, rest) = if let Some(r) = t.strip_prefix('-') {
        (true, r)
    } else if let Some(r) = t.strip_prefix('+') {
        (false, r)
    } else {
        (false, t)
    };
    let digits: String = rest
        .chars()
        .take_while(|c| c.is_ascii_digit())
        .collect();
    let v = digits.parse::<i64>().unwrap_or(0);
    if neg {
        (-v).clamp(i32::MIN as i64, i32::MAX as i64) as i32
    } else {
        v.clamp(i32::MIN as i64, i32::MAX as i64) as i32
    }
}

/// Parses a `UciPackage` into `ctx.cfg` and populates up to 32 `config onu` slots.
pub fn apply_uci_package(pkg: &UciPackage, ctx: &mut FttrContext) {
    ctx.cfg = FttrConfig::default();

    for sec in pkg.sections() {
        if sec.stype() == "fttr" {
            if let Some(v) = sec.get("enabled") {
                ctx.cfg.enabled = parse_c_int(v) != 0;
            }
            if let Some(v) = sec.get("auth_mode") {
                ctx.cfg.auto_auth = v != "whitelist";
            }
            if let Some(v) = sec.get("hairpin") {
                ctx.cfg.hairpin = parse_c_int(v) != 0;
            }
            if let Some(v) = sec.get("rogue_detect") {
                ctx.cfg.rogue_detect = parse_c_int(v) != 0;
            }
            if let Some(v) = sec.get("drift_control") {
                ctx.cfg.drift_mode = match v {
                    "auto" => DriftMode::Auto,
                    "monitor" => DriftMode::Monitor,
                    other => {
                        if parse_c_int(other) != 0 {
                            DriftMode::On
                        } else {
                            DriftMode::Off
                        }
                    }
                };
            }
            if let Some(v) = sec.get("drift_control_limit") {
                let n = parse_c_int(v);
                if (2..=16).contains(&n) {
                    ctx.cfg.drift_limit = n as u8;
                }
            }
            if let Some(v) = sec.get("drift_control_interval") {
                let n = parse_c_int(v);
                if (100..=10_000).contains(&n) {
                    ctx.cfg.drift_interval_ms = n as u16;
                }
            }
            if let Some(v) = sec.get("guaranteed_mbps") {
                ctx.cfg.guaranteed_mbps = parse_c_int(v) as u32;
            }
            if let Some(v) = sec.get("max_mbps") {
                ctx.cfg.max_mbps = parse_c_int(v) as u32;
            }
            if let Some(v) = sec.get("urx_profile") {
                ctx.cfg.urx_profile = match v {
                    "stock" => UrxProfile::Stock,
                    "legacy" => UrxProfile::Legacy,
                    _ => UrxProfile::Auto,
                };
            }
            if let Some(v) = sec.get("iptv_vlan") {
                ctx.cfg.iptv_vlan = parse_c_int(v) as u16;
            }
        } else if sec.stype() == "onu" {
            let Some(sn) = sec.get("sn") else {
                continue;
            };
            if sn.len() < 8 {
                continue;
            }
            for i in 0..FTTR_MAX_ONUS {
                let is_match = ctx.onus[i].present && ctx.onus[i].sn == sn;
                let is_empty = !ctx.onus[i].present;
                if !is_match && !is_empty {
                    continue;
                }
                let o = &mut ctx.onus[i];
                if !o.present {
                    o.present = true;
                    o.onu_id = i as u8;
                    o.omci_gem = i as u16;
                    o.data_gem = 0x0100u16 + i as u16;
                    o.alloc_id = 0x0100u16 + i as u16;
                    o.omci_anig = 0x8001u16;
                    o.sn = sn.chars().take(16).collect();
                    o.raw_sn = parse_gpon_sn(&o.sn);
                    o.model = "ZTE-FTTR-ONU".to_string();
                }
                if let Some(al) = sec.get("alias") {
                    if !al.is_empty() {
                        o.alias = al.chars().take(63).collect();
                    }
                }
                o.whitelisted = match sec.get("whitelisted") {
                    None => true,
                    Some(wl) => parse_c_int(wl) != 0,
                };
                break;
            }
        }
    }
}

/// Loads `<root>/etc/config/zte_fttr` via `ferro_common::uci::UciPackage`.
pub fn load_uci_config(root: &Path, ctx: &mut FttrContext) {
    match UciPackage::load(root, "zte_fttr") {
        Ok(pkg) => apply_uci_package(&pkg, ctx),
        Err(_) => {
            ctx.cfg = FttrConfig::default();
        }
    }
}

/// Reloads UCI config while enforcing the startup-only `urx_profile` invariant.
///
/// Returns `true` if `urx_profile` changed while `enabled` is true (caller MUST
/// keep the active `urx_profile` and signal `UBUS_STATUS_NOT_SUPPORTED` so
/// `/etc/init.d/zte-fttrd reload` triggers a clean restart).
pub fn reload_uci_config(root: &Path, ctx: &mut FttrContext) -> bool {
    let old_profile = ctx.cfg.urx_profile;
    load_uci_config(root, ctx);
    let restart_needed = ctx.cfg.enabled && ctx.cfg.urx_profile != old_profile;
    ctx.cfg.urx_profile = old_profile;
    restart_needed
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::{MockClock, MockSysfsIo};
    use std::fs;
    use std::sync::Arc;

    fn make_ctx(dir: &Path) -> FttrContext {
        FttrContext::new(
            Arc::new(MockClock::new(100)),
            Arc::new(MockSysfsIo::new(dir)),
        )
    }

    #[test]
    fn parse_default_and_full_uci_config_with_32_onus() {
        let dir = std::env::temp_dir().join(format!("ferro_fttr_cfg_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(dir.join("etc/config")).unwrap();

        let mut uci = String::from(
            "\
config fttr 'global'
\toption enabled '1'
\toption auth_mode 'whitelist'
\toption hairpin '0'
\toption rogue_detect '0'
\toption drift_control 'monitor'
\toption drift_control_limit '12'
\toption drift_control_interval '250'
\toption guaranteed_mbps '200'
\toption max_mbps '2000'
\toption urx_profile 'legacy'
\toption iptv_vlan '43'
",
        );
        for i in 0..35usize {
            uci.push_str(&format!(
                "\nconfig onu 'onu{i}'\n\toption sn 'ZTEG{:08X}'\n\toption alias 'Room-{i}'\n\toption whitelisted '{}'\n",
                i + 1,
                if i % 2 == 0 { 1 } else { 0 }
            ));
        }
        fs::write(dir.join("etc/config/zte_fttr"), &uci).unwrap();

        let mut ctx = make_ctx(&dir);
        load_uci_config(&dir, &mut ctx);
        assert!(ctx.cfg.enabled);
        assert!(!ctx.cfg.auto_auth);
        assert!(!ctx.cfg.hairpin);
        assert!(!ctx.cfg.rogue_detect);
        assert_eq!(ctx.cfg.drift_mode, DriftMode::Monitor);
        assert_eq!(ctx.cfg.drift_limit, 12);
        assert_eq!(ctx.cfg.drift_interval_ms, 250);
        assert_eq!(ctx.cfg.guaranteed_mbps, 200);
        assert_eq!(ctx.cfg.max_mbps, 2000);
        assert_eq!(ctx.cfg.urx_profile, UrxProfile::Legacy);
        assert_eq!(ctx.cfg.iptv_vlan, 43);

        // Strictly capped at 32 ONUs with exact GEM / Alloc-ID mapping
        for i in 0..FTTR_MAX_ONUS {
            let o = &ctx.onus[i];
            assert!(o.present);
            assert_eq!(o.onu_id, i as u8);
            assert_eq!(o.omci_gem, i as u16);
            assert_eq!(o.data_gem, 0x0100 + i as u16);
            assert_eq!(o.alloc_id, 0x0100 + i as u16);
            assert_eq!(o.omci_anig, 0x8001);
            assert_eq!(o.sn, format!("ZTEG{:08X}", i + 1));
            assert_eq!(o.alias, format!("Room-{i}"));
            assert_eq!(o.whitelisted, i % 2 == 0);
            assert_eq!(o.raw_sn, [b'Z', b'T', b'E', b'G', 0, 0, 0, (i + 1) as u8]);
        }

        // Reload with changed urx_profile while enabled must keep old profile and request restart
        let uci2 = uci.replace("option urx_profile 'legacy'", "option urx_profile 'stock'");
        fs::write(dir.join("etc/config/zte_fttr"), &uci2).unwrap();
        assert!(reload_uci_config(&dir, &mut ctx));
        assert_eq!(ctx.cfg.urx_profile, UrxProfile::Legacy);

        // Reload with changed urx_profile while disabled must NOT request restart
        let uci3 = uci2.replace("option enabled '1'", "option enabled '0'");
        fs::write(dir.join("etc/config/zte_fttr"), &uci3).unwrap();
        assert!(!reload_uci_config(&dir, &mut ctx));
        assert!(!ctx.cfg.enabled);
        assert_eq!(ctx.cfg.urx_profile, UrxProfile::Legacy);

        // Out-of-bounds drift limit / interval keep defaults
        let uci4 = "\
config fttr 'global'
\toption enabled '0'
\toption drift_control '1'
\toption drift_control_limit '1'
\toption drift_control_interval '50'
";
        fs::write(dir.join("etc/config/zte_fttr"), uci4).unwrap();
        load_uci_config(&dir, &mut ctx);
        assert_eq!(ctx.cfg.drift_mode, DriftMode::On);
        assert_eq!(ctx.cfg.drift_limit, 8);
        assert_eq!(ctx.cfg.drift_interval_ms, 100);

        let _ = fs::remove_dir_all(&dir);
    }
}
