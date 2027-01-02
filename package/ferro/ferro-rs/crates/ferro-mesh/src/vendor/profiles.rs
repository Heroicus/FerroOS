// SPDX-License-Identifier: GPL-2.0-only
//! Declarative device profiles embedded via `include_str!` with runtime
//! override support from `/usr/share/zmesh/profiles/*.json`.

use std::fs;
use std::path::Path;

use super::{json_escape, parse_json, Dialect, JsonVal, VendorError};

pub const DEFAULT_PROFILE_DIR: &str = "/usr/share/zmesh/profiles";

pub const EMBEDDED_PROFILES: &[(&str, &str)] = &[
    (
        "embedded://generic_openwrt.json",
        include_str!("profiles/generic_openwrt.json"),
    ),
    (
        "embedded://mtk_mtwifi_generic.json",
        include_str!("profiles/mtk_mtwifi_generic.json"),
    ),
    (
        "embedded://qca_qsdk_generic.json",
        include_str!("profiles/qca_qsdk_generic.json"),
    ),
    (
        "embedded://qwrt_qcom_qsdk12.json",
        include_str!("profiles/qwrt_qcom_qsdk12.json"),
    ),
    (
        "embedded://qwrt_unified.json",
        include_str!("profiles/qwrt_unified.json"),
    ),
];

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeviceProfile {
    pub id: String,
    pub vendor: String,
    pub model: String,
    pub dialect: Dialect,
    pub bridge: String,
    pub preempt_stop: String,
    pub preempt_protect: String,
    pub quirks: String,
    pub rssi_offset_db: i8,
    pub source_path: String,
}

impl DeviceProfile {
    /// Parse a declarative profile JSON document with strict schema checks.
    pub fn parse_json(raw: &str, source_path: &str) -> Result<Self, VendorError> {
        let val = parse_json(raw).map_err(|_| VendorError::Parse)?;
        let id = val
            .get_str("id")
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or(VendorError::Parse)?;
        let vendor = val.get_str("vendor").unwrap_or("").to_string();
        let model = val.get_str("model").unwrap_or("").to_string();
        let dialect = val
            .get_str("dialect")
            .map(|name| match name.trim().to_ascii_lowercase().as_str() {
                "mtwifi" => Dialect::MtwifiLogan,
                "qcawifi" => Dialect::QcawifiCfg80211,
                other => Dialect::from_name(other),
            })
            .unwrap_or(Dialect::None);
        let bridge = val.get_str("bridge").unwrap_or("br-lan").to_string();
        let preempt_stop = val.get_str("preempt_stop").unwrap_or("").to_string();
        let preempt_protect = val.get_str("preempt_protect").unwrap_or("").to_string();
        let quirks = val.get_str("quirks").unwrap_or("").to_string();
        let rssi_offset_db = match val.get("rssi_offset_db") {
            Some(JsonVal::Int(v)) => (*v).clamp(-12, 12) as i8,
            Some(JsonVal::Str(s)) => s.trim().parse::<i64>().unwrap_or(0).clamp(-12, 12) as i8,
            _ => 0,
        };

        Ok(Self {
            id: id.to_string(),
            vendor,
            model,
            dialect,
            bridge,
            preempt_stop,
            preempt_protect,
            quirks,
            rssi_offset_db,
            source_path: source_path.to_string(),
        })
    }

    pub fn has_quirk(&self, quirk: &str) -> bool {
        self.quirks.split(',').any(|q| q.trim() == quirk)
    }

    pub fn to_ir(&self) -> crate::ir::DeviceProfile {
        crate::ir::DeviceProfile {
            id: self.id.clone(),
            vendor: self.vendor.clone(),
            model: self.model.clone(),
            dialect: self.dialect,
            bridge: self.bridge.clone(),
            preempt_stop: self.preempt_stop.clone(),
            preempt_protect: self.preempt_protect.clone(),
            quirks: self.quirks.clone(),
            source_path: self.source_path.clone(),
            rssi_offset_db: self.rssi_offset_db,
        }
    }

    pub fn to_json_fragment(&self) -> String {
        format!(
            "{{\"id\":\"{}\",\"vendor\":\"{}\",\"model\":\"{}\",\"dialect\":\"{}\",\"bridge\":\"{}\",\"rssi_offset_db\":{},\"preempt_stop\":\"{}\",\"quirks\":\"{}\"}}",
            json_escape(&self.id),
            json_escape(&self.vendor),
            json_escape(&self.model),
            self.dialect.as_str(),
            json_escape(&self.bridge),
            self.rssi_offset_db,
            json_escape(&self.preempt_stop),
            json_escape(&self.quirks),
        )
    }
}

#[derive(Debug, Clone, Default)]
pub struct ProfileStore {
    profiles: Vec<DeviceProfile>,
}

impl ProfileStore {
    /// Load all 5 compile-time embedded profiles.
    pub fn load_embedded() -> Result<Self, VendorError> {
        let mut store = Self {
            profiles: Vec::with_capacity(EMBEDDED_PROFILES.len()),
        };
        for &(src, content) in EMBEDDED_PROFILES {
            let prof = DeviceProfile::parse_json(content, src)?;
            store.upsert(prof);
        }
        Ok(store)
    }

    /// Load embedded profiles first, then apply runtime `*.json` overrides from `dir`.
    pub fn load_with_override_dir(dir: &Path) -> Result<Self, VendorError> {
        let mut store = Self::load_embedded()?;
        store.scan_override_dir(dir);
        Ok(store)
    }

    /// Load embedded profiles with runtime overrides from `/usr/share/zmesh/profiles`.
    pub fn load_default() -> Result<Self, VendorError> {
        Self::load_with_override_dir(Path::new(DEFAULT_PROFILE_DIR))
    }

    /// Insert or override a profile by `id` (runtime files override embedded defaults).
    pub fn upsert(&mut self, prof: DeviceProfile) {
        if let Some(existing) = self.profiles.iter_mut().find(|p| p.id == prof.id) {
            *existing = prof;
        } else {
            self.profiles.push(prof);
        }
    }

    /// Scan `dir` for `*.json` files (sorted deterministically by filename) and upsert valid profiles.
    pub fn scan_override_dir(&mut self, dir: &Path) -> usize {
        let Ok(rd) = fs::read_dir(dir) else {
            return 0;
        };
        let mut entries: Vec<_> = rd
            .filter_map(|e| e.ok())
            .map(|e| e.path())
            .filter(|p| {
                p.file_name()
                    .and_then(|n| n.to_str())
                    .map(|n| !n.starts_with('.') && n.ends_with(".json"))
                    .unwrap_or(false)
            })
            .collect();
        entries.sort();

        let mut loaded = 0usize;
        for path in entries {
            let Ok(raw) = fs::read_to_string(&path) else {
                continue;
            };
            if raw.len() > 16384 {
                continue;
            }
            let src = path.to_string_lossy().to_string();
            if let Ok(prof) = DeviceProfile::parse_json(&raw, &src) {
                self.upsert(prof);
                loaded += 1;
            }
        }
        loaded
    }

    pub fn find(&self, id: &str) -> Option<&DeviceProfile> {
        self.profiles.iter().find(|p| p.id == id)
    }

    pub fn all(&self) -> &[DeviceProfile] {
        &self.profiles
    }

    pub fn len(&self) -> usize {
        self.profiles.len()
    }

    pub fn is_empty(&self) -> bool {
        self.profiles.is_empty()
    }

    pub fn to_json_array(&self) -> String {
        let mut out = String::from("[");
        for (i, p) in self.profiles.iter().enumerate() {
            if i > 0 {
                out.push(',');
            }
            out.push_str(&p.to_json_fragment());
        }
        out.push(']');
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn embedded_profiles_all_five_valid_and_complete() {
        let store = ProfileStore::load_embedded().expect("embedded profiles must parse");
        assert_eq!(store.len(), 5);

        let expected = [
            ("generic_openwrt_nl80211", "OpenWrt", Dialect::Nl80211),
            ("mtk_mtwifi_generic", "MediaTek", Dialect::MtwifiLogan),
            ("qca_qsdk_generic", "Qualcomm", Dialect::QcawifiCfg80211),
            ("qwrt_qcom_qsdk12", "QWRT-Qualcomm", Dialect::QcawifiCfg80211),
            ("qwrt_unified", "QWRT-MultiSoC", Dialect::QcawifiCfg80211),
        ];

        for &(id, vendor, dialect) in &expected {
            let p = store.find(id).expect("missing embedded profile");
            assert_eq!(p.vendor, vendor);
            assert_eq!(p.dialect, dialect);
            assert_eq!(p.bridge, "br-lan");
            assert!(!p.model.is_empty());
            assert!(!p.preempt_stop.is_empty());
            assert!(!p.preempt_protect.is_empty());
            assert!(!p.quirks.is_empty());
        }

        let unified = store.find("qwrt_unified").unwrap();
        assert!(unified.has_quirk("ppe_safe_loop_guard"));
        assert!(unified.has_quirk("af_unix_hostapd_fastpath"));
    }

    #[test]
    fn runtime_override_replaces_embedded_and_adds_custom_profile() {
        let tmp_dir = std::env::temp_dir().join(format!(
            "ferro_mesh_prof_test_{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&tmp_dir);
        fs::create_dir_all(&tmp_dir).unwrap();

        fs::write(
            tmp_dir.join("qwrt_unified.json"),
            r#"{
                "id": "qwrt_unified",
                "vendor": "QWRT-Custom",
                "model": "Overridden Model",
                "dialect": "nl80211",
                "bridge": "br-mesh",
                "rssi_offset_db": 25
            }"#,
        )
        .unwrap();
        fs::write(
            tmp_dir.join("custom_vendor.json"),
            r#"{
                "id": "custom_vendor_x",
                "vendor": "Acme",
                "model": "AX9000",
                "dialect": "brcm_wl",
                "bridge": "br-lan",
                "rssi_offset_db": -99
            }"#,
        )
        .unwrap();
        // Invalid JSON should be ignored safely without breaking other profiles
        fs::write(tmp_dir.join("broken.json"), "{not-valid-json").unwrap();

        let store = ProfileStore::load_with_override_dir(&tmp_dir).unwrap();
        assert_eq!(store.len(), 6);

        let ov = store.find("qwrt_unified").unwrap();
        assert_eq!(ov.vendor, "QWRT-Custom");
        assert_eq!(ov.dialect, Dialect::Nl80211);
        assert_eq!(ov.bridge, "br-mesh");
        assert_eq!(ov.rssi_offset_db, 12); // clamped to +12

        let custom = store.find("custom_vendor_x").unwrap();
        assert_eq!(custom.dialect, Dialect::BrcmWl);
        assert_eq!(custom.rssi_offset_db, -12); // clamped to -12

        let arr = store.to_json_array();
        assert!(arr.contains("\"custom_vendor_x\""));
        assert!(arr.contains("\"Overridden Model\""));

        let _ = fs::remove_dir_all(&tmp_dir);
    }

    #[test]
    fn rejects_missing_id_or_malformed_json() {
        assert!(DeviceProfile::parse_json("{}", "test").is_err());
        assert!(DeviceProfile::parse_json("{\"id\":\"\"}", "test").is_err());
        assert!(DeviceProfile::parse_json("not json", "test").is_err());
    }
}
