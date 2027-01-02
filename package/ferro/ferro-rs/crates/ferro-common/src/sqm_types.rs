// SPDX-License-Identifier: GPL-2.0-only
//! Hardware-free SQM configuration defaults, shaper mode enum, and autorate
//! state parser shared between FerroOS core and platform SQM crates.

/// Canonical SQM v2 default constants (aligned with `sqm-npu.config`).
pub const DEFAULT_ECN_CE_MARK: bool = true;
pub const DEFAULT_ECN_CIR_PCT: u32 = 94;
pub const DEFAULT_ELEPHANT_MB: u32 = 128;
pub const DEFAULT_AUTORATE_INC_MS: u32 = 4;
pub const DEFAULT_AUTORATE_DEC_MS: u32 = 10;
pub const DEFAULT_AUTORATE_MIN_PCT: u32 = 35;
pub const DEFAULT_AUTORATE_MAX_PCT: u32 = 100;
pub const DEFAULT_ALLOW_OVER_BASE: bool = false;
pub const DEFAULT_DL_SHAPER_MODE: &str = "hybrid_ecn";
pub const DEFAULT_AUTORATE_REFLECTORS: &str = "223.5.5.5 119.29.29.29 114.114.114.114";

/// Downlink shaper mode (`option dl_shaper_mode`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DlShaperMode {
    /// Default: PLCR 4095 trTCM with Q0-Q2 bypass, 12 ms CBS, and L4S ECN CE marking.
    HybridEcn,
    /// Egress TM scheduler shaping (`SSCH`/`WOE_SCH`, legacy `dl_pipe_mode='ssch'`).
    EgressTm,
    /// Pure PLCR 4095 shaping without ECN CE marking.
    PlcrOnly,
}

impl DlShaperMode {
    pub fn as_str(self) -> &'static str {
        match self {
            DlShaperMode::HybridEcn => "hybrid_ecn",
            DlShaperMode::EgressTm => "egress_tm",
            DlShaperMode::PlcrOnly => "plcr_only",
        }
    }

    pub fn as_kernel_u32(self) -> u32 {
        match self {
            DlShaperMode::HybridEcn => 0,
            DlShaperMode::EgressTm => 1,
            DlShaperMode::PlcrOnly => 2,
        }
    }

    pub fn legacy_dl_pipe_mode_str(self) -> &'static str {
        if self.uses_plcr() {
            "plcr"
        } else {
            "ssch"
        }
    }

    pub fn uses_plcr(self) -> bool {
        matches!(self, DlShaperMode::HybridEcn | DlShaperMode::PlcrOnly)
    }

    pub fn effective_ecn_ce_mark(self, uci_ecn_ce_mark: bool) -> bool {
        match self {
            DlShaperMode::HybridEcn => uci_ecn_ce_mark,
            DlShaperMode::EgressTm | DlShaperMode::PlcrOnly => false,
        }
    }

    pub fn parse_opt(raw: &str) -> Option<Self> {
        let s = raw.trim();
        if s.eq_ignore_ascii_case("hybrid_ecn") || s.eq_ignore_ascii_case("hybrid") {
            Some(DlShaperMode::HybridEcn)
        } else if s.eq_ignore_ascii_case("egress_tm") || s.eq_ignore_ascii_case("ssch") {
            Some(DlShaperMode::EgressTm)
        } else if s.eq_ignore_ascii_case("plcr_only") {
            Some(DlShaperMode::PlcrOnly)
        } else {
            None
        }
    }
}

/// Truncate a string cleanly to at most `max_bytes` bytes on a UTF-8 char boundary.
pub fn truncate_utf8(s: &str, max_bytes: usize) -> String {
    if s.len() <= max_bytes {
        return s.to_string();
    }
    let mut cut = max_bytes;
    while cut > 0 && !s.is_char_boundary(cut) {
        cut -= 1;
    }
    s[..cut].to_string()
}

/// Parsed snapshot of `/tmp/run/sqm-npu-autorate.state`.
#[derive(Clone, Debug)]
pub struct AutorateState {
    pub running: bool,
    pub state: String,
    pub load_pct: u32,
    pub ul_load_pct: u32,
    pub dl_load_pct: u32,
    pub ach_kbps: u32,
    pub ul_kbps: u32,
    pub dl_kbps: u32,
    pub ceiling_mem_kbps: u32,
    pub rtt_ms: f64,
    pub base_ms: f64,
    pub delta_ms: f64,
    pub ul_qlen: u32,
    pub dl_qlen: u32,
    pub seddr: bool,
}

impl Default for AutorateState {
    fn default() -> Self {
        Self {
            running: false,
            state: "idle".to_string(),
            load_pct: 0,
            ul_load_pct: 0,
            dl_load_pct: 0,
            ach_kbps: 0,
            ul_kbps: 0,
            dl_kbps: 0,
            ceiling_mem_kbps: 0,
            rtt_ms: 0.0,
            base_ms: 0.0,
            delta_ms: 0.0,
            ul_qlen: 0,
            dl_qlen: 0,
            seddr: false,
        }
    }
}

/// Parse single-line key=value autorate telemetry state text.
pub fn parse_autorate_state(line: &str) -> AutorateState {
    let mut st = AutorateState::default();
    let first_line = line.lines().next().unwrap_or("");
    for tok in first_line.split_whitespace() {
        let Some((k, v)) = tok.split_once('=') else {
            continue;
        };
        match k {
            "running" => st.running = v.parse::<i32>().unwrap_or(0) != 0,
            "state" => st.state = truncate_utf8(v, 31),
            "load_pct" => st.load_pct = v.parse::<u32>().unwrap_or(0),
            "ul_load_pct" => st.ul_load_pct = v.parse::<u32>().unwrap_or(0),
            "dl_load_pct" => st.dl_load_pct = v.parse::<u32>().unwrap_or(0),
            "ach_kbps" => st.ach_kbps = v.parse::<u32>().unwrap_or(0),
            "ul_kbps" => st.ul_kbps = v.parse::<u32>().unwrap_or(0),
            "dl_kbps" => st.dl_kbps = v.parse::<u32>().unwrap_or(0),
            "ceiling_mem_kbps" => st.ceiling_mem_kbps = v.parse::<u32>().unwrap_or(0),
            "rtt_ms" => st.rtt_ms = v.parse::<f64>().unwrap_or(0.0),
            "base_ms" => st.base_ms = v.parse::<f64>().unwrap_or(0.0),
            "delta_ms" => st.delta_ms = v.parse::<f64>().unwrap_or(0.0),
            "ul_qlen" => st.ul_qlen = v.parse::<u32>().unwrap_or(0),
            "dl_qlen" => st.dl_qlen = v.parse::<u32>().unwrap_or(0),
            "seddr" => st.seddr = v.parse::<i32>().unwrap_or(0) != 0,
            _ => {}
        }
    }
    st
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_dl_shaper_mode_and_autorate() {
        assert_eq!(DlShaperMode::parse_opt("hybrid_ecn"), Some(DlShaperMode::HybridEcn));
        assert_eq!(DlShaperMode::parse_opt("ssch"), Some(DlShaperMode::EgressTm));
        assert_eq!(DlShaperMode::parse_opt("plcr_only"), Some(DlShaperMode::PlcrOnly));
        assert_eq!(DlShaperMode::parse_opt("bad"), None);

        let st = parse_autorate_state("running=1 state=holding ul_kbps=50000 dl_kbps=900000 rtt_ms=12.5 seddr=1");
        assert!(st.running);
        assert_eq!(st.state, "holding");
        assert_eq!(st.ul_kbps, 50_000);
        assert_eq!(st.dl_kbps, 900_000);
        assert!(st.seddr);
        assert_eq!(truncate_utf8("中文测试", 5), "中");
    }
}
