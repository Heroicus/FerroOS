// SPDX-License-Identifier: GPL-2.0-only
//! Core constants, domain state types, clock & sysfs abstractions for `ferro-fttr`.

use std::collections::HashMap;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicI64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use zwrt_olt::bus::{LaserLeaseState, Ux3326I2cBus, Zx279201Bus};

// ============================================================================
// Protocol, Timing & Hardware Constants (100% parity with zte_fttrd.h)
// ============================================================================

pub const FTTR_MAX_ONUS: usize = 32;
pub const FTTR_MAX_UNIS: usize = 4;
pub const UX3326_I2C_ADDR: u16 = 0x60;
pub const UX3326_CAL_SIZE: usize = 1344;
pub const UX3326S_CAL_SIZE: usize = 5744;
pub const UX3326_CAL_MAX: usize = UX3326S_CAL_SIZE;
pub const DEFAULT_CAL_DIR: &str = "/var/run/zte-fttrd";
pub const DEFAULT_UDS_SOCK: &str = "/var/run/ferro-fttr.sock";

pub const FTTR_ONU_STALE_SEC: i64 = 30;
pub const FTTR_LOS_SCANS: u8 = 5;
pub const FTTR_LOS_SCAN_MS: i64 = 1000;
pub const FTTR_DARK_SEC: i64 = 5;
pub const FTTR_GASP_SEC: i64 = 2;
pub const FTTR_ONU_RANGING_SEC: i64 = 10;
pub const FTTR_OMCI_RETRY_SEC: i64 = 6;
pub const FTTR_OMCI_MAX_TRIES: u8 = 5;
pub const FTTR_REREG_TIMEOUTS: u8 = 2;
pub const FTTR_REREG_LOSS_CAP: u8 = 8;
pub const FTTR_OMCI_MAX_UNIS: usize = 8;
pub const FTTR_MAX_ALARMS: usize = 32;
pub const FTTR_MIB_MAX_ENTRIES: usize = 4096;
pub const FTTR_MIB_UBUS_MAX: usize = 512;
pub const FTTR_OMCI_CTRL_Q_SIZE: usize = 16;
pub const FTTR_MAX_RATE_KBPS: u32 = 2_500_000;
pub const FTTR_OLT_EQUIPMENT_ID: &str = "ZWRT-FTTR";

pub const FTTR_FRAME_BITS: i64 = 19440 * 8;
pub const FTTR_TEQD_FRAMES: u32 = 2;
pub const FTTR_EQD_AT_ZERO_M: u32 = 265_300;
pub const FTTR_BURST_GAP: u16 = 0x98;
pub const FTTR_QWIN_CYCLES: u16 = 4;

pub const FTTR_T3_PRERANGED: u8 = 0x77;
pub const FTTR_T3_RANGED: u8 = 0x11;
pub const FTTR_T3_PRERANGED_LEGACY: u8 = 0x28;
pub const FTTR_T3_RANGED_LEGACY: u8 = 0x20;
pub const FTTR_T3_NATIVE: u8 = 0x40;
pub const FTTR_EQD_ADJ_2X: u8 = 1;

pub const FTTR_TUNE_SAMPLE_MS: u32 = 120;
pub const FTTR_TUNE_VERIFY_MS: u32 = 450;
pub const FTTR_TUNE_MAX_ERRORS: u32 = 2;
pub const FTTR_TUNE_BAD_TICKS: u8 = 3;
pub const FTTR_BIP_BURST_THRESH: u32 = 4;
pub const FTTR_RELOCK_CLEAN_SEC: i64 = 60;
pub const FTTR_RELOCK_MIN_SEC: i64 = 30;
pub const FTTR_RELOCK_MAX_SEC: i64 = 600;
pub const FTTR_RELOCK_BRINGUP_SEC: i64 = 60;
pub const FTTR_RELOCK_REJOIN_SEC: i64 = 60;
pub const FTTR_LOST_BURST_WEIGHT: u32 = 8;
pub const FTTR_MAX_RELOCKS: u8 = 3;
pub const FTTR_MAX_RELOCKS_BRINGUP: u8 = 5;
pub const FTTR_MAX_RELOCKS_UNSYNCED: u8 = 6;
pub const FTTR_MAX_RELIGHT_RETRIES: u8 = 6;
pub const FTTR_MAX_LEASE_RECOVERS: u8 = 5;
pub const FTTR_RELOCK_MS: i64 = 300;

pub const FTTR_GARBLED_ROUNDS: u8 = 2;
pub const FTTR_GARBLED_GAP_SEC: i64 = 15;
pub const FTTR_GARBLED_FAST: u8 = 4;
pub const FTTR_GARBLED_GAP_MAX: i64 = 60;
pub const FTTR_GARBLED_MAX: u8 = 12;

pub const FTTR_DRIFT_INTERVAL_MS: u16 = 100;
pub const FTTR_DRIFT_LIMIT: u8 = 8;
pub const FTTR_DRIFT_MAX_NET: i32 = 64;
pub const FTTR_DRIFT_STALE_MS: i64 = 1000;
pub const FTTR_DRIFT_SETTLE_SEC: i64 = 4;
pub const FTTR_DRIFT_HOLD_TICKS: u8 = 3;
pub const FTTR_TUNE_MIN_SEC: i64 = 30;
pub const FTTR_TUNE_MAX_SEC: i64 = 600;

pub const FTTR_LASER_LEASE_MS: u32 = 5000;
pub const FTTR_LASER_LEASE_FEED_MS: i64 = 1000;
pub const FTTR_LASER_LEASE_GAP_MS: i64 = 500;
pub const FTTR_DISCOVERY_BOOST_SEC: i64 = 60;
pub const FTTR_QW_FAST_TICKS: u32 = 3;
pub const FTTR_QW_STEADY_TICKS: u32 = 15;

// ============================================================================
// ZX279201 FPP SPI Word Addresses
// ============================================================================

pub mod reg {
    pub const INIT_STA: u32 = 0x000005;
    pub const SERDES_RST_STA: u32 = 0x000009;
    pub const OPTICAL_STA: u32 = 0x00000a;
    pub const GPIO_OUT: u32 = 0x000038;
    pub const CHIP_ID: u32 = 0x00004c;
    pub const TX_DIS: u32 = 0x004400;
    pub const UX3326_RST_N_BIT: u32 = 1 << 6;

    pub const GPON_RST_HW: u32 = 0x030030;
    pub const GPON_RST_SOFT: u32 = 0x030031;
    pub const GPON_INT_STA: u32 = 0x030032;
    pub const GPON_INT_EN: u32 = 0x030033;
    pub const GPON_INIT_DONE: u32 = 0x030035;
    pub const GREG_XGPON_SEL: u32 = 0x03004a;
    pub const ROGUE_CFG0: u32 = 0x030055;
    pub const ROGUE_RESULT: u32 = 0x030058;
    pub const GIANT_FRAME_EN: u32 = 0x030064;
    pub const OPT_CTRL_CFG: u32 = 0x030065;

    pub const URX_IND_CMD: u32 = 0x030205;
    pub const URX_IND_STA: u32 = 0x030206;
    pub const URX_IND_DATA0: u32 = 0x030207;
    pub const URX_IND_RD: u32 = 1 << 28;
    pub const URX_MEM_ONU_INFO: u32 = 0x0;
    pub const URX_MEM_TCONT: u32 = 0x3;
    pub const URX_MEM_ONU_ALARM: u32 = 0x4;
    pub const URX_ONU_INFO_WORDS: u32 = 24;
    pub const URX_INFO_PLOAM_VLD: u32 = 0x00;
    pub const URX_INFO_PLOAM_ERR: u32 = 0x01;
    pub const URX_INFO_PLOAM_FULL: u32 = 0x02;
    pub const URX_INFO_FEC_ERR_BLK: u32 = 0x05;
    pub const URX_INFO_FEC_ERR_BIT: u32 = 0x06;
    pub const URX_INFO_FEC_COR_BLK: u32 = 0x07;
    pub const URX_INFO_FEC_BLK: u32 = 0x08;
    pub const URX_INFO_DRIFT_POS: u32 = 0x09;
    pub const URX_INFO_DRIFT_NEG: u32 = 0x0a;
    pub const URX_INFO_DRIFT_DOW: u32 = 0x0b;
    pub const URX_INFO_BURST: u32 = 0x0c;
    pub const URX_INFO_BIP: u32 = 0x0d;
    pub const URX_INFO_GEM_HDR: u32 = 0x0f;
    pub const URX_INFO_GEM_BYTES: u32 = 0x10;
    pub const URX_ALARM_LOSI: u32 = 1 << 0;
    pub const URX_ALARM_LOFI: u32 = 1 << 1;
    pub const URX_ALARM_DOWI: u32 = 1 << 2;

    pub const DTX_IND_CMD: u32 = 0x030405;
    pub const DTX_IND_STA: u32 = 0x030406;
    pub const DTX_IND_DATA0: u32 = 0x030407;
    pub const DTX_MEM_ONU: u32 = 0x3;

    pub const URX_DEL_CFG1: u32 = 0x03020c;
    pub const URX_TRDIS: u32 = 0x030220;
    pub const URX_RXCFG: u32 = 0x030221;
    pub const URX_ALARMCFG: u32 = 0x030222;
    pub const URX_DEL_CFG0: u32 = 0x030223;
    pub const URX_WIN_CFG: u32 = 0x030224;
    pub const URX_PONRST: u32 = 0x030225;
    pub const UPPPFDT0: u32 = 0x030226;
    pub const UPPPFDT1: u32 = 0x030227;
    pub const UPPPFDT2: u32 = 0x030228;
    pub const UPPPFDT3: u32 = 0x030229;
    pub const UPPPFDT4: u32 = 0x03022a;
    pub const UPPPFDT5: u32 = 0x03022b;
    pub const UPPPFDTS: u32 = 0x03022c;
    pub const RSSI_TRIG: u32 = 0x03022d;
    pub const URX_PLM_CRC_FIL_EN: u32 = 0x03022f;
    pub const PLOAMU_ERR: u32 = 0x030233;
    pub const PLOAMU_OK: u32 = 0x030234;
    pub const URX_NO_MSG_CNT: u32 = 0x030235;
    pub const URX_INIT_DONE: u32 = 0x030236;
    pub const URX_GASP: u32 = 0x030238;
    pub const URX_RXSTS: u32 = 0x030240;
    pub const URX_PON_201: u32 = 0x030251;
    pub const URX_BIP_ERR: u32 = 0x030270;
    pub const URX_CFG: u32 = 0x030287;
    pub const URX_NBCDR: u32 = 0x03028b;
    pub const URX_OPT_RSTCFG: u32 = 0x030290;
    pub const URX_BCDR_RSTCFG: u32 = 0x030291;
    pub const URX_BCDR_SETCFG: u32 = 0x030292;
    pub const UGTC_BURST_CNT: u32 = 0x0302a0;
    pub const UGTC_ALLOC_CNT: u32 = 0x0302a1;
    pub const UGTC_PLOAM_CNT: u32 = 0x0302a2;
    pub const URX_AES_SM4: u32 = 0x0302bc;

    pub const DTX_TX_CFG: u32 = 0x030400;
    pub const DTX_SUPERCNT: u32 = 0x030401;
    pub const DTX_TX_STA: u32 = 0x030403;
    pub const DTX_PSYNC_CFG: u32 = 0x030410;
    pub const DTX_PONDIS_HWSEL: u32 = 0x030416;
    pub const DGTC_BWM_CNT: u32 = 0x030486;
    pub const PLOAMD_CTRL: u32 = 0x0304a0;
    pub const PLOAMD_DATA0: u32 = 0x0304a1;
    pub const PLOAMD_DATA1: u32 = 0x0304a2;
    pub const PLOAMD_DATA2: u32 = 0x0304a3;
    pub const PLOAMD_STA: u32 = 0x0304a4;

    pub const DBA_BWMCMD: u32 = 0x030a05;
    pub const DBA_BWMST: u32 = 0x030a06;
    pub const DBA_BWMDAT0: u32 = 0x030a07;
    pub const DBA_BWMDAT1: u32 = 0x030a08;
    pub const DBA_CYCMAPA_G: u32 = 0x030a40;
    pub const DBA_CYCMAPB_G: u32 = 0x030a42;
    pub const DBA_CBAC: u32 = 0x030a44;
    pub const DBA_TMCTRL: u32 = 0x030a45;
    pub const DBA_CBAS: u32 = 0x030a80;
    pub const DBA_SWITCH_ACK: u32 = 0x030a82;
    pub const DBA_CPU_CTRL: u32 = 0x030aca;
    pub const DBA_PLOAM_CTRL: u32 = 0x030ad2;
    pub const DBA_PLO_BYTE_G: u32 = 0x030ad4;
    pub const DBA_PLO_BYTE_G2: u32 = 0x030adc;
    pub const DBA_CHS: u32 = 0x030b00;

    pub const URSM_IND_CMD: u32 = 0x040005;
    pub const URSM_IND_STA: u32 = 0x040006;
    pub const URSM_IND_DATA0: u32 = 0x040007;
    pub const RSMCON_0: u32 = 0x040009;
    pub const MOPC_EN: u32 = 0x040313;

    pub const OMCI_CFG_DAH: u32 = 0x050002;
    pub const OMCI_CFG_DAL_SAH: u32 = 0x050003;
    pub const OMCI_CFG_SAL: u32 = 0x050004;
    pub const OMCI_CFG_TPID: u32 = 0x050005;
    pub const ETH_CFG_TPID: u32 = 0x050006;

    pub const PON_SERDES_RATE: u32 = 0x06004c;
    pub const PON_SERDES_PLL: u32 = 0x0600d0;
    pub const PON_SERDES_RX: u32 = 0x0600e4;
    pub const INNER_LINK: u32 = 0x0b0021;
}

// ============================================================================
// Logging Helpers
// ============================================================================

#[inline]
pub fn log_info(msg: &str) {
    println!("zte-fttrd: {msg}");
}

#[inline]
pub fn log_err(msg: &str) {
    eprintln!("zte-fttrd: {msg}");
}

// ============================================================================
// Clock & Sysfs Abstractions (Real Linux + Deterministic Test Fakes)
// ============================================================================

pub trait Clock: Send + Sync {
    fn mono_ms(&self) -> i64;
    fn mono_sec(&self) -> i64 {
        self.mono_ms() / 1000
    }
    fn sleep_us(&self, us: u64);
    fn sleep_ms(&self, ms: u64) {
        self.sleep_us(ms.saturating_mul(1000));
    }
}

#[derive(Debug, Default)]
pub struct SystemClock;

impl Clock for SystemClock {
    fn mono_ms(&self) -> i64 {
        ferro_sys::libc_ffi::monotonic_ms() as i64
    }

    fn sleep_us(&self, us: u64) {
        if us > 0 {
            std::thread::sleep(Duration::from_micros(us));
        }
    }
}

/// Deterministic virtual clock for fast offline unit tests.
#[derive(Debug)]
pub struct MockClock {
    now_us: AtomicI64,
}

impl MockClock {
    pub fn new(initial_sec: i64) -> Self {
        Self {
            now_us: AtomicI64::new(initial_sec.saturating_mul(1_000_000)),
        }
    }

    pub fn advance_us(&self, us: i64) {
        self.now_us.fetch_add(us, Ordering::SeqCst);
    }

    pub fn advance_ms(&self, ms: i64) {
        self.advance_us(ms.saturating_mul(1000));
    }

    pub fn advance_sec(&self, sec: i64) {
        self.advance_us(sec.saturating_mul(1_000_000));
    }

    pub fn set_sec(&self, sec: i64) {
        self.now_us
            .store(sec.saturating_mul(1_000_000), Ordering::SeqCst);
    }

    pub fn now_us(&self) -> i64 {
        self.now_us.load(Ordering::SeqCst)
    }
}

impl Clock for MockClock {
    fn mono_ms(&self) -> i64 {
        self.now_us.load(Ordering::SeqCst) / 1000
    }

    fn sleep_us(&self, us: u64) {
        self.advance_us(us as i64);
    }
}

/// Sysfs, LED, and kernel `fttr_ctrl` I/O abstraction.
pub trait SysfsIo: Send + Sync {
    fn write_fttr_ctrl(&self, val: &str) -> io::Result<()>;
    fn write_sysfs(&self, rel_path: &str, val: &str);
    fn write_sysfs_checked(&self, rel_path: &str, val: &str) -> bool {
        self.write_sysfs(rel_path, val);
        true
    }
    fn leds_muted(&self) -> bool;
    fn sysroot(&self) -> &Path;
}

#[derive(Debug, Clone)]
pub struct RealSysfsIo {
    root: PathBuf,
}

impl RealSysfsIo {
    pub fn new(root: impl Into<PathBuf>) -> Self {
        Self { root: root.into() }
    }

    pub fn live() -> Self {
        Self::new("/")
    }

    fn resolve(&self, abs_path: &str) -> PathBuf {
        if self.root == Path::new("/") {
            PathBuf::from(abs_path)
        } else {
            self.root.join(abs_path.trim_start_matches('/'))
        }
    }
}

impl SysfsIo for RealSysfsIo {
    fn write_fttr_ctrl(&self, val: &str) -> io::Result<()> {
        let spi_dir = self.resolve("/sys/bus/spi/devices");
        let entries = fs::read_dir(&spi_dir)?;
        let mut paths: Vec<PathBuf> = entries
            .flatten()
            .map(|e| e.path().join("fttr_ctrl"))
            .filter(|p| p.exists())
            .collect();
        paths.sort();
        for p in paths {
            if fs::write(&p, val.as_bytes()).is_ok() {
                return Ok(());
            }
        }
        Err(io::Error::new(
            io::ErrorKind::NotFound,
            "fttr_ctrl sysfs node not found",
        ))
    }

    fn write_sysfs(&self, abs_path: &str, val: &str) {
        let _ = self.write_sysfs_checked(abs_path, val);
    }

    fn write_sysfs_checked(&self, abs_path: &str, val: &str) -> bool {
        let mut p = self.resolve(abs_path);
        if abs_path == "/sys/class/leds/green:fttr/brightness" && !p.exists() {
            let olt = self.resolve("/sys/class/leds/green:olt/brightness");
            if olt.exists() {
                p = olt;
            }
        }
        fs::write(p, val.as_bytes()).is_ok()
    }

    fn leds_muted(&self) -> bool {
        self.resolve("/var/run/ferro-led.off").exists()
            || self.resolve("/var/run/zte-leds-muted").exists()
    }

    fn sysroot(&self) -> &Path {
        &self.root
    }
}

/// In-memory mock Sysfs / LED / `fttr_ctrl` sink for host tests.
#[derive(Debug)]
pub struct MockSysfsIo {
    root: PathBuf,
    pub fttr_ctrl_writes: Mutex<Vec<String>>,
    pub fttr_ctrl_fail: Mutex<Option<io::ErrorKind>>,
    pub sysfs_writes: Mutex<HashMap<String, String>>,
    pub muted: Mutex<bool>,
}

impl MockSysfsIo {
    pub fn new(root: impl Into<PathBuf>) -> Self {
        Self {
            root: root.into(),
            fttr_ctrl_writes: Mutex::new(Vec::new()),
            fttr_ctrl_fail: Mutex::new(None),
            sysfs_writes: Mutex::new(HashMap::new()),
            muted: Mutex::new(false),
        }
    }

    pub fn last_sysfs(&self, path: &str) -> Option<String> {
        self.sysfs_writes.lock().unwrap().get(path).cloned()
    }
}

impl SysfsIo for MockSysfsIo {
    fn write_fttr_ctrl(&self, val: &str) -> io::Result<()> {
        if let Some(kind) = *self.fttr_ctrl_fail.lock().unwrap() {
            return Err(io::Error::new(kind, "mock fttr_ctrl error"));
        }
        self.fttr_ctrl_writes.lock().unwrap().push(val.to_string());
        Ok(())
    }

    fn write_sysfs(&self, abs_path: &str, val: &str) {
        self.sysfs_writes
            .lock()
            .unwrap()
            .insert(abs_path.to_string(), val.to_string());
    }

    fn leds_muted(&self) -> bool {
        *self.muted.lock().unwrap()
    }

    fn sysroot(&self) -> &Path {
        &self.root
    }
}

// ============================================================================
// Domain Enums & Structs
// ============================================================================

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum OnuState {
    #[default]
    Offline = 0,
    O2O3Serial = 1,
    O4Ranging = 2,
    O5Operation = 3,
    OmciSynced = 4,
    RogueIsolated = 5,
}

impl OnuState {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::O2O3Serial => "O3_SERIAL",
            Self::O4Ranging => "O4_RANGING",
            Self::O5Operation => "O5_OPERATION",
            Self::OmciSynced => "OMCI_SYNCED",
            Self::RogueIsolated => "ROGUE_ISOLATED",
            Self::Offline => "OFFLINE",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum PmState {
    #[default]
    Unknown = 0,
    Supported = 1,
    Unsupported = 2,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum OfflineWhy {
    #[default]
    Other = 0,
    Silent = 1,
    Power = 2,
}

impl OfflineWhy {
    pub const fn as_str(self, online: bool) -> &'static str {
        if online {
            return "";
        }
        match self {
            Self::Power => "power_off",
            Self::Silent => "no_signal",
            Self::Other => "",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum UrxProfile {
    #[default]
    Auto = 0,
    Legacy = 1,
    Stock = 2,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum DriftMode {
    Off = 0,
    On = 1,
    Monitor = 2,
    #[default]
    Auto = 3,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum OmciProvPhase {
    #[default]
    Idle = 0,
    Reset = 1,
    Upload = 2,
    UploadNext = 3,
    Config = 4,
    RoUpload = 5,
    RoUploadNext = 6,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct MibEntry {
    pub me_class: u16,
    pub me_inst: u16,
    pub attr_mask: u16,
    pub data: [u8; 26],
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct OmciAlarm {
    pub me_class: u16,
    pub me_inst: u16,
    pub bitmap: [u8; 28],
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct OmciCmd {
    pub msg_type: u8,
    pub me_class: u16,
    pub me_inst: u16,
    pub content: [u8; 32],
    pub silent_err: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct UniPort {
    pub me_inst: u16,
    pub link_up: bool,
    pub admin_locked: bool,
    pub omci_vlan_created: bool,
    pub speed_mbps: u32,
    pub max_speed_mbps: u32,
    pub vlan_id: u16,
    pub duplex: String,
    pub speed_mode: String,
    pub rx_bytes: u64,
    pub tx_bytes: u64,
    pub rx_packets: u64,
    pub tx_packets: u64,
    pub crc_errors: u64,
    pub drop_events: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct OnuStats {
    pub up_ploam_valid: u32,
    pub up_ploam_errors: u32,
    pub up_ploam_fifo_full: u32,
    pub up_fec_error_blocks: u32,
    pub up_fec_error_bits: u32,
    pub up_fec_corrected_blocks: u32,
    pub up_fec_code_blocks: u32,
    pub up_burst_detected: u64,
    pub up_burst_lost: u64,
    pub up_bip_errors: u64,
    pub up_gem_ocg: u32,
    pub up_gem_ogsl: u32,
    pub up_gem_bytes: u32,
    pub down_gem_frames: u32,
    pub down_payload_bytes: u32,
}

#[derive(Debug, Clone)]
pub struct OnuEntry {
    pub present: bool,
    pub online: bool,
    pub whitelisted: bool,
    pub blocked: bool,
    pub enable_sn: bool,
    pub onu_id: u8,
    pub state: OnuState,
    pub raw_sn: [u8; 8],
    pub sn: String,
    pub alias: String,
    pub model: String,
    pub vendor_id: String,
    pub hw_ver: String,
    pub omcc_ver: u8,
    pub fw_ver: String,
    pub fw_ver_active: String,
    pub fw_ver_standby: String,
    pub sw_ver: [String; 2],
    pub sw_committed: [bool; 2],
    pub sw_active: [bool; 2],
    pub sw_seen: [bool; 2],
    pub got_onu_g: bool,
    pub got_onu2_g: bool,
    pub asset_probes: u8,
    pub eqd_bits: u32,
    pub eqd_adj: u8,
    pub t3_ranged: u8,
    pub drift_net: i32,
    pub drift_steps: u32,
    pub drift_no_dowi: u32,
    pub drift_both: u32,
    pub drift_sig: u32,
    pub drift_read_ms: i64,
    pub drift_avg_pos: u16,
    pub drift_avg_neg: u16,
    pub drift_dowi: bool,
    pub drift_capped: bool,
    pub distance_m: f64,
    pub olt_rx_supported: bool,
    pub olt_rx_dbm: f64,
    pub onu_rx_dbm: f64,
    pub onu_tx_dbm: f64,
    pub omci_gem: u16,
    pub data_gem: u16,
    pub alloc_id: u16,
    pub rate_limit_us_kbps: u32,
    pub rate_limit_ds_kbps: u32,
    pub omci_td_us_created: bool,
    pub omci_td_ds_created: bool,
    pub uni_count: u8,
    pub unis: [UniPort; FTTR_MAX_UNIS],
    pub client_count: u32,
    pub online_since_mono: i64,
    pub last_seen_mono: i64,
    pub assign_mono: i64,
    pub provision_mono: i64,
    pub prov_sent_ms: i64,
    pub prov_tid: u16,
    pub prov_step: u16,
    pub prov_total: u16,
    pub prov_phase: OmciProvPhase,
    pub prov_resends: u8,
    pub prov_sent: u8,
    pub prov_failed: bool,
    pub mib_counts: bool,
    pub mib_check: bool,
    pub mib_zero_logged: bool,
    pub telemetry_turn: u8,
    pub omci_has_veip: bool,
    pub omci_tcont_seen: bool,
    pub omci_anig_seen: bool,
    pub omci_uni_cnt: u8,
    pub omci_uni: [u16; FTTR_OMCI_MAX_UNIS],
    pub omci_veip: u16,
    pub omci_tcont: u16,
    pub omci_anig: u16,
    pub omci_us_queue: u16,
    pub omci_usq_tcont: u16,
    pub omci_ds_queue: u16,
    pub prov_tries: u8,
    pub omci_timeouts: u8,
    pub omci_loss: u8,
    pub sync_unanswered: u8,
    pub omci_relocks: u8,
    pub mib_entries: Vec<MibEntry>,
    pub mib_vendor_count: u32,
    pub mib_snapshot_path: String,
    pub alarms: Vec<OmciAlarm>,
    pub alarm_fetching: bool,
    pub alarms_polled: bool,
    pub alarms_dirty: bool,
    pub alarm_seq: u16,
    pub alarm_total: u16,
    pub alarm_stage: Vec<OmciAlarm>,
    pub alarm_sent_ms: i64,
    pub ctrl_q: [OmciCmd; FTTR_OMCI_CTRL_Q_SIZE],
    pub ctrl_head: u8,
    pub ctrl_count: u8,
    pub ctrl_inflight: bool,
    pub ctrl_tid: u16,
    pub ctrl_sent_ms: i64,
    pub ctrl_resends: u8,
    pub pm24_state: [PmState; FTTR_MAX_UNIS],
    pub pm296_state: [PmState; FTTR_MAX_UNIS],
    pub pm321_state: [PmState; FTTR_MAX_UNIS],
    pub pm322_state: [PmState; FTTR_MAX_UNIS],
    pub pm24_probes: [u8; FTTR_MAX_UNIS],
    pub pm296_probes: [u8; FTTR_MAX_UNIS],
    pub pm321_probes: [u8; FTTR_MAX_UNIS],
    pub pm322_probes: [u8; FTTR_MAX_UNIS],
    pub pm24_created_mask: u8,
    pub pm296_created_mask: u8,
    pub pm321_created_mask: u8,
    pub pm322_created_mask: u8,
    pub pm_use_get: bool,
    pub pm_cursor: u8,
    pub burst_valid: bool,
    pub burst_det_pend: u32,
    pub burst_det_delta: u32,
    pub burst_det_o5: u32,
    pub burst_seen_mono: i64,
    pub los_armed: bool,
    pub los_scans: u8,
    pub los_mono: i64,
    pub gasp_mono: i64,
    pub offline_why: OfflineWhy,
    pub stats_burst_det: u64,
    pub stats_burst_lost: u64,
    pub stats_bip: u64,
}

impl Default for OnuEntry {
    fn default() -> Self {
        Self {
            present: false,
            online: false,
            whitelisted: false,
            blocked: false,
            enable_sn: false,
            onu_id: 0,
            state: OnuState::Offline,
            raw_sn: [0; 8],
            sn: String::new(),
            alias: String::new(),
            model: String::new(),
            vendor_id: String::new(),
            hw_ver: String::new(),
            omcc_ver: 0,
            fw_ver: String::new(),
            fw_ver_active: String::new(),
            fw_ver_standby: String::new(),
            sw_ver: [String::new(), String::new()],
            sw_committed: [false; 2],
            sw_active: [false; 2],
            sw_seen: [false; 2],
            got_onu_g: false,
            got_onu2_g: false,
            asset_probes: 0,
            eqd_bits: 0,
            eqd_adj: 0,
            t3_ranged: 0,
            drift_net: 0,
            drift_steps: 0,
            drift_no_dowi: 0,
            drift_both: 0,
            drift_sig: 0,
            drift_read_ms: 0,
            drift_avg_pos: 0,
            drift_avg_neg: 0,
            drift_dowi: false,
            drift_capped: false,
            distance_m: 0.0,
            olt_rx_supported: false,
            olt_rx_dbm: 0.0,
            onu_rx_dbm: 0.0,
            onu_tx_dbm: 0.0,
            omci_gem: 0,
            data_gem: 0,
            alloc_id: 0,
            rate_limit_us_kbps: 0,
            rate_limit_ds_kbps: 0,
            omci_td_us_created: false,
            omci_td_ds_created: false,
            uni_count: 0,
            unis: std::array::from_fn(|_| UniPort::default()),
            client_count: 0,
            online_since_mono: 0,
            last_seen_mono: 0,
            assign_mono: 0,
            provision_mono: 0,
            prov_sent_ms: 0,
            prov_tid: 0,
            prov_step: 0,
            prov_total: 0,
            prov_phase: OmciProvPhase::Idle,
            prov_resends: 0,
            prov_sent: 0,
            prov_failed: false,
            mib_counts: false,
            mib_check: false,
            mib_zero_logged: false,
            telemetry_turn: 0,
            omci_has_veip: false,
            omci_tcont_seen: false,
            omci_anig_seen: false,
            omci_uni_cnt: 0,
            omci_uni: [0; FTTR_OMCI_MAX_UNIS],
            omci_veip: 0,
            omci_tcont: 0,
            omci_anig: 0,
            omci_us_queue: 0,
            omci_usq_tcont: 0,
            omci_ds_queue: 0,
            prov_tries: 0,
            omci_timeouts: 0,
            omci_loss: 0,
            sync_unanswered: 0,
            omci_relocks: 0,
            mib_entries: Vec::new(),
            mib_vendor_count: 0,
            mib_snapshot_path: String::new(),
            alarms: Vec::new(),
            alarm_fetching: false,
            alarms_polled: false,
            alarms_dirty: false,
            alarm_seq: 0,
            alarm_total: 0,
            alarm_stage: Vec::new(),
            alarm_sent_ms: 0,
            ctrl_q: [OmciCmd::default(); FTTR_OMCI_CTRL_Q_SIZE],
            ctrl_head: 0,
            ctrl_count: 0,
            ctrl_inflight: false,
            ctrl_tid: 0,
            ctrl_sent_ms: 0,
            ctrl_resends: 0,
            pm24_state: [PmState::Unknown; FTTR_MAX_UNIS],
            pm296_state: [PmState::Unknown; FTTR_MAX_UNIS],
            pm321_state: [PmState::Unknown; FTTR_MAX_UNIS],
            pm322_state: [PmState::Unknown; FTTR_MAX_UNIS],
            pm24_probes: [0; FTTR_MAX_UNIS],
            pm296_probes: [0; FTTR_MAX_UNIS],
            pm321_probes: [0; FTTR_MAX_UNIS],
            pm322_probes: [0; FTTR_MAX_UNIS],
            pm24_created_mask: 0,
            pm296_created_mask: 0,
            pm321_created_mask: 0,
            pm322_created_mask: 0,
            pm_use_get: false,
            pm_cursor: 0,
            burst_valid: false,
            burst_det_pend: 0,
            burst_det_delta: 0,
            burst_det_o5: 0,
            burst_seen_mono: 0,
            los_armed: false,
            los_scans: 0,
            los_mono: 0,
            gasp_mono: 0,
            offline_why: OfflineWhy::Other,
            stats_burst_det: 0,
            stats_burst_lost: 0,
            stats_bip: 0,
        }
    }
}

impl OnuEntry {
    pub fn record_omci_answered(&mut self, lost: u8) {
        if lost == 0 {
            self.omci_loss = self.omci_loss.saturating_sub(1);
        } else {
            self.omci_loss = self.omci_loss.saturating_add(lost).min(FTTR_REREG_LOSS_CAP);
        }
    }

    pub fn free_mib(&mut self) {
        self.mib_entries.clear();
        self.mib_entries.shrink_to_fit();
        self.mib_vendor_count = 0;
        self.mib_snapshot_path.clear();
        self.mib_check = false;
        self.mib_zero_logged = false;
    }
}

#[derive(Debug, Clone)]
pub struct BosaState {
    pub i2c_bus: i32,
    pub is_ux3326s: bool,
    pub cal_loaded: bool,
    pub calibrated: bool,
    pub olt_rx_supported: bool,
    pub last_lut_idx: i32,
    pub lut_mask: u8,
    pub lut_logged: bool,
    pub lut_ms: i64,
    pub poll_seq: u32,
    pub cal_crc32: u32,
    pub cal_buf: Vec<u8>,
    pub tx_power_dbm: f64,
    pub bias_ma: f64,
    pub temp_c: f64,
    pub vcc_v: f64,
    pub id_ok: bool,
    pub cal_rejected: bool,
    pub por_hits: u8,
    pub i2c_fails: u8,
    pub i2c_fault: bool,
    pub i2c_fault_lit: bool,
    pub reloads: u8,
    pub verify_errors: u32,
    pub rx_power_dbm: f64,
    pub cal_dir: PathBuf,
}

impl Default for BosaState {
    fn default() -> Self {
        Self {
            i2c_bus: -1,
            is_ux3326s: false,
            cal_loaded: false,
            calibrated: false,
            olt_rx_supported: false,
            last_lut_idx: -1,
            lut_mask: 0,
            lut_logged: false,
            lut_ms: 0,
            poll_seq: 0,
            cal_crc32: 0,
            cal_buf: vec![0u8; UX3326_CAL_MAX],
            tx_power_dbm: -40.0,
            bias_ma: 0.0,
            temp_c: 0.0,
            vcc_v: 0.0,
            id_ok: false,
            cal_rejected: false,
            por_hits: 0,
            i2c_fails: 0,
            i2c_fault: false,
            i2c_fault_lit: false,
            reloads: 0,
            verify_errors: 0,
            rx_power_dbm: -40.0,
            cal_dir: PathBuf::from(DEFAULT_CAL_DIR),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FttrConfig {
    pub enabled: bool,
    pub auto_auth: bool,
    pub hairpin: bool,
    pub rogue_detect: bool,
    pub drift_mode: DriftMode,
    pub drift_limit: u8,
    pub drift_interval_ms: u16,
    pub urx_profile: UrxProfile,
    pub guaranteed_mbps: u32,
    pub max_mbps: u32,
    pub iptv_vlan: u16,
}

impl Default for FttrConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            auto_auth: true,
            hairpin: true,
            rogue_detect: true,
            drift_mode: DriftMode::Auto,
            drift_limit: FTTR_DRIFT_LIMIT,
            drift_interval_ms: FTTR_DRIFT_INTERVAL_MS,
            urx_profile: UrxProfile::Auto,
            guaranteed_mbps: 100,
            max_mbps: 2400,
            iptv_vlan: 0,
        }
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct OmciRxStats {
    pub socket_errors: u64,
    pub socket_frames: u64,
    pub short_frames: u64,
    pub other_tpid: u64,
    pub bad_format: u64,
    pub non_response: u64,
    pub unknown_gem: u64,
    pub responses: u64,
    pub provision_matches: u64,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct OmciTxStats {
    pub provision_attempts: u64,
    pub provision_errors: u64,
    pub last_errno: u32,
}

/// Complete FTTR OLT daemon runtime context (zero global mutable statics).
pub struct FttrContext {
    pub bus: Option<Arc<dyn Zx279201Bus>>,
    pub i2c: Option<Arc<dyn Ux3326I2cBus>>,
    pub omci: Option<Arc<dyn crate::omci::OmciTransport>>,
    pub clock: Arc<dyn Clock>,
    pub sysfs: Arc<dyn SysfsIo>,

    pub omci_rx: OmciRxStats,
    pub omci_tx: OmciTxStats,
    pub host_mac: [u8; 6],
    pub hw_ready: bool,
    pub laser_on: bool,
    pub rogue_alarm: bool,
    pub rogue_slot: i32,
    pub sysfs_synced: bool,
    pub sysfs_retry_mask: u8,
    pub last_onu_mask: u32,
    pub last_hairpin: bool,
    pub last_led_val: i32,
    pub idle_ticks: u32,
    pub poll_tick: u32,
    pub dba_active: bool,
    pub chip_id: u32,
    pub urx_ind_ok: bool,
    pub dba_fail_streak: u8,
    pub dba_recover_mono: i64,
    pub force_rescan: bool,
    pub discovery_boost_until_mono: i64,
    pub us_data_grant_bytes: u16,
    pub qw_period_s: u32,
    pub urx_2x: bool,
    pub bip_watch_valid: bool,
    pub bip_watch_prev: u32,
    pub bip_watch_prev_sop: u32,
    pub bip_watch_prev_frm: u32,
    pub bip_watch_last_delta: u32,
    pub bip_watch_total: u32,
    pub bip_watch_online: u32,
    pub bip_clean_since_mono: i64,
    pub us_bad_ticks: u8,
    pub relocks: u8,
    pub relocks_since_sync: u8,
    pub relock_cap_logged: bool,
    pub relock_mono: i64,
    pub relock_wait: i64,
    pub bringup_mono: i64,
    pub relight_pending: bool,
    pub relight_due_ms: Option<i64>,
    pub relight_fail_streak: u8,
    pub lease_recover_streak: u8,
    pub prov_timer_armed: bool,
    pub poll_reschedule_ms: Option<i64>,
    pub tune_mono: i64,
    pub tune_wait: i64,
    pub lease_state: LaserLeaseState,
    pub lease_fed_ms: i64,
    pub lease_err: i32,
    pub lease_lost: bool,
    pub lease_forced: u32,
    pub lease_expire_forced: bool,
    pub drift_disturbed: bool,
    pub drift_step_mono: i64,
    pub drift_hold_ticks: u8,
    pub urx_prof: UrxProfile,
    pub garbled_streak: u8,
    pub garbled_relights: u8,
    pub garbled_relight_total: u32,
    pub garbled_relight_mono: i64,
    pub cfg: FttrConfig,
    pub bosa: BosaState,
    pub onus: Vec<OnuEntry>,
    pub omci_tid_seq: u16,
}

impl FttrContext {
    pub fn new(clock: Arc<dyn Clock>, sysfs: Arc<dyn SysfsIo>) -> Self {
        let mut onus = Vec::with_capacity(FTTR_MAX_ONUS);
        for _ in 0..FTTR_MAX_ONUS {
            onus.push(OnuEntry::default());
        }
        let cal_dir = if sysfs.sysroot() == Path::new("/") {
            PathBuf::from(DEFAULT_CAL_DIR)
        } else {
            sysfs.sysroot().join(DEFAULT_CAL_DIR.trim_start_matches('/'))
        };
        Self {
            bus: None,
            i2c: None,
            omci: None,
            clock,
            sysfs,
            omci_rx: OmciRxStats::default(),
            omci_tx: OmciTxStats::default(),
            host_mac: [0x02, 0x00, 0x5a, 0x54, 0x45, 0x00],
            hw_ready: false,
            laser_on: false,
            rogue_alarm: false,
            rogue_slot: -1,
            sysfs_synced: false,
            sysfs_retry_mask: 0,
            last_onu_mask: 0,
            last_hairpin: false,
            last_led_val: -1,
            idle_ticks: 0,
            poll_tick: 0,
            dba_active: false,
            chip_id: 0,
            urx_ind_ok: false,
            dba_fail_streak: 0,
            dba_recover_mono: 0,
            force_rescan: false,
            discovery_boost_until_mono: 0,
            us_data_grant_bytes: 0,
            qw_period_s: 0,
            urx_2x: false,
            bip_watch_valid: false,
            bip_watch_prev: 0,
            bip_watch_prev_sop: 0,
            bip_watch_prev_frm: 0,
            bip_watch_last_delta: 0,
            bip_watch_total: 0,
            bip_watch_online: 0,
            bip_clean_since_mono: 0,
            us_bad_ticks: 0,
            relocks: 0,
            relocks_since_sync: 0,
            relock_cap_logged: false,
            relock_mono: 0,
            relock_wait: 0,
            bringup_mono: 0,
            relight_pending: false,
            relight_due_ms: None,
            relight_fail_streak: 0,
            lease_recover_streak: 0,
            prov_timer_armed: false,
            poll_reschedule_ms: None,
            tune_mono: 0,
            tune_wait: 0,
            lease_state: LaserLeaseState::Idle,
            lease_fed_ms: 0,
            lease_err: 0,
            lease_lost: false,
            lease_forced: 0,
            lease_expire_forced: false,
            drift_disturbed: false,
            drift_step_mono: 0,
            drift_hold_ticks: 0,
            urx_prof: UrxProfile::Auto,
            garbled_streak: 0,
            garbled_relights: 0,
            garbled_relight_total: 0,
            garbled_relight_mono: 0,
            cfg: FttrConfig::default(),
            bosa: BosaState {
                cal_dir,
                ..BosaState::default()
            },
            onus,
            omci_tid_seq: 0,
        }
    }

    pub fn live() -> Self {
        Self::new(Arc::new(SystemClock), Arc::new(RealSysfsIo::live()))
    }

    #[inline]
    pub fn mono_sec(&self) -> i64 {
        self.clock.mono_sec()
    }

    #[inline]
    pub fn mono_ms(&self) -> i64 {
        self.clock.mono_ms()
    }

    #[inline]
    pub fn effective_drift_mode(&self) -> DriftMode {
        if self.cfg.drift_mode != DriftMode::Auto {
            return self.cfg.drift_mode;
        }
        if self.urx_2x {
            DriftMode::On
        } else {
            DriftMode::Off
        }
    }

    pub fn schedule_relight(&mut self, delay_ms: i64) {
        let d = if delay_ms > 0 { delay_ms } else { FTTR_RELOCK_MS };
        self.relight_pending = true;
        self.relight_due_ms = Some(self.mono_ms().saturating_add(d));
    }

    pub fn cancel_pending_relight(&mut self) {
        self.relight_pending = false;
        self.relight_due_ms = None;
    }

    pub fn arm_prov_timer(&mut self) {
        self.prov_timer_armed = true;
    }

    pub fn request_poll_in(&mut self, delay_ms: i64) {
        self.poll_reschedule_ms = Some(delay_ms);
    }

    pub fn resolve_path(&self, abs_path: &str) -> PathBuf {
        let root = self.sysfs.sysroot();
        if root == Path::new("/") {
            PathBuf::from(abs_path)
        } else {
            root.join(abs_path.trim_start_matches('/'))
        }
    }
}

/// Convert positive errno code to standard POSIX message string.
pub fn errno_str(code: i32) -> &'static str {
    match code {
        0 => "Success",
        2 => "No such file or directory",
        5 => "I/O error",
        9 => "Bad file descriptor",
        11 => "Resource temporarily unavailable",
        12 => "Out of memory",
        13 => "Permission denied",
        16 => "Device or resource busy",
        19 => "No such device",
        22 => "Invalid argument",
        25 => "Not a tty",
        28 => "No space left on device",
        67 => "Link has been severed",
        95 => "Operation not supported",
        100 => "Network is down",
        110 => "Operation timed out",
        _ => "System error",
    }
}

// Linux canonical positive errno codes used internally across `zx201`, `omci`, `bosa`, `ipc`.
pub mod err {
    pub const ENOENT: i32 = 2;
    pub const EIO: i32 = 5;
    pub const EBADF: i32 = 9;
    pub const EAGAIN: i32 = 11;
    pub const EBUSY: i32 = 16;
    pub const ENODEV: i32 = 19;
    pub const EINVAL: i32 = 22;
    pub const ENOTTY: i32 = 25;
    pub const ENOSPC: i32 = 28;
    pub const ENOLINK: i32 = 67;
    pub const EOPNOTSUPP: i32 = 95;
    pub const ENETDOWN: i32 = 100;
    pub const ETIMEDOUT: i32 = 110;
}
