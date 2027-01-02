// SPDX-License-Identifier: GPL-2.0-only
//! Kernel-space `#![no_std]` ZX279133 NPU / WOE / SQM core linked into `npu.ko`.
//!
//! Exports the unified `ferro_npu_*` C-ABI surface declared in
//! `include/ferro_npu_kcore.h` (and mirrored into
//! `target/linux/zte/files/drivers/net/ethernet/zte/ferro_npu_kcore.h`).
//!
//! Strictly `core`-only in kernel builds: zero `std`, zero `alloc`, zero
//! floating-point, zero panicking indexing, and `<= 512 B` stack frames.

#![no_std]

#[cfg(test)]
extern crate std;

pub mod codecs;
pub mod flow;
pub mod hash;
pub mod sqm;
pub mod woe;

use core::mem::{align_of, size_of};
use core::slice;

use ferro_kcore_abi::bits::clamp_u32;
use ferro_kcore_abi::errno::{EBUSY, EINVAL, EIO, ENOSPC, EOPNOTSUPP, EUCLEAN, OK};
use ferro_kcore_abi::ring::ring_dist;
use ferro_kcore_abi::KCORE_ABI_VERSION;

#[cfg(all(target_os = "none", not(test)))]
extern "C" {
    fn ferro_npu_kcore_panic(line: u32) -> !;
}

#[cfg(all(target_os = "none", not(test)))]
#[panic_handler]
fn panic(info: &core::panic::PanicInfo<'_>) -> ! {
    let line = info.location().map_or(0, |loc| loc.line());
    unsafe { ferro_npu_kcore_panic(line) }
}

/// Compact stateless C-ABI input for [`ferro_npu_tcf_plan_doze`], enforcing
/// all 5 TCF Iron Laws and Iron Rule #4 (Race 1A fix on `sta_dirty != 0`)
/// with a tiny (`<= 128 B`) stack frame.
#[repr(C)]
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub struct FerroNpuTcfDozeReq {
    pub qid: u16,
    pub tcf_enabled: u8,
    pub hw_ready: u8,
    /// `1` = enter/live-update bounded micro-doze; `0` = PS escalation (`asleep=1`) or wake (`asleep=0`).
    pub enter_doze: u8,
    /// Target ERAM `r36[29]` IDM fence bit (`1` = asleep/IDM, `0` = awake/direct WOE).
    pub asleep: u8,
    pub sta_dirty: u8,
    pub mld_ps: u8,
    pub mld_ps_active: u8,
    pub owner_doze: u8,
    pub owner_quarantine: u8,
    pub _pad0: u8,
    pub req_fill: u32,
    pub req_cap: u32,
    pub saved_fill: u32,
    pub saved_cap: u32,
    pub doze_fill: u32,
    pub doze_cap: u32,
    /// `1` when `hw` register snapshot is populated and should be validated.
    pub has_hw_precond: u8,
    pub _pad1: [u8; 3],
    pub hw: woe::FnkTcfHwPrecond,
}

// Compile-time ABI contract assertions mirrored by `_Static_assert` in `ferro_npu_kcore.h`.
const _: () = {
    assert!(size_of::<codecs::ctl::FlowDir>() == 112);
    assert!(align_of::<codecs::ctl::FlowDir>() == 4);
    assert!(size_of::<codecs::ctl::FlowOpReq>() == 280);
    assert!(align_of::<codecs::ctl::FlowOpReq>() == 8);
    assert!(size_of::<codecs::ctl::MeshRoamReq>() == 24);
    assert!(align_of::<codecs::ctl::MeshRoamReq>() == 4);
    assert!(size_of::<codecs::ctl::WanBindingReq>() == 32);
    assert!(align_of::<codecs::ctl::WanBindingReq>() == 4);
    assert!(size_of::<codecs::wanid::Nat66Encoded>() == 20);
    assert!(align_of::<codecs::wanid::Nat66Encoded>() == 4);
    assert!(size_of::<codecs::wltbl::TidWords>() == 8);
    assert!(align_of::<codecs::wltbl::TidWords>() == 4);
    assert!(size_of::<codecs::qos::PlcrProfile>() == 20);
    assert!(align_of::<codecs::qos::PlcrProfile>() == 4);
    assert!(size_of::<codecs::tcf::WoeschIndCmd>() == 16);
    assert!(align_of::<codecs::tcf::WoeschIndCmd>() == 4);
    assert!(size_of::<woe::FnkRxTrapInput>() == 16);
    assert!(align_of::<woe::FnkRxTrapInput>() == 4);
    assert!(size_of::<woe::FnkRxTrapDecision>() == 12);
    assert!(align_of::<woe::FnkRxTrapDecision>() == 1);
    assert!(size_of::<woe::FnkTcfHwPrecond>() == 24);
    assert!(align_of::<woe::FnkTcfHwPrecond>() == 4);
    assert!(size_of::<woe::FnkTcfDozePlan>() == 28);
    assert!(align_of::<woe::FnkTcfDozePlan>() == 4);
    assert!(size_of::<FerroNpuTcfDozeReq>() == 64);
    assert!(align_of::<FerroNpuTcfDozeReq>() == 4);
    assert!(size_of::<woe::FnkEq2Report>() == 28);
    assert!(align_of::<woe::FnkEq2Report>() == 4);
    assert!(size_of::<woe::FnkWoeDdrGeometry>() == 80);
    assert!(align_of::<woe::FnkWoeDdrGeometry>() == 4);
    assert!(size_of::<sqm::FnkPlcr4095Input>() == 20);
    assert!(align_of::<sqm::FnkPlcr4095Input>() == 4);
    assert!(size_of::<sqm::FnkPlcr4095Profile>() == 72);
    assert!(align_of::<sqm::FnkPlcr4095Profile>() == 8);
    assert!(size_of::<sqm::FnkPlcrLiveState>() == 32);
    assert!(align_of::<sqm::FnkPlcrLiveState>() == 4);
    assert!(size_of::<sqm::FnkPlcrUpdatePlan>() == 80);
    assert!(align_of::<sqm::FnkPlcrUpdatePlan>() == 8);
    assert!(size_of::<sqm::FnkOffloadBindInput>() == 14);
    assert!(align_of::<sqm::FnkOffloadBindInput>() == 2);
    assert!(size_of::<sqm::FnkOffloadBindDecision>() == 14);
    assert!(align_of::<sqm::FnkOffloadBindDecision>() == 2);
    assert!(size_of::<sqm::FnkHiSampleInput>() == 32);
    assert!(align_of::<sqm::FnkHiSampleInput>() == 8);
    assert!(size_of::<sqm::FnkHiSampleResult>() == 32);
    assert!(align_of::<sqm::FnkHiSampleResult>() == 8);
    assert!(size_of::<sqm::FnkHiWindowInput>() == 40);
    assert!(align_of::<sqm::FnkHiWindowInput>() == 8);
    assert!(size_of::<sqm::FnkElephantInput>() == 64);
    assert!(align_of::<sqm::FnkElephantInput>() == 8);
    assert!(size_of::<sqm::FnkElephantDecision>() == 8);
    assert!(align_of::<sqm::FnkElephantDecision>() == 1);
    assert!(size_of::<sqm::FnkSschPortPlan>() == 28);
    assert!(align_of::<sqm::FnkSschPortPlan>() == 4);
    assert!(size_of::<sqm::FnkRedQueueOrig>() == 12);
    assert!(align_of::<sqm::FnkRedQueueOrig>() == 4);
    assert!(size_of::<sqm::FnkRedQueuePlan>() == 24);
    assert!(align_of::<sqm::FnkRedQueuePlan>() == 4);
    assert!(size_of::<sqm::FnkWoeSchStaPlan>() == 28);
    assert!(align_of::<sqm::FnkWoeSchStaPlan>() == 4);
};

// ============================================================================
// 1. Handshake
// ============================================================================

/// Exported ABI version handshake for `npu.ko` & `fnoffload.ko`.
#[no_mangle]
pub extern "C" fn ferro_npu_kcore_abi_version() -> u32 {
    KCORE_ABI_VERSION
}

// ============================================================================
// 2. Hardware Hashing, Checksums & ChaCha-QR Mask (`hash.rs`)
// ============================================================================

/// Reverse-byte MSB-first CRC16 (`0x1021` even / `0x8005` odd ZCAM blocks).
#[no_mangle]
pub extern "C" fn ferro_npu_crc16_rev(poly: u16, data: *const u8, len: usize) -> u16 {
    if data.is_null() || len == 0 {
        return 0;
    }
    let bytes = unsafe { slice::from_raw_parts(data, len) };
    hash::crc16_rev(poly, bytes)
}

/// Reverse-byte MSB-first CRC32 (4-way SE DDR nibble-accelerated).
#[no_mangle]
pub extern "C" fn ferro_npu_crc32_rev(poly: u32, data: *const u8, len: usize) -> u32 {
    if data.is_null() || len == 0 {
        return 0;
    }
    let bytes = unsafe { slice::from_raw_parts(data, len) };
    hash::crc32_rev(poly, bytes)
}

/// Computes the 4-way SE DDR bucket index (`way * 65536 + (crc & 0xffff)`).
#[no_mangle]
pub extern "C" fn ferro_npu_ddr_way_bucket(
    key16: *const u8,
    way: u8,
    out_bucket: *mut u32,
) -> i32 {
    if key16.is_null() || out_bucket.is_null() {
        return EINVAL;
    }
    let key = unsafe { &*(key16 as *const [u8; 16]) };
    match hash::ddr_way_bucket(key, way) {
        Some(bkt) => {
            unsafe {
                *out_bucket = bkt;
            }
            OK
        }
        None => EINVAL,
    }
}

/// Forward-byte big-endian MSB-first CRC32 (`0x04c11db7`) for SPA IPv6 full-tuple hashing.
#[no_mangle]
pub extern "C" fn ferro_npu_ipv6_crc32(crc: u32, data: *const u8, len: usize) -> u32 {
    if data.is_null() || len == 0 {
        return crc;
    }
    let bytes = unsafe { slice::from_raw_parts(data, len) };
    hash::ipv6_crc32(crc, bytes)
}

/// Zone-G outer IPv4 header base checksum (`tos`, `ttl`, `proto`, host-order `sip`/`dip`).
#[no_mangle]
pub extern "C" fn ferro_npu_ipv4_tun_base_csum(
    tos: u8,
    ttl: u8,
    proto: u8,
    sip_host: u32,
    dip_host: u32,
) -> u16 {
    hash::ipv4_tun_base_csum(tos, ttl, proto, sip_host, dip_host)
}

/// Ferro-SEC UDP 16-byte ChaCha-QR header obfuscation mask (`785`).
#[no_mangle]
pub extern "C" fn ferro_npu_sec_udp_hdr_mask16(
    key16: *const u8,
    icv16: *const u8,
    out16: *mut u8,
) -> i32 {
    if key16.is_null() || icv16.is_null() || out16.is_null() {
        return EINVAL;
    }
    let k = unsafe { &*(key16 as *const [u8; 16]) };
    let icv = unsafe { &*(icv16 as *const [u8; 16]) };
    let mask = hash::sec_udp_hdr_mask16(k, icv);
    unsafe {
        *(out16 as *mut [u8; 16]) = mask;
    }
    OK
}

// ============================================================================
// 3. `/dev/zx279133-ctl` Validators & Hardware Table Codecs (`codecs/*.rs`)
// ============================================================================

/// Validates `/dev/zx279133-ctl` ioctl `0x0f` (`ZTE_NPU_CTL_IOC_FLOW_OP`),
/// fixing the `763` inverted bidirectional tuple symmetry check.
///
/// Writes normalized `lease_ms` (`300000` default for `ADD`/`REFRESH`, `0` for
/// `DEL`/`GET`/`FLUSH`) to `out_lease_ms` when non-null.
#[no_mangle]
pub extern "C" fn ferro_npu_ctl_validate_flow_op(
    req: *const codecs::ctl::FlowOpReq,
    out_lease_ms: *mut u32,
) -> i32 {
    if req.is_null() {
        return EINVAL;
    }
    let r = unsafe { &*req };
    match codecs::ctl::validate_flow_op(r) {
        Ok(lease_ms) => {
            if !out_lease_ms.is_null() {
                unsafe {
                    *out_lease_ms = lease_ms;
                }
            }
            OK
        }
        Err(rc) => rc,
    }
}

/// Validates `/dev/zx279133-ctl` ioctl `0x0b` (`MESH_ROAM`).
#[no_mangle]
pub extern "C" fn ferro_npu_ctl_validate_mesh_roam(req: *const codecs::ctl::MeshRoamReq) -> i32 {
    if req.is_null() {
        return EINVAL;
    }
    match codecs::ctl::validate_mesh_roam(unsafe { &*req }) {
        Ok(()) => OK,
        Err(rc) => rc,
    }
}

/// Validates `/dev/zx279133-ctl` ioctl `0x0b` (`WAN_BINDING`).
#[no_mangle]
pub extern "C" fn ferro_npu_ctl_validate_wan_binding(
    req: *const codecs::ctl::WanBindingReq,
) -> i32 {
    if req.is_null() {
        return EINVAL;
    }
    match codecs::ctl::validate_wan_binding(unsafe { &*req }) {
        Ok(()) => OK,
        Err(rc) => rc,
    }
}

/// Encodes a 256-bit (8-word) SDT `0x0e` Fast Multi ZCAM entry.
#[no_mangle]
pub extern "C" fn ferro_npu_zcam_fast_multi_encode(
    fast32: *const u8,
    key16: *const u8,
    age: u32,
    out_words8: *mut u32,
) -> i32 {
    if fast32.is_null() || key16.is_null() || out_words8.is_null() {
        return EINVAL;
    }
    let fast = unsafe { &*(fast32 as *const [u8; 32]) };
    let key = unsafe { &*(key16 as *const [u8; 16]) };
    let words = codecs::zcam::fast_multi_encode(fast, key, age);
    unsafe {
        *(out_words8 as *mut [u32; 8]) = words;
    }
    OK
}

/// Encodes a 512-bit (16-word) SDT `0x0e` / DDR Way 0..3 Fast Full entry.
#[no_mangle]
pub extern "C" fn ferro_npu_zcam_fast_full_encode(
    fast32: *const u8,
    key16: *const u8,
    age: u32,
    footer: u8,
    out_words16: *mut u32,
) -> i32 {
    if fast32.is_null() || key16.is_null() || out_words16.is_null() {
        return EINVAL;
    }
    let fast = unsafe { &*(fast32 as *const [u8; 32]) };
    let key = unsafe { &*(key16 as *const [u8; 16]) };
    let words = codecs::zcam::fast_full_encode(fast, key, age, footer);
    unsafe {
        *(out_words16 as *mut [u32; 16]) = words;
    }
    OK
}

/// Encodes a 128-bit (4-word) SDT `0x09` L2 Host ZCAM entry.
#[no_mangle]
pub extern "C" fn ferro_npu_zcam_host_encode(
    mac6: *const u8,
    port: u16,
    out_words4: *mut u32,
) -> i32 {
    if mac6.is_null() || out_words4.is_null() {
        return EINVAL;
    }
    let mac = unsafe { &*(mac6 as *const [u8; 6]) };
    let words = codecs::zcam::host_entry_encode(mac, port);
    unsafe {
        *(out_words4 as *mut [u32; 4]) = words;
    }
    OK
}

/// Encodes a 128-bit (4-word) SDT `0x6f` Wi-Fi MUL (`tm_wifi_mul`) ZCAM entry.
#[no_mangle]
pub extern "C" fn ferro_npu_zcam_mul_encode(
    mac6: *const u8,
    wcid: u16,
    vport: u8,
    out_words4: *mut u32,
) -> i32 {
    if mac6.is_null() || out_words4.is_null() {
        return EINVAL;
    }
    let mac = unsafe { &*(mac6 as *const [u8; 6]) };
    let words = codecs::zcam::mul_entry_encode(mac, wcid, vport);
    unsafe {
        *(out_words4 as *mut [u32; 4]) = words;
    }
    OK
}

/// Applies D-07 PLCR-4K meter response fields onto a 32-byte Fast response buffer.
#[no_mangle]
pub extern "C" fn ferro_npu_zcam_fast_apply_meter(
    fast32: *mut u8,
    bucket: u16,
    plcr_id: u16,
) -> i32 {
    if fast32.is_null() {
        return EINVAL;
    }
    let fast = unsafe { &mut *(fast32 as *mut [u8; 32]) };
    codecs::zcam::fast_response_apply_meter(fast, bucket, plcr_id);
    OK
}

/// Encodes an RFC 6296 `<=/64` NAT66 rewrite for SDT `0x14`/`0x15`.
#[no_mangle]
pub extern "C" fn ferro_npu_wanid_nat66_encode(
    orig16: *const u8,
    xlate16: *const u8,
    require_csum_neutral: u8,
    out: *mut codecs::wanid::Nat66Encoded,
) -> i32 {
    if orig16.is_null() || xlate16.is_null() || out.is_null() {
        return EINVAL;
    }
    let orig = unsafe { &*(orig16 as *const [u8; 16]) };
    let xlate = unsafe { &*(xlate16 as *const [u8; 16]) };
    match codecs::wanid::nat66_encode(orig, xlate, require_csum_neutral != 0) {
        Ok(enc) => {
            unsafe {
                *out = enc;
            }
            OK
        }
        Err(rc) => rc,
    }
}

/// Encodes SDT `0x64` WLTBL Global 128-bit ERAM block (with 1600/2048 MTU clamp).
#[no_mangle]
pub extern "C" fn ferro_npu_wltbl_global_encode(
    woe_hw_active: u8,
    wmm_qos_en: u8,
    mul_to_uni_en: u8,
    d17_loaded: u8,
    tx_buf_size: u16,
    out_words4: *mut u32,
) -> i32 {
    if out_words4.is_null() {
        return EINVAL;
    }
    let words = codecs::wltbl::global_encode(
        woe_hw_active != 0,
        wmm_qos_en != 0,
        mul_to_uni_en != 0,
        d17_loaded != 0,
        tx_buf_size as u32,
    );
    unsafe {
        *(out_words4 as *mut [u32; 4]) = words;
    }
    OK
}

/// Encodes SDT `0x65` WLTBL BSSID 128-bit ERAM block (`bnode[3..0] -> r36..r39`).
#[no_mangle]
pub extern "C" fn ferro_npu_wltbl_bssid_encode(
    vport: u8,
    bssid6: *const u8,
    band_idx: u8,
    bss_idx: u8,
    extra_flags: u32,
    valid: u8,
    out_words4: *mut u32,
) -> i32 {
    if out_words4.is_null() {
        return EINVAL;
    }
    let bssid = if bssid6.is_null() {
        None
    } else {
        Some(unsafe { &*(bssid6 as *const [u8; 6]) })
    };
    match codecs::wltbl::bssid_encode(vport, bssid, band_idx, bss_idx, extra_flags, valid != 0) {
        Ok(words) => {
            unsafe {
                *(out_words4 as *mut [u32; 4]) = words;
            }
            OK
        }
        Err(rc) => rc,
    }
}

/// Encodes SDT `0x67` WLTBL TID `(r40, r41)` pair.
#[no_mangle]
pub extern "C" fn ferro_npu_wltbl_tid_encode(
    band_idx: u8,
    baid: u8,
    baid_valid: u8,
    valid: u8,
    is_zx279132: u8,
    has_tcf_qid: u8,
    tcf_qid: u16,
    out: *mut codecs::wltbl::TidWords,
) -> i32 {
    if out.is_null() {
        return EINVAL;
    }
    let qid_opt = if has_tcf_qid != 0 {
        Some(tcf_qid)
    } else {
        None
    };
    match codecs::wltbl::tid_encode(
        band_idx,
        baid,
        baid_valid != 0,
        valid != 0,
        is_zx279132 != 0,
        qid_opt,
    ) {
        Ok(tw) => {
            unsafe {
                *out = tw;
            }
            OK
        }
        Err(rc) => rc,
    }
}

/// Packs a PLCR 3-word profile (`zx279133_plcr_pack`).
#[no_mangle]
pub extern "C" fn ferro_npu_plcr_pack(
    p: *const codecs::qos::PlcrProfile,
    out_words3: *mut u32,
) -> i32 {
    if p.is_null() || out_words3.is_null() {
        return EINVAL;
    }
    match codecs::qos::plcr_pack(unsafe { &*p }) {
        Ok(words) => {
            unsafe {
                *(out_words3 as *mut [u32; 3]) = words;
            }
            OK
        }
        Err(rc) => rc,
    }
}

/// Unpacks 3 PLCR hardware words into `PlcrProfile` (`zx279133_plcr_unpack`).
#[no_mangle]
pub extern "C" fn ferro_npu_plcr_unpack(
    words3: *const u32,
    out: *mut codecs::qos::PlcrProfile,
) -> i32 {
    if words3.is_null() || out.is_null() {
        return EINVAL;
    }
    let words = unsafe { *(words3 as *const [u32; 3]) };
    unsafe {
        *out = codecs::qos::plcr_unpack(words);
    }
    OK
}

// ============================================================================
// 4. Flow Offload Policy (`flow/*.rs`)
// ============================================================================

/// Returns `1` if `sport` or `dport` (host byte order) is one of the 9
/// excluded control-plane UDP ports (`988`), `0` otherwise.
#[no_mangle]
pub extern "C" fn ferro_npu_flow_is_ctrl_udp_port(sport: u16, dport: u16) -> u8 {
    if flow::key::is_ctrl_udp_port(sport) || flow::key::is_ctrl_udp_port(dport) {
        1
    } else {
        0
    }
}

/// Computes tiered hardware flow offload retry delay in milliseconds (`987`).
#[no_mangle]
pub extern "C" fn ferro_npu_flow_hw_retry_delay_ms(error: i32, failures: u8) -> u32 {
    flow::churn::hw_retry_delay_ms(error, failures)
}

/// Returns `1` if IPv4 multicast destination `dip4` (network byte order) is
/// eligible for hardware multicast offload (`740`), `0` otherwise.
#[no_mangle]
pub extern "C" fn ferro_npu_mcast_v4_allowed(dip4: *const u8) -> u8 {
    if dip4.is_null() {
        return 0;
    }
    let dip = unsafe { *(dip4 as *const [u8; 4]) };
    if codecs::mcast::mcast_v4_allowed(dip) {
        1
    } else {
        0
    }
}

/// Returns `1` if IPv6 multicast destination `dip16` is eligible for hardware
/// multicast offload (`740`), `0` otherwise.
#[no_mangle]
pub extern "C" fn ferro_npu_mcast_v6_allowed(dip16: *const u8) -> u8 {
    if dip16.is_null() {
        return 0;
    }
    let dip = unsafe { &*(dip16 as *const [u8; 16]) };
    if codecs::mcast::mcast_v6_allowed(dip) {
        1
    } else {
        0
    }
}

// ============================================================================
// 5. WOE / TCF / PS Barrier / RX-Trap Engine (`woe/*.rs`)
// ============================================================================

/// Stateless NAPI/SoftIRQ IDM RX descriptor classifier (`428`/`745`/`772`/`781`).
#[no_mangle]
pub extern "C" fn ferro_npu_rx_trap_classify(
    inp: *const woe::FnkRxTrapInput,
    out: *mut woe::FnkRxTrapDecision,
) -> i32 {
    if inp.is_null() || out.is_null() {
        return EINVAL;
    }
    let dec = woe::fnk_rx_trap_classify(unsafe { &*inp });
    unsafe {
        *out = dec;
    }
    OK
}

/// Plans bounded TCF micro-doze entry/update or MLD PS escalation/wake,
/// **strictly enforcing Iron Rule #4 (Race 1A fix on `sta_dirty != 0`)**:
/// - Escalation (`asleep != 0`) while `owner_doze != 0 || owner_quarantine != 0`
///   ALWAYS emits `FnkTcfStepOrder::EramIdmThenWoesch`, setting
///   `defer_woesch_until_eram_fenced = 1` when `sta_dirty != 0` so WOESCH RAM 2/3
///   is NEVER restored before ERAM `r36[29]=1` fences arrivals!
/// - Wake (`asleep == 0`) from active doze emits `WoeschThenEramWake` (`CapThenFill`).
/// - Entry/update (`enter_doze != 0`) clamps `fill` to `[1..=64]` (NEVER `0`),
///   `cap` to `[2048..=16384]`, and tags leaf `TcfHwDomain` (`requires_datapath_lock = 0`).
#[no_mangle]
pub extern "C" fn ferro_npu_tcf_plan_doze(
    req: *const FerroNpuTcfDozeReq,
    out: *mut woe::FnkTcfDozePlan,
) -> i32 {
    if req.is_null() || out.is_null() {
        return EINVAL;
    }
    let r = unsafe { &*req };
    let eram_idm_bit = if r.asleep != 0 { 1u8 } else { 0u8 };

    if r.enter_doze != 0 {
        if r.tcf_enabled == 0 {
            return EOPNOTSUPP;
        }
        if r.hw_ready == 0 {
            return woe::ENODEV;
        }
        if r.sta_dirty != 0 || r.mld_ps != 0 || r.mld_ps_active != 0 {
            return EOPNOTSUPP;
        }
        if !woe::tcf_is_private_qid(r.qid) {
            return EINVAL;
        }
        if r.owner_quarantine != 0 {
            return EUCLEAN;
        }
        if r.has_hw_precond != 0 {
            if let Err(rc) = r.hw.validate() {
                return rc;
            }
        }
        let already_doze = r.owner_doze != 0;
        let (base_fill, base_cap, prior_fill, prior_cap) = if already_doze {
            if r.saved_fill == 0
                || r.saved_fill > woe::tcf_fsm::TCF_FILL_MASK
                || r.saved_cap == 0
                || r.saved_cap > woe::tcf_fsm::TCF_CAP_MASK
                || r.doze_fill == 0
                || r.doze_fill > woe::tcf_fsm::TCF_FILL_MASK
                || r.doze_cap == 0
                || r.doze_cap > woe::tcf_fsm::TCF_CAP_MASK
            {
                return EINVAL;
            }
            if r.has_hw_precond != 0
                && (r.hw.hw_fill != r.doze_fill || r.hw.hw_cap != r.doze_cap)
            {
                return EUCLEAN;
            }
            let pf = if r.has_hw_precond != 0 {
                r.hw.hw_fill
            } else {
                r.doze_fill
            };
            let pc = if r.has_hw_precond != 0 {
                r.hw.hw_cap
            } else {
                r.doze_cap
            };
            (r.saved_fill, r.saved_cap, pf, pc)
        } else {
            let pf = if r.has_hw_precond != 0 {
                r.hw.hw_fill
            } else {
                r.saved_fill
            };
            let pc = if r.has_hw_precond != 0 {
                r.hw.hw_cap
            } else {
                r.saved_cap
            };
            if pf == 0
                || pc == 0
                || pf > woe::tcf_fsm::TCF_FILL_MASK
                || pc > woe::tcf_fsm::TCF_CAP_MASK
            {
                return EOPNOTSUPP;
            }
            (pf, pc, pf, pc)
        };

        let target_fill_req = if r.req_fill == 0 {
            woe::tcf_fsm::TCF_DOZE_FILL_DEFAULT
        } else {
            clamp_u32(
                r.req_fill,
                woe::tcf_fsm::TCF_DOZE_FILL_MIN,
                woe::tcf_fsm::TCF_DOZE_FILL_MAX,
            )
        };
        let target_cap_req = if r.req_cap == 0 {
            woe::tcf_fsm::TCF_DOZE_CAP_DEFAULT
        } else {
            clamp_u32(
                r.req_cap,
                woe::tcf_fsm::TCF_DOZE_CAP_MIN,
                woe::tcf_fsm::TCF_DOZE_CAP_MAX,
            )
        };
        let fill = if base_fill < target_fill_req {
            base_fill
        } else {
            target_fill_req
        };
        let cap = if base_cap < target_cap_req {
            base_cap
        } else {
            target_cap_req
        };
        let tighten = if fill <= prior_fill { 1u8 } else { 0u8 };
        let write_order = if fill == prior_fill && cap == prior_cap {
            woe::FnkWoeschWriteOrder::NoOp
        } else if tighten != 0 {
            woe::FnkWoeschWriteOrder::FillThenCap
        } else {
            woe::FnkWoeschWriteOrder::CapThenFill
        };

        unsafe {
            *out = woe::FnkTcfDozePlan {
                step_order: woe::FnkTcfStepOrder::WoeschOnly,
                write_order,
                lock_domain: woe::FnkLockDomain::TcfHwDomain,
                tighten,
                qid: r.qid,
                eram_idm_bit: 0,
                defer_woesch_until_eram_fenced: 0,
                target_fill: fill,
                target_cap: cap,
                prior_fill,
                prior_cap,
                requires_datapath_lock: 0,
                forced_quarantine_restore: 0,
                target_doze: 1,
                _pad: 0,
            };
        }
        return OK;
    }

    // PS escalation (asleep=1) or wake (asleep=0)
    let need_woesch_restore = r.owner_doze != 0 || r.owner_quarantine != 0;
    if r.tcf_enabled == 0 || !need_woesch_restore {
        unsafe {
            *out = woe::FnkTcfDozePlan {
                step_order: woe::FnkTcfStepOrder::EramOnly,
                write_order: woe::FnkWoeschWriteOrder::NoOp,
                lock_domain: woe::FnkLockDomain::DatapathDomain,
                tighten: 0,
                qid: r.qid,
                eram_idm_bit,
                defer_woesch_until_eram_fenced: 0,
                target_fill: 0,
                target_cap: 0,
                prior_fill: 0,
                prior_cap: 0,
                requires_datapath_lock: 1,
                forced_quarantine_restore: 0,
                target_doze: 0,
                _pad: 0,
            };
        }
        return OK;
    }

    if r.hw_ready == 0 {
        return woe::ENODEV;
    }
    if !woe::tcf_is_private_qid(r.qid)
        || r.saved_fill == 0
        || r.saved_fill > woe::tcf_fsm::TCF_FILL_MASK
        || r.saved_cap == 0
        || r.saved_cap > woe::tcf_fsm::TCF_CAP_MASK
    {
        return EINVAL;
    }
    if r.has_hw_precond != 0 {
        if let Err(rc) = r.hw.validate() {
            return rc;
        }
        if r.owner_quarantine == 0 {
            let fill_ok =
                r.hw.hw_fill == r.saved_fill || (r.owner_doze != 0 && r.hw.hw_fill == r.doze_fill);
            let cap_ok =
                r.hw.hw_cap == r.saved_cap || (r.owner_doze != 0 && r.hw.hw_cap == r.doze_cap);
            if !fill_ok || !cap_ok {
                return EUCLEAN;
            }
        }
    }

    let prior_fill = if r.has_hw_precond != 0 {
        r.hw.hw_fill
    } else {
        r.doze_fill
    };
    let prior_cap = if r.has_hw_precond != 0 {
        r.hw.hw_cap
    } else {
        r.doze_cap
    };
    let write_order =
        if r.has_hw_precond != 0 && prior_fill == r.saved_fill && prior_cap == r.saved_cap {
            woe::FnkWoeschWriteOrder::NoOp
        } else {
            woe::FnkWoeschWriteOrder::CapThenFill
        };

    // IRON RULE #4 (Race 1A Fix): Escalating to IDM (asleep != 0) ALWAYS fences
    // ERAM r36[29]=1 BEFORE restoring WOESCH RAM 2/3 — EVEN when sta_dirty != 0!
    let (step_order, defer_flag) = if r.asleep != 0 {
        (
            woe::FnkTcfStepOrder::EramIdmThenWoesch,
            if r.sta_dirty != 0 { 1u8 } else { 0u8 },
        )
    } else {
        (woe::FnkTcfStepOrder::WoeschThenEramWake, 0u8)
    };

    unsafe {
        *out = woe::FnkTcfDozePlan {
            step_order,
            write_order,
            lock_domain: woe::FnkLockDomain::TcfHwDomain,
            tighten: 0,
            qid: r.qid,
            eram_idm_bit,
            defer_woesch_until_eram_fenced: defer_flag,
            target_fill: r.saved_fill,
            target_cap: r.saved_cap,
            prior_fill,
            prior_cap,
            requires_datapath_lock: 0,
            forced_quarantine_restore: if r.owner_quarantine != 0 { 1 } else { 0 },
            target_doze: 0,
            _pad: 0,
        };
    }
    OK
}

/// Validates and clamps bounded TCF micro-doze `(fill, cap)` parameters.
#[no_mangle]
pub extern "C" fn ferro_npu_tcf_clamp_doze_params(
    req_fill: u32,
    req_cap: u32,
    saved_fill: u32,
    saved_cap: u32,
    out_fill: *mut u32,
    out_cap: *mut u32,
) -> i32 {
    if out_fill.is_null() || out_cap.is_null() {
        return EINVAL;
    }
    match codecs::tcf::tcf_clamp_doze_params(req_fill, req_cap, saved_fill, saved_cap) {
        Ok((f, c)) => {
            unsafe {
                *out_fill = f;
                *out_cap = c;
            }
            OK
        }
        Err(rc) => rc,
    }
}

/// Returns `1` iff `qid` is an assignable private TCF station queue (`25..=63` or `65..=191`).
#[no_mangle]
pub extern "C" fn ferro_npu_tcf_is_private_qid(qid: u16) -> u8 {
    if codecs::tcf::tcf_is_private_qid(qid) {
        1
    } else {
        0
    }
}

/// Encodes a WOESCH RAM `0..3` indirect command, strictly forbidding `fill == 0`.
#[no_mangle]
pub extern "C" fn ferro_npu_tcf_woesch_ind_encode(
    prev_cmd: u32,
    qid: u16,
    ram: u8,
    write: u8,
    write_val: u32,
    out: *mut codecs::tcf::WoeschIndCmd,
) -> i32 {
    if out.is_null() {
        return EINVAL;
    }
    let ram_enum = match ram {
        0 => codecs::tcf::WoeschRam::Selector,
        1 => codecs::tcf::WoeschRam::Depth,
        2 => codecs::tcf::WoeschRam::Fill,
        3 => codecs::tcf::WoeschRam::Cap,
        _ => return EINVAL,
    };
    match codecs::tcf::woesch_ind_encode(prev_cmd, qid, ram_enum, write != 0, write_val) {
        Ok(cmd) => {
            unsafe {
                *out = cmd;
            }
            OK
        }
        Err(rc) => rc,
    }
}

/// Computes the 15-section 256B-aligned TCF DMA base addresses (`18 MiB` carveout).
#[no_mangle]
pub extern "C" fn ferro_npu_tcf_compute_bases(
    pa: u64,
    len: u64,
    out_bases15: *mut u32,
) -> i32 {
    if out_bases15.is_null() {
        return EINVAL;
    }
    match codecs::tcf::tcf_compute_bases(pa, len) {
        Ok(bases) => {
            unsafe {
                *(out_bases15 as *mut [u32; 15]) = bases;
            }
            OK
        }
        Err(rc) => rc,
    }
}

/// Per-slot draining/quarantine isolated MLD child vport allocator (Fixes Race 1B!).
///
/// Each bit `i` in `0..31` represents dynamic vport `16 + i` (`47` is USB WAN).
/// A draining or quarantined slot ONLY fences itself (`draining_mask | quarantine_mask`),
/// NEVER locking out the remaining 22 MLD child vports!
/// Enforces `<= 23` reserved MLD slots and `<= 8` active 2.4 GHz slots.
#[no_mangle]
pub extern "C" fn ferro_npu_vport_slot_admit_mask(
    reserved_mask: u32,
    pinned_mask: u32,
    draining_mask: u32,
    quarantine_mask: u32,
    used_mask: u32,
    active_2g_count: u8,
    band_idx: u8,
    out_slot_idx: *mut u8,
) -> i32 {
    if out_slot_idx.is_null() || band_idx > 1 {
        return EINVAL;
    }
    const DYN_MASK: u32 = (1u32 << 31) - 1;
    let res = reserved_mask & DYN_MASK;
    let blocked = (pinned_mask | draining_mask | quarantine_mask | used_mask) & DYN_MASK;

    if band_idx == 0 && (active_2g_count as usize) >= woe::vport::MLD_MAX_ACTIVE_2G {
        return ENOSPC;
    }

    let reserved_count = res.count_ones() as usize;
    let mut saw_fenced_only = false;

    // Pass 1: Prefer reusing an already-reserved, non-blocked MLD slot (never consumes new quota).
    let mut i: u32 = 0;
    while i < 31 {
        let bit = 1u32 << i;
        if (res & bit) != 0 {
            if (blocked & bit) == 0 {
                unsafe {
                    *out_slot_idx = i as u8;
                }
                return OK;
            }
            if ((draining_mask | quarantine_mask) & bit) != 0 {
                saw_fenced_only = true;
            }
        }
        i += 1;
    }

    // Pass 2: Claim a fresh unreserved dynamic slot while reserved quota < 23.
    if reserved_count < woe::vport::MLD_MAX_RESERVED_SLOTS {
        let mut j: u32 = 0;
        while j < 31 {
            let bit = 1u32 << j;
            if (res & bit) == 0 && (blocked & bit) == 0 {
                unsafe {
                    *out_slot_idx = j as u8;
                }
                return OK;
            }
            j += 1;
        }
    }

    if saw_fenced_only {
        EBUSY
    } else {
        ENOSPC
    }
}

/// Advances kicked-only CPU DMAD epoch (`cpu_dmad_kicked`) ONLY at `WR` MMIO kick
/// (Fixes Race 5: unkicked or cancelled DMAD allocations never stall drains!).
#[no_mangle]
pub extern "C" fn ferro_npu_cpu_dmad_kick_advance(
    wr_kicked: *mut u32,
    cpu_dmad_kicked: *mut u64,
    next_wr: u32,
    ring_depth: u32,
) -> i32 {
    if wr_kicked.is_null() || cpu_dmad_kicked.is_null() || ring_depth <= 1 {
        return EINVAL;
    }
    let prev = unsafe { *wr_kicked };
    if prev >= ring_depth {
        return EIO;
    }
    let norm_next = next_wr % ring_depth;
    let delta = ring_dist(prev, norm_next, ring_depth);
    unsafe {
        *wr_kicked = norm_next;
        *cpu_dmad_kicked = (*cpu_dmad_kicked).saturating_add(delta as u64);
    }
    OK
}

/// Verifies EQ2 token conservation invariant (`free + inflight + deferred + rsv == token_count`).
#[no_mangle]
pub extern "C" fn ferro_npu_eq2_verify(
    free: u32,
    raw_in_flight: u32,
    deferred_cnt: u32,
    deferred_bitmap_weight: u32,
    has_rsv: u8,
    token_count: u32,
    out: *mut woe::FnkEq2Report,
) -> i32 {
    if out.is_null() {
        return EINVAL;
    }
    let rep = woe::fnk_eq2_verify(
        free,
        raw_in_flight,
        deferred_cnt,
        deferred_bitmap_weight,
        has_rsv != 0,
        token_count,
    );
    unsafe {
        *out = rep;
    }
    OK
}

/// Validates 48 MiB (`770`) or 32 MiB WOE DDR geometry and TCF carveout non-overlap.
#[no_mangle]
pub extern "C" fn ferro_npu_woe_validate_ddr_geometry(
    ddr_pa: u64,
    ddr_size: u32,
    chip_id: u16,
    is_132: u8,
    tcf_pa: u64,
    tcf_size: u32,
    out: *mut woe::FnkWoeDdrGeometry,
) -> i32 {
    if out.is_null() {
        return EINVAL;
    }
    match woe::fnk_woe_validate_ddr_geometry(ddr_pa, ddr_size, chip_id, is_132 != 0, tcf_pa, tcf_size)
    {
        Ok(geom) => {
            unsafe {
                *out = geom;
            }
            OK
        }
        Err(rc) => rc,
    }
}

// ============================================================================
// 6. Supplemental SQM C-ABI Export (12 core `ferro_npu_sqm_*` exports live in `sqm/*.rs`)
// ============================================================================

/// Evaluates the 500 ms foreground `hi_prio_busy` window into `0=Idle / 1=Light / 2=Heavy`.
#[no_mangle]
pub extern "C" fn ferro_npu_sqm_hi_eval_stage(w: *const sqm::FnkHiWindowInput) -> u8 {
    if w.is_null() {
        return sqm::FnkHiStage::Idle as u8;
    }
    sqm::fnk_sqm_hi_eval_stage(unsafe { &*w }) as u8
}

#[cfg(test)]
mod tests {
    use super::*;
    use core::ptr;

    #[test]
    fn npu_kcore_abi_version_is_one() {
        assert_eq!(ferro_npu_kcore_abi_version(), 1);
    }

    #[test]
    fn ffi_hash_and_codec_roundtrips_and_null_guards() {
        // Null pointer guards
        assert_eq!(ferro_npu_crc16_rev(0x1021, ptr::null(), 4), 0);
        assert_eq!(ferro_npu_crc32_rev(0x04c1_1db7, ptr::null(), 4), 0);
        assert_eq!(ferro_npu_ddr_way_bucket(ptr::null(), 0, ptr::null_mut()), EINVAL);
        assert_eq!(
            ferro_npu_sec_udp_hdr_mask16(ptr::null(), ptr::null(), ptr::null_mut()),
            EINVAL
        );
        assert_eq!(ferro_npu_ctl_validate_flow_op(ptr::null(), ptr::null_mut()), EINVAL);
        assert_eq!(ferro_npu_ctl_validate_mesh_roam(ptr::null()), EINVAL);
        assert_eq!(ferro_npu_ctl_validate_wan_binding(ptr::null()), EINVAL);
        assert_eq!(
            ferro_npu_zcam_fast_multi_encode(ptr::null(), ptr::null(), 0, ptr::null_mut()),
            EINVAL
        );
        assert_eq!(
            ferro_npu_zcam_fast_full_encode(ptr::null(), ptr::null(), 0, 0xe0, ptr::null_mut()),
            EINVAL
        );
        assert_eq!(ferro_npu_zcam_host_encode(ptr::null(), 0, ptr::null_mut()), EINVAL);
        assert_eq!(ferro_npu_zcam_mul_encode(ptr::null(), 0, 0, ptr::null_mut()), EINVAL);
        assert_eq!(ferro_npu_zcam_fast_apply_meter(ptr::null_mut(), 0, 0), EINVAL);
        assert_eq!(
            ferro_npu_wanid_nat66_encode(ptr::null(), ptr::null(), 1, ptr::null_mut()),
            EINVAL
        );
        assert_eq!(ferro_npu_wltbl_global_encode(1, 1, 0, 1, 1600, ptr::null_mut()), EINVAL);
        assert_eq!(
            ferro_npu_wltbl_bssid_encode(20, ptr::null(), 1, 0, 0, 1, ptr::null_mut()),
            EINVAL
        );
        assert_eq!(
            ferro_npu_wltbl_tid_encode(1, 0, 0, 1, 0, 0, 0, ptr::null_mut()),
            EINVAL
        );
        assert_eq!(ferro_npu_plcr_pack(ptr::null(), ptr::null_mut()), EINVAL);
        assert_eq!(ferro_npu_plcr_unpack(ptr::null(), ptr::null_mut()), EINVAL);

        // Hash FFI roundtrips
        let rev = *b"987654321";
        assert_eq!(ferro_npu_crc16_rev(0x1021, rev.as_ptr(), rev.len()), 0x31c3);
        assert_eq!(
            ferro_npu_crc32_rev(0x04c1_1db7, rev.as_ptr(), rev.len()),
            0x89a1_897f
        );
        let fwd = *b"123456789";
        assert_eq!(ferro_npu_ipv6_crc32(0, fwd.as_ptr(), fwd.len()), 0x89a1_897f);

        let key16 = [
            0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e,
            0x0f, 0x10,
        ];
        let mut bkt = 0u32;
        assert_eq!(ferro_npu_ddr_way_bucket(key16.as_ptr(), 2, &mut bkt), OK);
        assert!(bkt >= 2 * 65536 && bkt < 3 * 65536);

        let base_csum = ferro_npu_ipv4_tun_base_csum(0, 64, 17, 0xc0a8_0a01, 0xcb00_7102);
        assert_eq!(base_csum, hash::ipv4_tun_base_csum(0, 64, 17, 0xc0a8_0a01, 0xcb00_7102));

        let mut mask16 = [0u8; 16];
        assert_eq!(
            ferro_npu_sec_udp_hdr_mask16(key16.as_ptr(), key16.as_ptr(), mask16.as_mut_ptr()),
            OK
        );
        assert_eq!(mask16, hash::sec_udp_hdr_mask16(&key16, &key16));

        // ZCAM / WLTBL / PLCR codec FFI roundtrips
        let mut fast = [0u8; 32];
        fast[3] = 0x02;
        assert_eq!(ferro_npu_zcam_fast_apply_meter(fast.as_mut_ptr(), 2091, 4095), OK);
        assert_eq!(fast[19] & 0xfc, 0x80 | (0x1f << 2));
        assert_eq!(fast[3], 0x02 | (0x3f << 2));

        let mut w8 = [0u32; 8];
        let mut w16 = [0u32; 16];
        assert_eq!(
            ferro_npu_zcam_fast_multi_encode(fast.as_ptr(), key16.as_ptr(), 7, w8.as_mut_ptr()),
            OK
        );
        assert_eq!(w8, codecs::zcam::fast_multi_encode(&fast, &key16, 7));
        assert_eq!(
            ferro_npu_zcam_fast_full_encode(
                fast.as_ptr(),
                key16.as_ptr(),
                7,
                0xe0,
                w16.as_mut_ptr()
            ),
            OK
        );
        assert_eq!(w16, codecs::zcam::fast_full_encode(&fast, &key16, 7, 0xe0));

        let mac = [0xa6, 0xb0, 0x4d, 0xf6, 0xae, 0xe0];
        let mut w4 = [0u32; 4];
        assert_eq!(ferro_npu_zcam_host_encode(mac.as_ptr(), 61, w4.as_mut_ptr()), OK);
        assert_eq!(w4, codecs::zcam::host_entry_encode(&mac, 61));
        assert_eq!(ferro_npu_zcam_mul_encode(mac.as_ptr(), 3, 20, w4.as_mut_ptr()), OK);
        assert_eq!(w4, codecs::zcam::mul_entry_encode(&mac, 3, 20));

        let mut g4 = [0u32; 4];
        assert_eq!(ferro_npu_wltbl_global_encode(1, 1, 0, 1, 1600, g4.as_mut_ptr()), OK);
        assert_eq!(g4[0], 1600u32 << 16);

        let mut b4 = [0u32; 4];
        assert_eq!(
            ferro_npu_wltbl_bssid_encode(20, mac.as_ptr(), 1, 0, 0, 1, b4.as_mut_ptr()),
            OK
        );
        assert_eq!(b4, codecs::wltbl::bssid_encode(20, Some(&mac), 1, 0, 0, true).unwrap());

        let mut tw = codecs::wltbl::TidWords::default();
        assert_eq!(ferro_npu_wltbl_tid_encode(1, 5, 1, 1, 0, 1, 65, &mut tw), OK);
        assert_eq!(tw, codecs::wltbl::tid_encode(1, 5, true, true, false, Some(65)).unwrap());

        let p = codecs::qos::PlcrProfile {
            cir: 8129,
            cbs: 537_040,
            eir: 519,
            ebs: 380_880,
            cd_mode: 2,
            cf_flag: 0,
            cm_flag: 1,
            pkt_sign: 0,
        };
        let mut pw = [0u32; 3];
        let mut p2 = codecs::qos::PlcrProfile::default();
        assert_eq!(ferro_npu_plcr_pack(&p, pw.as_mut_ptr()), OK);
        assert_eq!(ferro_npu_plcr_unpack(pw.as_ptr(), &mut p2), OK);
        assert_eq!(p2, p);

        // Flow & multicast policy FFI
        assert_eq!(ferro_npu_flow_is_ctrl_udp_port(53, 40000), 1);
        assert_eq!(ferro_npu_flow_is_ctrl_udp_port(443, 54321), 0);
        assert!(ferro_npu_flow_hw_retry_delay_ms(EBUSY, 1) > 0);
        assert_eq!(ferro_npu_mcast_v4_allowed([239, 1, 1, 10].as_ptr()), 1);
        assert_eq!(ferro_npu_mcast_v4_allowed([224, 0, 0, 251].as_ptr()), 0);
        let ff0e = [0xff, 0x0e, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x12, 0x34];
        assert_eq!(ferro_npu_mcast_v6_allowed(ff0e.as_ptr()), 1);
    }

    #[test]
    fn ffi_ctl_0x0f_flow_op_fixes_763_symmetry_bug() {
        let mut lan = [0u8; 16];
        lan[..4].copy_from_slice(&[192, 168, 10, 20]);
        let mut wan = [0u8; 16];
        wan[..4].copy_from_slice(&[198, 51, 100, 7]);
        let mut srv = [0u8; 16];
        srv[..4].copy_from_slice(&[1, 1, 1, 1]);

        let fwd = codecs::ctl::FlowDir {
            ingress_ifindex: 5,
            egress_ifindex: 9,
            family: codecs::ctl::AF_INET,
            proto: codecs::ctl::IPPROTO_TCP,
            sport: 54321,
            dport: 443,
            xsport: 40001,
            xdport: 443,
            src: lan,
            dst: srv,
            xsrc: wan,
            xdst: srv,
            eth_src: [0x02, 0x11, 0x22, 0x33, 0x44, 0x55],
            eth_dst: [0x02, 0xaa, 0xbb, 0xcc, 0xdd, 0xee],
            queue: 4,
            pad0: 0,
            reserved0: 0,
            flags: codecs::ctl::FLOW_F_SNAT4 | codecs::ctl::FLOW_F_PORT_XLATE,
            reserved: [0, 0],
        };
        let rev = codecs::ctl::FlowDir {
            ingress_ifindex: 9,
            egress_ifindex: 5,
            family: codecs::ctl::AF_INET,
            proto: codecs::ctl::IPPROTO_TCP,
            sport: 443,
            dport: 40001,
            xsport: 443,
            xdport: 54321,
            src: srv,
            dst: wan,
            xsrc: srv,
            xdst: lan,
            eth_src: [0x02, 0x11, 0x22, 0x33, 0x44, 0x01],
            eth_dst: [0x02, 0x66, 0x77, 0x88, 0x99, 0xaa],
            queue: 4,
            pad0: 0,
            reserved0: 0,
            flags: codecs::ctl::FLOW_F_DNAT4 | codecs::ctl::FLOW_F_PORT_XLATE,
            reserved: [0, 0],
        };
        let mut req = codecs::ctl::FlowOpReq {
            version: codecs::ctl::FLOW_API_VERSION,
            op: codecs::ctl::FLOW_OP_ADD,
            fwd,
            rev,
            ..Default::default()
        };
        let mut lease_ms = 0u32;
        assert_eq!(ferro_npu_ctl_validate_flow_op(&req, &mut lease_ms), OK);
        assert_eq!(lease_ms, codecs::ctl::FLOW_LEASE_DEFAULT_MS);

        // Asymmetric reply destination MUST be rejected!
        req.rev.dst[3] = 99;
        assert_eq!(ferro_npu_ctl_validate_flow_op(&req, &mut lease_ms), EINVAL);
    }

    #[test]
    fn ffi_woe_tcf_race1a_race1b_race5_and_rx_trap() {
        // Race 1A: Escalate to IDM while sta_dirty=1 and owner_doze=1 -> MUST fence ERAM FIRST!
        let req = FerroNpuTcfDozeReq {
            qid: 65,
            tcf_enabled: 1,
            hw_ready: 1,
            enter_doze: 0,
            asleep: 1,
            sta_dirty: 1,
            mld_ps: 0,
            mld_ps_active: 0,
            owner_doze: 1,
            owner_quarantine: 0,
            _pad0: 0,
            req_fill: 0,
            req_cap: 0,
            saved_fill: 1024,
            saved_cap: 65536,
            doze_fill: 10,
            doze_cap: 4096,
            has_hw_precond: 0,
            _pad1: [0; 3],
            hw: woe::FnkTcfHwPrecond {
                ext_reg: 0,
                gate_reg: 0,
                cfg_reg: 1,
                fill_time_reg: 0x400,
                hw_fill: 10,
                hw_cap: 4096,
            },
        };
        let mut plan = woe::FnkTcfDozePlan {
            step_order: woe::FnkTcfStepOrder::None,
            write_order: woe::FnkWoeschWriteOrder::NoOp,
            lock_domain: woe::FnkLockDomain::DatapathDomain,
            tighten: 0,
            qid: 0,
            eram_idm_bit: 0,
            defer_woesch_until_eram_fenced: 0,
            target_fill: 0,
            target_cap: 0,
            prior_fill: 0,
            prior_cap: 0,
            requires_datapath_lock: 1,
            forced_quarantine_restore: 0,
            target_doze: 0,
            _pad: 0,
        };
        assert_eq!(ferro_npu_tcf_plan_doze(&req, &mut plan), OK);
        assert_eq!(plan.step_order, woe::FnkTcfStepOrder::EramIdmThenWoesch);
        assert_eq!(plan.defer_woesch_until_eram_fenced, 1);
        assert_eq!(plan.eram_idm_bit, 1);
        assert_eq!(plan.write_order, woe::FnkWoeschWriteOrder::CapThenFill);
        assert_eq!(plan.target_fill, 1024);
        assert_eq!(plan.target_cap, 65536);

        // Race 1B: One draining/quarantined slot (bit 0) MUST NOT block admitting slot 1!
        let mut slot_idx = 0xffu8;
        assert_eq!(
            ferro_npu_vport_slot_admit_mask(
                0b0001, // slot 0 reserved
                0b0001, // slot 0 pinned
                0b0001, // slot 0 draining!
                0b0001, // slot 0 quarantined!
                0b0000,
                0,
                1, // 5G
                &mut slot_idx,
            ),
            OK
        );
        assert_eq!(slot_idx, 1);

        // Race 5: cpu_dmad_kicked advances ONLY on WR kick (modulo wraparound safe)
        let mut wr_kicked = 2046u32;
        let mut kicked_total = 100u64;
        assert_eq!(
            ferro_npu_cpu_dmad_kick_advance(&mut wr_kicked, &mut kicked_total, 2, 2048),
            OK
        );
        assert_eq!(wr_kicked, 2);
        assert_eq!(kicked_total, 104);

        // IDM RX trap classification FFI
        let inp = woe::FnkRxTrapInput {
            meta0: 0x0000_1462,
            meta3: 0,
            word1: 49u32 << 16,
            len: 16,
            queue: 11,
            flags: woe::rx_trap::RX_TRAP_F_WOE_ACTIVE | woe::rx_trap::RX_TRAP_F_RAW_CB_READY,
        };
        let mut dec = woe::FnkRxTrapDecision {
            action: woe::FnkRxTrapAction::NormalStack,
            trap_type: 0,
            trap_reason: 0,
            source_port: 0,
            target_vport: 0,
            reorder_flag: 0,
            low_power_flag: 0,
            is_short_wifi_trap: 0,
            is_q16_23: 0,
            _pad: [0; 3],
        };
        assert_eq!(ferro_npu_rx_trap_classify(&inp, &mut dec), OK);
        assert_eq!(dec.action, woe::FnkRxTrapAction::RAW_TRAP62);

        // WOESCH RAM 2 zero-fill Iron Law check via FFI
        let mut ind_cmd = codecs::tcf::WoeschIndCmd {
            cmd_word: 0,
            data_word: 0,
            value_mask: 0,
            write: false,
            _pad: [0; 3],
        };
        assert_eq!(ferro_npu_tcf_woesch_ind_encode(0, 65, 2, 1, 0, &mut ind_cmd), EINVAL);
        assert_eq!(ferro_npu_tcf_woesch_ind_encode(0, 65, 2, 1, 10, &mut ind_cmd), OK);
        assert_eq!(ind_cmd.data_word, 10);

        // EQ2 verifier FFI
        let mut eq2 = woe::FnkEq2Report {
            free: 0,
            inflight: 0,
            deferred: 0,
            rsv: 0,
            sum: 0,
            token_count: 0,
            ok: 0,
            underflow: 0,
            deferred_mismatch: 0,
            _pad: 0,
        };
        assert_eq!(ferro_npu_eq2_verify(7000, 167, 10, 10, 1, 7168, &mut eq2), OK);
        assert_eq!(eq2.ok, 1);

        // TCF 15-section bases FFI
        let mut bases = [0u32; 15];
        assert_eq!(
            ferro_npu_tcf_compute_bases(0x9500_0000, 0x0120_0000, bases.as_mut_ptr()),
            OK
        );
        assert_eq!(bases[0], 0x9500_0000);
        assert_eq!(ferro_npu_tcf_is_private_qid(64), 0);
        assert_eq!(ferro_npu_tcf_is_private_qid(65), 1);

        // SQM hi_eval_stage FFI
        let hw_in = sqm::FnkHiWindowInput {
            window_bytes: 0,
            window_pkts: 30,
            window_rt_pkts: 30,
            dt_ms: 500,
            link_down_kbps: 360_000,
            force_attack: 1,
            _pad: [0; 7],
        };
        assert_eq!(ferro_npu_sqm_hi_eval_stage(&hw_in), sqm::FnkHiStage::Light as u8);
    }
}
