// SPDX-License-Identifier: GPL-2.0-only
//! `/dev/zx279133-ctl` ioctl `0x01..0x0f` ABI definitions & pure `#![no_std]`
//! validators (`425`, `737`, `741`, `749`, `763`), including the explicit fix
//! for the `763` ioctl `0x0f` inverted bidirectional tuple symmetry bug.

pub const EINVAL: i32 = -22;
pub const EOPNOTSUPP: i32 = -95;
pub const EAFNOSUPPORT: i32 = -97;
pub const EPROTONOSUPPORT: i32 = -93;

pub const AF_INET: u8 = 2;
pub const AF_INET6: u8 = 10;
pub const IPPROTO_TCP: u8 = 6;
pub const IPPROTO_UDP: u8 = 17;
pub const VLAN_VID_MASK: u16 = 0x0fff;

/// `/dev/zx279133-ctl` magic byte and ABI versions (`425`, `737`, `763`).
pub const CTL_IOC_MAGIC: u8 = b'N';
pub const CTL_VERSION: u32 = 2;
pub const AUDIT_VERSION: u32 = 1;
pub const FLOW_API_VERSION: u32 = 1;

/// Linux `asm-generic/ioctl.h` command number encoding.
const IOC_NRSHIFT: u32 = 0;
const IOC_TYPESHIFT: u32 = 8;
const IOC_SIZESHIFT: u32 = 16;
const IOC_DIRSHIFT: u32 = 30;
const IOC_WRITE: u32 = 1;
const IOC_READ: u32 = 2;

#[inline]
pub const fn ioc(dir: u32, ty: u8, nr: u8, size: usize) -> u32 {
    (dir << IOC_DIRSHIFT)
        | ((ty as u32) << IOC_TYPESHIFT)
        | ((nr as u32) << IOC_NRSHIFT)
        | (((size as u32) & 0x3fff) << IOC_SIZESHIFT)
}

#[inline]
pub const fn ior(ty: u8, nr: u8, size: usize) -> u32 {
    ioc(IOC_READ, ty, nr, size)
}

#[inline]
pub const fn iow(ty: u8, nr: u8, size: usize) -> u32 {
    ioc(IOC_WRITE, ty, nr, size)
}

#[inline]
pub const fn iowr(ty: u8, nr: u8, size: usize) -> u32 {
    ioc(IOC_READ | IOC_WRITE, ty, nr, size)
}

/// Decoded ioctl command dispatch table (`0x01..0x0f`).
#[repr(u8)]
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub enum CtlIoctlKind {
    GetClients = 0x01,
    SetClient = 0x02,
    DumpFlows = 0x03,
    GetQosStatus = 0x04,
    QosOp = 0x05,
    SyncWanPorts = 0x06,
    SqmSnap = 0x07,
    SqmCmd = 0x08,
    SqmMacSnap = 0x09,
    TunOp = 0x0a,
    MeshRoam = 0x0b,
    WanBinding = 0x8b, // nr=0x0b, distinct struct size (36B vs 24B)
    AuditOp = 0x0c,
    GetQosTelemetry = 0x0d,
    TunCfgV2 = 0x0e,
    FlowOp = 0x0f,
}

// ==================== UAPI Batch Limits & Flags ====================

pub const MAX_FLOWS_BATCH: u32 = 4096;
pub const WAN_MAX_PORTS: u32 = 8;
pub const SQM_MAX_WL_BATCH: u32 = 512;
pub const SQM_MAX_APPHIT_BATCH: u32 = 64;
pub const SQM_MAX_FCAP_BATCH: u32 = 1024;
pub const SQM_MAX_CLIENT_BATCH: u32 = 256;
pub const SQM_MAX_PORT_BATCH: u32 = 512;
pub const SQM_MAX_MAC_BATCH: u32 = 256;
pub const SQM_MAX_MPOL_BATCH: u32 = 64;
pub const SQM_MAX_AUDIT_BATCH: u32 = 64;
pub const SQM_MAX_CMD_BYTES: u32 = 65536;
pub const TUN_CMD_MAX: u32 = 512;
pub const AUDIT_MAX_DRAIN: u32 = 64;

pub const QOS_F_ALL_MASK: u32 = 0x3f;
pub const QOS_OP_SET_SHAPER: u32 = 1;
pub const QOS_OP_CLEAR_SHAPER: u32 = 2;
pub const QOS_OP_SET_SCHED: u32 = 3;
pub const QOS_OP_CLEAR_SCHED: u32 = 4;
pub const QOS_OP_SET_FLAGS: u32 = 5;

pub const WAN_OP_GET: u32 = 0;
pub const WAN_OP_SYNC: u32 = 1;
pub const WAN_OP_SET_ONE: u32 = 2;

pub const TUN_OP_GET: u32 = 0;
pub const TUN_OP_SET_CMD: u32 = 1;

pub const MESH_ROAM_F_ALL_BACKHAUL: u32 = 1 << 0;
pub const WAN_BIND_F_FLUSH: u32 = 1 << 0;

pub const AUDIT_OP_GET_STATUS: u32 = 0;
pub const AUDIT_OP_SET_CFG: u32 = 1;
pub const AUDIT_OP_DRAIN: u32 = 2;
pub const AUDIT_OP_CLEAR: u32 = 3;

pub const TUN_V2_OP_APPLY_FULL: u32 = 1;
pub const TUN_V2_OP_UPDATE_PORTS: u32 = 2;
pub const TUN_V2_OP_DIRECT_BATCH: u32 = 3;
pub const TUN_V2_OP_DIRECT_FLUSH: u32 = 4;
pub const TUN_V2_OP_GET_STATS: u32 = 5;
pub const TUN_V2_OP_DISABLE: u32 = 6;
pub const TUN_V2_MAX_V4_RANGES: u32 = 16384;
pub const TUN_V2_MAX_V6_RANGES: u32 = 16384;
pub const TUN_V2_MAX_MACS: u16 = 256;
pub const TUN_V2_PORT_BYTES: u32 = 16384;
pub const TUN_V2_DIRECT_BATCH_MAX: u32 = 256;

/// `0x0f` `FLOW_OP` operation codes, lease bounds, and flags (`763`).
pub const FLOW_OP_ADD: u32 = 1;
pub const FLOW_OP_DEL: u32 = 2;
pub const FLOW_OP_GET: u32 = 3;
pub const FLOW_OP_FLUSH: u32 = 4;
pub const FLOW_OP_REFRESH: u32 = 5;

pub const FLOW_LEASE_DEFAULT_MS: u32 = 300_000;
pub const FLOW_LEASE_MAX_MS: u32 = 3_600_000;

pub const FLOW_F_SNAT4: u32 = 1 << 0;
pub const FLOW_F_DNAT4: u32 = 1 << 1;
pub const FLOW_F_SNAT6: u32 = 1 << 2;
pub const FLOW_F_DNAT6: u32 = 1 << 3;
pub const FLOW_F_PORT_XLATE: u32 = 1 << 4;
pub const FLOW_F_QUEUE: u32 = 1 << 5;
pub const FLOW_F_SUPPORTED_MASK: u32 =
    FLOW_F_SNAT4 | FLOW_F_DNAT4 | FLOW_F_SNAT6 | FLOW_F_DNAT6 | FLOW_F_PORT_XLATE | FLOW_F_QUEUE;

pub const FLOW_S_ACTIVE: u32 = 1 << 0;
pub const FLOW_S_PARTIAL: u32 = 1 << 1;
pub const FLOW_S_STALE: u32 = 1 << 2;
pub const FLOW_S_COUNTER_ERR: u32 = 1 << 3;

// ==================== UAPI `#[repr(C)]` Request Structs ====================

#[repr(C)]
#[derive(Copy, Clone, Debug, Default, Eq, PartialEq)]
pub struct ClientReq {
    pub mac: [u8; 6],
    pub reserved: u16,
    pub burst_bytes: u32,
    pub reserved2: u32,
    pub upload_bps: u64,
    pub download_bps: u64,
}

#[repr(C)]
#[derive(Copy, Clone, Debug, Default, Eq, PartialEq)]
pub struct FlowsReq {
    pub version: u32,
    pub max_records: u32,
    pub count: u32,
    pub total_zcam: u32,
    pub total_ddr: u32,
    pub reserved: u32,
    pub records_ptr: u64,
}

#[repr(C)]
#[derive(Copy, Clone, Debug, Default, Eq, PartialEq)]
pub struct QosOpReq {
    pub version: u32,
    pub op: u32,
    pub ifname: [u8; 16],
    pub queue: u8,
    pub strict_queue: u8,
    pub reserved: u16,
    pub rate_kbps: u32,
    pub cap_raw: u32,
    pub flags_mask: u32,
    pub flags_val: u32,
    pub cir_kbps: u32,
    pub weights: [u32; 8],
}

#[repr(C)]
#[derive(Copy, Clone, Debug, Default, Eq, PartialEq)]
pub struct WanPortsReq {
    pub version: u32,
    pub op: u32,
    pub count: u32,
    pub active_count: u32,
    pub wan_enable: u32,
    pub has_pon_port: u32,
    pub ifnames: [[u8; 16]; 8],
    pub active_ifnames: [[u8; 16]; 8],
}

#[repr(C)]
#[derive(Copy, Clone, Debug, Default, Eq, PartialEq)]
pub struct SqmCmdReq {
    pub version: u32,
    pub flags: u32,
    pub len: u32,
    pub reserved: u32,
    pub buf_ptr: u64,
}

#[repr(C)]
#[derive(Copy, Clone, Debug, Default, Eq, PartialEq)]
pub struct SqmSnapBounds {
    pub version: u32,
    pub max_whitelist: u32,
    pub whitelist_ptr: u64,
    pub max_app_hits: u32,
    pub app_hits_ptr: u64,
    pub max_flow_caps: u32,
    pub flow_caps_ptr: u64,
    pub max_clients: u32,
    pub clients_ptr: u64,
    pub max_ports: u32,
    pub ports_ptr: u64,
}

#[repr(C)]
#[derive(Copy, Clone, Debug, Default, Eq, PartialEq)]
pub struct SqmMacSnapBounds {
    pub version: u32,
    pub max_macs: u32,
    pub macs_ptr: u64,
    pub max_rules: u32,
    pub rules_ptr: u64,
    pub max_audits: u32,
    pub audits_ptr: u64,
}

#[repr(C)]
#[derive(Copy, Clone, Debug, Default, Eq, PartialEq)]
pub struct MeshRoamReq {
    pub sta_mac: [u8; 6],
    pub vid: u16,
    pub new_ifindex: u32,
    pub flags: u32,
    pub flushed_fdb: u32,
    pub flushed_flows: u32,
}

#[repr(C)]
#[derive(Copy, Clone, Debug, Default, Eq, PartialEq)]
pub struct WanBindingReq {
    pub version: u32,
    pub flags: u32,
    pub ifindex: u32,
    pub vlan_id: u16,
    pub pppoe_sid: u16,
    pub wanid_mask: u32,
    pub matched: u32,
    pub flushed: u32,
    pub reserved: u32,
}

#[repr(C)]
#[derive(Copy, Clone, Debug, Default, Eq, PartialEq)]
pub struct AuditOpReq {
    pub version: u32,
    pub op: u32,
    pub cfg_flags: u32,
    pub quic_budget_pps: u32,
    pub cursor_seq: u64,
    pub write_seq: u64,
    pub dropped_ring: u64,
    pub total_events: u64,
    pub dns_hits: u64,
    pub http_hits: u64,
    pub tls_hits: u64,
    pub quic_hits: u64,
    pub quic_budget_skips: u64,
    pub sqm_block_hits: u64,
    pub hw_zcam_flows: u32,
    pub hw_ddr_flows: u32,
    pub ring_capacity: u32,
    pub max_recs: u32,
    pub out_recs: u32,
    pub selftest_ok: u32,
    pub recs_ptr: u64,
}

#[repr(C)]
#[derive(Copy, Clone, Debug, Default, Eq, PartialEq)]
pub struct QosTelemetry {
    pub version: u32,
    pub flags: u32,
    pub mono_ns: u64,
    pub ul_tx_bytes: u64,
    pub dl_tx_bytes: u64,
    pub usch_red_qlen_max: u32,
    pub ssch_red_qlen_max: u32,
    pub usch_red_qlen_sum: u32,
    pub ssch_red_qlen_sum: u32,
    pub plcr_active_buckets: u32,
    pub plcr_max_buckets: u32,
    pub rx_sqm_port_hints: u64,
    pub usch_q_blocks: [u16; 8],
    pub ssch_q_blocks: [u16; 8],
}

#[repr(C)]
#[derive(Copy, Clone, Debug, Default, Eq, PartialEq)]
pub struct TunV2Req {
    pub version: u32,
    pub op: u32,
    pub flags: u32,
    pub route_fwmark: u32,
    pub tun_name: [u8; 16],
    pub lan_name: [u8; 16],
    pub fakeip4_net: u32,
    pub fakeip4_plen: u8,
    pub fakeip6_plen: u8,
    pub lan_mac_count: u16,
    pub fakeip6_hi: u64,
    pub fakeip6_lo: u64,
    pub bypass_v4_count: u32,
    pub bypass_v6_count: u32,
    pub lan_acl_v4_count: u32,
    pub lan_acl_v6_count: u32,
    pub direct_batch_count: u32,
    pub port_bitmap_bytes: u32,
    pub bypass_v4_ptr: u64,
    pub bypass_v6_ptr: u64,
    pub lan_acl_v4_ptr: u64,
    pub lan_acl_v6_ptr: u64,
    pub lan_macs_ptr: u64,
    pub port_bitmap_ptr: u64,
    pub direct_batch_ptr: u64,
    pub status_flags: u32,
    pub direct_ht_entries: u32,
    pub rx_fakeip_hits: u64,
    pub rx_route_hits: u64,
    pub rx_dport_bypasses: u64,
    pub rx_cn_acl_bypasses: u64,
    pub rx_direct_ht_hits: u64,
    pub tx_dl_direct_pkts: u64,
    pub tx_dl_sqm_punts: u64,
}

/// Exact UAPI `struct zte_npu_flow_dir` (`763`).
#[repr(C)]
#[derive(Copy, Clone, Debug, Default, Eq, PartialEq)]
pub struct FlowDir {
    pub ingress_ifindex: u32,
    pub egress_ifindex: u32,
    pub family: u8,
    pub proto: u8,
    pub sport: u16,
    pub dport: u16,
    pub xsport: u16,
    pub xdport: u16,
    pub src: [u8; 16],
    pub dst: [u8; 16],
    pub xsrc: [u8; 16],
    pub xdst: [u8; 16],
    pub eth_src: [u8; 6],
    pub eth_dst: [u8; 6],
    pub queue: u8,
    pub pad0: u8,
    pub reserved0: u16,
    pub flags: u32,
    pub reserved: [u32; 2],
}

/// Exact UAPI `struct zte_npu_flow_op_req` (`763`, ioctl `0x0f`).
#[repr(C)]
#[derive(Copy, Clone, Debug, Default, Eq, PartialEq)]
pub struct FlowOpReq {
    pub version: u32,
    pub op: u32,
    pub flags: u32,
    pub lease_ms: u32,
    pub handle: u64,
    pub status: u32,
    pub count: u32,
    pub owner_pid: u32,
    pub owner_uid: u32,
    pub packets: u64,
    pub bytes: u64,
    pub fwd: FlowDir,
    pub rev: FlowDir,
}

/// Exact encoded Linux ioctl numbers for `/dev/zx279133-ctl`.
pub const IOC_SET_CLIENT: u32 = iow(CTL_IOC_MAGIC, 0x02, core::mem::size_of::<ClientReq>());
pub const IOC_DUMP_FLOWS: u32 = iowr(CTL_IOC_MAGIC, 0x03, core::mem::size_of::<FlowsReq>());
pub const IOC_QOS_OP: u32 = iow(CTL_IOC_MAGIC, 0x05, core::mem::size_of::<QosOpReq>());
pub const IOC_SYNC_WAN_PORTS: u32 = iowr(CTL_IOC_MAGIC, 0x06, core::mem::size_of::<WanPortsReq>());
pub const IOC_SQM_CMD: u32 = iow(CTL_IOC_MAGIC, 0x08, core::mem::size_of::<SqmCmdReq>());
pub const IOC_MESH_ROAM: u32 = iowr(CTL_IOC_MAGIC, 0x0b, core::mem::size_of::<MeshRoamReq>());
pub const IOC_WAN_BINDING: u32 = iowr(CTL_IOC_MAGIC, 0x0b, core::mem::size_of::<WanBindingReq>());
pub const IOC_AUDIT_OP: u32 = iowr(CTL_IOC_MAGIC, 0x0c, core::mem::size_of::<AuditOpReq>());
pub const IOC_GET_QOS_TELEMETRY: u32 =
    ior(CTL_IOC_MAGIC, 0x0d, core::mem::size_of::<QosTelemetry>());
pub const IOC_TUN_CFG_V2: u32 = iowr(CTL_IOC_MAGIC, 0x0e, core::mem::size_of::<TunV2Req>());
pub const IOC_FLOW_OP: u32 = iowr(CTL_IOC_MAGIC, 0x0f, core::mem::size_of::<FlowOpReq>());

// ==================== Shared Validation Helpers ====================

/// Returns `true` if `mac` is a valid unicast Ethernet address
/// (`is_valid_ether_addr`: not all-zero and multicast bit `mac[0] & 1 == 0`).
#[inline]
pub const fn is_valid_unicast_mac(mac: &[u8; 6]) -> bool {
    if (mac[0] & 0x01) != 0 {
        return false;
    }
    (mac[0] | mac[1] | mac[2] | mac[3] | mac[4] | mac[5]) != 0
}

#[inline]
const fn addr_len(family: u8) -> usize {
    if family == AF_INET6 { 16 } else { 4 }
}

/// Returns `true` if the active address bytes (`4B` for `AF_INET`, `16B` for `AF_INET6`)
/// are all zero.
#[inline]
pub const fn is_addr_zero(family: u8, addr: &[u8; 16]) -> bool {
    let n = addr_len(family);
    let mut acc = 0u8;
    let mut i = 0;
    while i < n {
        acc |= addr[i];
        i += 1;
    }
    acc == 0
}

/// Returns `true` if the active address bytes (`4B` for `AF_INET`, `16B` for `AF_INET6`)
/// of `a` and `b` are equal.
#[inline]
pub const fn addr_eq(family: u8, a: &[u8; 16], b: &[u8; 16]) -> bool {
    let n = addr_len(family);
    let mut diff = 0u8;
    let mut i = 0;
    while i < n {
        diff |= a[i] ^ b[i];
        i += 1;
    }
    diff == 0
}

#[inline]
const fn has_valid_ifname(name: &[u8; 16]) -> bool {
    let mut i = 0;
    while i < 16 {
        if name[i] == 0 {
            return i > 0;
        }
        i += 1;
    }
    false
}

// ==================== Validators for `0x02..0x0e` ====================

/// Validates `0x02` `SET_CLIENT` (`425`).
pub const fn validate_set_client(req: &ClientReq) -> Result<(), i32> {
    if req.reserved != 0 || req.reserved2 != 0 || !is_valid_unicast_mac(&req.mac) {
        return Err(EINVAL);
    }
    Ok(())
}

/// Validates `0x03` `DUMP_FLOWS` (`425`), returning the clamped batch capacity.
pub const fn validate_dump_flows(req: &FlowsReq) -> Result<u32, i32> {
    if req.version != CTL_VERSION || req.reserved != 0 {
        return Err(EINVAL);
    }
    let cap = if req.max_records > MAX_FLOWS_BATCH {
        MAX_FLOWS_BATCH
    } else {
        req.max_records
    };
    if cap != 0 && req.records_ptr == 0 {
        return Err(EINVAL);
    }
    Ok(cap)
}

/// Validates `0x05` `QOS_OP` (`425`/`737`).
pub const fn validate_qos_op(req: &QosOpReq) -> Result<(), i32> {
    if req.version != CTL_VERSION || req.reserved != 0 {
        return Err(EINVAL);
    }
    match req.op {
        QOS_OP_SET_FLAGS => {
            if (req.flags_mask & !QOS_F_ALL_MASK) != 0 || (req.flags_val & !QOS_F_ALL_MASK) != 0 {
                return Err(EINVAL);
            }
            Ok(())
        }
        QOS_OP_SET_SHAPER | QOS_OP_CLEAR_SHAPER => {
            if !has_valid_ifname(&req.ifname) || req.queue > 8 {
                return Err(EINVAL);
            }
            Ok(())
        }
        QOS_OP_SET_SCHED => {
            if !has_valid_ifname(&req.ifname) || req.strict_queue > 8 {
                return Err(EINVAL);
            }
            Ok(())
        }
        QOS_OP_CLEAR_SCHED => {
            if !has_valid_ifname(&req.ifname) {
                return Err(EINVAL);
            }
            Ok(())
        }
        _ => Err(EINVAL),
    }
}

/// Validates `0x06` `SYNC_WAN_PORTS` (`425`).
pub const fn validate_sync_wan_ports(req: &WanPortsReq) -> Result<(), i32> {
    if req.version != CTL_VERSION || req.op > WAN_OP_SET_ONE || req.count > WAN_MAX_PORTS {
        return Err(EINVAL);
    }
    Ok(())
}

/// Validates `0x07` `SQM_SNAP` batch pointers and bounds (`425`).
pub const fn validate_sqm_snap(b: &SqmSnapBounds) -> Result<[u32; 5], i32> {
    if b.version != CTL_VERSION {
        return Err(EINVAL);
    }
    let wl = min_u32(b.max_whitelist, SQM_MAX_WL_BATCH);
    let app = min_u32(b.max_app_hits, SQM_MAX_APPHIT_BATCH);
    let fc = min_u32(b.max_flow_caps, SQM_MAX_FCAP_BATCH);
    let cli = min_u32(b.max_clients, SQM_MAX_CLIENT_BATCH);
    let prt = min_u32(b.max_ports, SQM_MAX_PORT_BATCH);
    if (wl != 0 && b.whitelist_ptr == 0)
        || (app != 0 && b.app_hits_ptr == 0)
        || (fc != 0 && b.flow_caps_ptr == 0)
        || (cli != 0 && b.clients_ptr == 0)
        || (prt != 0 && b.ports_ptr == 0)
    {
        return Err(EINVAL);
    }
    Ok([wl, app, fc, cli, prt])
}

/// Validates `0x08` `SQM_CMD` header and optional command buffer (rejecting embedded NULs, `425`).
pub fn validate_sqm_cmd(req: &SqmCmdReq, payload: Option<&[u8]>) -> Result<(), i32> {
    if req.version != CTL_VERSION
        || req.flags != 0
        || req.reserved != 0
        || req.len == 0
        || req.len > SQM_MAX_CMD_BYTES
        || req.buf_ptr == 0
    {
        return Err(EINVAL);
    }
    if let Some(buf) = payload {
        if buf.len() != (req.len as usize) {
            return Err(EINVAL);
        }
        let mut i = 0;
        while i < buf.len() {
            if let Some(&b) = buf.get(i) {
                if b == 0 {
                    return Err(EINVAL);
                }
            }
            i += 1;
        }
    }
    Ok(())
}

/// Validates `0x09` `SQM_MAC_SNAP` batch pointers and bounds (`425`).
pub const fn validate_sqm_mac_snap(b: &SqmMacSnapBounds) -> Result<[u32; 3], i32> {
    if b.version != CTL_VERSION {
        return Err(EINVAL);
    }
    let m = min_u32(b.max_macs, SQM_MAX_MAC_BATCH);
    let r = min_u32(b.max_rules, SQM_MAX_MPOL_BATCH);
    let a = min_u32(b.max_audits, SQM_MAX_AUDIT_BATCH);
    if (m != 0 && b.macs_ptr == 0)
        || (r != 0 && b.rules_ptr == 0)
        || (a != 0 && b.audits_ptr == 0)
    {
        return Err(EINVAL);
    }
    Ok([m, r, a])
}

/// Validates `0x0a` `TUN_OP` (`425`).
pub const fn validate_tun_op(version: u32, op: u32, cmd_len: u32) -> Result<(), i32> {
    if version != CTL_VERSION {
        return Err(EINVAL);
    }
    match op {
        TUN_OP_GET => Ok(()),
        TUN_OP_SET_CMD => {
            if cmd_len == 0 || cmd_len > TUN_CMD_MAX {
                Err(EINVAL)
            } else {
                Ok(())
            }
        }
        _ => Err(EINVAL),
    }
}

/// Validates `0x0b` `MESH_ROAM` (`737`).
pub const fn validate_mesh_roam(req: &MeshRoamReq) -> Result<(), i32> {
    if (req.flags & !MESH_ROAM_F_ALL_BACKHAUL) != 0 || req.vid >= VLAN_VID_MASK {
        return Err(EINVAL);
    }
    if (req.flags & MESH_ROAM_F_ALL_BACKHAUL) == 0 && !is_valid_unicast_mac(&req.sta_mac) {
        return Err(EINVAL);
    }
    Ok(())
}

/// Validates `0x0b` `WAN_BINDING` (`749`).
pub const fn validate_wan_binding(req: &WanBindingReq) -> Result<(), i32> {
    if req.version != CTL_VERSION
        || req.reserved != 0
        || (req.flags & !WAN_BIND_F_FLUSH) != 0
        || req.ifindex == 0
        || req.ifindex > (i32::MAX as u32)
        || req.vlan_id >= VLAN_VID_MASK
        || req.pppoe_sid == 0xffff
    {
        return Err(EINVAL);
    }
    Ok(())
}

/// Validates `0x0c` `AUDIT_OP` (`737`), returning clamped drain capacity.
pub const fn validate_audit_op(req: &AuditOpReq) -> Result<u32, i32> {
    if req.version != AUDIT_VERSION || req.op > AUDIT_OP_CLEAR {
        return Err(EINVAL);
    }
    if req.op == AUDIT_OP_DRAIN && req.max_recs != 0 {
        if req.recs_ptr == 0 {
            return Err(EINVAL);
        }
        return Ok(min_u32(req.max_recs, AUDIT_MAX_DRAIN));
    }
    Ok(0)
}

/// Validates `0x0e` `TUN_CFG_V2` (`737`/`741`).
pub const fn validate_tun_v2(req: &TunV2Req) -> Result<(), i32> {
    if req.version != CTL_VERSION || req.op < TUN_V2_OP_APPLY_FULL || req.op > TUN_V2_OP_DISABLE {
        return Err(EINVAL);
    }
    if req.bypass_v4_count > TUN_V2_MAX_V4_RANGES
        || req.bypass_v6_count > TUN_V2_MAX_V6_RANGES
        || req.lan_acl_v4_count > TUN_V2_MAX_V4_RANGES
        || req.lan_acl_v6_count > TUN_V2_MAX_V6_RANGES
        || req.lan_mac_count > TUN_V2_MAX_MACS
        || req.direct_batch_count > TUN_V2_DIRECT_BATCH_MAX
        || (req.port_bitmap_bytes != 0 && req.port_bitmap_bytes != TUN_V2_PORT_BYTES)
    {
        return Err(EINVAL);
    }
    if (req.bypass_v4_count != 0 && req.bypass_v4_ptr == 0)
        || (req.bypass_v6_count != 0 && req.bypass_v6_ptr == 0)
        || (req.lan_acl_v4_count != 0 && req.lan_acl_v4_ptr == 0)
        || (req.lan_acl_v6_count != 0 && req.lan_acl_v6_ptr == 0)
        || (req.lan_mac_count != 0 && req.lan_macs_ptr == 0)
        || (req.port_bitmap_bytes != 0 && req.port_bitmap_ptr == 0)
        || (req.direct_batch_count != 0 && req.direct_batch_ptr == 0)
    {
        return Err(EINVAL);
    }
    Ok(())
}

// ==================== `0x0f` `FLOW_OP` Validator (Fixes `763` Bug!) ====================

/// Validates a single direction of a `0x0f` `FLOW_OP` bundle (`zx279133_ctl_build_rule`).
pub const fn validate_flow_dir(d: &FlowDir) -> Result<(), i32> {
    if d.family != AF_INET && d.family != AF_INET6 {
        return Err(EAFNOSUPPORT);
    }
    if d.proto != IPPROTO_TCP && d.proto != IPPROTO_UDP {
        return Err(EPROTONOSUPPORT);
    }
    if d.ingress_ifindex == 0 || d.egress_ifindex == 0 {
        return Err(EINVAL);
    }
    if (d.flags & !FLOW_F_SUPPORTED_MASK) != 0 {
        return Err(EOPNOTSUPP);
    }
    if (d.flags & FLOW_F_QUEUE) != 0 && d.queue > 7 {
        return Err(EINVAL);
    }
    if d.pad0 != 0 || d.reserved0 != 0 || d.reserved[0] != 0 || d.reserved[1] != 0 {
        return Err(EINVAL);
    }
    if d.sport == 0 || d.dport == 0 || d.xsport == 0 || d.xdport == 0 {
        return Err(EINVAL);
    }
    if is_addr_zero(d.family, &d.src)
        || is_addr_zero(d.family, &d.dst)
        || is_addr_zero(d.family, &d.xsrc)
        || is_addr_zero(d.family, &d.xdst)
    {
        return Err(EINVAL);
    }
    if !is_valid_unicast_mac(&d.eth_src) || !is_valid_unicast_mac(&d.eth_dst) {
        return Err(EINVAL);
    }
    Ok(())
}

/// Validates a `0x0f` `ZTE_NPU_CTL_IOC_FLOW_OP` request, returning the normalized
/// lease duration in milliseconds (`0` for non-lease ops `DEL`/`GET`/`FLUSH`).
///
/// **Explicit `763` Bug Fix**:
/// Patch `763` (`zx279133-offload.c`, lines 656-659) inverted the address check
/// (`if (!zx279133_ctl_addr_diff(...)) return -EINVAL;`), which rejected every
/// valid symmetric NAT/routed pair and accepted asymmetric ones.
/// This validator enforces true bidirectional symmetry:
/// - `rev.src  == fwd.xdst`
/// - `rev.dst  == fwd.xsrc`
/// - `rev.xsrc == fwd.dst`
/// - `rev.xdst == fwd.src`
/// - `rev.sport == fwd.xdport && rev.dport == fwd.xsport`
/// - `rev.xsport == fwd.dport && rev.xdport == fwd.sport`
/// - `rev.ingress_ifindex == fwd.egress_ifindex && rev.egress_ifindex == fwd.ingress_ifindex`
pub const fn validate_flow_op(req: &FlowOpReq) -> Result<u32, i32> {
    if req.version != FLOW_API_VERSION {
        return Err(EINVAL);
    }
    if req.flags != 0 {
        return Err(EINVAL);
    }

    match req.op {
        FLOW_OP_ADD => {
            if let Err(e) = validate_flow_dir(&req.fwd) {
                return Err(e);
            }
            if let Err(e) = validate_flow_dir(&req.rev) {
                return Err(e);
            }
            if req.fwd.family != req.rev.family || req.fwd.proto != req.rev.proto {
                return Err(EINVAL);
            }
            if req.rev.ingress_ifindex != req.fwd.egress_ifindex
                || req.rev.egress_ifindex != req.fwd.ingress_ifindex
            {
                return Err(EINVAL);
            }
            // FIXED bidirectional address symmetry (replacing buggy `!addr_diff` in 763!).
            let fam = req.fwd.family;
            if !addr_eq(fam, &req.rev.src, &req.fwd.xdst)
                || !addr_eq(fam, &req.rev.dst, &req.fwd.xsrc)
                || !addr_eq(fam, &req.rev.xsrc, &req.fwd.dst)
                || !addr_eq(fam, &req.rev.xdst, &req.fwd.src)
            {
                return Err(EINVAL);
            }
            if req.rev.sport != req.fwd.xdport
                || req.rev.dport != req.fwd.xsport
                || req.rev.xsport != req.fwd.dport
                || req.rev.xdport != req.fwd.sport
            {
                return Err(EINVAL);
            }
            let lease_ms = if req.lease_ms != 0 {
                req.lease_ms
            } else {
                FLOW_LEASE_DEFAULT_MS
            };
            if lease_ms > FLOW_LEASE_MAX_MS {
                return Err(EINVAL);
            }
            Ok(lease_ms)
        }
        FLOW_OP_DEL | FLOW_OP_GET => {
            if req.handle == 0 {
                return Err(EINVAL);
            }
            Ok(0)
        }
        FLOW_OP_REFRESH => {
            if req.handle == 0 {
                return Err(EINVAL);
            }
            let lease_ms = if req.lease_ms != 0 {
                req.lease_ms
            } else {
                FLOW_LEASE_DEFAULT_MS
            };
            if lease_ms > FLOW_LEASE_MAX_MS {
                return Err(EINVAL);
            }
            Ok(lease_ms)
        }
        FLOW_OP_FLUSH => Ok(0),
        _ => Err(EINVAL),
    }
}

#[inline]
const fn min_u32(a: u32, b: u32) -> u32 {
    if a < b { a } else { b }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ip4(a: u8, b: u8, c: u8, d: u8) -> [u8; 16] {
        let mut out = [0u8; 16];
        out[0] = a;
        out[1] = b;
        out[2] = c;
        out[3] = d;
        out
    }

    fn sample_snat4_req() -> FlowOpReq {
        // LAN client 192.168.10.20:54321 -> 1.1.1.1:443, SNAT'd to 198.51.100.7:40001
        let lan_ip = ip4(192, 168, 10, 20);
        let wan_ip = ip4(198, 51, 100, 7);
        let srv_ip = ip4(1, 1, 1, 1);

        let fwd = FlowDir {
            ingress_ifindex: 5,
            egress_ifindex: 9,
            family: AF_INET,
            proto: IPPROTO_TCP,
            sport: 54321,
            dport: 443,
            xsport: 40001,
            xdport: 443,
            src: lan_ip,
            dst: srv_ip,
            xsrc: wan_ip,
            xdst: srv_ip,
            eth_src: [0x02, 0x11, 0x22, 0x33, 0x44, 0x55],
            eth_dst: [0x02, 0xaa, 0xbb, 0xcc, 0xdd, 0xee],
            queue: 4,
            pad0: 0,
            reserved0: 0,
            flags: FLOW_F_SNAT4 | FLOW_F_PORT_XLATE | FLOW_F_QUEUE,
            reserved: [0, 0],
        };
        let rev = FlowDir {
            ingress_ifindex: 9,
            egress_ifindex: 5,
            family: AF_INET,
            proto: IPPROTO_TCP,
            sport: 443,
            dport: 40001,
            xsport: 443,
            xdport: 54321,
            src: srv_ip,
            dst: wan_ip,
            xsrc: srv_ip,
            xdst: lan_ip,
            eth_src: [0x02, 0x11, 0x22, 0x33, 0x44, 0x01],
            eth_dst: [0x02, 0x66, 0x77, 0x88, 0x99, 0xaa],
            queue: 4,
            pad0: 0,
            reserved0: 0,
            flags: FLOW_F_DNAT4 | FLOW_F_PORT_XLATE | FLOW_F_QUEUE,
            reserved: [0, 0],
        };
        FlowOpReq {
            version: FLOW_API_VERSION,
            op: FLOW_OP_ADD,
            flags: 0,
            lease_ms: 0,
            handle: 0,
            status: 0,
            count: 0,
            owner_pid: 0,
            owner_uid: 0,
            packets: 0,
            bytes: 0,
            fwd,
            rev,
        }
    }

    #[test]
    fn ctl_abi_sizes_and_distinct_0x0b_ioctls() {
        // Patch 425 static_assert(sizeof(struct zte_npu_qos_telemetry) == 96).
        assert_eq!(core::mem::size_of::<QosTelemetry>(), 96);
        // Patch 749 static_assert(ZTE_NPU_CTL_IOC_WAN_BINDING != ZTE_NPU_CTL_IOC_MESH_ROAM).
        assert_eq!(core::mem::size_of::<MeshRoamReq>(), 24);
        assert_eq!(core::mem::size_of::<WanBindingReq>(), 32);
        assert_ne!(IOC_MESH_ROAM, IOC_WAN_BINDING);
    }

    #[test]
    fn ctl_0x0f_fix_accepts_valid_nat_and_routed_rejects_bad() {
        // 1. Valid IPv4 SNAT + port translation pair (was REJECTED by buggy 763!).
        let valid_nat = sample_snat4_req();
        assert_eq!(validate_flow_op(&valid_nat), Ok(FLOW_LEASE_DEFAULT_MS));

        // 2. Valid pure-routed IPv6 pair (xsrc == src, xdst == dst).
        let v6_lan: [u8; 16] = [
            0x20, 0x01, 0x0d, 0xb8, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x10,
        ];
        let v6_srv: [u8; 16] = [
            0x26, 0x06, 0x47, 0x00, 0x47, 0x00, 0, 0, 0, 0, 0, 0, 0, 0, 0x11, 0x11,
        ];
        let mut v6_req = valid_nat;
        v6_req.lease_ms = 60_000;
        v6_req.fwd.family = AF_INET6;
        v6_req.rev.family = AF_INET6;
        v6_req.fwd.proto = IPPROTO_UDP;
        v6_req.rev.proto = IPPROTO_UDP;
        v6_req.fwd.flags = 0;
        v6_req.rev.flags = 0;
        v6_req.fwd.src = v6_lan;
        v6_req.fwd.xsrc = v6_lan;
        v6_req.fwd.dst = v6_srv;
        v6_req.fwd.xdst = v6_srv;
        v6_req.fwd.xsport = v6_req.fwd.sport;
        v6_req.rev.src = v6_srv;
        v6_req.rev.xsrc = v6_srv;
        v6_req.rev.dst = v6_lan;
        v6_req.rev.xdst = v6_lan;
        v6_req.rev.dport = v6_req.fwd.sport;
        v6_req.rev.xdport = v6_req.fwd.sport;
        assert_eq!(validate_flow_op(&v6_req), Ok(60_000));

        // 3. Asymmetric address (rev.dst != fwd.xsrc) MUST be rejected!
        let mut asym_addr = valid_nat;
        asym_addr.rev.dst = ip4(198, 51, 100, 99);
        assert_eq!(validate_flow_op(&asym_addr), Err(EINVAL));

        // 4. Asymmetric port (rev.dport != fwd.xsport) MUST be rejected!
        let mut asym_port = valid_nat;
        asym_port.rev.dport = 40002;
        assert_eq!(validate_flow_op(&asym_port), Err(EINVAL));

        // 5. Asymmetric ifindex MUST be rejected!
        let mut asym_if = valid_nat;
        asym_if.rev.egress_ifindex = 7;
        assert_eq!(validate_flow_op(&asym_if), Err(EINVAL));

        // 6. Zero address / zero port / bad MAC / bad version / bad family / bad proto / oversized lease.
        let mut zero_ip = valid_nat;
        zero_ip.fwd.src = [0; 16];
        assert_eq!(validate_flow_op(&zero_ip), Err(EINVAL));

        let mut zero_port = valid_nat;
        zero_port.fwd.sport = 0;
        assert_eq!(validate_flow_op(&zero_port), Err(EINVAL));

        let mut mcast_mac = valid_nat;
        mcast_mac.fwd.eth_src[0] |= 0x01;
        assert_eq!(validate_flow_op(&mcast_mac), Err(EINVAL));

        let mut zero_mac = valid_nat;
        zero_mac.rev.eth_dst = [0; 6];
        assert_eq!(validate_flow_op(&zero_mac), Err(EINVAL));

        let mut bad_ver = valid_nat;
        bad_ver.version = 2;
        assert_eq!(validate_flow_op(&bad_ver), Err(EINVAL));

        let mut bad_fam = valid_nat;
        bad_fam.fwd.family = 99;
        assert_eq!(validate_flow_op(&bad_fam), Err(EAFNOSUPPORT));

        let mut bad_proto = valid_nat;
        bad_proto.fwd.proto = 1; // ICMP
        assert_eq!(validate_flow_op(&bad_proto), Err(EPROTONOSUPPORT));

        let mut bad_lease = valid_nat;
        bad_lease.lease_ms = FLOW_LEASE_MAX_MS + 1;
        assert_eq!(validate_flow_op(&bad_lease), Err(EINVAL));

        // 7. DEL/GET/REFRESH require non-zero handle; FLUSH allows handle=0.
        let mut del = FlowOpReq {
            version: FLOW_API_VERSION,
            op: FLOW_OP_DEL,
            ..Default::default()
        };
        assert_eq!(validate_flow_op(&del), Err(EINVAL));
        del.handle = 1;
        assert_eq!(validate_flow_op(&del), Ok(0));

        let flush = FlowOpReq {
            version: FLOW_API_VERSION,
            op: FLOW_OP_FLUSH,
            ..Default::default()
        };
        assert_eq!(validate_flow_op(&flush), Ok(0));
    }

    #[test]
    fn ctl_0x02_to_0x0e_validators() {
        let mut creq = ClientReq {
            mac: [0x02, 0x11, 0x22, 0x33, 0x44, 0x55],
            ..Default::default()
        };
        assert_eq!(validate_set_client(&creq), Ok(()));
        creq.reserved = 1;
        assert_eq!(validate_set_client(&creq), Err(EINVAL));

        let freq = FlowsReq {
            version: CTL_VERSION,
            max_records: 8000,
            records_ptr: 0x1000,
            ..Default::default()
        };
        assert_eq!(validate_dump_flows(&freq), Ok(MAX_FLOWS_BATCH));

        let mut qreq = QosOpReq {
            version: CTL_VERSION,
            op: QOS_OP_SET_SHAPER,
            queue: 8,
            ..Default::default()
        };
        qreq.ifname[..4].copy_from_slice(b"pon0");
        assert_eq!(validate_qos_op(&qreq), Ok(()));
        qreq.queue = 9;
        assert_eq!(validate_qos_op(&qreq), Err(EINVAL));

        let scmd = SqmCmdReq {
            version: CTL_VERSION,
            flags: 0,
            len: 4,
            reserved: 0,
            buf_ptr: 0x2000,
        };
        assert_eq!(validate_sqm_cmd(&scmd, Some(b"ping")), Ok(()));
        assert_eq!(validate_sqm_cmd(&scmd, Some(b"pi\0g")), Err(EINVAL));

        let wbind = WanBindingReq {
            version: CTL_VERSION,
            flags: WAN_BIND_F_FLUSH,
            ifindex: 3,
            vlan_id: 100,
            pppoe_sid: 0x1234,
            ..Default::default()
        };
        assert_eq!(validate_wan_binding(&wbind), Ok(()));

        let mroam = MeshRoamReq {
            sta_mac: [0x02, 0xaa, 0xbb, 0xcc, 0xdd, 0xee],
            vid: 0,
            new_ifindex: 4,
            flags: 0,
            flushed_fdb: 0,
            flushed_flows: 0,
        };
        assert_eq!(validate_mesh_roam(&mroam), Ok(()));
    }
}
