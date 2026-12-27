// SPDX-License-Identifier: GPL-2.0-only
// FerroOS 6.1.1 Zero-Backend Interactive Online Demo Sandbox Shim
// Loaded BEFORE main.js — intercepts window.fetch & window.EventSource for /api/*
// with live animated telemetry, 4 hardware board profiles, VPS IPsec blackhole fault
// simulation & recovery, 13-LED panel toggle, and Glacier Blue / Midnight Sapphire toggle.

(function initFerroDemoSandbox() {
  'use strict';

  if (typeof window === 'undefined' || window.__FERRO_DEMO_INSTALLED__) return;
  window.__FERRO_DEMO_INSTALLED__ = true;

  const NOW_S = () => Math.floor(Date.now() / 1000);
  const clamp = (v, lo, hi) => Math.max(lo, Math.min(hi, v));
  const jitter = (base, pct) => base * (1 + (Math.random() * 2 - 1) * pct);

  // ---------------------------------------------------------------------------
  // 1. Hardware Profiles (4 Flagship FerroOS Platforms)
  // ---------------------------------------------------------------------------
  const PROFILES = {
    g100s: {
      id: 'g100s',
      shortLabel: 'G100S Wi-Fi 7',
      menuLabel: '中兴 G100S-17N3 (Wi-Fi 7)',
      chipTag: 'ZX279133 · 2核 · Wi-Fi 7',
      board_id: 'g100s-17n3',
      compatible: 'zte,zxen-g100s-17n3',
      model: 'ZTE ZXEN G100S-17N3',
      hostname: 'FerroOS-G100S',
      kernel: 'Linux 6.6.86-ferro #611 SMP PREEMPT aarch64',
      soc: 'ZTE ZX279133 (2×Cortex-A53 @ 1.2 GHz)',
      cpuCores: 2,
      cpuFreqKhz: 1200000,
      cpuMaxMhz: 1200,
      availFreqs: [500000, 688128, 900000, 1000000, 1100000, 1200000],
      cpuBasePct: 16,
      tempSoc: 51.4,
      temp5g: 49.0,
      temp24g: 45.0,
      tempOpt: 42.6,
      physMemKb: 1048576,
      totalMemKb: 880640,
      hwReservedKb: 131072,
      availMemKb: 562176,
      hwPoolsKb: { bmu: 32768, se_hash: 24576, idm: 16384, ipsec: 16384, woe_ddr: 32768, tcf: 8192 },
      overlayTotalKb: 131072,
      overlayFreeKb: 96256,
      zramTotalKb: 262144,
      zramUsedKb: 28672,
      hasPon: true,
      ponMode: 'xgpon',
      ponRxDbm: -17.85,
      ponTxDbm: 4.12,
      ponBiasMa: 14.6,
      ponOltVendor: 'ZTEG',
      ponOnuId: 'ONU-17',
      hasFttr: true,
      fttrOnline: 2,
      fttrTotal: 2,
      hasSfpCombo: true,
      sfpPresent: false,
      sfpActive: false,
      sfpSpeed: 2500,
      hasUsb: true,
      lanCount: 5,
      wanIfname: 'pppoe-wan',
      wanProto: 'pppoe',
      wanRttBase: 8.4,
      downBaseBps: 485e6,
      upBaseBps: 92e6,
      hasWifi: true,
      wifiMlo: true,
      wifiDriver: 'mt7996e (MT7993 Wi-Fi 7)',
      wifi5Bw: 160,
      wifi5Ch: 36,
      wifi5Ht: 'EHT160',
      wifi24Bw: 40,
      wifi24Ch: 6,
      wifi24Ht: 'EHT40',
      npuBackend: 'zx279133_npu',
      cryptoBackend: 'zte_bttl_sec',
      zcamUsed: 312,
      zcamCap: 1024,
      ftTotal: 1280,
      ftHw: 1228,
      secPresent: true,
      secActive: true,
      woeActive: true,
      flashTopology: 'single_ubi_with_rescue',
      layoutDesc: '中兴双核光猫 UBI + 独立防变砖恢复分区',
      kernelPartBytes: 16777216,
      ports: [
        { name: 'pon', up: true, speed: 10000, cap: '10G/2.5G', duplex: 'full', rx_bps: 485e6, tx_bps: 92e6, rx_bytes: 2148e9, tx_bytes: 412e9 },
        { name: 'lan1', up: true, speed: 2500, cap: '2.5G 光电复用', duplex: 'full', rx_bps: 268e6, tx_bps: 48e6, rx_bytes: 982e9, tx_bytes: 215e9 },
        { name: 'lan2', up: true, speed: 1000, cap: '1G', duplex: 'full', rx_bps: 96e6, tx_bps: 24e6, rx_bytes: 615e9, tx_bytes: 128e9 },
        { name: 'lan3', up: true, speed: 1000, cap: '1G', duplex: 'full', rx_bps: 42e6, tx_bps: 11e6, rx_bytes: 284e9, tx_bytes: 52e9 },
        { name: 'lan4', up: false, speed: 0, cap: '1G', duplex: '', rx_bps: 0, tx_bps: 0, rx_bytes: 0, tx_bytes: 0 },
        { name: 'lan5', up: false, speed: 0, cap: '1G', duplex: '', rx_bps: 0, tx_bps: 0, rx_bytes: 0, tx_bytes: 0 },
      ],
    },
    tyfza1: {
      id: 'tyfza1',
      shortLabel: 'TYFZA1 螃蟹',
      menuLabel: '天邑 TYFZA1 (螃蟹 RTL9617C)',
      chipTag: 'RTL9617C · 4×A55 · 2.5G',
      board_id: 'tianyi-tyfza1',
      compatible: 'tianyi,tyfza1-2p5g',
      model: '天邑 TYFZA1 (RTL9617C 4×A55)',
      hostname: 'FerroOS-TYFZA1',
      kernel: 'Linux 6.18.64-taurus #611 SMP PREEMPT aarch64',
      soc: 'Realtek RTL9617C (4×Cortex-A55 @ 1.2 GHz + 2×MIPS PE)',
      cpuCores: 4,
      cpuFreqKhz: 1200000,
      cpuMaxMhz: 1200,
      availFreqs: [400000, 600000, 800000, 1000000, 1200000],
      cpuBasePct: 19,
      tempSoc: 48.2,
      temp5g: 46.0,
      temp24g: 43.0,
      tempOpt: 41.2,
      physMemKb: 524288,
      totalMemKb: 442368,
      hwReservedKb: 65536,
      availMemKb: 256000,
      hwPoolsKb: { bmu: 24576, se_hash: 16384, woe_ddr: 16384, other: 8192 },
      overlayTotalKb: 114688,
      overlayFreeKb: 82944,
      zramTotalKb: 262144,
      zramUsedKb: 41984,
      hasPon: true,
      ponMode: 'xgpon',
      ponRxDbm: -18.42,
      ponTxDbm: 3.85,
      ponBiasMa: 13.8,
      ponOltVendor: 'HWTC',
      ponOnuId: 'ONU-09',
      hasFttr: true,
      fttrOnline: 1,
      fttrTotal: 1,
      hasSfpCombo: false,
      sfpPresent: false,
      sfpActive: false,
      sfpSpeed: 0,
      hasUsb: false,
      lanCount: 4,
      wanIfname: 'pppoe-wan',
      wanProto: 'pppoe',
      wanRttBase: 7.9,
      downBaseBps: 640e6,
      upBaseBps: 118e6,
      hasWifi: true,
      wifiMlo: false,
      wifiDriver: 'rtw89 (RTL8852CE Wi-Fi 6 + WFO)',
      wifi5Bw: 80,
      wifi5Ch: 149,
      wifi5Ht: 'HE80',
      wifi24Bw: 40,
      wifi24Ch: 1,
      wifi24Ht: 'HE40',
      npuBackend: 'rtl9617c_pe',
      cryptoBackend: 'rtl9617c_pe_ipsec',
      zcamUsed: 248,
      zcamCap: 1024,
      ftTotal: 1040,
      ftHw: 984,
      secPresent: true,
      secActive: true,
      woeActive: true,
      flashTopology: 'fitblk_single_ubi',
      layoutDesc: 'Realtek Taurus fitblk 单 UBI（48 MiB 安全上限护栏）',
      kernelPartBytes: 16777216,
      ports: [
        { name: 'pon', up: true, speed: 10000, cap: '10G/2.5G', duplex: 'full', rx_bps: 640e6, tx_bps: 118e6, rx_bytes: 1620e9, tx_bytes: 318e9 },
        { name: 'lan1', up: true, speed: 2500, cap: '2.5G', duplex: 'full', rx_bps: 420e6, tx_bps: 74e6, rx_bytes: 1120e9, tx_bytes: 210e9 },
        { name: 'lan2', up: true, speed: 1000, cap: '1G', duplex: 'full', rx_bps: 112e6, tx_bps: 22e6, rx_bytes: 310e9, tx_bytes: 68e9 },
        { name: 'lan3', up: true, speed: 1000, cap: '1G', duplex: 'full', rx_bps: 48e6, tx_bps: 9e6, rx_bytes: 145e9, tx_bytes: 29e9 },
        { name: 'lan4', up: false, speed: 0, cap: '1G', duplex: '', rx_bps: 0, tx_bps: 0, rx_bytes: 0, tx_bytes: 0 },
        { name: 'lan5', up: false, speed: 0, cap: '1G', duplex: '', rx_bps: 0, tx_bps: 0, rx_bytes: 0, tx_bytes: 0 },
      ],
    },
    bpir4: {
      id: 'bpir4',
      shortLabel: 'BPI-R4 双 10G',
      menuLabel: 'Banana Pi BPI-R4 (双 10G)',
      chipTag: 'MT7988A · 4×A73 · 双 10G',
      board_id: 'bananapi-bpi-r4',
      compatible: 'bananapi,bpi-r4',
      model: 'Banana Pi BPI-R4 (MT7988A 双 10G)',
      hostname: 'FerroOS-BPI-R4',
      kernel: 'Linux 6.12.24-filogic #611 SMP PREEMPT aarch64',
      soc: 'MediaTek Filogic 880 MT7988A (4×Cortex-A73 @ 1.8 GHz)',
      cpuCores: 4,
      cpuFreqKhz: 1800000,
      cpuMaxMhz: 1800,
      availFreqs: [600000, 900000, 1200000, 1500000, 1800000],
      cpuBasePct: 12,
      tempSoc: 54.8,
      temp5g: 52.0,
      temp24g: 47.0,
      tempOpt: 44.5,
      physMemKb: 4194304,
      totalMemKb: 3932160,
      hwReservedKb: 262144,
      availMemKb: 3260416,
      hwPoolsKb: { bmu: 65536, se_hash: 65536, woe_ddr: 98304, ipsec: 32768 },
      overlayTotalKb: 524288,
      overlayFreeKb: 462848,
      zramTotalKb: 1048576,
      zramUsedKb: 18432,
      hasPon: false,
      ponMode: 'sfp10g',
      wanPortLabel: 'SFP+ WAN',
      wanPortSub: '10G SFP+',
      ponRxDbm: null,
      ponTxDbm: null,
      ponBiasMa: null,
      ponOltVendor: 'SFP+ 10GBASE-SR',
      ponOnuId: 'SFP1-WAN',
      hasFttr: false,
      fttrOnline: 0,
      fttrTotal: 0,
      hasSfpCombo: true,
      sfpPresent: true,
      sfpActive: true,
      sfpSpeed: 10000,
      hasUsb: false,
      lanCount: 4,
      wanIfname: 'sfp1',
      wanProto: 'dhcp',
      wanRttBase: 4.2,
      downBaseBps: 2180e6,
      upBaseBps: 640e6,
      hasWifi: true,
      wifiMlo: true,
      wifiDriver: 'mt7996e (BE14 Wi-Fi 7 + MTK WED)',
      wifi5Bw: 160,
      wifi5Ch: 36,
      wifi5Ht: 'EHT160',
      wifi24Bw: 40,
      wifi24Ch: 11,
      wifi24Ht: 'EHT40',
      npuBackend: 'mtk_ppe_wed',
      cryptoBackend: 'armv8_ce',
      zcamUsed: 684,
      zcamCap: 4096,
      ftTotal: 2460,
      ftHw: 2412,
      secPresent: true,
      secActive: true,
      woeActive: true,
      flashTopology: 'emmc_gpt',
      layoutDesc: '8 GiB eMMC GPT 分区布局（支持 SD/eMMC 双介质启动）',
      kernelPartBytes: 33554432,
      ports: [
        { name: 'pon', up: true, speed: 10000, cap: '10G SFP+', sub: '10G SFP+', duplex: 'full', rx_bps: 2180e6, tx_bps: 640e6, rx_bytes: 8420e9, tx_bytes: 2340e9 },
        { name: 'lan1', up: true, speed: 10000, cap: '10G SFP+', duplex: 'full', rx_bps: 1420e6, tx_bps: 380e6, rx_bytes: 5120e9, tx_bytes: 1410e9 },
        { name: 'lan2', up: true, speed: 1000, cap: '1G', duplex: 'full', rx_bps: 310e6, tx_bps: 92e6, rx_bytes: 1210e9, tx_bytes: 380e9 },
        { name: 'lan3', up: true, speed: 1000, cap: '1G', duplex: 'full', rx_bps: 185e6, tx_bps: 48e6, rx_bytes: 820e9, tx_bytes: 210e9 },
        { name: 'lan4', up: false, speed: 0, cap: '1G', duplex: '', rx_bps: 0, tx_bps: 0, rx_bytes: 0, tx_bytes: 0 },
        { name: 'lan5', up: false, speed: 0, cap: '1G', duplex: '', rx_bps: 0, tx_bps: 0, rx_bytes: 0, tx_bytes: 0 },
      ],
    },
    x86_64: {
      id: 'x86_64',
      shortLabel: 'x86_64 N100',
      menuLabel: '通用 x86_64 (N100)',
      chipTag: 'Intel N100 · 4核 · 8G RAM',
      board_id: 'generic-x86-64',
      compatible: 'generic,x86-64-n100',
      model: '通用 x86_64 (Intel N100 4核)',
      hostname: 'FerroOS-N100',
      kernel: 'Linux 6.12.24-ferro-x86 #611 SMP PREEMPT_DYNAMIC x86_64',
      soc: 'Intel Processor N100 (4×Gracemont @ 3.4 GHz · AES-NI)',
      cpuCores: 4,
      cpuFreqKhz: 2400000,
      cpuMaxMhz: 3400,
      availFreqs: [800000, 1200000, 1800000, 2400000, 3400000],
      cpuBasePct: 7,
      tempSoc: 41.5,
      temp5g: null,
      temp24g: null,
      tempOpt: null,
      physMemKb: 8388608,
      totalMemKb: 8192000,
      hwReservedKb: 0,
      availMemKb: 7380992,
      hwPoolsKb: {},
      overlayTotalKb: 4194304,
      overlayFreeKb: 3891200,
      zramTotalKb: 2097152,
      zramUsedKb: 8192,
      hasPon: false,
      ponMode: 'eth2p5g',
      wanPortLabel: 'ETH0 WAN',
      wanPortSub: '2.5G I226-V',
      ponRxDbm: null,
      ponTxDbm: null,
      ponBiasMa: null,
      ponOltVendor: 'Intel I226-V 2.5G',
      ponOnuId: 'ETH0-WAN',
      hasFttr: false,
      fttrOnline: 0,
      fttrTotal: 0,
      hasSfpCombo: false,
      sfpPresent: false,
      sfpActive: false,
      sfpSpeed: 0,
      hasUsb: false,
      lanCount: 3,
      wanIfname: 'eth1',
      wanProto: 'dhcp',
      wanRttBase: 3.6,
      downBaseBps: 1620e6,
      upBaseBps: 420e6,
      hasWifi: false,
      wifiMlo: false,
      wifiDriver: 'none (纯有线多口软路由)',
      wifi5Bw: 0,
      wifi5Ch: 0,
      wifi5Ht: '',
      wifi24Bw: 0,
      wifi24Ch: 0,
      wifi24Ht: '',
      npuBackend: 'software_flowtable',
      cryptoBackend: 'aes_ni',
      zcamUsed: 1420,
      zcamCap: 8192,
      ftTotal: 3120,
      ftHw: 3088,
      secPresent: true,
      secActive: true,
      woeActive: false,
      flashTopology: 'block_image_efi',
      layoutDesc: 'UEFI GPT 磁盘镜像布局（N100 / PVE / QEMU / ESXi 通用）',
      kernelPartBytes: 67108864,
      ports: [
        { name: 'pon', up: true, speed: 2500, cap: '2.5G I226-V', sub: '2.5G WAN', duplex: 'full', rx_bps: 1620e6, tx_bps: 420e6, rx_bytes: 12480e9, tx_bytes: 3420e9 },
        { name: 'lan1', up: true, speed: 2500, cap: '2.5G', duplex: 'full', rx_bps: 920e6, tx_bps: 245e6, rx_bytes: 7120e9, tx_bytes: 1980e9 },
        { name: 'lan2', up: true, speed: 2500, cap: '2.5G', duplex: 'full', rx_bps: 480e6, tx_bps: 112e6, rx_bytes: 3640e9, tx_bytes: 940e9 },
        { name: 'lan3', up: true, speed: 2500, cap: '2.5G', duplex: 'full', rx_bps: 220e6, tx_bps: 63e6, rx_bytes: 1720e9, tx_bytes: 500e9 },
        { name: 'lan4', up: false, speed: 0, cap: '2.5G', duplex: '', rx_bps: 0, tx_bps: 0, rx_bytes: 0, tx_bytes: 0 },
        { name: 'lan5', up: false, speed: 0, cap: '2.5G', duplex: '', rx_bps: 0, tx_bps: 0, rx_bytes: 0, tx_bytes: 0 },
      ],
    },
  };

  // ---------------------------------------------------------------------------
  // 2. Mutable Sandbox Simulation State
  // ---------------------------------------------------------------------------
  const bootStartSec = NOW_S() - (14 * 86400 + 6 * 3600 + 42 * 60);
  const state = {
    authenticated: true,
    boardKey: 'g100s',
    ledEnabled: true,
    sampleSeq: 100,
    tick: 0,
    blackhole: false,
    alertEpoch: 0,
    resolvedBanner: null, // { id, message, expiresAt }
    ipsecEnabled: true,
    ipsecEncap: true,
    ipsecMode: 'split',
    ipsecHwPkts: 18429510,
    ipsecHwBytes: 24681239400,
    ipsecSaIn: 148960,
    ipsecSaOut: 149210,
    npuXfrm: true,
    dns: {
      cachesize: 4000,
      optimistic_cache: true,
      stale_window_sec: 60,
      noresolv: false,
      rebind_protection: true,
      dnssec: false,
      managed_by: '',
      servers: ['223.5.5.5', '119.29.29.29'],
      hosts: [
        { id: 'h1', domain: 'nas.lan', ip: '192.168.10.10' },
        { id: 'h2', domain: 'pve.lan', ip: '192.168.10.20' },
        { id: 'h3', domain: 'ferro.lan', ip: '192.168.10.1' },
      ],
    },
    qos: {
      enabled: true,
      profile: 'gaming',
      autorate: true,
      upload_bit_s: 120000000,
      download_bit_s: 1000000000,
      tcp_cc: 'bbr',
      aql_mode: 'gaming',
      strict_q0: true,
      strict_mask: 1,
      ecn: 'on',
    },
    general: {
      timezone: 'CST-8',
      zonename: 'Asia/Shanghai',
      ntp_enabled: true,
      ntp_server_enabled: true,
      ntp_servers: ['ntp.aliyun.com', 'time.apple.com'],
      log_size_kb: 512,
      log_ip: '',
      log_port: 514,
      log_proto: 'udp',
      governor: 'schedutil',
    },
    mihomo: {
      installed: true,
      running: false,
      enabled: false,
      mode: 'tproxy',
      tproxy_port: 7893,
      webui_port: 9090,
      webui_path: '/ui',
      direct_offload: true,
      direct_cidrs_v4: ['10.20.0.0/16'],
      direct_cidrs_v6: [],
      has_saved_config: true,
      has_sub_url: true,
      sub_url_preview: 'https://sub.example.net/clash-demo.yaml',
      sub_updated_at: NOW_S() - 3600,
      config_bytes: 18420,
      config_content: 'mixed-port: 7890\ntproxy-port: 7893\nallow-lan: true\nmode: rule\nexternal-controller: 0.0.0.0:9090\n',
    },
    fttrLaserOn: true,
    trafficHistory: [],
    blackboxFrames: [],
    clients: [],
    staticLeases: [
      { id: 's1', name: 'synology-nas', mac: '02:FE:00:10:00:10', ip: '192.168.10.10', hostid: '10' },
      { id: 's2', name: 'ps5-pro', mac: '02:FE:00:10:00:21', ip: '192.168.10.21', hostid: '21' },
      { id: 's3', name: 'macbook-pro-m4', mac: '02:FE:00:10:00:32', ip: '192.168.10.32', hostid: '32' },
    ],
    clientLimits: [],
    clientGroups: [
      { id: 'ferro_vip', name: 'VIP', desc: '电竞主机与主力生产力设备优先保障', members: ['02:FE:00:10:00:32', '02:FE:00:10:00:21'] },
      { id: 'iot_net', name: '智能家居', desc: 'IoT 物联网终端分组', members: ['02:FE:00:10:00:64'] },
    ],
    appOverrides: [],
    fwRules: [
      { id: 'fw1', name: 'Allow-WireGuard', src: 'wan', dest: '', proto: 'udp', dest_port: '51820', target: 'ACCEPT', enabled: true },
      { id: 'fw2', name: 'Allow-IPsec-UDP4500', src: 'wan', dest: '', proto: 'udp', dest_port: '500 4500', target: 'ACCEPT', enabled: true },
      { id: 'fw3', name: 'Allow-ICMPv6-Input', src: 'wan', dest: '', proto: 'icmpv6', dest_port: '', target: 'ACCEPT', enabled: true },
    ],
    natRules: [
      { id: 'nat1', name: 'NAS-HTTPS', proto: 'tcp', src_dport: '5001', dest_ip: '192.168.10.10', dest_port: '5001', enabled: true },
      { id: 'nat2', name: 'PS5-Online', proto: 'tcp udp', src_dport: '3074', dest_ip: '192.168.10.21', dest_port: '3074', enabled: true },
    ],
    staticRoutes: [],
    crontab: '0 4 * * 0 sleep 70 && touch /etc/banner && /sbin/reboot # ferro-auto-reboot\n',
    services: [
      { name: 'zte-core', enabled: true, running: true, protected_core: true, rss_kb: 11840 },
      { name: 'swanctl', enabled: true, running: true, protected_core: false, rss_kb: 6420 },
      { name: 'sqm-npu', enabled: true, running: true, protected_core: false, rss_kb: 1840 },
      { name: 'g100s-lowlat', enabled: true, running: true, protected_core: false, rss_kb: 1420 },
      { name: 'zte-fttrd', enabled: true, running: true, protected_core: false, rss_kb: 3120 },
      { name: 'usteer', enabled: true, running: true, protected_core: false, rss_kb: 1960 },
      { name: 'ksmbd', enabled: true, running: true, protected_core: false, rss_kb: 4280 },
      { name: 'miniupnpd', enabled: true, running: true, protected_core: false, rss_kb: 1240 },
      { name: 'ddns', enabled: false, running: false, protected_core: false, rss_kb: 0 },
      { name: 'ddnsto', enabled: false, running: false, protected_core: false, rss_kb: 0 },
      { name: 'zmeshd', enabled: true, running: true, protected_core: false, rss_kb: 2840 },
      { name: 'prplmesh', enabled: false, running: false, protected_core: false, rss_kb: 0 },
    ],
    txLedger: [
      { tx_id: 'tx-611-0042', tx_kind: 'ferro_tx', domains: ['ipsec_gw'], phase: 'confirmed', state: 'confirmed', created_at: NOW_S() - 7200, confirmed_at: NOW_S() - 7192, detail: '开启 UDP 4500 封装防黑洞保护' },
      { tx_id: 'tx-611-0041', tx_kind: 'ferro_tx', domains: ['dhcp_dns'], phase: 'confirmed', state: 'confirmed', created_at: NOW_S() - 18400, confirmed_at: NOW_S() - 18394, detail: '启用 DNS 极速缓存 (stale 60s)' },
      { tx_id: 'tx-611-0040', tx_kind: 'ferro_tx', domains: ['wireless'], phase: 'confirmed', state: 'confirmed', created_at: NOW_S() - 86400, confirmed_at: NOW_S() - 86390, detail: '开启 Wi-Fi 7 MLO 双频聚合 (EHT160)' },
    ],
  };

  function getProfile() {
    return PROFILES[state.boardKey] || PROFILES.g100s;
  }

  function buildClientsForProfile(p) {
    const baseWired = [
      {
        mac: '02:FE:00:10:00:10', ip: '192.168.10.10', ipv4: '192.168.10.10',
        hostname: 'Synology-DS923', nickname: '群晖 NAS (2.5G)', device_model: 'Synology DS923+', vendor: 'Synology',
        device_category: 'nas', access_type: 'wired', connection: 'wired', interface: 'lan1', port_label: 'LAN1',
        speed_mbps: 2500, online: true, static_bound: true, active_conns: 84, hw_offload_conns: 82,
        rx_bit_s: 168e6, tx_bit_s: 34e6, rx_bytes: 842e9, tx_bytes: 294e9, uptime_sec: 1209600,
      },
      {
        mac: '02:FE:00:10:00:21', ip: '192.168.10.21', ipv4: '192.168.10.21',
        hostname: 'PS5-Pro', nickname: 'PlayStation 5 Pro', device_model: 'Sony PS5 Pro', vendor: 'Sony',
        device_category: 'game', access_type: 'wired', connection: 'wired', interface: 'lan2', port_label: 'LAN2',
        speed_mbps: 1000, online: true, static_bound: true, active_conns: 46, hw_offload_conns: 45,
        rx_bit_s: 92e6, tx_bit_s: 14e6, rx_bytes: 412e9, tx_bytes: 68e9, uptime_sec: 43200,
      },
      {
        mac: '02:FE:00:10:00:25', ip: '192.168.10.25', ipv4: '192.168.10.25',
        hostname: 'Mac-Studio-M2U', nickname: 'Mac Studio 工作站', device_model: 'Apple Mac Studio', vendor: 'Apple',
        device_category: 'desktop', access_type: 'wired', connection: 'wired', interface: 'lan3', port_label: 'LAN3',
        speed_mbps: p.id === 'x86_64' ? 2500 : 1000, online: true, static_bound: false, active_conns: 112, hw_offload_conns: 108,
        rx_bit_s: 118e6, tx_bit_s: 28e6, rx_bytes: 528e9, tx_bytes: 164e9, uptime_sec: 288000,
      },
    ];
    if (!p.hasWifi) {
      return [
        ...baseWired,
        {
          mac: '02:FE:00:10:00:40', ip: '192.168.10.40', ipv4: '192.168.10.40',
          hostname: 'PVE-Homelab-Node1', nickname: 'PVE 虚拟化宿主机', device_model: 'Proxmox VE 8.3', vendor: 'Intel',
          device_category: 'server', access_type: 'wired', connection: 'wired', interface: 'lan1', port_label: 'LAN1',
          speed_mbps: 2500, online: true, static_bound: false, active_conns: 156, hw_offload_conns: 154,
          rx_bit_s: 240e6, tx_bit_s: 88e6, rx_bytes: 1620e9, tx_bytes: 610e9, uptime_sec: 980400,
        },
        {
          mac: '02:FE:00:10:00:42', ip: '192.168.10.42', ipv4: '192.168.10.42',
          hostname: 'AP-LivingRoom-BE', nickname: '客厅 Wi-Fi 7 AP', device_model: 'UniFi U7 Pro', vendor: 'Ubiquiti',
          device_category: 'ap', access_type: 'wired', connection: 'wired', interface: 'lan2', port_label: 'LAN2',
          speed_mbps: 2500, online: true, static_bound: false, active_conns: 94, hw_offload_conns: 92,
          rx_bit_s: 185e6, tx_bit_s: 42e6, rx_bytes: 790e9, tx_bytes: 195e9, uptime_sec: 642000,
        },
      ];
    }

    const mloTag = p.wifiMlo;
    const wifiClients = [
      {
        mac: '02:FE:00:10:00:32', ip: '192.168.10.32', ipv4: '192.168.10.32',
        hostname: 'MacBook-Pro-M4', nickname: 'MacBook Pro M4 Max', device_model: 'MacBook Pro 16"', vendor: 'Apple', os_hint: 'macOS 15',
        device_category: 'laptop', access_type: 'wifi', connection: mloTag ? 'wifi_mlo' : 'wifi_5g',
        access: mloTag ? 'MLO' : '5G', mld_sta: mloTag, mld_bands: mloTag ? '5G+2.4G' : '', primary_band: '5G',
        band: mloTag ? 'MLO' : '5G', wifi_standard: mloTag ? 'Wi-Fi 7' : 'Wi-Fi 6', width_mhz: p.wifi5Bw, channel: p.wifi5Ch,
        signal_dbm: -46, noise_dbm: -94, snr: 48, rx_rate_mbps: mloTag ? 2882 : 1201, tx_rate_mbps: mloTag ? 2402 : 1201,
        online: true, static_bound: true, active_conns: 138, hw_offload_conns: 134,
        rx_bit_s: 146e6, tx_bit_s: 26e6, rx_bytes: 620e9, tx_bytes: 182e9, uptime_sec: 76400,
      },
      {
        mac: '02:FE:00:10:00:35', ip: '192.168.10.35', ipv4: '192.168.10.35',
        hostname: 'iPhone-16-Pro', nickname: 'iPhone 16 Pro Max', device_model: 'iPhone 16 Pro Max', vendor: 'Apple', os_hint: 'iOS 18',
        device_category: 'phone', access_type: 'wifi', connection: mloTag ? 'wifi_mlo' : 'wifi_5g',
        access: mloTag ? 'MLO' : '5G', mld_sta: mloTag, mld_bands: mloTag ? '5G+2.4G' : '', primary_band: '5G',
        band: mloTag ? 'MLO' : '5G', wifi_standard: mloTag ? 'Wi-Fi 7' : 'Wi-Fi 6', width_mhz: p.wifi5Bw, channel: p.wifi5Ch,
        signal_dbm: -52, noise_dbm: -93, snr: 41, rx_rate_mbps: mloTag ? 2402 : 1201, tx_rate_mbps: mloTag ? 1921 : 960,
        online: true, static_bound: false, active_conns: 68, hw_offload_conns: 64,
        rx_bit_s: 64e6, tx_bit_s: 12e6, rx_bytes: 184e9, tx_bytes: 42e9, uptime_sec: 31200,
      },
      {
        mac: '02:FE:00:10:00:48', ip: '192.168.10.48', ipv4: '192.168.10.48',
        hostname: 'Apple-TV-4K', nickname: '客厅 Apple TV 4K', device_model: 'Apple TV 4K (3rd)', vendor: 'Apple',
        device_category: 'tv', access_type: 'wifi', connection: 'wifi_5g',
        band: '5G', wifi_standard: 'Wi-Fi 6', width_mhz: p.wifi5Bw, channel: p.wifi5Ch,
        signal_dbm: -55, noise_dbm: -93, snr: 38, rx_rate_mbps: 1201, tx_rate_mbps: 864,
        online: true, static_bound: false, active_conns: 24, hw_offload_conns: 24,
        rx_bit_s: 48e6, tx_bit_s: 3.2e6, rx_bytes: 912e9, tx_bytes: 18e9, uptime_sec: 618000,
      },
      {
        mac: '02:FE:00:10:00:52', ip: '192.168.10.52', ipv4: '192.168.10.52',
        hostname: 'iPad-Pro-M4', nickname: 'iPad Pro M4', device_model: 'iPad Pro 13"', vendor: 'Apple',
        device_category: 'tablet', access_type: 'wifi', connection: 'wifi_5g',
        band: '5G', wifi_standard: 'Wi-Fi 6E', width_mhz: 80, channel: p.wifi5Ch,
        signal_dbm: -58, noise_dbm: -92, snr: 34, rx_rate_mbps: 1201, tx_rate_mbps: 1080,
        online: true, static_bound: false, active_conns: 32, hw_offload_conns: 30,
        rx_bit_s: 28e6, tx_bit_s: 4.5e6, rx_bytes: 128e9, tx_bytes: 21e9, uptime_sec: 19400,
      },
      {
        mac: '02:FE:00:10:00:64', ip: '192.168.10.64', ipv4: '192.168.10.64',
        hostname: 'HomePod-Mini', nickname: '书房 HomePod Mini', device_model: 'HomePod Mini', vendor: 'Apple',
        device_category: 'iot', access_type: 'wifi', connection: 'wifi_2g',
        band: '2.4G', wifi_standard: 'Wi-Fi 4', width_mhz: 20, channel: p.wifi24Ch,
        signal_dbm: -61, noise_dbm: -95, snr: 34, rx_rate_mbps: 144, tx_rate_mbps: 144,
        online: true, static_bound: false, active_conns: 8, hw_offload_conns: 6,
        rx_bit_s: 1.8e6, tx_bit_s: 0.4e6, rx_bytes: 18e9, tx_bytes: 4.2e9, uptime_sec: 1180000,
      },
    ];
    const fttrNodes = p.hasFttr
      ? Array.from({ length: p.fttrOnline }, (_, i) => ({
          mac: `02:FE:00:10:00:F${i + 1}`, ip: `192.168.10.20${i + 1}`, ipv4: `192.168.10.20${i + 1}`,
          hostname: `FTTRSub_G1612-${i + 1}`, nickname: i === 0 ? '主卧 FTTR 从光猫' : '书房 FTTR 从光猫',
          model: 'G1612-BE', is_mesh_node: true, access_type: 'wired', connection: 'fttr',
          interface: 'fttr0', port_label: 'FTTR', speed_mbps: 2500, online: true,
          active_conns: 14, hw_offload_conns: 14, rx_bit_s: 24e6, tx_bit_s: 6e6, rx_bytes: 94e9, tx_bytes: 22e9,
        }))
      : [];
    return [...baseWired, ...wifiClients, ...fttrNodes];
  }

  function seedTrafficHistory(p) {
    const now = NOW_S();
    const out = [];
    for (let i = 59; i >= 0; i -= 1) {
      const t = now - i * 2;
      const phase = (60 - i) * 0.24;
      const wave = 0.72 + 0.28 * Math.sin(phase) + 0.16 * Math.cos(phase * 2.3) + 0.08 * Math.sin(phase * 0.55);
      const rx = Math.round(p.downBaseBps * clamp(wave, 0.35, 1.32));
      const tx = Math.round(p.upBaseBps * clamp(0.75 + 0.26 * Math.cos(phase * 1.4) + 0.12 * Math.sin(phase * 2.1), 0.3, 1.35));
      out.push({ ts: t, rx_bps: rx, tx_bps: tx });
    }
    return out;
  }

  function seedBlackboxFrames(p) {
    const now = NOW_S();
    const frames = [];
    for (let i = 179; i >= 0; i -= 1) {
      const seq = 1000 + (180 - i);
      const phase = i * 0.15;
      frames.push({
        seq,
        ts_sec: now - i * 5,
        cpu_total_pct: Math.round(clamp(p.cpuBasePct + 6 * Math.sin(phase), 4, 48)),
        mem_avail_kb: Math.round(p.availMemKb + 4096 * Math.cos(phase)),
        wan_rx_kbps: Math.round((p.downBaseBps / 1000) * (0.75 + 0.25 * Math.sin(phase))),
        wan_tx_kbps: Math.round((p.upBaseBps / 1000) * (0.75 + 0.25 * Math.cos(phase))),
        zcam_used: p.zcamUsed + Math.round(14 * Math.sin(phase)),
        hw_offload_pct: Math.round((p.ftHw / p.ftTotal) * 100),
        pon_rx_dbm: p.ponRxDbm,
        soc_temp_c: +(p.tempSoc + 0.8 * Math.sin(phase * 0.5)).toFixed(1),
        anomaly_mask: 0,
      });
    }
    return frames;
  }

  function resetProfileDynamicData() {
    const p = getProfile();
    state.trafficHistory = seedTrafficHistory(p);
    state.blackboxFrames = seedBlackboxFrames(p);
    state.clients = buildClientsForProfile(p);
  }
  resetProfileDynamicData();

  // ---------------------------------------------------------------------------
  // 3. Payload Builders (Exact FerroOS 6.1.1 API Contracts)
  // ---------------------------------------------------------------------------
  function buildNetworkAlerts() {
    if (state.blackhole) {
      return [
        {
          id: `ipsec-gw-blackhole-${state.alertEpoch}`,
          source: 'ipsec_gw',
          severity: 'error',
          state: 'degraded_bypass',
          title: 'VPS IPsec 数据面黑洞 · 已自动旁路直连',
          message: '检测到 VPS IPsec 隧道仅发不收（原生 ESP 50 丢包），FerroOS 已自动撤回策略路由改走旁路直连保障不断网。点击「立即重试」切换 UDP 4500 封装恢复加速。',
          tunnel_encap: 'esp',
          out_packets: 14820,
          in_packets: 0,
          can_retry: true,
          action_route: 'security/proxy',
          action_label: '前往排查',
        },
      ];
    }
    if (state.resolvedBanner && Date.now() < state.resolvedBanner.expiresAt) {
      return [
        {
          id: state.resolvedBanner.id,
          source: 'ipsec_gw',
          severity: 'resolved',
          state: 'recovered',
          title: 'VPS IPsec 隧道已恢复',
          message: state.resolvedBanner.message,
        },
      ];
    }
    return [];
  }

  function buildHealthz() {
    const p = getProfile();
    return {
      ok: true,
      boot_id: `demo-611-${p.id}`,
      board_id: p.board_id,
      compatible: p.compatible,
      model: p.model,
      version: '6.1.1',
      uptime_sec: NOW_S() - bootStartSec,
    };
  }

  function buildCapabilities() {
    const p = getProfile();
    return {
      board_id: p.board_id,
      compatible: p.compatible,
      model: p.model,
      soc_family: p.npuBackend,
      cpu_cores: p.cpuCores,
      cpu_opp_max_mhz: p.cpuMaxMhz,
      has_pon: p.hasPon,
      pon: p.hasPon,
      has_fttr: p.hasFttr,
      fttr: p.hasFttr,
      has_wifi: p.hasWifi,
      wifi: p.hasWifi,
      wifi_mlo_supported: p.wifiMlo,
      wifi_driver: p.wifiDriver,
      npu_backend: p.npuBackend,
      crypto_backend: p.cryptoBackend,
      panel_led: true,
      blackbox: true,
      demo_mode: true,
    };
  }

  function buildLiveApps() {
    const p = getProfile();
    const scale = p.downBaseBps / 485e6;
    const w = 0.85 + 0.25 * Math.sin(state.tick * 0.7);
    return [
      {
        cat_id: 4, app_id: 101, name: '影音流媒 · 哔哩哔哩', app_name: '哔哩哔哩',
        live_bps: Math.round(142e6 * scale * w), delta_bytes: Math.round(48e6 * scale),
        device_count: 2, primary_device: p.hasWifi ? 'MacBook Pro M4 Max' : 'Mac Studio 工作站',
        devices: [
          { name: p.hasWifi ? 'MacBook Pro M4 Max' : 'Mac Studio 工作站', ip: p.hasWifi ? '192.168.10.32' : '192.168.10.25', mac: p.hasWifi ? '02:FE:00:10:00:32' : '02:FE:00:10:00:25', live_bps: Math.round(98e6 * scale * w) },
          { name: p.hasWifi ? '客厅 Apple TV 4K' : '客厅 Wi-Fi 7 AP', ip: p.hasWifi ? '192.168.10.48' : '192.168.10.42', mac: p.hasWifi ? '02:FE:00:10:00:48' : '02:FE:00:10:00:42', live_bps: Math.round(44e6 * scale * w) },
        ],
      },
      {
        cat_id: 1, app_id: 204, name: '游戏对战 · Steam', app_name: 'Steam',
        live_bps: Math.round(118e6 * scale * (1.1 - 0.15 * Math.cos(state.tick * 0.5))), delta_bytes: Math.round(36e6 * scale),
        device_count: 1, primary_device: 'PlayStation 5 Pro',
        devices: [{ name: 'PlayStation 5 Pro', ip: '192.168.10.21', mac: '02:FE:00:10:00:21', live_bps: Math.round(118e6 * scale) }],
      },
      {
        cat_id: 8, app_id: 309, name: '云盘同步 · 群晖同步', app_name: '群晖同步',
        live_bps: Math.round(86e6 * scale), delta_bytes: Math.round(28e6 * scale),
        device_count: 1, primary_device: '群晖 NAS (2.5G)',
        devices: [{ name: '群晖 NAS (2.5G)', ip: '192.168.10.10', mac: '02:FE:00:10:00:10', live_bps: Math.round(86e6 * scale) }],
      },
      {
        cat_id: 4, app_id: 402, name: '影音流媒 · Apple TV+', app_name: 'Apple TV+',
        live_bps: Math.round(46e6 * scale), delta_bytes: Math.round(16e6 * scale),
        device_count: 1, primary_device: p.hasWifi ? '客厅 Apple TV 4K' : 'Mac Studio 工作站',
        devices: [{ name: p.hasWifi ? '客厅 Apple TV 4K' : 'Mac Studio 工作站', ip: p.hasWifi ? '192.168.10.48' : '192.168.10.25', mac: p.hasWifi ? '02:FE:00:10:00:48' : '02:FE:00:10:00:25', live_bps: Math.round(46e6 * scale) }],
      },
      {
        cat_id: 5, app_id: 501, name: '社交通讯 · 微信', app_name: '微信',
        live_bps: Math.round(18e6 * scale), delta_bytes: Math.round(5.4e6 * scale),
        device_count: 2, primary_device: p.hasWifi ? 'iPhone 16 Pro Max' : 'Mac Studio 工作站',
        devices: [{ name: p.hasWifi ? 'iPhone 16 Pro Max' : 'Mac Studio 工作站', ip: p.hasWifi ? '192.168.10.35' : '192.168.10.25', mac: p.hasWifi ? '02:FE:00:10:00:35' : '02:FE:00:10:00:25', live_bps: Math.round(18e6 * scale) }],
      },
    ];
  }

  function buildOverview() {
    const p = getProfile();
    const last = state.trafficHistory[state.trafficHistory.length - 1] || { rx_bps: p.downBaseBps, tx_bps: p.upBaseBps };
    const uptime = NOW_S() - bootStartSec;
    const cWave = Math.sin(state.tick * 0.65) * 3.5;
    const c0 = Math.round(clamp(p.cpuBasePct + cWave + 2, 2, 72));
    const c1 = Math.round(clamp(p.cpuBasePct - cWave + 1, 2, 70));
    const cTot = Math.round(clamp(p.cpuBasePct + cWave * 0.4, 2, 70));
    const memAvail = Math.round(p.availMemKb + Math.cos(state.tick * 0.4) * 3072);
    const rtt = +(p.wanRttBase + Math.sin(state.tick * 0.8) * 0.6).toFixed(1);
    const onlineClients = state.clients.filter((c) => c.online !== false);
    const wifiCnt = onlineClients.filter((c) => c.access_type === 'wifi').length;
    const wiredCnt = onlineClients.filter((c) => c.access_type === 'wired').length;
    const ports = p.ports.map((pt) => {
      const scale = last.rx_bps / Math.max(1, p.downBaseBps);
      return {
        ...pt,
        rx_bps: pt.up ? Math.round(pt.rx_bps * scale) : 0,
        tx_bps: pt.up ? Math.round(pt.tx_bps * scale) : 0,
      };
    });

    return {
      board_id: p.board_id,
      compatible: p.compatible,
      config_gen: 42,
      sample_seq: state.sampleSeq,
      freshness: 'live',
      evidence_state: 'Direct',
      offload_receipt: { top_status: 'Verified', health: 'Healthy', evidence: 'Direct', hw_programmed: 'true' },
      network_alerts: buildNetworkAlerts(),
      home: {
        device: {
          model: p.model,
          hostname: p.hostname,
          kernel: p.kernel,
          fw_version: '6.1.2',
          uptime_sec: uptime,
          cpu_cores: p.cpuCores,
          soc: p.soc,
          overlay_total_kb: p.overlayTotalKb,
          overlay_free_kb: p.overlayFreeKb,
        },
        ferro6: { version: '6.1.2', pure_rust_tx: true },
        internet: {
          up: true,
          wan_up: true,
          wan_known: true,
          ip: '198.51.100.88',
          ipv6: '2001:db8:fe00:1::88',
          bridge_mode: false,
        },
        wan: {
          up: true,
          ifname: p.wanIfname,
          proto: p.wanProto,
          ipv4: '198.51.100.88',
          ip: '198.51.100.88',
          ipv6: '2001:db8:fe00:1::88',
          default_route: true,
          rtt_ms: rtt,
          rx_bps: last.rx_bps,
          tx_bps: last.tx_bps,
          rx_bytes: 2148920410000 + state.tick * 120000000,
          tx_bytes: 412890110000 + state.tick * 24000000,
        },
        lan: { ip: '192.168.10.1', ipaddr: '192.168.10.1', ipv4: '192.168.10.1', netmask: '255.255.255.0' },
        pon: p.hasPon
          ? {
              present: true,
              mode: p.ponMode,
              state: 'O5',
              state_num: 5,
              registered: true,
              service_ready: true,
              auth_status: 'authenticated',
              los: false,
              rx_dbm: +(p.ponRxDbm + Math.sin(state.tick * 0.3) * 0.04).toFixed(2),
              tx_dbm: p.ponTxDbm,
              bias_ma: p.ponBiasMa,
              temp_c: p.tempOpt,
              olt_vendor: p.ponOltVendor,
              onu_id: p.ponOnuId,
            }
          : {
              present: false,
              mode: p.ponMode,
              state: '',
              state_num: 0,
              registered: null,
              los: false,
              rx_dbm: null,
              tx_dbm: null,
            },
        cpu: (() => {
          const n = Math.max(2, p.cpuCores || 2);
          const perCorePct = Array.from({ length: n }, (_, i) => {
            if (i === 0) return c0;
            if (i === 1) return c1;
            const wave = Math.round(Math.sin(state.tick * 0.43 + i * 1.7) * 3);
            return clamp(Math.round(cTot + wave + (i % 2 === 0 ? 1 : -2)), 1, 96);
          });
          const perCoreKhz = Array.from({ length: n }, () => p.cpuFreqKhz);
          return {
            total_pct: cTot,
            cpu0_pct: perCorePct[0],
            cpu1_pct: perCorePct[1],
            core_count: n,
            cores: n,
            per_core_pct: perCorePct,
            cores_pct: perCorePct,
            cpu0_khz: perCoreKhz[0],
            cpu1_khz: perCoreKhz[1],
            per_core_khz: perCoreKhz,
            governor: state.general.governor,
            sirq_pct: 2,
            irq_pct: 1,
            load1: (0.14 + cTot / 100).toFixed(2),
            load5: (0.18 + p.cpuBasePct / 120).toFixed(2),
            load15: (0.16 + p.cpuBasePct / 130).toFixed(2),
          };
        })(),
        memory: {
          physical_kb: p.physMemKb,
          total_kb: p.totalMemKb,
          avail_kb: memAvail,
          hw_reserved_kb: p.hwReservedKb,
          hw_pools_kb: p.hwPoolsKb,
          active_kb: Math.round((p.totalMemKb - memAvail) * 0.56),
          cached_kb: Math.round((p.totalMemKb - memAvail) * 0.24),
          buffers_kb: 18432,
          slab_kb: 42496,
          zram_total_kb: p.zramTotalKb,
          zram_used_kb: p.zramUsedKb,
        },
        thermal: {
          soc_c: +(p.tempSoc + Math.sin(state.tick * 0.25) * 0.4).toFixed(1),
          wifi5_c: p.temp5g,
          wifi24_c: p.temp24g,
          optical_c: p.tempOpt,
        },
        npu: {
          conntrack_total: p.ftTotal + 64,
          conntrack_hw: p.ftHw,
          flowtable_total: p.ftTotal,
          flowtable_hw: p.ftHw,
          hw_flows: p.ftHw,
          zcam_used: p.zcamUsed + (state.tick % 9) - 4,
          zcam_capacity: p.zcamCap,
          fullcone: true,
          sfp_combo: p.hasSfpCombo,
          sfp_present: p.sfpPresent,
          sfp_active: p.sfpActive,
          sfp_link: p.sfpActive,
          sfp_speed: p.sfpSpeed,
          sfp_mode: p.sfpSpeed >= 10000 ? '10gbase-r' : '2500base-x',
        },
        engines: {
          npu: {
            conntrack_total: p.ftTotal + 64,
            flowtable_total: p.ftTotal,
            flowtable_hw: p.ftHw,
            hw_flows: p.ftHw,
            zcam_used: p.zcamUsed,
            zcam_max: p.zcamCap,
            fullcone: 1,
          },
          woe: { active: p.woeActive, stas: wifiCnt, errors: 0 },
          sec: {
            present: p.secPresent,
            active: p.secActive && state.ipsecEnabled && !state.blackhole,
            hw_packets: state.ipsecHwPkts,
            hw_errors: state.blackhole ? 1 : 0,
          },
        },
        wifi: {
          ap24_up: p.hasWifi,
          ap5_up: p.hasWifi,
          woe_enabled: p.woeActive,
          stas: wifiCnt,
        },
        ports,
        usb: p.hasUsb ? { mounted: true, device: '/dev/sda1', mountpoint: '/mnt/usb-ssd' } : undefined,
        clients: {
          total: onlineClients.length,
          online: onlineClients.length,
          wireless: wifiCnt,
          wired: wiredCnt,
          list: state.clients,
        },
      },
      wifi7_live: {
        mlo: {
          configured: p.wifiMlo,
          active: p.wifiMlo,
          pending: false,
          links: p.wifiMlo ? 2 : 0,
          ssid: p.wifiMlo ? 'FerroOS-WiFi7-MLO' : '',
        },
      },
      npu_live: {
        system: {
          cpu_cur_khz: p.cpuFreqKhz,
          cpu_gov: state.general.governor,
          temp_cpu_c: p.tempSoc,
          temp_wifi5_c: p.temp5g,
          temp_wifi24_c: p.temp24g,
        },
        offload: {
          conntrack_total: p.ftTotal + 64,
          conntrack_hw: p.ftHw,
          flowtable_total: p.ftTotal,
          flowtable_hw: p.ftHw,
          hw_flows: p.ftHw,
          zcam_used: p.zcamUsed,
          zcam_capacity: p.zcamCap,
          fullcone_active: true,
          tcp_cc: state.qos.tcp_cc,
        },
        wifi: {
          stas: wifiCnt,
          bands: p.hasWifi
            ? [
                { band: '2.4G', channel: p.wifi24Ch, width_mhz: p.wifi24Bw, ap_state: 'ENABLED', en: true, mld: p.wifiMlo, hw_free: 4829100, batches: 312840 },
                { band: '5G', channel: p.wifi5Ch, width_mhz: p.wifi5Bw, ap_state: 'ENABLED', en: true, mld: p.wifiMlo, hw_free: 28914200, batches: 1842900 },
              ]
            : [],
        },
        ports,
      },
      traffic_history: state.trafficHistory.slice(-60),
      live_apps: buildLiveApps(),
      live_apps_warming: false,
    };
  }

  function buildRadar() {
    const p = getProfile();
    const b = p.wanRttBase;
    return {
      ok: true,
      targets: [
        { label: '宽带网关', host: '198.51.100.1', ok: true, rtt_ms: +(b * 0.45).toFixed(1) },
        { label: '阿里 DNS', host: '223.5.5.5', ok: true, rtt_ms: +(b * 1.15).toFixed(1) },
        { label: '腾讯 DNS', host: '119.29.29.29', ok: true, rtt_ms: +(b * 1.32).toFixed(1) },
        { label: 'IPsec 隧道', host: '10.250.0.1', ok: !state.blackhole, rtt_ms: state.blackhole ? null : +(36.4 + Math.sin(state.tick) * 1.2).toFixed(1) },
        { label: 'Cloudflare', host: '1.1.1.1', ok: true, rtt_ms: +(42.8 + Math.cos(state.tick) * 1.4).toFixed(1) },
        { label: 'GitHub', host: 'github.com', ok: true, rtt_ms: +(48.2 + Math.sin(state.tick * 0.7) * 1.6).toFixed(1) },
      ],
    };
  }

  function buildIpsecGw() {
    const p = getProfile();
    const blackhole = state.blackhole;
    const encap = blackhole ? false : state.ipsecEncap;
    const encapMode = blackhole ? 'esp' : (encap ? 'udp' : 'esp');
    return {
      installed: true,
      enabled: state.ipsecEnabled,
      tunnel_up: state.ipsecEnabled && !blackhole,
      hw_enabled: p.secPresent,
      hw_packets: state.ipsecHwPkts,
      hw_bytes: state.ipsecHwBytes,
      hw_errors: 0,
      hw_fallbacks: 0,
      routed_packets: state.ipsecSaOut + state.ipsecSaIn,
      routed_bytes: state.ipsecHwBytes,
      geoip_v4_ok: true,
      geoip_v6_ok: true,
      cn_domains_ok: true,
      geoip_v4_bytes: 184320,
      geoip_v6_bytes: 96400,
      cn_domains_bytes: 642800,
      encap,
      tunnel_encap_mode: encapMode,
      sa_in_packets: blackhole ? 0 : state.ipsecSaIn,
      sa_out_packets: blackhole ? 14820 : state.ipsecSaOut,
      dataplane_blackhole: blackhole,
      failover_active: blackhole,
      failover_reason: blackhole
        ? '检测到 VPS IPsec 隧道发包 14,820 / 收包 0（原生 ESP 50 被运营商丢弃），FerroOS 已自动切换旁路直连保障内网不断网。'
        : '',
      xfrm0_v4: '10.250.0.2/30',
      xfrm0_v6: 'fd00:250::2/126',
      local_v4: '10.250.0.2/30',
      local_v6: 'fd00:250::2/126',
      remote_v4: '203.0.113.42',
      remote_v6: '2001:db8:cafe::42',
      local_id: `${p.board_id}.ferro.local`,
      remote_id: 'tokyo-edge.example.net',
      route_mode: state.ipsecMode,
      has_psk: true,
      cn_dns: '223.5.5.5',
      overseas_dns: '8.8.8.8',
      crypto_backend: p.cryptoBackend,
      network_alerts: buildNetworkAlerts(),
      sa_summary: blackhole
        ? 'ferro-gw: #12 ESTABLISHED, IKEv2, local[ferro-demo] === remote[203.0.113.42]\n  child-v4: TUNNEL (ESP 50) · AES_GCM_16_128 · in=0 pkts / out=14820 pkts [BLACKHOLE -> BYPASS]'
        : 'ferro-gw: #14 ESTABLISHED, IKEv2, local[ferro-demo] === remote[203.0.113.42:4500]\n  child-v4: TUNNEL-in-UDP (4500) · AES_GCM_16_128 (HW Offload) · in=' + state.ipsecSaIn + ' pkts / out=' + state.ipsecSaOut + ' pkts [HEALTHY]',
    };
  }

  function buildSystemGeneral() {
    const p = getProfile();
    return {
      hostname: p.hostname,
      timezone: state.general.timezone,
      zonename: state.general.zonename,
      current_time_utc: new Date().toISOString().replace('T', ' ').slice(0, 19),
      ntp_enabled: state.general.ntp_enabled,
      ntp_server_enabled: state.general.ntp_server_enabled,
      ntp_servers: state.general.ntp_servers,
      led_enabled: state.ledEnabled,
      led_count: 13,
      log_size_kb: state.general.log_size_kb,
      log_ip: state.general.log_ip,
      log_port: state.general.log_port,
      log_proto: state.general.log_proto,
      uptime_sec: NOW_S() - bootStartSec,
      loadavg: `${(0.16 + p.cpuBasePct / 100).toFixed(2)} ${(0.18 + p.cpuBasePct / 110).toFixed(2)} ${(0.15 + p.cpuBasePct / 120).toFixed(2)}`,
      mem_total_kib: p.totalMemKb,
      mem_available_kib: p.availMemKb,
      cpu_opp_max_mhz: p.cpuMaxMhz,
      cpu_cur_mhz: Math.round(p.cpuFreqKhz / 1000),
      soc_temp_millic: Math.round(p.tempSoc * 1000),
      cpufreq: {
        governor: state.general.governor,
        saved_governor: state.general.governor,
        cur_freq_khz: p.cpuFreqKhz,
        min_freq_khz: p.availFreqs[0],
        max_freq_khz: p.availFreqs[p.availFreqs.length - 1],
        safe_max_khz: p.cpuMaxMhz * 1000,
        available_freqs_khz: p.availFreqs,
        available_governors: ['performance', 'schedutil', 'powersave'],
      },
      heyang_nand_read_only_guard: false,
    };
  }

  function buildOtaStatus() {
    const p = getProfile();
    return {
      board_id: p.board_id,
      board_label: p.model,
      compatible: p.compatible,
      current_version: '6.1.1',
      latest_version: '6.1.1',
      update_available: false,
      boot_confirmed: true,
      phase: 'idle',
      checked_at: NOW_S() - 120,
      check_message: '当前已运行 FerroOS 6.1.1 官方签名正式版。',
      flash_topology: p.flashTopology,
      layout_description: p.layoutDesc,
      kernel_partition_bytes: p.kernelPartBytes,
      supports_automatic_slot_rollback: p.flashTopology === 'single_ubi_with_rescue',
      backup_slot_version: p.flashTopology === 'single_ubi_with_rescue' ? '6.1.0' : '',
      mem_total_bytes: p.totalMemKb * 1024,
      mem_available_bytes: p.availMemKb * 1024,
      board_supported: true,
      compat_matched: true,
      min_version_ok: true,
      enough_ram: true,
      heyang_read_only_guard: false,
    };
  }

  function buildNpuStats() {
    const p = getProfile();
    return {
      flow_offloading: true,
      flow_offloading_tunnels: true,
      flow_offloading_xfrm: state.npuXfrm,
      configuration_available: true,
      flowtable_present: true,
      flowtable_warming: false,
      flowtable_total: p.ftTotal,
      flowtable_hw: p.ftHw,
      zcam_used: p.zcamUsed + (state.tick % 9) - 4,
      zcam_capacity: p.zcamCap,
      zcam_ready: true,
      bttl_present: p.secPresent,
      bttl_active: p.secActive && !state.blackhole,
      bttl_hw_packets: state.ipsecHwPkts,
      bttl_hw_errors: 0,
      flow_op_available: true,
      npu_backend: p.npuBackend,
    };
  }

  function buildQos() {
    const p = getProfile();
    const scale = p.downBaseBps / 485e6;
    return {
      ...state.qos,
      available_tcp_cc: ['bbr', 'cubic', 'reno'],
      wan_weights: [0, 64, 48, 32, 24, 16, 8, 4],
      sqm_live: {
        available: true,
        qos_available: true,
        strict_mask: state.qos.strict_mask,
        strict_q0: state.qos.strict_q0,
        config: { profile: state.qos.profile, strict_mask: state.qos.strict_mask, strict_q0: state.qos.strict_q0, ecn: state.qos.ecn },
        autorate: { active: state.qos.autorate, baseline_rtt_ms: p.wanRttBase, cur_rtt_ms: +(p.wanRttBase + 0.4).toFixed(1), shaper_down_kbps: Math.round(state.qos.download_bit_s / 1000), shaper_up_kbps: Math.round(state.qos.upload_bit_s / 1000) },
        queues: [
          { id: 0, weight: 0, flows: 18, pkts: 142810, bytes: Math.round(28e6 * scale) },
          { id: 1, weight: 64, flows: 42, pkts: 892410, bytes: Math.round(420e6 * scale) },
          { id: 2, weight: 48, flows: 96, pkts: 614200, bytes: Math.round(310e6 * scale) },
          { id: 3, weight: 32, flows: 24, pkts: 412800, bytes: Math.round(580e6 * scale) },
          { id: 4, weight: 24, flows: 184, pkts: 1284000, bytes: Math.round(920e6 * scale) },
          { id: 5, weight: 16, flows: 64, pkts: 2480100, bytes: Math.round(2180e6 * scale) },
          { id: 6, weight: 8, flows: 38, pkts: 1642000, bytes: Math.round(1450e6 * scale) },
          { id: 7, weight: 4, flows: 12, pkts: 184200, bytes: Math.round(140e6 * scale) },
        ],
        active_apps: buildLiveApps(),
      },
    };
  }

  function buildFttr() {
    const p = getProfile();
    if (!p.hasFttr) {
      return { capabilities: { supported: false }, service_running: false, configured_enabled: false, onus: [] };
    }
    const onus = [
      {
        sn: 'ZTEGFTTR0001', '序列号': 'ZTEGFTTR0001', '名称': '主卧从光猫 G1612', '状态': '已桥接 · O5 在线',
        online: true, blocked: false, rx_dbm: -15.42, tx_dbm: 2.18, '收光功率dBm': -15.42, '发光功率dBm': 2.18,
        '光健康评估': '良好', '测距距离m': 24, '在线时长s': 482900,
      },
      {
        sn: 'ZTEGFTTR0002', '序列号': 'ZTEGFTTR0002', '名称': '书房从光猫 G1612', '状态': '已桥接 · O5 在线',
        online: true, blocked: false, rx_dbm: -16.85, tx_dbm: 2.05, '收光功率dBm': -16.85, '发光功率dBm': 2.05,
        '光健康评估': '良好', '测距距离m': 38, '在线时长s': 482840,
      },
    ].slice(0, p.fttrOnline);
    return {
      capabilities: { supported: true },
      configured_enabled: true,
      service_running: true,
      laser_on: state.fttrLaserOn,
      olt_live: {
        '运行状态': 'running',
        '下行激光已开启': state.fttrLaserOn,
        '在线从光猫数': onus.length,
        '已登记从光猫总数': onus.length,
        '光模块': {
          '光模块型号': 'BOSA-2.5G-FTTR',
          '激光已开启': state.fttrLaserOn,
          '接收光功率已采样': true,
          '接收光功率dBm': -16.12,
          '发射光功率dBm': 4.35,
          '模块温度C': 41.8,
          '供电电压V': 3.29,
          '偏置电流mA': 12.4,
        },
        '从光猫列表': onus,
      },
      onus,
    };
  }

  function buildWanInterfaces() {
    const p = getProfile();
    return {
      zones: ['lan', 'wan', 'vpn'],
      interfaces: [
        {
          name: 'lan', proto: 'static', device: 'br-lan', config_device: 'br-lan', zone: 'lan',
          up: true, carrier: true, operstate: 'up', ipaddr: '192.168.10.1', netmask: '255.255.255.0',
          ipv6addr: '2001:db8:fe00:10::1/60', ip6assign: '60', uptime: NOW_S() - bootStartSec,
          rx_bytes: 982e9, tx_bytes: 2140e9, protected: true,
        },
        {
          name: 'wan', proto: p.wanProto, device: p.wanIfname, config_device: p.hasPon ? 'pon.41' : p.wanIfname, zone: 'wan',
          up: true, carrier: true, operstate: 'up', ipaddr: '198.51.100.88', netmask: '255.255.255.255',
          gateway: '198.51.100.1', uptime: NOW_S() - bootStartSec,
          rx_bytes: 2148e9 + state.tick * 120e6, tx_bytes: 412e9 + state.tick * 24e6,
        },
        {
          name: 'wan6', proto: 'dhcpv6', device: p.hasPon ? 'pon.41' : p.wanIfname, config_device: p.hasPon ? 'pon.41' : p.wanIfname, zone: 'wan',
          up: true, carrier: true, operstate: 'up', ipv6addr: '2001:db8:fe00:1::88/64',
          uptime: NOW_S() - bootStartSec, rx_bytes: 420e9, tx_bytes: 84e9,
        },
      ],
      devices: [
        { name: 'br-lan', type: 'bridge', ports: p.ports.filter((x) => x.name.startsWith('lan')).slice(0, p.lanCount).map((x) => x.name), operstate: 'up', carrier: true, mtu: 1500, mac: '02:FE:00:00:00:01' },
        ...p.ports.map((pt, i) => ({
          name: pt.name, type: 'netdev', operstate: pt.up ? 'up' : 'down', carrier: pt.up,
          speed: pt.speed ? `${pt.speed}Mb/s` : '', mtu: 1500, mac: `02:FE:00:00:01:0${i + 1}`,
          rx_bytes: pt.rx_bytes, tx_bytes: pt.tx_bytes,
        })),
      ],
    };
  }

  function buildConnections() {
    const p = getProfile();
    const list = [
      { proto: 'udp', src: p.hasWifi ? '192.168.10.32' : '192.168.10.25', sport: 51422, dst: '203.0.113.18', dport: 443, state: 'ASSURED', hw_offload: true, sw_offload: false, bytes: 184290000 + state.tick * 4200000, packets: 148200 + state.tick * 3100 },
      { proto: 'tcp', src: '192.168.10.21', sport: 49812, dst: '198.51.100.204', dport: 27015, state: 'ESTABLISHED', hw_offload: true, sw_offload: false, bytes: 98420000 + state.tick * 2400000, packets: 89200 + state.tick * 1800 },
      { proto: 'tcp', src: '192.168.10.10', sport: 52104, dst: '198.51.100.155', dport: 443, state: 'ESTABLISHED', hw_offload: true, sw_offload: false, bytes: 412800000 + state.tick * 3800000, packets: 312000 + state.tick * 2600 },
      { proto: 'udp', src: '192.168.10.1', sport: 4500, dst: '203.0.113.42', dport: 4500, state: 'ASSURED', hw_offload: true, sw_offload: false, bytes: state.ipsecHwBytes, packets: state.ipsecSaOut },
      { proto: 'udp', src: p.hasWifi ? '192.168.10.35' : '192.168.10.42', sport: 61204, dst: '223.5.5.5', dport: 53, state: 'ASSURED', hw_offload: false, sw_offload: true, bytes: 128400, packets: 940 },
      { proto: 'tcp', src: p.hasWifi ? '192.168.10.48' : '192.168.10.40', sport: 55820, dst: '198.51.100.99', dport: 443, state: 'ESTABLISHED', hw_offload: true, sw_offload: false, bytes: 284100000 + state.tick * 2100000, packets: 218000 + state.tick * 1500 },
    ];
    return {
      complete: true,
      conntrack_total: p.ftTotal + 64,
      flowtable_total: p.ftTotal,
      flowtable_hw: p.ftHw,
      flowtable_hw_pct: Math.round((p.ftHw / p.ftTotal) * 100),
      connections: list,
    };
  }

  function buildRadios() {
    const p = getProfile();
    if (!p.hasWifi) {
      return { has_wifi: false, radios: [], mlo_capable: false, mru_supported: false };
    }
    return {
      has_wifi: true,
      mlo_capable: p.wifiMlo,
      mru_supported: p.wifiMlo,
      mru_enabled: p.wifiMlo,
      radios: [
        {
          name: 'radio0', band: '2g', hwmode: p.wifiMlo ? '11be' : '11ax', htmode: p.wifi24Ht,
          channel: String(p.wifi24Ch), active_channel: p.wifi24Ch, active_width_mhz: p.wifi24Bw,
          country: 'CN', txpower: 'auto', disabled: false, ap_enabled: true, ready_state: 'HEALTHY',
          woe_hw_free: 4829100, woe_batches: 312840, driver: p.wifiDriver,
        },
        {
          name: 'radio1', band: '5g', hwmode: p.wifiMlo ? '11be' : '11ax', htmode: p.wifi5Ht,
          channel: String(p.wifi5Ch), active_channel: p.wifi5Ch, active_width_mhz: p.wifi5Bw,
          country: 'CN', txpower: 'auto', disabled: false, ap_enabled: true, ready_state: 'HEALTHY',
          woe_hw_free: 28914200, woe_batches: 1842900, driver: p.wifiDriver,
        },
      ],
    };
  }

  function buildSsids() {
    const p = getProfile();
    if (!p.hasWifi) return { has_wifi: false, ssids: [] };
    if (p.wifiMlo) {
      return {
        has_wifi: true,
        ssids: [
          {
            id: 'default_mlo', section: 'default_mlo', device: 'radio0,radio1', band: 'mlo', role: 'mlo',
            mlo: true, mld: true, ssid: 'FerroOS-WiFi7-MLO', encryption: 'sae-compat', has_key: true, disabled: false, hidden: false,
          },
          {
            id: 'guest_2g', section: 'guest_2g', device: 'radio0', band: '2g', role: 'iot',
            mlo: false, ssid: 'FerroOS-IoT', encryption: 'psk2', has_key: true, disabled: false, hidden: false,
          },
        ],
      };
    }
    return {
      has_wifi: true,
      ssids: [
        { id: 'wifinet0', section: 'wifinet0', device: 'radio0', band: '2g', ssid: 'FerroOS-2.4G', encryption: 'sae-mixed', has_key: true, disabled: false, hidden: false },
        { id: 'wifinet1', section: 'wifinet1', device: 'radio1', band: '5g', ssid: 'FerroOS-5G', encryption: 'sae-mixed', has_key: true, disabled: false, hidden: false },
      ],
    };
  }

  function buildTrafficHistory(range) {
    const p = getProfile();
    const scale = p.downBaseBps / 485e6;
    const count = range === '7d' ? 7 : range === '30d' ? 15 : 24;
    const series = Array.from({ length: count }, (_, i) => {
      const w = 0.65 + 0.35 * Math.sin(i * 0.65) + 0.15 * Math.cos(i * 1.3);
      return {
        label: range === '7d' ? `第 ${i + 1} 天` : range === '30d' ? `${i * 2 + 1}日` : `${String(i).padStart(2, '0')}:00`,
        rx_bytes: Math.round(14.5e9 * scale * w),
        tx_bytes: Math.round(2.8e9 * scale * (0.7 + 0.3 * Math.cos(i * 0.8))),
      };
    });
    const totalRx = series.reduce((a, b) => a + b.rx_bytes, 0);
    const totalTx = series.reduce((a, b) => a + b.tx_bytes, 0);
    return {
      range,
      flush_interval_sec: 900,
      total_rx_bytes: totalRx,
      total_tx_bytes: totalTx,
      series,
      clients: state.clients.map((c) => ({
        mac: c.mac, ip: c.ip, hostname: c.nickname || c.hostname,
        rx_bytes: Math.round((c.rx_bytes || 40e9) * 0.08),
        tx_bytes: Math.round((c.tx_bytes || 8e9) * 0.08),
      })),
    };
  }

  function buildAppConfigs() {
    return {
      apps: [
        { id: 'mihomo', ...state.mihomo },
        { id: 'sing-box', installed: true, running: false, enabled: false, mode: 'tproxy', tproxy_port: 7895, webui_port: 9090, direct_offload: true, config_bytes: 0 },
        { id: 'xray-core', installed: false, running: false, enabled: false, mode: 'tproxy', tproxy_port: 12345, webui_port: 0, direct_offload: true, config_bytes: 0 },
      ],
    };
  }

  function buildSecStatsRaw() {
    const p = getProfile();
    return [
      `backend          : ${p.cryptoBackend}`,
      `kat_selftest     : PASSED (AES-128-GCM / AES-256-GCM / SHA256)`,
      `aes_gcm_hw       : ENABLED`,
      `sm4_hw_opcodes   : cbc=0x11 ecb=0x10`,
      `pd0_hw_fifo      : irqs=481920`,
      `pd1_hw_fifo      : enq=${state.ipsecHwPkts} cmp=${state.ipsecHwPkts} bytes=${state.ipsecHwBytes}`,
      `pd1_completion   : sec_irqs=1924800`,
      `trng_bytes_out   : 65536 bytes`,
      `err_irqs         : 0`,
      `Algorithm        Enqueued   Completed   Bytes         Errors Fallbacks`,
      `rfc4106(gcm(aes)) ${state.ipsecHwPkts} ${state.ipsecHwPkts} ${state.ipsecHwBytes} 0 0`,
      `hmac(sha256)     412800     412800      84291200      0 0`,
    ].join('\n');
  }

  // ---------------------------------------------------------------------------
  // 4. Mock EventSource (Full WHATWG-compatible SSE stream for /api/stream)
  // ---------------------------------------------------------------------------
  const activeStreams = new Map();
  let nextStreamId = 1;
  let sseSeq = 1;

  function emitSseEvent(eventName, payload, requiredTopic = null) {
    const id = String(++sseSeq);
    const data = JSON.stringify(payload);
    for (const stream of activeStreams.values()) {
      if (stream.readyState !== 1) continue;
      if (requiredTopic && !stream._topics.has(requiredTopic)) continue;
      stream._dispatch(eventName, { data, lastEventId: id });
    }
  }

  const NativeEventSource = window.EventSource;
  class DemoEventSource {
    constructor(url, init) {
      const parsed = new URL(url, window.location.href);
      if (!parsed.pathname.startsWith('/api/stream')) {
        return new NativeEventSource(url, init);
      }
      this.url = url;
      this.withCredentials = Boolean(init?.withCredentials);
      this.readyState = 0;
      this.onopen = null;
      this.onmessage = null;
      this.onerror = null;
      this._listeners = new Map();
      this._id = nextStreamId++;
      const rawTopics = (parsed.searchParams.get('topics') || '').split(',').map((s) => s.trim().toLowerCase()).filter(Boolean);
      this._topics = new Set(rawTopics.length ? rawTopics : ['overview', 'clients']);
      activeStreams.set(this._id, this);

      setTimeout(() => {
        if (this.readyState === 2) return;
        this.readyState = 1;
        try { this.onopen?.(new Event('open')); } catch (_) {}
        this._dispatch('stream.hello', {
          data: JSON.stringify({ stream_id: this._id, topics: [...this._topics] }),
          lastEventId: String(++sseSeq),
        });
      }, 20);
    }

    addEventListener(type, fn) {
      if (typeof fn !== 'function') return;
      let set = this._listeners.get(type);
      if (!set) { set = new Set(); this._listeners.set(type, set); }
      set.add(fn);
    }

    removeEventListener(type, fn) {
      this._listeners.get(type)?.delete(fn);
    }

    _dispatch(type, ev) {
      const set = this._listeners.get(type);
      if (!set) return;
      for (const fn of [...set]) {
        try { fn(ev); } catch (_) {}
      }
    }

    close() {
      this.readyState = 2;
      activeStreams.delete(this._id);
    }
  }
  DemoEventSource.CONNECTING = 0;
  DemoEventSource.OPEN = 1;
  DemoEventSource.CLOSED = 2;
  window.EventSource = DemoEventSource;

  // ---------------------------------------------------------------------------
  // 5. Mock window.fetch Router for /api/*
  // ---------------------------------------------------------------------------
  const nativeFetch = window.fetch.bind(window);

  function jsonRes(body, status = 200) {
    return new Response(JSON.stringify(body), {
      status,
      headers: { 'Content-Type': 'application/json; charset=utf-8' },
    });
  }

  async function handleApi(method, urlObj, bodyObj) {
    const path = urlObj.pathname;
    const sp = urlObj.searchParams;
    const p = getProfile();

    // Auth & Health
    if (path === '/api/healthz') return jsonRes(buildHealthz());
    if (path === '/api/auth/status') {
      return jsonRes({
        authenticated: state.authenticated,
        username: 'admin',
        csrf_token: 'demo-csrf-ferroos-611',
        password_empty: false,
      });
    }
    if (path === '/api/auth/login' && method === 'POST') {
      state.authenticated = true;
      return jsonRes({ ok: true, authenticated: true, username: bodyObj?.username || 'admin', csrf_token: 'demo-csrf-ferroos-611', password_empty: false });
    }
    if (path === '/api/auth/logout' && method === 'POST') {
      state.authenticated = false;
      return jsonRes({ ok: true });
    }
    if (path === '/api/auth/password' && method === 'POST') {
      return jsonRes({ ok: true, message: '演示沙盒：管理员密码更新已模拟生效' });
    }

    // SSE Topic Switch
    if (path === '/api/stream/topics' && method === 'POST') {
      const stream = activeStreams.get(Number(bodyObj?.stream_id || 0));
      const topics = Array.isArray(bodyObj?.topics) ? bodyObj.topics.map((x) => String(x).toLowerCase()) : [];
      if (stream) stream._topics = new Set(topics);
      return jsonRes({ ok: true, updated: 1, stream_id: bodyObj?.stream_id || 1, topics });
    }

    // Core Bootstrap & Overview
    if (path === '/api/capabilities') return jsonRes(buildCapabilities());
    if (path === '/api/overview') return jsonRes(buildOverview());
    if (path === '/api/overview/radar') return jsonRes(buildRadar());
    if (path === '/api/overview/connections') return jsonRes(buildConnections());
    if (path === '/api/tx/status') return jsonRes({ phase: 'idle', pending: false });
    if (path === '/api/tx/ledger') return jsonRes({ entries: state.txLedger, head_gen: 42, txguard_state: 'clean' });
    if (path === '/api/tx/confirm' || path === '/api/tx/rollback') {
      return jsonRes({ ok: true, phase: path.endsWith('confirm') ? 'confirmed' : 'rolled_back', confirmed: path.endsWith('confirm'), rolled_back: path.endsWith('rollback') });
    }

    // Blackbox
    if (path === '/api/blackbox/frames') {
      const lim = Number(sp.get('limit') || 180);
      return jsonRes({
        source: sp.get('source') || 'ring',
        tier: 'viewer_active',
        sample_interval_sec: 1,
        capacity: 1024,
        frames: state.blackboxFrames.slice(-lim),
      });
    }
    if (path === '/api/blackbox/freeze' && method === 'POST') {
      return jsonRes({ ok: true, frozen_frames: state.blackboxFrames.length, message: '已定格当前 17 分钟环形黑匣子快照' });
    }
    if (path === '/api/blackbox/export') {
      return jsonRes({ exported_at: NOW_S(), board: p.board_id, frames: state.blackboxFrames.slice(-60) });
    }

    // Clients
    if (path === '/api/clients/list') {
      return jsonRes({
        clients: state.clients,
        counts: {
          total: state.clients.length,
          online: state.clients.filter((c) => c.online !== false).length,
          wifi: state.clients.filter((c) => c.access_type === 'wifi').length,
          wired: state.clients.filter((c) => c.access_type === 'wired').length,
        },
      });
    }
    if (path === '/api/clients/groups') {
      if (method === 'POST') return jsonRes({ ok: true, message: '终端分组已更新（演示模式）', groups: state.clientGroups });
      return jsonRes({ groups: state.clientGroups, notes: {} });
    }
    if (path === '/api/clients/policy') {
      if (method === 'POST') return jsonRes({ ok: true, message: '终端策略已保存' });
      return jsonRes({ policies: [] });
    }
    if (/^\/api\/clients\/[^/]+\/action$/.test(path) && method === 'POST') {
      const mac = decodeURIComponent(path.split('/')[3] || '').toUpperCase();
      const cli = state.clients.find((c) => c.mac.toUpperCase() === mac);
      if (cli && bodyObj?.action === 'rename' && bodyObj?.nickname != null) cli.nickname = String(bodyObj.nickname).trim();
      if (cli && bodyObj?.action === 'block') cli.blocked = true;
      if (cli && bodyObj?.action === 'unblock') cli.blocked = false;
      emitSseEvent('clients.delta', { clients: state.clients }, 'clients');
      return jsonRes({ ok: true, message: '终端操作已生效' });
    }

    // Traffic & NPU
    if (path === '/api/traffic/npu') {
      if (method === 'POST') {
        state.npuXfrm = Boolean(bodyObj?.flow_offloading_xfrm);
        return jsonRes({ ok: true, saved: true, flow_offloading_xfrm: state.npuXfrm });
      }
      return jsonRes(buildNpuStats());
    }
    if (path === '/api/traffic/qos') {
      if (method === 'POST') {
        Object.assign(state.qos, bodyObj || {});
        return jsonRes({ ok: true, saved: true, ...buildQos() });
      }
      return jsonRes(buildQos());
    }
    if (path === '/api/traffic/lowlat') {
      return jsonRes({
        ok: true,
        lowlat_live: {
          ok: true, running: true, aql_mode: state.qos.aql_mode, aql_effective: state.qos.aql_mode,
          active_game_flows: 6, hysteresis_enter_sec: 3, hysteresis_exit_sec: 30,
          cpu_isolated: true, irq_isolated: true, mlo_heals: 0, updated_at: NOW_S() - 2,
        },
      });
    }
    if (path === '/api/traffic/apps') {
      return jsonRes({ apps: buildLiveApps(), sqm_live: buildQos().sqm_live, overrides: state.appOverrides });
    }
    if (path === '/api/traffic/apps/override' && method === 'POST') {
      return jsonRes({ ok: true, message: '应用调度规则已更新' });
    }
    if (path === '/api/traffic/ikuai') {
      if (method === 'POST') return jsonRes({ ok: true, message: '管控策略已保存' });
      return jsonRes({
        connlimit_kmod_ready: true, nft_active: true,
        conn_limits: [], schedules: [], app_policies: [],
        builtin_apps: [
          { id: 'wechat', name: '微信', category: '社交通讯' },
          { id: 'douyin', name: '抖音', category: '影音流媒' },
          { id: 'bilibili', name: '哔哩哔哩', category: '影音流媒' },
          { id: 'steam', name: 'Steam', category: '游戏对战' },
        ],
        custom_apps: [],
      });
    }
    if (path === '/api/traffic/limits') {
      if (method === 'POST') return jsonRes({ ok: true, message: '终端限速规则已保存' });
      return jsonRes({ limits: state.clientLimits, used: state.clientLimits.length, max: 32, offline: 0, programmed: state.clientLimits.length });
    }
    if (path === '/api/traffic/history') {
      return jsonRes(buildTrafficHistory(sp.get('range') || '24h'));
    }

    // WAN & PON
    if (path === '/api/wan/interfaces') {
      if (method === 'POST') return jsonRes({ ok: true, message: '接口设置已保存（演示模式）' });
      return jsonRes(buildWanInterfaces());
    }
    if (path === '/api/wan/pon') {
      if (method === 'POST') return jsonRes({ ok: true, message: '光口参数已保存（演示模式）' });
      return jsonRes({
        pon_hardware_present: p.hasPon,
        enabled: p.hasPon,
        mode: p.ponMode,
        supported_modes: p.id === 'tyfza1' ? ['xgpon', '10gepon_asym'] : ['xgpon', 'gpon', 'xgspon', '10gepon_asym', 'epon'],
        o_state: p.hasPon ? 'O5' : 'NOT_PRESENT',
        o_state_num: p.hasPon ? 5 : 0,
        registered: p.hasPon,
        auth_status: p.hasPon ? 'authenticated' : 'n/a',
        rx_dbm: p.ponRxDbm,
        tx_dbm: p.ponTxDbm,
        bias_ma: p.ponBiasMa,
        temp_c: p.tempOpt,
        voltage_v: 3.31,
        sn: 'ZTEGDEMO6110',
        loid: 'DEMO-LOID-0001',
        olt_vendor: p.ponOltVendor,
        onu_id: p.ponOnuId,
        datapath: { service_ready: p.hasPon, gem_ports: p.hasPon ? 4 : 0 },
        omci: { authentication_meaning: p.hasPon ? 'authenticated' : '' },
      });
    }
    if (path === '/api/wan/multiwan' || path === '/api/wan/multiwan/redial') {
      return jsonRes({
        enabled: true,
        lines: [
          {
            logical_wan_id: 'wan', label: '主宽带线路', proto: p.wanProto, device: p.wanIfname,
            lower_device: p.hasPon ? 'pon' : p.wanIfname, vlan_id: p.hasPon ? 41 : 0,
            up: true, carrier: true, disabled: false, ipaddr: '198.51.100.88', gateway: '198.51.100.1',
            weight: 10, rx_bps: p.downBaseBps, tx_bps: p.upBaseBps, rtt_ms: p.wanRttBase,
          },
        ],
      });
    }
    if (path === '/api/wan/mwan-policy') return jsonRes({ enabled: false, mode: 'balanced', policies: [] });
    if (path === '/api/wan/mode') return jsonRes({ mode: 'router', bridge_mode: false, wan_ifname: p.wanIfname });
    if (path === '/api/wan/ipv6') return jsonRes({ interfaces: [{ name: 'wan6', prefix: '2001:db8:fe00::/56', up: true }], ra_mode: 'server', dhcpv6_mode: 'server' });
    if (path === '/api/wan/iptv') {
      if (method === 'POST') return jsonRes({ ok: true, message: 'IPTV 设置已保存' });
      return jsonRes({ enabled: false, vlan_id: 43, igmp_snooping: true, port: 'lan4', mode: 'bridge' });
    }
    if (path === '/api/wan/tunnels') return jsonRes({ tunnels: [] });
    if (path === '/api/wan/dial-log') return jsonRes({ lines: ['[INFO] pppd: Connected to BRAS · IP 198.51.100.88 · DNS 223.5.5.5'] });

    // Wireless & FTTR
    if (path === '/api/wireless/fttr') return jsonRes(buildFttr());
    if (path === '/api/wireless/fttr/laser' && method === 'POST') {
      state.fttrLaserOn = Boolean(bodyObj?.enabled ?? !state.fttrLaserOn);
      return jsonRes({ ok: true, laser_on: state.fttrLaserOn, message: state.fttrLaserOn ? 'FTTR 下行激光已开启' : 'FTTR 下行激光已关闭' });
    }
    if (path === '/api/wireless/radios') {
      if (method === 'POST') return jsonRes({ ok: true, message: '无线射频参数已应用（演示模式）' });
      return jsonRes(buildRadios());
    }
    if (path === '/api/wireless/ssids') {
      if (method === 'POST') return jsonRes({ ok: true, message: 'Wi-Fi SSID 设置已保存（演示模式）' });
      return jsonRes(buildSsids());
    }
    if (path === '/api/wireless/roaming') {
      if (method === 'POST') return jsonRes({ ok: true, message: '无缝漫游设置已保存' });
      return jsonRes({ ieee80211r: true, ieee80211k: true, ieee80211v: true, usteer_enabled: true, min_snr: 18, roam_rssi_threshold: -72 });
    }
    if (path === '/api/wireless/mesh') {
      return jsonRes({ enabled: p.hasWifi, role: 'controller', backend: 'zmesh', nodes: [], supported: p.hasWifi });
    }
    if (path === '/api/wireless/spectrum') {
      return jsonRes({ channels: [{ band: '2g', channel: 1, util_pct: 22 }, { band: '2g', channel: 6, util_pct: 14 }, { band: '5g', channel: 36, util_pct: 8 }, { band: '5g', channel: 149, util_pct: 12 }] });
    }

    // Security & IPsec-GW (with Real Blackhole Recovery!)
    if (path === '/api/security/ipsec-gw') {
      if (method === 'POST') {
        const act = String(bodyObj?.action || '');
        if (act === 'restart') {
          await new Promise((r) => setTimeout(r, 280));
          const wasBlackhole = state.blackhole;
          state.blackhole = false;
          state.ipsecEnabled = true;
          state.ipsecEncap = true;
          state.ipsecSaIn = Math.max(state.ipsecSaIn, 149120);
          state.ipsecSaOut = Math.max(state.ipsecSaOut, 149240);
          if (wasBlackhole) {
            state.resolvedBanner = {
              id: `ipsec-gw-recovered-${state.alertEpoch}`,
              message: '已恢复 TUNNEL-in-UDP (UDP 4500) 硬件加密加速 · 旁路直连已自动撤除',
              expiresAt: Date.now() + 7000,
            };
          }
          syncPillUi();
          emitSseEvent('network.alert', { network_alerts: buildNetworkAlerts() });
          emitSseEvent('overview.delta', buildOverview());
          emitSseEvent('proxy.delta', buildIpsecGw(), 'proxy');
          setTimeout(syncBoardSurface, 40);
          return jsonRes({ ok: true, message: '已切换 UDP 4500 封装并重建 IPsec 加密隧道', ...buildIpsecGw() });
        }
        if (act === 'up') state.ipsecEnabled = true;
        if (act === 'down') { state.ipsecEnabled = false; state.blackhole = false; }
        if (act === 'set_mode' && bodyObj?.route_mode) state.ipsecMode = bodyObj.route_mode;
        if (act === 'save' && typeof bodyObj?.encap === 'boolean') state.ipsecEncap = bodyObj.encap;
        syncPillUi();
        return jsonRes({ ok: true, message: 'IPsec 网关设置已更新', ...buildIpsecGw() });
      }
      return jsonRes(buildIpsecGw());
    }
    if (path === '/api/security/ipsec') {
      return jsonRes({
        sec_debugfs_present: p.secPresent,
        sec_crypto_offload: p.secPresent ? 'Supported' : 'Software',
        sec_stats_raw: buildSecStatsRaw(),
        tunnels: [{ name: 'ferro-gw', enabled: state.ipsecEnabled, remote: '203.0.113.42', state: state.blackhole ? 'degraded_bypass' : 'ESTABLISHED' }],
      });
    }
    if (path === '/api/security/wireguard') {
      if (method === 'POST') return jsonRes({ ok: true, message: 'WireGuard 配置已更新（演示模式）', public_key: 'FERRODEMOPUBKEY0123456789ABCDEF0123456789AB=', private_key: 'FERRODEMOPRIVKEY0123456789ABCDEF0123456789A=' });
      return jsonRes({
        installed: true,
        interfaces: [{ name: 'wg0', listen_port: 51820, addresses: ['10.8.0.1/24'], mtu: 1420, disabled: false, has_private_key: true, public_key: 'FERRODEMOPUBKEY0123456789ABCDEF0123456789AB=' }],
        peers: [{ id: 'p1', interface: 'wg0', description: 'iPhone 回家隧道', public_key: 'PEERDEMOPUBKEY0123456789ABCDEF0123456789ABC=', allowed_ips: ['10.8.0.2/32'], latest_handshake: NOW_S() - 42, rx_bytes: 1240e6, tx_bytes: 3820e6 }],
      });
    }
    if (path === '/api/security/vpn') return jsonRes({ installed: true, tunnels: [], sec_crypto_offload: p.secPresent ? 'Supported' : 'Software' });
    if (path === '/api/security/firewall') {
      if (method === 'POST') return jsonRes({ ok: true, message: '防火墙规则已更新' });
      return jsonRes({
        defaults: { input: 'ACCEPT', output: 'ACCEPT', forward: 'REJECT', synflood_protect: true, flow_offloading: true, flow_offloading_hw: true, fullcone: true },
        zones: [
          { name: 'lan', input: 'ACCEPT', output: 'ACCEPT', forward: 'ACCEPT', masq: false },
          { name: 'wan', input: 'REJECT', output: 'ACCEPT', forward: 'REJECT', masq: true },
        ],
        rules: state.fwRules,
      });
    }
    if (path === '/api/security/nat') {
      if (method === 'POST') return jsonRes({ ok: true, message: '端口转发规则已更新' });
      return jsonRes({ redirects: state.natRules, dmz: { enabled: false, dest_ip: '' } });
    }
    if (path === '/api/security/sessions') {
      return jsonRes({
        sessions: [{ id: 'demo-sess-1', username: 'admin', ip: '192.168.10.32', current: true, expires_at: NOW_S() + 86400 }],
        ssh: { enabled: true, port: 22, password_auth: false },
        ddnsto: { installed: false, enabled: false, running: false },
      });
    }
    if (path === '/api/security/portal') return jsonRes({ enabled: false, sessions: [], codes: [] });
    if (path === '/api/security/pppoe-server') return jsonRes({ enabled: false, accounts: [], sessions: [] });
    if (path === '/api/security/ipsets') return jsonRes({ sets: [] });
    if (path === '/api/security/nftables') return jsonRes({ raw: 'table inet fw4 { # FerroOS 6.1.1 Hardware Flowtable Active }' });

    // Services (DHCP, DNS Fast Cache, LAN, DDNS, UPnP, Storage, Tools)
    if (path === '/api/services/dhcp') {
      if (method === 'POST') return jsonRes({ ok: true, message: 'DHCP 配置已保存（演示模式）' });
      return jsonRes({
        lan_ip: '192.168.10.1',
        pools: [
          { name: 'lan', interface: 'lan', start: 100, limit: 150, leasetime: '12h', ignore: false, dhcpv6: 'server', ra: 'server', ndp: 'disabled', ra_slaac: true, ra_default: '0', ra_flags: ['other-config'] },
          { name: 'wan', interface: 'wan', ignore: true, dhcpv6: 'disabled', ra: 'disabled', ndp: 'disabled' },
        ],
        leases: state.clients.map((c) => ({ hostname: c.hostname, ip: c.ip, mac: c.mac, expiry: NOW_S() + 36000 })),
        static_leases: state.staticLeases,
        neighbors: state.clients.map((c) => ({ ip: c.ip, mac: c.mac, device: 'br-lan', family: 'ipv4', state: 'REACHABLE' })),
      });
    }
    if (path === '/api/services/dns') {
      if (method === 'POST') {
        const act = bodyObj?.action || '';
        if (act === 'update_dns') {
          if (bodyObj.cachesize != null) state.dns.cachesize = Number(bodyObj.cachesize);
          if (typeof bodyObj.optimistic_cache === 'boolean') state.dns.optimistic_cache = bodyObj.optimistic_cache;
          if (typeof bodyObj.noresolv === 'boolean') state.dns.noresolv = bodyObj.noresolv;
          if (typeof bodyObj.rebind_protection === 'boolean') state.dns.rebind_protection = bodyObj.rebind_protection;
          if (Array.isArray(bodyObj.servers)) state.dns.servers = [...bodyObj.servers];
        } else if (act === 'add_host' && bodyObj?.domain && bodyObj?.ip) {
          state.dns.hosts.push({ id: `h-${Date.now()}`, domain: bodyObj.domain, ip: bodyObj.ip });
        } else if (act === 'delete_host') {
          state.dns.hosts = state.dns.hosts.filter((h) => h.id !== bodyObj?.id && h.domain !== bodyObj?.domain);
        }
        return jsonRes({ ok: true, applied_live: true, ...state.dns });
      }
      return jsonRes({ ...state.dns });
    }
    if (path === '/api/services/lan') return jsonRes({ ipaddr: '192.168.10.1', netmask: '255.255.255.0', ip6assign: '60' });
    if (path === '/api/services/routes') {
      if (method === 'POST') return jsonRes({ ok: true, message: '路由配置已更新' });
      return jsonRes({
        routes: [
          { target: '0.0.0.0', netmask: '0.0.0.0', gateway: '198.51.100.1', interface: p.wanIfname, metric: 0 },
          { target: '192.168.10.0', netmask: '255.255.255.0', gateway: '0.0.0.0', interface: 'br-lan', metric: 0 },
          { target: '10.250.0.0', netmask: '255.255.255.252', gateway: '0.0.0.0', interface: 'xfrm0', metric: 10 },
        ],
        kernel_routes6: [{ target: '::/0', gateway: 'fe80::1', interface: p.wanIfname, metric: 128 }],
        static_routes: state.staticRoutes,
        static_routes6: [],
      });
    }
    if (path === '/api/services/netports') {
      return jsonRes({
        ports: p.ports.map((pt, i) => ({
          name: pt.name, operstate: pt.up ? 'up' : 'down', speed: pt.speed || 0,
          mtu: 1500, address: `02:FE:00:00:01:0${i + 1}`, is_virtual: false,
        })),
      });
    }
    if (path === '/api/services/ddns') return jsonRes({ installed: true, services: [] });
    if (path === '/api/services/upnp') return jsonRes({ installed: true, enabled: true, running: true, leases: [{ proto: 'UDP', ext_port: 3074, int_ip: '192.168.10.21', int_port: 3074, desc: 'PlayStation 5 Pro' }] });
    if (path === '/api/services/socat') return jsonRes({ installed: true, rules: [] });
    if (path === '/api/services/storage') {
      return jsonRes({
        disks: p.hasUsb ? [{ device: '/dev/sda1', model: 'Samsung T7 NVMe', size_bytes: 1000204886016, used_bytes: 312400000000, fstype: 'ext4', mounted: true, mountpoint: '/mnt/usb-ssd' }] : [],
        smb: { installed: true, enabled: true, running: p.hasUsb, workgroup: 'WORKGROUP', shares: p.hasUsb ? [{ name: 'FerroUSB', path: '/mnt/usb-ssd', read_only: false }] : [] },
      });
    }
    if (path === '/api/services/tools') {
      if (method === 'POST') {
        const target = bodyObj?.target || '223.5.5.5';
        return jsonRes({
          ok: true,
          output: `PING ${target} (${target}): 56 data bytes\n64 bytes from ${target}: seq=0 ttl=57 time=${p.wanRttBase} ms\n64 bytes from ${target}: seq=1 ttl=57 time=${(p.wanRttBase + 0.3).toFixed(1)} ms\n64 bytes from ${target}: seq=2 ttl=57 time=${(p.wanRttBase - 0.2).toFixed(1)} ms\n--- ${target} ping statistics ---\n3 packets transmitted, 3 packets received, 0% packet loss`,
        });
      }
      return jsonRes({ ttyd: { installed: false, running: false, port: 7681 }, recent_tasks: [] });
    }

    // System Settings, LED, OTA, App Store, Logs, Backup
    if (path === '/api/system/general') {
      if (method === 'POST') {
        if (bodyObj?.action === 'set_led') {
          state.ledEnabled = Boolean(bodyObj.enabled);
          syncPillUi();
          emitSseEvent('sys_general.delta', buildSystemGeneral(), 'sys_general');
          return jsonRes({ ok: true, applied_live: true, led_enabled: state.ledEnabled });
        }
        if (bodyObj?.action === 'set_cpufreq' && bodyObj?.governor) {
          state.general.governor = bodyObj.governor;
          return jsonRes({ ok: true, cpufreq: buildSystemGeneral().cpufreq });
        }
        if (bodyObj?.hostname) p.hostname = String(bodyObj.hostname).trim();
        if (bodyObj?.zonename) state.general.zonename = bodyObj.zonename;
        if (bodyObj?.timezone) state.general.timezone = bodyObj.timezone;
        if (bodyObj?.log_size_kb != null) state.general.log_size_kb = Number(bodyObj.log_size_kb);
        return jsonRes({ ok: true, ...buildSystemGeneral() });
      }
      return jsonRes(buildSystemGeneral());
    }
    if (path === '/api/system/ota') return jsonRes(buildOtaStatus());
    if (path === '/api/system/app-config') {
      const appId = sp.get('app') || bodyObj?.app || 'all';
      if (method === 'POST') {
        if (appId === 'mihomo') {
          if (bodyObj?.action === 'start') state.mihomo.running = true;
          if (bodyObj?.action === 'stop') state.mihomo.running = false;
          if (bodyObj?.action === 'restart') state.mihomo.running = true;
          if (bodyObj?.action === 'save') {
            state.mihomo.enabled = Boolean(bodyObj.enabled);
            if (bodyObj.mode) state.mihomo.mode = bodyObj.mode;
            if (typeof bodyObj.direct_offload === 'boolean') state.mihomo.direct_offload = bodyObj.direct_offload;
            if (bodyObj.restart) state.mihomo.running = true;
          }
          return jsonRes({ ok: true, ...state.mihomo, message: `Mihomo 操作已完成（演示模式）` });
        }
        return jsonRes({ ok: true, message: `${appId} 操作已模拟执行` });
      }
      if (appId === 'all') return jsonRes(buildAppConfigs());
      const found = buildAppConfigs().apps.find((a) => a.id === appId) || { id: appId, installed: false, running: false };
      return jsonRes({ ...found, logs: ['[INFO] FerroOS Demo Sandbox · Proxy Core Ready'] });
    }
    if (path === '/api/system/packages') {
      return jsonRes({
        installed: [
          { name: 'zte-core', version: '6.1.1-1', size: 3240000, desc: 'FerroOS 单二进制全栈 C+Rust 控制面与 API 引擎' },
          { name: 'ferro-web', version: '6.1.1-1', size: 286000, desc: 'FerroOS Glacier Blue 现代化 Web 工作台（零 LuCI）' },
          { name: 'ferro-ipsec-gw', version: '6.1.1-1', size: 94000, desc: 'IPsec UDP-4500 硬件加密网关与黑洞自愈守护进程' },
          { name: 'mihomo', version: '1.19.3-1', size: 11200000, desc: 'Clash Meta 规则代理内核' },
        ],
        catalog: [
          { name: 'mihomo', title: 'Mihomo (Clash Meta)', category: '代理加速', installed: true, desc: '规则引擎 · TPROXY 硬件旁路直连' },
          { name: 'sing-box', title: 'Sing-box', category: '代理加速', installed: true, desc: '通用多协议透明代理核心' },
          { name: 'tailscale', title: 'Tailscale 异地组网', category: '内网穿透', installed: false, desc: '零配置 Mesh VPN 组网' },
          { name: 'ddnsto', title: 'DDNSTO 远程访问', category: '内网穿透', installed: false, desc: '免公网 IP 安全远程管理' },
        ],
      });
    }
    if (path === '/api/system/packages/restore') return jsonRes({ ok: true, present: false });
    if (path === '/api/system/services') return jsonRes({ services: state.services });
    if (/^\/api\/system\/services\/[^/]+\/(on|off|start|stop|restart)$/.test(path) && method === 'POST') {
      const parts = path.split('/');
      const svc = state.services.find((s) => s.name === decodeURIComponent(parts[4] || ''));
      const op = parts[5];
      if (svc) {
        if (op === 'on' || op === 'start') { svc.running = true; svc.enabled = true; }
        if (op === 'off' || op === 'stop') { svc.running = false; if (op === 'off') svc.enabled = false; }
      }
      return jsonRes({ ok: true, exit_code: 0 });
    }
    if (path === '/api/system/cron') {
      if (method === 'POST') {
        if (typeof bodyObj?.crontab === 'string') state.crontab = bodyObj.crontab;
        return jsonRes({ ok: true, crontab: state.crontab });
      }
      return jsonRes({ crontab: state.crontab });
    }
    if (path === '/api/system/logs') {
      return jsonRes({
        lines: [
          `Dec 27 14:00:01 ${p.hostname} daemon.info ferro-apid: FerroOS 6.1.1 running on ${p.model}`,
          `Dec 27 14:00:05 ${p.hostname} kern.info npu: hardware flowtable active (${p.ftHw}/${p.ftTotal} offloaded, 0 errors)`,
          `Dec 27 14:00:12 ${p.hostname} daemon.info ferro-ipsec: CHILD_SA ferro-gw TUNNEL-in-UDP (4500) healthy`,
          `Dec 27 14:00:18 ${p.hostname} daemon.info dnsmasq: optimistic stale cache enabled (60s window, 4000 entries)`,
          `Dec 27 14:00:24 ${p.hostname} daemon.info panel-led: 13 hardware LEDs state=${state.ledEnabled ? 'ON' : 'OFF'}`,
        ],
      });
    }
    if (path === '/api/system/dmesg') {
      return jsonRes({
        lines: [
          `[    0.000000] Booting Linux on physical CPU (${p.soc})`,
          `[    1.248120] FerroOS HAL: board=${p.board_id} compatible=${p.compatible}`,
          `[    2.842100] ${p.npuBackend}: offload engine initialized, zero-copy rings ready`,
          `[    3.120400] ${p.cryptoBackend}: AES-GCM-128/256 KAT selftest PASSED`,
        ],
      });
    }
    if (path === '/api/system/processes') {
      return jsonRes({
        processes: [
          { pid: 1, name: '/sbin/procd', state: 'S', cpu_pct: 0.1, rss_kb: 2420 },
          { pid: 412, name: '/usr/bin/zte-core --serve', state: 'S', cpu_pct: 1.4, rss_kb: 11840 },
          { pid: 528, name: '/usr/sbin/charon', state: 'S', cpu_pct: 0.3, rss_kb: 6420 },
          { pid: 615, name: '/usr/sbin/dnsmasq', state: 'S', cpu_pct: 0.2, rss_kb: 3180 },
          { pid: 704, name: '/usr/sbin/hostapd', state: 'S', cpu_pct: 0.4, rss_kb: 5640 },
        ],
      });
    }
    if (path === '/api/system/backup') return jsonRes({ files: ['/etc/ferro', '/etc/config/network', '/etc/config/wireless', '/etc/swanctl'], last_backup_at: NOW_S() - 86400 });
    if (path === '/api/system/reboot' || path === '/api/system/factory-reset') {
      return jsonRes({ ok: true, message: '演示沙盒：已模拟受理系统操作（无需等待重启）' });
    }

    // Lab Hardware Diagnostics
    if (path === '/api/lab/hwdiag') {
      return jsonRes({
        board_id: p.board_id,
        compatible: p.compatible,
        model: p.model,
        soc: p.soc,
        npu_backend: p.npuBackend,
        crypto_backend: p.cryptoBackend,
        sec_debugfs_present: p.secPresent,
        zcam_used: p.zcamUsed,
        zcam_capacity: p.zcamCap,
        flowtable_total: p.ftTotal,
        flowtable_hw: p.ftHw,
        woe_active: p.woeActive,
        woe_errors: 0,
        pon_present: p.hasPon,
        pon_rx_dbm: p.ponRxDbm,
      });
    }

    // Safe fallback for any unhandled /api/* call
    return jsonRes({ ok: true, demo: true, path });
  }

  window.fetch = async function demoFetch(input, init) {
    const rawUrl = typeof input === 'string' ? input : (input?.url || '');
    let urlObj;
    try {
      urlObj = new URL(rawUrl, window.location.href);
    } catch (_) {
      return nativeFetch(input, init);
    }
    if (!urlObj.pathname.startsWith('/api/')) {
      return nativeFetch(input, init);
    }
    const method = String(init?.method || (typeof input === 'object' && input?.method) || 'GET').toUpperCase();
    let bodyObj = null;
    if (init?.body && typeof init.body === 'string') {
      try { bodyObj = JSON.parse(init.body); } catch (_) { bodyObj = { raw: init.body }; }
    }
    return handleApi(method, urlObj, bodyObj);
  };

  // ---------------------------------------------------------------------------
  // 6. Live Telemetry Animation Loop (2s Tick)
  // ---------------------------------------------------------------------------
  function stepTelemetry() {
    if (!state.authenticated || document.hidden) return;
    const p = getProfile();
    state.tick += 1;
    state.sampleSeq += 1;

    const phase = (60 + state.tick) * 0.24;
    const wave = 0.72 + 0.28 * Math.sin(phase) + 0.16 * Math.cos(phase * 2.3) + 0.08 * Math.sin(phase * 0.55);
    const rx = Math.round(jitter(p.downBaseBps * clamp(wave, 0.35, 1.32), 0.04));
    const tx = Math.round(jitter(p.upBaseBps * clamp(0.75 + 0.26 * Math.cos(phase * 1.4), 0.3, 1.35), 0.05));
    state.trafficHistory.push({ ts: NOW_S(), rx_bps: rx, tx_bps: tx });
    if (state.trafficHistory.length > 60) state.trafficHistory.shift();

    if (state.ipsecEnabled && !state.blackhole) {
      state.ipsecHwPkts += Math.round(480 + Math.random() * 420);
      state.ipsecHwBytes += Math.round(620000 + Math.random() * 540000);
      state.ipsecSaIn += Math.round(65 + Math.random() * 55);
      state.ipsecSaOut += Math.round(68 + Math.random() * 52);
    }

    for (const c of state.clients) {
      if (c.online !== false && c.rx_bit_s > 0) {
        c.rx_bit_s = Math.round(jitter(c.rx_bit_s, 0.08));
        c.tx_bit_s = Math.round(jitter(c.tx_bit_s, 0.08));
      }
    }

    if (state.resolvedBanner && Date.now() >= state.resolvedBanner.expiresAt) {
      state.resolvedBanner = null;
    }

    const ov = buildOverview();
    emitSseEvent('overview.delta', ov, 'overview');
    emitSseEvent('clients.delta', { clients: state.clients }, 'clients');
    emitSseEvent('sys_general.delta', buildSystemGeneral(), 'sys_general');
    emitSseEvent('proxy.delta', buildIpsecGw(), 'proxy');
    emitSseEvent('connections.delta', buildConnections(), 'connections');
    setTimeout(syncBoardSurface, 30);
  }
  setInterval(stepTelemetry, 2000);

  // ---------------------------------------------------------------------------
  // 7. Non-Invasive Multi-Board Surface Sync (CPU cores & Dynamic Port Tiles)
  // ---------------------------------------------------------------------------
  function syncBoardSurface() {
    const p = getProfile();
    const strip = document.querySelector('.ports-strip-1x8');
    if (strip) {
      const tiles = [...strip.querySelectorAll('.port-tile')];
      let visibleCount = 0;
      let upCount = 0;
      for (const tile of tiles) {
        const nm = tile.querySelector('.ov-port-top b');
        const sp = tile.querySelector('small');
        const label = (nm?.textContent || '').trim();
        const isFttr = tile.classList.contains('is-fttr');
        const isPon = tile.classList.contains('is-pon');
        const lanMatch = /^LAN(\d+)$/i.exec(label);
        let hide = false;
        if (isFttr && !p.hasFttr) hide = true;
        if (lanMatch && Number(lanMatch[1]) > p.lanCount) hide = true;
        tile.style.display = hide ? 'none' : '';
        if (!hide) {
          visibleCount += 1;
          if (tile.classList.contains('is-up')) upCount += 1;
        }
        if (isPon && !p.hasPon) {
          if (nm && p.wanPortLabel && nm.textContent !== p.wanPortLabel) nm.textContent = p.wanPortLabel;
          if (sp && p.wanPortSub && sp.textContent !== p.wanPortSub) sp.textContent = p.wanPortSub;
        } else if (isPon && p.hasPon && nm && nm.textContent !== 'PON') {
          nm.textContent = 'PON';
        }
      }
      if (visibleCount > 0) {
        strip.dataset.count = String(visibleCount);
        const card = strip.closest('.ov-ports-slim-card');
        const bdg = card?.querySelector('.ov-hd-left .badge');
        if (bdg) bdg.textContent = `${upCount}/${visibleCount} 已连接`;
      }
    }

    // Surface core count crisply on CPU gauge note (e.g. "4核 · 54.8 °C")
    const cpuNote = document.querySelector('.gauge-cpu .gauge-note');
    if (cpuNote && p.cpuCores) {
      const cur = (cpuNote.textContent || '').trim();
      const tempPart = cur.includes('°C') ? cur.replace(/^\d+核\s*·\s*/, '') : `${p.tempSoc.toFixed(1)} °C`;
      const want = `${p.cpuCores}核 · ${tempPart}`;
      if (cpuNote.textContent !== want) cpuNote.textContent = want;
    }

    // Hide empty optical line node title text cleanly for pure Ethernet WAN boards
    const ponNode = document.querySelector('.ov-topo-node.is-pon');
    if (ponNode) {
      const titleEl = ponNode.querySelector('.ov-topo-node-title');
      const stepEl = ponNode.querySelector('.ov-topo-step');
      if (!p.hasPon) {
        if (titleEl && p.wanPortLabel) titleEl.textContent = p.wanPortLabel;
        if (stepEl && p.wanPortSub) stepEl.textContent = `${p.wanPortSub} 在线`;
      }
    }
  }

  // ---------------------------------------------------------------------------
  // 8. Interactive Demo Actions (Board Switch, Blackhole Fault, 13-LED, Theme)
  // ---------------------------------------------------------------------------
  function showDemoToast(msg, tone = 'info') {
    const stack = document.querySelector('.toast-stack');
    if (!stack) return;
    for (const prev of stack.querySelectorAll('[data-demo-toast="1"]')) prev.remove();
    const node = document.createElement('div');
    node.className = `toast liquid-pill toast-${tone}`;
    node.setAttribute('data-demo-toast', '1');
    node.textContent = msg;
    stack.appendChild(node);
    setTimeout(() => { node.remove(); }, 3400);
  }

  function switchBoard(nextKey) {
    if (!PROFILES[nextKey]) return;
    state.boardKey = nextKey;
    state.sampleSeq += 1;
    resetProfileDynamicData();
    const p = getProfile();
    const ov = buildOverview();
    emitSseEvent('overview.delta', ov);
    emitSseEvent('clients.delta', { clients: state.clients });
    emitSseEvent('sys_general.delta', buildSystemGeneral());
    emitSseEvent('proxy.delta', buildIpsecGw(), 'proxy');
    emitSseEvent('pon.delta', { mode: p.ponMode, rx_dbm: p.ponRxDbm }, 'pon');
    emitSseEvent('radios.delta', buildRadios(), 'radios');
    emitSseEvent('dns.delta', { ...state.dns }, 'dns');
    syncPillUi();
    setTimeout(syncBoardSurface, 40);
    setTimeout(syncBoardSurface, 220);
    showDemoToast(`已切换体验机型：${p.menuLabel}（${p.chipTag}）`, 'info');
  }

  function triggerBlackholeDemo() {
    if (state.blackhole) {
      // If already triggered, highlight the real alert card to guide visitor to click 立即重试
      const card = document.querySelector('.net-alert-card');
      if (card) {
        card.style.transform = 'scale(1.02)';
        setTimeout(() => { card.style.transform = ''; }, 240);
      }
      showDemoToast('黑洞故障告警已触发，请点击右上角告警弹窗中的「立即重试」体验自愈恢复', 'warn');
      return;
    }
    state.alertEpoch += 1;
    state.resolvedBanner = null;
    state.blackhole = true;
    state.ipsecEnabled = true;
    state.sampleSeq += 1;
    const alerts = buildNetworkAlerts();
    const ov = buildOverview();
    emitSseEvent('network.alert', { network_alerts: alerts });
    emitSseEvent('overview.delta', ov);
    emitSseEvent('proxy.delta', buildIpsecGw(), 'proxy');
    syncPillUi();
    setTimeout(syncBoardSurface, 35);
  }

  function togglePanelLeds() {
    state.ledEnabled = !state.ledEnabled;
    emitSseEvent('sys_general.delta', buildSystemGeneral(), 'sys_general');
    syncPillUi();
    showDemoToast(
      state.ledEnabled
        ? '已点亮 13 颗面板指示灯（同步至「系统设置 → 面板指示灯」）'
        : '已熄灭 13 颗面板指示灯 · 夜间零光污染模式（同步至「系统设置」）',
      'ok'
    );
  }

  function toggleTheme() {
    const realBtn = document.querySelector('.tb-tools .icon-btn[title*="外观"]');
    if (realBtn) {
      realBtn.click();
    } else {
      const cur = document.documentElement.getAttribute('data-theme') === 'dark' ? 'dark' : 'light';
      const next = cur === 'dark' ? 'light' : 'dark';
      document.documentElement.setAttribute('data-theme', next);
      try { localStorage.setItem('ferro_theme', next); } catch (_) {}
    }
    setTimeout(syncPillUi, 30);
  }

  // Expose tiny debug/test API for Playwright E2E verification
  window.__FERRO_DEMO__ = {
    getState: () => ({
      boardKey: state.boardKey,
      model: getProfile().model,
      cpuCores: getProfile().cpuCores,
      blackhole: state.blackhole,
      ledEnabled: state.ledEnabled,
      theme: document.documentElement.getAttribute('data-theme') || 'light',
    }),
    switchBoard,
    triggerBlackholeDemo,
    togglePanelLeds,
    toggleTheme,
  };

  // ---------------------------------------------------------------------------
  // 9. Floating Compact Demo Control Pill (Glacier Blue / Midnight Sapphire)
  // ---------------------------------------------------------------------------
  let pillRoot = null;
  let pillCollapsed = false;
  let boardBtns = new Map();
  let blackholeBtn = null;
  let ledBtn = null;
  let ledDotsWrap = null;
  let ledLabelEl = null;
  let themeBtn = null;
  let themeLabelEl = null;
  let collapsedBtn = null;
  let expandedBar = null;

  const LED_NAMES = ['PWR', 'PON', 'LOS', 'NET', '2.4G', '5G', 'MLO', 'FTTR', 'SFP', 'LAN1', 'LAN2', 'LAN3', 'USB'];

  function injectPillStyles() {
    if (document.getElementById('ferro-demo-pill-css')) return;
    const style = document.createElement('style');
    style.id = 'ferro-demo-pill-css';
    style.textContent = `
      /* Give views gentle bottom breathing room so floating pill never blocks bottom rows */
      @media (min-width: 821px) {
        .view-host.page-body { padding-bottom: 74px !important; }
      }
      .ferro-demo-dock {
        position: fixed;
        left: calc(var(--aside, 220px) + 18px);
        bottom: 14px;
        z-index: 118;
        max-width: calc(100vw - var(--aside, 220px) - 36px);
        font-family: var(--font-sans);
        pointer-events: none;
      }
      .ferro-demo-pill {
        pointer-events: auto;
        display: inline-flex;
        align-items: center;
        gap: 7px;
        flex-wrap: wrap;
        padding: 6px 10px;
        border-radius: 9999px;
        background: linear-gradient(180deg, rgba(255,255,255,0.92) 0%, rgba(242,247,255,0.88) 100%);
        border: 1px solid rgba(0, 113, 227, 0.22);
        box-shadow:
          0 12px 30px -8px rgba(15, 23, 42, 0.16),
          0 2px 6px rgba(0, 113, 227, 0.08),
          inset 0 1px 0 rgba(255,255,255,0.95);
        -webkit-backdrop-filter: blur(24px) saturate(165%);
        backdrop-filter: blur(24px) saturate(165%);
        color: var(--ink-1, #0F172A);
        font-size: 12px;
        line-height: 1;
        transition: transform 0.2s cubic-bezier(0.22,1,0.36,1), box-shadow 0.2s ease, opacity 0.2s ease;
      }
      :root[data-theme="dark"] .ferro-demo-pill,
      html[data-theme="dark"] .ferro-demo-pill {
        background: linear-gradient(180deg, rgba(26, 33, 48, 0.92) 0%, rgba(16, 21, 32, 0.90) 100%);
        border-color: rgba(56, 189, 248, 0.24);
        box-shadow:
          0 16px 36px -6px rgba(0, 0, 0, 0.65),
          0 0 0 1px rgba(255, 255, 255, 0.06),
          inset 0 1px 0 rgba(255, 255, 255, 0.12);
        color: #F4F6FA;
      }
      .ferro-demo-brand {
        display: inline-flex;
        align-items: center;
        gap: 6px;
        padding: 4px 8px 4px 6px;
        border-radius: 9999px;
        background: rgba(0, 113, 227, 0.10);
        color: var(--accent, #0071E3);
        font-weight: 650;
        font-size: 11.5px;
        letter-spacing: 0.01em;
        white-space: nowrap;
      }
      :root[data-theme="dark"] .ferro-demo-brand {
        background: rgba(56, 189, 248, 0.14);
        color: #60A5FA;
      }
      .ferro-demo-live-dot {
        width: 7px;
        height: 7px;
        border-radius: 999px;
        background: #10B981;
        box-shadow: 0 0 0 3px rgba(16, 185, 129, 0.22);
        animation: ferroDemoPulse 2.2s infinite;
      }
      @keyframes ferroDemoPulse {
        0%, 100% { box-shadow: 0 0 0 2px rgba(16,185,129,0.22); }
        50% { box-shadow: 0 0 0 5px rgba(16,185,129,0.06); }
      }
      .ferro-demo-sep {
        width: 1px;
        height: 18px;
        background: var(--divider, rgba(15, 23, 42, 0.10));
        flex-shrink: 0;
      }
      .ferro-demo-boards {
        display: inline-flex;
        align-items: center;
        gap: 3px;
        padding: 2px;
        border-radius: 9999px;
        background: var(--track-bg, rgba(15, 23, 42, 0.055));
      }
      .ferro-demo-btn {
        appearance: none;
        border: 0;
        background: transparent;
        color: var(--ink-2, #334155);
        font-family: inherit;
        font-size: 11.5px;
        font-weight: 560;
        padding: 5px 9px;
        border-radius: 9999px;
        cursor: pointer;
        display: inline-flex;
        align-items: center;
        gap: 5px;
        white-space: nowrap;
        transition: background 0.16s ease, color 0.16s ease, box-shadow 0.16s ease, transform 0.12s ease;
      }
      .ferro-demo-btn:hover {
        background: rgba(0, 113, 227, 0.08);
        color: var(--ink-1, #0F172A);
      }
      .ferro-demo-btn:active { transform: scale(0.97); }
      :root[data-theme="dark"] .ferro-demo-btn { color: #CBD5E1; }
      :root[data-theme="dark"] .ferro-demo-btn:hover { background: rgba(255,255,255,0.08); color: #FFF; }
      .ferro-demo-btn.is-active {
        background: var(--seg-active-bg, #FFFFFF);
        color: var(--accent, #0071E3);
        font-weight: 650;
        box-shadow: 0 2px 6px rgba(15, 23, 42, 0.10);
      }
      :root[data-theme="dark"] .ferro-demo-btn.is-active {
        background: rgba(59, 130, 246, 0.24);
        color: #93C5FD;
        box-shadow: inset 0 0 0 1px rgba(96, 165, 250, 0.35);
      }
      .ferro-demo-btn.is-danger {
        background: rgba(220, 38, 38, 0.09);
        color: #DC2626;
        box-shadow: inset 0 0 0 1px rgba(220, 38, 38, 0.22);
      }
      .ferro-demo-btn.is-danger:hover {
        background: rgba(220, 38, 38, 0.16);
        color: #B91C1C;
      }
      .ferro-demo-btn.is-danger.is-triggered {
        background: #DC2626;
        color: #FFFFFF;
        box-shadow: 0 4px 12px rgba(220, 38, 38, 0.35);
      }
      :root[data-theme="dark"] .ferro-demo-btn.is-danger {
        background: rgba(239, 68, 68, 0.16);
        color: #FCA5A5;
        box-shadow: inset 0 0 0 1px rgba(239, 68, 68, 0.32);
      }
      :root[data-theme="dark"] .ferro-demo-btn.is-danger.is-triggered {
        background: #EF4444;
        color: #FFFFFF;
      }
      .ferro-demo-btn.is-led {
        background: rgba(15, 23, 42, 0.045);
        box-shadow: inset 0 0 0 1px rgba(15, 23, 42, 0.09);
      }
      :root[data-theme="dark"] .ferro-demo-btn.is-led {
        background: rgba(255, 255, 255, 0.06);
        box-shadow: inset 0 0 0 1px rgba(255, 255, 255, 0.10);
      }
      .ferro-demo-leds {
        display: inline-flex;
        align-items: center;
        gap: 2px;
      }
      .ferro-demo-leds i {
        width: 4px;
        height: 4px;
        border-radius: 999px;
        background: #10B981;
        box-shadow: 0 0 4px rgba(16, 185, 129, 0.75);
        transition: background 0.25s ease, box-shadow 0.25s ease, opacity 0.25s ease;
      }
      .ferro-demo-leds i:nth-child(5),
      .ferro-demo-leds i:nth-child(6),
      .ferro-demo-leds i:nth-child(7) {
        background: #0EA5E9;
        box-shadow: 0 0 4px rgba(14, 165, 233, 0.75);
      }
      .ferro-demo-leds.is-off i {
        background: #94A3B8;
        opacity: 0.32;
        box-shadow: none;
      }
      .ferro-demo-btn.is-theme {
        background: rgba(0, 113, 227, 0.08);
        color: var(--accent, #0071E3);
      }
      :root[data-theme="dark"] .ferro-demo-btn.is-theme {
        background: rgba(56, 189, 248, 0.14);
        color: #93C5FD;
      }
      .ferro-demo-collapse {
        width: 24px;
        height: 24px;
        padding: 0;
        justify-content: center;
        color: var(--ink-3, #64748B);
      }
      .ferro-demo-collapsed-btn {
        pointer-events: auto;
        padding: 7px 12px;
        font-weight: 600;
      }
      @media (max-width: 820px) {
        .ferro-demo-dock {
          left: 12px;
          right: 12px;
          bottom: calc(var(--h-dock, 56px) + 12px);
          max-width: calc(100vw - 24px);
        }
        .ferro-demo-pill {
          border-radius: 16px;
          padding: 8px 10px;
        }
      }
    `;
    document.head.appendChild(style);
  }

  const SVG_BOLT = '<svg width="13" height="13" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M13 2L3 14h9l-1 8 10-12h-9l1-8z"/></svg>';
  const SVG_MOON = '<svg width="13" height="13" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M21 12.79A9 9 0 1 1 11.21 3 7 7 0 0 0 21 12.79z"/></svg>';
  const SVG_SUN = '<svg width="13" height="13" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><circle cx="12" cy="12" r="4"/><path d="M12 2v2m0 16v2M4.93 4.93l1.41 1.41m11.32 11.32l1.41 1.41M2 12h2m16 0h2M4.93 19.07l1.41-1.41m11.32-11.32l1.41-1.41"/></svg>';
  const SVG_CHEVRON_UP = '<svg width="13" height="13" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M18 15l-6-6-6 6"/></svg>';
  const SVG_X = '<svg width="13" height="13" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M18 6L6 18M6 6l12 12"/></svg>';

  function syncPillUi() {
    if (!pillRoot) return;
    for (const [k, btn] of boardBtns.entries()) {
      btn.classList.toggle('is-active', k === state.boardKey);
      btn.setAttribute('aria-pressed', String(k === state.boardKey));
    }
    if (blackholeBtn) {
      blackholeBtn.classList.toggle('is-triggered', state.blackhole);
      blackholeBtn.innerHTML = `${SVG_BOLT}<span>${state.blackhole ? '黑洞故障中 · 点右上角重试' : '模拟 VPS 隧道黑洞'}</span>`;
    }
    if (ledDotsWrap && ledLabelEl) {
      ledDotsWrap.classList.toggle('is-off', !state.ledEnabled);
      ledLabelEl.textContent = state.ledEnabled ? '熄灭 13 颗灯' : '已熄灯 · 点亮';
    }
    if (themeBtn) {
      const dark = document.documentElement.getAttribute('data-theme') === 'dark';
      themeBtn.innerHTML = `${dark ? SVG_SUN : SVG_MOON}<span>${dark ? '浅色冰川蓝' : '深色午夜蓝'}</span>`;
    }
    if (expandedBar && collapsedBtn) {
      expandedBar.style.display = pillCollapsed ? 'none' : 'inline-flex';
      collapsedBtn.style.display = pillCollapsed ? 'inline-flex' : 'none';
    }
  }

  function mountDemoPill() {
    if (pillRoot || !document.body) return;
    injectPillStyles();

    pillCollapsed = window.innerWidth < 768;
    pillRoot = document.createElement('aside');
    pillRoot.id = 'ferro-demo-dock';
    pillRoot.className = 'ferro-demo-dock';
    pillRoot.setAttribute('aria-label', 'FerroOS 在线交互体验控制条');

    expandedBar = document.createElement('div');
    expandedBar.className = 'ferro-demo-pill';

    // Brand badge
    const brand = document.createElement('span');
    brand.className = 'ferro-demo-brand';
    brand.title = '零后端在线沙盒 · 所有操作均在浏览器本地实时模拟';
    brand.innerHTML = '<span class="ferro-demo-live-dot" aria-hidden="true"></span><span>在线体验</span>';
    expandedBar.appendChild(brand);

    // 4 Board Switcher Buttons
    const boardsWrap = document.createElement('div');
    boardsWrap.className = 'ferro-demo-boards';
    boardsWrap.setAttribute('role', 'group');
    boardsWrap.setAttribute('aria-label', '切换体验机型');
    boardBtns = new Map();
    for (const p of Object.values(PROFILES)) {
      const b = document.createElement('button');
      b.type = 'button';
      b.className = 'ferro-demo-btn';
      b.dataset.board = p.id;
      b.title = `${p.menuLabel} · ${p.chipTag}`;
      b.textContent = p.shortLabel;
      b.addEventListener('click', () => switchBoard(p.id));
      boardsWrap.appendChild(b);
      boardBtns.set(p.id, b);
    }
    expandedBar.appendChild(boardsWrap);

    const sep1 = document.createElement('span');
    sep1.className = 'ferro-demo-sep';
    expandedBar.appendChild(sep1);

    // Trigger VPS Tunnel Blackhole Fault
    blackholeBtn = document.createElement('button');
    blackholeBtn.type = 'button';
    blackholeBtn.id = 'ferro-demo-blackhole-btn';
    blackholeBtn.className = 'ferro-demo-btn is-danger';
    blackholeBtn.title = '触发真实 shadcn VPS IPsec 数据面黑洞红框告警，点击弹窗内「立即重试」恢复';
    blackholeBtn.addEventListener('click', triggerBlackholeDemo);
    expandedBar.appendChild(blackholeBtn);

    // Toggle 13 Panel LEDs
    ledBtn = document.createElement('button');
    ledBtn.type = 'button';
    ledBtn.id = 'ferro-demo-led-btn';
    ledBtn.className = 'ferro-demo-btn is-led';
    ledBtn.title = '一键熄灭 / 点亮硬件面板 13 颗指示灯（同步至系统设置）';
    ledDotsWrap = document.createElement('span');
    ledDotsWrap.className = 'ferro-demo-leds';
    ledDotsWrap.setAttribute('aria-hidden', 'true');
    for (const name of LED_NAMES) {
      const dot = document.createElement('i');
      dot.title = name;
      ledDotsWrap.appendChild(dot);
    }
    ledLabelEl = document.createElement('span');
    ledBtn.appendChild(ledDotsWrap);
    ledBtn.appendChild(ledLabelEl);
    ledBtn.addEventListener('click', togglePanelLeds);
    expandedBar.appendChild(ledBtn);

    // Theme Switcher (Glacier Blue / Midnight Sapphire)
    themeBtn = document.createElement('button');
    themeBtn.type = 'button';
    themeBtn.id = 'ferro-demo-theme-btn';
    themeBtn.className = 'ferro-demo-btn is-theme';
    themeBtn.title = '切换浅色冰川蓝 / 深色午夜蓝灰外观';
    themeLabelEl = document.createElement('span');
    themeBtn.appendChild(themeLabelEl);
    themeBtn.addEventListener('click', toggleTheme);
    expandedBar.appendChild(themeBtn);

    // Collapse button
    const collapseBtn = document.createElement('button');
    collapseBtn.type = 'button';
    collapseBtn.id = 'ferro-demo-collapse-btn';
    collapseBtn.className = 'ferro-demo-btn ferro-demo-collapse';
    collapseBtn.title = '收起演示控制条';
    collapseBtn.setAttribute('aria-label', '收起演示控制条');
    collapseBtn.innerHTML = SVG_X;
    collapseBtn.addEventListener('click', () => {
      pillCollapsed = true;
      syncPillUi();
    });
    expandedBar.appendChild(collapseBtn);

    // Collapsed compact pill button
    collapsedBtn = document.createElement('button');
    collapsedBtn.type = 'button';
    collapsedBtn.id = 'ferro-demo-expand-btn';
    collapsedBtn.className = 'ferro-demo-pill ferro-demo-btn ferro-demo-collapsed-btn';
    collapsedBtn.innerHTML = `<span class="ferro-demo-live-dot" aria-hidden="true"></span><span>FerroOS 演示控制</span>${SVG_CHEVRON_UP}`;
    collapsedBtn.addEventListener('click', () => {
      pillCollapsed = false;
      syncPillUi();
    });

    pillRoot.appendChild(expandedBar);
    pillRoot.appendChild(collapsedBtn);
    document.body.appendChild(pillRoot);

    // Keep theme label synced when user clicks the topbar theme button
    new MutationObserver(() => syncPillUi()).observe(document.documentElement, {
      attributes: true,
      attributeFilter: ['data-theme'],
    });
    window.addEventListener('hashchange', () => {
      setTimeout(syncBoardSurface, 120);
      setTimeout(syncBoardSurface, 450);
    });
    syncPillUi();
    setTimeout(syncBoardSurface, 450);
    setTimeout(syncBoardSurface, 900);
  }

  if (document.readyState === 'loading') {
    document.addEventListener('DOMContentLoaded', mountDemoPill, { once: true });
  } else {
    mountDemoPill();
  }
})();
