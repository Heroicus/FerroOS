// SPDX-License-Identifier: GPL-2.0-only
// Pure overview telemetry selectors: WAN snapshot, Wi-Fi/PON status, CPU/Memory/NPU extraction, and live apps indexing.

import { ponInfo, fmtHwOffloadRatio } from '../../lib/ui-kit.js';
import { memoryShares, offloadPercent } from '../../lib/ring.js';
import { optical } from '../../lib/link-state.js';
import { hasNpu, offloadKind } from '../../lib/caps.js';

const mb = (kb) => Math.round(+(kb || 0) / 1024);
const pos = (v) => Math.max(0, +(v || 0));
const clamp = (n) => Math.max(0, Math.min(100, Math.round(+(n || 0))));
const fmtDbm = (v, fb = '--') => (v != null && !Number.isNaN(+v) ? `${(+v).toFixed(2)} dBm` : fb);

export const bandLabel = (b, i) => {
  const s = String(b?.band ?? '').toLowerCase();
  const ch = +(b?.channel || 0);
  return s === '0' || s.includes('2') ? '2.4G'
    : s === '1' || s.includes('5') ? '5G'
    : ch > 0 && ch <= 14 ? '2.4G'
    : ch >= 36 ? '5G'
    : i === 0 ? '2.4G' : '5G';
};

export function clientSignalDbm(c) {
  if (!c || c.online === false) return null;
  for (const v of [c.signal_dbm, c.signal, c.rssi_dbm, c.rssi]) {
    if (v != null && v !== '' && Number.isFinite(+v) && +v < 0) return Math.round(+v);
  }
  const links = Array.isArray(c.mld_links) ? c.mld_links : Array.isArray(c.links) ? c.links : [];
  const vals = links
    .map((l) => l?.signal_dbm ?? l?.signal ?? l?.rssi_dbm ?? l?.rssi)
    .filter((v) => v != null && v !== '' && Number.isFinite(+v) && +v < 0)
    .map((v) => Math.round(+v));
  return vals.length ? Math.max(...vals) : null;
}

export function isClientLimited(c) {
  return (+(c?.upload_bit_s || 0) > 0) || (+(c?.download_bit_s || 0) > 0)
    || (+(c?.up_kbps || 0) > 0) || (+(c?.down_kbps || 0) > 0);
}

export function parseIpList(raw) {
  if (Array.isArray(raw)) return raw.map((x) => String(x || '').trim()).filter(Boolean);
  if (typeof raw === 'string') return raw.split(/[\s,]+/).map((x) => x.trim()).filter(Boolean);
  return [];
}

function isWanRow(i) {
  if (!i || typeof i !== 'object') return false;
  const nm = String(i.name || '').trim().toLowerCase();
  const z = String(i.zone || '').trim().toLowerCase();
  if (!nm || /^(lan\d*|loopback|wan_bridge)$/.test(nm) || (z && z !== 'wan')) return false;
  if (/(?:^|_)(?:guest|iot|iptv)(?:_|$)/.test(nm)) return false;
  return z === 'wan' || /^wan/i.test(nm);
}

function isV6WanRow(i) {
  const nm = String(i?.name || '').trim().toLowerCase();
  const proto = String(i?.proto || '').trim().toLowerCase();
  return nm === 'wan6' || /_6$/.test(nm) || ['dhcpv6', '6in4', '6to4', 'dslite'].includes(proto);
}

const isGlobalV6 = (a) => a.includes(':') && !/^(fe[89ab]|fc|fd|::1\b|::\/)/i.test(a);
const isNonLinkLocalV6 = (a) => a.includes(':') && !/^(fe[89ab]|::1\b|::\/)/i.test(a);

function pickV6Pair(rows, extraPrefixes = [], extraAddrs = []) {
  const rawPrefixes = [...new Set([
    ...rows.flatMap((i) => [...parseIpList(i.ipv6_prefixes), ...parseIpList(i.ipv6_pd)]),
    ...extraPrefixes,
  ])];
  const rawAddrs = [...new Set([
    ...rows.flatMap((i) => parseIpList(i.ipv6addr)),
    ...extraAddrs,
  ])];
  const gPre = rawPrefixes.filter(isGlobalV6);
  const gAddr = rawAddrs.filter(isGlobalV6);
  const ipv6Prefix = (gPre.length ? gPre : rawPrefixes.filter(isNonLinkLocalV6))[0] || '';
  const ipv6Addr = (gAddr.length ? gAddr : rawAddrs.filter(isNonLinkLocalV6))[0] || '';
  return { ipv6: ipv6Prefix || ipv6Addr || '', ipv6Prefix, ipv6Addr, ipv6IsPrefix: Boolean(ipv6Prefix) };
}

export function pickPrimaryWanSnapshot(wanIfaces, ov) {
  const home = ov?.home || {};
  const wan = home.wan || {};
  const list = Array.isArray(wanIfaces?.interfaces) ? wanIfaces.interfaces : [];
  const wanRows = list.filter(isWanRow);
  const v4Row = wanRows.find((i) => i.up && i.ipaddr && !isV6WanRow(i))
    || wanRows.find((i) => i.up && !isV6WanRow(i))
    || wanRows.find((i) => !isV6WanRow(i))
    || wanRows[0] || null;
  const ipv4 = String(v4Row?.ipaddr || wan.ipv4 || wan.ip || home.internet?.ip || '').trim();

  const upWanRows = wanRows.filter((i) => i.up);
  const scanRows = upWanRows.length ? [...upWanRows, ...wanRows.filter((i) => !i.up)] : wanRows;
  const v6 = pickV6Pair(
    scanRows,
    parseIpList(wan.ipv6_prefix || wan.ipv6_pd),
    [...parseIpList(wan.ipv6), ...parseIpList(home.internet?.ipv6)],
  );
  const uptime = Number(v4Row?.uptime || 0) > 0 ? Number(v4Row.uptime) : null;
  return { ipv4, ...v6, uptime };
}

export function pickAllWanSnapshots(wanIfaces, ov) {
  const list = Array.isArray(wanIfaces?.interfaces) ? wanIfaces.interfaces : [];
  const wanRows = list.filter(isWanRow);
  const v4Rows = wanRows
    .filter((i) => !isV6WanRow(i))
    .sort((a, b) => {
      const an = String(a.name || '').toLowerCase(), bn = String(b.name || '').toLowerCase();
      if (an === 'wan' && bn !== 'wan') return -1;
      if (bn === 'wan' && an !== 'wan') return 1;
      return an.localeCompare(bn, undefined, { numeric: true });
    });
  if (v4Rows.length <= 1) {
    const primary = pickPrimaryWanSnapshot(wanIfaces, ov);
    const r0 = v4Rows[0] || null;
    const fallbackUp = wanRows.some((i) => i?.up === true)
      || (ov?.home?.wan?.up != null ? Boolean(ov.home.wan.up) : Boolean(ov?.home?.internet?.up));
    const rawRtt = r0?.rtt_ms;
    const rttMs = rawRtt != null && rawRtt !== '' && Number.isFinite(+rawRtt) && +rawRtt >= 0 ? +rawRtt : null;
    return [{
      ...primary,
      name: r0?.name || 'wan',
      proto: String(r0?.proto || '').trim().toLowerCase(),
      device: r0?.device || r0?.l3_device || ov?.home?.wan?.ifname || '',
      configDevice: String(r0?.config_device || ''),
      up: r0 ? Boolean(r0.up) : fallbackUp,
      gateway: String(r0?.gateway || '').trim(),
      dns: parseIpList(r0?.dns),
      rttMs,
      rxBps: pos(r0?.rx_bps ?? ov?.home?.wan?.rx_bps),
      txBps: pos(r0?.tx_bps ?? ov?.home?.wan?.tx_bps),
    }];
  }
  const ports = Array.isArray(ov?.home?.ports) ? ov.home.ports : [];
  const portByName = new Map();
  for (const p of ports) {
    const pnm = String(p?.name || '').trim().toLowerCase();
    if (pnm) portByName.set(pnm, p);
  }
  const baseCount = new Map();
  for (const r of v4Rows) {
    if (!r?.up) continue;
    const base = String(r.config_device || r.device || r.l3_device || '').trim().split('.')[0].toLowerCase();
    if (base) baseCount.set(base, (baseCount.get(base) || 0) + 1);
  }
  return v4Rows.map((row) => {
    const nm = String(row.name || '');
    const base = nm.toLowerCase();
    const v6Companion = wanRows.filter((i) => {
      if (!isV6WanRow(i)) return false;
      const cn = String(i.name || '').trim().toLowerCase();
      const cdev = String(i.config_device || i.device || '').trim().toLowerCase();
      return cn === `${base}_6` || (base === 'wan' && cn === 'wan6') || cn === `${base}6` || cdev === `@${base}`;
    });
    const v6 = pickV6Pair([row, ...v6Companion]);
    const uptime = Number(row.uptime || 0) > 0 ? Number(row.uptime) : null;
    const rawRtt = row.rtt_ms;
    const rttMs = rawRtt != null && rawRtt !== '' && Number.isFinite(+rawRtt) && +rawRtt >= 0 ? +rawRtt : null;
    const rawDev = String(row.config_device || row.device || row.l3_device || '');
    const devBase = rawDev.trim().split('.')[0].toLowerCase();
    const matchedPort = row.up && devBase && baseCount.get(devBase) === 1 ? portByName.get(devBase) : null;
    const rBps = pos(row.rx_bps) > 0 ? pos(row.rx_bps) : pos(matchedPort?.rx_bps);
    const tBps = pos(row.tx_bps) > 0 ? pos(row.tx_bps) : pos(matchedPort?.tx_bps);
    return {
      name: nm,
      proto: String(row.proto || '').trim().toLowerCase(),
      device: String(row.device || row.l3_device || ''),
      configDevice: String(row.config_device || ''),
      up: Boolean(row.up),
      ipv4: String(row.ipaddr || '').trim(),
      ...v6,
      uptime,
      gateway: String(row.gateway || '').trim(),
      dns: parseIpList(row.dns),
      rttMs,
      rxBps: rBps,
      txBps: tBps,
    };
  });
}

export function aggregateMultiWanTraffic(ov, wanIfaces) {
  const ports = Array.isArray(ov?.home?.ports) ? ov.home.ports : [];
  if (ports.length < 2) return null;
  const activeWans = pickAllWanSnapshots(wanIfaces, ov).filter((w) => w && w.up !== false);
  if (activeWans.length < 2) return null;
  const portByName = new Map();
  for (const p of ports) {
    const nm = String(p?.name || '').trim().toLowerCase();
    if (nm) portByName.set(nm, p);
  }
  const seen = new Set();
  const matched = [];
  for (const w of activeWans) {
    const rawDev = String(w.configDevice || w.device || '').trim();
    const base = rawDev.split('.')[0].toLowerCase();
    if (!base || seen.has(base)) continue;
    const p = portByName.get(base);
    if (!p || p.up === false) continue;
    seen.add(base);
    matched.push(p);
  }
  if (matched.length < 2) return null;
  if (!matched.some((p) => Number(p.rx_bps || 0) > 0 || Number(p.tx_bps || 0) > 0)) return null;
  let rx_bps = 0, tx_bps = 0, rx_bytes = 0, tx_bytes = 0;
  for (const p of matched) {
    const rBps = Number(p.rx_bps || 0), tBps = Number(p.tx_bps || 0);
    const rBytes = Number(p.rx_bytes || 0), tBytes = Number(p.tx_bytes || 0);
    rx_bps += Number.isFinite(rBps) && rBps > 0 ? rBps : 0;
    tx_bps += Number.isFinite(tBps) && tBps > 0 ? tBps : 0;
    rx_bytes += Number.isFinite(rBytes) && rBytes > 0 ? rBytes : 0;
    tx_bytes += Number.isFinite(tBytes) && tBytes > 0 ? tBytes : 0;
  }
  const wan = ov?.home?.wan || {};
  const wanRx = pos(wan.rx_bps), wanTx = pos(wan.tx_bps);
  if ((wanRx > 0 || wanTx > 0) && (rx_bps + tx_bps) <= (wanRx + wanTx)) return null;
  return { rx_bps, tx_bps, rx_bytes, tx_bytes, ports: matched.map((p) => String(p.name || '')) };
}

export function deriveWifiStatus(ov) {
  const w = ov?.wifi7_live?.mlo || {};
  const hw = ov?.home?.wifi || {};
  const list = Array.isArray(ov?.npu_live?.wifi?.bands) ? ov.npu_live.wifi.bands : [];
  let b24 = null, b5 = null;
  list.forEach((b, i) => { if (bandLabel(b, i) === '2.4G') b24 = b; else b5 = b; });
  const up = (b, fb) => (b?.ap_state != null ? String(b.ap_state).toUpperCase() === 'ENABLED'
    : typeof b?.en === 'boolean' ? b.en : typeof fb === 'boolean' ? fb : null);
  const up24 = up(b24, hw.ap24_up);
  const up5 = up(b5, hw.ap5_up);
  const info = [
    b24 && `2.4G CH${b24.channel || '--'}${b24.width_mhz ? `·${b24.width_mhz}M` : ''}`,
    b5 && `5G CH${b5.channel || '--'}${b5.width_mhz ? `·${b5.width_mhz}M` : ''}`,
  ].filter(Boolean);
  const mk = (tone, badge, detail, degraded = false, reason = '') => ({
    tone, badge, detail, degraded, reason, up24, up5, info, wifi7: w,
  });

  if (w.configured) {
    if (w.active == null && !w.pending && w.links == null && !w.last_error) return mk('muted', 'MLO 待确认', '未收到链路状态');
    if (w.pending) return mk('info', 'MLO 应用中', '双频生效中…');
    if (w.active && (w.links == null || +w.links >= 2) && up5 !== false && up24 !== false) {
      return mk('ok', 'Wi-Fi 7 MLO', `Wi-Fi 7 MLO${w.ssid ? ` · ${w.ssid}` : ''}`);
    }
    if (w.links == null && up5 !== false && up24 !== false && !w.reason && !w.last_error) {
      return mk('muted', 'MLO 未激活', '未收到链路详情');
    }
    return mk('warn', 'MLO 异常', up5 === false ? '5G 未就绪 · MLO 降级' : `MLO 异常 (${w.links ?? 0}/2)`, true,
      w.reason || w.last_error || (up5 === false ? '5G 射频未就绪，MLO 已降级' : `MLO 仅 ${w.links ?? 0}/2 链路在线`));
  }
  if (up24 === true && up5 === true) return mk('ok', '双频在线', info.join(' / ') || '2.4G + 5G 在线');
  if (up24 === true && up5 === false) return mk('warn', '5G 未就绪', '仅 2.4G 在线 · 5G 未就绪', true, '5G 射频未运行，请检查无线设置');
  if (up5 === true && up24 === false) return mk('info', '仅 5G 在线', '5G 运行中');
  return mk('muted', up24 === false && up5 === false ? '无线关闭' : '无线待检',
    up24 === false && up5 === false ? '双频未开启' : '无线终端接入');
}

export function diagnosePonStage(pon = {}, pi = ponInfo(pon)) {
  const stage = optical(pon, pi);
  const rx = pon.rx_dbm != null && Number.isFinite(+pon.rx_dbm) ? +pon.rx_dbm : null;
  const rxHealth = rx == null
    ? { tone: 'muted', label: '未采集', detail: '光功率未采集（正常参考区间 -8 ~ -24 dBm）' }
    : rx < -27
      ? { tone: 'danger', label: '光衰过弱', detail: `RX ${fmtDbm(rx)} 低于 -27 dBm，极易断光或无法注册（正常区间 -8 ~ -24 dBm）` }
      : rx < -24
        ? { tone: 'warn', label: '收光临界', detail: `RX ${fmtDbm(rx)} 偏弱，建议清洁法兰头或排查光纤弯折（正常区间 -8 ~ -24 dBm）` }
        : rx > -6
          ? { tone: 'danger', label: '光强过载', detail: `RX ${fmtDbm(rx)} 超过 -6 dBm，存在光模块过载风险（正常区间 -8 ~ -24 dBm）` }
          : rx > -8
            ? { tone: 'warn', label: '收光略强', detail: `RX ${fmtDbm(rx)} 略高于建议上限（正常区间 -8 ~ -24 dBm）` }
            : { tone: 'ok', label: '收光充沛', detail: `RX ${fmtDbm(rx)} 处于正常参考区间 (-8 ~ -24 dBm)` };
  return { ...stage, rxHealth };
}

export function computeEffectiveCpuPct(rawPct, curKhz, maxKhz) {
  if (rawPct == null || rawPct === '' || Number.isNaN(Number(rawPct))) return null;
  const raw = Number(rawPct);
  const cur = Number(curKhz || 0);
  const max = Number(maxKhz || 0);
  if (cur > 0 && max > 0 && cur < max) return clamp(Math.round(raw * (cur / max)));
  return clamp(raw);
}

export function extractSys(ov) {
  const home = ov?.home || {}, npu = ov?.npu_live || {}, cpu = home.cpu || {}, mem = home.memory || {}, th = home.thermal || {}, off = npu.offload || {};
  const homeNpu = home.npu || {};
  const eng = home.engines || ov?.engines || {};
  const engNpu = eng.npu || {}, engWoe = eng.woe || null, engSec = eng.sec || null;
  const ferro6 = home.ferro6 || ov?.ferro6 || {};

  const maxKhz = +(cpu.max_khz || npu.system?.cpu_max_khz || 0) || 0;
  const minKhz = +(cpu.min_khz || npu.system?.cpu_min_khz || 0) || 0;
  const k0 = +(cpu.cpu0_khz || npu.system?.cpu_cur_khz || 0), k1 = +(cpu.cpu1_khz || 0);
  const rawPcts = Array.isArray(cpu.per_core_pct) && cpu.per_core_pct.length ? cpu.per_core_pct
    : Array.isArray(cpu.cores_pct) && cpu.cores_pct.length ? cpu.cores_pct : null;
  const rawKhz = Array.isArray(cpu.per_core_khz) && cpu.per_core_khz.length ? cpu.per_core_khz : null;
  const coreCount = Math.max(
    rawPcts ? rawPcts.length : 0, rawKhz ? rawKhz.length : 0,
    +(cpu.core_count || cpu.cores || home.device?.cpu_cores || ov?.board_capabilities?.cpu_cores || 0), 2
  );
  const cores = Array.from({ length: coreCount }, (_, i) => {
    const pv = rawPcts ? rawPcts[i] : (i === 0 ? cpu.cpu0_pct : i === 1 ? cpu.cpu1_pct : null);
    const kv = rawKhz ? +rawKhz[i] : (i === 0 ? k0 : i === 1 ? (k1 || k0) : k0);
    const rawPct = pv != null ? clamp(pv) : null;
    return {
      id: i, pct: computeEffectiveCpuPct(rawPct, kv, maxKhz), rawPct,
      khz: kv > 0 ? kv : 0, mhz: kv > 0 ? Math.round(kv / 1000) : null,
    };
  });
  const validKhz = cores.map((c) => c.khz).filter((v) => v > 0);
  const avgKhz = validKhz.length ? Math.round(validKhz.reduce((a, b) => a + b, 0) / validKhz.length) : k0;
  const isFreqScaled = Boolean(maxKhz > 0 && avgKhz > 0 && avgKhz < maxKhz * 0.96);
  const validRawCorePcts = cores.map((c) => c.rawPct).filter((v) => v != null);
  const cRaw = cpu.total_pct != null ? clamp(cpu.total_pct)
    : validRawCorePcts.length ? clamp(validRawCorePcts.reduce((a, b) => a + b, 0) / validRawCorePcts.length) : null;
  const validScaledCorePcts = cores.map((c) => c.pct).filter((v) => v != null);
  const cTot = cRaw != null
    ? computeEffectiveCpuPct(cRaw, avgKhz, maxKhz)
    : validScaledCorePcts.length ? clamp(validScaledCorePcts.reduce((a, b) => a + b, 0) / validScaledCorePcts.length) : null;

  const mTot = pos(mem.total_kb ?? ov?.memory?.total_kb);
  const avail = 'avail_kb' in mem ? mem.avail_kb : ov?.memory?.available_kb;
  const mAv = pos(avail);
  const mReading = mTot > 0 ? `${avail == null ? '--' : mb(mAv)} / ${mb(mTot)} MB` : '未采集';
  const layout = 'physical_kb' in mem || 'hw_reserved_kb' in mem ? mem : ov?.memory || {};
  const shares = memoryShares(mTot, avail, layout.physical_kb, layout.hw_reserved_kb);
  const physical = pos(layout.physical_kb), reserved = pos(layout.hw_reserved_kb);
  const pools = layout.hw_pools_kb;
  const fixed = physical - mTot - reserved;
  const mLayout = physical > 0 && physical >= mTot
    ? [reserved > 0 && fixed >= 0 ? `硬件引擎独占 ${mb(reserved)} MB` : '', `物理总计 ${mb(physical)} MB`].filter(Boolean).join(' · ') : '';
  const mFixed = mTot > 0 && reserved > 0 && mb(fixed) > 0 ? `内核等固定占用约 ${mb(fixed)} MB` : '';
  const cache = mem.cached_kb ?? ov?.memory?.cached_kb, buffers = mem.buffers_kb ?? ov?.memory?.buffers_kb;
  const mBuf = cache == null && buffers == null ? null : pos(cache) + pos(buffers);
  const mSlab = mem.slab_kb ?? ov?.memory?.slab_kb ?? null;
  const mAct = mem.active_kb ?? ov?.memory?.active_kb ?? null;

  const npuTop = ov?.npu || {};
  const ctTot = +(homeNpu.conntrack_total ?? homeNpu.ct_total ?? engNpu.conntrack_total ?? off.conntrack_total ?? npuTop.ct_total ?? 0);
  const hwF = +(off.conntrack_hw ?? homeNpu.conntrack_hw ?? homeNpu.ct_hw_offload ?? npuTop.ct_hw_offload ?? 0);
  const ftTot = +(engNpu.flowtable_total ?? homeNpu.flowtable_total ?? off.flowtable_total ?? npuTop.flowtable_total ?? 0);
  const ftHw = +(engNpu.flowtable_hw ?? homeNpu.flowtable_hw ?? off.flowtable_hw ?? npuTop.flowtable_hw ?? 0);
  const hasFt = ftTot > 0 && ftHw > 0 && ftHw <= ftTot;
  const ftPct = hasFt ? clamp(offloadPercent(ftHw, ftTot)) : 0;
  const ddrF = +(engNpu.hw_flows ?? homeNpu.hw_flows ?? homeNpu.ddr_flows ?? off.hw_flows ?? (ftHw > 0 ? ftHw : hwF));

  const l2brPonBridges = +(npuTop.l2br_pon_bridges ?? off.l2br_pon_bridges ?? 0);
  const l2brD13uArmed = Boolean(npuTop.l2br_d13u_armed ?? off.l2br_d13u_armed ?? false);
  const l2brUnmappedRejects = +(npuTop.l2br_unmapped_rejects ?? off.l2br_unmapped_rejects ?? 0);
  const offloadReceipt = ov?.offload_receipt || ov?.receipt || null;
  const l2Rejected = l2brUnmappedRejects > 0
    || (offloadReceipt?.health === 'Degraded' && /pon_omci_unmapped/i.test(String(offloadReceipt?.summary || '')));
  const l2Active = !l2Rejected && l2brPonBridges > 0 && npuTop.l2br_ppu_armed !== false
    && (l2brD13uArmed || offloadReceipt?.hw_programmed === 'true');

  const fullconeOn = Boolean(off.fullcone_active === true || homeNpu.fullcone === true || +(engNpu.fullcone || 0) > 0);
  const fullconeState = fullconeOn ? true : (off.fullcone_active === false || homeNpu.fullcone === false || engNpu.fullcone === 0) ? false : null;
  const woe = engWoe
    ? { active: Boolean(engWoe.active), stas: pos(engWoe.stas), errors: pos(engWoe.errors) }
    : { active: Boolean(home.wifi?.woe_enabled), stas: pos(home.wifi?.stas ?? npu.wifi?.stas), errors: 0 };
  const sec = engSec
    ? { present: Boolean(engSec.present), active: Boolean(engSec.active), hwPackets: pos(engSec.hw_packets), hwErrors: pos(engSec.hw_errors) }
    : { present: false, active: false, hwPackets: 0, hwErrors: 0 };

  return {
    home, npu, npuTop, homeNpu, cpu, mem, off, ferro6, woe, sec, fullconeOn, fullconeState,
    c0: cores[0]?.pct ?? null, c1: cores[1]?.pct ?? null, cRaw, cTot, coreCount, cores, maxKhz, minKhz, avgKhz, isFreqScaled,
    mhz0: cores[0]?.mhz ?? (k0 > 0 ? Math.round(k0 / 1000) : null),
    mhz1: cores[1]?.mhz ?? (k1 > 0 ? Math.round(k1 / 1000) : null),
    sirq: cpu.sirq_pct != null ? Math.round(+cpu.sirq_pct) : null,
    irq: cpu.irq_pct != null ? Math.round(+cpu.irq_pct) : null,
    gov: String(cpu.governor || npu.system?.cpu_gov || '').toLowerCase(),
    mTot, mAv, mAct, mBuf, mSlab, mReading, mLayout, mFixed, shares, pools,
    hwTot: ctTot, ctTot, hwF, ftTot, ftHw, ftPct, hasFt, ddrF,
    hwR: fmtHwOffloadRatio(hwF, ctTot, {
      offloadMode: offloadKind(ov?.capabilities || ov?.board_capabilities || {}),
      caps: ov?.capabilities || ov?.board_capabilities || {},
    }),
    l2brPonBridges, l2brD13uArmed, l2brUnmappedRejects, offloadReceipt, l2Rejected, l2Active,
    zcU: 'zcam_used' in homeNpu ? homeNpu.zcam_used : engNpu.zcam_used ?? off.zcam_used ?? npuTop.zcam_used ?? null,
    zcC: +(engNpu.zcam_max ?? homeNpu.zcam_capacity ?? off.zcam_capacity ?? npuTop.zcam_capacity ?? 0) || null,
    therms: [th.soc_c ?? npu.system?.temp_cpu_c, th.wifi5_c ?? npu.system?.temp_wifi5_c, th.wifi24_c ?? npu.system?.temp_wifi24_c, th.optical_c ?? home.pon?.temp_c],
  };
}

export function appOwnerValue(value) {
  if (typeof value !== 'string') return '';
  const s = value.trim();
  return /^(?:\*|--?|unknown|null|n\/a|未识别|未知|未知设备|未知终端|0\.0\.0\.0|::|00:00:00:00:00:00)$/i.test(s) ? '' : s;
}

export function getLiveApps(ov) {
  const raw = Array.isArray(ov?.live_apps) ? ov.live_apps : (Array.isArray(ov?.sqm_live?.active_apps) ? ov.sqm_live.active_apps : []);
  const out = [];
  for (const it of raw) {
    const full = String(it?.name || '').trim();
    const sep = full.indexOf(' · ');
    const name = (String(it?.app_name || '').trim() || (sep > 0 ? full.slice(sep + 3) : full)).trim();
    if (!name) continue;
    const devices = (Array.isArray(it.devices) ? it.devices : []).filter((d) => d && typeof d === 'object').map((d) => ({
      name: [d.nickname, d.name, d.hostname, d.ip, d.mac].map(appOwnerValue).find(Boolean) || '',
      ip: String(d.ip || '').trim(), mac: String(d.mac || '').trim(),
      liveBps: pos(d.live_bps), deltaBytes: pos(d.delta_bytes),
    })).filter((d) => d.name);
    out.push({
      name, catName: sep > 0 ? full.slice(0, sep).trim() : '应用', catId: +(it.cat_id || 0), appId: +(it.app_id || 0),
      liveBps: pos(it.live_bps), deltaBytes: pos(it.delta_bytes),
      devices, primaryDevice: appOwnerValue(it.primary_device) || devices[0]?.name || '',
      deviceCount: Number.isSafeInteger(+it.device_count) ? pos(it.device_count) : 0,
    });
  }
  return out;
}

const isIpOrMac = (s) => /^(?:\d{1,3}\.){3}\d{1,3}$/.test(s) || /^[0-9a-f]{2}(?::[0-9a-f]{2}){5}$/i.test(s) || (s.includes(':') && /^[0-9a-f:.]+$/i.test(s));

export function friendlyClientName(c) {
  if (!c) return '';
  const nick = String(c.nickname || '').trim();
  if (nick) return nick;
  const host = String(c.hostname || '').trim();
  const model = String(c.device_model || '').trim();
  if (host && host !== '*' && !isIpOrMac(host)) {
    return model && model.length > host.length && model.toLowerCase().includes(host.toLowerCase()) ? model : host;
  }
  return model || String(c.vendor || c.ip || c.mac || '').trim();
}

export function buildClientIndex(clients) {
  const byMac = new Map(), byIp = new Map(), byHost = new Map();
  for (const c of (Array.isArray(clients) ? clients : [])) {
    if (!c || typeof c !== 'object') continue;
    const mac = String(c.mac || '').trim().toLowerCase();
    const ip = String(c.ip || '').trim().toLowerCase();
    const ipv4 = String(c.ipv4 || '').trim().toLowerCase();
    const host = String(c.hostname || '').trim().toLowerCase();
    if (mac) byMac.set(mac, c);
    if (ip) byIp.set(ip, c);
    if (ipv4) byIp.set(ipv4, c);
    if (host && host !== '*') byHost.set(host, byHost.has(host) ? null : c);
  }
  return { byMac, byIp, byHost };
}

export function appDevLabel(a, idx, gatewayIps) {
  const list = [], seen = new Set();
  const primary = a.primaryDevice.toLowerCase();
  let main;
  for (const d of a.devices) {
    const mac = appOwnerValue(d.mac).toLowerCase(), ip = appOwnerValue(d.ip).toLowerCase(), raw = d.name.toLowerCase();
    const cli = (mac && idx.byMac.get(mac)) || (ip && idx.byIp.get(ip))
      || (!mac && !ip && (idx.byMac.get(raw) || idx.byIp.get(raw) || idx.byHost.get(raw)));
    const key = cli || mac || ip || raw;
    if (seen.has(key)) continue;
    seen.add(key);
    const gateway = !cli && (gatewayIps.has(ip || raw) || (!ip && !mac && raw === '本机网关'));
    const owner = { ...d, resolvedName: gateway ? '本机网关' : friendlyClientName(cli) || d.name, gateway };
    list.push(owner);
    if (primary && [raw, ip, mac, owner.resolvedName.toLowerCase()].includes(primary)) main = owner;
  }
  if (!list.length && primary) {
    const cli = idx.byMac.get(primary) || idx.byIp.get(primary) || idx.byHost.get(primary);
    const gateway = !cli && (gatewayIps.has(primary) || primary === '本机网关');
    list.push({ resolvedName: gateway ? '本机网关' : friendlyClientName(cli) || a.primaryDevice, gateway });
  }
  main ||= list[0];
  const count = Math.max(a.deviceCount, list.length);
  return {
    name: main?.resolvedName || '未识别设备',
    extra: !main && count ? `${count} 台` : count > 1 ? `+${count - 1}` : '',
    count, list, gateway: Boolean(main?.gateway),
  };
}

export function resolveOverviewDeviceName(ov, caps = {}) {
  const home = ov?.home || {};
  const sys = ov?.sys || home.system || ov?.system || {};
  const raw = [
    home.device?.model,
    sys.model,
    sys.board_model,
    caps?.board_name,
    ov?.board_capabilities?.board_name,
    caps?.model,
    ov?.board_model,
    home.device?.hostname,
    sys.hostname,
    ov?.board_id,
  ].find((v) => typeof v === 'string' && v.trim() && v.trim().toLowerCase() !== 'unknown');
  if (!raw) return '核心网关';
  const clean = raw.trim().replace(/^[a-z0-9_-]+,\s*/i, '').trim();
  return clean.replace(/^(?:ZTE\s+)?ZXEN\s+/i, '').trim() || clean || '核心网关';
}

export function hasHardwareOffloadEngine(ov, m = null, caps = {}) {
  const c = (caps && Object.keys(caps).length) ? caps : (ov?.capabilities || ov?.board_capabilities || {});
  if (typeof c.has_npu === 'boolean') return c.has_npu;
  if (c.npu_backend || c.soc_family) return hasNpu(c);
  if (!ov && !m) return false;
  const sys = m || extractSys(ov);
  return Boolean(
    sys.hwF > 0
    || sys.ftHw > 0
    || sys.l2Active
    || (sys.zcC && sys.zcC > 0)
    || sys.ddrF > 0
    || sys.woe?.active
    || sys.sec?.active
  );
}
