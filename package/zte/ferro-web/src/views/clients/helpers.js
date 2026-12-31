// SPDX-License-Identifier: GPL-2.0-only
// Client Manager pure formatters, link/band helpers, state normalizers & shared UI primitives

import {
  h,
  patchChildren,
  fmtBitRate,
  fmtBytes,
  renderAlert as alrt,
  renderBadge as bdg,
  renderButton as btn,
} from '../../lib/ui-kit.js';
import {
  accessLabel,
  clientAccess,
  isMlo,
  offlineHint,
  resolveBandMeta,
} from '../../lib/client-access.js';
import { renderOverviewAppIcon } from '../overview/brands.js';
import { renderDeviceIconSvg as devIcon, renderTopoNodeSvg } from '../../lib/icons.js';

export const RATE_PRESETS = [2, 5, 10, 20, 50, 100];
export const CONN_PRESETS = [100, 200, 500, 1000];
export const DAYS = '一二三四五六日';
export const MAC_RE = /^([0-9A-F]{2}:){5}[0-9A-F]{2}$/;

export const arr = (x) => (Array.isArray(x) ? x : []);
export const rnd = (x) => Math.max(0, Math.round(+x || 0));
export const nMac = (m) => String(m || '').trim().replace(/-/g, ':').toUpperCase();
export const lMac = (m) => nMac(m).toLowerCase();
export const okMac = (m) => { const u = nMac(m); return MAC_RE.test(u) && u !== '00:00:00:00:00:00' && u !== 'FF:FF:FF:FF:FF:FF'; };
export const okIp4 = (ip) => { const p = String(ip || '').trim().split('.'); return p.length === 4 && p.every((x) => /^\d+$/.test(x) && +x <= 255); };
export const errTxt = (e) => (!e ? '未知错误' : `${e.message || e.code || String(e)}${e.request_id ? ` [${e.request_id}]` : ''}`);
export const slotFull = (e) => Boolean(e && (e.isSlotExhausted?.() || (e.status === 409 && e.code === 'HARDWARE_SLOTS_EXHAUSTED')));
export const isRep = (ctx) => Boolean(ctx.api?.isReplayMode?.() || ctx.store?.getState?.()?.viewMode === 'replay');

export const el = (t, c, ...ch) => h(t, c ? { class: c } : null, ...ch);
export const B = (t, c, fn, d) => btn(t, c, fn, d ? { disabled: true } : undefined);
export const mkIn = (v, d, ph = '', o) => { const e = h('input', { class: 'input mono', placeholder: ph, disabled: d, ...o, value: String(v ?? '') }); e.value = String(v ?? ''); return e; };
export const mkChk = (c, d, fn) => h('input', { type: 'checkbox', class: 'apple-switch', role: 'switch', checked: c, disabled: d, ...(fn ? { onChange: fn } : {}) });
export const rOps = (...ch) => h('div', { class: 'row cli-ops-row' }, ...ch);
export const head = (t, b, c) => el('div', 'spread', el('div', 'row', el('h3', 0, t), b), c || null);
export const dot = (t) => el('span', `status-dot${t ? ` is-${t}` : ''}`);
export const two = (a, b) => el('div', 0, el('div', 'switch-title', a), b ? el('div', 'mono hint', b) : null);
export const col = (key, label, render, o) => ({ key, label, render, ...o });
export const setAlrt = (box, tone, t, m) => { patchChildren(box, (t || m) ? [alrt(tone, t, m)] : []); };

export const isMeshNode = (c) => Boolean(c?.is_mesh_node);
export const isFttrNode = (c) => isMeshNode(c) && (
  String(c?.interface || '').toLowerCase() === 'fttr0'
  || /fttr/i.test(String(c?.port_label || ''))
  || /fttr/i.test(String(c?.connection || ''))
);
export const isLim = (c) => (+c?.upload_bit_s || +c?.up_kbps || 0) > 0 || (+c?.download_bit_s || +c?.down_kbps || 0) > 0;
export const accLbl = (c) => {
  if (c.online === false) return '已离线';
  if (isMeshNode(c)) return isFttrNode(c) ? 'FTTR 从光猫' : 'Mesh 子节点';
  return accessLabel(c);
};
export const nodeMeta = (c) => {
  if (!isMeshNode(c)) return '';
  const rawHost = String(c.raw_hostname || c.hostname || '').trim();
  const inferredModel = rawHost.match(/^FTTR(?:Sub)?[_-]([A-Za-z0-9-]+)$/i)?.[1] || '';
  const model = String(c.model || c.device_model || c.mesh_node || inferredModel || '').trim();
  const port = String(c.port_label || c.interface || '').trim();
  const parts = [];
  if (model && model !== c.display_name) parts.push(model);
  if (port && !parts.includes(port)) parts.push(port);
  if (!parts.length && rawHost && rawHost !== c.display_name) parts.push(rawHost);
  return parts.join(' · ');
};
export const findGrp = (gs, id, nm) => arr(gs).find((g) => (id && g.id === id) || (nm && (g.name === nm || g.id === nm)));
export const isBlkPol = (p) => p?.action_kind === 'block' || p?.mode === 'block' || /^ferro_blk_/i.test(String(p?.name || ''));
export const cliAct = (ctx, mac, body) => ctx.api.post(`/api/clients/${encodeURIComponent(lMac(mac))}/action`, body);
export const postGrp = (ctx, body) => ctx.api.post('/api/clients/groups', body);
export const cliIco = (c) => isMeshNode(c)
  ? h('span', { class: `cli-node-ic${isFttrNode(c) ? ' is-fttr' : ''}`, title: accLbl(c) }, renderTopoNodeSvg('router'))
  : devIcon(c.display_name || c.hostname || c.vendor, clientAccess(c), isMlo(c), c.device_category || '');

export const idMeta = (c) => {
  if (!c || isMeshNode(c)) return '';
  const dn = String(c.display_name || '').toLowerCase();
  const parts = [];
  const mdl = String(c.device_model || '').trim();
  const vnd = String(c.vendor || '').trim();
  const os = String(c.os_hint || '').trim();
  if (mdl && !dn.includes(mdl.toLowerCase())) parts.push(mdl);
  else if (vnd && !dn.includes(vnd.toLowerCase())) parts.push(vnd);
  if (os && !dn.includes(os.toLowerCase()) && !parts.some((p) => p.toLowerCase().includes(os.toLowerCase()))) parts.push(os);
  if (c.randomized_mac) parts.push('随机 MAC');
  return parts.join(' · ');
};

export const cliDot = (c) => dot(c.blocked ? 'danger' : c.online === false ? '' : 'ok');
export const isMg = (c) => Boolean(c.blocked || isLim(c) || c.conn_limit_rule || c.schedule_count > 0 || c.app_policy_count > 0);
export const isVipGrp = (g) => Boolean(g && (g.id === 'ferro_vip' || String(g.name || '').trim().toUpperCase() === 'VIP'));
export const isVip = (c) => arr(c?.member_groups).some(isVipGrp);
export const sigQual = (dbm) => { const n = Number(dbm); return n >= -55 ? ['ok', '极佳'] : n >= -66 ? ['ok', '良好'] : n >= -76 ? ['warn', '一般'] : ['danger', '偏弱']; };

export const renderLiveRate = (c) => {
  const rx = +c.rx_bit_s || 0, tx = +c.tx_bit_s || 0;
  if (c.online !== false && (rx > 0 || tx > 0)) {
    return h('div', { class: 'mono cli-live-rate' },
      h('span', { class: 'cli-rate-dn' }, '↓'), fmtBitRate(rx),
      ' / ',
      h('span', { class: 'cli-rate-up' }, '↑'), fmtBitRate(tx));
  }
  return h('div', { class: 'mono t-muted' }, fmtLive(c));
};

// Explicit wireless real-time band / MLO / wired port pill while keeping offline badge contract
export function renderBandPill(meta) {
  if (meta.variant === 'offline' || meta.variant === 'unknown') return bdg('muted', meta.pillText);
  const title = [meta.pillText, meta.band && meta.protocol, meta.detailText].filter(Boolean).join(' · ');
  return h('span', { class: 'cli-link-fields', title },
    h('span', { class: meta.pillClass + ' mono' }, meta.variant === 'mlo' ? meta.pillText : meta.band || meta.pillText),
    meta.band && meta.protocol ? el('span', 'cli-protocol', ' ' + meta.protocol) : null);
}

export function mkAppIcon(name, catId = 0, size = 22) {
  const ico = renderOverviewAppIcon(name, catId, size);
  if (ico && ico.tagName === 'SPAN') {
    ico.style.fontSize = `${Math.max(12, Math.round(size * 0.48))}px`;
    ico.style.lineHeight = `${size}px`;
  }
  return ico;
}

export function normalizeLiveAppEntry(it) {
  if (!it) return null;
  if (typeof it === 'string') {
    const nm = it.trim();
    return nm ? { name: nm, catId: 0, liveBps: 0 } : null;
  }
  const full = String(it?.name || '').trim(), sep = full.indexOf(' · ');
  const name = (String(it?.app_name || '').trim() || (sep > 0 ? full.slice(sep + 3) : full)).trim();
  if (!name) return null;
  return { name, catId: +(it.cat_id || 0), liveBps: Math.max(0, +(it.live_bps || it.bps || 0)) };
}

export function resolveClientLiveAppsMap(ov) {
  const raw = Array.isArray(ov?.live_apps) ? ov.live_apps : (Array.isArray(ov?.sqm_live?.active_apps) ? ov.sqm_live.active_apps : []);
  const byMac = new Map(), byIp = new Map(), byName = new Map();
  const push = (map, key, entry) => {
    if (!key) return;
    let list = map.get(key);
    if (!list) { list = []; map.set(key, list); }
    const k = entry.name.toLowerCase();
    const ex = list.find((x) => x.name.toLowerCase() === k);
    if (ex) {
      if (entry.liveBps > ex.liveBps) ex.liveBps = entry.liveBps;
      if (!ex.catId && entry.catId) ex.catId = entry.catId;
    } else {
      list.push({ ...entry });
    }
  };
  for (const it of raw) {
    const base = normalizeLiveAppEntry(it);
    if (!base) continue;
    for (const d of arr(it.devices)) {
      const entry = {
        ...base,
        liveBps: Math.max(0, +(d?.live_bps ?? base.liveBps) || 0),
      };
      if (d?.mac) push(byMac, nMac(d.mac), entry);
      if (d?.ip) push(byIp, String(d.ip).trim(), entry);
      if (d?.name) push(byName, String(d.name).trim(), entry);
    }
    const pd = String(it.primary_device || '').trim();
    if (pd) push(byName, pd, base);
  }
  const collectFor = (c) => {
    if (!c) return [];
    const merged = new Map();
    const addList = (items) => {
      for (const rawItem of arr(items)) {
        const entry = rawItem?.name ? rawItem : normalizeLiveAppEntry(rawItem);
        if (!entry) continue;
        const k = entry.name.toLowerCase();
        const prev = merged.get(k);
        if (!prev || entry.liveBps > prev.liveBps) merged.set(k, { ...entry });
      }
    };
    addList(byMac.get(c.mac));
    if (c.ip) addList(byIp.get(String(c.ip).trim()));
    if (c.display_name) addList(byName.get(c.display_name));
    if (c.raw_hostname) addList(byName.get(c.raw_hostname));
    if (c.hostname) addList(byName.get(c.hostname));
    addList(c.live_apps);
    addList(c.active_apps);
    addList(c.top_apps);
    return [...merged.values()].sort((a, b) => b.liveBps - a.liveBps || a.name.localeCompare(b.name, 'zh-CN'));
  };
  return {
    find(c) {
      return collectFor(c)[0] || null;
    },
    findAll(c) {
      return collectFor(c);
    },
  };
}

function parseHhmmMinutes(raw, isEnd = false) {
  const m = String(raw || '').trim().match(/^(\d{1,2}):(\d{2})$/);
  if (!m) return null;
  const hh = Number(m[1]), mm = Number(m[2]);
  if (hh === 24 && mm === 0 && isEnd) return 1440;
  if (!Number.isInteger(hh) || !Number.isInteger(mm) || hh < 0 || hh > 23 || mm < 0 || mm > 59) return null;
  return hh * 60 + mm;
}

export function buildScheduleMatrix(rule) {
  const daySet = new Set(arr(rule?.days).map(Number).filter((d) => Number.isInteger(d) && d >= 1 && d <= 7));
  const start = String(rule?.start || '00:00').trim() || '00:00';
  const end = String(rule?.end || '23:59').trim() || '23:59';
  const startMin = parseHhmmMinutes(start, false);
  const endMin = parseHhmmMinutes(end, true);
  const sMin = startMin == null ? 0 : startMin;
  const eMin = endMin == null ? 1440 : endMin;
  const allDay = sMin === eMin;
  const overnight = sMin > eMin;
  const grid = [];
  let activeHours = 0;

  for (let d = 1; d <= 7; d++) {
    const yesterday = d === 1 ? 7 : d - 1;
    const row = [];
    for (let hr = 0; hr < 24; hr++) {
      const hStart = hr * 60;
      const hEnd = (hr + 1) * 60;
      let active = false;
      if (daySet.size > 0) {
        if (allDay) {
          active = daySet.has(d);
        } else if (!overnight) {
          active = daySet.has(d) && hEnd > sMin && hStart < eMin;
        } else {
          active = (daySet.has(d) && hEnd > sMin) || (daySet.has(yesterday) && hStart < eMin);
        }
      }
      if (active) activeHours += 1;
      row.push(active);
    }
    grid.push(row);
  }
  return { grid, activeHours, overnight, allDay, start, end, days: [...daySet].sort((a, b) => a - b) };
}

export function readPolicyTabParam(ctx, subRoute) {
  const mapTab = (raw) => {
    const k = String(raw || '').trim().toLowerCase();
    if (k === 'groups' || k === 'schedules') return 'groups';
    if (k === 'access' || k === 'mac' || k === 'block' || k === 'limit') return 'access';
    if (k === 'web' || k === 'url' || k === 'behavior' || k === 'apps') return 'web';
    if (k === 'limits' || k === 'connlimit' || k === 'overview') return 'limits';
    return '';
  };
  const fromQs = (raw) => {
    const s = String(raw || '');
    const i = s.indexOf('?');
    if (i < 0) return '';
    try { return mapTab(new URLSearchParams(s.slice(i + 1)).get('tab')); } catch (_) { return ''; }
  };
  for (const src of [subRoute, ctx?.store?.getState?.()?.route?.hash, globalThis.location?.hash, globalThis.location?.search]) {
    const hit = fromQs(src);
    if (hit) return hit;
  }
  const cleanSub = String(subRoute || '').split('?')[0].toLowerCase();
  if (cleanSub === 'behavior') return 'web';
  return 'groups';
}

export function readClientQuery(ctx, subRoute) {
  const fromQs = (raw) => {
    const s = String(raw || '');
    const i = s.indexOf('?');
    if (i < 0) return '';
    try { return String(new URLSearchParams(s.slice(i + 1)).get('q') || '').trim(); } catch (_) { return ''; }
  };
  const direct = fromQs(subRoute) || fromQs(ctx?.store?.getState?.()?.route?.hash) || fromQs(globalThis.location?.hash) || fromQs(globalThis.location?.search);
  if (direct) {
    try { if (typeof sessionStorage !== 'undefined') sessionStorage.removeItem('ferro_client_search'); } catch (_) {}
    return direct;
  }
  if (ctx?.viewState?.clientQuery) {
    const q = String(ctx.viewState.clientQuery).trim();
    delete ctx.viewState.clientQuery;
    if (q) return q;
  }
  const stQ = String(ctx?.store?.getState?.()?.clientSearch || '').trim();
  if (stQ) return stQ;
  try {
    if (typeof sessionStorage !== 'undefined') {
      for (const k of ['ferro_client_search', 'ferro_client_q', 'ferro_cmdk_client']) {
        const v = String(sessionStorage.getItem(k) || '').trim();
        if (v) { sessionStorage.removeItem(k); return v; }
      }
    }
  } catch (_) {}
  return '';
}

export const badGrpSc = (x) => Boolean((x.group_id || x.group_name) && x.target_mac === 'all' && !arr(x.target_macs).length);
export const cliOpts = (cs, ph, pfx = '', off = false) => [
  ...(ph ? [['', ph]] : []),
  ...arr(cs).filter((c) => c.mac).map((c) => [`${pfx}${nMac(c.mac)}`, `${pfx ? '设备 · ' : ''}${c.display_name || '未命名'} (${c.ip || '--'})${off && c.online === false ? ' [离线]' : ''}`]),
];
export const ipNum = (ip) => { const p = String(ip || '').split('.').map(Number); return p.length === 4 && !p.some(Number.isNaN) ? ((p[0] << 24) >>> 0) + (p[1] << 16) + (p[2] << 8) + p[3] : 0xffffffff; };
export const ratePair = (o) => {
  const up = o?.up_kbps != null ? rnd(o.up_kbps) : rnd((+o?.upload_bit_s || 0) / 1000);
  const dn = o?.down_kbps != null ? rnd(o.down_kbps) : rnd((+o?.download_bit_s || 0) / 1000);
  return { up_kbps: up, down_kbps: dn, upload_bit_s: +o?.upload_bit_s || up * 1000, download_bit_s: +o?.download_bit_s || dn * 1000 };
};

export const fmtRate = (bps) => { const n = +bps || 0; if (!(n > 0)) return '不限'; if (n < 1e6) return `${Math.max(1, Math.round(n / 1000))} Kbps`; const m = n / 1e6; return `${Math.abs(m - Math.round(m)) < 0.05 ? Math.round(m) : m.toFixed(1).replace(/\.0$/, '')} Mbps`; };
export const fmtPair = (u, d) => { const uu = +u || 0, dd = +d || 0; return uu <= 0 && dd <= 0 ? '不限速' : dd > 0 && uu <= 0 ? `↓${fmtRate(dd)}` : uu > 0 && dd <= 0 ? `↑${fmtRate(uu)}` : `↓${fmtRate(dd)} / ↑${fmtRate(uu)}`; };
export const fmtLive = (c) => {
  const rx = +c.rx_bit_s || 0, tx = +c.tx_bit_s || 0;
  if (c.online !== false && (rx > 0 || tx > 0)) return `↓${fmtBitRate(rx)} / ↑${fmtBitRate(tx)}`;
  const tot = (+c.rx_bytes || 0) + (+c.tx_bytes || 0);
  return tot > 0 ? `累计 ${fmtBytes(tot)}` : c.online === false ? '--' : '空闲';
};
export const accessHint = (c, ov = null) => {
  if (c.online === false) return offlineHint(c);
  if (isMeshNode(c)) return nodeMeta(c);
  return resolveBandMeta(c, ov).detailText;
};
export const fmtDays = (ds) => { const a = [...new Set(arr(ds).map(Number).filter((d) => d >= 1 && d <= 7))].sort((x, y) => x - y); return a.length === 7 ? '每天' : a.length === 5 && a[0] === 1 && a[4] === 5 ? '工作日' : a.length === 2 && a[0] === 6 && a[1] === 7 ? '周末' : a.map((d) => `周${DAYS[d - 1]}`).join('、') || '--'; };
export const limBdg = (c) => (+c?.limit_error ? bdg('danger', '限速异常') : isLim(c) ? bdg(c.limit_programmed === false ? 'info' : 'warn', `限速 ${fmtPair(c.upload_bit_s || (+c.up_kbps || 0) * 1000, c.download_bit_s || (+c.down_kbps || 0) * 1000)}`) : null);
export const schedWin = (r) => two(fmtDays(r.days), r.start && r.start === r.end ? '全天' : `${r.start || '00:00'}–${r.end || '23:59'}`);
export const schedAct = (r) => (r.action === 'limit' ? bdg('warn', `↓${r.down_mbps || 0}M/↑${r.up_mbps || 0}M`) : bdg('danger', '断网'));
export const appPolAct = (p) => (p.action === 'block' ? bdg('danger', '阻断') : p.action === 'limit' ? bdg('warn', `限速 ${p.rate_mbps || 0} Mbps`) : bdg('info', `指定 ${String(p.wan_iface || 'WAN').toUpperCase()}`));

export function extractLimits(r) {
  return arr(r?.slots || r?.entries).map((e) => {
    const mac = nMac(e?.mac);
    return mac ? {
      mac, slot: e.slot ?? e.slot_index ?? null, ...ratePair(e), online: e.online !== false,
      programmed: e.programmed === true || e.state === 'hw_programmed' || e.state === 'hw_enforced_observed',
      error: +e.error || 0,
    } : null;
  }).filter(Boolean);
}

export function normGroups(r) {
  const groups = arr(r?.groups).map((g, i) => ({
    id: String(g.id || g.name || `grp_${i}`),
    name: String(g.label || g.name || `分组 ${i + 1}`).trim(),
    members: [...new Set(arr(g.members).map(nMac).filter(okMac))],
    note: String(g.note || '').trim(),
  }));
  const notes = new Map();
  if (r?.notes && typeof r.notes === 'object') {
    for (const [k, v] of Object.entries(r.notes)) { const m = nMac(k), s = String(v || '').trim(); if (m && s) notes.set(m, s); }
  }
  return { groups, notes };
}

export function mergeClients(raws, lims, notes, groups, conns, scheds, appPolicies = []) {
  const lMap = new Map(lims.map((e) => [e.mac, e]));
  const cMac = new Map(), cIp = new Map(), gMac = new Map(), sMac = new Map(), allSc = [];
  const aMac = new Map(), allAp = [];
  for (const cl of arr(conns)) {
    if (cl.enabled === false) continue;
    if (cl.mac) cMac.set(nMac(cl.mac), cl);
    else if (cl.ip) cIp.set(String(cl.ip).trim(), cl);
  }
  for (const g of arr(groups)) for (const m of g.members) (gMac.get(m) || gMac.set(m, []).get(m)).push(g);
  for (const sc of arr(scheds)) {
    if (sc.target_mac === 'all') { allSc.push(sc); continue; }
    const hit = new Set();
    for (const m of arr(sc.target_macs)) if (okMac(m)) hit.add(nMac(m));
    if (sc.group_id || sc.group_name) for (const m of findGrp(groups, sc.group_id, sc.group_name)?.members || []) hit.add(nMac(m));
    if (okMac(sc.target_mac)) hit.add(nMac(sc.target_mac));
    for (const m of hit) (sMac.get(m) || sMac.set(m, []).get(m)).push(sc);
  }
  for (const ap of arr(appPolicies)) {
    if (!ap?.target_mac || ap.target_mac === 'all') { allAp.push(ap); continue; }
    if (okMac(ap.target_mac)) {
      const m = nMac(ap.target_mac);
      (aMac.get(m) || aMac.set(m, []).get(m)).push(ap);
    }
  }

  return arr(raws).map((raw) => {
    const mac = nMac(raw?.mac), lim = lMap.get(mac);
    const nick = String(raw?.nickname || raw?.note || notes.get(mac) || '').trim();
    const dhcpHost = raw?.dhcp_hostname && raw.dhcp_hostname !== '*' ? String(raw.dhcp_hostname).trim() : '';
    const host = raw?.hostname && raw.hostname !== '*' ? String(raw.hostname).trim() : '';
    const cleanHost = dhcpHost || (nick && host === nick ? '' : host);
    const mine = sMac.get(mac) || [];
    const mineAp = aMac.get(mac) || [];
    return {
      ...raw, mac, display_name: nick || host || '未命名设备', nickname: nick, dhcp_hostname: dhcpHost, raw_hostname: cleanHost,
      ...ratePair(lim || raw),
      hw_slot_index: lim ? lim.slot : (raw.hw_slot_index ?? null),
      limit_programmed: lim ? lim.programmed : null,
      limit_error: lim ? lim.error : 0,
      conn_limit_rule: cMac.get(mac) || (raw.ip ? cIp.get(String(raw.ip).trim()) : null) || null,
      member_groups: gMac.get(mac) || [],
      schedules: [...mine, ...allSc],
      schedule_count: mine.filter((x) => x.enabled !== false).length,
      app_policies: mineAp,
      global_app_policies: allAp,
      app_policy_count: mineAp.filter((x) => x.enabled !== false).length,
    };
  });
}

export const hasArmedConfirm = (root) => {
  if (!root) return false;
  if (typeof root.querySelector === 'function') return Boolean(root.querySelector('button[data-armed="1"]'));
  const st = [root];
  while (st.length) {
    const n = st.pop();
    if (n?.dataset?.armed === '1') return true;
    if (Array.isArray(n?.children)) st.push(...n.children);
  }
  return false;
};

export function confirmBtn(idle, conf, fn, isDis, cls = 'btn btn-sm btn-danger', onDisarm = null) {
  let arm = false, t = null;
  const liveB = () => b.__ferroLive || b;
  const disarm = () => {
    const node = liveB();
    arm = false;
    delete node.dataset.armed;
    node.removeAttribute?.('data-armed');
    node.textContent = idle;
  };
  const b = h('button', {
    type: 'button',
    class: cls,
    disabled: Boolean(isDis()),
    onClick: async (ev) => {
      ev?.stopPropagation?.();
      const node = ev?.currentTarget || liveB();
      if (node.disabled) return;
      if (!arm) {
        arm = true;
        node.dataset.armed = '1';
        node.setAttribute?.('data-armed', '1');
        node.textContent = conf;
        t = setTimeout(() => {
          const curEl = liveB();
          const connected = !('isConnected' in curEl) || curEl.isConnected !== false;
          disarm();
          if (connected) onDisarm?.();
        }, 3500);
        return;
      }
      clearTimeout(t); disarm(); node.disabled = true; node.textContent = '执行中…';
      try { await fn(); } finally {
        const curEl = liveB();
        curEl.textContent = idle;
        curEl.disabled = Boolean(isDis());
      }
    },
  }, idle);
  return b;
}

export async function submitLimit(ctx, mac, uk, dk, online) {
  const u = rnd(uk), d = rnd(dk);
  if (u <= 0 && d <= 0) throw new Error('速率须大于 0');
  const r = await ctx.api.post('/api/traffic/limits', {
    mac: lMac(mac), up_kbps: u, down_kbps: d, upload_bit_s: u * 1000, download_bit_s: d * 1000, online: Boolean(online),
  });
  if (r?.ok === false || r?.error) throw new Error(r.message || r.error || '限速提交失败');
  return r?.hw_applied !== false && r?.receipt?.hw_programmed !== false && r?.receipt?.hw_programmed !== 'false';
}

export const isHwCleared = (r) => r?.hw_cleared !== false && r?.receipt?.hw_programmed !== false && r?.receipt?.hw_programmed !== 'false';

export async function applyLimit(ctx, mac, ed, online, elBtn, onOk, onErr) {
  const p = ed.val();
  if (p.error || (p.upKbps <= 0 && p.downKbps <= 0)) return onErr('warn', '速率无效', p.error || '请设置大于 0 的限速');
  elBtn.disabled = true;
  try {
    const hw = await submitLimit(ctx, mac, p.upKbps, p.downKbps, online);
    const msg = hw ? '硬件限速已生效' : '限速已保存（待同步）';
    ctx.store.toast(msg, hw ? 'ok' : 'warn');
    await onOk(hw, msg, p);
  } catch (err) {
    elBtn.disabled = isRep(ctx);
    onErr('danger', slotFull(err) ? '硬件槽位已满（32/32）' : '保存失败', slotFull(err) ? '请先释放闲置槽位' : errTxt(err));
  }
}

export const clearLimit = (ctx, mac) => { const m = lMac(mac); return ctx.api.del(`/api/traffic/limits?mac=${encodeURIComponent(m)}`, { mac: m }); };

export async function runAct(ctx, fn, okMsg, onDone, elBtn, onErr) {
  if (elBtn) elBtn.disabled = true;
  try {
    const r = await fn();
    if (okMsg) ctx.store.toast(okMsg, 'ok');
    if (onDone) await onDone(r);
    return true;
  } catch (err) {
    if (onErr) onErr(err); else ctx.store.toast(`操作失败：${errTxt(err)}`, 'danger');
    if (elBtn) elBtn.disabled = isRep(ctx);
    return false;
  }
}

export const postIkuai = (ctx, body, okMsg, onDone, elBtn) => runAct(ctx, async () => {
  const r = await ctx.api.post('/api/traffic/ikuai', body);
  if (r?.ok === false || r?.error) throw new Error(r.message || r.error || '提交失败');
  ctx.store.toast(r?.applied === false ? `${okMsg}（待同步）` : okMsg, r?.applied === false ? 'warn' : 'ok');
}, null, onDone, elBtn);

export const swCol = (en, rep, fn, badge) => el('div', 'row', h('input', { type: 'checkbox', class: 'apple-switch', checked: en, disabled: rep, onChange: async (ev) => { if (!(await fn(ev.target.checked))) ev.target.checked = !ev.target.checked; } }), badge);
export const editDel = (onEd, onDel, rep, isRepFn, delLbl = '删除', onDisarm = null) => rOps(B('编辑', 'btn-sm', onEd, rep), confirmBtn(delLbl, '确认?', onDel, isRepFn, 'btn btn-sm btn-danger', onDisarm));
