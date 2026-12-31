// SPDX-License-Identifier: GPL-2.0-only
// FerroOS Mesh Networking — Interactive Multi-Level SVG Topology Renderer & Client Attribution

import { h, onEvent } from '../../lib/ui-kit.js';
import { svgEl } from '../../lib/dom.js';
import { UI_ICONS } from '../../lib/icons.js';
import {
  CLI_MAX,
  bhOf,
  cliNm,
  cliOf,
  cls,
  fmtSpd,
  isCtrl,
  isLocalCtrl,
  isOn,
  macOf,
  nMac,
  nodeDrw,
  pLbl,
  row,
  spr,
  summarizeRadio,
} from './mesh-nodes.js';

function formatNodeRadioLine(node) {
  const list = (Array.isArray(node?.radios) ? node.radios : []).map(summarizeRadio).filter(Boolean);
  return list.length ? list.map((it) => it.text).join(' / ') : '';
}

function fitTxt(s, max, f) {
  let w = 0, out = '';
  const str = String(s || '');
  for (const c of str) {
    const cw = c.charCodeAt(0) > 127 ? f * 0.96 : f * 0.58;
    if (w + cw + f * 0.85 <= max) out += c;
    w += cw;
  }
  return w <= max ? [str, Math.ceil(w)] : [`${out || str[0] || ''}…`, Math.min(max, Math.ceil(w))];
}

export function cliLink(c) {
  const t = String(c?.conn_type || c?.access_type || c?.kind || '').trim().toLowerCase();
  const conn = String(c?.connection || '').trim().toLowerCase();
  const f = String(c?.interface || c?.ifname || '').trim();
  const ifaceLo = f.toLowerCase();
  const rawBand = String(c?.band || '').trim().toLowerCase();
  const rawStd = String(c?.wifi_standard || '').trim().toLowerCase();
  const r = c?.signal_dbm ?? c?.rssi ?? c?.signal, okR = r != null && Number.isFinite(+r) && +r < 0;
  const spd = +(c?.port_speed_mbps || c?.tx_rate_mbps || c?.tx_mbps || c?.rx_rate_mbps || c?.rx_mbps || 0);

  const explicitWired = /^(wired|lan|eth)/.test(t) || conn === 'wired' || conn === 'mesh_eth' || ifaceLo === 'mesh-eth';
  const explicitWifi = /^(wifi|wireless|wlan|mlo)/.test(t)
    || /^(wifi|mesh_(?:2g|5g|6g|wifi))/.test(conn)
    || /^mesh-(?:2(?:\.?4)?g?|5g|6g|wifi)$/.test(ifaceLo)
    || /^(phy|wl|ra|ap|zte-mld)/i.test(f)
    || c?.access === 'MLO' || c?.mld_sta === true || Boolean(rawStd) || Boolean(rawBand) || okR;

  if (explicitWired || !explicitWifi) {
    const p = /^lan\d/i.test(f) ? f.toUpperCase() : c?.port_label || 'LAN', s = fmtSpd(spd);
    return { wifi: 0, rssi: -999, label: s ? `${p} · ${s}` : p, color: 'var(--green-dot)' };
  }

  const isMloSta = c?.mld_sta === true || (c?.mld_sta !== false && (c?.access === 'MLO' || /\bmlo\b/.test(rawBand) || conn === 'wifi_mlo' || /\bmlo\b/.test(rawStd)));
  const bf = `${rawBand} ${conn} ${ifaceLo} ${rawStd}`;
  const band = isMloSta ? 'MLO'
    : /\b6g\b|6\s*ghz|phy\d+\.2\b|phy2\b|radio2\b|mesh[-_]6g|wifi_6g/.test(bf) ? '6G'
    : /\b5g\b|5\s*ghz|phy\d+\.1\b|phy1\b|radio1\b|wlan1\b|rax\d*|ra1\b|mesh[-_]5g|wifi_5g/.test(bf) ? '5G'
    : /(?:^|[\s_-])2\.?4(?:\s*g(?:hz)?)?\b|\b2g\b|phy\d+\.0\b|phy0\b|radio0\b|wlan0\b|ra0\b|mesh[-_]2(?:\.?4)?g?|wifi_2g/.test(bf) ? '2.4G'
    : 'Wi-Fi';
  return { wifi: 1, rssi: okR ? +r : -999, label: okR ? `${band} · ${Math.round(+r)} dBm` : spd > 0 ? `${band} · ${Math.round(spd)}M` : band, color: 'var(--blue)' };
}

export function isLocalClientAssoc(g) {
  if (!g || g.online === false) return false;
  if (g.via_mesh === true) return false;
  if (nMac(g.mesh_node || g.parent_mac || g.parent_al_mac || g.node_mac) || String(g.mesh_node || g.parent_node_id || '').trim()) return false;
  const conn = String(g.connection || '').trim().toLowerCase();
  if (conn.startsWith('mesh_')) return false;
  const iface = String(g.interface || g.ifname || '').trim().toLowerCase();
  if (g.via_mesh === false) return Boolean(iface || conn);
  return Boolean(iface && !iface.startsWith('mesh-'));
}

function rootPortsOf(safeCtrl, d, ov) {
  if (Array.isArray(safeCtrl?.ports) && safeCtrl.ports.length > 0) {
    const up = safeCtrl.ports_up != null ? +safeCtrl.ports_up : safeCtrl.ports.filter((p) => Boolean(p?.up ?? p?.link)).length;
    return { ports: safeCtrl.ports, port_count: safeCtrl.port_count > 0 ? +safeCtrl.port_count : safeCtrl.ports.length, ports_up: up };
  }
  if (Array.isArray(d?.local_ports) && d.local_ports.length > 0) {
    const up = d.local_ports_up != null ? +d.local_ports_up : d.local_ports.filter((p) => Boolean(p?.up ?? p?.link)).length;
    return { ports: d.local_ports, port_count: d.local_port_count > 0 ? +d.local_port_count : d.local_ports.length, ports_up: up };
  }
  const raw = Array.isArray(ov?.home?.ports) && ov.home.ports.length ? ov.home.ports
    : Array.isArray(ov?.npu_live?.ports) && ov.npu_live.ports.length ? ov.npu_live.ports : [];
  const eth = raw
    .filter((p) => /^lan\d+$/i.test(String(p?.name || '').trim()))
    .map((p) => {
      const nm = String(p.name).trim().toUpperCase();
      const up = Boolean(p.up);
      return { name: nm, port: +nm.slice(3) || 0, up, speed_mbps: up ? +(p.speed_mbps ?? p.speed ?? 0) : 0 };
    })
    .sort((a, b) => a.port - b.port);
  return { ports: eth, port_count: eth.length, ports_up: eth.filter((p) => p.up).length };
}

export function buildTopo(ctx, ctrlNode, managed, disc, d, clients) {
  const ov = ctx.store?.getState?.()?.overview || {};
  const rawMdl = String(ov?.home?.device?.model || ctx.board?.model || '').replace(/^ZTE\s+ZXEN\s+/i, '').trim();
  const localIsAgent = String(d.role || '').toLowerCase() === 'agent';
  const safeCtrl = !localIsAgent && ctrlNode && isLocalCtrl(ctrlNode, d) ? ctrlNode : null;
  const mdl = rawMdl || safeCtrl?.model || (localIsAgent ? '本机节点' : '本机主路由');
  const hIp = safeCtrl?.ip || d.local_ip || (!localIsAgent ? d.controller_ip : '') || ov?.lan?.ip || ov?.home?.lan?.ip || (typeof location !== 'undefined' && /^\d+(\.\d+){3}$/.test(location.hostname) ? location.hostname : '');
  const lMac = nMac(d.al_mac);
  const rPorts = rootPortsOf(safeCtrl, d, ov);
  const rn = {
    ...(safeCtrl || (localIsAgent && ctrlNode ? ctrlNode : {})),
    node_id: d.local_node_id || safeCtrl?.node_id || '__root__',
    al_mac: d.al_mac || safeCtrl?.al_mac || '',
    name: rawMdl || safeCtrl?.name || mdl,
    model: mdl,
    ip: safeCtrl?.ip || hIp,
    room: safeCtrl?.room || (lMac && d.node_rooms?.[lMac]) || '',
    role: localIsAgent ? 'agent' : 'controller',
    online: true,
    ports: rPorts.ports,
    port_count: rPorts.port_count,
    ports_up: rPorts.ports_up,
    clients: Array.isArray(safeCtrl?.clients) ? safeCtrl.clients : [],
  };

  const gMap = new Map(clients.map((c) => [nMac(c?.mac), c]).filter(([m]) => m));
  const mIds = new Set(), byRef = new Map();
  const mk = (node, isD, i) => {
    const e = { node, disc: isD, bh: bhOf(node, !i), key: !i ? '__root__' : nMac(macOf(node)) || String(node.node_id || node.ip || i), p: null, ch: [], clis: [], _s: new Set() };
    for (const k of [nMac(node?.al_mac), nMac(node?.mac), nMac(node?.br_mac), String(node?.node_id || '').trim().toLowerCase()]) if (k) { if (!byRef.has(k)) byRef.set(k, e); if (k.includes(':')) mIds.add(k); }
    for (const r of Array.isArray(node?.radios) ? node.radios : []) {
      const bm = nMac(r?.bssid);
      if (bm && !byRef.has(bm)) byRef.set(bm, e);
    }
    if (node?.ip) mIds.add(String(node.ip).trim());
    return e;
  };
  const root = mk(rn, false, 0);
  const kids = [...managed.map((n, i) => mk(n, false, i + 1)), ...disc.map((n, i) => mk(n, true, managed.length + i + 1))];
  const findNodeByRefs = (o) => {
    if (!o || o.via_mesh === false) return null;
    const refs = [
      nMac(o.mesh_node),
      String(o.mesh_node || '').trim().toLowerCase(),
      nMac(o.parent_mac),
      nMac(o.parent_al_mac),
      nMac(o.uplink_mac),
      nMac(o.node_mac),
      String(o.parent_node_id || '').trim().toLowerCase(),
      nMac(o.ap_mac),
      nMac(o.bssid),
    ];
    for (const k of refs) {
      if (k && byRef.has(k)) return byRef.get(k);
    }
    return null;
  };
  for (const e of kids) {
    let pe = findNodeByRefs(e.node);
    for (let x = pe; x; x = x.p) if (x === e) { pe = null; break; }
    (e.p = pe || root).ch.push(e);
  }
  const sortR = (a) => { a.sort((x, y) => (x.disc - y.disc) || (isOn(y.node) - isOn(x.node)) || String(x.node.room || x.node.name || '').localeCompare(String(y.node.room || y.node.name || ''))); a.forEach((x) => sortR(x.ch)); };
  sortR(root.ch);

  const claimed = new Set();
  const addC = (e, raw) => {
    const g = gMap.get(nMac(raw?.mac)), c = g ? { ...g } : {};
    for (const [k, v] of Object.entries(raw || {})) if (v !== '' && v != null && !(k === 'hostname' && v === '*')) c[k] = v;
    if (g && !c.nickname && g.note) c.nickname = g.note;
    if (c.online === false) return;
    const m = nMac(c.mac), ip = String(c.ip || '').trim(), dk = m || ip;
    if ((m && mIds.has(m)) || (ip && mIds.has(ip)) || (dk && e._s.has(dk))) return;
    if (dk) e._s.add(dk);
    e.clis.push({ ...c, _l: cliLink(c) });
    if (e !== root && m) claimed.add(m);
  };
  for (const e of [...kids, root]) {
    if (e !== root && !isOn(e.node)) continue;
    const isUnmanaged = e !== root && (e.disc === true || e.node?.managed === false);
    for (const rc of Array.isArray(e.node.clients) ? e.node.clients : []) {
      const m = nMac(rc?.mac);
      if (e !== root && rc?.age_ms != null && +rc.age_ms > 120000) continue;
      if (isUnmanaged && m && isLocalClientAssoc(gMap.get(m))) continue;
      if (e !== root || !claimed.has(m)) addC(e, rc);
    }
  }
  for (const gc of clients) {
    if (gc?.online === false || claimed.has(nMac(gc?.mac))) continue;
    const dst = findNodeByRefs(gc);
    addC(dst && (dst === root || isOn(dst.node)) ? dst : root, gc);
  }
  for (const e of [root, ...kids]) e.clis.sort((x, y) => (y._l.wifi - x._l.wifi) || (x._l.wifi ? y._l.rssi - x._l.rssi : 0) || cliNm(x).localeCompare(cliNm(y)));
  return { root, kids };
}

export function svgTopo(ctx, topo, expSet, onToggle, d, arch, aCfg, ro, reload, cliErr, onPair) {
  const { root, kids } = topo, BG = 'var(--bg-card)', BD = 'var(--border-strong)';
  const mkT = (e) => {
    const rSum = formatNodeRadioLine(e.node);
    const it = { k: 'r', e, rSum, w: 256, h: rSum ? 116 : 100, ch: e.ch.map(mkT) }, cs = e.clis;
    if (cs.length && (isOn(e.node) || e === root)) {
      const exp = expSet.has(e.key);
      for (const c of !exp && cs.length > CLI_MAX ? cs.slice(0, CLI_MAX) : cs) it.ch.push({ k: 'c', c, pe: e, w: 212, h: 46, ch: [] });
      if (cs.length > CLI_MAX) it.ch.push({ k: 'm', exp, more: cs.length - CLI_MAX, pe: e, w: 212, h: 34, ch: [] });
    } else if (e === root && !kids.length && !cs.length) it.ch.push({ k: 'e', w: 212, h: 54, ch: [] });
    return it;
  };
  const gy = (a, b) => (a.k === 'r' || b.k === 'r' ? 18 : 8);
  const sumH = (it) => { it.chH = it.ch.reduce((s, c, i) => s + sumH(c) + (i ? gy(it.ch[i - 1], c) : 0), 0); return (it.sh = Math.max(it.h, it.chH)); };
  const tree = mkT(root);
  sumH(tree);
  const items = [], edges = [];
  let maxR = 0;
  const place = (it, x, y0, p) => {
    it.x = x; it.cy = Math.round(y0 + it.sh / 2); it.y = Math.round(it.cy - it.h / 2);
    maxR = Math.max(maxR, x + it.w);
    items.push(it);
    if (p) edges.push([p, it]);
    let cy = y0 + Math.round((it.sh - it.chH) / 2);
    it.ch.forEach((c, i) => { if (i) cy += gy(it.ch[i - 1], c); place(c, x + it.w + (c.k === 'r' ? 184 : 168), cy, it); cy += c.sh; });
  };
  place(tree, 20, 18, null);

  const W = Math.max(680, maxR + 20), H = Math.max(144, tree.sh + 36);
  const sr = (x, y, w, h, rx, fill, stroke, sw = 1.2, ex) => svgEl('rect', { x, y, width: w, height: h, rx, fill, stroke, 'stroke-width': sw, ...ex });
  const st = (x, y, s, fill, fs = 12, ex) => svgEl('text', { x, y, fill, 'font-size': Math.max(12, fs), ...ex }, s);
  const sp = (dp, stroke, sw, dash, op) => svgEl('path', { d: dp, fill: 'none', stroke, 'stroke-width': sw, 'stroke-dasharray': dash || null, 'stroke-opacity': op });
  const sc = (cx, cy, r, fill, op, tip) => svgEl('circle', { cx, cy, r, fill, 'fill-opacity': op }, tip ? svgEl('title', {}, tip) : null);
  const ic = (x, y, sz, rx, bg, bd, fg, dp, s2 = 1, fo) => [
    sr(x, y, sz, sz, rx, bg, bd, 1),
    svgEl('g', { class: 'mi', stroke: fg, transform: `translate(${x + (sz - 24 * s2) / 2},${y + (sz - 24 * s2) / 2}) scale(${s2})` }, svgEl('path', { d: dp, fill: fo ? fg : 'none', 'fill-opacity': fo || null })),
  ];
  const svg = svgEl('svg', { width: W, height: H, viewBox: `0 0 ${W} ${H}`, role: 'img', 'aria-label': 'Mesh 网络拓扑图', style: `min-width:${W}px;width:${W}px;height:${H}px;margin:0 auto;user-select:none` },
    svgEl('style', {}, '.mt{cursor:pointer}.mt:hover .mb{stroke-width:2.2}.mc{text-anchor:middle;font-weight:600}.mm{font-family:var(--font-mono)}.mi{fill:none;stroke-width:1.75;stroke-linecap:round;stroke-linejoin:round}.b6{font-weight:600}.b7{font-weight:600}'));
  const hit = (c, sty, fn, ...ch) => { const g = svgEl('g', { class: c, style: sty }, ...ch); if (fn) onEvent(g, 'click', fn); svg.appendChild(g); };

  const bezPt = (t, x1, y1, cx1, cy1, cx2, cy2, x2, y2) => {
    const u = 1 - t;
    return [
      Math.round(u * u * u * x1 + 3 * u * u * t * cx1 + 3 * u * t * t * cx2 + t * t * t * x2),
      Math.round(u * u * u * y1 + 3 * u * u * t * cy1 + 3 * u * t * t * cy2 + t * t * t * y2),
    ];
  };
  const pillWidth = (txt, nfs, mw) => {
    let w = 0;
    for (const ch of String(txt || '')) w += ch.charCodeAt(0) > 127 ? nfs * 0.98 : nfs * 0.64;
    const needed = Math.ceil(w) + 18;
    if (needed <= mw) return [String(txt || ''), Math.max(48, needed)];
    const [fit, tw] = fitTxt(txt, Math.max(28, mw - 18), nfs);
    return [fit, Math.min(mw, Math.max(48, Math.ceil(tw * 1.08) + 18))];
  };

  const T_SLOTS = [0.35, 0.5, 0.65];
  const parentCounts = new Map();
  for (const [p, c] of edges) {
    if (c.k === 'r' || c.k === 'c') parentCounts.set(p, (parentCounts.get(p) || 0) + 1);
  }
  const parentIdx = new Map();
  const pendingPills = [];

  for (const [p, c] of edges) {
    const x1 = p.x + p.w, y1 = p.cy, x2 = c.x, y2 = c.cy, mx = Math.round((x1 + x2) / 2);
    const dp = `M ${x1} ${y1} C ${mx} ${y1}, ${mx} ${y2}, ${x2} ${y2}`;
    if (c.k === 'r') {
      const { node: n, bh, disc } = c.e, on = isOn(n), warn = disc || n.need_re_pair;
      const col = !on ? 'var(--muted)' : warn ? 'var(--amber-dot)' : bh.color;
      svg.appendChild(sp(dp, col, on && bh.k === 'fttr' ? 2.4 : 2, !on ? '4,4' : warn ? '5,3' : bh.dash, on ? 0.9 : 0.55));
      const idx = parentIdx.get(p) || 0;
      parentIdx.set(p, idx + 1);
      const total = parentCounts.get(p) || 1;
      const tPref = total === 1 ? 0.5 : T_SLOTS[idx % T_SLOTS.length];
      pendingPills.push({
        x1, y1, mx, x2, y2, tPref,
        txt: !on ? '节点离线' : disc ? `待纳管 · ${bh.label}` : n.need_re_pair ? '需重同步' : bh.label,
        stroke: col, fg: on ? 'var(--ink)' : 'var(--muted)', fs: 12, hp: 24, mw: Math.max(108, x2 - x1 - 12),
      });
    } else if (c.k === 'c') {
      svg.appendChild(sp(dp, c.c._l.color, 1.5, '4,3', 0.62));
      const idx = parentIdx.get(p) || 0;
      parentIdx.set(p, idx + 1);
      const total = parentCounts.get(p) || 1;
      const tPref = total === 1 ? 0.5 : T_SLOTS[idx % T_SLOTS.length];
      pendingPills.push({
        x1, y1, mx, x2, y2, tPref,
        txt: c.c._l.label,
        stroke: BD, fg: 'var(--muted)', fs: 12, hp: 22, mw: Math.max(108, x2 - x1 - 12),
      });
    } else svg.appendChild(sp(dp, 'var(--muted)', 1.3, '3,3', 0.45));
  }

  const placedPills = [];
  const collides = (l, t, r, b) => placedPills.some((o) => !(r + 4 <= o.l || l - 4 >= o.r || b + 3 <= o.t || t - 3 >= o.b));
  for (const pl of pendingPills) {
    const nfs = Math.max(12, pl.fs);
    const [fit, pw] = pillWidth(pl.txt, nfs, pl.mw);
    const minX = Math.round(pl.x1 + pw / 2 + 6);
    const maxX = Math.round(pl.x2 - pw / 2 - 6);
    const clampX = (x) => (minX <= maxX ? Math.max(minX, Math.min(maxX, x)) : Math.round((pl.x1 + pl.x2) / 2));
    const tOrder = [pl.tPref, ...T_SLOTS.filter((t) => t !== pl.tPref), 0.25, 0.75];
    let chosen = null;
    for (const tv of tOrder) {
      const [bx, by] = bezPt(tv, pl.x1, pl.y1, pl.mx, pl.y1, pl.mx, pl.y2, pl.x2, pl.y2);
      const px = clampX(bx);
      const l = px - pw / 2, r = px + pw / 2, t = by - pl.hp / 2, b = by + pl.hp / 2;
      if (!collides(l, t, r, b)) { chosen = { px, py: by, l, r, t, b }; break; }
    }
    if (!chosen) {
      const [bx, by] = bezPt(pl.tPref, pl.x1, pl.y1, pl.mx, pl.y1, pl.mx, pl.y2, pl.x2, pl.y2);
      const px = clampX(bx);
      let py = by;
      for (let step = 1; step <= 6; step += 1) {
        const cand = step % 2 ? by + Math.ceil(step / 2) * (pl.hp + 4) : by - Math.ceil(step / 2) * (pl.hp + 4);
        const l = px - pw / 2, r = px + pw / 2, t = cand - pl.hp / 2, b = cand + pl.hp / 2;
        if (t >= 4 && b <= H - 4 && !collides(l, t, r, b)) { py = cand; break; }
      }
      chosen = { px, py, l: px - pw / 2, r: px + pw / 2, t: py - pl.hp / 2, b: py + pl.hp / 2 };
    }
    placedPills.push(chosen);
    svg.appendChild(sr(Math.round(chosen.l), Math.round(chosen.t), Math.round(pw), pl.hp, 6, BG, pl.stroke, 1, { 'stroke-opacity': 0.6 }));
    svg.appendChild(st(chosen.px, chosen.py + nfs * 0.34, fit, pl.fg, nfs, { class: 'mc' }));
  }

  const localIsAgent = String(d.role || '').toLowerCase() === 'agent';
  const allNodes = [root.node, ...kids.filter((k) => !k.disc).map((k) => k.node)];
  for (const it of items) {
    const cx = Math.round(it.x + it.w / 2);
    if (it.k === 'r') {
      const { node: n, disc, clis, bh } = it.e, isR = it.e === root, on = isR || isOn(n), warn = disc || n.need_re_pair;
      const isNodeCtrl = isR ? !localIsAgent : (localIsAgent && isCtrl(n));
      const acc = isNodeCtrl ? 'var(--blue)' : !on ? 'var(--muted)' : warn ? 'var(--amber-dot)' : bh.color;
      const [tBg, tBd, tFg] = isNodeCtrl ? ['var(--blue-soft)', 'var(--blue-line)', 'var(--blue)'] : !on ? ['var(--soft)', 'var(--line)', 'var(--muted)'] : disc || bh.k === 'wireless' ? ['var(--amber-soft)', 'var(--amber-border)', 'var(--amber)'] : ['var(--mint)', 'var(--mint-border)', 'var(--green)'];
      const rm = String(n.room || '').trim(), bn = n.name || n.model || n.ip || macOf(n) || (isR ? (localIsAgent ? '本机节点' : '本机主路由') : '子节点');
      const ttl = isNodeCtrl ? `[主路由] ${bn}` : isR ? `[本机节点] ${bn}` : `${!on ? '[离线] ' : ''}${rm ? `[${rm}] ` : ''}${bn}`;
      const [pTxt, pTw] = fitTxt(isR ? (localIsAgent ? 'Agent' : d.arch_mode === 'prplmesh' ? 'prplMesh' : 'ZMesh') : disc ? '待纳管' : pLbl(n), 82, 11), pw = Math.max(46, pTw + 12);
      const rootSsid = d.smart_connect === false && d.ssid && d.ssid_5g && d.ssid_5g !== d.ssid ? `${d.ssid} / ${d.ssid_5g}` : d.ssid;
      const [mdl] = fitTxt(n.model && n.model !== bn ? n.model : n.vendor || (isR && rootSsid ? `SSID ${rootSsid}` : ''), 170 - pw, 11);
      const wN = clis.filter((x) => x._l.wifi).length, cN = Math.max(clis.length, cliOf(n) ?? 0);
      const foot = isR ? [kids.length ? `节点 ${kids.length}` : '', clis.length ? `无线 ${wN} · 有线 ${clis.length - wN}` : kids.length ? `终端 ${cN} 台` : (localIsAgent ? '本机节点在线' : '主路由在线')].filter(Boolean).join(' · ')
        : disc ? (localIsAgent ? '待纳管 · Agent 只读' : '待纳管 · 点击纳管') : n.need_re_pair ? '需重同步 Wi-Fi' : !on ? '节点离线' : `关联终端: ${cN} 台${n.port_count > 0 ? ` · ${n.ports_up ?? 0}/${n.port_count} 口` : ''}`;
      const tx = it.x + 54, dc = !on ? 'var(--muted)' : warn ? 'var(--amber-dot)' : 'var(--green-dot)';
      hit('mt', on ? '' : 'opacity:.72', () => nodeDrw(ctx, n, disc, clis, arch, aCfg, ro, reload, isR, localIsAgent, d.controller_ip || '', d, allNodes),
        sr(it.x, it.y, it.w, it.h, 10, BG, acc, isR ? 2 : 1.5, { class: 'mb', 'stroke-dasharray': !on ? '5,4' : disc ? '5,3' : null }),
        ...ic(it.x + 10, it.cy - 17, 34, 8, tBg, tBd, tFg, UI_ICONS.router, 0.9, 0.14),
        on ? sc(it.x + it.w - 13, it.y + 15, 7, dc, 0.18) : null,
        sc(it.x + it.w - 13, it.y + 15, 4, dc, null, on ? '在线' : '离线'),
        st(tx, it.y + 23, fitTxt(ttl, 174, 13)[0], on ? 'var(--ink)' : 'var(--muted)', 13, { class: 'b7' }),
        sr(tx, it.y + 31, pw, 18, 4, tBg, tBd, 0.9),
        st(tx + pw / 2, it.y + 44, pTxt, tFg, 11, { class: 'mc' }),
        mdl ? st(tx + pw + 6, it.y + 44, mdl, 'var(--muted)', 11) : null,
        st(tx, it.y + 65, fitTxt(n.ip || macOf(n) || '--', 184, 11)[0], 'var(--muted)', 11, { class: 'mm' }),
        st(tx, it.y + 84, fitTxt(foot, 188, 11)[0], tFg, 11, { class: 'b6' }),
        it.rSum ? st(tx, it.y + 103, fitTxt(it.rSum, 190, 11)[0], 'var(--muted)', 11, { class: 'mm' }) : null
      );
    } else if (it.k === 'c') {
      const c = it.c, lm = c._l, nm = cliNm(c), sub = c.blocked ? `已禁网 · ${c.ip || c.mac || ''}` : c.ip || c.mac || '--';
      hit('mt', null, () => (ctx.store?.navigate ? ctx.store.navigate('clients/list') : nodeDrw(ctx, it.pe.node, it.pe.disc, it.pe.clis, arch, aCfg, ro, reload, it.pe === root, localIsAgent, d.controller_ip || '', d, allNodes)),
        svgEl('title', {}, `${nm} (${c.ip || c.mac || '--'}) · ${lm.label}`),
        sr(it.x, it.y, it.w, it.h, 8, BG, c.blocked ? 'var(--red-dot)' : BD, 1.1, { class: 'mb' }),
        ...ic(it.x + 8, it.cy - 13, 26, 6, 'var(--soft)', 'var(--line)', lm.wifi ? 'var(--blue)' : 'var(--green)', lm.wifi ? UI_ICONS.wifi : UI_ICONS.devices, 0.72),
        st(it.x + 41, it.y + 19, fitTxt(nm, 148, 12)[0], 'var(--ink)', 12, { class: 'b6' }),
        st(it.x + 41, it.y + 35, fitTxt(sub, 152, 11)[0], c.blocked ? 'var(--red)' : 'var(--muted)', 11, { class: 'mm' }),
        sc(it.x + it.w - 11, it.cy, 3.2, c.blocked ? 'var(--red-dot)' : 'var(--green-dot)')
      );
    } else {
      const isM = it.k === 'm', exp = it.exp;
      hit(!isM && ro ? '' : 'mt', null, isM ? () => onToggle(it.pe.key) : !ro ? onPair : null,
        sr(it.x, it.y, it.w, it.h, 8, isM && !exp ? 'var(--blue-soft)' : isM ? 'var(--soft)' : BG, isM && !exp ? 'var(--blue)' : BD, 1.1, { class: 'mb', 'stroke-opacity': isM && !exp ? 0.45 : 0.85, 'stroke-dasharray': isM && exp ? null : '4,3' }),
        ...(isM
          ? [st(cx, it.cy + 4, fitTxt(exp ? `收起终端（仅显示前 ${CLI_MAX} 台）` : `+ 还有 ${it.more} 台终端（点击查看全部）`, it.w - 14, 11)[0], exp ? 'var(--muted)' : 'var(--blue)', 11, { class: 'mc' })]
          : [st(cx, it.y + 23, '暂无子节点与在线终端', 'var(--ink-2)', 12, { class: 'mc' }), st(cx, it.y + 41, ro ? '回放模式只读' : '点击开启配对 / 扫描 →', 'var(--blue)', 11, { 'text-anchor': 'middle' })])
      );
    }
  }

  const leg = (col, l, ds) => h('span', { class: 'row hint', style: { gap: '5px' } }, h('i', { class: 'mesh-legend-line', style: { borderTopColor: col, borderTopStyle: ds ? 'dashed' : 'solid' } }), l);
  return cls('stack',
    h('div', { class: 'topo-scroll-pane mesh-topo-box' }, svg),
    spr(8, row(12, leg('var(--blue)', '主路由/Wi-Fi'), leg('var(--green-dot)', '有线/FTTR'), leg('var(--amber-dot)', '无线/待纳管', 1)),
      cliErr ? h('span', { class: 'hint' }, `终端暂不可用（${cliErr}）`) : !kids.length ? h('span', { class: 'hint' }, '暂无子路由，网线直连或点击配对即可扩展。') : null)
  );
}
