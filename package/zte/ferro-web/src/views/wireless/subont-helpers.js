// SPDX-License-Identifier: GPL-2.0-only
// FerroOS Sub-ONT Console — Shared Constants, DOM Micro-Helpers & ONU/Node Matchers

import {
  h,
  renderAlert as alrt,
} from '../../lib/ui-kit.js';

export const MESH_API = '/api/wireless/mesh';
export const FTTR_API = '/api/wireless/fttr';
export const FTTR_ONU_API = '/api/wireless/fttr/onu';
export const FTTR_MIB_API = '/api/wireless/fttr/mib';

export const MAC_RE = /^([0-9a-f]{2}:){5}[0-9a-f]{2}$/i;

export const PROTO_LABELS = {
  zte_oem: 'ZTE FTTR',
  easymesh: 'EasyMesh',
  owrt_ubus: 'QWRT / OpenWrt',
  aimesh: 'ASUS AiMesh',
  tplink_tpds: 'TP-Link TPDS',
  zml2: 'ZMesh L2',
  zmesh_ext: 'ZMesh 扩展',
};

export const OMCI_ME_NAMES = {
  2: 'ONU Data',
  5: 'Cardholder',
  6: 'Circuit Pack',
  7: 'Software Image',
  11: 'PPTP Ethernet UNI',
  24: 'Ethernet PMHD',
  45: 'MAC Bridge Service Profile',
  47: 'MAC Bridge Port Config',
  48: 'MAC Bridge Port Designation',
  78: 'VLAN Tagging Operation',
  79: 'MAC Bridge Port Filter Table',
  84: 'VLAN Tagging Filter',
  89: 'Ethernet PMHD 2',
  91: 'PPTP 802.11 UNI',
  92: '802.11 站点管理 1',
  93: '802.11 站点管理 2',
  94: '802.11 通用配置',
  95: '802.11 MAC/PHY 运维',
  131: 'OLT-G',
  134: 'IPv4 主机配置',
  171: 'Extended VLAN Tagging',
  247: 'ZTE 设备能力',
  253: 'UNI 扩展 / 环路检测',
  256: 'ONU-G',
  257: 'ONU2-G',
  262: 'T-CONT',
  263: 'ANI-G (光功率/测距)',
  264: 'UNI-G',
  266: 'GEM Interworking TP',
  268: 'GEM Port Network CTP',
  272: 'GAL Ethernet Profile',
  277: 'Priority Queue',
  278: '流量调度器 (Traffic Scheduler)',
  280: 'Traffic Descriptor (限速)',
  281: 'Multicast GEM Interworking TP',
  296: 'Ethernet Frame Extended PM',
  309: 'Multicast Ops Profile',
  310: 'Multicast Subscriber Config',
  312: 'FEC PMHD',
  318: 'File Transfer Controller',
  329: 'VEIP (虚拟以太网接口)',
  332: '增强安全控制 (OMCI Sec)',
  334: 'Ethernet Frame Extended PM',
  340: 'BBF TR-069 管理服务器',
  341: 'GEM Port Network CTP PM',
  347: 'IPv6 主机配置',
  349: 'Power over Ethernet Control (PoE)',
  65307: 'ZTE 射频私有 ME',
  65314: 'ZTE Wi-Fi VAP 私有配置',
  65315: 'ZTE Wi-Fi VAP 私有策略',
  65320: 'ZTE PON/ANI 扩展 ME',
  65322: 'ZTE 指示灯私有控制 ME',
  65529: 'CTC 扩展能力 ME',
  65530: 'CTC LOID 认证 ME',
};

export const cls = (c, ...ch) => h('div', { class: c }, ...ch);
export const row = (g, ...ch) => h('div', { class: 'row', style: { gap: `${g}px`, flexWrap: 'wrap' } }, ...ch);
export const spr = (g, ...ch) => h('div', { class: 'spread', style: { gap: `${g}px`, flexWrap: 'wrap' } }, ...ch);
export const fld = (l, el, hint) => h('div', { class: 'field' }, h('label', null, l), el, hint ? h('small', { class: 'hint' }, hint) : null);
export const btn = (t, c, dis, onClick) => h('button', { type: 'button', class: c ? `btn ${c}` : 'btn', disabled: !!dis, onClick }, t);
export const dot = (t) => h('span', { class: `status-dot${t ? ` is-${t}` : ''}` });
export const inp = (o) => h('input', { class: 'input', ...o });

export const sel = (opts, val, dis) => {
  const s = h('select', { class: 'select', disabled: !!dis });
  const cur = String(val ?? '');
  for (const [v, l, d] of opts) {
    s.appendChild(h('option', { value: String(v), selected: String(v) === cur, disabled: !!d }, l));
  }
  if (cur && !opts.some(([v]) => String(v) === cur)) {
    s.appendChild(h('option', { value: cur, selected: true }, cur));
  }
  const optsList = Array.from(s.options || s.children || []);
  s.value = cur && optsList.some((o) => o.value === cur) ? cur : String(opts[0]?.[0] ?? '');
  return s;
};

export const kvList = (rows) =>
  h('dl', { class: 'kv-list' },
    ...rows.filter(Boolean).flatMap(([k, v, m]) => [h('dt', null, k), h('dd', m ? { class: 'mono' } : null, v)]));

export const metricTile = (label, value, sub, tone = '') =>
  h('div', { class: `subont-metric${tone ? ` is-${tone}` : ''}` },
    h('div', { class: 'subont-metric-label' }, label),
    h('div', { class: 'subont-metric-value' }, value),
    sub ? h('div', { class: 'subont-metric-sub' }, sub) : null
  );

export const nMac = (m) => String(m || '').trim().replace(/-/g, ':').toLowerCase();
export const nSn = (s) => String(s || '').trim().toUpperCase();
export const macOf = (n) => String(n?.al_mac || n?.mac || n?.br_mac || '').trim();
export const onuIdOf = (o, n) => {
  const raw = o?.onu_id ?? o?.['编号'] ?? n?.onu_id;
  if (raw === null || raw === undefined || raw === '') return null;
  const num = Number(raw);
  return Number.isFinite(num) && num >= 0 ? num : null;
};

export function isOltRxUnsupported(obj) {
  if (!obj || typeof obj !== 'object') return true;
  if (obj.olt_rx_supported === false) return true;
  const raw = obj.olt_rx_dbm ?? obj['主光口回光dBm'];
  if (raw === null || raw === undefined || raw === '') return true;
  const n = Number(raw);
  return !Number.isFinite(n) || n <= -39.9;
}

export function fmtOltRxText(obj, fallback = '未采样') {
  if (isOltRxUnsupported(obj)) return fallback;
  const raw = obj.olt_rx_dbm ?? obj['主光口回光dBm'];
  return `${Number(raw).toFixed(2)} dBm`;
}

export function fmtRateMbps(v) {
  const n = Number(v || 0);
  if (!Number.isFinite(n) || n <= 0) return '';
  if (n >= 9500) return '10G';
  if (n >= 4500) return '5G';
  if (n >= 2300) return '2.5G';
  if (n >= 950 && n <= 1050) return '1G';
  return `${Math.round(n)}M`;
}

export const finNum = (v) => (v !== null && v !== undefined && v !== '' && Number.isFinite(Number(v)) ? Number(v) : null);

export function normBandKey(raw) {
  const s = String(raw || '').trim().toLowerCase();
  if (s === '5gh') return '5gh';
  if (/6g|6\s*ghz|radio2|phy2/.test(s)) return '6g';
  if (/5g|5\s*ghz|radio1|phy1/.test(s)) return '5g';
  return '2g';
}

export function bandLabel(raw) {
  const k = normBandKey(raw);
  if (k === '5gh') return '5 GHz (高频)';
  return k === '6g' ? '6 GHz' : k === '5g' ? '5 GHz' : '2.4 GHz';
}

export function backhaulBadge(node, onu) {
  const raw = String(node?.backhaul_type || node?.backhaul || '').toLowerCase();
  const spd = fmtRateMbps(node?.link_tx_mbps || node?.tx_mbps || node?.link_rx_mbps || node?.rx_mbps);
  if (raw === 'fttr' || raw.includes('光') || (!raw && onu)) {
    return { tone: 'ok', label: `FTTR 光纤${spd ? ` · ${spd}` : ''}` };
  }
  if (/wireless|wifi|wlan|4addr|wds|11s|无线/.test(raw)) {
    const r = node?.link_rssi_dbm ?? node?.rssi;
    const okR = r != null && Number.isFinite(+r) && +r !== 0;
    return { tone: okR && +r < -75 ? 'warn' : 'info', label: `无线回程${okR ? ` · ${Math.round(+r)} dBm` : ''}` };
  }
  if (/eth|wired|ethernet|lan|有线/.test(raw)) {
    const bp = node?.backhaul_port ? `${String(node.backhaul_port).toUpperCase()} ` : '';
    return { tone: 'ok', label: `${bp}有线回程${spd ? ` · ${spd}` : ''}` };
  }
  return { tone: 'muted', label: raw && raw !== 'unknown' ? raw : '回程未知' };
}

export function protoBadge(node, onu) {
  const id = String(node?.proto_id || node?.protocol || '').trim();
  if (node?.protocol_label) return node.protocol_label;
  if (id && PROTO_LABELS[id]) return PROTO_LABELS[id];
  if (id) return id;
  if (onu) return 'ZTE FTTR';
  return 'EasyMesh';
}

export function omciStateMeta(onu, node) {
  const blocked = Boolean(onu?.blocked ?? node?.fttr_blocked);
  if (blocked) return { tone: 'danger', label: '已隔离' };
  const raw = String(onu?.omci_state || onu?.state || onu?.['状态'] || node?.fttr_state || '').trim();
  if (!raw) return null;
  if (/omci_synced|omci|已桥接/i.test(raw)) return { tone: 'ok', label: 'OMCI_SYNCED' };
  if (/o5|online|active|在线/i.test(raw)) return { tone: 'ok', label: raw || 'O5_ONLINE' };
  if (/o4|o3|o2|rang|discov|测距|认证/i.test(raw)) return { tone: 'info', label: raw };
  if (/rogue|isolat|block|阻断|隔离/i.test(raw)) return { tone: 'danger', label: '已隔离' };
  if (onu?.online === false || /offline|离线/i.test(raw)) return { tone: 'muted', label: '离线' };
  return { tone: 'info', label: raw };
}

export function extractFttrOnus(data) {
  const olt = data?.olt_live || null;
  for (const c of [olt?.['从光猫列表'], olt?.onus?.['从光猫列表'], data?.onus_live?.['从光猫列表'], data?.onus?.['从光猫列表'], olt?.onus, data?.onus]) {
    if (Array.isArray(c)) return c;
  }
  return [];
}

function normModelKey(s) {
  return String(s || '').toLowerCase().replace(/[^a-z0-9]/g, '');
}

export function matchOnuForNode(node, onus) {
  if (!node || !Array.isArray(onus) || !onus.length) return null;
  const nOnuId = onuIdOf(null, node);
  if (nOnuId != null) {
    const byId = onus.find((o) => onuIdOf(o, null) === nOnuId);
    if (byId) return byId;
  }
  const nodeSns = [nSn(node.gpon_sn), nSn(node.serial_number), nSn(node.sn)].filter(Boolean);
  if (nodeSns.length) {
    const bySn = onus.find((o) => {
      const osn = nSn(o.sn || o['序列号'] || o.serial);
      return osn && nodeSns.some((s) => s === osn || s.endsWith(osn) || osn.endsWith(s));
    });
    if (bySn) return bySn;
  }
  const al = nMac(macOf(node));
  if (al) {
    const byMac = onus.find((o) => nMac(o.al_mac || o.mac) === al);
    if (byMac) return byMac;
  }
  const isFttr = String(node.backhaul_type || node.backhaul || '').toLowerCase() === 'fttr'
    || String(node.proto_id || node.protocol || '').toLowerCase() === 'zte_oem'
    || String(node.backhaul_port || '').toLowerCase().startsWith('fttr');
  if (!isFttr) return null;
  const mk = normModelKey(node.model);
  if (mk) {
    const sameMdl = onus.filter((o) => normModelKey(o.model) === mk);
    if (sameMdl.length === 1) return sameMdl[0];
  }
  const onlineOnus = onus.filter((o) => o.online && !o.blocked);
  if (onlineOnus.length === 1 && node.online !== false) return onlineOnus[0];
  if (onus.length === 1) return onus[0];
  return null;
}

export function matchNodeForOnu(onu, nodes) {
  if (!onu || !Array.isArray(nodes) || !nodes.length) return null;
  const oid = onuIdOf(onu, null);
  const osn = nSn(onu.sn || onu['序列号'] || onu.serial);
  const omac = nMac(onu.al_mac || onu.mac);
  const subs = nodes.filter((n) => !/^(controller|master)$/i.test(String(n?.role || '')) && String(n?.backhaul_type || n?.backhaul || '').toLowerCase() !== 'root');
  if (oid != null) {
    const byId = subs.find((n) => onuIdOf(null, n) === oid);
    if (byId) return byId;
  }
  if (osn) {
    const bySn = subs.find((n) => {
      const sns = [nSn(n.gpon_sn), nSn(n.serial_number), nSn(n.sn)].filter(Boolean);
      return sns.some((s) => s === osn || s.endsWith(osn) || osn.endsWith(s));
    });
    if (bySn) return bySn;
  }
  if (omac) {
    const byMac = subs.find((n) => nMac(macOf(n)) === omac);
    if (byMac) return byMac;
  }
  const fttrSubs = subs.filter((n) =>
    String(n.backhaul_type || n.backhaul || '').toLowerCase() === 'fttr'
    || String(n.proto_id || n.protocol || '').toLowerCase() === 'zte_oem'
    || String(n.backhaul_port || '').toLowerCase().startsWith('fttr')
  );
  const mk = normModelKey(onu.model);
  if (mk) {
    const byMdl = fttrSubs.filter((n) => normModelKey(n.model) === mk);
    if (byMdl.length === 1) return byMdl[0];
  }
  if (fttrSubs.length === 1) return fttrSubs[0];
  return null;
}

export function assertApiOk(res, fallback) {
  if (!res || typeof res !== 'object') return res;
  if (res.ok === false) throw new Error(res.message || res.error || fallback);
  if (res.rpc_result?.ok === false) throw new Error(res.rpc_result.error || res.rpc_result.message || fallback);
  if (res.exit_code != null && Number(res.exit_code) !== 0) {
    throw new Error(res.message || res.error || `${fallback}（退出码 ${res.exit_code}）`);
  }
  return res;
}

export async function confirmAction(ctx, { title, warnTitle, message, confirmLabel = '确认执行', tone = 'warn', danger = true }) {
  if (typeof ctx.store?.confirm === 'function') {
    const ok = await ctx.store.confirm({ title, message: `${warnTitle ? `${warnTitle}：` : ''}${message}`, confirmLabel, danger });
    return Boolean(ok);
  }
  return new Promise((resolve) => {
    let settled = false;
    const done = (v) => {
      if (settled) return;
      settled = true;
      ctx.store.closeModal();
      resolve(v);
    };
    const cancelB = btn('取消', '', false, () => done(false));
    const okB = btn(confirmLabel, danger ? 'btn-danger' : 'btn-primary', false, () => done(true));
    ctx.store.openModal(
      title,
      cls('stack', alrt(tone, warnTitle || title, message)),
      row(8, cancelB, okB)
    );
  });
}

export async function runBusy(b, busyText, ro, fn) {
  const idle = b ? b.textContent : '';
  if (b) {
    b.disabled = true;
    b.textContent = busyText;
  }
  try {
    return await fn();
  } finally {
    if (b) {
      b.disabled = Boolean(ro);
      b.textContent = idle;
    }
  }
}

export function fmtHexId(v, width = 4) {
  if (v === null || v === undefined || v === '') return '--';
  if (typeof v === 'string' && /^0x/i.test(v.trim())) return `0x${v.trim().slice(2).toUpperCase()}`;
  const n = Number(v);
  if (!Number.isFinite(n)) return String(v);
  return `0x${n.toString(16).toUpperCase().padStart(width, '0')}`;
}
