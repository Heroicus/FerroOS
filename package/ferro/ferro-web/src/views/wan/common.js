// SPDX-License-Identifier: GPL-2.0-only
// FerroOS 6.5.0 Shared WAN Helpers, IPv6 Dual-Stack SSOT, Validators & Wide Dial-Log Drawer

import {
  h, clearEl, copyText, renderAlert, renderBadge, renderButton, renderPasswordToggle,
} from '../../lib/ui-kit.js';
import { SFP_CORE_MODES, SFP_EXPERT_MODES, ALL_SFP_MODES, sfpModeLabel } from '../../lib/port-modes.js';
import { syncUrlTab } from '../../lib/router.js';

export { clearEl, SFP_CORE_MODES, SFP_EXPERT_MODES, ALL_SFP_MODES, sfpModeLabel };

export const WAN_WRITE_TIMEOUT_MS = 60000;
export const IPV4_RE = /^(25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)(\.(25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)){3}$/;
export const MAC_RE = /^([0-9a-fA-F]{2}:){5}[0-9a-fA-F]{2}$/;

// Single Source of Truth for IPv6 option on PPPoE/DHCP WAN interfaces (OpenWrt ppp.sh AUTOIPV6 semantics):
// - 'auto' (or empty): sets AUTOIPV6=1 -> auto-spawns `<iface>_6` + odhcp6c for DHCPv6-PD (recommended without static wan6).
// - '1': base IPv6CP only, does NOT spawn `<iface>_6`; use ONLY alongside an active static `@<iface>` dhcpv6 companion (e.g. wan6).
// - '0': disables IPv6.
export const WAN_V6_MODES = [
  ['auto', '自动创建 _6 子接口获取 IPv6/PD（无独立 wan6 时推荐）'],
  ['1', '仅基础 IPv6（配合独立 wan6 接口使用，不创建 _6）'],
  ['0', '关闭 IPv6'],
];

export const WAN_V6_CONFLICT_WARN =
  '当前已存在启用的独立静态 IPv6 接口（如 wan6），改为自动创建 _6 将导致双 odhcp6c 冲突与前缀获取异常，建议保持「仅基础 IPv6（配合独立 wan6 接口使用）」。';

export const WAN_V6_NO_COMPANION_WARN =
  '当前未检测到启用的独立静态 IPv6 接口（如 wan6），选择「1（仅基础 IPv6）」不会自动创建 _6 子接口，将导致无法获取 DHCPv6-PD 前缀；建议改为「自动创建 _6 子接口获取 IPv6/PD」。';

export function hasActiveV6Companion(name, interfaces = [], hint = null) {
  if (typeof hint === 'boolean') return hint;
  const base = String(name || '').trim().toLowerCase();
  if (!base || !Array.isArray(interfaces)) return false;
  const target = `@${base}`;
  return interfaces.some((i) => {
    if (!i || typeof i !== 'object' || i.dynamic) return false;
    const nm = String(i.name || '').trim().toLowerCase();
    if (!nm || nm === base) return false;
    if (String(i.proto || '').trim().toLowerCase() !== 'dhcpv6') return false;
    if (i.disabled === true || i.disabled === '1') return false;
    if (i.auto === false || i.auto === '0') return false;
    const dev = String(i.config_device || i.device || '').trim().toLowerCase();
    return dev === target;
  });
}

export function defaultWanV6Mode(_name, hasCompanion = false) {
  return hasCompanion === true ? '1' : 'auto';
}

export function normalizeWanV6Value(raw, name = '', hasCompanion = false) {
  if (raw === false || raw === 0 || raw === '0') return '0';
  if (raw === true || raw === 1 || raw === '1') return '1';
  const s = String(raw || '').trim().toLowerCase();
  if (s === 'auto') return 'auto';
  return defaultWanV6Mode(name, hasCompanion);
}

export function syncWanTabUrl(tabId, routePath, ctx) {
  if (typeof ctx?.syncUrlTab === 'function') {
    return ctx.syncUrlTab(tabId ? String(tabId) : '');
  }
  try {
    return syncUrlTab(tabId, { route: routePath });
  } catch (_) {
    return '';
  }
}

export const mkIn = (val, ph, dis, extra = {}) => {
  const el = h('input', { class: 'input mono', value: val ?? '', placeholder: ph, disabled: dis, ...extra });
  el.value = String(val ?? '');
  return el;
};

export function resolveRouteTab(ctx, validTabs, fallback) {
  const stRoute = ctx?.store?.getState?.()?.route;
  const candidates = [];
  for (const raw of [typeof window !== 'undefined' ? window.location?.hash : '', stRoute?.hash]) {
    const hashStr = String(raw || '');
    const qIdx = hashStr.indexOf('?');
    if (qIdx >= 0) {
      try {
        const t = new URLSearchParams(hashStr.slice(qIdx + 1)).get('tab');
        if (t) candidates.push(t);
      } catch (_) {}
    }
  }
  if (stRoute?.tab) candidates.push(stRoute.tab);
  if (stRoute?.initialTab) candidates.push(stRoute.initialTab);
  for (const c of candidates) {
    const norm = String(c || '').trim().toLowerCase();
    if (validTabs.includes(norm)) return norm;
  }
  return fallback;
}

export const mkHead = (title, badge, right) => h(
  'div',
  { class: 'spread w-full' },
  badge ? h('div', { class: 'row' }, h('h3', null, title), badge) : h('h3', null, title),
  right || null
);

export const mkChoice = (sel, dis, onClick, title, desc, rightBadge, left = null) => h(
  'button',
  { type: 'button', disabled: dis, onClick, class: `forge-opt iface-choice${sel ? ' is-on' : ''}`, 'aria-pressed': String(sel) },
  left,
  h('div', { class: 'wan-choice-body' },
    h('div', { class: 't-sub' }, title),
    desc ? h('div', { class: 'hint wan-choice-desc' }, desc) : null),
  sel && rightBadge ? renderBadge('info', rightBadge) : null
);

export function mkSecret(has, ph, dis) {
  const input = h('input', {
    class: 'input mono', type: 'password',
    placeholder: has ? '已设置（留空保持不变）' : ph, disabled: dis,
  });
  const clearChk = h('input', { type: 'checkbox', class: 'apple-switch', disabled: dis });
  clearChk.addEventListener('change', () => {
    if (clearChk.checked) input.value = '';
    input.disabled = dis || clearChk.checked;
  });
  return {
    input, clearChk,
    node: h('div', { class: 'stack wan-tight-stack' },
      h('div', { class: 'input-action-row' }, input, renderPasswordToggle(input, 'btn btn-sm')),
      h('div', { class: 'spread' },
        renderBadge(has ? 'ok' : 'muted', has ? '已设置' : '未设置'),
        has ? h('label', { class: 'hint wan-inline-chk' }, clearChk, '清空已保存值') : null)),
  };
}

export function mkActionFoot(ctx, { label, busyLabel = '保存中…', cls = 'btn btn-primary', dis = false, errHost, errTitle = '操作失败', run }) {
  const btn = h('button', {
    type: 'button', class: cls, disabled: dis,
    onClick: async () => {
      if (errHost) clearEl(errHost);
      btn.disabled = true; btn.textContent = busyLabel;
      try {
        if ((await run()) === false) { btn.disabled = dis; btn.textContent = label; }
      } catch (err) {
        if (errHost) errHost.appendChild(renderErrorBox(errTitle, err));
        else ctx.store.toast(`${errTitle}：${err?.message || err}`, 'danger');
        btn.disabled = dis; btn.textContent = label;
      }
    },
  }, label);
  return h('div', { class: 'row' }, renderButton('取消', '', () => ctx.store.closeModal()), btn);
}

export function renderErrorBox(title, err, onRetry = null) {
  const msg = String(err?.message || err || '请求失败');
  if (typeof onRetry !== 'function') return renderAlert('danger', title, msg);
  return h('div', { class: 'alert alert-danger' },
    h('div', { class: 'spread' },
      h('div', null, h('strong', { class: 'alert-title' }, title), h('div', { class: 'alert-body' }, msg)),
      renderButton('重试', 'btn-sm btn-danger', onRetry)));
}

export function normMac(raw) {
  const s = String(raw || '').trim();
  if (!s) return '';
  return /^[0-9a-fA-F]{12}$/.test(s)
    ? s.toUpperCase().match(/.{2}/g).join(':')
    : s.replace(/-/g, ':').toUpperCase();
}

export function validUnicastMac(mac) {
  if (!mac) return true;
  if (!MAC_RE.test(mac)) return false;
  const hex = mac.replace(/:/g, '');
  return !/^0{12}$/.test(hex) && (parseInt(hex.slice(0, 2), 16) & 1) === 0;
}

export function isValidIpv4OrCidr(raw) {
  const s = String(raw || '').trim();
  if (!s) return false;
  const i = s.indexOf('/');
  if (i < 0) return IPV4_RE.test(s);
  const p = s.slice(i + 1);
  return IPV4_RE.test(s.slice(0, i)) && /^\d{1,2}$/.test(p) && Number(p) <= 32;
}

export const parseList = (v) => (
  Array.isArray(v) ? v.map((x) => String(x || '').trim()).filter(Boolean)
    : typeof v === 'string' ? v.split(/[\s,]+/).map((s) => s.trim()).filter(Boolean) : []
);

export const inRange = (v, lo, hi) => v !== '' && v != null && Number.isInteger(Number(v)) && Number(v) >= lo && Number(v) <= hi;

export function fmtIpv4(ip, mask) {
  if (!ip) return '';
  if (String(ip).includes('/')) return String(ip);
  if (mask && IPV4_RE.test(mask)) {
    let bits = 0, zero = false, ok = true;
    for (const o of mask.split('.').map(Number)) {
      for (let i = 7; i >= 0; i -= 1) {
        if ((o >> i) & 1) { if (zero) ok = false; bits += 1; } else zero = true;
      }
    }
    if (ok) return `${ip}/${bits}`;
  }
  return mask ? `${ip} (${mask})` : String(ip);
}

export function isDialWanLine(item) {
  const name = String(item?.logical_wan_id || item?.iface || item?.name || '').trim().toLowerCase();
  const proto = String(item?.proto || '').trim().toLowerCase();
  return Boolean(name && name.startsWith('wan') && name !== 'wan_bridge' && name !== 'wan6' && !name.endsWith('_6') && proto !== 'dhcpv6' && proto !== 'none');
}

const DIAL_ERR = {
  AUTH_TOPEER_FAILED: '宽带账号密码认证失败',
  AUTH_PEER_FAILED: '对端接入鉴权失败',
  AUTH_FAILED: '宽带账号或密码错误',
  PEER_NO_RESPONSE: '运营商宽带服务器无响应',
  PEER_NOT_RESPONDING: '运营商宽带服务器无响应',
  LOST_CARRIER: '物理链路中断',
  NO_CARRIER: '物理链路中断',
  LINK_DOWN: '物理网口未连接',
  DEVICE_CLAIM_FAILED: '物理口被其他接口占用',
  NOT_FOUND: '接口尚未注册',
  INTERFACE_NOT_FOUND: '接口尚未注册',
  USER_REQUEST: '链路已手动断开',
  NO_DEVICE: '底层物理口未就绪',
  CONNECT_FAILED: '拨号建链失败',
  NEGOTIATION_FAILED: '拨号协议协商失败',
  PEER_DEAD: '保活超时断线',
  TIMEOUT: '拨号协商超时',
  SESSION_TIMEOUT: '拨号会话超时断开',
  PADO_TIMEOUT: '宽带接入服务器发现超时',
  PADT_RECEIVED: '收到运营商断开指令',
  DISCONNECTED: '宽带连接已断开',
  ADMIN_DOWN: '接口已被停用',
  CONFLICTING_OPTIONS: '接口配置项冲突',
  INVALID_PARAMETERS: '拨号参数配置无效',
  PROTOCOL_NOT_SUPPORTED: '未启用该拨号协议',
};

export function parseErrors(raw) {
  const out = [];
  for (const item of Array.isArray(raw) ? raw : [raw]) {
    if (!item) continue;
    const isObj = typeof item === 'object';
    const code = String(isObj ? (item.code || item.error || item.message || '') : item).trim();
    if (!code) continue;
    const normCode = code.toUpperCase();
    const mapped = Object.hasOwn(DIAL_ERR, normCode) ? DIAL_ERR[normCode] : '';
    const fallbackMsg = isObj ? String(item.label || item.message || '').trim() : '';
    const label = mapped || (fallbackMsg && fallbackMsg !== code ? fallbackMsg : code);
    const detail = isObj && item.subsystem ? `${code} [${item.subsystem}]` : code;
    out.push({ code, text: label === code ? detail : `${label} (${detail})`, label, detail });
  }
  return out;
}

export function openConfirmModal(ctx, { title, summary, detail = '', body = null, confirmLabel = '确认执行', danger = true, onConfirm, onCancel = null }) {
  const okBtn = renderButton(confirmLabel, danger ? 'btn-danger' : 'btn-primary', async () => {
    okBtn.disabled = true;
    ctx.store.closeModal();
    if (onConfirm) await onConfirm();
  });
  const content = body
    ? h('div', { class: 'stack' }, renderAlert(danger ? 'danger' : 'warn', summary, detail), body)
    : renderAlert(danger ? 'danger' : 'warn', summary, detail);
  ctx.store.openModal(
    title,
    content,
    h('div', { class: 'row' }, renderButton('取消', '', () => { ctx.store.closeModal(); if (onCancel) onCancel(); }), okBtn)
  );
}

function extractDialLines(res) {
  if (!res) return [];
  if (Array.isArray(res.lines)) return res.lines.map(String);
  if (Array.isArray(res.logs)) return res.logs.map(String);
  if (Array.isArray(res.entries)) {
    return res.entries.map((e) => (typeof e === 'string' ? e : [e.ts || e.time, e.tag || e.daemon, e.message || e.text].filter(Boolean).join(' ')));
  }
  const t = res.log || res.output || res.text || '';
  return typeof t === 'string' && t ? t.split(/\r?\n/).filter((l) => l.trim()) : [];
}

export function openDialLogModal(ctx, ifaceName = '') {
  const clean = String(ifaceName || '').trim();
  const url = `/api/wan/dial-log${clean ? `?interface=${encodeURIComponent(clean)}` : ''}`;
  let all = [], onlyErr = false, loading = true, err = null;

  const badge = renderBadge('muted', '读取中…');
  const host = h('div', null);
  const search = mkIn('', '筛选（pppd / AUTH / PADT / IP）', false, { onInput: draw });
  const allB = h('button', { type: 'button', class: 'subtab active' }, '全部');
  const errB = h('button', { type: 'button', class: 'subtab' }, '仅异常');

  const isErr = (l) => /error|fail|auth_failed|timeout|terminated|padt|refused|no response|lost carrier|denied/i.test(l);
  const isOk = (l) => /local\s+ip|remote\s+ip|authentication succeeded|connected|interface .* is now up|primary dns/i.test(l);
  const filtered = () => {
    const kw = search.value.trim().toLowerCase();
    return all.filter((l) => (!onlyErr || isErr(l)) && (!kw || l.toLowerCase().includes(kw)));
  };

  for (const b of [allB, errB]) {
    b.addEventListener('click', () => {
      onlyErr = b === errB;
      allB.className = `subtab${!onlyErr ? ' active' : ''}`;
      errB.className = `subtab${onlyErr ? ' active' : ''}`;
      draw();
    });
  }

  function draw() {
    clearEl(host);
    if (loading) { badge.textContent = '读取中…'; host.appendChild(h('div', { class: 'empty-box' }, '正在采集拨号日志…')); return; }
    if (err) { badge.textContent = '失败'; host.appendChild(renderErrorBox('无法读取拨号日志', err, load)); return; }
    const items = filtered();
    badge.textContent = `${items.length}/${all.length} 行`;
    if (!items.length) {
      host.appendChild(renderAlert('info', all.length ? '无匹配行' : '暂无拨号记录', all.length ? '请清空筛选关键词。' : '近期尚无拨号连接事件。'));
      return;
    }
    host.appendChild(h('pre', { class: 'code-block log-scroll dial-log-pre' },
      ...items.map((l) => h('div', { class: isErr(l) ? 't-danger' : isOk(l) ? 't-ok' : '' }, l))));
  }

  async function load() {
    loading = true; err = null; draw();
    try {
      const res = await ctx.api.get(url);
      if (res?.ok === false) throw new Error(res.message || res.error || '无有效日志');
      all = extractDialLines(res);
    } catch (e) { err = e; }
    finally { loading = false; draw(); }
  }

  const root = h('div', { class: 'stack' },
    h('div', { class: 'spread' },
      h('div', { class: 'subtabs' }, allB, errB),
      h('div', { class: 'row row-sm' }, badge, renderButton('复制', 'btn-sm', () => copyText(ctx, filtered().join('\n'), '日志已复制')))),
    search, host);

  ctx.store.openDrawer(clean ? `拨号日志 · ${clean.toUpperCase()}` : '宽带拨号日志', root, { subtitle: '宽带连接事件记录（已脱敏）', wide: true });
  return load();
}
