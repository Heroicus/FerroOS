// SPDX-License-Identifier: GPL-2.0-only
// FerroOS 6.2.0 Unified Wi-Fi 7 MLO Settings — Single Merged Shared Form + Side-by-Side Physical RF Panels

import {
  h,
  clearEl,
  patchChildren,
  isUserBusyIn,
  renderPasswordToggle,
  renderSelect,
  renderSwitchRow,
  renderAlert,
  renderBadge,
  renderCard,
  renderDataTable,
} from '../../lib/ui-kit.js';
import { normalizeTxPayload, isTxFailed } from '../../lib/api.js';
import { instrument } from '../../lib/workbench.js';
import { POWER_PRESETS, presetForTxpower, validateDbmValue, formatDbmLabel, maxTxpowerDbm } from './wifi-smart.js';

export function checkWirelessSave(res) {
  const tx = normalizeTxPayload(res);
  if (res?.ok === false || res?.saved === false || isTxFailed(tx) || ['rolled_back', 'reverted', 'expired'].includes(tx?.phase)) {
    throw new Error(tx?.detail || res?.message || res?.error || '无线配置未生效或已回滚');
  }
  if (tx?.pending || res?.confirm_required === true || res?.applied_live === false || res?.receipt?.runtime_applied === false) return true;
  if (res?.saved !== true && res?.ok !== true && tx?.phase !== 'confirmed') throw new Error('未收到有效的无线配置回执');
  return false;
}

const COUNTRY_OPTIONS = [
  ['CN', 'CN · 中国大陆'],
  ['PA', 'PA · 巴拿马（免 DFS · 高功率）'],
  ['HK', 'HK · 中国香港'],
  ['US', 'US · 美国'],
  ['JP', 'JP · 日本'],
  ['DE', 'DE · 德国'],
  ['GB', 'GB · 英国'],
  ['SG', 'SG · 新加坡'],
  ['TW', 'TW · 中国台湾'],
  ['AU', 'AU · 澳大利亚'],
];
const HTMODE_2G = [
  ['EHT40', '40 MHz (Wi-Fi 7)'],
  ['EHT20', '20 MHz (Wi-Fi 7)'],
  ['HE40', '40 MHz (Wi-Fi 6)'],
  ['HE20', '20 MHz (Wi-Fi 6)'],
  ['HT40', '40 MHz (Wi-Fi 4)'],
  ['HT20', '20 MHz (Wi-Fi 4)'],
];
const HTMODE_5G = [
  ['EHT160', '160 MHz (Wi-Fi 7)'],
  ['EHT80', '80 MHz (Wi-Fi 7)'],
  ['EHT40', '40 MHz (Wi-Fi 7)'],
  ['EHT20', '20 MHz (Wi-Fi 7)'],
  ['HE160', '160 MHz (Wi-Fi 6)'],
  ['HE80', '80 MHz (Wi-Fi 6)'],
  ['HE40', '40 MHz (Wi-Fi 6)'],
  ['VHT80', '80 MHz (Wi-Fi 5)'],
];
const MLO_HTMODE_2G = HTMODE_2G.filter(([v]) => v.startsWith('EHT'));
const MLO_HTMODE_5G = HTMODE_5G.filter(([v]) => v.startsWith('EHT'));
const ENC_OPTIONS = [
  ['sae', 'WPA3-SAE（推荐 · Wi-Fi 7）'],
  ['sae-compat', 'WPA2 / WPA3 兼容模式（Wi-Fi 7 RSN Override）'],
  ['sae-mixed', 'WPA2 / WPA3 混合（传统终端兼容）'],
  ['psk2', 'WPA2-PSK（智能家居兼容）'],
  ['none', '开放无密码（不加密）'],
];
const MLO_ENC_OPTIONS = [
  ['sae-mixed', 'WPA2/WPA3 混合模式（推荐 · 兼顾旧设备与全终端 MLO）'],
  ['sae', '纯 WPA3-SAE（高安全 · 兼容 iPhone / Wi-Fi 7）'],
  ['sae-compat', 'WPA2/WPA3 兼容模式（RSN Override · 老旧 IoT 兼容）'],
  ['owe', 'OWE 增强开放（无密码加密 · 支持 MLO）'],
];
const isValidMloEnc = (v) => MLO_ENC_OPTIONS.some(([opt]) => opt === v);
const ENC_SHORT = {
  sae: 'WPA3-SAE',
  'sae-compat': 'WPA2/WPA3 兼容 (RSN Override)',
  'sae-mixed': 'WPA2/WPA3 混合',
  psk2: 'WPA2-PSK',
  'psk-mixed': 'WPA/WPA2 混合',
  psk: 'WPA-PSK',
  owe: 'OWE 增强开放',
  none: '开放无密码',
};
const CH_5G = [36, 40, 44, 48, 52, 56, 60, 64, 100, 104, 108, 112, 116, 120, 124, 128, 132, 136, 140, 144, 149, 153, 157, 161, 165];

const dot = (t) => h('span', { class: `status-dot ${t ? `is-${t}` : ''}`.trim() });
const fld = (l, el) => h('div', { class: 'field' }, h('label', null, l), el);
const row = (gap, ...ch) => h('div', { class: 'row', style: { gap: `${gap}px`, flexWrap: 'wrap' } }, ...ch);
const pwdWrap = (inp, eye) => h('div', { style: { display: 'flex', gap: '8px', alignItems: 'center', width: '100%' } }, inp, eye);
const utf8Len = (s) => (typeof TextEncoder !== 'undefined' ? new TextEncoder().encode(String(s)).length : String(s).length);
const widthOf = (ht) => Number(String(ht || '').match(/(\d{2,3})$/)?.[1] || 80);
const buildSel = (opts, cur, dis = false, extra = null, attrs = null) =>
  renderSelect(opts, String(cur ?? '') || opts[0]?.[0] || '', { disabled: dis, ...attrs }, extra);

const unknownChannel = (v) => `信道 ${v}（请重新选择）`;

function setOpts(sel, opts, val) {
  if (!opts.some(([v]) => v === val)) opts.push([val, unknownChannel(val)]);
  patchChildren(
    sel,
    opts.map(([v, l]) => h('option', { value: String(v), 'data-key': String(v), selected: String(v) === String(val) }, l))
  );
  sel.value = String(val);
}

// Fixed-only 2.4G channels (ZERO 'auto' — prevents MT7993 single-wiphy ACS -EBUSY)
function ch2gOpts(country) {
  const max = country === 'US' || country === 'TW' ? 11 : 13;
  return Array.from({ length: max }, (_, i) => {
    const n = i + 1;
    const rec = n === 1 || n === 6 || n === 11 ? ' 推荐' : '';
    return [String(n), `${n} (${2407 + n * 5}MHz${rec})`];
  });
}

// Fixed-only 5G channels strictly constrained by real regulatory.db & bandwidth
function ch5gOpts(htmode, country = 'CN') {
  const w = widthOf(htmode);
  const cc = String(country || 'CN').toUpperCase();
  const nums = CH_5G.filter((n) => {
    if (cc === 'CN' && n >= 100 && n <= 144) return false;
    if (cc === 'JP' && n >= 149) return false;
    if (cc === 'AU' && (n === 120 || n === 124 || n === 128)) return false;
    if ((cc === 'DE' || cc === 'PA') && n === 144) return false;
    if (cc === 'BO' && !((n >= 52 && n <= 64) || (n >= 149 && n <= 161))) return false;
    if (w > 20 && n === 165) return false;
    if (cc === 'AU' && w > 20 && n === 116) return false;
    if ((cc === 'DE' || cc === 'PA') && w > 20 && n === 140) return false;
    if ((cc === 'DE' || cc === 'PA') && w >= 80 && (n === 132 || n === 136)) return false;
    if (w >= 160 && (cc === 'BO' || (cc === 'AU' && n >= 100) || n >= 132)) return false;
    return true;
  });
  return nums.map((n) => {
    const dfs = cc !== 'PA' && n >= 52 && n <= 144;
    const rec = w >= 160 || cc === 'JP' ? n === 36 : n === 36 || n === 149;
    return [String(n), `${n} (${5000 + n * 5}MHz${dfs ? ' DFS' : rec ? ' 推荐' : ''})`];
  });
}

function fix2gCh(raw, country) {
  const opts = ch2gOpts(country);
  const s = String(raw || '').trim();
  if (opts.some(([v]) => v === s)) return { value: s, adjusted: false, reason: '' };
  if (!s || s === 'auto' || s === '0') {
    return { value: '6', adjusted: true, reason: '双频单芯片须使用固定信道，已自动预选最优信道 6。' };
  }
  const fb = Number(s) > 11 ? '11' : '6';
  return { value: fb, adjusted: true, reason: `${country} 地区不支持 2.4G 信道 ${s}，已自动调整为信道 ${fb}。` };
}

function fix5gCh(raw, htmode, country = 'CN') {
  const w = widthOf(htmode);
  const cc = String(country || 'CN').toUpperCase();
  const opts = ch5gOpts(htmode, cc);
  const s = String(raw || '').trim();
  if (opts.some(([v]) => v === s)) {
    const n = Number(s);
    const reason =
      cc === 'PA'
        ? ''
        : w >= 160
          ? '160 MHz 超宽频包含雷达避让信道，生效需约 60 秒雷达避让检测（如需免等待可切 PA 地区）。'
          : n >= 52 && n <= 144
            ? '所选为雷达避让信道 (DFS)，生效需约 60 秒安静检测。'
            : '';
    return { value: s, adjusted: false, reason };
  }
  const pref = cc === 'BO' ? '149' : (w >= 160 || cc === 'JP' || cc === 'DE' ? '36' : '149');
  const fb = opts.some(([v]) => v === pref) ? pref : (opts[0]?.[0] || '36');
  if (s && s !== 'auto' && s !== '0') {
    return { value: fb, adjusted: true, reason: `${cc} / ${w} MHz 不支持信道 ${s}，已自动调整为合法信道 ${fb}。` };
  }
  const reason = `双频单芯片须使用固定信道，已自动预选信道 ${fb}。`;
  return { value: fb, adjusted: true, reason };
}

const normBand = (raw) => {
  const s = String(raw || '').trim().toLowerCase();
  if (s === '2g' || s === '2.4g' || s === '2.4ghz') return '2g';
  if (s === '5g' || s === '5ghz') return '5g';
  return '';
};

export function resolveRadios(radios) {
  const list = Array.isArray(radios) ? radios : [];
  const radio2g = list.find((r) => normBand(r?.band) === '2g') || list.find((r) => !normBand(r?.band) && r?.name === 'radio0') || null;
  const radio5g = list.find((r) => normBand(r?.band) === '5g') || list.find((r) => r !== radio2g && !normBand(r?.band) && r?.name === 'radio1') || null;
  return { radio2g, radio5g, radioMap: { r2g: radio2g?.name || '', r5g: radio5g?.name || '' } };
}

export function bandOf(item, rm = {}) {
  const dev = String(item?.device || '').trim();
  const role = String(item?.role || '').trim().toLowerCase();
  if (item?.mlo || item?.mld || dev.includes(',') || role === 'mlo' || role === 'third_party_mlo') return 'mlo';
  const explicitBand = normBand(item?.band);
  if (explicitBand) return explicitBand;
  if (rm?.r5g && dev === rm.r5g) return '5g';
  if (rm?.r2g && dev === rm.r2g) return '2g';
  if (dev.toLowerCase().includes('5g')) return '5g';
  if (dev.toLowerCase().includes('2g')) return '2g';
  return '2g';
}
const devOf = (k, rm) => (k === 'mlo' ? [rm.r2g || 'radio0', rm.r5g || 'radio1'].join(',') : k === '5g' ? (rm.r5g || 'radio1') : (rm.r2g || 'radio0'));
const bandBadge = (it, rm) => {
  const k = bandOf(it, rm);
  return renderBadge(k === '2g' ? 'ok' : 'info', k === 'mlo' ? '2.4G + 5G (MLO)' : k === '5g' ? '5 GHz' : '2.4 GHz');
};
const secRef = (it) => String(it?.uci_section || it?.section || it?.name || '').trim();
const isManagedMloRef = (it) => [it?.section, it?.uci_section, it?.name].some((v) => String(v || '').trim().toLowerCase() === 'zte_wifi7_mlo');
const isThirdPartyMloItem = (it, radioMap = {}) => {
  if (!it) return false;
  if (String(it.role || '').trim().toLowerCase() === 'third_party_mlo') return true;
  const multi = bandOf(it, radioMap) === 'mlo' || Boolean(it.mlo || it.mld || String(it.device || '').includes(','));
  return multi && !isManagedMloRef(it) && it.managed !== true;
};
const isZmeshAp = (it) => /^zmesh_ap_/i.test(secRef(it));
const isZmeshExt = (it) => /^zmesh_ext/i.test(secRef(it));
const isDefaultRadio = (it) => /^default_radio/i.test(secRef(it));
const matchesRef = (it, ref) => {
  const target = String(ref || '').trim();
  return Boolean(target && [secRef(it), it?.section, it?.uci_section, it?.name].some((v) => String(v || '').trim() === target));
};
const isNonPrimary = (it) => {
  const role = String(it?.role || '').trim().toLowerCase();
  if (role === 'third_party_mlo') return true;
  if (it?.is_primary === true || role === 'primary' || role === 'mlo' || isManagedMloRef(it) || it?.managed === true) return false;
  if (it?.readonly === true) return true;
  if (role === 'guest' || role === 'iot' || role === 'extra' || role === 'backhaul') return true;
  if (it?.is_primary === false) return true;
  const ref = secRef(it).toLowerCase();
  return Boolean(
    it?.isolate ||
    it?.network === 'guest' ||
    it?.network === 'iot' ||
    /(?:^|_)iot(?:_|$)|(?:^|_)guest(?:_|$)|(?:^|_)ext(?:_|$)|backhaul|^zmesh_ext/i.test(ref)
  );
};

function pickActiveFirst(list) {
  return (
    list.find((s) => !s.disabled && s.ap_enabled === true && isZmeshAp(s)) ||
    list.find((s) => !s.disabled && s.ap_enabled === true && isDefaultRadio(s)) ||
    list.find((s) => !s.disabled && s.ap_enabled === true) ||
    list.find((s) => !s.disabled && isZmeshAp(s)) ||
    list.find((s) => !s.disabled && isDefaultRadio(s)) ||
    list.find((s) => !s.disabled) ||
    list[0] ||
    null
  );
}

export function pickPrimarySsid(ssids, radioMap, band, mlo = null) {
  const list = (Array.isArray(ssids) ? ssids : []).filter((s) => bandOf(s, radioMap) === band);
  const hint = band === '5g' ? mlo?.primary_5g : mlo?.primary_2g;
  if (hint) {
    const byHint = list.find((s) => matchesRef(s, hint));
    if (byHint) return byHint;
  }
  const byFlag = list.filter((s) => s?.is_primary === true || String(s?.role || '').toLowerCase() === 'primary');
  if (byFlag.length) return pickActiveFirst(byFlag);
  const fallback = list.filter((s) => !isNonPrimary(s));
  return pickActiveFirst(fallback);
}

export function pickPrimaryMlo(_ssids, mloIfaces) {
  const list = (Array.isArray(mloIfaces) ? mloIfaces : []).filter(
    (s) => s && isManagedMloRef(s) && s.managed !== false && String(s.role || '').trim().toLowerCase() !== 'third_party_mlo'
  );
  return list.length ? pickActiveFirst(list) : null;
}

const fmtLive = (r) => {
  if (!r) return '未检出射频';
  const ch = r.active_channel && r.active_channel !== 'auto' ? `CH ${r.active_channel}` : r.channel && r.channel !== 'auto' ? `CH ${r.channel}` : '待定信道';
  return `${ch} · ${r.active_width_mhz ? `${r.active_width_mhz} MHz` : r.htmode || '--'}`;
};

export function resolveMlo(mlo, mloIfaces = []) {
  const hasStatus = Boolean(mlo && typeof mlo === 'object' && Object.keys(mlo).length > 0);
  const managed = mlo?.managed === true;
  const configured = Boolean(mlo?.configured);
  const active = Boolean(mlo?.active);
  const opPhase = String(mlo?.op_phase || '').trim().toLowerCase();
  const opTarget = String(mlo?.op_target || '').trim().toLowerCase();
  const opResult = String(mlo?.op_result || '').trim();
  const pending = mlo?.pending === true || opPhase === 'pending';
  const lastError = String(mlo?.last_error || '').trim();
  const warning = String(mlo?.warning || '').trim();
  const reason = String(mlo?.reason || '').trim();
  const restoreMode = String(mlo?.restore_mode || 'none').trim().toLowerCase() || 'none';
  const snapshotAvailable = typeof mlo?.snapshot_available === 'boolean' ? mlo.snapshot_available : restoreMode === 'snapshot';
  const credentialsChanged = mlo?.credentials_changed === true;
  const hasRequiredConfirmationsField = Array.isArray(mlo?.required_confirmations);
  const requiredConfirmations = hasRequiredConfirmationsField
    ? mlo.required_confirmations.map((x) => String(x || '').trim()).filter(Boolean)
    : [];
  const operationId = String(mlo?.operation_id || '').trim();
  const thirdParty = !managed && (configured || active || (Array.isArray(mloIfaces) && mloIfaces.length > 0));
  const canEnable = hasStatus && typeof mlo.can_enable === 'boolean' ? mlo.can_enable && !pending : false;
  const canDisable = hasStatus && typeof mlo.can_disable === 'boolean' ? mlo.can_disable && !pending : false;
  const links = mlo?.links != null && !Number.isNaN(Number(mlo.links)) ? Number(mlo.links) : active ? 2 : 0;
  const max = Math.max(2, Number(mlo?.max_links || mlo?.total_links || 2));

  const [tone, badgeText] = pending ? ['info', '正在切换中…']
    : managed ? (active && links >= 2 ? [lastError || warning ? 'warn' : 'ok', `MLO 双频合一已启用 · ${mlo?.ifname || 'zte-mld0'}`]
      : links === 1 ? ['warn', `单链路运行 (${links}/${max})`]
        : [lastError ? 'danger' : 'warn', `待就绪 (${links}/${max})`])
      : thirdParty ? ['warn', '非受管 MLD']
        : !hasStatus ? ['muted', '状态未获取']
          : (canEnable || requiredConfirmations.length > 0) ? ['muted', '独立分频模式']
            : lastError ? ['danger', '切换失败']
              : ['warn', '暂不可开启'];

  return {
    hasStatus, managed, thirdParty, configured, active, pending, supported: mlo?.supported === true,
    canEnable, canDisable, restoreMode, snapshotAvailable, credentialsChanged,
    requiredConfirmations, hasRequiredConfirmationsField,
    operationId, opTarget, opPhase, opResult, warning,
    links, max, lastError, reason, tone, badgeText,
  };
}

export function evaluateMloPoll({ expectMlo, res, ssidsRes = null, ssidFailed = false, expectedOpId = '' }) {
  const m = res?.wifi7_live?.mlo;
  if (!m || typeof m !== 'object' || !Object.keys(m).length) {
    return { done: true, ok: false, pending: false, status: 'unknown', error: '缺少 wifi7_live 状态，无法确认 MLO 切换结果' };
  }
  const liveOpId = String(m.operation_id || '').trim();
  const expId = String(expectedOpId || '').trim();
  if (expId && liveOpId !== expId) return { done: false, ok: false, pending: true, status: 'pending' };

  const phase = String(m.op_phase || '').trim().toLowerCase();
  const result = String(m.op_result || '').trim().toLowerCase();
  if (m.pending === true || phase === 'pending') return { done: false, ok: false, pending: true, status: 'pending' };

  const lastError = String(m.last_error || '').trim();
  if (lastError || phase === 'failed' || result === 'failed') {
    return { done: true, ok: false, pending: false, status: 'failed', error: lastError || String(m.reason || 'MLO 切换失败') };
  }

  const links = Number(m.links || 0);
  const checkEnabled = () => (m.managed === true && m.configured === true && m.active === true && links >= 2
    ? { done: true, ok: true, pending: false, status: 'ok' }
    : { done: true, ok: false, pending: false, status: 'failed', error: String(m.reason || `MLO 开启未就绪（active=${Boolean(m.active)}, links=${links}）`) });

  const checkDisabled = () => {
    if (m.managed === true || m.configured === true || m.active === true) {
      return { done: true, ok: false, pending: false, status: 'failed', error: String(m.reason || 'MLO 关闭后受管 MLD 仍在配置或运行中') };
    }
    if (ssidFailed || !Array.isArray(ssidsRes?.ssids)) {
      return { done: true, ok: false, pending: false, status: 'unknown', error: '无法读取热点列表，无法确认普通 2.4G / 5G 主热点已恢复' };
    }
    const { radioMap } = resolveRadios(res?.radios);
    const hasAp = (band, hint) => {
      const hSec = String(hint || '').trim();
      const ap = hSec
        ? ssidsRes.ssids.find((s) => bandOf(s, radioMap) === band && String(s?.uci_section || s?.section || '').trim() === hSec)
        : null;
      return Boolean(ap && !ap.disabled && ap.ap_enabled === true);
    };
    if (!String(m.primary_2g || '').trim() || !String(m.primary_5g || '').trim()) {
      return { done: true, ok: false, pending: false, status: 'unknown', error: '缺少主热点 section 标识 (primary_2g / primary_5g)，无法确认普通双频主热点已恢复' };
    }
    return hasAp('2g', m.primary_2g) && hasAp('5g', m.primary_5g)
      ? { done: true, ok: true, pending: false, status: 'ok' }
      : { done: true, ok: false, pending: false, status: 'failed', error: String(m.reason || 'MLO 已关闭，但普通 2.4G / 5G 主热点尚未全部就绪') };
  };

  if (expectMlo === true) return checkEnabled();
  if (expectMlo === false) return checkDisabled();
  if (m.managed === true && m.configured === true && m.active === true && links >= 2) return { done: true, ok: true, pending: false, status: 'ok' };
  if (m.managed === false && m.configured === false && m.active === false) return checkDisabled();
  return { done: true, ok: false, pending: false, status: 'unknown', error: String(m.reason || 'MLO 切换已结束，但当前状态仍需确认') };
}

function resolveMru(mruLive) {
  const m = mruLive?.mru || null;
  if (!m) return { supported: true, on: false, tone: 'muted', badgeText: '按需开启', reason: '宽频信道遇邻道干扰时自动绕开受扰子载波。' };
  const sup = m.supported !== false;
  const cfg = Boolean(m.configured);
  if (!sup) return { supported: false, on: false, tone: 'muted', badgeText: '不可用', reason: m.reason || '需先在 5G 频段启用 Wi-Fi 7 协议。' };
  if (m.pending) return { supported: true, on: cfg, tone: 'warn', badgeText: '待生效', reason: m.reason || '无线配置应用后生效。' };
  if (m.active === true) return { supported: true, on: true, tone: 'ok', badgeText: '已启用', reason: m.reason || '5G 宽频自动抗干扰已激活。' };
  if (m.active === false) return { supported: true, on: cfg, tone: cfg ? 'warn' : 'muted', badgeText: cfg ? '待激活' : '已关闭', reason: m.reason || '宽频自动打孔抗干扰已关闭。' };
  return { supported: true, on: cfg, tone: cfg ? 'warn' : 'muted', badgeText: cfg ? '待确认' : '默认', reason: m.reason || '沿用系统默认宽频抗干扰策略。' };
}

function buildTxPower(raw, dis, { band = '', liveDbm = null, getMaxDbm = null, onChanged = null } = {}) {
  const readCap = () => {
    const c = typeof getMaxDbm === 'function' ? Number(getMaxDbm()) : (band === '2g' ? 26 : 28);
    return Number.isFinite(c) ? Math.max(1, Math.min(28, Math.round(c))) : (band === '2g' ? 26 : 28);
  };
  let curMax = readCap();
  const clean = String(raw ?? 'auto').trim().toLowerCase() || 'auto';
  let curPreset = presetForTxpower(clean);
  let curVal = clean;
  if (curVal !== 'auto' && Number.isFinite(Number(curVal)) && Number(curVal) > curMax) {
    curVal = String(curMax);
    curPreset = presetForTxpower(curVal);
  }
  const initNum = curVal === 'auto' ? curMax : Math.min(curMax, Math.max(1, Math.round(Number(curVal) || curMax)));
  const r = {};

  const badgeEl = h('span', {
    ref: (el) => { r.badge = el; },
    class: 'badge badge-muted mono',
  }, formatDbmLabel(curVal, liveDbm, curMax));

  const customInLbl = h('label', { ref: (el) => { r.customInLbl = el; } }, `精确功率 (1–${curMax} dBm)`);
  const customRngLbl = h('label', { ref: (el) => { r.customRngLbl = el; } }, `滑动微调 (1 ← → ${curMax})`);

  const customIn = h('input', {
    ref: (el) => { r.customIn = el; },
    class: 'input mono',
    type: 'number',
    min: 1,
    max: curMax,
    step: 1,
    disabled: dis,
    placeholder: `1–${curMax} dBm`,
    value: String(initNum),
    'aria-label': `${band ? `${band.toUpperCase()} ` : ''}自定义发射功率 (dBm)`,
    onInput: () => {
      const inp = r.customIn || customIn;
      const rng = r.customRange || customRange;
      curMax = readCap();
      curPreset = 'custom';
      curVal = String(inp.value).trim();
      const n = Number(curVal);
      if (Number.isFinite(n) && n >= 1 && n <= curMax) rng.value = String(Math.round(n));
      sync();
      onChanged?.();
    },
  });
  const customRange = h('input', {
    ref: (el) => { r.customRange = el; },
    type: 'range',
    min: 1,
    max: curMax,
    step: 1,
    disabled: dis,
    value: String(initNum),
    style: { width: '100%', accentColor: 'var(--blue)' },
    onInput: () => {
      const inp = r.customIn || customIn;
      const rng = r.customRange || customRange;
      curMax = readCap();
      curPreset = 'custom';
      curVal = String(rng.value);
      inp.value = curVal;
      sync();
      onChanged?.();
    },
  });

  const customWrap = h('div', {
    ref: (el) => { r.customWrap = el; },
    class: 'grid-2',
    style: { display: curPreset === 'custom' ? 'grid' : 'none', alignItems: 'end', marginTop: '6px' },
  },
  h('div', { class: 'field' }, customInLbl, customIn),
  h('div', { class: 'field' }, customRngLbl, customRange));

  const pillRefs = [];
  const sync = () => {
    curMax = readCap();
    const bEl = r.badge || badgeEl;
    const cw = r.customWrap || customWrap;
    const inp = r.customIn || customIn;
    const rng = r.customRange || customRange;
    const inLbl = r.customInLbl || customInLbl;
    const rngLbl = r.customRngLbl || customRngLbl;
    inp.max = String(curMax);
    inp.placeholder = `1–${curMax} dBm`;
    rng.max = String(curMax);
    inLbl.textContent = `精确功率 (1–${curMax} dBm)`;
    rngLbl.textContent = `滑动微调 (1 ← → ${curMax})`;
    bEl.textContent = formatDbmLabel(curVal, liveDbm, curMax);
    cw.style.display = curPreset === 'custom' ? 'grid' : 'none';
    for (const item of pillRefs) {
      const btn = item.live || item.btn;
      const hit = item.id === curPreset;
      const overCap = item.dbm != null && item.dbm > curMax;
      btn.disabled = dis || overCap;
      btn.title = overCap ? `当前地区与信道上限为 ${curMax} dBm` : item.desc;
      btn.className = `scenario-pill${hit ? ' active' : ''}`;
      btn.setAttribute('aria-pressed', String(hit));
    }
  };

  const pillsBar = h('div', { class: 'scenario-pills', role: 'group', 'aria-label': '发射功率档位' },
    ...POWER_PRESETS.map((p) => {
      const overCap = p.dbm != null && p.dbm > curMax;
      const entry = { id: p.id, dbm: p.dbm, desc: p.desc, btn: null, live: null };
      const btn = h('button', {
        ref: (el) => { entry.live = el; },
        type: 'button',
        class: `scenario-pill${curPreset === p.id ? ' active' : ''}`,
        disabled: dis || overCap,
        'data-band-preset': band ? `${band}:${p.id}` : p.id,
        'aria-pressed': String(curPreset === p.id),
        title: overCap ? `当前地区与信道上限为 ${curMax} dBm` : p.desc,
        onClick: () => {
          curMax = readCap();
          if (dis || (p.dbm != null && p.dbm > curMax)) return;
          curPreset = p.id;
          if (p.id === 'custom') {
            const inp = r.customIn || customIn;
            const n = Math.min(curMax, Math.max(1, Math.round(Number(inp.value) || curMax)));
            inp.value = String(n);
            (r.customRange || customRange).value = String(n);
            curVal = String(n);
          } else {
            curVal = p.txpower;
            if (p.dbm != null) {
              (r.customIn || customIn).value = String(p.dbm);
              (r.customRange || customRange).value = String(p.dbm);
            }
          }
          sync();
          onChanged?.();
        },
      }, p.shortLabel);
      entry.btn = btn;
      pillRefs.push(entry);
      return btn;
    }));

  const el = h('div', { class: 'field' },
    h('div', { class: 'spread' }, h('label', null, '发射功率'), badgeEl),
    pillsBar,
    customWrap);

  return {
    el,
    syncLimit() {
      const nextMax = readCap();
      curMax = nextMax;
      const inp = r.customIn || customIn;
      const rng = r.customRange || customRange;
      if (curVal !== 'auto' && Number.isFinite(Number(curVal)) && Number(curVal) > nextMax) {
        curVal = String(nextMax);
        curPreset = presetForTxpower(curVal);
        inp.value = curVal;
        rng.value = curVal;
      } else if (Number.isFinite(Number(inp.value)) && Number(inp.value) > nextMax) {
        inp.value = String(nextMax);
        rng.value = String(nextMax);
      }
      sync();
    },
    read() {
      const cap = readCap();
      if (curPreset !== 'custom') {
        if (!curVal || curVal === 'auto') return { ok: true, value: 'auto' };
        const n = Number(curVal);
        return { ok: true, value: String(Number.isFinite(n) ? Math.min(cap, Math.max(1, Math.round(n))) : cap) };
      }
      const curIn = r.customIn || customIn;
      return validateDbmValue(curIn.value, cap);
    },
  };
}

function openExtraModal(ctx, { mode, item = null, radioMap, isReplay, onDone }) {
  const isEdit = mode === 'edit' && item;
  if (isEdit && (item.readonly === true || isThirdPartyMloItem(item, radioMap) || bandOf(item, radioMap) === 'mlo')) {
    ctx.store.toast('只读或 MLD 接口禁止通过通用热点编辑器修改', 'warn');
    return;
  }
  let tpl = isEdit ? (item.isolate ? 'guest' : 'standard') : 'guest';
  const ssidIn = h('input', { class: 'input', type: 'text', autocomplete: 'off', autocapitalize: 'none', spellcheck: 'false', maxlength: 32, disabled: isReplay, placeholder: '1–32 字节名称', value: isEdit ? item.ssid || '' : 'FerroOS-Guest' });
  const bandOpts = [['2g', `2.4 GHz (${radioMap.r2g} · 智能家居兼容)`], ['5g', `5 GHz (${radioMap.r5g} · 高速频段)`]];
  const bInit = isEdit ? bandOf(item, radioMap) : '2g';
  const bandSel = buildSel(bandOpts, bandOpts.some(([v]) => v === bInit) ? bInit : '2g', isReplay);
  const encSel = buildSel(ENC_OPTIONS, isEdit ? String(item.encryption || 'none') : 'sae-mixed', isReplay, (v) => ENC_SHORT[v] || v);
  const pwdIn = h('input', { class: 'input mono', type: 'password', autocomplete: 'new-password', maxlength: 63, disabled: isReplay, style: { flex: '1 1 0', minWidth: 0 }, placeholder: isEdit && item.has_key ? '留空保持原密码不变' : '8–63 字节无线密码' });
  const pwdLbl = h('label', null, '无线密码');
  const pwdF = h('div', { class: 'field' }, pwdLbl, pwdWrap(pwdIn, renderPasswordToggle(pwdIn)));
  const openW = renderAlert('warn', '开放无密码网络', '周边设备无需密码即可接入，建议同时开启下方无线终端隔离。');
  const hidC = h('input', { type: 'checkbox', class: 'apple-switch', checked: Boolean(isEdit && item.hidden), disabled: isReplay });
  const isoC = h('input', { type: 'checkbox', class: 'apple-switch', checked: Boolean(isEdit ? item.isolate : true), disabled: isReplay });
  const enC = h('input', { type: 'checkbox', class: 'apple-switch', checked: isEdit ? !item.disabled : true, disabled: isReplay });

  const syncEnc = () => {
    const open = encSel.value === 'none' || encSel.value === 'owe';
    pwdF.style.display = open ? 'none' : 'flex';
    openW.style.display = encSel.value === 'none' ? 'block' : 'none';
    pwdLbl.textContent = !open && (!isEdit || !item.has_key) ? '无线密码（必填 · 8–63 字节）' : '无线密码（留空保持不变）';
  };
  encSel.addEventListener('change', syncEnc);
  syncEnc();

  const tplWrap = h('div', { class: 'scenario-pills' });
  if (!isEdit) {
    const btns = [];
    for (const [id, lbl, fn] of [
      ['guest', '访客 Wi-Fi', () => { isoC.checked = true; bandSel.value = '2g'; encSel.value = 'sae-mixed'; if (!ssidIn.value.trim() || ssidIn.value === 'FerroOS-IoT') ssidIn.value = 'FerroOS-Guest'; }],
      ['iot', '智能家居专网 (2.4G WPA2)', () => { isoC.checked = false; bandSel.value = '2g'; encSel.value = 'psk2'; if (!ssidIn.value.trim() || ssidIn.value === 'FerroOS-Guest') ssidIn.value = 'FerroOS-IoT'; }],
      ['standard', '自定义附加网络', () => { isoC.checked = false; if (ssidIn.value === 'FerroOS-Guest' || ssidIn.value === 'FerroOS-IoT') ssidIn.value = ''; }],
    ]) {
      const b = h('button', { type: 'button', class: `scenario-pill ${tpl === id ? 'active' : ''}`.trim(), onClick: () => { tpl = id; btns.forEach((x) => { x.b.className = `scenario-pill ${x.id === tpl ? 'active' : ''}`.trim(); }); fn(); syncEnc(); } }, lbl);
      btns.push({ id, b });
      tplWrap.appendChild(b);
    }
  }

  const subB = h('button', { type: 'button', class: 'btn btn-primary', disabled: isReplay }, isEdit ? '保存更改' : '创建无线网络');
  subB.addEventListener('click', async () => {
    const ssid = ssidIn.value.trim();
    if (!ssid || utf8Len(ssid) > 32) return ctx.store.toast('请输入 1–32 字节的无线名称', 'warn');
    const enc = encSel.value;
    const open = enc === 'none' || enc === 'owe';
    const key = pwdIn.value;
    if (!open && (!isEdit || !item.has_key) && !key) return ctx.store.toast('加密网络必须填写 8–63 字节密码', 'warn');
    if (!open && key && (utf8Len(key) < 8 || utf8Len(key) > 63)) return ctx.store.toast('无线密码需在 8–63 字节之间', 'warn');

    const payload = {
      action: isEdit ? 'save' : 'create',
      ssid,
      device: devOf(bandSel.value, radioMap),
      band: bandSel.value,
      mlo: false,
      encryption: enc,
      hidden: hidC.checked,
      isolate: isoC.checked,
      guest: isoC.checked,
      network: isEdit ? item.network || 'lan' : 'lan',
      disabled: !enC.checked,
      enabled: enC.checked,
    };
    if (isEdit) {
      payload.section = secRef(item);
      payload.has_existing_key = Boolean(item.has_key);
      if (item.uci_section) payload.uci_section = item.uci_section;
      else payload.name = item.name;
    }
    if (!open && key) payload.key = key;

    subB.disabled = true;
    subB.textContent = isEdit ? '保存中…' : '创建中…';
    try {
      const res = await ctx.api.post('/api/wireless/ssids', payload, { timeoutMs: 60000 });
      if (res?.ok === false) throw new Error(res?.message || res?.error || '操作被拒绝');
      ctx.store.closeModal();
      ctx.store.toast(isEdit ? `已更新「${ssid}」` : `已创建「${ssid}」`, 'ok');
      if (onDone) await onDone();
    } catch (e) {
      ctx.store.toast(`操作失败：${e?.message || e}`, 'danger');
      subB.disabled = isReplay;
      subB.textContent = isEdit ? '保存更改' : '创建无线网络';
    }
  });

  ctx.store.openModal(
    isEdit ? `编辑无线网络 · ${item.ssid || item.name}` : '新建访客 / 智能家居独立 Wi-Fi',
    h(
      'div',
      { class: 'stack', style: { gap: '12px' } },
      !isEdit ? h('div', { class: 'spread', style: { flexWrap: 'wrap', gap: '8px' } }, h('span', { class: 'hint' }, '快捷模板'), tplWrap) : null,
      fld('无线名称 (SSID)', ssidIn),
      h('div', { class: 'grid-2' }, fld('工作频段', bandSel), fld('安全加密方式', encSel)),
      pwdF,
      openW,
      renderSwitchRow('隐藏无线网络名称', '不对外广播名称，需手动输入名称连接', hidC),
      renderSwitchRow('无线终端隔离', '禁止接入该热点的设备互相访问，保护内网隐私', isoC),
      renderSwitchRow('启用该无线网络', '关闭后保留配置并停止信号广播', enC)
    ),
    row(8, h('button', { type: 'button', class: 'btn', onClick: () => ctx.store.closeModal() }, '取消'), subB)
  );
}

function openDeleteModal(ctx, item, enabledCnt, radioMap, onDone) {
  if (!item.disabled && isZmeshAp(item)) {
    ctx.store.toast('Mesh 主用热点受保护，不可直接删除', 'warn');
    return;
  }
  const isActiveExt = !item.disabled && isZmeshExt(item);
  const delB = h('button', { type: 'button', class: 'btn btn-danger' }, '确认删除');
  delB.addEventListener('click', async () => {
    delB.disabled = true;
    delB.textContent = '删除中…';
    try {
      const res = await ctx.api.post(
        '/api/wireless/ssids',
        { action: 'delete', section: secRef(item), uci_section: item.uci_section || undefined, name: item.name, ssid: item.ssid || '' },
        { timeoutMs: 60000 }
      );
      if (res?.ok === false) throw new Error(res?.message || res?.error || '删除失败');
      ctx.store.closeModal();
      ctx.store.toast(`已删除「${item.ssid || item.name}」`, 'ok');
      if (onDone) await onDone();
    } catch (e) {
      ctx.store.toast(`删除失败：${e?.message || e}`, 'danger');
      delB.disabled = false;
      delB.textContent = '确认删除';
    }
  });
  ctx.store.openModal(
    isActiveExt ? '删除启用中的 Mesh 扩展网络' : '删除无线网络',
    h(
      'div',
      { class: 'stack', style: { gap: '12px' } },
      h('p', null, `确定删除无线网络「${item.ssid || item.name}」？当前已连设备将立即断开。`),
      row(8, h('span', { class: 'hint' }, '工作频段：'), bandBadge(item, radioMap)),
      isActiveExt
        ? renderAlert('warn', '启用中的 Mesh 扩展热点', `${secRef(item)} 由 Mesh 同步管理，删除后主路由及子节点将停止广播并断开已连设备。`)
        : null,
      !item.disabled && enabledCnt <= 1 ? renderAlert('warn', '最后一个启用中的热点', '删除后将无可用 Wi-Fi，请确认有线网口可管理。') : null
    ),
    row(8, h('button', { type: 'button', class: 'btn', onClick: () => ctx.store.closeModal() }, '取消'), delB)
  );
}

function openMloModal(ctx, { nextVal, has11r, mlo, mloState, primary2g, primary5g, onAccepted, onImmediate }) {
  const errHost = h('div', null);
  const alertHost = h('div', null);
  const extraHost = h('div', { class: 'stack', style: { gap: '10px' } });
  const reqSet = new Set(Array.isArray(mloState?.requiredConfirmations) ? mloState.requiredConfirmations : []);
  const enc2 = String(primary2g?.encryption || '').trim().toLowerCase();
  const enc5 = String(primary5g?.encryption || '').trim().toLowerCase();
  const show11rHint = nextVal && (Boolean(has11r) || reqSet.has('disable_80211r'));
  const credsDiffer = Boolean(
    primary2g && primary5g && (
      (primary2g.ssid && primary5g.ssid && primary2g.ssid !== primary5g.ssid) ||
      Boolean(primary2g.has_key) !== Boolean(primary5g.has_key)
    )
  );
  let showSourceBand = nextVal && (
    credsDiffer ||
    reqSet.has('select_source_band') ||
    /source_band|名称.*不同|密码.*不同|不一致/i.test(mloState?.reason || '')
  );
  const prefer2gSource = Boolean(!primary5g?.has_key && primary2g?.has_key);
  let sourceBand = prefer2gSource ? '2g' : '5g';
  let mloEncryption = enc2 === enc5 && isValidMloEnc(enc2) ? enc2 : 'sae-mixed';
  let keepCurrentCreds = true;
  const canRestoreSnapshot = Boolean(mloState?.snapshotAvailable);

  const drawAlert = () => {
    clearEl(alertHost);
    const node = nextVal
      ? renderAlert('info', '开启 Wi-Fi 7 MLO 双频融合', '开启后将自动调优双频射频与信道，合并为单一 Wi-Fi 7 MLO 入口，关闭时可无损恢复原配置。')
      : renderAlert('warn', '关闭 Wi-Fi 7 MLO', '关闭后恢复独立 2.4G / 5G 热点，终端将短暂重连。');
    alertHost.appendChild(node);
  };

  const drawExtras = () => {
    drawAlert();
    clearEl(extraHost);
    if (mloState?.warning) {
      extraHost.appendChild(renderAlert('warn', 'MLO 状态提醒', mloState.warning));
    }
    if (nextVal) {
      const encPick = buildSel(MLO_ENC_OPTIONS, mloEncryption, false);
      const oweHint = h('div', { class: 'hint', style: { display: mloEncryption === 'owe' ? 'block' : 'none' } }, 'OWE 增强开放模式无需密码，启用后将不设置无线密码并使用无密码加密连接。');
      encPick.addEventListener('change', () => {
        mloEncryption = encPick.value;
        oweHint.style.display = mloEncryption === 'owe' ? 'block' : 'none';
      });
      extraHost.appendChild(fld('安全加密模式', encPick));
      extraHost.appendChild(oweHint);
      if (showSourceBand) {
        const mkBandOpt = (val, title, subTxt) => {
          const r = h('input', { type: 'radio', name: 'mlo-source-band', value: val, checked: sourceBand === val, onChange: () => { sourceBand = val; } });
          return h('label', { class: 'soft-panel row rf-band-opt' }, r, h('div', null, h('div', { class: 'sub-head' }, title), h('div', { class: 'hint mono' }, subTxt)));
        };
        extraHost.appendChild(h('div', { class: 'stack', style: { gap: '6px' } },
          h('div', { class: 't-caption t-muted' }, '2.4G 与 5G 名称或密码不同，合并时采用：'),
          h('div', { class: 'row', style: { gap: '8px', flexWrap: 'wrap' } },
            mkBandOpt('5g', prefer2gSource ? '5 GHz 主热点' : '5 GHz 主热点（推荐）', primary5g?.ssid || '5 GHz 主热点'),
            mkBandOpt('2g', prefer2gSource ? '2.4 GHz 主热点（推荐）' : '2.4 GHz 主热点', primary2g?.ssid || '2.4 GHz 主热点'))));
      }
      if (show11rHint) {
        extraHost.appendChild(h('div', { class: 'hint' }, '将自动临时关闭 802.11r 快速漫游，关闭 MLO 后自动恢复。'));
      }
    } else if (canRestoreSnapshot) {
      const mkRestoreOpt = (val, title, desc) => {
        const r = h('input', { type: 'radio', name: 'mlo-restore-creds', value: String(val), checked: keepCurrentCreds === val, onChange: () => { keepCurrentCreds = val; } });
        return h('label', { class: 'soft-panel row rf-restore-opt' }, r, h('div', null, h('div', { class: 'sub-head' }, title), h('div', { class: 'hint' }, desc)));
      };
      extraHost.appendChild(h('div', { class: 'stack', style: { gap: '6px' } },
        h('strong', { class: 'sub-head' }, '关闭后凭据恢复策略：'),
        mloState?.credentialsChanged ? renderAlert('info', '检测到 MLO 期间凭据已变更', '可保留当前名称和密码拆回双频，或还原开启 MLO 前的旧配置快照。') : null,
        mkRestoreOpt(true, '保留当前 Wi-Fi 名称和密码拆回双频（推荐）', '若 MLO 期间修改过凭据，保留当前 SSID 与密码拆回双频；未修改则等效还原。'),
        mkRestoreOpt(false, '恢复开启 MLO 前的旧配置', '强制还原开启 MLO 前快照保存的原双频名称、密码与参数。')));
    } else if (mloState?.restoreMode === 'split') {
      extraHost.appendChild(renderAlert('info', '安全拆分模式', '当前无可用旧快照，将按当前名称和密码安全拆回独立 2.4G / 5G 热点。'));
    } else if (mloState?.restoreMode === 'legacy') {
      extraHost.appendChild(renderAlert('info', '旧版 MLO 兼容恢复', '将移除旧版 MLO 配置并核验原有双频主热点。'));
    }
  };
  drawExtras();

  const label = nextVal ? '确认开启 MLO' : '确认关闭 MLO';
  const okB = h('button', { type: 'button', class: `btn ${nextVal ? 'btn-primary' : 'btn-danger'}` }, label);
  okB.addEventListener('click', async () => {
    clearEl(errHost);
    okB.disabled = true;
    okB.textContent = '正在下发…';
    try {
      const body = { action: 'set_mlo', mlo: nextVal, enabled: nextVal };
      if (nextVal) {
        body.disable_80211r = true;
        body.upgrade_wpa3 = true;
        body.encryption = mloEncryption;
        if (showSourceBand) body.source_band = sourceBand;
      } else if (canRestoreSnapshot) {
        body.keep_current_creds = Boolean(keepCurrentCreds);
      } else if (mloState?.restoreMode === 'split') {
        body.keep_current_creds = true;
      }
      const res = await ctx.api.post('/api/wireless/radios', body, { timeoutMs: 60000 });
      if (res?.ok === false) throw new Error(res?.message || res?.error || '切换失败');
      ctx.store.closeModal();
      const pending = Boolean(res?.pending ?? res?.mlo?.pending);
      const opId = String(res?.operation_id || res?.mlo?.operation_id || '').trim();
      const opDeadlineSec = res?.mlo?.op_deadline_sec ?? res?.op_deadline_sec ?? null;
      if (pending) {
        ctx.store.toast(nextVal ? '已受理开启 MLO，正在后台切换并核验双链路…' : '已受理关闭 MLO，正在后台恢复分频热点…', 'info', 5000);
        if (onAccepted) onAccepted(nextVal, opId, opDeadlineSec);
      } else {
        ctx.store.toast(res?.message || (nextVal ? 'MLO 已处于开启状态' : 'MLO 已处于关闭状态'), 'ok', 4000);
        if (onImmediate) onImmediate();
      }
    } catch (e) {
      const msg = String(e?.message || e || '切换失败');
      const reqs = Array.isArray(e?.details?.required_confirmations) ? e.details.required_confirmations : [];
      if (nextVal && !showSourceBand && (reqs.includes('select_source_band') || /source_band|名称.*不同|密码.*不同|不一致/i.test(msg))) {
        showSourceBand = true;
        drawExtras();
      }
      errHost.appendChild(renderAlert('danger', e?.status === 409 ? '切换被拒绝 (409)' : '切换 MLO 失败', msg));
      okB.disabled = false;
      okB.textContent = label;
    }
  });

  ctx.store.openModal(
    nextVal ? '开启 Wi-Fi 7 MLO 双频融合' : '关闭 Wi-Fi 7 MLO 双频融合',
    h('div', { class: 'stack', style: { gap: '12px' } }, errHost, alertHost, extraHost, mlo?.ssid ? h('div', { class: 'hint mono' }, `融合网络：${mlo.ssid}`) : null),
    row(8, h('button', { type: 'button', class: 'btn', onClick: () => ctx.store.closeModal() }, '取消'), okB)
  );
}

function buildFlatSpectrumCard(ctx, { radio5g, radio2g, openByDefault, isReplay, onApply, channels, vs, onBusyChange = null }) {
  const r = {};
  const body = h('div', { class: 'stack', ref: (el) => { r.body = el; } });
  const scanBtn = h('button', { type: 'button', class: 'btn btn-sm', disabled: false, ref: (el) => { r.scanBtn = el; }, onClick: () => load() }, '采样信道环境');

  function fallbackRows() {
    const out = [];
    if (radio5g) out.push({ band: '5g', channel: radio5g.active_channel || radio5g.channel || null, htmode: radio5g.htmode, active_width_mhz: radio5g.active_width_mhz, noise_dbm: null, busy_pct: null });
    if (radio2g) out.push({ band: '2g', channel: radio2g.active_channel || radio2g.channel || null, htmode: radio2g.htmode, active_width_mhz: radio2g.active_width_mhz, noise_dbm: null, busy_pct: null });
    return out;
  }

  function paint(spec) {
    const hostEl = r.body || body;
    const apiRows = Array.isArray(spec?.channels) && spec.channels.length ? spec.channels : null;
    const rows = apiRows
      ? [...apiRows].sort((a, b) => (String(b.band || '').toLowerCase() === '5g' ? 1 : 0) - (String(a.band || '').toLowerCase() === '5g' ? 1 : 0))
      : fallbackRows();
    if (!rows.length) {
      patchChildren(hostEl, [h('div', { class: 'empty-box', 'data-key': 'spec-empty' }, spec?.telemetry_state === 'unsupported' ? '驱动不支持采样' : '暂未读取到无线射频信道环境信息。')]);
      return;
    }
    const grid = h('div', { class: 'dual-panel-grid rf-dual-grid', 'data-key': 'spec-grid' });
    for (const rowItem of rows) {
      const is5g = String(rowItem.band || '').toLowerCase() === '5g';
      const busy = rowItem.busy_pct != null && !Number.isNaN(Number(rowItem.busy_pct)) ? Number(rowItem.busy_pct) : null;
      const barCol = busy == null ? 'var(--muted)' : busy < 35 ? 'var(--green-dot)' : busy < 65 ? 'var(--amber-dot)' : 'var(--red-dot)';
      const bwTxt = rowItem.active_width_mhz ? `${rowItem.active_width_mhz} MHz` : rowItem.width_mhz ? `${rowItem.width_mhz} MHz` : rowItem.htmode || '--';
      const curCh = String(rowItem.channel || '');
      const band = is5g ? '5g' : '2g';
      const allowed = channels[band]?.() || [];
      const candidates = is5g ? ['149', '36'] : ['6', '11'];
      if (busy >= 50 && curCh === candidates[0]) candidates.reverse();
      const recCh = candidates.find((ch) => allowed.some(([v]) => v === ch));
      const unsupported = (rowItem.telemetry_state || spec?.telemetry_state) === 'unsupported';
      const missing = unsupported ? '驱动不支持采样' : spec ? '暂无读数' : vs.spectrumRequest ? '采样中…' : '待采样';

      grid.appendChild(
        h(
          'div',
          { class: 'metric-cell stack', 'data-key': is5g ? 'spec-5g' : 'spec-2g', style: { gap: '8px' } },
          h('div', { class: 'spread' },
            h('strong', { class: 'sub-head' }, is5g ? '5 GHz 空口环境' : '2.4 GHz 空口环境'),
            renderBadge(is5g ? 'info' : 'ok', `CH ${curCh || '--'} · ${bwTxt}`)),
          h('div', { class: 'grid-2' },
            h('div', null, h('span', { class: 't-micro t-muted' }, '环境底噪'), h('div', { class: 'mono t-body' }, rowItem.noise_dbm != null ? `${rowItem.noise_dbm} dBm` : missing)),
            h('div', null, h('span', { class: 't-micro t-muted' }, '空口繁忙度'), h('div', { class: 'mono t-body' }, busy != null ? `${busy}%` : missing))),
          busy != null
            ? h('div', { class: 'rf-busy-track' }, h('i', { class: 'rf-busy-fill', style: { width: `${Math.min(100, Math.max(0, busy))}%`, background: barCol } }))
            : null,
          onApply && recCh
            ? h('div', { class: 'spread' },
                h('span', { class: 'hint' }, `固定信道参考：CH ${recCh}`),
                h('button', { type: 'button', class: 'btn btn-sm', disabled: isReplay, onClick: () => onApply(band, recCh) }, `采用信道 ${recCh}`))
            : null
        )
      );
    }
    patchChildren(hostEl, [grid]);
  }

  async function load() {
    const btn = r.scanBtn || scanBtn;
    btn.disabled = true;
    btn.textContent = '采样中…';
    onBusyChange?.(true);
    try {
      vs.spectrumRequest ||= ctx.api.get('/api/wireless/spectrum');
      if (!vs.spectrumData) paint(null);
      const spec = await vs.spectrumRequest;
      vs.spectrumData = spec;
      paint(spec);
    } catch (e) {
      patchChildren(r.body || body, [renderAlert('danger', '读取信道环境失败', h('div', { class: 'spread' }, h('span', null, String(e?.message || e)), h('button', { type: 'button', class: 'btn btn-sm', onClick: load }, '重试')))]);
    } finally {
      vs.spectrumRequest = null;
      const doneBtn = r.scanBtn || scanBtn;
      doneBtn.disabled = false;
      doneBtn.textContent = '重新采样频谱';
      onBusyChange?.(false);
    }
  }

  if (vs.spectrumData) paint(vs.spectrumData);
  else if (openByDefault || vs.spectrumRequest) {
    vs.spectrumAutoFetched = true;
    load();
  } else paint(null);

  const card = renderCard(
    h('div', { class: 'spread', style: { width: '100%', flexWrap: 'wrap', gap: '10px' } },
      row(8, h('h3', null, '无线空口底噪与推荐信道'), renderBadge('muted', '参考值 · 非全频扫描')),
      scanBtn),
    body
  );
  card.setAttribute('data-key', 'spectrum-card');
  return { card, repaint: () => paint(vs.spectrumData) };
}

export async function renderRadiosTab(ctx, opts = {}) {
  const wrap = h('div', { class: 'stack' });
  const host = h('div', { class: 'stack air-desk' });
  const vs = ctx?.viewState ? (ctx.viewState.radios ||= {}) : {};

  const MLO_POLL_DEFAULT_MS = 40_000;
  const MLO_POLL_MAX_MS = 260_000;
  const MLO_POLL_INTERVAL_MS = 2000;
  let pollTimer = null;
  let refreshTimer = null;
  let pendingRetryCount = 0;
  let pollSeq = 0;
  let pollingActive = false;
  let pollStoppedOnTimeout = false;
  let transientErr = '';
  let timedOutBanner = '';
  let submitting = 0;
  let loading = false;
  let spectrumLoading = false;
  let disposed = false;
  const dirty = new Set();
  const edits = { '2g': 0, '5g': 0, mlo: 0 };
  const changed = (band) => { dirty.add(band); ++edits[band]; };
  const chHooks = {}, channels = {};
  let repaintSpectrum;
  const bandGrid = h('div', { class: 'dual-panel-grid rf-dual-grid', 'data-key': 'band-cards' });
  let hasRendered = false;
  let silentRetryUsed = false;
  let unsubSse = null;
  const bannerHost = h('div', null);
  wrap.appendChild(bannerHost);
  wrap.appendChild(host);

  const stopPoll = () => { pollSeq += 1; pollingActive = false; if (pollTimer) { clearTimeout(pollTimer); pollTimer = null; } };
  const stopAllTimers = () => {
    disposed = true;
    stopPoll();
    if (refreshTimer) { clearTimeout(refreshTimer); refreshTimer = null; }
    if (typeof unsubSse === 'function') {
      try { unsubSse(); } catch (_) {}
      unsubSse = null;
    }
  };
  wrap._cleanup = stopAllTimers;
  wrap._sseBusy = () => (
    pollingActive
    || Boolean(pollTimer)
    || Boolean(refreshTimer)
    || Boolean(timedOutBanner)
    || Boolean(transientErr)
    || submitting > 0
    || loading
    || spectrumLoading
    || dirty.size > 0
  );

  if (typeof ctx?.sse?.onTopic === 'function') {
    wrap._handlesSse = true;
    unsubSse = ctx.sse.onTopic('radios.delta', (payload) => {
      if (disposed) return;
      if (wrap._sseBusy() || isUserBusyIn(wrap, ctx)) return;
      if (payload && typeof payload === 'object') {
        ctx.api?.primeCache?.('/api/wireless/radios', payload, 5000);
      }
      loadAndRender({ silent: true });
    });
  }

  const setBanner = (node) => {
    patchChildren(bannerHost, node ? [node] : []);
  };
  const renderTimeoutBanner = () => renderAlert(
    'warn',
    'MLO 状态等待超时',
    h(
      'div',
      { class: 'spread', style: { gap: '10px', flexWrap: 'wrap' } },
      h('span', null, timedOutBanner),
      h('button', {
        type: 'button',
        class: 'btn btn-sm',
        onClick: () => {
          pollStoppedOnTimeout = false;
          timedOutBanner = '';
          transientErr = '';
          loadAndRender();
        },
      }, '重新检测')
    )
  );

  function scheduleSimpleRefresh(delayMs = 1500, silent = true) {
    if (disposed) return;
    if (refreshTimer) clearTimeout(refreshTimer);
    refreshTimer = setTimeout(() => {
      refreshTimer = null;
      if (wrap.isConnected) loadAndRender({ silent });
    }, delayMs);
  }

  function startMloPoll(target, opId = '', opDeadlineSec = null) {
    stopPoll();
    const normTarget = target === 'enable' || target === 'disable' ? target : 'unknown';
    const cleanId = String(opId || '').trim();
    const expectMlo = normTarget === 'enable' ? true : normTarget === 'disable' ? false : null;
    const startedAtMs = Date.now();
    const rawSec = Number(opDeadlineSec);
    const backendMs = Number.isFinite(rawSec) && rawSec > 1_000_000_000 ? Math.round(rawSec * 1000) : 0;
    const deadlineMs = backendMs > startedAtMs
      ? Math.min(startedAtMs + MLO_POLL_MAX_MS, backendMs)
      : startedAtMs + MLO_POLL_DEFAULT_MS;
    const totalSec = Math.max(1, Math.round((deadlineMs - startedAtMs) / 1000));
    const seq = pollSeq;
    pollingActive = true;
    pollStoppedOnTimeout = false;
    timedOutBanner = '';
    transientErr = '';

    const finishTimeout = async () => {
      stopPoll();
      pollStoppedOnTimeout = true;
      timedOutBanner = '配置较慢，请手动刷新查看';
      ctx.store.toast(timedOutBanner, 'warn', 6000);
      await loadAndRender();
    };

    const tick = (tried = 0) => {
      if (seq !== pollSeq) return;
      const elapsedSec = Math.max(0, Math.round((Date.now() - startedAtMs) / 1000));
      const label = normTarget === 'enable' ? '正在开启并核验 MLO…' : normTarget === 'disable' ? '正在关闭 MLO 并恢复双频…' : '正在核验 MLO 切换状态…';
      setBanner(renderAlert('info', label, `第 ${tried + 1} 次核验（已等待约 ${elapsedSec}/${totalSec} 秒）。`));
      const delay = Math.min(MLO_POLL_INTERVAL_MS, Math.max(0, deadlineMs - Date.now()));
      pollTimer = setTimeout(async () => {
        pollTimer = null;
        if (seq !== pollSeq || !wrap.isConnected) return;
        try {
          const res = await ctx.api.get('/api/wireless/radios');
          if (seq !== pollSeq || !wrap.isConnected) return;
          const liveMlo = res?.wifi7_live?.mlo;
          const livePhase = String(liveMlo?.op_phase || '').trim().toLowerCase();
          let ssidsRes = null;
          let ssidFailed = false;
          const needSsids = Boolean(
            liveMlo && !liveMlo.last_error && livePhase !== 'failed' && liveMlo.pending !== true && livePhase !== 'pending'
            && (expectMlo === false || (expectMlo === null && !liveMlo.managed && !liveMlo.configured && !liveMlo.active))
          );
          if (needSsids) {
            try { ssidsRes = await ctx.api.get('/api/wireless/ssids'); } catch (_) { ssidFailed = true; }
            if (seq !== pollSeq || !wrap.isConnected) return;
          }
          const ev = evaluateMloPoll({ expectMlo, res, ssidsRes, ssidFailed, expectedOpId: cleanId });
          if (ev.pending) {
            if (Date.now() >= deadlineMs) return finishTimeout();
            tick(tried + 1);
            return;
          }
          stopPoll();
          if (ev.ok) {
            transientErr = '';
            ctx.store.toast(expectMlo === true ? 'MLO 双链路已就绪' : expectMlo === false ? 'MLO 已关闭，普通双频主热点已恢复' : 'MLO 状态切换已完成', 'ok', 4500);
          } else {
            transientErr = ev.error || 'MLO 切换未达预期状态';
            ctx.store.toast(ev.status === 'unknown' ? transientErr : `MLO 切换失败：${transientErr}`, ev.status === 'unknown' ? 'warn' : 'danger', 7000);
          }
          await loadAndRender();
        } catch (_) {
          if (seq !== pollSeq || !wrap.isConnected) return;
          if (Date.now() >= deadlineMs) return finishTimeout();
          tick(tried + 1);
        }
      }, delay);
    };
    tick(0);
  }

  async function loadAndRender({ silent = false } = {}) {
    loading = true;
    try {
      stopPoll();
      if (refreshTimer) { clearTimeout(refreshTimer); refreshTimer = null; }
      const [radioRes, ssidRes, roamRes] = await Promise.allSettled([
        ctx.api.get('/api/wireless/radios'),
        ctx.api.get('/api/wireless/ssids'),
        ctx.api.get('/api/wireless/roaming'),
      ]);

      if (disposed || submitting > 0 || dirty.has('mlo')) return;
      if (radioRes.status === 'rejected') {
        const err = radioRes.reason;
        if ((silent || dirty.size) && hasRendered) {
          setBanner(renderAlert('warn', '无线配置正在重启同步中', h(
            'div',
            { class: 'spread', style: { gap: '10px', flexWrap: 'wrap' } },
            h('span', null, `暂时无法读取无线状态（${String(err?.message || err)}），页面已保留当前配置。`),
            h('button', { type: 'button', class: 'btn btn-sm', onClick: () => { silentRetryUsed = false; loadAndRender({ silent: true }); } }, '立即重试')
          )));
          if (!silentRetryUsed) {
            silentRetryUsed = true;
            scheduleSimpleRefresh(2500, true);
          }
          return;
        }
        patchChildren(host, [renderAlert('danger', '无法读取无线射频状态', h('div', { class: 'spread' }, h('span', null, String(err?.message || err)), h('button', { type: 'button', class: 'btn btn-sm', onClick: () => loadAndRender() }, '重试')))]);
        return;
      }

      silentRetryUsed = false;

      const nextNodes = [];
      const data = radioRes.value || {};
      const ssidFailed = ssidRes.status === 'rejected';
      const ssidsData = ssidRes.status === 'fulfilled' ? ssidRes.value || { ssids: [] } : { ssids: [] };
      const roamData = roamRes.status === 'fulfilled' ? roamRes.value || {} : {};
      if (ssidFailed) {
        const ssidAlert = renderAlert('warn', '热点列表读取失败', `${String(ssidRes.reason?.message || ssidRes.reason)}。已暂停热点写入以防误覆盖。`);
        ssidAlert.setAttribute('data-key', 'ssid-load-warn');
        nextNodes.push(ssidAlert);
      }

      const radios = Array.isArray(data.radios) ? data.radios : [];
      const ssids = Array.isArray(ssidsData.ssids) ? ssidsData.ssids : [];
      const { radio2g, radio5g, radioMap } = resolveRadios(radios);
      const isReplay = Boolean(ctx.api?.isReplayMode?.() || ctx.store?.getState?.()?.viewMode === 'replay');
      const mlo = data.wifi7_live?.mlo || ssidsData.wifi7_live?.mlo || {};
      const mloIfaces = ssids.filter((s) => bandOf(s, radioMap) === 'mlo');
      const mloState = resolveMlo(mlo, mloIfaces);
      const wifi7Supported = mlo?.supported !== false && data?.wifi_mlo_supported !== false;
      const mruState = resolveMru(data.mru_live || ssidsData.mru_live);
      const has11r = Boolean(roamData.ieee80211r)
        || mloState.requiredConfirmations.includes('disable_80211r')
        || /802\.11r|快速漫游/i.test(mloState.reason);
      const roamEnabled = roamData.enabled !== false;
      if (mloState.managed && dirty.size) return;

      if (timedOutBanner) {
        setBanner(renderTimeoutBanner());
      } else if (transientErr && transientErr !== mloState.lastError) {
        setBanner(renderAlert('danger', 'MLO 切换失败', transientErr));
      } else if (mloState.pending) {
        setBanner(renderAlert('info', '正在切换中…', '后台正在处理 MLO 状态切换，已暂停重复提交。'));
      } else {
        setBanner(null);
      }

      const renderMloAlerts = () => [
        mloState.lastError ? renderAlert('danger', 'MLO 上次操作失败', mloState.lastError) : null,
        mloState.warning ? renderAlert('warn', 'MLO 状态提醒', mloState.warning) : null,
        mloState.thirdParty ? renderAlert('warn', '检测到非本系统管理的 MLD', '当前存在第三方或手工创建的 MLD 接口；为防误覆盖，系统不会自动修改或删除它。') : null,
        !mloState.lastError && mloState.pending ? renderAlert('info', '正在切换中…', mloState.reason || '无线链路切换中，完成后自动更新。') : null,
      ].filter(Boolean);

      const buildMruRow = () => {
        const mr = {};
        const mruChk = h('input', {
          ref: (el) => { mr.chk = el; },
          type: 'checkbox',
          class: 'apple-switch',
          checked: mruState.on,
          disabled: isReplay || !mruState.supported,
          onChange: async () => {
            const chk = mr.chk || mruChk;
            const next = chk.checked;
            chk.disabled = true;
            submitting += 1;
            try {
              const r = await ctx.api.post('/api/wireless/radios', { action: 'set_mru', enabled: next, mru: next }, { timeoutMs: 60000 });
              if (r?.ok === false) throw new Error(r?.message || r?.error || '切换失败');
              ctx.store.toast(next ? '已开启 5 GHz 宽频抗干扰' : '已关闭 5 GHz 宽频抗干扰', 'ok');
              scheduleSimpleRefresh(0);
            } catch (e) {
              chk.checked = !next;
              ctx.store.toast(`切换抗干扰失败：${e?.message || e}`, 'danger');
            } finally {
              chk.disabled = isReplay || !mruState.supported;
              submitting = Math.max(0, submitting - 1);
            }
          },
        });
        return renderSwitchRow(row(8, h('span', null, '5 GHz 宽频抗干扰 (MRU)'), renderBadge(mruState.tone, mruState.badgeText)), mruState.reason, mruChk);
      };

      let extraSsids = [];
      let primaryMlo = null;
      const channel = r => Number(r?.active_channel) > 0 ? 'CH ' + r.active_channel : '—';
      const ssidsKnown = !ssidFailed && Array.isArray(ssidRes.value?.ssids);
      const appendReadings = () => {
        const inst = instrument('radios', '无线状态', [
          { label: '主网络 · 5 GHz', value: channel(radio5g) },
          { label: '主网络 · 2.4 GHz', value: channel(radio2g) },
          { label: '独立网络', value: ssidsKnown ? extraSsids.length + ' 个' : '—' },
        ]);
        inst.setAttribute('data-key', 'readings');
        nextNodes.push(inst);
      };

      if (mloState.managed) {
        // ====================================================================
        // MLO ENABLED: SINGLE MERGED SHARED NETWORK FORM + SIDE-BY-SIDE RF
        // ====================================================================
        primaryMlo = pickPrimaryMlo(ssids, mloIfaces, mlo);
        extraSsids = ssids.filter((s) => {
          if (primaryMlo && (s === primaryMlo || (s.mld && primaryMlo.mld && s.mld === primaryMlo.mld))) return false;
          if (s.disabled && isDefaultRadio(s) && primaryMlo && !primaryMlo.disabled) return false;
          return true;
        });
        appendReadings();

        const initCountry = radio5g?.country || radio2g?.country || 'CN';
        const initHt2 = MLO_HTMODE_2G.some(([v]) => v === radio2g?.htmode) ? radio2g.htmode : 'EHT40';
        const initHt5 = MLO_HTMODE_5G.some(([v]) => v === radio5g?.htmode) ? radio5g.htmode : 'EHT160';
        const s2 = fix2gCh(radio2g?.channel, initCountry);
        const s5 = fix5gCh(radio5g?.channel, initHt5, initCountry);
        const mr = {};

        const openDisableMlo = () => {
          if (dirty.size) return ctx.store.toast('请先保存无线设置，再切换 MLO', 'warn');
          if (!isReplay && !mloState.pending && mloState.canDisable) {
            openMloModal(ctx, {
              nextVal: false,
              has11r: false,
              mlo,
              mloState,
              onAccepted: (acceptedVal, opId, opDeadlineSec) => {
                if (mr.mloSw) mr.mloSw.disabled = true;
                startMloPoll(acceptedVal ? 'enable' : 'disable', opId, opDeadlineSec);
              },
              onImmediate: () => { timedOutBanner = ''; transientErr = ''; loadAndRender({ silent: true }); },
            });
          }
        };

        const mloSw = h('input', {
          ref: (el) => { mr.mloSw = el; },
          type: 'checkbox',
          class: 'apple-switch',
          checked: true,
          disabled: isReplay || mloState.pending || !mloState.canDisable,
          'aria-label': 'MLO 总开关',
          onChange: () => {
            if (mr.mloSw) mr.mloSw.checked = true;
            openDisableMlo();
          },
        });

        const mloTargetMissing = !primaryMlo;
        const mloEditDisabled = isReplay || ssidFailed || mloState.pending || mloTargetMissing;
        const bcSw = h('input', { ref: (el) => { mr.bcSw = el; }, type: 'checkbox', class: 'apple-switch', checked: primaryMlo ? !primaryMlo.disabled : false, disabled: mloEditDisabled });
        const ssidIn = h('input', { ref: (el) => { mr.ssidIn = el; }, class: 'input', type: 'text', autocomplete: 'off', autocapitalize: 'none', spellcheck: 'false', maxlength: 32, disabled: mloEditDisabled, placeholder: '统一无线名称 (1–32 字节)', value: primaryMlo?.ssid || mlo.ssid || '' });
        const pwdIn = h('input', { ref: (el) => { mr.pwdIn = el; }, class: 'input mono', type: 'password', autocomplete: 'new-password', maxlength: 63, disabled: mloEditDisabled, style: { flex: '1 1 0', minWidth: 0 }, placeholder: primaryMlo?.has_key ? '已设密码，留空保持不变' : '8–63 字节无线密码' });
        const pwdEye = renderPasswordToggle(pwdIn);
        const pwdLbl = h('label', { ref: (el) => { mr.pwdLbl = el; } }, primaryMlo?.has_key ? '无线密码（留空保持不变）' : '无线密码');
        const pwdField = h('div', { ref: (el) => { mr.pwdField = el; }, class: 'field' }, pwdLbl, pwdWrap(pwdIn, pwdEye));
        const rawMloEnc = String(primaryMlo?.encryption || mlo?.encryption || 'sae-mixed').trim().toLowerCase();
        const initMloEnc = isValidMloEnc(rawMloEnc) ? rawMloEnc : 'sae-mixed';
        const syncMloEnc = () => {
          const sel = mr.mloEncSel || mloEncSel;
          const pf = mr.pwdField || pwdField;
          const pi = mr.pwdIn || pwdIn;
          const pe = pwdEye.__ferroLive || pwdEye;
          const pl = mr.pwdLbl || pwdLbl;
          const isOwe = sel.value === 'owe';
          pf.style.display = isOwe ? 'none' : 'flex';
          pi.disabled = mloEditDisabled || isOwe;
          pe.disabled = mloEditDisabled || isOwe;
          if (isOwe) pi.value = '';
          pl.textContent = !isOwe && primaryMlo?.has_key ? '无线密码（留空保持不变）' : '无线密码';
        };
        const mloEncSel = buildSel(MLO_ENC_OPTIONS, initMloEnc, mloEditDisabled, null, {
          ref: (el) => { mr.mloEncSel = el; },
          onChange: syncMloEnc,
        });
        syncMloEnc();
        const hidChk = h('input', { ref: (el) => { mr.hidChk = el; }, type: 'checkbox', class: 'apple-switch', checked: Boolean(primaryMlo?.hidden), disabled: mloEditDisabled });

        const sync2 = () => {
          const c2 = mr.ch2Sel || ch2Sel;
          const ct = mr.ctrySel || ctrySel;
          const hh2 = mr.h2 || h2;
          const r = fix2gCh(c2.value, ct.value);
          setOpts(c2, ch2gOpts(ct.value), r.value);
          pwr2?.syncLimit?.();
          hh2.textContent = r.reason;
          hh2.style.color = r.adjusted ? 'var(--amber)' : 'var(--muted)';
        };
        const sync5 = () => {
          const c5 = mr.ch5Sel || ch5Sel;
          const t5 = mr.ht5Sel || ht5Sel;
          const ct = mr.ctrySel || ctrySel;
          const hh5 = mr.h5 || h5;
          const r = fix5gCh(c5.value, t5.value, ct.value);
          setOpts(c5, ch5gOpts(t5.value, ct.value), r.value);
          pwr5?.syncLimit?.();
          repaintSpectrum?.();
          hh5.textContent = r.reason;
          hh5.style.color = r.adjusted || r.reason ? 'var(--amber)' : 'var(--muted)';
        };

        const ctrySel = buildSel(COUNTRY_OPTIONS, initCountry, isReplay || mloTargetMissing, (v) => `${v} · 自定义地区`, {
          ref: (el) => { mr.ctrySel = el; },
          onChange: () => { sync2(); sync5(); },
        });
        const ch5Sel = buildSel(ch5gOpts(initHt5, initCountry), s5.value, isReplay || !radio5g || mloTargetMissing, unknownChannel, {
          ref: (el) => { mr.ch5Sel = el; },
          onChange: sync5,
        });
        const ht5Sel = buildSel(MLO_HTMODE_5G, initHt5, isReplay || !radio5g || mloTargetMissing, null, {
          ref: (el) => { mr.ht5Sel = el; },
          onChange: sync5,
        });
        const pwr5 = buildTxPower(radio5g?.txpower ?? 'auto', isReplay || !radio5g || mloTargetMissing, {
          band: '5g',
          liveDbm: radio5g?.live_txpower_dbm ?? radio5g?.txpower_dbm ?? null,
          getMaxDbm: () => maxTxpowerDbm('5g', (mr.ctrySel || ctrySel)?.value || initCountry, (mr.ch5Sel || ch5Sel)?.value || s5.value, (mr.ht5Sel || ht5Sel)?.value || initHt5),
          onChanged: () => changed('mlo'),
        });
        const h5 = h('div', { ref: (el) => { mr.h5 = el; }, class: 'hint', style: { color: s5.adjusted || s5.reason ? 'var(--amber)' : 'var(--muted)' } }, s5.reason);

        const ch2Sel = buildSel(ch2gOpts(initCountry), s2.value, isReplay || !radio2g || mloTargetMissing, null, {
          ref: (el) => { mr.ch2Sel = el; },
          onChange: sync2,
        });
        const ht2Sel = buildSel(MLO_HTMODE_2G, initHt2, isReplay || !radio2g || mloTargetMissing, null, {
          ref: (el) => { mr.ht2Sel = el; },
        });
        const pwr2 = buildTxPower(radio2g?.txpower ?? 'auto', isReplay || !radio2g || mloTargetMissing, {
          band: '2g',
          liveDbm: radio2g?.live_txpower_dbm ?? radio2g?.txpower_dbm ?? null,
          getMaxDbm: () => maxTxpowerDbm('2g', (mr.ctrySel || ctrySel)?.value || initCountry, (mr.ch2Sel || ch2Sel)?.value || s2.value, (mr.ht2Sel || ht2Sel)?.value || initHt2),
          onChanged: () => changed('mlo'),
        });
        const h2 = h('div', { ref: (el) => { mr.h2 = el; }, class: 'hint', style: { color: s2.adjusted ? 'var(--amber)' : 'var(--muted)' } }, s2.reason);

        channels['5g'] = () => ch5gOpts((mr.ht5Sel || ht5Sel).value, (mr.ctrySel || ctrySel).value);
        channels['2g'] = () => ch2gOpts((mr.ctrySel || ctrySel).value);
        chHooks['2g'] = (ch) => {
          const c2 = mr.ch2Sel || ch2Sel;
          const ct = mr.ctrySel || ctrySel;
          const hh2 = mr.h2 || h2;
          const r = fix2gCh(ch, ct.value);
          setOpts(c2, ch2gOpts(ct.value), r.value);
          pwr2?.syncLimit?.();
          changed('mlo');
          hh2.textContent = `已采用推荐固定信道 ${r.value}，点击保存生效。`;
          hh2.style.color = 'var(--blue)';
          ctx.store.toast(`2.4 GHz 已填入推荐信道 ${r.value}`, 'info');
        };
        chHooks['5g'] = (ch) => {
          const c5 = mr.ch5Sel || ch5Sel;
          const t5 = mr.ht5Sel || ht5Sel;
          const ct = mr.ctrySel || ctrySel;
          const hh5 = mr.h5 || h5;
          const r = fix5gCh(ch, t5.value, ct.value);
          setOpts(c5, ch5gOpts(t5.value, ct.value), r.value);
          pwr5?.syncLimit?.();
          changed('mlo');
          hh5.textContent = `已采用推荐固定信道 ${r.value}，点击保存生效。`;
          hh5.style.color = 'var(--blue)';
          ctx.store.toast(`5 GHz 已填入推荐信道 ${r.value}`, 'info');
        };

        const saveBtn = h('button', { ref: (el) => { mr.saveBtn = el; }, type: 'submit', class: 'btn btn-primary', disabled: mloEditDisabled }, '保存无线配置');
        const form = h(
          'form',
          {
            class: 'stack',
            style: { gap: '16px' },
            onInput: () => changed('mlo'),
            onChange: () => changed('mlo'),
            onSubmit: async (ev) => {
              ev.preventDefault();
              if (mloTargetMissing) {
                return ctx.store.toast('未定位到受管 MLD 热点记录，已阻止保存以防覆盖', 'warn');
              }
              const ssid = (mr.ssidIn || ssidIn).value.trim();
              if (!ssid || utf8Len(ssid) > 32) return ctx.store.toast('请输入 1–32 字节的统一无线名称', 'warn');
              const curEncSel = mr.mloEncSel || mloEncSel;
              const enc = isValidMloEnc(curEncSel.value) ? curEncSel.value : 'sae-mixed';
              const isOwe = enc === 'owe';
              const key = isOwe ? '' : (mr.pwdIn || pwdIn).value;
              if (!isOwe && !primaryMlo?.has_key && !key) return ctx.store.toast('MLO 无线网络必须设置 8–63 字节密码', 'warn');
              if (!isOwe && key && (utf8Len(key) < 8 || utf8Len(key) > 63)) return ctx.store.toast('无线密码需在 8–63 字节之间', 'warn');
              const p2 = pwr2.read();
              if (!p2.ok) return ctx.store.toast(`2.4 GHz：${p2.error}`, 'warn');
              const p5 = pwr5.read();
              if (!p5.ok) return ctx.store.toast(`5 GHz：${p5.error}`, 'warn');

              const country = (mr.ctrySel || ctrySel).value || 'CN';
              const curHt2 = (mr.ht2Sel || ht2Sel).value;
              const curHt5 = (mr.ht5Sel || ht5Sel).value;
              const ch2 = fix2gCh((mr.ch2Sel || ch2Sel).value, country).value;
              const ch5 = (mr.ch5Sel || ch5Sel).value;
              if (radio5g && !ch5gOpts(curHt5, country).some(([v]) => v === ch5)) {
                return ctx.store.toast('请按地区和频宽重新选择 5 GHz 信道', 'warn');
              }
              const radiosPatch = [];
              if (radio2g || radioMap.r2g) {
                if (!MLO_HTMODE_2G.some(([v]) => v === curHt2)) {
                  return ctx.store.toast('MLO 2.4 GHz 仅支持 Wi-Fi 7 EHT20 / EHT40 模式', 'warn');
                }
                radiosPatch.push({
                  name: radio2g?.name || radioMap.r2g,
                  band: '2g',
                  channel: ch2,
                  htmode: curHt2,
                  txpower: p2.value,
                  country,
                });
              }
              if (radio5g || radioMap.r5g) {
                if (!MLO_HTMODE_5G.some(([v]) => v === curHt5)) {
                  return ctx.store.toast('MLO 5 GHz 仅支持 Wi-Fi 7 EHT20 / EHT40 / EHT80 / EHT160 模式', 'warn');
                }
                radiosPatch.push({
                  name: radio5g?.name || radioMap.r5g,
                  band: '5g',
                  channel: ch5,
                  htmode: curHt5,
                  txpower: p5.value,
                  country,
                });
              }
              const curBc = Boolean((mr.bcSw || bcSw).checked);
              const payload = {
                action: 'save_mlo_unified',
                ssid,
                encryption: enc,
                hidden: Boolean((mr.hidChk || hidChk).checked),
                disabled: !curBc,
                enabled: curBc,
                country,
                radios: radiosPatch,
              };
              if (!isOwe && key) payload.key = key;

              const bcChanged = Boolean(primaryMlo) && Boolean(primaryMlo.disabled) !== !curBc;
              const sb = mr.saveBtn || saveBtn;
              if (sb.disabled) return;
              const rev = edits.mlo;
              sb.disabled = true;
              sb.textContent = '正在平滑下发配置…';
              submitting += 1;
              try {
                const res = await ctx.api.post('/api/wireless/radios', payload, { timeoutMs: 60000 });
                if (disposed) return;
                const pending = checkWirelessSave(res);
                transientErr = '';
                if (rev === edits.mlo) dirty.delete('mlo');
                ctx.store.toast(pending ? 'MLO 统一无线配置已提交，待确认' : bcChanged && !curBc ? '已关闭 MLO 广播，正在同步状态…' : 'MLO 统一无线配置已保存并生效', pending ? 'warn' : 'ok', 4000);
                scheduleSimpleRefresh(1500, true);
              } catch (e) {
                ctx.store.toast(`保存失败：${e?.message || e}`, 'danger');
              } finally {
                submitting = Math.max(0, submitting - 1);
                const doneBtn = mr.saveBtn || saveBtn;
                doneBtn.disabled = mloEditDisabled;
                doneBtn.textContent = '保存无线配置';
              }
            },
          },
          ...renderMloAlerts(),
          mloTargetMissing
            ? renderAlert('warn', '未找到受管 MLD 热点详情', h('div', { class: 'spread', style: { gap: '10px', flexWrap: 'wrap' } }, h('span', null, '热点列表暂未返回受管 MLD 记录，已锁定保存按钮以防误覆盖。'), h('button', { type: 'button', class: 'btn btn-sm', onClick: () => loadAndRender() }, '重新核验')))
            : null,
          s2.adjusted || s5.adjusted
            ? renderAlert('warn', '请核对固定信道', `${[s5.adjusted ? `5G：${s5.reason}` : '', s2.adjusted ? `2.4G：${s2.reason}` : ''].filter(Boolean).join(' ')}`)
            : !mloState.active && mloState.reason
              ? renderAlert('warn', 'MLO 双链路尚未就绪', mloState.reason)
              : !mloState.canDisable && !mloState.pending && mloState.reason
                ? renderAlert('info', '当前暂不可关闭 MLO', mloState.reason)
                : null,

          // 1. Unified Shared MLO Settings Block (SSID, Encryption, Password, Roaming & Master Toggle appear ONCE)
          h(
            'div',
            { class: 'mlo-shared-box' },
            h(
              'div',
              { class: 'spread', style: { flexWrap: 'wrap', gap: '10px' } },
              h('div', { class: 'row', style: { gap: '8px', flexWrap: 'wrap' } },
                h('strong', { class: 'sub-head' }, '统一无线网络共用参数'),
                renderBadge('info', '5G + 2.4G 双频聚合共用'),
                renderBadge(roamEnabled ? 'ok' : 'muted', roamEnabled ? '无缝漫游 802.11k/v 已协同' : '漫游引导未开启'),
                ctx.store?.navigate
                  ? h('button', { type: 'button', class: 'btn btn-sm', onClick: () => ctx.store.navigate('wireless/roaming') }, '漫游阈值 →')
                  : null),
              h('label', { class: 'row t-body rf-sw-lbl', style: { cursor: mloEditDisabled ? 'not-allowed' : 'pointer' } }, '无线总广播', bcSw)
            ),
            h(
              'div',
              { class: 'form-grid' },
              fld('统一无线名称 (SSID)', ssidIn),
              fld('安全加密模式', mloEncSel),
              pwdField,
              fld('国家 / 地区码', ctrySel)
            ),
            h(
              'div',
              { class: 'dual-panel-grid' },
              renderSwitchRow('隐藏无线网络名称', '不广播无线名称，仅允许手动输入名称连接', hidChk),
              buildMruRow()
            )
          ),

          // 2. Side-by-Side Independent Physical RF Parameters ONLY (Left: 5G, Right: 2.4G; Zero duplicate SSID/Password/Encryption!)
          h(
            'div',
            { class: 'dual-panel-grid rf-dual-grid' },
            h(
              'div',
              { class: 'rf-band-col' },
              h('div', { class: 'rf-band-head' },
                row(7, dot(radio5g?.ap_enabled ? 'ok' : 'warn'), h('strong', { class: 'sub-head' }, '5G 射频独立参数')),
                renderBadge(radio5g?.ap_enabled ? 'info' : 'warn', `${fmtLive(radio5g)} · MLO 主高速链`)),
              h('div', { class: 'grid-2' },
                fld('固定信道', ch5Sel),
                fld('协议与频宽', ht5Sel)),
              pwr5.el,
              h5
            ),
            h(
              'div',
              { class: 'rf-band-col' },
              h('div', { class: 'rf-band-head' },
                row(7, dot(radio2g?.ap_enabled ? 'ok' : 'warn'), h('strong', { class: 'sub-head' }, '2.4G 射频独立参数')),
                renderBadge(radio2g?.ap_enabled ? 'ok' : 'warn', `${fmtLive(radio2g)} · MLO 广覆盖副链`)),
              h('div', { class: 'grid-2' },
                fld('固定信道', ch2Sel),
                fld('协议与频宽', ht2Sel)),
              pwr2.el,
              h2
            )
          ),
          h('div', { class: 'spread', style: { flexWrap: 'wrap', gap: '10px' } },
            h('span', { class: 'hint' }, '统一无线参数与双频物理射频一次原子提交生效（约 6–8 秒平滑重连）。'),
            saveBtn)
        );

        const mloCard = renderCard(
          h(
            'div',
            { class: 'spread', style: { width: '100%', flexWrap: 'wrap', gap: '10px' } },
            row(8, h('h3', null, 'Wi-Fi 7 MLO 统一无线网络'), renderBadge(mloState.tone, row(6, dot(mloState.tone === 'ok' ? 'ok' : 'warn'), mloState.badgeText))),
            row(10,
              h('label', { class: 'row t-body rf-sw-lbl', style: { cursor: isReplay || mloState.pending || !mloState.canDisable ? 'not-allowed' : 'pointer' } },
                mloState.pending ? '正在切换中…' : 'MLO 双频合一', mloSw))
          ),
          form
        );
        mloCard.setAttribute('data-key', 'mlo-unified-card');
        nextNodes.push(mloCard);
      } else {
        // ====================================================================
        // MLO DISABLED: 1-CLICK ENABLE HEADER + INDEPENDENT 5G / 2.4G CARDS
        // ====================================================================
        const primary2g = pickPrimarySsid(ssids, radioMap, '2g', mlo);
        const primary5g = pickPrimarySsid(ssids, radioMap, '5g', mlo);
        extraSsids = ssids.filter((s) => {
          if (s === primary2g || s === primary5g) return false;
          const band = bandOf(s, radioMap);
          if (s.disabled && isDefaultRadio(s) && ((band === '2g' && primary2g && !primary2g.disabled) || (band === '5g' && primary5g && !primary5g.disabled))) return false;
          return true;
        });
        appendReadings();

        const canOpenEnableModal = mloState.canEnable || mloState.requiredConfirmations.length > 0;
        const enDisabled = isReplay || mloState.pending || !canOpenEnableModal;
        const enBtnLabel = mloState.pending ? '正在切换中…' : '开启 Wi-Fi 7 MLO';
        const enRef = {};
        const enMloBtn = h(
          'button',
          {
            ref: (el) => { enRef.btn = el; },
            type: 'button',
            class: 'btn btn-primary',
            disabled: enDisabled,
            title: !canOpenEnableModal && mloState.reason ? mloState.reason : undefined,
            onClick: () => dirty.size ? ctx.store.toast('请先保存无线设置，再切换 MLO', 'warn') : openMloModal(ctx, {
              nextVal: true,
              has11r,
              mlo,
              mloState,
              primary2g,
              primary5g,
              onAccepted: (acceptedVal, opId, opDeadlineSec) => {
                const b = enRef.btn || enMloBtn;
                b.disabled = true;
                b.textContent = '正在切换中…';
                startMloPoll(acceptedVal ? 'enable' : 'disable', opId, opDeadlineSec);
              },
              onImmediate: () => { timedOutBanner = ''; transientErr = ''; loadAndRender({ silent: true }); },
            }),
          },
          enBtnLabel
        );

        const mloHint = mloState.pending
          ? '后台正在处理 MLO 切换，完成后将自动更新。'
          : mloState.thirdParty
            ? '当前检测到非本系统管理的 MLD 配置，已锁定自动开启以防覆写。'
            : canOpenEnableModal
              ? (has11r
                  ? '开启后将合并 5G 与 2.4G 为单一 Wi-Fi 7 MLO 统一无线网络（自动临时关闭互斥的 802.11r，关闭 MLO 后自动恢复）。'
                  : '开启后将自动调优双频射频与信道，合并为单一 Wi-Fi 7 MLO 统一无线网络，关闭时可无损还原原双频配置。')
              : (mloState.reason || '当前未满足 MLO 开启条件，暂不可开启。');

        const mloOffCard = renderCard(
          h('div', { class: 'spread', style: { width: '100%', flexWrap: 'wrap', gap: '10px' } },
            row(8, h('h3', null, 'Wi-Fi 7 MLO 双频合一'), renderBadge(mloState.tone, mloState.badgeText)),
            enMloBtn),
          h(
            'div',
            { class: 'stack', style: { gap: '10px' } },
            ...renderMloAlerts(),
            h('div', { class: 'hint' }, mloHint),
            buildMruRow()
          )
        );
        mloOffCard.setAttribute('data-key', 'mlo-off-card');
        nextNodes.push(mloOffCard);

        const ht2Opts = wifi7Supported ? HTMODE_2G : HTMODE_2G.filter(([v]) => !v.startsWith('EHT'));
        const ht5Opts = wifi7Supported ? HTMODE_5G : HTMODE_5G.filter(([v]) => !v.startsWith('EHT'));

        const renderBandCard = (bandKey, radio, pSsid) => {
          const is5g = bandKey === '5g';
          if (dirty.has(bandKey)) return bandGrid.children[is5g ? 0 : 1];
          const title = is5g ? '5 GHz 独立无线网络' : '2.4 GHz 独立无线网络';
          const initC = radio?.country || radio5g?.country || radio2g?.country || 'CN';
          const initHt = radio?.htmode || (is5g ? (wifi7Supported ? 'EHT160' : 'HE160') : (wifi7Supported ? 'EHT40' : 'HE40'));
          const san = is5g ? fix5gCh(radio?.channel, initHt, initC) : fix2gCh(radio?.channel, initC);
          const br = {};

          const bandHintFor = (reason, htVal, adjusted = false) => {
            const is40 = !is5g && /40[+-]?$/.test(String(htVal || ''));
            const noscan = is40 ? '2.4G 40 MHz 已开启频宽保持，避免受邻近信号干扰自动降回 20 MHz。' : '';
            const text = [reason, noscan].filter(Boolean).join(' ');
            const color = adjusted || reason ? 'var(--amber)' : is40 ? 'var(--blue)' : 'var(--muted)';
            return { text, color };
          };
          const initHint = bandHintFor(san.reason, initHt, san.adjusted);

          const enSw = h('input', {
            ref: (el) => { br.enSw = el; },
            type: 'checkbox',
            class: 'apple-switch',
            checked: radio ? !radio.disabled : false,
            disabled: isReplay || !radio,
            onChange: () => changed(bandKey),
          });
          const ssidIn = h('input', {
            ref: (el) => { br.ssidIn = el; },
            class: 'input', type: 'text', autocomplete: 'off', autocapitalize: 'none', spellcheck: 'false', maxlength: 32, disabled: isReplay || !radio || ssidFailed, placeholder: `${is5g ? '5G' : '2.4G'} 无线名称`, value: pSsid?.ssid || '',
          });
          const pwdIn = h('input', {
            ref: (el) => { br.pwdIn = el; },
            class: 'input mono', type: 'password', autocomplete: 'new-password', maxlength: 63, disabled: isReplay || !radio || ssidFailed, style: { flex: '1 1 0', minWidth: 0 }, placeholder: pSsid?.has_key ? '留空不改密码' : '8–63 字节无线密码',
          });
          const pwdF = h('div', { ref: (el) => { br.pwdF = el; }, class: 'field' }, h('label', null, pSsid?.has_key ? '无线密码（留空不改）' : '无线密码'), pwdWrap(pwdIn, renderPasswordToggle(pwdIn)));
          const syncP = () => {
            const sel = br.encSel || encSel;
            const pf = br.pwdF || pwdF;
            pf.style.display = sel.value === 'none' || sel.value === 'owe' ? 'none' : 'flex';
          };
          const encSel = buildSel(ENC_OPTIONS, pSsid ? String(pSsid.encryption || 'none') : 'sae-mixed', isReplay || !radio || ssidFailed, (v) => ENC_SHORT[v] || v, {
            ref: (el) => { br.encSel = el; },
            onChange: syncP,
          });
          syncP();

          const syncCh = () => {
            const cSel = br.chSel || chSel;
            const hSel = br.htSel || htSel;
            const ctSel = br.ctrySel || ctrySel;
            const hintEl = br.hEl || hEl;
            const r = is5g ? fix5gCh(cSel.value, hSel.value, ctSel.value) : fix2gCh(cSel.value, ctSel.value);
            setOpts(cSel, is5g ? ch5gOpts(hSel.value, ctSel.value) : ch2gOpts(ctSel.value), r.value);
            pwr?.syncLimit?.();
            repaintSpectrum?.();
            const hm = bandHintFor(r.reason, hSel.value, r.adjusted);
            hintEl.textContent = hm.text;
            hintEl.style.color = hm.color;
          };

          const ctrySel = buildSel(COUNTRY_OPTIONS, initC, isReplay || !radio, (v) => `${v} · 自定义地区`, {
            ref: (el) => { br.ctrySel = el; },
            onChange: syncCh,
          });
          const chSel = buildSel(is5g ? ch5gOpts(initHt, initC) : ch2gOpts(initC), san.value, isReplay || !radio, unknownChannel, {
            ref: (el) => { br.chSel = el; },
            onChange: syncCh,
          });
          const htSel = buildSel(is5g ? ht5Opts : ht2Opts, initHt, isReplay || !radio, (v) => v, {
            ref: (el) => { br.htSel = el; },
            onChange: syncCh,
          });
          const pwr = buildTxPower(radio?.txpower ?? 'auto', isReplay || !radio, {
            band: bandKey,
            liveDbm: radio?.live_txpower_dbm ?? radio?.txpower_dbm ?? null,
            getMaxDbm: () => maxTxpowerDbm(bandKey, (br.ctrySel || ctrySel)?.value || initC, (br.chSel || chSel)?.value || san.value, (br.htSel || htSel)?.value || initHt),
            onChanged: () => changed(bandKey),
          });
          const hEl = h('div', { ref: (el) => { br.hEl = el; }, class: 'hint', style: { color: initHint.color } }, initHint.text);

          channels[bandKey] = () => {
            const country = (br.ctrySel || ctrySel).value;
            return is5g ? ch5gOpts((br.htSel || htSel).value, country) : ch2gOpts(country);
          };
          chHooks[bandKey] = (ch) => {
            const cSel = br.chSel || chSel;
            const hSel = br.htSel || htSel;
            const ctSel = br.ctrySel || ctrySel;
            const hintEl = br.hEl || hEl;
            const r = is5g ? fix5gCh(ch, hSel.value, ctSel.value) : fix2gCh(ch, ctSel.value);
            setOpts(cSel, is5g ? ch5gOpts(hSel.value, ctSel.value) : ch2gOpts(ctSel.value), r.value);
            pwr?.syncLimit?.();
            changed(bandKey);
            hintEl.textContent = `已采用推荐信道 ${r.value}，点击保存生效。`;
            hintEl.style.color = 'var(--blue)';
            ctx.store.toast(`${title} 已填入推荐信道 ${r.value}`, 'info');
          };

          const saveB = h('button', { ref: (el) => { br.saveB = el; }, type: 'submit', class: 'btn btn-primary', disabled: isReplay || !radio }, `保存 ${is5g ? '5G' : '2.4G'} 设置`);
          const form = h(
            'form',
            {
              class: 'stack',
              onInput: () => changed(bandKey),
              onChange: () => changed(bandKey),
              onSubmit: async (ev) => {
                ev.preventDefault();
                if (!radio) return;
                const pv = pwr.read();
                if (!pv.ok) return ctx.store.toast(pv.error, 'warn');
                const ssid = (br.ssidIn || ssidIn).value.trim();
                const enc = (br.encSel || encSel).value;
                const open = enc === 'none' || enc === 'owe';
                const key = (br.pwdIn || pwdIn).value;
                if (!ssidFailed && (pSsid || key) && !ssid) {
                  return ctx.store.toast('无线名称不能为空', 'warn');
                }
                if (!ssidFailed && ssid) {
                  if (utf8Len(ssid) > 32) return ctx.store.toast('无线名称不能超过 32 字节', 'warn');
                  if (!open && !pSsid?.has_key && !key) return ctx.store.toast(`${title} 开启加密必须设密码`, 'warn');
                  if (!open && key && (utf8Len(key) < 8 || utf8Len(key) > 63)) return ctx.store.toast('密码需在 8–63 字节之间', 'warn');
                }
                const curHt = (br.htSel || htSel).value;
                const curCountry = (br.ctrySel || ctrySel).value || 'CN';
                const curCh = (br.chSel || chSel).value;
                const initRadioEnabled = !radio.disabled;
                const curEnabled = Boolean((br.enSw || enSw).checked);
                if (is5g && !ch5gOpts(curHt, curCountry).some(([v]) => v === curCh)) {
                  return ctx.store.toast('请按地区和频宽重新选择 5 GHz 信道', 'warn');
                }
                const safeCh = is5g ? curCh : fix2gCh(curCh, curCountry).value;

                const bandPayload = {
                  action: 'save_band',
                  name: radio.name,
                  device: radio.name,
                  band: radio.band || bandKey,
                  disabled: !curEnabled,
                  enabled: curEnabled,
                  channel: safeCh,
                  htmode: curHt,
                  txpower: pv.value,
                  country: curCountry,
                };

                if (!ssidFailed && ssid) {
                  const prevSsid = String(pSsid?.ssid || '').trim();
                  const prevEnc = String(pSsid?.encryption || 'none').trim();
                  const reviveDisabledSsidOnRadioEnable = Boolean(pSsid?.disabled && !initRadioEnabled && curEnabled);
                  const ssidChanged = !pSsid
                    || ssid !== prevSsid
                    || enc !== prevEnc
                    || (!open && Boolean(key))
                    || reviveDisabledSsidOnRadioEnable;
                  if (ssidChanged) {
                    const nextSsidDisabled = pSsid
                      ? (reviveDisabledSsidOnRadioEnable ? false : Boolean(pSsid.disabled))
                      : !curEnabled;
                    const sp = {
                      action: pSsid ? 'save' : 'create',
                      ssid,
                      device: radio.name,
                      band: bandKey,
                      mlo: false,
                      encryption: enc,
                      hidden: Boolean(pSsid?.hidden),
                      isolate: Boolean(pSsid?.isolate),
                      network: pSsid?.network || 'lan',
                      disabled: nextSsidDisabled,
                      enabled: !nextSsidDisabled,
                    };
                    if (pSsid) {
                      sp.section = secRef(pSsid);
                      sp.has_existing_key = Boolean(pSsid.has_key);
                      if (pSsid.uci_section) sp.uci_section = pSsid.uci_section;
                      else sp.name = pSsid.name;
                    }
                    if (!open && key) sp.key = key;
                    bandPayload.ssid_patch = sp;
                  }
                }

                const btn = br.saveB || saveB;
                if (btn.disabled) return;
                const rev = edits[bandKey];
                btn.disabled = true;
                btn.textContent = '保存中…';
                submitting += 1;
                try {
                  let rr;
                  try {
                    rr = await ctx.api.post('/api/wireless/radios', bandPayload, { timeoutMs: 60000 });
                  } catch (re) {
                    if (re?.status === 409 && re?.code === 'WIFI_BUSY') {
                      await new Promise((r) => setTimeout(r, 600));
                      if (disposed || !wrap.isConnected) return;
                      if (rev !== edits[bandKey]) return ctx.store.toast('配置已修改，未重试旧提交，请重新保存', 'warn');
                      rr = await ctx.api.post('/api/wireless/radios', bandPayload, { timeoutMs: 60000 });
                    } else {
                      throw re;
                    }
                  }
                  if (disposed) return;
                  const pending = checkWirelessSave(rr);
                  ctx.store.toast(`${title} ${pending ? '已提交，待确认' : '已保存并生效'}`, pending ? 'warn' : 'ok', 4000);
                  transientErr = '';
                  if (rev === edits[bandKey]) dirty.delete(bandKey);
                  scheduleSimpleRefresh(1500, true);
                } catch (e) {
                  ctx.store.toast(`保存失败：${e?.message || e}`, 'danger');
                } finally {
                  submitting = Math.max(0, submitting - 1);
                  const doneBtn = br.saveB || saveB;
                  doneBtn.disabled = isReplay || !radio;
                  doneBtn.textContent = `保存 ${is5g ? '5G' : '2.4G'} 设置`;
                }
              },
            },
            !radio
              ? h('div', { class: 'empty-box' }, `未检出 ${title} 硬件射频。`)
              : h(
                  'div',
                  { class: 'stack rf-band-form-body' },
                  san.adjusted ? renderAlert('warn', '请核对固定信道', san.reason) : null,
                  fld('无线名称 (SSID)', ssidIn),
                  h('div', { class: 'grid-2' },
                    fld('安全加密方式', encSel),
                    fld('国家 / 地区码', ctrySel)),
                  pwdF,
                  h('div', { class: 'grid-2' },
                    fld('固定信道', chSel),
                    fld('协议与频宽', htSel)),
                  pwr.el,
                  hEl,
                  h('div', { class: 'spread rf-band-foot' }, h('span', { class: 'hint mono' }, fmtLive(radio)), saveB)
                )
          );
          const card = renderCard(
            h('div', { class: 'spread', style: { width: '100%' } },
              row(8, dot(radio?.ap_enabled ? 'ok' : radio?.disabled ? '' : 'warn'), h('h3', null, title), renderBadge(is5g ? 'info' : 'ok', fmtLive(radio))),
              enSw),
            form,
            null,
            'rf-band-card'
          );
          card.setAttribute('data-key', `band-${bandKey}`);
          return card;
        };

        patchChildren(bandGrid, [
          renderBandCard('5g', radio5g, primary5g),
          renderBandCard('2g', radio2g, primary2g),
        ]);
        nextNodes.push(bandGrid);
      }

      // EXTRA / GUEST / IoT SSIDs
      const enabledCnt = ssids.filter((s) => !s.disabled).length;
      const extraCard = renderCard(
        h(
          'div',
          { class: 'spread', style: { width: '100%', flexWrap: 'wrap', gap: '10px' } },
          row(8, h('h3', null, `访客与智能家居独立网络 (${ssidsKnown ? extraSsids.length : '—'})`), mloState.managed ? renderBadge('muted', '独立 SSID · 不影响 MLO 主网') : null),
          h('button', { type: 'button', class: 'btn btn-primary', disabled: isReplay || ssidFailed, onClick: () => openExtraModal(ctx, { mode: 'create', radioMap, isReplay, onDone: () => loadAndRender({ silent: true }) }) }, '+ 新建访客 / 独立 Wi-Fi')
        ),
        renderDataTable(
          [
            { key: 'ssid', label: '无线名称', render: (r) => row(6, h('strong', null, r.ssid || '(未命名)'), isThirdPartyMloItem(r, radioMap) ? renderBadge('warn', '第三方 MLD · 只读') : null, r.hidden ? renderBadge('muted', '隐藏') : null, r.isolate || r.network === 'guest' ? renderBadge('warn', '终端隔离') : null) },
            { key: 'device', label: '频段', render: (r) => bandBadge(r, radioMap) },
            { key: 'encryption', label: '加密模式', render: (r) => ENC_SHORT[r.encryption] || r.encryption || '开放无密码' },
            { key: 'ap_enabled', label: '广播状态', render: (r) => row(6, dot(r.disabled ? '' : r.ap_enabled ? 'ok' : 'warn'), r.disabled ? '已停用' : r.ap_enabled ? '广播中' : '待就绪') },
            {
              key: 'actions',
              label: '操作',
              align: 'right',
              render: (r) => {
                if (isThirdPartyMloItem(r, radioMap)) {
                  return renderBadge('warn', '第三方 MLD · 只读');
                }
                const role = String(r.role || '').toLowerCase();
                const lockedPrimary = !r.disabled && (isZmeshAp(r) || role === 'mlo' || r.is_primary === true);
                const editLocked = isReplay || r.readonly === true || isManagedMloRef(r) || role === 'mlo';
                return h(
                  'div',
                  { class: 'row', style: { justifyContent: 'flex-end', gap: '6px' } },
                  h('button', { type: 'button', class: 'btn btn-sm', disabled: editLocked, title: editLocked && !isReplay ? '受管或只读热点不可通过通用编辑器修改' : undefined, onClick: () => openExtraModal(ctx, { mode: 'edit', item: r, radioMap, isReplay, onDone: () => loadAndRender({ silent: true }) }) }, '编辑'),
                  h('button', { type: 'button', class: 'btn btn-sm btn-danger', disabled: isReplay || lockedPrimary, title: lockedPrimary ? '主用 / 受管热点受保护，不可直接删除' : undefined, onClick: () => openDeleteModal(ctx, r, enabledCnt, radioMap, () => loadAndRender({ silent: true })) }, '删除')
                );
              },
            },
          ],
          extraSsids,
          mloState.managed ? '暂无附加独立网络；如需连接仅支持 2.4G WPA2 的老旧智能家电，可点击右上角新建。' : '暂无访客或附加独立网络，点击右上角即可创建。',
          { rowKey: (r) => secRef(r) || r.ssid || '' }
        )
      );
      extraCard.setAttribute('data-key', 'extra-ssids-card');
      nextNodes.push(extraCard);

      // FLAT SPECTRUM & CHANNEL RECOMMENDATION CARD (Zero <details>)
      const spectrum = buildFlatSpectrumCard(ctx, {
        radio5g, radio2g, isReplay, channels, vs,
        openByDefault: opts.openSpectrum || (typeof window !== 'undefined' && ctx.viewState && !vs.spectrumAutoFetched && !mloState.pending),
        onApply: (k, ch) => chHooks[k]?.(ch),
        onBusyChange: (b) => { spectrumLoading = b; },
      });
      repaintSpectrum = spectrum.repaint;
      nextNodes.push(spectrum.card);
      opts.openSpectrum = false;

      patchChildren(host, nextNodes);
      hasRendered = true;

      const isActiveMloOp = (mloState.opPhase === 'running' || mloState.opPhase === 'pending')
        && (mloState.opTarget === 'enable' || mloState.opTarget === 'disable')
        && Boolean(mloState.operationId);
      if (mloState.pending && isActiveMloOp && !pollStoppedOnTimeout) {
        pendingRetryCount = 0;
        startMloPoll(mloState.opTarget, mloState.operationId, mlo.op_deadline_sec);
      } else if (mloState.pending && mloState.opPhase !== 'running' && mloState.opPhase !== 'pending' && !pollStoppedOnTimeout) {
        if (pendingRetryCount < 8) {
          pendingRetryCount += 1;
          scheduleSimpleRefresh(2000, true);
        }
      } else {
        pendingRetryCount = 0;
      }
    } finally {
      loading = false;
    }
  }

  await loadAndRender();
  return wrap;
}
