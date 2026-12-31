// SPDX-License-Identifier: GPL-2.0-only
// FerroOS 6.2.0 Physical LAN/WAN Port VLAN Matrix (OpenWrt 25.12 DSA bridge-vlan + Class A 90s tx)

import {
  h, clearEl, isUserBusyIn, renderAlert, renderBadge, renderButton, renderCard, renderField,
  renderSelect, renderSwitchRow,
} from '../../lib/ui-kit.js';
import { normalizeTxPayload, isTxPending } from '../../lib/api.js';
import { WAN_WRITE_TIMEOUT_MS, mkHead, renderErrorBox } from './common.js';

export const MIN_VLAN_ID = 1;
export const MAX_VLAN_ID = 4094;
export const MAX_VLANS_PER_PORT = 16;
export const DEFAULT_MGMT_VLAN = 1;
export const DEFAULT_IPTV_VLAN = 43;

export const PORT_VLAN_MODES = [
  ['transparent', '透传'],
  ['access', 'Access'],
  ['trunk', 'Trunk'],
  ['hybrid', 'Hybrid'],
];

const MODE_SET = new Set(['transparent', 'access', 'trunk', 'hybrid']);

const isValidVid = (n) => Number.isInteger(n) && n >= MIN_VLAN_ID && n <= MAX_VLAN_ID;

const isFocused = (node) => typeof document !== 'undefined' && document.activeElement === node;

export function parseTaggedVlansInput(raw) {
  const items = Array.isArray(raw)
    ? raw.map((x) => String(x ?? '').trim()).filter(Boolean)
    : String(raw ?? '').split(/[\s,，;；]+/).map((s) => s.trim()).filter(Boolean);
  const seen = new Set();
  const invalid = [];
  for (const tok of items) {
    if (!/^\d+$/.test(tok)) {
      invalid.push(tok);
      continue;
    }
    const n = Number(tok);
    if (!isValidVid(n)) {
      invalid.push(tok);
      continue;
    }
    seen.add(n);
  }
  return {
    vlans: [...seen].sort((a, b) => a - b),
    invalid,
  };
}

export function buildSingleCableIptvPreset(ports, opts = {}) {
  const mgmtVlan = Number(opts.mgmtVlan ?? DEFAULT_MGMT_VLAN);
  const iptvVlan = Number(opts.iptvVlan ?? DEFAULT_IPTV_VLAN);
  const list = Array.isArray(ports) ? ports : [];
  const chosenTrunk = (opts.trunkPort && list.some((p) => p.port === opts.trunkPort))
    ? opts.trunkPort
    : (list.length ? list[list.length - 1].port : '');
  const iptvAccess = (opts.iptvAccessPort && opts.iptvAccessPort !== chosenTrunk && list.some((p) => p.port === opts.iptvAccessPort))
    ? opts.iptvAccessPort
    : '';
  return {
    vlan_filtering: true,
    mgmt_vlan: isValidVid(mgmtVlan) ? mgmtVlan : DEFAULT_MGMT_VLAN,
    ports: list.map((p) => {
      if (p.port === chosenTrunk) {
        return { ...p, mode: 'hybrid', pvid: mgmtVlan, tagged_vlans: [iptvVlan], taggedText: String(iptvVlan) };
      }
      if (iptvAccess && p.port === iptvAccess) {
        return { ...p, mode: 'access', pvid: iptvVlan, tagged_vlans: [], taggedText: '' };
      }
      return { ...p, mode: 'access', pvid: mgmtVlan, tagged_vlans: [], taggedText: '' };
    }),
  };
}

export function buildResetTransparentPreset(ports) {
  const list = Array.isArray(ports) ? ports : [];
  return {
    vlan_filtering: false,
    mgmt_vlan: DEFAULT_MGMT_VLAN,
    ports: list.map((p) => ({
      ...p,
      mode: 'transparent',
      pvid: DEFAULT_MGMT_VLAN,
      tagged_vlans: [],
      taggedText: '',
    })),
  };
}

export function validatePortVlanDraft(draft) {
  const reserved = new Set((draft?.reserved_vlans || []).map(Number));
  const mgmtVlan = Number(draft?.mgmt_vlan);
  if (!isValidVid(mgmtVlan)) {
    return { ok: false, error: `管理 VLAN ID 必须为 ${MIN_VLAN_ID}–${MAX_VLAN_ID} 整数`, lockoutRisk: false, untaggedMgmtCount: 0 };
  }
  if (reserved.has(mgmtVlan)) {
    return { ok: false, error: `管理 VLAN ${mgmtVlan} 为系统保留 VLAN，禁止使用`, lockoutRisk: false, untaggedMgmtCount: 0 };
  }

  const ports = Array.isArray(draft?.ports) ? draft.ports : [];
  if (!ports.length) {
    return { ok: false, error: '未检测到可配置的物理网口', lockoutRisk: false, untaggedMgmtCount: 0 };
  }

  const vf = Boolean(draft?.vlan_filtering);
  let untaggedMgmtCount = 0;

  for (const p of ports) {
    const mode = String(p.mode || 'transparent').toLowerCase();
    if (!MODE_SET.has(mode)) {
      return { ok: false, error: `端口 ${p.port} 的模式无效：${mode}`, lockoutRisk: false, untaggedMgmtCount };
    }
    if (!vf) continue;
    const pvid = Number(p.pvid);
    if ((mode === 'access' || mode === 'hybrid') && !isValidVid(pvid)) {
      return { ok: false, error: `端口 ${p.port} 的 PVID 必须为 ${MIN_VLAN_ID}–${MAX_VLAN_ID} 整数`, lockoutRisk: false, untaggedMgmtCount };
    }
    if (reserved.has(pvid) && (mode === 'access' || mode === 'hybrid')) {
      return { ok: false, error: `端口 ${p.port} 的 PVID ${pvid} 为系统保留 VLAN`, lockoutRisk: false, untaggedMgmtCount };
    }
    const parsed = p.taggedText !== undefined ? parseTaggedVlansInput(p.taggedText) : parseTaggedVlansInput(p.tagged_vlans);
    if ((mode === 'trunk' || mode === 'hybrid') && parsed.invalid.length > 0) {
      return { ok: false, error: `端口 ${p.port} 含无效 Tagged VLAN：${parsed.invalid.join(', ')}`, lockoutRisk: false, untaggedMgmtCount };
    }
    const tagged = (mode === 'trunk' || mode === 'hybrid') ? parsed.vlans : [];
    for (const vid of tagged) {
      if (reserved.has(vid)) {
        return { ok: false, error: `端口 ${p.port} 的 Tagged VLAN ${vid} 为系统保留 VLAN`, lockoutRisk: false, untaggedMgmtCount };
      }
    }

    if (mode === 'trunk') {
      if (!tagged.length) {
        return { ok: false, error: `端口 ${p.port} 为 Trunk 模式，请至少填写 1 个 Tagged VLAN`, lockoutRisk: false, untaggedMgmtCount };
      }
      if (tagged.length > MAX_VLANS_PER_PORT) {
        return { ok: false, error: `端口 ${p.port} Tagged VLAN 数量超出上限 (${MAX_VLANS_PER_PORT})`, lockoutRisk: false, untaggedMgmtCount };
      }
    } else if (mode === 'hybrid') {
      if (!tagged.length) {
        return { ok: false, error: `端口 ${p.port} 为 Hybrid 模式，请至少填写 1 个 Tagged VLAN`, lockoutRisk: false, untaggedMgmtCount };
      }
      if (tagged.includes(pvid)) {
        return { ok: false, error: `端口 ${p.port} 为 Hybrid 模式，Tagged VLAN 不能与 PVID (${pvid}) 重复`, lockoutRisk: false, untaggedMgmtCount };
      }
      if (1 + tagged.length > MAX_VLANS_PER_PORT) {
        return { ok: false, error: `端口 ${p.port} 总 VLAN 数量超出上限 (${MAX_VLANS_PER_PORT})`, lockoutRisk: false, untaggedMgmtCount };
      }
    }

    if (mode === 'transparent' || ((mode === 'access' || mode === 'hybrid') && pvid === mgmtVlan)) {
      untaggedMgmtCount += 1;
    }
  }

  const lockoutRisk = vf && untaggedMgmtCount === 0;
  return { ok: true, error: null, lockoutRisk, untaggedMgmtCount };
}

export function buildPortVlanPayload(draft, confirmRisky = false) {
  const vf = Boolean(draft?.vlan_filtering);
  const mgmtVlan = Number(draft?.mgmt_vlan || DEFAULT_MGMT_VLAN);
  const ports = (draft?.ports || []).map((p) => {
    const mode = vf ? String(p.mode || 'transparent').toLowerCase() : 'transparent';
    const parsed = p.taggedText !== undefined ? parseTaggedVlansInput(p.taggedText) : parseTaggedVlansInput(p.tagged_vlans);
    const tagged = vf && (mode === 'trunk' || mode === 'hybrid') ? parsed.vlans : [];
    const pvid = vf ? Number(p.pvid || mgmtVlan) : DEFAULT_MGMT_VLAN;
    return {
      port: p.port,
      mode,
      pvid,
      tagged_vlans: tagged,
    };
  });
  return {
    vlan_filtering: vf,
    mgmt_vlan: mgmtVlan,
    confirm_risky: Boolean(confirmRisky),
    ports,
  };
}

function summarizePortEffect(p, vf, mgmtVlan) {
  if (!vf || p.mode === 'transparent') {
    return vf ? `VLAN ${mgmtVlan} (u*)` : '全帧透传';
  }
  if (p.mode === 'access') {
    return `VLAN ${p.pvid} (u*)`;
  }
  const tags = (p.tagged_vlans || []).map((v) => `${v}(t)`).join(' · ');
  if (p.mode === 'trunk') {
    return tags ? `Tagged: ${tags}` : '待填 VLAN';
  }
  return `PVID ${p.pvid}(u*)${tags ? ` + ${tags}` : ''}`;
}

function cloneMatrixToDraft(data) {
  const mgmtVlan = Number(data?.mgmt_vlan || DEFAULT_MGMT_VLAN);
  return {
    bridge: data?.bridge || 'br-lan',
    vlan_filtering: Boolean(data?.vlan_filtering),
    mgmt_vlan: mgmtVlan,
    lan_device: data?.lan_device || 'br-lan',
    reserved_vlans: Array.isArray(data?.reserved_vlans) ? data.reserved_vlans.map(Number) : [],
    vlans: Array.isArray(data?.vlans) ? data.vlans : [],
    ports: (data?.ports || []).map((p) => {
      const tagged = Array.isArray(p.tagged_vlans) ? p.tagged_vlans.map(Number).filter(isValidVid) : [];
      return {
        port: p.port,
        label: p.label || String(p.port || '').toUpperCase(),
        speed_label: p.speed_label || '',
        max_mbps: Number(p.max_mbps || 0),
        carrier: p.carrier ?? null,
        operstate: p.operstate || 'unknown',
        speed_mbps: p.speed_mbps ?? null,
        mode: MODE_SET.has(p.mode) ? p.mode : 'transparent',
        pvid: Number(p.pvid || mgmtVlan),
        tagged_vlans: tagged,
        taggedText: tagged.join(', '),
      };
    }),
  };
}

function computeSnapshotKey(data) {
  if (!data || !Array.isArray(data.ports)) return '';
  return JSON.stringify({
    bridge: data.bridge || 'br-lan',
    vlan_filtering: Boolean(data.vlan_filtering),
    mgmt_vlan: Number(data.mgmt_vlan || DEFAULT_MGMT_VLAN),
    lan_device: data.lan_device || 'br-lan',
    reserved_vlans: data.reserved_vlans || [],
    ports: data.ports.map((p) => [
      p.port, p.label, p.speed_label, p.carrier ?? null, p.operstate || '', p.mode, p.pvid, p.tagged_vlans || [],
    ]),
    vlans: data.vlans || [],
    pending_tx: data.pending_tx ? data.pending_tx.tx_id || '' : '',
  });
}

export function createPortVlanCard(ctx, onApplied = null) {
  const el = h('div', { class: 'stack wan-port-vlan' });
  const dis = () => Boolean(ctx.api?.isReplayMode?.());

  let loaded = false;
  let loading = false;
  let saving = false;
  let dirty = false;
  let confirmRisky = false;
  let destroyed = false;
  let loadError = null;
  let rawData = null;
  let draft = null;
  let pendingTx = null;
  let lastSnapshotKey = '';
  let presetIptvVlan = String(DEFAULT_IPTV_VLAN);
  let presetTrunkPort = '';

  // Persistent DOM shell state (mounted ONCE per port topology; NEVER wiped on input/change/blur)
  let shellMounted = false;
  let mountedPortSig = '';
  let lastTxBannerSig = '';
  let lastLockoutSig = '';
  let lastVlansSig = '';
  const rowRefs = new Map();

  const errHost = h('div', null);
  const txBannerHost = h('div', null);
  const lockoutHost = h('div', null);
  const vlansHost = h('div', null);

  let statusBadge = null;
  let dirtyBadge = null;
  let saveBtn = null;
  let vfTitleEl = null;
  let vfSubEl = null;
  let vfCb = null;
  let mgmtIn = null;
  let mgmtDevBadge = null;
  let reservedBadge = null;
  let presetTrunkSel = null;
  let presetIptvIn = null;
  let presetApplyBtn = null;
  let presetResetBtn = null;
  let tbodyEl = null;

  function markDirty() {
    dirty = true;
  }

  function syncTxBanner() {
    const readOnly = dis();
    const active = pendingTx && isTxPending(pendingTx);
    const sig = active ? `${pendingTx.tx_id || 'pending'}|${pendingTx.deadline_remaining_s || 90}|${readOnly}|${saving}` : 'none';
    if (sig === lastTxBannerSig) return;
    lastTxBannerSig = sig;
    clearEl(txBannerHost);
    if (!active) return;
    txBannerHost.appendChild(h(
      'div',
      { class: 'alert alert-warn' },
      h('div', { class: 'spread' },
        h('div', null,
          h('strong', { class: 'alert-title' }, `配置变更待确认 (${pendingTx.tx_id || 'pending'})`),
          h('div', { class: 'alert-body' }, `新网口 VLAN 映射已下发，请在 ${pendingTx.deadline_remaining_s || 90} 秒内确认管理连通性，超时将自动回滚原配置。`)),
        h('div', { class: 'row' },
          renderButton('确认保留', 'btn-sm btn-primary', () => handleTxAction('confirm_tx'), { disabled: readOnly || saving }),
          renderButton('立即回滚', 'btn-sm btn-danger', () => handleTxAction('rollback_tx'), { disabled: readOnly || saving })))
    ));
  }

  function syncLockoutBanner(check, readOnly) {
    const sig = check.lockoutRisk ? `1|${draft.mgmt_vlan}|${readOnly}|${saving}` : '0';
    if (sig === lastLockoutSig) {
      const existingCb = lockoutHost.firstChild && lockoutHost._riskyCb;
      if (existingCb) {
        existingCb.checked = confirmRisky;
        existingCb.disabled = readOnly || saving;
      }
      return;
    }
    lastLockoutSig = sig;
    lockoutHost._riskyCb = null;
    clearEl(lockoutHost);
    if (!check.lockoutRisk) return;
    const riskyCb = h('input', {
      type: 'checkbox',
      class: 'apple-switch',
      checked: confirmRisky,
      disabled: readOnly || saving,
      onChange: () => {
        confirmRisky = Boolean(riskyCb.checked);
      },
    });
    lockoutHost._riskyCb = riskyCb;
    lockoutHost.appendChild(renderAlert(
      'danger',
      `管理口失联保护拦截（管理 VLAN ${draft.mgmt_vlan} 无 Untagged/PVID 端口）`,
      h('div', { class: 'stack' },
        h('div', null, '当前矩阵已移除管理 VLAN 上的全部未标记有线端口，直接应用可能导致有线网口无法访问管理后台。'),
        renderSwitchRow('强制提交当前配置', '我确认通过 Wi-Fi 或 Tagged 管理口操作（仍受 90 秒自动回滚保护）', riskyCb))
    ));
  }

  function syncVlansSummary() {
    const vlans = draft?.vlans || [];
    const sig = vlans.length ? JSON.stringify([draft.mgmt_vlan, vlans]) : 'empty';
    if (sig === lastVlansSig) return;
    lastVlansSig = sig;
    clearEl(vlansHost);
    if (!vlans.length) return;
    vlansHost.appendChild(h(
      'div',
      { class: 'soft-panel stack' },
      h('span', { class: 't-caption t-muted' }, `当前已生效网口 VLAN 映射 (${vlans.length})`),
      h(
        'div',
        { class: 'row' },
        ...vlans.map((v) => renderBadge(
          v.vlan === draft.mgmt_vlan ? 'ok' : 'info',
          `VLAN ${v.vlan}: ${(v.ports || []).join(', ') || 'local'}`
        ))
      )
    ));
  }

  function syncRowChips(ref, p, disabled) {
    const allowsTagged = draft.vlan_filtering && (p.mode === 'trunk' || p.mode === 'hybrid');
    const sig = allowsTagged ? `${p.tagged_vlans.join(',')}|${disabled}` : 'off';
    if (sig === ref.chipsSig) return;
    ref.chipsSig = sig;
    clearEl(ref.chipsHost);
    if (!allowsTagged || !p.tagged_vlans.length) return;
    for (const vid of p.tagged_vlans) {
      ref.chipsHost.appendChild(h(
        'span',
        { class: 'badge badge-info mono' },
        `VLAN ${vid}`,
        disabled
          ? null
          : h('button', {
              type: 'button',
              class: 'btn-link',
              title: `移除 VLAN ${vid}`,
              'aria-label': `移除 VLAN ${vid}`,
              onClick: () => {
                const cur = draft.ports.find((x) => x.port === p.port);
                if (!cur) return;
                cur.tagged_vlans = cur.tagged_vlans.filter((x) => x !== vid);
                cur.taggedText = cur.tagged_vlans.join(', ');
                markDirty();
                syncDynamicUi();
              },
            }, '×')
      ));
    }
  }

  function buildPortRow(portName) {
    const findPort = () => draft?.ports?.find((x) => x.port === portName);

    const labelEl = h('strong', { class: 'mono' }, portName.toUpperCase());
    const speedBadge = h('span', { class: 'badge badge-info', hidden: true }, '');
    const linkDot = h('span', { class: 'status-dot is-muted' });
    const linkText = document.createTextNode('未连接');
    const linkBadge = h('span', { class: 'badge badge-muted' }, linkDot, linkText);

    const modeSel = renderSelect(PORT_VLAN_MODES, 'transparent', {
      'aria-label': `${portName} VLAN 模式`,
      onChange: (e) => {
        const p = findPort();
        if (!p) return;
        const nextMode = e.target.value;
        p.mode = nextMode;
        if (nextMode !== 'transparent') {
          draft.vlan_filtering = true;
        }
        if (nextMode === 'transparent' || nextMode === 'access') {
          p.tagged_vlans = [];
          p.taggedText = '';
        }
        if (nextMode === 'transparent' && draft.ports.every((x) => x.mode === 'transparent')) {
          draft.vlan_filtering = false;
        }
        markDirty();
        syncDynamicUi();
      },
    });

    const pvidIn = h('input', {
      type: 'number',
      class: 'input mono',
      min: String(MIN_VLAN_ID),
      max: String(MAX_VLAN_ID),
      value: '1',
      'aria-label': `${portName} PVID`,
      style: { width: '88px' },
      onInput: () => {
        const p = findPort();
        if (!p) return;
        p.pvid = Number(pvidIn.value);
        markDirty();
        syncDynamicUi();
      },
      onChange: () => {
        const p = findPort();
        if (!p) return;
        p.pvid = Number(pvidIn.value);
        markDirty();
        syncDynamicUi();
      },
    });
    const pvidHint = h('span', { class: 'hint mono', hidden: true }, '');

    const chipsHost = h('div', { class: 'row', style: { gap: '4px', flexWrap: 'wrap' } });
    const taggedIn = h('input', {
      type: 'text',
      class: 'input mono',
      value: '',
      placeholder: '如 43, 85',
      style: { minWidth: '120px' },
      onInput: () => {
        const p = findPort();
        if (!p) return;
        p.taggedText = taggedIn.value;
        const parsed = parseTaggedVlansInput(taggedIn.value);
        if (!parsed.invalid.length) {
          p.tagged_vlans = parsed.vlans;
        }
        markDirty();
        syncDynamicUi();
      },
      onChange: () => {
        const p = findPort();
        if (!p) return;
        p.taggedText = taggedIn.value;
        const parsed = parseTaggedVlansInput(taggedIn.value);
        if (!parsed.invalid.length) {
          p.tagged_vlans = parsed.vlans;
          p.taggedText = parsed.vlans.join(', ');
          if (!isFocused(taggedIn)) taggedIn.value = p.taggedText;
        }
        markDirty();
        syncDynamicUi();
      },
    });
    const taggedDash = h('span', { class: 'hint mono' }, '—');
    const effectBadge = h('span', { class: 'badge badge-muted' }, '全帧透传');

    const tr = h(
      'tr',
      null,
      h('td', { 'data-label': '物理网口' },
        h('div', { class: 'row' }, labelEl, speedBadge, linkBadge)),
      h('td', { 'data-label': '工作模式' }, modeSel),
      h('td', { 'data-label': 'PVID' }, h('div', { class: 'row' }, pvidIn, pvidHint)),
      h('td', { 'data-label': 'Tagged VLAN' }, h('div', { class: 'stack' }, chipsHost, taggedIn, taggedDash)),
      h('td', { 'data-label': '转发预览' }, effectBadge)
    );

    return {
      tr,
      labelEl,
      speedBadge,
      linkBadge,
      linkDot,
      linkText,
      modeSel,
      pvidIn,
      pvidHint,
      chipsHost,
      chipsSig: '',
      taggedIn,
      taggedDash,
      effectBadge,
    };
  }

  function mountShell() {
    clearEl(el);
    rowRefs.clear();
    mountedPortSig = '';
    lastTxBannerSig = '';
    lastLockoutSig = '';
    lastVlansSig = '';

    statusBadge = h('span', { class: 'badge badge-muted' }, '全口透传');
    dirtyBadge = h('span', { class: 'badge badge-warn', hidden: true, style: { display: 'none' } }, '');
    saveBtn = renderButton('保存并应用', 'btn-sm btn-primary', saveDraft);

    vfCb = h('input', {
      type: 'checkbox',
      class: 'apple-switch',
      onChange: () => {
        if (!draft) return;
        draft.vlan_filtering = Boolean(vfCb.checked);
        if (draft.vlan_filtering) {
          for (const p of draft.ports) {
            if (p.mode === 'transparent') {
              p.mode = 'access';
              p.pvid = Number(draft.mgmt_vlan || DEFAULT_MGMT_VLAN);
            }
          }
        } else {
          for (const p of draft.ports) {
            p.mode = 'transparent';
            p.pvid = DEFAULT_MGMT_VLAN;
            p.tagged_vlans = [];
            p.taggedText = '';
          }
        }
        confirmRisky = false;
        markDirty();
        syncDynamicUi();
      },
    });
    vfTitleEl = h('div', { class: 'switch-title' }, '启用网口 VLAN 映射');
    vfSubEl = h('div', { class: 'hint' }, '');
    const vfRow = h('label', { class: 'switch-row' }, h('div', null, vfTitleEl, vfSubEl), vfCb);

    mgmtIn = h('input', {
      type: 'number',
      class: 'input mono',
      min: String(MIN_VLAN_ID),
      max: String(MAX_VLAN_ID),
      value: String(DEFAULT_MGMT_VLAN),
      onInput: () => {
        if (!draft) return;
        const n = Number(mgmtIn.value);
        if (Number.isInteger(n)) draft.mgmt_vlan = n;
        markDirty();
        syncDynamicUi();
      },
      onChange: () => {
        if (!draft) return;
        draft.mgmt_vlan = Number(mgmtIn.value);
        markDirty();
        syncDynamicUi();
      },
    });
    mgmtDevBadge = h('span', { class: 'badge badge-muted' }, '');
    reservedBadge = h('span', { class: 'badge badge-warn', hidden: true, style: { display: 'none' } }, '');

    presetTrunkSel = renderSelect([], '', {
      'aria-label': '单线复用口',
      onChange: (e) => { presetTrunkPort = e.target.value; },
    });
    presetIptvIn = h('input', {
      type: 'number',
      class: 'input mono',
      min: String(MIN_VLAN_ID),
      max: String(MAX_VLAN_ID),
      value: presetIptvVlan,
      'aria-label': 'IPTV VLAN',
      onInput: () => { presetIptvVlan = presetIptvIn.value.trim(); },
    });
    presetIptvIn.value = presetIptvVlan;

    presetApplyBtn = renderButton('应用单线复用', 'btn-sm', applySingleCablePreset);
    presetResetBtn = renderButton('全部恢复透传', 'btn-sm', applyResetTransparent);

    tbodyEl = h('tbody', null);
    const body = h(
      'div',
      { class: 'stack' },
      errHost,
      txBannerHost,
      h(
        'div',
        { class: 'soft-panel stack' },
        vfRow,
        h(
          'div',
          { class: 'dual-panel-grid' },
          h('div', { class: 'stack' },
            renderField('管理 VLAN ID', mgmtIn, '局域网管理后台固定绑定在此 VLAN'),
            h('div', { class: 'row' }, mgmtDevBadge, reservedBadge)),
          h('div', { class: 'stack' },
            h('div', { class: 'grid-2' },
              renderField('单线复用网口', presetTrunkSel),
              renderField('IPTV VLAN ID', presetIptvIn)),
            h('div', { class: 'row' }, presetApplyBtn, presetResetBtn))
        )
      ),
      lockoutHost,
      h(
        'div',
        { class: 'table-wrap table-scroll-x' },
        h(
          'table',
          { class: 'data-table port-vlan-table is-scroll-table' },
          h('thead', null, h('tr', null,
            h('th', null, '物理网口'),
            h('th', null, '工作模式'),
            h('th', null, 'PVID (Untagged)'),
            h('th', null, 'Tagged VLAN (最多 16 个)'),
            h('th', null, '转发预览'))),
          tbodyEl
        )
      ),
      vlansHost
    );

    el.appendChild(renderCard(
      mkHead('网口 VLAN 映射', statusBadge, h('div', { class: 'row' }, dirtyBadge, saveBtn)),
      body,
      h('div', { class: 'spread' },
        h('span', { class: 'hint' }, '修改物理网口 VLAN 映射受 90 秒自动回滚保护，若意外断连系统将自动恢复原配置。'),
        renderBadge('muted', '90s 自动回滚保护'))
    ));
    shellMounted = true;
  }

  function syncPortTopology() {
    const portSig = draft.ports.map((p) => p.port).join(',');
    if (portSig === mountedPortSig) return;
    mountedPortSig = portSig;
    rowRefs.clear();
    clearEl(tbodyEl);
    clearEl(presetTrunkSel);

    if (!presetTrunkPort || !draft.ports.some((p) => p.port === presetTrunkPort)) {
      presetTrunkPort = draft.ports.length ? draft.ports[draft.ports.length - 1].port : '';
    }
    for (const p of draft.ports) {
      const ref = buildPortRow(p.port);
      rowRefs.set(p.port, ref);
      tbodyEl.appendChild(ref.tr);
      presetTrunkSel.appendChild(h(
        'option',
        { value: p.port, selected: p.port === presetTrunkPort },
        p.label || p.port.toUpperCase()
      ));
    }
    presetTrunkSel.value = presetTrunkPort;
  }

  function syncDynamicUi(forceValues = false) {
    if (!draft || !draft.ports.length) return;
    if (!shellMounted) mountShell();
    syncPortTopology();

    const readOnly = dis();
    const locked = readOnly || saving;
    const check = validatePortVlanDraft(draft);

    statusBadge.className = draft.vlan_filtering ? 'badge badge-info' : 'badge badge-muted';
    statusBadge.textContent = draft.vlan_filtering
      ? `VLAN 过滤 · 管理 VLAN ${draft.mgmt_vlan}`
      : '全口透传';

    dirtyBadge.hidden = !dirty;
    dirtyBadge.style.display = dirty ? '' : 'none';
    dirtyBadge.textContent = dirty ? '未保存改动' : '';

    saveBtn.disabled = locked;
    saveBtn.textContent = saving ? '提交中…' : '保存并应用';

    vfTitleEl.textContent = '启用网口 VLAN 映射';
    vfSubEl.textContent = draft.vlan_filtering
      ? `已开启按口 VLAN 隔离，局域网管理通道固定在 VLAN ${draft.mgmt_vlan}，支持 Access / Trunk / Hybrid 模式`
      : '当前关闭 VLAN 划分，所有物理局域网口按默认透传模式工作';
    vfCb.checked = Boolean(draft.vlan_filtering);
    vfCb.disabled = locked;

    mgmtIn.disabled = locked || !draft.vlan_filtering;
    if (forceValues || !isFocused(mgmtIn)) {
      mgmtIn.value = String(draft.mgmt_vlan);
    }
    mgmtDevBadge.textContent = draft.vlan_filtering ? `管理通道：VLAN ${draft.mgmt_vlan}` : '管理通道：默认局域网';

    if (draft.reserved_vlans.length) {
      reservedBadge.hidden = false;
      reservedBadge.style.display = '';
      reservedBadge.textContent = `系统保留 VLAN：${draft.reserved_vlans.join(', ')}`;
    } else {
      reservedBadge.hidden = true;
      reservedBadge.style.display = 'none';
      reservedBadge.textContent = '';
    }

    presetTrunkSel.disabled = locked;
    if ((forceValues || !isFocused(presetTrunkSel)) && presetTrunkPort) {
      presetTrunkSel.value = presetTrunkPort;
    }
    presetIptvIn.disabled = locked;
    if (forceValues || !isFocused(presetIptvIn)) {
      presetIptvIn.value = presetIptvVlan;
    }
    presetApplyBtn.disabled = locked;
    presetResetBtn.disabled = locked;

    syncTxBanner();
    syncLockoutBanner(check, readOnly);

    for (const p of draft.ports) {
      const ref = rowRefs.get(p.port);
      if (!ref) continue;
      const up = p.carrier === true || String(p.operstate || '').toLowerCase() === 'up';
      ref.labelEl.textContent = p.label || p.port.toUpperCase();
      if (p.speed_label) {
        ref.speedBadge.hidden = false;
        ref.speedBadge.textContent = p.speed_label;
      } else {
        ref.speedBadge.hidden = true;
        ref.speedBadge.textContent = '';
      }
      ref.linkBadge.className = `badge badge-${up ? 'ok' : 'muted'}`;
      ref.linkDot.className = `status-dot is-${up ? 'ok' : 'muted'}`;
      ref.linkText.textContent = up ? '已连接' : '未连接';

      ref.modeSel.disabled = locked;
      if (forceValues || !isFocused(ref.modeSel)) {
        ref.modeSel.value = p.mode;
      }

      const pvidEditable = draft.vlan_filtering && (p.mode === 'access' || p.mode === 'hybrid');
      ref.pvidIn.hidden = !pvidEditable;
      ref.pvidIn.disabled = locked || !pvidEditable;
      if (forceValues || !isFocused(ref.pvidIn)) {
        ref.pvidIn.value = String(p.pvid);
      }
      ref.pvidHint.hidden = pvidEditable;
      ref.pvidHint.textContent = pvidEditable ? '' : (p.mode === 'trunk' ? '仅 Tagged' : '透传');

      const allowsTagged = draft.vlan_filtering && (p.mode === 'trunk' || p.mode === 'hybrid');
      ref.taggedIn.hidden = !allowsTagged;
      ref.taggedIn.disabled = locked || !allowsTagged;
      if (forceValues || !isFocused(ref.taggedIn)) {
        ref.taggedIn.value = p.taggedText;
      }
      ref.taggedDash.hidden = allowsTagged;
      ref.taggedDash.textContent = allowsTagged ? '' : '—';
      syncRowChips(ref, p, locked);

      const effectTxt = summarizePortEffect(p, draft.vlan_filtering, draft.mgmt_vlan);
      const effectTone = !draft.vlan_filtering || p.mode === 'transparent'
        ? 'muted'
        : p.mode === 'hybrid'
          ? 'info'
          : p.mode === 'trunk'
            ? 'warn'
            : 'ok';
      ref.effectBadge.className = `badge badge-${effectTone}`;
      ref.effectBadge.textContent = effectTxt;
    }

    syncVlansSummary();
  }

  function renderStatusPlaceholder() {
    shellMounted = false;
    mountedPortSig = '';
    rowRefs.clear();
    clearEl(el);
    if (loading && !draft) {
      el.appendChild(renderCard(mkHead('网口 VLAN 映射', renderBadge('muted', '读取中…')), h('div', { class: 'empty-box' }, '正在读取网口 VLAN 映射配置…')));
      return;
    }
    if (loadError && !draft) {
      el.appendChild(renderCard(mkHead('网口 VLAN 映射', renderBadge('danger', '异常')), renderErrorBox('无法读取网口 VLAN 映射配置', loadError, () => load(true))));
      return;
    }
    if (rawData && Array.isArray(rawData.ports) && !rawData.ports.length) {
      el.appendChild(renderCard(mkHead('网口 VLAN 映射', renderBadge('muted', '无物理口')), h('div', { class: 'empty-box' }, '当前未检测到可配置物理网口')));
    }
  }

  function updateView(forceValues = false) {
    if (draft && draft.ports.length) {
      syncDynamicUi(forceValues);
    } else {
      renderStatusPlaceholder();
    }
  }

  async function handleTxAction(action) {
    if (!pendingTx?.tx_id || saving || dis()) return;
    saving = true;
    clearEl(errHost);
    updateView();
    try {
      const res = await ctx.api.post('/api/wan/port-vlan', { action, tx_id: pendingTx.tx_id }, { timeoutMs: WAN_WRITE_TIMEOUT_MS });
      if (res?.ok === false || res?.error) throw new Error(res.message || res.error || '操作失败');
      pendingTx = null;
      dirty = false;
      confirmRisky = false;
      ctx.store?.toast?.(action === 'confirm_tx' ? '物理网口 VLAN 配置已确认保留' : '物理网口 VLAN 配置已回滚恢复', 'ok');
      saving = false;
      await load(true);
      if (typeof onApplied === 'function') await onApplied();
    } catch (e) {
      errHost.appendChild(renderErrorBox(action === 'confirm_tx' ? '确认失败' : '回滚失败', e));
    } finally {
      saving = false;
      updateView();
    }
  }

  async function saveDraft() {
    if (!draft || saving || dis()) return;
    clearEl(errHost);
    for (const p of draft.ports) {
      if (p.mode === 'trunk' || p.mode === 'hybrid') {
        const parsed = parseTaggedVlansInput(p.taggedText);
        if (!parsed.invalid.length) {
          p.tagged_vlans = parsed.vlans;
          p.taggedText = parsed.vlans.join(', ');
        }
      }
    }
    const check = validatePortVlanDraft(draft);
    if (!check.ok) {
      errHost.appendChild(renderAlert('warn', 'VLAN 矩阵校验未通过', check.error));
      return;
    }
    if (check.lockoutRisk && !confirmRisky) {
      errHost.appendChild(renderAlert(
        'danger',
        '防失联拦截：管理口未保留',
        `管理 VLAN ${draft.mgmt_vlan} 至少须保留一个未标记 (Untagged/PVID) 有线 LAN 口；如确需强制保存，请先勾选下方风险确认框。`
      ));
      return;
    }

    saving = true;
    updateView();
    try {
      const payload = buildPortVlanPayload(draft, confirmRisky);
      const res = await ctx.api.post('/api/wan/port-vlan', payload, { timeoutMs: WAN_WRITE_TIMEOUT_MS });
      if (res?.ok === false || res?.error) {
        throw new Error(res.message || res.error || '保存物理口 VLAN 矩阵失败');
      }
      const tx = normalizeTxPayload(res);
      pendingTx = isTxPending(tx) ? tx : null;
      dirty = false;
      confirmRisky = false;
      if (Array.isArray(res?.ports)) {
        rawData = res;
        draft = cloneMatrixToDraft(res);
        lastSnapshotKey = computeSnapshotKey(res);
      }
      const rem = pendingTx?.deadline_remaining_s || 90;
      const txLabel = pendingTx?.tx_id ? `（事务 ${pendingTx.tx_id}）` : '';
      ctx.store?.toast?.(
        pendingTx
          ? `物理口 VLAN 矩阵已生效${txLabel}，请在 ${rem} 秒内确认保留，超时自动回滚`
          : '物理口 VLAN 矩阵已保存',
        pendingTx ? 'warn' : 'ok',
        pendingTx ? 8000 : 4000
      );
      if (typeof onApplied === 'function') await onApplied();
    } catch (e) {
      errHost.appendChild(renderErrorBox('保存 VLAN 矩阵失败', e));
    } finally {
      saving = false;
      updateView();
    }
  }

  function applySingleCablePreset() {
    if (!draft || dis()) return;
    clearEl(errHost);
    const iptvVid = Number(presetIptvVlan);
    const mgmtVid = Number(draft.mgmt_vlan || DEFAULT_MGMT_VLAN);
    if (!isValidVid(iptvVid)) {
      errHost.appendChild(renderAlert('warn', 'IPTV VLAN 无效', `请输入 ${MIN_VLAN_ID}–${MAX_VLAN_ID} 整数`));
      return;
    }
    if (iptvVid === mgmtVid) {
      errHost.appendChild(renderAlert('warn', 'VLAN 冲突', `IPTV VLAN (${iptvVid}) 不能与管理 VLAN (${mgmtVid}) 相同`));
      return;
    }
    const next = buildSingleCableIptvPreset(draft.ports, {
      mgmtVlan: mgmtVid,
      iptvVlan: iptvVid,
      trunkPort: presetTrunkPort,
    });
    draft.vlan_filtering = next.vlan_filtering;
    draft.mgmt_vlan = next.mgmt_vlan;
    draft.ports = next.ports;
    confirmRisky = false;
    markDirty();
    updateView();
  }

  function applyResetTransparent() {
    if (!draft || dis()) return;
    clearEl(errHost);
    const next = buildResetTransparentPreset(draft.ports);
    draft.vlan_filtering = next.vlan_filtering;
    draft.mgmt_vlan = next.mgmt_vlan;
    draft.ports = next.ports;
    confirmRisky = false;
    markDirty();
    updateView();
  }

  async function load(force = false) {
    if (destroyed || loading) return;
    if (!force && (dirty || isUserBusyIn(el, ctx))) return;
    loading = true;
    loadError = null;
    if (!loaded && !draft) renderStatusPlaceholder();
    try {
      const res = await ctx.api.get('/api/wan/port-vlan');
      if (destroyed) return;
      loaded = true;
      if (res && Array.isArray(res.ports)) {
        const nextKey = computeSnapshotKey(res);
        if (!force && draft && nextKey === lastSnapshotKey) {
          loading = false;
          return;
        }
        rawData = res;
        lastSnapshotKey = nextKey;
        draft = cloneMatrixToDraft(res);
        if (!presetTrunkPort && draft.ports.length) {
          presetTrunkPort = draft.ports[draft.ports.length - 1].port;
        }
        const serverTx = res.pending_tx ? normalizeTxPayload({ tx: res.pending_tx, pending: true }) : null;
        pendingTx = (serverTx && isTxPending(serverTx)) ? serverTx : null;
      } else {
        rawData = res || null;
      }
    } catch (e) {
      if (!destroyed) loadError = e;
    } finally {
      loading = false;
      if (!destroyed) updateView(force);
    }
  }

  function onTxConfirmed() {
    if (destroyed || !pendingTx) return;
    pendingTx = null;
    if (shellMounted) syncTxBanner();
    if (loaded && !saving) {
      load(true);
    }
  }

  const hasWinEvents = typeof window !== 'undefined' && typeof window.addEventListener === 'function';
  if (hasWinEvents) {
    window.addEventListener('ferro:tx-confirmed', onTxConfirmed);
  }

  function onTxReverted() {
    if (destroyed) return;
    dirty = false;
    pendingTx = null;
    confirmRisky = false;
    lastSnapshotKey = '';
    if (shellMounted) syncTxBanner();
    if (loaded) {
      load(true);
    }
  }

  function destroy() {
    destroyed = true;
    if (hasWinEvents && typeof window.removeEventListener === 'function') {
      window.removeEventListener('ferro:tx-confirmed', onTxConfirmed);
    }
  }

  return {
    el,
    load,
    ensureLoaded: () => { if (!loaded && !loading) return load(false); },
    refresh: () => load(false),
    onTxReverted,
    destroy,
    hasDraft: () => dirty || saving,
  };
}
