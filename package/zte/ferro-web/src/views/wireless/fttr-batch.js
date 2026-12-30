// SPDX-License-Identifier: GPL-2.0-only
// FerroOS OEM Parity Track 1 — FTTR Sub-ONT LED Toggle, PoE Port Control, One-Click IPTV Binding & Batch Operations

import {
  h,
  clearEl,
  renderAlert as alrt,
  renderBadge as bdg,
} from '../../lib/ui-kit.js';

export const FTTR_ONU_API = '/api/wireless/fttr/onu';
export const FTTR_OEM_API = '/api/wireless/fttr/oem';
export const FTTR_BATCH_API = '/api/wireless/fttr/batch';

const mkBtn = (label, cls, dis, onClick) =>
  h('button', { type: 'button', class: cls ? `btn ${cls}` : 'btn', disabled: Boolean(dis), onClick }, label);

const row = (gap, ...ch) =>
  h('div', { class: 'row', style: { gap: `${gap}px`, flexWrap: 'wrap', alignItems: 'center' } }, ...ch);

const spread = (gap, ...ch) =>
  h('div', { class: 'spread', style: { gap: `${gap}px`, flexWrap: 'wrap', alignItems: 'center' } }, ...ch);

const fld = (label, el, hint) =>
  h('div', { class: 'field' }, h('label', null, label), el, hint ? h('small', { class: 'hint' }, hint) : null);

export function normalizeOnuId(onu) {
  if (!onu || typeof onu !== 'object') return null;
  const raw = onu.onu_id ?? onu['编号'];
  if (raw === null || raw === undefined || raw === '') return null;
  const n = Number(raw);
  return Number.isInteger(n) && n >= 0 && n <= 63 ? n : null;
}

export function formatPoeWatts(mw) {
  if (mw === null || mw === undefined || mw === '') return '--';
  const n = Number(mw);
  if (!Number.isFinite(n) || n < 0) return '--';
  return `${(n / 1000).toFixed(1)} W`;
}

export function poeDetectionLabel(status) {
  switch (String(status || '').toLowerCase()) {
    case 'delivering_power':
      return { tone: 'ok', label: '供电中' };
    case 'searching':
      return { tone: 'info', label: '侦测中' };
    case 'disabled':
      return { tone: 'muted', label: '已关闭' };
    case 'fault':
    case 'other_fault':
      return { tone: 'danger', label: '供电故障' };
    case 'test':
      return { tone: 'warn', label: '测试模式' };
    default:
      return { tone: 'muted', label: '未上报' };
  }
}

export function normalizeOemCapabilities(oemData, onu, node) {
  const rawLed = oemData?.led && typeof oemData.led === 'object' ? oemData.led : null;
  const rawPoe = oemData?.poe && typeof oemData.poe === 'object' ? oemData.poe : null;
  const rawIptv = oemData?.iptv && typeof oemData.iptv === 'object' ? oemData.iptv : null;

  const nodeLedCap = typeof node?.capabilities?.led === 'boolean' ? node.capabilities.led : null;
  const ledSupported = rawLed
    ? Boolean(rawLed.supported)
    : nodeLedCap === true;
  const ledTransport = rawLed?.transport
    || (nodeLedCap === true ? 'easymesh_1905' : 'none');
  const ledEnabled = typeof rawLed?.enabled === 'boolean'
    ? rawLed.enabled
    : (typeof node?.led_on === 'boolean' ? node.led_on : null);
  const ledReason = String(
    rawLed?.reason
    || (!ledSupported
      ? '该从光猫未关联支持指示灯远程控制的组网节点，暂不支持面板灯开关'
      : '')
  );

  const poePorts = Array.isArray(rawPoe?.ports)
    ? rawPoe.ports
    : (Array.isArray(onu?.poe_ports) ? onu.poe_ports : []);
  const poeSupported = rawPoe
    ? Boolean(rawPoe.supported && poePorts.length > 0)
    : poePorts.length > 0;
  const poeReason = String(
    rawPoe?.reason
    || (!poeSupported
      ? '当前从光猫为非 PoE 型号，不支持网口对外供电控制'
      : '')
  );
  const totalPowerMw = rawPoe?.total_power_mw != null && Number.isFinite(Number(rawPoe.total_power_mw))
    ? Number(rawPoe.total_power_mw)
    : poePorts.reduce((acc, p) => acc + (Number.isFinite(Number(p?.current_power_mw)) ? Number(p.current_power_mw) : 0), 0);

  const fallbackBindings = Array.isArray(onu?.unis)
    ? onu.unis
        .filter((u) => Number(u?.vlan_id) > 0)
        .map((u, idx) => ({
          port: Number(u.port ?? idx + 1),
          enabled: true,
          vlan_id: Number(u.vlan_id),
          multicast_vlan: null,
        }))
    : [];
  const iptvBindings = Array.isArray(rawIptv?.bindings) ? rawIptv.bindings : fallbackBindings;

  return {
    loaded: Boolean(oemData && typeof oemData === 'object'),
    led: {
      supported: ledSupported,
      transport: String(ledTransport || 'none'),
      enabled: ledEnabled,
      al_mac: String(rawLed?.al_mac || node?.al_mac || node?.mac || ''),
      reason: ledReason,
    },
    poe: {
      supported: poeSupported,
      me_class: Number(rawPoe?.me_class || 349),
      reason: poeReason,
      total_power_mw: poeSupported ? totalPowerMw : null,
      ports: poePorts,
    },
    iptv: {
      supported: rawIptv?.supported !== false,
      bindings: iptvBindings,
    },
  };
}

export function buildBatchPayload(op, onuIds, params = {}) {
  const validOps = new Set(['led_on', 'led_off', 'reboot', 'wireless_sync', 'iptv_bind']);
  if (!validOps.has(op)) {
    throw new Error(`不支持的批量操作类型：${op}`);
  }
  const cleanIds = [];
  for (const raw of Array.isArray(onuIds) ? onuIds : []) {
    const n = Number(raw);
    if (Number.isInteger(n) && n >= 0 && n <= 63 && !cleanIds.includes(n)) {
      cleanIds.push(n);
    }
  }
  if (!cleanIds.length) {
    throw new Error('请至少选择一台从光猫');
  }
  const payload = {
    action: 'batch_action',
    onu_ids: cleanIds,
    op,
  };
  if (op === 'reboot') {
    payload.confirm = Boolean(params.confirm);
  } else if (op === 'iptv_bind') {
    const port = Number(params.port);
    if (!Number.isInteger(port) || port < 1 || port > 8) {
      throw new Error('LAN 端口号必须在 1 至 8 之间');
    }
    const enabled = Boolean(params.enabled);
    const p = { port, enabled };
    if (enabled) {
      const vid = Number(params.vlan_id);
      if (!Number.isInteger(vid) || vid < 1 || vid > 4094) {
        throw new Error('IPTV VLAN ID 必须在 1 至 4094 之间');
      }
      p.vlan_id = vid;
      if (params.multicast_vlan !== undefined && params.multicast_vlan !== null && params.multicast_vlan !== '') {
        const mv = Number(params.multicast_vlan);
        if (!Number.isInteger(mv) || mv < 1 || mv > 4094) {
          throw new Error('组播 VLAN ID 必须在 1 至 4094 之间');
        }
        p.multicast_vlan = mv;
      }
    }
    payload.params = p;
  }
  return payload;
}

export function summarizeBatchResult(res) {
  const results = Array.isArray(res?.results) ? res.results : [];
  const total = Number(res?.total ?? results.length);
  const succeeded = Number(res?.succeeded ?? results.filter((r) => r?.ok).length);
  const unsupported = Number(res?.unsupported ?? results.filter((r) => !r?.ok && r?.supported === false).length);
  const failed = Number(res?.failed ?? results.filter((r) => !r?.ok && r?.supported !== false).length);
  const tone = failed > 0
    ? (succeeded > 0 ? 'warn' : 'danger')
    : unsupported > 0
      ? 'warn'
      : 'ok';
  const parts = [`成功 ${succeeded}/${total} 台`];
  if (unsupported > 0) parts.push(`不支持 ${unsupported} 台`);
  if (failed > 0) parts.push(`失败 ${failed} 台`);
  return {
    tone,
    total,
    succeeded,
    unsupported,
    failed,
    summary: `批量操作完成：${parts.join('，')}`,
    items: results.map((r) => ({
      onu_id: Number(r?.onu_id ?? 0),
      status: String(r?.status || (r?.ok ? 'ok' : r?.supported === false ? 'unsupported' : 'failed')),
      transport: String(r?.transport || ''),
      reason: String(r?.reason || ''),
    })),
  };
}

function assertOkResponse(res, fallback) {
  if (!res || typeof res !== 'object') return res;
  if (res.ok === false) {
    throw new Error(res.message || res.error || res.reason || fallback);
  }
  return res;
}

// ---------------------------------------------------------------------------
// 1. Sub-ONT Drawer: LED Indicator Toggle (Bedroom Sleep Mode)
// ---------------------------------------------------------------------------

export function renderSubOntLedCard(ctx, { onuId, alMac = '', oemData = null, onu = null, node = null, isReplay = false, onDone = null }) {
  const cap = normalizeOemCapabilities(oemData, onu, node);
  const led = cap.led;
  const transportText = led.transport === 'easymesh_1905'
    ? 'EasyMesh 1905.1'
    : led.transport === 'omci_vendor'
      ? '光纤管理通道'
      : '当前从猫未支持';
  const stateText = !led.supported
    ? '不支持'
    : led.enabled === false
      ? '已熄灭（睡眠）'
      : led.enabled === true
        ? '已点亮'
        : '跟随设备';
  const stateTone = !led.supported
    ? 'muted'
    : led.enabled === false
      ? 'info'
      : 'ok';

  const statusSlot = h('div', { class: 'stack', style: { gap: '6px' } });
  const paintNotice = (tone, title, body) => {
    clearEl(statusSlot);
    if (title) statusSlot.appendChild(alrt(tone, title, body || null));
  };
  if (!led.supported) {
    paintNotice('info', '该从光猫未暴露指示灯远程开关能力', led.reason);
  }

  const sendLed = async (wantOn, btnEl) => {
    if (onuId == null) return;
    const prevTxt = btnEl.textContent;
    btnEl.disabled = true;
    btnEl.textContent = wantOn ? '开启中…' : '关闭中…';
    try {
      const payload = { onu_id: onuId, action: 'led_control', enabled: wantOn };
      if (alMac) payload.al_mac = alMac;
      const res = assertOkResponse(
        await ctx.api.post(FTTR_ONU_API, payload, { timeoutMs: 30000 }),
        'LED 指示灯控制失败'
      );
      if (res?.unsupported || res?.supported === false) {
        const msg = res.reason || '该从光猫不支持远程指示灯控制';
        paintNotice('warn', '从光猫不支持指示灯控制', msg);
        ctx.store?.toast?.(msg, 'warn', 4500);
        return;
      }
      ctx.store?.toast?.(wantOn ? '已开启从光猫指示灯' : '已关闭从光猫指示灯（卧室睡眠模式）', 'ok');
      if (onDone) await onDone();
    } catch (err) {
      ctx.store?.toast?.(`指示灯控制失败：${err?.message || err}`, 'danger');
    } finally {
      btnEl.disabled = Boolean(isReplay || !led.supported);
      btnEl.textContent = prevTxt;
    }
  };

  const offB = mkBtn('一键熄灯（睡眠）', led.enabled === false ? 'btn-sm btn-primary' : 'btn-sm', isReplay || !led.supported || onuId == null, () => sendLed(false, offB));
  const onB = mkBtn('恢复亮灯', led.enabled === true ? 'btn-sm btn-primary' : 'btn-sm', isReplay || !led.supported || onuId == null, () => sendLed(true, onB));

  return h('div', { class: 'rf-band-col', 'data-oem-panel': 'led' },
    h('div', { class: 'rf-band-head' },
      row(6, h('strong', { class: 'sub-head' }, 'LED 指示灯开关'), bdg(stateTone, stateText)),
      bdg('muted', transportText)
    ),
    statusSlot,
    spread(8,
      h('span', { class: 'hint' }, '夜间一键关闭房间从光猫面板指示灯，不影响光网与 Wi-Fi 运行'),
      row(6, offB, onB)
    )
  );
}

// ---------------------------------------------------------------------------
// 2. Sub-ONT Drawer: PoE Port Power Control
// ---------------------------------------------------------------------------

export function renderSubOntPoeCard(ctx, { onuId, oemData = null, onu = null, node = null, isReplay = false, onDone = null }) {
  const cap = normalizeOemCapabilities(oemData, onu, node);
  const poe = cap.poe;

  if (!poe.supported) {
    return h('div', { class: 'subont-radio-card', 'data-oem-panel': 'poe' },
      h('div', { class: 'subont-radio-head' },
        row(6, h('strong', { class: 'sub-head' }, 'PoE 端口供电控制'), bdg('muted', '非 PoE 从猫')),
        bdg('muted', '标准网口')
      ),
      alrt('info', '当前从光猫不支持 PoE 供电控制', poe.reason)
    );
  }

  const rowsWrap = h('div', { class: 'stack', style: { gap: '8px' } });
  for (const p of poe.ports) {
    const portNum = Number(p.port ?? 1);
    const det = poeDetectionLabel(p.detection_status);
    let savedEnabled = Boolean(p.enabled);
    const enChk = h('input', {
      type: 'checkbox',
      class: 'apple-switch',
      checked: savedEnabled,
      disabled: isReplay || onuId == null,
    });
    const stateTxtEl = h('span', { class: 't-caption t-muted' }, savedEnabled ? '供电开' : '供电关');
    const maxWInit = p.max_power_mw != null && Number.isFinite(Number(p.max_power_mw))
      ? Math.round(Number(p.max_power_mw) / 1000)
      : 15;
    const maxWIn = h('input', {
      type: 'number',
      class: 'input',
      min: 1,
      max: 90,
      step: 1,
      disabled: isReplay || onuId == null,
      value: String(maxWInit),
      style: { width: '86px' },
      'aria-label': `LAN${portNum} 最大功率 (W)`,
    });

    const applyPoe = async (btnEl) => {
      const wantEnabled = Boolean(enChk.checked);
      const watts = Math.max(1, Math.min(90, Math.round(Number(maxWIn.value) || maxWInit)));
      const prevTxt = btnEl ? btnEl.textContent : '';
      stateTxtEl.textContent = wantEnabled ? '供电开' : '供电关';
      if (btnEl) { btnEl.disabled = true; btnEl.textContent = '应用中…'; }
      enChk.disabled = true;
      try {
        const res = assertOkResponse(
          await ctx.api.post(
            FTTR_ONU_API,
            {
              onu_id: onuId,
              action: 'poe_control',
              port: portNum,
              enabled: wantEnabled,
              max_power_mw: watts * 1000,
            },
            { timeoutMs: 30000 }
          ),
          `LAN${portNum} PoE 供电设置失败`
        );
        if (res?.unsupported || res?.supported === false) {
          enChk.checked = savedEnabled;
          stateTxtEl.textContent = savedEnabled ? '供电开' : '供电关';
          ctx.store?.toast?.(res.reason || `LAN${portNum} 不支持 PoE 供电控制`, 'warn', 4500);
          return;
        }
        savedEnabled = wantEnabled;
        stateTxtEl.textContent = savedEnabled ? '供电开' : '供电关';
        ctx.store?.toast?.(
          savedEnabled ? `已开启 LAN${portNum} PoE 供电（上限 ${watts} W）` : `已关闭 LAN${portNum} PoE 供电`,
          'ok'
        );
        if (onDone) await onDone();
      } catch (err) {
        enChk.checked = savedEnabled;
        stateTxtEl.textContent = savedEnabled ? '供电开' : '供电关';
        ctx.store?.toast?.(`LAN${portNum} PoE 控制失败：${err?.message || err}`, 'danger');
      } finally {
        enChk.disabled = Boolean(isReplay || onuId == null);
        if (btnEl) { btnEl.disabled = Boolean(isReplay || onuId == null); btnEl.textContent = prevTxt; }
      }
    };

    const applyB = mkBtn('应用供电', 'btn-sm btn-primary', isReplay || onuId == null, () => applyPoe(applyB));
    enChk.addEventListener('change', () => applyPoe(applyB));

    rowsWrap.appendChild(
      h('div', { class: 'subont-port-card', 'data-poe-port': String(portNum) },
        spread(8,
          row(6,
            h('strong', { class: 'sub-head' }, `LAN${portNum}`),
            bdg(det.tone, det.label),
            p.power_class_label ? bdg('muted', p.power_class_label) : null
          ),
          row(8,
            h('span', { class: 'mono t-caption' }, `实时 ${formatPoeWatts(p.current_power_mw)}`),
            h('label', { class: 'row', style: { gap: '6px' } }, stateTxtEl, enChk)
          )
        ),
        spread(8,
          row(6, h('span', { class: 'hint' }, '功率上限 (W):'), maxWIn),
          applyB
        )
      )
    );
  }

  return h('div', { class: 'subont-radio-card', 'data-oem-panel': 'poe' },
    h('div', { class: 'subont-radio-head' },
      row(6,
        h('strong', { class: 'sub-head' }, 'PoE 端口供电控制'),
        bdg('ok', `总功耗 ${formatPoeWatts(poe.total_power_mw)}`)
      ),
      bdg('info', 'PoE 供电')
    ),
    rowsWrap
  );
}

// ---------------------------------------------------------------------------
// 3. Sub-ONT Drawer: One-Click IPTV Port Binding
// ---------------------------------------------------------------------------

export function renderSubOntIptvCard(ctx, { onuId, ports = [], oemData = null, onu = null, node = null, isReplay = false, onDone = null }) {
  const cap = normalizeOemCapabilities(oemData, onu, node);
  const bindings = cap.iptv.bindings;
  const maxPorts = Math.max(1, Math.min(8, Array.isArray(ports) && ports.length ? ports.length : 4));
  const defaultPort = bindings[0]?.port || maxPorts;
  const defaultVlan = bindings[0]?.vlan_id || 43;
  const defaultMcast = bindings[0]?.multicast_vlan ?? '';

  const portSel = h('select', { class: 'select', disabled: isReplay || onuId == null });
  for (let p = 1; p <= maxPorts; p++) {
    portSel.appendChild(h('option', { value: String(p), selected: p === Number(defaultPort) }, `LAN${p}`));
  }
  portSel.value = String(defaultPort);

  const vlanIn = h('input', {
    type: 'number',
    class: 'input',
    min: 1,
    max: 4094,
    placeholder: '1..4094（如 43）',
    value: String(defaultVlan),
    disabled: isReplay || onuId == null,
  });
  const mcastIn = h('input', {
    type: 'number',
    class: 'input',
    min: 1,
    max: 4094,
    placeholder: '可选组播 VLAN',
    value: defaultMcast ? String(defaultMcast) : '',
    disabled: isReplay || onuId == null,
  });

  const runIptv = async ({ port, enabled, vlan_id, multicast_vlan }, btnEl, busyTxt) => {
    if (onuId == null) return;
    const prevTxt = btnEl ? btnEl.textContent : '';
    if (btnEl) { btnEl.disabled = true; btnEl.textContent = busyTxt; }
    try {
      const payload = { onu_id: onuId, action: 'iptv_bind', port, enabled };
      if (enabled) {
        payload.vlan_id = vlan_id;
        if (multicast_vlan != null) payload.multicast_vlan = multicast_vlan;
      }
      const res = assertOkResponse(
        await ctx.api.post(FTTR_ONU_API, payload, { timeoutMs: 30000 }),
        enabled ? `LAN${port} IPTV 绑定失败` : `LAN${port} 解除 IPTV 绑定失败`
      );
      ctx.store?.toast?.(
        enabled
          ? `已将 LAN${port} 一键绑定至 IPTV VLAN ${vlan_id}${multicast_vlan ? `（组播 ${multicast_vlan}）` : ''}`
          : `已解除 LAN${port} IPTV 绑定并恢复普通桥接`,
        'ok'
      );
      if (res?.multicast_vlan_note) {
        ctx.store?.toast?.(res.multicast_vlan_note, 'info', 4500);
      }
      if (onDone) await onDone();
    } catch (err) {
      ctx.store?.toast?.(`IPTV 端口操作失败：${err?.message || err}`, 'danger');
    } finally {
      if (btnEl) { btnEl.disabled = Boolean(isReplay || onuId == null); btnEl.textContent = prevTxt; }
    }
  };

  const bindB = mkBtn('一键绑定 IPTV', 'btn-sm btn-primary', isReplay || onuId == null, () => {
    const port = Number(portSel.value);
    const vid = Number(vlanIn.value);
    if (!Number.isInteger(vid) || vid < 1 || vid > 4094) {
      ctx.store?.toast?.('请输入有效的 IPTV VLAN ID (1–4094)', 'warn');
      return;
    }
    let mv = null;
    if (String(mcastIn.value || '').trim() !== '') {
      const parsed = Number(mcastIn.value);
      if (!Number.isInteger(parsed) || parsed < 1 || parsed > 4094) {
        ctx.store?.toast?.('组播 VLAN ID 必须为 1–4094 的整数', 'warn');
        return;
      }
      mv = parsed;
    }
    runIptv({ port, enabled: true, vlan_id: vid, multicast_vlan: mv }, bindB, '绑定中…');
  });

  const activeStrip = bindings.length > 0
    ? row(6, ...bindings.map((b) => {
        const unbindB = mkBtn('解绑', 'btn-sm btn-ghost', isReplay || onuId == null, () =>
          runIptv({ port: Number(b.port), enabled: false }, unbindB, '解绑中…')
        );
        return h('span', { class: 'row', style: { gap: '4px', alignItems: 'center' } },
          bdg('info', `LAN${b.port} · VLAN ${b.vlan_id}${b.multicast_vlan ? ` · 组播 ${b.multicast_vlan}` : ''}`),
          unbindB
        );
      }))
    : h('div', { class: 'hint' }, '当前尚未绑定专用 IPTV 机顶盒网口，可任选一个 LAN 口一键绑定。');

  return h('div', { class: 'subont-radio-card', 'data-oem-panel': 'iptv' },
    h('div', { class: 'subont-radio-head' },
      row(6,
        h('strong', { class: 'sub-head' }, '一键 IPTV 端口绑定'),
        bdg(bindings.length ? 'ok' : 'muted', bindings.length ? `已绑定 ${bindings.length} 口` : '未绑定')
      ),
      bdg('muted', '端口 VLAN 直通')
    ),
    activeStrip,
    h('div', { class: 'subont-radio-grid' },
      fld('目标 LAN 网口', portSel),
      fld('IPTV VLAN ID (1–4094)', vlanIn),
      fld('组播 VLAN (可选)', mcastIn)
    ),
    spread(8, h('span', { class: 'hint' }, '直接下发从光猫网口 VLAN 规则，机顶盒即插即看'), bindB)
  );
}

// ---------------------------------------------------------------------------
// 4. FTTR Page: Multi-Sub-ONT Batch Operations Toolbar
// ---------------------------------------------------------------------------

export function renderFttrBatchToolbar(ctx, {
  onus = [],
  isReplay = false,
  selectedIds = new Set(),
  initialResult = null,
  onBatchResult = null,
  onSelectionChange = null,
  onDone = null,
}) {
  const allIds = onus.map(normalizeOnuId).filter((id) => id !== null);
  const onlineIds = onus
    .filter((o) => Boolean(o?.online) && !o?.blocked)
    .map(normalizeOnuId)
    .filter((id) => id !== null);

  const countBdg = bdg(selectedIds.size > 0 ? 'info' : 'muted', `已选 ${selectedIds.size} / ${allIds.length} 台`);
  const resultSlot = h('div', { class: 'stack', style: { gap: '6px' } });

  const actionBtns = [];
  const syncSelectionUi = () => {
    countBdg.className = `badge badge-${selectedIds.size > 0 ? 'info' : 'muted'}`;
    countBdg.textContent = `已选 ${selectedIds.size} / ${allIds.length} 台`;
    for (const b of actionBtns) {
      b.disabled = Boolean(isReplay || selectedIds.size === 0);
    }
  };

  const paintBatchBreakdown = (res) => {
    clearEl(resultSlot);
    if (!res) return;
    const sum = summarizeBatchResult(res);
    const chips = sum.items.map((it) => {
      const tone = it.status === 'ok' ? 'ok' : it.status === 'unsupported' ? 'warn' : 'danger';
      const label = it.status === 'ok'
        ? `ONU #${it.onu_id} 成功`
        : it.status === 'unsupported'
          ? `ONU #${it.onu_id} 不支持${it.reason ? `（${it.reason}）` : ''}`
          : `ONU #${it.onu_id} 失败${it.reason ? `（${it.reason}）` : ''}`;
      return bdg(tone, label);
    });
    const dismissB = mkBtn('关闭明细', 'btn-sm btn-ghost', false, () => {
      if (onBatchResult) onBatchResult(null);
      clearEl(resultSlot);
    });
    resultSlot.appendChild(
      alrt(
        sum.tone,
        spread(8, h('span', null, sum.summary), dismissB),
        chips.length ? row(6, ...chips) : null
      )
    );
  };

  const execBatch = async (op, params, btnEl, busyTxt) => {
    let payload;
    try {
      payload = buildBatchPayload(op, [...selectedIds], params);
    } catch (err) {
      ctx.store?.toast?.(String(err?.message || err), 'warn');
      return;
    }
    const prevTxt = btnEl ? btnEl.textContent : '';
    if (btnEl) { btnEl.disabled = true; btnEl.textContent = busyTxt; }
    try {
      const res = assertOkResponse(
        await ctx.api.post(FTTR_BATCH_API, payload, { timeoutMs: 60000 }),
        `批量操作 ${op} 失败`
      );
      const sum = summarizeBatchResult(res);
      if (onBatchResult) onBatchResult(res);
      paintBatchBreakdown(res);
      ctx.store?.toast?.(sum.summary, sum.tone, 4500);
      if (onDone) await onDone();
    } catch (err) {
      ctx.store?.toast?.(`批量操作失败：${err?.message || err}`, 'danger');
    } finally {
      if (btnEl) {
        btnEl.textContent = prevTxt;
        btnEl.disabled = Boolean(isReplay || selectedIds.size === 0);
      }
    }
  };

  const openBatchIptvModal = (triggerBtn) => {
    if (selectedIds.size === 0) return;
    const portSel = h('select', { class: 'select' },
      ...[1, 2, 3, 4, 5, 6, 7, 8].map((p) => h('option', { value: String(p), selected: p === 4 }, `LAN${p}`))
    );
    portSel.value = '4';
    const modeSel = h('select', { class: 'select' },
      h('option', { value: 'bind', selected: true }, '绑定 IPTV VLAN'),
      h('option', { value: 'unbind' }, '解除 IPTV 绑定')
    );
    modeSel.value = 'bind';
    const vlanIn = h('input', { type: 'number', class: 'input', min: 1, max: 4094, value: '43' });
    const mcastIn = h('input', { type: 'number', class: 'input', min: 1, max: 4094, placeholder: '可选组播 VLAN' });
    const syncIptvInputs = () => {
      const unbind = modeSel.value === 'unbind';
      vlanIn.disabled = unbind;
      mcastIn.disabled = unbind;
    };
    modeSel.addEventListener('change', syncIptvInputs);
    syncIptvInputs();

    const okB = mkBtn(`对 ${selectedIds.size} 台从猫执行`, 'btn-primary', isReplay, async () => {
      const enabled = modeSel.value === 'bind';
      const params = { port: Number(portSel.value), enabled };
      if (enabled) {
        params.vlan_id = Number(vlanIn.value);
        if (String(mcastIn.value || '').trim() !== '') {
          params.multicast_vlan = Number(mcastIn.value);
        }
      }
      ctx.store?.closeModal?.();
      await execBatch('iptv_bind', params, triggerBtn, '批量绑定中…');
    });

    ctx.store?.openModal?.(
      '批量 IPTV 端口绑定',
      h('div', { class: 'stack', style: { gap: '10px' } },
        alrt('info', `目标从光猫：${[...selectedIds].map((id) => `#${id}`).join('、')}`, '将逐台下发从光猫网口 VLAN 规则并返回每台设备的执行明细。'),
        h('div', { class: 'grid-2' },
          fld('目标 LAN 口', portSel),
          fld('操作模式', modeSel),
          fld('IPTV VLAN ID (1–4094)', vlanIn),
          fld('组播 VLAN (可选)', mcastIn)
        )
      ),
      row(8, mkBtn('取消', '', false, () => ctx.store?.closeModal?.()), okB)
    );
  };

  const openBatchRebootModal = (triggerBtn) => {
    if (selectedIds.size === 0) return;
    const idsText = [...selectedIds].map((id) => `#${id}`).join('、');
    const okB = mkBtn(`确认重启 ${selectedIds.size} 台从猫`, 'btn-danger', isReplay, async () => {
      ctx.store?.closeModal?.();
      await execBatch('reboot', { confirm: true }, triggerBtn, '批量重启中…');
    });
    ctx.store?.openModal?.(
      '批量软重启从光猫',
      alrt('warn', `确认对 ${selectedIds.size} 台从光猫 (${idsText}) 下发远程软重启？`, '从光猫将在 20–60 秒内重启并自动重连，期间关联终端将短暂断连或漫游。'),
      row(8, mkBtn('取消', '', false, () => ctx.store?.closeModal?.()), okB)
    );
  };

  const selAllB = mkBtn('全选', 'btn-sm btn-ghost', allIds.length === 0, () => {
    selectedIds.clear();
    for (const id of allIds) selectedIds.add(id);
    if (onSelectionChange) onSelectionChange();
    syncSelectionUi();
  });
  const selOnlineB = mkBtn('仅选在线', 'btn-sm btn-ghost', onlineIds.length === 0, () => {
    selectedIds.clear();
    for (const id of onlineIds) selectedIds.add(id);
    if (onSelectionChange) onSelectionChange();
    syncSelectionUi();
  });
  const selNoneB = mkBtn('清空', 'btn-sm btn-ghost', false, () => {
    selectedIds.clear();
    if (onSelectionChange) onSelectionChange();
    syncSelectionUi();
  });

  const ledOffB = mkBtn('批量关灯', 'btn-sm', isReplay || selectedIds.size === 0, () => execBatch('led_off', {}, ledOffB, '关灯中…'));
  const ledOnB = mkBtn('批量开灯', 'btn-sm', isReplay || selectedIds.size === 0, () => execBatch('led_on', {}, ledOnB, '开灯中…'));
  const syncB = mkBtn('批量同步 Wi-Fi', 'btn-sm btn-primary', isReplay || selectedIds.size === 0, () => execBatch('wireless_sync', {}, syncB, '同步中…'));
  const iptvB = mkBtn('批量 IPTV 绑定', 'btn-sm', isReplay || selectedIds.size === 0, () => openBatchIptvModal(iptvB));
  const rebootB = mkBtn('批量重启', 'btn-sm btn-danger', isReplay || selectedIds.size === 0, () => openBatchRebootModal(rebootB));
  actionBtns.push(ledOffB, ledOnB, syncB, iptvB, rebootB);

  if (initialResult) {
    paintBatchBreakdown(initialResult);
  }

  const el = h('div', { class: 'rf-band-col fttr-batch-bar', 'data-fttr-batch': '1' },
    spread(8,
      row(6, h('strong', { class: 'sub-head' }, '多从光猫批量操作'), countBdg, selAllB, selOnlineB, selNoneB),
      row(6, ledOffB, ledOnB, syncB, iptvB, rebootB)
    ),
    resultSlot
  );
  el._syncSelectionUi = syncSelectionUi;
  return el;
}
