// SPDX-License-Identifier: GPL-2.0-only
// FerroOS OEM Parity Track 6 (WAN / PON Extras):
// 1. One-Click Single/Dual-Uplink Mode Wizard (`GET/POST /api/wan/uplink-wizard`)
// 2. Rogue-ONT Self-Check Toggle & PON Historical Alarm Log (`GET/POST /api/wan/pon-alarms`)

import {
  h,
  fmtTimestamp,
  patchChildren,
  renderAlert,
  renderBadge,
  renderButton,
  renderCard,
  renderDataTable,
  renderField,
  renderSelect,
  renderSwitchRow,
} from '../../lib/ui-kit.js';
import { WAN_WRITE_TIMEOUT_MS, clearEl, mkHead, openConfirmModal, renderErrorBox } from './common.js';

const UPLINK_MODES = [
  {
    id: 'single_pon',
    label: '单上行 · 光口 PON',
    desc: '光口独享外网，全部物理电口归属局域网 LAN',
    usesLan: false,
    usesWeights: false,
  },
  {
    id: 'single_lan',
    label: '电口纯路由 · 网口 WAN',
    desc: '当作路由器接在已拨号光猫后面：指定电口自动移出 LAN 桥作外网口，无损保留原 PON 参数',
    usesLan: true,
    usesWeights: false,
  },
  {
    id: 'dual_failover',
    label: '双上行 · PON + 网口主备',
    desc: '光口作为主线路，电口作为热备线路自动故障切换',
    usesLan: true,
    usesWeights: false,
  },
  {
    id: 'dual_balance',
    label: '双上行 · PON + 网口分流',
    desc: '光口与电口同时在线，按设定权重均衡分流外网流量',
    usesLan: true,
    usesWeights: true,
  },
];

const ALARM_CODE_META = {
  LOS: { label: 'LOS 断纤/无光', tone: 'danger' },
  LOF: { label: 'LOF 帧失步', tone: 'danger' },
  HIGH_TEMP: { label: '光模块高温', tone: 'warn' },
  LOW_RX: { label: '收光过弱', tone: 'warn' },
  ROGUE_TX: { label: '长发光异常', tone: 'danger' },
};

const ROGUE_STATUS_META = {
  normal: { tone: 'ok', label: '自检正常' },
  warning: { tone: 'warn', label: '存在告警' },
  rogue_detected: { tone: 'danger', label: '检测到长发光异常' },
  disabled: { tone: 'muted', label: '自检已关闭' },
  no_pon_hardware: { tone: 'muted', label: '未检出光模块' },
  unavailable: { tone: 'muted', label: '自检不可用' },
  insufficient_data: { tone: 'warn', label: '自检数据不足' },
};

function isReplay(ctx) {
  return Boolean(ctx?.api?.isReplayMode?.() || ctx?.store?.getState?.()?.viewMode === 'replay');
}

function fmtOpticalSummary(row) {
  const parts = [];
  if (row?.rx_dbm != null && !Number.isNaN(Number(row.rx_dbm))) parts.push(`RX ${Number(row.rx_dbm).toFixed(2)} dBm`);
  if (row?.tx_dbm != null && !Number.isNaN(Number(row.tx_dbm))) parts.push(`TX ${Number(row.tx_dbm).toFixed(2)} dBm`);
  if (row?.temp_c != null && !Number.isNaN(Number(row.temp_c))) parts.push(`${Number(row.temp_c).toFixed(1)} °C`);
  if (row?.bias_ma != null && !Number.isNaN(Number(row.bias_ma))) parts.push(`${Number(row.bias_ma).toFixed(1)} mA`);
  return parts.length ? parts.join(' · ') : '--';
}

function fmtAlarmTime(tsSec) {
  const n = Number(tsSec);
  if (!Number.isFinite(n) || n <= 0) return '--';
  return fmtTimestamp(n > 1e12 ? Math.floor(n / 1000) : n);
}

/**
 * Render the One-Click Single/Dual-Uplink Mode Wizard card (`GET/POST /api/wan/uplink-wizard`).
 */
export async function renderUplinkWizardCard(ctx) {
  const host = h('div', { class: 'stack', 'data-oem-card': 'uplink-wizard' });
  const dis = isReplay(ctx);

  async function load() {
    let data;
    try {
      data = await ctx.api.get('/api/wan/uplink-wizard');
    } catch (e) {
      clearEl(host);
      host.appendChild(renderCard(
        mkHead('单/双上行模式一键向导', renderBadge('danger', '读取失败')),
        renderErrorBox('无法读取上行拓扑状态', e, load)
      ));
      return;
    }

    const d = data && typeof data === 'object' ? data : {};
    const supportedMap = new Map(
      (Array.isArray(d.supported_modes) ? d.supported_modes : []).map((m) => [m.id, Boolean(m.supported)])
    );
    const curMode = UPLINK_MODES.some((m) => m.id === d.mode) ? d.mode : 'single_pon';
    let selMode = curMode;

    const candPorts = Array.isArray(d.candidate_lan_ports) && d.candidate_lan_ports.length
      ? d.candidate_lan_ports
      : ['lan1', 'lan2', 'lan3', 'lan4', 'lan5'];
    const curLanPort = d.lan_port && candPorts.includes(d.lan_port) ? d.lan_port : candPorts[0];
    const curLanProto = d.wan2_proto === 'pppoe' || (curMode === 'single_lan' && d.wan_proto === 'pppoe') ? 'pppoe' : 'dhcp';
    const initPonW = Number.isFinite(Number(d.pon_weight)) && Number(d.pon_weight) >= 1 ? Number(d.pon_weight) : 50;
    const initLanW = Number.isFinite(Number(d.lan_weight)) && Number(d.lan_weight) >= 1 ? Number(d.lan_weight) : 50;

    const portSel = renderSelect(
      candPorts.map((p) => [p, p.toUpperCase()]),
      curLanPort,
      { disabled: dis, 'aria-label': '上行电口选择' }
    );
    const protoSel = renderSelect(
      [
        ['dhcp', 'DHCP 自动获取'],
        ['pppoe', 'PPPoE 宽带拨号'],
      ],
      curLanProto,
      { disabled: dis, 'aria-label': '电口上行协议' }
    );
    const ponWIn = h('input', {
      class: 'input mono',
      type: 'number',
      min: 1,
      max: 100,
      value: String(initPonW),
      disabled: dis,
      'aria-label': 'PON 光口权重',
    });
    ponWIn.value = String(initPonW);
    const lanWIn = h('input', {
      class: 'input mono',
      type: 'number',
      min: 1,
      max: 100,
      value: String(initLanW),
      disabled: dis,
      'aria-label': '网口 WAN 权重',
    });
    lanWIn.value = String(initLanW);

    const lanOptsBox = h('div', { class: 'form-grid' },
      renderField('指定电口 WAN 端口', portSel, '切换时自动移出局域网网桥，保留其余电口防失联'),
      renderField('电口上行接入方式', protoSel, '可在下方宽带线路列表中随时补充 PPPoE 账号密码')
    );
    const weightOptsBox = h('div', { class: 'form-grid' },
      renderField('光口 PON 分流权重 (1–100)', ponWIn),
      renderField('电口 WAN 分流权重 (1–100)', lanWIn)
    );

    const modeBtns = new Map();
    const syncUi = () => {
      const meta = UPLINK_MODES.find((m) => m.id === selMode) || UPLINK_MODES[0];
      lanOptsBox.hidden = !meta.usesLan;
      weightOptsBox.hidden = !meta.usesWeights;
      for (const [id, btn] of modeBtns) {
        const active = id === selMode;
        btn.className = `scenario-pill${active ? ' active' : ''}`;
        btn.setAttribute('aria-pressed', String(active));
      }
    };

    const modeStrip = h('div', { class: 'scenario-pills', role: 'group', 'aria-label': '上行拓扑模式' },
      ...UPLINK_MODES.map((m) => {
        const supported = supportedMap.size ? supportedMap.get(m.id) !== false : true;
        const b = h('button', {
          type: 'button',
          class: `scenario-pill${selMode === m.id ? ' active' : ''}`,
          disabled: dis || !supported,
          'data-uplink-mode': m.id,
          title: supported ? m.desc : '当前板卡无内置 PON 光口',
          onClick: () => {
            if (dis || !supported) return;
            selMode = m.id;
            syncUi();
          },
        }, m.label);
        modeBtns.set(m.id, b);
        return b;
      })
    );
    syncUi();

    const errHost = h('div', null);
    const applyBtn = renderButton('一键应用上行模式', 'btn-sm btn-primary', async () => {
      if (dis) return;
      clearEl(errHost);
      const meta = UPLINK_MODES.find((m) => m.id === selMode) || UPLINK_MODES[0];
      const pw = Math.trunc(Number(ponWIn.value));
      const lw = Math.trunc(Number(lanWIn.value));
      if (meta.usesWeights && (!Number.isFinite(pw) || !Number.isFinite(lw) || pw < 1 || pw > 100 || lw < 1 || lw > 100)) {
        errHost.appendChild(renderAlert('warn', '分流权重无效', '光口与电口权重均须为 1–100 的整数。'));
        return;
      }

      const payload = { mode: selMode };
      if (meta.usesLan) {
        payload.lan_port = portSel.value;
        payload.lan_proto = protoSel.value;
      }
      if (meta.usesWeights) {
        payload.pon_weight = pw;
        payload.lan_weight = lw;
      }

      const execute = async () => {
        applyBtn.disabled = true;
        applyBtn.textContent = '切换中…';
        try {
          const res = await ctx.api.post('/api/wan/uplink-wizard', payload, { timeoutMs: WAN_WRITE_TIMEOUT_MS });
          ctx.store?.toast?.(res?.message || `已切换至${meta.label}`, 'ok');
          await load();
        } catch (e) {
          clearEl(errHost);
          errHost.appendChild(renderErrorBox('切换上行模式失败', e));
          applyBtn.disabled = dis;
          applyBtn.textContent = '一键应用上行模式';
        }
      };

      if (typeof ctx.store?.openModal === 'function') {
        openConfirmModal(ctx, {
          title: '确认切换上行模式',
          summary: `即将切换为「${meta.label}」${meta.usesLan ? `（电口 ${portSel.value.toUpperCase()}）` : ''}`,
          detail: '系统将通过 90 秒自动回滚事务原子更新网络与多线策略；如切换后失联将自动恢复原配置。',
          confirmLabel: '确认切换',
          danger: false,
          onConfirm: execute,
        });
      } else {
        await execute();
      }
    }, { disabled: dis });

    const curMeta = UPLINK_MODES.find((m) => m.id === curMode) || UPLINK_MODES[0];
    const brPorts = Array.isArray(d.br_lan_ports) && d.br_lan_ports.length ? d.br_lan_ports.join(', ') : '--';
    const summaryStrip = h('div', { class: 'grid-3' },
      h('div', { class: 'metric-cell' },
        h('span', { class: 't-micro t-muted' }, '当前上行主口 (WAN)'),
        h('strong', { class: 'mono t-body' }, `${d.wan_device || '--'} (${(d.wan_proto || '--').toUpperCase()})`),
        h('span', { class: 't-micro t-muted' }, d.saved_pon_device
          ? `已记忆光口配置 (${String(d.saved_pon_proto || 'pppoe').toUpperCase()})`
          : '默认使用内置光口上联')),
      h('div', { class: 'metric-cell' },
        h('span', { class: 't-micro t-muted' }, '第二上行口 (WAN2 / 多线)'),
        h('strong', { class: 'mono t-body' }, d.wan2_enabled ? `${d.wan2_device || '--'} · ${d.mwan_mode === 'weighted_balance' ? '负载均衡' : '主备容灾'}` : '未启用'),
        h('span', { class: 't-micro t-muted' }, d.mwan_enabled ? '多线调度策略已激活' : '单上行直通模式')),
      h('div', { class: 'metric-cell' },
        h('span', { class: 't-micro t-muted' }, '局域网有线管理口'),
        h('strong', { class: 'mono t-body' }, brPorts.toUpperCase()),
        h('span', { class: 't-micro t-muted' }, '始终保留至少 1 个有效有线管理口'))
    );

    clearEl(host);
    host.appendChild(renderCard(
      mkHead('单/双上行模式一键向导', renderBadge('info', curMeta.label), applyBtn),
      h('div', { class: 'stack' },
        errHost,
        d.wan_operating_mode === 'bridge'
          ? renderAlert('warn', '当前处于光猫桥接模式', '光口当前已被桥接模式占用；如需切换光口路由或双上行，请先切回路由模式。')
          : null,
        summaryStrip,
        h('div', { class: 'stack', style: { gap: '6px' } },
          h('span', { class: 't-caption t-muted' }, '选择目标上行拓扑（修改受 90 秒自动回滚事务保护）'),
          modeStrip
        ),
        lanOptsBox,
        weightOptsBox,
        h('div', { class: 'hint' }, dis
          ? '当前处于只读回放模式，已锁定上行拓扑变更。'
          : '提示：从光口切换至单网口 WAN 时会自动保留原光口 VLAN 与 PPPoE 凭据，切回光口模式即可无感恢复。')
      )
    ));
  }

  await load();
  return host;
}

/**
 * Render the Rogue-ONT Self-Check Toggle & PON Alarm History card (`GET/POST /api/wan/pon-alarms`).
 */
export async function renderPonAlarmsCard(ctx, signal) {
  const host = h('div', { class: 'stack', 'data-oem-card': 'pon-alarms' });
  const dis = isReplay(ctx);

  let seq = 0, busy = false;
  let update = null;
  host._refresh = () => load(true);
  async function load(background = false) {
    if (signal?.aborted || (background === true && busy)) return;
    const id = ++seq;
    let data;
    try {
      data = await ctx.api.get('/api/wan/pon-alarms', { signal });
      if (signal?.aborted || id !== seq) return;
    } catch (e) {
      if (signal?.aborted || id !== seq || (background === true && update)) return;
      update = null;
      clearEl(host);
      host.appendChild(renderCard(
        mkHead('长发光检测与 PON 历史告警', renderBadge('danger', '读取失败')),
        renderErrorBox('无法读取 PON 告警与自检状态', e, load)
      ));
      return;
    }

    const d = data && typeof data === 'object' ? data : {};
    if (background === true && update) return update(d);
    let ponPresent = d.pon_hardware_present !== false;
    const rogueEnabled = d.rogue_check_enabled !== false;
    let history = [];
    const status = h('span', null);
    const readings = h('div', { class: 'stack' });

    const errHost = h('div', null);
    const rogueSw = h('input', {
      type: 'checkbox',
      class: 'apple-switch',
      role: 'switch',
      checked: rogueEnabled,
      disabled: dis,
      'aria-label': '长发光异常自检开关',
    });
    rogueSw.checked = rogueEnabled;

    rogueSw.addEventListener('change', async () => {
      if (dis || busy) return;
      busy = true;
      ++seq;
      const next = Boolean(rogueSw.checked);
      rogueSw.disabled = true;
      clearEl(errHost);
      try {
        const res = await ctx.api.post('/api/wan/pon-alarms', {
          action: 'set_rogue_check',
          rogue_check_enabled: next,
        }, { timeoutMs: WAN_WRITE_TIMEOUT_MS });
        ctx.store?.toast?.(res?.message || (next ? '已开启长发光异常自检' : '已关闭长发光异常自检'), next ? 'ok' : 'warn');
        await load();
      } catch (e) {
        rogueSw.checked = !next;
        rogueSw.disabled = dis;
        errHost.appendChild(renderErrorBox('更新长发光自检开关失败', e));
      } finally { busy = false; }
    });

    const selfCheckBtn = renderButton('立即执行长发光自检', 'btn-sm', async () => {
      if (dis || busy) return;
      busy = true;
      ++seq;
      selfCheckBtn.disabled = true;
      selfCheckBtn.textContent = '自检中…';
      try {
        const res = await ctx.api.post('/api/wan/pon-alarms', { action: 'self_check' }, { timeoutMs: WAN_WRITE_TIMEOUT_MS });
        const meta = ROGUE_STATUS_META[res?.rogue_status] || ROGUE_STATUS_META.unavailable;
        const missing = ['unavailable', 'insufficient_data', 'no_pon_hardware'].includes(res?.rogue_status);
        const passed = res?.self_check_passed === true && meta.tone === 'ok';
        const tone = passed ? 'ok' : missing || res?.self_check_passed == null ? 'warn' : 'danger';
        ctx.store?.toast?.(missing ? meta.label : res?.message || (passed ? meta.label : '长发光自检未通过或数据不足'), tone);
        await load();
      } catch (e) {
        errHost.appendChild(renderErrorBox('长发光自检失败', e));
        selfCheckBtn.disabled = dis || !ponPresent;
        selfCheckBtn.textContent = '立即执行长发光自检';
      } finally { busy = false; }
    }, { disabled: dis || !ponPresent });

    const clearBtn = renderButton('清空告警历史', 'btn-sm', async () => {
      if (dis || busy) return;
      busy = true;
      ++seq;
      clearBtn.disabled = true;
      try {
        await ctx.api.post('/api/wan/pon-alarms', { action: 'clear' }, { timeoutMs: WAN_WRITE_TIMEOUT_MS });
        ctx.store?.toast?.('PON 历史告警记录已清空', 'ok');
        await load();
      } catch (e) {
        errHost.appendChild(renderErrorBox('清空告警历史失败', e));
        clearBtn.disabled = dis || history.length === 0;
      } finally { busy = false; }
    });

    update = (d) => {
      ponPresent = d.pon_hardware_present !== false;
      const optical = d.optical || {};
      let key = d.rogue_status;
      if (!ponPresent) key = 'no_pon_hardware';
      else if (key === 'normal' && (d.self_check_passed === false ||
        [optical.tx_dbm, optical.tx_laser, optical.bias_ma].some((v) => v == null))) key = 'insufficient_data';
      const rogueMeta = ROGUE_STATUS_META[key] || ROGUE_STATUS_META.unavailable;
      const incomplete = rogueMeta === ROGUE_STATUS_META.unavailable || rogueMeta === ROGUE_STATUS_META.insufficient_data;
      const activeAlarms = Array.isArray(d.active_alarms) ? d.active_alarms : [];
      const thresholds = d.thresholds || {};
      history = Array.isArray(d.history) ? d.history : [];
      selfCheckBtn.disabled = dis || !ponPresent;
      clearBtn.disabled = dis || !history.length;
      rogueSw.checked = d.rogue_check_enabled !== false;
      patchChildren(status, [renderBadge(rogueMeta.tone, rogueMeta.label, true)]);

      const activeSection = !ponPresent
        ? renderAlert('info', '未检测到 PON 光模块', '当前板卡或运行环境无内置 PON 硬件节点，长发光监测待命。')
        : activeAlarms.length
          ? h('div', { class: 'stack', style: { gap: '8px' } },
            ...activeAlarms.map((a) => renderAlert(
              a.severity === 'critical' ? 'danger' : 'warn',
              `${ALARM_CODE_META[a.code]?.label || a.code}（活跃告警）`,
              a.message || ''
            ))
          )
          : incomplete ? renderAlert('warn', '尚无足够读数判断光模块状态', rogueMeta.label)
          : renderAlert('ok', '当前无活跃 PON 物理告警', `监控阈值：高温 ≥ ${thresholds.high_temp_c ?? 75}°C · 弱光 ≤ ${thresholds.low_rx_dbm ?? -28} dBm · 过发 > ${thresholds.high_tx_dbm ?? 7} dBm · 偏流 > ${thresholds.high_bias_ma ?? 65} mA`);

      const historyTable = renderDataTable(
        [
          { key: 'ts_sec', label: '记录时间', mono: true, render: (r) => fmtAlarmTime(r.ts_sec) },
          {
            key: 'code',
            label: '告警类型',
            render: (r) => {
              const m = ALARM_CODE_META[r.code] || { label: r.code || '--', tone: 'muted' };
              return renderBadge(r.active ? m.tone : 'ok', m.label);
            },
          },
          {
            key: 'active',
            label: '状态',
            render: (r) => renderBadge(r.active ? 'danger' : 'ok', r.active ? '触发' : '已恢复'),
          },
          { key: 'message', label: '详情' },
          { key: 'optical', label: '光模块快照', mono: true, render: (r) => fmtOpticalSummary(r) },
        ],
        history,
        '暂无 PON 历史告警记录（循环保留最近 128 条）'
      );

      const historyDisclosure = h(
        'details',
        { class: 'adv-disclosure', open: activeAlarms.length > 0 ? true : undefined },
        h('summary', null, `历史告警记录（${history.length} / ${d.history_cap || 128} 条）`),
        h('div', { class: 'stack', style: { marginTop: '10px' } }, historyTable)
      );

      patchChildren(readings, [activeSection, historyDisclosure]);
    };
    update(d);
    clearEl(host);
    host.appendChild(renderCard(
      mkHead(
        '长发光自检与历史告警',
        status,
        h('div', { class: 'row', style: { gap: '8px', flexWrap: 'wrap' } }, selfCheckBtn, clearBtn)
      ),
      h('div', { class: 'stack' },
        errHost,
        renderSwitchRow(
          '长发光异常自动监测',
          '持续监测未获局端授权发光、发射功率超限与激光偏置电流异常，避免影响同分光器其他用户',
          rogueSw
        ),
        readings
      )
    ));
  }

  await load();
  return host;
}

/**
 * Synchronous non-blocking mount helper invoked from `views/wan/pon.js`.
 */
export function mountPonOemExtras(ctx, signal) {
  const box = h('div', { class: 'stack', 'data-oem-extras': 'pon' });
  let disposed = false;
  box._cleanup = () => { disposed = true; };

  Promise.all([
    renderUplinkWizardCard(ctx).catch(() => null),
    renderPonAlarmsCard(ctx, signal).catch(() => null),
  ]).then(([wizardEl, alarmsEl]) => {
    if (disposed) return;
    clearEl(box);
    if (wizardEl) box.appendChild(wizardEl);
    if (alarmsEl) {
      box.appendChild(alarmsEl);
      box._refresh = alarmsEl._refresh;
    }
  });

  return box;
}
