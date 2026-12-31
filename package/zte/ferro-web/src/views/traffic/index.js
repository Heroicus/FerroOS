// SPDX-License-Identifier: GPL-2.0-only
// FerroOS 6.2.0 Smart QoS Dual-Panel Workbench & Brand App Control

import { createNpuPanel } from './npu.js';
import { renderIfaceLimitsPanel } from './iface-limits.js';
import { renderLiveAppsPane } from './live-apps.js';
import { readout } from '../../lib/readout.js';
import {
  h, clearEl, patchChildren, createAutoRefresh, fmtBytes, fmtTimestamp,
  renderAlert, renderBadge, renderButton, renderCard,
  renderField, renderSelect, renderStatTile, renderSwitchRow, renderTabs,
} from '../../lib/ui-kit.js';

const QUEUE_META = [
  ['Q0', '控制与语音', '控制/语音', 'DNS / 语音通话 / 握手信令', 0, 'var(--accent)'],
  ['Q1', '实时对战与游戏', '竞技游戏', '联机对战 / 实时交互', 64, 'var(--accent-hi)'],
  ['Q2', '社交与交互', '社交交互', '即时通讯 / 网页浏览', 48, 'var(--cyan)'],
  ['Q3', '视频会议与直播', '视频会议', '实时音视频 / 互动直播', 32, 'var(--chart-down)'],
  ['Q4', '默认均衡流量', '默认均衡', '综合网页与常规业务', 24, 'var(--chart-down)'],
  ['Q5', '影音流媒体', '影音流媒', '超清长视频 / 短视频', 16, 'var(--chart-up)'],
  ['Q6', '高速下载', '高速下载', '云盘同步 / 大文件传输', 8, 'var(--warn)'],
  ['Q7', '后台与 P2P', '后台传输', 'P2P 传输 / 后台更新', 4, 'var(--muted)'],
].map(([code, label, shortLabel, desc, defaultWeight, bar], id) => ({ id, code, label, shortLabel, desc, defaultWeight, bar }));

const QOS_SCENARIOS = [
  ['smart', '均衡日常', '应用自动识别与 8 队列均衡调度，兼顾交互响应与满速吞吐', 1, 0, 'bbr', 'auto', 1, 'auto'],
  ['gaming', '竞技游戏', '延迟自适应调速与低延迟无线空口队列，优先转发联机对战包', 1, 1, 'bbr', 'gaming', 1, 'on'],
  ['streaming', '观影直播', '平稳保障 4K 影音与互动直播带宽，降低卡顿与缓冲抖动', 1, 0, 'bbr', 'auto', 1, 'auto'],
  ['download', '满速下载', '吞吐优先无线调度，充分释放大文件与云盘高速下载带宽', 1, 0, 'bbr', 'throughput', 0, 'auto'],
  ['off', '关闭流控', '停用智能队列整形与主动限速，不执行 SQM 队列整形', 0, 0, 'bbr', 'auto', 0, 'off'],
].map(([id, label, desc, en, ar, tcp_cc, aql_mode, sq0, ecn]) => ({
  id, label, desc, enabled: Boolean(en), autorate: Boolean(ar), tcp_cc, aql_mode, strict_q0: Boolean(sq0), ecn,
}));

const AQL_OPTS = [['gaming', '电竞低延迟'], ['auto', '均衡自适应'], ['throughput', '极限吞吐']];
const ECN_OPTS = [['auto', '自动协商'], ['on', '始终开启'], ['off', '关闭']];

const clean = (v) => String(v ?? '').replace(/[\t\r\n]+/g, ' ').trim();
const cardHead = (title, badge, right) => h('div', { class: 'spread' },
  h('div', { class: 'row', style: { gap: '8px' } }, h('h3', null, title), badge),
  right
);
const symTabs = (items, activeId, onChange) => {
  const bar = renderTabs(items, activeId, onChange);
  bar.className = 'subtabs sym-subtabs';
  return bar;
};
function readTrafficTabParam(ctx, subRoute, validTabs, fallback) {
  const fromQs = (raw) => {
    const s = String(raw || '');
    const i = s.indexOf('?');
    if (i < 0) return '';
    try { return String(new URLSearchParams(s.slice(i + 1)).get('tab') || '').trim().toLowerCase(); } catch (_) { return ''; }
  };
  for (const src of [subRoute, ctx?.store?.getState?.()?.route?.hash, globalThis.location?.hash, globalThis.location?.search]) {
    const v = fromQs(src);
    if (v && validTabs.includes(v)) return v;
  }
  return fallback;
}
const showErr = (el, title, err, retry) => {
  patchChildren(el, [
    renderAlert('danger', title, String(err?.message || err)),
    h('div', { class: 'row' }, renderButton('重试', 'btn-sm btn-primary', retry)),
  ]);
};

function fmtCount(val) {
  const n = Math.max(0, Math.round(Number(val || 0)));
  if (n >= 1e8) return `${(n / 1e8).toFixed(2)} 亿`;
  if (n >= 1e4) return `${(n / 1e4).toFixed(1)} 万`;
  return n.toLocaleString('en-US');
}

function normAql(raw) {
  const v = String(raw || '').trim().toLowerCase();
  return (v === 'gaming' || v === 'lowlat') ? 'gaming' : v === 'throughput' ? 'throughput' : 'auto';
}
const aqlText = (m) => (AQL_OPTS.find(([k]) => k === normAql(m))?.[1] || '均衡自适应').replace(/\s*\([^)]+\)/, '');
const normEcn = (v) => (v === true || v === 1 || v === '1' || v === 'on') ? 'on' : (v === false || v === 0 || v === '0' || v === 'off') ? 'off' : 'auto';

function detectScenario(d) {
  const p = String(d?.profile || '').trim().toLowerCase();
  if (d?.enabled === false || p === 'off' || p === 'disabled') return 'off';
  if (p === 'gaming' || p === 'lowlat') return 'gaming';
  if (p === 'streaming') return 'streaming';
  if (p === 'download' || p === 'throughput') return 'download';
  return 'smart';
}

function readBwMbps(d) {
  const toM = (v) => (v != null && Number(v) > 0 && Number.isFinite(Number(v))) ? Math.round((Number(v) / 1e6) * 10) / 10 : 0;
  return { upMbps: toM(d?.upload_bit_s), downMbps: toM(d?.download_bit_s) };
}

function resolveStrictInfo(data) {
  const live = data?.sqm_live || {};
  const liveCfg = live.config || {};
  const profile = String(data?.profile || liveCfg.profile || '').trim().toLowerCase();
  if (profile === 'balanced') {
    return { hasMask: true, effectiveMask: 0 };
  }
  const hasLiveCfgMask = liveCfg.strict_mask != null && liveCfg.strict_mask !== '';
  const hasLiveMask = live.strict_mask != null && live.strict_mask !== '';
  const hasDataMask = data?.strict_mask != null && data?.strict_mask !== '';
  const raw = hasLiveCfgMask
    ? liveCfg.strict_mask
    : (hasLiveMask ? live.strict_mask : (hasDataMask ? data.strict_mask : null));
  const parsed = raw !== null ? Number(raw) : NaN;
  const hasMask = raw !== null && Number.isFinite(parsed);
  const rawMask = hasMask ? (Math.trunc(parsed) & 0xff) : 0;
  const strictQ0 = liveCfg.strict_q0 != null
    ? Boolean(liveCfg.strict_q0)
    : (live.strict_q0 != null
      ? Boolean(live.strict_q0)
      : (data?.strict_q0 === true || data?.strict_q0 === 1 || data?.strict_q0 === '1'));
  const effectiveMask = rawMask !== 0 ? rawMask : (strictQ0 ? 1 : 0);
  return { hasMask, effectiveMask };
}

function buildQueues(data) {
  const live = data?.sqm_live || {};
  const lqArr = Array.isArray(live.queues) ? live.queues : [];
  const cqArr = Array.isArray(data?.queues) ? data.queues : [];
  const ww = Array.isArray(data?.wan_weights) ? data.wan_weights : [];
  const { hasMask, effectiveMask } = resolveStrictInfo(data);
  const qosAvail = live.qos_available !== false && live.available !== false && lqArr.length > 0;
  const queues = QUEUE_META.map((m) => {
    const cq = cqArr.find((q) => Number(q.id) === m.id) || {};
    const lq = lqArr.find((q) => Number(q.id) === m.id) || {};
    const cfgWeight = ww[m.id] != null ? Number(ww[m.id]) : (cq.weight != null ? Number(cq.weight) : m.defaultWeight);
    const isSp = ((effectiveMask & (1 << m.id)) !== 0) || (!hasMask && cq.mode === 'strict_priority');
    return {
      ...m, isSp, cfgWeight,
      weight: lq.weight != null ? Number(lq.weight) : cfgWeight,
      flows: Math.max(0, Number(lq.flows || 0)),
      pkts: Math.max(0, Number(lq.pkts || 0)),
      bytes: Math.max(0, Number(lq.bytes || 0)),
    };
  });
  return {
    queues, qosAvail,
    totalFlows: queues.reduce((s, q) => s + q.flows, 0),
    totalPkts: queues.reduce((s, q) => s + q.pkts, 0),
    totalBytes: queues.reduce((s, q) => s + q.bytes, 0),
  };
}

function renderQueueSpectrum(queues, totalFlows, totalBytes, selection) {
  let liveDetail = null;
  const detail = h('div', { class: 'npu-spec-detail spread t-caption t-muted', ref: (el) => { liveDetail = el; } });
  let activeIdx = queues.findIndex((q) => q.bytes > 0 || q.flows > 0);
  if (selection.idx != null) activeIdx = selection.idx;
  if (activeIdx < 0) activeIdx = 0;
  const cols = new Array(queues.length);

  const paintDetail = (idx) => {
    const q = queues[idx] || queues[0];
    if (!q) return;
    cols.forEach((c, i) => { if (!c) return; c.setAttribute('aria-pressed', String(i === idx)); c.className = i === idx ? 'npu-ch is-active' : 'npu-ch'; });
    patchChildren(liveDetail || detail, [
      h('div', { class: 'row' },
        renderBadge(q.isSp ? 'info' : 'muted', `${q.code} · ${q.label}`),
        h('span', { class: 'hint' }, q.desc)),
      h('div', { class: 'row mono t-micro' },
        h('span', null, `流 ${fmtCount(q.flows)}`),
        h('span', null, `流量 ${fmtBytes(q.bytes)}`),
        h('span', null, `包 ${fmtCount(q.pkts)}`),
        h('span', null, q.isSp ? '优先级：最高' : `权重：${q.cfgWeight}`)),
    ]);
  };

  const pcts = queues.map((q) => (totalBytes > 0 ? (q.bytes / totalBytes) * 100 : (totalFlows > 0 ? (q.flows / totalFlows) * 100 : 0)));
  const maxPct = Math.max(25, ...pcts);
  const grid = h('div', { class: 'npu-spec-grid' }, ...queues.map((q, idx) => {
    const pct = pcts[idx];
    const fill = pct > 0 ? Math.max(8, Math.min(100, Math.round((pct / maxPct) * 100))) : 0;
    const col = h('button', {
      type: 'button',
      'data-key': q.code,
      class: 'npu-ch',
      title: `${q.code} ${q.label} · ${q.desc}`,
      ref: (el) => { cols[idx] = el; },
      onClick: () => { selection.idx = idx; const d = liveDetail || detail; d.hidden = false; paintDetail(idx); },
    },
    h('div', { class: 'npu-ch-top' },
      h('span', { class: 'npu-ch-code mono t-micro' }, q.code),
      q.isSp ? renderBadge('info', 'SP 优先') : null),
    h('div', { class: 'npu-ch-meter', style: { '--fill': `${fill.toFixed(1)}%`, '--bar': q.bar } },
      h('i', { class: 'npu-ch-fill' })),
    h('div', { class: 'npu-ch-meta' },
      h('span', { class: 'mono t-caption npu-ch-pct' }, `${pct.toFixed(1)}%`),
      h('span', { class: 'npu-ch-lbl' }, q.shortLabel)));
    return col;
  }));

  if (selection.idx != null) paintDetail(activeIdx);
  else detail.hidden = true;
  return h('div', { class: 'npu-spec stack' }, grid, detail);
}

// ── View 1: 智能流控与低延迟 (双面板左右紧凑并行 + 8 队列实时频谱) ─────────

function lowlatDetails(ctx, readOnly) {
  const uint = (n, unit = '') => Number.isSafeInteger(n) && n >= 0 ? `${n}${unit}` : '未采集';
  const isolated = value => value === true ? '已隔离' : value === false ? '未隔离' : '未采集';
  const mode = key => AQL_OPTS.find(([id]) => id === key)?.[1] || '未采集';
  return readout(ctx, '低延迟运行快照', async () => {
    if (readOnly) return h('p', { class: 'hint' }, '回放中不读取当前设备配置');
    const data = await ctx.api.get('/api/traffic/lowlat', { timeoutMs: 15000 });
    const live = data?.lowlat_live;
    if (data?.ok === false || live?.ok === false) throw new Error();
    if (!live || typeof live.running !== 'boolean') return h('p', { class: 'hint' }, '未采集低延迟运行数据');
    // The supervisor reports fallback values when stopped; fixed AQL modes do not track game flows.
    if (!live.running) return h('p', { class: 'hint' }, '低延迟服务未运行，未采集运行读数');
    const fields = [
      ['低延迟服务', '运行中'],
      ['AQL 策略', mode(live.aql_mode)],
      ['当前空口档位', mode(live.aql_effective)],
    ];
    if (live.aql_mode === 'auto') fields.push(
      ['活跃游戏流', uint(live.active_game_flows)],
      ['进入 / 退出低延迟', `${uint(live.hysteresis_enter_sec, ' s')} / ${uint(live.hysteresis_exit_sec, ' s')}`],
    );
    fields.push(
      ['CPU / IRQ 隔离', `${isolated(live.cpu_isolated)} / ${isolated(live.irq_isolated)}`],
      ['MLO 自愈计数', uint(live.mlo_heals)],
      ['状态更新时间', Number.isSafeInteger(live.updated_at) && live.updated_at > 0 ? fmtTimestamp(live.updated_at) : '未采集'],
    );
    return h('dl', { class: 'kv-list' }, ...fields.flatMap(([key, value]) =>
      [h('dt', null, key), h('dd', { class: 'mono' }, value)]));
  });
}

async function renderQosView(ctx, reload, readOnly = false) {
  const [qos, stats] = await Promise.allSettled([
    ctx.api.get('/api/traffic/qos'), readOnly ? null : ctx.api.get('/api/traffic/npu'),
  ]);
  const npu = createNpuPanel(ctx, stats.value, readOnly);
  if (qos.status === 'rejected') {
    const error = h('div');
    showErr(error, '流控数据加载失败', qos.reason, reload);
    const fallback = h('div', { class: 'stack' }, npu, error);
    fallback._cleanup = () => npu._cleanup?.();
    return fallback;
  }
  const data = qos.value;
  const sqmLive = data?.sqm_live || {};
  const ar = sqmLive.autorate || {};
  const liveCfg = sqmLive.config || {};
  const { upMbps, downMbps } = readBwMbps(data);
  const qStats = buildQueues(data);
  const legacyBalanced = String(data?.profile || '').trim().toLowerCase() === 'balanced' && data?.enabled !== false;

  const init = {
    scenario: detectScenario(data),
    enabled: Boolean(data?.enabled),
    autorate: Boolean(data?.autorate),
    upMbps, downMbps,
    tcp_cc: clean(data?.tcp_cc) || 'bbr',
    aql_mode: normAql(data?.aql_mode),
    strict_q0: (resolveStrictInfo(data).effectiveMask & 1) !== 0,
    ecn: normEcn(data?.ecn ?? liveCfg.ecn),
  };
  let scId = init.scenario;
  let busy = false;

  const availCc = Array.isArray(data?.available_tcp_cc) && data.available_tcp_cc.length ? [...data.available_tcp_cc] : ['bbr', 'cubic', 'reno'];
  if (!availCc.includes(init.tcp_cc)) availCc.unshift(init.tcp_cc);

  const enChk = h('input', { type: 'checkbox', class: 'apple-switch', role: 'switch', checked: init.enabled, disabled: readOnly });
  const arChk = h('input', { type: 'checkbox', class: 'apple-switch', role: 'switch', checked: init.autorate, disabled: readOnly });
  const sq0Chk = h('input', { type: 'checkbox', class: 'apple-switch', role: 'switch', checked: init.strict_q0, disabled: readOnly });
  const dnIn = h('input', { class: 'input mono', type: 'number', min: 0, max: 10000, step: 'any', placeholder: '0 不限速', value: String(init.downMbps), disabled: readOnly });
  const upIn = h('input', { class: 'input mono', type: 'number', min: 0, max: 10000, step: 'any', placeholder: '0 不限速', value: String(init.upMbps), disabled: readOnly });
  const ccSel = renderSelect(availCc.map((c) => [c, c.toUpperCase()]), init.tcp_cc, { disabled: readOnly });
  let curAql = init.aql_mode;
  const aqlBtns = new Map();
  const aqlSeg = h('div', { class: 'subtabs sym-subtabs aql-seg', role: 'group', 'aria-label': '无线空口队列模式' }, ...AQL_OPTS.map(([k, lbl]) => {
    const b = h('button', {
      type: 'button', class: `subtab${k === curAql ? ' active' : ''}`, disabled: readOnly,
      onClick: () => { curAql = k; sync(); },
    }, lbl);
    aqlBtns.set(k, b);
    return b;
  }));
  const ecnSel = renderSelect(ECN_OPTS, init.ecn, { disabled: readOnly });

  const dirtyBadge = renderBadge('info', '有未保存的更改');
  const advMeta = h('span', { class: 'hint mono' });
  const scDesc = h('div', { class: 'hint' });
  const scBtns = new Map();
  const saveBtn = renderButton('保存并应用', 'btn-sm btn-primary', () => submit(), { disabled: readOnly });
  const resetBtn = renderButton('放弃修改', 'btn-sm btn-ghost', () => reset(), { disabled: readOnly });

  const isDirty = () => (
    scId !== init.scenario || enChk.checked !== init.enabled || arChk.checked !== init.autorate
    || Number(upIn.value || 0) !== init.upMbps || Number(dnIn.value || 0) !== init.downMbps
    || ccSel.value !== init.tcp_cc || curAql !== init.aql_mode
    || sq0Chk.checked !== init.strict_q0 || ecnSel.value !== init.ecn
  );

  function sync() {
    const sc = QOS_SCENARIOS.find((s) => s.id === scId) || QOS_SCENARIOS[0];
    scDesc.textContent = sc.desc;
    scDesc.title = sc.desc;
    for (const [id, b] of scBtns) {
      b.className = `scenario-pill ${id === scId ? 'active' : ''}`.trim();
      b.setAttribute('aria-pressed', id === scId ? 'true' : 'false');
    }
    for (const [k, b] of aqlBtns) {
      b.className = `subtab${k === curAql ? ' active' : ''}`;
      b.setAttribute('aria-pressed', k === curAql ? 'true' : 'false');
    }
    advMeta.textContent = `${ccSel.value.toUpperCase()} · 空口 ${aqlText(curAql)} · ${sq0Chk.checked ? 'Q0 优先' : 'Q0 均衡'}`;
    const d = isDirty();
    dirtyBadge.style.display = d ? 'inline-flex' : 'none';
    resetBtn.style.display = d && !readOnly ? 'inline-flex' : 'none';
  }

  function reset() {
    scId = init.scenario; enChk.checked = init.enabled; arChk.checked = init.autorate;
    upIn.value = String(init.upMbps); dnIn.value = String(init.downMbps);
    ccSel.value = init.tcp_cc; curAql = init.aql_mode; sq0Chk.checked = init.strict_q0; ecnSel.value = init.ecn;
    sync();
  }

  async function submit() {
    if (busy || readOnly) return;
    const up = Number(upIn.value === '' ? 0 : upIn.value);
    const dn = Number(dnIn.value === '' ? 0 : dnIn.value);
    if (!Number.isFinite(up) || up < 0 || up > 10000 || !Number.isFinite(dn) || dn < 0 || dn > 10000) {
      return ctx.store.toast('带宽请填写 0 ~ 10000 之间的数值（0 表示不限速）', 'warn');
    }
    const profile = enChk.checked ? (scId === 'off' ? 'smart' : scId) : 'off';
    busy = true;
    saveBtn.disabled = true;
    for (const b of scBtns.values()) b.disabled = true;
    for (const b of aqlBtns.values()) b.disabled = true;
    try {
      const res = await ctx.api.post('/api/traffic/qos', {
        enabled: enChk.checked, profile,
        upload_bit_s: Math.round(up * 1e6), download_bit_s: Math.round(dn * 1e6),
        autorate: enChk.checked ? arChk.checked : false,
        tcp_cc: ccSel.value, aql_mode: normAql(curAql),
        strict_q0: sq0Chk.checked, ecn: ecnSel.value,
      }, { timeoutMs: 25000 });
      const ok = res?.applied_live !== false && res?.receipt?.top_status !== 'Degraded';
      ctx.store.toast(ok ? '流控与低延迟参数已保存并生效' : '配置已保存，硬件队列同步进行中', ok ? 'ok' : 'warn');
      await reload();
    } catch (err) {
      ctx.store.toast(`保存失败：${err?.message || err}`, 'danger');
    } finally {
      busy = false;
      if (saveBtn.isConnected !== false) saveBtn.disabled = readOnly;
      for (const b of scBtns.values()) if (b.isConnected !== false) b.disabled = readOnly;
      for (const b of aqlBtns.values()) if (b.isConnected !== false) b.disabled = readOnly;
    }
  }

  for (const el of [enChk, arChk, sq0Chk, upIn, dnIn, ccSel, ecnSel]) {
    el.addEventListener('change', () => {
      if (el === enChk) scId = enChk.checked ? (scId === 'off' ? 'smart' : scId) : 'off';
      sync();
    });
    if (el === upIn || el === dnIn) el.addEventListener('input', sync);
  }
  for (const sc of QOS_SCENARIOS) {
    scBtns.set(sc.id, h('button', {
      type: 'button', class: 'scenario-pill', title: sc.desc, disabled: readOnly,
      onClick: () => {
        scId = sc.id; enChk.checked = sc.enabled; arChk.checked = sc.autorate;
        if (availCc.includes(sc.tcp_cc)) ccSel.value = sc.tcp_cc;
        curAql = sc.aql_mode; sq0Chk.checked = sc.strict_q0; ecnSel.value = sc.ecn;
        sync();
      },
    }, sc.label));
  }
  sync();

  const curSc = QOS_SCENARIOS.find((s) => s.id === init.scenario) || QOS_SCENARIOS[0];
  const effU = Number(liveCfg.effective_upload || 0) > 0 ? Math.round(Number(liveCfg.effective_upload) / 100) / 10 : 0;
  const effD = Number(liveCfg.effective_download || 0) > 0 ? Math.round(Number(liveCfg.effective_download) / 100) / 10 : 0;
  const bwVal = !init.enabled ? '已关闭' : (init.upMbps || init.downMbps) ? `↓${init.downMbps || '不限'}M / ↑${init.upMbps || '不限'}M` : '智能分级 · 不限速';
  const bwSub = effU || effD ? '实效 ↓' + (effD || '不限') + 'M / ↑' + (effU || '不限') + 'M' : curSc.label;

  const standby = !init.enabled ? '流控未开启' : (!init.upMbps && !init.downMbps) ? '填写上下行带宽基线后生效' : Array.isArray(data?.autorate_reflectors) && data.autorate_reflectors.length ? `探测节点 ${data.autorate_reflectors.join(' / ')}` : '等待探测数据';
  const statusPill = h('span', { class: `badge badge-${init.enabled ? (qStats.qosAvail ? 'ok' : 'info') : 'muted'}` },
    h('span', { class: `status-dot ${init.enabled ? (qStats.qosAvail ? 'is-ok' : 'is-info') : ''}`.trim() }),
    init.enabled ? (qStats.qosAvail ? '硬件协同生效' : '已启用') : '已关闭'
  );
  const arHint = '实时跟踪链路延迟，拥塞时自动微调带宽上限';

  let qSeq = 0;
  const selection = { idx: null };
  const rttTile = h('div', { class: 'traffic-reading' });
  const queueTile = h('div', { class: 'traffic-reading' });
  const paintReadings = (stats, live) => {
    const measured = Number(live?.rtt_ms) > 0;
    const delta = live?.delta_ms;
    const base = live?.base_ms;
    patchChildren(rttTile, [renderStatTile('实时链路延迟', measured ? Number(live.rtt_ms).toFixed(1) + ' ms' : live?.running ? '探测中' : init.autorate ? '待机中' : '未开启',
      measured ? `基准 ${base ?? '—'} ms · 偏差 ${delta ?? '—'} ms` : init.autorate ? standby : '开启动态调速后测量',
      measured && delta != null ? (Number(delta) > 25 ? 'warn' : 'ok') : 'neutral')]);
    patchChildren(queueTile, [renderStatTile('拥塞与空口调度', `${init.tcp_cc.toUpperCase()} · ${aqlText(init.aql_mode)}`,
      stats.qosAvail ? '硬件队列运行中' : '等待队列采样',
      stats.qosAvail ? 'info' : 'neutral')]);
  };
  paintReadings(qStats, ar);
  const qBody = h('div', { class: 'stack' }, renderQueueSpectrum(qStats.queues, qStats.totalFlows, qStats.totalBytes, selection));
  const qBadge = renderBadge(qStats.qosAvail ? 'ok' : 'muted', qStats.qosAvail ? '实时硬件计数' : '等待流量采样', qStats.qosAvail);
  const qMetaRight = h('span', { class: 'mono t-caption t-muted' }, `活跃流 ${fmtCount(qStats.totalFlows)} · 累计 ${fmtBytes(qStats.totalBytes)}`);
  const qFoot = h('div', null);
  const rttMeterHost = h('div', null);
  const weightSummaryHost = h('div', { class: 'flat-metrics-4' });

  const paintWeightSummary = (queues) => {
    patchChildren(weightSummaryHost, queues.map((q) => h('div', { class: 'metric-cell', 'data-key': q.code, style: { padding: '7px 9px' } },
      h('div', { class: 'spread' },
        h('span', { class: 'mono t-micro t-muted' }, `${q.code} ${q.shortLabel}`),
        h('b', { class: 'mono t-caption' }, q.isSp ? 'SP 优先' : `权重 ${q.cfgWeight}`))
    )));
  };
  paintWeightSummary(qStats.queues);

  const paintRttMeter = (curAr) => {
    const liveRtt = curAr?.rtt_ms != null && Number(curAr.rtt_ms) > 0 ? Number(curAr.rtt_ms) : null;
    const baseMs = curAr?.base_ms;
    const deltaMs = curAr?.delta_ms;
    const jitterPct = liveRtt != null && deltaMs != null ? Math.min(100, Math.max(0, (deltaMs / 40) * 100)) : 0;
    const jTone = liveRtt == null || deltaMs == null ? 'muted' : deltaMs > 25 ? 'danger' : deltaMs > 10 ? 'warn' : 'ok';
    patchChildren(rttMeterHost, [h('div', { class: 'metric-cell rtt-meter-strip' },
      h('div', { class: 'spread' },
        h('div', { class: 'row' },
          h('span', { class: 't-caption t-muted' }, '满载延迟与抖动监测'),
          renderBadge(jTone, liveRtt != null ? `${liveRtt.toFixed(1)} ms · 偏差 ${deltaMs ?? '—'} ms` : (curAr?.running ? '探测中' : init.autorate ? '待机中' : '未开启'), Boolean(curAr?.running || liveRtt != null))),
        h('span', { class: 'mono t-micro t-muted' }, liveRtt != null
          ? `基准 ${baseMs ?? '—'} ms · 负载 ↓${curAr.dl_load_pct ?? '—'}% / ↑${curAr.ul_load_pct ?? '—'}%`
          : standby)),
      h('div', { class: 'meter-track' }, h('i', { class: `is-${jTone}`, style: { width: `${jitterPct.toFixed(1)}%` } })))]);
  };

  const paintQFoot = (curAr) => {
    paintRttMeter(curAr);
    patchChildren(qFoot, [curAr?.running
      ? h('div', { class: 'spread t-caption' },
        h('span', null, `自适应调速：${curAr.state || '运行中'} · ↓${Math.round(Number(curAr.dl_kbps || 0) / 1000)}M / ↑${Math.round(Number(curAr.ul_kbps || 0) / 1000)}M`),
        h('span', { class: 'mono' }, `队列深度 ↑${curAr.ul_qlen ?? 0} / ↓${curAr.dl_qlen ?? 0}`))
      : h('span', null, '选择队列查看明细')]);
  };
  paintQFoot(ar);

  function applyQueues(fresh) {
    const st = buildQueues(fresh);
    patchChildren(qBody, [renderQueueSpectrum(st.queues, st.totalFlows, st.totalBytes, selection)]);
    qBadge.className = `badge badge-${st.qosAvail ? 'ok' : 'muted'}`;
    patchChildren(qBadge, [st.qosAvail ? h('span', { class: 'status-dot is-ok' }) : null, st.qosAvail ? '实时硬件计数' : '等待流量采样']);
    qMetaRight.textContent = `活跃流 ${fmtCount(st.totalFlows)} · 累计 ${fmtBytes(st.totalBytes)}`;
    paintWeightSummary(st.queues);
    paintReadings(st, fresh?.sqm_live?.autorate);
    paintQFoot(fresh?.sqm_live?.autorate || {});
  }

  async function refreshQueues() {
    const seq = ++qSeq;
    try {
      const fresh = await ctx.api.get('/api/traffic/qos');
      if (seq !== qSeq) return;
      applyQueues(fresh);
    } catch (_) {}
  }

  const sqmPane = h('div', { class: 'stack' });
  sqmPane._sseBusy = () => busy || isDirty() || npu._sseBusy();
  sqmPane._cleanup = () => { npu._cleanup?.(); };
  createAutoRefresh({
    root: sqmPane,
    ctx,
    event: 'qos.delta',
    onData: (fresh) => { if (fresh && typeof fresh === 'object') applyQueues(fresh); },
    intervalMs: 6000,
    onTick: () => refreshQueues(),
  });

  const leftBwCard = renderCard(
    cardHead('带宽与 SQM 引擎', statusPill, h('div', { class: 'row', style: { gap: '6px' } }, resetBtn, saveBtn)),
    h('div', { class: 'stack' },
      legacyBalanced ? renderAlert('warn', '检测到旧版均衡配置', '旧版模式不启用应用分级；点击「保存并应用」将升级为智能均衡调度。') : null,
      h('div', { class: 'kv-pair-2' },
        renderField('下行带宽 · Mbps', dnIn, '0 表示不限速'),
        renderField('上行带宽 · Mbps', upIn, '0 表示不限速')
      ),
      renderSwitchRow('硬件智能流控', '按应用分配队列，减少排队延迟', enChk),
      renderSwitchRow('动态调速', arHint, arChk),
      rttMeterHost
    )
  );

  const rightTuneCard = renderCard(
    cardHead('低延迟调优', null, advMeta),
    h('div', { class: 'stack' },
      h('div', { class: 'field' }, h('label', null, '无线调度 · AQL'), aqlSeg),
      h('div', { class: 'grid-2' },
        renderField('TCP 拥塞控制算法', ccSel),
        renderField('ECN 显式拥塞通知', ecnSel)
      ),
      renderSwitchRow('Q0 严格优先调度', '始终优先转发 DNS 解析、语音通话与实时握手小包', sq0Chk),
      weightSummaryHost,
      lowlatDetails(ctx, readOnly)
    )
  );

  const dualForm = h('form', {
    class: 'dual-panel-grid',
    onSubmit: (e) => { e.preventDefault(); submit(); },
  }, leftBwCard, rightTuneCard);

  for (const child of [
    npu,
    h('div', { class: 'stat-grid traffic-strip' },
      renderStatTile('上下行带宽', bwVal, bwSub, init.enabled ? 'ok' : 'neutral'),
      rttTile, queueTile),
    renderCard(cardHead('硬件队列', qBadge, qMetaRight), qBody, qFoot),
    h('div', { class: 'scenario-bar' },
      h('div', null, h('div', { class: 'row' }, h('strong', { class: 't-sub' }, '流控运行场景'), dirtyBadge), scDesc),
      h('div', { class: 'scenario-pills' }, ...scBtns.values())
    ),
    dualForm,
  ]) sqmPane.appendChild(child);

  return sqmPane;
}

async function renderQosTabbedView(ctx, reload, readOnly = false, subRoute = '') {
  const vs = ctx?.viewState || {};
  const cleanSub = String(subRoute || '').split('?')[0].toLowerCase();
  const urlTab = readTrafficTabParam(ctx, subRoute, ['sqm', 'iface'], '');
  let curTab = urlTab || (cleanSub === 'iface-limits' ? 'iface' : (['sqm', 'iface'].includes(vs.qosTab) ? vs.qosTab : 'sqm'));
  vs.qosTab = curTab;

  const wrap = h('div', { class: 'stack' });
  const barHost = h('div');
  const bodyHost = h('div', { class: 'stack' });
  let curNode = null;
  let seq = 0;

  async function paintTab() {
    const my = ++seq;
    patchChildren(barHost, [symTabs([
      { id: 'sqm', label: '智能流控与 NPU 队列' },
      { id: 'iface', label: '按 SSID / 网口限速' },
    ], curTab, (id) => {
      if (id !== curTab) {
        curTab = vs.qosTab = id;
        paintTab();
      }
    })]);

    curNode?._cleanup?.();
    curNode = null;
    clearEl(bodyHost);
    try {
      const node = curTab === 'iface'
        ? await renderIfaceLimitsPanel(ctx, readOnly)
        : await renderQosView(ctx, reload, readOnly);
      if (my !== seq) { node?._cleanup?.(); return; }
      curNode = node;
      bodyHost.appendChild(node);
    } catch (err) {
      if (my === seq) showErr(bodyHost, curTab === 'iface' ? '接口限速加载失败' : '流控数据加载失败', err, paintTab);
    }
  }

  wrap._sseBusy = () => Boolean(curNode?._sseBusy?.());
  wrap._cleanup = () => { ++seq; curNode?._cleanup?.(); curNode = null; };
  wrap.appendChild(barHost);
  wrap.appendChild(bodyHost);
  await paintTab();
  return wrap;
}

// ── View 2: 应用管控 (traffic/apps) ─────────────────────────────────────────

async function renderAppsView(ctx, readOnly = false) {
  const wrap = h('div', { class: 'stack' }), bar = h('div', null), body = h('div', { class: 'stack' });
  wrap._handlesSse = true;
  const tabItems = [{ id: 'live', label: '实时应用分布' }, { id: 'policies', label: '多选应用策略' }, { id: 'custom', label: '协议与特征库' }];
  let cur = 'live', seq = 0, prefill = null;

  async function paintTab() {
    const my = ++seq;
    ctx.sse?.setTopics?.(cur === 'live' ? ['apps'] : cur === 'policies' ? ['clients_policy'] : []);
    for (const ch of body.children || []) ch?._cleanup?.();
    patchChildren(bar, [symTabs(tabItems, cur, (id) => { if (id !== cur) { cur = id; prefill = null; paintTab(); } })]);
    clearEl(body);
    try {
      let el;
      if (cur === 'live') {
        el = await renderLiveAppsPane(ctx, readOnly, (app) => { prefill = app; cur = 'policies'; paintTab(); }, QUEUE_META);
      } else if (cur === 'policies') {
        const { renderIkuaiPoliciesTab } = await import('./ikuai.js');
        el = await renderIkuaiPoliciesTab(ctx, readOnly, { prefillApp: prefill, onGoCustom: () => { cur = 'custom'; prefill = null; paintTab(); } });
        prefill = null;
      } else {
        const { renderIkuaiCustomTab } = await import('./ikuai.js');
        el = await renderIkuaiCustomTab(ctx, readOnly, { onCreatePolicyFor: (app) => { prefill = app; cur = 'policies'; paintTab(); } });
      }
      if (my === seq) body.appendChild(el);
      else el?._cleanup?.();
    } catch (err) { if (my === seq) showErr(body, '加载应用管控失败', err, paintTab); }
  }
  wrap._cleanup = () => { ++seq; for (const ch of body.children || []) ch?._cleanup?.(); };
  wrap.appendChild(bar);
  wrap.appendChild(body);
  await paintTab();
  return wrap;
}

// ── View Entry ────────────────────────────────────────────────────────────

export async function renderView(ctx, subRoute) {
  const cleanSub = String(subRoute || '').split('?')[0].toLowerCase();
  if (cleanSub === 'limits') {
    ctx.store.navigate('clients/list');
    return h('div', { class: 'stack' }, renderAlert('info', '单机硬件限速已合并至「终端管理」', '正在跳转至在线终端列表…'));
  }
  if (cleanSub === 'routing') {
    ctx.store.navigate('wan/multiwan');
    return h('div', { class: 'stack' }, renderAlert('info', '策略分流已合并至「多线与分流」', '正在跳转至多线与分流页面…'));
  }
  const active = cleanSub === 'apps' ? 'apps' : cleanSub === 'history' ? 'history' : 'qos';
  const host = h('div', { class: 'stack traffic-bench' });
  host._handlesSse = true;
  let paintSeq = 0;

  async function paint() {
    const seq = ++paintSeq;
    const readOnly = Boolean(ctx.api?.isReplayMode?.() || ctx.store?.getState?.()?.viewMode === 'replay');
    try {
      const node = active === 'apps'
        ? await renderAppsView(ctx, readOnly)
        : active === 'history'
          ? await (await import('./history.js')).renderHistoryTab(ctx, paint, readOnly)
          : await renderQosTabbedView(ctx, paint, readOnly, subRoute);
      if (seq !== paintSeq) { node?._cleanup?.(); return; }
      for (const ch of host.children || []) ch?._cleanup?.();
      clearEl(host);
      host.appendChild(node);
    } catch (err) { if (seq === paintSeq) showErr(host, '加载流控页面失败', err, paint); }
  }
  host._cleanup = () => { ++paintSeq; for (const ch of host.children || []) ch?._cleanup?.(); };
  await paint();
  return host;
}
