// SPDX-License-Identifier: GPL-2.0-only
// FerroOS 6.2.0 Persistent Traffic Analytics & Tightly-Aligned Client Leaderboard

import {
  h, clearEl, patchChildren, onEvent, createAutoRefresh, preserveUiState, fmtBytes, fmtBitRate, fmtTimestamp,
  renderAlert, renderBadge, renderButton, renderCard, renderDataTable,
  renderField, renderModalActions, renderSelect, renderStatTile, renderTabs,
} from '../../lib/ui-kit.js';
import { svgEl } from '../../lib/dom.js';
import { renderDeviceIconSvg } from '../../lib/icons.js';

const RANGES = [{ id: '24h', label: '24 小时' }, { id: '7d', label: '7 天' }, { id: '30d', label: '30 天' }, { id: 'all', label: '近 12 个月' }];
const FLUSH_OPTS = [['300', '5 分钟'], ['900', '15 分钟'], ['1800', '30 分钟'], ['3600', '1 小时'], ['21600', '6 小时'], ['86400', '24 小时']];
let chartUid = 0;

const monoR = (txt, bold) => h(bold ? 'strong' : 'span', { class: 'mono', style: { display: 'block', textAlign: 'right', whiteSpace: 'nowrap' } }, txt);
const headRow = (title, badge, right) => h('div', { class: 'spread' }, h('div', { class: 'row', style: { gap: '8px' } }, h('h3', null, title), badge), right);
const symTabs = (items, activeId, onChange) => {
  const bar = renderTabs(items, activeId, onChange);
  bar.className = 'subtabs sym-subtabs';
  return bar;
};

function exportFile(fmt) {
  const a = h('a', { href: `/api/traffic/history/export?format=${encodeURIComponent(fmt)}`, download: `ferro-traffic-stats.${fmt}`, hidden: true });
  document.body.appendChild(a);
  a.click();
  setTimeout(() => a.remove(), 500);
}

function renderChart(series, summaryText) {
  if (!Array.isArray(series) || !series.some((s) => Number(s?.rx_bytes || 0) > 0 || Number(s?.tx_bytes || 0) > 0)) {
    return h('div', { class: 'empty-box' }, '当前所选周期暂无流量记录，系统后台每 10 秒自动采样');
  }
  const W = 720, H = 168, pT = 8, pB = 4, pH = H - pT - pB, bY = pT + pH;
  const maxB = Math.max(1024, ...series.map((s) => Math.max(Number(s.rx_bytes || 0), Number(s.tx_bytes || 0)) * 1.15));
  const n = series.length, slotW = W / n, bW = Math.min(18, slotW * 0.34), gap = Math.min(3.5, slotW * 0.08);
  const gradId = `fhGrad${++chartUid}`;
  const nodes = [
    svgEl('defs', {}, svgEl('linearGradient', { id: gradId, x1: 0, y1: 0, x2: 0, y2: 1 },
      svgEl('stop', { offset: '0%', 'stop-color': 'var(--chart-down)', 'stop-opacity': '0.16' }),
      svgEl('stop', { offset: '100%', 'stop-color': 'var(--chart-down)', 'stop-opacity': '0.01' }))),
  ];

  for (const r of [1, 0.5, 0]) {
    const y = (pT + (1 - r) * pH).toFixed(1);
    nodes.push(svgEl('line', { x1: 0, y1: y, x2: W, y2: y, stroke: 'var(--line)', 'stroke-width': 1, 'stroke-dasharray': r ? '4,4' : null }));
  }
  if (n >= 2) {
    const pts = series.map((it, i) => [(i + 0.5) * slotW, bY - Math.min(1, Math.max(0, Number(it?.rx_bytes || 0)) / maxB) * pH]);
    const lineD = pts.map(([x, y], i) => `${i ? 'L' : 'M'} ${x.toFixed(1)},${y.toFixed(1)}`).join(' ');
    nodes.push(
      svgEl('path', { d: `${lineD} L ${pts[n - 1][0].toFixed(1)},${bY} L ${pts[0][0].toFixed(1)},${bY} Z`, fill: `url(#${gradId})` }),
      svgEl('path', { d: lineD, fill: 'none', stroke: 'var(--chart-down)', 'stroke-width': 1.4, opacity: '0.45' })
    );
  }

  let liveBand = null, liveSvg = null, liveReadout = null;
  const band = svgEl('rect', {
    'data-key': 'hist-hover-band',
    ref: (el) => { liveBand = el; },
    x: 0, y: pT, width: slotW.toFixed(1), height: pH, rx: 4, fill: 'var(--hl)', opacity: '0.7',
    style: { display: 'none' },
  });
  nodes.push(band);

  for (let i = 0; i < n; i++) {
    const it = series[i] || {}, rx = Math.max(0, Number(it.rx_bytes || 0)), tx = Math.max(0, Number(it.tx_bytes || 0));
    const sX = i * slotW, x0 = sX + (slotW - bW * 2 - gap) / 2;
    const rxH = rx ? Math.max(2, Math.min(1, rx / maxB) * pH) : 0;
    const txH = tx ? Math.max(2, Math.min(1, tx / maxB) * pH) : 0;
    nodes.push(svgEl('g', {},
      rxH ? svgEl('rect', { x: x0.toFixed(1), y: (bY - rxH).toFixed(1), width: bW.toFixed(1), height: rxH.toFixed(1), rx: 2, fill: 'var(--chart-down)' }) : null,
      txH ? svgEl('rect', { x: (x0 + bW + gap).toFixed(1), y: (bY - txH).toFixed(1), width: bW.toFixed(1), height: txH.toFixed(1), rx: 2, fill: 'var(--chart-up)' }) : null));
  }

  const svg = svgEl('svg', {
    ref: (el) => { liveSvg = el; },
    viewBox: `0 0 ${W} ${H}`, preserveAspectRatio: 'none', class: 'hist-plot-svg', role: 'img', 'aria-label': '流量趋势图',
  }, ...nodes);
  const readout = h('div', { ref: (el) => { liveReadout = el; }, class: 'hist-readout mono t-caption t-muted' }, summaryText);
  const yAxis = h('div', { class: 'hist-y-axis mono t-micro t-muted' },
    h('span', null, fmtBytes(maxB)),
    h('span', null, fmtBytes(maxB * 0.5)),
    h('span', null, '0'));

  const pickIdx = n <= 4 ? series.map((_, i) => i) : [0, Math.floor((n - 1) / 3), Math.floor(((n - 1) * 2) / 3), n - 1];
  const uniqIdx = [...new Set(pickIdx)];
  const xAxis = h('div', { class: 'hist-x-axis mono t-micro t-muted' },
    ...uniqIdx.map((i) => h('span', null, String(series[i]?.label || `#${i + 1}`))));

  const plotWrap = h('div', { class: 'hist-plot-wrap' }, svg);
  const showAt = (cx) => {
    const svgElLive = liveSvg || svg;
    const bandLive = liveBand || band;
    const readoutLive = liveReadout || readout;
    const rect = svgElLive.getBoundingClientRect ? svgElLive.getBoundingClientRect() : null;
    if (!rect || !rect.width) return;
    const ratio = Math.max(0, Math.min(0.9999, (cx - rect.left) / rect.width));
    const idx = Math.max(0, Math.min(n - 1, Math.floor(ratio * n)));
    const it = series[idx] || {}, rx = Math.max(0, Number(it.rx_bytes || 0)), tx = Math.max(0, Number(it.tx_bytes || 0));
    bandLive.setAttribute('x', (idx * slotW).toFixed(1));
    bandLive.style.display = '';
    patchChildren(readoutLive, [`${it.label || `#${idx + 1}`} · ↓ ${fmtBytes(rx)} · ↑ ${fmtBytes(tx)} · 合计 ${fmtBytes(rx + tx)}`]);
    readoutLive.className = 'hist-readout mono t-caption is-active';
  };
  const resetReadout = () => {
    const bandLive = liveBand || band;
    const readoutLive = liveReadout || readout;
    bandLive.style.display = 'none';
    patchChildren(readoutLive, [summaryText]);
    readoutLive.className = 'hist-readout mono t-caption t-muted';
  };
  onEvent(plotWrap, 'mousemove', (e) => showAt(e.clientX));
  onEvent(plotWrap, 'touchstart', (e) => { if (e.touches?.[0]) showAt(e.touches[0].clientX); }, { passive: true });
  onEvent(plotWrap, 'touchmove', (e) => { if (e.touches?.[0]) showAt(e.touches[0].clientX); }, { passive: true });
  onEvent(plotWrap, 'mouseleave', resetReadout);

  return h('div', { class: 'hist-chart stack' },
    readout,
    h('div', { class: 'hist-chart-grid' }, yAxis, plotWrap),
    xAxis);
}

function openClientTrafficDrawer(ctx, client, totalClientBytes, rangeLabel) {
  const name = client?.hostname || '未命名终端';
  const rx = Math.max(0, Number(client?.rx_bytes || 0));
  const tx = Math.max(0, Number(client?.tx_bytes || 0));
  const tot = rx + tx;
  const txPct = tot > 0 ? Math.min(100, (tx / tot) * 100) : 0;
  const rxPct = tot > 0 ? Math.max(0, 100 - txPct) : 0;
  const shareTxt = totalClientBytes > 0 ? `${((tot / totalClientBytes) * 100).toFixed(1)}%` : '--';

  const goClients = () => {
    try {
      if (typeof sessionStorage !== 'undefined') {
        sessionStorage.setItem('ferro_client_q', String(client?.mac || client?.ip || client?.hostname || '').trim());
      }
    } catch (_) {}
    ctx.store.closeDrawer?.();
    ctx.store.navigate?.('clients/list');
  };

  ctx.store.openDrawer?.(
    `${name} · 流量明细`,
    h('div', { class: 'stack' },
      h('div', { class: 'grid-3' },
        renderStatTile('累计下载', fmtBytes(rx), `${rangeLabel} 统计累计`, 'info'),
        renderStatTile('累计上传', fmtBytes(tx), `${rangeLabel} 统计累计`, 'ok'),
        renderStatTile('合计占比', fmtBytes(tot), `占全网终端 ${shareTxt}`, 'neutral')
      ),
      h('div', { class: 'soft-panel stack wan-tight-stack' },
        h('div', { class: 'ferro-hbar-head' },
          h('strong', { class: 'sub-head' }, '收发流量构成'),
          h('div', { class: 'ferro-hbar-legend' },
            h('span', { class: 'ferro-hbar-leg-item' }, h('i', { class: 'ferro-hbar-dot is-rx' }), `下载 ${rxPct.toFixed(1)}%`),
            h('span', { class: 'ferro-hbar-leg-item' }, h('i', { class: 'ferro-hbar-dot is-tx' }), `上传 ${txPct.toFixed(1)}%`)
          )
        ),
        h('div', { class: 'ferro-hbar-track', 'aria-hidden': 'true' },
          rxPct > 0 ? h('span', { class: 'ferro-hbar-rx', style: { width: `${rxPct.toFixed(1)}%` } }) : null,
          txPct > 0 ? h('span', { class: 'ferro-hbar-tx', style: { width: `${txPct.toFixed(1)}%` } }) : null
        )
      ),
      h('div', { class: 'soft-panel stack wan-tight-stack' },
        h('strong', { class: 'sub-head' }, '终端标识信息'),
        h('dl', { class: 'kv-list' },
          h('dt', null, '终端名称'), h('dd', null, name),
          h('dt', null, 'IP 地址'), h('dd', { class: 'mono' }, client?.ip || '--'),
          h('dt', null, 'MAC 地址'), h('dd', { class: 'mono' }, client?.mac ? String(client.mac).toUpperCase() : '--'),
          h('dt', null, '最近活跃'), h('dd', { class: 'mono' }, client?.last_seen ? fmtTimestamp(client.last_seen) : '--')
        )
      ),
      h('div', { class: 'row', style: { justifyContent: 'flex-end' } },
        renderButton('前往终端管理 →', 'btn-sm btn-primary', goClients)
      )
    ),
    { subtitle: `${client?.ip || '--'} · ${client?.mac ? String(client.mac).toUpperCase() : '--'}` }
  );
}

function renderTopClientsChart(ctx, clients, totalClientBytes, rangeLabel) {
  const top = [...(Array.isArray(clients) ? clients : [])]
    .sort((a, b) => (Number(b?.rx_bytes || 0) + Number(b?.tx_bytes || 0)) - (Number(a?.rx_bytes || 0) + Number(a?.tx_bytes || 0)))
    .slice(0, 8);
  if (!top.length) {
    return h('div', { class: 'empty-box' }, '暂无终端流量数据');
  }
  const maxTot = Math.max(1, ...top.map((c) => Math.max(0, Number(c?.rx_bytes || 0)) + Math.max(0, Number(c?.tx_bytes || 0))));

  return h('div', { class: 'ferro-hbar-list' },
    ...top.map((c, idx) => {
      const name = c.hostname || '未命名终端';
      const rx = Math.max(0, Number(c.rx_bytes || 0));
      const tx = Math.max(0, Number(c.tx_bytes || 0));
      const tot = rx + tx;
      const barPct = tot > 0 ? Math.max(2, Math.min(100, (tot / maxTot) * 100)) : 0;
      const txPct = tot > 0 && tx > 0 ? Math.max(1.5, barPct * (tx / tot)) : 0;
      const rxPct = tot > 0 && rx > 0 ? Math.max(0, barPct - txPct) : 0;
      const share = totalClientBytes > 0 ? ` · 占比 ${((tot / totalClientBytes) * 100).toFixed(1)}%` : '';
      return h('button', {
        type: 'button',
        class: 'ferro-hbar-row',
        title: `${name} (${fmtBytes(tot)}) · 下载 ${fmtBytes(rx)} / 上传 ${fmtBytes(tx)}${share}`,
        onClick: () => openClientTrafficDrawer(ctx, c, totalClientBytes, rangeLabel),
      },
      h('div', { class: 'ferro-hbar-meta' },
        h('span', { class: 'ferro-hbar-who' },
          renderBadge(idx < 3 ? 'info' : 'muted', `#${idx + 1}`),
          h('span', { class: 'ferro-hbar-name' }, name)
        ),
        h('span', { class: 'ferro-hbar-val mono' }, `${fmtBytes(tot)}`)
      ),
      h('div', { class: 'ferro-hbar-track', 'aria-hidden': 'true' },
        rxPct > 0 ? h('span', { class: 'ferro-hbar-rx', style: { width: `${rxPct.toFixed(1)}%` } }) : null,
        txPct > 0 ? h('span', { class: 'ferro-hbar-tx', style: { width: `${txPct.toFixed(1)}%` } }) : null
      ));
    })
  );
}

function renderStackedBar24(series, summaryText) {
  if (!Array.isArray(series) || !series.some((s) => Number(s?.rx_bytes || 0) > 0 || Number(s?.tx_bytes || 0) > 0)) {
    return h('div', { class: 'empty-box' }, '当前所选周期暂无分时流量分布');
  }
  const W = 560, H = 160, pT = 8, pB = 6, pH = H - pT - pB, bY = pT + pH;
  const maxTot = Math.max(1024, ...series.map((s) => (Math.max(0, Number(s?.rx_bytes || 0)) + Math.max(0, Number(s?.tx_bytes || 0))) * 1.12));
  const n = series.length, slotW = W / n, bW = Math.max(4, Math.min(20, slotW * 0.62));
  const nodes = [];

  for (const r of [1, 0.5, 0]) {
    const y = (pT + (1 - r) * pH).toFixed(1);
    nodes.push(svgEl('line', { x1: 0, y1: y, x2: W, y2: y, stroke: 'var(--line)', 'stroke-width': 1, 'stroke-dasharray': r ? '4,4' : null }));
  }

  let liveBand = null, liveSvg = null, liveTip = null;
  const band = svgEl('rect', {
    'data-key': 'bar24-hover-band',
    ref: (el) => { liveBand = el; },
    x: 0, y: pT, width: slotW.toFixed(1), height: pH, rx: 4, fill: 'var(--hl)', opacity: '0.75',
    style: { display: 'none' },
  });
  nodes.push(band);

  for (let i = 0; i < n; i++) {
    const it = series[i] || {};
    const rx = Math.max(0, Number(it.rx_bytes || 0));
    const tx = Math.max(0, Number(it.tx_bytes || 0));
    const tot = rx + tx;
    const x0 = i * slotW + (slotW - bW) / 2;
    if (tot <= 0) continue;
    const totH = Math.max(3, Math.min(1, tot / maxTot) * pH);
    const rxH = rx > 0 ? Math.max(tx > 0 ? 1.5 : 3, totH * (rx / tot)) : 0;
    const adjRxH = Math.min(totH, rxH);
    const adjTxH = Math.max(0, totH - adjRxH);
    nodes.push(svgEl('g', {},
      adjRxH > 0 ? svgEl('rect', { x: x0.toFixed(1), y: (bY - adjRxH).toFixed(1), width: bW.toFixed(1), height: adjRxH.toFixed(1), rx: adjTxH > 0 ? 1 : 2, fill: 'var(--chart-down)' }) : null,
      adjTxH > 0 ? svgEl('rect', { x: x0.toFixed(1), y: (bY - adjRxH - adjTxH).toFixed(1), width: bW.toFixed(1), height: adjTxH.toFixed(1), rx: 2, fill: 'var(--chart-up)' }) : null
    ));
  }

  const svg = svgEl('svg', {
    ref: (el) => { liveSvg = el; },
    viewBox: `0 0 ${W} ${H}`,
    preserveAspectRatio: 'none',
    class: 'ferro-bar24-svg',
    style: { height: '164px' },
    role: 'img',
    'aria-label': '分时流量堆叠分布图',
  }, ...nodes);
  const summaryEl = h('div', { class: 'mono t-caption t-muted' }, summaryText);
  const tip = h('div', { ref: (el) => { liveTip = el; }, class: 'ferro-bar24-tip mono', style: { display: 'none' } }, '');
  const yAxis = h('div', { class: 'hist-y-axis mono t-caption t-muted' },
    h('span', null, fmtBytes(maxTot)),
    h('span', null, fmtBytes(maxTot * 0.5)),
    h('span', null, '0'));
  const pickIdx = n <= 4 ? series.map((_, i) => i) : [0, Math.floor((n - 1) / 3), Math.floor(((n - 1) * 2) / 3), n - 1];
  const xAxis = h('div', { class: 'hist-x-axis mono t-caption t-muted' },
    ...[...new Set(pickIdx)].map((i) => h('span', null, String(series[i]?.label || `#${i + 1}`))));

  const plotWrap = h('div', { class: 'ferro-bar24-plot' }, svg);
  const showAt = (cx) => {
    const svgLive = liveSvg || svg;
    const bandLive = liveBand || band;
    const tipLive = liveTip || tip;
    const rect = svgLive.getBoundingClientRect ? svgLive.getBoundingClientRect() : null;
    if (!rect || !rect.width) return;
    const ratio = Math.max(0, Math.min(0.9999, (cx - rect.left) / rect.width));
    const idx = Math.max(0, Math.min(n - 1, Math.floor(ratio * n)));
    const it = series[idx] || {};
    const rx = Math.max(0, Number(it.rx_bytes || 0));
    const tx = Math.max(0, Number(it.tx_bytes || 0));
    bandLive.setAttribute('x', (idx * slotW).toFixed(1));
    bandLive.style.display = '';
    patchChildren(tipLive, [`${it.label || `#${idx + 1}`} · ↓ ${fmtBytes(rx)} · ↑ ${fmtBytes(tx)} · 合计 ${fmtBytes(rx + tx)}`]);
    tipLive.style.display = '';
  };
  const reset = () => {
    const bandLive = liveBand || band;
    const tipLive = liveTip || tip;
    bandLive.style.display = 'none';
    tipLive.style.display = 'none';
  };
  onEvent(plotWrap, 'mousemove', (e) => showAt(e.clientX));
  onEvent(plotWrap, 'touchstart', (e) => { if (e.touches?.[0]) showAt(e.touches[0].clientX); }, { passive: true });
  onEvent(plotWrap, 'touchmove', (e) => { if (e.touches?.[0]) showAt(e.touches[0].clientX); }, { passive: true });
  onEvent(plotWrap, 'mouseleave', reset);

  return h('div', { class: 'ferro-bar24-wrap' },
    summaryEl,
    tip,
    h('div', { class: 'hist-chart-grid' }, yAxis, plotWrap),
    xAxis);
}

export async function renderHistoryTab(ctx, _reload, readOnly = false) {
  const host = h('div', { class: 'stack' });
  let range = '24h', rankBy = 'total', reqSeq = 0;
  let refreshRange = null;
  host._cleanup = () => { ++reqSeq; };
  createAutoRefresh({
    root: host,
    ctx,
    event: 'history.delta',
    onData: (payload) => {
      if (payload && typeof payload === 'object' && range === '24h') {
        ctx.api?.primeCache?.('/api/traffic/history?range=24h', payload, 5000);
        preserveUiState(host, load);
      } else if (range !== '24h' && refreshRange !== range) {
        const current = refreshRange = range;
        preserveUiState(host, load).finally(() => {
          if (refreshRange === current) refreshRange = null;
        });
      }
    },
    intervalMs: 10000,
    onTick: () => load(),
  });

  async function postHistory(body, okMsg, btn) {
    if (btn) btn.disabled = true;
    try {
      const res = await ctx.api.post('/api/traffic/history', body, { timeoutMs: 20000 });
      ctx.store.toast(okMsg, 'ok');
      await load();
      return res || true;
    } catch (err) {
      ctx.store.toast(`操作失败：${err?.message || err}`, 'danger');
      return null;
    } finally {
      if (btn) btn.disabled = readOnly;
    }
  }

  function openClear() {
    const go = renderButton('确认清空', 'btn-danger', async () => {
      if (await postHistory({ action: 'clear' }, '已清空历史统计', go)) { ctx.store.closeModal(); ctx.store.closeDrawer(); }
    }, { disabled: readOnly });
    ctx.store.openModal('清空流量统计', renderAlert('warn', '操作不可恢复', '确定清空全部小时 / 天 / 月接口与终端流量记录及本地文件吗？'), renderModalActions(ctx, go));
  }

  function openSettings(data, flushSec) {
    const intSel = renderSelect(FLUSH_OPTS, String(flushSec), { disabled: readOnly }, (v) => `${v} 秒`);
    const lastFlushDd = h('dd', { class: 'mono' }, fmtTimestamp(data?.last_flush_ts));
    const refreshFlushTs = (res) => { if (res && typeof res === 'object' && res.last_flush_ts != null) lastFlushDd.textContent = fmtTimestamp(res.last_flush_ts); };
    const saveInt = renderButton('保存', 'btn-sm btn-primary', async () => refreshFlushTs(await postHistory({ action: 'set_config', flush_interval_sec: Number(intSel.value) }, '自动保存周期已更新', saveInt)), { disabled: readOnly });
    const flushBtn = renderButton('立即保存至闪存', 'btn-sm', async () => refreshFlushTs(await postHistory({ action: 'flush' }, '统计已落盘保存', flushBtn)), { disabled: readOnly });

    ctx.store.openDrawer('统计设置与导出', h('div', { class: 'stack' },
      h('div', { class: 'soft-panel stack wan-tight-stack' },
        h('strong', { class: 'sub-head' }, '数据导出'),
        h('div', { class: 'row' }, renderButton('导出 CSV', 'btn-sm btn-primary', () => exportFile('csv')), renderButton('导出 JSON', 'btn-sm', () => exportFile('json')))
      ),
      h('div', { class: 'soft-panel stack wan-tight-stack' },
        h('strong', { class: 'sub-head' }, '持久化保存设置'),
        renderField('自动保存间隔', h('div', { class: 'input-action-row' }, intSel, saveInt)),
        h('dl', { class: 'kv-list' }, h('dt', null, '存档方式'), h('dd', null, '本地闪存持久存档'), h('dt', null, '上次保存'), lastFlushDd),
        h('div', { class: 'row' }, flushBtn)
      ),
      h('div', { class: 'soft-panel stack wan-tight-stack hist-danger-box' },
        h('strong', { class: 'sub-head t-danger' }, '维护操作'),
        h('div', { class: 'row' }, renderButton('清空全部历史统计', 'btn-sm btn-danger', openClear, { disabled: readOnly }))
      )
    ), { subtitle: '导出报表与持久化存档管理' });
  }

  async function load() {
    const seq = ++reqSeq, reqRange = range;
    let data;
    try { data = await ctx.api.get(`/api/traffic/history?range=${encodeURIComponent(reqRange)}`); }
    catch (err) {
      if (seq !== reqSeq) return;
      patchChildren(host, [
        renderAlert('danger', '加载流量统计失败', String(err?.message || err)),
        h('div', { class: 'row' }, renderButton('重试', 'btn-sm btn-primary', load)),
      ]);
      return;
    }
    if (seq !== reqSeq || (data?.range && data.range !== reqRange)) return;

    const sum = data?.summary || {};
    const series = Array.isArray(data?.series) ? data.series : [];
    const ifaces = Array.isArray(data?.interfaces) ? data.interfaces : [];
    const clients = [...(Array.isArray(data?.clients) ? data.clients : [])].sort((a, b) => (Number(b.rx_bytes || 0) + Number(b.tx_bytes || 0)) - (Number(a.rx_bytes || 0) + Number(a.tx_bytes || 0)));
    const totCli = clients.reduce((s, c) => s + Number(c.rx_bytes || 0) + Number(c.tx_bytes || 0), 0);
    let liveRankHost = null;
    const rankHost = h('div', { class: 'traffic-rank', ref: (el) => { liveRankHost = el; } });
    const rankSelect = renderSelect([['total', '按合计排名'], ['rx_bytes', '按下载排名'], ['tx_bytes', '按上传排名']], rankBy, {
      'aria-label': '终端排名依据', onChange: (ev) => { rankBy = ev.target.value; drawRank(); },
    });
    const rankValue = (c) => rankBy === 'total' ? Number(c.rx_bytes || 0) + Number(c.tx_bytes || 0) : Number(c[rankBy] || 0);
    const speed = (v) => v == null ? '—' : fmtBitRate(v);
    const flushSec = Number(data?.flush_interval_sec || 900);
    const rObj = RANGES.find((r) => r.id === reqRange) || RANGES[0];
    const rxTot = Number(sum.total_rx_bytes ?? series.reduce((s, b) => s + Number(b?.rx_bytes || 0), 0));
    const txTot = Number(sum.total_tx_bytes ?? series.reduce((s, b) => s + Number(b?.tx_bytes || 0), 0));

    function drawRank() {
      clients.sort((a, b) => rankValue(b) - rankValue(a));
      patchChildren(liveRankHost || rankHost, [renderDataTable([
          {
            key: 'hostname', label: '排名与终端设备',
            render: (r) => {
              const k = clients.indexOf(r) + 1;
              const name = r.hostname || '未命名终端';
              return h('div', { class: 'row app-tbl-cell', style: { gap: '8px', maxWidth: '240px', minWidth: '0', overflow: 'hidden' } },
                renderBadge(k <= 3 ? 'info' : 'muted', `#${k}`),
                renderDeviceIconSvg(r.hostname || '', '', false, '', 28),
                h('div', { style: { overflow: 'hidden', textOverflow: 'ellipsis', minWidth: '0', flex: '1 1 auto' } },
                  h('button', { type: 'button', class: 'res-link t-sub hist-host-btn', title: name, style: { display: 'block', width: '100%', textAlign: 'left', overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap' }, onClick: () => openClientTrafficDrawer(ctx, r, totCli, rObj.label) }, name)));
            },
          },
          {
            key: 'addr', label: 'IP / MAC 地址', mono: true,
            render: (r) => h('div', { class: 'nowrap', style: { whiteSpace: 'nowrap' } },
              h('div', { class: 'mono t-caption nowrap' }, r.ip || '--'),
              h('div', { class: 'mono hint nowrap' }, r.mac ? String(r.mac).toUpperCase() : '--')),
          },
          {
            key: 'share', label: '收发总量占比',
            render: (r) => {
              const k = clients.indexOf(r) + 1;
              const sumB = Number(r.rx_bytes || 0) + Number(r.tx_bytes || 0);
              const sharePct = totCli > 0 ? Math.min(100, (sumB / totCli) * 100) : 0;
              const barPct = sharePct;
              return h('div', { class: 'share-bar-cell', style: { width: '100%' } },
                h('div', { class: 'meter-track', style: { flex: '1 1 240px', minWidth: 'min(240px, 42vw)', height: '7px' } },
                  h('i', { class: k === 1 ? 'is-info' : k <= 3 ? 'is-ok' : '', style: { width: `${barPct.toFixed(1)}%` } })),
                h('span', { class: 'mono t-caption share-bar-pct' }, `${sharePct.toFixed(1)}%`));
            },
          },
          { key: 'rx_bytes', label: '下载', align: 'right', render: (r) => monoR(fmtBytes(r.rx_bytes)) },
          { key: 'tx_bytes', label: '上传', align: 'right', render: (r) => monoR(fmtBytes(r.tx_bytes)) },
          { key: 'tot', label: '合计', align: 'right', render: (r) => monoR(fmtBytes(Number(r.rx_bytes || 0) + Number(r.tx_bytes || 0)), true) },
        ], clients, '暂无终端流量排行数据', { rowKey: (r) => r.mac || r.ip || r.hostname || '' })]);
    }
    drawRank();
    const nodes = [
      h('div', { class: 'spread', style: { gap: '12px' } },
        symTabs(RANGES, reqRange, (id) => { if (id !== range) { range = id; load(); } }),
        h('div', { class: 'row', style: { gap: '8px' } },
          renderButton('导出 CSV', 'btn-sm btn-primary', () => exportFile('csv')),
          renderButton('统计设置', 'btn-sm', () => openSettings(data, flushSec))
        )
      ),
      h('div', { class: 'stat-grid traffic-strip' },
        renderStatTile('周期总下载', fmtBytes(rxTot), `${rObj.label} 累计下行流量`, 'info'),
        renderStatTile('周期总上传', fmtBytes(txTot), `${rObj.label} 累计上行流量`, 'ok'),
        renderStatTile('峰值瞬时速率', `↓${speed(sum.peak_rx_bps)} / ↑${speed(sum.peak_tx_bps)}`, `统计终端 ${sum.client_count ?? clients.length} 台 · 每 ${Math.max(1, Math.round(flushSec / 60))} 分钟自动存档`, 'neutral')
      ),
      renderCard(
        headRow('分时段流量趋势', renderBadge('muted', rObj.label), h('span', { class: 'mono t-caption t-muted' }, '每 10 秒自动采样')),
        h('div', { class: 'stack wan-tight-stack' },
          h('div', { class: 'spread t-caption' },
            h('div', { class: 'res-legend' },
              h('span', null, h('i', { class: 'res-dot', style: { background: 'var(--chart-down)' } }), '下载流量'),
              h('span', null, h('i', { class: 'res-dot', style: { background: 'var(--chart-up)' } }), '上传流量')),
            h('span', { class: 'mono hint' }, '移动指针或点按查看分时段明细')
          ),
          renderChart(series, `${rObj.label} 合计 ${fmtBytes(rxTot + txTot)} · ↓ ${fmtBytes(rxTot)} · ↑ ${fmtBytes(txTot)}`)
        )
      ),
      h('div', { class: 'grid-2', 'data-key': 'hist-viz-grid' },
        renderCard(
          headRow('用户流量 Top 8', renderBadge('info', `${Math.min(8, clients.length)} 台`),
            h('div', { class: 'ferro-hbar-legend' },
              h('span', { class: 'ferro-hbar-leg-item' }, h('i', { class: 'ferro-hbar-dot is-rx' }), '下载'),
              h('span', { class: 'ferro-hbar-leg-item' }, h('i', { class: 'ferro-hbar-dot is-tx' }), '上传'))),
          renderTopClientsChart(ctx, clients, totCli, rObj.label)
        ),
        renderCard(
          headRow('分时流量分布', renderBadge('muted', rObj.label),
            h('div', { class: 'ferro-hbar-legend' },
              h('span', { class: 'ferro-hbar-leg-item' }, h('i', { class: 'ferro-hbar-dot is-rx' }), '下载'),
              h('span', { class: 'ferro-hbar-leg-item' }, h('i', { class: 'ferro-hbar-dot is-tx' }), '上传'))),
          renderStackedBar24(series, `${rObj.label} 合计 ${fmtBytes(rxTot + txTot)} · ↓ ${fmtBytes(rxTot)} · ↑ ${fmtBytes(txTot)}`)
        )
      ),
      renderCard(
        headRow(`终端流量排行 (${clients.length})`, renderBadge('muted', '自统计起累计'), renderButton('管理在线终端 →', 'btn-sm btn-ghost', () => ctx.store.navigate('clients/list'))),
        h('div', { class: 'stack' },
          h('div', { class: 'traffic-filters' }, rankSelect, h('span', { class: 'mono hint' }, `终端合计 · ${fmtBytes(totCli)}`)), rankHost)
      ),
      renderCard(
        headRow(`网络接口流量明细 (${ifaces.length})`, renderBadge('muted', '自统计起累计与实时吞吐'), null),
        renderDataTable([
          { key: 'iface', label: '网络接口', render: (r) => h('div', null, h('strong', null, r.label || r.iface || '--'), r.label && r.iface && r.label !== r.iface ? h('div', { class: 'mono hint' }, r.iface) : null) },
          { key: 'rx_bytes', label: '接口接收', align: 'right', render: (r) => monoR(fmtBytes(r.rx_bytes)) },
          { key: 'tx_bytes', label: '接口发送', align: 'right', render: (r) => monoR(fmtBytes(r.tx_bytes)) },
          { key: 'tot', label: '收发合计', align: 'right', render: (r) => monoR(fmtBytes(Number(r.rx_bytes || 0) + Number(r.tx_bytes || 0)), true) },
          { key: 'bps', label: '当前实时速率', align: 'right', render: (r) => monoR(`收 ${speed(r.rx_bps)} / 发 ${speed(r.tx_bps)}`) },
        ], ifaces, '暂无接口流量记录', { rowKey: (r) => r.iface || r.label || '' })
      ),
    ];
    patchChildren(host, nodes);
  }

  await load();
  return host;
}
