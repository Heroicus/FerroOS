// SPDX-License-Identifier: GPL-2.0-only
// FerroOS 6.2.0 Lab Domain Entrypoint & 17-Minute RAM Blackbox Console

import {
  h,
  patchChildren,
  onEvent,
  exportStamp,
  downloadBlob,
  fmtBitRate,
  fmtBytes,
  fmtHwOffloadRatio,
  renderAlert,
  renderBadge as rb,
  renderCard,
} from '../../lib/ui-kit.js';
import { renderUiIconSvg } from '../../lib/icons.js';
import {
  SENTINELS, arr, liveEl, cat, num, pos, fi, fPct, fclk, fspan, errMsg, toast,
  optMeta, tierB, decAnom, anomTone, D, S, dot, B, cHead, subtabs, actAlert,
  metricTile, frameCpu, fMemMb, fMbps, subRoute,
} from './common.js';
import { renderHwDiagTab } from './hwdiag.js';
import { timeAxis, buildChart } from './blackbox-chart.js';

// Keep legacy files legible while distinguishing "no measurement" from a measured zero.
const SENTINEL_KEYS = [
  'ppu_red_drop_delta', 'zcam_sync_err_delta', 'woe_punt_delta',
  'tcp_ofo_delta', 'optical_rx_dbm', 'wan_loss_pct', 'mld_ps_err_delta',
  'mem_avail_kb', 'sec_fallback_delta', 'counter_reset_mask',
];
const DIRECT_REASONS = {
  none: '无请求', eligible: '可直送', ps: '省电', drain: '排空中', wait_link: '等链路',
  wait_key: '等密钥安装', wait_slot: '等硬件槽', stale: '状态变化', retry: '重试',
  disabled: '已关闭', other: '其他',
};
const LIVE_SVG_THROTTLE_MS = 2000;

export function captureState(meta = {}) {
  const post = num(meta.post_trigger_count) ?? 0;
  const target = pos(meta.post_trigger_target);
  const final = meta.sealed === true && meta.final_ready === true && target != null && post >= target;
  const progress = meta.active
    ? (target ? `采集中 · 后续 ${post}/${target} 帧` : `采集中 · 后续 ${post} 帧`)
    : final ? '采集完成' : meta.sealed ? '已封存快照' : '即时快照';
  return { final, progress, label: final ? '下载完整 JSON' : meta.active ? '下载即时 JSON' : '下载快照 JSON' };
}

export function telemetryRows(f) {
  const d = f.detail;
  const rows = [];
  const v = (n) => (num(n) === null ? '—' : fi(n));
  const add = (label, value) => rows.push([label, value]);
  const speed = (n) => (num(n) === null ? '—' : `${(+n / 1000).toFixed(2)} Mbps`);
  if (d?.observation_gap) add('采样间隔', '中断后重新建立基线');
  if (d?.source_changed_mask) add('计数源已变化', '该段不可直接比较');
  if (d?.counter_decreased_mask) add('计数器回退', '可能回绕或重置，本段不计算增量');
  for (const c of arr(d?.cpu)) {
    add(`CPU${c.core}`, `忙碌 ${fPct(c.busy_pct)} · 软中断 ${fPct(c.softirq_pct)}`);
  }
  for (const path of arr(d?.interfaces)) {
    const mld = path.kind === 'mld';
    const title = mld ? 'MLD 接口 · 内核可见' : `${path.kind === 'ppp' ? '拨号' : '外网'} #${path.slot}${path.primary ? ' · 主线路' : ''}`;
    add(title, `↓ ${speed(mld ? path.tx_kbps : path.rx_kbps)} · ↑ ${speed(mld ? path.rx_kbps : path.tx_kbps)}`);
  }
  if (d?.interfaces_truncated) add('线路明细', '已达到单帧采集上限');
  add('PPU RED 丢弃', `合计 ${v(f.ppu_red_drop_delta)} · 下行 ${v(d?.red_down_delta)} · 上行 ${v(d?.red_up_delta)}`);
  add('WOE 专属口', `${d?.woe_enabled === true ? '启用' : d?.woe_enabled === false ? '停用' : '未知'} · 已编程 ${v(d?.mld_programmed)}/${v(d?.mld_outputs)} · 省电 ${v(d?.mld_ps_active)}`);
  add('MLD 转交 IDM', `${v(f.woe_punt_delta)} 包 · ${v(d?.idm_punt_bytes_delta)} 字节 · 丢弃 ${v(d?.mld_drop_delta)}`);
  add('IDM / 省电', `Trap64 ${v(d?.idm_trap64_tx_delta)} · 省电同步错误 ${v(f.mld_ps_err_delta)}`);
  add('队列与省电门控', `队列未追平 ${v(d?.lagging_queues)} · 等待切换 ${v(d?.tcf_pending)} · 延后 ${v(d?.ps_deferred_delta)} · 过期 ${v(d?.ps_expired_delta)} · 错误 ${v(d?.ps_gate_error_delta)}`);
  add('IPsec 硬件加密', `完成 ${v(f.sec_hw_pkts_delta)} · 回退 ${v(f.sec_fallback_delta)} · 错误 ${v(d?.sec_error_delta)}`);
  for (const l of arr(d?.mlo_links)) {
    const label = `链路 ${l.link_id} / 射频 ${l.band_index}`;
    add(label, `成员 ${v(l.members)} · 首连 ${v(l.setup_members)} · 省电 ${v(l.ps_members)} · 直送请求 ${v(l.direct_requested)} · 已编程 ${v(l.direct_programmed)}`);
    add(`${label} 完成事件`, `硬件 ${v(l.hw_free_delta)} · 主机 ${v(l.host_free_delta)} · 未尝试 ${v(l.no_try_delta)} · 状态 2 ${v(l.stat2_delta)}`);
    const reasons = Object.entries(l.direct_reasons || {}).map(([r, n]) => `${Object.hasOwn(DIRECT_REASONS, r) ? DIRECT_REASONS[r] : '其他'} ${v(n)}`);
    add(`${label} 省电与选路`, `休眠 ${v(l.sleep_delta)} · 唤醒 ${v(l.wake_delta)} · ${reasons.join('、') || '选路原因未知'}`);
  }
  return rows;
}

export function summarizeWindowHealth(frames) {
  let hwSum = 0;
  let totSum = 0;
  let maxRxK = null;
  let maxTxK = null;
  let minOpt = Infinity;
  let maxOpt = -Infinity;
  let optN = 0;
  let drops = 0;
  let ofo = 0;
  let syncErr = 0;

  for (const f of frames) {
    if (f?.conntrack_complete === true && num(f.ct_total) > 0 && num(f.ct_hw_offload) !== null) {
      hwSum += Math.max(0, +f.ct_hw_offload);
      totSum += Math.max(0, +f.ct_total);
    }
    if (num(f?.wan_rx_kbps) !== null) maxRxK = Math.max(maxRxK, +f.wan_rx_kbps);
    if (num(f?.wan_tx_kbps) !== null) maxTxK = Math.max(maxTxK, +f.wan_tx_kbps);
    const rxOpt = num(f?.optical_rx_dbm);
    if (rxOpt !== null) {
      minOpt = Math.min(minOpt, rxOpt);
      maxOpt = Math.max(maxOpt, rxOpt);
      optN += 1;
    }
    drops += Math.max(0, num(f?.ppu_red_drop_delta) ?? 0);
    ofo += Math.max(0, num(f?.tcp_ofo_delta) ?? 0);
    syncErr += Math.max(0, num(f?.zcam_sync_err_delta) ?? 0);
  }

  const hwRatio = totSum > 0 ? fmtHwOffloadRatio(hwSum, totSum) : null;
  const seen = (k) => frames.some((f) => num(f?.[k]) !== null);
  const amount = (k, n) => (seen(k) ? fi(n) : '—');
  const optDelta = optN >= 2 ? (maxOpt - minOpt) / 2 : optN === 1 ? 0 : null;
  return {
    hwText: hwRatio ? hwRatio.text : '--',
    hwTone: hwRatio ? hwRatio.tone : 'muted',
    hwSub: totSum > 0 ? '硬件卸载连接数 / 总连接数，并非流量占比' : '暂无活跃连接样本',
    peakText: maxRxK !== null ? `↓ ${fmtBitRate(maxRxK * 1000)}` : '--',
    peakSub: maxTxK !== null ? `窗口峰值上行 ↑ ${fmtBitRate(maxTxK * 1000)}` : '--',
    optText: optDelta !== null ? `±${optDelta.toFixed(2)} dBm` : '未接入光口',
    optTone: optDelta === null ? 'muted' : optDelta > 1.2 ? 'warn' : 'ok',
    optSub: optN > 0 ? `极值区间 ${minOpt.toFixed(2)} ~ ${maxOpt.toFixed(2)} dBm` : '纯以太网或无光功率样本',
    errText: `${amount('ppu_red_drop_delta', drops)} RED 丢弃 · ${amount('tcp_ofo_delta', ofo)} TCP 乱序入队`,
    errTone: drops > 0 || syncErr > 0 ? 'warn' : seen('ppu_red_drop_delta') && seen('zcam_sync_err_delta') ? 'ok' : 'muted',
    errSub: `流表同步错误 ${amount('zcam_sync_err_delta', syncErr)} · 仅统计有效采样`,
  };
}

function buildBlackbox(ctx, bb, act) {
  const { data, src: bbSrc, fol, selSeq, tMode, m4: bbM4, play, err, loading } = bb;
  const frames = arr(data?.frames);
  const n = frames.length;
  const frz = data?.freeze || {};
  const fid = frz.freeze_id || 1;
  const capture = captureState(frz);
  const preC = +(frz.pre_trigger_count || 0);
  const postC = +(frz.post_trigger_count || 0);
  const hasFrz = Boolean(frz.freeze_id > 0 || preC + postC > 0);
  const src = data?.source === 'freeze' || bbSrc === 'freeze' ? 'freeze' : 'ring';
  const replay = ctx.api?.isReplayMode?.() === true || ctx.store?.getState?.()?.viewMode === 'replay';
  const axis = timeAxis(frames);
  const fIdx = frz.trigger_seq > 0 ? frames.findIndex((f) => +f.seq === +frz.trigger_seq) : -1;
  const aIdx = [];
  const sentinelHits = Array.from({ length: SENTINELS.length }, () => ({ count: 0, lastIdx: -1 }));
  for (let i = 0; i < n; i += 1) {
    const mask = +(frames[i]?.anomaly_flags || 0);
    if (mask) {
      aIdx.push(i);
      for (let b = 0; b < SENTINELS.length; b += 1) {
        if (mask & (1 << b)) {
          sentinelHits[b].count += 1;
          sentinelHits[b].lastIdx = i;
        }
      }
    }
  }

  let sIdx = n ? n - 1 : 0;
  if (n && selSeq != null) {
    const k = frames.findIndex((x) => +x.seq === +selSeq);
    if (k >= 0) sIdx = k;
  }

  const root = D('stack');
  const expSrc = src;
  const expBtn = (fmt, s, label, cls = '') => {
    const b = h(
      'button',
      {
        type: 'button',
        class: `btn${cls ? ` ${cls}` : ''}`,
        onClick: async () => {
          b.disabled = true;
          try {
            await act.onExp(fmt, s, fid);
          } finally {
            if (b.isConnected !== false) b.disabled = false;
          }
        },
      },
      label
    );
    return b;
  };

  const exportHeroBtn = expBtn('json', expSrc, [renderUiIconSvg('down', 15), src === 'freeze' ? capture.label : '导出诊断包'], '');
  const captureLabel = S('t-caption', frz.active ? capture.progress : '捕获当前现场');
  const captureHeroBtn = h(
    'button',
    {
      type: 'button',
      class: 'btn btn-primary blackbox-capture-cta',
      style: { height: '40px', fontSize: '14px', fontWeight: '600' },
      disabled: replay || loading || frz.active === true,
      onClick: () => act.onFreeze(hasFrz),
    },
    renderUiIconSvg('stopwatch', 16),
    captureLabel
  );

  const ramKb = (v) => (num(v) == null ? '—' : Math.round(Number(v) / 1024));
  const rKb = ramKb(data?.ring_ram_bytes);
  const fKb = ramKb(data?.freeze_ram_bytes);
  const nand = num(data?.nand_writes);
  const frameCountBadge = rb(n ? 'info' : 'muted', n ? `${fi(n)} 帧 · ${fspan(axis.span)}` : '暂无采样帧');

  const heroTop = D(
    'spread blackbox-hero-bar',
    D(
      'stack',
      h(
        'div',
        { class: 'row', style: { flexWrap: 'wrap', gap: '8px' } },
        h('h2', { class: 'section-title' }, '17 分钟内存环形黑盒子'),
        frameCountBadge,
        rb('muted', `环形缓冲 ${rKb} KB · 闪存写入 ${nand == null ? '—' : fi(nand)} 次`)
      ),
      h('p', { class: 'section-sub' }, '记录窗口内的全链路吞吐、光路功率、无线状态与硬件转发指标，网络波动瞬间一键定格现场。')
    ),
    h(
      'div',
      { class: 'row', style: { flexWrap: 'wrap', gap: '8px' } },
      hasFrz ? subtabs([['ring', '实时环形窗口 (17m)'], ['freeze', `已定格快照 #${fid}`]], src, act.onSrc) : null,
      exportHeroBtn,
      captureHeroBtn
    )
  );

  if (err) root.appendChild(actAlert('danger', '黑盒子帧读取异常', err, '重试读取', () => act.onReload(true)));

  if (!n) {
    root.appendChild(
      renderCard(
        null,
        D(
          'stack',
          heroTop,
          D('empty-box', src === 'freeze' ? '当前定格快照窗口暂无采样帧。' : '正在初始化每秒无损内存环形采样…'),
          replay ? D('row', B('恢复实时跟随', act.onLive, 'btn-primary')) : null
        )
      )
    );
    return root;
  }

  let paused = !fol || replay;
  const curB = S('badge badge-info mono');
  const offB = S('badge badge-muted mono');
  const tSlot = S();
  const aSlot = S();
  const liveResumeBtn = B('恢复实时跟随', act.onLive, 'btn-primary', { style: { display: paused ? 'inline-flex' : 'none' } });

  const ms = [
    ['处理器占用', 'info'],
    ['可用物理内存', 'ok'],
    ['WAN 实时吞吐', 'info'],
    ['硬件加速连接', 'ok'],
    ['光路收光功率', 'neutral'],
  ].map(([l, t]) => {
    const val = D('stat-value mono', '--');
    const sub = D('stat-sub', '--');
    return { el: D(`stat-tile stat-${t}`, D('stat-label', l), val, sub), val, sub };
  });

  const slider = h('input', { type: 'range', class: 'bb-slider', 'aria-label': '回放时间轴定位' });
  slider.min = '0';
  slider.max = String(Math.max(0, n - 1));
  slider.step = '1';
  slider.value = String(sIdx);

  const marks = aIdx.map((i) => {
    const f = frames[i];
    const t = anomTone(f.anomaly_flags);
    const col = t === 'danger' ? 'var(--red-dot)' : t === 'warn' ? 'var(--amber-dot)' : 'var(--blue)';
    return h('button', {
      type: 'button',
      class: 'bb-mark',
      title: `帧 #${f.seq} (${fclk(f.ts_sec)})`,
      'aria-label': `跳转至异常帧 #${f.seq}`,
      onClick: () => pickIdx(i, true, true, true),
      style: { left: `${(axis.ratio(i) * 100).toFixed(3)}%`, background: col },
    });
  });
  if (fIdx >= 0 && fIdx < n) marks.push(h('span', { class: 'bb-mark-frz', title: `快照定格点 #${frz.trigger_seq}`, style: { left: `${(axis.ratio(fIdx) * 100).toFixed(3)}%` } }));
  const tCur = h('span', { class: 'bb-cursor', style: { left: `${(axis.ratio(sIdx) * 100).toFixed(3)}%` } });
  const track = D('bb-track', ...marks, tCur);

  const mkS = (label, color, get, fmt, dash = false) => ({ label, color, get, fmt, dash, fill: !dash });
  const m4 = ['wan', 'optical', 'flow'].includes(bbM4)
    ? bbM4
    : frames.some((f) => num(f.wan_rx_kbps, f.wan_tx_kbps) !== null)
      ? 'wan'
      : frames.some((f) => num(f.optical_rx_dbm) !== null)
        ? 'optical'
        : 'flow';
  const s4 =
    m4 === 'wan'
      ? {
          title: 'WAN 吞吐趋势 (Mbps)',
          unit: 'Mbps',
          minB: 0,
          series: [
            mkS('下行', 'var(--chart-down)', (f) => (f.wan_rx_kbps != null ? +f.wan_rx_kbps / 1000 : null), (v) => `下行 ${v.toFixed(1)}M`),
            mkS('上行', 'var(--chart-up)', (f) => (f.wan_tx_kbps != null ? +f.wan_tx_kbps / 1000 : null), (v) => `上行 ${v.toFixed(1)}M`, true),
          ],
        }
      : m4 === 'flow'
        ? { title: '高速流分类槽占用', unit: '槽', minB: 0, series: [mkS('已用槽位', 'var(--blue)', (f) => f.zcam_used, (v) => `${fi(v)} 槽`)] }
        : { title: '光路收光功率 (dBm)', unit: 'dBm', minB: -32, maxB: -5, series: [mkS('收光功率', 'var(--blue)', (f) => f.optical_rx_dbm, (v) => `${v.toFixed(2)} dBm`)] };

  const onCh = (i, drag) => (i === null ? drawTbl() : pickIdx(i, !drag, true, true));
  const charts = [
    {
      title: '处理器与软中断 (%)',
      unit: '%',
      minB: 0,
      maxB: 100,
      series: [
        mkS('总占用', 'var(--chart-down)', frameCpu, (v) => `${v.toFixed(1)}%`),
        mkS('软中断', 'var(--amber-dot)', (f) => f.cpu_softirq_pct, (v) => `软中断 ${v.toFixed(1)}%`, true),
      ],
    },
    { title: '可用物理内存 (MB)', unit: 'MB', minB: 0, series: [mkS('可用内存', 'var(--chart-up)', fMemMb, (v) => `${v} MB`)] },
    {
      title: '活跃连接与硬件转发 (条)',
      unit: '条',
      minB: 0,
      series: [
        mkS('总连接', 'var(--amber-dot)', (f) => f.ct_total, (v) => `总计 ${fi(v)}`, true),
        mkS('硬件转发', 'var(--chart-down)', (f) => f.ct_hw_offload, (v) => `硬解 ${fi(v)}`),
      ],
    },
    s4,
  ].map((c) => buildChart({ ...c, frames, axis, fIdx, onPick: onCh }));

  const tbody = h('tbody');
  const tCnt = S('hint mono');
  let curMode = tMode || (aIdx.length ? 'anomaly' : 'cursor');
  const td = (v, m = 1, cls = '') => h('td', m || cls ? { class: `${m ? 'mono' : ''}${m && cls ? ' ' : ''}${cls}` } : null, v);

  function drawTbl() {
    const tb = liveEl(tbody);
    const cnt = liveEl(tCnt);
    const list = [];
    if (curMode === 'anomaly') {
      for (let i = aIdx.length - 1; i >= 0 && list.length < 60; i -= 1) list.push(aIdx[i]);
      cnt.textContent = list.length ? `共 ${aIdx.length} 帧异常记录` : '窗口内零异常帧';
    } else if (curMode === 'latest') {
      for (let i = n - 1; i >= Math.max(0, n - 30); i -= 1) list.push(i);
      cnt.textContent = `最新 ${list.length} 帧`;
    } else {
      const e = Math.min(n - 1, Math.max(0, sIdx - 12) + 24);
      const s = Math.max(0, e - 24);
      for (let i = e; i >= s; i -= 1) list.push(i);
      cnt.textContent = `帧 #${frames[sIdx]?.seq ?? '--'} 前后 ${list.length} 帧`;
    }
    if (!list.length) {
      patchChildren(tb, [h('tr', null, h('td', { colspan: '10', class: 'ta-center hint' }, '当前筛选条件下无异常或匹配采样帧'))]);
      return;
    }
    patchChildren(tb, list.map((i) => {
      const f = frames[i];
      const sel = i === sIdx;
      const c = frameCpu(f);
      const an = decAnom(f.anomaly_flags);
      const mm = fMemMb(f);
      return h(
        'tr',
        { 'data-key': String(f.seq ?? i), class: `bb-row-hit${sel ? ' bb-row-sel' : ''}`, onClick: () => pickIdx(i, true, true, true) },
        h('td', { class: 'mono' }, `#${f.seq ?? i} `, sel ? S('badge badge-info', '当前帧') : null),
        td(fclk(f.ts_sec)),
        td(tierB(f.sampling_tier), 0, 'bb-col-opt'),
        td(fPct(c)),
        td(mm !== null ? `${mm} MB` : '--'),
        td(f.wan_rx_kbps != null || f.wan_tx_kbps != null ? `↓${fMbps(f.wan_rx_kbps)} / ↑${fMbps(f.wan_tx_kbps)}M` : '--'),
        td(f.conntrack_complete === true && f.ct_total != null ? `${fi(f.ct_hw_offload)} / ${fi(f.ct_total)}` : '--'),
        td(f.zcam_used != null ? fi(f.zcam_used) : '--', 1, 'bb-col-opt'),
        td(f.optical_rx_dbm != null ? optMeta(f.optical_rx_dbm).text : '--'),
        td(an.length ? rb(anomTone(f.anomaly_flags), an.slice(0, 2).map((a) => a.label).join(' · ')) : rb('ok', '正常'), 0, 'ta-right')
      );
    }));
  }

  const f0 = frames[0];
  const fM = frames[(n - 1) >> 1];
  const fL = frames[n - 1];
  const latestTickEl = S(null, `最新 #${fL.seq} · ${fclk(fL.ts_sec)}`);
  const detailRows = D('grid-2');
  const detailStamp = S('hint mono');

  function paintFrameNumbers(f, offsetText) {
    liveEl(curB).textContent = `帧 #${f.seq ?? '--'} · ${fclk(f.ts_sec)}`;
    liveEl(offB).textContent = offsetText;
    patchChildren(liveEl(tSlot), [tierB(f.sampling_tier)]);
    const an = decAnom(f.anomaly_flags);
    patchChildren(liveEl(aSlot), [an.length ? rb(anomTone(f.anomaly_flags), an.map((a) => a.label).join(' · ')) : rb('ok', '该帧未触发阈值')]);

    const c = frameCpu(f);
    const mm = fMemMb(f);
    const rxK = num(f.wan_rx_kbps);
    const txK = num(f.wan_tx_kbps);
    const ctOk = f.conntrack_complete === true && f.ct_hw_offload != null;
    const op = optMeta(f.optical_rx_dbm);
    [
      [fPct(c), c !== null ? cat(`软中断 ${fPct(f.cpu_softirq_pct)}`, f.soc_temp_c != null && `温度 ${(+f.soc_temp_c).toFixed(1)}°C`) : '--'],
      [mm !== null ? `${mm} MB` : '--', mm !== null ? cat(`${fi(f.mem_avail_kb)} KB`, f.zram_used_kb != null && `压缩内存 ${Math.round(+f.zram_used_kb / 1024)}M`) : '--'],
      [rxK !== null ? fmtBitRate(rxK * 1000) : '--', txK !== null ? `上行 ${fmtBitRate(txK * 1000)}` : '--'],
      [ctOk ? fi(f.ct_hw_offload) : '--', ctOk ? cat(`总连接 ${fi(f.ct_total)}`, f.hw_offload_pct != null && `占比 ${fPct(f.hw_offload_pct)}`) : f.zcam_used != null ? `流表槽 ${fi(f.zcam_used)}` : '--'],
      [op.text, f.optical_rx_dbm != null ? cat(op.label, f.optical_tx_dbm != null && `发光 ${(+f.optical_tx_dbm).toFixed(2)} dBm`) : '未接入光模块'],
    ].forEach(([v, s], k) => {
      liveEl(ms[k].val).textContent = v;
      liveEl(ms[k].sub).textContent = s;
    });

    liveEl(detailStamp).textContent = cat(`#${f.seq}`, f.detail?.interval_ms ? `增量跨度 ${f.detail.interval_ms} ms` : '基础帧');
    patchChildren(
      liveEl(detailRows),
      telemetryRows(f).map(([name, val]) => h('div', { class: 'soft-panel stack', 'data-key': name }, S('t-caption', name), S('hint mono', val)))
    );
  }

  function syncView(i) {
    const f = frames[i];
    if (!f) return;
    const lu = num(fL?.uptime_ms);
    const cu = num(f.uptime_ms);
    const lt = pos(fL?.ts_sec);
    const ct = pos(f.ts_sec);
    const diff = lu !== null && cu !== null && lu >= cu ? (lu - cu) / 1000 : lt && ct && lt >= ct ? lt - ct : Math.max(0, n - 1 - i);
    paintFrameNumbers(f, i === n - 1 ? '当前最新' : `回溯 -${fspan(diff)}`);
    liveEl(tCur).style.left = `${(axis.ratio(i) * 100).toFixed(3)}%`;
    for (const ch of charts) ch.setCursor(i);
  }

  const playBtn = B(play ? '暂停回放' : '自动回放', () => act.onPlay(sIdx, n));
  function pickIdx(ni, rebuild = true, enterRep = false, fromUser = false) {
    if (fromUser && bb.play) {
      act.onStop?.();
      liveEl(playBtn).textContent = '自动回放';
    }
    sIdx = Math.max(0, Math.min(n - 1, Math.round(ni)));
    liveEl(slider).value = String(sIdx);
    act.onPick(frames[sIdx], enterRep);
    if (enterRep && !paused) {
      paused = true;
      liveEl(liveResumeBtn).style.display = 'inline-flex';
      liveEl(captureHeroBtn).disabled = true;
    }
    syncView(sIdx);
    if (rebuild) drawTbl();
  }

  onEvent(slider, 'input', (ev) => pickIdx(+(ev?.target?.value ?? liveEl(slider).value), false, true, true));
  onEvent(slider, 'change', (ev) => pickIdx(+(ev?.target?.value ?? liveEl(slider).value), true, true, true));
  const jumpA = (d) => {
    if (aIdx.length) {
      pickIdx(d < 0 ? [...aIdx].reverse().find((i) => i < sIdx) ?? aIdx[aIdx.length - 1] : aIdx.find((i) => i > sIdx) ?? aIdx[0], true, true, true);
    }
  };

  root.appendChild(
    renderCard(
      null,
      D(
        'stack',
        heroTop,
        h(
          'div',
          { class: 'spread', style: { flexWrap: 'wrap', gap: '8px' } },
          h('div', { class: 'row', style: { flexWrap: 'wrap', gap: '6px' } }, curB, offB, tSlot, aSlot),
          h(
            'div',
            { class: 'row', style: { flexWrap: 'wrap', gap: '8px' } },
            D(
              'bb-transport',
              playBtn,
              ...(aIdx.length ? [B('上一异常', () => jumpA(-1)), B('下一异常', () => jumpA(1))] : []),
              ...[-10, -1, 1, 10].map((d) => B(`${d > 0 ? '+' : ''}${d}帧`, () => pickIdx(sIdx + d, true, true, true)))
            ),
            liveResumeBtn
          )
        ),
        D(
          'optical-well soft-panel stack',
          D(
            'spread t-caption mono',
            S(
              't-muted',
              `回放时间窗：-${fspan(axis.span)} 至 ${src === 'freeze' ? '快照末帧' : '现在'}（${fi(n)} 帧）${
                hasFrz ? ` · 最近定格 #${fid} (${fclk(frz.trigger_ts_sec)})` : ''
              }`
            ),
            S(aIdx.length ? 't-warn' : 't-ok', aIdx.length ? `窗口内捕获 ${aIdx.length} 帧异常标记` : '全程 0 异常事件')
          ),
          track,
          slider,
          D(
            'spread hint mono',
            S(null, `起点 #${f0.seq} · ${fclk(f0.ts_sec)}`),
            S('bb-mid-tick', `中点 #${fM.seq} · ${fclk(fM.ts_sec)}`),
            latestTickEl
          )
        ),
        D('stat-grid-5 bb-stat-grid', ...ms.map((m) => m.el))
      )
    )
  );

  const wh = summarizeWindowHealth(frames);
  root.appendChild(
    renderCard(
      cHead('全链路多维趋势回放', rb('muted', '在波形上点击或拖动即可逐秒回溯'), subtabs([['wan', 'WAN 吞吐'], ['optical', '收光功率'], ['flow', '流表槽位']], m4, act.onM4)),
      D('grid-2', ...charts.map((c) => c.el))
    )
  );

  const isMobileViewport = typeof window !== 'undefined' && Number(window.innerWidth) > 0 && window.innerWidth <= 768;
  const detailOpen = bb.detailOpen != null ? Boolean(bb.detailOpen) : !isMobileViewport;
  const detailDisclosure = h(
    'details',
    {
      class: 'adv-disclosure',
      'data-key': 'bb-detail-disclosure',
      ...(detailOpen ? { open: true } : {}),
    },
    h('summary', null, D('spread', h('strong', null, '当前帧 · 各核、线路与无线转发'), detailStamp)),
    h(
      'div',
      { class: 'stack', style: { paddingTop: '10px', gap: '10px' } },
      detailRows,
      S('hint', '↓ 为下载、↑ 为上传，各线路不重复相加。完成事件是 TX_FREE 次数，不代表成功确认或吞吐；没有逐链字节统计时仅显示 MLD 接口速率。'),
      S('hint', '— 表示未采集、重置或尚无比较基线。选路是软件请求，已编程数来自硬件口状态。')
    )
  );
  detailDisclosure.addEventListener('toggle', () => {
    bb.detailOpen = detailDisclosure.open;
  });
  root.appendChild(detailDisclosure);

  const healthSummaryCard = renderCard(
    cHead('硬件引擎实时健康摘要', rb(wh.errTone === 'ok' && !aIdx.length ? 'ok' : 'warn', !aIdx.length ? '未见异常标记' : '存在波动记录')),
    D(
      'grid-2',
      metricTile('硬件卸载连接占比', wh.hwText, wh.hwSub, wh.hwTone),
      metricTile('主线路峰值吞吐', wh.peakText, wh.peakSub, 'info'),
      metricTile('光路收光功率波动', wh.optText, wh.optSub, wh.optTone),
      metricTile('底层转发丢包与乱序', wh.errText, wh.errSub, wh.errTone)
    )
  );

  const snapshotRows = [];
  const progressLabel = S('hint mono', capture.progress);
  if (hasFrz) {
    snapshotRows.push(
      D(
        'soft-panel spread',
        h(
          'div',
          { class: 'stack', style: { gap: '2px' } },
          D('row', dot(frz.active ? 'warn' : 'ok'), h('strong', null, `已定格现场快照 #${fid} · ${fclk(frz.trigger_ts_sec)}`)),
          S('hint mono', `触发帧 #${frz.trigger_seq || '--'} · 前 ${preC} 帧（含触发帧） · 基础缓冲 ${fKb} KB`),
          progressLabel,
          S('hint', 'JSON 含对应帧扩展数据；.f4bb 保留兼容的基础帧。')
        ),
        h(
          'div',
          { class: 'row', style: { flexWrap: 'wrap', gap: '8px' } },
          src !== 'freeze' ? B('切换查看', () => act.onSrc('freeze')) : rb('info', '当前查看中'),
          frz.active ? B('更新进度', () => act.onReload(true)) : null,
          B(capture.label, () => act.onExp('json', 'freeze', fid), 'btn-primary'),
          B('原始包 (.f4bb)', () => act.onExp('bin', 'freeze', fid))
        )
      )
    );
  } else {
    snapshotRows.push(
      D(
        'soft-panel spread',
        h(
          'div',
          { class: 'stack', style: { gap: '2px' } },
          D('row', dot('info'), h('strong', null, '现场定格独立快照槽位（空闲待命）')),
          S('hint', '捕获时保留前 60 帧，并继续采集 60 帧后自动封存。采集中可先下载即时快照。')
        ),
        B('立即定格现场', () => act.onFreeze(false), 'btn-primary', { disabled: replay || loading })
      )
    );
  }
  snapshotRows.push(
    D(
      'soft-panel spread',
      h(
        'div',
        { class: 'stack', style: { gap: '2px' } },
        D('row', dot('ok'), h('strong', null, '17 分钟连续环形遥测缓冲包')),
        S('hint mono', `当前连续记录 ${fi(num(data?.buffered_frames) ?? n)} 帧 · 时间跨度 ${fspan(axis.span)} (${rKb} KB 环形内存)`)
      ),
      h('div', { class: 'row', style: { flexWrap: 'wrap', gap: '8px' } }, B('导出环形 JSON', () => act.onExp('json', 'ring', fid)), B('导出二进制 (.f4bb)', () => act.onExp('bin', 'ring', fid)))
    )
  );

  const snapshotsCard = renderCard(cHead('已保存快照与诊断包导出', rb(hasFrz ? 'ok' : 'muted', hasFrz ? `已存快照 #${fid}` : '直出诊断归档')), D('stack', ...snapshotRows));
  root.appendChild(D('dual-panel-grid grid-2', healthSummaryCard, snapshotsCard));

  // 10-Item Real-Time Anomaly Sentinels (styled solely by .sentinel-grid-10 without conflicting .grid-4)
  root.appendChild(
    renderCard(
      cHead(
        '10 项底层异常实时监测哨兵',
        rb(aIdx.length === 0 ? 'ok' : 'warn', aIdx.length === 0 ? '当前窗口未见异常标记' : `累计触发 ${aIdx.length} 帧`),
        S('hint', '一旦发生底层异常将在时间轴高亮标记并支持一键跳转定位')
      ),
      D(
        'sentinel-grid-10',
        ...SENTINELS.map((item, idx) => ({ item, idx }))
          .sort((a, b) => sentinelHits[b.idx].count - sentinelHits[a.idx].count)
          .map(({ item: [fullLbl, , sevTone], idx }) => {
            const hit = sentinelHits[idx];
            const triggered = hit.count > 0;
            const observed = frames.some((f) => num(f?.[SENTINEL_KEYS[idx]]) !== null);
            const cellTone = triggered ? sevTone : observed ? 'ok' : 'muted';
            const content = [
              h('div', { class: 'row', style: { gap: '6px', minWidth: '0', flex: '1' } }, dot(cellTone), S('t-caption', fullLbl)),
              S(`t-micro mono ${triggered ? (sevTone === 'danger' ? 't-danger' : 't-warn') : 't-muted'}`, triggered ? `${hit.count}帧` : observed ? '未触发' : '未采集'),
            ];
            return triggered
              ? h(
                  'button',
                  {
                    type: 'button',
                    class: 'soft-panel spread',
                    style: { textAlign: 'left', padding: '8px 10px' },
                    title: `点击定位至最近触发「${fullLbl}」的采样帧`,
                    onClick: () => pickIdx(hit.lastIdx, true, true, true),
                  },
                  ...content
                )
              : D('soft-panel spread', ...content);
          })
      )
    )
  );

  const modeSlot = S();
  const drawModes = () => {
    patchChildren(liveEl(modeSlot), [
      subtabs(
        [
          ['cursor', '游标附近帧'],
          ['anomaly', `异常事件帧 (${aIdx.length})`],
          ['latest', '最新 30 帧'],
        ],
        curMode,
        (m) => {
          curMode = m;
          act.onMode(m);
          drawModes();
          drawTbl();
        }
      ),
    ]);
  };
  drawModes();

  root.appendChild(
    renderCard(
      cHead(`关键帧采样明细（共 ${fi(n)} 帧）`, tCnt, modeSlot),
      D(
        'table-wrap',
        h(
          'table',
          { class: 'data-table is-scroll-table' },
          h(
            'thead',
            null,
            h(
              'tr',
              null,
              ...['采样序号', '采样时间', '精度', '处理器', '可用内存', 'WAN 吞吐', '硬件卸载 / 总连接', '流表槽', '收光功率', '诊断状态'].map((l, idx) =>
                h('th', idx === 2 || idx === 7 ? { class: 'bb-col-opt' } : idx === 9 ? { class: 'ta-right' } : null, l)
              )
            )
          ),
          tbody
        )
      )
    )
  );

  syncView(sIdx);
  drawTbl();
  return {
    root,
    pickIdx,
    getIdx: () => sIdx,
    count: n,
    updateLiveFrame(nf, nextLen) {
      if (!nf) return;
      paintFrameNumbers(nf, '当前最新');
      liveEl(latestTickEl).textContent = `最新 #${nf.seq} · ${fclk(nf.ts_sec)}`;
      if (nextLen != null) liveEl(frameCountBadge).textContent = `${fi(nextLen)} 帧 · ${fspan(axis.span)}`;
    },
    progress(meta) {
      liveEl(progressLabel).textContent = captureState(meta).progress;
      if (meta.active) liveEl(captureLabel).textContent = liveEl(progressLabel).textContent;
    },
  };
}

async function renderBlackboxTab(ctx) {
  const box = D('stack');
  let lSeq = 0;
  let timer = null;
  let view = null;
  let lastEv = 0;
  let lastSvgPaintMs = 0;
  let freezing = false;
  const initRep = ctx.store?.getState?.()?.viewMode === 'replay';
  const bb = {
    data: null,
    src: 'ring',
    fol: !initRep,
    selSeq: ctx.store?.getState?.()?.replayFrame?.seq ?? null,
    tMode: 'cursor',
    m4: null,
    detailOpen: null,
    play: false,
    err: '',
    loading: false,
  };
  const stop = () => {
    if (timer) {
      clearInterval(timer);
      timer = null;
    }
    bb.play = false;
  };
  const cleanup = () => {
    ++lSeq;
    stop();
    if (typeof window !== 'undefined') window.removeEventListener('keydown', onKey);
  };

  function onKey(ev) {
    if (box.isConnected === false) {
      cleanup();
      return;
    }
    if (/^(input|textarea|select)$/i.test(String(ev.target?.tagName || '')) || !view || view.count <= 1) return;
    if (ev.key === 'ArrowLeft' || ev.key === 'ArrowRight') {
      ev.preventDefault();
      stop();
      view.pickIdx(view.getIdx() + (ev.key === 'ArrowLeft' ? -1 : 1) * (ev.shiftKey ? 10 : 1), true, true);
    } else if (ev.key === ' ') {
      ev.preventDefault();
      togglePlay(view.getIdx(), view.count);
    }
  }
  if (typeof window !== 'undefined') window.addEventListener('keydown', onKey);

  function togglePlay(ci, total) {
    if (bb.play) {
      stop();
      paint();
      return;
    }
    if (total <= 1) return;
    bb.play = true;
    bb.fol = false;
    let i = ci >= total - 1 ? 0 : ci;
    paint();
    timer = setInterval(() => {
      if (box.isConnected === false || !view) {
        cleanup();
        return;
      }
      i += 1;
      if (i >= view.count) {
        stop();
        paint();
        return;
      }
      view.pickIdx(i, false, true);
    }, 350);
  }

  async function doFreeze() {
    if (freezing) return;
    freezing = true;
    let res = null;
    try {
      res = await ctx.api.post('/api/blackbox/freeze', { reason: 'manual_freeze' }, { timeoutMs: 30000 });
      toast(ctx, `已定格当前现场快照 #${res?.freeze_id ?? 1}（触发帧 #${res?.trigger_seq ?? '--'}，含前 ${res?.pre_trigger_count ?? 0} 帧）`, 'ok');
      await load(false, 'freeze');
      if (bb.err) toast(ctx, `已捕获快照 #${res?.freeze_id ?? 1}，但加载快照窗口异常：${bb.err}`, 'warn', 4500);
    } catch (e) {
      toast(ctx, `捕获现场失败：${errMsg(e)}`, 'danger');
    } finally {
      freezing = false;
    }
  }

  function onFreeze(hasEx) {
    if (ctx.api?.isReplayMode?.()) {
      toast(ctx, '当前处于历史回放只读模式，请先恢复实时跟随', 'warn');
      return;
    }
    if (!hasEx || typeof ctx.store?.openModal !== 'function') {
      doFreeze();
      return;
    }
    ctx.store.openModal(
      '覆盖现有现场快照',
      h('p', null, '继续捕获将使用当前最新现场替换内存中已保存的定格快照，确认继续吗？'),
      D('row', B('取消', () => ctx.store.closeModal()), B('确认捕获新现场', () => { ctx.store.closeModal(); doFreeze(); }, 'btn-primary'))
    );
  }

  async function onExp(fmt, src, fid) {
    const frz = src === 'freeze';
    const isJ = fmt === 'json';
    const final = frz && captureState(bb.data?.freeze).final;
    const gate = frz ? `&freeze_id=${encodeURIComponent(fid)}${final ? '&final=1' : ''}` : '';
    const url = `/api/blackbox/export?source=${frz ? 'freeze' : 'ring'}${isJ ? '&format=json' : ''}${gate}`;
    try {
      const res = await ctx.api.get(url, isJ ? { timeoutMs: 30000 } : { raw: true, timeoutMs: 30000 });
      const blob = new Blob([isJ ? (typeof res === 'string' ? res : JSON.stringify(res, null, 2)) : res], {
        type: isJ ? 'application/json;charset=utf-8' : 'application/octet-stream',
      });
      downloadBlob(blob, `ferroos-blackbox-${frz ? `snapshot-${fid || 1}-${final ? 'complete' : 'instant'}-` : ''}${exportStamp()}.${isJ ? 'json' : 'f4bb'}`);
      toast(ctx, `已导出${frz ? (final ? '完整定格快照' : '即时定格快照') : '17分钟诊断包'} (${fmtBytes(blob.size)})`, 'ok');
    } catch (e) {
      toast(ctx, `导出诊断包失败：${errMsg(e)}`, 'danger');
    }
  }

  function paint() {
    lastSvgPaintMs = Date.now();
    const built = buildBlackbox(ctx, bb, {
      onReload: (n) => load(n, bb.src),
      onSrc: (ns) => {
        if (ns === bb.src) return;
        stop();
        bb.src = ns;
        bb.fol = ns === 'ring' && !ctx.api?.isReplayMode?.();
        bb.selSeq = null;
        load(false, ns);
      },
      onFreeze,
      onExp,
      onPick: (f, rep) => {
        if (!f) return;
        bb.selSeq = f.seq;
        if (rep) {
          bb.fol = false;
          ctx.store?.enterReplay?.(f);
        }
      },
      onLive: () => {
        stop();
        bb.fol = true;
        bb.src = 'ring';
        bb.selSeq = null;
        ctx.store?.exitReplay?.();
        toast(ctx, '已恢复实时跟随', 'ok', 2000);
        load(false, 'ring');
      },
      onPlay: togglePlay,
      onStop: stop,
      onM4: (m) => {
        bb.m4 = m;
        paint();
      },
      onMode: (m) => {
        bb.tMode = m;
      },
    });
    view = built?.root ? built : null;
    patchChildren(box, [built?.root ? built.root : built]);
  }

  async function load(notify = false, tgt = bb.src) {
    const seq = ++lSeq;
    bb.loading = true;
    if (bb.data) paint();
    const url =
      tgt === 'freeze'
        ? '/api/blackbox/frames?source=freeze&limit=512'
        : tgt === 'ring'
          ? '/api/blackbox/frames?source=ring&limit=1024'
          : '/api/blackbox/frames?limit=1024';
    try {
      const data = await ctx.api.get(url);
      if (seq !== lSeq) return;
      bb.src = data?.source === 'freeze' ? 'freeze' : data?.source === 'ring' ? 'ring' : tgt === 'freeze' ? 'freeze' : 'ring';
      if (tgt === 'auto' && bb.src === 'freeze') bb.fol = false;
      bb.data = data || {};
      bb.err = '';
      const fs = arr(data?.frames);
      if (bb.src === 'ring' && fs.length && ctx.store?.setState) ctx.store.setState({ blackboxFrames: fs });
      if (bb.fol && fs.length) bb.selSeq = fs[fs.length - 1].seq;
      if (notify) toast(ctx, '黑盒子帧数据已同步', 'info', 1800);
    } catch (e) {
      if (seq !== lSeq) return;
      bb.err = errMsg(e);
      if (notify) toast(ctx, `读取失败：${bb.err}`, 'danger');
    } finally {
      if (seq === lSeq) {
        bb.loading = false;
        paint();
      }
    }
  }

  await load(false, 'auto');
  const unsubRoute = subRoute(
    ctx,
    box,
    'blackbox',
    (st, ch) => {
      if (ch.includes('viewMode') && st.viewMode === 'live' && (!bb.fol || bb.src === 'freeze')) {
        stop();
        bb.fol = true;
        if (bb.src === 'freeze') {
          bb.src = 'ring';
          bb.selSeq = null;
          load(false, 'ring');
          return;
        }
        const f = arr(bb.data?.frames);
        if (f.length) bb.selSeq = f[f.length - 1].seq;
        paint();
        return;
      }
      if (ch.includes('recentEvents') && bb.data && !bb.loading) {
        const meta = arr(st.recentEvents)[0]?.freeze;
        const prev = bb.data.freeze;
        if (meta && meta.freeze_id > 0 && (prev?.active || meta.active || meta.freeze_id !== prev?.freeze_id)) {
          if (meta.freeze_id !== prev?.freeze_id || (prev?.active && !meta.active)) {
            if (bb.src === 'freeze' || prev?.active) {
              load(false, bb.src);
              return;
            }
            bb.data = { ...bb.data, freeze: meta };
            paint();
          } else {
            bb.data = { ...bb.data, freeze: meta };
            view?.progress?.(meta);
          }
        }
      }
      if (ch.includes('recentEvents') && bb.src === 'ring' && bb.data && !bb.play) {
        const nf = arr(st.recentEvents)[0]?.frame;
        if (!nf || nf.seq == null || +nf.seq === lastEv) return;
        lastEv = +nf.seq;
        const cur = arr(bb.data.frames);
        const last = cur.length ? +(cur[cur.length - 1].seq || 0) : 0;
        const next = +nf.seq < last ? [nf] : +nf.seq > last ? (cur.length >= 1024 ? [...cur.slice(cur.length - 1023), nf] : [...cur, nf]) : null;
        if (!next) return;
        const advanced = next.length !== cur.length || +nf.seq !== last;
        bb.data = { ...bb.data, buffered_frames: Math.min(1024, Math.max(next.length, +(bb.data.buffered_frames || 0) + 1)), frames: next };
        if (bb.fol) {
          bb.selSeq = nf.seq;
          // Throttle full SVG rebuilds to >= 2s in live mode; keep numeric readouts crisp at 1 Hz in-place.
          if (advanced && Date.now() - lastSvgPaintMs >= LIVE_SVG_THROTTLE_MS) {
            paint();
          } else if (view?.updateLiveFrame) {
            view.updateLiveFrame(nf, next.length);
          } else {
            paint();
          }
        }
      }
    },
    cleanup
  );
  box._cleanup = () => {
    unsubRoute();
    cleanup();
  };

  return box;
}

export async function renderView(ctx, sub) {
  const host = D('stack lab-bench');
  host._handlesSse = true;
  host._cleanup = () => {
    for (const ch of host.children || []) ch?._cleanup?.();
  };
  try {
    host.appendChild(sub === 'blackbox' ? await renderBlackboxTab(ctx) : await renderHwDiagTab(ctx));
  } catch (e) {
    host.appendChild(renderAlert('danger', '硬件诊断视图加载失败', errMsg(e)));
  }
  return host;
}
