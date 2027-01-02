// SPDX-License-Identifier: GPL-2.0-only
// Lab Blackbox: Health Summary, Snapshots, 10 Sentinels & Zero-Scroll 6/4-Col Keyframes Table

import { h, patchChildren, renderBadge as rb, renderCard } from '../../lib/ui-kit.js';
import { hasPon, hasNpu, hasWifi, hasHwCrypto } from '../../lib/caps.js';
import {
  SENTINELS, liveEl, num, fi, fPct, fclk, fspan, optMeta, tierB,
  decAnom, anomTone, D, S, dot, B, cHead, subtabs, metricTile, frameCpu, fMemMb, fMbps,
} from './common.js';
import { SENTINEL_KEYS, summarizeWindowHealth } from './blackbox-model.js';

export function buildSummaryAndSnapshots({ frames, data, frz, fid, preC, hasFrz, src, rKb, fKb, axis, aIdx, replay, loading, capture, act, caps = null }) {
  const ponOn = !caps || hasPon(caps);
  const npuOn = !caps || hasNpu(caps);
  const wh = summarizeWindowHealth(frames, caps);
  const healthSummaryCard = renderCard(
    cHead(npuOn ? '硬件引擎实时健康摘要' : '转发引擎实时健康摘要', rb(wh.errTone === 'ok' && !aIdx.length ? 'ok' : 'warn', !aIdx.length ? '未见异常标记' : '存在波动记录')),
    D(
      'grid-2',
      metricTile(npuOn ? '硬件卸载连接占比' : '流表快转连接状态', wh.hwText, wh.hwSub, wh.hwTone),
      metricTile('主线路峰值吞吐', wh.peakText, wh.peakSub, 'info'),
      ponOn && wh.optText !== null ? metricTile('光路收光功率波动', wh.optText, wh.optSub, wh.optTone) : null,
      metricTile('底层转发丢包与乱序', wh.errText, wh.errSub, wh.errTone)
    )
  );

  const snapshotRows = [];
  const progressLabel = S('hint mono', capture.progress);
  if (hasFrz) {
    snapshotRows.push(
      D(
        'spread',
        D(
          'stack-xs',
          D('row', dot(frz.active ? 'warn' : 'ok'), h('strong', null, `已定格现场快照 #${fid} · ${fclk(frz.trigger_ts_sec)}`)),
          S('hint mono', `触发帧 #${frz.trigger_seq || '--'} · 前 ${preC} 帧（含触发帧） · 基础缓冲 ${fKb} KB`),
          progressLabel,
          S('hint', 'JSON 含对应帧扩展数据；.f4bb 保留兼容的基础帧。')
        ),
        D(
          'row',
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
        'spread',
        D('stack-xs', D('row', dot('info'), h('strong', null, '现场定格独立快照槽位（空闲待命）')), S('hint', '捕获时保留前 60 帧，并继续采集 60 帧后自动封存。采集中可先下载即时快照。')),
        B('立即定格现场', () => act.onFreeze(false), 'btn-primary', { disabled: replay || loading })
      )
    );
  }
  snapshotRows.push(
    D(
      'spread',
      D('stack-xs', D('row', dot('ok'), h('strong', null, '17 分钟连续环形遥测缓冲包')), S('hint mono', `当前连续记录 ${fi(num(data?.buffered_frames) ?? frames.length)} 帧 · 时间跨度 ${fspan(axis.span)} (${rKb} KB 环形内存)`)),
      D('row', B('导出环形 JSON', () => act.onExp('json', 'ring', fid)), B('导出二进制 (.f4bb)', () => act.onExp('bin', 'ring', fid)))
    )
  );

  const snapshotsCard = renderCard(cHead('已保存快照与诊断包导出', rb(hasFrz ? 'ok' : 'muted', hasFrz ? `已存快照 #${fid}` : '直出诊断归档')), D('stack', ...snapshotRows));
  return { el: D('dual-panel-grid grid-2', healthSummaryCard, snapshotsCard), progressLabel };
}

export function buildSentinelsCard({ frames, aIdx, sentinelHits, onPickIdx, caps = null }) {
  const ponOn = !caps || hasPon(caps);
  const npuOn = !caps || hasNpu(caps);
  const wifiOn = !caps || hasWifi(caps);
  const hwCryptoOn = !caps || hasHwCrypto(caps);
  const visibleSentinels = SENTINELS
    .map((item, idx) => ({ item, idx }))
    .filter(({ idx }) => {
      if (idx === 1 && !npuOn) return false;
      if ((idx === 2 || idx === 6) && !wifiOn) return false;
      if (idx === 4 && !ponOn) return false;
      if (idx === 8 && !hwCryptoOn) return false;
      return true;
    })
    .sort((a, b) => sentinelHits[b.idx].count - sentinelHits[a.idx].count);

  return renderCard(
    cHead(
      `${visibleSentinels.length} 项底层异常实时监测哨兵`,
      rb(aIdx.length === 0 ? 'ok' : 'warn', aIdx.length === 0 ? '当前窗口未见异常标记' : `累计触发 ${aIdx.length} 帧`),
      S('hint', '命中哨兵置顶，点击可一键跳转至触发帧')
    ),
    D(
      'sentinel-grid-10',
      ...visibleSentinels.map(({ item: [fullLbl, , sevTone], idx }) => {
        const hit = sentinelHits[idx];
        const triggered = hit.count > 0;
        const observed = frames.some((f) => num(f?.[SENTINEL_KEYS[idx]]) !== null);
        const cellTone = triggered ? sevTone : observed ? 'ok' : 'muted';
        const content = [
          h('div', { class: 'row-sm' }, dot(cellTone), S('t-caption', fullLbl)),
          S(`t-micro mono ${triggered ? (sevTone === 'danger' ? 't-danger' : 't-warn') : 't-muted'}`, triggered ? `${hit.count}帧` : observed ? '未触发' : '未采集'),
        ];
        return triggered
          ? h('button', { type: 'button', class: 'metric-cell spread ta-left', title: `点击定位至最近触发「${fullLbl}」的采样帧`, onClick: () => onPickIdx(hit.lastIdx) }, ...content)
          : D('metric-cell spread', ...content);
      })
    )
  );
}

// P1 Fix: Zero horizontal scroll table! Desktop 6 columns + inline expand row; Mobile 4 zero-scroll columns.
export function buildKeyframesCard({ frames, aIdx, tMode, onMode, onPickIdx, caps = null }) {
  const ponOn = !caps || hasPon(caps);
  const npuOn = !caps || hasNpu(caps);
  const n = frames.length;
  const tbody = h('tbody');
  const tCnt = S('hint mono');
  const moreSlot = D('ta-center');
  let curMode = tMode || (aIdx.length ? 'anomaly' : 'cursor');
  let expandedSeq = null;
  let lastSelIdx = n - 1;
  let showAllMobile = false;

  function drawTbl(sIdx) {
    lastSelIdx = sIdx;
    const tb = liveEl(tbody);
    const cnt = liveEl(tCnt);
    const more = liveEl(moreSlot);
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
      patchChildren(tb, [h('tr', null, h('td', { colspan: '6', class: 'ta-center hint' }, '当前筛选条件下无异常或匹配采样帧'))]);
      patchChildren(more, []);
      return;
    }

    const isMobile = typeof window !== 'undefined' && Number(window.innerWidth) > 0 && window.innerWidth <= 768;
    const visibleList = isMobile && !showAllMobile && list.length > 10 ? list.slice(0, 10) : list;
    patchChildren(
      more,
      isMobile && list.length > 10
        ? [B(showAllMobile ? '收起采样明细' : `展开其余 ${list.length - 10} 帧（共 ${list.length} 帧）`, () => { showAllMobile = !showAllMobile; drawTbl(lastSelIdx); }, 'btn-ghost')]
        : []
    );

    const rowNodes = [];
    for (const i of visibleList) {
      const f = frames[i];
      const seqKey = String(f.seq ?? i);
      const isSel = i === sIdx;
      const isExp = expandedSeq === seqKey;
      const c = frameCpu(f);
      const mm = fMemMb(f);
      const an = decAnom(f.anomaly_flags);
      const wanTxt = f.wan_rx_kbps != null || f.wan_tx_kbps != null ? `↓${fMbps(f.wan_rx_kbps)}/↑${fMbps(f.wan_tx_kbps)}M` : '--';
      const ctTxt = f.conntrack_complete === true && f.ct_total != null ? `${fi(f.ct_hw_offload)}/${fi(f.ct_total)}` : '--';

      rowNodes.push(
        h(
          'tr',
          {
            'data-key': seqKey,
            class: `bb-row-hit${isSel ? ' bb-row-sel' : ''}`,
            onClick: () => {
              expandedSeq = isExp ? null : seqKey;
              onPickIdx(i);
            },
          },
          h('td', { class: 'mono', 'data-label': '序号' }, `#${f.seq ?? i}`, isSel ? S('badge badge-info', '当前') : null),
          h('td', { class: 'mono', 'data-label': '时间' }, fclk(f.ts_sec)),
          h('td', { class: 'mono', 'data-label': 'CPU · 内存' }, `${fPct(c)}${mm !== null ? ` · ${mm}M` : ''}`),
          h('td', { class: 'mono bb-col-desk', 'data-label': 'WAN 吞吐' }, wanTxt),
          h('td', { class: 'mono bb-col-desk', 'data-label': npuOn ? '硬件卸载' : '流表状态' }, ctTxt),
          h('td', { class: 'ta-right', 'data-label': '状态' }, an.length ? rb(anomTone(f.anomaly_flags), an[0].label) : rb('ok', '正常'))
        )
      );

      if (isExp) {
        rowNodes.push(
          h(
            'tr',
            { 'data-key': `${seqKey}-exp`, class: 'bb-kf-expand' },
            h(
              'td',
              { colspan: '6' },
              D(
                'row',
                tierB(f.sampling_tier),
                S('mono t-micro t-muted', `WAN ${wanTxt}`),
                S('mono t-micro t-muted', `${npuOn ? '硬件卸载' : '流表快转'} ${ctTxt}`),
                npuOn ? S('mono t-micro t-muted', `流表槽 ${f.zcam_used != null ? fi(f.zcam_used) : '--'}`) : null,
                ponOn ? S('mono t-micro t-muted', `收光 ${f.optical_rx_dbm != null ? optMeta(f.optical_rx_dbm).text : '--'}`) : null,
                an.length ? S('t-micro t-warn', `触发哨兵：${an.map((x) => x.full).join('、')}`) : null
              )
            )
          )
        );
      }
    }
    patchChildren(tb, rowNodes);
  }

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
          onMode(m);
          drawModes();
          drawTbl(lastSelIdx);
        }
      ),
    ]);
  };
  drawModes();

  const el = renderCard(
    cHead(`关键帧采样明细（共 ${fi(n)} 帧）`, tCnt, modeSlot),
    D(
      'stack-sm',
      D(
        'table-wrap',
        h(
          'table',
          { class: 'data-table is-scroll-table bb-kf-table' },
          h(
            'thead',
            null,
            h(
              'tr',
              null,
              h('th', null, '序号'),
              h('th', null, '时间'),
              h('th', null, 'CPU · 内存'),
              h('th', { class: 'bb-col-desk' }, 'WAN 吞吐'),
              h('th', { class: 'bb-col-desk' }, npuOn ? '硬件卸载' : '流表状态'),
              h('th', { class: 'ta-right' }, '状态')
            )
          ),
          tbody
        )
      ),
      moreSlot
    )
  );
  return { el, drawTbl };
}
