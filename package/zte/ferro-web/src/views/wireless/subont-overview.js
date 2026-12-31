// SPDX-License-Identifier: GPL-2.0-only
// FerroOS Sub-ONT Console — Tab 1: Overview, Optical Power, Room Tag, Rate Limit, LED & Alarms

import {
  h,
  fmtDuration,
  renderAlert as alrt,
  renderBadge as bdg,
} from '../../lib/ui-kit.js';
import { renderSubOntLedCard } from './fttr-batch.js';
import {
  OMCI_ME_NAMES,
  btn,
  cls,
  fld,
  fmtHexId,
  inp,
  isOltRxUnsupported,
  kvList,
  metricTile,
  row,
  runBusy,
  spr,
} from './subont-helpers.js';

const ROOMS = ['客厅', '主卧', '次卧', '书房', '餐厅', '阳台', '走廊'];
const RATE_PRESETS = [
  [0, '不限'],
  [100, '100M'],
  [300, '300M'],
  [500, '500M'],
  [1000, '1000M'],
];

function buildMiniOpticalGauge(rxDbm) {
  const num = rxDbm !== null && rxDbm !== undefined && rxDbm !== '' && Number.isFinite(Number(rxDbm)) ? Number(rxDbm) : null;
  if (num == null || num <= -39.9) return null;
  const pct = Math.max(0, Math.min(100, ((num - -32) / (-5 - -32)) * 100));
  return h('div', { class: 'pon-meter-wrap', style: { padding: '8px 0 2px' } },
    h('div', { class: 'pon-meter-bar' },
      h('div', { class: 'pon-meter-pin', style: { left: `${pct.toFixed(1)}%` } })
    ),
    h('div', { class: 'pon-meter-scale' },
      h('span', null, '-32 dBm'),
      h('span', null, '-27 下限'),
      h('span', null, '-18 理想'),
      h('span', null, '-8 上限'),
      h('span', null, '-5 过载')
    )
  );
}

function fmtOmccVer(v) {
  if (v === null || v === undefined || v === '') return '--';
  if (typeof v === 'string' && v.trim()) return v.trim();
  const n = Number(v);
  if (!Number.isFinite(n) || n <= 0) return '--';
  return `0x${n.toString(16).toUpperCase().padStart(2, '0')}`;
}

export function renderOverviewTab({
  ctx,
  state,
  ro,
  reloadParent,
  curAlMac,
  curOnuId,
  saveRoomLabel,
  postFttrOnu,
  refreshLiveData,
}) {
  const n = state.node, o = state.onu;
  const alMac = curAlMac(), onuId = curOnuId();
  const curRoom = String(n?.room || o?.room || '').trim();
  const out = cls('stack');
  out.style.gap = '14px';

  const onuRxRaw = o?.onu_rx_dbm ?? o?.['接收光功率dBm'] ?? n?.onu_rx_dbm ?? null;
  const onuRxNum = onuRxRaw != null && onuRxRaw !== '' && Number.isFinite(Number(onuRxRaw)) && Number(onuRxRaw) > -39.9 ? Number(onuRxRaw) : null;
  const onuRxTone = onuRxNum == null ? '' : (onuRxNum >= -27 && onuRxNum <= -8 ? 'ok' : onuRxNum < -30 ? 'danger' : 'warn');
  const onuRxSub = onuRxNum == null ? '等待 OMCI 光功率采样'
    : onuRxNum < -27 ? '收光偏低（检查尾纤弯折）'
    : onuRxNum > -8 ? '收光偏高（接近过载门限）'
    : '健康区间 (-27 ~ -8 dBm)';

  const onuTxRaw = o?.onu_tx_dbm ?? o?.['发射光功率dBm'] ?? n?.onu_tx_dbm ?? null;
  const onuTxNum = onuTxRaw != null && onuTxRaw !== '' && Number.isFinite(Number(onuTxRaw)) && Number(onuTxRaw) > -39.9 ? Number(onuTxRaw) : null;
  const onuTxTone = onuTxNum == null ? '' : (onuTxNum >= 0 && onuTxNum <= 5.5 ? 'info' : 'warn');

  const srcForOltRx = o || n;
  const oltRxUnsup = isOltRxUnsupported(srcForOltRx);
  const oltRxVal = oltRxUnsup
    ? bdg('muted', '硬件未采样')
    : `${Number(srcForOltRx.olt_rx_dbm ?? srcForOltRx['主光口回光dBm']).toFixed(2)} dBm`;
  const oltRxNum = oltRxUnsup ? null : Number(srcForOltRx.olt_rx_dbm ?? srcForOltRx['主光口回光dBm']);
  const oltRxTone = oltRxNum == null ? '' : (oltRxNum >= -28 && oltRxNum <= -8 ? 'ok' : 'warn');
  const oltRxSub = oltRxUnsup ? '主光口未提供单台突发回光采样' : '主光口实测突发回光';

  const distRaw = o?.distance_m ?? n?.distance_m;
  const distTxt = distRaw != null && Number.isFinite(Number(distRaw)) ? `${Number(distRaw).toFixed(0)} m` : '--';
  const upRaw = o?.uptime_s ?? n?.uptime_s;
  const upTxt = upRaw != null && Number(upRaw) > 0 ? fmtDuration(upRaw) : '--';
  const bipRaw = o?.bip_errors ?? n?.bip_errors;
  const bipNum = bipRaw != null && Number.isFinite(Number(bipRaw)) ? Number(bipRaw) : null;
  const healthTone = bipNum != null && bipNum > 0 ? (bipNum > 100 ? 'danger' : 'warn') : (onuRxNum != null ? 'ok' : '');

  out.appendChild(h('div', { class: 'stack', style: { gap: '10px' } },
    h('div', { class: 'subont-metrics-grid' },
      metricTile('从猫收光 (ONU RX)', onuRxNum != null ? `${onuRxNum.toFixed(2)} dBm` : '--', onuRxSub, onuRxTone),
      metricTile('从猫发光 (ONU TX)', onuTxNum != null ? `${onuTxNum.toFixed(2)} dBm` : '--', 'OMCI ME 263 发射功率', onuTxTone),
      metricTile('主光口回光 (OLT RX)', oltRxVal, oltRxSub, oltRxTone),
      metricTile('测距 · 在线 · 误码', distTxt, `在线 ${upTxt} · BIP 误码 ${bipNum != null ? bipNum.toLocaleString() : '--'}`, healthTone)
    ),
    buildMiniOpticalGauge(onuRxNum)
  ));

  const dataGem = o?.data_gem ?? o?.['业务GEM通道'];
  const allocId = o?.alloc_id ?? o?.['分配通道ID'];
  const gemParts = [
    dataGem != null && Number(dataGem) > 0 ? `GEM ${dataGem}` : '',
    allocId != null && Number(allocId) > 0 ? `Alloc ${allocId}` : '',
    o?.omci_gem != null && Number(o.omci_gem) > 0 ? `OMCI ${o.omci_gem}` : '',
  ].filter(Boolean);
  const fwActive = o?.fw_ver_active || n?.fw_ver_active || o?.fw_ver || n?.fw_ver || '--';
  const fwStandby = o?.fw_ver_standby || n?.fw_ver_standby || '--';
  const hwVer = o?.hw_ver || n?.hw_ver || '--';
  const vendorModel = [n?.vendor || o?.vendor_id || o?.['厂商识别码'] || o?.vendor_oui, n?.model || o?.model].filter(Boolean).join(' · ') || '--';
  const roleLbl = n ? '已纳管子节点 (Agent)' : 'FTTR 从光猫 (Sub-ONT)';

  const assetCard = h('div', { class: 'rf-band-col' },
    h('div', { class: 'rf-band-head' },
      h('strong', { class: 'sub-head' }, '设备资产与固件信息'),
      o?.sn || o?.['序列号'] ? bdg('muted', `SN ${o.sn || o['序列号']}`) : null
    ),
    kvList([
      ['设备角色', roleLbl],
      ['厂商 / 型号', vendorModel],
      ['管理 IP', n?.ip || o?.ip || '--', 1],
      ['AL MAC', alMac || '--', 1],
      ['上级父节点', n?.parent_mac || '--', 1],
      ['硬件版本', hwVer, 1],
      ['当前固件 (Active)', fwActive, 1],
      ['备用固件 (Standby)', fwStandby, 1],
      ['OMCC 版本', fmtOmccVer(o?.omcc_ver ?? n?.omcc_ver ?? o?.omcc_version), 1],
      ['业务 GEM 通道', gemParts.join(' · ') || '--', 1],
    ])
  );

  const rightCol = cls('stack');
  rightCol.style.gap = '14px';

  if (alMac) {
    const roomIn = inp({ placeholder: '如 客厅 / 主卧（留空清除）', maxlength: 64, disabled: ro, value: curRoom });
    const saveRmB = btn('保存房间', 'btn-sm btn-primary', ro, async () => {
      const rm = roomIn.value.trim();
      await runBusy(saveRmB, '保存中…', ro, async () => {
        try {
          await saveRoomLabel(alMac, rm);
        } catch (e) {
          ctx.store.toast(`保存房间标签失败：${e?.message || e}`, 'danger');
        }
      });
    });
    const chips = ROOMS.map((rm) => {
      const b = h('button', {
        type: 'button',
        class: `scenario-pill${curRoom === rm ? ' active' : ''}`,
        disabled: ro,
        onClick: () => {
          roomIn.value = rm;
          chips.forEach((c) => { c.className = `scenario-pill${c.textContent === rm ? ' active' : ''}`; });
        },
      }, rm);
      return b;
    });
    rightCol.appendChild(h('div', { class: 'rf-band-col' },
      spr(8, h('strong', { class: 'sub-head' }, '房间分组标签'), h('span', { class: 'hint' }, '拓扑图与终端归属展示')),
      row(6, ...chips),
      h('div', { class: 'input-action-row' }, roomIn, saveRmB)
    ));
  }

  if (onuId != null) {
    const curUsMbps = Math.round(Number(o?.rate_limit_us_kbps ?? n?.rate_limit_us_kbps ?? o?.rate_us_kbps ?? 0) / 1000);
    const curDsMbps = Math.round(Number(o?.rate_limit_ds_kbps ?? n?.rate_limit_ds_kbps ?? o?.rate_ds_kbps ?? 0) / 1000);
    const usIn = inp({ type: 'number', min: 0, max: 2500, step: 10, disabled: ro, value: String(curUsMbps) });
    const dsIn = inp({ type: 'number', min: 0, max: 2500, step: 10, disabled: ro, value: String(curDsMbps) });
    const presetBtns = RATE_PRESETS.map(([mbps, label]) => {
      const active = curUsMbps === mbps && curDsMbps === mbps;
      return h('button', {
        type: 'button',
        class: `scenario-pill${active ? ' active' : ''}`,
        disabled: ro,
        onClick: () => {
          usIn.value = String(mbps);
          dsIn.value = String(mbps);
          presetBtns.forEach((p, idx) => { p.className = `scenario-pill${RATE_PRESETS[idx][0] === mbps ? ' active' : ''}`; });
        },
      }, label);
    });
    const applyRateB = btn('应用限速', 'btn-sm btn-primary', ro, async () => {
      const us = Math.max(0, Math.min(2500, Math.round(Number(usIn.value) || 0)));
      const ds = Math.max(0, Math.min(2500, Math.round(Number(dsIn.value) || 0)));
      await runBusy(applyRateB, '下发中…', ro, async () => {
        try {
          await postFttrOnu(
            { onu_id: onuId, action: 'onu_rate_limit', rate_us_kbps: us * 1000, rate_ds_kbps: ds * 1000 },
            us === 0 && ds === 0 ? '已取消该从猫上下行速率限制' : `已下发限速：上行 ${us || '不限'} Mbps / 下行 ${ds || '不限'} Mbps`
          );
        } catch (e) {
          ctx.store.toast(`限速下发失败：${e?.message || e}`, 'danger');
        }
      });
    });

    rightCol.appendChild(h('div', { class: 'rf-band-col' },
      h('div', { class: 'rf-band-head' },
        h('strong', { class: 'sub-head' }, '单从猫上下行速率限制'),
        bdg(curUsMbps > 0 || curDsMbps > 0 ? 'info' : 'muted', curUsMbps > 0 || curDsMbps > 0 ? `↑${curUsMbps || '∞'}M / ↓${curDsMbps || '∞'}M` : '不限速')
      ),
      row(6, ...presetBtns),
      cls('grid-2',
        fld('上行限速 (Mbps，0=不限)', usIn),
        fld('下行限速 (Mbps，0=不限)', dsIn)
      ),
      spr(8, h('span', { class: 'hint' }, 'OMCI Traffic Descriptor (ME 280) 实时生效'), applyRateB)
    ));

    rightCol.appendChild(renderSubOntLedCard(ctx, {
      onuId,
      alMac,
      oemData: state.oemData,
      onu: o,
      node: n,
      isReplay: ro,
      onDone: async () => {
        await refreshLiveData();
        if (reloadParent) reloadParent().catch(() => {});
      },
    }));
  }

  if (rightCol.childElementCount > 0) {
    out.appendChild(h('div', { class: 'subont-two-col' }, assetCard, rightCol));
  } else {
    out.appendChild(assetCard);
  }

  const alarms = Array.isArray(o?.alarms) ? o.alarms : (Array.isArray(n?.alarms) ? n.alarms : []);
  const refreshAlarmB = onuId != null ? btn('刷新告警', 'btn-sm', ro, async () => {
    await runBusy(refreshAlarmB, '刷新中…', ro, async () => {
      try {
        await postFttrOnu({ onu_id: onuId, action: 'refresh_alarms' }, '已从从光猫重新拉取 OMCI 硬件告警');
      } catch (e) {
        ctx.store.toast(`刷新告警失败：${e?.message || e}`, 'danger');
      }
    });
  }) : null;

  const alarmBody = alarms.length === 0
    ? alrt('ok', '无活跃告警', '从光猫光路、电源及以太网硬件运行正常，当前无活跃 OMCI 告警。')
    : h('div', { class: 'stack', style: { gap: '8px' } }, ...alarms.map((a) => {
        if (typeof a === 'string') return alrt('warn', a);
        const sev = String(a.severity || a.level || 'warn').toLowerCase();
        const tone = /crit|err|danger|high|major/.test(sev) ? 'danger' : 'warn';
        const meName = OMCI_ME_NAMES[Number(a.me_class)] || (Number(a.me_class) >= 65280 ? 'ZTE 私有 ME' : `ME ${a.me_class ?? '--'}`);
        const title = a.name || a.title || a.code || `${meName} 活跃告警`;
        const inst = a.me_inst ?? a.instance;
        const meta = [
          a.me_class != null ? `ME ${a.me_class}` : '',
          inst != null ? `Inst ${fmtHexId(inst)}` : '',
          a.bitmap_hex ? `Bitmap ${a.bitmap_hex}` : '',
          a.alarm_no != null ? `Bit ${a.alarm_no}` : '',
          a.message || a.desc || a.text || '',
        ].filter(Boolean).join(' · ');
        return alrt(tone, title, meta || null);
      }));

  out.appendChild(h('div', { class: 'rf-band-col' },
    h('div', { class: 'rf-band-head' },
      row(8, h('strong', { class: 'sub-head' }, '硬件与光路告警'), bdg(alarms.length ? 'danger' : 'ok', alarms.length ? `${alarms.length} 条活跃` : '无告警')),
      refreshAlarmB
    ),
    alarmBody
  ));

  return out;
}
