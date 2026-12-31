// SPDX-License-Identifier: GPL-2.0-only
// FerroOS Sub-ONT Console — Tab 2 (RF / Wi-Fi Hard Control) & Tab 3 (LAN Ports / IPTV / PoE)

import {
  h,
  clearEl,
  fmtBytes,
  renderAlert as alrt,
  renderBadge as bdg,
} from '../../lib/ui-kit.js';
import {
  renderSubOntPoeCard,
  renderSubOntIptvCard,
} from './fttr-batch.js';
import {
  bandLabel,
  btn,
  cls,
  finNum,
  fld,
  inp,
  metricTile,
  nMac,
  normBandKey,
  row,
  runBusy,
  sel,
  spr,
} from './subont-helpers.js';

const CH_2G = [
  ['auto', '自动 (Auto)'],
  ...Array.from({ length: 13 }, (_, i) => [String(i + 1), `CH ${i + 1}`]),
];
const CH_5G = [
  ['auto', '自动 (Auto)'],
  ...[36, 40, 44, 48, 52, 56, 60, 64, 149, 153, 157, 161, 165].map((c) => [String(c), `CH ${c}`]),
];
const CH_6G = [
  ['auto', '自动 (Auto)'],
  ...[1, 5, 9, 13, 17, 21, 25, 29, 33, 37, 41, 45, 49, 53, 57, 61].map((c) => [String(c), `CH ${c}`]),
];
const HT_2G = [
  ['auto', '自动 (Auto)'],
  ['HT20', 'HT20 (20 MHz)'],
  ['HT40', 'HT40 (40 MHz)'],
  ['HE20', 'HE20 (20 MHz)'],
  ['HE40', 'HE40 (40 MHz)'],
];
const HT_5G = [
  ['auto', '自动 (Auto)'],
  ['HE20', 'HE20 (20 MHz)'],
  ['HE40', 'HE40 (40 MHz)'],
  ['HE80', 'HE80 (80 MHz)'],
  ['HE160', 'HE160 (160 MHz)'],
  ['VHT80', 'VHT80 (80 MHz)'],
  ['EHT80', 'EHT80 (80 MHz)'],
  ['EHT160', 'EHT160 (160 MHz)'],
];
const POWER_LEVEL_OPTS = [
  ['', '按 dBm / 自动'],
  ['high', '高功率 (high)'],
  ['middle', '中功率 (middle)'],
  ['low', '低功率 (low)'],
];
const POWER_LEVEL_LABELS = { high: '高功率', middle: '中功率', low: '低功率' };
const CFG_ERR_LABELS = {
  channel: '信道不支持',
  mode: '频宽模式不支持',
  backhaul: '回程保护',
  write: '写入失败',
  noradio: '无对应射频',
  caps: '能力不支持',
};
const TXP_OPTS = [
  ['auto', '自动 (跟随节点默认)'],
  ['23', '23 dBm (高功率)'],
  ['20', '20 dBm (标准满功)'],
  ['17', '17 dBm (均衡)'],
  ['14', '14 dBm (节能)'],
  ['10', '10 dBm (低干扰)'],
  ['6', '6 dBm (近距)'],
];
const UNI_SPD_OPTS = [
  ['auto', '自动协商 (Auto)'],
  ['1000f', '1000M 全双工'],
  ['100f', '100M 全双工'],
  ['100h', '100M 半双工'],
  ['10f', '10M 全双工'],
  ['10h', '10M 半双工'],
];

function buildSupportedChannelOpts(r, bKey) {
  if (Array.isArray(r?.supported_channels) && r.supported_channels.length > 0) {
    const seen = new Set();
    const out = [];
    for (const raw of r.supported_channels) {
      const s = String(raw ?? '').trim().toLowerCase();
      if (!s) continue;
      const val = s === '0' || s === 'auto' ? 'auto' : s;
      if (seen.has(val)) continue;
      seen.add(val);
      out.push([val, val === 'auto' ? '自动 (Auto)' : `CH ${val}`]);
    }
    if (out.length) return out;
  }
  return bKey === '6g' ? CH_6G : (bKey === '5g' || bKey === '5gh') ? CH_5G : CH_2G;
}

function buildSupportedHtmodeOpts(r, bKey) {
  if (Array.isArray(r?.supported_htmodes) && r.supported_htmodes.length > 0) {
    const seen = new Set(['auto']);
    const out = [['auto', '自动 (Auto)']];
    for (const raw of r.supported_htmodes) {
      const s = String(raw ?? '').trim();
      if (!s || seen.has(s.toLowerCase())) continue;
      seen.add(s.toLowerCase());
      out.push([s, s]);
    }
    if (out.length > 1) return out;
  }
  return bKey === '2g' ? HT_2G : HT_5G;
}

function fmtSpeedDuplex(u) {
  const up = Boolean(u?.link ?? u?.up);
  if (!up) return '未连接';
  const spd = Number(u?.speed_mbps ?? u?.speed ?? 0);
  const dup = String(u?.duplex || '').toLowerCase();
  const dupLbl = dup.startsWith('half') || dup === 'h' ? '半双工' : spd > 0 ? '全双工' : '';
  const spdLbl = spd >= 2500 ? `${+(spd / 1000).toFixed(1)}G` : spd > 0 ? `${Math.round(spd)}M` : '已连接';
  return [spdLbl, dupLbl].filter(Boolean).join(' ');
}

function inferUniModeValue(u) {
  const raw = String(u?.speed_mode || u?.speed_duplex || u?.config_mode || '').toLowerCase();
  if (['auto', '1000f', '100f', '100h', '10f', '10h'].includes(raw)) return raw;
  return 'auto';
}

export function renderRfTab({ ctx, opts, state, ro, curAlMac, postMesh }) {
  const n = state.node, alMac = curAlMac();
  const out = cls('stack');
  out.style.gap = '14px';

  if (!alMac) {
    out.appendChild(alrt('info', '暂未匹配到 Mesh 1905.1 节点', '从光猫上线并加入 ZMesh 后即可在此查看各频段射频状态并远程下发 0x8006 / 0x8003 控制指令。'));
    return out;
  }

  const rawRadios = Array.isArray(n?.radios) && n.radios.length > 0
    ? n.radios
    : [
        { band: '2.4g', subband: '2g', live: false, channel: null, bw_mhz: null, htmode: null, txpower: null, chan_util_pct: null, sta_count: null, ssid: state.meshData?.ssid || '', _placeholder: true },
        { band: '5g', subband: '5g', live: false, channel: null, bw_mhz: null, htmode: null, txpower: null, chan_util_pct: null, sta_count: null, ssid: state.meshData?.ssid_5g || state.meshData?.ssid || '', _placeholder: true },
      ];

  if (rawRadios[0]?._placeholder) {
    out.appendChild(alrt('info', '尚未收到子节点 AP Capability 上报', '当前显示默认 2.4G / 5G 频段控台，您仍可直接查询信道偏好 (0x8004) 或下发射频参数。'));
  }

  const isLocalNode = Boolean(opts.isLocal)
    || Boolean(state.meshData?.al_mac && nMac(state.meshData.al_mac) === nMac(alMac))
    || Boolean(n && /^(controller|master)$/i.test(String(n.role || '')) && String(state.meshData?.role || '').toLowerCase() !== 'agent');
  const nodeBhRaw = String(n?.backhaul_type || n?.backhaul || '').toLowerCase();
  const isWirelessBh = !isLocalNode && /wireless|wifi|wlan|4addr|wds|11s|无线/.test(nodeBhRaw);
  const nodeOverrides = state.meshData?.node_radio_overrides?.[nMac(alMac)] || {};

  const rfCards = [];
  for (let idx = 0; idx < rawRadios.length; idx++) {
    const r = rawRadios[idx];
    const bKey = normBandKey(r.subband || r.band);
    const bLbl = bandLabel(bKey);
    const rKey = `${bKey}_${r.ruid || idx}`;
    const reqOv = r.requested || nodeOverrides[bKey] || null;
    const chOpts = buildSupportedChannelOpts(r, bKey);
    const htOpts = buildSupportedHtmodeOpts(r, bKey);

    const liveCh = finNum(r.channel);
    const liveBw = finNum(r.bw_mhz);
    const liveHt = typeof r.htmode === 'string' && r.htmode.trim() ? r.htmode.trim() : '';
    const liveTxp = finNum(r.txpower);
    const liveUtil = finNum(r.chan_util_pct);
    const liveSta = finNum(r.sta_count);
    const isMeshOff = Boolean(r.mesh_off);
    const isDisabled = Boolean(r.disabled || isMeshOff);
    const cfgState = String(r.cfg_state || '').trim().toLowerCase();
    const cfgErr = String(r.cfg_error || '').trim();
    const cfgErrTxt = cfgErr ? (CFG_ERR_LABELS[cfgErr] || cfgErr) : '';

    const utilPct = liveUtil != null ? Math.max(0, Math.min(100, Math.round(liveUtil))) : null;
    const utilCls = utilPct == null ? '' : utilPct >= 75 ? 'is-danger' : utilPct >= 50 ? 'is-warn' : 'is-ok';

    const chDisp = liveCh != null && liveCh > 0 ? `CH ${Math.round(liveCh)}` : liveCh === 0 ? '自动' : '--';
    const chSub = finNum(r.cfg_channel) != null && finNum(r.cfg_channel) !== liveCh
      ? `目标 ${Number(r.cfg_channel) === 0 ? '自动' : `CH ${Math.round(Number(r.cfg_channel))}`}`
      : '';
    const bwDisp = liveHt || (liveBw != null && liveBw > 0 ? `${Math.round(liveBw)} MHz` : '--');
    const bwSub = liveHt && liveBw != null && liveBw > 0
      ? `${Math.round(liveBw)} MHz`
      : (typeof r.cfg_htmode === 'string' && r.cfg_htmode && r.cfg_htmode !== liveHt ? `目标 ${r.cfg_htmode}` : '');
    const plKey = String(r.power_level || '').trim().toLowerCase();
    const txpDisp = (typeof r.txpower_label === 'string' && r.txpower_label.trim())
      || (plKey && POWER_LEVEL_LABELS[plKey] ? POWER_LEVEL_LABELS[plKey] : '')
      || (liveTxp != null && liveTxp > 0 ? `${Math.round(liveTxp)} dBm` : '--');
    const staDisp = liveSta != null ? `${Math.round(liveSta)} 台` : '--';

    const initChRaw = reqOv?.channel != null && String(reqOv.channel).trim() !== ''
      ? String(reqOv.channel).trim().toLowerCase()
      : (finNum(r.cfg_channel) != null ? (Number(r.cfg_channel) === 0 ? 'auto' : String(Math.round(Number(r.cfg_channel))))
        : (liveCh != null && liveCh > 0 ? String(Math.round(liveCh)) : 'auto'));
    const initCh = initChRaw === '0' ? 'auto' : initChRaw;
    const initHt = String(reqOv?.htmode || r.cfg_htmode || liveHt || 'auto').trim() || 'auto';
    const initPl = String(reqOv?.power_level || plKey || '').trim().toLowerCase();
    const initTxpNum = finNum(reqOv?.txpower) ?? finNum(r.cfg_txpower) ?? liveTxp;
    const initTxp = initTxpNum != null && initTxpNum > 0 ? String(Math.round(initTxpNum)) : 'auto';
    const initDisabled = reqOv?.disabled != null ? Boolean(reqOv.disabled) : Boolean(r.disabled);

    const enChk = h('input', {
      type: 'checkbox',
      class: 'apple-switch',
      checked: !initDisabled && !isMeshOff,
      disabled: ro || isMeshOff,
    });
    enChk.dataset.radioEnable = bKey;
    enChk.setAttribute('aria-label', `${bLbl} 启用射频`);
    enChk.addEventListener('change', () => {
      if (isWirelessBh && !enChk.checked) {
        enChk.checked = true;
        ctx.store.toast('无线回程子节点禁止关闭射频，否则将导致子节点永久失联', 'warn');
      }
    });

    const chSel = sel(chOpts, initCh, ro);
    chSel.dataset.radioField = 'channel';
    const htSel = sel(htOpts, initHt, ro);
    htSel.dataset.radioField = 'htmode';
    const plSel = sel(POWER_LEVEL_OPTS, POWER_LEVEL_LABELS[initPl] ? initPl : '', ro);
    plSel.dataset.radioField = 'power_level';
    const txpSel = sel(TXP_OPTS, initTxp, ro || Boolean(plSel.value));
    txpSel.dataset.radioField = 'txpower';
    plSel.addEventListener('change', () => {
      txpSel.disabled = ro || Boolean(plSel.value);
    });

    const prefBox = cls('stack');
    prefBox.style.gap = '6px';
    const paintPref = () => {
      clearEl(prefBox);
      if (r.chan_pref_summary) {
        prefBox.appendChild(h('div', { class: 'hint mono t-caption' }, `信道偏好上报 (0x8005)：${r.chan_pref_summary}`));
      }
      const res = state.chanPrefResults[rKey];
      if (!res) return;
      const txt = typeof res === 'string' ? res : JSON.stringify(res, null, 2);
      prefBox.appendChild(h('div', { class: 'code-block subont-pref-code' }, txt));
    };
    paintPref();

    const prefB = btn('查信道偏好 (0x8004)', 'btn-sm', ro, async () => {
      await runBusy(prefB, '查询中…', ro, async () => {
        try {
          const payload = { action: 'node_action', al_mac: alMac, node_action: 'channel_pref_query', band: bKey === '5gh' ? '5g' : bKey };
          if (r.ruid) payload.ruid = r.ruid;
          const res = await postMesh(payload, `已向 ${bLbl} 发送信道偏好查询 (0x8004)`, { refresh: false });
          state.chanPrefResults[rKey] = res?.rpc_result || res;
          paintPref();
        } catch (e) {
          ctx.store.toast(`信道偏好查询失败：${e?.message || e}`, 'danger');
        }
      });
    });

    const applyRfB = btn('应用射频设置', 'btn-sm btn-primary', ro, async () => {
      const nextDisabled = isMeshOff ? (reqOv?.disabled != null ? Boolean(reqOv.disabled) : null) : !enChk.checked;
      if (!isMeshOff && isWirelessBh && nextDisabled) {
        enChk.checked = true;
        ctx.store.toast('无线回程子节点禁止关闭射频，否则将导致子节点永久失联', 'warn');
        return;
      }
      const chRaw = String(chSel.value || 'auto').trim().toLowerCase();
      const nextCh = chRaw === 'auto' || chRaw === '0' ? 'auto' : Number(chRaw);
      const nextHt = String(htSel.value || 'auto').trim() || 'auto';
      if (bKey === '2g' && nextCh === 14 && /40/.test(nextHt)) {
        ctx.store.toast('2.4G CH 14 仅支持 20 MHz 频宽', 'warn');
        return;
      }
      const payload = {
        action: 'set_node_radio',
        al_mac: alMac,
        band: bKey,
        channel: nextCh,
        htmode: nextHt,
        is_local: isLocalNode,
      };
      if (nextDisabled !== null) {
        payload.disabled = nextDisabled;
      }
      if (plSel.value) {
        payload.power_level = plSel.value;
      } else if (txpSel.value !== 'auto') {
        payload.txpower = Number(txpSel.value);
      } else if (reqOv?.txpower != null || reqOv?.power_level) {
        payload.txpower = 0;
      }
      await runBusy(applyRfB, '下发中…', ro, async () => {
        try {
          await postMesh(
            payload,
            (res) => res?.queued
              ? `${bLbl} 射频设置已排队（节点离线，上线后自动生效）`
              : `已向 ${bLbl} 下发射频设置（${nextDisabled ? '已关闭' : `${nextCh === 'auto' ? '自动信道' : `CH ${nextCh}`} · ${nextHt}`}）`
          );
        } catch (e) {
          ctx.store.toast(`射频设置下发失败：${e?.message || e}`, 'danger');
        }
      });
    });

    const statusBdg = isMeshOff
      ? bdg('muted', '全网已关')
      : r.disabled
        ? bdg('muted', '已关闭')
        : r.live === false
          ? bdg('muted', '离线')
          : r.up === false
            ? bdg('warn', '未就绪')
            : bdg('ok', '运行中');
    const cfgBdg = cfgState === 'applied'
      ? bdg('ok', '已生效')
      : cfgState === 'pending'
        ? bdg('warn', cfgErrTxt ? `待生效 · ${cfgErrTxt}` : '待生效')
        : cfgState === 'rejected'
          ? bdg('danger', cfgErrTxt ? `被拒绝 · ${cfgErrTxt}` : '被拒绝')
          : null;

    rfCards.push(h('div', { class: 'subont-radio-card', 'data-band': bKey },
      h('div', { class: 'subont-radio-head' },
        row(8,
          bdg(bKey === '2g' ? 'ok' : 'info', bLbl),
          h('strong', { class: 'sub-head' }, r.ssid || `${bLbl} 射频`),
          statusBdg,
          cfgBdg
        ),
        h('span', { class: 't-micro mono t-muted' }, r.bssid || r.ruid || '')
      ),
      isMeshOff ? alrt('info', '受全网频段开关控制', `当前全网 ${bKey === '2g' ? '2.4G' : '5G'} 已被关闭，如需恢复请在 Mesh 拓扑页开启全网频段开关。`) : null,
      cfgState === 'rejected' && cfgErr ? alrt('danger', `射频配置被拒绝 (${cfgErr})`, `节点返回错误原因：${cfgErrTxt}，请调整参数后重新下发。`) : null,
      h('div', { class: 'subont-radio-metrics' },
        metricTile('当前信道', chDisp, chSub, ''),
        metricTile('频宽 / 模式', bwDisp, bwSub, ''),
        metricTile('发射功率', txpDisp, '', ''),
        metricTile('关联终端', staDisp, '', '')
      ),
      h('div', { class: 'subont-util-wrap' },
        spr(8, h('span', { class: 'hint' }, '信道利用率'), h('span', { class: 'mono t-caption subont-util-val' }, utilPct != null ? `${utilPct}%` : '--')),
        h('div', { class: 'subont-util-bar' }, h('i', { class: `subont-util-fill${utilCls ? ` ${utilCls}` : ''}`, style: { width: `${utilPct ?? 0}%` } }))
      ),
      spr(8,
        h('label', { class: 'row', style: { gap: '8px', cursor: ro || isMeshOff ? 'not-allowed' : 'pointer' } },
          enChk,
          h('strong', { class: 't-body' }, '启用射频')
        ),
        h('span', { class: 'hint' }, isMeshOff ? '全网已关' : isWirelessBh ? '无线回程保护：禁止关闭射频' : isDisabled ? '当前已关闭' : '射频开启')
      ),
      h('div', { class: 'subont-radio-grid' },
        fld('目标信道', chSel),
        fld('频宽模式 (htmode)', htSel),
        fld('功率档位', plSel),
        fld('发射功率 (dBm)', txpSel)
      ),
      spr(8, prefB, applyRfB),
      prefBox
    ));
  }
  out.appendChild(h('div', { class: rfCards.length >= 2 ? 'subont-rf-grid' : 'stack' }, ...rfCards));

  // EasyMesh Roaming & Reporting Policy Card (0x8003)
  const r2In = inp({ type: 'number', min: -95, max: -40, disabled: ro, value: String(state.meshData?.roam_rssi_2g ?? -78) });
  const r5In = inp({ type: 'number', min: -95, max: -40, disabled: ro, value: String(state.meshData?.roam_rssi_5g ?? -72) });
  const intIn = inp({ type: 'number', min: 5, max: 255, disabled: ro, value: '30' });
  const utilIn = inp({ type: 'number', min: 10, max: 95, disabled: ro, value: '75' });

  const policyB = btn('下发策略 (0x8003)', 'btn-sm btn-primary', ro, async () => {
    const r2 = Math.max(-95, Math.min(-40, Math.round(Number(r2In.value) || -78)));
    const r5 = Math.max(-95, Math.min(-40, Math.round(Number(r5In.value) || -72)));
    const rpt = Math.max(5, Math.min(255, Math.round(Number(intIn.value) || 30)));
    const uth = Math.max(10, Math.min(95, Math.round(Number(utilIn.value) || 75)));
    await runBusy(policyB, '下发中…', ro, async () => {
      try {
        await postMesh({
          action: 'node_action',
          al_mac: alMac,
          node_action: 'map_policy',
          rssi_2g: r2,
          rssi_5g: r5,
          report_interval_s: rpt,
          chan_util_thresh: uth,
        }, '已向节点下发 EasyMesh 漫游与上报策略 (0x8003)');
      } catch (e) {
        ctx.store.toast(`下发策略失败：${e?.message || e}`, 'danger');
      }
    });
  });

  out.appendChild(h('div', { class: 'subont-radio-card' },
    h('div', { class: 'subont-radio-head' },
      h('strong', { class: 'sub-head' }, 'EasyMesh 漫游与上报策略 (0x8003)'),
      bdg('info', 'Multi-AP Policy')
    ),
    h('div', { class: 'subont-policy-grid' },
      fld('2.4G RSSI 漫游门限 (dBm)', r2In, '范围 -95 至 -40'),
      fld('5G RSSI 漫游门限 (dBm)', r5In, '范围 -95 至 -40'),
      fld('周期度量上报间隔 (秒)', intIn, '范围 5 至 255 秒'),
      fld('信道利用率告警阈值 (%)', utilIn, '范围 10% 至 95%')
    ),
    spr(8, h('span', { class: 'hint' }, '向子节点实时推送 Steering 与 Metrics Reporting 门限'), policyB)
  ));

  return out;
}

export function renderLanTab({
  ctx,
  state,
  ro,
  reloadParent,
  curOnuId,
  postFttrOnu,
  refreshLiveData,
}) {
  const o = state.onu, n = state.node;
  const onuId = curOnuId();
  const hasOmciUnis = onuId != null && Array.isArray(o?.unis) && o.unis.length > 0;
  const ports = hasOmciUnis
    ? o.unis
    : Array.isArray(n?.ports) && n.ports.length > 0
      ? n.ports
      : [];
  const out = cls('stack');
  out.style.gap = '12px';

  const appendOemCards = (portList) => {
    if (onuId == null) return;
    const onOemDone = async () => {
      await refreshLiveData();
      if (reloadParent) reloadParent().catch(() => {});
    };
    out.appendChild(renderSubOntIptvCard(ctx, {
      onuId,
      ports: portList,
      oemData: state.oemData,
      onu: o,
      node: n,
      isReplay: ro,
      onDone: onOemDone,
    }));
    out.appendChild(renderSubOntPoeCard(ctx, {
      onuId,
      oemData: state.oemData,
      onu: o,
      node: n,
      isReplay: ro,
      onDone: onOemDone,
    }));
  };

  if (!ports.length) {
    out.appendChild(h('div', { class: 'empty-box' }, '暂未采集到该节点的物理以太网口信息，请确认从光猫已进入 OMCI_SYNCED 状态后刷新重试。'));
    appendOemCards([]);
    return out;
  }

  const upCnt = ports.filter((u) => Boolean(u.link ?? u.up)).length;
  const lockedCnt = ports.filter((u) => Boolean(u.admin_locked)).length;
  out.appendChild(spr(8,
    row(6,
      bdg('info', `共 ${ports.length} 口`),
      bdg(upCnt > 0 ? 'ok' : 'muted', `${upCnt} 口已连接`),
      lockedCnt > 0 ? bdg('danger', `${lockedCnt} 口已锁定`) : null
    ),
    !hasOmciUnis ? bdg('muted', '只读视图（需 FTTR OMCI 在线）') : null
  ));

  const grid = cls('subont-port-grid');
  ports.forEach((u, idx) => {
    const portNum = Number(u.port ?? u.slot ?? (idx + 1));
    const portName = u.name ? String(u.name).toUpperCase() : `LAN${portNum}`;
    const up = Boolean(u.link ?? u.up);
    const locked = Boolean(u.admin_locked);
    const linkText = fmtSpeedDuplex(u);

    const adminChk = h('input', {
      type: 'checkbox',
      class: 'apple-switch',
      checked: !locked,
      disabled: ro || !hasOmciUnis,
    });
    adminChk.addEventListener('change', async () => {
      const enable = adminChk.checked;
      adminChk.disabled = true;
      try {
        await postFttrOnu(
          { onu_id: onuId, action: 'uni_admin', port: portNum, enable },
          enable ? `已启用 ${portName} 网口` : `已锁定关闭 ${portName} 网口`
        );
      } catch (e) {
        adminChk.checked = !enable;
        adminChk.disabled = ro || !hasOmciUnis;
        ctx.store.toast(`${portName} 状态切换失败：${e?.message || e}`, 'danger');
      }
    });

    const rxB = u.rx_bytes ?? u.rx_octets;
    const txB = u.tx_bytes ?? u.tx_octets;
    const rxP = u.rx_packets ?? u.rx_pkts;
    const txP = u.tx_packets ?? u.tx_pkts;
    const rxTxTxt = (rxB != null || txB != null)
      ? `${fmtBytes(rxB ?? 0)} / ${fmtBytes(txB ?? 0)}`
      : (rxP != null || txP != null)
        ? `${Number(rxP || 0).toLocaleString()} / ${Number(txP || 0).toLocaleString()} 包`
        : '--';
    const crcErr = Number(u.crc_errors ?? u.fcs_errors ?? 0);
    const dropCnt = Number(u.drop_events ?? u.drop_pkts ?? ((Number(u.rx_drops || 0)) + (Number(u.tx_drops || 0))));

    const spdSel = sel(UNI_SPD_OPTS, inferUniModeValue(u), ro || !hasOmciUnis);
    const vlanIn = inp({
      type: 'number',
      min: 0,
      max: 4094,
      disabled: ro || !hasOmciUnis,
      placeholder: 'VLAN (0=桥接)',
      value: String(u.vlan_id ?? 0),
    });

    const applyPortB = btn('应用网口配置', 'btn-sm btn-primary', ro || !hasOmciUnis, async () => {
      const vlan = Math.max(0, Math.min(4094, Math.round(Number(vlanIn.value) || 0)));
      await runBusy(applyPortB, '应用中…', ro || !hasOmciUnis, async () => {
        try {
          await postFttrOnu(
            { onu_id: onuId, action: 'uni_config', port: portNum, speed_mode: spdSel.value, vlan_id: vlan },
            `${portName} 配置已下发（${spdSel.value}${vlan > 0 ? ` · VLAN ${vlan}` : ' · 默认桥接'}）`
          );
        } catch (e) {
          ctx.store.toast(`${portName} 配置下发失败：${e?.message || e}`, 'danger');
        }
      });
    });

    const cardCls = `subont-port-card${locked ? ' is-disabled' : up ? ' is-up' : ''}`;
    const ledCls = `subont-port-led${locked ? ' is-danger' : up ? ' is-up' : ''}`;

    grid.appendChild(h('div', { class: cardCls },
      h('div', { class: 'subont-port-head' },
        h('div', { class: 'subont-port-title' },
          h('i', { class: ledCls }),
          h('span', null, portName),
          bdg(up && !locked ? 'ok' : 'muted', linkText),
          locked ? bdg('danger', '已锁定') : null,
          u.vlan_id > 0 ? bdg('info', `VLAN ${u.vlan_id}`) : null
        ),
        h('label', { class: 'row', style: { gap: '6px', cursor: ro || !hasOmciUnis ? 'not-allowed' : 'pointer' } },
          h('span', { class: 't-caption t-muted' }, locked ? '已锁定' : '启用'),
          adminChk
        )
      ),
      h('div', { class: 'subont-port-counters' },
        h('span', null, `RX/TX: ${rxTxTxt}`),
        h('span', { style: { color: crcErr > 0 || dropCnt > 0 ? 'var(--amber)' : '' } }, `CRC ${crcErr} · 丢包 ${dropCnt}`)
      ),
      hasOmciUnis ? h('div', { class: 'subont-port-controls' },
        spdSel,
        vlanIn,
        applyPortB
      ) : null
    ));
  });
  out.appendChild(grid);
  appendOemCards(ports);

  return out;
}
