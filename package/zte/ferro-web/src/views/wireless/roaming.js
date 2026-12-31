// SPDX-License-Identifier: GPL-2.0-only
// FerroOS 6.2.0 Seamless Roaming, MLO 5G-Prefer Steering & Smart Wi-Fi Tuning (2 Symmetric Sub-Tabs)

import {
  h,
  clearEl,
  patchChildren,
  isUserBusyIn,
  renderAlert,
  renderBadge,
  renderCard,
  renderStatTile,
  renderSwitchRow,
} from '../../lib/ui-kit.js';
import { checkWirelessSave } from './radios.js';
import { SMART_TUNING_API, BOOSTER_LEVELS, resolveWirelessRouteTab } from './wifi-smart.js';

const ROAM_TABS = [
  ['roaming', '无缝漫游与 5G 优先引导'],
  ['tuning', '智能调优与负载均衡'],
];

const PRESETS = [
  {
    id: 'conservative',
    label: '保守稳定',
    shortLabel: '保守稳定',
    rssi5g: -78,
    rssi2g: -82,
    k: true,
    v: true,
    r: false,
    desc: '放宽漫游触发门限，仅在信号较弱时温和引导切换，兼顾远端边缘与老旧终端稳定。',
  },
  {
    id: 'balanced',
    label: '标准均衡 · 推荐',
    shortLabel: '标准均衡',
    rssi5g: -72,
    rssi2g: -78,
    k: true,
    v: true,
    r: false,
    desc: '默认推荐方案，平衡漫游灵敏度与连接稳定，全面兼容 Wi-Fi 7 MLO 双频终端。',
  },
  {
    id: 'aggressive',
    label: '积极切频',
    shortLabel: '积极切频',
    rssi5g: -66,
    rssi2g: -72,
    k: true,
    v: true,
    r: false,
    desc: '更早触发跨节点切换与高速 5G 频段引导，适合多节点大户型或全屋光纤组网。',
  },
];

const clamp = (v, lo, hi, fb) => {
  const n = Number(v);
  return Number.isFinite(n) ? Math.min(hi, Math.max(lo, Math.round(n))) : fb;
};
const dot = (tone) => h('span', { class: `status-dot ${tone ? `is-${tone}` : ''}`.trim() });

export async function renderRoamingTab(ctx, opts = {}) {
  const roamHost = h('div', { class: 'stack' });
  const tuningHost = h('div', { class: 'stack' });
  const paneHost = h('div', { class: 'stack' });

  let activeTab = resolveWirelessRouteTab(ctx, ['roaming', 'tuning'], 'roaming', opts?.initialTab || '');
  const tabBtns = ROAM_TABS.map(([id, label]) => h('button', {
    type: 'button',
    role: 'tab',
    'data-roam-tab': id,
    class: `subtab${activeTab === id ? ' active' : ''}`,
    'aria-selected': String(activeTab === id),
    onClick: () => {
      if (activeTab === id) return;
      activeTab = id;
      syncTabs();
    },
  }, label));

  const syncTabs = () => {
    ROAM_TABS.forEach(([id], i) => {
      tabBtns[i].className = `subtab${activeTab === id ? ' active' : ''}`;
      tabBtns[i].setAttribute('aria-selected', String(activeTab === id));
    });
    const curPane = activeTab === 'tuning' ? tuningHost : roamHost;
    if (paneHost.firstChild !== curPane) {
      clearEl(paneHost);
      paneHost.appendChild(curPane);
    }
  };
  syncTabs();

  const isReplay = () => Boolean(
    ctx.api?.isReplayMode?.() || ctx.store?.getState?.()?.viewMode === 'replay'
  );

  const tabBar = h('div', { class: 'spread', style: { gap: '10px', flexWrap: 'wrap' } },
    h('div', { class: 'sym-subtabs subtabs', role: 'tablist', 'aria-label': '漫游与调优分区' }, ...tabBtns),
    isReplay() ? renderBadge('info', '只读回放') : null);

  const wrap = h('div', { class: 'stack' }, tabBar, paneHost);
  let roamDirty = false;
  let tuningDirty = false;
  let busyOps = 0, roamRev = 0, tuningRev = 0, requestSeq = 0;
  let disposed = false;
  const markRoamDirty = () => { roamDirty = true; ++roamRev; };
  const markTuningDirty = () => { tuningDirty = true; ++tuningRev; };
  wrap._sseBusy = () => roamDirty || tuningDirty || busyOps > 0;

  let unsubSse = null;
  if (typeof ctx?.sse?.onTopic === 'function') {
    wrap._handlesSse = true;
    unsubSse = ctx.sse.onTopic('roaming.delta', (payload) => {
      if (disposed) return;
      if (wrap._sseBusy() || isUserBusyIn(wrap, ctx)) return;
      if (payload && typeof payload === 'object') {
        ctx.api?.primeCache?.('/api/wireless/roaming', payload, 5000);
      }
      loadAndRender(true);
    });
  }
  wrap._cleanup = () => {
    disposed = true;
    ++requestSeq;
    if (typeof unsubSse === 'function') {
      try { unsubSse(); } catch (_) {}
      unsubSse = null;
    }
  };

  function renderRoamingPane(data, radioData, smartData) {
    const readOnly = isReplay();
    const mloLive = radioData?.wifi7_live?.mlo || {};
    const mloActive = Boolean(
      data.mlo_active || smartData?.mlo_active || mloLive.active || mloLive.configured || mloLive.managed || radioData?.mlo_enabled
    );

    const enabledInit = Boolean(data.enabled);
    const rssi5gInit = clamp(data.roam_rssi_5g ?? data.roam_rssi_threshold, -95, -40, -72);
    const rssi2gInit = clamp(data.roam_rssi_2g, -95, -40, -78);
    const kInit = data.ieee80211k !== undefined ? Boolean(data.ieee80211k) : true;
    const vInit =
      data.bss_transition !== undefined
        ? Boolean(data.bss_transition)
        : data.ieee80211v !== undefined
          ? Boolean(data.ieee80211v)
          : true;
    const rInit = mloActive ? false : Boolean(data.ieee80211r);
    const roam11rModeInit = String(data.roam_11r_mode || '').trim().toLowerCase();

    const smartLb = smartData?.load_balance || smartData || null;
    const smartAvailable = Boolean(smartData && smartData.has_wifi !== false && smartData.supported !== false);
    const mldSteerInit = Boolean(smartLb?.mld_band_steering ?? smartData?.mld_band_steering ?? false);

    const hasFdb = Object.prototype.hasOwnProperty.call(data, 'fdb_evict_enabled');
    const hasAutoDis = Object.prototype.hasOwnProperty.call(data, 'auto_disassoc_imminent');
    const hasLocal = Object.prototype.hasOwnProperty.call(data, 'local_mode');

    const rr = {};
    let selectedProfile =
      PRESETS.find((p) => p.id === data.profile)?.id ||
      PRESETS.find((p) => p.rssi5g === rssi5gInit && p.rssi2g === rssi2gInit)?.id ||
      'custom';

    const presetDesc = h('div', { ref: (el) => { rr.presetDesc = el; }, class: 'hint' });
    const pillNodes = [];
    const summaryStrip = h('div', { ref: (el) => { rr.summaryStrip = el; }, class: 'flat-metrics-4 stat-grid air-preview' });

    const mkRuler = (initVal) => {
      const rl = {};
      const fill = h('i', { ref: (el) => { rl.fill = el; }, class: 'roam-ruler-fill' });
      const pin = h('i', { ref: (el) => { rl.pin = el; }, class: 'roam-ruler-pin' });
      const sync = (v) => {
        const clamped = clamp(v, -95, -40, -72);
        const pct = ((clamped + 95) / 55) * 100;
        (rl.fill || fill).style.width = `${pct.toFixed(1)}%`;
        (rl.pin || pin).style.left = `${pct.toFixed(1)}%`;
      };
      sync(initVal);
      return {
        sync,
        el: h('div', { class: 'roam-ruler' },
          h('div', { class: 'roam-ruler-track' }, fill, pin),
          h('div', { class: 'roam-ruler-scale mono t-micro t-muted' }, h('span', null, '-95 dBm 保守'), h('span', null, '-70 dBm 均衡'), h('span', null, '-40 dBm 积极'))
        ),
      };
    };
    const ruler5g = mkRuler(rssi5gInit);
    const ruler2g = mkRuler(rssi2gInit);

    function syncSummaryTiles(matched) {
      const strip = rr.summaryStrip || summaryStrip;
      const isOn = Boolean((rr.enChk || enChk).checked);
      const kOn = Boolean((rr.kChk || kChk).checked);
      const vOn = Boolean((rr.vChk || vChk).checked);
      const rOn = Boolean((rr.rChk || rChk).checked);
      const mldOn = Boolean((rr.mldSteerChk || mldSteerChk).checked);
      const protos = [kOn ? '802.11k' : null, vOn ? '802.11v' : null, (!mloActive && rOn) ? '802.11r' : null].filter(Boolean);
      const modeName = matched ? matched.shortLabel : '自定义策略';
      const c5 = clamp((rr.rssi5gIn || rssi5gIn).value, -95, -40, rssi5gInit);
      const c2 = clamp((rr.rssi2gIn || rssi2gIn).value, -95, -40, rssi2gInit);
      patchChildren(strip, [
        renderStatTile('漫游引导服务', isOn ? '开启' : '关闭', `所选档位：${modeName}`, isOn ? 'ok' : 'neutral'),
        renderStatTile('5G 优先引导', mldOn ? 'MLO 安全开启' : '未开启', protos.length ? protos.join(' / ') : '基础信号引导', mldOn ? 'ok' : protos.length ? 'info' : 'neutral'),
        renderStatTile('5G 切换阈值', `${c5} dBm`, '低于该强度主动引导至更优节点或频段', 'info'),
        renderStatTile('2.4G 切换阈值', `${c2} dBm`, '远距边缘覆盖门限，防止弱信号粘滞', 'ok'),
      ]);
    }

    function syncPresetState() {
      const c5 = Number((rr.rssi5gIn || rssi5gIn).value);
      const c2 = Number((rr.rssi2gIn || rssi2gIn).value);
      const kOn = Boolean((rr.kChk || kChk).checked);
      const vOn = Boolean((rr.vChk || vChk).checked);
      const rOn = Boolean((rr.rChk || rChk).checked);
      ruler5g.sync(c5);
      ruler2g.sync(c2);
      let matched = null;
      for (const item of pillNodes) {
        const b = item.live || item.btn;
        const { preset } = item;
        const hit = c5 === preset.rssi5g && c2 === preset.rssi2g && kOn === preset.k && vOn === preset.v && rOn === preset.r;
        b.setAttribute('aria-pressed', String(hit));
        b.className = `scenario-pill ${hit ? 'active' : ''}`.trim();
        if (hit) matched = preset;
      }
      selectedProfile = matched ? matched.id : 'custom';
      (rr.presetDesc || presetDesc).textContent = matched ? matched.desc : '当前为自定义漫游门限与协议组合，点击「保存漫游设置」立即生效。';
      syncSummaryTiles(matched);
    }

    const enLabel = h('span', { ref: (el) => { rr.enLabel = el; } }, enabledInit ? '已开启' : '未开启');
    const enChk = h('input', {
      ref: (el) => { rr.enChk = el; },
      type: 'checkbox',
      class: 'apple-switch',
      checked: enabledInit,
      disabled: readOnly,
      'aria-label': '启用无缝漫游引导',
      onChange: () => {
        markRoamDirty();
        (rr.enLabel || enLabel).textContent = (rr.enChk || enChk).checked ? '已开启' : '未开启';
        syncPresetState();
      },
    });
    const mldSteerChk = h('input', {
      ref: (el) => { rr.mldSteerChk = el; },
      type: 'checkbox',
      class: 'apple-switch',
      checked: mldSteerInit,
      disabled: readOnly || !smartAvailable,
      'data-field': 'mld_band_steering',
      onChange: () => { markRoamDirty(); syncPresetState(); },
    });
    const kChk = h('input', { ref: (el) => { rr.kChk = el; }, type: 'checkbox', class: 'apple-switch', checked: kInit, disabled: readOnly, onChange: syncPresetState });
    const vChk = h('input', { ref: (el) => { rr.vChk = el; }, type: 'checkbox', class: 'apple-switch', checked: vInit, disabled: readOnly, onChange: syncPresetState });
    const rChk = h('input', { ref: (el) => { rr.rChk = el; }, type: 'checkbox', class: 'apple-switch', checked: rInit, disabled: readOnly || mloActive, onChange: syncPresetState });
    const fdbChk = hasFdb ? h('input', { ref: (el) => { rr.fdbChk = el; }, type: 'checkbox', class: 'apple-switch', checked: Boolean(data.fdb_evict_enabled), disabled: readOnly }) : null;
    const autoDisChk = hasAutoDis ? h('input', { ref: (el) => { rr.autoDisChk = el; }, type: 'checkbox', class: 'apple-switch', checked: Boolean(data.auto_disassoc_imminent), disabled: readOnly }) : null;
    const localChk = hasLocal ? h('input', { ref: (el) => { rr.localChk = el; }, type: 'checkbox', class: 'apple-switch', checked: Boolean(data.local_mode), disabled: readOnly }) : null;

    const rssi5gIn = h('input', {
      ref: (el) => { rr.rssi5gIn = el; },
      class: 'input mono', type: 'number', min: -95, max: -40, step: 1, disabled: readOnly, value: String(rssi5gInit),
      onInput: () => {
        const n = Number((rr.rssi5gIn || rssi5gIn).value);
        if (Number.isFinite(n) && n >= -95 && n <= -40) (rr.rssi5gRange || rssi5gRange).value = String(Math.round(n));
        syncPresetState();
      },
    });
    const rssi5gRange = h('input', {
      ref: (el) => { rr.rssi5gRange = el; },
      type: 'range', min: -95, max: -40, step: 1, disabled: readOnly, value: String(clamp(rssi5gInit, -95, -40, -72)), style: { width: '100%', accentColor: 'var(--blue)' },
      onInput: () => {
        (rr.rssi5gIn || rssi5gIn).value = (rr.rssi5gRange || rssi5gRange).value;
        syncPresetState();
      },
    });
    const rssi2gIn = h('input', {
      ref: (el) => { rr.rssi2gIn = el; },
      class: 'input mono', type: 'number', min: -95, max: -40, step: 1, disabled: readOnly, value: String(rssi2gInit),
      onInput: () => {
        const n = Number((rr.rssi2gIn || rssi2gIn).value);
        if (Number.isFinite(n) && n >= -95 && n <= -40) (rr.rssi2gRange || rssi2gRange).value = String(Math.round(n));
        syncPresetState();
      },
    });
    const rssi2gRange = h('input', {
      ref: (el) => { rr.rssi2gRange = el; },
      type: 'range', min: -95, max: -40, step: 1, disabled: readOnly, value: String(clamp(rssi2gInit, -95, -40, -78)), style: { width: '100%', accentColor: 'var(--blue)' },
      onInput: () => {
        (rr.rssi2gIn || rssi2gIn).value = (rr.rssi2gRange || rssi2gRange).value;
        syncPresetState();
      },
    });

    const pillsWrap = h('div', { class: 'scenario-pills' });
    for (const preset of PRESETS) {
      const entry = { preset, btn: null, live: null };
      const btn = h(
        'button',
        {
          ref: (el) => { entry.live = el; },
          type: 'button',
          'data-key': preset.id,
          class: 'scenario-pill',
          disabled: readOnly,
          onClick: () => {
            (rr.enChk || enChk).checked = true;
            (rr.enLabel || enLabel).textContent = '已开启';
            (rr.kChk || kChk).checked = preset.k;
            (rr.vChk || vChk).checked = preset.v;
            (rr.rChk || rChk).checked = mloActive ? false : preset.r;
            (rr.rssi5gIn || rssi5gIn).value = String(preset.rssi5g);
            (rr.rssi5gRange || rssi5gRange).value = String(preset.rssi5g);
            (rr.rssi2gIn || rssi2gIn).value = String(preset.rssi2g);
            (rr.rssi2gRange || rssi2gRange).value = String(preset.rssi2g);
            markRoamDirty();
            syncPresetState();
          },
        },
        preset.label
      );
      entry.btn = btn;
      pillNodes.push(entry);
      pillsWrap.appendChild(btn);
    }

    syncPresetState();

    const activeProtos = [kInit ? '802.11k' : null, vInit ? '802.11v' : null, rInit ? '802.11r' : null].filter(Boolean);
    const statusBadge = renderBadge(
      enabledInit ? 'ok' : 'muted',
      h('span', { class: 'row', style: { gap: '6px' } }, dot(enabledInit ? 'ok' : ''), enabledInit ? `已启用 · ${activeProtos.join(' / ') || '基础引导'}` : '未启用')
    );

    const expertRoamRows = [
      fdbChk ? renderSwitchRow('跨节点转发表即时刷新', '终端漫游至新节点后立即更新二层转发表，避免切换瞬间丢包', fdbChk) : null,
      autoDisChk ? renderSwitchRow('极弱信号粘滞终端主动重连', '终端长期滞留极弱信号且忽略切换建议时，温和触发重新选优关联', autoDisChk) : null,
      localChk ? renderSwitchRow('单路由双频协同引导', '无子节点时也在本机 5 GHz 与 2.4 GHz 频段之间智能引导切换', localChk) : null,
    ].filter(Boolean);

    const saveBtn = h('button', { ref: (el) => { rr.saveBtn = el; }, type: 'submit', class: 'btn btn-primary', disabled: readOnly }, '保存漫游设置');
    const form = h(
      'form',
      {
        class: 'stack air-desk',
        onInput: markRoamDirty,
        onChange: markRoamDirty,
        onSubmit: async (ev) => {
          ev.preventDefault();
          const n5 = Number((rr.rssi5gIn || rssi5gIn).value);
          const n2 = Number((rr.rssi2gIn || rssi2gIn).value);
          if (!Number.isFinite(n5) || n5 < -95 || n5 > -40) return ctx.store.toast('5 GHz 漫游阈值需在 -95 到 -40 dBm 之间', 'warn');
          if (!Number.isFinite(n2) || n2 < -95 || n2 > -40) return ctx.store.toast('2.4 GHz 漫游阈值需在 -95 到 -40 dBm 之间', 'warn');

          const curR = Boolean((rr.rChk || rChk).checked);
          const body = {
            enabled: Boolean((rr.enChk || enChk).checked),
            profile: selectedProfile === 'custom' ? (data.profile || 'balanced') : selectedProfile,
            ieee80211k: Boolean((rr.kChk || kChk).checked),
            bss_transition: Boolean((rr.vChk || vChk).checked),
            roam_rssi_5g: Math.round(n5),
            roam_rssi_2g: Math.round(n2),
            roam_rssi_threshold: String(Math.round(n5)),
          };
          if (mloActive) {
            body.ieee80211r = false;
          } else if (roam11rModeInit === 'auto' && curR === rInit) {
            body.roam_11r_mode = 'auto';
          } else {
            body.ieee80211r = curR;
          }
          if (fdbChk) body.fdb_evict_enabled = Boolean((rr.fdbChk || fdbChk).checked);
          if (autoDisChk) body.auto_disassoc_imminent = Boolean((rr.autoDisChk || autoDisChk).checked);
          if (localChk) body.local_mode = Boolean((rr.localChk || localChk).checked);

          const curMldSteer = Boolean((rr.mldSteerChk || mldSteerChk).checked);
          const shouldPostMldSteer = smartAvailable && curMldSteer !== mldSteerInit;

          const sb = rr.saveBtn || saveBtn;
          if (sb.disabled) return;
          const revision = roamRev;
          ++requestSeq;
          sb.disabled = true;
          sb.textContent = '应用中…';
          busyOps += 1;
          try {
            const res = await ctx.api.post('/api/wireless/roaming', body, { timeoutMs: 60000 });
            if (disposed) return;
            const pending = checkWirelessSave(res);
            let smartErr = null;
            if (shouldPostMldSteer) {
              try {
                const sRes = await ctx.api.post(SMART_TUNING_API, { mld_band_steering: curMldSteer }, { timeoutMs: 60000 });
                if (sRes?.ok === false) smartErr = new Error(sRes?.message || sRes?.error || 'MLO 5G 优先引导保存失败');
              } catch (se) {
                smartErr = se;
              }
            }
            if (smartErr) {
              ctx.store.toast(`基础漫游设置已保存，但 MLO 5G 优先引导保存失败：${smartErr?.message || smartErr}`, 'warn', 6000);
            } else {
              ctx.store.toast(pending ? '无缝漫游策略已提交，待确认' : '无缝漫游与 5G 优先引导已保存并生效', pending ? 'warn' : 'ok');
            }
            if (revision === roamRev) {
              roamDirty = false;
              await loadAndRender();
            }
          } catch (err) {
            ctx.store.toast(`保存失败：${err?.message || err}`, 'danger');
          } finally {
            busyOps = Math.max(0, busyOps - 1);
            const doneBtn = rr.saveBtn || saveBtn;
            doneBtn.disabled = readOnly;
            doneBtn.textContent = '保存漫游设置';
          }
        },
      },
      h('div', { class: 'air-summary' },
        h('div', { class: 'spread' }, h('strong', { class: 'sub-head' }, '策略预览'),
          h('span', { class: 't-caption t-muted' }, '随选择更新 · 保存后生效')),
        summaryStrip),
      mloActive
        ? renderAlert('info', 'Wi-Fi 7 MLO 双频漫游保护已生效', '当前无线网络已开启 Wi-Fi 7 MLO 双频合一，系统自动保持 802.11k/v 平滑漫游引导，并锁定关闭互斥的 802.11r。')
        : null,
      h(
        'div',
        { class: 'scenario-bar' },
        h('div', { class: 'spread', style: { flexWrap: 'wrap', gap: '10px', width: '100%' } }, h('strong', { class: 'sub-head' }, '漫游灵敏度预设'), pillsWrap),
        presetDesc
      ),
      h(
        'div',
        { class: 'dual-panel-grid rf-dual-grid' },
        h(
          'div',
          { class: 'stack' },
          h(
            'div',
            { class: 'rf-band-col' },
            h('div', { class: 'rf-band-head' }, h('strong', { class: 'sub-head' }, '5 GHz 弱信号切换门限'), renderBadge('info', '高速主频段')),
            ruler5g.el,
            h('div', { class: 'grid-2', style: { alignItems: 'end' } },
              h('div', { class: 'field' }, h('label', null, '触发门限 (dBm)'), rssi5gIn),
              h('div', { class: 'field' }, h('label', null, '滑动微调 (-95 ← → -40)'), rssi5gRange))
          ),
          h(
            'div',
            { class: 'rf-band-col' },
            h('div', { class: 'rf-band-head' }, h('strong', { class: 'sub-head' }, '2.4 GHz 弱信号切换门限'), renderBadge('ok', '广覆盖频段')),
            ruler2g.el,
            h('div', { class: 'grid-2', style: { alignItems: 'end' } },
              h('div', { class: 'field' }, h('label', null, '触发门限 (dBm)'), rssi2gIn),
              h('div', { class: 'field' }, h('label', null, '滑动微调 (-95 ← → -40)'), rssi2gRange))
          )
        ),
        h(
          'div',
          { class: 'rf-band-col' },
          h(
            'div',
            { class: 'rf-band-head' },
            h('strong', { class: 'sub-head' }, '漫游协议与 5G 优先引导'),
            mloActive ? renderBadge('info', 'MLO 协同已激活') : renderBadge('ok', '双频漫游')
          ),
          renderSwitchRow(
            h('span', { class: 'row', style: { gap: '8px' } },
              h('span', null, 'MLO 安全 5G 优先引导'),
              renderBadge('info', 'Wi-Fi 7')),
            smartAvailable
              ? '在不打断 Wi-Fi 7 MLO 双链路的前提下，近距离优先引导支持终端接入高速 5 GHz 频段，减少设备长期滞留 2.4 GHz。'
              : '无线智能引导服务未就绪，暂不可调整。',
            mldSteerChk
          ),
          renderSwitchRow('802.11k 邻居信道报告', '向终端主动下发周边可用节点与频段列表，大幅缩短漫游扫描耗时', kChk),
          renderSwitchRow('802.11v 智能漫游引导', '当终端信号低于左侧门限时，主动建议终端平滑切换至更优节点或频段', vChk),
          renderSwitchRow(
            h('span', { class: 'row', style: { gap: '8px' } },
              h('span', null, '802.11r 快速漫游切换'),
              mloActive ? renderBadge('warn', 'MLO 自动锁定关闭') : renderBadge('muted', '默认关闭')),
            mloActive
              ? 'Wi-Fi 7 MLO 多链路机制已内置跨频段无损切换，无需开启 802.11r。'
              : '缩短跨节点重认证时间；开启 MLO 双频合一时将自动关闭以保障兼容性。',
            rChk
          ),
          expertRoamRows.length
            ? h('details', { class: 'adv-disclosure' },
                h('summary', null, '专家参数'),
                h('div', { class: 'stack', style: { marginTop: '8px' } }, ...expertRoamRows))
            : null,
          h(
            'div',
            { class: 'soft-panel stack', style: { marginTop: 'auto' } },
            h('div', { class: 'spread' },
              h('strong', { class: 't-caption' }, '覆盖与组网联动'),
              ctx.store?.navigate
                ? h('button', { type: 'button', class: 'btn btn-sm', onClick: () => ctx.store.navigate('wireless/mesh') }, '查看 Mesh 节点拓扑 →')
                : null),
            h('div', { class: 'hint' }, '调整门限后，可在 Mesh 拓扑查看各节点的终端关联情况。')
          )
        )
      ),
      h(
        'div',
        { class: 'spread air-save', style: { flexWrap: 'wrap', gap: '10px' } },
        h('span', { class: 'hint' }, readOnly ? '当前处于只读回放模式' : '支持与主网关、有线子路由及 FTTR 从光猫统一漫游协同'),
        h('div', { class: 'row', style: { gap: '8px' } },
          h('button', { type: 'button', class: 'btn', disabled: readOnly, onClick: () => loadAndRender() }, '恢复已存配置'),
          saveBtn)
      )
    );

    const head = h(
      'div',
      { class: 'spread', style: { width: '100%', flexWrap: 'wrap', gap: '10px' } },
      h('div', { class: 'row', style: { gap: '10px' } }, h('h3', null, '无缝漫游与 5G 优先引导'), statusBadge),
      h('label', { class: 'row t-body rf-sw-lbl', style: { cursor: readOnly ? 'not-allowed' : 'pointer' } }, enLabel, enChk)
    );

    patchChildren(roamHost, [renderCard(head, form)]);
  }

  function renderTuningPane(smartData, smartErr) {
    const readOnly = isReplay();
    if (smartErr) {
      patchChildren(tuningHost, [
        renderAlert(
          'danger',
          '无法读取无线智能调优与负载均衡配置',
          h(
            'div',
            { class: 'spread', style: { gap: '10px', flexWrap: 'wrap', marginTop: '6px' } },
            h('span', null, String(smartErr?.message || smartErr)),
            h('button', { type: 'button', class: 'btn btn-sm', onClick: () => loadAndRender() }, '重试')
          )
        ),
      ]);
      return;
    }
    if (!smartData || smartData.has_wifi === false || smartData.supported === false) {
      patchChildren(tuningHost, [
        renderCard(
          h('h3', null, '智能调优与负载均衡'),
          h('div', { class: 'empty-box' }, '当前设备未检出无线射频模块，智能调优与负载均衡暂不可用。')
        ),
      ]);
      return;
    }

    let selectedBooster = BOOSTER_LEVELS.some((b) => b.id === smartData.booster_level)
      ? smartData.booster_level
      : 'off';
    const lb = smartData.load_balance || smartData;
    const countInit = Boolean(lb.count_balance_enabled);
    const trafficInit = Boolean(lb.traffic_balance_enabled);
    const kickThrInit = clamp(lb.load_kick_threshold, 50, 95, 75);
    const snrInit = clamp(lb.min_connect_snr, 0, 40, 0);

    const countChk = h('input', {
      type: 'checkbox',
      class: 'apple-switch',
      checked: countInit,
      disabled: readOnly,
      'data-field': 'count_balance_enabled',
    });
    const trafficChk = h('input', {
      type: 'checkbox',
      class: 'apple-switch',
      checked: trafficInit,
      disabled: readOnly,
      'data-field': 'traffic_balance_enabled',
    });
    const kickThrIn = h('input', {
      class: 'input mono',
      type: 'number',
      min: 50,
      max: 95,
      step: 1,
      disabled: readOnly,
      value: String(kickThrInit),
      'data-field': 'load_kick_threshold',
    });
    const kickThrRange = h('input', {
      type: 'range',
      min: 50,
      max: 95,
      step: 1,
      disabled: readOnly,
      value: String(kickThrInit),
      style: { width: '100%', accentColor: 'var(--blue)' },
    });
    const snrIn = h('input', {
      class: 'input mono',
      type: 'number',
      min: 0,
      max: 40,
      step: 1,
      disabled: readOnly,
      value: String(snrInit),
      'data-field': 'min_connect_snr',
    });
    const snrRange = h('input', {
      type: 'range',
      min: 0,
      max: 40,
      step: 1,
      disabled: readOnly,
      value: String(snrInit),
      style: { width: '100%', accentColor: 'var(--blue)' },
    });

    const smartSummary = h('div', { class: 'flat-metrics-4 stat-grid air-preview' });
    const boosterDesc = h('div', { class: 'hint' });
    const boosterFeatures = h('div', { class: 'row', style: { gap: '6px', flexWrap: 'wrap' } });
    const boosterPills = [];

    function syncSmartUi() {
      const bMeta = BOOSTER_LEVELS.find((b) => b.id === selectedBooster) || BOOSTER_LEVELS[0];
      for (const { btn, item } of boosterPills) {
        const hit = item.id === selectedBooster;
        btn.setAttribute('aria-pressed', String(hit));
        btn.className = `scenario-pill${hit ? ' active' : ''}`;
      }
      boosterDesc.textContent = bMeta.desc;
      clearEl(boosterFeatures);
      for (const f of bMeta.features) {
        boosterFeatures.appendChild(renderBadge(selectedBooster === 'off' ? 'muted' : 'info', f));
      }

      const curKick = clamp(kickThrIn.value, 50, 95, kickThrInit);
      const curSnr = clamp(snrIn.value, 0, 40, snrInit);
      patchChildren(smartSummary, [
        renderStatTile('吞吐量加速', bMeta.shortLabel, selectedBooster === 'off' ? '标准兼容射频模式' : '已开启无线吞吐优化', selectedBooster === 'off' ? 'neutral' : 'info'),
        renderStatTile('终端数量均衡', countChk.checked ? '已开启' : '未开启', countChk.checked ? '新接入终端按负载分散' : '按终端默认策略接入', countChk.checked ? 'ok' : 'neutral'),
        renderStatTile('空口负载引导', trafficChk.checked ? '已开启' : '未开启', `高负载触发阈值 ${curKick}%`, trafficChk.checked ? 'ok' : 'neutral'),
        renderStatTile('最低接入信噪比', curSnr > 0 ? `${curSnr} dB` : '不限制', '过弱边缘终端准入门限', curSnr > 0 ? 'info' : 'neutral'),
      ]);
    }

    const boosterPillWrap = h('div', { class: 'scenario-pills', role: 'group', 'aria-label': '吞吐量加速档位' });
    for (const item of BOOSTER_LEVELS) {
      const btn = h(
        'button',
        {
          type: 'button',
          class: 'scenario-pill',
          disabled: readOnly,
          'data-booster-level': item.id,
          onClick: () => {
            selectedBooster = item.id;
            markTuningDirty();
            syncSmartUi();
          },
        },
        item.label
      );
      boosterPills.push({ btn, item });
      boosterPillWrap.appendChild(btn);
    }

    kickThrRange.addEventListener('input', () => { kickThrIn.value = kickThrRange.value; markTuningDirty(); syncSmartUi(); });
    kickThrIn.addEventListener('input', () => {
      const n = Number(kickThrIn.value);
      if (Number.isFinite(n) && n >= 50 && n <= 95) kickThrRange.value = String(Math.round(n));
      markTuningDirty();
      syncSmartUi();
    });
    snrRange.addEventListener('input', () => { snrIn.value = snrRange.value; markTuningDirty(); syncSmartUi(); });
    snrIn.addEventListener('input', () => {
      const n = Number(snrIn.value);
      if (Number.isFinite(n) && n >= 0 && n <= 40) snrRange.value = String(Math.round(n));
      markTuningDirty();
      syncSmartUi();
    });
    countChk.addEventListener('change', () => { markTuningDirty(); syncSmartUi(); });
    trafficChk.addEventListener('change', () => { markTuningDirty(); syncSmartUi(); });
    syncSmartUi();

    const saveSmartBtn = h(
      'button',
      { type: 'submit', class: 'btn btn-primary', disabled: readOnly },
      '保存调优与均衡设置'
    );

    const smartForm = h(
      'form',
      {
        class: 'stack air-desk',
        onSubmit: async (ev) => {
          ev.preventDefault();
          const kickVal = Number(kickThrIn.value);
          if (!Number.isFinite(kickVal) || kickVal < 50 || kickVal > 95) {
            ctx.store?.toast?.('高负载切换阈值需在 50% 到 95% 之间', 'warn');
            return;
          }
          const snrVal = Number(snrIn.value);
          if (!Number.isFinite(snrVal) || snrVal < 0 || snrVal > 40) {
            ctx.store?.toast?.('最低接入信噪比需在 0 到 40 dB 之间', 'warn');
            return;
          }

          const payload = {
            booster_level: selectedBooster,
            count_balance_enabled: Boolean(countChk.checked),
            traffic_balance_enabled: Boolean(trafficChk.checked),
            load_kick_threshold: Math.round(kickVal),
            min_connect_snr: Math.round(snrVal),
          };

          const rev = tuningRev;
          saveSmartBtn.disabled = true;
          saveSmartBtn.textContent = '应用中…';
          busyOps += 1;
          try {
            const res = await ctx.api.post(SMART_TUNING_API, payload, { timeoutMs: 60000 });
            if (res?.ok === false) throw new Error(res?.message || res?.error || '保存失败');
            ctx.store?.toast?.(
              res?.confirm_required
                ? '无线性能加速已下发并进入 90 秒自动回滚保护，请确认无线连通'
                : '智能调优与负载均衡设置已保存并生效',
              'ok'
            );
            if (rev === tuningRev) {
              tuningDirty = false;
              await loadAndRender();
            }
          } catch (err) {
            ctx.store?.toast?.(`保存失败：${err?.message || err}`, 'danger');
          } finally {
            busyOps = Math.max(0, busyOps - 1);
            saveSmartBtn.disabled = readOnly;
            saveSmartBtn.textContent = '保存调优与均衡设置';
          }
        },
      },
      h(
        'div',
        { class: 'air-summary' },
        h(
          'div',
          { class: 'spread' },
          h('strong', { class: 'sub-head' }, '调优与均衡概览'),
          h('span', { class: 't-caption t-muted' }, '按需提升吞吐并均衡双频负载')
        ),
        smartSummary
      ),
      smartData.zmesh_controller_active
        ? renderAlert(
            'info',
            'Mesh 主控当前处于协同接管状态',
            '负载均衡策略仍会完整保存；当切换回独立单路由模式时自动生效，避免多套调度策略冲突。'
          )
        : null,
      h(
        'div',
        { class: 'dual-panel-grid rf-dual-grid' },
        h(
          'div',
          { class: 'rf-band-col' },
          h(
            'div',
            { class: 'rf-band-head' },
            h('strong', { class: 'sub-head' }, '无线吞吐量加速'),
            renderBadge(selectedBooster === 'off' ? 'muted' : 'info', selectedBooster === 'off' ? '标准模式' : '加速已选')
          ),
          boosterPillWrap,
          boosterDesc,
          h('div', { class: 'hint' }, '全程兼容 Wi-Fi 7 MLO 双频聚合；如遇个别老旧智能家居设备速率异常，切回「关闭」即可恢复标准模式。')
        ),
        h(
          'div',
          { class: 'rf-band-col' },
          h(
            'div',
            { class: 'rf-band-head' },
            h('strong', { class: 'sub-head' }, '多频段与节点负载均衡'),
            renderBadge(countInit || trafficInit ? 'ok' : 'muted', countInit || trafficInit ? '均衡已启用' : '默认待机')
          ),
          renderSwitchRow(
            '终端数量负载均衡',
            '根据双频或多节点的在线终端数差值，均衡引导新接入设备',
            countChk
          ),
          renderSwitchRow(
            '空口负载与频段引导',
            '单一频段或节点空口拥挤时，自动引导终端平滑迁移至空闲通道',
            trafficChk
          )
        )
      ),
      h(
        'details',
        { class: 'adv-disclosure' },
        h('summary', null, '专家参数'),
        h('div', { class: 'stack', style: { marginTop: '10px' } },
          h('div', { class: 'dual-panel-grid' },
            h('div', { class: 'stack' },
              h('div', { class: 'grid-2', style: { alignItems: 'end' } },
                h('div', { class: 'field' }, h('label', null, '高负载切换阈值 (50–95%)'), kickThrIn),
                h('div', { class: 'field' }, h('label', null, '滑动调节 (50% ← → 95%)'), kickThrRange)),
              h('div', { class: 'grid-2', style: { alignItems: 'end' } },
                h('div', { class: 'field' }, h('label', null, '最低接入信噪比 (0–40 dB)'), snrIn),
                h('div', { class: 'field' }, h('label', null, '滑动调节 (0 表示不限)'), snrRange))),
            h('div', { class: 'soft-panel stack' },
              h('strong', { class: 't-caption' }, '当前吞吐加速生效特性'),
              boosterFeatures,
              h('div', { class: 'hint' }, '仅调整负载均衡参数时即时平滑生效，不中断现有 Wi-Fi 连接；切换吞吐加速档位将安全重载射频。'))))
      ),
      h(
        'div',
        { class: 'spread air-save', style: { flexWrap: 'wrap', gap: '10px' } },
        h('span', { class: 'hint' }, readOnly ? '当前处于只读回放模式' : '发射功率档位已整合至「Wi-Fi 设置」页，按频段统一管理'),
        h('div', { class: 'row', style: { gap: '8px' } },
          h('button', { type: 'button', class: 'btn', disabled: readOnly, onClick: () => loadAndRender() }, '恢复已存配置'),
          saveSmartBtn)
      )
    );

    const smartHead = h(
      'div',
      { class: 'spread', style: { width: '100%', flexWrap: 'wrap', gap: '10px' } },
      h(
        'div',
        { class: 'row', style: { gap: '10px', flexWrap: 'wrap' } },
        h('h3', null, '智能调优与负载均衡'),
        renderBadge(
          selectedBooster !== 'off' || countInit || trafficInit ? 'ok' : 'muted',
          selectedBooster !== 'off' || countInit || trafficInit ? '策略已启用' : '默认基准'
        )
      ),
      ctx.store?.navigate
        ? h('button', { type: 'button', class: 'btn btn-sm', onClick: () => ctx.store.navigate('wireless/radios') }, '发射功率与射频 →')
        : null
    );

    clearEl(tuningHost);
    tuningHost.appendChild(renderCard(smartHead, smartForm));
  }

  async function loadAndRender(silent = false) {
    const seq = ++requestSeq, rRev = roamRev, tRev = tuningRev;
    const [roamRes, radioRes, smartRes] = await Promise.allSettled([
      ctx.api.get('/api/wireless/roaming'),
      ctx.api.get('/api/wireless/radios'),
      ctx.api.get(SMART_TUNING_API),
    ]);

    if (disposed || seq !== requestSeq) return;
    if (silent && (isUserBusyIn(wrap, ctx) || ctx.store?.getState?.()?.livePaused)) return;

    const smartData = smartRes.status === 'fulfilled' ? smartRes.value || null : null;
    const smartErr = smartRes.status === 'rejected' ? smartRes.reason : null;
    const radioData = radioRes.status === 'fulfilled' ? radioRes.value || {} : null;

    if (rRev === roamRev) {
      if (roamRes.status === 'rejected') {
        if (!silent || !roamHost.firstChild) {
          const err = roamRes.reason;
          patchChildren(roamHost, [
            renderAlert(
              'danger',
              '无法读取无缝漫游设置',
              h(
                'div',
                { class: 'spread', style: { gap: '10px', flexWrap: 'wrap', marginTop: '6px' } },
                h('span', null, String(err?.message || err)),
                h('button', { type: 'button', class: 'btn btn-sm', onClick: () => loadAndRender() }, '重试')
              )
            ),
          ]);
        }
      } else {
        roamDirty = false;
        renderRoamingPane(roamRes.value || {}, radioData, smartData);
      }
    }

    if (tRev === tuningRev) {
      tuningDirty = false;
      renderTuningPane(smartData, smartErr);
    }
  }

  await loadAndRender();
  return wrap;
}
