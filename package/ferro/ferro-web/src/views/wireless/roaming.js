// SPDX-License-Identifier: GPL-2.0-only
// FerroOS 6.5.0 Seamless Roaming & Smart Tuning — 2-Tab Thin Orchestrator (?tab=roam|tuning)
// Exact 2-Tab names locked; independent dual-tab draft isolation; zero cross-view coupling to radios.js.

import {
  h, clearEl, patchChildren, isUserBusyIn, renderAlert, renderBadge, renderSegmentedTabs,
} from '../../lib/ui-kit.js';
import { SMART_TUNING_API, resolveWirelessRouteTab } from './wifi-smart.js';
import { ROAM_TABS } from './roaming-helpers.js';
import { buildRoamingPane } from './roaming-pane.js';
import { buildTuningPane } from './roaming-tuning-pane.js';

function syncRoamTabUrl(tabId) {
  if (typeof window === 'undefined' || typeof window.history?.replaceState !== 'function') return;
  try {
    const nextHash = tabId === 'tuning' ? '#wireless/roaming?tab=tuning' : '#wireless/roaming?tab=roam';
    if (window.location?.hash !== nextHash) window.history.replaceState(null, '', nextHash);
  } catch (_) {}
}

export async function renderRoamingTab(ctx, opts = {}) {
  const roamHost = h('div', { class: 'stack', 'data-key': 'roam-pane' });
  const tuningHost = h('div', { class: 'stack', 'data-key': 'tuning-pane' });
  const paneHost = h('div', { class: 'stack' });
  const tabBarSlot = h('div', { class: 'spread', style: { gap: '10px', flexWrap: 'wrap' } });

  const resolvedInit = resolveWirelessRouteTab(ctx, ['roam', 'roaming', 'tuning'], 'roam', opts?.initialTab || '');
  let activeTab = resolvedInit === 'tuning' ? 'tuning' : 'roam';

  const isReplay = () => Boolean(
    ctx.api?.isReplayMode?.() || ctx.store?.getState?.()?.viewMode === 'replay'
  );

  const syncTabs = () => {
    patchChildren(tabBarSlot, [
      renderSegmentedTabs(ROAM_TABS, activeTab, (nextId) => {
        if (activeTab === nextId) return;
        activeTab = nextId;
        syncRoamTabUrl(activeTab);
        syncTabs();
      }, { ariaLabel: '漫游与调优分区' }),
      isReplay() ? renderBadge('info', '只读回放') : null,
    ]);
    const curPane = activeTab === 'tuning' ? tuningHost : roamHost;
    if (paneHost.firstChild !== curPane) {
      clearEl(paneHost);
      paneHost.appendChild(curPane);
    }
  };
  syncTabs();

  const wrap = h('div', { class: 'stack roam-studio' }, tabBarSlot, paneHost);
  let roamDirty = false, tuningDirty = false;
  let busyOps = 0, roamRev = 0, tuningRev = 0;
  let roamReqSeq = 0, tuningReqSeq = 0;
  let lastRoamSig = '', lastTuningSig = '';
  let disposed = false;

  const markRoamDirty = () => { roamDirty = true; ++roamRev; };
  const clearRoamDirty = () => { roamDirty = false; };
  const markTuningDirty = () => { tuningDirty = true; ++tuningRev; };
  const clearTuningDirty = () => { tuningDirty = false; };
  wrap._sseBusy = () => roamDirty || tuningDirty || busyOps > 0;

  let unsubSse = null;
  if (typeof ctx?.sse?.onTopic === 'function') {
    wrap._handlesSse = true;
    unsubSse = ctx.sse.onTopic('roaming.delta', (payload) => {
      if (disposed || wrap._sseBusy() || isUserBusyIn(wrap, ctx)) return;
      if (payload && typeof payload === 'object') ctx.api?.primeCache?.('/api/wireless/roaming', payload, 5000);
      loadAll(true);
    });
  }
  const onTxSettled = () => {
    if (disposed || wrap._sseBusy()) return;
    lastRoamSig = '';
    lastTuningSig = '';
    loadAll(false);
  };
  if (typeof window !== 'undefined' && typeof window.addEventListener === 'function') {
    window.addEventListener('ferro:tx-confirmed', onTxSettled);
    window.addEventListener('ferro:tx-reverted', onTxSettled);
  }
  wrap._cleanup = () => {
    disposed = true;
    ++roamReqSeq;
    ++tuningReqSeq;
    if (typeof unsubSse === 'function') {
      try { unsubSse(); } catch (_) {}
      unsubSse = null;
    }
    if (typeof window !== 'undefined' && typeof window.removeEventListener === 'function') {
      window.removeEventListener('ferro:tx-confirmed', onTxSettled);
      window.removeEventListener('ferro:tx-reverted', onTxSettled);
    }
  };

  function paintRoamCard(roamRes, radioData, smartData, silent) {
    if (roamRes.status === 'rejected') {
      if (!silent || !roamHost.firstChild) {
        lastRoamSig = '';
        const err = roamRes.reason;
        clearEl(roamHost);
        roamHost.appendChild(renderAlert(
          'danger',
          '无法读取无缝漫游设置',
          h('div', { class: 'spread', style: { gap: '10px', flexWrap: 'wrap', marginTop: '6px' } },
            h('span', null, String(err?.message || err)),
            h('button', { type: 'button', class: 'btn btn-sm', onClick: () => loadRoamOnly() }, '重试'))
        ));
      }
      return;
    }
    const roNow = isReplay();
    const d = roamRes.value || {};
    const mloSig = Boolean(d.mlo_active || smartData?.mlo_active || radioData?.wifi7_live?.mlo?.active || radioData?.mlo_enabled);
    const smartLb = smartData?.load_balance || smartData || null;
    const nextSig = JSON.stringify([
      roNow,
      Boolean(d.enabled),
      d.profile || '',
      d.roam_rssi_5g ?? d.roam_rssi_threshold ?? '',
      d.roam_rssi_2g ?? '',
      Boolean(d.ieee80211k),
      Boolean(d.bss_transition ?? d.ieee80211v),
      Boolean(d.ieee80211r),
      d.roam_11r_mode || '',
      mloSig,
      Boolean(smartLb?.mld_band_steering ?? smartData?.mld_band_steering ?? false),
      d.fdb_evict_enabled ?? null,
      d.auto_disassoc_imminent ?? null,
      d.local_mode ?? null,
    ]);
    if (silent && nextSig === lastRoamSig && roamHost.firstChild) return;
    lastRoamSig = nextSig;
    roamDirty = false;
    clearEl(roamHost);
    roamHost.appendChild(buildRoamingPane(ctx, {
      data: d,
      radioData,
      smartData,
      readOnly: roNow,
      markRoamDirty,
      clearRoamDirty,
      getRoamRev: () => roamRev,
      onBusyStart: () => { busyOps += 1; },
      onBusyEnd: () => { busyOps = Math.max(0, busyOps - 1); },
      isDisposed: () => disposed,
      onReloadRoamOnly: () => { lastRoamSig = ''; return loadRoamOnly(); },
    }));
  }

  function paintTuningCard(smartData, smartErr, silent = false) {
    const roNow = isReplay();
    const lb = smartData?.load_balance || smartData || null;
    const nextSig = JSON.stringify([
      roNow,
      smartErr ? String(smartErr?.message || smartErr) : '',
      smartData ? {
        has_wifi: smartData.has_wifi ?? null,
        supported: smartData.supported ?? null,
        booster_level: smartData.booster_level || 'off',
        count_balance_enabled: Boolean(lb?.count_balance_enabled),
        traffic_balance_enabled: Boolean(lb?.traffic_balance_enabled),
        load_kick_threshold: lb?.load_kick_threshold ?? null,
        min_connect_snr: lb?.min_connect_snr ?? null,
      } : null,
    ]);
    if (silent && nextSig === lastTuningSig && tuningHost.firstChild) return;
    lastTuningSig = nextSig;
    tuningDirty = false;
    clearEl(tuningHost);
    tuningHost.appendChild(buildTuningPane(ctx, {
      smartData,
      smartErr,
      readOnly: roNow,
      markTuningDirty,
      clearTuningDirty,
      getTuningRev: () => tuningRev,
      onBusyStart: () => { busyOps += 1; },
      onBusyEnd: () => { busyOps = Math.max(0, busyOps - 1); },
      isDisposed: () => disposed,
      onReloadTuningOnly: () => { lastTuningSig = ''; return loadTuningOnly(); },
    }));
  }

  // Scoped single-tab reload: NEVER overwrites the other tab's unsaved draft!
  async function loadRoamOnly(silent = false) {
    const seq = ++roamReqSeq, rev = roamRev;
    const [roamRes, radioRes, smartRes] = await Promise.allSettled([
      ctx.api.get('/api/wireless/roaming'),
      ctx.api.get('/api/wireless/radios'),
      ctx.api.get(SMART_TUNING_API),
    ]);
    if (disposed || seq !== roamReqSeq || rev !== roamRev) return;
    if (silent && (roamDirty || isUserBusyIn(wrap, ctx) || ctx.store?.getState?.()?.livePaused)) return;
    const radioData = radioRes.status === 'fulfilled' ? radioRes.value || {} : null;
    const smartData = smartRes.status === 'fulfilled' ? smartRes.value || null : null;
    paintRoamCard(roamRes, radioData, smartData, silent);
  }

  async function loadTuningOnly(silent = false) {
    const seq = ++tuningReqSeq, rev = tuningRev;
    const [smartRes] = await Promise.allSettled([ctx.api.get(SMART_TUNING_API)]);
    if (disposed || seq !== tuningReqSeq || rev !== tuningRev) return;
    if (silent && (tuningDirty || isUserBusyIn(wrap, ctx) || ctx.store?.getState?.()?.livePaused)) return;
    const smartData = smartRes.status === 'fulfilled' ? smartRes.value || null : null;
    const smartErr = smartRes.status === 'rejected' ? smartRes.reason : null;
    paintTuningCard(smartData, smartErr, silent);
  }

  async function loadAll(silent = false) {
    const rSeq = ++roamReqSeq, tSeq = ++tuningReqSeq;
    const rRev = roamRev, tRev = tuningRev;
    const [roamRes, radioRes, smartRes] = await Promise.allSettled([
      ctx.api.get('/api/wireless/roaming'),
      ctx.api.get('/api/wireless/radios'),
      ctx.api.get(SMART_TUNING_API),
    ]);
    if (disposed) return;
    if (silent && (isUserBusyIn(wrap, ctx) || ctx.store?.getState?.()?.livePaused)) return;

    const smartData = smartRes.status === 'fulfilled' ? smartRes.value || null : null;
    const smartErr = smartRes.status === 'rejected' ? smartRes.reason : null;
    const radioData = radioRes.status === 'fulfilled' ? radioRes.value || {} : null;

    if (rSeq === roamReqSeq && rRev === roamRev && !(silent && roamDirty)) {
      paintRoamCard(roamRes, radioData, smartData, silent);
    }
    if (tSeq === tuningReqSeq && tRev === tuningRev && !(silent && tuningDirty)) {
      paintTuningCard(smartData, smartErr, silent);
    }
  }

  await loadAll(false);
  return wrap;
}
