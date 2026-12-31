// SPDX-License-Identifier: GPL-2.0-only
// FerroOS 6.2.0 Unified Wi-Fi 7 MLO Settings — Tab Orchestrator & MLO Transition Poller

import { h, clearEl, patchChildren, isUserBusyIn, renderSwitchRow, renderAlert, renderBadge, renderCard } from '../../lib/ui-kit.js';
import { instrument } from '../../lib/workbench.js';
import {
  MLO_ENC_OPTIONS, bandOf, buildSel, checkWirelessSave, evaluateMloPoll, fld, isDefaultRadio,
  isValidMloEnc, pickPrimaryMlo, pickPrimarySsid, resolveMlo, resolveMru, resolveRadios, row,
} from './radios-helpers.js';
import { renderBandCard, buildFlatSpectrumCard } from './radios-band-card.js';
import { buildMloUnifiedCard, buildExtraSsidsCard } from './radios-ssids.js';

export { checkWirelessSave, resolveRadios, bandOf, pickPrimarySsid, pickPrimaryMlo, resolveMlo, evaluateMloPoll };

function openMloModal(ctx, { nextVal, has11r, mlo, mloState, primary2g, primary5g, onAccepted, onImmediate }) {
  const errHost = h('div', null);
  const alertHost = h('div', null);
  const extraHost = h('div', { class: 'stack', style: { gap: '10px' } });
  const reqSet = new Set(Array.isArray(mloState?.requiredConfirmations) ? mloState.requiredConfirmations : []);
  const enc2 = String(primary2g?.encryption || '').trim().toLowerCase();
  const enc5 = String(primary5g?.encryption || '').trim().toLowerCase();
  const show11rHint = nextVal && (Boolean(has11r) || reqSet.has('disable_80211r'));
  const credsDiffer = Boolean(
    primary2g && primary5g && (
      (primary2g.ssid && primary5g.ssid && primary2g.ssid !== primary5g.ssid) ||
      Boolean(primary2g.has_key) !== Boolean(primary5g.has_key)
    )
  );
  let showSourceBand = nextVal && (
    credsDiffer ||
    reqSet.has('select_source_band') ||
    /source_band|名称.*不同|密码.*不同|不一致/i.test(mloState?.reason || '')
  );
  const prefer2gSource = Boolean(!primary5g?.has_key && primary2g?.has_key);
  let sourceBand = prefer2gSource ? '2g' : '5g';
  let mloEncryption = enc2 === enc5 && isValidMloEnc(enc2) ? enc2 : 'sae-mixed';
  let keepCurrentCreds = true;
  const canRestoreSnapshot = Boolean(mloState?.snapshotAvailable);

  const drawAlert = () => {
    clearEl(alertHost);
    const node = nextVal
      ? renderAlert('info', '开启 Wi-Fi 7 MLO 双频融合', '开启后将自动调优双频射频与信道，合并为单一 Wi-Fi 7 MLO 入口，关闭时可无损恢复原配置。')
      : renderAlert('warn', '关闭 Wi-Fi 7 MLO', '关闭后恢复独立 2.4G / 5G 热点，终端将短暂重连。');
    alertHost.appendChild(node);
  };

  const drawExtras = () => {
    drawAlert();
    clearEl(extraHost);
    if (mloState?.warning) {
      extraHost.appendChild(renderAlert('warn', 'MLO 状态提醒', mloState.warning));
    }
    if (nextVal) {
      const encPick = buildSel(MLO_ENC_OPTIONS, mloEncryption, false);
      const oweHint = h('div', { class: 'hint', style: { display: mloEncryption === 'owe' ? 'block' : 'none' } }, 'OWE 增强开放模式无需密码，启用后将不设置无线密码并使用无密码加密连接。');
      encPick.addEventListener('change', () => {
        mloEncryption = encPick.value;
        oweHint.style.display = mloEncryption === 'owe' ? 'block' : 'none';
      });
      extraHost.appendChild(fld('安全加密模式', encPick));
      extraHost.appendChild(oweHint);
      if (showSourceBand) {
        const mkBandOpt = (val, title, subTxt) => {
          const r = h('input', { type: 'radio', name: 'mlo-source-band', value: val, checked: sourceBand === val, onChange: () => { sourceBand = val; } });
          return h('label', { class: 'soft-panel row rf-band-opt' }, r, h('div', null, h('div', { class: 'sub-head' }, title), h('div', { class: 'hint mono' }, subTxt)));
        };
        extraHost.appendChild(h('div', { class: 'stack', style: { gap: '6px' } },
          h('div', { class: 't-caption t-muted' }, '2.4G 与 5G 名称或密码不同，合并时采用：'),
          h('div', { class: 'row', style: { gap: '8px', flexWrap: 'wrap' } },
            mkBandOpt('5g', prefer2gSource ? '5 GHz 主热点' : '5 GHz 主热点（推荐）', primary5g?.ssid || '5 GHz 主热点'),
            mkBandOpt('2g', prefer2gSource ? '2.4 GHz 主热点（推荐）' : '2.4 GHz 主热点', primary2g?.ssid || '2.4 GHz 主热点'))));
      }
      if (show11rHint) {
        extraHost.appendChild(h('div', { class: 'hint' }, '将自动临时关闭 802.11r 快速漫游，关闭 MLO 后自动恢复。'));
      }
    } else if (canRestoreSnapshot) {
      const mkRestoreOpt = (val, title, desc) => {
        const r = h('input', { type: 'radio', name: 'mlo-restore-creds', value: String(val), checked: keepCurrentCreds === val, onChange: () => { keepCurrentCreds = val; } });
        return h('label', { class: 'soft-panel row rf-restore-opt' }, r, h('div', null, h('div', { class: 'sub-head' }, title), h('div', { class: 'hint' }, desc)));
      };
      extraHost.appendChild(h('div', { class: 'stack', style: { gap: '6px' } },
        h('strong', { class: 'sub-head' }, '关闭后凭据恢复策略：'),
        mloState?.credentialsChanged ? renderAlert('info', '检测到 MLO 期间凭据已变更', '可保留当前名称和密码拆回双频，或还原开启 MLO 前的旧配置快照。') : null,
        mkRestoreOpt(true, '保留当前 Wi-Fi 名称和密码拆回双频（推荐）', '若 MLO 期间修改过凭据，保留当前 SSID 与密码拆回双频；未修改则等效还原。'),
        mkRestoreOpt(false, '恢复开启 MLO 前的旧配置', '强制还原开启 MLO 前快照保存的原双频名称、密码与参数。')));
    } else if (mloState?.restoreMode === 'split') {
      extraHost.appendChild(renderAlert('info', '安全拆分模式', '当前无可用旧快照，将按当前名称和密码安全拆回独立 2.4G / 5G 热点。'));
    } else if (mloState?.restoreMode === 'legacy') {
      extraHost.appendChild(renderAlert('info', '旧版 MLO 兼容恢复', '将移除旧版 MLO 配置并核验原有双频主热点。'));
    }
  };
  drawExtras();

  const label = nextVal ? '确认开启 MLO' : '确认关闭 MLO';
  const okB = h('button', { type: 'button', class: `btn ${nextVal ? 'btn-primary' : 'btn-danger'}` }, label);
  okB.addEventListener('click', async () => {
    clearEl(errHost);
    okB.disabled = true;
    okB.textContent = '正在下发…';
    try {
      const body = { action: 'set_mlo', mlo: nextVal, enabled: nextVal };
      if (nextVal) {
        body.disable_80211r = true;
        body.upgrade_wpa3 = true;
        body.encryption = mloEncryption;
        if (showSourceBand) body.source_band = sourceBand;
      } else if (canRestoreSnapshot) {
        body.keep_current_creds = Boolean(keepCurrentCreds);
      } else if (mloState?.restoreMode === 'split') {
        body.keep_current_creds = true;
      }
      const res = await ctx.api.post('/api/wireless/radios', body, { timeoutMs: 60000 });
      if (res?.ok === false) throw new Error(res?.message || res?.error || '切换失败');
      ctx.store.closeModal();
      const pending = Boolean(res?.pending ?? res?.mlo?.pending);
      const opId = String(res?.operation_id || res?.mlo?.operation_id || '').trim();
      const opDeadlineSec = res?.mlo?.op_deadline_sec ?? res?.op_deadline_sec ?? null;
      if (pending) {
        ctx.store.toast(nextVal ? '已受理开启 MLO，正在后台切换并核验双链路…' : '已受理关闭 MLO，正在后台恢复分频热点…', 'info', 5000);
        if (onAccepted) onAccepted(nextVal, opId, opDeadlineSec);
      } else {
        ctx.store.toast(res?.message || (nextVal ? 'MLO 已处于开启状态' : 'MLO 已处于关闭状态'), 'ok', 4000);
        if (onImmediate) onImmediate();
      }
    } catch (e) {
      const msg = String(e?.message || e || '切换失败');
      const reqs = Array.isArray(e?.details?.required_confirmations) ? e.details.required_confirmations : [];
      if (nextVal && !showSourceBand && (reqs.includes('select_source_band') || /source_band|名称.*不同|密码.*不同|不一致/i.test(msg))) {
        showSourceBand = true;
        drawExtras();
      }
      errHost.appendChild(renderAlert('danger', e?.status === 409 ? '切换被拒绝 (409)' : '切换 MLO 失败', msg));
      okB.disabled = false;
      okB.textContent = label;
    }
  });

  ctx.store.openModal(
    nextVal ? '开启 Wi-Fi 7 MLO 双频融合' : '关闭 Wi-Fi 7 MLO 双频融合',
    h('div', { class: 'stack', style: { gap: '12px' } }, errHost, alertHost, extraHost, mlo?.ssid ? h('div', { class: 'hint mono' }, `融合网络：${mlo.ssid}`) : null),
    row(8, h('button', { type: 'button', class: 'btn', onClick: () => ctx.store.closeModal() }, '取消'), okB)
  );
}

export async function renderRadiosTab(ctx, opts = {}) {
  const wrap = h('div', { class: 'stack' });
  const host = h('div', { class: 'stack air-desk' });
  const vs = ctx?.viewState ? (ctx.viewState.radios ||= {}) : {};

  const MLO_POLL_DEFAULT_MS = 40_000, MLO_POLL_MAX_MS = 260_000, MLO_POLL_INTERVAL_MS = 2000;
  let pollTimer = null, refreshTimer = null, pendingRetryCount = 0, pollSeq = 0;
  let pollingActive = false, pollStoppedOnTimeout = false, transientErr = '', timedOutBanner = '';
  let submitting = 0, loading = false, spectrumLoading = false, disposed = false;
  let repaintSpectrum, hasRendered = false, silentRetryUsed = false, unsubSse = null;
  const dirty = new Set(), edits = { '2g': 0, '5g': 0, mlo: 0 }, chHooks = {}, channels = {};
  const changed = (band) => { dirty.add(band); ++edits[band]; };
  const bandGrid = h('div', { class: 'dual-panel-grid rf-dual-grid', 'data-key': 'band-cards' });
  const bannerHost = h('div', null);
  wrap.appendChild(bannerHost);
  wrap.appendChild(host);

  const stopPoll = () => { pollSeq += 1; pollingActive = false; if (pollTimer) { clearTimeout(pollTimer); pollTimer = null; } };
  const stopAllTimers = () => {
    disposed = true;
    stopPoll();
    if (refreshTimer) { clearTimeout(refreshTimer); refreshTimer = null; }
    if (typeof unsubSse === 'function') { try { unsubSse(); } catch (_) {} unsubSse = null; }
  };
  wrap._cleanup = stopAllTimers;
  wrap._sseBusy = () => (pollingActive || Boolean(pollTimer) || Boolean(refreshTimer) || Boolean(timedOutBanner)
    || Boolean(transientErr) || submitting > 0 || loading || spectrumLoading || dirty.size > 0);

  if (typeof ctx?.sse?.onTopic === 'function') {
    wrap._handlesSse = true;
    unsubSse = ctx.sse.onTopic('radios.delta', (payload) => {
      if (disposed) return;
      if (wrap._sseBusy() || isUserBusyIn(wrap, ctx)) return;
      if (payload && typeof payload === 'object') {
        ctx.api?.primeCache?.('/api/wireless/radios', payload, 5000);
      }
      loadAndRender({ silent: true });
    });
  }

  const setBanner = (node) => {
    patchChildren(bannerHost, node ? [node] : []);
  };
  const renderTimeoutBanner = () => renderAlert(
    'warn',
    'MLO 状态等待超时',
    h(
      'div',
      { class: 'spread', style: { gap: '10px', flexWrap: 'wrap' } },
      h('span', null, timedOutBanner),
      h('button', {
        type: 'button',
        class: 'btn btn-sm',
        onClick: () => {
          pollStoppedOnTimeout = false;
          timedOutBanner = '';
          transientErr = '';
          loadAndRender();
        },
      }, '重新检测')
    )
  );

  function scheduleSimpleRefresh(delayMs = 1500, silent = true) {
    if (disposed) return;
    if (refreshTimer) clearTimeout(refreshTimer);
    refreshTimer = setTimeout(() => {
      refreshTimer = null;
      if (wrap.isConnected) loadAndRender({ silent });
    }, delayMs);
  }

  function startMloPoll(target, opId = '', opDeadlineSec = null) {
    stopPoll();
    const normTarget = target === 'enable' || target === 'disable' ? target : 'unknown';
    const cleanId = String(opId || '').trim();
    const expectMlo = normTarget === 'enable' ? true : normTarget === 'disable' ? false : null;
    const startedAtMs = Date.now();
    const rawSec = Number(opDeadlineSec);
    const backendMs = Number.isFinite(rawSec) && rawSec > 1_000_000_000 ? Math.round(rawSec * 1000) : 0;
    const deadlineMs = backendMs > startedAtMs
      ? Math.min(startedAtMs + MLO_POLL_MAX_MS, backendMs)
      : startedAtMs + MLO_POLL_DEFAULT_MS;
    const totalSec = Math.max(1, Math.round((deadlineMs - startedAtMs) / 1000));
    const seq = pollSeq;
    pollingActive = true;
    pollStoppedOnTimeout = false;
    timedOutBanner = '';
    transientErr = '';

    const finishTimeout = async () => {
      stopPoll();
      pollStoppedOnTimeout = true;
      timedOutBanner = '配置较慢，请手动刷新查看';
      ctx.store.toast(timedOutBanner, 'warn', 6000);
      await loadAndRender();
    };

    const tick = (tried = 0) => {
      if (seq !== pollSeq) return;
      const elapsedSec = Math.max(0, Math.round((Date.now() - startedAtMs) / 1000));
      const label = normTarget === 'enable' ? '正在开启并核验 MLO…' : normTarget === 'disable' ? '正在关闭 MLO 并恢复双频…' : '正在核验 MLO 切换状态…';
      setBanner(renderAlert('info', label, `第 ${tried + 1} 次核验（已等待约 ${elapsedSec}/${totalSec} 秒）。`));
      const delay = Math.min(MLO_POLL_INTERVAL_MS, Math.max(0, deadlineMs - Date.now()));
      pollTimer = setTimeout(async () => {
        pollTimer = null;
        if (seq !== pollSeq || !wrap.isConnected) return;
        try {
          const res = await ctx.api.get('/api/wireless/radios');
          if (seq !== pollSeq || !wrap.isConnected) return;
          const liveMlo = res?.wifi7_live?.mlo;
          const livePhase = String(liveMlo?.op_phase || '').trim().toLowerCase();
          let ssidsRes = null;
          let ssidFailed = false;
          const needSsids = Boolean(
            liveMlo && !liveMlo.last_error && livePhase !== 'failed' && liveMlo.pending !== true && livePhase !== 'pending'
            && (expectMlo === false || (expectMlo === null && !liveMlo.managed && !liveMlo.configured && !liveMlo.active))
          );
          if (needSsids) {
            try { ssidsRes = await ctx.api.get('/api/wireless/ssids'); } catch (_) { ssidFailed = true; }
            if (seq !== pollSeq || !wrap.isConnected) return;
          }
          const ev = evaluateMloPoll({ expectMlo, res, ssidsRes, ssidFailed, expectedOpId: cleanId });
          if (ev.pending) {
            if (Date.now() >= deadlineMs) return finishTimeout();
            tick(tried + 1);
            return;
          }
          stopPoll();
          if (ev.ok) {
            transientErr = '';
            ctx.store.toast(expectMlo === true ? 'MLO 双链路已就绪' : expectMlo === false ? 'MLO 已关闭，普通双频主热点已恢复' : 'MLO 状态切换已完成', 'ok', 4500);
          } else {
            transientErr = ev.error || 'MLO 切换未达预期状态';
            ctx.store.toast(ev.status === 'unknown' ? transientErr : `MLO 切换失败：${transientErr}`, ev.status === 'unknown' ? 'warn' : 'danger', 7000);
          }
          await loadAndRender();
        } catch (_) {
          if (seq !== pollSeq || !wrap.isConnected) return;
          if (Date.now() >= deadlineMs) return finishTimeout();
          tick(tried + 1);
        }
      }, delay);
    };
    tick(0);
  }

  async function loadAndRender({ silent = false } = {}) {
    loading = true;
    try {
      stopPoll();
      if (refreshTimer) { clearTimeout(refreshTimer); refreshTimer = null; }
      const [radioRes, ssidRes, roamRes] = await Promise.allSettled([
        ctx.api.get('/api/wireless/radios'),
        ctx.api.get('/api/wireless/ssids'),
        ctx.api.get('/api/wireless/roaming'),
      ]);

      if (disposed || submitting > 0 || dirty.has('mlo')) return;
      if (radioRes.status === 'rejected') {
        const err = radioRes.reason;
        if ((silent || dirty.size) && hasRendered) {
          setBanner(renderAlert('warn', '无线配置正在重启同步中', h(
            'div',
            { class: 'spread', style: { gap: '10px', flexWrap: 'wrap' } },
            h('span', null, `暂时无法读取无线状态（${String(err?.message || err)}），页面已保留当前配置。`),
            h('button', { type: 'button', class: 'btn btn-sm', onClick: () => { silentRetryUsed = false; loadAndRender({ silent: true }); } }, '立即重试')
          )));
          if (!silentRetryUsed) {
            silentRetryUsed = true;
            scheduleSimpleRefresh(2500, true);
          }
          return;
        }
        patchChildren(host, [renderAlert('danger', '无法读取无线射频状态', h('div', { class: 'spread' }, h('span', null, String(err?.message || err)), h('button', { type: 'button', class: 'btn btn-sm', onClick: () => loadAndRender() }, '重试')))]);
        return;
      }

      silentRetryUsed = false;

      const nextNodes = [];
      const data = radioRes.value || {};
      const ssidFailed = ssidRes.status === 'rejected';
      const ssidsData = ssidRes.status === 'fulfilled' ? ssidRes.value || { ssids: [] } : { ssids: [] };
      const roamData = roamRes.status === 'fulfilled' ? roamRes.value || {} : {};
      if (ssidFailed) {
        const ssidAlert = renderAlert('warn', '热点列表读取失败', `${String(ssidRes.reason?.message || ssidRes.reason)}。已暂停热点写入以防误覆盖。`);
        ssidAlert.setAttribute('data-key', 'ssid-load-warn');
        nextNodes.push(ssidAlert);
      }

      const radios = Array.isArray(data.radios) ? data.radios : [];
      const ssids = Array.isArray(ssidsData.ssids) ? ssidsData.ssids : [];
      const { radio2g, radio5g, radioMap } = resolveRadios(radios);
      const isReplay = Boolean(ctx.api?.isReplayMode?.() || ctx.store?.getState?.()?.viewMode === 'replay');
      const mlo = data.wifi7_live?.mlo || ssidsData.wifi7_live?.mlo || {};
      const mloIfaces = ssids.filter((s) => bandOf(s, radioMap) === 'mlo');
      const mloState = resolveMlo(mlo, mloIfaces);
      const wifi7Supported = mlo?.supported !== false && data?.wifi_mlo_supported !== false;
      const mruState = resolveMru(data.mru_live || ssidsData.mru_live);
      const has11r = Boolean(roamData.ieee80211r)
        || mloState.requiredConfirmations.includes('disable_80211r')
        || /802\.11r|快速漫游/i.test(mloState.reason);
      const roamEnabled = roamData.enabled !== false;
      if (mloState.managed && dirty.size) return;

      if (timedOutBanner) {
        setBanner(renderTimeoutBanner());
      } else if (transientErr && transientErr !== mloState.lastError) {
        setBanner(renderAlert('danger', 'MLO 切换失败', transientErr));
      } else if (mloState.pending) {
        setBanner(renderAlert('info', '正在切换中…', '后台正在处理 MLO 状态切换，已暂停重复提交。'));
      } else {
        setBanner(null);
      }

      const renderMloAlerts = () => [
        mloState.lastError ? renderAlert('danger', 'MLO 上次操作失败', mloState.lastError) : null,
        mloState.warning ? renderAlert('warn', 'MLO 状态提醒', mloState.warning) : null,
        mloState.thirdParty ? renderAlert('warn', '检测到非本系统管理的 MLD', '当前存在第三方或手工创建的 MLD 接口；为防误覆盖，系统不会自动修改或删除它。') : null,
        !mloState.lastError && mloState.pending ? renderAlert('info', '正在切换中…', mloState.reason || '无线链路切换中，完成后自动更新。') : null,
      ].filter(Boolean);

      const buildMruRow = () => {
        const mr = {};
        const mruChk = h('input', {
          ref: (el) => { mr.chk = el; },
          type: 'checkbox',
          class: 'apple-switch',
          checked: mruState.on,
          disabled: isReplay || !mruState.supported,
          onChange: async () => {
            const chk = mr.chk || mruChk;
            const next = chk.checked;
            chk.disabled = true;
            submitting += 1;
            try {
              const r = await ctx.api.post('/api/wireless/radios', { action: 'set_mru', enabled: next, mru: next }, { timeoutMs: 60000 });
              if (r?.ok === false) throw new Error(r?.message || r?.error || '切换失败');
              ctx.store.toast(next ? '已开启 5 GHz 宽频抗干扰' : '已关闭 5 GHz 宽频抗干扰', 'ok');
              scheduleSimpleRefresh(0);
            } catch (e) {
              chk.checked = !next;
              ctx.store.toast(`切换抗干扰失败：${e?.message || e}`, 'danger');
            } finally {
              chk.disabled = isReplay || !mruState.supported;
              submitting = Math.max(0, submitting - 1);
            }
          },
        });
        return renderSwitchRow(row(8, h('span', null, '5 GHz 宽频抗干扰 (MRU)'), renderBadge(mruState.tone, mruState.badgeText)), mruState.reason, mruChk);
      };

      let extraSsids = [];
      let primaryMlo = null;
      const channel = (r) => (Number(r?.active_channel) > 0 ? `CH ${r.active_channel}` : '—');
      const ssidsKnown = !ssidFailed && Array.isArray(ssidRes.value?.ssids);
      const appendReadings = () => {
        const inst = instrument('radios', '无线状态', [
          { label: '主网络 · 5 GHz', value: channel(radio5g) },
          { label: '主网络 · 2.4 GHz', value: channel(radio2g) },
          { label: '独立网络', value: ssidsKnown ? `${extraSsids.length} 个` : '—' },
        ]);
        inst.setAttribute('data-key', 'readings');
        nextNodes.push(inst);
      };

      const sharedHooks = {
        dirty, edits, changed, channels, chHooks,
        getRepaintSpectrum: () => repaintSpectrum,
        onSubmitStart: () => { submitting += 1; },
        onSubmitEnd: () => { submitting = Math.max(0, submitting - 1); },
        isDisposed: () => disposed,
        isConnected: () => wrap.isConnected,
        clearTransientErr: () => { transientErr = ''; },
        scheduleSimpleRefresh,
      };

      if (mloState.managed) {
        primaryMlo = pickPrimaryMlo(ssids, mloIfaces, mlo);
        extraSsids = ssids.filter((s) => {
          if (primaryMlo && (s === primaryMlo || (s.mld && primaryMlo.mld && s.mld === primaryMlo.mld))) return false;
          if (s.disabled && isDefaultRadio(s) && primaryMlo && !primaryMlo.disabled) return false;
          return true;
        });
        appendReadings();

        nextNodes.push(buildMloUnifiedCard(ctx, {
          ...sharedHooks,
          primaryMlo, mlo, mloState, radio2g, radio5g, radioMap, roamEnabled, isReplay, ssidFailed,
          renderMloAlerts, buildMruRow, loadAndRender,
          onOpenDisableMlo: (disableSwitch) => {
            if (dirty.size) return ctx.store.toast('请先保存无线设置，再切换 MLO', 'warn');
            if (!isReplay && !mloState.pending && mloState.canDisable) {
              openMloModal(ctx, {
                nextVal: false, has11r: false, mlo, mloState,
                onAccepted: (acceptedVal, opId, opDeadlineSec) => {
                  disableSwitch?.();
                  startMloPoll(acceptedVal ? 'enable' : 'disable', opId, opDeadlineSec);
                },
                onImmediate: () => { timedOutBanner = ''; transientErr = ''; loadAndRender({ silent: true }); },
              });
            }
          },
        }));
      } else {
        const primary2g = pickPrimarySsid(ssids, radioMap, '2g', mlo);
        const primary5g = pickPrimarySsid(ssids, radioMap, '5g', mlo);
        extraSsids = ssids.filter((s) => {
          if (s === primary2g || s === primary5g) return false;
          const band = bandOf(s, radioMap);
          if (s.disabled && isDefaultRadio(s) && ((band === '2g' && primary2g && !primary2g.disabled) || (band === '5g' && primary5g && !primary5g.disabled))) return false;
          return true;
        });
        appendReadings();

        const canOpenEnableModal = mloState.canEnable || mloState.requiredConfirmations.length > 0;
        const enDisabled = isReplay || mloState.pending || !canOpenEnableModal;
        const enBtnLabel = mloState.pending ? '正在切换中…' : '开启 Wi-Fi 7 MLO';
        const enRef = {};
        const enMloBtn = h(
          'button',
          {
            ref: (el) => { enRef.btn = el; },
            type: 'button',
            class: 'btn btn-primary',
            disabled: enDisabled,
            title: !canOpenEnableModal && mloState.reason ? mloState.reason : undefined,
            onClick: () => dirty.size ? ctx.store.toast('请先保存无线设置，再切换 MLO', 'warn') : openMloModal(ctx, {
              nextVal: true,
              has11r,
              mlo,
              mloState,
              primary2g,
              primary5g,
              onAccepted: (acceptedVal, opId, opDeadlineSec) => {
                const b = enRef.btn || enMloBtn;
                b.disabled = true;
                b.textContent = '正在切换中…';
                startMloPoll(acceptedVal ? 'enable' : 'disable', opId, opDeadlineSec);
              },
              onImmediate: () => { timedOutBanner = ''; transientErr = ''; loadAndRender({ silent: true }); },
            }),
          },
          enBtnLabel
        );

        const mloHint = mloState.pending
          ? '后台正在处理 MLO 切换，完成后将自动更新。'
          : mloState.thirdParty
            ? '当前检测到非本系统管理的 MLD 配置，已锁定自动开启以防覆写。'
            : canOpenEnableModal
              ? (has11r
                  ? '开启后将合并 5G 与 2.4G 为单一 Wi-Fi 7 MLO 统一无线网络（自动临时关闭互斥的 802.11r，关闭 MLO 后自动恢复）。'
                  : '开启后将自动调优双频射频与信道，合并为单一 Wi-Fi 7 MLO 统一无线网络，关闭时可无损还原原双频配置。')
              : (mloState.reason || '当前未满足 MLO 开启条件，暂不可开启。');

        const mloOffCard = renderCard(
          h('div', { class: 'spread', style: { width: '100%', flexWrap: 'wrap', gap: '10px' } },
            row(8, h('h3', null, 'Wi-Fi 7 MLO 双频合一'), renderBadge(mloState.tone, mloState.badgeText)),
            enMloBtn),
          h(
            'div',
            { class: 'stack', style: { gap: '10px' } },
            ...renderMloAlerts(),
            h('div', { class: 'hint' }, mloHint),
            buildMruRow()
          )
        );
        mloOffCard.setAttribute('data-key', 'mlo-off-card');
        nextNodes.push(mloOffCard);

        const bandBase = { ...sharedHooks, radio5g, radio2g, wifi7Supported, isReplay, ssidFailed, bandGrid };
        patchChildren(bandGrid, [
          renderBandCard(ctx, { ...bandBase, bandKey: '5g', radio: radio5g, pSsid: primary5g }),
          renderBandCard(ctx, { ...bandBase, bandKey: '2g', radio: radio2g, pSsid: primary2g }),
        ]);
        nextNodes.push(bandGrid);
      }

      nextNodes.push(buildExtraSsidsCard(ctx, {
        ssids, extraSsids, ssidsKnown, mloState, radioMap, isReplay, ssidFailed,
        onReload: () => loadAndRender({ silent: true }),
      }));

      const spectrum = buildFlatSpectrumCard(ctx, {
        radio5g, radio2g, isReplay, channels, vs,
        openByDefault: opts.openSpectrum || (typeof window !== 'undefined' && ctx.viewState && !vs.spectrumAutoFetched && !mloState.pending),
        onApply: (k, ch) => chHooks[k]?.(ch),
        onBusyChange: (b) => { spectrumLoading = b; },
      });
      repaintSpectrum = spectrum.repaint;
      nextNodes.push(spectrum.card);
      opts.openSpectrum = false;

      patchChildren(host, nextNodes);
      hasRendered = true;

      const isActiveMloOp = (mloState.opPhase === 'running' || mloState.opPhase === 'pending')
        && (mloState.opTarget === 'enable' || mloState.opTarget === 'disable')
        && Boolean(mloState.operationId);
      if (mloState.pending && isActiveMloOp && !pollStoppedOnTimeout) {
        pendingRetryCount = 0;
        startMloPoll(mloState.opTarget, mloState.operationId, mlo.op_deadline_sec);
      } else if (mloState.pending && mloState.opPhase !== 'running' && mloState.opPhase !== 'pending' && !pollStoppedOnTimeout) {
        if (pendingRetryCount < 8) {
          pendingRetryCount += 1;
          scheduleSimpleRefresh(2000, true);
        }
      } else {
        pendingRetryCount = 0;
      }
    } finally {
      loading = false;
    }
  }

  await loadAndRender();
  return wrap;
}
