// SPDX-License-Identifier: GPL-2.0-only
// Sticky replay & multi-domain transaction confirmation countdown banner controller.

import { h, clearEl as clear, renderAlert, fmtTimestamp } from '../lib/ui-kit.js';
import { normalizeTxPayload, isTxPending, isTxFailed, formatTxDomains } from '../lib/api.js';

export function createTxBannerController({
  store,
  api,
  getBannerHost,
  isShellMounted,
  isShellDestroyed,
  canRefreshActiveViewOnRevert,
  renderActiveView,
}) {
  let txTickTimer = null;
  let txExpireRetryTimer = null;
  let txExpireRetries = 0;
  let txExpireExhausted = false;
  let txRemainingLocal = 0;
  let txTotalLocal = 90;
  let txDeadlineAtMs = 0;
  let txBannerKey = '';
  let lastSyncedTxRef = null;
  let txExpireRefreshSent = false;
  let txPendingWaitUsed = false;
  let txWasPending = false;
  let txConfirmSucceeded = false;
  let txActionInFlight = false;
  let txConfirmBtnEl = null;
  let txRollbackBtnEl = null;
  let txProgressBarEl = null;
  let txBannerEl = null;
  let txTimerEl = null;
  let txCountdownEl = null;
  let txUrgent = false;
  let txFormatText = null;

  const syncTxProgress = (rem) => {
    if (!txProgressBarEl) return;
    const tot = Math.max(1, txTotalLocal || 90);
    const pct = Math.max(0, Math.min(100, (Math.max(0, rem) / tot) * 100));
    txProgressBarEl.style.width = `${pct.toFixed(1)}%`;
  };

  const clearTxRetryTimer = (resetCount = true) => {
    if (txExpireRetryTimer) {
      clearTimeout(txExpireRetryTimer);
      txExpireRetryTimer = null;
    }
    if (resetCount) {
      txExpireRetries = 0;
      txExpireExhausted = false;
    }
  };

  const clearTxTimer = (resetRetry = true) => {
    if (txTickTimer) {
      clearInterval(txTickTimer);
      txTickTimer = null;
    }
    if (resetRetry) clearTxRetryTimer();
  };

  const scheduleTxExpireRetry = (fn, onExhausted = null) => {
    clearTxRetryTimer(false);
    if (isShellDestroyed() || txTickTimer) return;
    if (txExpireRetries >= 5) {
      txExpireExhausted = true;
      onExhausted?.();
      return;
    }
    txExpireRetries += 1;
    txExpireRetryTimer = setTimeout(fn, 3000);
  };

  const notifyTxReverted = () => {
    if (!txWasPending || txConfirmSucceeded) {
      txWasPending = false;
      txConfirmSucceeded = false;
      return;
    }
    txWasPending = false;
    txConfirmSucceeded = false;
    api?.clearCache?.();
    const canRefresh = canRefreshActiveViewOnRevert();
    if (canRefresh) {
      Promise.resolve(renderActiveView(true, { animate: false })).catch(() => {});
    }
    if (
      (!isShellMounted() || canRefresh)
      && typeof window !== 'undefined'
      && typeof window.dispatchEvent === 'function'
      && typeof CustomEvent === 'function'
    ) {
      window.dispatchEvent(new CustomEvent('ferro:tx-reverted'));
    }
  };

  function resetOnLogout() {
    clearTxTimer();
    txBannerKey = '';
    lastSyncedTxRef = null;
    txDeadlineAtMs = 0;
    txRemainingLocal = 0;
    txTotalLocal = 90;
    txExpireRefreshSent = false;
    txPendingWaitUsed = false;
    txWasPending = false;
    txConfirmSucceeded = false;
    txActionInFlight = false;
    txConfirmBtnEl = null;
    txRollbackBtnEl = null;
    txProgressBarEl = null;
    txBannerEl = null;
    txTimerEl = null;
    txCountdownEl = null;
    txUrgent = false;
    txFormatText = null;
  }

  function onDocVisibility() {
    if (isShellDestroyed() || !isShellMounted()) return;
    if (typeof document !== 'undefined' && document.visibilityState === 'visible' && txDeadlineAtMs > 0 && txTickTimer) {
      const rem = Math.max(0, Math.ceil((txDeadlineAtMs - Date.now()) / 1000));
      txRemainingLocal = rem;
      if (rem <= 0) renderBanners();
      else if (txFormatText) txFormatText(rem, false);
    }
  }

  function renderBanners() {
    const bannerHost = getBannerHost();
    if (!bannerHost || isShellDestroyed()) return;
    clear(bannerHost);
    txCountdownEl = null;
    const st = store.getState();

    if (st.viewMode === 'replay') {
      const rf = st.replayFrame || null;
      const meta = rf
        ? `帧 #${rf.seq ?? '--'}${rf.ts_sec ? ` · ${fmtTimestamp(rf.ts_sec)}` : ''}`
        : '历史快照';
      bannerHost.appendChild(
        h(
          'div',
          { class: 'replay-banner', role: 'status' },
          h('span', null, `黑盒子只读回放模式（${meta}）· 当前已锁定所有修改操作`),
          h(
            'div',
            { class: 'row' },
            h('button', {
              type: 'button',
              class: 'btn btn-sm',
              onClick: () => store.navigate('lab/blackbox'),
            }, '返回时间轴'),
            h('button', {
              type: 'button',
              class: 'btn btn-sm btn-primary',
              onClick: () => {
                store.exitReplay();
                renderActiveView(true);
                store.toast('已退出回放，恢复实时状态', 'ok');
              },
            }, '退出回放 · 返回实时')
          )
        )
      );
    }

    const rawTx = st.txStatus;
    const tx = normalizeTxPayload(rawTx);
    const isFailed = Boolean(tx && isTxFailed(tx));
    const isPending = Boolean(!isFailed && tx && isTxPending(tx));
    txConfirmBtnEl = null;
    txRollbackBtnEl = null;
    txProgressBarEl = null;
    txBannerEl = null;
    txTimerEl = null;
    txUrgent = false;
    txFormatText = null;
    if (isFailed) {
      txBannerKey = '';
      lastSyncedTxRef = null;
      txDeadlineAtMs = 0;
      txRemainingLocal = 0;
      txTotalLocal = 90;
      txExpireRefreshSent = false;
      txPendingWaitUsed = false;
      txWasPending = false;
      txConfirmSucceeded = false;
      txActionInFlight = false;
      clearTxTimer();
      const scopeLabel = formatTxDomains(tx) || '配置';
      const errTitle = tx.phase === 'reload_failed' ? `${scopeLabel}重载失败` : `${scopeLabel}回滚失败`;
      const errDetail = String(tx.detail || tx.message || tx.error || '').trim();
      const errMeta = tx.tx_id ? `（记录 ${tx.tx_id}）` : '';
      const errBody = errDetail ? `${errDetail}${errMeta}` : `后台报告${errTitle}${errMeta}，请立即核验当前状态与备份。`;
      bannerHost.appendChild(
        h(
          'div',
          { class: 'tx-banner-alert', role: 'alert' },
          renderAlert(
            'danger',
            errTitle,
            h(
              'div',
              { class: 'spread' },
              h('span', null, errBody),
              h('button', {
                type: 'button',
                class: 'btn btn-sm',
                onClick: () => { Promise.resolve(store.refreshTxStatus?.()).catch(() => {}); },
              }, '重新核验')
            )
          )
        )
      );
    } else if (isPending) {
      txWasPending = true;
      if (!txActionInFlight) txConfirmSucceeded = false;
      const cleanTxId = String(tx.tx_id || '').trim();
      const cleanTxKind = String(tx.tx_kind || '').trim();
      const key = `${cleanTxKind}:${cleanTxId}:${tx.generation ?? ''}`;
      const serverRem = Number.isFinite(Number(tx.deadline_remaining_s))
        ? Math.max(0, Math.round(Number(tx.deadline_remaining_s)))
        : 90;
      if (key !== txBannerKey) {
        txBannerKey = key;
        lastSyncedTxRef = rawTx;
        txDeadlineAtMs = Date.now() + serverRem * 1000;
        txRemainingLocal = serverRem;
        txTotalLocal = Math.max(1, Number(tx.deadline_total_s || tx.timeout_s || serverRem || 90), serverRem);
        txExpireRefreshSent = false;
        txPendingWaitUsed = false;
        txActionInFlight = false;
        clearTxRetryTimer();
      } else if (rawTx !== lastSyncedTxRef) {
        lastSyncedTxRef = rawTx;
        if (!txExpireRefreshSent) {
          txDeadlineAtMs = Date.now() + serverRem * 1000;
          txRemainingLocal = serverRem;
          if (serverRem > txTotalLocal) txTotalLocal = serverRem;
        }
      } else {
        txRemainingLocal = txDeadlineAtMs > 0
          ? Math.max(0, Math.ceil((txDeadlineAtMs - Date.now()) / 1000))
          : 0;
      }
      const txPayload = {
        tx_id: cleanTxId,
        ...(cleanTxKind ? { tx_kind: cleanTxKind } : {}),
      };
      const scopeLabel = formatTxDomains(tx) || '新配置';
      const domainChips = scopeLabel.split('、').filter(Boolean);
      const formatTxText = (sec, exhausted = txExpireExhausted) => (
        sec <= 0
          ? (exhausted
            ? `${scopeLabel}自动恢复核验超时，请点击「重新检测」确认状态。`
            : `${scopeLabel}确认已超时，正在核验自动恢复状态…`)
          : `连接正常请点击确认；失联请勿断电，超时自动回滚（剩余 ${sec} 秒）。`
      );
      const formatTimerChip = (sec, exhausted = txExpireExhausted) => (
        sec <= 0 ? (exhausted ? '核验超时' : '核验中…') : `剩余 ${sec} 秒`
      );
      const syncUrgency = (sec) => {
        const nextUrgent = sec > 0 && sec <= 15;
        txUrgent = nextUrgent;
        if (!txBannerEl) return;
        if (nextUrgent) txBannerEl.setAttribute?.('data-urgent', '1');
        else txBannerEl.removeAttribute?.('data-urgent');
      };
      const syncCountdownDom = (sec, exhausted = false) => {
        if (txCountdownEl) txCountdownEl.textContent = formatTxText(sec, exhausted);
        if (txTimerEl) txTimerEl.textContent = formatTimerChip(sec, exhausted);
        syncUrgency(sec);
        syncTxProgress(sec);
      };
      txFormatText = (sec, exhausted = false) => {
        syncCountdownDom(sec, exhausted);
        return formatTxText(sec, exhausted);
      };
      txTimerEl = h('span', { class: 'tx-timer-pill mono' }, formatTimerChip(txRemainingLocal, txExpireExhausted));
      txCountdownEl = h('span', { class: 'tx-banner-msg' }, formatTxText(txRemainingLocal, txExpireExhausted));
      txProgressBarEl = h('i', null);
      syncTxProgress(txRemainingLocal);
      const txProgressWrap = h('div', { class: 'tx-banner-progress', 'aria-hidden': 'true' }, txProgressBarEl);
      const txMeta = h(
        'div',
        { class: 'tx-banner-main' },
        h(
          'div',
          { class: 'tx-banner-meta' },
          h('span', { class: 'status-dot is-warn tx-pulse-dot', 'aria-hidden': 'true' }),
          ...domainChips.map((lbl) => h('span', { class: 'tx-domain-chip' }, lbl)),
          cleanTxId ? h('span', { class: 'tx-id-chip mono' }, `#${cleanTxId.slice(0, 12)}`) : null,
          txTimerEl
        ),
        txCountdownEl
      );
      const confirmBtn = h('button', { type: 'button', class: 'btn btn-sm btn-primary' }, '确认保留');
      const rollbackBtn = h('button', { type: 'button', class: 'btn btn-sm btn-danger' }, '立即恢复');
      txConfirmBtnEl = confirmBtn;
      txRollbackBtnEl = rollbackBtn;
      confirmBtn.disabled = rollbackBtn.disabled = txActionInFlight || txRemainingLocal <= 0;
      const redirectLink = tx.redirect_url
        ? h('a', { class: 'btn btn-sm', href: tx.redirect_url }, '前往新管理地址 ↗')
        : null;
      const actionsRow = h('div', { class: 'row tx-banner-actions' }, redirectLink, confirmBtn, rollbackBtn);
      let retryBtn = null;
      const checkKey = txBannerKey;
      let runExpireCheck = null;
      const ensureRetryBtn = () => {
        if (isShellDestroyed() || txBannerKey !== checkKey) return;
        syncCountdownDom(0, true);
        if (!retryBtn) {
          retryBtn = h('button', {
            type: 'button',
            class: 'btn btn-sm',
            onClick: () => {
              if (isShellDestroyed() || txBannerKey !== checkKey || !runExpireCheck) return;
              txExpireRetries = 0;
              txExpireExhausted = false;
              txPendingWaitUsed = false;
              retryBtn.disabled = true;
              retryBtn.textContent = '检测中…';
              syncCountdownDom(0, false);
              runExpireCheck();
            },
          }, '重新检测');
          actionsRow.appendChild(retryBtn);
        } else {
          retryBtn.disabled = false;
          retryBtn.textContent = '重新检测';
        }
      };
      runExpireCheck = () => {
        txExpireRetryTimer = null;
        if (isShellDestroyed() || txBannerKey !== checkKey || txTickTimer) return;
        const prevTx = store.getState().txStatus;
        let p;
        try { p = Promise.resolve(store.refreshTxStatus?.()); } catch (err) { p = Promise.reject(err); }
        p.then((res) => {
          if (isShellDestroyed() || txBannerKey !== checkKey) return;
          if (res === false) throw new Error('tx refresh failed');
          const curRaw = store.getState().txStatus;
          const cur = normalizeTxPayload(curRaw);
          const stillPending = Boolean(cur && isTxPending(cur));
          if (!stillPending || cur?.phase === 'rolled_back' || cur?.phase === 'reverted' || cur?.phase === 'expired') {
            clearTxRetryTimer();
            notifyTxReverted();
            return;
          }
          const srcRaw = (res && typeof res === 'object') ? res : (res !== null && curRaw !== prevTx ? curRaw : null);
          const src = normalizeTxPayload(srcRaw);
          const nextRem = src ? Number(src.deadline_remaining_s) : NaN;
          if (Number.isFinite(nextRem) && nextRem > 0 && !txPendingWaitUsed) {
            txPendingWaitUsed = true;
            const waitSec = Math.max(1, Math.round(nextRem));
            txDeadlineAtMs = Date.now() + waitSec * 1000;
            txRemainingLocal = waitSec;
            txExpireRefreshSent = false;
            txExpireExhausted = false;
            clearTxRetryTimer(false);
            renderBanners();
          } else {
            scheduleTxExpireRetry(runExpireCheck, ensureRetryBtn);
          }
        }).catch(() => {
          if (isShellDestroyed() || txBannerKey !== checkKey) return;
          scheduleTxExpireRetry(runExpireCheck, ensureRetryBtn);
        });
      };
      const expireTxBanner = () => {
        confirmBtn.disabled = rollbackBtn.disabled = true;
        syncCountdownDom(0, txExpireExhausted);
        clearTxTimer(false);
        if (txExpireExhausted) {
          ensureRetryBtn();
          return;
        }
        if (!txExpireRefreshSent) {
          txExpireRefreshSent = true;
          runExpireCheck();
        }
      };
      clearTxTimer(false);
      if (txRemainingLocal <= 0) {
        expireTxBanner();
      } else {
        txTickTimer = setInterval(() => {
          txRemainingLocal = txDeadlineAtMs > 0
            ? Math.max(0, Math.ceil((txDeadlineAtMs - Date.now()) / 1000))
            : 0;
          if (txRemainingLocal <= 0) expireTxBanner();
          else syncCountdownDom(txRemainingLocal, false);
        }, 1000);
      }
      const sendTxAction = (url, okMsg, tone, errPrefix) => async () => {
        if (txActionInFlight || txRemainingLocal <= 0) return;
        const isConfirm = url === '/api/tx/confirm';
        const isRollback = url === '/api/tx/rollback';
        txActionInFlight = true;
        if (isConfirm) txConfirmSucceeded = true;
        confirmBtn.disabled = rollbackBtn.disabled = true;
        try {
          const res = await api.post(url, txPayload);
          txActionInFlight = false;
          const normRes = normalizeTxPayload(res);
          if (normRes && isTxFailed(normRes)) {
            if (isConfirm) txConfirmSucceeded = false;
            if (store.getState().txStatus !== normRes) {
              store.setState({ txStatus: normRes });
            }
            store.toast(`${errPrefix}：${normRes.detail || normRes.phase}`, 'danger');
            return;
          }
          store.toast(okMsg, tone);
          if (isTxPending(store.getState().txStatus)) {
            const term = normRes && !normRes.pending
              ? normRes
              : normalizeTxPayload({
                  tx_id: cleanTxId,
                  ...(cleanTxKind ? { tx_kind: cleanTxKind } : {}),
                  phase: isConfirm ? 'confirmed' : 'rolled_back',
                  confirmed: isConfirm,
                  rolled_back: isRollback,
                });
            store.setState({ txStatus: term });
          }
          try {
            await store.refreshTxStatus?.();
          } catch (_) {
            // Settled txStatus from POST response; ignore transient reload drop.
          }
          if (isRollback) notifyTxReverted();
          else if (
            isConfirm
            && typeof window !== 'undefined'
            && typeof window.dispatchEvent === 'function'
            && typeof CustomEvent === 'function'
          ) {
            window.dispatchEvent(new CustomEvent('ferro:tx-confirmed'));
          }
        } catch (err) {
          txActionInFlight = false;
          if (isConfirm) txConfirmSucceeded = false;
          const stillAlive = txDeadlineAtMs > 0
            ? Math.max(0, Math.ceil((txDeadlineAtMs - Date.now()) / 1000)) > 0
            : txRemainingLocal > 0;
          if (stillAlive) {
            confirmBtn.disabled = rollbackBtn.disabled = false;
            if (txConfirmBtnEl) txConfirmBtnEl.disabled = false;
            if (txRollbackBtnEl) txRollbackBtnEl.disabled = false;
          }
          store.toast(`${errPrefix}：${err?.message || err}`, 'danger');
        }
      };
      confirmBtn.addEventListener('click', sendTxAction('/api/tx/confirm', '配置已确认生效', 'ok', '确认失败'));
      rollbackBtn.addEventListener('click', sendTxAction('/api/tx/rollback', '已撤销并恢复原配置', 'warn', '恢复失败'));
      txBannerEl = h(
        'div',
        { class: 'tx-banner', ...(txRemainingLocal > 0 && txRemainingLocal <= 15 ? { 'data-urgent': '1' } : {}) },
        txMeta,
        actionsRow,
        txProgressWrap
      );
      syncUrgency(txRemainingLocal);
      bannerHost.appendChild(txBannerEl);
    } else {
      txBannerKey = '';
      lastSyncedTxRef = null;
      txDeadlineAtMs = 0;
      txRemainingLocal = 0;
      txTotalLocal = 90;
      txProgressBarEl = null;
      txBannerEl = null;
      txTimerEl = null;
      txUrgent = false;
      txExpireRefreshSent = false;
      txPendingWaitUsed = false;
      txActionInFlight = false;
      clearTxTimer();
      notifyTxReverted();
    }
  }

  return {
    renderBanners,
    onDocVisibility,
    resetOnLogout,
    destroy: () => clearTxTimer(),
  };
}
