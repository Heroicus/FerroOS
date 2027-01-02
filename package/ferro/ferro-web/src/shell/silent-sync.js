// SPDX-License-Identifier: GPL-2.0-only
// Silent background view sync, unsaved dirty-leave guard & overlay inert/focus manager.

import { h, clearEl as clear, morphNode, isSubtreeEqual, hasInteractiveControl, patchDisplaySubtrees, isUserBusyIn, preserveUiState, renderAlert, renderButton } from '../lib/ui-kit.js';
import { renderDomainRoute } from '../lib/router.js';

function sameElemShell(a, b) {
  return Boolean(
    a && b
    && a.nodeType === 1 && b.nodeType === 1
    && a.tagName === b.tagName
    && (a.namespaceURI || '') === (b.namespaceURI || '')
  );
}

export { patchDisplaySubtrees as tryPatchDisplaySubtrees };

export function createSilentSyncController({
  store,
  api,
  getViewHost,
  buildCtx,
  isShellMounted,
  isShellDestroyed,
  isViewDirty,
  clearViewDirty,
  isLogoutOpen,
  getRenderState,
  renderRoute = renderDomainRoute,
}) {
  let silentRefreshInFlight = false;
  let savedFocusEl = null;
  let backgroundInert = false;

  function canRefreshActiveViewOnRevert() {
    const viewHost = getViewHost();
    if (isShellDestroyed() || !isShellMounted() || !viewHost) return false;
    const st = store.getState();
    if (!st.auth?.authenticated || st.viewMode === 'replay') return false;
    if (st.modal?.open || st.drawer?.open || st.cmdkOpen || isLogoutOpen()) return false;
    if (isViewDirty() || Boolean(viewHost.firstChild?._sseBusy?.())) return false;
    if (typeof document !== 'undefined' && document.activeElement) {
      const ae = document.activeElement;
      const tag = String(ae.tagName || '').toUpperCase();
      if (tag === 'INPUT' || tag === 'TEXTAREA' || tag === 'SELECT') {
        const inView = typeof viewHost.contains === 'function' ? viewHost.contains(ae) : true;
        if (inView) return false;
      }
    }
    return true;
  }

  async function silentRefreshActiveView(eventName = '', payload = null) {
    const viewHost = getViewHost();
    if (isShellDestroyed() || !isShellMounted() || !viewHost || silentRefreshInFlight) return;
    const st = store.getState();
    const activeNode = viewHost.firstChild;
    if (!activeNode || activeNode._loading === true || activeNode._handlesSse === true) return;
    if (st.livePaused || isLogoutOpen() || isViewDirty() || Boolean(activeNode._sseBusy?.()) || isUserBusyIn(viewHost, buildCtx())) return;

    // Never replay entrance animation during background silent refresh.
    viewHost.removeAttribute?.('data-enter');

    const { renderSeq: seq, lastRenderRouteKey: routeKey } = getRenderState();
    silentRefreshInFlight = true;
    try {
      // Tier 1: Prefer view-owned surgical in-place silent refresh hook (zero full view unmount/skeleton).
      if (typeof activeNode._silentRefresh === 'function') {
        const ctx = buildCtx();
        const prevGet = api.get;
        const silentCtx = { ...ctx, api: { ...api, get: (path, opts) => prevGet(path, { silentReuse: true, ...opts }) } };
        await preserveUiState(viewHost, () => activeNode._silentRefresh(eventName, payload, silentCtx));
        return;
      }

      const ctx = buildCtx();
      ctx.api = { ...api, get: (path, opts) => api.get(path, { silentReuse: true, ...opts }) };
      const nextNode = await renderRoute(ctx, st.route.domain, st.route.subRoute);
      ctx.api.get = api.get;
      const curState = getRenderState();
      if (
        isShellDestroyed()
        || seq !== curState.renderSeq
        || routeKey !== curState.lastRenderRouteKey
        || isViewDirty()
        || isLogoutOpen()
        || store.getState().livePaused
        || Boolean(viewHost.firstChild?._sseBusy?.())
        || isUserBusyIn(viewHost, buildCtx())
      ) {
        nextNode?._cleanup?.();
        return;
      }
      if (!nextNode || nextNode._loading === true) {
        nextNode?._cleanup?.();
        return;
      }
      viewHost.removeAttribute?.('data-enter');
      preserveUiState(viewHost, () => {
        const cur = viewHost.firstChild;
        const sameRoot = sameElemShell(cur, nextNode);
        const noCleanup = typeof cur?._cleanup !== 'function' && typeof nextNode._cleanup !== 'function';
        if (sameRoot && isSubtreeEqual(cur, nextNode)) {
          nextNode?._cleanup?.();
          return;
        }
        if (sameRoot && noCleanup && (nextNode._morphSafe === true || (!hasInteractiveControl(cur) && !hasInteractiveControl(nextNode)))) {
          morphNode(cur, nextNode);
          cur._handlesSse = nextNode._handlesSse;
          cur._sseBusy = nextNode._sseBusy;
          return;
        }
        if (sameRoot && patchDisplaySubtrees(cur, nextNode)) {
          nextNode?._cleanup?.();
          return;
        }
        for (const ch of viewHost.children || []) ch?._cleanup?.();
        clear(viewHost);
        viewHost.appendChild(nextNode);
      });
    } catch (_) {
      // Silent background SSE sync never disrupts the visible screen.
    } finally {
      silentRefreshInFlight = false;
    }
  }

  function guardDirtyLeave(onProceed, { title = '放弃未保存的更改？', message = '当前页面存在未保存的配置更改，离开后草稿将丢失。', confirmLabel = '放弃并继续' } = {}) {
    const viewHost = getViewHost();
    const activeNode = viewHost?.firstChild;
    const dirty = Boolean(
      isViewDirty()
      || activeNode?._isDirty?.()
      || activeNode?._sseBusy?.()
    );
    if (!dirty) {
      onProceed?.();
      return true;
    }
    store.openModal(
      title,
      renderAlert('warn', '未保存更改提醒', message),
      h(
        'div',
        { class: 'row' },
        renderButton('继续编辑', '', () => store.closeModal()),
        renderButton(confirmLabel, 'btn-danger', () => {
          clearViewDirty();
          store.closeModal();
          onProceed?.();
        })
      )
    );
    return false;
  }

  function setElInert(el, on) {
    if (!el) return;
    if (on) {
      el.inert = true;
      el.setAttribute?.('inert', '');
      el.setAttribute?.('aria-hidden', 'true');
    } else {
      el.inert = false;
      el.removeAttribute?.('inert');
      el.removeAttribute?.('aria-hidden');
    }
  }

  function syncBackgroundInert(targets, active, allManaged = null) {
    const activeList = Array.isArray(targets) ? targets.filter(Boolean) : [];
    const next = Boolean(active) && activeList.length > 0;
    if (next && !backgroundInert && typeof document !== 'undefined') {
      savedFocusEl = document.activeElement || null;
    }
    const activeSet = new Set(next ? activeList : []);
    const universe = new Set([...(Array.isArray(allManaged) ? allManaged : []), ...activeList]);
    for (const el of universe) {
      if (!el) continue;
      setElInert(el, activeSet.has(el));
    }
    if (!next && backgroundInert) {
      const target = savedFocusEl;
      savedFocusEl = null;
      if (target && target.isConnected !== false && typeof target.focus === 'function') {
        try { target.focus({ preventScroll: true }); } catch (_) {}
      }
    }
    backgroundInert = next;
  }

  return {
    canRefreshActiveViewOnRevert,
    silentRefreshActiveView,
    guardDirtyLeave,
    syncBackgroundInert,
  };
}
