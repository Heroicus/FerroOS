// SPDX-License-Identifier: GPL-2.0-only
// FerroOS 6.2.0 Liquid Glass Shell Mount Orchestrator

import { h, clearEl as clear, morphNode, isSubtreeEqual, isUserBusyIn, preserveUiState } from '../lib/ui-kit.js';
import { isTxPending } from '../lib/api.js';
import { renderDomainRoute } from '../lib/router.js';
import {
  ROUTE_TOPIC_MAP,
  DELTA_PRIME_MAP,
  topicsForRoute,
  extractBoardIdentity,
} from './route-topics.js';
import { createSidebarController } from './sidebar.js';
import { createAuthPromptsController } from './auth-prompts.js';
import { createTopbarController } from './topbar.js';
import { createCmdkController } from './cmdk.js';
import { createTxBannerController } from './tx-banner.js';
import { createOverlaysController } from './banners.js';

export { ROUTE_TOPIC_MAP, topicsForRoute };

const isMobileSheetViewport = () => typeof window !== 'undefined' && window.innerWidth <= 820;

export function mountAppShell({ rootEl, store, api, sse = null, onLoginSuccess, onLogout }) {
  let lastRenderRouteKey = '';
  let renderSeq = 0;
  let shellMounted = false;
  let viewDirty = false;
  let routeViewState = Object.create(null);
  let silentRefreshInFlight = false;
  let sseTopicUnsub = null;
  let shellDestroyed = false;
  let viewEnterTimer = null;
  let mobileSheetMode = isMobileSheetViewport();

  let sidebarHost = null;
  let topbarHost = null;
  let bannerHost = null;
  let subnavHost = null;
  let viewHost = null;
  let dockHost = null;
  let moreSheetHost = null;
  let drawerHost = null;
  let modalHost = null;
  let logoutModalHost = null;
  let cmdkHost = null;
  let netAlertHost = null;
  let toastHost = null;
  let veilHost = null;

  const getHosts = () => ({
    sidebarHost,
    topbarHost,
    bannerHost,
    subnavHost,
    viewHost,
    dockHost,
    moreSheetHost,
    drawerHost,
    modalHost,
    logoutModalHost,
    cmdkHost,
    netAlertHost,
    toastHost,
    veilHost,
  });

  const isShellMounted = () => shellMounted;
  const isShellDestroyed = () => shellDestroyed;

  let topbar = null;
  let sidebar = null;

  const authPrompts = createAuthPromptsController({
    rootEl,
    store,
    api,
    onLoginSuccess,
    onLogout,
    getLogoutModalHost: () => logoutModalHost,
    isShellMounted,
    isShellDestroyed,
    onBeforeLoginScreen: () => {
      shellMounted = false;
      sidebar?.resetRefs();
      topbar?.resetRefs();
      subnavHost = dockHost = moreSheetHost = logoutModalHost = null;
    },
    onRenderTopbar: () => topbar?.renderTopbar(),
  });

  sidebar = createSidebarController({
    store,
    getHosts,
    isShellMounted,
    openLogoutConfirmModal: () => authPrompts.openLogoutConfirmModal(),
  });

  const overlays = createOverlaysController({
    store,
    api,
    getHosts,
    isShellMounted,
    isShellDestroyed,
    onRenderTopbar: () => topbar?.renderTopbar(),
  });

  topbar = createTopbarController({
    store,
    getTopbarHost: () => topbarHost,
    isShellMounted,
    authPrompts,
    getDismissedAlertInfo: (st) => overlays.getDismissedAlertInfo(st),
    reopenAlerts: (activeNetAlerts) => overlays.reopenAlerts(activeNetAlerts),
  });

  const cmdk = createCmdkController({
    store,
    api,
    getCmdkHost: () => cmdkHost,
  });

  const canRefreshActiveViewOnRevert = () => {
    if (shellDestroyed || !shellMounted || !viewHost) return false;
    const st = store.getState();
    if (!st.auth?.authenticated || st.viewMode === 'replay') return false;
    if (st.modal?.open || st.drawer?.open || st.cmdkOpen || authPrompts.isLogoutOpen()) return false;
    if (viewDirty || Boolean(viewHost.firstChild?._sseBusy?.())) return false;
    if (typeof document !== 'undefined' && document.activeElement) {
      const ae = document.activeElement;
      const tag = String(ae.tagName || '').toUpperCase();
      if (tag === 'INPUT' || tag === 'TEXTAREA' || tag === 'SELECT') {
        const inView = typeof viewHost.contains === 'function' ? viewHost.contains(ae) : true;
        if (inView) return false;
      }
    }
    return true;
  };

  function buildCtx() {
    const st = store.getState();
    const hasTxBanner = (id) => {
      const tx = store.getState().txStatus;
      return tx?.tx_id === id && isTxPending(tx);
    };
    return { api, store, sse, viewState: routeViewState, board: extractBoardIdentity(st), hasTxBanner };
  }

  async function renderActiveView(force = false, { animate = true } = {}) {
    if (!viewHost) return;
    const st = store.getState();
    const viewKey = `${st.route.domain}/${st.route.subRoute}`;
    const routeTab = st.route?.tab || st.route?.initialTab || '';
    const key = routeTab ? `${viewKey}?tab=${routeTab}` : viewKey;
    viewHost.setAttribute('data-view', viewKey);
    if (!force && key === lastRenderRouteKey) return;
    const routeChanged = key !== lastRenderRouteKey;
    lastRenderRouteKey = key;
    if (routeChanged) {
      routeViewState = Object.create(null);
    }
    viewDirty = false;
    sse?.setTopics?.(topicsForRoute(st.route));
    const seq = ++renderSeq;
    if (viewEnterTimer) { clearTimeout(viewEnterTimer); viewEnterTimer = null; }
    for (const ch of viewHost.children || []) ch?._cleanup?.();
    clear(viewHost);
    viewHost.appendChild(h('div', { class: 'empty-box' }, '正在加载…'));
    const node = await renderDomainRoute(buildCtx(), st.route.domain, st.route.subRoute);
    if (seq !== renderSeq || shellDestroyed) {
      node?._cleanup?.();
      return;
    }
    clear(viewHost);
    if (node) {
      if (animate) {
        viewHost.setAttribute('data-enter', '');
        viewHost.appendChild(node);
        viewEnterTimer = setTimeout(() => {
          viewEnterTimer = null;
          if (seq === renderSeq && !shellDestroyed) viewHost.removeAttribute('data-enter');
        }, 620);
      } else {
        viewHost.removeAttribute?.('data-enter');
        viewHost.appendChild(node);
      }
    }
  }

  const txBanner = createTxBannerController({
    store,
    api,
    getBannerHost: () => bannerHost,
    isShellMounted,
    isShellDestroyed,
    canRefreshActiveViewOnRevert,
    renderActiveView,
  });

  function ensureShellDom() {
    if (shellMounted) return;
    authPrompts.clearLoginSubRef();
    rootEl.className = '';
    clear(rootEl);
    sidebarHost = h('aside', { class: 'wb-sidebar liquid-sidebar', 'aria-label': '主侧栏导航' });
    topbarHost = h('header', { class: 'wb-topbar liquid-pill stage-topbar' });
    bannerHost = h('div', { class: 'wb-banners' });
    subnavHost = h('nav', { class: 'wb-subnav-pills', 'aria-label': '子页面切换' });
    viewHost = h('main', { class: 'view-host page-body' });
    const markViewDirty = (ev) => {
      const t = ev?.target;
      if (!t) return;
      const tag = String(t.tagName || '').toUpperCase();
      if (tag !== 'INPUT' && tag !== 'TEXTAREA' && tag !== 'SELECT') return;
      const type = String(t.type || '').toLowerCase();
      const cls = String(t.className || '');
      if (type === 'search' || cls.includes('filter-input')) return;
      viewDirty = true;
    };
    viewHost.addEventListener?.('input', markViewDirty);
    viewHost.addEventListener?.('change', markViewDirty);
    viewHost.addEventListener?.('submit', () => { viewDirty = false; });
    const mainCol = h('div', { class: 'wb-main-col stage-col page-wrapper' }, topbarHost, bannerHost, subnavHost, viewHost);
    dockHost = h('nav', { class: 'wb-bottom-dock mobile-tabbar', 'aria-label': '底部导航' });
    veilHost = h('div', null);
    moreSheetHost = h('div', null);
    drawerHost = h('div', null);
    modalHost = h('div', null);
    logoutModalHost = h('div', null);
    cmdkHost = h('div', null);
    netAlertHost = h('div', { class: 'net-alert-stack', role: 'region', 'aria-label': '网络故障预警', 'aria-live': 'assertive' });
    toastHost = h('div', { class: 'toast-stack', 'aria-live': 'polite' });

    rootEl.appendChild(h('div', { class: 'wb-root page' }, sidebarHost, mainCol));
    rootEl.appendChild(dockHost);
    rootEl.appendChild(veilHost);
    rootEl.appendChild(moreSheetHost);
    rootEl.appendChild(drawerHost);
    rootEl.appendChild(modalHost);
    rootEl.appendChild(logoutModalHost);
    rootEl.appendChild(cmdkHost);
    rootEl.appendChild(netAlertHost);
    rootEl.appendChild(toastHost);
    shellMounted = true;
  }

  async function silentRefreshActiveView() {
    if (shellDestroyed || !shellMounted || !viewHost || silentRefreshInFlight) return;
    const st = store.getState();
    const activeNode = viewHost.firstChild;
    if (!activeNode || activeNode._handlesSse === true) return;
    if (st.livePaused || authPrompts.isLogoutOpen() || viewDirty || Boolean(activeNode._sseBusy?.()) || isUserBusyIn(viewHost, buildCtx())) return;

    const seq = renderSeq;
    const routeKey = lastRenderRouteKey;
    silentRefreshInFlight = true;
    try {
      const ctx = buildCtx();
      // A view loader can await imports. Only this render's reads may reuse the cache.
      ctx.api = { ...api, get: (path, opts) => api.get(path, { silentReuse: true, ...opts }) };
      const nextNode = await renderDomainRoute(ctx, st.route.domain, st.route.subRoute);
      ctx.api.get = api.get; // handlers retained by the mounted view are foreground reads
      if (
        shellDestroyed
        || seq !== renderSeq
        || routeKey !== lastRenderRouteKey
        || viewDirty
        || authPrompts.isLogoutOpen()
        || store.getState().livePaused
        || Boolean(viewHost.firstChild?._sseBusy?.())
        || isUserBusyIn(viewHost, buildCtx())
      ) {
        nextNode?._cleanup?.();
        return;
      }
      if (!nextNode) return;
      const hasInteractiveControl = (node) => {
        if (!node || node.nodeType !== 1) return false;
        const tag = String(node.tagName || '').toUpperCase();
        if (tag === 'FORM' || tag === 'INPUT' || tag === 'SELECT' || tag === 'TEXTAREA') return true;
        const kids = node.childNodes ? Array.from(node.childNodes) : (node.children || []);
        for (const k of kids) if (hasInteractiveControl(k)) return true;
        return false;
      };
      preserveUiState(viewHost, () => {
        const cur = viewHost.firstChild;
        const sameShell = Boolean(
          cur
          && cur.nodeType === 1
          && nextNode.nodeType === 1
          && cur.tagName === nextNode.tagName
          && (cur.namespaceURI || '') === (nextNode.namespaceURI || '')
          && typeof cur._cleanup !== 'function'
          && typeof nextNode._cleanup !== 'function'
        );
        if (sameShell && isSubtreeEqual(cur, nextNode)) {
          return;
        }
        if (sameShell && (nextNode._morphSafe === true || (!hasInteractiveControl(cur) && !hasInteractiveControl(nextNode)))) {
          morphNode(cur, nextNode);
          cur._handlesSse = nextNode._handlesSse;
          cur._sseBusy = nextNode._sseBusy;
          return;
        }
        // For mixed views containing legacy closure-bound forms alongside live telemetry cards:
        // morph changed non-form sibling cards in-place while leaving identical form cards untouched.
        if (sameShell) {
          const curKids = cur.childNodes ? Array.from(cur.childNodes) : (cur.children || []);
          const nextKids = nextNode.childNodes ? Array.from(nextNode.childNodes) : (nextNode.children || []);
          const canPatchNonFormSiblings = curKids.length === nextKids.length
            && curKids.every((ck, idx) => {
              const nk = nextKids[idx];
              if (!hasInteractiveControl(ck) && !hasInteractiveControl(nk)) return ck.nodeType === nk.nodeType && ck.tagName === nk.tagName;
              return isSubtreeEqual(ck, nk);
            });
          if (canPatchNonFormSiblings) {
            for (let i = 0; i < curKids.length; i += 1) {
              if (!hasInteractiveControl(curKids[i]) && !isSubtreeEqual(curKids[i], nextKids[i])) {
                morphNode(curKids[i], nextKids[i]);
              }
            }
            const prevBusy = cur._sseBusy;
            const nextBusy = nextNode._sseBusy;
            if (prevBusy || nextBusy) {
              cur._sseBusy = () => Boolean(prevBusy?.() || nextBusy?.());
            }
            return;
          }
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

  if (typeof sse?.onTopic === 'function') {
    sseTopicUnsub = sse.onTopic('*', (eventName, payload) => {
      if (shellDestroyed || !shellMounted || !payload || typeof payload !== 'object') return;
      const url = DELTA_PRIME_MAP[eventName];
      if (!url) return;
      const topicName = eventName.slice(0, -6);
      const activeTopics = typeof sse.getTopics === 'function' ? sse.getTopics() : topicsForRoute(store.getState().route);
      if (!Array.isArray(activeTopics) || !activeTopics.includes(topicName)) return;
      api?.primeCache?.(url, payload, 6000);
      silentRefreshActiveView();
    });
  }

  function onKeyDown(ev) {
    if ((ev.metaKey || ev.ctrlKey) && ev.key.toLowerCase() === 'k') {
      ev.preventDefault();
      if (store.getState().auth.authenticated) store.setCmdkOpen(!store.getState().cmdkOpen);
    } else if (ev.key === 'Escape') {
      const st = store.getState();
      if (authPrompts.isLogoutOpen() && !authPrompts.isLogoutBusy()) authPrompts.closeLogoutConfirmModal();
      else if (st.cmdkOpen) store.setCmdkOpen(false);
      else if (st.modal.open) store.closeModal();
      else if (st.drawer.open) store.closeDrawer();
      else if (st.mobileNavOpen) store.setMobileNav(false);
    }
  }

  function onResize() {
    topbar.syncCompactViewport();
    if (typeof window !== 'undefined' && window.innerWidth > 1120 && store.getState().mobileNavOpen) {
      store.setMobileNav(false);
    }
    const nextSheetMode = isMobileSheetViewport();
    if (nextSheetMode !== mobileSheetMode) {
      mobileSheetMode = nextSheetMode;
      if (shellMounted && store.getState().mobileNavOpen) sidebar.renderMoreSheet();
    }
  }

  const onOtaUpdated = (ev) => authPrompts.onOtaUpdated(ev);
  const onSetupDone = () => authPrompts.onSetupDone();
  const onDocVisibility = () => txBanner.onDocVisibility();

  if (typeof window !== 'undefined') {
    window.addEventListener('keydown', onKeyDown);
    window.addEventListener('ferro:ota-updated', onOtaUpdated);
    window.addEventListener('ferro:setup-done', onSetupDone);
    window.addEventListener('resize', onResize);
  }
  if (typeof document !== 'undefined' && typeof document.addEventListener === 'function') {
    document.addEventListener('visibilitychange', onDocVisibility);
  }

  const unsub = store.subscribe((st, changed) => {
    if (!st.auth.authenticated) {
      txBanner.resetOnLogout();
      cmdk.resetCache();
      overlays.resetOnLogout();
      authPrompts.resetOnLogout();
      if (st.cmdkOpen) store.setCmdkOpen(false);
      if (viewEnterTimer) { clearTimeout(viewEnterTimer); viewEnterTimer = null; }
      if (changed.includes('auth')) {
        if (shellMounted && viewHost) {
          for (const ch of viewHost.children || []) ch?._cleanup?.();
        }
        authPrompts.renderLoginScreen();
      } else if (changed.includes('health')) {
        authPrompts.syncLoginBoard(st);
      }
      return;
    }
    const wasUnmounted = !shellMounted;
    ensureShellDom();
    if (wasUnmounted || changed.some((k) => ['route', 'capabilities', 'mobileNavOpen', 'theme', 'auth'].includes(k))) {
      sidebar.renderSidebar();
    } else if (changed.some((k) => k === 'overview' || k === 'health')) {
      sidebar.patchSidebarLive(st);
    }
    if (wasUnmounted || changed.some((k) => ['route', 'theme', 'mobileNavOpen', 'auth', 'viewMode'].includes(k))) {
      topbar.renderTopbar();
    } else if (changed.includes('overview') || changed.includes('circuitVerdict')) {
      topbar.patchTopbarLive(st);
    }
    if (wasUnmounted || changed.some((k) => ['txStatus', 'viewMode', 'replayFrame'].includes(k))) txBanner.renderBanners();
    if (wasUnmounted || changed.includes('drawer')) overlays.renderDrawer();
    if (wasUnmounted || changed.includes('modal')) overlays.renderModal();
    if (wasUnmounted || changed.includes('cmdkOpen')) cmdk.renderCmdk();
    if (wasUnmounted || changed.some((k) => ['networkAlerts', 'overview', 'viewMode'].includes(k))) overlays.renderNetworkAlerts();
    if (wasUnmounted || changed.includes('toasts')) overlays.renderToasts();
    if (wasUnmounted || changed.includes('route')) {
      renderActiveView(true);
    }
    if (wasUnmounted || changed.includes('auth')) {
      authPrompts.probeSetupStatus();
      authPrompts.probePasswordStatus();
      authPrompts.scheduleOtaProbe();
    }
  });

  if (store.getState().auth.authenticated) {
    ensureShellDom();
    sidebar.renderSidebar();
    topbar.renderTopbar();
    txBanner.renderBanners();
    overlays.renderNetworkAlerts();
    renderActiveView(true);
    authPrompts.probeSetupStatus();
    authPrompts.probePasswordStatus();
    authPrompts.scheduleOtaProbe();
  } else if (store.getState().auth.checked) {
    authPrompts.renderLoginScreen();
  }

  return {
    refreshView: () => renderActiveView(true),
    openLogoutConfirm: () => authPrompts.openLogoutConfirmModal(),
    destroy: () => {
      shellDestroyed = true;
      authPrompts.destroy();
      if (viewEnterTimer) { clearTimeout(viewEnterTimer); viewEnterTimer = null; }
      if (sseTopicUnsub) { sseTopicUnsub(); sseTopicUnsub = null; }
      unsub();
      if (viewHost) for (const ch of viewHost.children || []) ch?._cleanup?.();
      txBanner.destroy();
      if (typeof window !== 'undefined') {
        window.removeEventListener('keydown', onKeyDown);
        window.removeEventListener('ferro:ota-updated', onOtaUpdated);
        window.removeEventListener('ferro:setup-done', onSetupDone);
        window.removeEventListener('resize', onResize);
      }
      if (typeof document !== 'undefined' && typeof document.removeEventListener === 'function') {
        document.removeEventListener('visibilitychange', onDocVisibility);
      }
    },
  };
}
