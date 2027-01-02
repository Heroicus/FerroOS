// SPDX-License-Identifier: GPL-2.0-only
// Regression tests for Worker D Full-Stack Frontend Fixes:
//  1. app-shell tablet (821-1120px) sidebar inert isolation
//  2. txModalHost top-level mount outside pageShellEl, z-index: 105, auth prompt suppression, TX change summary
//  3. mobile-dock active-domain .wb-more-tile dirty-leave guard
//  4. wireless legacy htmode preservation, country-sync isolation, online recovery, MLO dirty status refresh
//  5. dom-morph __ferroLive updates (findRecords, renderAlert autoDismissMs, fttr-batch-bar, iface-limits)
//  6. power-cpu/save, ipsec-card, ferro-gate validators/error reloads, storage paths, services-panel oneshot & ferro-apid restart

import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

import { createStore } from '../src/lib/store.js';
import { createApiClient, isTxPending } from '../src/lib/api.js';
import { morphNode, renderAlert } from '../src/lib/ui-kit.js';
import { mountAppShell } from '../src/shell/app-shell.js';
import { createMobileNavController } from '../src/shell/mobile-dock.js';
import { resolveBandHtmode, parseWorkModeAndWidth } from '../src/views/wireless/radios-helpers.js';
import { renderRadiosTab } from '../src/views/wireless/radios.js';
import { renderFttrBatchToolbar } from '../src/views/wireless/fttr-batch-bar.js';
import { findRecords } from '../src/views/services/common.js';
import { validateSiteForm } from '../src/views/services/ferro-gate-proxy.js';
import { validateStunForm } from '../src/views/services/ferro-gate-stun.js';
import { renderUnifiedPowerPanel } from '../src/views/system/power-save.js';
import { openIpsecGwModal } from '../src/views/security/ipsec-card.js';
import { svcPanel } from '../src/views/system/services-panel.js';
import { renderIfaceLimitsPanel } from '../src/views/traffic/iface-limits.js';
import { renderStorage } from '../src/views/services/storage.js';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const WEB_ROOT = path.resolve(__dirname, '..');

function installMiniDom({ innerWidth = 1280 } = {}) {
  const prevDoc = globalThis.document;
  const prevWin = globalThis.window;
  const prevFetch = globalThis.fetch;

  const docListeners = Object.create(null);
  const winListeners = Object.create(null);

  function matchSimpleSel(node, sel) {
    if (!node || node.nodeType !== 1) return false;
    if (sel === 'tbody > tr') {
      return node.tagName === 'TR' && node.parentNode?.tagName === 'TBODY';
    }
    if (sel === 'article.svc-card') {
      return node.tagName === 'ARTICLE' && String(node.className || '').split(/\s+/).includes('svc-card');
    }
    if (sel.startsWith('.')) {
      return String(node.className || '').split(/\s+/).includes(sel.slice(1));
    }
    return node.tagName === sel.toUpperCase();
  }

  function makeClassList(node) {
    return {
      toggle(cls, force) {
        const set = new Set(String(node.className || '').split(/\s+/).filter(Boolean));
        const want = force !== undefined ? Boolean(force) : !set.has(cls);
        if (want) set.add(cls);
        else set.delete(cls);
        node.className = [...set].join(' ');
        return want;
      },
      contains(cls) {
        return String(node.className || '').split(/\s+/).includes(cls);
      },
    };
  }

  function makeNode(tag) {
    const node = {
      nodeType: 1,
      tagName: String(tag).toUpperCase(),
      attrs: Object.create(null),
      style: Object.create(null),
      dataset: Object.create(null),
      children: [],
      listeners: Object.create(null),
      className: '',
      textContent: '',
      value: '',
      title: '',
      checked: false,
      disabled: false,
      hidden: false,
      inert: false,
      isConnected: true,
      parentNode: null,
      get firstChild() { return this.children[0] || null; },
      get childNodes() { return this.children; },
      get childElementCount() { return this.children.length; },
      get options() { return this.children.filter((c) => c.tagName === 'OPTION'); },
      get attributes() {
        return Object.entries(this.attrs).map(([name, value]) => ({ name, value }));
      },
      setAttribute(k, v) {
        const sv = String(v);
        this.attrs[k] = sv;
        if (k === 'value') this.value = sv;
        if (k === 'class') this.className = sv;
        if (k === 'title') this.title = sv;
        if (k === 'inert') this.inert = true;
        if (k === 'data-search-index') this.dataset.searchIndex = sv;
      },
      getAttribute(k) { return Object.hasOwn(this.attrs, k) ? this.attrs[k] : null; },
      hasAttribute(k) { return Object.hasOwn(this.attrs, k); },
      removeAttribute(k) {
        delete this.attrs[k];
        if (k === 'inert') this.inert = false;
      },
      appendChild(c) {
        if (!c) return c;
        if (c.parentNode) c.parentNode.removeChild(c);
        c.parentNode = this;
        c.isConnected = this.isConnected;
        this.children.push(c);
        return c;
      },
      removeChild(c) {
        const i = this.children.indexOf(c);
        if (i >= 0) {
          this.children.splice(i, 1);
          c.parentNode = null;
        }
        return c;
      },
      replaceChild(next, old) {
        const i = this.children.indexOf(old);
        if (i >= 0) {
          if (next.parentNode) next.parentNode.removeChild(next);
          old.parentNode = null;
          next.parentNode = this;
          this.children[i] = next;
        }
        return old;
      },
      insertBefore(n, ref) {
        const curIdx = this.children.indexOf(n);
        if (curIdx >= 0) this.children.splice(curIdx, 1);
        const idx = ref ? this.children.indexOf(ref) : -1;
        n.parentNode = this;
        if (idx >= 0) this.children.splice(idx, 0, n);
        else this.children.push(n);
        return n;
      },
      remove() {
        this.isConnected = false;
        this.parentNode?.removeChild(this);
      },
      addEventListener(ev, fn) {
        (this.listeners[ev] ||= []).push(fn);
      },
      removeEventListener(ev, fn) {
        const arr = this.listeners[ev];
        if (!arr) return;
        const i = arr.indexOf(fn);
        if (i >= 0) arr.splice(i, 1);
      },
      async dispatch(ev, extra = {}) {
        let propagationStopped = false;
        const event = {
          type: ev,
          target: this,
          currentTarget: this,
          defaultPrevented: false,
          preventDefault() { this.defaultPrevented = true; },
          stopPropagation() { propagationStopped = true; },
          ...extra,
        };
        let cur = this;
        const bubble = ev === 'input' || ev === 'change';
        while (cur && !propagationStopped) {
          event.currentTarget = cur;
          for (const fn of [...(cur.listeners?.[ev] || [])]) {
            await fn(event);
          }
          cur = bubble ? cur.parentNode : null;
        }
        return event;
      },
      async click() {
        if (this.disabled) return;
        await this.dispatch('click');
        if (this.attrs?.type === 'submit') {
          let cur = this.parentNode;
          while (cur && cur.tagName !== 'FORM') cur = cur.parentNode;
          if (cur) await cur.dispatch('submit');
        }
      },
      contains(target) {
        if (target === this) return true;
        return this.children.some((c) => c.contains?.(target));
      },
      querySelectorAll(sel) {
        const parts = String(sel).split(',').map((s) => s.trim()).filter(Boolean);
        const out = [];
        walk(this, (n) => {
          if (n !== this && parts.some((p) => matchSimpleSel(n, p))) out.push(n);
        });
        return out;
      },
      querySelector(sel) {
        return this.querySelectorAll(sel)[0] || null;
      },
      focus() {},
    };
    node.classList = makeClassList(node);
    return node;
  }

  function walk(node, fn) {
    if (!node || typeof node !== 'object') return;
    fn(node);
    for (const c of node.children || []) walk(c, fn);
  }
  function findAll(root, pred) {
    const out = [];
    walk(root, (n) => { if (pred(n)) out.push(n); });
    return out;
  }
  function collectText(node) {
    if (!node) return '';
    if (node.nodeType === 3) return node.textContent || '';
    return `${node.textContent || ''} ${(node.children || []).map(collectText).join(' ')}`.trim();
  }

  const docEl = makeNode('html');
  globalThis.document = {
    body: makeNode('body'),
    documentElement: docEl,
    activeElement: null,
    visibilityState: 'visible',
    addEventListener(ev, fn) { (docListeners[ev] ||= []).push(fn); },
    removeEventListener(ev, fn) {
      const a = docListeners[ev];
      if (!a) return;
      const i = a.indexOf(fn);
      if (i >= 0) a.splice(i, 1);
    },
    createElement: (t) => makeNode(t),
    createElementNS: (_ns, t) => makeNode(t),
    createTextNode: (t) => ({ nodeType: 3, textContent: String(t ?? ''), remove() { this.parentNode?.removeChild(this); } }),
    querySelector: () => null,
  };

  globalThis.window = {
    innerWidth,
    location: { hash: '' },
    history: { replaceState() {} },
    addEventListener(ev, fn) { (winListeners[ev] ||= []).push(fn); },
    removeEventListener(ev, fn) {
      const a = winListeners[ev];
      if (!a) return;
      const i = a.indexOf(fn);
      if (i >= 0) a.splice(i, 1);
    },
    dispatchEvent(ev) {
      const t = ev?.type;
      for (const fn of [...(winListeners[t] || [])]) fn(ev);
    },
  };

  const flushMicrotasks = async (n = 16) => {
    for (let i = 0; i < n; i += 1) await Promise.resolve();
  };

  return {
    makeNode,
    findAll,
    collectText,
    docEl,
    winListeners,
    flushMicrotasks,
    setFetch: (fn) => { globalThis.fetch = fn; },
    restore() {
      globalThis.document = prevDoc;
      globalThis.window = prevWin;
      globalThis.fetch = prevFetch;
    },
  };
}

test('1. [P0] app-shell tablet sidebar (821px-1120px) sets inert ONLY on mainCol and dockHost, never sidebarHost', async () => {
  const dom = installMiniDom({ innerWidth: 960 });
  try {
    const store = createStore({
      auth: { checked: true, authenticated: true, username: 'root', csrfToken: 'c1', error: '' },
      mobileNavOpen: false,
    });
    store.bindHooks({ refreshTxStatus: async () => null, navigate: () => {}, refreshOverview: async () => ({}) });
    const root = dom.makeNode('div');
    const shell = mountAppShell({
      rootEl: root,
      store,
      api: { isReplayMode: () => false, get: async () => ({}), post: async () => ({ ok: true }), authStatus: async () => ({ password_empty: false }) },
    });
    try {
      await dom.flushMicrotasks(20);
      const pageShell = dom.findAll(root, (n) => String(n.className).includes('wb-root'))[0];
      const sidebarHost = dom.findAll(root, (n) => String(n.className).includes('wb-sidebar'))[0];
      const mainCol = dom.findAll(root, (n) => String(n.className).includes('wb-main-col'))[0];
      const dockHost = dom.findAll(root, (n) => String(n.className).includes('wb-bottom-dock'))[0];

      assert.equal(pageShell.inert, false);
      assert.equal(sidebarHost.inert, false);
      assert.equal(mainCol.inert, false);

      // Tablet drawer open at 960px: sidebarHost MUST remain interactive (non-inert)!
      store.setMobileNav(true);
      await dom.flushMicrotasks(12);
      assert.equal(pageShell.inert, false, 'pageShell must NOT become inert at tablet 960px');
      assert.equal(sidebarHost.inert, false, 'sidebarHost must stay clickable at tablet 960px');
      assert.equal(mainCol.inert, true, 'mainCol must be inert while tablet sidebar is open');
      assert.equal(dockHost.inert, true, 'dockHost must be inert while tablet sidebar is open');

      // Closing restores clean state
      store.setMobileNav(false);
      await dom.flushMicrotasks(12);
      assert.equal(mainCol.inert, false);
      assert.equal(dockHost.inert, false);
    } finally {
      shell.destroy();
    }
  } finally {
    dom.restore();
  }
});

test('2. [P0/P1] txModalHost top-level mount outside pageShell, z-index 105, auth prompt guard & rich TX change summary', async () => {
  const dom = installMiniDom({ innerWidth: 1280 });
  try {
    const bannersCss = fs.readFileSync(path.join(WEB_ROOT, 'src/styles/shell/banners.css'), 'utf8');
    const overlaysCss = fs.readFileSync(path.join(WEB_ROOT, 'src/styles/shell/overlays.css'), 'utf8');
    const txZ = Number(bannersCss.match(/\.tx-modal-backdrop\s*\{[^}]*z-index:\s*(\d+)/)[1]);
    const modalZ = Number(overlaysCss.match(/\.modal-backdrop\s*\{[^}]*z-index:\s*(\d+)/g).pop().match(/(\d+)/)[1]);
    const toastZ = Number(overlaysCss.match(/\.toast-stack\s*\{[^}]*z-index:\s*(\d+)/)[1]);
    assert.equal(txZ, 105);
    assert.ok(txZ > modalZ && txZ < toastZ, `tx-modal-backdrop (${txZ}) must sit above modal (${modalZ}) and below toast (${toastZ})`);

    // API TX normalizer preserves describeTxMutation instead of raw "success" message + extracts redacted changed_keys
    const apiStore = createStore({ auth: { checked: true, authenticated: true, username: 'root', csrfToken: 't1', error: '' } });
    dom.setFetch(async () => ({
      ok: true,
      status: 200,
      headers: { get: () => 'application/json' },
      text: async () => JSON.stringify({
        ok: true,
        pending: true,
        tx_id: 'tx-net-99',
        message: 'success',
        domains: ['ipsec_gw'],
        files: ['/etc/config/ipsec_gw', '/etc/config/dhcp'],
      }),
    }));
    const apiClient = createApiClient({ store: apiStore });
    await apiClient.post('/api/security/ipsec-gw', {
      action: 'save',
      remote_v4: '198.51.100.10',
      psk: 'TopSecretKey123',
      password: 'SecretPassword',
      overseas_dns: '8.8.8.8',
    });
    const stTx = apiStore.getState().txStatus;
    assert.equal(isTxPending(stTx), true);
    assert.notEqual(stTx.message, 'success', 'pending TX must not copy top-level success message');
    assert.ok(stTx.summary.includes('IPsec'), `expected describeTxMutation summary, got: ${stTx.summary}`);
    assert.ok(stTx.changed_keys.includes('remote_v4') && stTx.changed_keys.includes('overseas_dns'));
    assert.equal(stTx.changed_keys.includes('action'), false);
    assert.equal(stTx.changed_keys.includes('psk'), false);
    assert.equal(stTx.changed_keys.includes('password'), false);

    // Mount shell with active pending TX + passwordEmpty + modal open -> txModalHost is outside pageShell, modal gets inert, set-password deferred
    const shellStore = createStore({
      auth: { checked: true, authenticated: true, username: 'root', csrfToken: 't1', error: '' },
      txStatus: stTx,
      modal: { open: true, title: 'Other Modal', content: dom.makeNode('div'), footer: null },
    });
    shellStore.bindHooks({ refreshTxStatus: async () => null, navigate: () => {}, refreshOverview: async () => ({}) });
    const root = dom.makeNode('div');
    const shell = mountAppShell({
      rootEl: root,
      store: shellStore,
      api: {
        isReplayMode: () => false,
        get: async (url) => (url === '/api/system/ota' ? { update_available: true, latest_version: '6.7.0' } : { setup_completed: true }),
        post: async () => ({ ok: true }),
        authStatus: async () => ({ password_empty: true }),
      },
    });
    try {
      await dom.flushMicrotasks(24);
      const pageShell = dom.findAll(root, (n) => String(n.className).includes('wb-root'))[0];
      const txHost = dom.findAll(root, (n) => String(n.className).includes('wb-tx-modal'))[0];
      const modalHostEl = pageShell.parentNode.children[5]; // modalHost
      assert.ok(txHost && !pageShell.contains(txHost), 'txModalHost must be outside pageShellEl');
      assert.equal(dom.findAll(txHost, (n) => n.className === 'tx-banner').length, 1);
      assert.equal(pageShell.inert, true);
      assert.equal(modalHostEl.inert, true, 'regular modalHost must be marked inert while TX pending');
      assert.equal(dom.docEl.classList.contains('is-overlay-open'), true, 'background scroll locked while TX pending');
      assert.equal(shellStore.getState().modal.title, 'Other Modal', 'password_empty must NOT clobber open modal or fire while TX pending');

      const txListText = dom.collectText(dom.findAll(txHost, (n) => n.className === 'tx-change-list')[0]);
      assert.ok(txListText.includes('ipsec_gw') && txListText.includes('dhcp'), `files must render in .tx-change-list: ${txListText}`);
    } finally {
      shell.destroy();
    }
  } finally {
    dom.restore();
  }
});

test('3. [P2] mobile-dock active-domain .wb-more-tile click routes through guardDirtyLeave', async () => {
  const dom = installMiniDom({ innerWidth: 390 });
  try {
    const store = createStore({
      auth: { checked: true, authenticated: true, username: 'root', csrfToken: 'c1', error: '' },
      route: { domain: 'wireless', subRoute: 'mesh', hash: '#wireless/mesh' },
      mobileNavOpen: true,
    });
    const navs = [];
    let guardCalls = 0;
    let allowProceed = false;
    store.bindHooks({ navigate: (t) => navs.push(t) });
    const moreSheetHost = dom.makeNode('div');
    const subnavHost = dom.makeNode('nav');
    const dockHost = dom.makeNode('nav');
    const ctrl = createMobileNavController({
      store,
      getHosts: () => ({ moreSheetHost, subnavHost, dockHost }),
      openLogoutConfirmModal: () => {},
      guardDirtyLeave: (fn) => {
        guardCalls += 1;
        if (allowProceed) fn();
        return allowProceed;
      },
    });
    ctrl.renderMoreSheet(store.getState());
    const activeTile = dom.findAll(moreSheetHost, (n) => String(n.className).includes('wb-more-tile') && String(n.className).includes('active'))[0];
    assert.ok(activeTile);
    await activeTile.click();
    assert.equal(guardCalls, 1);
    assert.equal(navs.length, 0, 'blocked by dirty guard must NOT navigate or close drawer silently');
    allowProceed = true;
    await activeTile.click();
    assert.equal(guardCalls, 2);
    assert.equal(navs.length, 1);
  } finally {
    dom.restore();
  }
});

test('4. [P1] radios-helpers legacy htmode preservation, band dirty isolation, online recovery & MLO live badge update', async () => {
  const dom = installMiniDom({ innerWidth: 1280 });
  try {
    assert.deepEqual(parseWorkModeAndWidth('NOHT', '2g'), { mode: 'HT', width: 20 });
    assert.equal(resolveBandHtmode({ rawHtmode: 'NOHT', mode: 'HT', width: 20, band: '2g', touched: false }), 'NOHT');
    assert.equal(resolveBandHtmode({ rawHtmode: 'HT40+', mode: 'HT', width: 40, band: '5g', touched: false }), 'HT40+');
    assert.equal(resolveBandHtmode({ rawHtmode: 'HT40-', mode: 'HT', width: 40, band: '2g', touched: false }), 'HT40-');
    assert.equal(resolveBandHtmode({ rawHtmode: 'NOHT', mode: 'HT', width: 20, band: '2g', touched: true }), 'HT20');

    // Legacy NOHT + HT40+ preserved when only editing txpower / submitting band form, and sibling country sync doesn't leave permanent dirty
    const bandPosts = [];
    let failFirstGet = false;
    const bandResp = {
      radios: [
        { name: 'radio0', band: '5g', channel: '36', htmode: 'HT40+', country: 'CN', txpower: '20', ap_enabled: true },
        { name: 'radio1', band: '2g', channel: '6', htmode: 'NOHT', country: 'CN', txpower: '18', ap_enabled: true },
      ],
      wifi7_live: { mlo: { supported: true, managed: false, configured: false, active: false, can_enable: true, required_confirmations: [] } },
    };
    const storeBand = createStore();
    let bandView = null;
    let mloView = null;
    try {
      bandView = await renderRadiosTab({
        store: storeBand,
        api: {
          isReplayMode: () => false,
          get: async (url) => {
            if (url === '/api/wireless/radios') {
              if (failFirstGet) throw new Error('rebooting wifi');
              return bandResp;
            }
            if (url === '/api/wireless/ssids') {
              return { ssids: [
                { uci_section: 'ap5', name: 'ap5', device: 'radio0', ssid: 'S5', encryption: 'sae-mixed', has_key: true, ap_enabled: true, is_primary: true },
                { uci_section: 'ap2', name: 'ap2', device: 'radio1', ssid: 'S2', encryption: 'sae-mixed', has_key: true, ap_enabled: true, is_primary: true },
              ] };
            }
            return { ieee80211r: false };
          },
          post: async (_u, body) => { bandPosts.push(body); return { ok: true, pending: false }; },
        },
      });
      const forms = dom.findAll(bandView, (n) => n.tagName === 'FORM');
      assert.equal(forms.length, 2);
      // Change 5G country -> syncs 2G without blocking 5G save; submit 5G -> preserves HT40+
      const ctry5 = dom.findAll(forms[0], (n) => n.tagName === 'SELECT')[1];
      ctry5.value = 'PA';
      await ctry5.dispatch('change');
      await forms[0].dispatch('submit');
      assert.equal(bandPosts[0].htmode, 'HT40+', 'untouched HT40+ must be preserved on submit');
      assert.equal(bandPosts[0].country, 'PA');
      // Submit 2G -> preserves NOHT
      await forms[1].dispatch('submit');
      assert.equal(bandPosts[1].htmode, 'NOHT', 'untouched NOHT must be preserved on submit');

      // MLO dirty keeps typed SSID intact while updating status badge & omitting unchanged hidden/disabled/encryption on pure country edit
      const mloPosts = [];
      let mloActiveNow = false;
      mloView = await renderRadiosTab({
        store: createStore(),
        api: {
          isReplayMode: () => false,
          get: async (url) => {
            if (url === '/api/wireless/radios') {
              if (failFirstGet) throw new Error('temporary network hiccup');
              return {
                radios: [
                  { name: 'radio0', band: '2g', channel: '6', htmode: 'EHT40', country: 'CN', txpower: 'auto', ap_enabled: true },
                  { name: 'radio1', band: '5g', channel: '36', htmode: 'EHT160', country: 'CN', txpower: 'auto', ap_enabled: true },
                ],
                wifi7_live: {
                  mlo: {
                    supported: true, managed: true, configured: true, active: mloActiveNow, pending: false,
                    dfs_cac: !mloActiveNow, links: mloActiveNow ? 2 : 1, can_disable: true, ifname: 'zte-mld0',
                    ssid: 'HomeMLO', encryption: 'sae-mixed',
                  },
                },
              };
            }
            if (url === '/api/wireless/ssids') {
              return { ssids: [{ uci_section: 'zte_wifi7_mlo', name: 'zte_wifi7_mlo', device: 'radio0,radio1', ssid: 'HomeMLO', encryption: 'sae-mixed', has_key: true, mlo: true, hidden: false, disabled: false }] };
            }
            return {};
          },
          post: async (_u, body) => { mloPosts.push(body); return { ok: true, pending: false }; },
        },
      });
      const mloForm = dom.findAll(mloView, (n) => n.tagName === 'FORM')[0];
      const mloCtry = dom.findAll(mloForm, (n) => n.tagName === 'SELECT')[1];
      mloCtry.value = 'PA';
      await mloCtry.dispatch('change');
      // While dirty.has('mlo'), trigger online recovery -> badge MUST update while keeping country='PA' untouched!
      mloActiveNow = true;
      globalThis.window.dispatchEvent({ type: 'online' });
      await dom.flushMicrotasks(24);
      const badgeEl = dom.findAll(mloView, (n) => n.getAttribute?.('data-key') === 'mlo-status-badge')[0];
      assert.ok(dom.collectText(badgeEl).includes('MLO 双频合一已启用'), 'MLO badge must update even while form is dirty');
      assert.equal(mloCtry.value, 'PA', 'dirty MLO country selection must NOT be overwritten');

      await mloForm.dispatch('submit');
      assert.equal(mloPosts[0].country, 'PA');
      assert.equal('hidden' in mloPosts[0], false, 'pure RF/country edit must omit unchanged hidden');
      assert.equal('disabled' in mloPosts[0], false, 'pure RF/country edit must omit unchanged disabled');
      assert.equal('encryption' in mloPosts[0], false, 'pure RF/country edit must omit unchanged encryption');
    } finally {
      bandView?._cleanup?.();
      mloView?._cleanup?.();
    }
  } finally {
    dom.restore();
  }
});

test('5. [P1] findRecords queries live morphed DOM and updates morphed query/count', async () => {
  const dom = installMiniDom();
  try {
    const state = {};
    const makeList = (names) => {
      const box = dom.makeNode('div');
      box.setAttribute('data-key', 'cards');
      for (const nm of names) {
        const art = dom.makeNode('article');
        art.className = 'svc-card';
        art.setAttribute('data-key', nm);
        art.textContent = nm;
        box.appendChild(art);
      }
      return box;
    };
    const v1 = findRecords(makeList(['alpha', 'beta']), '搜索', state, 'q');
    const v2 = findRecords(makeList(['alpha', 'gamma', 'delta']), '搜索', state, 'q');
    morphNode(v1, v2);
    const qInput = dom.findAll(v1, (n) => n.tagName === 'INPUT')[0];
    const countSpan = dom.findAll(v1, (n) => n.tagName === 'SPAN' && n.className === 'mono')[0];
    qInput.value = 'gamma';
    await qInput.dispatch('input');
    assert.equal(countSpan.textContent, '1 / 3');
    const visible = dom.findAll(v1, (n) => n.tagName === 'ARTICLE' && !n.hidden).map((n) => n.textContent);
    assert.deepEqual(visible, ['gamma']);

    // renderAlert autoDismissMs removes live morphed node cleanly
    const host = dom.makeNode('div');
    const a1 = renderAlert('info', 'T', 'B', { autoDismissMs: 20 });
    const a2 = renderAlert('info', 'T', 'B');
    host.appendChild(a1);
    morphNode(host, (() => { const d = dom.makeNode('div'); d.appendChild(a2); return d; })());
    await new Promise((r) => setTimeout(r, 40));
    assert.equal(host.children.length, 0, 'morphed alert autoDismissMs must remove live target node');

    // iface-limits keeps morph live targets usable
    const limEl = await renderIfaceLimitsPanel({
      store: createStore(),
      api: {
        isReplayMode: () => false,
        get: async () => ({
          max_mbps: 1000,
          items: [{ ifname: 'lan1', label: 'LAN1', type: 'lan', enabled: false, down_mbps: 0, up_mbps: 0 }],
        }),
      },
    });
    assert.ok(dom.findAll(limEl, (n) => n.tagName === 'INPUT').length >= 3);

    // fttr-batch-bar renders cleanly with empty/active selection
    const fttrBar = renderFttrBatchToolbar({ store: createStore(), api: {} }, {
      onus: [{ onu_id: 1, online: true }],
      selectedIds: new Set([1]),
    });
    assert.ok(dom.collectText(fttrBar).includes('已选 1 / 1'));
  } finally {
    dom.restore();
  }
});

test('6. [P1/P2] power-cpu ceiling/disabled, ipsec-card ipv4+toggles, gate validators, storage path, services oneshot', async () => {
  const dom = installMiniDom();
  try {
    // Power CPU supports >1200 MHz when backend safe_max_khz > 1200000, and disables when cpufreq_supported === false
    const panelHi = renderUnifiedPowerPanel({ store: createStore(), api: { isReplayMode: () => false } }, {
      general: { cpufreq: { safe_max_khz: 1500000, available_freqs_khz: [500000, 1200000, 1500000], available_governors: ['schedutil', 'userspace'] } },
      powerData: { config: {}, live: {}, capabilities: { cpufreq_supported: true } },
    });
    assert.ok(dom.collectText(panelHi.el).includes('1500 MHz'));

    const panelNoCf = renderUnifiedPowerPanel({ store: createStore(), api: { isReplayMode: () => false } }, {
      general: { cpufreq: { available_freqs_khz: [1000000] } },
      powerData: { config: {}, live: {}, capabilities: { cpufreq_supported: false } },
    });
    const cfSelects = dom.findAll(panelNoCf.el, (n) => n.tagName === 'SELECT');
    assert.ok(cfSelects.length > 0 && cfSelects.every((s) => s.disabled), 'cpufreq selects must disable when cpufreq_supported=false');

    // IPsec modal validates remote IPv4, overseas_dns IP list, exposes force_overseas_ipv4 + block_dot
    const ipStore = createStore();
    const toasts = [];
    ipStore.toast = (m) => toasts.push(m);
    const ipPosts = [];
    openIpsecGwModal({ store: ipStore, api: { isReplayMode: () => false, post: async (_u, b) => { ipPosts.push(b); return { ok: true }; } } }, { route_mode: 'split', overseas_dns: '8.8.8.8', force_overseas_ipv4: true, block_dot: false }, async () => {});
    const ipModal = ipStore.getState().modal;
    assert.ok(dom.collectText(ipModal.content).includes('远端服务器 IPv4'));
    const ins = dom.findAll(ipModal.content, (n) => n.tagName === 'INPUT');
    const rv4In = ins.find((n) => n.attrs?.placeholder?.includes('IPv4'));
    const osDnsIn = ins.find((n) => n.attrs?.placeholder?.includes('8.8.8.8'));
    rv4In.value = 'not-an-ip';
    await dom.findAll(ipModal.footer, (n) => n.tagName === 'BUTTON' && dom.collectText(n).includes('保存配置'))[0].click();
    assert.equal(ipPosts.length, 0);
    assert.ok(toasts.at(-1).includes('有效 IPv4'));
    rv4In.value = '203.0.113.9';
    osDnsIn.value = 'bad-dns!';
    await dom.findAll(ipModal.footer, (n) => n.tagName === 'BUTTON' && dom.collectText(n).includes('保存配置'))[0].click();
    assert.equal(ipPosts.length, 0);
    osDnsIn.value = '8.8.4.4, 2001:4860:4860::8888';
    await dom.findAll(ipModal.footer, (n) => n.tagName === 'BUTTON' && dom.collectText(n).includes('保存配置'))[0].click();
    assert.equal(ipPosts.length, 1);
    assert.equal(ipPosts[0].force_overseas_ipv4, true);
    assert.equal(ipPosts[0].block_dot, false);

    // Gate proxy empty listener_id & STUN [IPv6]:port
    assert.equal(validateSiteForm({ id: 's1', listener_id: '', domains: 'a.example.com', mode: 'proxy', upstreams: 'http://127.0.0.1:80' }), '请先创建至少一个监听器');
    assert.equal(validateStunForm({ id: 'st1', listen_port: 10000, target_addr: '::1', target_port: 8443, stun_server: '[2001:db8::1]:3478', keepalive_sec: 25 }), null);

    // Services panel renders oneshot cleanly & handles ferro-apid self-restart
    const svcToasts = [];
    const sStore = createStore();
    sStore.toast = (m) => svcToasts.push(m);
    const sView = await svcPanel({
      store: sStore,
      api: {
        isReplayMode: () => false,
        get: async () => ({ services: [
          { name: 'ferro-led', enabled: true, oneshot: true },
          { name: 'ferro-apid', enabled: true, running: true, protected_core: true },
        ] }),
        post: async () => { throw new Error('connection closed during restart'); },
      },
    }, async () => {}, {});
    const sText = dom.collectText(sView);
    assert.ok(sText.includes('一次性任务') && sText.includes('立即执行'));
    const restartBtn = dom.findAll(sView, (n) => n.tagName === 'BUTTON' && dom.collectText(n).trim() === '重启')[0];
    await restartBtn.click();
    assert.ok(svcToasts.some((m) => m.includes('等待重新连接')), `ferro-apid restart must trigger reconnect flow: ${JSON.stringify(svcToasts)}`);
    sView._cleanup?.();

    // Storage validates allowed mount roots
    const stStore = createStore();
    const stToasts = [];
    stStore.toast = (m) => stToasts.push(m);
    const stView = await renderStorage({
      store: stStore,
      api: {
        isReplayMode: () => false,
        get: async () => ({ ksmbd: { enabled: false, shares: [] }, disks: [], mounts: [], cifs: [] }),
        post: async () => ({ ok: true }),
      },
    }, async () => {}, {});
    const addShareBtn = dom.findAll(stView, (n) => n.tagName === 'BUTTON' && dom.collectText(n).includes('+ 添加共享目录'))[0];
    await addShareBtn.click();
    const shModal = stStore.getState().modal;
    const shInputs = dom.findAll(shModal.content, (n) => n.tagName === 'INPUT');
    shInputs[0].value = 'etc_leak';
    shInputs[1].value = '/etc/config';
    await dom.findAll(shModal.footer, (n) => n.tagName === 'BUTTON' && dom.collectText(n).includes('添加共享'))[0].click();
    assert.ok(stToasts.at(-1).includes('/mnt'));
  } finally {
    dom.restore();
  }
});
