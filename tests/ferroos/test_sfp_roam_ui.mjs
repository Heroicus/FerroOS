// SPDX-License-Identifier: GPL-2.0-only
// Regression tests for Issue #18 (SFP/LAN1 morph-closure, pending_confirm toast,
// 409 TX_RELOADING auto-retry, init.d eth allowlist, present=1 copy) and
// Issue #20 Part B (roaming SSE morph stability, 180s DFS TX timer & SSE reconnect recovery).

import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

import { createStore } from '../../package/ferro/ferro-web/src/lib/store.js';
import { ApiError } from '../../package/ferro/ferro-web/src/lib/api.js';
import { createSseClient } from '../../package/ferro/ferro-web/src/lib/sse.js';
import { patchChildren } from '../../package/ferro/ferro-web/src/lib/dom-morph.js';
import { ALL_SFP_MODES } from '../../package/ferro/ferro-web/src/views/wan/common.js';
import { renderInterfacesTab } from '../../package/ferro/ferro-web/src/views/wan/interfaces.js';
import { renderSfpCard } from '../../package/ferro/ferro-web/src/views/wan/interfaces-devices.js';
import { createTxBannerController } from '../../package/ferro/ferro-web/src/shell/tx-banner.js';
import { createTxTimerMachine } from '../../package/ferro/ferro-web/src/shell/tx-timer.js';
import { renderRoamingTab } from '../../package/ferro/ferro-web/src/views/wireless/roaming.js';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = path.resolve(__dirname, '../..');

function installMiniDom() {
  const prevDoc = globalThis.document;
  const prevWin = globalThis.window;

  function matchesSelector(node, sel) {
    if (!node || node.nodeType !== 1 || !sel) return false;
    const s = String(sel).trim();
    if (s.startsWith('.')) {
      const cls = s.slice(1);
      return String(node.className || '').split(/\s+/).includes(cls);
    }
    if (s.startsWith('#')) return String(node.id || node.attrs?.id || '') === s.slice(1);
    return String(node.tagName || '').toUpperCase() === s.toUpperCase();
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
    return (node.textContent || '') + (node.children || []).map(collectText).join(' ');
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
      parentNode: null,
      className: '',
      textContent: '',
      value: '',
      checked: false,
      disabled: false,
      hidden: false,
      selected: false,
      open: false,
      get firstChild() { return this.children[0] || null; },
      get childNodes() { return this.children; },
      get childElementCount() { return this.children.length; },
      get isConnected() {
        let p = this;
        while (p) {
          if (p === globalThis.document?.body || p === globalThis.document?.documentElement) return true;
          p = p.parentNode;
        }
        return false;
      },
      get options() {
        return findAll(this, (n) => n.tagName === 'OPTION');
      },
      classList: {
        add(...cls) {
          const cur = new Set(String(node.className || '').split(/\s+/).filter(Boolean));
          for (const c of cls) cur.add(c);
          node.className = [...cur].join(' ');
        },
        remove(...cls) {
          const cur = new Set(String(node.className || '').split(/\s+/).filter(Boolean));
          for (const c of cls) cur.delete(c);
          node.className = [...cur].join(' ');
        },
        toggle(c, force) {
          const cur = new Set(String(node.className || '').split(/\s+/).filter(Boolean));
          const on = force !== undefined ? Boolean(force) : !cur.has(c);
          if (on) cur.add(c); else cur.delete(c);
          node.className = [...cur].join(' ');
          return on;
        },
        contains(c) {
          return String(node.className || '').split(/\s+/).includes(c);
        },
      },
      setAttribute(k, v) {
        this.attrs[k] = String(v);
        if (k === 'value') this.value = String(v);
        if (k === 'id') this.id = String(v);
      },
      getAttribute(k) { return this.attrs[k]; },
      removeAttribute(k) { delete this.attrs[k]; },
      appendChild(c) {
        if (c.parentNode && typeof c.parentNode.removeChild === 'function') c.parentNode.removeChild(c);
        c.parentNode = this;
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
          old.parentNode = null;
          next.parentNode = this;
          this.children[i] = next;
        }
        return old;
      },
      insertBefore(next, ref) {
        if (next.parentNode && typeof next.parentNode.removeChild === 'function') next.parentNode.removeChild(next);
        next.parentNode = this;
        const idx = ref ? this.children.indexOf(ref) : -1;
        if (idx >= 0) this.children.splice(idx, 0, next);
        else this.children.push(next);
        return next;
      },
      matches(sel) { return matchesSelector(this, sel); },
      closest(sel) {
        let p = this;
        while (p) {
          if (matchesSelector(p, sel)) return p;
          p = p.parentNode;
        }
        return null;
      },
      querySelector(sel) {
        return findAll(this, (n) => n !== this && matchesSelector(n, sel))[0] || null;
      },
      querySelectorAll(sel) {
        return findAll(this, (n) => n !== this && matchesSelector(n, sel));
      },
      contains(other) {
        let p = other;
        while (p) {
          if (p === this) return true;
          p = p.parentNode;
        }
        return false;
      },
      addEventListener(ev, fn) {
        (this.listeners[ev] ||= []).push(fn);
      },
      removeEventListener(ev, fn) {
        const list = this.listeners[ev];
        if (!list) return;
        const i = list.indexOf(fn);
        if (i >= 0) list.splice(i, 1);
      },
      async dispatch(ev, eventObj = {}) {
        const e = {
          type: ev,
          preventDefault() {},
          stopPropagation() {},
          target: this,
          currentTarget: this,
          ...eventObj,
        };
        let cur = this;
        while (cur) {
          e.currentTarget = cur;
          for (const fn of (cur.listeners[ev] || []).slice()) {
            await fn(e);
          }
          if (ev === 'focus' || ev === 'blur') break;
          cur = cur.parentNode;
        }
      },
      click() { return this.dispatch('click'); },
      focus() { if (globalThis.document) globalThis.document.activeElement = this; },
      blur() { if (globalThis.document && globalThis.document.activeElement === this) globalThis.document.activeElement = null; },
      remove() { if (this.parentNode) this.parentNode.removeChild(this); },
    };
    return node;
  }

  const winListeners = Object.create(null);
  const docEl = makeNode('html');
  const body = makeNode('body');
  docEl.appendChild(body);

  globalThis.document = {
    documentElement: docEl,
    body,
    activeElement: null,
    visibilityState: 'visible',
    createElement: (tag) => makeNode(tag),
    createElementNS: (_ns, tag) => makeNode(tag),
    createTextNode: (txt) => ({ nodeType: 3, textContent: String(txt), nodeValue: String(txt), parentNode: null }),
    addEventListener() {},
    removeEventListener() {},
  };

  globalThis.window = {
    location: { hash: '#wan/interfaces?tab=devices', origin: 'http://192.168.10.1' },
    history: { replaceState(_s, _t, url) { this._last = url; } },
    addEventListener(ev, fn) { (winListeners[ev] ||= []).push(fn); },
    removeEventListener(ev, fn) {
      const l = winListeners[ev];
      if (!l) return;
      const i = l.indexOf(fn);
      if (i >= 0) l.splice(i, 1);
    },
    dispatchEvent(ev) {
      const name = typeof ev === 'string' ? ev : ev?.type;
      for (const fn of (winListeners[name] || []).slice()) fn(ev);
    },
    innerWidth: 1280,
  };

  return {
    collectText,
    walk,
    findAll,
    body,
    restore() {
      globalThis.document = prevDoc;
      globalThis.window = prevWin;
    },
  };
}

test('Issue #18 (a)+(b): SFP card reads live morphed <select>, avoids false unchanged toast, and warns cleanly on pending_confirm', async () => {
  const dom = installMiniDom();
  try {
    const store = createStore();
    const toasts = [];
    const origToast = store.toast.bind(store);
    store.toast = (msg, tone, ms) => {
      toasts.push({ msg: String(msg), tone, ms });
      return origToast(msg, tone, ms);
    };

    let sfpState = {
      supported: true,
      mode: 'eth',
      saved_mode: 'eth',
      active: 'eth',
      sfp_active: false,
      present: true,
      link: false,
      speed_mbps: 0,
    };
    const posts = [];
    const sseHandlers = Object.create(null);

    const makeIfacesPayload = () => ({
      interfaces: [{ name: 'lan', proto: 'static', device: 'br-lan', ipaddr: '192.168.10.1', up: true }],
      devices: [{ name: 'br-lan', type: 'bridge', ports: ['lan1', 'lan2'] }],
      sfp_combo: { ...sfpState },
      globals: {},
    });

    const ctx = {
      store,
      api: {
        isReplayMode: () => false,
        get: async (url) => {
          if (url === '/api/wan/interfaces') return makeIfacesPayload();
          if (url === '/api/wan/mode') return { mode: 'router' };
          if (url === '/api/wan/ipv6') return { interfaces: [] };
          if (url === '/api/wan/port-vlan') return { ports: [], vlans: [] };
          return {};
        },
        post: async (url, body) => {
          posts.push({ url, body });
          return {
            saved: true,
            phase: 'pending_confirm',
            confirm_required: true,
            rollback_timeout_s: 90,
            tx_id: 'tx-sfp-001',
            tx: {
              pending: true,
              tx_id: 'tx-sfp-001',
              phase: 'pending_confirm',
              rollback_timeout_s: 90,
              deadline_remaining_s: 90,
            },
          };
        },
      },
      sse: {
        onTopic(topic, fn) {
          (sseHandlers[topic] ||= []).push(fn);
          return () => {};
        },
      },
    };

    const view = await renderInterfacesTab(ctx, 'devices');
    dom.body.appendChild(view);

    const selBefore = view.querySelector('.sfp-select');
    const btnBefore = view.querySelector('.sfp-apply');
    assert.ok(selBefore && btnBefore, 'SFP select and apply button rendered');
    assert.equal(selBefore.value, 'eth');

    // Simulate background SSE refresh triggering dom-morph (`patchChildren` reuses selBefore & btnBefore!)
    for (const fn of sseHandlers['interfaces.delta'] || []) fn(makeIfacesPayload());
    await new Promise((r) => setTimeout(r, 10));

    const selLive = view.querySelector('.sfp-select');
    const btnLive = view.querySelector('.sfp-apply');
    assert.equal(selLive, selBefore, 'dom-morph must reuse live <select> DOM node');
    assert.equal(btnLive, btnBefore, 'dom-morph must reuse live apply button DOM node');

    // Unchanged selection still toasts '物理口模式未变更'
    await btnLive.click();
    assert.equal(toasts.at(-1)?.msg, '物理口模式未变更');

    // User switches live <select> to 'auto', then another background morph runs before clicking apply
    selLive.value = 'auto';
    await selLive.dispatch('change');
    for (const fn of sseHandlers['interfaces.delta'] || []) fn(makeIfacesPayload());
    await new Promise((r) => setTimeout(r, 10));
    assert.equal(selLive.value, 'auto', 'sfpDraft must survive background morph');

    // Click apply -> MUST open confirm modal instead of falsely toasting '物理口模式未变更'
    const toastCountBeforeClick = toasts.length;
    await btnLive.click();
    assert.equal(toasts.length, toastCountBeforeClick, 'must NOT toast unchanged when user chose a new mode');

    const modal = store.getState().modal;
    assert.ok(modal, 'confirm modal must open in store for SFP mode switch');
    const confirmBtn = dom.findAll(modal.footer, (n) => n.tagName === 'BUTTON' && dom.collectText(n).includes('确认立即切换'))[0];
    assert.ok(confirmBtn, 'confirm modal footer must contain 确认立即切换 button');

    await confirmBtn.click();
    assert.equal(posts.length, 1);
    assert.equal(posts[0].url, '/api/wan/interfaces');
    assert.deepEqual(posts[0].body, { action: 'set_sfp_combo', mode: 'auto' });

    // Issue #18 (b): pending_confirm MUST warn about confirmation & auto-rollback, NOT claim '已持久化保存'
    const postToast = toasts.at(-1);
    assert.equal(postToast?.tone, 'warn');
    assert.ok(!postToast.msg.includes('已持久化保存'), `unexpected premature persisted toast: ${postToast.msg}`);
    assert.ok(postToast.msg.includes('确认') && postToast.msg.includes('90'), `expected confirm/90s hint: ${postToast.msg}`);
    assert.equal(dom.collectText(btnLive).trim(), '应用介质切换');

    view._cleanup?.();
  } finally {
    dom.restore();
  }
});

test('Issue #18 (c): global TX banner handles 409 TX_RELOADING with non-scary state and automatic retry', async () => {
  const dom = installMiniDom();
  try {
    const store = createStore();
    const toasts = [];
    const origToast = store.toast.bind(store);
    store.toast = (msg, tone, ms) => {
      toasts.push({ msg: String(msg), tone, ms });
      return origToast(msg, tone, ms);
    };

    const bannerHost = document.createElement('div');
    const txModalHost = document.createElement('div');
    dom.body.appendChild(bannerHost);
    dom.body.appendChild(txModalHost);

    let confirmCalls = 0;
    const api = {
      post: async (url) => {
        if (url === '/api/tx/confirm') {
          confirmCalls += 1;
          if (confirmCalls === 1) {
            throw new ApiError(409, 'TX_RELOADING', '配置正在重载生效中，请等待 2 秒后再确认', 'req-tx-reload');
          }
          return {
            confirmed: true,
            phase: 'confirmed',
            tx: { pending: false, phase: 'confirmed', tx_id: 'tx-sfp-409' },
          };
        }
        return {};
      },
      get: async () => ({ pending: true, tx_id: 'tx-sfp-409', phase: 'pending_confirm', rollback_timeout_s: 90, deadline_remaining_s: 88 }),
    };

    const ctrl = createTxBannerController({
      store,
      api,
      getBannerHost: () => bannerHost,
      getTxModalHost: () => txModalHost,
      isShellMounted: () => true,
      isShellDestroyed: () => false,
      canRefreshActiveViewOnRevert: () => false,
      renderActiveView: () => {},
    });

    store.setState({
      authenticated: true,
      txStatus: {
        pending: true,
        tx_id: 'tx-sfp-409',
        phase: 'pending_confirm',
        rollback_timeout_s: 90,
        deadline_remaining_s: 89,
        domains: ['network_core'],
        summary: '切换 2.5G SFP 介质',
      },
    });
    ctrl.renderBanners();

    const confirmBtn = dom.findAll(txModalHost, (n) => n.tagName === 'BUTTON' && dom.collectText(n).includes('确认保留'))[0];
    assert.ok(confirmBtn, 'TX confirm button rendered');

    await confirmBtn.click();
    assert.equal(confirmCalls, 1);
    assert.equal(confirmBtn.textContent, '配置生效中…');
    assert.equal(confirmBtn.disabled, true);
    assert.ok(!toasts.some((t) => t.tone === 'danger'), `409 TX_RELOADING must NOT emit danger toast: ${JSON.stringify(toasts)}`);
    assert.ok(toasts.some((t) => t.tone === 'info' && t.msg.includes('重载生效')), `expected gentle info toast: ${JSON.stringify(toasts)}`);

    // Wait for automatic retry (first delay 1200ms)
    await new Promise((r) => setTimeout(r, 1450));
    assert.equal(confirmCalls, 2, 'controller must automatically retry /api/tx/confirm after 409 TX_RELOADING');
    assert.ok(!toasts.some((t) => t.tone === 'danger'), `still zero danger toasts after retry: ${JSON.stringify(toasts)}`);
    assert.ok(toasts.some((t) => t.tone === 'ok' && t.msg.includes('已确认')), `expected ok toast on retry success: ${JSON.stringify(toasts)}`);

    ctrl.destroy();
  } finally {
    dom.restore();
  }
});

test('Issue #18 (d)+(e): init.d ferro-apid allows eth + all 12 SFP modes, and present=1 copy clearly shows eth vs sfp', () => {
  const initScript = fs.readFileSync(
    path.join(REPO_ROOT, 'package/ferro/ferro-core/files/etc/init.d/ferro-apid'),
    'utf8'
  );
  const caseMatch = initScript.match(/case\s+"\$sfp_mode"\s+in\s*([^\n)]+)\)/);
  assert.ok(caseMatch, 'expected sfp_mode case allowlist in /etc/init.d/ferro-apid');
  const allowedTokens = new Set(caseMatch[1].split('|').map((s) => s.trim()).filter(Boolean));
  assert.ok(allowedTokens.has('eth'), 'init.d sfp_mode allowlist MUST include eth');
  for (const [mode] of ALL_SFP_MODES) {
    assert.ok(allowedTokens.has(mode), `init.d sfp_mode allowlist missing mode '${mode}'`);
  }

  const dom = installMiniDom();
  try {
    const ctx = { api: { isReplayMode: () => false }, store: createStore() };

    // Electric port active while SFP module is physically inserted (present=1)
    const cardEth = renderSfpCard(ctx, {
      supported: true, mode: 'eth', active: 'eth', sfp_active: false, present: true, link: false, speed_mbps: 0,
    }, { mode: 'router' }, () => {});
    const txtEth = dom.collectText(cardEth);
    assert.ok(txtEth.includes('光模块槽位：已插入（当前工作在电口）'), `eth copy mismatch: ${txtEth}`);
    assert.ok(txtEth.includes('当前通道：LAN1 2.5G 电口'), `eth channel mismatch: ${txtEth}`);
    assert.ok(txtEth.includes('RJ45 2.5G 电口'), `eth badge mismatch: ${txtEth}`);

    // Optical port active with 2500M link
    const cardSfp = renderSfpCard(ctx, {
      supported: true, mode: 'sfp', active: 'sfp', sfp_active: true, present: true, link: true, speed_mbps: 2500,
    }, { mode: 'router' }, () => {});
    const txtSfp = dom.collectText(cardSfp);
    assert.ok(txtSfp.includes('光模块槽位：已插入（当前工作在光口）'), `sfp copy mismatch: ${txtSfp}`);
    assert.ok(txtSfp.includes('当前通道：SFP 光口'), `sfp channel mismatch: ${txtSfp}`);
    assert.ok(txtSfp.includes('SFP · 2500M'), `sfp badge mismatch: ${txtSfp}`);

    // Defensive guard: contradictory sfp_active=true + active='eth' must NOT falsely render optical active
    const cardGuard = renderSfpCard(ctx, {
      supported: true, mode: 'eth', active: 'eth', sfp_active: true, present: true, link: false, speed_mbps: 0,
    }, { mode: 'router' }, () => {});
    const txtGuard = dom.collectText(cardGuard);
    assert.ok(txtGuard.includes('光模块槽位：已插入（当前工作在电口）'), `guard copy mismatch: ${txtGuard}`);
  } finally {
    dom.restore();
  }
});

test('Issue #20 Part B UI: roaming sliders survive SSE delta without stale submission, tx-timer honors 180s DFS total, and SSE reconnect refreshes TX', async () => {
  const dom = installMiniDom();
  try {
    const store = createStore();
    const toasts = [];
    const origToast = store.toast.bind(store);
    store.toast = (msg, tone, ms) => {
      toasts.push({ msg: String(msg), tone, ms });
      return origToast(msg, tone, ms);
    };

    const sseHandlers = Object.create(null);
    const posts = [];
    const roamPayload = {
      enabled: true,
      profile: 'balanced',
      ieee80211k: true,
      bss_transition: true,
      ieee80211r: true,
      roam_rssi_5g: -72,
      roam_rssi_2g: -78,
      roam_rssi_threshold: -72,
    };

    const ctx = {
      store,
      api: {
        isReplayMode: () => false,
        primeCache() {},
        get: async (url) => {
          if (url === '/api/wireless/roaming') return { ...roamPayload };
          if (url === '/api/wireless/radios') return { radios: [] };
          if (url === '/api/wireless/smart-tuning') return { enabled: true };
          return {};
        },
        post: async (url, body) => {
          posts.push({ url, body });
          return {
            saved: true,
            phase: 'pending_confirm',
            rollback_timeout_s: 180,
            tx_id: 'tx-dfs-180',
          };
        },
      },
      sse: {
        onTopic(topic, fn) {
          (sseHandlers[topic] ||= []).push(fn);
          return () => {};
        },
      },
    };

    const view = await renderRoamingTab(ctx, { initialTab: 'roam' });
    dom.body.appendChild(view);

    // Trigger a 5s roaming.delta SSE tick before user edits sliders
    for (const fn of sseHandlers['roaming.delta'] || []) fn({ ...roamPayload });
    await new Promise((r) => setTimeout(r, 15));

    const ranges = dom.findAll(view, (n) => n.tagName === 'INPUT' && n.getAttribute('type') === 'range');
    assert.ok(ranges.length >= 2, `expected 2 RSSI range sliders, got ${ranges.length}`);
    ranges[0].value = '-65';
    await ranges[0].dispatch('input');
    ranges[1].value = '-70';
    await ranges[1].dispatch('input');

    const saveBtn = dom.findAll(view, (n) => n.tagName === 'BUTTON' && dom.collectText(n).includes('保存漫游设置'))[0];
    assert.ok(saveBtn, 'roaming save button rendered');
    const form = saveBtn.closest('form');
    assert.ok(form, 'roaming form rendered');
    await form.dispatch('submit');

    assert.equal(posts.length, 1);
    assert.equal(posts[0].url, '/api/wireless/roaming');
    assert.equal(posts[0].body.profile, 'balanced');
    assert.equal(posts[0].body.roam_rssi_5g, -65);
    assert.equal(posts[0].body.roam_rssi_2g, -70);
    assert.equal(posts[0].body.roam_rssi_threshold, '-65');
    const saveToast = toasts.at(-1);
    assert.ok(saveToast?.msg.includes('180 秒') && saveToast?.msg.includes('DFS'), `expected 180s DFS toast: ${saveToast?.msg}`);

    view._cleanup?.();

    // Verify tx-timer respects rollback_timeout_s=180 even when reconnected mid-way (remaining=115s)
    const timer = createTxTimerMachine({
      store,
      api: { get: async () => ({}) },
      isShellMounted: () => true,
      isShellDestroyed: () => false,
      canRefreshActiveViewOnRevert: () => false,
      renderActiveView: () => {},
    });
    const txMid = {
      pending: true,
      tx_id: 'tx-dfs-180',
      phase: 'pending_confirm',
      rollback_timeout_s: 180,
      deadline_remaining_s: 115,
    };
    timer.syncPendingTx(txMid, txMid);
    assert.equal(timer.getTotal(), 180, 'tx-timer total must honor rollback_timeout_s=180 after reconnect');
    timer.resetAll();

    // Verify SSE reconnect triggers store.refreshTxStatus() after Wi-Fi/DFS dropout
    const prevEventSource = globalThis.EventSource;
    const sources = [];
    class FakeEventSource {
      constructor(url) {
        this.url = url;
        this.readyState = 0;
        sources.push(this);
      }
      addEventListener() {}
      close() { this.readyState = 2; }
    }
    globalThis.EventSource = FakeEventSource;
    try {
      let refreshCount = 0;
      const sseStore = createStore();
      sseStore.setState({ authenticated: true });
      sseStore.refreshTxStatus = () => { refreshCount += 1; };
      const sse = createSseClient({ store: sseStore, api: {} });
      sse.connect();
      assert.equal(sources.length, 1);
      // Initial connect -> should NOT spam extra refresh
      sources[0].onopen?.();
      assert.equal(refreshCount, 0);
      // Case A: browser built-in EventSource reconnect (readyState=0 -> onerror -> onopen)
      sources[0].onerror?.();
      sources[0].onopen?.();
      assert.equal(refreshCount, 1, 'SSE in-place reconnect must call store.refreshTxStatus()');
      // Case B: EventSource CLOSED (readyState=2) -> scheduled reconnect opens fresh EventSource -> onopen
      sources[0].readyState = 2;
      sources[0].onerror?.();
      await new Promise((r) => setTimeout(r, 2150));
      assert.ok(sources.length >= 2, 'SSE should open a reconnected EventSource after CLOSED');
      sources.at(-1).onopen?.();
      assert.equal(refreshCount, 2, 'SSE fresh reconnect must also call store.refreshTxStatus()');
      sse.disconnect();
    } finally {
      globalThis.EventSource = prevEventSource;
    }
  } finally {
    dom.restore();
  }
});
