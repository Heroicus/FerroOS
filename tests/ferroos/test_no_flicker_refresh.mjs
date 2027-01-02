// SPDX-License-Identifier: GPL-2.0-only
// Regression suite for FerroOS v7.1.0 No-Flicker In-Place Field Refresh Governance:
// Verifies framework-level morphing, silent-sync, data-enter animation lifecycle,
// focused-control & open-<select> protection, and view-level in-place updates without clearEl rebuilds.

import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

import { h, patchChildren, morphNode } from '../../package/ferro/ferro-web/src/lib/dom.js';
import { createStore } from '../../package/ferro/ferro-web/src/lib/store.js';
import { createApiClient } from '../../package/ferro/ferro-web/src/lib/api.js';
import { mountAppShell } from '../../package/ferro/ferro-web/src/shell/app-shell.js';
import { createAppsCtrl } from '../../package/ferro/ferro-web/src/views/overview/apps-card.js';
import { renderPonTab } from '../../package/ferro/ferro-web/src/views/wan/pon.js';
import { renderMultiwanTab } from '../../package/ferro/ferro-web/src/views/wan/multiwan.js';
import { renderIptvTab } from '../../package/ferro/ferro-web/src/views/wan/iptv.js';
import { renderRoamingTab } from '../../package/ferro/ferro-web/src/views/wireless/roaming.js';
import { renderFirewallView } from '../../package/ferro/ferro-web/src/views/security/firewall.js';
import { renderNatView } from '../../package/ferro/ferro-web/src/views/security/nat.js';
import { renderAccessView } from '../../package/ferro/ferro-web/src/views/security/access.js';
import { renderView as renderServicesView } from '../../package/ferro/ferro-web/src/views/services/index.js';
import { renderView as renderSystemView } from '../../package/ferro/ferro-web/src/views/system/index.js';
import { createTxBannerController } from '../../package/ferro/ferro-web/src/shell/tx-banner.js';
import { createSilentSyncController } from '../../package/ferro/ferro-web/src/shell/silent-sync.js';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = path.resolve(__dirname, '../..');

function installDom() {
  const prevDoc = globalThis.document;
  const prevWin = globalThis.window;
  const prevLoc = globalThis.location;
  const prevHist = globalThis.history;

  function walk(node, fn) {
    if (!node || typeof node !== 'object') return;
    fn(node);
    for (const c of node.children || []) walk(c, fn);
  }
  function findAll(root, pred) {
    const out = [];
    walk(root, (n) => { if (n.nodeType === 1 && pred(n)) out.push(n); });
    return out;
  }
  function collectText(node) {
    if (!node) return '';
    if (node.nodeType === 3) return String(node.nodeValue ?? node.textContent ?? '');
    const kids = node.children || [];
    if (!kids.length) return String(node.textContent || '');
    return kids.map(collectText).join('');
  }
  function matchesSimple(node, sel) {
    if (!node || node.nodeType !== 1 || !sel) return false;
    const s = String(sel).trim();
    if (s.startsWith('.')) return String(node.className || '').split(/\s+/).includes(s.slice(1));
    if (s.startsWith('#')) return String(node.id || node.attrs?.id || '') === s.slice(1);
    const attrM = /^\[([^=\]]+)(?:=["']?([^"'\]]+)["']?)?\]$/.exec(s);
    if (attrM) {
      const val = node.attrs?.[attrM[1]];
      return attrM[2] === undefined ? val !== undefined : val === attrM[2];
    }
    return String(node.tagName || '').toUpperCase() === s.toUpperCase();
  }

  let insertBeforeCalls = [];

  function makeNode(tag, ns = '') {
    const node = {
      nodeType: 1,
      tagName: String(tag).toUpperCase(),
      namespaceURI: ns,
      attrs: Object.create(null),
      style: Object.create(null),
      dataset: Object.create(null),
      children: [],
      listeners: Object.create(null),
      parentNode: null,
      className: '',
      _text: '',
      value: '',
      checked: false,
      disabled: false,
      hidden: false,
      selected: false,
      open: false,
      scrollTop: 0,
      scrollLeft: 0,
      get textContent() {
        return this.children.length ? collectText(this) : this._text;
      },
      set textContent(v) {
        this.children.forEach((c) => { c.parentNode = null; });
        this.children = [];
        this._text = String(v ?? '');
      },
      get firstChild() { return this.children[0] || null; },
      get childNodes() { return this.children; },
      get childElementCount() { return this.children.length; },
      get nextSibling() {
        if (!this.parentNode) return null;
        const idx = this.parentNode.children.indexOf(this);
        return idx >= 0 ? (this.parentNode.children[idx + 1] || null) : null;
      },
      get isConnected() {
        let p = this;
        while (p) {
          if (p === doc.body || p === doc.documentElement) return true;
          p = p.parentNode;
        }
        return false;
      },
      get options() {
        // Return an array-like HTMLOptionsCollection simulation (NOT Array.isArray)
        const list = findAll(this, (n) => n.tagName === 'OPTION');
        const col = { length: list.length, [Symbol.iterator]: () => list[Symbol.iterator]() };
        list.forEach((item, i) => { col[i] = item; });
        return col;
      },
      classList: {
        add(...cs) {
          const set = new Set(String(node.className || '').split(/\s+/).filter(Boolean));
          for (const c of cs) set.add(c);
          node.className = [...set].join(' ');
        },
        remove(...cs) {
          const set = new Set(String(node.className || '').split(/\s+/).filter(Boolean));
          for (const c of cs) set.delete(c);
          node.className = [...set].join(' ');
        },
        toggle(c, force) {
          const set = new Set(String(node.className || '').split(/\s+/).filter(Boolean));
          const on = force !== undefined ? Boolean(force) : !set.has(c);
          if (on) set.add(c); else set.delete(c);
          node.className = [...set].join(' ');
          return on;
        },
        contains(c) { return String(node.className || '').split(/\s+/).includes(c); },
      },
      setAttribute(k, v) {
        this.attrs[k] = String(v);
        if (k === 'id') this.id = String(v);
        if (k === 'value') this.value = String(v);
        if (k.startsWith('data-')) {
          const dk = k.slice(5).replace(/-([a-z])/g, (_, ch) => ch.toUpperCase());
          this.dataset[dk] = String(v);
        }
      },
      getAttribute(k) { return Object.hasOwn(this.attrs, k) ? this.attrs[k] : null; },
      hasAttribute(k) { return Object.hasOwn(this.attrs, k); },
      removeAttribute(k) {
        delete this.attrs[k];
        if (k.startsWith('data-')) {
          const dk = k.slice(5).replace(/-([a-z])/g, (_, ch) => ch.toUpperCase());
          delete this.dataset[dk];
        }
      },
      appendChild(c) {
        if (!c) return c;
        if (c.parentNode && c.parentNode !== this) c.parentNode.removeChild(c);
        else {
          const idx = this.children.indexOf(c);
          if (idx >= 0) this.children.splice(idx, 1);
        }
        c.parentNode = this;
        this.children.push(c);
        return c;
      },
      insertBefore(c, ref) {
        insertBeforeCalls.push({ parent: this, node: c, ref });
        if (!ref) return this.appendChild(c);
        if (c.parentNode && c.parentNode !== this) c.parentNode.removeChild(c);
        const curIdx = this.children.indexOf(c);
        if (curIdx >= 0) this.children.splice(curIdx, 1);
        const refIdx = this.children.indexOf(ref);
        c.parentNode = this;
        if (refIdx >= 0) this.children.splice(refIdx, 0, c);
        else this.children.push(c);
        return c;
      },
      removeChild(c) {
        const idx = this.children.indexOf(c);
        if (idx >= 0) this.children.splice(idx, 1);
        if (c) c.parentNode = null;
        return c;
      },
      replaceChild(next, old) {
        const idx = this.children.indexOf(old);
        if (idx < 0) return old;
        if (next.parentNode) next.parentNode.removeChild(next);
        next.parentNode = this;
        old.parentNode = null;
        this.children[idx] = next;
        return old;
      },
      replaceChildren(...nodes) {
        for (const old of [...this.children]) this.removeChild(old);
        for (const n of nodes) this.appendChild(n);
      },
      remove() {
        if (this.parentNode) this.parentNode.removeChild(this);
      },
      contains(target) {
        let p = target;
        while (p) {
          if (p === this) return true;
          p = p.parentNode;
        }
        return false;
      },
      addEventListener(evt, fn) {
        const k = String(evt).toLowerCase();
        (this.listeners[k] ||= []).push(fn);
      },
      removeEventListener(evt, fn) {
        const k = String(evt).toLowerCase();
        if (!this.listeners[k]) return;
        this.listeners[k] = this.listeners[k].filter((f) => f !== fn);
      },
      dispatchEvent(ev) {
        const e = { target: this, currentTarget: this, preventDefault() {}, stopPropagation() {}, ...ev };
        const k = String(e.type || '').toLowerCase();
        for (const fn of [...(this.listeners[k] || [])]) fn(e);
      },
      click() { this.dispatchEvent({ type: 'click' }); },
      focus() { doc.activeElement = this; },
      blur() { if (doc.activeElement === this) doc.activeElement = doc.body; },
      querySelector(sel) { return findAll(this, (n) => n !== this && matchesSimple(n, sel))[0] || null; },
      querySelectorAll(sel) {
        const parts = String(sel).split(',').map((s) => s.trim()).filter(Boolean);
        return findAll(this, (n) => n !== this && parts.some((p) => matchesSimple(n, p)));
      },
    };
    node.style.setProperty = (k, v) => { node.style[k] = v; };
    node.style.removeProperty = (k) => { delete node.style[k]; };
    return node;
  }

  function makeText(txt) {
    return {
      nodeType: 3,
      nodeValue: String(txt ?? ''),
      parentNode: null,
      get textContent() { return this.nodeValue; },
      set textContent(v) { this.nodeValue = String(v ?? ''); },
    };
  }

  const doc = {
    hidden: false,
    visibilityState: 'visible',
    activeElement: null,
    documentElement: makeNode('html'),
    body: makeNode('body'),
    listeners: Object.create(null),
    createElement: (tag) => makeNode(tag),
    createElementNS: (ns, tag) => makeNode(tag, ns),
    createTextNode: (t) => makeText(t),
    querySelector: () => null,
    addEventListener(e, fn) { (this.listeners[e] ||= []).push(fn); },
    removeEventListener(e, fn) { if (this.listeners[e]) this.listeners[e] = this.listeners[e].filter((f) => f !== fn); },
  };
  doc.documentElement.appendChild(doc.body);
  doc.activeElement = doc.body;

  const winListeners = Object.create(null);
  const win = {
    innerWidth: 1440,
    innerHeight: 900,
    scrollX: 0,
    scrollY: 0,
    scrollTo() {},
    setInterval: globalThis.setInterval.bind(globalThis),
    clearInterval: globalThis.clearInterval.bind(globalThis),
    setTimeout: globalThis.setTimeout.bind(globalThis),
    clearTimeout: globalThis.clearTimeout.bind(globalThis),
    addEventListener(e, fn) { (winListeners[e] ||= []).push(fn); },
    removeEventListener(e, fn) { if (winListeners[e]) winListeners[e] = winListeners[e].filter((f) => f !== fn); },
    dispatchEvent(ev) {
      const k = String(ev?.type || '');
      for (const fn of [...(winListeners[k] || [])]) fn(ev);
      return true;
    },
    getSelection: () => ({ isCollapsed: true, toString: () => '' }),
    history: { replaceState() {} },
    location: { hash: '#overview', protocol: 'http:', hostname: '192.168.10.1', pathname: '/', search: '' },
  };

  globalThis.document = doc;
  globalThis.window = win;
  globalThis.location = win.location;
  globalThis.history = win.history;

  return {
    doc,
    win,
    findAll,
    collectText,
    getInsertBeforeCalls: () => insertBeforeCalls,
    resetInsertBeforeCalls: () => { insertBeforeCalls = []; },
    restore() {
      globalThis.document = prevDoc;
      globalThis.window = prevWin;
      globalThis.location = prevLoc;
      globalThis.history = prevHist;
    },
  };
}

function makeMockSse() {
  const listeners = new Map();
  let topics = ['overview'];
  return {
    connect() {},
    disconnect() {},
    isConnected: () => true,
    setTopics(t) { topics = Array.isArray(t) ? [...t] : []; },
    getTopics: () => [...topics],
    setPaused() {},
    onTopic(name, fn) {
      let s = listeners.get(name);
      if (!s) { s = new Set(); listeners.set(name, s); }
      s.add(fn);
      return () => { s.delete(fn); };
    },
    emit(name, payload) {
      for (const fn of [...(listeners.get(name) || [])]) fn(payload, name, 1);
      for (const fn of [...(listeners.get('*') || [])]) fn(name, payload, 1);
    },
  };
}

test('CSS frame.css removes deep descendant forgeRise animation rule to stop grid-child flicker', () => {
  const css = fs.readFileSync(
    path.join(REPO_ROOT, 'package/ferro/ferro-web/src/styles/shell/frame.css'),
    'utf8'
  );
  assert.match(css, /\.view-host\[data-enter\]\s*>\s*\.stack\s*>\s*:nth-child\(-n\+6\)/);
  assert.doesNotMatch(
    css,
    /\.view-host\[data-enter\]\s+\*:is\(/,
    'frame.css must not replay forgeRise on every dynamic child inserted inside nested grids'
  );
});

test('dom-morph preserves focused node position, open <select> options, and unkeyed card identity when alerts appear', () => {
  const env = installDom();
  try {
    const host = h('div', { class: 'stack' });
    env.doc.body.appendChild(host);

    // 1. Focused control inside reordered keyed row must not be detached/moved by insertBefore
    const mkRow = (id, label, val) => h('div', { 'data-key': id, class: 'row-item' },
      h('span', null, label),
      h('input', { type: 'text', value: val }));

    patchChildren(host, [mkRow('r1', 'Alpha 10M', 'draft-a'), mkRow('r2', 'Beta 20M', 'draft-b')]);
    const row1 = host.children[0];
    const row2 = host.children[1];
    const input2 = row2.children[1];
    input2.value = 'user-typing';
    input2.focus();

    env.resetInsertBeforeCalls();
    patchChildren(host, [mkRow('r2', 'Beta 99M', 'server-b'), mkRow('r1', 'Alpha 15M', 'server-a')]);
    assert.equal(host.children[0], row2, 'row2 node reference preserved');
    assert.equal(host.children[1], row1, 'row1 node reference preserved');
    assert.equal(input2.value, 'user-typing', 'focused input value must not be overwritten');
    assert.equal(
      env.getInsertBeforeCalls().some((c) => c.node === row2),
      false,
      'node containing activeElement must not be moved via insertBefore (prevents blur/flicker)'
    );
    assert.equal(row2.children[0].textContent, 'Beta 99M', 'changed sibling text updated in place');

    // 2. Focused <select> skips destructive option patching, then syncs once blurred (with HTMLOptionsCollection)
    const selHost = h('div');
    env.doc.body.appendChild(selHost);
    const buildSel = (selectedVal, opts) => h('select', null, ...opts.map(([v, l]) => h('option', { value: v, selected: v === selectedVal }, l)));
    patchChildren(selHost, [buildSel('a', [['a', 'A'], ['b', 'B']])]);
    const liveSel = selHost.children[0];
    const optA = liveSel.children[0];
    liveSel.value = 'a';
    liveSel.focus();

    patchChildren(selHost, [buildSel('b', [['a', 'A2'], ['b', 'B2'], ['c', 'C2']])]);
    assert.equal(selHost.children[0], liveSel, 'select reference preserved');
    assert.equal(liveSel.children.length, 2, 'focused select options untouched so dropdown stays open');
    assert.equal(liveSel.children[0], optA, 'existing option reference kept while select is focused');

    liveSel.blur();
    patchChildren(selHost, [buildSel('b', [['a', 'A2'], ['b', 'B2'], ['c', 'C2']])]);
    assert.equal(liveSel.children.length, 3, 'blurred select updates options');
    assert.equal(liveSel.value, 'b', 'select syncs selected option from array-like HTMLOptionsCollection');

    // 3. Unkeyed cards survive alert banner prepended ahead of them
    const cardHost = h('div', { class: 'stack' });
    env.doc.body.appendChild(cardHost);
    patchChildren(cardHost, [
      h('section', { class: 'card' }, h('h3', null, 'Card 1'), h('span', null, '10')),
      h('section', { class: 'card' }, h('h3', null, 'Card 2'), h('span', null, '20')),
    ]);
    const c1 = cardHost.children[0];
    const c2 = cardHost.children[1];
    patchChildren(cardHost, [
      h('div', { class: 'alert' }, 'Transient notice'),
      h('section', { class: 'card' }, h('h3', null, 'Card 1'), h('span', null, '11')),
      h('section', { class: 'card' }, h('h3', null, 'Card 2'), h('span', null, '22')),
    ]);
    assert.ok(cardHost.children[1] === c1, 'Card 1 DOM node preserved when alert is prepended');
    assert.ok(cardHost.children[2] === c2, 'Card 2 DOM node preserved when alert is prepended');
    assert.equal(c1.children[1].textContent, '11', 'Card 1 field updated in place');

    // 4. Removing the alert keeps Card 1 and Card 2 DOM nodes intact too
    patchChildren(cardHost, [
      h('section', { class: 'card' }, h('h3', null, 'Card 1'), h('span', null, '12')),
      h('section', { class: 'card' }, h('h3', null, 'Card 2'), h('span', null, '23')),
    ]);
    assert.ok(cardHost.children[0] === c1, 'Card 1 DOM node preserved when alert is removed');
    assert.ok(cardHost.children[1] === c2, 'Card 2 DOM node preserved when alert is removed');
    assert.equal(c2.children[1].textContent, '23', 'Card 2 field updated in place');
  } finally {
    env.restore();
  }
});

test('overview apps-card donut mode updates SVG arcs and rates in place without clearEl rebuild', () => {
  const env = installDom();
  try {
    const store = createStore();
    const ctx = { store, api: { isReplayMode: () => false } };
    const ctrl = createAppsCtrl(ctx, () => []);
    env.doc.body.appendChild(ctrl.el);

    // Switch to donut mode
    const donutBtn = env.findAll(ctrl.el, (n) => n.tagName === 'BUTTON' && n.textContent.includes('占比环图'))[0];
    assert.ok(donutBtn, 'donut view toggle button exists');
    donutBtn.click();

    const mkOv = (bps1, bps2) => ({
      home: { lan: { ip: '192.168.10.1' } },
      live_apps: [
        { app_id: 101, cat_id: 4, name: 'Bilibili', live_bps: bps1, delta_bytes: bps1 },
        { app_id: 102, cat_id: 1, name: 'Steam', live_bps: bps2, delta_bytes: bps2 },
      ],
    });

    ctrl.update(mkOv(12_000_000, 4_000_000), []);
    const svg1 = env.findAll(ctrl.el, (n) => n.tagName === 'SVG')[0];
    const legend1 = env.findAll(ctrl.el, (n) => String(n.className).includes('ferro-donut-legend'))[0];
    assert.ok(svg1 && legend1, 'donut SVG and legend mounted');

    // 3 consecutive live telemetry ticks
    ctrl.update(mkOv(25_000_000, 5_000_000), []);
    ctrl.update(mkOv(38_000_000, 6_000_000), []);
    ctrl.update(mkOv(50_000_000, 10_000_000), []);

    const svg2 = env.findAll(ctrl.el, (n) => n.tagName === 'SVG')[0];
    const legend2 = env.findAll(ctrl.el, (n) => String(n.className).includes('ferro-donut-legend'))[0];
    assert.equal(svg2, svg1, 'donut SVG node identity must survive repeated rate updates');
    assert.equal(legend2, legend1, 'donut legend node identity must survive repeated rate updates');
    assert.match(env.collectText(ctrl.el), /60(\.0+)?\s*Mbps/, 'donut center total rate updated in place');
  } finally {
    env.restore();
  }
});

test('wan/pon diag tab, wan/multiwan balance, and wan/iptv preserve card/form references across SSE deltas', async () => {
  const env = installDom();
  try {
    const sse = makeMockSse();
    const store = createStore({ capabilities: { has_pon: true, has_fttr: false }, sseStatus: 'connected' });

    // 1. PON Diagnostics Tab
    let ponData = {
      pon_hardware_present: true,
      enabled: true,
      mode: 'xgpon',
      o_state: 'O5',
      o_state_label: 'O5 运行态',
      tx_laser: true,
      los: false,
      optical_ddm: { rx_dbm: -17.2, tx_dbm: 2.3, temp_c: 44.1, voltage_v: 3.31, bias_ma: 15.2 },
      omci: { olt_vendor_id: 'HWTC', rx_messages: 100, tx_messages: 95, mib_count: 120, vlan_ids: [41] },
      datapath: { service_ready: true, candidates: [] },
      serdes: { pll_lock: true, cdr_lock: true, sync_lock: true, los: false },
      l2br: { ppu_armed: true, d13u_armed: true },
    };
    const ponCtx = {
      store,
      sse,
      board: { capabilities: { has_pon: true, has_fttr: false } },
      api: {
        isReplayMode: () => false,
        get: async (u) => {
          if (u === '/api/wan/pon') return ponData;
          if (u.includes('/pon/alarms')) return { alarms: [], rogue_check: false };
          return {};
        },
        post: async () => ({ ok: true }),
      },
    };
    const ponWrap = await renderPonTab(ponCtx, 'pon');
    env.doc.body.appendChild(ponWrap);
    const diagBtn = env.findAll(ponWrap, (n) => n.getAttribute('data-pon-tab') === 'diag')[0];
    diagBtn.click();
    const serdesCard1 = env.findAll(ponWrap, (n) => n.getAttribute('data-key') === 'pon-diag-serdes')[0];
    const maintCard1 = env.findAll(ponWrap, (n) => n.getAttribute('data-key') === 'pon-diag-maint')[0];
    assert.ok(serdesCard1 && maintCard1, 'PON diag cards rendered');

    for (const rxCnt of [150, 220, 310]) {
      ponData = { ...ponData, omci: { ...ponData.omci, rx_messages: rxCnt } };
      sse.emit('pon.delta', ponData);
    }
    const serdesCard2 = env.findAll(ponWrap, (n) => n.getAttribute('data-key') === 'pon-diag-serdes')[0];
    const maintCard2 = env.findAll(ponWrap, (n) => n.getAttribute('data-key') === 'pon-diag-maint')[0];
    assert.equal(serdesCard2, serdesCard1, 'PON diag serdes card reference preserved across pon.delta');
    assert.equal(maintCard2, maintCard1, 'PON diag maint card reference preserved across pon.delta');
    assert.match(env.collectText(serdesCard2), /收\s*310/, 'PON diag OMCI rx count updated in place');
    ponWrap._cleanup?.();

    // 2. Multi-WAN Balance Tab (live IP/up delta updates badges without clearEl(balance))
    const mwSse = makeMockSse();
    let mwData = {
      physical_wan_ports: ['pon', 'lan2'],
      lines: [
        { logical_wan_id: 'wan', proto: 'pppoe', up: true, ubus_up: true, ip: '100.64.1.1', uptime: 120, metric: 10 },
        { logical_wan_id: 'wan2', proto: 'dhcp', up: false, ubus_up: false, ip: '', uptime: 0, metric: 20 },
      ],
    };
    const polData = {
      enabled: true,
      mode: 'weighted_balance',
      hash_policy: 'tuple5',
      weights: { wan: 2, wan2: 1 },
      nft_active: true,
      available_wans: [{ iface: 'wan', weight: 2, metric: 10 }, { iface: 'wan2', weight: 1, metric: 20 }],
      custom_routes: [],
    };
    const mwCtx = {
      store: createStore({ capabilities: { has_pon: false }, sseStatus: 'connected' }),
      sse: mwSse,
      board: { capabilities: { has_pon: false } },
      api: {
        isReplayMode: () => false,
        get: async (u) => (u === '/api/wan/multiwan' ? mwData : u === '/api/wan/mwan-policy' ? polData : { mode: 'router' }),
        post: async () => ({ ok: true }),
      },
    };
    const mwWrap = await renderMultiwanTab(mwCtx, 'balance');
    env.doc.body.appendChild(mwWrap);
    const balCard1 = env.findAll(mwWrap, (n) => String(n.className).includes('mw-balance'))[0].children[0];
    const dialCard1 = env.findAll(mwWrap, (n) => n.getAttribute('data-key') === 'mw-dial-card')[0];
    assert.ok(balCard1 && dialCard1, 'Multi-WAN cards rendered');

    mwData = {
      ...mwData,
      lines: [
        { logical_wan_id: 'wan', proto: 'pppoe', up: true, ubus_up: true, ip: '100.64.1.99', uptime: 180, metric: 10 },
        { logical_wan_id: 'wan2', proto: 'dhcp', up: true, ubus_up: true, ip: '100.64.2.55', uptime: 10, metric: 20 },
      ],
    };
    mwSse.emit('multiwan.delta', mwData);
    const balCard2 = env.findAll(mwWrap, (n) => String(n.className).includes('mw-balance'))[0].children[0];
    const dialCard2 = env.findAll(mwWrap, (n) => n.getAttribute('data-key') === 'mw-dial-card')[0];
    assert.equal(balCard2, balCard1, 'Multi-WAN balance card reference preserved on live IP/up change');
    assert.equal(dialCard2, dialCard1, 'Multi-WAN dial card reference preserved on live delta');
    assert.match(env.collectText(balCard2), /100\.64\.2\.55/, 'Multi-WAN balance live IP updated in place');
    mwWrap._cleanup?.();

    // 3. IPTV Tab (live ipoe_ip & opt121_routes delta updates badges without rebuilding <form>)
    const iptvSse = makeMockSse();
    let iptvData = {
      enabled: true,
      mode: 'ipoe_route',
      preset: 'ipoe_route',
      vlan_id: 45,
      mcast_vlan: 51,
      lan_ports: ['lan4'],
      available_lan_ports: ['lan2', 'lan3', 'lan4'],
      igmp_snooping: true,
      msd_enabled: true,
      omcproxy_enabled: true,
      ipoe_up: false,
      ipoe_ip: '',
      opt121_routes: 0,
      lan_port_status: [{ name: 'lan4', carrier: 1, speed: 1000 }],
    };
    const iptvCtx = {
      store: createStore({ capabilities: { has_pon: true }, sseStatus: 'connected' }),
      sse: iptvSse,
      board: { capabilities: { has_pon: true } },
      api: {
        isReplayMode: () => false,
        primeCache() {},
        get: async (u) => (u === '/api/wan/iptv' ? iptvData : { mode: 'router', available_ports: ['lan2', 'lan3', 'lan4'] }),
        post: async () => ({ ok: true }),
      },
    };
    const iptvWrap = await renderIptvTab(iptvCtx);
    env.doc.body.appendChild(iptvWrap);
    const form1 = env.findAll(iptvWrap, (n) => n.tagName === 'FORM')[0];
    assert.ok(form1, 'IPTV form mounted');

    iptvData = { ...iptvData, ipoe_up: true, ipoe_ip: '10.88.9.7', opt121_routes: 14 };
    iptvSse.emit('iptv.delta', iptvData);
    await new Promise((r) => setTimeout(r, 15));

    const form2 = env.findAll(iptvWrap, (n) => n.tagName === 'FORM')[0];
    assert.equal(form2, form1, 'IPTV form reference must not be rebuilt on live dial status delta');
    assert.match(env.collectText(iptvWrap), /10\.88\.9\.7/, 'IPTV live IPoE IP updated in place');
    assert.match(env.collectText(iptvWrap), /专网路由\s*14\s*条/, 'IPTV live Option 121 route count updated in place');
    iptvWrap._cleanup?.();
  } finally {
    env.restore();
  }
});

test('wireless/roaming tuning tab does not clearEl rebuild on unchanged roaming.delta', async () => {
  const env = installDom();
  try {
    const sse = makeMockSse();
    const store = createStore({ capabilities: { has_wifi: true, has_mlo: true }, sseStatus: 'connected' });
    const roamPayload = { enabled: true, profile: 'balanced', roam_rssi_5g: -72, roam_rssi_2g: -78, ieee80211k: true, ieee80211v: true, ieee80211r: false };
    const smartPayload = { has_wifi: true, supported: true, booster_level: 'balanced', count_balance_enabled: true, traffic_balance_enabled: false, load_kick_threshold: 75, min_connect_snr: 15 };
    const ctx = {
      store,
      sse,
      board: { capabilities: { has_wifi: true, has_mlo: true } },
      api: {
        isReplayMode: () => false,
        primeCache() {},
        get: async (u) => {
          if (u.includes('roaming')) return roamPayload;
          if (u.includes('radios')) return { radios: [] };
          return smartPayload;
        },
        post: async () => ({ ok: true }),
      },
    };
    const wrap = await renderRoamingTab(ctx, { initialTab: 'tuning' });
    env.doc.body.appendChild(wrap);
    const tuningForm1 = env.findAll(wrap, (n) => n.tagName === 'FORM')[0];
    assert.ok(tuningForm1, 'roaming tuning form mounted');

    for (let i = 0; i < 3; i += 1) {
      sse.emit('roaming.delta', { ...roamPayload });
      await new Promise((r) => setTimeout(r, 15));
    }
    const tuningForm2 = env.findAll(wrap, (n) => n.tagName === 'FORM')[0];
    assert.equal(tuningForm2, tuningForm1, 'roaming tuning form must stay identical across repeated roaming.delta');
    wrap._cleanup?.();
  } finally {
    env.restore();
  }
});

test('security/firewall, security/nat, services/dhcp, and system/services perform silent in-place refresh without skeleton flash or card destruction', async () => {
  const env = installDom();
  try {
    const store = createStore({ capabilities: { has_hw_offload: true }, sseStatus: 'connected' });

    // 1. Security Firewall (_silentRefresh patches KPI without replacing form card)
    let ruleCount = 1;
    const fwCtx = {
      store,
      viewState: {},
      board: { capabilities: { has_hw_offload: true } },
      api: {
        isReplayMode: () => false,
        get: async (u) => {
          if (u.includes('firewall')) return { defaults: { input: 'REJECT', output: 'ACCEPT', forward: 'REJECT', synflood_protect: true, flow_offloading: true, flow_offloading_hw: true, fullcone: false }, zones: [{ name: 'wan', input: 'REJECT', output: 'ACCEPT', forward: 'REJECT', masq: true }], snat: [] };
          if (u.includes('rules')) {
            return {
              rules: Array.from({ length: ruleCount }, (_, i) => ({ id: `r${i}`, name: `Rule-${i}`, src: 'wan', dest: 'lan', proto: 'tcp', dest_port: String(8000 + i), target: 'ACCEPT', enabled: true })),
            };
          }
          return { enabled: false };
        },
        post: async () => ({ ok: true }),
      },
    };
    const fwHost = await renderFirewallView(fwCtx, 'rules');
    env.doc.body.appendChild(fwHost);
    assert.equal(typeof fwHost._silentRefresh, 'function', 'createRevMount exposes _silentRefresh');
    const fwForm1 = env.findAll(fwHost, (n) => n.tagName === 'FORM')[0];
    const fwKpi1 = env.findAll(fwHost, (n) => String(n.className).includes('sec-tel-grid'))[0];
    assert.ok(fwForm1 && fwKpi1, 'firewall form & KPI strip mounted');

    ruleCount = 2;
    await fwHost._silentRefresh();
    const fwForm2 = env.findAll(fwHost, (n) => n.tagName === 'FORM')[0];
    const fwKpi2 = env.findAll(fwHost, (n) => String(n.className).includes('sec-tel-grid'))[0];
    assert.equal(fwForm2, fwForm1, 'firewall global policy form reference preserved on silent refresh');
    assert.equal(fwKpi2, fwKpi1, 'firewall KPI strip reference preserved on silent refresh');
    assert.match(env.collectText(fwKpi2), /2\s*\/\s*2\s*条生效/, 'firewall KPI rule counter updated in place');
    fwHost._cleanup?.();

    // 2. Security NAT lazy UPnP tab never flashes loading empty-state on silent refresh
    let upnpPort = 51413;
    const natCtx = {
      store,
      viewState: { natTab: 'upnp' },
      api: {
        isReplayMode: () => false,
        get: async (u) => {
          if (u.includes('/nat')) return { redirects: [], dmz: { enabled: false } };
          if (u.includes('/clients/list')) return { clients: [] };
          if (u.includes('/services/upnp')) return { enabled: true, running: true, leases: [{ int_ip: '192.168.10.20', int_port: upnpPort, ext_port: upnpPort, proto: 'TCP', desc: 'BT' }] };
          return {};
        },
        post: async () => ({ ok: true }),
      },
    };
    const natHost = await renderNatView(natCtx, 'nat?tab=upnp');
    env.doc.body.appendChild(natHost);
    await new Promise((r) => setTimeout(r, 15));
    upnpPort = 51499;
    let sawSkeleton = false;
    const origAppend = natHost.appendChild;
    const refreshP = natHost._silentRefresh();
    if (env.collectText(natHost).includes('正在读取 UPnP 映射列表')) sawSkeleton = true;
    await refreshP;
    natHost.appendChild = origAppend;
    assert.equal(sawSkeleton, false, 'NAT lazy UPnP tab must not flash loading skeleton on silent refresh');
    natHost._cleanup?.();

    // 3. Services DHCP silent refresh keeps root & KPI grid node identity
    let leaseCount = 1;
    const svcCtx = {
      store,
      viewState: {},
      api: {
        isReplayMode: () => false,
        get: async (u) => {
          if (u.includes('/services/dhcp')) {
            return {
              lan_ip: '192.168.10.1',
              pools: [{ name: 'lan', interface: 'lan', start: 100, limit: 150, ignore: false }],
              leases: Array.from({ length: leaseCount }, (_, i) => ({ hostname: `dev-${i}`, ip: `192.168.10.${100 + i}`, mac: `AA:BB:CC:DD:EE:0${i}`, expiry: 3600 })),
              static_leases: [],
              neighbors: [],
            };
          }
          if (u.includes('/services/lan')) return { ipaddr: '192.168.10.1', netmask: '255.255.255.0' };
          return { interfaces: [], routes: [] };
        },
        post: async () => ({ ok: true }),
      },
    };
    const svcRoot = await renderServicesView(svcCtx, 'dhcp');
    env.doc.body.appendChild(svcRoot);
    assert.equal(typeof svcRoot._silentRefresh, 'function', 'services root exposes _silentRefresh');
    const svcKpi1 = env.findAll(svcRoot, (n) => String(n.className).includes('svc-kpi-grid'))[0];
    assert.ok(svcKpi1, 'DHCP KPI grid mounted');

    leaseCount = 3;
    await svcRoot._silentRefresh();
    const svcKpi2 = env.findAll(svcRoot, (n) => String(n.className).includes('svc-kpi-grid'))[0];
    assert.equal(svcKpi2, svcKpi1, 'Services DHCP KPI grid node identity preserved across silent refresh');
    assert.match(env.collectText(svcKpi2), /当前活跃租约\s*3\s*台/, 'DHCP active lease count updated in place');
    svcRoot._cleanup?.();

    // 4. System Services silent refresh never flashes loading skeleton & preserves cards + live-node switch
    let svcRunning = false;
    const posted = [];
    const sysCtx = {
      store,
      viewState: {},
      sse: makeMockSse(),
      api: {
        isReplayMode: () => false,
        get: async () => ({
          services: [
            { name: 'ddns', enabled: true, running: svcRunning, rss_kb: 2048 },
            { name: 'dnsmasq', enabled: true, running: true, protected_core: true, rss_kb: 4096 },
          ],
        }),
        post: async (u) => { posted.push(u); return { ok: true }; },
      },
    };
    const sysHost = await renderSystemView(sysCtx, 'services');
    env.doc.body.appendChild(sysHost);
    assert.equal(typeof sysHost._silentRefresh, 'function', 'system view exposes _silentRefresh');
    const quickCard1 = env.findAll(sysHost, (n) => n.getAttribute('data-key') === 'sys-svc-quick')[0];
    const tableCard1 = env.findAll(sysHost, (n) => n.getAttribute('data-key') === 'sys-svc-table')[0];
    assert.ok(quickCard1 && tableCard1, 'system services cards mounted');

    svcRunning = true;
    const pSys = sysHost._silentRefresh();
    assert.equal(env.collectText(sysHost).includes('正在读取配置'), false, 'system/services silent refresh must never show loading skeleton');
    await pSys;

    const quickCard2 = env.findAll(sysHost, (n) => n.getAttribute('data-key') === 'sys-svc-quick')[0];
    const tableCard2 = env.findAll(sysHost, (n) => n.getAttribute('data-key') === 'sys-svc-table')[0];
    assert.equal(quickCard2, quickCard1, 'system/services quick card reference preserved across silent refresh');
    assert.equal(tableCard2, tableCard1, 'system/services table card reference preserved across silent refresh');
    assert.match(env.collectText(quickCard2), /已启用\s*1\s*\/\s*1/, 'system/services running counter updated in place');

    // Verify morphed live switch still posts against live checked state (Issue #18/#20 guard)
    const liveSwitch = env.findAll(quickCard2, (n) => n.tagName === 'INPUT' && n.getAttribute('type') === 'checkbox')[0];
    assert.ok(liveSwitch, 'quick switch exists');
    liveSwitch.checked = false;
    liveSwitch.dispatchEvent({ type: 'change' });
    await new Promise((r) => setTimeout(r, 15));
    assert.equal(posted.includes('/api/system/services/ddns/off'), true, 'morphed live switch dispatches /off action');
    sysHost._cleanup?.();
  } finally {
    env.restore();
  }
});

test('app-shell SSE delta deduplication, data-enter suppression, and silent-sync keep root node intact', async () => {
  const env = installDom();
  try {
    const sse = makeMockSse();
    const store = createStore({
      auth: { checked: true, authenticated: true, username: 'root', csrfToken: 't' },
      route: { domain: 'system', subRoute: 'services', hash: '#system/services' },
      sseStatus: 'connected',
    });
    let svcGets = 0;
    let ddnsRunning = false;
    const api = createApiClient({
      store,
      fetchImpl: async (url) => {
        if (String(url).includes('/api/system/services')) {
          svcGets += 1;
          return {
            ok: true,
            status: 200,
            headers: { get: () => 'application/json' },
            text: async () => JSON.stringify({
              services: [
                { name: 'ddns', enabled: true, running: ddnsRunning, rss_kb: 1024 },
                { name: 'dnsmasq', enabled: true, running: true, protected_core: true, rss_kb: 2048 },
              ],
            }),
          };
        }
        return {
          ok: true,
          status: 200,
          headers: { get: () => 'application/json' },
          text: async () => JSON.stringify({ ok: true }),
        };
      },
    });
    const rootEl = h('div', { id: 'app' });
    env.doc.body.appendChild(rootEl);

    const shell = mountAppShell({ rootEl, store, api, sse });
    await new Promise((r) => setTimeout(r, 40));

    const viewHost = env.findAll(rootEl, (n) => String(n.className).includes('view-host'))[0];
    assert.ok(viewHost && viewHost.firstChild, 'shell mounted system/services view');
    const viewRoot1 = viewHost.firstChild;
    const quickCard1 = env.findAll(viewHost, (n) => n.getAttribute('data-key') === 'sys-svc-quick')[0];
    assert.ok(quickCard1, 'quick card mounted inside shell');

    // Wait past 220ms entrance window so data-enter clears automatically
    await new Promise((r) => setTimeout(r, 260));
    assert.equal(viewHost.hasAttribute('data-enter'), false, 'data-enter cleared after entrance window');

    // Emit identical payload twice -> second must be deduplicated
    const payload1 = {
      seq: 10,
      services: [
        { name: 'ddns', enabled: true, running: true, rss_kb: 1024 },
        { name: 'dnsmasq', enabled: true, running: true, protected_core: true, rss_kb: 2048 },
      ],
    };
    ddnsRunning = true;
    const getsBefore = svcGets;
    sse.emit('sys_services.delta', payload1);
    await new Promise((r) => setTimeout(r, 30));
    assert.equal(viewHost.hasAttribute('data-enter'), false, 'silent SSE delta must not re-add data-enter');
    assert.equal(viewHost.firstChild, viewRoot1, 'viewHost root node preserved across SSE delta');
    assert.equal(
      env.findAll(viewHost, (n) => n.getAttribute('data-key') === 'sys-svc-quick')[0],
      quickCard1,
      'inner card reference preserved across shell SSE delta'
    );
    assert.match(env.collectText(quickCard1), /已启用\s*1\s*\/\s*1/, 'field updated in place from SSE delta');

    // Identical payload with only seq bumped -> skipped completely
    sse.emit('sys_services.delta', { ...payload1, seq: 11 });
    await new Promise((r) => setTimeout(r, 30));
    assert.equal(svcGets, getsBefore, 'duplicate SSE delta payload skipped with zero extra GETs');

    shell.destroy();
  } finally {
    env.restore();
  }
});

test('P0-1 & P0-2: security/nat DMZ keeps live pick/input/submit in sync and lazy IPv6/UPnP silent refresh never sticks on loading', async () => {
  const env = installDom();
  try {
    const store = createStore({ sseStatus: 'connected' });
    const posted = [];
    let dmzIp = '192.168.10.20';
    let clients = [{ ip: '192.168.10.20', hostname: 'NAS-1', online: true }];
    let upnpPort = 51413;
    let socatPort = 8443;

    const makeCtx = (tab) => ({
      store,
      viewState: { natTab: tab },
      api: {
        isReplayMode: () => false,
        get: async (u) => {
          if (u.includes('/security/nat')) return { redirects: [], dmz: { enabled: true, dest_ip: dmzIp, src_zone: 'wan' } };
          if (u.includes('/clients/list')) return { clients };
          if (u.includes('/services/upnp')) {
            await new Promise((r) => setTimeout(r, 15));
            return { enabled: true, running: true, leases: [{ int_ip: '192.168.10.20', int_port: upnpPort, ext_port: upnpPort, proto: 'TCP', desc: 'BT-Client' }] };
          }
          if (u.includes('/services/socat')) {
            await new Promise((r) => setTimeout(r, 15));
            return { installed: true, enabled: true, running: true, rules: [{ id: 's1', name: 'Web-V6', proto: 'tcp6', listen_port: socatPort, dest_addr: '192.168.10.20', dest_port: 443, enabled: true }] };
          }
          return {};
        },
        post: async (u, body) => { posted.push({ u, body }); return { ok: true }; },
      },
    });

    // 1. DMZ: after silent refresh with changed clients + dmzIp, pick -> dmzIn -> form.onSubmit all share live generation
    const dmzHost = await renderNatView(makeCtx('dmz'), 'nat?tab=dmz');
    env.doc.body.appendChild(dmzHost);
    const kpi1 = env.findAll(dmzHost, (n) => String(n.className).includes('sec-tel-grid'))[0];

    dmzIp = '192.168.10.50';
    clients = [
      { ip: '192.168.10.20', hostname: 'NAS-1', online: true },
      { ip: '192.168.10.88', hostname: 'GamePC', online: true },
    ];
    await dmzHost._silentRefresh();

    const kpi2 = env.findAll(dmzHost, (n) => String(n.className).includes('sec-tel-grid'))[0];
    assert.equal(kpi2, kpi1, 'NAT KPI grid preserved in place across silent refresh');

    const liveDmzIn = env.findAll(dmzHost, (n) => n.tagName === 'INPUT' && n.getAttribute('type') !== 'checkbox')[0];
    const livePick = env.findAll(dmzHost, (n) => n.tagName === 'SELECT')[0];
    const liveForm = env.findAll(dmzHost, (n) => n.tagName === 'FORM')[0];
    assert.equal(liveDmzIn.value, '192.168.10.50', 'DMZ input updated to latest server IP');

    // Select GamePC via live pick dropdown -> must populate live dmzIn (not detached dmzIn2)
    livePick.value = '192.168.10.88';
    livePick.dispatchEvent({ type: 'change' });
    assert.equal(liveDmzIn.value, '192.168.10.88', 'pick dropdown updates live DMZ input');

    // Turn off DMZ and submit -> POST must carry live dmzIn.value (192.168.10.88), not stale 192.168.10.20
    const liveSwitch = env.findAll(dmzHost, (n) => n.tagName === 'INPUT' && n.getAttribute('type') === 'checkbox')[0];
    liveSwitch.checked = false;
    liveForm.dispatchEvent({ type: 'submit' });
    await new Promise((r) => setTimeout(r, 20));
    assert.equal(posted.length, 1, 'DMZ submit posted once');
    assert.equal(posted[0].body.dest_ip, '192.168.10.88', 'DMZ form submit reads live dmzIn.value');
    assert.equal(posted[0].body.enabled, false, 'DMZ form submit reads live switch state');
    dmzHost._cleanup?.();

    // 2. Lazy IPv6 (socat) tab: silent refresh keeps live content (never loading placeholder) and updates port in place
    const v6Host = await renderNatView(makeCtx('ipv6'), 'nat?tab=ipv6');
    env.doc.body.appendChild(v6Host);
    assert.match(env.collectText(v6Host), /8443/, 'initial socat rule port rendered');

    socatPort = 9443;
    const v6RefreshP = v6Host._silentRefresh();
    assert.equal(env.collectText(v6Host).includes('正在读取 IPv6 端口转发规则'), false, 'socat silent refresh never flashes loading state');
    await v6RefreshP;
    assert.equal(env.collectText(v6Host).includes('正在读取 IPv6 端口转发规则'), false, 'socat never sticks on loading state after silent refresh');
    assert.match(env.collectText(v6Host), /9443/, 'socat silent refresh renders updated port into live DOM');
    v6Host._cleanup?.();

    // 3. Lazy UPnP tab: silent refresh never sticks on loading placeholder and renders updated UPnP lease port
    const upnpHost = await renderNatView(makeCtx('upnp'), 'nat?tab=upnp');
    env.doc.body.appendChild(upnpHost);
    assert.match(env.collectText(upnpHost), /51413/, 'initial UPnP lease port rendered');

    upnpPort = 51999;
    const upnpRefreshP = upnpHost._silentRefresh();
    assert.equal(env.collectText(upnpHost).includes('正在读取 UPnP 映射列表'), false, 'UPnP silent refresh never flashes loading state');
    await upnpRefreshP;
    assert.equal(env.collectText(upnpHost).includes('正在读取 UPnP 映射列表'), false, 'UPnP never sticks on loading state after silent refresh');
    assert.match(env.collectText(upnpHost), /51999/, 'UPnP silent refresh renders updated port into live DOM');
    upnpHost._cleanup?.();
  } finally {
    env.restore();
  }
});

test('P0-1: security/firewall keeps subtab switching and global defaults submit live across silent refresh', async () => {
  const env = installDom();
  try {
    const store = createStore({ capabilities: { has_hw_offload: true }, sseStatus: 'connected' });
    const posted = [];
    let synProtect = true;
    let ruleCount = 1;

    const fwCtx = {
      store,
      viewState: {},
      board: { capabilities: { has_hw_offload: true } },
      api: {
        isReplayMode: () => false,
        get: async (u) => {
          if (u.includes('/security/firewall')) {
            return {
              defaults: { input: 'REJECT', output: 'ACCEPT', forward: 'REJECT', synflood_protect: synProtect, flow_offloading: true, flow_offloading_hw: true, fullcone: false },
              zones: [{ name: 'wan', input: 'REJECT', output: 'ACCEPT', forward: 'REJECT', masq: true, mtu_fix: true }],
              snat: [{ id: 'sn1', name: 'SNAT-Office', src: 'wan', proto: 'all', target: 'MASQUERADE', enabled: true }],
            };
          }
          if (u.includes('/security/rules')) {
            return {
              rules: Array.from({ length: ruleCount }, (_, i) => ({ id: `r${i}`, name: `Rule-${i}`, src: 'wan', dest: 'lan', proto: 'tcp', dest_port: String(8000 + i), target: 'ACCEPT', enabled: true })),
            };
          }
          return { enabled: false };
        },
        post: async (u, body) => { posted.push({ u, body }); return { ok: true }; },
      },
    };

    const fwHost = await renderFirewallView(fwCtx, 'rules');
    env.doc.body.appendChild(fwHost);

    // Silent refresh with BOTH rule count change AND defaults.synflood_protect change
    ruleCount = 2;
    synProtect = false;
    await fwHost._silentRefresh();

    // 1. Clicking subtab 「安全区域」 and 「SNAT」 must update the live subHost (not detached subHost2)
    const zoneBtn = env.findAll(fwHost, (n) => n.tagName === 'BUTTON' && n.textContent.includes('安全区域'))[0];
    assert.ok(zoneBtn, 'zones subtab button exists');
    zoneBtn.click();
    assert.match(env.collectText(fwHost), /NAT 开/, 'clicking zones subtab after silent refresh switches live panel');

    const snatBtn = env.findAll(fwHost, (n) => n.tagName === 'BUTTON' && n.textContent.includes('SNAT'))[0];
    assert.ok(snatBtn, 'SNAT subtab button exists');
    snatBtn.click();
    assert.match(env.collectText(fwHost), /SNAT-Office/, 'clicking SNAT subtab after silent refresh switches live panel');

    // 2. Submitting global defaults form must post the LIVE synflood_protect switch value (not detached synS1)
    const liveForm = env.findAll(fwHost, (n) => n.tagName === 'FORM')[0];
    const switches = env.findAll(liveForm, (n) => n.tagName === 'INPUT' && n.getAttribute('type') === 'checkbox');
    // Order in gCard: [0] hwF, [1] swF, [2] synS, [3] fcS (hwOffloadAvail=true, flowOffloadAvail=true)
    const liveSynChk = switches[2];
    assert.equal(liveSynChk.checked, false, 'live synflood switch reflects server false after silent refresh');
    liveSynChk.checked = true;
    liveForm.dispatchEvent({ type: 'submit' });
    await new Promise((r) => setTimeout(r, 20));
    const saveCall = posted.find((p) => p.body?.action === 'update_defaults');
    assert.ok(saveCall, 'update_defaults POST executed');
    assert.equal(saveCall.body.synflood_protect, true, 'firewall form submit posts live synflood_protect state');
    fwHost._cleanup?.();
  } finally {
    env.restore();
  }
});

test('P0-1: security/access _sseBusy reads mounted live password inputs after silent refresh', async () => {
  const env = installDom();
  try {
    const store = createStore({ auth: { passwordEmpty: false }, sseStatus: 'connected' });
    let expSec = Math.floor(Date.now() / 1000) + 3600;
    const accCtx = {
      store,
      viewState: {},
      sse: makeMockSse(),
      api: {
        isReplayMode: () => false,
        get: async (u) => {
          if (u.includes('/security/sessions')) {
            return { sessions: [{ username: 'root', session_ref: 'sess-1', current: true, created_at_sec: expSec - 3600, expires_at_sec: expSec }] };
          }
          return {};
        },
        post: async () => ({ ok: true }),
      },
    };

    const accHost = await renderAccessView(accCtx, 'account');
    env.doc.body.appendChild(accHost);
    const pwInputs1 = env.findAll(accHost, (n) => n.tagName === 'INPUT' && n.getAttribute('type') === 'password');
    assert.equal(pwInputs1.length, 3, 'account password form has 3 password inputs');

    // Silent refresh with unchanged sessions AND with changed remaining-expiry display text
    await accHost._silentRefresh();
    expSec -= 600;
    await accHost._silentRefresh();

    const liveCurIn = env.findAll(accHost, (n) => n.tagName === 'INPUT' && n.getAttribute('type') === 'password')[0];
    assert.equal(liveCurIn, pwInputs1[0], 'password input preserved in place when only session display text changes');
    assert.equal(accHost._sseBusy(), false, 'clean password form reports not busy');

    liveCurIn.value = 'draft-secret';
    assert.equal(accHost._sseBusy(), true, 'typing in live password input must make _sseBusy() return true (never read detached curIn2)');
    accHost._cleanup?.();
  } finally {
    env.restore();
  }
});

test('P0-3: services/dhcp subtabs and services/dns upstream chip removal stay live after silent refresh', async () => {
  const env = installDom();
  try {
    const store = createStore({ sseStatus: 'connected' });

    // 1. DHCP: after dhcp.delta silent refresh, subtabs (静态 IP 绑定 / 局域网邻居) still switch live tbH
    let leaseCount = 1;
    const dhcpCtx = {
      store,
      viewState: {},
      api: {
        isReplayMode: () => false,
        get: async (u) => {
          if (u.includes('/services/dhcp')) {
            return {
              lan_ip: '192.168.10.1',
              pools: [{ name: 'lan', interface: 'lan', start: 100, limit: 150, ignore: false }],
              leases: Array.from({ length: leaseCount }, (_, i) => ({ hostname: `phone-${i}`, ip: `192.168.10.${100 + i}`, mac: `AA:BB:CC:DD:EE:0${i}`, expiry: 3600 })),
              static_leases: [{ id: 'st1', name: 'home-nas', ip: '192.168.10.50', mac: '11:22:33:44:55:66' }],
              neighbors: [{ ip: '192.168.10.77', mac: 'AA:11:22:33:44:55', device: 'br-lan', family: 'ipv4', state: 'REACHABLE' }],
            };
          }
          if (u.includes('/services/lan')) return { ipaddr: '192.168.10.1', netmask: '255.255.255.0' };
          return { interfaces: [], routes: [] };
        },
        post: async () => ({ ok: true }),
      },
    };
    const dhcpRoot = await renderServicesView(dhcpCtx, 'dhcp');
    env.doc.body.appendChild(dhcpRoot);
    const kpi1 = env.findAll(dhcpRoot, (n) => String(n.className).includes('svc-kpi-grid'))[0];

    leaseCount = 3;
    await dhcpRoot._silentRefresh();
    const kpi2 = env.findAll(dhcpRoot, (n) => String(n.className).includes('svc-kpi-grid'))[0];
    assert.equal(kpi2, kpi1, 'DHCP KPI grid preserved across silent refresh');

    const staticBtn = env.findAll(dhcpRoot, (n) => n.tagName === 'BUTTON' && n.textContent.includes('静态 IP 绑定'))[0];
    assert.ok(staticBtn, 'static binding subtab button exists');
    staticBtn.click();
    assert.match(env.collectText(dhcpRoot), /home-nas/, 'clicking 静态 IP 绑定 after dhcp.delta updates live table');

    const neighBtn = env.findAll(dhcpRoot, (n) => n.tagName === 'BUTTON' && n.textContent.includes('局域网邻居'))[0];
    assert.ok(neighBtn, 'neighbors subtab button exists');
    neighBtn.click();
    assert.match(env.collectText(dhcpRoot), /192\.168\.10\.77/, 'clicking 局域网邻居 after dhcp.delta updates live table');
    dhcpRoot._cleanup?.();

    // 2. DNS: after dns.delta silent refresh, upstream chip × removes from live DOM, sets _sseBusy, and submits updated servers
    const dnsPosted = [];
    let servers = ['223.5.5.5', '119.29.29.29'];
    const dnsCtx = {
      store,
      viewState: {},
      api: {
        isReplayMode: () => false,
        get: async () => ({ cachesize: 1500, noresolv: false, rebind_protection: true, optimistic_cache: true, stale_window_sec: 60, servers, hosts: [] }),
        post: async (u, body) => { dnsPosted.push({ u, body }); return { ok: true }; },
      },
    };
    const dnsRoot = await renderServicesView(dnsCtx, 'dns');
    env.doc.body.appendChild(dnsRoot);

    servers = ['223.5.5.5', '119.29.29.29', '1.1.1.1'];
    await dnsRoot._silentRefresh();
    assert.match(env.collectText(dnsRoot), /1\.1\.1\.1/, 'DNS silent refresh renders updated upstream chip');

    const removeBtn = env.findAll(dnsRoot, (n) => n.tagName === 'BUTTON' && n.getAttribute('aria-label') === '移除 1.1.1.1')[0];
    assert.ok(removeBtn, 'upstream chip remove button exists');
    removeBtn.click();
    assert.equal(env.collectText(dnsRoot).includes('1.1.1.1'), false, 'clicking × after dns.delta removes chip from live DOM');
    assert.equal(dnsRoot._sseBusy(), true, 'root._sseBusy() reflects live dnsDirty state after silent refresh');

    const dnsForm = env.findAll(dnsRoot, (n) => n.tagName === 'FORM')[0];
    dnsForm.dispatchEvent({ type: 'submit' });
    await new Promise((r) => setTimeout(r, 20));
    assert.equal(dnsPosted.length, 1, 'DNS form submit posted');
    assert.deepEqual(dnsPosted[0].body.servers, ['223.5.5.5', '119.29.29.29'], 'DNS form submit sends live servers array after × removal');
    dnsRoot._cleanup?.();
  } finally {
    env.restore();
  }
});

test('P0-4: silent-sync never stitches button-driven sibling subtrees across render generations', async () => {
  const env = installDom();
  try {
    const store = createStore({
      auth: { checked: true, authenticated: true, username: 'root', csrfToken: 't' },
      route: { domain: '_test_btn_sync', subRoute: '' },
      sseStatus: 'connected',
    });
    let gen = 0;
    let count = 1;
    const renderCustom = async () => {
      const myGen = ++gen;
      const pane = h('div', { class: 'detail-pane' }, `gen-${myGen}:initial-${count}`);
      const btn = h('button', {
        type: 'button',
        class: 'switch-btn',
        onClick: () => { pane.textContent = `gen-${myGen}:clicked-${count}`; },
      }, `Items (${count})`);
      return h('div', { class: 'stack' }, h('div', { class: 'toolbar' }, btn), pane);
    };

    const viewHost = h('div', { class: 'view-host' });
    env.doc.body.appendChild(viewHost);
    const api = { get: async () => ({}) };
    const ctx = { store, api };
    viewHost.appendChild(await renderCustom());

    const ctrl = createSilentSyncController({
      store,
      api,
      getViewHost: () => viewHost,
      buildCtx: () => ctx,
      isShellMounted: () => true,
      isShellDestroyed: () => false,
      isViewDirty: () => false,
      clearViewDirty: () => {},
      isLogoutOpen: () => false,
      getRenderState: () => ({ renderSeq: 1, lastRenderRouteKey: '_test_btn_sync:' }),
      renderRoute: renderCustom,
    });

    count = 2;
    await ctrl.silentRefreshActiveView('test.delta', null);

    const liveBtn = env.findAll(viewHost, (n) => n.tagName === 'BUTTON')[0];
    const livePane = env.findAll(viewHost, (n) => String(n.className).includes('detail-pane'))[0];
    assert.equal(liveBtn.textContent, 'Items (2)', 'button label updated');
    liveBtn.click();
    assert.equal(livePane.textContent, 'gen-2:clicked-2', 'clicking live button mutates live sibling pane from the same generation');
  } finally {
    env.restore();
  }
});

test('P1-5: system/services mkPills updates active class on live DOM button after sys_services.delta morph', async () => {
  const env = installDom();
  try {
    const store = createStore({ sseStatus: 'connected' });
    let ddnsRunning = false;
    const sysCtx = {
      store,
      viewState: {},
      sse: makeMockSse(),
      api: {
        isReplayMode: () => false,
        get: async () => ({
          services: [
            { name: 'ddns', enabled: true, running: ddnsRunning, rss_kb: 2048 },
            { name: 'dnsmasq', enabled: true, running: true, protected_core: true, rss_kb: 4096 },
          ],
        }),
        post: async () => ({ ok: true }),
      },
    };
    const sysHost = await renderSystemView(sysCtx, 'services');
    env.doc.body.appendChild(sysHost);

    // Trigger silent morph (changes running count & badges)
    ddnsRunning = true;
    await sysHost._silentRefresh();

    const pills = env.findAll(sysHost, (n) => n.tagName === 'BUTTON' && String(n.className).includes('scenario-pill'));
    const allPill = pills.find((b) => b.textContent.includes('全部'));
    const corePill = pills.find((b) => b.textContent.includes('系统核心'));
    assert.ok(allPill && corePill, 'service filter pills mounted');
    assert.equal(allPill.classList.contains('active'), true, 'initial all pill is active');

    corePill.click();
    assert.equal(corePill.classList.contains('active'), true, 'clicked live core pill gains active class after morph');
    assert.equal(allPill.classList.contains('active'), false, 'previous live all pill loses active class after morph');
    sysHost._cleanup?.();
  } finally {
    env.restore();
  }
});

test('P1-6: tx-banner 409 TX_RELOADING retry wait resets confirmSucceeded so rollback still triggers notifyReverted', async () => {
  const env = installDom();
  try {
    const store = createStore({
      auth: { checked: true, authenticated: true, username: 'root', csrfToken: 't' },
      txStatus: { tx_id: 'tx-409-test', tx_kind: 'network', phase: 'pending_confirm', pending: true, deadline_remaining_s: 30, deadline_total_s: 90 },
    });
    let cacheCleared = 0;
    let activeViewRefreshes = 0;
    let revertedEvents = 0;
    env.win.addEventListener('ferro:tx-reverted', () => { revertedEvents += 1; });

    const bannerHost = h('div');
    const txModalHost = h('div');
    env.doc.body.appendChild(bannerHost);
    env.doc.body.appendChild(txModalHost);

    const api = {
      clearCache: () => { cacheCleared += 1; },
      post: async (url) => {
        if (url === '/api/tx/confirm') {
          const err = new Error('配置正在重载生效中');
          err.status = 409;
          err.code = 'TX_RELOADING';
          throw err;
        }
        return { ok: true };
      },
    };

    const ctrl = createTxBannerController({
      store,
      api,
      getBannerHost: () => bannerHost,
      getTxModalHost: () => txModalHost,
      isShellMounted: () => true,
      isShellDestroyed: () => false,
      canRefreshActiveViewOnRevert: () => true,
      renderActiveView: () => { activeViewRefreshes += 1; },
    });

    ctrl.renderBanners();
    const confirmBtn = env.findAll(txModalHost, (n) => n.tagName === 'BUTTON' && n.textContent.includes('确认保留'))[0];
    assert.ok(confirmBtn, 'confirm button rendered');

    // Click confirm -> receives 409 TX_RELOADING -> enters delayed retry wait
    confirmBtn.click();
    await new Promise((r) => setTimeout(r, 25));
    assert.equal(confirmBtn.textContent, '配置生效中…', 'banner entered 409 TX_RELOADING retry wait');

    // While waiting for retry, backend rolls back the transaction -> txStatus transitions to rolled_back
    store.setState({ txStatus: { tx_id: 'tx-409-test', phase: 'rolled_back', pending: false, rolled_back: true } });
    ctrl.renderBanners();

    assert.equal(cacheCleared, 1, 'api.clearCache() must be called when TX rolls back during 409 retry wait');
    assert.equal(activeViewRefreshes, 1, 'active view must refresh when TX rolls back during 409 retry wait');
    assert.equal(revertedEvents, 1, 'ferro:tx-reverted event must be dispatched (not swallowed by stale txConfirmSucceeded)');
    ctrl.destroy();
  } finally {
    env.restore();
  }
});
