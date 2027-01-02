// SPDX-License-Identifier: GPL-2.0-only
// Regression tests for Overview capacity-scaled CPU utilization and adaptive WAN circuit polling.

import test from 'node:test';
import assert from 'node:assert/strict';
import { createStore } from '../../package/ferro/ferro-web/src/lib/store.js';
import { createCircuitPanel } from '../../package/ferro/ferro-web/src/lib/workbench.js';
import {
  computeEffectiveCpuPct,
  renderView as renderOverviewView,
} from '../../package/ferro/ferro-web/src/views/overview/index.js';

function installMiniDom() {
  const prevDoc = globalThis.document;
  const prevWin = globalThis.window;
  const docListeners = Object.create(null);

  function makeNode(tag) {
    return {
      nodeType: 1,
      tagName: String(tag).toUpperCase(),
      attrs: Object.create(null),
      style: Object.create(null),
      dataset: Object.create(null),
      children: [],
      listeners: Object.create(null),
      className: '',
      textContent: '',
      hidden: false,
      disabled: false,
      isConnected: true,
      get firstChild() { return this.children[0] || null; },
      get childElementCount() { return this.children.length; },
      setAttribute(k, v) {
        this.attrs[k] = String(v);
        if (k === 'class') this.className = String(v);
        if (k === 'title') this.title = String(v);
        if (k === 'hidden') this.hidden = true;
      },
      getAttribute(k) { return this.attrs[k] ?? null; },
      removeAttribute(k) { delete this.attrs[k]; if (k === 'hidden') this.hidden = false; },
      appendChild(c) { this.children.push(c); return c; },
      removeChild(c) {
        const i = this.children.indexOf(c);
        if (i >= 0) this.children.splice(i, 1);
        return c;
      },
      insertBefore(c, ref) {
        const i = this.children.indexOf(ref);
        if (i >= 0) this.children.splice(i, 0, c);
        else this.children.push(c);
        return c;
      },
      addEventListener(ev, fn) { (this.listeners[ev] ||= []).push(fn); },
      removeEventListener(ev, fn) {
        if (!this.listeners[ev]) return;
        this.listeners[ev] = this.listeners[ev].filter((f) => f !== fn);
      },
      async click() {
        const e = { preventDefault() {}, stopPropagation() {}, target: this, currentTarget: this };
        for (const fn of this.listeners.click || []) await fn(e);
      },
      remove() {},
    };
  }

  function findAll(root, pred, out = []) {
    if (!root) return out;
    if (pred(root)) out.push(root);
    for (const c of root.children || []) findAll(c, pred, out);
    return out;
  }

  function collectText(node) {
    if (!node) return '';
    if (node.nodeType === 3) return node.textContent || '';
    return (node.textContent || '') + (node.children || []).map(collectText).join(' ');
  }

  globalThis.document = {
    hidden: false,
    documentElement: makeNode('html'),
    body: makeNode('body'),
    createElement: (t) => makeNode(t),
    createElementNS: (_ns, t) => makeNode(t),
    createTextNode: (s) => ({ nodeType: 3, textContent: String(s) }),
    createDocumentFragment: () => ({ nodeType: 11, children: [], appendChild(c) { this.children.push(c); return c; } }),
    addEventListener(ev, fn) { (docListeners[ev] ||= []).push(fn); },
    removeEventListener(ev, fn) {
      if (!docListeners[ev]) return;
      docListeners[ev] = docListeners[ev].filter((f) => f !== fn);
    },
    dispatch(ev) {
      for (const fn of docListeners[ev] || []) fn();
    },
  };
  globalThis.window = {
    location: { hash: '#overview' },
    addEventListener() {},
    removeEventListener() {},
  };

  return {
    findAll,
    collectText,
    restore() {
      if (prevDoc === undefined) delete globalThis.document;
      else globalThis.document = prevDoc;
      if (prevWin === undefined) delete globalThis.window;
      else globalThis.window = prevWin;
    },
  };
}

test('computeEffectiveCpuPct scales down-clocked CPU to full-frequency capacity and preserves full-clock & fallback bounds', () => {
  // Missing / invalid rawPct returns null
  assert.equal(computeEffectiveCpuPct(null, 500_000, 1_200_000), null);
  assert.equal(computeEffectiveCpuPct(undefined, 500_000, 1_200_000), null);
  assert.equal(computeEffectiveCpuPct('', 500_000, 1_200_000), null);

  // Down-clocked: 6% busy @ 500 MHz on a 1.2 GHz chip == 3% capacity-scaled utilization
  assert.equal(computeEffectiveCpuPct(6, 500_000, 1_200_000), 3);
  assert.equal(computeEffectiveCpuPct(5, 500_000, 1_200_000), 2);
  assert.equal(computeEffectiveCpuPct(100, 600_000, 1_200_000), 50);

  // Full frequency or turbo (>= maxKhz): exact raw utilization, never inflated
  assert.equal(computeEffectiveCpuPct(18, 1_200_000, 1_200_000), 18);
  assert.equal(computeEffectiveCpuPct(18, 1_400_000, 1_200_000), 18);

  // Missing frequency metadata: fallback to clamped rawPct
  assert.equal(computeEffectiveCpuPct(14, 0, 1_200_000), 14);
  assert.equal(computeEffectiveCpuPct(14, 500_000, 0), 14);
  assert.equal(computeEffectiveCpuPct(14, null, null), 14);

  // Clamp 0..100
  assert.equal(computeEffectiveCpuPct(125, 1_200_000, 1_200_000), 100);
  assert.equal(computeEffectiveCpuPct(-4, 500_000, 1_200_000), 0);
});

test('Overview CPU ring & modal transparently show capacity-scaled utilization when down-clocked and exact raw when full-clock', async () => {
  const dom = installMiniDom();
  try {
    const store = createStore({ route: { domain: 'overview', subRoute: 'overview' }, clients: [] });
    const makeCtx = (cpuPayload) => ({
      store,
      api: {
        isReplayMode: () => false,
        get: async (url) => {
          if (url === '/api/overview') {
            return {
              board_id: 'g100s-17n3',
              home: {
                pon: { mode: 'xgpon', state: 'O5', rx_dbm: -17.9, tx_dbm: 2.3 },
                wan: { up: true, proto: 'pppoe', ip: '116.228.142.87' },
                cpu: cpuPayload,
                thermal: { soc_c: 52.4 },
              },
            };
          }
          return {};
        },
        post: async () => ({ ok: true }),
      },
    });

    // Case 1: Down-clocked schedutil @ 500 MHz (max 1.2 GHz)
    const viewScaled = await renderOverviewView(makeCtx({
      total_pct: 6,
      cpu0_pct: 5,
      cpu1_pct: 7,
      per_core_pct: [5, 7],
      cpu0_khz: 500_000,
      cpu1_khz: 500_000,
      per_core_khz: [500_000, 500_000],
      min_khz: 500_000,
      max_khz: 1_200_000,
      governor: 'schedutil',
      load1: '0.12',
    }), 'overview');

    const cpuBtn = dom.findAll(viewScaled, (n) => n.tagName === 'BUTTON' && String(n.className).includes('gauge-cpu'))[0];
    assert.ok(cpuBtn, 'CPU ring button must exist');
    const cpuText = dom.collectText(cpuBtn);
    assert.ok(cpuText.includes('3%'), `expected scaled 3% on CPU ring, got: ${cpuText}`);
    assert.ok(cpuText.includes('500MHz') && cpuText.includes('2%'), `expected scaled C0 500MHz 2%, got: ${cpuText}`);
    assert.ok(cpuText.includes('52.4 °C'), 'CPU ring subline must keep clean temperature readout');
    assert.ok(cpuBtn.title.includes('满频等效占用：3%（按 1.2GHz 满频折算）'), `tooltip must disclose scaled basis: ${cpuBtn.title}`);
    assert.ok(cpuBtn.title.includes('当前主频占比：6%（现频 500MHz 下）'), `tooltip must disclose raw freq pct: ${cpuBtn.title}`);

    await cpuBtn.click();
    const modalTxt = dom.collectText(store.getState().modal.content);
    assert.ok(modalTxt.includes('满频等效占用') && modalTxt.includes('3%（按 1.2GHz 满频折算）'), modalTxt);
    assert.ok(modalTxt.includes('当前主频占比') && modalTxt.includes('6%（现频 500MHz 下）'), modalTxt);
    assert.ok(modalTxt.includes('2% · 500MHz（现频 5%）'), modalTxt);
    assert.ok(modalTxt.includes('自动（500MHz–1.2GHz）'), modalTxt);
    store.closeModal();
    viewScaled._cleanup?.();

    // Case 2: Full frequency @ 1.2 GHz (max 1.2 GHz) — no duplicate parenthetical raw pct
    store.setState({ overview: null });
    const viewFull = await renderOverviewView(makeCtx({
      total_pct: 18,
      cpu0_pct: 20,
      cpu1_pct: 16,
      per_core_pct: [20, 16],
      cpu0_khz: 1_200_000,
      cpu1_khz: 1_200_000,
      per_core_khz: [1_200_000, 1_200_000],
      min_khz: 500_000,
      max_khz: 1_200_000,
      governor: 'performance',
    }), 'overview');
    const cpuBtnFull = dom.findAll(viewFull, (n) => n.tagName === 'BUTTON' && String(n.className).includes('gauge-cpu'))[0];
    assert.ok(dom.collectText(cpuBtnFull).includes('18%'));
    await cpuBtnFull.click();
    const modalFullTxt = dom.collectText(store.getState().modal.content);
    assert.ok(modalFullTxt.includes('18%（按 1.2GHz 满频折算）'), modalFullTxt);
    assert.equal(modalFullTxt.includes('当前主频占比'), false, 'full-clock modal must not duplicate 当前主频占比');
    assert.equal(modalFullTxt.includes('现频 '), false, 'full-clock cores must not duplicate parenthetical 现频');
    store.closeModal();
    viewFull._cleanup?.();
  } finally {
    dom.restore();
  }
});

test('createCircuitPanel skips duplicate immediate poll after external feed and adapts timeout (30s hidden / 12s visible / 5s multiwan)', async () => {
  const dom = installMiniDom();
  const prevSetTimeout = globalThis.setTimeout;
  const prevClearTimeout = globalThis.clearTimeout;
  const prevSetInterval = globalThis.setInterval;
  const scheduled = [];
  const cleared = new Set();
  let nextId = 1;
  let intervalCalls = 0;

  globalThis.setTimeout = (fn, ms) => {
    const id = nextId++;
    scheduled.push({ id, fn, ms });
    return id;
  };
  globalThis.clearTimeout = (id) => { cleared.add(id); };
  globalThis.setInterval = () => { intervalCalls++; return 9999; };

  try {
    const store = createStore({ route: { domain: 'overview', subRoute: 'overview' } });
    let pollCount = 0;
    const singleHealthyWan = {
      interfaces: [{
        name: 'wan', zone: 'wan', proto: 'pppoe', up: true,
        device: 'pppoe-wan', config_device: 'pon.41', ipaddr: '116.228.142.87', uptime: 3600,
        rx_bytes: 1000, tx_bytes: 500,
      }],
    };
    const multiWanData = {
      interfaces: [
        {
          name: 'wan', zone: 'wan', proto: 'pppoe', up: true,
          device: 'pppoe-wan', config_device: 'pon.41', ipaddr: '116.228.142.87', uptime: 3600,
          rx_bytes: 1000, tx_bytes: 500,
        },
        {
          name: 'wan2', zone: 'wan', proto: 'pppoe', up: true,
          device: 'pppoe-wan2', config_device: 'pon.42', ipaddr: '116.228.142.88', uptime: 3600,
          rx_bytes: 2000, tx_bytes: 800,
        },
      ],
    };

    const panel = createCircuitPanel({
      store,
      api: {
        isReplayMode: () => false,
        get: async () => { pollCount++; return singleHealthyWan; },
      },
    }, 'overview');

    // Feed external /api/wan/interfaces data first (single healthy WAN -> el.hidden === true)
    panel.update({ interfaces: singleHealthyWan });
    assert.equal(panel.el.hidden, true, 'single healthy WAN must hide circuit strip on overview');

    // start() within 5s of external feed must NOT fire duplicate poll(), and must schedule 30000ms timeout
    panel.start();
    assert.equal(intervalCalls, 0, 'createCircuitPanel must never use 4s setInterval');
    assert.equal(pollCount, 0, 'start() must skip immediate poll() when external data arrived < 5s ago');
    assert.equal(scheduled.length, 1);
    assert.equal(scheduled[0].ms, 30000, 'hidden single-WAN overview panel must schedule 30s keepalive');

    // Feeding multi-WAN makes panel visible (!el.hidden) and reschedules to 12000ms
    panel.update({ interfaces: multiWanData });
    assert.equal(panel.el.hidden, false, 'multi-WAN overview panel must become visible');
    assert.equal(cleared.has(scheduled[0].id), true, 'old 30s timer must be cleared on visibility change');
    assert.equal(scheduled.at(-1).ms, 12000, 'visible multi-WAN overview panel must poll at 12s');

    // Hidden document clears timer and stops polling
    globalThis.document.hidden = true;
    globalThis.document.dispatch('visibilitychange');
    assert.equal(cleared.has(scheduled.at(-1).id), true, 'document.hidden must clear active timer');

    panel.stop();

    // Multiwan mode must poll at 5000ms
    globalThis.document.hidden = false;
    scheduled.length = 0;
    const mwanPanel = createCircuitPanel({
      store,
      api: {
        isReplayMode: () => false,
        get: async () => { pollCount++; return multiWanData; },
      },
    }, 'multiwan');
    mwanPanel.update({ interfaces: multiWanData });
    mwanPanel.start();
    assert.equal(pollCount, 0, 'multiwan start() also skips duplicate poll within 5s of external feed');
    assert.equal(scheduled.at(-1).ms, 5000, 'multiwan mode must schedule 5s poll');
    mwanPanel.stop();
    assert.equal(cleared.has(scheduled.at(-1).id), true, 'stop() must clear pending timer');
  } finally {
    globalThis.setTimeout = prevSetTimeout;
    globalThis.clearTimeout = prevClearTimeout;
    globalThis.setInterval = prevSetInterval;
    dom.restore();
  }
});

test('Overview 280ms probe fetches /api/wan/interfaces only once (zero duplicate ubus fork on load)', async () => {
  const dom = installMiniDom();
  try {
    const store = createStore({ route: { domain: 'overview', subRoute: 'overview' }, clients: [] });
    let wanCalls = 0;
    const view = await renderOverviewView({
      store,
      api: {
        isReplayMode: () => false,
        get: async (url) => {
          if (url === '/api/wan/interfaces') {
            wanCalls++;
            return {
              interfaces: [{ name: 'wan', proto: 'pppoe', up: true, ipaddr: '116.228.142.87', uptime: 3600 }],
            };
          }
          if (url === '/api/overview') {
            return {
              home: {
                pon: { mode: 'xgpon', state: 'O5', rx_dbm: -17.9 },
                wan: { up: true, proto: 'pppoe', ip: '116.228.142.87' },
              },
            };
          }
          return {};
        },
        post: async () => ({ ok: true }),
      },
    }, 'overview');

    await new Promise((r) => setTimeout(r, 380));
    assert.equal(wanCalls, 1, `expected exactly 1 /api/wan/interfaces call on overview load, got ${wanCalls}`);
    view._cleanup?.();
  } finally {
    dom.restore();
  }
});
