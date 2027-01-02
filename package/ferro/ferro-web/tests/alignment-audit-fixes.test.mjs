// SPDX-License-Identifier: GPL-2.0-only
// Regression tests for Full-Stack Alignment Audit frontend fixes:
//  1. storage.js copyText import & invocation on CIFS endpoint-bridge
//  2. overview/index.js + wifi-deck.js /api/wireless/ssids parallel fetch, MLO & standalone SSID/QR wiring
//  3. wan/pon-auth-form.js omits mode:"auto" and computePonAuthDiff stays accurate
//  4. overview/apps-card.js enforces max=2500 Mbps & omits app_id when <= 0
//  5. single-owner ota-flash.js / ddns-socat.js tabs & canonicalized route links

import test from 'node:test';
import assert from 'node:assert/strict';

import { createStore } from '../src/lib/store.js';
import { renderStorage } from '../src/views/services/storage.js';
import { renderDdns, renderSocatPanel, renderUpnpPanel } from '../src/views/services/ddns-socat.js';
import { renderView as renderServicesView } from '../src/views/services/index.js';
import { renderView as renderOverviewView } from '../src/views/overview/index.js';
import { overviewCache } from '../src/views/overview/helpers.js';
import { mergeWirelessRadiosAndSsids, resolveWifiQrSnapshot, openWifiQrModal } from '../src/views/overview/wifi-deck.js';
import { createAppsCtrl } from '../src/views/overview/apps-card.js';
import { renderPonAuthForm } from '../src/views/wan/pon-auth-form.js';
import { computePonAuthDiff } from '../src/views/wan/pon-helpers.js';
import { renderPonTelemetry } from '../src/views/wan/pon-telemetry.js';
import { renderInterfacesTab } from '../src/views/wan/interfaces.js';
import { generalTab, otaTab } from '../src/views/system/ota-flash.js';
import { ROUTES as STORE_ROUTES } from '../src/views/system/app-store-catalog.js';

function installMiniDom({ withWindow = false, clipboard = null } = {}) {
  const prevDoc = globalThis.document;
  const prevWin = globalThis.window;
  const prevNavDesc = Object.getOwnPropertyDescriptor(globalThis, 'navigator');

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
      selected: false,
      isConnected: true,
      get firstChild() { return this.children[0] || null; },
      get childNodes() { return this.children; },
      get childElementCount() { return this.children.length; },
      get options() { return this.children.filter((c) => c.tagName === 'OPTION'); },
      setAttribute(k, v) {
        this.attrs[k] = String(v);
        if (k === 'value') this.value = String(v);
        if (k === 'class') this.className = String(v);
        if (k === 'title') this.title = String(v);
      },
      getAttribute(k) { return this.attrs[k]; },
      removeAttribute(k) { delete this.attrs[k]; },
      appendChild(c) {
        if (!c) return c;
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
        const event = {
          type: ev,
          target: this,
          currentTarget: this,
          defaultPrevented: false,
          preventDefault() { this.defaultPrevented = true; },
          stopPropagation() {},
          ...extra,
        };
        for (const fn of [...(this.listeners[ev] || [])]) {
          await fn(event);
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
      focus() {},
      select() {},
      querySelector(sel) {
        if (sel.startsWith('.')) {
          const clsName = sel.slice(1);
          return findAll(this, (n) => String(n.className || '').split(/\s+/).includes(clsName))[0] || null;
        }
        return null;
      },
      querySelectorAll(sel) {
        if (sel.startsWith('.')) {
          const clsName = sel.slice(1);
          return findAll(this, (n) => String(n.className || '').split(/\s+/).includes(clsName));
        }
        return [];
      },
    };
    return node;
  }

  function findAll(root, pred, out = []) {
    if (!root || typeof root !== 'object') return out;
    if (pred(root)) out.push(root);
    for (const ch of root.children || []) findAll(ch, pred, out);
    return out;
  }

  function collectText(node) {
    if (!node) return '';
    if (typeof node === 'string') return node;
    if (node.nodeType === 3) return node.textContent || '';
    const own = node.textContent || '';
    const kids = (node.children || []).map(collectText).join(' ');
    return `${own} ${kids}`.trim();
  }

  const body = makeNode('body');
  const docListeners = Object.create(null);
  globalThis.document = {
    body,
    documentElement: makeNode('html'),
    visibilityState: 'visible',
    addEventListener: (ev, fn) => { (docListeners[ev] ||= []).push(fn); },
    removeEventListener: (ev, fn) => {
      const arr = docListeners[ev];
      if (!arr) return;
      const i = arr.indexOf(fn);
      if (i >= 0) arr.splice(i, 1);
    },
    createElement: (tag) => makeNode(tag),
    createElementNS: (_ns, tag) => makeNode(tag),
    createTextNode: (t) => ({ nodeType: 3, textContent: String(t ?? ''), remove() { this.parentNode?.removeChild(this); } }),
    createDocumentFragment: () => makeNode('#fragment'),
    execCommand: () => true,
  };

  if (withWindow) {
    const winListeners = Object.create(null);
    globalThis.window = {
      addEventListener: (ev, fn) => { (winListeners[ev] ||= []).push(fn); },
      removeEventListener: (ev, fn) => {
        const arr = winListeners[ev];
        if (!arr) return;
        const i = arr.indexOf(fn);
        if (i >= 0) arr.splice(i, 1);
      },
    };
  }
  if (clipboard) {
    Object.defineProperty(globalThis, 'navigator', {
      configurable: true,
      writable: true,
      value: { clipboard },
    });
  }

  return {
    findAll,
    collectText,
    restore() {
      if (prevDoc === undefined) delete globalThis.document;
      else globalThis.document = prevDoc;
      if (withWindow) {
        if (prevWin === undefined) delete globalThis.window;
        else globalThis.window = prevWin;
      }
      if (clipboard) {
        if (prevNavDesc) Object.defineProperty(globalThis, 'navigator', prevNavDesc);
        else delete globalThis.navigator;
      }
    },
  };
}

test('1. [P0] storage.js imports and invokes copyText cleanly on CIFS endpoint bridge click', async () => {
  const copied = [];
  const dom = installMiniDom({
    clipboard: { writeText: async (text) => { copied.push(text); } },
  });
  try {
    const store = createStore();
    const toasts = [];
    store.toast = (msg, tone) => toasts.push({ msg, tone });
    const ctx = {
      store,
      api: {
        isReplayMode: () => false,
        get: async (url) => {
          if (url === '/api/services/storage') {
            return {
              disks: [],
              mounts: [],
              shares: [],
              cifs_supported: true,
              cifs_mounts: [{
                id: 'nas1',
                server: '192.168.10.50',
                share: 'Media',
                mountpoint: '/mnt/nas-media',
                mounted: true,
                smbver: '3.0',
                mode: 'rw',
                username: 'nasuser',
                has_password: true,
              }],
            };
          }
          if (url === '/api/services/file-transfer') return { files: [] };
          return {};
        },
        post: async () => ({ ok: true }),
      },
    };
    const vs = { sTab: 'cifs' };
    const node = await renderStorage(ctx, async () => {}, vs);
    const bridgeBtn = dom.findAll(node, (n) => n.tagName === 'BUTTON' && String(n.className).includes('endpoint-bridge'))[0];
    assert.ok(bridgeBtn, 'CIFS card must render .endpoint-bridge copy button');
    await bridgeBtn.click();
    assert.deepEqual(copied, ['/mnt/nas-media']);
    assert.ok(toasts.some((t) => t.tone === 'ok' && t.msg.includes('/mnt/nas-media')));
  } finally {
    dom.restore();
  }
});

test('2a. [P0/P1] overview wifi-deck resolves real MLO & dual-band standalone SSIDs, encryption, hidden flag, and multi-SSID QR options', async () => {
  const dom = installMiniDom();
  try {
    const store = createStore();
    const ctx = { store, board: { capabilities: { has_wifi: true } } };

    // Scenario A: Wi-Fi 7 MLO active + hidden primary + enabled guest SSID + disabled default band SSIDs
    const mloMerged = mergeWirelessRadiosAndSsids(
      {
        radios: [
          { name: 'radio0', band: '2g', disabled: false, active_channel: 6, active_width_mhz: 40, txpower: 'auto' },
          { name: 'radio1', band: '5g', disabled: false, active_channel: 36, active_width_mhz: 160, live_txpower_dbm: 23 },
        ],
      },
      {
        ssids: [
          { name: 'zte_wifi7_mlo', uci_section: 'zte_wifi7_mlo', device: 'radio0,radio1', ssid: 'FerroMLO-7', encryption: 'sae', has_key: true, mlo: true, mld: 'zte-mld0', hidden: true, disabled: false, role: 'mlo', managed: true, is_primary: true },
          { name: 'default_radio0', device: 'radio0', ssid: 'Legacy-2G', encryption: 'sae-mixed', has_key: true, disabled: true, role: 'primary', is_primary: true },
          { name: 'default_radio1', device: 'radio1', ssid: 'Legacy-5G', encryption: 'sae-mixed', has_key: true, disabled: true, role: 'primary', is_primary: true },
          { name: 'guest_2g', device: 'radio0', ssid: 'Ferro-Guest', encryption: 'none', has_key: false, hidden: false, disabled: false, role: 'guest', is_primary: false },
        ],
      }
    );
    assert.equal(mloMerged.mlo_ifaces.length, 1, 'mergeWirelessRadiosAndSsids must derive mlo_ifaces from /api/wireless/ssids');

    const mloResolved = resolveWifiQrSnapshot(
      {
        capabilities: { has_wifi: true },
        wifi7_live: { mlo: { configured: true, active: true, links: 2, ssid: 'FerroMLO-7' } },
        home: { wifi: { ap24_up: true, ap5_up: true } },
      },
      mloMerged
    );
    assert.equal(mloResolved.mainSsid, 'FerroMLO-7', 'MLO primary SSID must resolve');
    assert.equal(mloResolved.enc, 'sae', 'MLO real encryption must resolve');
    assert.equal(mloResolved.isHidden, true, 'Hidden flag must resolve when primary SSID is hidden');

    openWifiQrModal(ctx, mloResolved.snap);
    let modalContent = store.getState().modal.content;
    let qrSel = dom.findAll(modalContent, (n) => n.tagName === 'SELECT')[0];
    assert.ok(qrSel, 'Multi-SSID QR dropdown must appear when MLO + Guest SSIDs are active');
    assert.deepEqual(
      qrSel.options.map((o) => dom.collectText(o)),
      ['MLO 双频合一 (FerroMLO-7)', '访客网络 (Ferro-Guest)'],
      'Disabled legacy band SSIDs must be excluded from QR options'
    );
    const pwdIn = dom.findAll(modalContent, (n) => n.tagName === 'INPUT')[0];
    pwdIn.value = 'SuperSecret123';
    await pwdIn.dispatch('input');
    assert.ok(dom.collectText(modalContent).includes('隐藏网络'), 'QR caption must indicate hidden network');
    assert.ok(dom.findAll(modalContent, (n) => n.tagName === 'SVG').length >= 1, 'QR SVG must render after password input');

    // Switch QR selector to open Guest SSID -> renders QR immediately without password
    qrSel.value = '1';
    await qrSel.dispatch('change');
    assert.ok(dom.collectText(modalContent).includes('Ferro-Guest'), 'Switching QR option must update SSID');
    assert.ok(dom.findAll(modalContent, (n) => n.tagName === 'SVG').length >= 1, 'Open guest SSID must render QR SVG immediately');
    store.closeModal();

    // Scenario B: Non-MLO dual-band standalone with distinct 5G & 2.4G SSIDs (no top-level mlo_ifaces, no s.band)
    const standaloneMerged = mergeWirelessRadiosAndSsids(
      {
        radios: [
          { name: 'radio0', band: '2g', disabled: false, active_channel: 11, active_width_mhz: 20 },
          { name: 'radio1', band: '5g', disabled: false, active_channel: 149, active_width_mhz: 80 },
        ],
      },
      {
        ssids: [
          { name: 'default_radio0', device: 'radio0', ssid: 'Home-2.4G', encryption: 'psk2', has_key: true, hidden: false, disabled: false, role: 'primary', is_primary: true },
          { name: 'default_radio1', device: 'radio1', ssid: 'Home-5G', encryption: 'sae-mixed', has_key: true, hidden: false, disabled: false, role: 'primary', is_primary: true },
        ],
      }
    );
    assert.equal(standaloneMerged.mlo_ifaces.length, 0);

    const standaloneResolved = resolveWifiQrSnapshot(
      {
        capabilities: { has_wifi: true },
        wifi7_live: { mlo: { configured: false, active: false } },
        home: { wifi: { ap24_up: true, ap5_up: true } },
      },
      standaloneMerged
    );
    assert.equal(standaloneResolved.mainSsid, 'Home-5G', 'Standalone mode must resolve 5G primary SSID');
    assert.equal(standaloneResolved.enc, 'sae-mixed', 'Standalone mode must resolve real encryption');
    assert.equal(standaloneResolved.isHidden, false, 'Hidden flag must be false when primary SSID is visible');

    openWifiQrModal(ctx, standaloneResolved.snap);
    modalContent = store.getState().modal.content;
    qrSel = dom.findAll(modalContent, (n) => n.tagName === 'SELECT')[0];
    assert.ok(qrSel, 'Dual-band standalone with distinct SSIDs must offer multi-SSID QR select');
    assert.deepEqual(
      qrSel.options.map((o) => dom.collectText(o)),
      ['5 GHz 主网络 (Home-5G)', '2.4 GHz 主网络 (Home-2.4G)']
    );
    store.closeModal();
  } finally {
    dom.restore();
  }
});

test('2b. [P0/P1] overview/index.js fetches /api/wireless/ssids in parallel with /api/wireless/radios and degrades gracefully', async () => {
  const dom = installMiniDom({ withWindow: true });
  const prevRadios = overviewCache.radios;
  const prevSmart = overviewCache.smartWifi;
  overviewCache.radios = null;
  overviewCache.smartWifi = null;
  try {
    const store = createStore();
    store.setState({
      route: { domain: 'overview', subRoute: 'overview', hash: '#overview' },
      overview: {
        capabilities: { has_wifi: true, has_fttr: false },
        home: { wifi: { ap24_up: true, ap5_up: true }, clients: { list: [] } },
      },
      clients: [],
    });
    const fetched = [];
    const ctx = {
      store,
      board: { capabilities: { has_wifi: true, has_fttr: false } },
      api: {
        isReplayMode: () => false,
        get: async (url) => {
          fetched.push(url);
          if (url === '/api/wireless/radios') {
            return {
              radios: [
                { name: 'radio0', band: '2g', disabled: false, active_channel: 6, active_width_mhz: 40 },
                { name: 'radio1', band: '5g', disabled: false, active_channel: 36, active_width_mhz: 160 },
              ],
            };
          }
          if (url === '/api/wireless/ssids') {
            return {
              ssids: [
                { name: 'default_radio1', device: 'radio1', ssid: 'LiveMerged-5G', encryption: 'sae', has_key: true, disabled: false, role: 'primary', is_primary: true },
              ],
            };
          }
          if (url === '/api/wireless/smart-tuning') return { load_balance: { mld_band_steering: true } };
          return {};
        },
        post: async () => ({ ok: true }),
      },
    };
    const wrap = await renderOverviewView(ctx, 'overview');
    await new Promise((r) => setTimeout(r, 950));
    try {
      assert.ok(fetched.includes('/api/wireless/radios'), 'overview must fetch /api/wireless/radios');
      assert.ok(fetched.includes('/api/wireless/ssids'), 'overview must fetch /api/wireless/ssids in parallel');
      assert.equal(overviewCache.radios?.ssids?.[0]?.ssid, 'LiveMerged-5G');
      const qrTrigger = dom.findAll(wrap, (n) => String(n.className || '').includes('ov-br-qr-btn'))[0];
      assert.ok(qrTrigger, 'overview topology Wi-Fi branch must expose lightweight QR modal trigger');
      await qrTrigger.click();
      assert.ok(dom.collectText(store.getState().modal.content).includes('LiveMerged-5G'), 'QR modal must reflect merged live SSID');
      store.closeModal();
    } finally {
      wrap._cleanup?.();
    }

    // Graceful degradation when /api/wireless/ssids fails: radios telemetry still caches cleanly without throwing
    overviewCache.radios = null;
    const degCtx = {
      ...ctx,
      api: {
        isReplayMode: () => false,
        get: async (url) => {
          if (url === '/api/wireless/radios') {
            return {
              radios: [
                { name: 'radio0', band: '2g', disabled: false, active_channel: 1, active_width_mhz: 20 },
                { name: 'radio1', band: '5g', disabled: false, active_channel: 149, active_width_mhz: 80 },
              ],
            };
          }
          if (url === '/api/wireless/ssids') throw new Error('ssids unavailable');
          return {};
        },
        post: async () => ({ ok: true }),
      },
    };
    const degWrap = await renderOverviewView(degCtx, 'overview');
    await new Promise((r) => setTimeout(r, 950));
    try {
      const r5 = overviewCache.radios?.radios?.find((r) => r.name === 'radio1');
      assert.equal(r5?.active_channel, 149, 'radios channel telemetry must still cache when /api/wireless/ssids fails');
      assert.equal(r5?.active_width_mhz, 80, 'radios width telemetry must still cache when /api/wireless/ssids fails');
    } finally {
      degWrap._cleanup?.();
    }
  } finally {
    overviewCache.radios = prevRadios;
    overviewCache.smartWifi = prevSmart;
    dom.restore();
  }
});

test('3. [P1] PON auth form omits mode:"auto" and computePonAuthDiff does not spuriously flag unchanged auto mode', async () => {
  const dom = installMiniDom();
  try {
    const store = createStore();
    const posts = [];
    const ctx = {
      store,
      api: {
        isReplayMode: () => false,
        post: async (url, body) => { posts.push({ url, body }); return { ok: true }; },
      },
    };
    const host = document.createElement('div');
    renderPonAuthForm(ctx, host, {
      mode: 'auto',
      operator_id: '',
      loid: 'OLDLOID',
      serial_number: '',
      macaddr: '',
      capabilities: { supported_modes: ['xgpon', 'gpon', 'epon'] },
    }, { dis: false, getCurEnabled: () => true });

    const form = dom.findAll(host, (n) => n.tagName === 'FORM')[0];
    const selects = dom.findAll(host, (n) => n.tagName === 'SELECT');
    const [modeSel, opIdSel] = selects;
    assert.equal(modeSel.value, 'auto');

    // Change non-confirm field (operator_id) while mode stays 'auto' -> should save directly WITHOUT mode:'auto' and WITHOUT false confirm modal!
    opIdSel.value = 'CTC';
    await form.dispatch('submit');
    assert.equal(store.getState().modal.open, false, 'keeping mode=auto must NOT trigger false mode-change confirmation');
    assert.equal(posts.length, 1);
    assert.equal(posts[0].url, '/api/wan/pon');
    assert.equal('mode' in posts[0].body, false, 'POST /api/wan/pon must omit mode when modeSel is auto');
    assert.equal(posts[0].body.operator_id, 'CTC');

    // Now switch mode from 'auto' to 'xgpon' -> must require confirm and send mode: 'xgpon'
    modeSel.value = 'xgpon';
    await form.dispatch('submit');
    assert.equal(store.getState().modal.open, true, 'changing mode from auto to xgpon must require confirmation');
    const confirmBtn = dom.findAll(store.getState().modal.footer, (n) => n.tagName === 'BUTTON' && dom.collectText(n).includes('确认保存'))[0];
    await confirmBtn.click();
    assert.equal(posts.length, 2);
    assert.equal(posts[1].body.mode, 'xgpon');

    // Direct helper check
    const noDiff = computePonAuthDiff({ mode: 'auto', operator_id: '' }, { operator_id: 'CTC' });
    assert.equal(noDiff.requiresConfirm, false);
    assert.deepEqual(noDiff.changes.map((c) => c.key), ['operator_id']);
  } finally {
    dom.restore();
  }
});

test('4. [P1] overview/apps-card enforces max=2500 Mbps and omits app_id when <= 0', async () => {
  const dom = installMiniDom();
  try {
    const store = createStore();
    const posts = [];
    const toasts = [];
    store.toast = (msg, tone) => toasts.push({ msg, tone });
    const ctx = {
      store,
      api: {
        isReplayMode: () => false,
        post: async (url, body) => { posts.push({ url, body }); return { ok: true }; },
      },
    };
    const appsCtrl = createAppsCtrl(ctx, () => []);
    appsCtrl.update({
      home: {},
      live_apps: [
        { name: '影音 · Bilibili', app_id: 0, cat_id: 2, live_bps: 12_000_000, devices: [] },
        { name: '下载 · BitTorrent', app_id: 5018, cat_id: 3, live_bps: 8_000_000, devices: [] },
      ],
    }, []);

    const limBtns = dom.findAll(appsCtrl.el, (n) => n.tagName === 'BUTTON' && dom.collectText(n).trim() === '限速');
    assert.equal(limBtns.length, 2);

    // First app has appId = 0
    await limBtns[0].click();
    let content = store.getState().modal.content;
    let footer = store.getState().modal.footer;
    let numInputs = dom.findAll(content, (n) => n.tagName === 'INPUT' && n.attrs?.type === 'number');
    assert.equal(numInputs.length, 2);
    assert.equal(numInputs[0].attrs.max, '2500');
    assert.equal(numInputs[1].attrs.max, '2500');

    // Exceeding 2500 Mbps blocked client-side
    numInputs[0].value = '3000';
    let applyBtn = dom.findAll(footer, (n) => n.tagName === 'BUTTON' && dom.collectText(n).includes('应用限速规则'))[0];
    await applyBtn.click();
    assert.equal(posts.length, 0, 'Rate > 2500 Mbps must be rejected client-side');
    assert.ok(toasts.at(-1)?.msg.includes('2500'));

    // Valid rate for appId=0 omits app_id
    numInputs[0].value = '100';
    numInputs[1].value = '50';
    await applyBtn.click();
    assert.equal(posts.length, 1);
    assert.equal(posts[0].url, '/api/traffic/apps/override');
    assert.equal('app_id' in posts[0].body, false, 'app_id must be omitted when appId <= 0');
    assert.equal(posts[0].body.app_name, 'Bilibili');
    assert.equal(posts[0].body.download_bit_s, 100_000_000);
    assert.equal(posts[0].body.upload_bit_s, 50_000_000);

    // Second app has appId = 5018 -> includes app_id: 5018
    await limBtns[1].click();
    footer = store.getState().modal.footer;
    applyBtn = dom.findAll(footer, (n) => n.tagName === 'BUTTON' && dom.collectText(n).includes('应用限速规则'))[0];
    await applyBtn.click();
    assert.equal(posts.length, 2);
    assert.equal(posts[1].body.app_id, 5018);
    assert.equal(posts[1].body.app_name, 'BitTorrent');
  } finally {
    dom.restore();
  }
});

test('5. Single-owner ota-flash / ddns-socat tabs and canonicalized route links', async () => {
  const dom = installMiniDom();
  try {
    // 5a. otaTab has no duplicate power tab and skips /api/system/power-save; generalTab owns power tab
    const store = createStore();
    const otaFetched = [];
    const ctx = {
      store,
      api: {
        isReplayMode: () => false,
        get: async (url) => {
          otaFetched.push(url);
          if (url === '/api/system/ota') return { current_version: '6.5.0', boot_confirmed: true, phase: 'idle' };
          if (url === '/api/system/general') return { hostname: 'FerroOS', timezone: 'CST-8', zonename: 'Asia/Shanghai' };
          if (url === '/api/system/power-save') return { config: { low_power_mode: false }, live: { lan_ports: [] }, capabilities: {} };
          if (url === '/api/services/ddns') return { installed: true, services: [] };
          if (url === '/api/wan/interfaces') {
            return {
              interfaces: [{ name: 'lan', proto: 'static', device: 'br-lan', ipaddr: '192.168.10.1', netmask: '255.255.255.0', up: true, zone: 'lan' }],
              devices: [{ name: 'br-lan', type: 'bridge', ports: ['lan1'] }],
            };
          }
          return {};
        },
        post: async () => ({ ok: true }),
      },
    };

    const otaEl = await otaTab(ctx, async () => {});
    assert.equal(otaFetched.includes('/api/system/power-save'), false, 'otaTab must not fetch /api/system/power-save');
    assert.equal(dom.findAll(otaEl, (n) => n.attrs?.role === 'tab').length, 0, 'otaTab must not render redundant tab bar');
    assert.equal(dom.collectText(otaEl).includes('性能与能效管理'), false);
    otaEl._cleanup?.();

    const genEl = await generalTab(ctx, async () => {}, { generalTab: 'general' });
    assert.ok(dom.collectText(genEl).includes('性能与能效管理'), 'generalTab must canonically own 性能与能效管理');
    genEl._cleanup?.();

    // 5b. ddns-socat single-owner DDNS (still exporting renderSocatPanel & renderUpnpPanel for security/nat)
    assert.equal(typeof renderSocatPanel, 'function');
    assert.equal(typeof renderUpnpPanel, 'function');
    const ddnsFetched = [];
    const ddnsNav = [];
    store.bindHooks({ navigate: (t) => ddnsNav.push(t) });
    const ddnsCtx = {
      store,
      api: {
        isReplayMode: () => false,
        get: async (url) => { ddnsFetched.push(url); return { installed: true, services: [] }; },
        post: async () => ({ ok: true }),
      },
    };
    const ddnsEl = await renderDdns(ddnsCtx, async () => {}, {});
    assert.deepEqual(ddnsFetched, ['/api/services/ddns'], 'renderDdns must only fetch /api/services/ddns');
    assert.equal(dom.findAll(ddnsEl, (n) => n.attrs?.role === 'tab').length, 0);
    assert.equal(dom.collectText(ddnsEl).includes('UPnP 自动端口映射'), false);

    // Direct services/socat & services/upnp calls redirect to canonical security/nat tabs
    await renderServicesView(ddnsCtx, 'socat');
    await renderServicesView(ddnsCtx, 'upnp');
    assert.deepEqual(ddnsNav, ['security/nat?tab=ipv6', 'security/nat?tab=upnp']);

    // 5c. Canonicalized app-store ROUTES
    assert.equal(STORE_ROUTES.miniupnpd, 'security/nat?tab=upnp');
    assert.equal(STORE_ROUTES['miniupnpd-nftables'], 'security/nat?tab=upnp');
    assert.equal(STORE_ROUTES.socat, 'security/nat?tab=ipv6');

    // 5d. Canonicalized wan/interfaces LAN jump -> services/dhcp?tab=lan
    const ifaceNav = [];
    store.bindHooks({ navigate: (t) => ifaceNav.push(t) });
    const ifWrap = await renderInterfacesTab(ctx, 'interfaces');
    const lanBtn = dom.findAll(ifWrap, (n) => n.tagName === 'BUTTON' && dom.collectText(n).includes('局域网设置'))[0];
    assert.ok(lanBtn, 'LAN interface row must render 局域网设置 button');
    await lanBtn.click();
    assert.deepEqual(ifaceNav, ['services/dhcp?tab=lan']);
    ifWrap._cleanup?.();

    // 5e. Canonicalized wan/pon-telemetry FTTR jump -> wireless/mesh?tab=fttr
    const ponNav = [];
    store.bindHooks({ navigate: (t) => ponNav.push(t) });
    const ponHost = document.createElement('div');
    renderPonTelemetry(
      { store, board: { capabilities: { has_fttr: true } }, api: ctx.api },
      ponHost,
      { pon_hardware_present: true, enabled: true, mode: 'xgpon', o_state: 'O5', capabilities: { has_fttr: true } },
      { dis: false }
    );
    const fttrBtn = dom.findAll(ponHost, (n) => n.tagName === 'BUTTON' && dom.collectText(n).includes('下行 FTTR 光网'))[0];
    assert.ok(fttrBtn, 'PON telemetry must render FTTR jump button when has_fttr=true');
    await fttrBtn.click();
    assert.deepEqual(ponNav, ['wireless/mesh?tab=fttr']);
  } finally {
    dom.restore();
  }
});
