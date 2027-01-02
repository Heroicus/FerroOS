// SPDX-License-Identifier: GPL-2.0-only
// FerroOS v7.1.0 Wi-Fi 5 GHz Thermal-Balanced TX Power (24 dBm default / 28 dBm full wall power / auto) UI & Helper Tests

import test from 'node:test';
import assert from 'node:assert/strict';

import {
  BALANCED_5G_TXPOWER_DBM,
  FULL_5G_TXPOWER_DBM,
  POWER_PRESETS_5G,
  powerPresetsForBand,
  presetForBandTxpower,
  formatBandTxpowerBadge,
  formatThermalPowerHint,
  buildTxPower,
} from '../../package/ferro/ferro-web/src/views/wireless/radios-txpower.js';
import { renderRadiosTab } from '../../package/ferro/ferro-web/src/views/wireless/radios.js';
import {
  DFS_CAC_NOTICE_TEXT,
  is5gDfsSelection,
} from '../../package/ferro/ferro-web/src/views/wireless/radios-helpers.js';

function installMiniDom() {
  const prevDoc = globalThis.document;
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
      value: '',
      checked: false,
      disabled: false,
      hidden: false,
      isConnected: true,
      get firstChild() { return this.children[0] || null; },
      get childElementCount() { return this.children.length; },
      get options() { return this.children.filter((c) => c.tagName === 'OPTION'); },
      setAttribute(k, v) {
        this.attrs[k] = String(v);
        if (k === 'value') this.value = String(v);
        if (k === 'class') this.className = String(v);
      },
      getAttribute(k) { return this.attrs[k]; },
      removeAttribute(k) { delete this.attrs[k]; },
      appendChild(c) { this.children.push(c); return c; },
      removeChild(c) {
        const i = this.children.indexOf(c);
        if (i >= 0) this.children.splice(i, 1);
        return c;
      },
      addEventListener(ev, fn) {
        (this.listeners[ev] ||= []).push(fn);
      },
      async dispatch(ev, eventObj = {}) {
        const e = { preventDefault() {}, stopPropagation() {}, target: this, ...eventObj };
        for (const fn of this.listeners[ev] || []) {
          await fn(e);
        }
      },
      click() { return this.dispatch('click'); },
      remove() {},
    };
  }
  function collectText(node) {
    if (!node) return '';
    if (node.nodeType === 3) return node.textContent || '';
    return (node.textContent || '') + (node.children || []).map(collectText).join(' ');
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
  globalThis.document = {
    documentElement: makeNode('html'),
    body: makeNode('body'),
    createElement: (tag) => makeNode(tag),
    createElementNS: (_ns, tag) => makeNode(tag),
    createTextNode: (txt) => ({ nodeType: 3, textContent: String(txt) }),
  };
  return {
    collectText,
    findAll,
    restore() {
      globalThis.document = prevDoc;
    },
  };
}

test('5GHz power presets, mapping, badges, and thermal hints', () => {
  assert.equal(BALANCED_5G_TXPOWER_DBM, 24);
  assert.equal(FULL_5G_TXPOWER_DBM, 28);
  assert.deepEqual(
    POWER_PRESETS_5G.map((p) => p.id),
    ['thermal_balanced', 'wall_max', 'auto', 'standard', 'balanced', 'eco', 'custom']
  );
  assert.equal(powerPresetsForBand('5g'), POWER_PRESETS_5G);
  assert.deepEqual(
    powerPresetsForBand('2g').map((p) => p.id),
    ['wall', 'standard', 'balanced', 'eco', 'custom']
  );

  assert.equal(presetForBandTxpower('24', '5g'), 'thermal_balanced');
  assert.equal(presetForBandTxpower(28, '5g'), 'wall_max');
  assert.equal(presetForBandTxpower('auto', '5g'), 'auto');
  assert.equal(presetForBandTxpower('', '5g'), 'auto');
  assert.equal(presetForBandTxpower('20', '5g'), 'standard');
  assert.equal(presetForBandTxpower('17', '5g'), 'balanced');
  assert.equal(presetForBandTxpower('14', '5g'), 'eco');
  assert.equal(presetForBandTxpower('26', '5g'), 'custom');

  // 2.4G keeps legacy mapping untouched
  assert.equal(presetForBandTxpower('auto', '2g'), 'wall');
  assert.equal(presetForBandTxpower('17', '2g'), 'balanced');

  assert.equal(formatBandTxpowerBadge('5g', '24', 24, 28), '24 dBm（均衡温控 · 推荐）');
  assert.equal(formatBandTxpowerBadge('5g', '28', 28, 28), '28 dBm（穿墙满功率 · 温升较高）');
  assert.equal(formatBandTxpowerBadge('5g', 'auto', null, 28), '自动（法规上限 28 dBm）');

  const h24 = formatThermalPowerHint('5g', '24', 28, 24);
  assert.equal(h24.tone, 'ok');
  assert.ok(h24.text.includes('24 dBm') && h24.text.includes('28 dBm'));

  const h28 = formatThermalPowerHint('5g', '28', 28, 24);
  assert.equal(h28.tone, 'warn');
  assert.ok(h28.text.includes('穿墙满功率') && h28.text.includes('+5~12°C'));

  const hAuto = formatThermalPowerHint('5g', 'auto', 28, 24);
  assert.equal(hAuto.tone, 'warn');
  assert.ok(hAuto.text.includes('28 dBm') && hAuto.text.includes('24 dBm'));

  const hCh36 = formatThermalPowerHint('5g', '23', 23, null);
  assert.equal(hCh36.tone, 'muted');
  assert.ok(hCh36.text.includes('23 dBm') && hCh36.text.includes('149'));

  assert.equal(formatThermalPowerHint('2g', 'auto', 20).text, '');
});

test('radios.js 5GHz card renders 24 dBm balanced / 28 dBm full / auto controls and clamps when channel ceiling drops', async () => {
  const dom = installMiniDom();
  try {
    const posts = [];
    const toasts = [];
    const ctx = {
      api: {
        isReplayMode: () => false,
        get: async (url) => {
          if (url === '/api/wireless/radios') {
            return {
              wifi_mlo_supported: true,
              radios: [
                {
                  name: 'radio0', band: '2g', disabled: false, ap_enabled: true,
                  country: 'CN', channel: '6', active_channel: '6', htmode: 'EHT20', active_width_mhz: 20,
                  txpower: 'auto', max_txpower_dbm: 20, recommended_txpower_dbm: null, txpower_policy: 'regulatory_auto',
                },
                {
                  name: 'radio1', band: '5g', disabled: false, ap_enabled: true,
                  country: 'CN', channel: '149', active_channel: '149', htmode: 'EHT80', active_width_mhz: 80,
                  txpower: '24', max_txpower_dbm: 28, recommended_txpower_dbm: 24, txpower_policy: 'thermal_balanced',
                },
              ],
              wifi7_live: { mlo: { supported: true, managed: false, configured: false, active: false, can_enable: true } },
            };
          }
          if (url === '/api/wireless/ssids') {
            return {
              ssids: [
                { uci_section: 'default_radio0', device: 'radio0', band: '2g', ssid: 'FerroOS', encryption: 'sae-mixed', has_key: true, disabled: false, ap_enabled: true, is_primary: true },
                { uci_section: 'default_radio1', device: 'radio1', band: '5g', ssid: 'FerroOS', encryption: 'sae-mixed', has_key: true, disabled: false, ap_enabled: true, is_primary: true },
              ],
              mlo_ifaces: [],
            };
          }
          return { enabled: true, ieee80211r: false };
        },
        post: async (url, body) => {
          posts.push({ url, body });
          return { ok: true, saved: true };
        },
      },
      store: {
        getState: () => ({ viewMode: 'live', route: { domain: 'wireless', subRoute: 'radios', hash: '#wireless/radios' } }),
        toast: (msg, tone) => toasts.push({ msg, tone }),
      },
    };

    const view = await renderRadiosTab(ctx);
    const card5g = dom.findAll(view, (n) => n.getAttribute?.('data-key') === 'band-5g')[0];
    assert.ok(card5g, 'expected 5G band card');
    const txt5 = dom.collectText(card5g);
    assert.ok(txt5.includes('24 dBm（均衡温控 · 推荐）'), txt5);
    assert.ok(txt5.includes('28 dBm（穿墙满功率 · 温升较高）'), txt5);
    assert.ok(txt5.includes('自动（按地区法规上限）'), txt5);

    const btn24 = dom.findAll(card5g, (n) => n.attrs?.['data-band-preset'] === '5g:thermal_balanced')[0];
    const btn28 = dom.findAll(card5g, (n) => n.attrs?.['data-band-preset'] === '5g:wall_max')[0];
    const btnAuto = dom.findAll(card5g, (n) => n.attrs?.['data-band-preset'] === '5g:auto')[0];
    assert.ok(btn24 && btn28 && btnAuto);
    assert.equal(btn24.getAttribute('aria-pressed'), 'true');
    assert.equal(btn28.disabled, false);

    // 1. One-click switch to 28 dBm (full wall-penetration power) & submit
    await btn28.click();
    assert.equal(btn28.getAttribute('aria-pressed'), 'true');
    const thermalNote = dom.findAll(card5g, (n) => n.attrs?.['data-role'] === 'txpower-thermal-note')[0];
    assert.ok(thermalNote.textContent.includes('+5~12°C'), thermalNote.textContent);

    const form5g = dom.findAll(card5g, (n) => n.tagName === 'FORM')[0];
    await form5g.dispatch('submit');
    assert.equal(posts.length, 1);
    assert.equal(posts[0].body.txpower, '28');

    // 2. Switch to auto & submit
    await btnAuto.click();
    await form5g.dispatch('submit');
    assert.equal(posts.length, 2);
    assert.equal(posts[1].body.txpower, 'auto');

    // 3. Switch back to 24 dBm balanced & submit
    await btn24.click();
    await form5g.dispatch('submit');
    assert.equal(posts.length, 3);
    assert.equal(posts[2].body.txpower, '24');

    // 4. Switch channel from 149 -> 36 (CN max=23 dBm): 24 & 28 buttons disable, txpower clamps to 23
    const chSel5 = dom.findAll(card5g, (n) => n.tagName === 'SELECT').find((s) => s.options.some((o) => o.value === '149'));
    assert.ok(chSel5);
    chSel5.value = '36';
    await chSel5.dispatch('change');
    assert.equal(btn24.disabled, true, '24 dBm pill must be disabled on CN ch36 (max 23 dBm)');
    assert.equal(btn28.disabled, true, '28 dBm pill must be disabled on CN ch36 (max 23 dBm)');
    assert.ok(toasts.some((t) => t.tone === 'warn' && t.msg.includes('23 dBm')));

    await form5g.dispatch('submit');
    assert.equal(posts.length, 4);
    assert.equal(posts[3].body.channel, '36');
    assert.equal(posts[3].body.txpower, '23');

    view._cleanup?.();
  } finally {
    dom.restore();
  }
});

test('buildTxPower direct 5G MLO/standalone clamp and custom dBm boundary checks', async () => {
  const dom = installMiniDom();
  try {
    let cap = 28;
    const clampedEvents = [];
    const ctrl = buildTxPower('24', false, {
      band: '5g',
      recommendedDbm: 24,
      getMaxDbm: () => cap,
      onClamped: (prev, next) => clampedEvents.push([prev, next]),
    });
    assert.deepEqual(ctrl.read(), { ok: true, value: '24' });

    const btn28 = dom.findAll(ctrl.el, (n) => n.attrs?.['data-band-preset'] === '5g:wall_max')[0];
    await btn28.click();
    assert.deepEqual(ctrl.read(), { ok: true, value: '28' });

    // Simulate EHT160 on CN (cap drops to 20 dBm)
    cap = 20;
    ctrl.syncLimit();
    assert.deepEqual(clampedEvents, [[28, 20]]);
    assert.deepEqual(ctrl.read(), { ok: true, value: '20' });
    assert.equal(btn28.disabled, true);
  } finally {
    dom.restore();
  }
});

test('Issue #69 P2-b: 5GHz DFS CAC notice shows on EHT160 / DFS channels / dfs_cac / ap_enabled=false and hides on clean ch149', async () => {
  assert.equal(is5gDfsSelection('36', 'EHT160', 'CN'), true);
  assert.equal(is5gDfsSelection('52', 'EHT80', 'CN'), true);
  assert.equal(is5gDfsSelection('100', 'EHT80', 'US'), true);
  assert.equal(is5gDfsSelection('149', 'EHT80', 'CN'), false);
  assert.equal(is5gDfsSelection('36', 'EHT80', 'CN'), false);
  assert.equal(is5gDfsSelection('36', 'EHT160', 'PA'), false);

  const dom = installMiniDom();
  try {
    const makeCtx = (radio5Overrides = {}) => ({
      api: {
        isReplayMode: () => false,
        get: async (url) => {
          if (url === '/api/wireless/radios') {
            return {
              wifi_mlo_supported: true,
              radios: [
                { name: 'radio0', band: '2g', disabled: false, ap_enabled: true, country: 'CN', channel: '6', active_channel: '6', htmode: 'EHT20', txpower: 'auto' },
                { name: 'radio1', band: '5g', disabled: false, ap_enabled: true, country: 'CN', channel: '149', active_channel: '149', htmode: 'EHT80', txpower: '24', ...radio5Overrides },
              ],
              wifi7_live: { mlo: { supported: true, managed: false, configured: false, active: false, can_enable: true } },
            };
          }
          if (url === '/api/wireless/ssids') {
            return {
              ssids: [
                { uci_section: 'default_radio0', device: 'radio0', band: '2g', ssid: 'FerroOS', encryption: 'sae-mixed', has_key: true, disabled: false, ap_enabled: true, is_primary: true },
                { uci_section: 'default_radio1', device: 'radio1', band: '5g', ssid: 'FerroOS', encryption: 'sae-mixed', has_key: true, disabled: false, ap_enabled: true, is_primary: true },
              ],
              mlo_ifaces: [],
            };
          }
          return { enabled: true, ieee80211r: false };
        },
        post: async () => ({ ok: true, saved: true }),
      },
      store: {
        getState: () => ({ viewMode: 'live', route: { domain: 'wireless', subRoute: 'radios', hash: '#wireless/radios' } }),
        toast: () => {},
      },
    });

    // 1. Non-DFS CN ch149 @ EHT80 with ap_enabled=true -> DFS notice hidden initially; switching to EHT160 or ch52 shows it
    const view1 = await renderRadiosTab(makeCtx());
    const card5g = dom.findAll(view1, (n) => n.getAttribute?.('data-key') === 'band-5g')[0];
    const notice1 = dom.findAll(card5g, (n) => n.getAttribute?.('data-key') === 'dfs-cac-notice')[0];
    assert.ok(notice1);
    assert.equal(notice1.style.display, 'none');
    assert.ok(dom.collectText(notice1).includes(DFS_CAC_NOTICE_TEXT));

    const bw5 = dom.findAll(card5g, (n) => n.tagName === 'SELECT' && n.attrs?.['data-field'] === 'bandwidth')[0];
    bw5.value = 'EHT160';
    await bw5.dispatch('change');
    assert.equal(notice1.style.display, '', 'switching CN 5G to EHT160 must display DFS CAC notice');

    // Switch back to EHT80 + ch52 (DFS) -> stays visible
    bw5.value = 'EHT80';
    await bw5.dispatch('change');
    const ch5 = dom.findAll(card5g, (n) => n.tagName === 'SELECT').find((s) => s.options.some((o) => o.value === '52'));
    ch5.value = '52';
    await ch5.dispatch('change');
    assert.equal(notice1.style.display, '', 'selecting CN ch52 DFS channel must display DFS CAC notice');

    // Switch to ch149 (non-DFS) -> hides notice
    ch5.value = '149';
    await ch5.dispatch('change');
    assert.equal(notice1.style.display, 'none', 'returning to non-DFS CN ch149 must hide DFS CAC notice');
    view1._cleanup?.();

    // 2. Interface returning dfs_cac=true or ap_enabled=false on enabled 5G shows DFS notice immediately
    for (const ov of [{ dfs_cac: true }, { ap_enabled: false }]) {
      const view2 = await renderRadiosTab(makeCtx(ov));
      const c5 = dom.findAll(view2, (n) => n.getAttribute?.('data-key') === 'band-5g')[0];
      const n2 = dom.findAll(c5, (n) => n.getAttribute?.('data-key') === 'dfs-cac-notice')[0];
      assert.equal(n2.style.display, '', `expected DFS notice visible for ${JSON.stringify(ov)}`);
      assert.ok(dom.collectText(n2).includes('15–60 秒 DFS CAC 静默检测'));
      assert.ok(dom.collectText(n2).includes('180 秒'));
      view2._cleanup?.();
    }
  } finally {
    dom.restore();
  }
});
