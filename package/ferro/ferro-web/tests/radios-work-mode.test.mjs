// SPDX-License-Identifier: GPL-2.0-only
// FerroOS 6.5.0 Wi-Fi 7 Radios — OEM Standalone「工作模式」+「信道频宽」Unit & DOM Tests

import test from 'node:test';
import assert from 'node:assert/strict';

import {
  WORK_MODES_2G,
  WORK_MODES_5G,
  validWidthsFor,
  workModeOpts,
  workModeLabel,
  bandwidthOpts,
  bandwidthHtmodeOpts,
  parseWorkModeAndWidth,
  composeHtmode,
  widthOf,
  ch5gOpts,
  fix5gCh,
} from '../src/views/wireless/radios-helpers.js';
import { renderRadiosTab } from '../src/views/wireless/radios.js';
import { createStore } from '../src/lib/store.js';
import { AWDL_5G_CHANNEL_HINT, recommended5gProfile } from '../src/lib/wifi-policy.js';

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
      insertBefore(node, ref) {
        const curIdx = this.children.indexOf(node);
        if (curIdx >= 0) this.children.splice(curIdx, 1);
        node.parentNode = this;
        if (!ref) {
          this.children.push(node);
          return node;
        }
        const refIdx = this.children.indexOf(ref);
        if (refIdx >= 0) this.children.splice(refIdx, 0, node);
        else this.children.push(node);
        return node;
      },
      addEventListener(ev, fn) {
        (this.listeners[ev] ||= []).push(fn);
      },
      removeEventListener(ev, fn) {
        if (!this.listeners[ev]) return;
        this.listeners[ev] = this.listeners[ev].filter((f) => f !== fn);
      },
      async dispatch(ev, eventObj = {}) {
        const e = { preventDefault() {}, stopPropagation() {}, target: this, ...eventObj };
        for (const fn of (this.listeners[ev] || []).slice()) {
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
    activeElement: null,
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

test('workModeOpts & OEM labels for 5 GHz vs 2.4 GHz, Wi-Fi 7 gating, current EHT preservation, and MLO lock', () => {
  assert.deepEqual(WORK_MODES_5G, [
    ['EHT', 'Wi-Fi 7 混合 (802.11be/ax/ac/n)'],
    ['HE', 'Wi-Fi 6 混合 (802.11ax/ac/n)'],
    ['VHT', 'Wi-Fi 5 混合 (802.11ac/n)'],
    ['HT', 'Wi-Fi 4 混合 (802.11n/a)'],
  ]);
  assert.deepEqual(WORK_MODES_2G, [
    ['EHT', 'Wi-Fi 7 混合 (802.11be/ax/n/g)'],
    ['HE', 'Wi-Fi 6 混合 (802.11ax/n/g)'],
    ['HT', 'Wi-Fi 4 混合 (802.11n/g/b)'],
  ]);

  assert.deepEqual(workModeOpts('5g', { wifi7Supported: true }).map(([v]) => v), ['EHT', 'HE', 'VHT', 'HT']);
  assert.deepEqual(workModeOpts('5g', { wifi7Supported: false }).map(([v]) => v), ['HE', 'VHT', 'HT']);
  assert.deepEqual(workModeOpts('5g', { wifi7Supported: false, currentHtmode: 'EHT160' }).map(([v]) => v), ['EHT', 'HE', 'VHT', 'HT']);
  assert.deepEqual(workModeOpts('5g', { mloOnly: true }).map(([v]) => v), ['EHT']);

  assert.deepEqual(workModeOpts('2g', { wifi7Supported: true }).map(([v]) => v), ['EHT', 'HE', 'HT']);
  assert.deepEqual(workModeOpts('2g', { wifi7Supported: false }).map(([v]) => v), ['HE', 'HT']);
  assert.deepEqual(workModeOpts('2g', { wifi7Supported: false, currentHtmode: 'EHT40' }).map(([v]) => v), ['EHT', 'HE', 'HT']);
  assert.deepEqual(workModeOpts('2g', { mloOnly: true }).map(([v]) => v), ['EHT']);

  assert.equal(workModeLabel('EHT', '5g'), 'Wi-Fi 7 混合 (802.11be/ax/ac/n)');
  assert.equal(workModeLabel('EHT', '2g'), 'Wi-Fi 7 混合 (802.11be/ax/n/g)');
});

test('validWidthsFor, bandwidthOpts, and bandwidthHtmodeOpts enforce per-(band, mode) limits', () => {
  for (const m of ['EHT', 'HE', 'HT']) {
    assert.deepEqual(validWidthsFor('2g', m), [20, 40]);
    assert.deepEqual(bandwidthOpts('2g', m), [['20', '20 MHz'], ['40', '40 MHz']]);
  }
  assert.deepEqual(validWidthsFor('5g', 'HT'), [20, 40]);
  assert.deepEqual(bandwidthHtmodeOpts('5g', 'HT'), [['HT20', '20 MHz'], ['HT40', '40 MHz']]);

  for (const m of ['VHT', 'HE', 'EHT']) {
    assert.deepEqual(validWidthsFor('5g', m), [20, 40, 80, 160]);
    assert.deepEqual(bandwidthHtmodeOpts('5g', m), [
      [`${m}20`, '20 MHz'],
      [`${m}40`, '40 MHz'],
      [`${m}80`, '80 MHz'],
      [`${m}160`, '160 MHz'],
    ]);
  }
});

test('parseWorkModeAndWidth handles standard, legacy (NOHT/HT40+/HT40-), cross-band, and empty/unknown inputs', () => {
  assert.deepEqual(parseWorkModeAndWidth('EHT160', '5g', true), { mode: 'EHT', width: 160 });
  assert.deepEqual(parseWorkModeAndWidth('HE80', '5g', true), { mode: 'HE', width: 80 });
  assert.deepEqual(parseWorkModeAndWidth('VHT80', '5g', false), { mode: 'VHT', width: 80 });
  assert.deepEqual(parseWorkModeAndWidth('VHT160', '5g', true), { mode: 'VHT', width: 160 });
  assert.deepEqual(parseWorkModeAndWidth('HT40+', '2g', true), { mode: 'HT', width: 40 });
  assert.deepEqual(parseWorkModeAndWidth('HT40-', '5g', true), { mode: 'HT', width: 40 });
  assert.deepEqual(parseWorkModeAndWidth('NOHT', '2g', true), { mode: 'HT', width: 20 });
  assert.deepEqual(parseWorkModeAndWidth('NOHT', '5g', false), { mode: 'HT', width: 20 });
  assert.deepEqual(parseWorkModeAndWidth('eht40', '2.4G', true), { mode: 'EHT', width: 40 });
  assert.deepEqual(parseWorkModeAndWidth('EHT160', '5g', false), { mode: 'EHT', width: 160 });

  // Clamping invalid/oversized legacy widths
  assert.deepEqual(parseWorkModeAndWidth('EHT80', '2g', true), { mode: 'EHT', width: 40 });
  assert.deepEqual(parseWorkModeAndWidth('HT160', '5g', true), { mode: 'HT', width: 40 });
  assert.deepEqual(parseWorkModeAndWidth('VHT80', '2g', true), { mode: 'HT', width: 40 });
  assert.deepEqual(parseWorkModeAndWidth('VHT80P80', '5g', true), { mode: 'VHT', width: 80 });
  assert.deepEqual(parseWorkModeAndWidth('EHT320', '5g', true), { mode: 'EHT', width: 160 });

  // Empty / unknown safe defaults
  assert.deepEqual(parseWorkModeAndWidth('', '5g', true), { mode: 'EHT', width: 160 });
  assert.deepEqual(parseWorkModeAndWidth('', '5g', false), { mode: 'HE', width: 160 });
  assert.deepEqual(parseWorkModeAndWidth('', '2g', true), { mode: 'EHT', width: 40 });
  assert.deepEqual(parseWorkModeAndWidth(null, '2g', false), { mode: 'HE', width: 40 });
  assert.deepEqual(parseWorkModeAndWidth('UNKNOWN_MODE', '5g', true), { mode: 'EHT', width: 160 });

  // widthOf handles legacy NOHT / HT40+ / HT40-
  assert.equal(widthOf('NOHT'), 20);
  assert.equal(widthOf('HT40+'), 40);
  assert.equal(widthOf('HT40-'), 40);
  assert.equal(widthOf('VHT80P80'), 80);
  assert.equal(widthOf('EHT160'), 160);
});

test('composeHtmode clamps bandwidth cleanly (EHT160 -> HT => HT40) and stays within UCI allowlist', () => {
  assert.equal(composeHtmode('EHT', 160, '5g'), 'EHT160');
  assert.equal(composeHtmode('HT', 160, '5g'), 'HT40');
  assert.equal(composeHtmode('HT', 80, '5g'), 'HT40');
  assert.equal(composeHtmode('HT', 'EHT160', '5g'), 'HT40');
  assert.equal(composeHtmode('HT', 20, '5g'), 'HT20');
  assert.equal(composeHtmode('VHT', 80, '5g'), 'VHT80');
  assert.equal(composeHtmode('VHT', 160, '5g'), 'VHT160');
  assert.equal(composeHtmode('HE', '160 MHz', '5g'), 'HE160');
  assert.equal(composeHtmode('EHT', 160, '2g'), 'EHT40');
  assert.equal(composeHtmode('HE', 80, '2g'), 'HE40');
  assert.equal(composeHtmode('HT', 'HT40+', '2g'), 'HT40');
  assert.equal(composeHtmode('EHT', 'NOHT', '2g'), 'EHT20');
  assert.equal(composeHtmode('VHT', 80, '2g'), 'HT40');
  assert.equal(composeHtmode('HE', 10, '5g'), 'HE20');
  assert.equal(composeHtmode('EHT', null, '5g'), 'EHT160');
  assert.equal(composeHtmode('EHT', null, '2g'), 'EHT40');

  // Channel recalculation when switching 5G EHT160 -> HT40 unlocks UNII-3 (149..161) on CN
  assert.equal(ch5gOpts('EHT160', 'CN').some(([v]) => v === '149'), false);
  assert.equal(ch5gOpts(composeHtmode('HT', 160, '5g'), 'CN').some(([v]) => v === '149'), true);
  // UNII-3 countries: 80 MHz recommends only channel 149 (Apple AWDL social channel);
  // 160 MHz keeps the primary-36 recommendation and leaves 44 available for its ladder.
  for (const cc of ['CN', 'HK', 'US', 'TW']) {
    const o80 = ch5gOpts('EHT80', cc);
    assert.deepEqual(o80.filter(([, label]) => label.includes('推荐')).map(([v]) => v), ['149'], cc + ' EHT80 recommendation');
    assert.equal(o80.some(([v]) => v === '44'), true, cc + ' EHT80 keeps 44 selectable');
    const o160 = ch5gOpts('EHT160', cc);
    assert.deepEqual(o160.filter(([, label]) => label.includes('推荐')).map(([v]) => v), ['36'], cc + ' EHT160 recommendation');
    assert.deepEqual(recommended5gProfile(cc, 'EHT80'), { htmode: 'EHT80', width: 80, channel: '149', preferUnii3: true });
    assert.equal(recommended5gProfile(cc, 'EHT160').channel, '36');
  }
  assert.match(AWDL_5G_CHANNEL_HINT, /AWDL/);
  assert.match(AWDL_5G_CHANNEL_HINT, /524ms/);
  assert.match(AWDL_5G_CHANNEL_HINT, /80ms\+/);
  assert.equal(fix5gCh('149', composeHtmode('VHT', 160, '5g'), 'CN').value, '36');
  assert.equal(fix5gCh('149', composeHtmode('HT', 160, '5g'), 'CN').value, '149');
});

test('radios-band-card.js: standalone 工作模式 + 信道频宽 selectors clamp width, refresh 5G channels/txpower, handle legacy HT40+/NOHT, and guard MLO', async () => {
  const dom = installMiniDom();
  try {
    const posts = [];
    const store = createStore();
    const ctx = {
      store,
      api: {
        isReplayMode: () => false,
        get: async (url) => {
          if (url === '/api/wireless/radios') {
            return {
              wifi_mlo_supported: true,
              wifi7_live: { mlo: { supported: true, managed: false, configured: false, active: false, can_enable: true } },
              mru_live: { supported: true, configured: false },
              radios: [
                { name: 'radio0', band: '2g', disabled: false, ap_enabled: true, channel: '6', active_channel: 6, htmode: 'HT40+', txpower: 'auto', country: 'CN' },
                { name: 'radio1', band: '5g', disabled: false, ap_enabled: true, channel: '36', active_channel: 36, htmode: 'EHT160', txpower: 'auto', country: 'CN' },
              ],
            };
          }
          if (url === '/api/wireless/ssids') {
            return {
              ssids: [
                { name: 'default_radio0', uci_section: 'default_radio0', device: 'radio0', band: '2g', ssid: 'Home-2G', encryption: 'sae-mixed', has_key: true, disabled: false },
                { name: 'default_radio1', uci_section: 'default_radio1', device: 'radio1', band: '5g', ssid: 'Home-5G', encryption: 'sae-mixed', has_key: true, disabled: false },
              ],
            };
          }
          return { enabled: true, ieee80211r: false };
        },
        post: async (url, body) => { posts.push({ url, body }); return { ok: true }; },
      },
    };

    const view = await renderRadiosTab(ctx);
    const card5g = dom.findAll(view, (n) => n.getAttribute?.('data-key') === 'band-5g')[0];
    const card2g = dom.findAll(view, (n) => n.getAttribute?.('data-key') === 'band-2g')[0];

    const mode5 = dom.findAll(card5g, (n) => n.tagName === 'SELECT' && n.getAttribute?.('data-field') === 'work_mode')[0];
    const bw5 = dom.findAll(card5g, (n) => n.tagName === 'SELECT' && n.getAttribute?.('data-field') === 'bandwidth')[0];
    const ch5 = dom.findAll(card5g, (n) => n.tagName === 'SELECT' && n.options.some((o) => o.value === '36'))[0];
    const mode2 = dom.findAll(card2g, (n) => n.tagName === 'SELECT' && n.getAttribute?.('data-field') === 'work_mode')[0];
    const bw2 = dom.findAll(card2g, (n) => n.tagName === 'SELECT' && n.getAttribute?.('data-field') === 'bandwidth')[0];

    assert.ok(mode5 && bw5 && ch5 && mode2 && bw2, 'work_mode and bandwidth selects must render on both cards');
    assert.ok(dom.collectText(card5g).includes('工作模式') && dom.collectText(card5g).includes('信道频宽'));
    assert.equal(mode5.value, 'EHT');
    assert.equal(bw5.value, 'EHT160');
    assert.deepEqual(bw5.options.map((o) => dom.collectText(o)), ['20 MHz', '40 MHz', '80 MHz', '160 MHz']);

    // Legacy HT40+ on 2.4G initializes to HT + 40 MHz (HT40)
    assert.equal(mode2.value, 'HT');
    assert.equal(bw2.value, 'HT40');
    assert.deepEqual(bw2.options.map((o) => dom.collectText(o)), ['20 MHz', '40 MHz']);
    assert.deepEqual(mode2.options.map((o) => o.value), ['EHT', 'HE', 'HT']);

    // 1. Switch 5G from EHT160 -> HT: clamps width 160 -> 40, unlocks CH 149 on CN, raises CN CH36 cap 20->23 dBm
    assert.equal(ch5.options.some((o) => o.value === '149'), false, 'CN EHT160 must hide CH 149');
    assert.ok(dom.collectText(card5g).includes('20 dBm'), 'CN CH36 160MHz cap is 20 dBm');

    mode5.value = 'HT';
    await mode5.dispatch('change');
    assert.equal(bw5.value, 'HT40', 'switching EHT160 -> HT must clamp width to HT40');
    assert.deepEqual(bw5.options.map((o) => o.value), ['HT20', 'HT40']);
    assert.deepEqual(bw5.options.map((o) => dom.collectText(o)), ['20 MHz', '40 MHz']);
    assert.equal(ch5.options.some((o) => o.value === '149'), true, 'switching to HT40 must unlock CN CH 149');
    assert.ok(dom.collectText(card5g).includes('23 dBm'), 'CN CH36 40MHz cap rises to 23 dBm');

    // Submit 5G card -> sends composed HT40
    const form5g = dom.findAll(card5g, (n) => n.tagName === 'FORM')[0];
    await form5g.dispatch('submit');
    assert.equal(posts.length, 1);
    assert.equal(posts[0].body.action, 'save_band');
    assert.equal(posts[0].body.htmode, 'HT40');

    // 2. Switch 5G HT -> VHT, pick CH 149, then pick 160 MHz -> auto-corrects CH 149 -> 36 and submits VHT160
    mode5.value = 'VHT';
    await mode5.dispatch('change');
    assert.deepEqual(bw5.options.map((o) => o.value), ['VHT20', 'VHT40', 'VHT80', 'VHT160']);
    assert.equal(bw5.value, 'VHT40');
    ch5.value = '149';
    await ch5.dispatch('change');
    bw5.value = 'VHT160';
    await bw5.dispatch('change');
    assert.equal(ch5.value, '36', 'switching VHT40 CH149 -> VHT160 must auto-correct channel to 36');
    await form5g.dispatch('submit');
    assert.equal(posts[1].body.htmode, 'VHT160');
    assert.equal(posts[1].body.channel, '36');
    view._cleanup?.();

    // 3. Third-party active MLD on radio0/radio1 (managed=false): disables non-EHT options & displays MLO inline hint
    const mloGuardStore = createStore();
    const mloGuardPosts = [];
    const mloGuardView = await renderRadiosTab({
      store: mloGuardStore,
      api: {
        isReplayMode: () => false,
        get: async (url) => {
          if (url === '/api/wireless/radios') {
            return {
              wifi_mlo_supported: true,
              wifi7_live: { mlo: { supported: true, managed: false, configured: true, active: true, can_enable: false } },
              radios: [
                { name: 'radio0', band: '2g', disabled: false, ap_enabled: true, channel: '6', htmode: 'EHT40', txpower: 'auto', country: 'CN' },
                { name: 'radio1', band: '5g', disabled: false, ap_enabled: true, channel: '36', htmode: 'EHT160', txpower: 'auto', country: 'CN' },
              ],
            };
          }
          if (url === '/api/wireless/ssids') {
            return {
              ssids: [
                { section: 'custom_mld', device: 'radio0,radio1', mld: 'custom0', role: 'third_party_mlo', readonly: true, ssid: 'ExtMLD', disabled: false },
              ],
            };
          }
          return { enabled: true };
        },
        post: async (url, body) => { mloGuardPosts.push({ url, body }); return { ok: true }; },
      },
    });
    const mCard5 = dom.findAll(mloGuardView, (n) => n.getAttribute?.('data-key') === 'band-5g')[0];
    const mMode5 = dom.findAll(mCard5, (n) => n.tagName === 'SELECT' && n.getAttribute?.('data-field') === 'work_mode')[0];
    const mBw5 = dom.findAll(mCard5, (n) => n.tagName === 'SELECT' && n.getAttribute?.('data-field') === 'bandwidth')[0];
    assert.ok(dom.collectText(mCard5).includes('MLO 运行中需保持 802.11be 工作模式'), 'active MLO radio must display inline 802.11be hint');
    assert.equal(mMode5.options.find((o) => o.value === 'EHT').disabled, false);
    assert.equal(mMode5.options.find((o) => o.value === 'HE').disabled, true);
    assert.equal(mMode5.options.find((o) => o.value === 'VHT').disabled, true);
    assert.equal(mMode5.options.find((o) => o.value === 'HT').disabled, true);
    // Programmatic downgrade attempt reverts to EHT
    mMode5.value = 'HE';
    await mMode5.dispatch('change');
    assert.equal(mMode5.value, 'EHT', 'active MLO radio must refuse non-EHT work mode downgrade');
    // Bandwidth remains independently adjustable under EHT
    mBw5.value = 'EHT80';
    await mBw5.dispatch('change');
    await dom.findAll(mCard5, (n) => n.tagName === 'FORM')[0].dispatch('submit');
    assert.equal(mloGuardPosts.length, 1);
    assert.equal(mloGuardPosts[0].body.htmode, 'EHT80');
    mloGuardView._cleanup?.();
  } finally {
    dom.restore();
  }
});

test('radios-mlo-form.js: shows locked 802.11be 工作模式 with note alongside selectable 信道频宽 and preserves save_mlo_unified payload', async () => {
  const dom = installMiniDom();
  try {
    const posts = [];
    const view = await renderRadiosTab({
      store: createStore(),
      api: {
        isReplayMode: () => false,
        get: async (url) => {
          if (url === '/api/wireless/radios') {
            return {
              wifi_mlo_supported: true,
              wifi7_live: {
                mlo: {
                  supported: true, managed: true, configured: true, active: true, pending: false, links: 2,
                  can_disable: true, ifname: 'zte-mld0', ssid: 'FerroMLO', encryption: 'sae-mixed',
                },
              },
              radios: [
                { name: 'radio0', band: '2g', channel: '6', htmode: 'EHT40', country: 'CN', ap_enabled: true },
                { name: 'radio1', band: '5g', channel: '36', htmode: 'EHT160', country: 'CN', ap_enabled: true },
              ],
            };
          }
          if (url === '/api/wireless/ssids') {
            return {
              ssids: [
                {
                  section: 'zte_wifi7_mlo', uci_section: 'zte_wifi7_mlo', name: 'zte_wifi7_mlo',
                  device: 'radio0,radio1', mld: 'zte-mld0', role: 'mlo', managed: true, readonly: true,
                  ssid: 'FerroMLO', encryption: 'sae-mixed', has_key: true, disabled: false, ap_enabled: true,
                },
              ],
            };
          }
          return { enabled: true };
        },
        post: async (url, body) => { posts.push({ url, body }); return { ok: true }; },
      },
    });

    const form = dom.findAll(view, (n) => n.tagName === 'FORM')[0];
    const modeSels = dom.findAll(form, (n) => n.tagName === 'SELECT' && n.getAttribute?.('data-field') === 'work_mode');
    const bwSels = dom.findAll(form, (n) => n.tagName === 'SELECT' && n.getAttribute?.('data-field') === 'bandwidth');
    assert.equal(modeSels.length, 2, 'MLO form must show 工作模式 for both 5G and 2.4G');
    assert.equal(bwSels.length, 2, 'MLO form must show 信道频宽 for both 5G and 2.4G');

    const [mode5, mode2] = modeSels;
    const [bw5, bw2] = bwSels;
    assert.equal(mode5.disabled, true);
    assert.equal(mode2.disabled, true);
    assert.equal(mode5.value, 'EHT');
    assert.equal(mode2.value, 'EHT');
    assert.equal(dom.collectText(mode5.options[0]), 'Wi-Fi 7 混合 (802.11be/ax/ac/n)');
    assert.equal(dom.collectText(mode2.options[0]), 'Wi-Fi 7 混合 (802.11be/ax/n/g)');
    assert.ok(dom.collectText(form).includes('MLO 模式要求 802.11be'));

    assert.equal(bw5.disabled, false);
    assert.equal(bw2.disabled, false);
    assert.deepEqual(bw5.options.map((o) => dom.collectText(o)), ['20 MHz', '40 MHz', '80 MHz', '160 MHz']);
    assert.deepEqual(bw2.options.map((o) => dom.collectText(o)), ['20 MHz', '40 MHz']);

    // Select 5G 80 MHz & 2.4G 20 MHz and verify backward-compatible save_mlo_unified payload
    bw5.value = 'EHT80';
    await bw5.dispatch('change');
    bw2.value = 'EHT20';
    await bw2.dispatch('change');
    await form.dispatch('submit');
    assert.equal(posts.length, 1);
    assert.equal(posts[0].body.action, 'save_mlo_unified');
    assert.deepEqual(
      posts[0].body.radios.map((r) => ({ band: r.band, htmode: r.htmode })),
      [
        { band: '2g', htmode: 'EHT20' },
        { band: '5g', htmode: 'EHT80' },
      ]
    );
    view._cleanup?.();
  } finally {
    dom.restore();
  }
});
