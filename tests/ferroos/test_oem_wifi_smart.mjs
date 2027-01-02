// SPDX-License-Identifier: GPL-2.0-only
// FerroOS 6.2.0 OEM Parity Track 7 Frontend Unit Tests (node --test)
// Verifies:
// - Pure power preset / dBm validation / formatting helpers (`views/wireless/wifi-smart.js`)
// - Per-band power presets & custom dBm inside `views/wireless/radios.js`
// - Seamless Roaming + MLO-safe 5G-prefer `mld_band_steering` + Smart Tuning & Load Balancing
//   across the 2 symmetric sub-tabs in `views/wireless/roaming.js`

import test from 'node:test';
import assert from 'node:assert/strict';

import {
  SMART_TUNING_API,
  POWER_PRESETS,
  BOOSTER_LEVELS,
  presetForTxpower,
  txpowerForPreset,
  validateDbmValue,
  formatDbmLabel,
  resolveWirelessRouteTab,
} from '../../package/ferro/ferro-web/src/views/wireless/wifi-smart.js';
import { renderRadiosTab } from '../../package/ferro/ferro-web/src/views/wireless/radios.js';
import { renderRoamingTab } from '../../package/ferro/ferro-web/src/views/wireless/roaming.js';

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
    walk,
    findAll,
    restore() {
      globalThis.document = prevDoc;
    },
  };
}

function sampleSmartPayload(overrides = {}) {
  return {
    has_wifi: true,
    supported: true,
    wifi_mlo_supported: true,
    mlo_active: true,
    zmesh_controller_active: false,
    power_preset: 'wall',
    power_preset_2g: 'wall',
    power_preset_5g: 'wall',
    txpower_2g: 'auto',
    txpower_5g: 'auto',
    radios: [
      {
        name: 'radio0',
        band: '2g',
        disabled: false,
        channel: '6',
        htmode: 'EHT40',
        txpower: 'auto',
        txpower_dbm: null,
        live_txpower_dbm: 20,
        power_preset: 'wall',
        preset_percent: 200,
      },
      {
        name: 'radio1',
        band: '5g',
        disabled: false,
        channel: '36',
        htmode: 'EHT160',
        txpower: 'auto',
        txpower_dbm: null,
        live_txpower_dbm: 23,
        power_preset: 'wall',
        preset_percent: 200,
      },
    ],
    booster_level: 'off',
    mld_band_steering: false,
    count_balance_enabled: false,
    traffic_balance_enabled: false,
    load_balancing_threshold: 0,
    load_kick_enabled: false,
    load_kick_threshold: 75,
    band_steering_threshold: 0,
    band_steering_interval: 120000,
    min_connect_snr: 0,
    load_balance: {
      mld_band_steering: false,
      count_balance_enabled: false,
      traffic_balance_enabled: false,
      load_balancing_threshold: 0,
      load_kick_enabled: false,
      load_kick_threshold: 75,
      band_steering_threshold: 0,
      band_steering_interval: 120000,
      min_connect_snr: 0,
      usteer_present: true,
    },
    ...overrides,
  };
}

function sampleRadiosPayload() {
  return {
    radios: [
      { name: 'radio0', band: '2g', disabled: false, country: 'CN', channel: '6', active_channel: '6', htmode: 'EHT40', active_width_mhz: 40, txpower: 'auto', live_txpower_dbm: 20 },
      { name: 'radio1', band: '5g', disabled: false, country: 'CN', channel: '36', active_channel: '36', htmode: 'EHT80', active_width_mhz: 80, txpower: 'auto', live_txpower_dbm: 23 },
    ],
    wifi7_live: { mlo: { supported: true, managed: false, configured: false, active: false, can_enable: true, can_disable: false, primary_2g: 'default_radio0', primary_5g: 'default_radio1' } },
  };
}

function sampleSsidsPayload() {
  return {
    ssids: [
      { uci_section: 'default_radio0', section: 'default_radio0', device: 'radio0', band: '2g', ssid: 'Ferro-2G', encryption: 'sae-mixed', has_key: true, disabled: false, ap_enabled: true, is_primary: true },
      { uci_section: 'default_radio1', section: 'default_radio1', device: 'radio1', band: '5g', ssid: 'Ferro-5G', encryption: 'sae-mixed', has_key: true, disabled: false, ap_enabled: true, is_primary: true },
    ],
    mlo_ifaces: [],
  };
}

function sampleRoamingPayload(overrides = {}) {
  return {
    enabled: true,
    profile: 'balanced',
    ieee80211k: true,
    bss_transition: true,
    ieee80211r: false,
    roam_rssi_5g: -72,
    roam_rssi_2g: -78,
    mlo_active: true,
    ...overrides,
  };
}

test('pure power preset, dBm validation, route tab resolver, and display formatting helpers', () => {
  assert.equal(SMART_TUNING_API, '/api/wireless/smart-tuning');
  assert.deepEqual(
    POWER_PRESETS.map((p) => p.id),
    ['wall', 'standard', 'balanced', 'eco', 'custom']
  );
  assert.deepEqual(
    BOOSTER_LEVELS.map((b) => b.id),
    ['off', 'level1', 'level2']
  );

  assert.equal(presetForTxpower('auto'), 'wall');
  assert.equal(presetForTxpower(''), 'wall');
  assert.equal(presetForTxpower('20'), 'standard');
  assert.equal(presetForTxpower(17), 'balanced');
  assert.equal(presetForTxpower('14'), 'eco');
  assert.equal(presetForTxpower('19'), 'custom');

  assert.equal(txpowerForPreset('wall'), 'auto');
  assert.equal(txpowerForPreset('standard'), '20');
  assert.equal(txpowerForPreset('balanced'), '17');
  assert.equal(txpowerForPreset('eco'), '14');
  assert.equal(txpowerForPreset('custom'), null);

  assert.deepEqual(validateDbmValue('auto'), { ok: true, value: 'auto' });
  assert.deepEqual(validateDbmValue('18'), { ok: true, value: '18' });
  assert.equal(validateDbmValue('0').ok, false);
  assert.equal(validateDbmValue('31').ok, false);
  assert.equal(validateDbmValue('abc').ok, false);

  assert.equal(formatDbmLabel('auto', null), '最大合规功率 (200%)');
  assert.equal(formatDbmLabel('auto', 23), '自动满功 (实测 23 dBm)');
  assert.equal(formatDbmLabel('17', 17), '17 dBm');
  assert.equal(formatDbmLabel('20', 18), '20 dBm (实测 18 dBm)');

  assert.equal(resolveWirelessRouteTab({ store: { getState: () => ({ route: { hash: '#wireless/roaming?tab=tuning' } }) } }, ['roaming', 'tuning'], 'roaming'), 'tuning');
  assert.equal(resolveWirelessRouteTab({ store: { getState: () => ({ route: { hash: '#wireless/roaming?tab=unknown' } }) } }, ['roaming', 'tuning'], 'roaming'), 'roaming');
});

test('radios.js integrates per-band 4-tier power presets and custom dBm validation directly in radio cards', async () => {
  const dom = installMiniDom();
  try {
    const posts = [];
    const toasts = [];
    const ctx = {
      api: {
        isReplayMode: () => false,
        get: async (url) => {
          if (url === '/api/wireless/radios') return sampleRadiosPayload();
          if (url === '/api/wireless/ssids') return sampleSsidsPayload();
          return {};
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
    const txt = dom.collectText(view);
    assert.ok(txt.includes('发射功率'));
    assert.ok(txt.includes('穿墙 200%'));
    assert.ok(txt.includes('标准 100%'));
    assert.ok(txt.includes('均衡 80%'));
    assert.ok(txt.includes('节能 60%'));
    assert.ok(txt.includes('自定义'));

    // 1. Click 2.4G balanced preset (17 dBm) and submit 2.4G form -> atomic save_band with txpower: '17'
    const bal2Btn = dom.findAll(view, (n) => n.attrs?.['data-band-preset'] === '2g:balanced')[0];
    assert.ok(bal2Btn, 'expected 2g:balanced power preset button');
    await bal2Btn.click();
    assert.equal(bal2Btn.getAttribute('aria-pressed'), 'true');

    const form2g = dom.findAll(view, (n) => n.tagName === 'FORM' && dom.collectText(n).includes('保存 2.4G 设置'))[0];
    assert.ok(form2g);
    await form2g.dispatch('submit');
    assert.equal(posts.length, 1);
    assert.equal(posts[0].url, '/api/wireless/radios');
    assert.equal(posts[0].body.action, 'save_band');
    assert.equal(posts[0].body.name, 'radio0');
    assert.equal(posts[0].body.txpower, '17');

    // 2. Click 5G custom preset and enter exact 22 dBm -> submits txpower: '22'
    const custom5Btn = dom.findAll(view, (n) => n.attrs?.['data-band-preset'] === '5g:custom')[0];
    assert.ok(custom5Btn, 'expected 5g:custom power preset button');
    await custom5Btn.click();
    const custom5In = dom.findAll(view, (n) => n.tagName === 'INPUT' && n.attrs?.['aria-label'] === '5G 自定义发射功率 (dBm)')[0];
    assert.ok(custom5In);
    custom5In.value = '22';
    await custom5In.dispatch('input');

    const form5g = dom.findAll(view, (n) => n.tagName === 'FORM' && dom.collectText(n).includes('保存 5G 设置'))[0];
    assert.ok(form5g);
    await form5g.dispatch('submit');
    assert.equal(posts.length, 2);
    assert.equal(posts[1].body.name, 'radio1');
    assert.equal(posts[1].body.txpower, '22');

    // 3. Invalid custom dBm (> 30) is rejected client-side without POST
    custom5In.value = '35';
    await custom5In.dispatch('input');
    await form5g.dispatch('submit');
    assert.equal(posts.length, 2, 'out-of-range dBm must not POST');
    assert.ok(toasts.some((t) => t.tone === 'warn'));
    view._cleanup?.();
  } finally {
    dom.restore();
  }
});

test('roaming.js renders 2 symmetric sub-tabs, wires mld_band_steering, and posts validated smart-tuning payloads', async () => {
  const dom = installMiniDom();
  try {
    const posts = [];
    const toasts = [];
    const ctx = {
      api: {
        isReplayMode: () => false,
        get: async (url) => {
          if (url === '/api/wireless/roaming') return sampleRoamingPayload();
          if (url === '/api/wireless/radios') return { radios: [], mlo_enabled: true, wifi7_live: { mlo: { active: true } } };
          if (url === SMART_TUNING_API) return sampleSmartPayload();
          return {};
        },
        post: async (url, body) => {
          posts.push({ url, body });
          return { ok: true, saved: true, confirm_required: false };
        },
      },
      store: {
        getState: () => ({ viewMode: 'live', route: { domain: 'wireless', subRoute: 'roaming', hash: '#wireless/roaming' } }),
        toast: (msg, tone) => toasts.push({ msg, tone }),
      },
    };

    const view = await renderRoamingTab(ctx);
    const tabs = dom.findAll(view, (n) => n.tagName === 'BUTTON' && n.attrs?.role === 'tab');
    assert.deepEqual(
      tabs.map((b) => dom.collectText(b).trim()),
      ['无缝漫游与 5G 优先引导', '智能调优与负载均衡'],
      'wireless/roaming must render 2 symmetric tabs'
    );

    // Tab 1: Toggle MLO-safe 5G-prefer steering (`mld_band_steering`) and submit
    const mldChk = dom.findAll(view, (n) => n.attrs?.['data-field'] === 'mld_band_steering')[0];
    assert.ok(mldChk, 'mld_band_steering switch must exist in Seamless Roaming tab');
    assert.equal(mldChk.checked, false);
    mldChk.checked = true;
    await mldChk.dispatch('change');

    const roamForm = dom.findAll(view, (n) => n.tagName === 'FORM')[0];
    await roamForm.dispatch('submit');
    assert.equal(posts.length, 2, 'saving roaming with toggled mld_band_steering must POST roaming + smart-tuning');
    assert.equal(posts[0].url, '/api/wireless/roaming');
    assert.deepEqual(posts[1], { url: SMART_TUNING_API, body: { mld_band_steering: true } });

    // Tab 2: Switch to 智能调优与负载均衡 and submit booster_level + load-balance settings
    await tabs[1].click();
    const tuningTxt = dom.collectText(view);
    assert.ok(tuningTxt.includes('吞吐量助推器') || tuningTxt.includes('吞吐量加速'));
    assert.ok(tuningTxt.includes('终端数量负载均衡'));
    assert.ok(tuningTxt.includes('流量与频段负载均衡') || tuningTxt.includes('空口负载'));

    const lvl2Btn = dom.findAll(view, (n) => n.attrs?.['data-booster-level'] === 'level2')[0];
    const countChk = dom.findAll(view, (n) => n.attrs?.['data-field'] === 'count_balance_enabled')[0];
    const trafficChk = dom.findAll(view, (n) => n.attrs?.['data-field'] === 'traffic_balance_enabled')[0];
    const kickIn = dom.findAll(view, (n) => n.attrs?.['data-field'] === 'load_kick_threshold')[0];
    const snrIn = dom.findAll(view, (n) => n.attrs?.['data-field'] === 'min_connect_snr')[0];
    assert.ok(lvl2Btn && countChk && trafficChk && kickIn && snrIn);

    await lvl2Btn.click();
    countChk.checked = true;
    await countChk.dispatch('change');
    trafficChk.checked = true;
    await trafficChk.dispatch('change');
    kickIn.value = '80';
    await kickIn.dispatch('input');
    snrIn.value = '12';
    await snrIn.dispatch('input');

    const smartForm = dom.findAll(view, (n) => n.tagName === 'FORM')[0];
    await smartForm.dispatch('submit');
    assert.equal(posts.length, 3);
    assert.equal(posts[2].url, SMART_TUNING_API);
    assert.deepEqual(posts[2].body, {
      booster_level: 'level2',
      count_balance_enabled: true,
      traffic_balance_enabled: true,
      load_kick_threshold: 80,
      min_connect_snr: 12,
    });

    // Out-of-range threshold must be blocked client-side before POST
    const kickIn2 = dom.findAll(view, (n) => n.attrs?.['data-field'] === 'load_kick_threshold')[0];
    kickIn2.value = '40';
    await dom.findAll(view, (n) => n.tagName === 'FORM')[0].dispatch('submit');
    assert.equal(posts.length, 3, 'invalid load_kick_threshold must not send POST');
    assert.ok(toasts.some((t) => t.tone === 'warn'));
    view._cleanup?.();
  } finally {
    dom.restore();
  }
});

test('roaming.js replay mode disables all controls and wired-only board hides tuning form cleanly', async () => {
  const dom = installMiniDom();
  try {
    const replayView = await renderRoamingTab({
      api: {
        isReplayMode: () => true,
        get: async (url) => {
          if (url === '/api/wireless/roaming') return sampleRoamingPayload();
          if (url === '/api/wireless/radios') return { radios: [], mlo_enabled: true };
          return sampleSmartPayload();
        },
      },
      store: { getState: () => ({ viewMode: 'replay', route: { hash: '#wireless/roaming?tab=tuning' } }), toast: () => {} },
    });
    const submits = dom.findAll(replayView, (n) => n.tagName === 'BUTTON' && n.attrs?.type === 'submit');
    assert.equal(submits.length, 1);
    assert.equal(submits[0].disabled, true);
    replayView._cleanup?.();

    const wiredView = await renderRoamingTab({
      api: {
        isReplayMode: () => false,
        get: async (url) => {
          if (url === '/api/wireless/roaming') return sampleRoamingPayload();
          if (url === '/api/wireless/radios') return { radios: [] };
          return { has_wifi: false, supported: false };
        },
      },
      store: { getState: () => ({ viewMode: 'live', route: { hash: '#wireless/roaming?tab=tuning' } }), toast: () => {} },
    });
    assert.equal(dom.findAll(wiredView, (n) => n.tagName === 'FORM').length, 0);
    assert.ok(dom.collectText(wiredView).includes('未检出无线射频模块'));
    wiredView._cleanup?.();
  } finally {
    dom.restore();
  }
});

test('Wave 2C P0/P1 regressions: MLO links/readonly/choice-card, FTTR laser/batch/identity, topo dedup & roaming state machine', async () => {
  const { resolveMlo, evaluateMloPoll, canEditSsid, canDeleteSsid } = await import('../../package/ferro/ferro-web/src/views/wireless/radios-helpers.js');
  const { buildFlatSpectrumCard } = await import('../../package/ferro/ferro-web/src/views/wireless/radios-spectrum.js');
  const { resolveLaserState, readFttrSummary, evaluateLaserReadback } = await import('../../package/ferro/ferro-web/src/views/wireless/shared/laser-state.js');
  const { normalizeOnuId, normalizeOemCapabilities, matchOnuWithConfidence } = await import('../../package/ferro/ferro-web/src/views/wireless/shared/device-identity.js');
  const { buildBatchPayload, summarizeBatchResult } = await import('../../package/ferro/ferro-web/src/views/wireless/fttr-batch-bar.js');
  const { buildTopo } = await import('../../package/ferro/ferro-web/src/views/wireless/mesh-topo.js');
  const { parseNumericDraft, checkAntiPingPong } = await import('../../package/ferro/ferro-web/src/views/wireless/roaming-helpers.js');
  const { openSubOntConsole } = await import('../../package/ferro/ferro-web/src/views/wireless/subont-drawer.js');
  const { createStore } = await import('../../package/ferro/ferro-web/src/lib/store.js');

  // 1. resolveMlo missing links must NOT fabricate links=2
  const mloPendingLinks = resolveMlo({ managed: true, configured: true, active: true, pending: false }, []);
  assert.equal(mloPendingLinks.links, null);
  assert.equal(mloPendingLinks.linksKnown, false);
  assert.equal(mloPendingLinks.tone, 'warn');
  assert.equal(mloPendingLinks.badgeText, '链路待确认');
  assert.equal(evaluateMloPoll({ expectMlo: true, res: { wifi7_live: { mlo: { managed: true, configured: true, active: true, pending: false } } } }).ok, false);

  // 2. readonly SSID blocks both edit AND delete
  const roSsid = { section: 'guest_ro', ssid: 'GuestRO', device: 'radio0', readonly: true, disabled: false };
  assert.equal(canEditSsid(roSsid, {}), false);
  assert.equal(canDeleteSsid(roSsid, {}), false);

  // 3. FTTR 3-state laser: null/missing is NEVER inferred as OFF; readback detects fresh/conflict
  const unkLaser = resolveLaserState({}, {}, {});
  assert.equal(unkLaser.state, 'unknown');
  assert.equal(unkLaser.known, false);
  assert.equal(unkLaser.isOff, false);
  assert.equal(readFttrSummary({ capabilities: { supported: true }, service_running: true, olt_live: { running: true } }).laserKnown, false);
  const rbFresh = evaluateLaserReadback('laser_off', { capabilities: { supported: true }, service_running: true, olt_live: { running: true, laser_on: false } });
  assert.equal(rbFresh.status, 'fresh');
  const rbConflict = evaluateLaserReadback('laser_on', { capabilities: { supported: true }, service_running: true, olt_live: { running: true, laser_on: false, laser_forced_off: 2 } }, 1);
  assert.equal(rbConflict.status, 'conflict');

  // 4. Strict onu_id filtering (null/'' rejected; 0 allowed), empty batch summary, tri-state OEM capabilities
  assert.equal(normalizeOnuId(null), null);
  assert.equal(normalizeOnuId(''), null);
  assert.equal(normalizeOnuId(0), 0);
  assert.deepEqual(buildBatchPayload('led_off', [null, '', undefined, 0, '2']).onu_ids, [0, 2]);
  assert.throws(() => buildBatchPayload('led_off', [null, '']), /至少选择一台/);
  const emptySum = summarizeBatchResult({});
  assert.equal(emptySum.empty, true);
  assert.equal(emptySum.tone, 'warn');
  const unkCaps = normalizeOemCapabilities(null, null, null);
  assert.equal(unkCaps.poe.supported, false);
  assert.equal(unkCaps.poe.status, 'unknown');
  assert.equal(unkCaps.led.status, 'unknown');

  // 5. Identity confidence: heuristic match -> candidate, exact SN -> verified
  const heurMatch = matchOnuWithConfidence(
    { al_mac: 'aa:bb:cc:dd:ee:01', backhaul_type: 'fttr', model: 'G2760', online: true },
    [{ onu_id: 3, sn: 'ZTEG99990001', model: 'G2760', online: true }]
  );
  assert.equal(heurMatch.confidence, 'candidate');
  const exactMatch = matchOnuWithConfidence(
    { al_mac: 'aa:bb:cc:dd:ee:01', gpon_sn: 'ZTEG99990001', backhaul_type: 'fttr', online: true },
    [{ onu_id: 3, sn: 'ZTEG99990001', model: 'G2760', online: true }]
  );
  assert.equal(exactMatch.confidence, 'verified');

  // 6. Topology MAC deduplication across roaming satellites
  const dupMac = '11:22:33:44:55:66';
  const topo = buildTopo(
    { store: createStore(), board: { model: 'G100S' } },
    null,
    [
      { al_mac: '02:00:00:00:00:01', name: 'RoomA', online: true, backhaul_type: 'fttr', clients: [{ mac: dupMac, ip: '192.168.10.50', rssi: -55, age_ms: 500 }] },
      { al_mac: '02:00:00:00:00:02', name: 'RoomB', online: true, backhaul_type: 'fttr', clients: [{ mac: dupMac, ip: '192.168.10.50', rssi: -78, age_ms: 15000 }] },
    ],
    [],
    { al_mac: '02:00:00:00:00:ff', role: 'controller' },
    [{ mac: dupMac, ip: '192.168.10.50', online: true }]
  );
  assert.equal(topo.uniqueClientCount, 1);

  // 7. Roaming numeric draft state machine & anti-ping-pong check
  const emptyDraft = parseNumericDraft('', -95, -40, -72);
  assert.equal(emptyDraft.valid, false);
  assert.equal(emptyDraft.committedValue, -72, 'empty input must NEVER jump to -40 dBm');
  const minusDraft = parseNumericDraft('-', -95, -40, -72);
  assert.equal(minusDraft.valid, false);
  assert.equal(minusDraft.committedValue, -72);
  const pp = checkAntiPingPong(-72, -66);
  assert.equal(pp.conflict, true);
  assert.equal(pp.suggested2g, -78);

  // 8. DOM checks: unsampled spectrum hides adopt btn; Sub-ONT drawer uses variant='drawer' + 3 tabs + late OEM fetch; roaming partial-failure retry
  const dom = installMiniDom();
  try {
    const spec = buildFlatSpectrumCard(
      { api: { get: async () => ({ channels: [] }) }, store: { toast: () => {} } },
      { radio5g: { channel: '36', htmode: 'EHT80' }, radio2g: { channel: '6', htmode: 'EHT40' }, openByDefault: false, isReplay: false, onApply: () => {}, channels: { '5g': () => [['36', '36']], '2g': () => [['6', '6']] }, vs: {} }
    );
    assert.equal(dom.findAll(spec.card, (n) => n.tagName === 'BUTTON' && dom.collectText(n).includes('采用信道')).length, 0);

    const store = createStore();
    const fetchedUrls = [];
    openSubOntConsole(
      {
        store,
        api: {
          isReplayMode: () => false,
          get: async (url) => {
            fetchedUrls.push(url);
            if (url === '/api/wireless/fttr') return { onus: [{ onu_id: 5, sn: 'ZTEG55550005', online: true }] };
            if (url.startsWith('/api/wireless/fttr/oem?onu_id=5')) return { ok: true, led: { supported: true, enabled: true, transport: 'easymesh_1905' }, poe: { supported: false, ports: [] }, iptv: { supported: true, bindings: [] } };
            return { nodes: [], clients: [] };
          },
          post: async () => ({ ok: true }),
        },
      },
      { node: { al_mac: 'aa:bb:cc:dd:ee:05', gpon_sn: 'ZTEG55550005', backhaul_type: 'fttr', online: true }, initialTab: 'overview' }
    );
    assert.equal(store.getState().drawer.variant, 'drawer');
    assert.equal(store.getState().drawer.wide, true);
    const drwTabs = dom.findAll(store.getState().drawer.content, (n) => n.attrs?.role === 'tab').map((t) => dom.collectText(t).trim());
    assert.deepEqual(drwTabs, ['概览与光路', '无线与网口', '终端与诊断']);
    await new Promise((r) => setTimeout(r, 20));
    assert.ok(fetchedUrls.includes('/api/wireless/fttr/oem?onu_id=5'), 'must auto-fetch /api/wireless/fttr/oem once onu_id resolves');
    store.closeDrawer();

    // Roaming partial-failure preserves switch & exposes single-retry button
    let failSmart = true;
    const partialPosts = [];
    const roamPartialView = await renderRoamingTab({
      api: {
        isReplayMode: () => false,
        get: async (url) => (url === '/api/wireless/roaming' ? sampleRoamingPayload() : url === '/api/wireless/radios' ? { radios: [], mlo_enabled: true } : sampleSmartPayload()),
        post: async (url, body) => {
          partialPosts.push({ url, body });
          if (url === SMART_TUNING_API && failSmart) throw new Error('smart timeout');
          return { ok: true, saved: true };
        },
      },
      store: { getState: () => ({ viewMode: 'live', route: { hash: '#wireless/roaming' } }), toast: () => {} },
    });
    const mldSw = dom.findAll(roamPartialView, (n) => n.attrs?.['data-field'] === 'mld_band_steering')[0];
    mldSw.checked = true;
    await mldSw.dispatch('change');
    await dom.findAll(roamPartialView, (n) => n.tagName === 'FORM')[0].dispatch('submit');
    const retryBtn = dom.findAll(roamPartialView, (n) => n.tagName === 'BUTTON' && dom.collectText(n).includes('仅重试保存 5G 优先引导'))[0];
    assert.ok(retryBtn, 'partial failure must render single-retry button');
    assert.equal(mldSw.checked, true, 'partial failure must preserve user switch draft');
    failSmart = false;
    await retryBtn.click();
    assert.deepEqual(partialPosts.at(-1), { url: SMART_TUNING_API, body: { mld_band_steering: true } });
    roamPartialView._cleanup?.();

    // Extra DOM checks: readonly SSID disables BOTH edit & delete; MLO modal uses .choice-card (0 native radio); candidate Sub-ONT locks cross-protocol writes
    const { buildExtraSsidsCard } = await import('../../package/ferro/ferro-web/src/views/wireless/radios-ssids.js');
    const { openMloModal } = await import('../../package/ferro/ferro-web/src/views/wireless/radios-mlo-modal.js');
    const extraCard = buildExtraSsidsCard(
      { store: createStore(), api: { post: async () => ({ ok: true }) } },
      { ssids: [roSsid], extraSsids: [roSsid], ssidsKnown: true, mloState: { managed: false }, radioMap: { r2g: 'radio0', r5g: 'radio1' }, isReplay: false, ssidFailed: false, onReload: () => {} }
    );
    const roBtns = dom.findAll(extraCard, (n) => n.tagName === 'BUTTON' && (dom.collectText(n).trim() === '编辑' || dom.collectText(n).trim() === '删除'));
    assert.equal(roBtns.length, 2);
    assert.ok(roBtns.every((b) => b.disabled === true), 'readonly SSID must disable both edit and delete buttons');

    const mloStore = createStore();
    openMloModal(
      { store: mloStore, api: { post: async () => ({ ok: true }) } },
      { nextVal: true, has11r: false, mlo: {}, mloState: { requiredConfirmations: [] }, primary2g: { ssid: 'A-2G', has_key: true }, primary5g: { ssid: 'A-5G', has_key: true } }
    );
    const mloContent = mloStore.getState().modal.content;
    assert.equal(dom.findAll(mloContent, (n) => n.tagName === 'INPUT' && n.attrs?.type === 'radio').length, 0, 'MLO modal must have 0 native <input type="radio">');
    assert.equal(dom.findAll(mloContent, (n) => n.tagName === 'BUTTON' && String(n.className).includes('choice-card') && n.attrs?.['aria-pressed'] != null).length, 2, 'MLO modal must render 2 .choice-card[aria-pressed] options');
    mloStore.closeModal();

    const candStore = createStore();
    openSubOntConsole(
      {
        store: candStore,
        api: {
          isReplayMode: () => false,
          get: async (url) => {
            if (url === '/api/wireless/fttr') return { onus: [{ onu_id: 7, sn: 'ZTEG77770007', model: 'G2760', online: true }] };
            return { nodes: [], clients: [] };
          },
          post: async () => ({ ok: true }),
        },
      },
      { node: { al_mac: 'aa:bb:cc:dd:ee:07', model: 'G2760', backhaul_type: 'fttr', online: true }, initialTab: 'overview' }
    );
    await new Promise((r) => setTimeout(r, 20));
    const candRoot = candStore.getState().drawer.content;
    assert.ok(dom.collectText(candRoot).includes('候选关联'), 'heuristic match must display candidate confidence badge');
    const candRebootBtn = dom.findAll(candRoot, (n) => n.tagName === 'BUTTON' && dom.collectText(n).trim() === '远程软重启')[0];
    const candIsoBtn = dom.findAll(candRoot, (n) => n.tagName === 'BUTTON' && dom.collectText(n).trim() === '禁用从猫')[0];
    assert.ok(candRebootBtn?.disabled && candIsoBtn?.disabled, 'candidate identity must lock cross-protocol destructive ONU actions');
    candStore.closeDrawer();
  } finally {
    dom.restore();
  }
});
