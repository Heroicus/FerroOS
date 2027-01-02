// SPDX-License-Identifier: GPL-2.0-only
// FerroOS OEM Parity Track 6 Frontend Automated Tests (`node --test`):
// - Unified Performance & Power Management panel (`views/system/power-save.js`)
// - One-Click Single/Dual-Uplink Wizard & Rogue-ONT / PON Alarm History (`views/wan/multiwan-uplink.js`, `views/wan/pon-alarms.js`)
// - Minimal hook integration in `views/wan/pon.js` and `views/system/index.js`

import test from 'node:test';
import assert from 'node:assert/strict';

import { createStore } from '../../package/ferro/ferro-web/src/lib/store.js';
import { renderUnifiedPowerPanel } from '../../package/ferro/ferro-web/src/views/system/power-save.js';
import { renderUplinkWizardCard } from '../../package/ferro/ferro-web/src/views/wan/multiwan-uplink.js';
import { renderPonAlarmsCard } from '../../package/ferro/ferro-web/src/views/wan/pon-alarms.js';
import { renderPonTab } from '../../package/ferro/ferro-web/src/views/wan/pon.js';
import { renderMultiwanTab } from '../../package/ferro/ferro-web/src/views/wan/multiwan.js';
import { renderView as renderSystemView } from '../../package/ferro/ferro-web/src/views/system/index.js';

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
      get firstChild() { return this.children[0] || null; },
      get childElementCount() { return this.children.length; },
      get options() { return this.children.filter((c) => c.tagName === 'OPTION'); },
      setAttribute(k, v) {
        this.attrs[k] = String(v);
        if (k === 'value') this.value = String(v);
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

test('unified power panel renders honest capabilities, validates HH:MM, submits settings cleanly, and hides Wi-Fi sleep on non-Wi-Fi boards', async () => {
  const dom = installMiniDom();
  try {
    const posts = [];
    const toasts = [];
    const store = createStore();
    store.toast = (msg, tone) => toasts.push([msg, tone]);

    let state = {
      ok: true,
      config: {
        low_power_mode: false,
        lan_eee_enabled: false,
        lan_downspeed_1g: false,
        wifi_sleep_enabled: false,
        wifi_sleep_start: '23:00',
        wifi_sleep_end: '07:00',
      },
      live: {
        cpu_governor: 'performance',
        effective_eee_enabled: false,
        wifi_sleep_cron_installed: false,
        lan_ports: [
          { port: 'lan1', up: true, speed_mbps: 2500, capable_2p5g: true, eee_supported: true, eee_enabled: false, downspeed_applied: false, note: '' },
          { port: 'lan2', up: false, speed_mbps: 0, capable_2p5g: false, eee_supported: false, eee_enabled: null, downspeed_applied: false, note: '驱动不支持 EEE' },
        ],
      },
      capabilities: {
        cpufreq_supported: true,
        ethtool_available: true,
        lan_eee_supported: true,
        lan_downspeed_supported: true,
        wifi_sleep_supported: true,
        cron_supported: true,
      },
      warnings: [],
    };
    const general = {
      hostname: 'FerroOS',
      cpufreq: {
        governor: 'performance',
        cur_freq_khz: 1200000,
        min_freq_khz: 600000,
        max_freq_khz: 1200000,
        available_governors: ['performance', 'schedutil', 'powersave'],
        available_freqs_khz: [600000, 900000, 1200000],
      },
    };

    const api = {
      isReplayMode: () => false,
      get: async (url) => {
        assert.equal(url, '/api/system/power-save');
        return state;
      },
      post: async (url, body) => {
        posts.push([url, body]);
        if (url === '/api/system/power-save') {
          state = {
            ...state,
            config: { ...state.config, ...body },
            live: {
              ...state.live,
              wifi_sleep_cron_installed: Boolean(body.wifi_sleep_enabled),
            },
          };
          return { ...state, warnings: [] };
        }
        return { ok: true, cpufreq: { ...general.cpufreq, governor: body.governor } };
      },
    };

    const panel = renderUnifiedPowerPanel(
      { api, store, board: { capabilities: { has_wifi: true } } },
      { general, powerData: state }
    );
    const card = panel.el;
    const txt = dom.collectText(card);
    assert.ok(txt.includes('处理器性能与硬件能效'));
    assert.ok(txt.includes('lan1') && txt.includes('驱动不支持 EEE'));

    const eeeSw = dom.findAll(card, (n) => n.attrs?.['aria-label'] === '网口绿色以太网 EEE')[0];
    const capSw = dom.findAll(card, (n) => n.attrs?.['aria-label'] === '2.5G 网口降速 1G 节能')[0];
    const wifiSw = dom.findAll(card, (n) => n.attrs?.['aria-label'] === 'Wi-Fi 定时休眠开关')[0];
    const startIn = dom.findAll(card, (n) => n.attrs?.['aria-label'] === 'Wi-Fi 休眠开始时间')[0];
    const endIn = dom.findAll(card, (n) => n.attrs?.['aria-label'] === 'Wi-Fi 唤醒结束时间')[0];
    const saveBtn = dom.findAll(card, (n) => n.tagName === 'BUTTON' && dom.collectText(n).includes('保存性能与能效设置'))[0];

    // Identical start & end while enabled must be rejected client-side (0 POSTs)
    wifiSw.checked = true;
    startIn.value = '23:00';
    endIn.value = '23:00';
    await saveBtn.click();
    assert.equal(posts.length, 0);
    assert.ok(dom.collectText(card).includes('不能相同'));

    // Valid configuration posts exact contract and updates rendered live state
    eeeSw.checked = true;
    capSw.checked = true;
    startIn.value = '23:30';
    endIn.value = '06:45';
    await saveBtn.click();

    const powerPost = posts.find(([u]) => u === '/api/system/power-save');
    assert.ok(powerPost, 'must submit /api/system/power-save');
    assert.deepEqual(powerPost[1], {
      low_power_mode: false,
      lan_eee_enabled: true,
      lan_downspeed_1g: true,
      wifi_sleep_enabled: true,
      wifi_sleep_start: '23:30',
      wifi_sleep_end: '06:45',
      skip_cpu_governor: true,
    });
    assert.ok(dom.collectText(card).includes('Wi-Fi 休眠定时已安装'));
    assert.equal(toasts.at(-1)[1], 'ok');

    // Non-Wi-Fi board (e.g. wired x86 soft-router) must omit Wi-Fi sleep controls cleanly
    const wiredPanel = renderUnifiedPowerPanel(
      { api, store, board: { capabilities: { has_wifi: false } } },
      { general, powerData: state }
    );
    assert.equal(dom.findAll(wiredPanel.el, (n) => n.attrs?.['aria-label'] === 'Wi-Fi 定时休眠开关').length, 0);
  } finally {
    dom.restore();
  }
});

test('pon-alarms card toggles rogue check, rolls back on error, runs self-check, and clears history', async () => {
  const dom = installMiniDom();
  try {
    const posts = [];
    const toasts = [];
    let failToggle = false;
    const store = createStore();
    store.toast = (m, t) => toasts.push([m, t]);

    let state = {
      ok: true,
      pon_hardware_present: true,
      rogue_check_enabled: true,
      rogue_status: 'rogue_detected',
      thresholds: { high_temp_c: 75, low_rx_dbm: -28, high_tx_dbm: 7, high_bias_ma: 65 },
      active_alarms: [
        { ts_sec: 1735385500, code: 'ROGUE_TX', severity: 'critical', active: true, message: '长发光异常检测触发' },
      ],
      history: [
        { ts_sec: 1735385500, code: 'ROGUE_TX', severity: 'critical', active: true, message: '长发光异常检测触发', rx_dbm: -20.1, tx_dbm: 8.5, temp_c: 55.2, bias_ma: 71.0 },
      ],
      history_count: 1,
      history_cap: 128,
    };

    const api = {
      isReplayMode: () => false,
      get: async () => state,
      post: async (url, body) => {
        posts.push([url, body]);
        if (body.action === 'set_rogue_check') {
          if (failToggle) throw new Error('写入拒绝');
          state = {
            ...state,
            rogue_check_enabled: body.rogue_check_enabled,
            rogue_status: body.rogue_check_enabled ? 'normal' : 'disabled',
          };
          return { ...state, message: body.rogue_check_enabled ? '已开启' : '已关闭' };
        }
        if (body.action === 'self_check') {
          return { ...state, self_check_passed: false, message: '长发光自检发现异常' };
        }
        if (body.action === 'clear') {
          state = { ...state, history: [], history_count: 0 };
          return { ...state, cleared: true };
        }
        return state;
      },
    };

    const card = await renderPonAlarmsCard({ api, store });
    assert.ok(dom.collectText(card).includes('检测到长发光异常'));
    assert.ok(dom.collectText(card).includes('RX -20.10 dBm'));

    // Toggle failure must restore switch visually
    failToggle = true;
    const sw1 = dom.findAll(card, (n) => n.attrs?.['aria-label'] === '长发光异常自检开关')[0];
    sw1.checked = false;
    await sw1.dispatch('change');
    assert.equal(sw1.checked, true, 'switch must roll back on failure');
    assert.ok(dom.collectText(card).includes('写入拒绝'));

    // Successful toggle
    failToggle = false;
    sw1.checked = false;
    await sw1.dispatch('change');
    assert.deepEqual(posts.at(-1), ['/api/wan/pon-alarms', { action: 'set_rogue_check', rogue_check_enabled: false }]);
    assert.ok(dom.collectText(card).includes('自检已关闭'));

    // Self-check action
    const scBtn = dom.findAll(card, (n) => n.tagName === 'BUTTON' && dom.collectText(n).includes('立即执行长发光自检'))[0];
    await scBtn.click();
    assert.deepEqual(posts.at(-1), ['/api/wan/pon-alarms', { action: 'self_check' }]);
    assert.equal(toasts.at(-1)[1], 'danger');

    // Clear history action
    const clearBtn = dom.findAll(card, (n) => n.tagName === 'BUTTON' && dom.collectText(n).includes('清空告警历史'))[0];
    await clearBtn.click();
    assert.deepEqual(posts.at(-1), ['/api/wan/pon-alarms', { action: 'clear' }]);
    assert.ok(dom.collectText(card).includes('暂无 PON 历史告警记录'));
  } finally {
    dom.restore();
  }
});

test('uplink-wizard card switches across single/dual modes via confirmation modal and respects non-PON capability gating', async () => {
  const dom = installMiniDom();
  try {
    const posts = [];
    const store = createStore();
    store.toast = () => {};

    let state = {
      ok: true,
      mode: 'single_pon',
      mode_label: '单上行 · 光口 PON',
      wan_device: 'pon.41',
      wan_proto: 'pppoe',
      wan2_enabled: false,
      wan2_device: '',
      wan2_proto: 'dhcp',
      lan_port: 'lan1',
      saved_pon_device: 'pon.41',
      mwan_enabled: false,
      mwan_mode: 'isp_routing',
      mwan_backend: 'ferro_mwan_isp',
      pon_weight: 50,
      lan_weight: 50,
      br_lan_ports: ['lan1', 'lan2', 'lan3', 'lan4', 'lan5'],
      candidate_lan_ports: ['lan1', 'lan2', 'lan3', 'lan4', 'lan5'],
      supported_modes: [
        { id: 'single_pon', label: '单上行 · 光口 PON', supported: true, active: true },
        { id: 'single_lan', label: '单上行 · 网口 WAN', supported: true, active: false },
        { id: 'dual_failover', label: '双上行 · PON + 网口主备', supported: true, active: false },
        { id: 'dual_balance', label: '双上行 · PON + 网口分流', supported: true, active: false },
      ],
    };

    const api = {
      isReplayMode: () => false,
      get: async () => state,
      post: async (url, body) => {
        posts.push([url, body]);
        state = {
          ...state,
          mode: body.mode,
          wan2_enabled: body.mode.startsWith('dual_'),
          wan2_device: body.lan_port || '',
          lan_port: body.lan_port || state.lan_port,
          pon_weight: body.pon_weight || state.pon_weight,
          lan_weight: body.lan_weight || state.lan_weight,
          mwan_enabled: body.mode.startsWith('dual_'),
          mwan_mode: body.mode === 'dual_balance' ? 'weighted_balance' : 'failover',
        };
        return { ...state, confirm_required: true, tx_id: 'tx-wiz-1', message: '已切换至双上行分流' };
      },
    };

    const card = await renderUplinkWizardCard({ api, store });
    const balBtn = dom.findAll(card, (n) => n.attrs?.['data-uplink-mode'] === 'dual_balance')[0];
    assert.ok(balBtn, 'expected dual_balance mode button');
    await balBtn.click();

    const portSel = dom.findAll(card, (n) => n.attrs?.['aria-label'] === '上行电口选择')[0];
    const ponW = dom.findAll(card, (n) => n.attrs?.['aria-label'] === 'PON 光口权重')[0];
    const lanW = dom.findAll(card, (n) => n.attrs?.['aria-label'] === '网口 WAN 权重')[0];
    portSel.value = 'lan2';
    ponW.value = '70';
    lanW.value = '30';

    const applyBtn = dom.findAll(card, (n) => n.tagName === 'BUTTON' && dom.collectText(n).includes('一键应用上行模式'))[0];
    await applyBtn.click();
    assert.equal(store.getState().modal.open, true, 'switching uplink mode must request confirmation modal');

    const confirmBtn = dom.findAll(store.getState().modal.footer, (n) => n.tagName === 'BUTTON' && dom.collectText(n).includes('确认切换'))[0];
    assert.ok(confirmBtn, 'confirm button must exist in modal footer');
    await confirmBtn.click();

    assert.equal(posts.length, 1);
    assert.deepEqual(posts[0], [
      '/api/wan/uplink-wizard',
      { mode: 'dual_balance', lan_port: 'lan2', lan_proto: 'dhcp', pon_weight: 70, lan_weight: 30 },
    ]);
    assert.ok(dom.collectText(card).includes('双上行 · PON + 网口分流'));

    // Roundtrip: single_lan (lan_proto: 'dhcp') -> single_pon preserves saved_pon_proto='pppoe'
    state = {
      ...state,
      mode: 'single_pon',
      wan_device: 'pon.41',
      wan_proto: 'pppoe',
      saved_pon_device: 'pon.41',
      saved_pon_proto: 'pppoe',
    };
    const roundtripApi = {
      isReplayMode: () => false,
      get: async () => state,
      post: async (url, body) => {
        posts.push([url, body]);
        if (body.mode === 'single_lan') {
          state = { ...state, mode: 'single_lan', wan_device: body.lan_port, wan_proto: body.lan_proto };
        } else if (body.mode === 'single_pon') {
          state = { ...state, mode: 'single_pon', wan_device: state.saved_pon_device, wan_proto: state.saved_pon_proto };
        }
        return { ...state, confirm_required: true, tx_id: 'tx-rt' };
      },
    };
    const rtCard = await renderUplinkWizardCard({ api: roundtripApi, store });
    await dom.findAll(rtCard, (n) => n.attrs?.['data-uplink-mode'] === 'single_lan')[0].click();
    await dom.findAll(rtCard, (n) => n.tagName === 'BUTTON' && dom.collectText(n).includes('一键应用上行模式'))[0].click();
    await dom.findAll(store.getState().modal.footer, (n) => n.tagName === 'BUTTON' && dom.collectText(n).includes('确认切换'))[0].click();
    assert.deepEqual(posts.at(-1), ['/api/wan/uplink-wizard', { mode: 'single_lan', lan_port: 'lan2', lan_proto: 'dhcp' }]);
    assert.ok(dom.collectText(rtCard).includes('已记忆光口配置 (PPPOE)'));

    await dom.findAll(rtCard, (n) => n.attrs?.['data-uplink-mode'] === 'single_pon')[0].click();
    await dom.findAll(rtCard, (n) => n.tagName === 'BUTTON' && dom.collectText(n).includes('一键应用上行模式'))[0].click();
    await dom.findAll(store.getState().modal.footer, (n) => n.tagName === 'BUTTON' && dom.collectText(n).includes('确认切换'))[0].click();
    assert.ok(dom.collectText(rtCard).includes('pon.41 (PPPOE)'), 'returning to single_pon must display restored PPPOE proto');

    // Non-PON board must disable PON modes honestly
    const ethOnlyCard = await renderUplinkWizardCard({
      store,
      api: {
        isReplayMode: () => false,
        get: async () => ({
          ...state,
          mode: 'single_lan',
          supported_modes: [
            { id: 'single_pon', supported: false, active: false },
            { id: 'single_lan', supported: true, active: true },
            { id: 'dual_failover', supported: false, active: false },
            { id: 'dual_balance', supported: false, active: false },
          ],
        }),
        post: async () => ({ ok: true }),
      },
    });
    assert.equal(dom.findAll(ethOnlyCard, (n) => n.attrs?.['data-uplink-mode'] === 'single_pon')[0].disabled, true);
    assert.equal(dom.findAll(ethOnlyCard, (n) => n.attrs?.['data-uplink-mode'] === 'single_lan')[0].disabled, false);
  } finally {
    dom.restore();
  }
});

test('pon.js, multiwan.js and system/index.js mount Track 6 OEM extras cleanly with zero errors', async () => {
  const dom = installMiniDom();
  try {
    const store = createStore();
    const api = {
      isReplayMode: () => false,
      get: async (url) => {
        if (url === '/api/wan/pon') return { pon_hardware_present: true, enabled: true, mode: 'xgpon', o_state: 'O5', optical_ddm: { rx_dbm: -18.2 } };
        if (url === '/api/wan/uplink-wizard') return { mode: 'single_pon', wan_device: 'pon', br_lan_ports: ['lan1', 'lan2'], candidate_lan_ports: ['lan1', 'lan2'] };
        if (url === '/api/wan/pon-alarms') return { pon_hardware_present: true, rogue_check_enabled: true, rogue_status: 'normal', active_alarms: [], history: [] };
        if (url === '/api/wan/multiwan') return { enabled: false, mode: 'failover', members: [], rules: [] };
        if (url === '/api/system/ota') return { current_version: '6.2.0', boot_confirmed: true, phase: 'idle' };
        if (url === '/api/system/power-save') return { config: { low_power_mode: false, wifi_sleep_start: '23:00', wifi_sleep_end: '07:00' }, live: { lan_ports: [] }, capabilities: { wifi_sleep_supported: true } };
        if (url === '/api/system/general') return { hostname: 'FerroOS', timezone: 'CST-8', zonename: 'Asia/Shanghai', ntp_enabled: true };
        return {};
      },
      post: async () => ({ ok: true }),
    };

    const ponView = await renderPonTab({ api, store });
    await new Promise((r) => setTimeout(r, 10));
    const ponTxt = dom.collectText(ponView);
    assert.ok(ponTxt.includes('长发光自检与历史告警'), 'pon.js must mount PON alarms card');
    ponView._cleanup?.();

    const mwanView = await renderMultiwanTab({ api, store });
    await new Promise((r) => setTimeout(r, 10));
    const mwanTxt = dom.collectText(mwanView);
    assert.ok(mwanTxt.includes('单/双上行模式一键向导'), 'multiwan.js must mount uplink wizard card');
    mwanView._cleanup?.();

    const genView = await renderSystemView({ api, store }, 'general');
    await new Promise((r) => setTimeout(r, 10));
    const powerTab = dom.findAll(genView, (n) => n.tagName === 'BUTTON' && dom.collectText(n).includes('性能与能效管理'))[0];
    assert.ok(powerTab, 'system/general must expose canonical 性能与能效管理 tab');
    await powerTab.click();
    await new Promise((r) => setTimeout(r, 10));
    const genTxt = dom.collectText(genView);
    assert.ok(genTxt.includes('处理器性能与硬件能效'), 'system/general?tab=power must mount unified performance & power-save panel');
    genView._cleanup?.();

    const otaView = await renderSystemView({ api, store }, 'ota');
    await new Promise((r) => setTimeout(r, 10));
    const dupPowerTab = dom.findAll(otaView, (n) => n.tagName === 'BUTTON' && dom.collectText(n).includes('性能与能效管理'))[0];
    assert.equal(dupPowerTab, undefined, 'system/ota must NOT duplicate 性能与能效管理 tab');
    otaView._cleanup?.();
  } finally {
    dom.restore();
  }
});
