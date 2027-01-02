// SPDX-License-Identifier: GPL-2.0-only
// FerroOS OEM Parity Track 1 — Frontend Unit & Integration Tests
// Covers FTTR Sub-ONT LED Toggle, PoE Port Control (ME 349), One-Click IPTV Binding & Multi-Sub-ONT Batch Operations

import test from 'node:test';
import assert from 'node:assert/strict';

import { createStore } from '../../package/ferro/ferro-web/src/lib/store.js';
import {
  normalizeOnuId,
  normalizeOemCapabilities,
} from '../../package/ferro/ferro-web/src/views/wireless/shared/device-identity.js';
import {
  FTTR_ONU_API,
  formatPoeWatts,
  poeDetectionLabel,
  renderSubOntLedCard,
  renderSubOntPoeCard,
  renderSubOntIptvCard,
} from '../../package/ferro/ferro-web/src/views/wireless/subont-oem-panels.js';
import {
  FTTR_BATCH_API,
  buildBatchPayload,
  summarizeBatchResult,
} from '../../package/ferro/ferro-web/src/views/wireless/fttr-batch-bar.js';
import { renderFttrTab } from '../../package/ferro/ferro-web/src/views/wireless/fttr.js';
import { openSubOntConsole } from '../../package/ferro/ferro-web/src/views/wireless/subont-drawer.js';

function installMiniDom() {
  const prevDoc = globalThis.document;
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
      value: '',
      checked: false,
      disabled: false,
      type: '',
      _text: '',
      parentNode: null,
      get firstChild() {
        return this.children[0] ?? null;
      },
      get childElementCount() {
        return this.children.filter((c) => c && c.nodeType === 1).length;
      },
      get textContent() {
        if (this.children.length === 0) return this._text;
        return this.children.map((c) => (typeof c === 'string' ? c : c.textContent)).join('');
      },
      set textContent(v) {
        this._text = String(v ?? '');
        this.children = [];
      },
      get options() {
        return this.children.filter((c) => c && c.tagName === 'OPTION');
      },
      appendChild(child) {
        if (child && typeof child === 'object') {
          if (child.nodeType === 11) {
            for (const c of child.children) this.appendChild(c);
            return child;
          }
          child.parentNode = this;
        }
        this.children.push(child);
        return child;
      },
      removeChild(child) {
        const i = this.children.indexOf(child);
        if (i >= 0) this.children.splice(i, 1);
      },
      replaceChildren(...nodes) {
        this.children = [];
        for (const n of nodes) this.appendChild(n);
      },
      setAttribute(k, v) {
        this.attrs[k] = String(v);
        if (k === 'class') this.className = String(v);
        if (k === 'type') this.type = String(v);
        if (k === 'value') this.value = String(v);
        if (k === 'disabled') this.disabled = true;
        if (k === 'checked') this.checked = true;
      },
      getAttribute(k) {
        return this.attrs[k] ?? null;
      },
      removeAttribute(k) {
        delete this.attrs[k];
        if (k === 'disabled') this.disabled = false;
        if (k === 'checked') this.checked = false;
      },
      addEventListener(ev, fn) {
        (this.listeners[ev] ||= []).push(fn);
      },
      dispatch(ev, extra = {}) {
        const event = {
          type: ev,
          target: this,
          stopPropagation() {},
          preventDefault() {},
          ...extra,
        };
        for (const fn of this.listeners[ev] || []) fn(event);
      },
      click() {
        if (this.disabled) return;
        this.dispatch('click');
      },
      querySelectorAll(sel) {
        const out = [];
        const walk = (n) => {
          if (!n || typeof n !== 'object') return;
          if (sel === 'tbody tr' && n.tagName === 'TR' && n.parentNode?.tagName === 'TBODY') {
            out.push(n);
          }
          for (const c of n.children || []) walk(c);
        };
        walk(this);
        return out;
      },
      closest() {
        return null;
      },
    };
    return node;
  }

  globalThis.document = {
    createElement: (tag) => makeNode(tag),
    createElementNS: (_ns, tag) => makeNode(tag),
    createTextNode: (t) => ({ nodeType: 3, textContent: String(t ?? '') }),
    createDocumentFragment: () => ({
      nodeType: 11,
      children: [],
      appendChild(c) {
        this.children.push(c);
        return c;
      },
    }),
    activeElement: null,
  };

  function findAll(root, pred, out = []) {
    if (!root || typeof root !== 'object') return out;
    if (pred(root)) out.push(root);
    for (const c of root.children || []) findAll(c, pred, out);
    return out;
  }

  function collectText(root) {
    if (!root) return '';
    if (typeof root === 'string') return root;
    if (root.nodeType === 3) return root.textContent || '';
    return (root.children || []).length
      ? root.children.map(collectText).join(' ')
      : (root._text || '');
  }

  return {
    findAll,
    collectText,
    restore() {
      globalThis.document = prevDoc;
    },
  };
}

test('pure OEM FTTR helpers validate bounds, format PoE watts, and summarize batch breakdowns', () => {
  assert.equal(normalizeOnuId({ onu_id: 0 }), 0);
  assert.equal(normalizeOnuId({ '编号': 7 }), 7);
  assert.equal(normalizeOnuId({ onu_id: 64 }), null);
  assert.equal(normalizeOnuId({ onu_id: -1 }), null);
  assert.equal(normalizeOnuId(null), null);

  assert.equal(formatPoeWatts(11800), '11.8 W');
  assert.equal(formatPoeWatts(0), '0.0 W');
  assert.equal(formatPoeWatts(null), '--');
  assert.equal(formatPoeWatts(-5), '--');

  assert.equal(poeDetectionLabel('delivering_power').tone, 'ok');
  assert.equal(poeDetectionLabel('fault').tone, 'danger');
  assert.equal(poeDetectionLabel('disabled').label, '已关闭');

  const pLed = buildBatchPayload('led_off', [1, 2, 1]);
  assert.deepEqual(pLed, { action: 'batch_action', onu_ids: [1, 2], op: 'led_off' });

  const pIptv = buildBatchPayload('iptv_bind', [3], { port: 4, enabled: true, vlan_id: 43, multicast_vlan: 45 });
  assert.deepEqual(pIptv, {
    action: 'batch_action',
    onu_ids: [3],
    op: 'iptv_bind',
    params: { port: 4, enabled: true, vlan_id: 43, multicast_vlan: 45 },
  });

  assert.throws(() => buildBatchPayload('led_off', []), /至少选择一台/);
  assert.throws(() => buildBatchPayload('drop_table', [1]), /不支持的批量操作/);
  assert.throws(() => buildBatchPayload('iptv_bind', [1], { port: 9, enabled: true, vlan_id: 43 }), /1 至 8/);
  assert.throws(() => buildBatchPayload('iptv_bind', [1], { port: 4, enabled: true, vlan_id: 0 }), /1 至 4094/);

  const sum = summarizeBatchResult({
    total: 3,
    succeeded: 2,
    unsupported: 1,
    failed: 0,
    results: [
      { onu_id: 1, ok: true, supported: true, status: 'ok', reason: '' },
      { onu_id: 2, ok: false, supported: false, status: 'unsupported', reason: '无 LED ME' },
      { onu_id: 3, ok: true, supported: true, status: 'ok', reason: '' },
    ],
  });
  assert.equal(sum.tone, 'warn');
  assert.match(sum.summary, /成功 2\/3 台/);
  assert.match(sum.summary, /不支持 1 台/);
  assert.equal(sum.items.length, 3);
});

test('subont-drawer OEM cards: LED toggle, PoE ME 349 power/honest non-PoE, and one-click IPTV bind', async () => {
  const dom = installMiniDom();
  try {
    const posts = [];
    const store = createStore();
    const ctx = {
      store,
      api: {
        isReplayMode: () => false,
        async get(url) {
          if (url.startsWith('/api/wireless/fttr/oem?onu_id=1')) {
            return {
              ok: true,
              onu_id: 1,
              led: { supported: true, transport: 'easymesh_1905', enabled: true, al_mac: '02:00:00:00:11:11', reason: '' },
              poe: {
                supported: true,
                me_class: 349,
                reason: '',
                total_power_mw: 11800,
                ports: [
                  {
                    port: 1,
                    me_inst: 257,
                    supported: true,
                    enabled: true,
                    detection_status: 'delivering_power',
                    power_class: 'Class4',
                    power_class_label: 'Class 4 (≤30.0W PoE+)',
                    current_power_mw: 11800,
                    max_power_mw: 30000,
                  },
                ],
              },
              iptv: {
                supported: true,
                bindings: [{ port: 4, enabled: true, vlan_id: 43, multicast_vlan: 45 }],
              },
            };
          }
          if (url.startsWith('/api/wireless/mesh')) return { nodes: [], discovered: [] };
          if (url.startsWith('/api/wireless/fttr')) return { onus: [] };
          return {};
        },
        async post(url, body) {
          posts.push({ url, body });
          return { ok: true, supported: true, applied: true };
        },
      },
    };

    const poeOem = {
      led: { supported: true, transport: 'easymesh_1905', enabled: true, al_mac: '02:00:00:00:11:11', reason: '' },
      poe: {
        supported: true,
        me_class: 349,
        total_power_mw: 11800,
        ports: [
          {
            port: 1,
            me_inst: 257,
            supported: true,
            enabled: true,
            detection_status: 'delivering_power',
            power_class_label: 'Class 4 (≤30.0W PoE+)',
            current_power_mw: 11800,
            max_power_mw: 30000,
          },
        ],
      },
      iptv: { supported: true, bindings: [{ port: 4, enabled: true, vlan_id: 43, multicast_vlan: 45 }] },
    };

    // 1. Open drawer on overview tab -> LED toggle visible & dispatches led_control
    openSubOntConsole(ctx, {
      onu: { onu_id: 1, sn: 'ZTEG00001111', online: true, unis: [{ port: 1, link: true }, { port: 4, link: true, vlan_id: 43 }] },
      node: { al_mac: '02:00:00:00:11:11', online: true, capabilities: { led: true } },
      oemData: poeOem,
      allNodes: [{ al_mac: '02:00:00:00:11:11', online: true }],
      initialTab: 'overview',
    });
    const ovRoot = store.getState().drawer.content;
    const ovText = dom.collectText(ovRoot);
    assert.match(ovText, /LED 指示灯开关/);
    assert.match(ovText, /EasyMesh 1905\.1/);
    assert.equal(/\b(null|undefined|NaN)\b/.test(ovText), false, `overview text leaked null/undefined/NaN: ${ovText}`);

    const offBtn = dom.findAll(ovRoot, (n) => n.tagName === 'BUTTON' && n.textContent.includes('一键熄灯'))[0];
    assert.ok(offBtn && !offBtn.disabled, 'LED off button should be enabled on LED-capable sub-ONT');
    offBtn.click();
    await new Promise((r) => setTimeout(r, 15));
    assert.equal(posts[0].url, FTTR_ONU_API);
    assert.deepEqual(posts[0].body, { onu_id: 1, action: 'led_control', enabled: false, al_mac: '02:00:00:00:11:11' });

    // 2. Open drawer on LAN tab -> PoE real-time watts + One-Click IPTV binding
    openSubOntConsole(ctx, {
      onu: { onu_id: 1, sn: 'ZTEG00001111', online: true, unis: [{ port: 1, link: true }, { port: 4, link: true, vlan_id: 43 }] },
      oemData: poeOem,
      allNodes: [{ al_mac: '02:00:00:00:11:11', online: true }],
      initialTab: 'lan',
    });
    const lanRoot = store.getState().drawer.content;
    const lanText = dom.collectText(lanRoot);
    assert.match(lanText, /PoE 端口供电控制/);
    assert.match(lanText, /11\.8 W/);
    assert.match(lanText, /Class 4/);
    assert.match(lanText, /一键 IPTV 端口绑定/);
    assert.match(lanText, /LAN4 · VLAN 43 · 组播 45/);
    assert.equal(/\b(null|undefined|NaN)\b/.test(lanText), false, `lan text leaked null/undefined/NaN: ${lanText}`);

    // Click apply PoE power
    const poeApplyBtn = dom.findAll(lanRoot, (n) => n.tagName === 'BUTTON' && n.textContent === '应用供电')[0];
    assert.ok(poeApplyBtn);
    poeApplyBtn.click();
    await new Promise((r) => setTimeout(r, 15));
    const poePost = posts.find((p) => p.body.action === 'poe_control');
    assert.ok(poePost, 'expected poe_control POST');
    assert.equal(poePost.body.port, 1);
    assert.equal(poePost.body.max_power_mw, 30000);

    // Click one-click IPTV bind
    const iptvBindBtn = dom.findAll(lanRoot, (n) => n.tagName === 'BUTTON' && n.textContent === '一键绑定 IPTV')[0];
    assert.ok(iptvBindBtn);
    iptvBindBtn.click();
    await new Promise((r) => setTimeout(r, 15));
    const iptvPost = posts.find((p) => p.body.action === 'iptv_bind' && p.body.enabled === true);
    assert.ok(iptvPost, 'expected iptv_bind POST');
    assert.equal(iptvPost.body.port, 4);
    assert.equal(iptvPost.body.vlan_id, 43);
    assert.equal(iptvPost.body.multicast_vlan, 45);

    // 3. Non-PoE & Non-LED sub-ONT shows honest unsupported notices & disables controls
    const nonPoeCard = renderSubOntPoeCard(ctx, {
      onuId: 2,
      oemData: {
        poe: { supported: false, me_class: 349, reason: 'OMCI MIB 未暴露 ME 349，非 PoE 从猫', ports: [] },
      },
    });
    const nonPoeTxt = dom.collectText(nonPoeCard);
    assert.match(nonPoeTxt, /非 PoE 从猫/);
    assert.match(nonPoeTxt, /不支持 PoE 供电控制/);
    assert.equal(dom.findAll(nonPoeCard, (n) => n.tagName === 'INPUT' && n.type === 'checkbox').length, 0);

    const noLedCard = renderSubOntLedCard(ctx, {
      onuId: 2,
      oemData: { led: { supported: false, transport: 'none', enabled: null, reason: '无 EasyMesh/OMCI LED 能力' } },
    });
    const noLedBtns = dom.findAll(noLedCard, (n) => n.tagName === 'BUTTON');
    assert.ok(noLedBtns.every((b) => b.disabled), 'unsupported LED buttons must be disabled');

    // Replay mode disables IPTV bind button
    const roIptv = renderSubOntIptvCard(ctx, { onuId: 1, ports: [{ port: 1 }], isReplay: true });
    assert.ok(dom.findAll(roIptv, (n) => n.tagName === 'BUTTON').every((b) => b.disabled));
  } finally {
    dom.restore();
  }
});

test('fttr.js mounts multi-sub-ONT batch toolbar, multi-select checkboxes, and per-ONU breakdown', async () => {
  const dom = installMiniDom();
  try {
    const posts = [];
    const store = createStore();
    const fttrPayload = {
      capabilities: { supported: true },
      ownership: { active_owner: 'zte-fttrd', holder_alive: true, has_conflict: false, enabled_in_uci: ['zte-fttrd'] },
      configured_enabled: true,
      service_running: true,
      olt_live: {
        '运行状态': 'running',
        '下行激光已开启': true,
        '在线从光猫数': 2,
        '已登记从光猫总数': 3,
        '光模块': { '光模块型号': 'UX3326S', '硬件就绪': true, '标定已加载': true, '发射光功率dBm': 3.2 },
        '从光猫列表': [
          { onu_id: 1, '编号': 1, sn: 'ZTEG00001111', alias: '客厅从猫', online: true, blocked: false, '状态': '在线已桥接', unis: [{ port: 1, link: true }] },
          { onu_id: 2, '编号': 2, sn: 'ZTEG00002222', alias: '主卧从猫', online: true, blocked: false, '状态': '在线已桥接', unis: [{ port: 1, link: true }] },
          { onu_id: 3, '编号': 3, sn: 'ZTEG00003333', alias: '次卧从猫', online: false, blocked: false, '状态': '离线', unis: [] },
        ],
      },
    };

    const ctx = {
      store,
      api: {
        isReplayMode: () => false,
        async get(url) {
          if (url === '/api/wireless/fttr') return fttrPayload;
          return {};
        },
        async post(url, body) {
          posts.push({ url, body });
          return {
            ok: true,
            all_succeeded: false,
            op: body.op,
            total: body.onu_ids.length,
            succeeded: 1,
            unsupported: body.onu_ids.length - 1,
            failed: 0,
            results: body.onu_ids.map((id, i) => ({
              onu_id: id,
              ok: i === 0,
              supported: i === 0,
              status: i === 0 ? 'ok' : 'unsupported',
              reason: i === 0 ? '' : '未暴露 LED 控制 ME',
            })),
          };
        },
      },
    };

    const view = await renderFttrTab(ctx);
    try {
      const fullText = dom.collectText(view);
      assert.match(fullText, /多从光猫批量操作/);
      assert.match(fullText, /已选 0 \/ 3 台/);

      // Batch action buttons disabled when 0 selected
      const ledOffBtn = dom.findAll(view, (n) => n.tagName === 'BUTTON' && n.textContent === '批量关灯')[0];
      assert.ok(ledOffBtn && ledOffBtn.disabled, 'batch buttons must be disabled when nothing selected');

      // Click "仅选在线" -> selects ONUs #1 and #2 (skips offline #3)
      const selOnlineBtn = dom.findAll(view, (n) => n.tagName === 'BUTTON' && n.textContent === '仅选在线')[0];
      assert.ok(selOnlineBtn);
      selOnlineBtn.click();
      assert.equal(ledOffBtn.disabled, false, 'batch button must enable once ONUs are selected');
      assert.match(dom.collectText(view), /已选 2 \/ 3 台/);

      // Trigger batch led_off -> verifies POST /api/wireless/fttr/batch + honest per-ONU breakdown persists across onDone() loadAndRender()!
      ledOffBtn.click();
      await new Promise((r) => setTimeout(r, 25));
      assert.equal(posts.length, 1);
      assert.equal(posts[0].url, FTTR_BATCH_API);
      assert.deepEqual(posts[0].body, { action: 'batch_action', onu_ids: [1, 2], op: 'led_off' });

      const afterReloadTxt = dom.collectText(view);
      assert.match(afterReloadTxt, /批量操作完成：成功 1\/2 台，不支持 1 台/, `breakdown must survive loadAndRender() clearEl(host): ${afterReloadTxt}`);
      assert.match(afterReloadTxt, /ONU #1 成功/);
      assert.match(afterReloadTxt, /ONU #2 不支持（未暴露 LED 控制 ME）/);

      // Dismiss breakdown button clears persisted result
      const dismissBtn = dom.findAll(view, (n) => n.tagName === 'BUTTON' && n.textContent === '关闭明细')[0];
      assert.ok(dismissBtn, 'expected dismiss button on persisted batch breakdown');
      dismissBtn.click();
      assert.equal(/ONU #2 不支持/.test(dom.collectText(view)), false, 'dismissed breakdown must disappear');

      // Re-find buttons on the freshly re-rendered batchBar after loadAndRender()
      const syncBtn = dom.findAll(view, (n) => n.tagName === 'BUTTON' && n.textContent === '批量同步 Wi-Fi')[0];
      assert.ok(syncBtn && !syncBtn.disabled);
      syncBtn.click();
      await new Promise((r) => setTimeout(r, 25));
      assert.equal(posts.length, 2);
      assert.deepEqual(posts[1].body, { action: 'batch_action', onu_ids: [1, 2], op: 'wireless_sync' });
      assert.match(dom.collectText(view), /ONU #1 成功/, 'latest batch breakdown must persist after sync reload');

      // Trigger batch IPTV bind modal -> sends op: iptv_bind with params
      const iptvBtn = dom.findAll(view, (n) => n.tagName === 'BUTTON' && n.textContent === '批量 IPTV 绑定')[0];
      assert.ok(iptvBtn && !iptvBtn.disabled);
      iptvBtn.click();
      assert.equal(store.getState().modal.open, true, 'batch IPTV bind must open parameter modal');
      const iptvOkBtn = dom.findAll(store.getState().modal.footer, (n) => n.tagName === 'BUTTON' && n.textContent.includes('执行'))[0];
      assert.ok(iptvOkBtn);
      iptvOkBtn.click();
      await new Promise((r) => setTimeout(r, 25));
      assert.equal(posts.length, 3);
      assert.deepEqual(posts[2].body, {
        action: 'batch_action',
        onu_ids: [1, 2],
        op: 'iptv_bind',
        params: { port: 4, enabled: true, vlan_id: 43 },
      });

      // Trigger batch reboot -> opens safety modal before posting confirm: true
      const rebootBtn = dom.findAll(view, (n) => n.tagName === 'BUTTON' && n.textContent === '批量重启')[0];
      assert.ok(rebootBtn && !rebootBtn.disabled);
      rebootBtn.click();
      assert.equal(store.getState().modal.open, true, 'batch reboot must open confirmation modal');
      assert.equal(posts.length, 3, 'batch reboot must not fire before confirmation');
      const confirmBtn = dom.findAll(store.getState().modal.footer, (n) => n.tagName === 'BUTTON' && n.textContent.includes('确认重启'))[0];
      assert.ok(confirmBtn);
      confirmBtn.click();
      await new Promise((r) => setTimeout(r, 25));
      assert.equal(posts.length, 4);
      assert.deepEqual(posts[3].body, { action: 'batch_action', onu_ids: [1, 2], op: 'reboot', confirm: true });

      // Verify normalizeOemCapabilities never leaks undefined/null strings
      const norm = normalizeOemCapabilities(null, null, null);
      assert.equal(norm.poe.supported, false);
      assert.equal(norm.led.supported, false);
      assert.ok(norm.poe.reason.length > 0);
    } finally {
      view._cleanup?.();
    }
  } finally {
    dom.restore();
  }
});
