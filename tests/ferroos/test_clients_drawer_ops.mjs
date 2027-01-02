// SPDX-License-Identifier: GPL-2.0-only
// Regression tests for Client Inspector Drawer "应用与时段" tab:
// 1. Schedule rules expose 矩阵 / 编辑 / 删除 (two-step confirm -> delete_schedule -> drawer refresh).
// 2. Per-device app policy delete uses two-step confirm + double-click guard + compact drawer table.
// 3. Online/blocked status alert & block/unblock button share one inline .cli-blk-banner container.

import test from 'node:test';
import assert from 'node:assert/strict';

import { createStore } from '../../package/ferro/ferro-web/src/lib/store.js';
import { renderControlTabPane } from '../../package/ferro/ferro-web/src/views/clients/drawer-tabs.js';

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
      isConnected: true,
      parent: null,
      get firstChild() { return this.children[0] || null; },
      setAttribute(k, v) {
        this.attrs[k] = String(v);
        if (k === 'value') this.value = String(v);
      },
      getAttribute(k) { return this.attrs[k]; },
      removeAttribute(k) { delete this.attrs[k]; },
      appendChild(c) { if (c && typeof c === 'object') c.parent = this; this.children.push(c); return c; },
      removeChild(c) {
        const i = this.children.indexOf(c);
        if (i >= 0) this.children.splice(i, 1);
        return c;
      },
      addEventListener(ev, fn) { (this.listeners[ev] ||= []).push(fn); },
      async dispatch(ev, eventObj = {}) {
        const e = { preventDefault() {}, stopPropagation() {}, target: this, currentTarget: this, ...eventObj };
        for (const fn of this.listeners[ev] || []) await fn(e);
      },
      click() { return this.dispatch('click'); },
    };
  }
  function collectText(node) {
    if (!node) return '';
    if (node.nodeType === 3) return node.textContent || '';
    return (node.textContent || '') + (node.children || []).map(collectText).join(' ');
  }
  function findAll(root, pred) {
    const out = [];
    const walk = (n) => {
      if (!n || typeof n !== 'object') return;
      if (pred(n)) out.push(n);
      for (const c of n.children || []) walk(c);
    };
    walk(root);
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
    restore() { globalThis.document = prevDoc; },
  };
}

function makeFixture(blocked = false) {
  const store = createStore();
  const posts = [];
  let refreshed = 0;
  const ctx = {
    store,
    api: {
      isReplayMode: () => false,
      post: async (url, body) => {
        posts.push({ url, body });
        return { ok: true, applied: true, kernel_dpi_synced: true };
      },
      get: async () => ({ ok: true }),
    },
  };
  const client = {
    mac: 'AA:BB:CC:11:22:33',
    ip: '192.168.10.249',
    display_name: 'Xiaomi-Pad-7-Ultra',
    blocked,
    online: true,
    app_policies: [
      { id: 'ap_1', app_id: 'oaf:5201', app_name: '抖音', target_mac: 'aa:bb:cc:11:22:33', action: 'limit', rate_mbps: 10, enabled: true },
    ],
    global_app_policies: [
      { id: 'ap_all', app_id: 'oaf:22', app_name: 'BitTorrent下载', target_mac: 'all', action: 'block', enabled: true },
    ],
    schedules: [
      { id: 'sc_1', name: '夜间断网', target_mac: 'aa:bb:cc:11:22:33', days: [1, 2, 3, 4, 5], start: '22:00', end: '07:00', action: 'block', enabled: true },
    ],
  };
  const state = {
    clients: [client],
    groups: [{ id: 'g1', name: '儿童设备', members: ['AA:BB:CC:11:22:33'] }],
    builtinApps: [{ id: 'oaf:5201', name: '抖音', category: '影音流媒' }],
    customApps: [],
    appPolicies: client.app_policies,
    schedules: client.schedules,
  };
  return {
    ctx, store, posts, client, state,
    refAll: async () => { refreshed += 1; },
    getRefreshed: () => refreshed,
  };
}

test('Drawer control tab: schedule edit/delete buttons, two-step confirm delete_schedule & app policy delete', async () => {
  const dom = installMiniDom();
  try {
    const f = makeFixture(false);
    const pane = renderControlTabPane(f.ctx, f.state, f.client, {
      rep: false,
      repFn: () => false,
      refAll: f.refAll,
      dAct: async (fn) => { await fn(); await f.refAll(); },
    });

    // 1. Both compact drawer tables are rendered
    const appTbl = dom.findAll(pane, (n) => n.tagName === 'TABLE' && String(n.className).includes('cli-drw-app-table'))[0];
    const schedTbl = dom.findAll(pane, (n) => n.tagName === 'TABLE' && String(n.className).includes('cli-drw-sched-table'))[0];
    assert.ok(appTbl, 'per-device app table should carry .cli-drw-app-table');
    assert.ok(schedTbl, 'schedule table should carry .cli-drw-sched-table');

    // 2. Schedule row exposes 矩阵 + 编辑 + 删除 buttons
    const schedBtns = dom.findAll(schedTbl, (n) => n.tagName === 'BUTTON');
    const schedLabels = schedBtns.map((b) => dom.collectText(b).trim());
    assert.deepEqual(schedLabels, ['矩阵', '编辑', '删除'], 'schedule row must render 矩阵, 编辑, and 删除 buttons');

    // Click 编辑 -> opens schedule edit modal prefilled with 夜间断网
    const editBtn = schedBtns.find((b) => dom.collectText(b).trim() === '编辑');
    await editBtn.click();
    assert.equal(f.store.getState().modal.open, true);
    assert.equal(f.store.getState().modal.title, '编辑时段规则');
    f.store.closeModal();

    // Click 删除 on schedule: 1st click arms confirm ("确认?"), 2nd click sends delete_schedule & refreshes
    const delSchedBtn = schedBtns.find((b) => dom.collectText(b).trim() === '删除');
    await delSchedBtn.click();
    assert.equal(delSchedBtn.textContent, '确认?', 'first click on schedule delete must arm confirmation');
    assert.equal(f.posts.length, 0, 'first arming click must not post delete_schedule yet');
    await delSchedBtn.click();
    assert.equal(f.posts.length, 1);
    assert.deepEqual(f.posts[0], {
      url: '/api/traffic/ikuai',
      body: { action: 'delete_schedule', id: 'sc_1' },
    });
    assert.equal(f.getRefreshed(), 1, 'deleting schedule must refresh drawer');

    // 3. Per-device app policy delete uses two-step confirm -> delete_app_policy -> refresh
    const delAppBtn = dom.findAll(appTbl, (n) => n.tagName === 'BUTTON' && dom.collectText(n).trim() === '删除')[0];
    assert.ok(delAppBtn, 'per-device app policy row must render 删除 button');
    await delAppBtn.click();
    assert.equal(delAppBtn.textContent, '确认?', 'first click on app delete must arm confirmation');
    assert.equal(f.posts.length, 1);
    await delAppBtn.click();
    assert.equal(f.posts.length, 2);
    assert.deepEqual(f.posts[1], {
      url: '/api/traffic/ikuai',
      body: { action: 'delete_app_policy', id: 'ap_1' },
    });
    assert.equal(f.getRefreshed(), 2, 'deleting app policy must refresh drawer');
  } finally {
    dom.restore();
  }
});

test('Drawer control tab: block/unblock button lives inline inside status alert banner (both online & blocked)', () => {
  const dom = installMiniDom();
  try {
    for (const blocked of [false, true]) {
      const f = makeFixture(blocked);
      const pane = renderControlTabPane(f.ctx, f.state, f.client, {
        rep: false,
        repFn: () => false,
        refAll: f.refAll,
        dAct: async () => {},
      });
      const banner = dom.findAll(pane, (n) => String(n.className).includes('cli-blk-banner'))[0];
      assert.ok(banner, `blocked=${blocked}: .cli-blk-banner must exist`);
      assert.ok(String(banner.className).includes(blocked ? 'alert-danger' : 'alert-ok'));
      assert.ok(String(banner.className).includes('spread'));
      const btnInside = dom.findAll(banner, (n) => n.tagName === 'BUTTON' && dom.collectText(n).includes(blocked ? '解除拉黑' : '拉黑该设备'))[0];
      assert.ok(btnInside, `blocked=${blocked}: block/unblock button must be inside the status alert banner`);
      const textInside = dom.collectText(banner);
      assert.ok(textInside.includes(blocked ? '当前已拉黑' : '当前正常上网'));
    }
  } finally {
    dom.restore();
  }
});
