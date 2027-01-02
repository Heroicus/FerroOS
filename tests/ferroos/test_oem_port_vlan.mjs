// SPDX-License-Identifier: GPL-2.0-only
// OEM Parity Track 3: Physical LAN/WAN Port VLAN Matrix Frontend Automated Test Suite

import test from 'node:test';
import assert from 'node:assert/strict';

import { createStore } from '../../package/ferro/ferro-web/src/lib/store.js';
import { createApiClient } from '../../package/ferro/ferro-web/src/lib/api.js';
import {
  PORT_VLAN_MODES,
  parseTaggedVlansInput,
  buildSingleCableIptvPreset,
  buildResetTransparentPreset,
  validatePortVlanDraft,
  buildPortVlanPayload,
  createPortVlanCard,
} from '../../package/ferro/ferro-web/src/views/wan/port-vlan.js';
import { renderInterfacesTab } from '../../package/ferro/ferro-web/src/views/wan/interfaces.js';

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

function mkJsonRes(status, body) {
  return {
    ok: status >= 200 && status < 300,
    status,
    headers: new Map([['content-type', 'application/json']]),
    text: async () => JSON.stringify(body),
  };
}

const SAMPLE_MATRIX = {
  board_id: 'g100s-17n3',
  compatible: 'zte,g100s-17n3',
  bridge: 'br-lan',
  vlan_filtering: false,
  mgmt_vlan: 1,
  lan_device: 'br-lan',
  max_vlans_per_port: 16,
  reserved_vlans: [],
  ports: [
    { port: 'lan1', label: '2.5G LAN1', speed_label: '2.5G', max_mbps: 2500, carrier: true, operstate: 'up', speed_mbps: 2500, mode: 'transparent', pvid: 1, tagged_vlans: [] },
    { port: 'lan2', label: 'LAN2', speed_label: '1G', max_mbps: 1000, carrier: true, operstate: 'up', speed_mbps: 1000, mode: 'transparent', pvid: 1, tagged_vlans: [] },
    { port: 'lan3', label: 'LAN3', speed_label: '1G', max_mbps: 1000, carrier: false, operstate: 'down', speed_mbps: null, mode: 'transparent', pvid: 1, tagged_vlans: [] },
    { port: 'lan4', label: 'LAN4', speed_label: '1G', max_mbps: 1000, carrier: true, operstate: 'up', speed_mbps: 1000, mode: 'transparent', pvid: 1, tagged_vlans: [] },
  ],
  vlans: [],
};

test('parseTaggedVlansInput parses, deduplicates, sorts, and flags invalid VLAN IDs', () => {
  assert.deepEqual(parseTaggedVlansInput('85, 43 43, 100'), { vlans: [43, 85, 100], invalid: [] });
  assert.deepEqual(parseTaggedVlansInput('0, 4095, abc, 43'), { vlans: [43], invalid: ['0', '4095', 'abc'] });
  assert.deepEqual(parseTaggedVlansInput([20, 10, 20]), { vlans: [10, 20], invalid: [] });
  assert.equal(PORT_VLAN_MODES.length, 4);
});

test('preset generators produce valid single-cable IPTV and transparent reset configurations', () => {
  const iptv = buildSingleCableIptvPreset(SAMPLE_MATRIX.ports, { mgmtVlan: 1, iptvVlan: 85, trunkPort: 'lan4' });
  assert.equal(iptv.vlan_filtering, true);
  assert.equal(iptv.mgmt_vlan, 1);
  assert.equal(iptv.ports[0].mode, 'access');
  assert.equal(iptv.ports[0].pvid, 1);
  assert.equal(iptv.ports[3].mode, 'hybrid');
  assert.equal(iptv.ports[3].pvid, 1);
  assert.deepEqual(iptv.ports[3].tagged_vlans, [85]);
  const check = validatePortVlanDraft({ ...iptv, reserved_vlans: [] });
  assert.equal(check.ok, true);
  assert.equal(check.lockoutRisk, false);
  assert.equal(check.untaggedMgmtCount, 4);

  const reset = buildResetTransparentPreset(iptv.ports);
  assert.equal(reset.vlan_filtering, false);
  assert.ok(reset.ports.every((p) => p.mode === 'transparent' && p.tagged_vlans.length === 0));
});

test('validatePortVlanDraft enforces mode invariants, 16-VLAN cap, DSA reserved VIDs, and lockout risk', () => {
  // Hybrid tagged contains PVID -> rejected
  const dupHybrid = validatePortVlanDraft({
    vlan_filtering: true,
    mgmt_vlan: 1,
    reserved_vlans: [],
    ports: [
      { port: 'lan1', mode: 'access', pvid: 1, tagged_vlans: [] },
      { port: 'lan2', mode: 'hybrid', pvid: 1, tagged_vlans: [1, 43] },
    ],
  });
  assert.equal(dupHybrid.ok, false);
  assert.match(dupHybrid.error, /重复/);

  // Trunk empty -> rejected
  const emptyTrunk = validatePortVlanDraft({
    vlan_filtering: true,
    mgmt_vlan: 1,
    reserved_vlans: [],
    ports: [
      { port: 'lan1', mode: 'access', pvid: 1, tagged_vlans: [] },
      { port: 'lan2', mode: 'trunk', pvid: 1, tagged_vlans: [] },
    ],
  });
  assert.equal(emptyTrunk.ok, false);

  // Trunk with 17 VLANs -> rejected (>16)
  const over16 = validatePortVlanDraft({
    vlan_filtering: true,
    mgmt_vlan: 1,
    reserved_vlans: [],
    ports: [
      { port: 'lan1', mode: 'access', pvid: 1, tagged_vlans: [] },
      { port: 'lan2', mode: 'trunk', pvid: 1, tagged_vlans: Array.from({ length: 17 }, (_, i) => i + 10) },
    ],
  });
  assert.equal(over16.ok, false);
  assert.match(over16.error, /上限/);

  // RTL8372N reserved VID 60 -> rejected
  const reservedHit = validatePortVlanDraft({
    vlan_filtering: true,
    mgmt_vlan: 1,
    reserved_vlans: [59, 60, 61, 62],
    ports: [
      { port: 'lan1', mode: 'access', pvid: 1, tagged_vlans: [] },
      { port: 'lan2', mode: 'access', pvid: 60, tagged_vlans: [] },
    ],
  });
  assert.equal(reservedHit.ok, false);
  assert.match(reservedHit.error, /系统保留 VLAN/);

  // Lockout risk when 0 ports stay untagged/PVID on mgmt VLAN 1
  const lockout = validatePortVlanDraft({
    vlan_filtering: true,
    mgmt_vlan: 1,
    reserved_vlans: [],
    ports: [
      { port: 'lan1', mode: 'trunk', pvid: 1, tagged_vlans: [1, 20] },
      { port: 'lan2', mode: 'access', pvid: 20, tagged_vlans: [] },
    ],
  });
  assert.equal(lockout.ok, true);
  assert.equal(lockout.lockoutRisk, true);
  assert.equal(lockout.untaggedMgmtCount, 0);

  const payload = buildPortVlanPayload({
    vlan_filtering: true,
    mgmt_vlan: 1,
    ports: [
      { port: 'lan1', mode: 'hybrid', pvid: 1, taggedText: '43, 85' },
      { port: 'lan2', mode: 'access', pvid: 20, taggedText: '99' },
    ],
  }, false);
  assert.deepEqual(payload.ports[0].tagged_vlans, [43, 85]);
  assert.deepEqual(payload.ports[1].tagged_vlans, []);
});

test('createPortVlanCard renders matrix, applies single-cable IPTV preset, saves with Class A 90s tx, and supports confirm/rollback', async () => {
  const dom = installMiniDom();
  try {
    const store = createStore();
    const posts = [];
    let currentMatrix = structuredClone(SAMPLE_MATRIX);

    const api = createApiClient({
      store,
      fetchImpl: async (url, init) => {
        if ((init?.method || 'GET') === 'POST' && url === '/api/wan/port-vlan') {
          const body = JSON.parse(init.body);
          posts.push(body);
          if (body.action === 'confirm_tx') {
            return mkJsonRes(200, {
              ok: true,
              action: 'confirm_tx',
              tx_id: body.tx_id,
              tx_kind: 'net_tx',
              phase: 'confirmed',
              pending: false,
              confirmed: true,
              tx: { id: body.tx_id, tx_kind: 'net_tx', phase: 'confirmed', pending: false, confirmed: true },
            });
          }
          currentMatrix = {
            ...currentMatrix,
            vlan_filtering: body.vlan_filtering,
            mgmt_vlan: body.mgmt_vlan,
            lan_device: body.vlan_filtering ? `br-lan.${body.mgmt_vlan}` : 'br-lan',
            ports: currentMatrix.ports.map((p) => {
              const u = body.ports.find((x) => x.port === p.port);
              return u ? { ...p, mode: u.mode, pvid: u.pvid, tagged_vlans: u.tagged_vlans } : p;
            }),
            vlans: body.vlan_filtering
              ? [
                  { vlan: 1, device: 'br-lan', local: true, ports: ['lan1:u*', 'lan2:u*', 'lan3:u*', 'lan4:u*'] },
                  { vlan: 43, device: 'br-lan', local: true, ports: ['lan4:t'] },
                ]
              : [],
          };
          return mkJsonRes(200, {
            ok: true,
            saved: true,
            ...currentMatrix,
            tx_kind: 'net_tx',
            tx_id: 'tx-pvlan-1',
            confirm_required: true,
            pending: true,
            deadline_remaining_s: 90,
            rollback_timeout_s: 90,
            tx: {
              id: 'tx-pvlan-1',
              tx_id: 'tx-pvlan-1',
              kind: 'net_tx',
              domains: ['network_core'],
              phase: 'pending_confirm',
              pending: true,
              confirm_required: true,
              deadline_remaining_s: 90,
            },
          });
        }
        if (url === '/api/wan/port-vlan') return mkJsonRes(200, currentMatrix);
        return mkJsonRes(200, {});
      },
    });

    const card = createPortVlanCard({ store, api });
    await card.load();

    const text0 = dom.collectText(card.el);
    assert.ok(text0.includes('网口 VLAN 映射'));
    assert.ok(text0.includes('2.5G LAN1'));
    assert.ok(text0.includes('全口透传'));
    const matrixRows = dom.findAll(card.el, (n) => n.tagName === 'TR' && n.children.length === 5 && n.children[0].tagName === 'TD');
    assert.equal(matrixRows.length, 4);

    // Click quick "应用单线复用" preset
    const presetBtn = dom.findAll(card.el, (n) => n.tagName === 'BUTTON' && dom.collectText(n).includes('应用单线复用'))[0];
    assert.ok(presetBtn);
    await presetBtn.click();
    assert.equal(card.hasDraft(), true);
    const textPreset = dom.collectText(card.el);
    assert.ok(textPreset.includes('VLAN 43'));
    assert.ok(textPreset.includes('PVID 1(u*) + 43(t)'));

    // Save with 90s Class A auto-rollback confirmation
    const saveBtn = dom.findAll(card.el, (n) => n.tagName === 'BUTTON' && dom.collectText(n).includes('保存并应用'))[0];
    await saveBtn.click();
    assert.equal(posts.length, 1);
    assert.equal(posts[0].vlan_filtering, true);
    assert.equal(posts[0].mgmt_vlan, 1);
    assert.equal(posts[0].confirm_risky, false);
    assert.deepEqual(posts[0].ports.find((p) => p.port === 'lan4'), {
      port: 'lan4',
      mode: 'hybrid',
      pvid: 1,
      tagged_vlans: [43],
    });
    assert.equal(store.getState().txStatus?.tx_id, 'tx-pvlan-1');
    assert.equal(store.getState().txStatus?.deadline_remaining_s, 90);
    assert.ok(dom.collectText(card.el).includes('配置变更待确认'));

    // Click inline "确认保留" button
    const confirmBtn = dom.findAll(card.el, (n) => n.tagName === 'BUTTON' && dom.collectText(n).trim() === '确认保留')[0];
    assert.ok(confirmBtn);
    await confirmBtn.click();
    assert.equal(posts.length, 2);
    assert.deepEqual(posts[1], { action: 'confirm_tx', tx_id: 'tx-pvlan-1' });
    assert.ok(dom.collectText(card.el).includes('当前已生效网口 VLAN 映射 (2)'));
  } finally {
    dom.restore();
  }
});

test('port-vlan card mounts cleanly inside interfaces.js devices tab without interfering with device table', async () => {
  const dom = installMiniDom();
  try {
    const store = createStore();
    let portVlanGets = 0;
    const api = createApiClient({
      store,
      fetchImpl: async (url) => {
        if (url === '/api/wan/port-vlan') {
          portVlanGets += 1;
          return mkJsonRes(200, SAMPLE_MATRIX);
        }
        if (url === '/api/wan/interfaces') {
          return mkJsonRes(200, {
            interfaces: [{ name: 'lan', device: 'br-lan', config_device: 'br-lan', proto: 'static', ipaddr: '192.168.10.1', netmask: '255.255.255.0', zone: 'lan', up: true }],
            devices: [{ name: 'br-lan', type: 'bridge', ports: ['lan1', 'lan2', 'lan3', 'lan4'], configured_ports: ['lan1', 'lan2', 'lan3', 'lan4'], configured: true, protected: true }],
            zones: ['lan', 'wan'],
          });
        }
        if (url === '/api/wan/ipv6') return mkJsonRes(200, { interfaces: [], ra_mode: 'server', dhcpv6_mode: 'server' });
        return mkJsonRes(200, {});
      },
    });

    const view = await renderInterfacesTab({ store, api }, 'devices');
    // Let portVlan.refresh() microtasks settle
    await new Promise((r) => setTimeout(r, 0));

    assert.equal(portVlanGets, 1);
    const txt = dom.collectText(view);
    assert.ok(txt.includes('网络设备、网桥与虚拟 VLAN'));
    assert.ok(txt.includes('网口 VLAN 映射'));
    assert.ok(txt.includes('应用单线复用'));
    // Device table rows (7 cols) remain completely separate from VLAN matrix rows (5 cols)
    const devRows = dom.findAll(view, (n) => n.tagName === 'TR' && n.children.length === 7 && n.children[0].tagName === 'TD');
    const vlanRows = dom.findAll(view, (n) => n.tagName === 'TR' && n.children.length === 5 && n.children[0].tagName === 'TD');
    assert.ok(devRows.length >= 1);
    assert.equal(vlanRows.length, 4);

    view._cleanup?.();
  } finally {
    dom.restore();
  }
});

test('P1-1: input/change blur updates chips, previews, and lockout in-place without detaching saveBtn or inputs', async () => {
  const dom = installMiniDom();
  try {
    const store = createStore();
    const posts = [];
    const api = createApiClient({
      store,
      fetchImpl: async (url, init) => {
        if ((init?.method || 'GET') === 'POST' && url === '/api/wan/port-vlan') {
          const body = JSON.parse(init.body);
          posts.push(body);
          return mkJsonRes(200, { ok: true, saved: true, ...SAMPLE_MATRIX, vlan_filtering: body.vlan_filtering, mgmt_vlan: body.mgmt_vlan, ports: SAMPLE_MATRIX.ports.map((p) => ({ ...p, ...body.ports.find((x) => x.port === p.port) })) });
        }
        if (url === '/api/wan/port-vlan') return mkJsonRes(200, structuredClone(SAMPLE_MATRIX));
        return mkJsonRes(200, {});
      },
    });

    const card = createPortVlanCard({ store, api });
    await card.load();

    // Capture original DOM node references before any edits
    const saveBtn0 = dom.findAll(card.el, (n) => n.tagName === 'BUTTON' && dom.collectText(n).includes('保存并应用'))[0];
    const presetBtn0 = dom.findAll(card.el, (n) => n.tagName === 'BUTTON' && dom.collectText(n).includes('应用单线复用'))[0];
    const mgmtIn0 = dom.findAll(card.el, (n) => n.tagName === 'INPUT' && n.attrs?.type === 'number' && !n.attrs?.['aria-label'])[0];
    const lan4ModeSel0 = dom.findAll(card.el, (n) => n.tagName === 'SELECT' && n.attrs?.['aria-label'] === 'lan4 VLAN 模式')[0];
    const lan4PvidIn0 = dom.findAll(card.el, (n) => n.tagName === 'INPUT' && n.attrs?.['aria-label'] === 'lan4 PVID')[0];
    const lan4TaggedIn0 = dom.findAll(card.el, (n) => n.tagName === 'INPUT' && n.attrs?.placeholder === '如 43, 85')[3];
    assert.ok(saveBtn0 && presetBtn0 && mgmtIn0 && lan4ModeSel0 && lan4PvidIn0 && lan4TaggedIn0);

    // Switch lan4 to hybrid, edit tagged VLANs, fire blur/change, then click the ORIGINAL saveBtn0
    lan4ModeSel0.value = 'hybrid';
    await lan4ModeSel0.dispatch('change');
    lan4TaggedIn0.value = '43, 85';
    await lan4TaggedIn0.dispatch('input');
    await lan4TaggedIn0.dispatch('change');
    lan4PvidIn0.value = '1';
    await lan4PvidIn0.dispatch('change');
    mgmtIn0.value = '1';
    await mgmtIn0.dispatch('change');

    // Assert ALL interactive controls kept exact DOM node identity (zero full-card clearEl rebuild)
    assert.equal(dom.findAll(card.el, (n) => n.tagName === 'BUTTON' && dom.collectText(n).includes('保存并应用'))[0], saveBtn0);
    assert.equal(dom.findAll(card.el, (n) => n.tagName === 'BUTTON' && dom.collectText(n).includes('应用单线复用'))[0], presetBtn0);
    assert.equal(dom.findAll(card.el, (n) => n.tagName === 'INPUT' && n.attrs?.type === 'number' && !n.attrs?.['aria-label'])[0], mgmtIn0);
    assert.equal(dom.findAll(card.el, (n) => n.tagName === 'SELECT' && n.attrs?.['aria-label'] === 'lan4 VLAN 模式')[0], lan4ModeSel0);
    assert.equal(dom.findAll(card.el, (n) => n.tagName === 'INPUT' && n.attrs?.['aria-label'] === 'lan4 PVID')[0], lan4PvidIn0);
    assert.equal(dom.findAll(card.el, (n) => n.tagName === 'INPUT' && n.attrs?.placeholder === '如 43, 85')[3], lan4TaggedIn0);
    assert.ok(dom.collectText(card.el).includes('VLAN 43') && dom.collectText(card.el).includes('VLAN 85'));

    // First click on original saveBtn0 succeeds immediately without being swallowed
    await saveBtn0.click();
    assert.equal(posts.length, 1);
    assert.deepEqual(posts[0].ports.find((p) => p.port === 'lan4').tagged_vlans, [43, 85]);
    card.destroy();
  } finally {
    dom.restore();
  }
});

test('P1-2: 2s interfaces.delta SSE does not re-fetch port-vlan; global tx banner confirm and ferro:tx-reverted stay synced', async () => {
  const dom = installMiniDom();
  const prevWin = globalThis.window;
  const winEt = new EventTarget();
  globalThis.window = winEt;
  try {
    const store = createStore();
    const sseListeners = new Map();
    let portVlanGets = 0;
    let serverMatrix = structuredClone(SAMPLE_MATRIX);

    const api = createApiClient({
      store,
      fetchImpl: async (url, init) => {
        if ((init?.method || 'GET') === 'POST' && url === '/api/wan/port-vlan') {
          const body = JSON.parse(init.body);
          serverMatrix = {
            ...serverMatrix,
            vlan_filtering: body.vlan_filtering,
            mgmt_vlan: body.mgmt_vlan,
            ports: serverMatrix.ports.map((p) => ({ ...p, ...body.ports.find((x) => x.port === p.port) })),
            vlans: [{ vlan: 1, device: 'br-lan', local: true, ports: ['lan1:u*', 'lan2:u*', 'lan3:u*', 'lan4:u*'] }, { vlan: 43, device: 'br-lan', local: true, ports: ['lan4:t'] }],
          };
          return mkJsonRes(200, {
            ok: true,
            saved: true,
            ...serverMatrix,
            tx_kind: 'net_tx',
            tx_id: 'tx-global-9',
            confirm_required: true,
            pending: true,
            deadline_remaining_s: 90,
            tx: { id: 'tx-global-9', tx_kind: 'net_tx', phase: 'pending_confirm', pending: true, confirm_required: true, deadline_remaining_s: 90 },
          });
        }
        if (url === '/api/wan/port-vlan') {
          portVlanGets += 1;
          return mkJsonRes(200, serverMatrix);
        }
        if (url === '/api/wan/interfaces') {
          return mkJsonRes(200, {
            interfaces: [{ name: 'lan', device: 'br-lan', config_device: 'br-lan', proto: 'static', ipaddr: '192.168.10.1', netmask: '255.255.255.0', zone: 'lan', up: true }],
            devices: [{ name: 'br-lan', type: 'bridge', ports: ['lan1', 'lan2', 'lan3', 'lan4'], configured_ports: ['lan1', 'lan2', 'lan3', 'lan4'], configured: true, protected: true }],
            zones: ['lan', 'wan'],
          });
        }
        if (url === '/api/wan/ipv6') return mkJsonRes(200, { interfaces: [], ra_mode: 'server', dhcpv6_mode: 'server' });
        return mkJsonRes(200, {});
      },
    });
    const sse = {
      isConnected: () => true,
      onTopic: (ev, fn) => {
        sseListeners.set(ev, fn);
        return () => sseListeners.delete(ev);
      },
    };

    const view = await renderInterfacesTab({ store, api, sse }, 'devices');
    view.isConnected = true;
    await new Promise((r) => setTimeout(r, 0));
    assert.equal(portVlanGets, 1);

    // Edit preset IPTV input & simulate 3 consecutive 2s interfaces.delta SSE frames
    const iptvIn = dom.findAll(view, (n) => n.tagName === 'INPUT' && n.attrs?.['aria-label'] === 'IPTV VLAN')[0];
    assert.ok(iptvIn);
    iptvIn.value = '85';
    await iptvIn.dispatch('input');

    const deltaFn = sseListeners.get('interfaces.delta');
    assert.ok(deltaFn);
    for (let i = 0; i < 3; i += 1) {
      deltaFn({
        interfaces: [{ name: 'lan', device: 'br-lan', config_device: 'br-lan', proto: 'static', ipaddr: '192.168.10.1', netmask: '255.255.255.0', zone: 'lan', up: true }],
        devices: [{ name: 'br-lan', type: 'bridge', ports: ['lan1', 'lan2', 'lan3', 'lan4'], configured_ports: ['lan1', 'lan2', 'lan3', 'lan4'], configured: true, protected: true }],
      });
      await new Promise((r) => setTimeout(r, 0));
    }
    assert.equal(portVlanGets, 1, '2s interfaces.delta SSE must NOT re-fetch /api/wan/port-vlan');
    assert.equal(iptvIn.value, '85', 'preset IPTV VLAN input must not be clobbered by SSE');

    // Apply preset -> view._sseBusy() reports true while dirty
    await dom.findAll(view, (n) => n.tagName === 'BUTTON' && dom.collectText(n).includes('应用单线复用'))[0].click();
    assert.equal(view._sseBusy(), true);

    // Save -> pendingTx appears in card
    await dom.findAll(view, (n) => n.tagName === 'BUTTON' && dom.collectText(n).includes('保存并应用'))[0].click();
    assert.ok(dom.collectText(view).includes('配置变更待确认 (tx-global-9)'));

    // Simulate global top sticky tx banner confirming (dispatching ferro:tx-confirmed)
    winEt.dispatchEvent(new CustomEvent('ferro:tx-confirmed'));
    await new Promise((r) => setTimeout(r, 0));
    assert.equal(dom.collectText(view).includes('配置变更待确认'), false, 'global tx confirm must clear card pendingTx banner');
    assert.equal(portVlanGets, 2, 'global tx completion triggers authoritative reload');

    // Make dirty edit, then simulate 90s auto-rollback via ferro:tx-reverted
    await dom.findAll(view, (n) => n.tagName === 'BUTTON' && dom.collectText(n).includes('全部恢复透传'))[0].click();
    assert.equal(view._sseBusy(), true);
    serverMatrix = structuredClone(SAMPLE_MATRIX);
    winEt.dispatchEvent(new CustomEvent('ferro:tx-reverted'));
    await new Promise((r) => setTimeout(r, 0));
    assert.equal(view._sseBusy(), false, 'ferro:tx-reverted must reset dirty draft');
    assert.equal(portVlanGets, 3, 'ferro:tx-reverted must reload authoritative server matrix');

    // Cleanup unsubscribes window listener cleanly
    view._cleanup?.();
    winEt.dispatchEvent(new CustomEvent('ferro:tx-confirmed'));
    winEt.dispatchEvent(new CustomEvent('ferro:tx-reverted'));
    await new Promise((r) => setTimeout(r, 0));
    assert.equal(portVlanGets, 3, 'destroyed card must not react to window tx events');
  } finally {
    globalThis.window = prevWin;
    dom.restore();
  }
});
