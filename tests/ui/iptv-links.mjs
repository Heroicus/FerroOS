// SPDX-License-Identifier: GPL-2.0-only
import test from 'node:test';
import assert from 'node:assert/strict';
import { renderIptvTab } from '../../package/ferro/ferro-web/src/views/wan/iptv.js';

// Minimal DOM: exercise the real page's render, handlers and SSE/cleanup hooks.
function element(tag) {
  return {
    nodeType: 1, tagName: tag.toUpperCase(), attrs: {}, style: {}, dataset: {},
    children: [], listeners: {}, textContent: '', className: '', value: '',
    checked: false, disabled: false, isConnected: true,
    get firstChild() { return this.children[0]; },
    setAttribute(k, v) { this.attrs[k] = String(v); if (k === 'value') this.value = String(v); },
    getAttribute(k) { return this.attrs[k]; },
    removeAttribute(k) { delete this.attrs[k]; },
    appendChild(c) { this.children.push(c); return c; },
    removeChild(c) { this.children.splice(this.children.indexOf(c), 1); },
    addEventListener(event, fn) { (this.listeners[event] ||= []).push(fn); },
    async fire(event) {
      for (const fn of this.listeners[event] || []) await fn({ preventDefault() {}, target: this });
    },
  };
}
function text(node) { return [node.textContent, ...(node.children || []).map(text)].join(' ').trim(); }
function find(node, fn) {
  if (fn(node)) return node;
  for (const child of node.children || []) {
    const result = find(child, fn);
    if (result) return result;
  }
}

const config = {
  enabled: true, mode: 'ipoe_bridge', vlan_id: 43, mcast_vlan: 3990,
  vlan_prio: 3, igmp_snooping: true, lan_ports: ['lan5'],
  available_lan_ports: ['lan1', 'lan2', 'lan3', 'lan4', 'lan5'],
  lan_port_status: [
    { name: 'lan2', carrier: true, speed: 100, mdio0_phy: 10 },
    { name: 'lan5', carrier: false, speed: 1000 },
    { name: 'lan1', carrier: true, speed: 2500, mdio0_phy: 1 },
    { name: 'lan3', carrier: null, speed: null },
    { name: 'lan4', carrier: true, speed: -1 },
  ],
};

async function mount(t, overrides = {}, { replay = false, mode = {} } = {}) {
  const oldDoc = globalThis.document, oldWindow = globalThis.window;
  let tick, listener, stopped = false;
  const state = { sseStatus: 'connected' }, data = { ...config, ...overrides };
  const writes = [], reads = [];
  globalThis.document = { createElement: element, createElementNS: (_, tag) => element(tag),
    createTextNode: (value) => ({ nodeType: 3, textContent: String(value) }) };
  globalThis.window = { setInterval(fn) { tick = fn; return 73; }, clearInterval(id) { assert.equal(id, 73); stopped = true; } };
  const api = {
    isReplayMode: () => replay,
    async get(url) { reads.push(url); return url.endsWith('/iptv') ? data : mode; },
    async post(url, payload) { writes.push({ url, payload }); return { ok: true }; },
  };
  const root = await renderIptvTab({
    api, store: { toast() {}, getState: () => state },
    sse: { onTopic(name, fn) { assert.equal(name, 'iptv.delta'); listener = fn; return () => { listener = null; }; } },
  });
  t.after(() => {
    if (listener) root._cleanup();
    globalThis.document = oldDoc;
    globalThis.window = oldWindow;
  });
  const port = (name) => find(root, (n) => n.attrs?.['data-key'] === name);
  const form = find(root, (n) => n.tagName === 'FORM');
  return { root, api, data, reads, writes, state, form, port, tick, emit: (rows) => listener({ ...data, lan_port_status: rows }),
    cleaned: () => !listener && stopped };
}

test('LAN5 down and LAN2 active: distinguish logical names, compact speed, tooltip hardware info, hints and unknowns', async (t) => {
  const { root, port, writes } = await mount(t);
  assert.match(port('lan2').attrs.title, /千兆 · PHY 0A/);
  assert.match(port('lan1').attrs.title, /2.5G · PHY 01/);
  assert.doesNotMatch(port('lan3').attrs.title, /PHY/);
  assert.doesNotMatch(text(port('lan2')) + text(port('lan1')), /PHY/);
  assert.match(text(root), /LAN5 未连接，可能未接线或选错口/);
  assert.doesNotMatch(text(root), /部分设备对应|编号可能与系统名称不同/);
  assert.match(text(port('lan2')), /100M\s+已连接/);
  assert.match(text(port('lan1')), /2\.5G\s+已连接/);
  assert.match(text(port('lan3')), /状态未知/);
  assert.doesNotMatch(text(port('lan5')) + text(port('lan4')), /100M|1G|2\.5G|Mbps/);
  assert.equal(port('lan5').attrs['aria-pressed'], 'true');
  assert.equal(port('lan2').attrs['aria-pressed'], 'false');
  assert.equal(writes.length, 0);
});

test('cable changes during edit preserve draft, clear the warning and save only the chosen logical port', async (t) => {
  const { root, port, form, emit, writes } = await mount(t);
  const vlan = find(form, (n) => n.tagName === 'INPUT' && n.value === '43');
  vlan.value = '48';
  await form.fire('input');
  await port('lan5').fire('click');
  await port('lan2').fire('click');
  assert.doesNotMatch(text(root), /未接线或选错口/);
  emit([{ name: 'lan2', carrier: false }]);
  assert.match(text(root), /LAN2 未连接，可能未接线或选错口/);
  emit([{ name: 'lan2', carrier: true, speed: 1000 }]);
  assert.match(text(port('lan2')), /1G\s+已连接/);
  assert.match(port('lan2').attrs.title, /1000 Mbps/);
  assert.doesNotMatch(text(root), /未接线或选错口/);
  assert.equal(form, find(root, (n) => n.tagName === 'FORM'));
  assert.equal(vlan.value, '48');
  assert.equal(port('lan2').attrs['aria-pressed'], 'true');
  assert.equal(writes.length, 0);
  await form.fire('submit');
  assert.equal(writes.length, 1);
  const { url, payload } = writes[0];
  assert.equal(url, '/api/wan/iptv');
  assert.deepEqual(payload.lan_ports, ['lan2']);
  assert.equal(payload.vlan_id, 48);
  assert.equal(payload.mcast_vlan, 3990);
  assert.equal(payload.vlan_prio, '3');
  assert.equal(payload.igmp_snooping, true);
  assert.equal('lan_port_status' in payload, false);
});

test('bridge preset does not select a port; legacy API never invents link status', async (t) => {
  const { root, port, writes, form } = await mount(t, { lan_ports: [], lan_port_status: undefined });
  await find(root, (n) => n.tagName === 'BUTTON' && text(n) === '中国电信').fire('click');
  for (const name of config.available_lan_ports) {
    assert.equal(port(name).attrs['aria-pressed'], 'false');
    assert.match(text(port(name)), /状态未知/);
  }
  await form.fire('submit');
  assert.match(text(root), /请选择机顶盒网口/);
  assert.equal(writes.length, 0);
});

test('WAN bridge port and last management port remain locked', async (t) => {
  const { port } = await mount(t, { available_lan_ports: ['lan1', 'lan5', 'lan2'] },
    { mode: { mode: 'bridge', bridge_port: 'lan1' } });
  assert.ok(port('lan1').disabled);
  assert.ok(port('lan2').disabled);
  await port('lan5').fire('click');
  assert.equal(port('lan2').disabled, false);
  assert.ok(port('lan1').disabled);
});

test('fallback polling is scoped to active tab, no overlapping reads or stale responses', async (t) => {
  const { root, api, port, state, reads, tick, emit, cleaned } = await mount(t);
  await tick();
  state.sseStatus = 'closed';
  state.livePaused = true; await tick(); state.livePaused = false;
  document.hidden = true; await tick(); document.hidden = false;
  root.isConnected = false; await tick(); root.isConnected = true;
  assert.equal(reads.length, 2);
  await port('lan5').fire('click');
  let resolve, inFlight = 0;
  api.get = () => { ++inFlight; return new Promise((r) => { resolve = r; }); };
  const pending = tick();
  await tick();
  assert.equal(inFlight, 1);
  emit([{ name: 'lan2', carrier: true, speed: 1000 }]);
  resolve({ lan_port_status: [{ name: 'lan2', carrier: false }] });
  await pending;
  assert.match(text(port('lan2')), /1G\s+已连接/);
  api.get = async () => ({ lan_port_status: [{ name: 'lan2', carrier: false }] });
  await tick();
  assert.match(text(port('lan2')), /未连接/);
  root._cleanup();
  assert.equal(cleaned(), true);
});

test('read-only replay does not poll or accept live port changes', async (t) => {
  const { tick, port, emit } = await mount(t, {}, { replay: true });
  assert.equal(tick, undefined);
  assert.ok(port('lan2').disabled);
  emit([{ name: 'lan2', carrier: false }]);
  assert.match(text(port('lan2')), /100M\s+已连接/);
});

test('a link-only SSE update changes badges in place without another GET or replacing the form', async (t) => {
  const { root, form, port, emit, reads, data } = await mount(t);
  const before = port('lan5');
  data.receipt = { sample_seq: 3 };
  emit([{ name: 'lan5', carrier: true, speed: 100 }]);
  assert.equal(reads.length, 2);
  assert.equal(port('lan5'), before);
  assert.equal(form, find(root, (n) => n.tagName === 'FORM'));
  assert.match(text(before), /100M\s+已连接/);
  assert.doesNotMatch(text(root), /未接线或选错口/);
});
