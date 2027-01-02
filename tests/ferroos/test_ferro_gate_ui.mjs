// SPDX-License-Identifier: GPL-2.0-only
// FerroGate v6.5 Frontend UI & Interactive SVG Topology Test Suite

import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

import { createStore } from '../../package/ferro/ferro-web/src/lib/store.js';
import { createSseClient } from '../../package/ferro/ferro-web/src/lib/sse.js';
import { NAV_DOMAINS, getAllCanonicalRoutes, resolveRouteTitle } from '../../package/ferro/ferro-web/src/lib/router.js';
import { ROUTE_TOPIC_MAP, DELTA_PRIME_MAP, topicsForRoute } from '../../package/ferro/ferro-web/src/shell/route-topics.js';
import { computeTopoLayout, createTopoCanvas } from '../../package/ferro/ferro-web/src/lib/topo-canvas.js';
import { buildHardwareGraph, buildWebGraph, renderTopoView } from '../../package/ferro/ferro-web/src/views/overview/topo-view.js';
import { renderView as renderOverviewView } from '../../package/ferro/ferro-web/src/views/overview/index.js';
import { renderView as renderServicesView } from '../../package/ferro/ferro-web/src/views/services/index.js';
import { validateListenerForm, validateSiteForm } from '../../package/ferro/ferro-web/src/views/services/ferro-gate-proxy.js';
import { mapDdnsServiceToProvider, validateAcmeForm } from '../../package/ferro/ferro-web/src/views/services/ferro-gate-acme.js';
import { validateStunForm } from '../../package/ferro/ferro-web/src/views/services/ferro-gate-stun.js';
import { renderFirewallView } from '../../package/ferro/ferro-web/src/views/security/firewall.js';
import { validateGateSecForm, formatTtlCountdown } from '../../package/ferro/ferro-web/src/views/security/gate-sec.js';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = path.resolve(__dirname, '../..');
const WEB_SRC = path.join(REPO_ROOT, 'package/ferro/ferro-web/src');

function installMiniDom() {
  const prevDoc = globalThis.document;
  const prevWin = globalThis.window;

  function makeNode(tag, ns = '') {
    return {
      nodeType: 1,
      tagName: String(tag).toUpperCase(),
      namespaceURI: ns,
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
        if (k === 'class') this.className = String(v);
        if (k === 'value') this.value = String(v);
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
        const cur = this.children.indexOf(c);
        if (cur >= 0) this.children.splice(cur, 1);
        const idx = this.children.indexOf(ref);
        if (idx >= 0) this.children.splice(idx, 0, c);
        else this.children.push(c);
        return c;
      },
      addEventListener(ev, fn) { (this.listeners[ev] ||= []).push(fn); },
      removeEventListener(ev, fn) {
        if (!this.listeners[ev]) return;
        this.listeners[ev] = this.listeners[ev].filter((f) => f !== fn);
      },
      querySelectorAll(sel) {
        const out = [];
        const match = (n) => {
          if (sel.includes('article.svc-card') && n.tagName === 'ARTICLE' && String(n.className).includes('svc-card')) return true;
          if (sel.includes('tbody > tr') && n.tagName === 'TR') return true;
          return false;
        };
        const walk = (n) => {
          for (const ch of n.children || []) {
            if (match(ch)) out.push(ch);
            walk(ch);
          }
        };
        walk(this);
        return out;
      },
      getBoundingClientRect() { return { width: 920, height: 520 }; },
      async dispatch(ev, extra = {}) {
        const e = { preventDefault() {}, stopPropagation() {}, target: this, currentTarget: this, ...extra };
        for (const fn of this.listeners[ev] || []) await fn(e);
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

  function findAll(root, pred, out = []) {
    if (!root || typeof root !== 'object') return out;
    if (pred(root)) out.push(root);
    for (const c of root.children || []) findAll(c, pred, out);
    return out;
  }

  globalThis.document = {
    hidden: false,
    documentElement: makeNode('html'),
    body: makeNode('body'),
    createElement: (tag) => makeNode(tag),
    createElementNS: (ns, tag) => makeNode(tag, ns),
    createTextNode: (txt) => ({ nodeType: 3, textContent: String(txt) }),
    addEventListener() {},
    removeEventListener() {},
  };
  globalThis.window = {
    location: { hash: '#overview/topology' },
    addEventListener() {},
    removeEventListener() {},
  };

  return {
    collectText,
    findAll,
    restore() {
      globalThis.document = prevDoc;
      if (prevWin === undefined) delete globalThis.window;
      else globalThis.window = prevWin;
    },
  };
}

test('topo-canvas: pure DAG layout, collapse/expand, search highlight, zoom & inspector quick-ban', async () => {
  const sampleGraph = {
    mode: 'web',
    nodes: [
      { id: 'entry', col: 0, title: '公网入口', badge: '运行中', tone: 'ok', subtitle: '12.5 QPS' },
      { id: 'lis1', col: 1, title: 'HTTPS 分流', badge: '2 站点', tone: 'ok', subtitle: '::8443' },
      { id: 'site1', col: 2, title: '家庭 NAS', badge: '反代', tone: 'ok', subtitle: 'nas.example.com', domains: ['nas.example.com'], group: '媒体' },
      { id: 'site2', col: 2, title: '博客站点', badge: '静态', tone: 'info', subtitle: 'blog.example.com', domains: ['blog.example.com'], group: '公开' },
      { id: 'up1', col: 3, title: '192.168.10.50:5000', badge: 'HTTP', tone: 'info', subtitle: '内网后端' },
    ],
    edges: [
      { from: 'entry', to: 'lis1', active: true, tone: 'ok', label: '12.5 QPS' },
      { from: 'lis1', to: 'site1', active: true, tone: 'ok' },
      { from: 'lis1', to: 'site2', active: false, tone: 'muted' },
      { from: 'site1', to: 'up1', active: true, tone: 'ok' },
    ],
    summary: { title: 'FerroGate Web 网关', badge: '运行中', tone: 'ok' },
    kpis: [
      { label: 'QPS', value: '12.5', tone: 'ok' },
      { label: '上行', value: '2.1 Mbps' },
      { label: '下行', value: '8.4 Mbps' },
      { label: '进行中', value: '3' },
      { label: '累计请求', value: '12.4k' },
      { label: '活跃 IP', value: '2' },
    ],
    sparklines: [
      { title: '近 60 秒每秒请求数', kind: 'num', series: [{ label: 'QPS', color: 'var(--accent)', values: [2, 8, 12, 10, 14] }] },
      { title: '近 60 秒每秒流量', kind: 'bps', series: [{ label: '↓', color: 'var(--chart-down)', values: [1e6, 4e6, 8e6] }] },
    ],
    visitors: [
      { ip: '203.0.113.9', label: '203.0.113.9', status: '进行中', tone: 'ok', sub: '84 请求 · 1.2 MiB' },
    ],
  };

  // Pure layout collapses lis1 descendants cleanly
  const openLayout = computeTopoLayout(sampleGraph, new Set());
  assert.equal(openLayout.nodes.length, 5);
  assert.equal(openLayout.edges.length, 4);
  const collapsedLayout = computeTopoLayout(sampleGraph, new Set(['lis1']));
  assert.equal(collapsedLayout.nodes.length, 2, 'collapsing lis1 must hide site1, site2, and up1');
  assert.equal(collapsedLayout.nodes.find((n) => n.id === 'lis1').collapsed, true);

  const dom = installMiniDom();
  try {
    const banned = [];
    const store = createStore();
    const canvas = createTopoCanvas({ ctx: { store }, onBanIp: (ip) => banned.push(ip) });
    canvas.update(sampleGraph);

    const text = dom.collectText(canvas.el);
    assert.ok(text.includes('公网入口') && text.includes('家庭 NAS') && text.includes('近 60 秒每秒请求数') && text.includes('203.0.113.9'));

    // Search filters and marks non-matching nodes dim
    canvas.setQuery('nas.example.com');
    const site2Node = dom.findAll(canvas.el, (n) => n.attrs?.['data-node-id'] === 'site2')[0];
    const site1Node = dom.findAll(canvas.el, (n) => n.attrs?.['data-node-id'] === 'site1')[0];
    assert.ok(String(site1Node.className).includes('is-match'));
    assert.ok(String(site2Node.className).includes('is-dim'));

    // Zoom controls update scale
    const prevScale = canvas.getState().scale;
    canvas.setZoom(prevScale + 0.25);
    assert.ok(canvas.getState().scale > prevScale);

    // Selecting node updates Inspector header
    canvas.selectNode('site1');
    assert.ok(dom.collectText(canvas.el).includes('家庭 NAS'));

    // Quick Ban button invokes onBanIp
    const banBtn = dom.findAll(canvas.el, (n) => n.tagName === 'BUTTON' && dom.collectText(n) === '封禁')[0];
    assert.ok(banBtn, 'Web mode Inspector visitor row must expose quick ban button');
    await banBtn.click();
    assert.deepEqual(banned, ['203.0.113.9']);

    canvas.destroy();
  } finally {
    dom.restore();
  }
});

test('topo-view: 2-mode switcher (Hardware Dataplane <-> Web Gateway), overview full-screen button & SSE gate.delta', async () => {
  const dom = installMiniDom();
  try {
    const navigated = [];
    const posts = [];
    const sseHandlers = new Map();
    const store = createStore({
      overview: {
        board_id: 'g100s-17n3',
        memory: { total_kb: 405504, available_kb: 262144 },
        npu: { hw_offload_pct: 94, ct_hw_offload: 120 },
        home: {
          device: { model: 'ZXEN G100S' },
          pon: { mode: 'xgpon', state: 'O5', rx_dbm: -18.2, tx_dbm: 2.1 },
          wan: { name: 'wan', up: true, proto: 'pppoe', ip: '116.228.142.87', rx_bps: 420_000_000, tx_bps: 48_000_000 },
          clients: { online: 8, wireless: 5, wired: 3 },
          ports: [{ name: 'lan1', up: true, speed_mbps: 2500 }],
        },
      },
      clients: [
        { mac: 'AA:BB:CC:00:00:01', hostname: 'Studio-Mac', ip: '192.168.10.20', access_type: 'wired', online: true, rx_bit_s: 88_000_000, tx_bit_s: 12_000_000 },
      ],
    });
    store.navigate = (r) => navigated.push(r);

    const topoPayload = {
      ok: true,
      hardware: {
        pon: { mode: 'xgpon', state: 'O5', rx_dbm: -18.2 },
        wans: [{ name: 'wan', up: true, proto: 'pppoe', ip: '116.228.142.87', rx_bps: 420_000_000, tx_bps: 48_000_000 }],
        npu: { hw_offload_pct: 94 },
        wifi: { enabled: true, mlo: true, stas: 5, ssid: 'FerroWiFi7' },
        lan_ports: [{ name: 'lan1', up: true, speed_mbps: 2500 }],
        clients_online: 8,
        top_clients: [{ mac: 'AA:BB:CC:00:00:01', hostname: 'Studio-Mac', ip: '192.168.10.20', rx_bps: 88_000_000, tx_bps: 12_000_000 }],
      },
      web: {
        enabled: true,
        daemon_running: true,
        qps: 18.4,
        in_flight: 4,
        total_requests: 9420,
        rx_bps: 16_000_000,
        tx_bps: 24_000_000,
        active_ip_count: 3,
        sparkline_qps_60s: [4, 8, 12, 18.4],
        sparkline_rx_bps_60s: [2e6, 8e6, 16e6],
        sparkline_tx_bps_60s: [3e6, 12e6, 24e6],
        listeners: [{ id: 'https_main', name: '公网主入口', enabled: true, listen_addr: '::', port: 8443, protocol: 'mux', mux_ssh_target: '127.0.0.1:22', waf_enabled: true, waf_rps: 30 }],
        sites: [{ id: 'nas', name: 'NAS 门户', enabled: true, listener_id: 'https_main', domains: ['nas.example.com'], mode: 'proxy', upstreams: ['http://192.168.10.50:5000'], group: '内网' }],
        stuns: [{ id: 'stun1', name: '家庭 NAT1', enabled: true, protocol: 'tcp', target_addr: '127.0.0.1', target_port: 8443, mapped_ip: '116.228.142.87', mapped_port: 41234 }],
        sec: { ips_enabled: true, knock_enabled: true, banned_count: 2, knocked_count: 1 },
        visitors: [{ ip: '198.51.100.7', in_flight: 1, requests: 320, bytes: 409600 }],
      },
    };

    const ctx = {
      store,
      board: { capabilities: { has_pon: true, has_wifi: true, has_fttr: false } },
      sse: {
        onTopic: (ev, fn) => { sseHandlers.set(ev, fn); return () => sseHandlers.delete(ev); },
        isConnected: () => true,
      },
      api: {
        isReplayMode: () => false,
        get: async (url) => (url === '/api/gate/topology' ? topoPayload : store.getState().overview),
        post: async (url, body) => { posts.push({ url, body }); return { ok: true }; },
      },
    };

    // Overview card exposes "全屏拓扑画布" button navigating to overview/topology
    const ovView = await renderOverviewView(ctx, 'overview');
    const fullBtn = dom.findAll(ovView, (n) => n.tagName === 'BUTTON' && dom.collectText(n).includes('全屏拓扑画布'))[0];
    assert.ok(fullBtn, 'Overview topology card header must include 全屏拓扑画布 button');
    await fullBtn.click();
    assert.equal(navigated.at(-1), 'overview/topology');
    ovView._cleanup?.();

    // Lazy route #overview/topology renders Hardware mode first, then switches to Web mode
    const topoView = await renderOverviewView(ctx, 'topology');
    assert.ok(dom.collectText(topoView).includes('硬件数据面拓扑'));
    assert.ok(dom.collectText(topoView).includes('Studio-Mac'));
    assert.ok(dom.collectText(topoView).includes('NPU 94%'));

    const webTab = dom.findAll(topoView, (n) => n.attrs?.role === 'tab' && dom.collectText(n).includes('Web 网关与隧道拓扑'))[0];
    assert.ok(webTab, '2-Mode switcher must have Web 网关与隧道拓扑 tab');
    await webTab.click();

    const webText = dom.collectText(topoView);
    assert.ok(webText.includes('公网主入口') && webText.includes('NAS 门户') && webText.includes('SSH 协议分流') && webText.includes('198.51.100.7'));
    assert.ok(webText.includes('近 60 秒每秒请求数') && webText.includes('近 60 秒每秒流量'));

    // Quick ban from Web mode Inspector posts to /api/gate/sec/ban
    const banBtn = dom.findAll(topoView, (n) => n.tagName === 'BUTTON' && dom.collectText(n) === '封禁')[0];
    await banBtn.click();
    assert.equal(posts[0].url, '/api/gate/sec/ban');
    assert.deepEqual(posts[0].body, { action: 'ban', ip: '198.51.100.7', ttl_sec: 3600 });

    // Pure builders handle empty / disabled state cleanly + FTTR sub_onts & summary fallback
    const disabledGraph = buildWebGraph({ enabled: false });
    assert.equal(disabledGraph.nodes.length, 0);
    assert.ok(disabledGraph.emptyActionRoute === 'services/gate');
    const hwGraph = buildHardwareGraph({}, {}, [], { rx: [0], tx: [0] }, { has_pon: false, has_wifi: false });
    assert.ok(hwGraph.nodes.some((n) => n.id === 'hw-core'));

    const fttrSubGraph = buildHardwareGraph(
      { fttr: { supported: true, online_onus: 1, total_onus: 1, sub_onts: [{ sn: 'ZTEG1234', name: '客厅从光猫', online: true, rx_dbm: -17.4, clients: 3 }] } },
      {}, [], { rx: [0], tx: [0] }, { has_pon: true, has_wifi: true, has_fttr: true }
    );
    assert.ok(fttrSubGraph.nodes.some((n) => n.id === 'hw-fttr' && n.badge === '1/1 在线'), 'FTTR hub node must render with online/total badge');
    assert.ok(fttrSubGraph.nodes.some((n) => n.id === 'fttr-sub-ZTEG1234' && n.title === '客厅从光猫'), 'individual FTTR sub-ONT node must render');
    assert.ok(fttrSubGraph.edges.some((e) => e.from === 'hw-fttr' && e.to === 'fttr-sub-ZTEG1234'), 'FTTR sub-ONT must connect to hw-fttr');

    const fttrSummaryGraph = buildHardwareGraph(
      { fttr: { supported: true, online_onus: 2, total_onus: 3 } },
      {}, [], { rx: [0], tx: [0] }, { has_pon: true, has_wifi: true, has_fttr: true }
    );
    assert.ok(fttrSummaryGraph.nodes.some((n) => n.id === 'hw-fttr' && n.badge === '2/3 在线'), 'FTTR summary fallback node must render when only counts are present');

    topoView._cleanup?.();
  } finally {
    dom.restore();
  }
});

test('services/gate: 3 sub-tabs (Proxy/MUX, Auto-SSL ACME + DDNS reuse, STUN NAT1) & validators', async () => {
  assert.equal(validateListenerForm({ id: 'bad id!', listen_addr: '::', port: 443, waf_enabled: true, waf_rps: 30, waf_burst: 60 }) !== null, true);
  assert.equal(validateListenerForm({ id: 'mux1', listen_addr: '::', port: 8443, mux_ssh_target: '127.0.0.1:22', waf_enabled: true, waf_rps: 30, waf_burst: 60 }), null);
  assert.equal(validateSiteForm({ id: 'nas', enabled: true, domains: 'nas.example.com', path_prefix: '/', mode: 'proxy', upstreams: 'http://192.168.10.50:5000' }), null);
  const httpsProxyErr = validateSiteForm({ id: 'nas', enabled: true, domains: 'nas.example.com', path_prefix: '/', mode: 'proxy', upstreams: 'https://192.168.10.50:5001' });
  assert.ok(httpsProxyErr && httpsProxyErr.includes('TLS SNI 透传'), `proxy mode must reject https:// upstream and direct to TLS SNI passthrough, got: ${httpsProxyErr}`);
  assert.equal(validateSiteForm({ id: 'nas_tls', enabled: true, domains: 'nas.example.com', path_prefix: '/', mode: 'tls_passthrough', upstreams: '192.168.10.50:443' }), null);
  assert.equal(validateSiteForm({ id: 'nas', enabled: true, domains: 'bad domain', path_prefix: '/', mode: 'proxy', upstreams: 'http://192.168.10.50:5000' }) !== null, true);
  assert.equal(mapDdnsServiceToProvider('alidns.com'), 'alidns');
  assert.equal(mapDdnsServiceToProvider('cloudflare.com-v4'), 'cloudflare');
  assert.equal(mapDdnsServiceToProvider('dnspod.cn-v3'), 'dnspod_v3');
  assert.equal(validateAcmeForm({ id: 'c1', domains: '*.example.com', dns_provider: 'alidns', email: 'ops@example.com', renew_before_days: 30 }), null);
  assert.equal(validateStunForm({ id: 's1', listen_port: 18443, target_addr: '127.0.0.1', target_port: 8443, stun_server: 'stun.miwifi.com:3478', keepalive_sec: 25 }), null);
  assert.equal(validateStunForm({ id: 's2', listen_port: 18443, target_addr: '127.0.0.1', target_port: 8443, stun_server: 'stun.miwifi.com:3478', keepalive_sec: 25, sync_dns_record_type: 'SRV', sync_dns_domain: '_https._tcp.example.com' }), null);
  assert.notEqual(validateStunForm({ id: 's3', listen_port: 18443, target_addr: '127.0.0.1', target_port: 8443, stun_server: 'stun.miwifi.com:3478', keepalive_sec: 25, sync_dns_record_type: 'TXT', sync_dns_domain: '_https._tcp.example.com' }), null);

  const dom = installMiniDom();
  try {
    const posts = [];
    const store = createStore({ route: { domain: 'services', subRoute: 'gate', hash: '#services/gate' } });
    const ctx = {
      store,
      viewState: {},
      api: {
        isReplayMode: () => false,
        get: async (url) => {
          if (url === '/api/gate/proxy') {
            return {
              ok: true,
              daemon_running: true,
              global: { enabled: true, max_conns: 256, acme_auto_renew: true },
              metrics: { qps: 6.2, in_flight: 2 },
              listeners: [{ id: 'mux1', name: '主分流口', enabled: true, listen_addr: '::', port: 8443, protocol: 'mux', default_action: 'drop_444', mux_ssh_target: '127.0.0.1:22', waf_enabled: true, waf_rps: 30, waf_burst: 60 }],
              sites: [{ id: 'nas', name: '家庭 NAS', enabled: true, listener_id: 'mux1', domains: ['nas.example.com'], path_prefix: '/', mode: 'proxy', upstreams: ['http://192.168.10.50:5000'], group: '内网' }],
            };
          }
          if (url === '/api/gate/acme') {
            return {
              ok: true,
              reusable_ddns: [{ name: 'home_ddns', service_name: 'alidns.com', domain: 'home.example.com' }],
              acme: [{ id: 'cert1', name: '泛域名证书', enabled: true, domains: ['*.example.com'], ca: 'letsencrypt', dns_provider: 'alidns', ddns_section: 'home_ddns', apply_to_uhttpd: true, renew_before_days: 30, expires_at: Math.floor(Date.now() / 1000) + 60 * 86400 }],
            };
          }
          if (url === '/api/gate/stun') {
            return {
              ok: true,
              stuns: [{ id: 'stun1', name: '公网直连', enabled: true, protocol: 'tcp', listen_port: 18443, target_addr: '127.0.0.1', target_port: 8443, stun_server: 'stun.miwifi.com:3478', keepalive_sec: 25, sync_fw4: true, has_webhook: true, mapped_ip: '116.228.142.87', mapped_port: 54321 }],
            };
          }
          return { services: [] };
        },
        post: async (url, body) => { posts.push({ url, body }); return { ok: true, mapped_ip: '116.228.142.87', mapped_port: 54321 }; },
      },
    };

    const view = await renderServicesView(ctx, 'gate');
    const tabs = dom.findAll(view, (n) => n.attrs?.role === 'tab').map((t) => dom.collectText(t).trim());
    assert.deepEqual(tabs, ['反向代理与协议分流', '自动 SSL 证书', 'STUN NAT1 穿透']);
    assert.ok(dom.collectText(view).includes('主分流口') && dom.collectText(view).includes('家庭 NAS'));

    // Switch to Auto-SSL ACME tab and test DNS action
    const acmeTab = dom.findAll(view, (n) => n.attrs?.role === 'tab' && dom.collectText(n).includes('自动 SSL 证书'))[0];
    await acmeTab.click();
    assert.ok(dom.collectText(view).includes('复用 DDNS: home_ddns') && dom.collectText(view).includes('管理后台 HTTPS'));
    const testDnsBtn = dom.findAll(view, (n) => n.tagName === 'BUTTON' && dom.collectText(n) === '测试 DNS')[0];
    await testDnsBtn.click();
    assert.equal(posts.at(-1).url, '/api/gate/acme/issue');
    assert.deepEqual(posts.at(-1).body, { id: 'cert1', action: 'test_dns' });

    // ACME edit modal exposes strictly Let's Encrypt Production & Staging (no unsupported ZeroSSL)
    const acmeEditBtn = dom.findAll(view, (n) => n.tagName === 'BUTTON' && dom.collectText(n) === '编辑')[0];
    await acmeEditBtn.click();
    const acmeModalOpts = dom.findAll(store.getState().modal.content, (n) => n.tagName === 'OPTION').map((o) => o.value);
    assert.equal(acmeModalOpts.includes('zerossl'), false, 'ZeroSSL option must not be exposed before EAB support');
    assert.ok(acmeModalOpts.includes('letsencrypt') && acmeModalOpts.includes('letsencrypt_staging'));
    store.closeModal();

    // Switch to STUN NAT1 tab and test Probe Once + TXT/SRV options + clear_webhook toggle
    const stunTab = dom.findAll(view, (n) => n.attrs?.role === 'tab' && dom.collectText(n).includes('STUN NAT1 穿透'))[0];
    await stunTab.click();
    assert.ok(dom.collectText(view).includes('116.228.142.87:54321') && dom.collectText(view).includes('防火墙自动放行'));
    const probeBtn = dom.findAll(view, (n) => n.tagName === 'BUTTON' && dom.collectText(n) === '立即探测')[0];
    await probeBtn.click();
    assert.equal(posts.at(-1).url, '/api/gate/stun/probe');
    assert.deepEqual(posts.at(-1).body, { id: 'stun1' });

    const stunEditBtn = dom.findAll(view, (n) => n.tagName === 'BUTTON' && dom.collectText(n) === '编辑')[0];
    await stunEditBtn.click();
    const recOpts = dom.findAll(store.getState().modal.content, (n) => n.tagName === 'OPTION').map((o) => o.value);
    assert.ok(recOpts.includes('TXT') && recOpts.includes('SRV'));
    assert.equal(recOpts.includes('HTTPS'), false, 'unsupported HTTPS record type must be removed');
    assert.equal(recOpts.includes('A'), false, 'unsupported A record type must be removed');
    assert.ok(dom.collectText(store.getState().modal.content).includes('清空已保存的 Webhook'));
    const clrSw = dom.findAll(store.getState().modal.content, (n) => n.tagName === 'INPUT' && n.attrs?.type === 'checkbox')[1];
    clrSw.checked = true;
    await clrSw.dispatch('change');
    const saveStunBtn = dom.findAll(store.getState().modal.footer, (n) => n.tagName === 'BUTTON' && dom.collectText(n).includes('保存穿透规则'))[0];
    await saveStunBtn.click();
    assert.equal(posts.at(-1).url, '/api/gate/stun');
    assert.equal(posts.at(-1).body.clear_webhook, true, 'checking 清空已保存的 Webhook must send clear_webhook: true');

    view._cleanup?.();
  } finally {
    dom.restore();
  }
});

test('security/firewall 4th tab (入侵防护与敲门): IPS/Knock validation, manual Ban & one-click Unban', async () => {
  assert.equal(formatTtlCountdown(3665), '1时 01分 05秒');
  assert.equal(validateGateSecForm({
    ips_enabled: true, ban_ttl_sec: 3600, ssh_bruteforce_limit: 6, web_bruteforce_limit: 40, port_scan_limit: 15,
    protected_ports: '22, 443', allowlist: '192.168.10.0/24',
    knock_enabled: true, knock_sequence: '21345, 21345', knock_stage_ttl_sec: 15, knock_open_ttl_sec: 600, knock_target_ports: '22',
  }).ok, false, 'duplicate knock sequence ports must be rejected');

  const validSec = validateGateSecForm({
    ips_enabled: true, ban_ttl_sec: 3600, ssh_bruteforce_limit: 6, web_bruteforce_limit: 40, port_scan_limit: 15,
    protected_ports: '22, 80, 443', allowlist: '192.168.10.0/24',
    knock_enabled: true, knock_sequence: '21345, 34567, 45678', knock_stage_ttl_sec: 15, knock_open_ttl_sec: 600, knock_target_ports: '22',
  });
  assert.equal(validSec.ok, true);
  assert.deepEqual(validSec.payload.knock_sequence, [21345, 34567, 45678]);

  const dom = installMiniDom();
  try {
    const posts = [];
    const store = createStore({ route: { domain: 'security', subRoute: 'firewall', hash: '#security/firewall?tab=ips' } });
    const ctx = {
      store,
      viewState: {},
      api: {
        isReplayMode: () => false,
        get: async (url) => {
          if (url === '/api/security/firewall') return { defaults: {}, zones: [], snat: [] };
          if (url === '/api/security/rules') return { rules: [] };
          if (url === '/api/security/lan-guard') return {};
          if (url === '/api/gate/sec') {
            return {
              ok: true,
              sec: {
                ips_enabled: true, ban_ttl_sec: 3600, ssh_bruteforce_limit: 6, web_bruteforce_limit: 40, port_scan_limit: 15,
                protected_ports: [22, 80, 443], allowlist: ['192.168.10.0/24'],
                knock_enabled: true, knock_sequence: [21345, 34567, 45678], knock_stage_ttl_sec: 15, knock_open_ttl_sec: 600, knock_target_ports: [22],
              },
              banned: [
                { ip: '203.0.113.55', reason: 'ssh_bruteforce', ttl_sec: 1800, packets: 412, bytes: 24576 },
                { ip: '203.0.113.66', reason: 'ips', ttl_sec: 900, packets: 88, bytes: 4096 },
              ],
              knocked: [{ ip: '198.51.100.88', reason: 'knocked', ttl_sec: 480, packets: 19, bytes: 1520 }],
            };
          }
          return {};
        },
        post: async (url, body) => { posts.push({ url, body }); return { ok: true }; },
      },
    };

    const fwView = await renderFirewallView(ctx, 'firewall?tab=ips');
    const topTabs = dom.findAll(fwView, (n) => n.attrs?.role === 'tab').map((t) => dom.collectText(t).trim());
    assert.deepEqual(topTabs, ['防火墙与规则', '局域网防私接与防风暴', 'ALG 协议透传', '入侵防护与敲门']);

    const txt = dom.collectText(fwView);
    assert.ok(txt.includes('203.0.113.55') && txt.includes('SSH 爆破') && txt.includes('412 包'));
    assert.ok(txt.includes('203.0.113.66') && txt.includes('入侵防护自动封禁'));

    // One-click unban posts to /api/gate/sec/ban
    const unbanBtn = dom.findAll(fwView, (n) => n.tagName === 'BUTTON' && dom.collectText(n) === '一键解封')[0];
    assert.ok(unbanBtn, 'expected 一键解封 button');
    await unbanBtn.click();
    assert.equal(posts.at(-1).url, '/api/gate/sec/ban');
    assert.deepEqual(posts.at(-1).body, { action: 'unban', ip: '203.0.113.55' });

    // Manual Ban input posts to /api/gate/sec/ban
    const banIn = dom.findAll(fwView, (n) => n.tagName === 'INPUT' && String(n.attrs?.placeholder || '').includes('要封禁的'))[0];
    const banBtn = dom.findAll(fwView, (n) => n.tagName === 'BUTTON' && dom.collectText(n) === '立即封禁')[0];
    banIn.value = '192.0.2.99';
    await banBtn.click();
    assert.equal(posts.at(-1).url, '/api/gate/sec/ban');
    assert.deepEqual(posts.at(-1).body, { action: 'ban', ip: '192.0.2.99', ttl_sec: 3600 });

    fwView._cleanup?.();
  } finally {
    dom.restore();
  }
});

test('FerroGate DDD line budgets (<=450 lines), zero circular imports, SSE/route wiring & clean copy gates', () => {
  // 1. Router & SSE topic contracts
  assert.deepEqual(NAV_DOMAINS.map((d) => d.menuId), ['M1', 'M3', 'M4', 'M2', 'M5', 'M6', 'M7', 'M10', 'M8', 'M9']);
  const routes = getAllCanonicalRoutes().map((r) => r.route);
  assert.ok(routes.includes('overview/topology') && routes.includes('services/gate'));
  assert.equal(resolveRouteTitle('overview', 'topology'), '实时拓扑画布');
  assert.deepEqual(ROUTE_TOPIC_MAP['overview/topology'], ['overview', 'clients', 'gate']);
  assert.deepEqual(ROUTE_TOPIC_MAP['services/gate'], []);
  assert.deepEqual(ROUTE_TOPIC_MAP['security/firewall'], ['firewall']);
  assert.equal(DELTA_PRIME_MAP['gate.delta'], '/api/gate/topology');
  assert.deepEqual(topicsForRoute({ domain: 'overview', subRoute: 'topology' }), ['overview', 'clients', 'gate']);
  const sse = createSseClient({ store: createStore() });
  assert.ok(sse.canonicalEvents.includes('gate.delta'));

  // 2. Strict <= 450 lines budget & clean copy on all new JS modules
  const newFiles = [
    'lib/topo-canvas.js',
    'lib/topo-inspector.js',
    'views/overview/topo-view.js',
    'views/overview/topo-graphs.js',
    'views/services/ferro-gate.js',
    'views/services/ferro-gate-proxy.js',
    'views/services/ferro-gate-acme.js',
    'views/services/ferro-gate-stun.js',
    'views/security/gate-sec.js',
  ];
  for (const rel of newFiles) {
    const src = fs.readFileSync(path.join(WEB_SRC, rel), 'utf8');
    const lines = src.split('\n').length;
    assert.ok(lines <= 450, `${rel} exceeds 450-line DDD ceiling (${lines} lines)`);
    assert.equal(/\binnerHTML\b/.test(src), false, `${rel} must not use innerHTML`);
    assert.equal(/\bGately\b/i.test(src), false, `${rel} must not mention competitor names`);
    assert.equal(/\/etc\/|\/run\/|\/usr\/sbin\//.test(src), false, `${rel} must not leak internal paths`);
    assert.equal(/\b(?:nft|iptables|openssl|curl)\b/.test(src), false, `${rel} must not leak CLI commands`);
    assert.equal(/\btxStatus\b|['"`]net_tx['"`]/.test(src), false, `${rel} must not violate Wave-3 tx contract`);
  }

  // 3. Zero circular static imports across ALL src/**/*.js
  const allJs = [];
  const walk = (dir) => {
    for (const ent of fs.readdirSync(dir, { withFileTypes: true })) {
      const full = path.join(dir, ent.name);
      if (ent.isDirectory()) walk(full);
      else if (ent.name.endsWith('.js')) allJs.push(full);
    }
  };
  walk(WEB_SRC);

  const graph = new Map();
  const importRe = /(?:import|export)\s+(?:[^'"]*?\s+from\s+)?['"](\.[^'"]+\.js)['"]/g;
  for (const f of allJs) {
    const src = fs.readFileSync(f, 'utf8');
    const deps = [];
    for (const m of src.matchAll(importRe)) {
      const target = path.resolve(path.dirname(f), m[1]);
      if (fs.existsSync(target)) deps.push(target);
    }
    graph.set(f, deps);
  }
  const state = new Map(); // 0=unvisited, 1=visiting, 2=done
  const cycles = [];
  const dfs = (node, stack) => {
    state.set(node, 1);
    for (const next of graph.get(node) || []) {
      const st = state.get(next) || 0;
      if (st === 1) {
        const idx = stack.indexOf(next);
        cycles.push([...stack.slice(idx), next].map((p) => path.relative(WEB_SRC, p)).join(' -> '));
      } else if (st === 0) {
        dfs(next, [...stack, next]);
      }
    }
    state.set(node, 2);
  };
  for (const f of allJs) {
    if (!state.get(f)) dfs(f, [f]);
  }
  assert.deepEqual(cycles, [], `Circular imports detected:\n${cycles.join('\n')}`);
});

test('Unified Whole-Home Hub (wireless/mesh & wireless/fttr): 3 segmented tabs, FTTR->Mesh 1-click linkage & non-FTTR gating', async () => {
  const { renderView: renderWirelessView } = await import('../../package/ferro/ferro-web/src/views/wireless/index.js');
  const dom = installMiniDom();
  try {
    const posts = [];
    const store = createStore({
      capabilities: { has_wifi: true, has_fttr: true },
      route: { domain: 'wireless', subRoute: 'mesh', hash: '#wireless/mesh' },
    });
    const ctx = {
      store,
      board: { model: 'G100S-17N3', capabilities: { has_wifi: true, has_fttr: true } },
      viewState: {},
      api: {
        isReplayMode: () => false,
        get: async (url) => {
          if (url === '/api/wireless/mesh') {
            return { enabled: false, running: false, role: 'controller', arch_mode: 'zmesh_hybrid', nodes: [], discovered: [], protocols: [] };
          }
          if (url === '/api/clients/list') return { clients: [] };
          if (url === '/api/wireless/fttr') {
            return {
              capabilities: { supported: true },
              configured_enabled: true,
              service_running: true,
              laser_on: true,
              olt_live: { running: true, laser_on: true, olt_tx_dbm: 3.52, online_count: 1, onus: [{ onu_id: 0, sn: '3930423942A6D88E', model: 'ZXEN G2760', online: true, state: 'OMCI_SYNCED', onu_rx_dbm: -14.23 }] },
            };
          }
          return {};
        },
        post: async (url, body) => { posts.push({ url, body }); return { ok: true, mesh_linked: true }; },
      },
    };

    const view = await renderWirelessView(ctx, 'mesh');
    const tabs = dom.findAll(view, (n) => n.attrs?.role === 'tab').map((t) => dom.collectText(t).trim());
    assert.deepEqual(tabs, ['组网拓扑', 'FTTR 光口与光衰', '同步与高级设置']);

    // FTTR online + Mesh stopped => prominent 1-click wireless linkage banner
    const txt = dom.collectText(view);
    assert.ok(txt.includes('检测到 1 台 FTTR 从光猫已通光'), 'must display 1-click FTTR->Mesh linkage banner');
    assert.ok(txt.includes('FTTR 光口 · 1/1 在线'), 'toolbar must show live FTTR optical pill');
    const linkBtn = dom.findAll(view, (n) => n.tagName === 'BUTTON' && dom.collectText(n).includes('一键开启无线协同'))[0];
    assert.ok(linkBtn, '1-click linkage button must exist');
    await linkBtn.click();
    assert.equal(posts.at(-1).url, '/api/wireless/mesh');
    assert.equal(posts.at(-1).body.enabled, true);
    assert.equal(posts.at(-1).body.fttr_auto_enroll, true);

    // Switch to Tab 3 (同步与高级设置)
    const setTab = dom.findAll(view, (n) => n.attrs?.role === 'tab' && dom.collectText(n).includes('同步与高级设置'))[0];
    await setTab.click();
    assert.ok(dom.collectText(view).includes('Mesh 引擎与无线同步') && dom.collectText(view).includes('高级无线同步策略'));
    view._cleanup?.();

    // Deep link wireless/fttr opens directly on FTTR tab
    const fttrView = await renderWirelessView(ctx, 'fttr');
    const activeFttrTab = dom.findAll(fttrView, (n) => n.attrs?.role === 'tab' && n.attrs['aria-selected'] === 'true')[0];
    assert.equal(dom.collectText(activeFttrTab).trim(), 'FTTR 光口与光衰');
    fttrView._cleanup?.();

    // Non-FTTR board hides FTTR tab automatically
    const noFttrStore = createStore({ capabilities: { has_wifi: true, has_fttr: false } });
    const noFttrView = await renderWirelessView({ ...ctx, store: noFttrStore, board: { model: 'BPI-R4', capabilities: { has_wifi: true, has_fttr: false } } }, 'mesh');
    const noFttrTabs = dom.findAll(noFttrView, (n) => n.attrs?.role === 'tab').map((t) => dom.collectText(t).trim());
    assert.deepEqual(noFttrTabs, ['组网拓扑', '同步与高级设置']);
    noFttrView._cleanup?.();
  } finally {
    dom.restore();
  }
});

test('L3 P1/P2 regressions: deep-link ?tab= on Mesh/Logs, SSE tab-yank survival on NAT/Gate & log row redaction', async () => {
  const dom = installMiniDom();
  const prevLoc = globalThis.location;
  const prevHist = globalThis.history;
  try {
    const { renderView: renderWirelessView } = await import('../../package/ferro/ferro-web/src/views/wireless/index.js');
    const { renderView: renderSystemView } = await import('../../package/ferro/ferro-web/src/views/system/index.js');
    const { renderNatView } = await import('../../package/ferro/ferro-web/src/views/security/nat.js');
    const { renderFerroGate } = await import('../../package/ferro/ferro-web/src/views/services/ferro-gate.js');

    globalThis.location = { hash: '#wireless/mesh?tab=fttr', pathname: '/', search: '' };
    globalThis.history = {
      replaceState: (_s, _t, url) => {
        const idx = String(url).indexOf('#');
        if (idx >= 0) globalThis.location.hash = String(url).slice(idx);
      },
    };

    const mkCtx = (initialRoute) => {
      const route = { ...initialRoute };
      const store = createStore({ route, capabilities: { has_wifi: true, has_fttr: true } });
      return {
        route,
        ctx: {
          store,
          sse: createSseClient('/api/events'),
          viewState: {},
          board: { model: 'G100S-17N3', capabilities: { has_wifi: true, has_fttr: true } },
          syncUrlTab: (tabId) => {
            const stRoute = store.getState().route;
            const base = String(stRoute.hash || '#').split('?')[0];
            stRoute.tab = tabId || undefined;
            stRoute.initialTab = tabId || undefined;
            stRoute.hash = tabId ? `${base}?tab=${tabId}` : base;
            globalThis.location.hash = stRoute.hash;
            return stRoute.hash;
          },
          api: {
            isReplayMode: () => false,
            get: async (url) => {
              if (url.includes('/wireless/mesh')) return { enabled: true, nodes: [], topology: [] };
              if (url.includes('/wireless/fttr')) return { enabled: true, configured_enabled: true, running: true, laser_on: true, sub_onts: [] };
              if (url.includes('/clients/list')) return { clients: [] };
              if (url.includes('/system/logs')) return { lines: ['[ok] boot ok', 'option password supersecret'] };
              if (url.includes('/system/processes')) return { processes: [{ pid: 1, cmd: 'init', rss_kb: 100 }] };
              if (url.includes('/security/nat')) return { redirects: [], dmz: { enabled: false } };
              if (url.includes('/gate/proxy')) return { global: { enabled: false }, listeners: [], sites: [] };
              if (url.includes('/gate/acme')) return { certs: [] };
              if (url.includes('/gate/stun')) return { rules: [] };
              if (url.includes('/services/ddns')) return { services: [] };
              return {};
            },
          },
        },
      };
    };

    // P1-1: #wireless/mesh?tab=fttr & ?tab=settings (even when subRoute === 'mesh')
    for (const [tabId, expectedLabel] of [['fttr', 'FTTR 光口与光衰'], ['settings', '同步与高级设置']]) {
      globalThis.location.hash = `#wireless/mesh?tab=${tabId}`;
      const { ctx } = mkCtx({ domain: 'wireless', subRoute: 'mesh', hash: `#wireless/mesh?tab=${tabId}`, tab: tabId, initialTab: tabId });
      const el = await renderWirelessView(ctx, 'mesh');
      const active = dom.findAll(el, (n) => n.attrs?.role === 'tab' && n.attrs['aria-selected'] === 'true')[0];
      assert.equal(dom.collectText(active).trim(), expectedLabel);
      el._cleanup?.();
    }

    // P1-2: #system/logs?tab=dmesg & ?tab=proc + P2-4 log row secret redaction
    {
      globalThis.location.hash = '#system/logs?tab=dmesg';
      const { ctx } = mkCtx({ domain: 'system', subRoute: 'logs', hash: '#system/logs?tab=dmesg', tab: 'dmesg', initialTab: 'dmesg' });
      const el = await renderSystemView(ctx, 'logs');
      const active = dom.findAll(el, (n) => n.attrs?.role === 'tab' && n.attrs['aria-selected'] === 'true')[0];
      assert.equal(dom.collectText(active).trim(), '内核运行日志');
      assert.ok(!dom.collectText(el).includes('supersecret'), 'log list row must sanitize secrets');
      el._cleanup?.();
    }
    {
      globalThis.location.hash = '#system/logs?tab=proc';
      const { ctx } = mkCtx({ domain: 'system', subRoute: 'logs', hash: '#system/logs?tab=proc', tab: 'proc', initialTab: 'proc' });
      const el = await renderSystemView(ctx, 'logs');
      const active = dom.findAll(el, (n) => n.attrs?.role === 'tab' && n.attrs['aria-selected'] === 'true')[0];
      assert.equal(dom.collectText(active).trim(), '运行进程');
      el._cleanup?.();
    }

    // P1-3: Deep-linked #security/nat?tab=ipv6 -> switch to DMZ -> SSE silent re-render stays on DMZ
    {
      globalThis.location.hash = '#security/nat?tab=ipv6';
      const { ctx } = mkCtx({ domain: 'security', subRoute: 'nat', hash: '#security/nat?tab=ipv6', tab: 'ipv6', initialTab: 'ipv6' });
      const el1 = await renderNatView(ctx, 'nat');
      const dmzBtn = dom.findAll(el1, (n) => n.attrs?.role === 'tab' && dom.collectText(n).includes('DMZ'))[0];
      assert.ok(dmzBtn);
      await dmzBtn.click();
      assert.equal(ctx.store.getState().route.tab, 'dmz');
      const el2 = await renderNatView(ctx, 'nat');
      const activeAfter = dom.findAll(el2, (n) => n.attrs?.role === 'tab' && n.attrs['aria-selected'] === 'true')[0];
      assert.ok(dom.collectText(activeAfter).includes('DMZ'));
      el1._cleanup?.();
      el2._cleanup?.();
    }

    // P1-3: Deep-linked #services/gate?tab=acme -> switch to STUN -> SSE silent re-render stays on STUN
    {
      globalThis.location.hash = '#services/gate?tab=acme';
      const { ctx } = mkCtx({ domain: 'services', subRoute: 'gate', hash: '#services/gate?tab=acme', tab: 'acme', initialTab: 'acme' });
      const vs = {};
      const el1 = await renderFerroGate(ctx, () => {}, vs);
      const stunBtn = dom.findAll(el1, (n) => n.attrs?.role === 'tab' && dom.collectText(n).includes('STUN'))[0];
      assert.ok(stunBtn);
      await stunBtn.click();
      assert.equal(ctx.store.getState().route.tab, 'stun');
      const el2 = await renderFerroGate(ctx, () => {}, vs);
      const activeAfter = dom.findAll(el2, (n) => n.attrs?.role === 'tab' && n.attrs['aria-selected'] === 'true')[0];
      assert.ok(dom.collectText(activeAfter).includes('STUN'));
      el1._cleanup?.();
      el2._cleanup?.();
    }
  } finally {
    globalThis.location = prevLoc;
    globalThis.history = prevHist;
    dom.restore();
  }
});

test('Topology hardware graph ratchet: online WAN6, XG-PON O5 ok, Wi-Fi routing, multicast filter, LAN-only ports & full-width CSS', () => {
  const g = buildHardwareGraph(
    {
      pon: { mode: 'xgpon', o_state: 'O5', registered: true, online: true, rx_dbm: -18.2, tx_dbm: 2.1 },
      wans: [
        { name: 'wan', proto: 'pppoe', device: 'pppoe-wan', up: true, ipv4: '116.228.142.87/32', rx_bps: 120_000_000, tx_bps: 20_000_000 },
        { name: 'wan6', proto: 'dhcpv6', device: 'pppoe-wan', up: true, ipv4: '', ipv6: '240e:390:1234::1/64', rx_bps: 0, tx_bps: 0 },
      ],
      npu: { hw_offload_pct: 92 },
      wifi: { enabled: true, mlo: true, stas: 4, ssid: 'FerroWiFi7' },
      lan_ports: [
        { id: 'pon', name: 'pon', role: 'pon', kind: 'pon', up: true, speed_mbps: 10000 },
        { id: 'wan', name: 'wan', role: 'wan', kind: 'rj45', up: true, speed_mbps: 2500 },
        { id: 'lan1', name: 'lan1', role: 'lan_or_wan', kind: 'rj45', up: true, speed_mbps: 2500 },
        { id: 'lan2', name: 'lan2', role: 'lan', kind: 'rj45', up: false, speed_mbps: 0 },
        { id: 'lan3', name: 'lan3', role: 'lan', kind: 'rj45', up: false, speed_mbps: 0 },
        { id: 'lan4', name: 'lan4', role: 'lan', kind: 'rj45', up: false, speed_mbps: 0 },
        { id: 'lan5', name: 'lan5', role: 'lan', kind: 'rj45', up: false, speed_mbps: 0 },
      ],
      clients_online: 8,
      top_clients: [
        // Multicast / link-local junk must be dropped
        { mac: '33:33:00:00:00:01', ip: 'ff02::1', hostname: '', wireless: false },
        { mac: '01:00:5e:00:00:fb', ip: '224.0.0.251', hostname: '', wireless: false },
        { mac: '00:e0:4c:76:11:99', ip: 'fe80::1', hostname: 'll-only', wireless: false },
        // 6 wired clients + 2 wireless clients (tests balanced selection so Wi-Fi never starves)
        { mac: '00:e0:4c:76:11:01', ip: '192.168.10.10', hostname: 'NAS-1', wireless: false },
        { mac: '00:e0:4c:76:11:02', ip: '192.168.10.11', hostname: 'PC-2', wireless: false },
        { mac: '00:e0:4c:76:11:03', ip: '192.168.10.12', hostname: 'PC-3', wireless: false },
        { mac: '00:e0:4c:76:11:04', ip: '192.168.10.13', hostname: 'PC-4', wireless: false },
        { mac: '00:e0:4c:76:11:05', ip: '192.168.10.14', hostname: 'PC-5', wireless: false },
        { mac: '00:e0:4c:76:11:06', ip: '192.168.10.15', hostname: 'PC-6', wireless: false },
        { mac: 'a2:bb:cc:dd:ee:01', ip: '192.168.10.101', hostname: 'iPhone-16', wireless: true },
        { mac: 'a2:bb:cc:dd:ee:02', ip: '192.168.10.102', hostname: 'iPad-Pro', wireless: true },
      ],
    },
    {}, [], { rx: [0], tx: [0] }, { has_pon: true, has_wifi: true, has_fttr: false }
  );

  // 1. Online WAN6 with global IPv6 (never offline, never fe80::)
  const wan6 = g.nodes.find((n) => n.id === 'wan-wan6');
  assert.ok(wan6, 'wan-wan6 node must render');
  assert.equal(wan6.badge, '在线');
  assert.equal(wan6.tone, 'ok');
  assert.ok(wan6.subtitle.includes('240e:390:1234::1/64'));
  assert.ok(!wan6.subtitle.includes('fe80:'));
  assert.ok(g.edges.some((e) => e.from === 'wan-wan6' && e.active === true && e.tone === 'ok'));

  // 2. XG-PON O5 renders green ok with O5 badge (never 等待注册)
  const ponNode = g.nodes.find((n) => n.id === 'hw-pon');
  assert.ok(ponNode);
  assert.equal(ponNode.badge, 'O5');
  assert.equal(ponNode.tone, 'ok');
  assert.ok(!JSON.stringify(ponNode).includes('等待注册'));

  // 3. Multicast / link-local filtered out; wireless clients route to hw-wifi even with 6 wired clients
  assert.ok(!g.nodes.some((n) => String(n.ip || '').includes('ff02::1') || String(n.ip || '').includes('224.0.0.251') || String(n.ip || '').includes('fe80::1')));
  const wifiEdges = g.edges.filter((e) => e.from === 'hw-wifi');
  assert.equal(wifiEdges.length, 2, 'both wireless clients must attach to hw-wifi');
  assert.ok(wifiEdges.some((e) => e.to === 'cli-a2:bb:cc:dd:ee:01'));
  assert.ok(wifiEdges.some((e) => e.to === 'cli-a2:bb:cc:dd:ee:02'));

  // 4. LAN switch backplane excludes pon and wan ports (shows 1/5 口, never PON)
  const lanNode = g.nodes.find((n) => n.id === 'hw-lan');
  assert.ok(lanNode);
  assert.equal(lanNode.badge, '1/5 口');
  assert.ok(!lanNode.subtitle.includes('PON'));
  assert.ok(!JSON.stringify(lanNode.details).includes('pon'));

  // 5. Full-width layout & zero control clipping CSS ratchet + <= 450 line budget
  const frameCss = fs.readFileSync(path.join(WEB_SRC, 'styles/shell/frame.css'), 'utf8');
  assert.equal(frameCss.includes('max-width: 1600px'), false, 'frame.css must not cap .view-host at max-width: 1600px');
  assert.match(frameCss, /\.view-host\s*\{[^}]*width:\s*100%;[^}]*max-width:\s*100%;/s);

  const gateCss = fs.readFileSync(path.join(WEB_SRC, 'styles/domains/gate.css'), 'utf8');
  assert.match(gateCss, /\.fg-topo-controls\s*\{[^}]*overflow:\s*hidden;/s);
  assert.match(gateCss, /\.fg-ctrl-hint\s*\{[^}]*min-width:\s*0;[^}]*text-overflow:\s*ellipsis;/s);

  for (const rel of ['lib/ui-format.js', 'views/overview/topo-graphs.js', 'styles/domains/gate.css', 'styles/shell/frame.css']) {
    const lines = fs.readFileSync(path.join(WEB_SRC, rel), 'utf8').split('\n').length;
    assert.ok(lines <= 450, `${rel} exceeds 450-line budget (${lines} lines)`);
  }
});
