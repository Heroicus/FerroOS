// SPDX-License-Identifier: GPL-2.0-only
// FerroOS OEM Parity Track 4 Frontend Verification Suite (node --test)
// Verifies LAN Security Guard (DHCP Snooping + ARP/DHCP/IGMP Flood Guard + Static ARP)
// and NAT ALG Toggle rendering, validation, live kernel capability badges, and firewall mount.

import test from 'node:test';
import assert from 'node:assert/strict';

import {
  ALG_ITEMS,
  LAN_GUARD_API,
  MAX_RATE_PPS,
  isValidPortName,
  parseTrustedPortsInput,
  normalizeLanGuardData,
  algCapabilityBadgeSpec,
  validateGuardForm,
  renderLanGuardCards,
} from '../../package/ferro/ferro-web/src/views/security/lan-guard.js';
import { renderView as renderSecurityView } from '../../package/ferro/ferro-web/src/views/security/index.js';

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
      focus() {},
      querySelector() { return null; },
      querySelectorAll() { return []; },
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

function makeMockCtx({ replay = false, getImpl, postImpl } = {}) {
  const toasts = [];
  const posts = [];
  const gets = [];
  return {
    toasts,
    posts,
    gets,
    viewState: {},
    store: {
      getState: () => ({ viewMode: replay ? 'replay' : 'live' }),
      toast(msg, tone) { toasts.push({ msg, tone }); },
      openModal() {},
      closeModal() {},
    },
    api: {
      isReplayMode: () => replay,
      async get(url) {
        gets.push(url);
        if (getImpl) return getImpl(url);
        return {};
      },
      async post(url, body) {
        posts.push({ url, body });
        if (postImpl) return postImpl(url, body);
        return { ok: true, message: 'ok' };
      },
    },
  };
}

const SAMPLE_RESPONSE = {
  dhcp_snooping_enabled: true,
  trusted_ports: ['lan1'],
  arp_guard_enabled: true,
  arp_rate_pps: 200,
  dhcp_rate_pps: 50,
  igmp_rate_pps: 30,
  static_arp_from_dhcp: true,
  alg: { ftp: true, sip: false, h323: false, pptp: true, rtsp: false, ipsec: true, l2tp: true },
  alg_capabilities: {
    ftp: { supported: true, state: 'loaded', mode: 'ct_helper', module: 'nf_conntrack_ftp', nat_loaded: true, active: true },
    sip: { supported: true, state: 'builtin', mode: 'ct_helper', module: 'nf_conntrack_sip', nat_loaded: true, active: false },
    h323: { supported: true, state: 'loadable', mode: 'ct_helper', module: 'nf_conntrack_h323', nat_loaded: false, active: false },
    pptp: { supported: true, state: 'loaded', mode: 'ct_helper', module: 'nf_conntrack_pptp', nat_loaded: true, active: true },
    rtsp: { supported: false, state: 'unsupported', mode: 'ct_helper', module: 'nf_conntrack_rtsp', nat_loaded: false, active: false },
    ipsec: { supported: true, state: 'passthrough', mode: 'passthrough', module: 'nf_tables', nat_loaded: true, active: true },
    l2tp: { supported: true, state: 'passthrough', mode: 'passthrough', module: 'nf_tables', nat_loaded: true, active: true },
  },
  capabilities: {
    bridge_nft_supported: true,
    bridge_meta_supported: true,
    arp_nft_supported: true,
    inet_nft_supported: true,
    active_guard_family: 'bridge',
    max_rate_pps: 10000,
  },
  lan_device: 'br-lan',
  available_ports: ['lan1', 'lan2', 'lan3', 'lan4'],
  static_arp_count: 3,
  static_arp_permanent_count: 2,
  warnings: [],
};

test('port name & trusted_ports parser enforces strict Linux interface safety', () => {
  for (const good of ['lan1', 'eth0', 'br-lan', 'lan5.100', 'phy0-ap0']) {
    assert.equal(isValidPortName(good), true, `expected valid: ${good}`);
  }
  for (const bad of ['', '-lan1', 'lan1;drop', 'lan 1', 'lan"1', 'lan..1', 'a'.repeat(16)]) {
    assert.equal(isValidPortName(bad), false, `expected invalid: ${bad}`);
  }
  assert.deepEqual(parseTrustedPortsInput('lan1, lan2， lan1  lan3'), ['lan1', 'lan2', 'lan3']);
  assert.deepEqual(parseTrustedPortsInput(''), []);
});

test('validateGuardForm accepts valid bounds and rejects invalid ports and rates', () => {
  const ok = validateGuardForm({
    dhcp_snooping_enabled: true,
    trusted_ports: 'lan1, lan2',
    arp_guard_enabled: true,
    arp_rate_pps: '0',
    dhcp_rate_pps: String(MAX_RATE_PPS),
    igmp_rate_pps: '45',
    static_arp_from_dhcp: true,
  });
  assert.equal(ok.ok, true);
  assert.deepEqual(ok.payload, {
    dhcp_snooping_enabled: true,
    trusted_ports: ['lan1', 'lan2'],
    arp_guard_enabled: true,
    arp_rate_pps: 0,
    dhcp_rate_pps: 10000,
    igmp_rate_pps: 45,
    static_arp_from_dhcp: true,
  });

  const badPort = validateGuardForm({ trusted_ports: 'lan1, bad;port', arp_rate_pps: 10, dhcp_rate_pps: 0, igmp_rate_pps: 0 });
  assert.equal(badPort.ok, false);
  assert.equal(badPort.field, 'trusted_ports');

  const badArp = validateGuardForm({ trusted_ports: '', arp_rate_pps: 10001, dhcp_rate_pps: 0, igmp_rate_pps: 0 });
  assert.equal(badArp.ok, false);
  assert.equal(badArp.field, 'arp_rate_pps');

  const negDhcp = validateGuardForm({ trusted_ports: '', arp_rate_pps: 0, dhcp_rate_pps: -1, igmp_rate_pps: 0 });
  assert.equal(negDhcp.ok, false);
  assert.equal(negDhcp.field, 'dhcp_rate_pps');

  const floatIgmp = validateGuardForm({ trusted_ports: '', arp_rate_pps: 0, dhcp_rate_pps: 0, igmp_rate_pps: '12.5' });
  assert.equal(floatIgmp.ok, false);
  assert.equal(floatIgmp.field, 'igmp_rate_pps');
});

test('normalizeLanGuardData and algCapabilityBadgeSpec handle empty and live kernel states honestly', () => {
  const empty = normalizeLanGuardData({});
  assert.equal(empty.dhcp_snooping_enabled, false);
  assert.deepEqual(empty.trusted_ports, []);
  assert.equal(empty.arp_rate_pps, 0);
  assert.equal(empty.alg.ftp, true);
  assert.equal(empty.alg.sip, false);
  assert.equal(Object.keys(empty.alg_capabilities).length, ALG_ITEMS.length);

  assert.deepEqual(algCapabilityBadgeSpec({ state: 'loaded' }), { tone: 'ok', text: '内核模块已加载' });
  assert.deepEqual(algCapabilityBadgeSpec({ state: 'builtin' }), { tone: 'ok', text: '内核原生内置' });
  assert.deepEqual(algCapabilityBadgeSpec({ state: 'loadable' }), { tone: 'info', text: '模块就绪（按需加载）' });
  assert.deepEqual(algCapabilityBadgeSpec({ state: 'passthrough' }), { tone: 'ok', text: '原生透传支持' });
  assert.deepEqual(algCapabilityBadgeSpec({ state: 'unsupported' }), { tone: 'warn', text: '内核未编译' });
  assert.deepEqual(algCapabilityBadgeSpec({ state: 'unknown' }), { tone: 'muted', text: '能力未上报' });
});

test('renderLanGuardCards renders both OEM parity cards, port pills, kernel badges, and posts validated payloads', async () => {
  const dom = installMiniDom();
  try {
    const ctx = makeMockCtx();
    let dirtyFlag = false;
    let reloads = 0;
    const el = renderLanGuardCards(ctx, SAMPLE_RESPONSE, {
      reload: async () => { reloads += 1; },
      onDirty: (d) => { dirtyFlag = d; },
    });

    const text = dom.collectText(el);
    assert.ok(text.includes('局域网安全防护'));
    assert.ok(text.includes('ALG 协议透传'));
    assert.equal(text.includes('桥接层 nftables'), false, 'must not leak raw bridge nftables jargon');
    assert.ok(text.includes('已生效 2 / 3 条绑定'));
    assert.ok(text.includes('内核模块已加载'));
    assert.ok(text.includes('内核原生内置'));
    assert.ok(text.includes('模块就绪（按需加载）'));
    assert.ok(text.includes('原生透传支持'));
    assert.ok(text.includes('当前固件未包含的协议模块（RTSP ALG）'), 'unsupported ALGs must fold into adv-disclosure');
    const rtspChk = dom.findAll(el, (n) => n.tagName === 'INPUT' && n.attrs['data-alg-key'] === 'rtsp')[0];
    assert.ok(rtspChk && rtspChk.disabled === true, 'unsupported RTSP ALG switch must stay disabled');

    // Click bridge port pill `lan2` to toggle it into trusted_ports
    const lan2Pill = dom.findAll(el, (n) => n.tagName === 'BUTTON' && dom.collectText(n).trim() === 'lan2')[0];
    assert.ok(lan2Pill, 'expected lan2 port pill');
    await lan2Pill.click();
    assert.equal(dirtyFlag, true);

    // Submit Guard card form
    const guardForm = dom.findAll(el, (n) => n.tagName === 'FORM' && n.attrs['data-ferro-form'] === 'lan-guard')[0];
    assert.ok(guardForm, 'expected lan-guard form');
    await guardForm.dispatch('submit');
    assert.equal(ctx.posts.length, 1);
    assert.equal(ctx.posts[0].url, LAN_GUARD_API);
    assert.deepEqual(ctx.posts[0].body, {
      dhcp_snooping_enabled: true,
      trusted_ports: ['lan1', 'lan2'],
      arp_guard_enabled: true,
      arp_rate_pps: 200,
      dhcp_rate_pps: 50,
      igmp_rate_pps: 30,
      static_arp_from_dhcp: true,
    });
    assert.equal(reloads, 1);
    assert.equal(dirtyFlag, false);

    // Toggle SIP on and IPsec off, then submit NAT ALG form
    const sipChk = dom.findAll(el, (n) => n.tagName === 'INPUT' && n.attrs['data-alg-key'] === 'sip')[0];
    const ipsecChk = dom.findAll(el, (n) => n.tagName === 'INPUT' && n.attrs['data-alg-key'] === 'ipsec')[0];
    assert.ok(sipChk && ipsecChk);
    sipChk.checked = true;
    ipsecChk.checked = false;
    const algForm = dom.findAll(el, (n) => n.tagName === 'FORM' && n.attrs['data-ferro-form'] === 'nat-alg')[0];
    await algForm.dispatch('submit');
    assert.equal(ctx.posts.length, 2);
    assert.deepEqual(ctx.posts[1].body, {
      alg: { ftp: true, sip: true, h323: false, pptp: true, rtsp: false, ipsec: false, l2tp: true },
    });
    assert.equal(reloads, 2);

    // Invalid rate prevents POST and displays warning toast
    const rateInputs = dom.findAll(guardForm, (n) => n.tagName === 'INPUT' && n.attrs.type === 'number');
    assert.equal(rateInputs.length, 3);
    rateInputs[0].value = '50000';
    await guardForm.dispatch('submit');
    assert.equal(ctx.posts.length, 2, 'must not POST when rate exceeds 10000');
    assert.ok(ctx.toasts.some((t) => t.tone === 'warn' && t.msg.includes('ARP')));
  } finally {
    dom.restore();
  }
});

test('replay mode disables all LAN Guard and NAT ALG controls and blocks writes', async () => {
  const dom = installMiniDom();
  try {
    const ctx = makeMockCtx({ replay: true });
    const el = renderLanGuardCards(ctx, SAMPLE_RESPONSE);
    const submitBtns = dom.findAll(el, (n) => n.tagName === 'BUTTON' && n.attrs.type === 'submit');
    assert.equal(submitBtns.length, 2);
    assert.ok(submitBtns.every((b) => b.disabled === true));

    const forms = dom.findAll(el, (n) => n.tagName === 'FORM');
    for (const f of forms) await f.dispatch('submit');
    assert.equal(ctx.posts.length, 0);
  } finally {
    dom.restore();
  }
});

test('security/firewall view mounts 3 symmetric tabs (Rules / LAN Guard / ALG) and degrades gracefully on API error', async () => {
  const dom = installMiniDom();
  try {
    const ctxOk = makeMockCtx({
      getImpl: async (url) => {
        if (url === '/api/security/firewall') {
          return { defaults: { input: 'ACCEPT', output: 'ACCEPT', forward: 'REJECT' }, zones: [], snat: [] };
        }
        if (url === '/api/security/rules') return { rules: [] };
        if (url === LAN_GUARD_API) return SAMPLE_RESPONSE;
        return {};
      },
    });
    const hostOk = await renderSecurityView(ctxOk, 'firewall');
    const topTabsOk = dom.findAll(hostOk, (n) => n.tagName === 'BUTTON' && n.attrs?.role === 'tab' && ['防火墙与规则', '局域网防私接与防风暴', 'ALG 协议透传'].includes(dom.collectText(n).trim()));
    assert.deepEqual(
      topTabsOk.map((b) => dom.collectText(b).trim()),
      ['防火墙与规则', '局域网防私接与防风暴', 'ALG 协议透传'],
      'security/firewall must render 3 symmetric top-level tabs'
    );
    assert.ok(ctxOk.gets.includes(LAN_GUARD_API));
    assert.ok(dom.collectText(hostOk).includes('全局安全防护与硬件加速策略'));

    await topTabsOk[1].click();
    assert.ok(dom.collectText(hostOk).includes('局域网安全防护'));

    await topTabsOk[2].click();
    assert.ok(dom.collectText(hostOk).includes('ALG 协议透传'));

    // If /api/security/lan-guard fails, firewall view still mounts cleanly with localized error card on languard/alg tabs
    const ctxErr = makeMockCtx({
      getImpl: async (url) => {
        if (url === '/api/security/firewall') return { defaults: {}, zones: [], snat: [] };
        if (url === '/api/security/rules') return { rules: [] };
        if (url === LAN_GUARD_API) throw new Error('backend offline');
        return {};
      },
    });
    const hostErr = await renderSecurityView(ctxErr, 'firewall');
    assert.ok(dom.collectText(hostErr).includes('全局安全防护与硬件加速策略'));
    const guardTabErr = dom.findAll(hostErr, (n) => n.tagName === 'BUTTON' && dom.collectText(n).trim() === '局域网防私接与防风暴')[0];
    assert.ok(guardTabErr);
    await guardTabErr.click();
    assert.ok(dom.collectText(hostErr).includes('局域网防护与协议透传加载失败'));
  } finally {
    dom.restore();
  }
});
