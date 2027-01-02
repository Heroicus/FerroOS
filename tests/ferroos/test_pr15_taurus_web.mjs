// SPDX-License-Identifier: GPL-2.0-only
// Regression tests for PR #15 (Realtek Taurus RTL9617C) Web UI fixes:
// 1. Overview thermal selector falls back to `home.pon.temp_c` when `thermal.optical_c` is null.
// 2. DHCP/LAN view accepts CIDR `lan.ipaddr` (`192.168.1.1/24`), derives netmask from prefix first,
//    handles bare IPv4 without netmask, and keeps fail-closed edit-lock when IPv4 is invalid/absent.

import test from 'node:test';
import assert from 'node:assert/strict';

import { extractSys } from '../../package/ferro/ferro-web/src/views/overview/sys-selectors.js';
import { renderDhcp } from '../../package/ferro/ferro-web/src/views/services/dhcp-lan.js';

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
      addEventListener(ev, fn) { (this.listeners[ev] ||= []).push(fn); },
      querySelector() { return null; },
      querySelectorAll() { return []; },
    };
  }
  globalThis.document = {
    createElement: (tag) => makeNode(tag),
    createElementNS: (_ns, tag) => makeNode(tag),
    createTextNode: (t) => ({ nodeType: 3, textContent: String(t ?? ''), children: [] }),
    createDocumentFragment: () => makeNode('FRAGMENT'),
  };
  return () => { globalThis.document = prevDoc; };
}

function collectText(node) {
  if (!node) return '';
  if (node.nodeType === 3) return String(node.textContent || '');
  const parts = [];
  if (node.textContent) parts.push(String(node.textContent));
  for (const ch of (node.children || [])) parts.push(collectText(ch));
  return parts.join(' ');
}

function makeDhcpCtx(responses) {
  let activeModal = null;
  return {
    get activeModal() { return activeModal; },
    api: {
      async get(url) {
        if (!(url in responses)) throw new Error(`unexpected GET ${url}`);
        const val = responses[url];
        if (val instanceof Error) throw val;
        return val;
      },
      async post() { return { ok: true }; },
    },
    store: {
      get: () => ({ role: 'admin', authenticated: true, board_capabilities: {} }),
      isWriteAllowed: () => true,
      canWrite: () => true,
      toast: () => {},
      openModal: (m) => { activeModal = m; },
      closeModal: () => { activeModal = null; },
      navigate: () => {},
    },
  };
}

test('PR #15 sys-selectors: extractSys optical temperature falls back to home.pon.temp_c', () => {
  // Taurus case: thermal.optical_c is null, home.pon.temp_c carries transceiver temperature
  const taurus = extractSys({
    home: {
      thermal: { soc_c: 52.3, wifi5_c: null, wifi24_c: null, optical_c: null },
      pon: { present: true, temp_c: 31.9 },
    },
  });
  assert.equal(taurus.therms[3], 31.9);

  // Valid thermal.optical_c takes precedence over home.pon.temp_c (including 0 C)
  const zteZero = extractSys({
    home: {
      thermal: { soc_c: 48.0, optical_c: 0 },
      pon: { present: true, temp_c: 39.5 },
    },
  });
  assert.equal(zteZero.therms[3], 0);

  const zteValid = extractSys({
    home: {
      thermal: { soc_c: 48.0, optical_c: 45.5 },
      pon: { present: true, temp_c: 31.9 },
    },
  });
  assert.equal(zteValid.therms[3], 45.5);

  // Neither present -> undefined/null
  const empty = extractSys({
    home: {
      thermal: { soc_c: 40.0, optical_c: null },
      pon: { present: false, temp_c: null },
    },
  });
  assert.equal(empty.therms[3], null);
});

test('PR #15 dhcp-lan: normalises CIDR lan.ipaddr, derives netmask from prefix, and preserves fail-closed lock', async () => {
  const restore = installMiniDom();
  try {
    // 1. CIDR /24 with conflicting stale netmask: CIDR prefix wins over stale netmask
    const cCidr = makeDhcpCtx({
      '/api/services/dhcp': { lan_ip: '192.168.1.1', pools: [{ name: 'lan', interface: 'lan', start: '100', limit: '150' }], leases: [], static_leases: [], neighbors: [] },
      '/api/services/lan': { ipaddr: '192.168.1.1/24', netmask: '255.255.0.0', ip6assign: '60' },
      '/api/services/routes': { routes: [], static_routes: [] },
      '/api/wan/interfaces': { interfaces: [] },
    });
    const viewCidr = await renderDhcp(cCidr, () => {}, { dhcpTab: 'lan' });
    const txtCidr = collectText(viewCidr);
    assert.ok(!txtCidr.includes('读取失败'), `CIDR lan.ipaddr must not lock LAN card: ${txtCidr}`);
    assert.ok(txtCidr.includes('192.168.1.1/24'), `must display 192.168.1.1/24: ${txtCidr}`);
    assert.ok(txtCidr.includes('255.255.255.0'), `CIDR prefix /24 must win over stale mask: ${txtCidr}`);

    // 2. Non-/24 CIDR (/16) derives 255.255.0.0
    const c16 = makeDhcpCtx({
      '/api/services/dhcp': { lan_ip: '10.20.30.1', pools: [{ name: 'lan', interface: 'lan', start: '100', limit: '150' }], leases: [], static_leases: [], neighbors: [] },
      '/api/services/lan': { ipaddr: '10.20.30.1/16', netmask: '', ip6assign: '' },
      '/api/services/routes': { routes: [], static_routes: [] },
      '/api/wan/interfaces': { interfaces: [] },
    });
    const view16 = await renderDhcp(c16, () => {}, { dhcpTab: 'lan' });
    const txt16 = collectText(view16);
    assert.ok(!txt16.includes('读取失败'), txt16);
    assert.ok(txt16.includes('10.20.30.1/16'), txt16);
    assert.ok(txt16.includes('255.255.0.0'), txt16);

    // 3. Bare host IP without netmask stays editable and falls back to 255.255.255.0
    const cBare = makeDhcpCtx({
      '/api/services/dhcp': { lan_ip: '10.20.30.1', pools: [{ name: 'lan', interface: 'lan', start: '100', limit: '150' }], leases: [], static_leases: [], neighbors: [] },
      '/api/services/lan': { ipaddr: '10.20.30.1', netmask: '', ip6assign: '' },
      '/api/services/routes': { routes: [], static_routes: [] },
      '/api/wan/interfaces': { interfaces: [] },
    });
    const viewBare = await renderDhcp(cBare, () => {}, { dhcpTab: 'lan' });
    const txtBare = collectText(viewBare);
    assert.ok(!txtBare.includes('读取失败'), txtBare);
    assert.ok(txtBare.includes('10.20.30.1'), txtBare);
    assert.ok(txtBare.includes('255.255.255.0'), txtBare);

    // 4. Absent/invalid ipaddr must still lock the LAN editor ("读取失败")
    const cEmpty = makeDhcpCtx({
      '/api/services/dhcp': { lan_ip: '192.168.10.1', pools: [], leases: [], static_leases: [], neighbors: [] },
      '/api/services/lan': { ipaddr: '', netmask: '' },
      '/api/services/routes': { routes: [], static_routes: [] },
      '/api/wan/interfaces': { interfaces: [] },
    });
    const viewEmpty = await renderDhcp(cEmpty, () => {}, { dhcpTab: 'lan' });
    const txtEmpty = collectText(viewEmpty);
    assert.ok(txtEmpty.includes('读取失败'), `empty ipaddr must keep edit-lock: ${txtEmpty}`);
  } finally {
    restore();
  }
});
