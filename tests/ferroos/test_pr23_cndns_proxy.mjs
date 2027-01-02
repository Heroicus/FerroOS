// SPDX-License-Identifier: GPL-2.0-only
// Regression tests for PR #23 (multi-IP cn_dns & validIpv6), Issue #25 (direct_offload GeoIP status/UI),
// Issue #26 (proxy DNS fail-open banner), and Issue #24 (Tailscale kernel vs userspace UI guidance).

import test from 'node:test';
import assert from 'node:assert/strict';

import { validIpv6 } from '../../package/ferro/ferro-web/src/views/security/common.js';
import { openIpsecGwModal } from '../../package/ferro/ferro-web/src/views/security/ipsec-card.js';
import { renderNpuProxySection } from '../../package/ferro/ferro-web/src/views/security/npu-proxy-card.js';
import {
  buildEnginesCard,
  formatDirectOffloadChipState,
  openProxyDrawer,
} from '../../package/ferro/ferro-web/src/views/security/proxy-card.js';
import { openAppConfigModal } from '../../package/ferro/ferro-web/src/views/system/app-store-modals.js';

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
        const list = this.listeners[ev] || [];
        for (const fn of list) {
          await fn({ target: this, currentTarget: this, preventDefault() {}, stopPropagation() {}, ...eventObj });
        }
      },
      click() { return this.dispatch('click'); },
      focus() {},
    };
    return node;
  }
  globalThis.document = {
    createElement: makeNode,
    createElementNS(_ns, tag) { return makeNode(tag); },
    createTextNode(t) { return { nodeType: 3, textContent: String(t), children: [] }; },
    createDocumentFragment() {
      return { nodeType: 11, children: [], appendChild(c) { this.children.push(c); return c; } };
    },
  };
  return () => { globalThis.document = prevDoc; };
}

function collectText(node) {
  if (!node) return '';
  if (typeof node === 'string') return node;
  if (node.nodeType === 3) return node.textContent || '';
  const own = node.textContent && (!node.children || node.children.length === 0) ? node.textContent : '';
  return [own, ...(node.children || []).map(collectText)].filter(Boolean).join(' ');
}

function findNodes(node, pred, out = []) {
  if (!node || typeof node !== 'object') return out;
  if (pred(node)) out.push(node);
  for (const c of node.children || []) findNodes(c, pred, out);
  return out;
}

test('security/common: validIpv6 accepts embedded IPv4 tails with strict group-count validation', () => {
  // The two notations denote the same address; both must be accepted (parity with Rust IpAddr::from_str).
  assert.equal(validIpv6('2001:4860:4860::8888'), true, 'pure-hex form must stay valid');
  assert.equal(validIpv6('2001:4860:4860::0.0.136.136'), true, 'dotted-tail form must be accepted');
  // Other legal embedded-IPv4 shapes.
  assert.equal(validIpv6('::ffff:1.2.3.4'), true, 'IPv4-mapped form');
  assert.equal(validIpv6('::1.2.3.4'), true, 'IPv4-compatible form');
  assert.equal(validIpv6('64:ff9b::1.2.3.4'), true, 'NAT64 well-known prefix');
  assert.equal(validIpv6('1:2:3:4:5:6:1.2.3.4'), true, 'six hex groups + tail == exactly 8 groups');
  // Group-count violations must stay rejected.
  assert.equal(validIpv6('1:2:3:4:5:6:7:1.2.3.4'), false, 'seven hex groups + tail == 9 groups');
  assert.equal(validIpv6('1:2:3:4:5:6::1.2.3.4'), false, '::-compressed run must not make 8+ groups');
  // Malformed tails / non-terminal tails.
  assert.equal(validIpv6('::999.1.1.1'), false, 'tail octet > 255');
  assert.equal(validIpv6('::1.2.3.999'), false, 'last tail octet > 255');
  assert.equal(validIpv6('1.2.3.4'), false, 'plain IPv4 is not IPv6');
  assert.equal(validIpv6('::1.2.3.4:56'), false, 'junk after the tail');
  assert.equal(validIpv6('2001:db8::1234:5678:9.10.11.12:13'), false, 'tail must be terminal');
  // Pure-hex regressions unchanged.
  assert.equal(validIpv6('::1'), true, 'loopback');
  assert.equal(validIpv6('fe80::'), true, 'link-local prefix');
  assert.equal(validIpv6('::'), true, 'all-zeros');
  assert.equal(validIpv6('1:2:3:4:5:6:7:8'), true, 'full 8 groups');
  assert.equal(validIpv6('1:2:3:4:5:6:7:8:9'), false, 'nine hex groups');
  assert.equal(validIpv6('1:2:3:4:5:6:7'), false, 'seven hex groups without ::');
  assert.equal(validIpv6('12345::'), false, 'group longer than 4 hexits');
});

test('ipsec-card & npu-proxy-card: cn_dns supports multi-IP IPv4/IPv6 lists and rejects invalid input', async () => {
  const restore = installMiniDom();
  try {
    const posts = [];
    const toasts = [];
    let modal = null;
    const ctx = {
      api: {
        async post(url, body) {
          posts.push({ url, body });
          return { ok: true };
        },
      },
      store: {
        getState: () => ({ mode: 'live' }),
        openModal(title, body, foot) { modal = { title, body, foot }; },
        closeModal() { modal = null; },
        toast(msg, tone) { toasts.push({ msg, tone }); },
      },
    };

    // 1. IPsec modal accepts array cn_dns -> joins with ", ", submits space/comma IPv4+IPv6, rejects invalid token
    openIpsecGwModal(ctx, {
      remote_v4: '198.51.100.10',
      local_v4: '10.250.0.2/30',
      cn_dns: ['223.5.5.5', '2400:3200::1'],
      overseas_dns: '1.1.1.1 8.8.8.8',
    }, async () => {});
    assert.ok(modal);
    const ipsecInputs = findNodes(modal.body, (n) => n.tagName === 'INPUT');
    const cnInput = ipsecInputs.find((n) => n.value === '223.5.5.5, 2400:3200::1');
    assert.ok(cnInput, 'cn_dns array must render joined in modal');

    const saveBtn = findNodes(modal.foot, (n) => n.tagName === 'BUTTON' && collectText(n).includes('保存配置'))[0];
    assert.ok(saveBtn);

    // Invalid entry warns and does NOT post
    cnInput.value = '223.5.5.5, not-an-ip';
    await saveBtn.click();
    assert.equal(posts.length, 0);
    assert.ok(toasts.some((t) => t.msg.includes('IPv4/IPv6')));

    // Valid multi-IP IPv4 + embedded-IPv4 IPv6 posts cleanly
    cnInput.value = '223.5.5.5, 119.29.29.29 2001:4860:4860::0.0.136.136';
    await saveBtn.click();
    assert.equal(posts.length, 1);
    assert.equal(posts[0].body.cn_dns, '223.5.5.5, 119.29.29.29 2001:4860:4860::0.0.136.136');

    // 2. NPU proxy modal accepts multi-IP IPv4/IPv6 cn_dns and rejects malformed entry
    const card = renderNpuProxySection(ctx, {
      installed: true,
      enabled: false,
      carrier: 'fou',
      server_v4: '203.0.113.55',
      udp_port: 51820,
      ctrl_port: 51821,
      cn_dns: ['223.5.5.5', '119.29.29.29'],
    }, async () => {}, null);
    const editBtn = findNodes(card, (n) => n.tagName === 'BUTTON' && collectText(n).includes('节点配置'))[0];
    assert.ok(editBtn);
    await editBtn.click();
    assert.ok(modal);
    const npuInputs = findNodes(modal.body, (n) => n.tagName === 'INPUT');
    const npuCn = npuInputs.find((n) => n.value === '223.5.5.5, 119.29.29.29');
    assert.ok(npuCn, 'npu-proxy cn_dns array must render joined');
    const npuSave = findNodes(modal.foot, (n) => n.tagName === 'BUTTON' && collectText(n).includes('保存配置'))[0];

    npuCn.value = '223.5.5.5 bad_dns';
    await npuSave.click();
    assert.equal(posts.length, 1, 'invalid npu cn_dns must not submit');

    npuCn.value = '223.5.5.5, 2400:3200::1';
    await npuSave.click();
    assert.equal(posts.length, 2);
    assert.equal(posts[1].body.cn_dns, '223.5.5.5, 2400:3200::1');
  } finally {
    restore();
  }
});

test('proxy-card: Issue #25 geoip_cn empty/updating/ready status & Issue #26 dns_failopen banner', async () => {
  const restore = installMiniDom();
  try {
    // 1. Chip state helper distinguishes placeholder vs updating vs ready
    assert.equal(formatDirectOffloadChipState({ mode: 'tproxy', direct_offload: false }), null);
    assert.equal(formatDirectOffloadChipState({ mode: 'tun', direct_offload: true }), null);

    const emptyChip = formatDirectOffloadChipState({
      mode: 'tproxy',
      direct_offload: true,
      geoip_cn_count: 0,
      geoip_cn_ready: false,
      geoip_cn_updating: false,
    });
    assert.equal(emptyChip.cls, 'sec-chip is-warn');
    assert.ok(emptyChip.text.includes('空占位'));

    const updatingChip = formatDirectOffloadChipState({
      mode: 'tproxy',
      direct_offload: true,
      geoip_cn_count: 0,
      geoip_cn_ready: false,
      geoip_cn_updating: true,
    });
    assert.ok(updatingChip.text.includes('拉取中'));

    const readyChip = formatDirectOffloadChipState({
      mode: 'tproxy',
      direct_offload: true,
      geoip_cn_count: 7456,
      geoip_cn_ready: true,
      geoip_cn_updating: false,
    });
    assert.equal(readyChip.cls, 'sec-chip is-ok');
    assert.ok(readyChip.text.includes('7456'));

    // 2. Engine card displays warning chip when geoip_cn is empty placeholder
    const posts = [];
    let drawer = null;
    const ctx = {
      api: {
        async get() {
          return {
            installed: true,
            running: true,
            enabled: true,
            mode: 'tproxy',
            tproxy_port: 7893,
            webui_port: 9090,
            direct_offload: true,
            direct_cidrs_v4: [],
            direct_cidrs_v6: [],
            geoip_cn_count: 0,
            geoip_cn_ready: false,
            geoip_cn_updating: false,
            geoip_cn_error: '',
            dns_failopen_active: true,
            config_content: 'mode: rule\n',
          };
        },
        async post(url, body) {
          posts.push({ url, body });
          return { ok: true, message: '已在后台开始拉取国内 IP 段规则库' };
        },
      },
      store: {
        getState: () => ({ mode: 'live', drawer }),
        openDrawer(title, content) { drawer = { title, content }; },
        closeDrawer() { drawer = null; },
        toast() {},
      },
    };

    const card = buildEnginesCard(ctx, [{
      id: 'mihomo',
      installed: true,
      running: true,
      mode: 'tproxy',
      tproxy_port: 7893,
      direct_offload: true,
      geoip_cn_count: 0,
      geoip_cn_ready: false,
      geoip_cn_updating: false,
    }], async () => {});
    assert.ok(collectText(card).includes('IP库空占位 (0)'));

    // 3. Drawer shows placeholder warning, DNS fail-open info banner, and triggers update_geoip_cn on click
    await openProxyDrawer(
      ctx,
      { id: 'mihomo', t: 'Mihomo', dt: 7893, dw: 9090, wu: 1, rec: 1 },
      async () => {},
    );
    assert.ok(drawer);
    const txt = collectText(drawer.content);
    assert.ok(txt.includes('国内 IP 段规则库默认空占位'), txt);
    assert.ok(txt.includes('DNS 已自动切换直连防断网'), txt);
    const fetchBtn = findNodes(drawer.content, (n) => n.tagName === 'BUTTON' && collectText(n).includes('立即拉取 IP 库'))[0];
    assert.ok(fetchBtn, 'must render manual GeoIP fetch button');
    await fetchBtn.click();
    assert.equal(posts.length, 1);
    assert.equal(posts[0].body.action, 'update_geoip_cn');
    assert.equal(posts[0].body.app, 'mihomo');
  } finally {
    restore();
  }
});

test('app-store-modals: Issue #24 Tailscale modal explains kernel vs userspace mode and warns on netfilter-mode=on', async () => {
  const restore = installMiniDom();
  try {
    let modal = null;
    const renderTailscaleModal = async (payload) => {
      const ctx = {
        api: {
          async get() { return payload; },
          async post() { return { ok: true }; },
        },
        store: {
          openModal(title, body, foot) { modal = { title, body, foot }; },
          closeModal() { modal = null; },
          toast() {},
        },
      };
      openAppConfigModal(ctx, { appId: 'tailscale', zh_name: 'Tailscale 异地组网', running: true }, {
        locked: false,
        reload: async () => {},
        confirmRemove: () => {},
        trackBusy: (fn) => fn(),
        stk: (gap, ...kids) => {
          const el = document.createElement('div');
          for (const k of kids) if (k) el.appendChild(k);
          return el;
        },
        row: (gap, ...kids) => {
          const el = document.createElement('div');
          for (const k of kids) if (k) el.appendChild(k);
          return el;
        },
        hd: (...kids) => {
          const el = document.createElement('div');
          for (const k of kids) if (k) el.appendChild(k);
          return el;
        },
        dBtn: (lbl, cls, fn) => {
          const b = document.createElement('button');
          b.textContent = lbl;
          b.addEventListener('click', fn);
          return b;
        },
      });
      await new Promise((r) => setTimeout(r, 0));
      return modal;
    };

    // 1. Kernel mode + active mihomo TPROXY -> shows pref 1000 coexistence guidance & warns when switching netfilter-mode=on
    const mKernel = await renderTailscaleModal({
      app: 'tailscale',
      installed: true,
      running: true,
      online: true,
      tailscale_ip: '100.64.0.10',
      netfilter_mode: 'off',
      userspace_mode: false,
      tproxy_active: true,
      tproxy_app: 'mihomo',
      peers: [],
    });
    const kernelText = collectText(mKernel.body);
    assert.ok(kernelText.includes('内核网卡模式'), kernelText);
    assert.ok(kernelText.includes('pref 1000'), kernelText);
    assert.ok(kernelText.includes('0x40000/0x80000'), kernelText);

    const nfSel = findNodes(mKernel.body, (n) => n.tagName === 'SELECT')[0];
    assert.ok(nfSel);
    nfSel.value = 'on';
    await nfSel.dispatch('change');
    const warnText = collectText(mKernel.body);
    assert.ok(warnText.includes('高风险：Tailscale 自管防火墙规则可能与透明代理冲突'), warnText);

    // 2. Userspace mode -> clearly documents that Exit Node traffic bypasses Mihomo/TPROXY rules
    const mUser = await renderTailscaleModal({
      app: 'tailscale',
      installed: true,
      running: true,
      online: true,
      tailscale_ip: '100.64.0.11',
      netfilter_mode: 'off',
      userspace_mode: true,
      tproxy_active: true,
      tproxy_app: 'mihomo',
      peers: [],
    });
    const userText = collectText(mUser.body);
    assert.ok(userText.includes('Userspace 用户态'), userText);
    assert.ok(userText.includes('不进入 Mihomo / TPROXY 分流规则判定'), userText);
  } finally {
    restore();
  }
});
