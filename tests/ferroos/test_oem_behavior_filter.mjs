// SPDX-License-Identifier: GPL-2.0-only
// OEM Parity Track 8 — Behavior Filter Frontend Verification Suite (node --test)

import test from 'node:test';
import assert from 'node:assert/strict';

import {
  sanitizeDomainInput,
  normalizeMacInput,
  validateTupleRuleInput,
  createBehaviorFilterPanel,
  mountBehaviorFilterPanel,
} from '../../package/ferro/ferro-web/src/views/clients/behavior-filter.js';
import { renderView as renderClientsView } from '../../package/ferro/ferro-web/src/views/clients/index.js';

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
  function findAll(root, pred, out = []) {
    if (!root || typeof root !== 'object') return out;
    if (pred(root)) out.push(root);
    for (const c of root.children || []) findAll(c, pred, out);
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

function makeMockCtx({ initial, viewMode = 'live', clients = [] } = {}) {
  const posts = [];
  const toasts = [];
  let state = structuredClone(initial || {
    ok: true,
    url_filter: {
      enabled: false,
      mode: 'blacklist',
      domains: ['ads.example.com'],
      max_domains: 128,
      exempt_domains: ['lan', 'localhost', 'ntp.aliyun.com'],
    },
    mac_filter: {
      enabled: false,
      mode: 'blacklist',
      macs: [],
      max_macs: 128,
    },
    tuple_rules: [
      {
        id: 'r1',
        name: 'Block Telnet',
        enabled: true,
        src_ip: '192.168.10.0/24',
        dst_ip: '',
        proto: 'tcp',
        dst_port: '23',
        action: 'drop',
      },
    ],
    max_tuple_rules: 64,
    client_limit: {
      enabled: false,
      max_clients: 150,
      effective_limit: 150,
      dhcp_start: 100,
      dhcp_limit: 150,
      max_available: 154,
      clamped: false,
    },
    runtime: {
      nft_active: true,
      dnsmasq_active: false,
      anti_lockout_forward_only: true,
    },
  });

  const ctx = {
    posts,
    toasts,
    api: {
      isReplayMode: () => viewMode === 'replay',
      async get(url) {
        if (url === '/api/clients/behavior-filter') return structuredClone(state);
        if (url === '/api/clients/list') return { clients, counts: { online: clients.length } };
        if (url === '/api/traffic/limits') return { slots: [], used: 0, max: 32 };
        if (url === '/api/clients/groups') return { groups: [], notes: {} };
        if (url === '/api/traffic/ikuai') return { conn_limits: [], schedules: [], app_policies: [], builtin_apps: [], custom_apps: [], connlimit_kmod_ready: true, nft_active: false };
        if (url === '/api/clients/policy') return { policies: [] };
        throw new Error(`unexpected GET ${url}`);
      },
      async post(url, body) {
        posts.push({ url, body: structuredClone(body) });
        if (url === '/api/clients/behavior-filter') {
          if (body.url_filter) state.url_filter = { ...state.url_filter, ...body.url_filter };
          if (body.mac_filter) state.mac_filter = { ...state.mac_filter, ...body.mac_filter };
          if (body.tuple_rules) {
            state.tuple_rules = body.tuple_rules.map((r, i) => ({ id: r.id || `tr_${i + 1}`, ...r }));
          }
          if (body.client_limit) {
            const maxAvail = Math.max(1, 254 - state.client_limit.dhcp_start);
            const eff = Math.min(Math.max(1, body.client_limit.max_clients), maxAvail);
            state.client_limit = {
              ...state.client_limit,
              enabled: Boolean(body.client_limit.enabled),
              max_clients: body.client_limit.max_clients,
              effective_limit: eff,
              dhcp_limit: body.client_limit.enabled ? eff : 150,
              max_available: maxAvail,
              clamped: eff !== body.client_limit.max_clients,
            };
          }
          return structuredClone(state);
        }
        throw new Error(`unexpected POST ${url}`);
      },
    },
    store: {
      getState: () => ({ viewMode, overview: {}, route: { domain: 'clients', subRoute: 'policy' } }),
      toast: (msg, tone) => toasts.push({ msg, tone }),
      navigate: () => {},
      subscribe: () => () => {},
    },
  };
  return ctx;
}

test('pure validators sanitize URLs/domains, normalize MACs, and reject injection payloads', () => {
  assert.deepEqual(sanitizeDomainInput('https://WWW.Example.COM:8443/path?a=1#h'), { domain: 'www.example.com' });
  assert.deepEqual(sanitizeDomainInput('*.ads.tracker.net.'), { domain: 'ads.tracker.net' });
  assert.ok(sanitizeDomainInput('evil.com; rm -rf /').error);
  assert.ok(sanitizeDomainInput('evil.com\naddress=/a/1.2.3.4').error);
  assert.ok(sanitizeDomainInput('192.168.1.1').error);
  assert.ok(sanitizeDomainInput('ftp://files.example.com').error);

  assert.deepEqual(normalizeMacInput('02-aa-bb-cc-dd-ee'), { mac: '02:AA:BB:CC:DD:EE' });
  assert.ok(normalizeMacInput('00:00:00:00:00:00').error);
  assert.ok(normalizeMacInput('FF:FF:FF:FF:FF:FF').error);
  assert.ok(normalizeMacInput('01:00:5E:00:00:01').error);
  assert.ok(normalizeMacInput('AA-BB:CC-DD:EE-FF').error);

  assert.ok(validateTupleRuleInput({ src_ip: '192.168.10.1', dst_ip: '2001:db8::1', proto: 'tcp', action: 'drop' }).error);
  assert.ok(validateTupleRuleInput({ src_ip: '192.168.10.1', proto: 'icmp', dst_port: '80', action: 'drop' }).error);
  assert.ok(validateTupleRuleInput({ src_ip: '', dst_ip: '', proto: 'any', dst_port: '', action: 'drop' }).error);
  assert.deepEqual(
    validateTupleRuleInput({ name: 'Deny SSH', src_ip: '192.168.10.0/24', dst_ip: '', proto: 'tcp', dst_port: '22', action: 'drop' }).rule,
    { name: 'Deny SSH', enabled: true, src_ip: '192.168.10.0/24', dst_ip: '', proto: 'tcp', dst_port: '22', action: 'drop' }
  );
});

test('URL filter panel adds sanitized domains and submits POST /api/clients/behavior-filter', async () => {
  const dom = installMiniDom();
  try {
    const ctx = makeMockCtx();
    const panel = createBehaviorFilterPanel(ctx, []);
    await panel.ready;

    const inputs = dom.findAll(panel.root, (n) => n.tagName === 'INPUT' && !n.attrs.type);
    assert.ok(inputs.length >= 1, 'domain input should exist');
    inputs[0].value = 'https://Tracker.Example.Org/pixel.gif';
    await inputs[0].dispatch('input');

    const addBtn = dom.findAll(panel.root, (n) => n.tagName === 'BUTTON' && dom.collectText(n).includes('+ 添加'))[0];
    assert.ok(addBtn);
    await addBtn.click();

    const sw = dom.findAll(panel.root, (n) => n.tagName === 'INPUT' && n.attrs.type === 'checkbox')[0];
    sw.checked = true;
    await sw.dispatch('change');

    const saveBtn = dom.findAll(panel.root, (n) => n.tagName === 'BUTTON' && dom.collectText(n).includes('保存并应用'))[0];
    await saveBtn.click();

    assert.equal(ctx.posts.length, 1);
    assert.equal(ctx.posts[0].url, '/api/clients/behavior-filter');
    assert.deepEqual(ctx.posts[0].body.url_filter, {
      enabled: true,
      mode: 'blacklist',
      domains: ['ads.example.com', 'tracker.example.org'],
    });
  } finally {
    dom.restore();
  }
});

test('MAC panel supports one-click online client selection and shows anti-lockout notice', async () => {
  const dom = installMiniDom();
  try {
    const online = [
      { mac: '02:11:22:33:44:55', ip: '192.168.10.50', display_name: 'iPhone-16', online: true },
      { mac: '02:AA:BB:CC:DD:EE', ip: '192.168.10.60', display_name: 'MacBook', online: true },
    ];
    const ctx = makeMockCtx({ clients: online });
    const panel = createBehaviorFilterPanel(ctx, online);
    await panel.ready;
    panel.setTab('mac');

    const txt = dom.collectText(panel.root);
    assert.ok(txt.includes('防自锁保护'), 'anti-lockout notice must be visible');
    assert.ok(txt.includes('iPhone-16'), 'online client pill should render');

    const pill = dom.findAll(panel.root, (n) => n.tagName === 'BUTTON' && n.attrs['data-mac'] === '02:11:22:33:44:55')[0];
    assert.ok(pill);
    await pill.click();

    const sw = dom.findAll(panel.root, (n) => n.tagName === 'INPUT' && n.attrs.type === 'checkbox')[0];
    sw.checked = true;
    await sw.dispatch('change');

    const saveBtn = dom.findAll(panel.root, (n) => n.tagName === 'BUTTON' && dom.collectText(n).includes('保存并应用'))[0];
    await saveBtn.click();

    assert.equal(ctx.posts.length, 1);
    assert.deepEqual(ctx.posts[0].body.mac_filter, {
      enabled: true,
      mode: 'blacklist',
      macs: ['02:11:22:33:44:55'],
    });
  } finally {
    dom.restore();
  }
});

test('IP 5-tuple panel adds rule and DHCP client limit panel submits clamped limit', async () => {
  const dom = installMiniDom();
  try {
    const ctx = makeMockCtx();
    const panel = createBehaviorFilterPanel(ctx, []);
    await panel.ready;

    panel.setTab('tuple');
    const textInputs = dom.findAll(panel.root, (n) => n.tagName === 'INPUT' && n.attrs.type !== 'checkbox');
    assert.equal(textInputs.length, 4, 'name, src_ip, dst_ip, dst_port inputs');
    textInputs[0].value = 'Block DoH';
    await textInputs[0].dispatch('input');
    textInputs[1].value = '192.168.10.20';
    await textInputs[1].dispatch('input');
    textInputs[2].value = '8.8.8.8';
    await textInputs[2].dispatch('input');
    textInputs[3].value = '443';
    await textInputs[3].dispatch('input');

    const addRuleBtn = dom.findAll(panel.root, (n) => n.tagName === 'BUTTON' && dom.collectText(n).includes('添加并应用规则'))[0];
    await addRuleBtn.click();

    assert.equal(ctx.posts.length, 1);
    assert.equal(ctx.posts[0].body.tuple_rules.length, 2);
    assert.equal(ctx.posts[0].body.tuple_rules[1].dst_ip, '8.8.8.8');
    assert.equal(ctx.posts[0].body.tuple_rules[1].dst_port, '443');

    panel.setTab('limit');
    const sw = dom.findAll(panel.root, (n) => n.tagName === 'INPUT' && n.attrs.type === 'checkbox')[0];
    sw.checked = true;
    await sw.dispatch('change');
    const numIn = dom.findAll(panel.root, (n) => n.tagName === 'INPUT' && n.attrs.type === 'number')[0];
    numIn.value = '200';
    await numIn.dispatch('input');

    const saveBtn = dom.findAll(panel.root, (n) => n.tagName === 'BUTTON' && dom.collectText(n).includes('保存并应用'))[0];
    await saveBtn.click();

    assert.equal(ctx.posts.length, 2);
    assert.deepEqual(ctx.posts[1].body.client_limit, { enabled: true, max_clients: 200 });
    assert.ok(dom.collectText(panel.root).includes('154'), 'clamped effective_limit should render');
  } finally {
    dom.restore();
  }
});

test('P0 draft isolation: saving MAC filter preserves unsaved clientLimit edit (37 -> save MAC -> 37)', async () => {
  const dom = installMiniDom();
  try {
    const online = [{ mac: '02:11:22:33:44:55', ip: '192.168.10.50', display_name: 'iPhone-16', online: true }];
    const ctx = makeMockCtx({ clients: online });
    const panel = createBehaviorFilterPanel(ctx, online, { mode: 'access' });
    await panel.ready;

    // 1. Edit unsaved DHCP client limit to 37
    const limitInBefore = dom.findAll(panel.root, (n) => n.tagName === 'INPUT' && n.attrs.type === 'number')[0];
    assert.ok(limitInBefore, 'client limit number input must exist in access mode');
    limitInBefore.value = '37';
    await limitInBefore.dispatch('input');

    // 2. Toggle MAC pill & save ONLY MAC filter
    const pill = dom.findAll(panel.root, (n) => n.tagName === 'BUTTON' && n.attrs['data-mac'] === '02:11:22:33:44:55')[0];
    assert.ok(pill);
    await pill.click();
    const saveBtns = dom.findAll(panel.root, (n) => n.tagName === 'BUTTON' && dom.collectText(n).includes('保存并应用'));
    assert.ok(saveBtns.length >= 2, 'both MAC and client limit cards expose 保存并应用');
    await saveBtns[0].click();

    // 3. Verify MAC saved AND unsaved client limit draft stayed 37 (not overwritten back to 150!)
    assert.equal(ctx.posts.length, 1);
    assert.deepEqual(ctx.posts[0].body.mac_filter.macs, ['02:11:22:33:44:55']);
    const limitInAfter = dom.findAll(panel.root, (n) => n.tagName === 'INPUT' && n.attrs.type === 'number')[0];
    assert.equal(limitInAfter.value, '37', 'unsaved client_limit draft 37 MUST survive sibling MAC save');
  } finally {
    dom.restore();
  }
});

test('clients/policy view mounts locked 3-Tab MENU-CONTRACT cleanly and replay mode locks all controls', async () => {
  const dom = installMiniDom();
  try {
    const ctx = makeMockCtx({ viewMode: 'replay' });
    const view = await renderClientsView(ctx, 'policy');
    try {
      const tabs = dom.findAll(view, (n) => n.tagName === 'BUTTON' && n.attrs?.role === 'tab');
      assert.deepEqual(
        tabs.map((b) => dom.collectText(b).trim().replace(/\s*\(\d+\)$/, '')),
        ['分组与时段', '接入控制与黑名单', '网址与应用管控'],
        'clients/policy must render locked 3 symmetric tabs per MENU-CONTRACT.md'
      );
      const webTab = tabs.find((b) => dom.collectText(b).includes('网址与应用管控'));
      assert.ok(webTab, '网址与应用管控 tab must be mounted in clients/policy');
      await webTab.click();

      await new Promise((r) => setTimeout(r, 10));
      assert.ok(dom.collectText(view).includes('只读回放模式'));
      const saveBtns = dom.findAll(view, (n) => n.tagName === 'BUTTON' && dom.collectText(n).includes('保存并应用'));
      assert.ok(saveBtns.length >= 1);
      assert.equal(saveBtns[0].disabled, true, 'save button must be disabled in replay mode');

      const host = globalThis.document.createElement('div');
      const c1 = mountBehaviorFilterPanel(host, ctx, []);
      await c1.ready;
      const c2 = mountBehaviorFilterPanel(host, ctx, []);
      assert.equal(c1, c2, 'remounting onto same host preserves controller state');
    } finally {
      view._cleanup?.();
    }
  } finally {
    dom.restore();
  }
});

test('P1-4: MAC sync & clients store push update pills in-place without detaching panel or rebuilding macIn/modeSel', async () => {
  const dom = installMiniDom();
  const prevWin = globalThis.window;
  globalThis.window = { addEventListener() {}, removeEventListener() {} };
  let view = null;
  try {
    const initialClients = [
      { mac: '02:11:22:33:44:55', ip: '192.168.10.50', hostname: 'iPhone-16', online: true },
    ];
    let storeListener = null;
    const ctx = makeMockCtx({ clients: initialClients });
    ctx.store.subscribe = (fn) => { storeListener = fn; return () => { storeListener = null; }; };

    view = await renderClientsView(ctx, 'policy');
    view.isConnected = true;
    assert.equal(typeof view._sseBusy, 'function', 'clients/policy view must expose _sseBusy');

    // Switch directly to 接入控制与黑名单 tab (contains MAC filter without nested sub-tabs)
    const accessTab = dom.findAll(view, (n) => n.tagName === 'BUTTON' && dom.collectText(n).includes('接入控制与黑名单'))[0];
    assert.ok(accessTab, '接入控制与黑名单 tab must exist');
    await accessTab.click();
    await new Promise((r) => setTimeout(r, 10));

    const behRootBefore = dom.findAll(view, (n) => String(n.className || n.attrs?.class || '').includes('beh-filter-panel'))[0];
    const macInBefore = dom.findAll(behRootBefore, (n) => n.tagName === 'INPUT' && !n.attrs.type)[0];
    const modeSelBefore = dom.findAll(behRootBefore, (n) => n.tagName === 'SELECT')[0];
    assert.ok(behRootBefore && macInBefore && modeSelBefore);

    // Search input must be hidden on non-searchable tabs like access
    const searchInput = dom.findAll(view, (n) => n.tagName === 'INPUT' && n.attrs?.type === 'search')[0];
    if (searchInput) {
      assert.equal(searchInput.hidden || searchInput.style?.display === 'none', true, 'top search input must hide on access tab');
    }

    // Simulate user typing a partial MAC into macIn
    macInBefore.value = '02:AA:BB';
    await macInBefore.dispatch('input');

    const pHost = dom.findAll(view, (n) => n.children?.includes(behRootBefore))[0];
    assert.ok(pHost);
    let detachCount = 0;
    const origRemoveChild = pHost.removeChild.bind(pHost);
    pHost.removeChild = (child) => {
      if (child === behRootBefore) detachCount += 1;
      return origRemoveChild(child);
    };

    const updatedClients = [
      ...initialClients,
      { mac: '02:AA:BB:CC:DD:EE', ip: '192.168.10.88', hostname: 'iPad-Pro', online: true },
    ];
    assert.ok(storeListener, 'store subscriber should be registered');
    storeListener({ clients: updatedClients, route: { domain: 'clients', subRoute: 'policy' } }, ['clients']);

    if (searchInput) {
      searchInput.value = 'test';
      await searchInput.dispatch('input');
    }

    const macInAfter = dom.findAll(behRootBefore, (n) => n.tagName === 'INPUT' && !n.attrs.type)[0];
    const modeSelAfter = dom.findAll(behRootBefore, (n) => n.tagName === 'SELECT')[0];

    assert.equal(detachCount, 0, 'behavior panel MUST NOT be detached from pHost on clients refresh or policy paint');
    assert.equal(macInAfter, macInBefore, 'macIn DOM node identity MUST be preserved during online client changes');
    assert.equal(modeSelAfter, modeSelBefore, 'modeSel DOM node identity MUST be preserved during online client changes');
    assert.equal(macInAfter.value, '02:AA:BB', 'unsaved typed MAC input MUST remain intact');
    assert.ok(dom.collectText(behRootBefore).includes('iPad-Pro'), 'newly online client pill MUST appear in-place');
  } finally {
    view?._cleanup?.();
    globalThis.window = prevWin;
    dom.restore();
  }
});
