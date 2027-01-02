// SPDX-License-Identifier: GPL-2.0-only
// Regression tests for Heroicus/ZWRT-G100S-17N3#69 (WAN/interfaces/devices/logs/prplmesh).

import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { execFileSync, spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';

import { createStore } from '../../package/ferro/ferro-web/src/lib/store.js';
import {
  WAN_V6_CONFLICT_WARN,
  WAN_V6_MODES,
  WAN_V6_NO_COMPANION_WARN,
  defaultWanV6Mode,
  hasActiveV6Companion,
  normalizeWanV6Value,
} from '../../package/ferro/ferro-web/src/views/wan/common.js';
import { renderInterfacesTab } from '../../package/ferro/ferro-web/src/views/wan/interfaces.js';
import { renderMultiwanTab } from '../../package/ferro/ferro-web/src/views/wan/multiwan.js';
import { lineV6, resolveLineState } from '../../package/ferro/ferro-web/src/views/wan/multiwan-dial.js';
import { openDeviceModal } from '../../package/ferro/ferro-web/src/views/wan/interfaces-device-modal.js';
import { openEditModal } from '../../package/ferro/ferro-web/src/views/wan/interfaces-editor.js';
import { pickAllWanSnapshots, pickPrimaryWanSnapshot } from '../../package/ferro/ferro-web/src/views/overview/sys-selectors.js';
import { renderView as renderSystemView } from '../../package/ferro/ferro-web/src/views/system/index.js';

const REPO_ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '../..');

function installMiniDom() {
  const prevDoc = globalThis.document;
  const prevUrl = globalThis.URL;
  const prevBlob = globalThis.Blob;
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
      isConnected: true,
      get firstChild() { return this.children[0] || null; },
      get childElementCount() { return this.children.length; },
      get options() { return this.children.filter((c) => c.tagName === 'OPTION'); },
      setAttribute(k, v) {
        this.attrs[k] = String(v);
        if (k === 'value') this.value = String(v);
        if (k === 'title') this.title = String(v);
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
        const e = { preventDefault() {}, stopPropagation() {}, target: this, currentTarget: this, ...eventObj };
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
      globalThis.URL = prevUrl;
      globalThis.Blob = prevBlob;
    },
  };
}

test('Issue #69 P1-a: disabled WAN interfaces disable Start/Redial buttons with clear tooltip', async () => {
  const dom = installMiniDom();
  try {
    const posts = [];
    const store = createStore();
    const api = {
      isReplayMode: () => false,
      get: async (url) => {
        if (url === '/api/wan/interfaces') {
          return {
            interfaces: [
              { name: 'lan', proto: 'static', device: 'br-lan', ipaddr: '192.168.10.1', up: true, zone: 'lan', protected: true },
              { name: 'iptv_wan', proto: 'pppoe', device: 'mv0', up: false, disabled: true, zone: 'wan', managed: false, protected: false },
              { name: 'backup_wan', proto: 'pppoe', device: 'mv1', up: false, disabled: false, zone: 'wan', managed: false, protected: false },
            ],
            devices: [],
            zones: ['lan', 'wan'],
            globals: {},
          };
        }
        if (url === '/api/wan/multiwan') {
          return {
            physical_wan_ports: ['pon'],
            lines: [
              { logical_wan_id: 'wan1', proto: 'pppoe', device: 'mv0', disabled: true, up: false, carrier: true },
              { logical_wan_id: 'wan2', proto: 'pppoe', device: 'mv1', disabled: false, up: false, carrier: true },
            ],
          };
        }
        if (url === '/api/wan/mwan-policy') return { enabled: false, available_wans: [], custom_routes: [] };
        if (url === '/api/wan/mode') return { mode: 'router' };
        if (url === '/api/wan/ipv6') return { interfaces: [], ra_mode: 'server', dhcpv6_mode: 'server', ndp_mode: 'disabled' };
        return {};
      },
      post: async (url, body) => { posts.push({ url, body }); return { ok: true }; },
    };

    // 1. Interfaces table disables start & redial for disabled=true interface, keeps enabled one clickable
    const ifView = await renderInterfacesTab({ store, api }, 'interfaces');
    const rows = dom.findAll(ifView, (n) => n.tagName === 'TR' && String(n.className).includes('iface-card'));
    const disRow = rows.find((r) => dom.collectText(r).includes('IPTV_WAN'));
    const enRow = rows.find((r) => dom.collectText(r).includes('BACKUP_WAN'));
    assert.ok(disRow && enRow, 'expected both disabled and enabled interface rows');

    const disStart = dom.findAll(disRow, (n) => n.tagName === 'BUTTON' && dom.collectText(n).trim() === '启动')[0];
    const disRedial = dom.findAll(disRow, (n) => n.tagName === 'BUTTON' && dom.collectText(n).trim() === '重拨')[0];
    assert.equal(disStart.disabled, true, 'disabled interface Start button must be disabled');
    assert.equal(disRedial.disabled, true, 'disabled interface Redial button must be disabled');
    assert.ok(String(disStart.attrs?.title || disStart.title || '').includes('disabled=1'));

    const enStart = dom.findAll(enRow, (n) => n.tagName === 'BUTTON' && dom.collectText(n).trim() === '启动')[0];
    const enRedial = dom.findAll(enRow, (n) => n.tagName === 'BUTTON' && dom.collectText(n).trim() === '重拨')[0];
    assert.equal(enStart.disabled, false);
    assert.equal(enRedial.disabled, false);
    ifView._cleanup?.();

    // 2. Multi-WAN dial table & resolveLineState disable start/redial for disabled=true WAN line
    const stDis = resolveLineState({ logical_wan_id: 'wan1', proto: 'pppoe', disabled: true, up: false });
    assert.equal(stDis.disabled, true);
    assert.ok(stDis.detail.includes('取消停用'));

    const mwView = await renderMultiwanTab({ store, api }, 'lines');
    const mwRows = dom.findAll(mwView, (n) => n.tagName === 'TR');
    const wan1Row = mwRows.find((r) => dom.collectText(r).includes('WAN1'));
    const wan2Row = mwRows.find((r) => dom.collectText(r).includes('WAN2'));
    assert.ok(wan1Row && wan2Row, 'expected wan1 and wan2 rows in multiwan');
    const wan1Btns = dom.findAll(wan1Row, (n) => n.tagName === 'BUTTON' && ['启动', '重拨'].includes(dom.collectText(n).trim()));
    assert.equal(wan1Btns.length, 2);
    for (const b of wan1Btns) assert.equal(b.disabled, true, 'disabled wan1 start/redial must be disabled');
    const wan2Start = dom.findAll(wan2Row, (n) => n.tagName === 'BUTTON' && dom.collectText(n).trim() === '启动')[0];
    assert.equal(wan2Start.disabled, false);
    assert.equal(posts.length, 0);
    mwView._cleanup?.();
  } finally {
    dom.restore();
  }
});

test('Issue #69 P1-b: device table surfaces blocked_reason, modal guides on 409 PROTECTED_DEVICE, editor explains MAC sync', async () => {
  const dom = installMiniDom();
  try {
    const toasts = [];
    const store = createStore();
    store.toast = (msg, tone) => toasts.push({ msg, tone });
    const blockedMsg = "端口 'eth1' 正被活动 WAN（wan）占用，请先在对应逻辑接口勾选停用（disabled=1）后再修改";
    const api = {
      isReplayMode: () => false,
      get: async (url) => {
        if (url === '/api/wan/interfaces') {
          return {
            interfaces: [{ name: 'wan', proto: 'dhcp', device: 'eth1', up: true, zone: 'wan' }],
            devices: [
              { name: 'eth1', type: 'netdev', configured: false, managed: true, protected: true, can_edit: false, can_delete: false, blocked_reason: blockedMsg },
              { name: 'mv0', type: 'macvlan', ifname: 'pon.88', mode: 'vepa', macaddr: '02:11:22:33:44:55', configured: true, managed: false, protected: false, can_edit: true, can_delete: false, references: ['network.wan1.device'] },
            ],
            zones: ['lan', 'wan'],
            globals: {},
          };
        }
        return {};
      },
      post: async (_url, body) => {
        if (body.action === 'save_device' && body.name === 'eth1') {
          const err = new Error(blockedMsg);
          err.code = 'PROTECTED_DEVICE';
          err.status = 409;
          throw err;
        }
        return {
          ok: true,
          saved: true,
          macaddr_applied_to_device: false,
          macaddr_device_note: '设备 pon.88 为受管光口，请新建 MAC VLAN 固定 MAC',
        };
      },
    };

    // 1. Devices tab renders readable blocked_reason guidance right next to 受托管 badge
    const devView = await renderInterfacesTab({ store, api }, 'devices');
    const devTxt = dom.collectText(devView);
    assert.ok(devTxt.includes('正被活动 WAN（wan）占用'), `expected blocked_reason in devices tab: ${devTxt}`);
    devView._cleanup?.();

    // 2. Device modal renders actionable alert when backend returns 409 PROTECTED_DEVICE
    openDeviceModal({ store, api }, {
      mode: 'edit',
      dev: { name: 'eth1', type: 'netdev', mtu: 1500, macaddr: '', ipv6: true, configured_ports: [] },
      allDevs: [],
      onReload: async () => {},
    });
    const modalContent = store.getState().modal.content;
    const modalFooter = store.getState().modal.footer;
    const mtuIn = dom.findAll(modalContent, (n) => n.tagName === 'INPUT' && n.attrs?.type === 'number')[0];
    mtuIn.value = '1492';
    await mtuIn.dispatch('input');
    const saveDevBtn = dom.findAll(modalFooter, (n) => n.tagName === 'BUTTON' && dom.collectText(n).includes('保存配置'))[0];
    await saveDevBtn.click();
    const errTxt = dom.collectText(modalContent);
    assert.ok(errTxt.includes('受保护设备操作指引'), `expected PROTECTED_DEVICE guidance alert: ${errTxt}`);
    assert.ok(errTxt.includes('disabled=1'), `expected disabled=1 hint in alert: ${errTxt}`);
    store.closeModal();

    // 3. Interface editor shows MAC propagation help text and toasts macaddr_device_note
    openEditModal(
      { store, api },
      { name: 'wan2', proto: 'pppoe', device: 'pon.88', config_device: 'pon.88', username: 'u2', zone: 'wan', auto: true },
      { interfaces: [], zones: ['lan', 'wan'] },
      [],
      async () => {},
    );
    const edModal = store.getState().modal;
    // Line interfaces open directly on the 'advanced' (MTU 与 DNS) tab where 自定义克隆 MAC lives.
    const advTxt = dom.collectText(edModal.content);
    assert.ok(advTxt.includes('自动同步至设备层') && advTxt.includes('MAC VLAN'), `expected MAC guidance: ${advTxt}`);
    const macIn = dom.findAll(edModal.content, (n) => n.tagName === 'INPUT' && String(n.attrs?.placeholder || '').includes('出厂 MAC'))[0];
    assert.ok(macIn, 'expected custom MAC input');
    macIn.value = '02:11:22:33:44:99';
    await macIn.dispatch('input');
    const saveIfBtn = dom.findAll(edModal.footer, (n) => n.tagName === 'BUTTON' && dom.collectText(n).includes('保存并应用'))[0];
    await saveIfBtn.click();
    assert.ok(toasts.some((t) => String(t.msg).includes('MAC VLAN')), `expected macaddr_device_note toast: ${JSON.stringify(toasts)}`);
  } finally {
    dom.restore();
  }
});

test('Issue #69 P2-d: system logs UI supports 200/500/1000/2000 line selector and full log export', async () => {
  const dom = installMiniDom();
  try {
    const requestedUrls = [];
    const store = createStore();
    const toasts = [];
    store.toast = (msg, tone) => toasts.push({ msg, tone });
    const api = {
      isReplayMode: () => false,
      get: async (url) => {
        requestedUrls.push(url);
        if (url === '/api/system/general') return { log_size_kb: 512, log_ip: '', log_port: 514, log_proto: 'udp' };
        if (url === '/api/system/logs') return { lines: ['line-1', 'line-2'] };
        if (url === '/api/system/logs?lines=1000') return { lines: Array.from({ length: 1000 }, (_, i) => `hist-${i + 1}`) };
        if (url === '/api/system/logs?full=1') return { lines: ['full-a', 'full-b', 'full-c'] };
        return { lines: [] };
      },
      post: async () => ({ ok: true }),
    };

    const logsView = await renderSystemView({ store, api }, 'logs');
    assert.ok(requestedUrls.includes('/api/system/logs'), 'default 200-line fetch must preserve /api/system/logs URL');

    const limitSel = dom.findAll(logsView, (n) => n.tagName === 'SELECT' && n.attrs?.['aria-label'] === '日志行数上限')[0];
    assert.ok(limitSel, 'expected log line-count selector');
    const optVals = limitSel.options.map((o) => o.value);
    assert.deepEqual(optVals, ['200', '500', '1000', '2000']);

    limitSel.value = '1000';
    await limitSel.dispatch('change');
    assert.ok(requestedUrls.includes('/api/system/logs?lines=1000'), `expected ?lines=1000 request, got ${JSON.stringify(requestedUrls)}`);

    const fullBtn = dom.findAll(logsView, (n) => n.tagName === 'BUTTON' && dom.collectText(n).trim() === '导出完整日志')[0];
    assert.ok(fullBtn, 'expected 导出完整日志 button');
    await fullBtn.click();
    assert.ok(requestedUrls.includes('/api/system/logs?full=1'), `expected ?full=1 request, got ${JSON.stringify(requestedUrls)}`);
    logsView._cleanup?.();
  } finally {
    dom.restore();
  }
});

test('Issue #69 P2-c: prplmesh scripts pass sh -n, stay off under zmesh_hybrid, and map phy0.X-ap0 sockets', () => {
  const scripts = [
    'package/fxfall/zmesh-prplmesh/prplmesh/files/prplmesh.init',
    'package/fxfall/zmesh-prplmesh/prplmesh-helper/files/prplmesh-ctl',
    'package/fxfall/zmesh-prplmesh/prplmesh-helper/files/prplmesh-auto-adopt',
    'package/fxfall/zmesh-prplmesh/prplmesh-helper/files/prplmesh-auto-adopt.init',
    'package/fxfall/zmesh-prplmesh/prplmesh-helper/files/99-prplmesh-auto-adopt.hotplug',
  ];
  for (const rel of scripts) {
    execFileSync('sh', ['-n', path.join(REPO_ROOT, rel)], { stdio: 'pipe' });
  }

  // Verify default prplmesh.config disables prplmesh & auto_adopt
  const cfg = fs.readFileSync(
    path.join(REPO_ROOT, 'package/fxfall/zmesh-prplmesh/prplmesh/files/prplmesh.config'),
    'utf8',
  );
  assert.match(cfg, /option enabled '0'/);
  assert.match(cfg, /option auto_adopt '0'/);
  assert.match(cfg, /option auto_adopt_state 'disabled'/);

  // Verify prplmesh.init `mesh_enabled` yields when zmesh arch_mode=zmesh_hybrid and allows arch_mode=prplmesh
  const initSrc = fs.readFileSync(
    path.join(REPO_ROOT, 'package/fxfall/zmesh-prplmesh/prplmesh/files/prplmesh.init'),
    'utf8',
  );
  assert.match(initSrc, /zmesh\.global\.arch_mode/);
  assert.match(initSrc, /phy0\.\$\{idx\}-ap0/);
  assert.match(initSrc, /sync_runtime_hostap_ifaces/);

  // Functional shell harness for mesh_enabled() using mocked `uci` and temp /etc/config/zmesh check
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'ferro-prplmesh-test-'));
  try {
    const fnBody = initSrc.slice(initSrc.indexOf('mesh_enabled()'), initSrc.indexOf('detect_radio_hostap_iface()'));
    const harness = (archMode, zEnabled, prplEnabled) => {
      const zFile = path.join(tmp, 'zmesh');
      fs.writeFileSync(zFile, 'config zmesh\n');
      const patched = fnBody.replaceAll('/etc/config/zmesh', zFile);
      const script = `
        uci() {
          case "$3" in
            prplmesh.config.enabled) echo "${prplEnabled}" ;;
            zmesh.global.arch_mode) echo "${archMode}" ;;
            zmesh.global.enabled) echo "${zEnabled}" ;;
          esac
        }
        ${patched}
        mesh_enabled
      `;
      return spawnSync('sh', ['-c', script], { encoding: 'utf8' }).status;
    };
    assert.notEqual(harness('zmesh_hybrid', '1', '1'), 0, 'prplmesh must stay off when zmesh_hybrid is actively enabled');
    assert.equal(harness('zmesh_hybrid', '0', '1'), 0, 'prplmesh must start when zmesh.global.enabled=0 and prplmesh.config.enabled=1');
    assert.notEqual(harness('prplmesh', '0', '0'), 0, 'prplmesh must stay off when prplmesh.config.enabled=0');
    assert.equal(harness('prplmesh', '1', '1'), 0, 'prplmesh must enable when arch_mode=prplmesh and enabled=1');

    // Also verify auto-adopt hotplug guard allows zmesh.enabled=0 and blocks zmesh.enabled=1 + zmesh_hybrid
    const hotplugSrc = fs.readFileSync(
      path.join(REPO_ROOT, 'package/fxfall/zmesh-prplmesh/prplmesh-helper/files/99-prplmesh-auto-adopt.hotplug'),
      'utf8',
    );
    const zFile2 = path.join(tmp, 'zmesh_hp');
    fs.writeFileSync(zFile2, 'config zmesh\n');
    const hpHarness = (archMode, zEnabled) => {
      const patchedHp = hotplugSrc
        .replaceAll('/etc/config/zmesh', zFile2)
        .replace('/usr/sbin/prplmesh-auto-adopt hotplug </dev/null >/dev/null 2>&1 &', 'echo INVOKED');
      const script = `
        ACTION=ifup
        uci() {
          case "$3" in
            prplmesh.config.auto_adopt) echo "1" ;;
            prplmesh.config.auto_adopt_state) echo "pending" ;;
            zmesh.global.arch_mode) echo "${archMode}" ;;
            zmesh.global.enabled) echo "${zEnabled}" ;;
          esac
        }
        ${patchedHp}
      `;
      return spawnSync('sh', ['-c', script], { encoding: 'utf8' }).stdout.trim();
    };
    assert.equal(hpHarness('zmesh_hybrid', '1'), '', 'auto-adopt hotplug must yield when zmesh is enabled in zmesh_hybrid');
    assert.equal(hpHarness('zmesh_hybrid', '0'), 'INVOKED', 'auto-adopt hotplug must proceed when zmesh is disabled');
    assert.equal(hpHarness('prplmesh', '1'), 'INVOKED', 'auto-adopt hotplug must proceed when arch_mode=prplmesh');
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});

test('Issue #69 #2376: IPv6 auto/1 companion semantics, multiwan wan_6 IPv6 display, and overview fallback', async () => {
  // 1. Common SSOT: without static wan6 companion default MUST be 'auto', never '1'
  assert.equal(WAN_V6_MODES[0][0], 'auto');
  assert.ok(WAN_V6_MODES[0][1].includes('_6') && WAN_V6_MODES[0][1].includes('PD'));
  assert.ok(WAN_V6_MODES[1][1].includes('wan6') && WAN_V6_MODES[1][1].includes('不创建 _6'));
  assert.equal(defaultWanV6Mode('wan'), 'auto');
  assert.equal(defaultWanV6Mode('wan', false), 'auto');
  assert.equal(defaultWanV6Mode('wan', true), '1');
  assert.equal(normalizeWanV6Value('', 'wan', false), 'auto');
  assert.equal(normalizeWanV6Value('', 'wan', true), '1');
  assert.equal(normalizeWanV6Value('1', 'wan', false), '1');

  const noCompanionIfaces = [{ name: 'wan', proto: 'pppoe', device: 'pon.41' }];
  const withCompanionIfaces = [
    { name: 'wan', proto: 'pppoe', device: 'pon.41' },
    { name: 'wan6', proto: 'dhcpv6', config_device: '@wan', disabled: false, auto: true },
  ];
  assert.equal(hasActiveV6Companion('wan', noCompanionIfaces), false);
  assert.equal(hasActiveV6Companion('wan', withCompanionIfaces), true);
  assert.equal(hasActiveV6Companion('wan', noCompanionIfaces, true), true);

  // 2. lineV6 filters link-local fe80:: and prefers PD prefix over address
  assert.deepEqual(lineV6({ ipv6addr: 'fe80::1/128', ipv6_prefixes: ['fe80::/64'] }), {
    primary: '', prefix: '', addr: '', source: '',
  });
  assert.deepEqual(lineV6({
    ipv6addr: '2408:8207::1/64',
    ipv6_prefixes: ['2408:8207:100::/56'],
    ipv6_source: 'wan_6',
  }), {
    primary: '2408:8207:100::/56',
    prefix: '2408:8207:100::/56',
    addr: '2408:8207::1/64',
    source: 'wan_6',
  });

  // 3. Overview selectors: wan_6 fallback & custom @wan2 dhcpv6 companion pairing
  const ovIfaces = {
    interfaces: [
      { name: 'wan', zone: 'wan', proto: 'pppoe', up: true, ipaddr: '116.228.1.2', ipv6addr: 'fe80::1/128' },
      { name: 'wan_6', zone: 'wan', proto: 'dhcpv6', up: true, ipv6addr: '2408:8207::1/128', ipv6_prefixes: ['2408:8207:100::/56'] },
      { name: 'wan2', zone: 'wan', proto: 'pppoe', up: true, ipaddr: '203.0.113.5' },
      { name: 'ct_v6', zone: 'wan', proto: 'dhcpv6', config_device: '@wan2', up: true, ipv6_prefixes: ['240e:390:200::/60'] },
    ],
  };
  const primary = pickPrimaryWanSnapshot(ovIfaces, {});
  assert.equal(primary.ipv6Prefix, '2408:8207:100::/56');
  const all = pickAllWanSnapshots(ovIfaces, {});
  assert.equal(all.length, 2);
  assert.equal(all[0].ipv6Prefix, '2408:8207:100::/56');
  assert.equal(all[1].ipv6Prefix, '240e:390:200::/60');

  // 4. DOM checks: multiwan renders wan_6 PD + ipv6_mode_warning + modal warns on ipv6='1' without companion
  const dom = installMiniDom();
  try {
    const store = createStore();
    const api = {
      isReplayMode: () => false,
      get: async (url) => {
        if (url === '/api/wan/multiwan') {
          return {
            physical_wan_ports: ['pon', 'lan1'],
            lines: [
              {
                logical_wan_id: 'wan',
                proto: 'pppoe',
                device: 'pon.41',
                up: true,
                ip: '116.228.1.2',
                ipv6: '1',
                ipv6addr: '2408:8207::1/128',
                ipv6_pd: '2408:8207:100::/56',
                ipv6_prefixes: ['2408:8207:100::/56'],
                ipv6_source: 'wan_6',
                has_v6_companion: false,
                ipv6_mode_warning: '接口 wan 当前配置为 ipv6=1 但无静态 wan6',
                uptime: 600,
              },
            ],
          };
        }
        if (url === '/api/wan/mode') return { mode: 'router', wan_proto: 'pppoe' };
        if (url === '/api/traffic/routing') return { enabled: false, rules: [] };
        return {};
      },
      post: async () => ({ ok: true }),
    };

    const mwView = await renderMultiwanTab({ store, api, board: { capabilities: { pon: true } } }, 'lines');
    const mwTxt = dom.collectText(mwView);
    assert.ok(mwTxt.includes('PD 2408:8207:100::/56'), `expected IPv6 PD in multiwan table: ${mwTxt}`);
    assert.ok(mwTxt.includes('IPv6 双栈配置告警'), `expected ipv6_mode_warning alert in multiwan: ${mwTxt}`);
    const editBtn = dom.findAll(mwView, (n) => n.tagName === 'BUTTON' && dom.collectText(n).trim() === '编辑')[0];
    assert.ok(editBtn);
    await editBtn.click();
    const editTxt = dom.collectText(store.getState().modal.content);
    assert.ok(editTxt.includes(WAN_V6_NO_COMPANION_WARN), `expected no-companion warning in edit modal: ${editTxt}`);
    store.closeModal();
    mwView._cleanup?.();

    // Interfaces editor: with wan6 companion, switching to 'auto' shows WAN_V6_CONFLICT_WARN
    openEditModal(
      { store, api },
      { name: 'custom_ppp', proto: 'pppoe', device: 'lan1', ipv6: '', has_v6_companion: true, zone: 'wan', auto: true },
      { interfaces: [], zones: ['lan', 'wan'] },
      [],
      async () => {},
    );
    const modalContent = store.getState().modal.content;
    const v6Sel = dom.findAll(modalContent, (n) => n.tagName === 'SELECT' && n.options.some((o) => o.value === 'auto'))[0];
    assert.ok(v6Sel, 'expected IPv6 select in interface editor');
    assert.equal(v6Sel.value, '1', 'with active v6 companion, empty ipv6 should default to 1');
    v6Sel.value = 'auto';
    await v6Sel.dispatch('change');
    const warnNode = dom.findAll(modalContent, (n) => !n.hidden && dom.collectText(n).includes(WAN_V6_CONFLICT_WARN))[0];
    assert.ok(warnNode, 'expected WAN_V6_CONFLICT_WARN when choosing auto with active companion');
    store.closeModal();
  } finally {
    dom.restore();
  }
});
