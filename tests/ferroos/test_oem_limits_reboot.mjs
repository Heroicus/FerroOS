// SPDX-License-Identifier: GPL-2.0-only
// FerroOS OEM Parity Track 5 Frontend Unit Tests:
// - Per-SSID & Per-LAN-Port Rate Limiting (`views/traffic/iface-limits.js` + QoS mount)
// - One-Click Scheduled Reboot + Web Management Port (`views/system/ops-quick.js` + system/ota mount)

import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = path.resolve(__dirname, '../..');

import { createStore } from '../../package/ferro/ferro-web/src/lib/store.js';
import {
  normalizeIfaceLimitsPayload,
  validateIfaceLimitRow,
  renderIfaceLimitsPanel,
} from '../../package/ferro/ferro-web/src/views/traffic/iface-limits.js';
import { renderView as renderTrafficView } from '../../package/ferro/ferro-web/src/views/traffic/index.js';
import {
  describeRebootSchedule,
  validateWebPortPair,
  renderSystemOpsQuickRow,
} from '../../package/ferro/ferro-web/src/views/system/ops-quick.js';
import { renderView as renderSystemView } from '../../package/ferro/ferro-web/src/views/system/index.js';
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

test('iface-limits helpers normalize payload and enforce 0..=2500 integer Mbps range', () => {
  const norm = normalizeIfaceLimitsPayload({
    max_mbps: 2500,
    items: [
      { kind: 'ssid', ifname: 'phy0.0-ap0', label: 'Home-2.4G', band: '2.4G', operstate: 'up', enabled: true, up_mbps: 50, down_mbps: 100 },
      { kind: 'ssid', ifname: 'zte-mld0', label: 'Home-MLO', band: 'MLO', operstate: 'up', enabled: false, up_mbps: 0, down_mbps: 0 },
      { kind: 'lan_port', ifname: 'lan1', label: 'LAN 1', operstate: 'up', speed_mbps: 2500, enabled: true, up_mbps: 500, down_mbps: 1000 },
    ],
  });
  assert.equal(norm.ssids.length, 2);
  assert.equal(norm.lanPorts.length, 1);
  assert.equal(norm.lanPorts[0].speed_mbps, 2500);

  assert.equal(validateIfaceLimitRow({ kind: 'lan_port', ifname: 'lan1', label: 'LAN 1', enabled: true, up_mbps: 2500, down_mbps: 0 }).ok, true);
  assert.equal(validateIfaceLimitRow({ kind: 'lan_port', ifname: 'lan1', label: 'LAN 1', enabled: true, up_mbps: 2501, down_mbps: 0 }).ok, false);
  assert.equal(validateIfaceLimitRow({ kind: 'ssid', ifname: 'phy0.0-ap0', label: 'Home', enabled: true, up_mbps: -5, down_mbps: 100 }).ok, false);
});

test('iface-limits dual-section panel renders SSID & LAN port cards and submits merged batch', async () => {
  const dom = installMiniDom();
  try {
    const store = createStore();
    const toasts = [];
    store.toast = (msg, tone) => toasts.push({ msg, tone });
    const posts = [];
    const samplePayload = {
      max_mbps: 2500,
      items: [
        { kind: 'ssid', ifname: 'phy0.0-ap0', label: 'Home-2.4G', band: '2.4G', operstate: 'up', enabled: false, up_mbps: 0, down_mbps: 0 },
        { kind: 'lan_port', ifname: 'lan1', label: 'LAN 1', operstate: 'up', speed_mbps: 2500, enabled: false, up_mbps: 0, down_mbps: 0 },
      ],
    };
    const api = {
      isReplayMode: () => false,
      get: async (url) => {
        if (url === '/api/traffic/iface-limits') return samplePayload;
        if (url === '/api/traffic/qos') return { enabled: true, profile: 'smart' };
        return {};
      },
      post: async (url, body) => {
        posts.push({ url, body });
        return { saved: true, count: body.items.length, active_count: 1 };
      },
    };

    // Verify mounted cleanly under QoS view's dedicated symmetric tab (?tab=iface)
    const qosHost = await renderTrafficView({ api, store }, 'qos');
    const qosTabs = dom.findAll(qosHost, (n) => n.tagName === 'BUTTON' && n.attrs?.role === 'tab');
    assert.deepEqual(
      qosTabs.map((b) => dom.collectText(b).trim()),
      ['智能 QoS', '低延迟加速', '接口限速'],
      'traffic/qos must present 3 symmetric tabs'
    );
    await qosTabs[2].click();
    await new Promise((r) => setTimeout(r, 10));
    const txt = dom.collectText(qosHost);
    assert.ok(txt.includes('按 SSID 限速'), `expected SSID limit card in QoS iface tab: ${txt}`);
    assert.ok(txt.includes('按物理网口限速'), `expected LAN port limit card in QoS iface tab: ${txt}`);
    assert.ok(txt.includes('Home-2.4G') && txt.includes('phy0.0-ap0'));
    assert.ok(txt.includes('LAN 1') && txt.includes('2.5G'));

    // Edit SSID limit and submit (apple-switch + single merged footer save button)
    const panel = await renderIfaceLimitsPanel({ api, store }, false);
    const enChk = dom.findAll(panel, (n) => n.attrs?.['aria-label'] === '启用 Home-2.4G 限速')[0];
    const dnIn = dom.findAll(panel, (n) => n.attrs?.['aria-label'] === 'Home-2.4G 下行限速')[0];
    const upIn = dom.findAll(panel, (n) => n.attrs?.['aria-label'] === 'Home-2.4G 上行限速')[0];
    assert.ok(enChk && dnIn && upIn);
    assert.ok(String(enChk.className).includes('apple-switch'), 'iface-limits toggles must use .apple-switch');

    enChk.checked = true;
    await enChk.dispatch('change');
    dnIn.value = '150';
    await dnIn.dispatch('input');
    upIn.value = '60';
    await upIn.dispatch('input');

    const saveBtns = dom.findAll(panel, (n) => n.tagName === 'BUTTON' && dom.collectText(n).includes('保存限速规则'));
    assert.equal(saveBtns.length, 1, 'iface-limits must merge duplicate save buttons into one clear footer button');
    await saveBtns[0].click();

    assert.equal(posts.length, 1);
    assert.equal(posts[0].url, '/api/traffic/iface-limits');
    assert.equal(posts[0].body.items.length, 2);
    const savedSsid = posts[0].body.items.find((x) => x.ifname === 'phy0.0-ap0');
    assert.deepEqual(savedSsid, {
      kind: 'ssid',
      ifname: 'phy0.0-ap0',
      label: 'Home-2.4G',
      enabled: true,
      up_mbps: 60,
      down_mbps: 150,
    });
    assert.equal(toasts.at(-1).tone, 'ok');

    // Replay mode disables all controls
    const roPanel = await renderIfaceLimitsPanel({ api, store }, true);
    const roBtns = dom.findAll(roPanel, (n) => n.tagName === 'BUTTON' && dom.collectText(n).includes('保存限速规则'));
    assert.equal(roBtns.length, 1);
    assert.ok(roBtns.every((b) => b.disabled));
  } finally {
    dom.restore();
  }
});

test('ops-quick helpers validate web ports & format daily/weekly reboot schedules', () => {
  assert.equal(describeRebootSchedule({ enabled: false, cycle: 'daily', weekday: 0, hour: 4, minute: 0 }), '未启用');
  assert.equal(describeRebootSchedule({ enabled: true, cycle: 'daily', weekday: 0, hour: 4, minute: 5 }), '每天 04:05');
  assert.equal(describeRebootSchedule({ enabled: true, cycle: 'weekly', weekday: 3, hour: 3, minute: 30 }), '每周三 03:30');

  assert.equal(validateWebPortPair(80, 443).ok, true);
  assert.equal(validateWebPortPair(8080, 8443).ok, true);
  assert.equal(validateWebPortPair(22, 443).ok, false);
  assert.equal(validateWebPortPair(53, 443).ok, false);
  assert.equal(validateWebPortPair(443, 8443).ok, false);
  assert.equal(validateWebPortPair(51820, 443).ok, false);
  assert.equal(validateWebPortPair(8443, 8443).ok, false);
  assert.equal(validateWebPortPair(8080, 80).ok, false);
});

test('ops-quick scheduled reboot mounts under system/cron, web-port mounts under security/access, and Class A 90s redirect modal works', async () => {
  const dom = installMiniDom();
  try {
    const store = createStore();
    const toasts = [];
    const modals = [];
    store.toast = (msg, tone) => toasts.push({ msg, tone });
    store.openModal = (title, body, footer) => modals.push({ title, body, footer });
    store.closeModal = () => {};
    store.refreshTxStatus = async () => {};

    const posts = [];
    const api = {
      isReplayMode: () => false,
      get: async (url) => {
        if (url === '/api/system/ota') return { current_version: '6.2.0', boot_confirmed: true, phase: 'idle' };
        if (url === '/api/system/general') return { hostname: 'FerroOS', zonename: 'Asia/Shanghai' };
        if (url === '/api/system/cron') return { content: '' };
        if (url === '/api/system/scheduled-reboot') {
          return { enabled: false, cycle: 'daily', weekday: 0, hour: 4, minute: 0, other_jobs_count: 2 };
        }
        if (url === '/api/system/web-port') {
          return { http_port: 80, https_port: 443, redirect_https: false, listener_mode: 'ferro_apid_http', rollback_timeout_s: 90 };
        }
        if (url === '/api/security/access') {
          return { ssh_enabled: true, ssh_port: 22, ssh_password_auth: true, redirect_https: false, ubus_rpc_mode: 'readonly', authorized_keys: [] };
        }
        return {};
      },
      post: async (url, body) => {
        posts.push({ url, body });
        if (url === '/api/system/scheduled-reboot') {
          return { saved: true, ...body, other_jobs_count: 2 };
        }
        if (url === '/api/system/web-port') {
          return {
            saved: true,
            changed: true,
            http_port: body.http_port,
            https_port: body.https_port,
            confirm_required: true,
            tx_id: 'tx-webport-1',
            deadline_remaining_s: 90,
            redirect_url: `http://192.168.10.1:${body.http_port}/`,
            tx: {
              id: 'tx-webport-1',
              phase: 'pending_confirm',
              pending: true,
              deadline_remaining_s: 90,
              redirect_url: `http://192.168.10.1:${body.http_port}/`,
            },
          };
        }
        return { saved: true };
      },
    };

    // 1a. Scheduled reboot moved to system/services -> 计划任务与定时重启 (`cron`) without emitting alert-ok
    const cronHost = await renderSystemView({ api, store, sse: { onTopic: () => () => {} }, board: { model: 'G100S' } }, 'cron');
    const cronTxt = dom.collectText(cronHost);
    assert.ok(cronTxt.includes('定时重启快捷设置'), `missing scheduled reboot card in system/cron: ${cronTxt}`);
    assert.equal(dom.findAll(cronHost, (n) => String(n.className).includes('alert-ok')).length, 0);
    cronHost._cleanup?.();

    // 1b. Web management port moved to security/access -> SSH 与 HTTPS (`ssh`) with 90s rollback notice & ubus_rpc_mode control
    const secHost = await renderSecurityView({ api, store, sse: { onTopic: () => () => {} }, board: { model: 'G100S' } }, 'ssh');
    const secTxt = dom.collectText(secHost);
    assert.ok(secTxt.includes('Web 管理端口设置'), `missing web-port card in security/ssh: ${secTxt}`);
    assert.ok(secTxt.includes('90 秒'), `missing 90s auto-rollback hint in security/ssh: ${secTxt}`);
    assert.ok(secTxt.includes('ubus') || secTxt.includes('OpenWrt'), `missing ubus_rpc_mode control in security/ssh: ${secTxt}`);
    secHost._cleanup?.();

    // 2. Submit scheduled reboot (weekly Wednesday 03:30)
    const row = await renderSystemOpsQuickRow({ api, store }, { readOnly: false });
    const enChk = dom.findAll(row, (n) => n.attrs?.['aria-label'] === '启用定时重启')[0];
    const cycleSel = dom.findAll(row, (n) => n.attrs?.['aria-label'] === '重启周期')[0];
    const wdaySel = dom.findAll(row, (n) => n.attrs?.['aria-label'] === '重启星期')[0];
    const hourSel = dom.findAll(row, (n) => n.attrs?.['aria-label'] === '重启小时')[0];
    const minSel = dom.findAll(row, (n) => n.attrs?.['aria-label'] === '重启分钟')[0];
    enChk.checked = true;
    await enChk.dispatch('change');
    cycleSel.value = 'weekly';
    await cycleSel.dispatch('change');
    wdaySel.value = '3';
    await wdaySel.dispatch('change');
    hourSel.value = '3';
    await hourSel.dispatch('change');
    minSel.value = '30';
    await minSel.dispatch('change');

    const rbSave = dom.findAll(row, (n) => n.tagName === 'BUTTON' && dom.collectText(n).includes('保存定时重启'))[0];
    await rbSave.click();
    assert.deepEqual(posts[0], {
      url: '/api/system/scheduled-reboot',
      body: { enabled: true, cycle: 'weekly', weekday: 3, hour: 3, minute: 30 },
    });

    // 3. Reject conflicting port client-side (no POST), then submit 8080/8443 -> opens 90s redirect modal
    const httpIn = dom.findAll(row, (n) => n.attrs?.['aria-label'] === 'HTTP 管理端口')[0];
    const httpsIn = dom.findAll(row, (n) => n.attrs?.['aria-label'] === 'HTTPS 管理端口')[0];
    const wpSave = dom.findAll(row, (n) => n.tagName === 'BUTTON' && dom.collectText(n).includes('应用端口变更'))[0];

    httpIn.value = '51820';
    await wpSave.click();
    assert.equal(posts.length, 1, 'reserved port 51820 must be blocked client-side');

    httpIn.value = '8080';
    httpsIn.value = '8443';
    await wpSave.click();
    assert.deepEqual(posts[1], {
      url: '/api/system/web-port',
      body: { http_port: 8080, https_port: 8443 },
    });
    assert.equal(modals.length, 1);
    assert.equal(modals[0].title, 'Web 管理端口已切换');
    const modalLinks = dom.findAll(modals[0].footer, (n) => n.tagName === 'A');
    assert.equal(modalLinks[0].attrs.href, 'http://192.168.10.1:8080/');
  } finally {
    dom.restore();
  }
});

test('runtime scripts wire uhttpd.main.listen_http in init.d/ferro-apid and install 95-ferro-iface-limits hotplug', () => {
  const initScript = fs.readFileSync(path.join(REPO_ROOT, 'package/ferro/ferro-core/files/etc/init.d/ferro-apid'), 'utf8');
  assert.ok(initScript.includes('uhttpd.main.listen_http'), 'init.d/ferro-apid must read uhttpd.main.listen_http');
  assert.ok(initScript.includes('--listen-http "[::]:${http_port}"'), 'init.d/ferro-apid must pass dynamic http_port');

  const hotplug = fs.readFileSync(path.join(REPO_ROOT, 'package/ferro/ferro-core/files/etc/hotplug.d/net/95-ferro-iface-limits'), 'utf8');
  assert.ok(hotplug.includes('/etc/config/ferro_iface_limits'), 'hotplug must guard on /etc/config/ferro_iface_limits');
  assert.ok(
    hotplug.includes('/usr/sbin/ferro-ops iface-limits --dev "$INTERFACE" --action "$ACTION"'),
    'thin hotplug wrapper must delegate to /usr/sbin/ferro-ops iface-limits'
  );

  const ifaceLimitsRs = fs.readFileSync(path.join(REPO_ROOT, 'package/ferro/ferro-rs/crates/ferro-ops/src/iface_limits.rs'), 'utf8');
  assert.ok(ifaceLimitsRs.includes('UciPackage::load(root, "ferro_iface_limits")'), 'iface_limits.rs must load ferro_iface_limits UCI');
  assert.ok(ifaceLimitsRs.includes('pub const MAX_LIMIT_MBPS: u64 = 2_500;'), 'iface_limits.rs must define 2500 Mbps clamp');
  assert.ok(ifaceLimitsRs.includes('.min(MAX_LIMIT_MBPS)'), 'iface_limits.rs must enforce 2500 Mbps clamping');
  assert.ok(ifaceLimitsRs.includes('pub const TC_EGRESS_HANDLE: &str = "7f00:";'), 'iface_limits.rs must manage egress handle 7f00:');
  assert.ok(ifaceLimitsRs.includes('pub const TC_INGRESS_PREF: &str = "49150";'), 'iface_limits.rs must use ingress pref 49150');
  assert.ok(ifaceLimitsRs.includes('pub const TC_INGRESS_HANDLE: &str = "0x7f01";'), 'iface_limits.rs must manage ingress handle 0x7f01');
  assert.ok(ifaceLimitsRs.includes('tc_output_has_managed_egress'), 'iface_limits.rs must never delete unmanaged foreign root qdiscs');
  assert.ok(
    /"matchall"\.into\(\),\s*"action"\.into\(\),\s*"police"\.into\(\),\s*"rate"\.into\(\)/.test(ifaceLimitsRs),
    'iface_limits.rs tc matchall command must include action police rate sequence'
  );

  const kcfg = fs.readFileSync(path.join(REPO_ROOT, 'target/linux/zte/zx279133/config-7.3'), 'utf8');
  for (const sym of [
    'CONFIG_NET_SCH_TBF=y',
    'CONFIG_NET_SCH_INGRESS=y',
    'CONFIG_NET_CLS_MATCHALL=y',
    'CONFIG_NET_ACT_POLICE=y',
  ]) {
    assert.ok(kcfg.includes(sym), `missing ${sym} in zx279133/config-7.3`);
  }

  for (const def of [
    'configs/g100s-17n3-istoreos-25.12.defconfig',
    'configs/g100p-17n6-istoreos-25.12.defconfig',
    'configs/g100p-17n3-256m-istoreos-25.12.defconfig',
  ]) {
    const raw = fs.readFileSync(path.join(REPO_ROOT, def), 'utf8');
    assert.ok(raw.includes('CONFIG_PACKAGE_kmod-sched-core=y'), `${def} missing kmod-sched-core=y`);
    assert.ok(raw.includes('CONFIG_PACKAGE_kmod-sched-act-police=y'), `${def} missing kmod-sched-act-police=y`);
    assert.ok(raw.includes('CONFIG_PACKAGE_tc-tiny=y'), `${def} missing tc-tiny=y`);
  }

  const makefile = fs.readFileSync(path.join(REPO_ROOT, 'package/ferro/ferro-core/Makefile'), 'utf8');
  assert.ok(makefile.includes('$(1)/etc/hotplug.d/net'));
  assert.ok(makefile.includes('./files/etc/hotplug.d/net/95-ferro-iface-limits'));
});
