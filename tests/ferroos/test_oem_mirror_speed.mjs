// SPDX-License-Identifier: GPL-2.0-only
// OEM Parity Track 2 Frontend Unit Tests: Port Mirroring Capture + On-Router Speedtest

import test from 'node:test';
import assert from 'node:assert/strict';

import {
  createMirrorSpeedSection,
  formatMbps,
  formatIfaceOption,
  validateMirrorSelection,
  validateSpeedtestInput,
} from '../../package/ferro/ferro-web/src/views/services/mirror-speed.js';
import { renderView as renderServicesView } from '../../package/ferro/ferro-web/src/views/services/index.js';
import { createStore } from '../../package/ferro/ferro-web/src/lib/store.js';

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
      addEventListener(ev, fn) { (this.listeners[ev] ||= []).push(fn); },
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
    restore() { globalThis.document = prevDoc; },
  };
}

test('pure formatters and strict mirror/speedtest validators enforce safety invariants', () => {
  assert.equal(formatMbps(null), '--');
  assert.equal(formatMbps(482.567), '482.57 Mbps');
  assert.equal(formatMbps(2450), '2.45 Gbps');

  assert.equal(
    formatIfaceOption({ name: 'lan1', kind: 'lan', operstate: 'up', speed: '2500' }),
    'lan1 (LAN · 已连接 · 2.5G)'
  );
  assert.equal(
    formatIfaceOption({ name: 'pon0', kind: 'wan', operstate: 'up', speed: '10000' }),
    'pon0 (WAN · 已连接 · 10G)'
  );

  // Port mirror validation
  assert.equal(validateMirrorSelection('pon0', 'lan1', 'both'), null);
  assert.equal(validateMirrorSelection('eth0.41', 'lan2', 'ingress'), null);
  assert.match(validateMirrorSelection('lan1', 'lan1', 'both'), /不能相同/);
  assert.match(validateMirrorSelection('pon0;id', 'lan1', 'both'), /有效/);
  assert.match(validateMirrorSelection('pon0', 'lan1', 'diagonal'), /方向/);

  // HTTP/HTTPS speedtest validation
  assert.equal(validateSpeedtestInput({ mode: 'http', preset: 'cf_25m', duration_s: 8, streams: 2 }), null);
  assert.equal(validateSpeedtestInput({ mode: 'http', preset: 'custom', url: 'https://example.com/100m.bin', duration_s: 5, streams: 4 }), null);
  assert.match(validateSpeedtestInput({ mode: 'http', preset: 'cf_25m', duration_s: 2, streams: 2 }), /3–15/);
  assert.match(validateSpeedtestInput({ mode: 'http', preset: 'cf_25m', duration_s: 16, streams: 2 }), /3–15/);
  assert.match(validateSpeedtestInput({ mode: 'http', preset: 'cf_25m', duration_s: 5, streams: 8 }), /1–4/);
  assert.match(validateSpeedtestInput({ mode: 'http', preset: 'custom', url: 'file:///etc/passwd', duration_s: 5, streams: 1 }), /http/);
  assert.match(validateSpeedtestInput({ mode: 'http', preset: 'custom', url: 'https://u:p@example.com/a', duration_s: 5, streams: 1 }), /@/);

  // iperf3 validation
  assert.equal(validateSpeedtestInput({ mode: 'iperf3', host: '192.168.10.2', port: 5201, duration_s: 5, parallel: 2 }), null);
  assert.match(validateSpeedtestInput({ mode: 'iperf3', host: '-c evil', port: 5201, duration_s: 5 }), /有效/);
  assert.match(validateSpeedtestInput({ mode: 'iperf3', host: '192.168.10.2;id', port: 5201, duration_s: 5 }), /有效/);
  assert.match(validateSpeedtestInput({ mode: 'iperf3', host: '192.168.10.2', port: 0, duration_s: 5 }), /端口/);
  assert.match(validateSpeedtestInput({ mode: 'iperf3', host: '192.168.10.2', port: 5201, duration_s: 5, parallel: 9 }), /并发/);
});

test('port mirror card enables, renders live badge + reboot warning, and stops mirroring cleanly', async () => {
  const dom = installMiniDom();
  try {
    const store = createStore({ viewMode: 'live' });
    const toasts = [];
    store.toast = (m, t) => toasts.push({ m, t });

    const mirrorState = {
      ok: true,
      tc_available: true,
      runtime_only: true,
      reboot_clears: true,
      active: false,
      mirror: { active: false, source_dev: '', dest_dev: '', direction: 'both', started_at_sec: 0 },
      interfaces: [
        { name: 'pon0', operstate: 'up', speed: '10000', kind: 'wan', dest_recommended: false },
        { name: 'lan1', operstate: 'up', speed: '2500', kind: 'lan', dest_recommended: true },
        { name: 'lan2', operstate: 'down', speed: '', kind: 'lan', dest_recommended: true },
      ],
    };
    const speedState = {
      ok: true,
      busy: false,
      curl_available: true,
      iperf3: { available: false, binary: null },
      presets: [{ id: 'cf_25m', label: 'Cloudflare 测速 (25 MB)', url: 'https://speed.cloudflare.com/__down?bytes=25000000' }],
      history: [],
    };
    const posts = [];
    const ctx = {
      store,
      api: {
        get: async (url) => (url === '/api/services/port-mirror' ? structuredClone(mirrorState) : structuredClone(speedState)),
        post: async (url, body) => {
          posts.push({ url, body });
          if (url === '/api/services/port-mirror') {
            if (body.action === 'enable') {
              mirrorState.active = true;
              mirrorState.mirror = {
                active: true,
                source_dev: body.source_dev,
                dest_dev: body.dest_dev,
                direction: body.direction,
                started_at_sec: 1735000000,
              };
              return { ok: true, active: true, message: `已开启镜像：${body.source_dev} → ${body.dest_dev}` };
            }
            mirrorState.active = false;
            mirrorState.mirror = { active: false, source_dev: '', dest_dev: '', direction: 'both', started_at_sec: 0 };
            return { ok: true, active: false, message: '已停止端口镜像抓包' };
          }
          return { ok: true };
        },
      },
    };

    const sec = await createMirrorSpeedSection(ctx);
    const txt0 = dom.collectText(sec);
    assert.ok(txt0.includes('端口镜像抓包'), txt0);
    assert.ok(txt0.includes('重启自动清除'), txt0);

    // Enable mirror
    const startBtn = dom.findAll(sec, (n) => n.tagName === 'BUTTON' && dom.collectText(n).includes('开启端口镜像'))[0];
    assert.ok(startBtn);
    await startBtn.click();

    assert.equal(posts.length, 1);
    assert.deepEqual(posts[0], {
      url: '/api/services/port-mirror',
      body: { action: 'enable', source_dev: 'pon0', dest_dev: 'lan1', direction: 'both' },
    });
    const txt1 = dom.collectText(sec);
    assert.ok(txt1.includes('镜像中 · pon0 → lan1'), txt1);

    // Stop mirror
    const stopBtn = dom.findAll(sec, (n) => n.tagName === 'BUTTON' && dom.collectText(n).includes('停止镜像'))[0];
    assert.ok(stopBtn);
    await stopBtn.click();

    assert.equal(posts.length, 2);
    assert.deepEqual(posts[1], { url: '/api/services/port-mirror', body: { action: 'disable' } });
    assert.ok(dom.collectText(sec).includes('未启用'));
  } finally {
    dom.restore();
  }
});

test('speedtest card supports HTTP & iperf3 mode switch, live tiles, history, and replay read-only guard', async () => {
  const dom = installMiniDom();
  try {
    const store = createStore({ viewMode: 'live' });
    const toasts = [];
    store.toast = (m, t) => toasts.push({ m, t });

    const speedState = {
      ok: true,
      busy: false,
      curl_available: true,
      iperf3: { available: true, binary: '/usr/bin/iperf3' },
      presets: [
        { id: 'cf_25m', label: 'Cloudflare 测速 (25 MB)', url: 'https://speed.cloudflare.com/__down?bytes=25000000' },
      ],
      history: [],
    };
    const posts = [];
    const ctx = {
      store,
      api: {
        get: async (url) => {
          if (url === '/api/services/port-mirror') {
            return { ok: true, tc_available: true, active: false, mirror: { active: false }, interfaces: [] };
          }
          return structuredClone(speedState);
        },
        post: async (url, body) => {
          posts.push({ url, body });
          if (body.mode === 'http') {
            const r = {
              ok: true,
              available: true,
              mode: 'http',
              server_label: 'Cloudflare 测速 (25 MB)',
              download_mbps: 912.45,
              upload_mbps: null,
              ttfb_ms: 14.2,
              bytes: 25000000,
              elapsed_ms: 2190,
            };
            speedState.history.unshift({ ...r, ts_sec: 1735000100, direction: 'download' });
            return r;
          }
          if (body.mode === 'iperf3') {
            const r = {
              ok: true,
              available: true,
              mode: 'iperf3',
              direction: 'download',
              server_label: `${body.host}:${body.port}`,
              download_mbps: 2340.5,
              upload_mbps: null,
              ttfb_ms: null,
              bytes: 1462812500,
              elapsed_ms: 5000,
              retransmits: 1,
            };
            speedState.history.unshift({ ...r, ts_sec: 1735000200 });
            return r;
          }
          return { ok: true };
        },
      },
    };

    const sec = await createMirrorSpeedSection(ctx);
    // Run HTTP speedtest
    const runHttp = dom.findAll(sec, (n) => n.tagName === 'BUTTON' && dom.collectText(n).includes('开始宽带测速'))[0];
    assert.ok(runHttp);
    await runHttp.click();
    assert.equal(posts[0].body.mode, 'http');
    assert.equal(posts[0].body.preset, 'cf_25m');
    assert.ok(dom.collectText(sec).includes('912.45 Mbps'));
    assert.ok(dom.collectText(sec).includes('14.2 ms'));
    assert.equal(sec._sseBusy(), true);

    // Switch to iperf3 tab and run
    const iperfTab = dom.findAll(sec, (n) => n.tagName === 'BUTTON' && dom.collectText(n).includes('iperf3'))[0];
    assert.ok(iperfTab);
    await iperfTab.click();

    const hostIn = dom.findAll(sec, (n) => n.attrs?.['aria-label'] === 'iperf3 服务器地址')[0];
    assert.ok(hostIn);
    hostIn.value = '192.168.10.2';
    await hostIn.dispatch('input');

    const runIperf = dom.findAll(sec, (n) => n.tagName === 'BUTTON' && dom.collectText(n).includes('开始 iperf3 测速'))[0];
    assert.ok(runIperf);
    await runIperf.click();
    assert.equal(posts[1].body.mode, 'iperf3');
    assert.equal(posts[1].body.host, '192.168.10.2');
    assert.equal(posts[1].body.reverse, true);
    assert.ok(dom.collectText(sec).includes('2.34 Gbps'));

    // Verify mounted cleanly under services/tools 3 symmetric tabs AND replay mode disables mutating buttons
    const replayStore = createStore({ viewMode: 'replay' });
    const toolsView = await renderServicesView({
      store: replayStore,
      api: {
        isReplayMode: () => true,
        get: async (u) => {
          if (u === '/api/services/tools') return { ok: true, ttyd: { configured: true, running: false, port: '7681' }, recent_tasks: [] };
          if (u === '/api/services/port-mirror') return { ok: true, tc_available: true, active: false, mirror: { active: false }, interfaces: [{ name: 'pon0', kind: 'wan', operstate: 'up' }, { name: 'lan1', kind: 'lan', operstate: 'up', dest_recommended: true }] };
          if (u === '/api/services/speedtest') return structuredClone(speedState);
          return { interfaces: [], leases: [], static_leases: [] };
        },
        post: async () => { throw new Error('must never POST in replay mode'); },
      },
    }, 'tools');
    const topTabList = dom.findAll(toolsView, (n) => String(n.className || '').includes('sym-subtabs'))[0];
    assert.ok(topTabList, 'services/tools must render a .sym-subtabs top bar');
    const toolTabs = dom.findAll(topTabList, (n) => n.tagName === 'BUTTON' && n.attrs?.role === 'tab');
    assert.deepEqual(
      toolTabs.map((b) => dom.collectText(b).trim()),
      ['连通性诊断', '局域网测速 (iPerf3)', 'Web 终端与端口镜像'],
      'services/tools must render 3 symmetric tabs'
    );
    await toolTabs[1].click();
    assert.ok(dom.collectText(toolsView).includes('局域网与宽带测速 (iPerf3)'), dom.collectText(toolsView));
    await toolTabs[2].click();
    const viewTxt = dom.collectText(toolsView);
    assert.ok(viewTxt.includes('端口镜像抓包'), viewTxt);
    const mirrorBtn = dom.findAll(toolsView, (n) => n.tagName === 'BUTTON' && dom.collectText(n).includes('开启端口镜像'))[0];
    assert.equal(mirrorBtn.disabled, true);
  } finally {
    dom.restore();
  }
});

test('missing tc / iperf3 binaries show honest guidance, and custom HTTP URL + allow_lan + clear_history work', async () => {
  const dom = installMiniDom();
  try {
    const store = createStore({ viewMode: 'live' });
    const toasts = [];
    store.toast = (m, t) => toasts.push({ m, t });
    const posts = [];
    const speedState = {
      ok: true,
      busy: false,
      curl_available: true,
      iperf3: { available: false, binary: null },
      presets: [{ id: 'cf_25m', label: 'Cloudflare 测速 (25 MB)', url: 'https://speed.cloudflare.com/__down?bytes=25000000' }],
      history: [
        { ts_sec: 1735000000, mode: 'http', direction: 'download', server_label: 'nas.lan', download_mbps: 1200, upload_mbps: null, ttfb_ms: 2.1, bytes: 100000000, elapsed_ms: 666 },
      ],
    };

    const ctx = {
      store,
      api: {
        get: async (url) => {
          if (url === '/api/services/port-mirror') {
            return {
              ok: true,
              tc_available: false,
              active: false,
              mirror: { active: false },
              interfaces: [
                { name: 'pon0', kind: 'wan', operstate: 'up' },
                { name: 'lan1', kind: 'lan', operstate: 'up', dest_recommended: true },
              ],
            };
          }
          return structuredClone(speedState);
        },
        post: async (url, body) => {
          posts.push({ url, body });
          if (body.action === 'clear_history') {
            speedState.history = [];
            return { ok: true };
          }
          return { ok: true, mode: 'http', server_label: body.url, download_mbps: 1850.25, ttfb_ms: 1.5, bytes: 50000000, elapsed_ms: 216 };
        },
      },
    };

    const sec = await createMirrorSpeedSection(ctx);
    const txt = dom.collectText(sec);
    assert.ok(txt.includes('缺少抓包组件') && txt.includes('未检测到抓包镜像组件'), txt);
    assert.doesNotMatch(txt, /tc-tiny/, 'must not leak raw tc-tiny package name in UI');
    const startMirror = dom.findAll(sec, (n) => n.tagName === 'BUTTON' && dom.collectText(n).includes('开启端口镜像'))[0];
    assert.equal(startMirror.disabled, true);

    // Switch HTTP preset to custom URL + enable allow_lan
    const presetSel = dom.findAll(sec, (n) => n.attrs?.['aria-label'] === '测速节点预设')[0];
    presetSel.value = 'custom';
    await presetSel.dispatch('change');

    const urlIn = dom.findAll(sec, (n) => n.attrs?.['aria-label'] === '自定义测速 URL')[0];
    assert.equal(urlIn.disabled, false);
    urlIn.value = 'http://192.168.10.50:8080/100m.bin';
    await urlIn.dispatch('input');

    const lanChk = dom.findAll(sec, (n) => n.attrs?.['aria-label'] === '允许局域网测速节点')[0];
    lanChk.checked = true;
    await lanChk.dispatch('change');

    const runHttp = dom.findAll(sec, (n) => n.tagName === 'BUTTON' && dom.collectText(n).includes('开始宽带测速'))[0];
    await runHttp.click();
    assert.deepEqual(posts[0], {
      url: '/api/services/speedtest',
      body: {
        mode: 'http',
        preset: '',
        url: 'http://192.168.10.50:8080/100m.bin',
        duration_s: 8,
        streams: 2,
        allow_lan: true,
      },
    });

    // Clear history (requires confirmation modal)
    const clrBtn = dom.findAll(sec, (n) => n.tagName === 'BUTTON' && dom.collectText(n).includes('清空历史'))[0];
    assert.ok(clrBtn);
    await clrBtn.click();
    assert.equal(posts.length, 1, 'clear_history must wait for confirmation modal');
    const modal = store.getState().modal;
    assert.ok(modal && modal.open, 'clear_history must open confirmation modal');
    const cfmBtns = dom.findAll(modal.footer || modal.content, (n) => n.tagName === 'BUTTON' && dom.collectText(n).includes('清空'));
    assert.ok(cfmBtns.length > 0, 'confirmation modal must expose confirm button');
    await cfmBtns[0].click();
    assert.deepEqual(posts[1], { url: '/api/services/speedtest', body: { action: 'clear_history' } });

    // Switch to iperf3 tab -> honest unavailable notice + disabled button
    const iperfTab = dom.findAll(sec, (n) => n.tagName === 'BUTTON' && dom.collectText(n).includes('iperf3'))[0];
    await iperfTab.click();
    const iperfTxt = dom.collectText(sec);
    assert.ok(iperfTxt.includes('未安装内置测速服务 (iPerf3)'), iperfTxt);
    const runIperf = dom.findAll(sec, (n) => n.tagName === 'BUTTON' && dom.collectText(n).includes('开始 iperf3 测速'))[0];
    assert.equal(runIperf.disabled, true);
  } finally {
    dom.restore();
  }
});

test('mirrorFormState preserves selections across busy/failed POST and _sseBusy protects all uncommitted edits', async () => {
  const dom = installMiniDom();
  try {
    const store = createStore({ viewMode: 'live' });
    const toasts = [];
    store.toast = (m, t) => toasts.push({ m, t });

    let shouldFail = true;
    const mirrorState = {
      ok: true,
      tc_available: true,
      active: false,
      mirror: { active: false, source_dev: '', dest_dev: '', direction: 'both', started_at_sec: 0 },
      interfaces: [
        { name: 'pon0', operstate: 'up', speed: '10000', kind: 'wan', dest_recommended: false },
        { name: 'lan1', operstate: 'up', speed: '2500', kind: 'lan', dest_recommended: true },
        { name: 'lan2', operstate: 'up', speed: '1000', kind: 'lan', dest_recommended: true },
      ],
    };
    const speedState = {
      ok: true,
      busy: false,
      curl_available: true,
      iperf3: { available: true, binary: '/usr/bin/iperf3' },
      presets: [{ id: 'cf_25m', label: 'Cloudflare 测速 (25 MB)', url: 'https://speed.cloudflare.com/__down?bytes=25000000' }],
      history: [],
    };
    const posts = [];
    const ctx = {
      store,
      api: {
        get: async (url) => (url === '/api/services/port-mirror' ? structuredClone(mirrorState) : structuredClone(speedState)),
        post: async (url, body) => {
          posts.push({ url, body });
          if (shouldFail) throw new Error('simulated kernel error');
          mirrorState.active = true;
          mirrorState.mirror = {
            active: true,
            source_dev: body.source_dev,
            dest_dev: body.dest_dev,
            direction: body.direction,
            started_at_sec: 1735000300,
          };
          return { ok: true, active: true };
        },
      },
    };

    const sec = await createMirrorSpeedSection(ctx);
    // Clean default state: SSE silent refresh is allowed
    assert.equal(sec._sseBusy(), false);

    // 1. User changes mirror selections -> _sseBusy() becomes true immediately
    const srcSel = dom.findAll(sec, (n) => n.attrs?.['aria-label'] === '镜像源端口')[0];
    const dirSel = dom.findAll(sec, (n) => n.attrs?.['aria-label'] === '镜像方向')[0];
    const dstSel = dom.findAll(sec, (n) => n.attrs?.['aria-label'] === '镜像目标端口')[0];
    srcSel.value = 'lan1';
    await srcSel.dispatch('change');
    dirSel.value = 'ingress';
    await dirSel.dispatch('change');
    dstSel.value = 'lan2';
    await dstSel.dispatch('change');
    assert.equal(sec._sseBusy(), true);

    // 2. Failed POST must NOT wipe user's chosen source/direction/dest dropdown values!
    const startBtn1 = dom.findAll(sec, (n) => n.tagName === 'BUTTON' && dom.collectText(n).includes('开启端口镜像'))[0];
    await startBtn1.click();
    assert.equal(posts.length, 1);
    assert.deepEqual(posts[0].body, { action: 'enable', source_dev: 'lan1', dest_dev: 'lan2', direction: 'ingress' });

    const srcAfterFail = dom.findAll(sec, (n) => n.attrs?.['aria-label'] === '镜像源端口')[0];
    const dirAfterFail = dom.findAll(sec, (n) => n.attrs?.['aria-label'] === '镜像方向')[0];
    const dstAfterFail = dom.findAll(sec, (n) => n.attrs?.['aria-label'] === '镜像目标端口')[0];
    assert.equal(srcAfterFail.value, 'lan1');
    assert.equal(dirAfterFail.value, 'ingress');
    assert.equal(dstAfterFail.value, 'lan2');
    assert.equal(sec._sseBusy(), true);

    // 3. Retry succeeds -> clears mirrorDirty, _sseBusy() returns false
    shouldFail = false;
    const startBtn2 = dom.findAll(sec, (n) => n.tagName === 'BUTTON' && dom.collectText(n).includes('开启端口镜像'))[0];
    await startBtn2.click();
    assert.equal(sec._sseBusy(), false);

    // 4. Switching to custom URL preset or iperf3 tab protects against SSE refresh immediately
    const presetSel = dom.findAll(sec, (n) => n.attrs?.['aria-label'] === '测速节点预设')[0];
    presetSel.value = 'custom';
    await presetSel.dispatch('change');
    assert.equal(sec._sseBusy(), true);

    // Fresh section switching straight to iperf3 tab also sets _sseBusy() === true
    const sec2 = await createMirrorSpeedSection(ctx);
    assert.equal(sec2._sseBusy(), false);
    const iperfTab = dom.findAll(sec2, (n) => n.tagName === 'BUTTON' && dom.collectText(n).includes('iperf3'))[0];
    await iperfTab.click();
    assert.equal(sec2._sseBusy(), true);
  } finally {
    dom.restore();
  }
});
