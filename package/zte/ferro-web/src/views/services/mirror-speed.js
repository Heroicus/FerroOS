// SPDX-License-Identifier: GPL-2.0-only
// FerroOS OEM Parity Track 2 — Runtime Port Mirroring Capture & On-Router Local Speedtest
// Zero external dependencies; zero hardcoded external URLs; strict input & replay-mode guards.

import {
  fmtBytes, fmtTimestamp, h, patchChildren,
  renderField as fi, renderSelect as so, renderSwitchRow as sw,
  renderModalActions as mf, renderAlert as al, renderBadge as bg,
  renderCard as cd, renderDataTable as dt, renderStatTile as tile, renderTabs as tabs,
} from '../../lib/ui-kit.js';

const API_MIRROR = '/api/services/port-mirror';
const API_SPEED = '/api/services/speedtest';
const SPEED_TO = { timeoutMs: 45000 };
const MIRROR_TO = { timeoutMs: 15000 };

const tr = (v) => String(v ?? '').trim();
const arr = (v) => Array.isArray(v) ? v : [];
const el = (t, c, ...k) => h(t, c ? { class: c } : null, ...k);
const st = (...k) => el('div', 'stack', ...k);
const rw = (...k) => el('div', 'row', ...k);
const dot = (t) => h('span', { class: `status-dot${t ? ` is-${t}` : ''}`, 'aria-hidden': 'true' });
const head = (t, b, r, dtTone) => h('div', { class: 'spread', style: { width: '100%' } }, rw(h('h3', null, dtTone ? dot(dtTone) : null, t), b || null), r || null);
const isRep = (c) => Boolean(c?.api?.isReplayMode?.() || c?.store?.getState?.()?.viewMode === 'replay');
const toast = (c, m, tone = 'info') => { if (typeof c?.store?.toast === 'function') c.store.toast(m, tone); };
const errText = (e) => String(e?.message || e || '未知错误');

const DIRECTION_LABELS = {
  both: '双向流量 (入向 + 出向)',
  ingress: '仅入向流量',
  egress: '仅出向流量',
};

export function formatMbps(mbps) {
  const n = Number(mbps);
  if (mbps === null || mbps === undefined || !Number.isFinite(n)) return '--';
  if (n >= 1000) return `${(n / 1000).toFixed(2)} Gbps`;
  return `${n.toFixed(2)} Mbps`;
}

export function formatIfaceOption(iface) {
  const name = tr(iface?.name);
  const state = tr(iface?.operstate).toLowerCase() === 'up' ? '已连接' : '未连接';
  const sp = Number(iface?.speed);
  const speedTxt = Number.isFinite(sp) && sp > 0
    ? (sp >= 1000 ? `${(sp / 1000).toFixed(sp % 1000 === 0 ? 0 : 1)}G` : `${sp}M`)
    : '';
  const role = iface?.kind === 'wan' ? 'WAN' : iface?.kind === 'wlan' ? 'WLAN' : 'LAN';
  return `${name} (${[role, state, speedTxt].filter(Boolean).join(' · ')})`;
}

export function validateMirrorSelection(sourceDev, destDev, direction) {
  const src = tr(sourceDev);
  const dst = tr(destDev);
  const dir = tr(direction || 'both').toLowerCase();
  const devRe = /^[A-Za-z0-9][A-Za-z0-9_.-]{0,14}$/;
  if (!devRe.test(src) || src.includes('..')) return '请选择有效的源端口接口';
  if (!devRe.test(dst) || dst.includes('..')) return '请选择有效的目标抓包端口';
  if (src === dst) return '源端口与目标端口不能相同（会导致镜像环路）';
  if (!['both', 'ingress', 'egress'].includes(dir)) return '镜像方向仅支持 both / ingress / egress';
  return null;
}

export function validateSpeedtestInput(payload) {
  const mode = tr(payload?.mode || 'http').toLowerCase();
  const dur = Number(payload?.duration_s);
  if (!Number.isInteger(dur) || dur < 3 || dur > 15) {
    return '测速时长须为 3–15 秒的整数';
  }
  if (mode === 'http') {
    const preset = tr(payload?.preset);
    const url = tr(payload?.url);
    const streams = Number(payload?.streams ?? 2);
    if (!Number.isInteger(streams) || streams < 1 || streams > 4) {
      return '并发连接数须为 1–4 的整数';
    }
    if (preset === 'custom' || url) {
      if (!/^https?:\/\/[^\s'"`$;|<>\\]+$/i.test(url) || url.length > 512) {
        return '请输入合法的 http:// 或 https:// 测速地址';
      }
      if (/^https?:\/\/[^/]*@/i.test(url)) {
        return '测速 URL 不允许包含认证信息 (@)';
      }
    } else if (!preset) {
      return '请选择测速节点预设或输入自定义 URL';
    }
    return null;
  }
  if (mode === 'iperf3') {
    const host = tr(payload?.host);
    const port = Number(payload?.port ?? 5201);
    const parallel = Number(payload?.parallel ?? 1);
    if (!host || host.length > 253 || host.startsWith('-') || /[\s'"`$;|&<>\/\\]/.test(host)) {
      return '请输入有效的 iperf3 服务器 IP 或域名';
    }
    if (!Number.isInteger(port) || port < 1 || port > 65535) {
      return 'iperf3 端口须为 1–65535 的整数';
    }
    if (!Number.isInteger(parallel) || parallel < 1 || parallel > 4) {
      return 'iperf3 并发流数须为 1–4 的整数';
    }
    return null;
  }
  return '不支持的测速模式';
}

function goStore(c) {
  if (typeof c?.store?.navigate === 'function') c.store.navigate('system/extensions');
  else if (globalThis.location) globalThis.location.hash = '#system/extensions';
}

export async function createMirrorSpeedPanels(c, rel) {
  const [mRes, sRes] = await Promise.allSettled([
    c.api.get(API_MIRROR),
    c.api.get(API_SPEED),
  ]);

  let mirrorData = mRes.status === 'fulfilled' && mRes.value ? mRes.value : null;
  let speedData = sRes.status === 'fulfilled' && sRes.value ? sRes.value : null;

  let disposed = false;
  let mirrorBusy = false;
  let speedBusy = false;
  let hasResult = false;
  let mirrorDirty = false;
  let speedDirty = false;

  const mirrorSlot = h('div');
  const speedSlot = h('div');
  let speedMode = 'http';
  let lastSpeedRes = null;

  const mirrorFormState = {
    initialized: false,
    source_dev: '',
    dest_dev: '',
    direction: 'both',
  };

  function guardWrite() {
    if (isRep(c)) {
      toast(c, '回放模式只读', 'warn');
      return false;
    }
    return true;
  }

  async function refreshMirror() {
    try {
      const next = await c.api.get(API_MIRROR);
      if (disposed) return;
      if (next) mirrorData = next;
    } catch (_) {}
    if (!disposed) paintMirror();
  }

  async function refreshSpeed() {
    try {
      const next = await c.api.get(API_SPEED);
      if (disposed) return;
      if (next) speedData = next;
    } catch (_) {}
    if (!disposed) paintSpeed();
  }

  // ==========================================================================
  // Card 1: 端口镜像抓包
  // ==========================================================================
  function paintMirror() {
    if (disposed) return;
    if (!mirrorData) {
      patchChildren(mirrorSlot, [cd(
        head('端口镜像抓包', bg('muted', '不可用')),
        al('info', '暂未读取到端口镜像接口信息', '当前运行环境不支持或后端未响应端口镜像服务。')
      )]);
      return;
    }

    const rep = isRep(c);
    const tcOk = mirrorData.tc_available !== false;
    const active = Boolean(mirrorData.active || mirrorData.mirror?.active);
    const cur = mirrorData.mirror || {};
    const ifaces = arr(mirrorData.interfaces);
    const srcOpts = ifaces.map((it) => [it.name, formatIfaceOption(it)]);
    const dstSorted = [...ifaces].sort((a, b) => Number(Boolean(b.dest_recommended)) - Number(Boolean(a.dest_recommended)));
    const dstOpts = dstSorted.map((it) => [it.name, formatIfaceOption(it)]);

    const defSrc = cur.source_dev && ifaces.some((i) => i.name === cur.source_dev)
      ? cur.source_dev
      : (ifaces[0]?.name || '');
    const defDst = cur.dest_dev && ifaces.some((i) => i.name === cur.dest_dev)
      ? cur.dest_dev
      : (dstSorted.find((i) => i.name !== defSrc)?.name || dstSorted[0]?.name || '');
    const defDir = ['both', 'ingress', 'egress'].includes(cur.direction) ? cur.direction : 'both';

    if (!mirrorFormState.initialized || !mirrorDirty) {
      mirrorFormState.source_dev = defSrc;
      mirrorFormState.dest_dev = defDst;
      mirrorFormState.direction = defDir;
      mirrorFormState.initialized = true;
    } else {
      if (!ifaces.some((i) => i.name === mirrorFormState.source_dev)) mirrorFormState.source_dev = defSrc;
      if (!ifaces.some((i) => i.name === mirrorFormState.dest_dev)) mirrorFormState.dest_dev = defDst;
      if (!['both', 'ingress', 'egress'].includes(mirrorFormState.direction)) mirrorFormState.direction = defDir;
    }

    const srcSel = so(srcOpts.length ? srcOpts : [['', '无可用接口']], mirrorFormState.source_dev, { disabled: rep || mirrorBusy || !srcOpts.length, 'aria-label': '镜像源端口' });
    const dirSel = so([
      ['both', DIRECTION_LABELS.both],
      ['ingress', DIRECTION_LABELS.ingress],
      ['egress', DIRECTION_LABELS.egress],
    ], mirrorFormState.direction, { disabled: rep || mirrorBusy, 'aria-label': '镜像方向' });
    const dstSel = so(dstOpts.length ? dstOpts : [['', '无可用目标端口']], mirrorFormState.dest_dev, { disabled: rep || mirrorBusy || !dstOpts.length, 'aria-label': '镜像目标端口' });

    srcSel.addEventListener('change', () => {
      mirrorFormState.source_dev = srcSel.value;
      mirrorDirty = true;
    });
    dirSel.addEventListener('change', () => {
      mirrorFormState.direction = dirSel.value;
      mirrorDirty = true;
    });
    dstSel.addEventListener('change', () => {
      mirrorFormState.dest_dev = dstSel.value;
      mirrorDirty = true;
    });

    const startBtn = h('button', {
      type: 'button',
      class: 'btn btn-primary btn-sm',
      disabled: rep || mirrorBusy || !tcOk || ifaces.length < 2,
      'data-mutates-hw': 'true',
      onClick: async () => {
        if (!guardWrite() || mirrorBusy) return;
        mirrorFormState.source_dev = srcSel.value;
        mirrorFormState.dest_dev = dstSel.value;
        mirrorFormState.direction = dirSel.value;
        const err = validateMirrorSelection(mirrorFormState.source_dev, mirrorFormState.dest_dev, mirrorFormState.direction);
        if (err) { toast(c, err, 'warn'); return; }
        mirrorBusy = true;
        paintMirror();
        try {
          const res = await c.api.post(API_MIRROR, {
            action: 'enable',
            source_dev: mirrorFormState.source_dev,
            dest_dev: mirrorFormState.dest_dev,
            direction: mirrorFormState.direction,
          }, MIRROR_TO);
          if (res?.ok === false) throw new Error(res.message || res.error || '启用端口镜像失败');
          mirrorDirty = false;
          mirrorFormState.initialized = false;
          toast(c, res?.message || `已开启镜像：${mirrorFormState.source_dev} → ${mirrorFormState.dest_dev}`, 'ok');
          await refreshMirror();
        } catch (e) {
          mirrorDirty = true;
          toast(c, `开启镜像失败：${errText(e)}`, 'danger');
        } finally {
          mirrorBusy = false;
          if (!disposed) paintMirror();
        }
      },
    }, mirrorBusy ? '应用中…' : active ? '更新镜像规则' : '开启端口镜像');

    const stopBtn = active ? h('button', {
      type: 'button',
      class: 'btn btn-danger btn-sm',
      disabled: rep || mirrorBusy,
      'data-mutates-hw': 'true',
      onClick: async () => {
        if (!guardWrite() || mirrorBusy) return;
        mirrorBusy = true;
        paintMirror();
        try {
          const res = await c.api.post(API_MIRROR, { action: 'disable' }, MIRROR_TO);
          if (res?.ok === false) throw new Error(res.message || res.error || '停止端口镜像失败');
          mirrorDirty = false;
          mirrorFormState.initialized = false;
          toast(c, res?.message || '已停止端口镜像抓包', 'ok');
          await refreshMirror();
        } catch (e) {
          toast(c, `停止镜像失败：${errText(e)}`, 'danger');
        } finally {
          mirrorBusy = false;
          if (!disposed) paintMirror();
        }
      },
    }, '停止镜像') : null;

    const statusBadge = !tcOk
      ? bg('warn', '缺少抓包组件')
      : active
        ? bg('ok', `镜像中 · ${cur.source_dev} → ${cur.dest_dev}`)
        : bg('muted', '未启用');

    patchChildren(mirrorSlot, [cd(
      head('端口镜像抓包', statusBadge, rw(stopBtn, startBtn), !tcOk ? 'warn' : active ? 'ok' : ''),
      st(
        al('warn', '临时运行时抓包镜像（重启自动清除）', '镜像规则通过硬件/内核实时抓包镜像生效，不写入持久化配置、不影响现有流控队列；路由器重启后自动失效。抓包主机请接入目标 LAN 口并使用 Wireshark 监听。'),
        !tcOk ? al('danger', '未检测到抓包镜像组件', '当前系统未检测到实时抓包镜像支持组件，请安装相关网络组件后重试。') : null,
        active ? el('div', 'soft-panel spread',
          rw(dot('ok'), h('strong', { class: 'mono' }, `${cur.source_dev} (${DIRECTION_LABELS[cur.direction] || cur.direction}) → ${cur.dest_dev}`)),
          h('span', { class: 'mono t-caption t-muted' }, cur.started_at_sec ? `开启于 ${fmtTimestamp(cur.started_at_sec)}` : '运行时生效中')
        ) : null,
        el('div', 'grid-2',
          fi('源端口（被抓包接口）', srcSel),
          fi('目标端口（接抓包电脑）', dstSel)
        ),
        fi('镜像方向', dirSel)
      )
    )]);
  }

  // ==========================================================================
  // Card 2: 本机宽带 / iperf3 测速
  // ==========================================================================
  const formState = {
    preset: '',
    customUrl: '',
    httpDuration: '8',
    httpStreams: '2',
    allowLan: false,
    iperfHost: '',
    iperfPort: '5201',
    iperfDuration: '5',
    iperfReverse: 'true',
    iperfParallel: '1',
  };

  function paintSpeed() {
    if (disposed) return;
    if (!speedData) {
      patchChildren(speedSlot, [cd(
        head('局域网与宽带测速 (iPerf3)', bg('muted', '不可用')),
        al('info', '暂未读取到内置测速服务状态', '后端未响应内置测速服务请求，请稍后重试。')
      )]);
      return;
    }

    const rep = isRep(c);
    const presets = arr(speedData.presets);
    if (!formState.preset) formState.preset = presets[0]?.id || 'custom';
    const iperfAvail = Boolean(speedData.iperf3?.available);
    const history = arr(speedData.history);

    const modeTabs = tabs([
      { id: 'http', label: 'HTTP / HTTPS 宽带测速' },
      { id: 'iperf3', label: iperfAvail ? 'iperf3 客户端测速' : 'iperf3（未安装）' },
    ], speedMode, (id) => {
      if (speedBusy) return;
      speedMode = id;
      paintSpeed();
    });
    modeTabs.className = 'subtabs sym-subtabs';

    const formBody = st();
    if (speedMode === 'http') {
      const presetOpts = [
        ...presets.map((p) => [p.id, p.label]),
        ['custom', '自定义 HTTP / HTTPS URL'],
      ];
      const presetSel = so(presetOpts, formState.preset, { disabled: rep || speedBusy, 'aria-label': '测速节点预设' });
      const resolvePresetUrl = (id) => (id === 'custom' ? formState.customUrl : (presets.find((p) => p.id === id)?.url || ''));
      const urlIn = h('input', {
        class: 'input mono',
        type: 'url',
        value: resolvePresetUrl(formState.preset),
        placeholder: 'http:// 或 https:// 测速直链',
        disabled: rep || speedBusy || formState.preset !== 'custom',
        'aria-label': '自定义测速 URL',
      });
      urlIn.value = resolvePresetUrl(formState.preset);
      const durIn = h('input', {
        class: 'input mono',
        type: 'number',
        min: '3',
        max: '15',
        value: formState.httpDuration,
        disabled: rep || speedBusy,
        'aria-label': 'HTTP 测速时长',
      });
      const streamSel = so([['1', '1 线程'], ['2', '2 线程（推荐）'], ['4', '4 线程']], formState.httpStreams, { disabled: rep || speedBusy, 'aria-label': 'HTTP 并发线程' });
      const streamLabel = h('span', null);
      const isHttps = () => /^https:/i.test(tr(urlIn.value));
      const syncStreams = () => {
        streamSel.disabled = rep || speedBusy || isHttps();
        streamSel.value = isHttps() ? '1' : formState.httpStreams;
        streamLabel.textContent = isHttps() ? '并发流数（HTTPS 仅支持单流）' : '并发流数';
      };
      syncStreams();
      const lanChk = h('input', { type: 'checkbox', class: 'apple-switch', role: 'switch', checked: formState.allowLan, disabled: rep || speedBusy, 'aria-label': '允许局域网测速节点' });

      // Update URL & stream inputs in-place on preset change (no full card DOM rebuild / focus loss)
      presetSel.addEventListener('change', () => {
        formState.preset = presetSel.value;
        urlIn.value = resolvePresetUrl(formState.preset);
        urlIn.disabled = rep || speedBusy || formState.preset !== 'custom';
        speedDirty = true;
        syncStreams();
      });
      urlIn.addEventListener('input', () => { formState.customUrl = urlIn.value; speedDirty = true; syncStreams(); });
      durIn.addEventListener('input', () => { formState.httpDuration = durIn.value; speedDirty = true; });
      streamSel.addEventListener('change', () => { formState.httpStreams = streamSel.value; speedDirty = true; });
      lanChk.addEventListener('change', () => { formState.allowLan = lanChk.checked; speedDirty = true; });

      const runHttpBtn = h('button', {
        type: 'button',
        class: 'btn btn-primary btn-sm',
        disabled: rep || speedBusy,
        'data-mutates-hw': 'true',
        onClick: async () => {
          if (!guardWrite() || speedBusy) return;
          const payload = {
            mode: 'http',
            preset: formState.preset === 'custom' ? '' : formState.preset,
            url: formState.preset === 'custom' ? tr(formState.customUrl) : '',
            duration_s: Number(formState.httpDuration),
            streams: isHttps() ? 1 : Number(formState.httpStreams),
            allow_lan: Boolean(formState.allowLan),
          };
          const err = validateSpeedtestInput({ ...payload, preset: formState.preset });
          if (err) { toast(c, err, 'warn'); return; }
          speedBusy = true;
          paintSpeed();
          try {
            const res = await c.api.post(API_SPEED, payload, SPEED_TO);
            if (res?.ok === false) throw new Error(res.message || res.error || 'HTTP 测速失败');
            lastSpeedRes = res;
            hasResult = true;
            toast(c, `测速完成：下行 ${formatMbps(res.download_mbps)}`, 'ok');
            await refreshSpeed();
          } catch (e) {
            toast(c, `测速失败：${errText(e)}`, 'danger');
          } finally {
            speedBusy = false;
            if (!disposed) paintSpeed();
          }
        },
      }, speedBusy ? '测速中…' : '开始宽带测速');

      formBody.appendChild(el('div', 'grid-3',
        fi('测速节点', presetSel),
        fi('测试时长（3–15 秒）', durIn),
        fi(streamLabel, streamSel)
      ));
      formBody.appendChild(fi('测速地址 (HTTP / HTTPS)', urlIn));
      formBody.appendChild(sw('允许局域网测速目标', '默认拦截内网私有地址以保障安全；仅在测试局域网主机或本地测速服务时开启', lanChk));
      formBody.appendChild(h('div', { class: 'row sec-row-end', style: { justifyContent: 'flex-end' } }, runHttpBtn));
    } else {
      if (!iperfAvail) {
        formBody.appendChild(el('div', 'soft-panel svc-banner-row',
          al('warn', '未安装内置测速服务 (iPerf3)', '当前系统未检测到内置测速服务组件，请前往软件商店一键安装后即可测试 2.5G / 万兆局域网或专线吞吐。'),
          h('button', { type: 'button', class: 'btn btn-primary btn-sm', onClick: () => goStore(c) }, '前往软件商店 ↗')
        ));
      }

      const hostIn = h('input', {
        class: 'input mono',
        value: formState.iperfHost,
        placeholder: '192.168.10.2 或 iperf.example.com',
        disabled: rep || speedBusy || !iperfAvail,
        'aria-label': 'iperf3 服务器地址',
      });
      const portIn = h('input', {
        class: 'input mono',
        type: 'number',
        min: '1',
        max: '65535',
        value: formState.iperfPort,
        disabled: rep || speedBusy || !iperfAvail,
        'aria-label': 'iperf3 端口',
      });
      const dirSel = so([['true', '下行接收'], ['false', '上行发送']], formState.iperfReverse, { disabled: rep || speedBusy || !iperfAvail, 'aria-label': 'iperf3 测速方向' });
      const durIn = h('input', {
        class: 'input mono',
        type: 'number',
        min: '3',
        max: '15',
        value: formState.iperfDuration,
        disabled: rep || speedBusy || !iperfAvail,
        'aria-label': 'iperf3 测速时长',
      });
      const parSel = so([['1', '1 流'], ['2', '2 流'], ['4', '4 流']], formState.iperfParallel, { disabled: rep || speedBusy || !iperfAvail, 'aria-label': 'iperf3 并发流数' });

      hostIn.addEventListener('input', () => { formState.iperfHost = hostIn.value; speedDirty = true; });
      portIn.addEventListener('input', () => { formState.iperfPort = portIn.value; speedDirty = true; });
      dirSel.addEventListener('change', () => { formState.iperfReverse = dirSel.value; speedDirty = true; });
      durIn.addEventListener('input', () => { formState.iperfDuration = durIn.value; speedDirty = true; });
      parSel.addEventListener('change', () => { formState.iperfParallel = parSel.value; speedDirty = true; });

      const runIperfBtn = h('button', {
        type: 'button',
        class: 'btn btn-primary btn-sm',
        disabled: rep || speedBusy || !iperfAvail,
        'data-mutates-hw': 'true',
        onClick: async () => {
          if (!guardWrite() || speedBusy) return;
          const payload = {
            mode: 'iperf3',
            host: tr(formState.iperfHost),
            port: Number(formState.iperfPort),
            duration_s: Number(formState.iperfDuration),
            reverse: formState.iperfReverse === 'true',
            parallel: Number(formState.iperfParallel),
          };
          const err = validateSpeedtestInput(payload);
          if (err) { toast(c, err, 'warn'); return; }
          speedBusy = true;
          paintSpeed();
          try {
            const res = await c.api.post(API_SPEED, payload, SPEED_TO);
            if (res?.available === false) {
              toast(c, res.message || '未安装内置测速服务 (iPerf3)', 'warn');
              await refreshSpeed();
              return;
            }
            if (res?.ok === false) throw new Error(res.message || res.error || 'iperf3 测速失败');
            lastSpeedRes = res;
            hasResult = true;
            const rate = res.download_mbps ?? res.upload_mbps ?? res.throughput_mbps;
            toast(c, `iperf3 测速完成：${formatMbps(rate)}`, 'ok');
            await refreshSpeed();
          } catch (e) {
            toast(c, `iperf3 测速失败：${errText(e)}`, 'danger');
          } finally {
            speedBusy = false;
            if (!disposed) paintSpeed();
          }
        },
      }, speedBusy ? '压测中…' : '开始 iperf3 测速');

      formBody.appendChild(el('div', 'grid-2',
        fi('iPerf3 服务器主机 / IP', hostIn),
        fi('服务端口', portIn)
      ));
      formBody.appendChild(el('div', 'grid-3',
        fi('测试方向', dirSel),
        fi('测试时长（3–15 秒）', durIn),
        fi('并发流数', parSel)
      ));
      formBody.appendChild(h('div', { class: 'row sec-row-end', style: { justifyContent: 'flex-end' } }, runIperfBtn));
    }

    const latest = lastSpeedRes || history[0] || null;
    let kpiGrid = null;
    if (latest) {
      const isDl = latest.download_mbps != null;
      const primaryRate = isDl ? latest.download_mbps : (latest.upload_mbps ?? latest.throughput_mbps);
      const rateLabel = isDl ? '下行速率' : '上行速率';
      const latLabel = latest.ttfb_ms != null ? '首包延迟 (TTFB)' : latest.jitter_ms != null ? 'UDP 抖动' : 'TCP 重传次数';
      const latVal = latest.ttfb_ms != null
        ? `${Number(latest.ttfb_ms).toFixed(1)} ms`
        : latest.jitter_ms != null
          ? `${Number(latest.jitter_ms).toFixed(2)} ms`
          : latest.retransmits != null
            ? `${latest.retransmits} 次`
            : '--';
      kpiGrid = el('div', 'svc-kpi-grid',
        tile(rateLabel, formatMbps(primaryRate), latest.server_label || '--', 'ok'),
        tile(latLabel, latVal, latest.mode === 'iperf3' ? 'iperf3 链路指标' : latest.streams ? `实际并发 ${latest.streams} 流` : 'HTTP 首字节响应', 'info'),
        tile('传输数据量', fmtBytes(latest.bytes), latest.elapsed_ms ? `耗时 ${(Number(latest.elapsed_ms) / 1000).toFixed(2)} 秒` : '--', 'neutral')
      );
    }

    const doClearHistory = async () => {
      if (!guardWrite() || speedBusy) return;
      speedBusy = true;
      paintSpeed();
      try {
        await c.api.post(API_SPEED, { action: 'clear_history' }, MIRROR_TO);
        lastSpeedRes = null;
        hasResult = false;
        toast(c, '已清空测速历史记录', 'ok');
        await refreshSpeed();
      } catch (e) {
        toast(c, errText(e), 'danger');
      } finally {
        speedBusy = false;
        if (!disposed) paintSpeed();
      }
    };

    const clearBtn = history.length ? h('button', {
      type: 'button',
      class: 'btn btn-ghost btn-sm',
      disabled: rep || speedBusy,
      'data-mutates-hw': 'true',
      onClick: () => {
        if (!guardWrite() || speedBusy) return;
        if (typeof c.store?.openModal === 'function') {
          const okB = h('button', {
            type: 'button',
            class: 'btn btn-danger',
            onClick: async () => {
              okB.disabled = true;
              try {
                c.store.closeModal?.();
                await doClearHistory();
              } finally {
                if (okB.isConnected !== false) okB.disabled = false;
              }
            },
          }, '确认清空');
          c.store.openModal(
            '清空测速历史',
            al('warn', '操作确认', `确定清空全部 ${history.length} 条测速历史记录吗？此操作不可恢复。`),
            mf(c, okB)
          );
          return;
        }
        doClearHistory();
      },
    }, '清空历史') : null;

    const histTable = dt([
      { key: 'mode', label: '模式', mono: true, render: (r) => bg(r.mode === 'iperf3' ? 'info' : 'ok', r.mode === 'iperf3' ? 'iperf3' : 'HTTP') },
      { key: 'server_label', label: '测速节点', mono: true },
      { key: 'rate', label: '速率', mono: true, render: (r) => r.download_mbps != null ? `↓ ${formatMbps(r.download_mbps)}` : `↑ ${formatMbps(r.upload_mbps)}` },
      { key: 'latency', label: '延迟 / 重传', mono: true, render: (r) => r.ttfb_ms != null ? `${Number(r.ttfb_ms).toFixed(1)} ms` : r.retransmits != null ? `${r.retransmits} 次重传` : '--' },
      { key: 'bytes', label: '传输量', mono: true, render: (r) => fmtBytes(r.bytes) },
      { key: 'ts_sec', label: '时间', align: 'right', mono: true, render: (r) => fmtTimestamp(r.ts_sec) },
    ], history, '暂无本机测速记录，选择节点后点击「开始宽带测速」或切换至 iperf3 模式');

    const statusBadge = speedBusy
      ? bg('info', '测速进行中…')
      : bg('ok', iperfAvail ? 'HTTP + iperf3 就绪' : 'HTTP 测速就绪');

    patchChildren(speedSlot, [cd(
      head('局域网与宽带测速 (iPerf3)', statusBadge, clearBtn, speedBusy ? 'info' : 'ok'),
      st(modeTabs, formBody, kpiGrid, histTable)
    )]);
  }

  paintMirror();
  paintSpeed();

  const _sseBusy = () => Boolean(
    mirrorBusy
    || speedBusy
    || hasResult
    || mirrorDirty
    || speedDirty
    || speedMode !== 'http'
    || formState.preset === 'custom'
  );
  const _cleanup = () => { disposed = true; };
  void rel;
  return { speedEl: speedSlot, mirrorEl: mirrorSlot, _sseBusy, _cleanup };
}

export async function createMirrorSpeedSection(c, rel) {
  const { speedEl, mirrorEl, _sseBusy, _cleanup } = await createMirrorSpeedPanels(c, rel);
  const wrap = el('div', 'dual-panel-grid grid-2', speedEl, mirrorEl);
  wrap._sseBusy = _sseBusy;
  wrap._cleanup = _cleanup;
  return wrap;
}
