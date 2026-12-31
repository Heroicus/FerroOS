// SPDX-License-Identifier: GPL-2.0-only
// FerroOS 6.2.0 Initial Network & Wi-Fi 7 Guided Setup Assistant

import {
  h,
  patchChildren,
  ponInfo,
  renderRadarGrid,
  renderSwitchRow as swRow,
  renderForgeField,
  renderAlert as A,
  renderBadge as B,
  renderDataTable as T,
  renderStatTile as S,
} from '../../lib/ui-kit.js';
import { svgEl } from '../../lib/dom.js';
import { renderForgeCheckSvg, renderUiIconSvg } from '../../lib/icons.js';

const BAD = /[\x00-\x1f\x7f"'`;$|]/;
const NA = '待检测';
const RO = '只读回放模式下不可修改设置';
const API = '/api/system/setup/';
const API_R = '/api/overview/radar';

const STEPS = [
  [1, '选择上网方式', '当路由器、宽带拨号或保持现状', 'globe'],
  [2, 'Wi-Fi 与管理密码', '无线名称密码、管理密码与加速', 'wifi'],
  [3, '核对并一键生效', '配置清单、体检与一键生效', 'shield'],
];
const BW = [
  [300, 30, '300M / 30M'],
  [500, 50, '500M / 50M'],
  [1000, 50, '1000M / 50M（主流千兆）'],
  [1000, 100, '1000M / 100M'],
  [2000, 100, '2000M / 100M（2.5G 超千兆）'],
];
const MODES = [
  ['max_speed', '高速吞吐优先（推荐）', '满速', 'info', '全线启用有线与无线硬件转发加速'],
  ['gaming', '游戏低延迟优先', '低抖动', 'ok', '智能抑制排队延迟，优先保障实时语音与联机'],
  ['balanced', '家庭均衡共享', '均衡', 'muted', '兼顾 4K 影音、在线办公与后台下载'],
];
const DNS = [
  ['cn_fast', '高速公共 DNS · 223.5.5.5 / 119.29.29.29'],
  ['isp', '宽带运营商默认 DNS'],
  ['keep', '保持当前 DNS 设置'],
];
const WANS = [
  ['eth_router', '当作路由器使用（上级光猫已拨号）', '网线插 LAN1 即自动上网，最适合小白即插即用'],
  ['pppoe', '宽带账号拨号上网 (PPPoE)', '光纤直插或光猫改桥接后，由本机拨号上网'],
  ['keep', '保持当前联网方式', '老用户调优或已配好上网，不断网不改动现有接入'],
  ['dhcp', '动态获取 IP (DHCP)', '沿用当前外网接口自动获取 IP 地址'],
];
const STM = {
  optimal: ['ok', '正常'],
  warn: ['warn', '可优化'],
  critical: ['danger', '待处理'],
  applied: ['ok', '已应用'],
  pending: ['info', '切换中'],
  skipped: ['muted', '保持不变'],
  failed: ['danger', '失败'],
};
const DEF = {
  wan_action: 'keep',
  eth_wan_port: 'lan1',
  disable_pon: true,
  pppoe_user: '',
  pppoe_pass: '',
  down_mbps: 1000,
  up_mbps: 50,
  wifi_optimize: true,
  wifi_mlo: true,
  wifi_ssid: '',
  wifi_password: '',
  admin_same_as_wifi: true,
  admin_password: '',
  profile: 'max_speed',
  hw_offload_optimize: true,
  qos_optimize: true,
  dns_optimize: true,
  dns_preset: 'cn_fast',
};

const okN = (v) => v != null && v !== '' && Number.isFinite(+v);
const clp = (v, lo, hi, fb) => (okN(v) ? Math.max(lo, Math.min(hi, Math.round(+v))) : fb);
const numF = (v, d = 1) => (okN(v) ? (+v).toFixed(d) : null);
const dv = (c, ...k) => h('div', c ? { class: c } : null, ...k);
const sub = (t) => dv('section-sub', t);
const bt = (c, t, fn, x) => h('button', { type: 'button', class: c, onClick: fn, ...x }, t);
const bdg = (k) => {
  const m = STM[k];
  return B(m ? m[0] : 'muted', m ? m[1] : NA);
};
const pName = (id) => (MODES.find((m) => m[0] === id)?.[1] || MODES[0][1]).replace('（推荐）', '');
const isAuto = (ch) => {
  const s = String(ch || '').trim().toLowerCase();
  return !s || s === 'auto' || s === '0';
};
const optical = (c) => {
  const i = ponInfo({
    mode: c.pon_mode,
    state: c.pon_o_state,
    service_ready: c.service_ready || c.pon_service_ready,
    auth_status: c.pon_auth_status || c.auth_status,
  });
  return { l: i.hasMode ? i.label : '', on: c.pon_online ?? i.online };
};
const isEth = (c) =>
  c.pon_disabled === true ||
  (c.pon_disabled == null && (c.pon_enabled === false || c.wan_mode === 'eth_wan' || c.pure_router === true || c.pon_o_state === 'DISABLED'));
const wanL = (c) => `以太网 WAN (${c.wan_device || 'lan1'})`;
const enc = new TextEncoder();
const bLen = (v) => enc.encode(v).length;
const okSsid = (v) => !BAD.test(v) && bLen(v.trim()) <= 32;
const okKey = (v) => !v || (!BAD.test(v) && bLen(v) >= 8 && bLen(v) <= 63);
const okAdminPw = (v) => !v || (v.length >= 4 && v.length <= 128 && !/[\x00\r\n]/.test(v));
const markDone = () => {
  try {
    window.dispatchEvent(new CustomEvent('ferro:setup-done'));
  } catch (_) {}
};
const scInfo = (s) => (!okN(s) ? ['var(--muted)', NA] : +s >= 95 ? ['var(--green-dot)', '状态优良'] : +s >= 70 ? ['var(--blue)', '可调优'] : +s >= 50 ? ['var(--amber-dot)', '有待优化'] : ['var(--red-dot)', '存在瓶颈']);

function ringSvg(score) {
  const v = clp(score, 0, 100, null);
  const [col, lbl] = scInfo(v);
  const ci = { cx: 50, cy: 50, r: 43, fill: 'none', 'stroke-width': 7 };
  return svgEl(
    'svg',
    { class: 'score-ring', viewBox: '0 0 100 100', role: 'img', 'aria-label': v == null ? NA : `健康评分 ${v}/100` },
    svgEl('circle', { ...ci, stroke: 'var(--border)' }),
    v
      ? svgEl('circle', {
          ...ci,
          class: 'score-arc',
          stroke: col,
          pathLength: 100,
          'stroke-linecap': 'round',
          'stroke-dasharray': 100,
          'stroke-dashoffset': 100 - v,
          transform: 'rotate(-90 50 50)',
        })
      : null,
    svgEl('text', { x: 50, y: 52, fill: 'var(--ink)' }, v ?? '--'),
    svgEl('text', { x: 50, y: 69, fill: 'var(--muted)' }, lbl)
  );
}

export function resolveSetupMlo(c = {}) {
  const m = c?.wifi7_live?.mlo && typeof c.wifi7_live.mlo === 'object' ? c.wifi7_live.mlo : {};
  const hasLive = Object.keys(m).length > 0;
  const pick = (k, fk) => (m[k] !== undefined ? m[k] : c[fk]);
  const hasNew = hasLive || c.wifi_mlo_managed != null || c.wifi_mlo_can_enable != null || c.wifi_mlo_can_disable != null || c.wifi_mlo_pending != null;
  const rawReq = pick('required_confirmations', 'wifi_mlo_required_confirmations');
  const requiredConfirmations = Array.isArray(rawReq) ? rawReq.map((x) => String(x || '').trim()).filter(Boolean) : [];
  const opPhase = String(pick('op_phase', 'wifi_mlo_op_phase') || '').trim().toLowerCase();
  const opResult = String(pick('op_result', 'wifi_mlo_op_result') || '').trim();
  const managed = pick('managed', 'wifi_mlo_managed') === true;
  const pending = Boolean(pick('pending', 'wifi_mlo_pending') === true || opPhase === 'pending');
  const active = pick('active', 'wifi_mlo_active') ?? null;
  const rawLinks = pick('links', 'wifi_mlo_links');
  const links = rawLinks != null && rawLinks !== '' && !Number.isNaN(Number(rawLinks)) ? Number(rawLinks) : null;
  const configured = m.configured !== undefined ? m.configured : c.wifi_mlo ?? null;
  const rawEn = pick('can_enable', 'wifi_mlo_can_enable');
  const rawDis = pick('can_disable', 'wifi_mlo_can_disable');
  return {
    hasLive,
    hasNew,
    managed,
    thirdParty: hasNew && !managed && (configured === true || active === true),
    pending,
    active,
    links,
    configured,
    requiredConfirmations,
    opPhase,
    opTarget: String(pick('op_target', 'wifi_mlo_op_target') || '').trim().toLowerCase(),
    opResult,
    operationId: String(pick('operation_id', 'wifi_mlo_operation_id') || '').trim(),
    lastError: String(pick('last_error', 'wifi_mlo_last_error') || '').trim(),
    warning: String(pick('warning', 'wifi_mlo_warning') || '').trim(),
    reason: String(pick('reason', 'wifi_mlo_reason') || '').trim(),
    canEnable:
      typeof rawEn === 'boolean' ? rawEn && !pending : !hasNew && c.wifi_mlo_supported === true && configured !== true && active !== true && !pending,
    canDisable: typeof rawDis === 'boolean' ? rawDis && !pending : hasNew ? managed && !pending : configured === true && !pending,
  };
}

const isResPending = (r = {}) =>
  Boolean(
    r.pending === true ||
      r.mlo_pending === true ||
      r.wifi7_live?.mlo?.pending === true ||
      String(r.wifi7_live?.mlo?.op_phase || '').trim().toLowerCase() === 'pending' ||
      (Array.isArray(r.steps) && r.steps.some((s) => s?.pending === true || s?.status === 'pending'))
  );

function heroBdgs(c = {}) {
  const rx = numF(c.pon_rx_dbm);
  const pon = optical(c);
  const mlo = resolveSetupMlo(c);
  const st = (k, v, y, n, t = 'warn') => (v == null ? B('muted', `${k} · ${NA}`) : v ? B('ok', y) : B(t, n));
  const cpu = [c.cpu_governor, c.cpu_cur_mhz ? `${c.cpu_cur_mhz} MHz` : ''].filter(Boolean).join(' · ');
  const mloBadge = mlo.pending
    ? B('info', 'MLO 切换中…')
    : mlo.lastError
      ? B('danger', 'MLO 状态异常')
      : mlo.thirdParty
        ? B('warn', '独立自定义 MLO')
        : mlo.active === true && (!mlo.hasNew || mlo.managed)
          ? B('ok', 'MLO 双频已激活')
          : mlo.configured === true
            ? B('info', mlo.active === false ? 'MLO 待激活' : 'MLO 已启用')
            : !mlo.managed && mlo.requiredConfirmations.length > 0
              ? B('warn', 'MLO 待确认')
              : c.wifi_mlo_supported === false || (mlo.hasNew && !mlo.canEnable)
                ? B('muted', 'MLO 暂不可用')
                : mlo.configured === false
                  ? B('warn', 'MLO 未开启')
                  : B('muted', `MLO · ${NA}`);
  return [
    isEth(c)
      ? B(c.wan_ipv4 ? 'ok' : 'muted', wanL(c))
      : c.pon_o_state
        ? B(pon.on ? 'ok' : 'warn', `${pon.l || '光口'} ${c.pon_o_state}${rx ? ` · ${rx} dBm` : ''}`)
        : B('muted', `光口 · ${NA}`),
    st('硬件转发', c.npu_ready, '硬件转发就绪', '硬件转发待启用', 'danger'),
    st('无线加速', c.woe_active, '无线直通已激活', '无线直通未开启'),
    mloBadge,
    h('span', { class: 'badge badge-info' }, renderUiIconSvg('cpu'), cpu || `处理器 · ${NA}`),
    c.ipsec_gw_dns_active === true ? B('ok', '加密分流 DNS 保护中') : null,
  ];
}

export async function renderSetupWizardView(ctx) {
  const { api, store } = ctx || {};
  const bar = dv('forge-bar');
  const hero = dv('spread wizard-hero');
  const steps = h('div', { class: 'wizard-stepper', role: 'tablist', 'aria-label': '初始化配置向导' });
  const card = dv('forge-card', dv('forge-progress', bar), hero, steps);
  let panels = [];
  const wrap = dv('stack', dv('forge-bezel', card));
  const ro = () => Boolean(api?.isReplayMode?.() || store?.getState?.()?.viewMode === 'replay');
  const toast = (m, t = 'info') => store?.toast?.(m, t);
  const st = {
    step: 1,
    load: false,
    busy: false,
    wait: 0,
    rLoad: false,
    rErr: '',
    done: false,
    err: '',
    shake: false,
    audit: null,
    radar: null,
    res: null,
    resPending: false,
    pendingOpId: '',
    resResolved: false,
    pre: null,
    dirty: false,
    wPw: false,
    fPw: false,
    aPw: false,
    wifiChangedOnApply: false,
    appliedWifiSsid: '',
    f: { ...DEF },
  };
  const isAdminPwEmpty = () => Boolean(store?.getState?.()?.auth?.passwordEmpty);
  const resolvedAdminPassword = (f) => {
    if (!isAdminPwEmpty()) return '';
    if (f.admin_same_as_wifi) {
      const wp = String(f.wifi_password || '');
      return wp.length >= 4 ? wp : '';
    }
    return String(f.admin_password || '');
  };
  let rTm = null;
  let shakeTm = null;
  let disposed = false;
  let issuesOnly = false;
  wrap._sseBusy = () => st.dirty || st.busy || st.load || st.resPending;
  wrap._cleanup = () => {
    disposed = true;
    if (rTm) {
      clearInterval(rTm);
      rTm = null;
    }
    if (shakeTm) {
      clearTimeout(shakeTm);
      shakeTm = null;
    }
  };

  const isCurrentlyPending = () => Boolean(st.resPending || st.pendingOpId || resolveSetupMlo(st.audit?.current || {}).pending);
  const syncPendingOp = (current = {}) => {
    const mlo = resolveSetupMlo(current);
    if (mlo.pending) {
      st.resPending = true;
      st.resResolved = false;
      if (!st.pendingOpId && mlo.operationId) st.pendingOpId = mlo.operationId;
      return;
    }
    if (!st.resPending && !st.pendingOpId) return;
    if (st.pendingOpId && mlo.operationId !== st.pendingOpId) return;
    const isEnableOp = mlo.opTarget !== 'disable';
    const dualLinkReady = mlo.active === true && (mlo.links ?? 0) >= 2;
    const ok = mlo.opPhase === 'succeeded' && !mlo.lastError && mlo.opResult.toLowerCase() !== 'failed' && (!isEnableOp || dualLinkReady);
    const detail = ok
      ? mlo.reason || 'MLO 后台切换已完成'
      : mlo.opPhase === 'succeeded' && isEnableOp && !dualLinkReady
        ? mlo.reason || `MLO 未达双链路生效（active=${Boolean(mlo.active)}, links=${mlo.links ?? 0}）`
        : mlo.lastError || mlo.opResult || mlo.reason || 'MLO 后台切换失败';
    if (st.res && typeof st.res === 'object') {
      const stepList = Array.isArray(st.res.steps)
        ? st.res.steps.map((s) => (s && (s.pending === true || s.status === 'pending') ? { ...s, pending: false, status: ok ? 'applied' : 'failed', detail } : s))
        : [];
      const cnt = (k) => stepList.filter((s) => s?.status === k).length;
      st.res = {
        ...st.res,
        ok: ok && st.res.ok !== false && cnt('failed') === 0,
        pending: false,
        mlo_pending: false,
        steps: stepList,
        ...(stepList.length ? { applied_count: cnt('applied'), skipped_count: cnt('skipped'), failed_count: cnt('failed') } : {}),
        note: detail,
      };
    }
    st.pendingOpId = '';
    st.resPending = false;
    st.resResolved = true;
  };

  const tabs = STEPS.map(([id, title, hintTxt, icon]) => {
    const tick = renderForgeCheckSvg();
    const tab = h(
      'button',
      {
        type: 'button',
        role: 'tab',
        dataset: { step: id },
        onClick: () => {
          st.step = id;
          paint();
        },
      },
      h('span', { class: 'step-orb' }, renderUiIconSvg(icon, 16)),
      dv('wizard-step-copy', h('strong', null, `${id}. ${title}`), dv('section-sub wizard-step-hint', hintTxt)),
      tick
    );
    steps.appendChild(tab);
    return { id, tab, tick };
  });

  const set = (k, v, rd) => {
    st.f[k] = v;
    st.dirty = true;
    if (rd) paint();
  };
  const field = (key, lbl, icon, isValid, attrs = {}, pw) => {
    const id = `setup-${key}`;
    const c = renderForgeField({
      id,
      icon,
      isValid,
      value: String(st.f[key] ?? ''),
      disabled: ro(),
      onVal: (v) => set(key, v),
      ...attrs,
      ...(pw && {
        type: 'password',
        autocomplete: 'new-password',
        visible: st[pw],
        onToggle: (v) => {
          st[pw] = v;
        },
      }),
    });
    return { ...c, el: dv('field', h('label', { for: id }, lbl), c.shell) };
  };
  const chk = (k, rd, dis) => {
    const e = h('input', {
      type: 'checkbox',
      class: 'apple-switch',
      checked: st.f[k],
      disabled: dis,
      'data-mutates-hw': 'true',
      onChange: () => set(k, e.checked, rd),
    });
    e.checked = Boolean(st.f[k]);
    return e;
  };
  const shake = () => {
    st.shake = true;
    paint();
    if (shakeTm) clearTimeout(shakeTm);
    shakeTm = setTimeout(() => {
      shakeTm = null;
      if (disposed) return;
      st.shake = false;
      card.className = 'forge-card';
    }, 380);
  };

  async function fetchAudit(say) {
    if (disposed) return;
    st.load = true;
    st.err = '';
    paint(true);
    try {
      const d = await api.get(`${API}audit`, { timeoutMs: 20000 });
      if (disposed) return;
      if (!d || typeof d !== 'object') throw new Error('未收到配置检测数据');
      st.audit = d;
      if (d.setup_completed === true) {
        st.done = true;
        markDone();
      }
      if (!st.dirty) {
        const c = d.current || {};
        if (c.wan_username) st.f.pppoe_user = String(c.wan_username);
        st.f.down_mbps = +c.down_mbps >= 10 ? Math.round(+c.down_mbps) : 1000;
        st.f.up_mbps = +c.up_mbps >= 5 ? Math.round(+c.up_mbps) : 50;
      }
      const mlo = resolveSetupMlo(d.current || {});
      syncPendingOp(d.current || {});
      if (mlo.managed) st.f.wifi_mlo = true;
      else if (!mlo.canEnable || mlo.pending || mlo.requiredConfirmations.length > 0) st.f.wifi_mlo = false;
      if (say) toast('网络配置检测完成', 'ok');
    } catch (e) {
      if (disposed) return;
      st.err = String(e?.message || e || '检测服务暂不可用');
      if (say) toast(`检测失败：${st.err}`, 'danger');
    } finally {
      st.load = false;
      if (!disposed) paint(true);
    }
  }

  async function fetchRadar() {
    if (disposed) return;
    st.rLoad = true;
    st.rErr = '';
    paint();
    try {
      const next = await api.get(API_R, { timeoutMs: 15000 });
      if (disposed) return;
      st.radar = next;
    } catch (e) {
      if (disposed) return;
      st.rErr = String(e?.message || e);
      st.radar = null;
    }
    st.rLoad = false;
    if (!disposed) paint();
  }

  function checkForm(f) {
    if (f.wan_action === 'pppoe') {
      const u = String(f.pppoe_user || '').trim();
      if (!u) return [1, '请填写宽带拨号账号'];
      if (BAD.test(u) || BAD.test(String(f.pppoe_pass || ''))) return [1, '宽带账号或密码包含不支持的特殊字符'];
    }
    const dn = +f.down_mbps;
    const up = +f.up_mbps;
    if (!Number.isFinite(dn) || dn < 10 || dn > 10000) return [1, '下行带宽须在 10 ~ 10000 Mbps 之间'];
    if (!Number.isFinite(up) || up < 5 || up > 10000) return [1, '上行带宽须在 5 ~ 10000 Mbps 之间'];
    if (f.wifi_optimize) {
      if (!okSsid(String(f.wifi_ssid || ''))) return [2, '无线名称不得超过 32 字节且不含特殊控制字符'];
      if (!okKey(String(f.wifi_password || ''))) return [2, '无线密码长度须为 8 ~ 63 字节'];
    }
    if (isAdminPwEmpty() && !f.admin_same_as_wifi && f.admin_password && !okAdminPw(String(f.admin_password))) {
      return [2, '后台管理密码长度须为 4 ~ 128 位且不含换行或空字符'];
    }
    return null;
  }

  async function postRefresh() {
    const [a, r] = await Promise.allSettled([api.get(`${API}audit`, { timeoutMs: 20000 }), api.get(API_R, { timeoutMs: 15000 })]);
    if (a.status === 'fulfilled' && a.value) {
      st.audit = a.value;
      syncPendingOp(a.value.current || {});
      if (!isCurrentlyPending() && a.value.setup_completed === true) {
        st.done = true;
        markDone();
      }
    }
    if (r.status === 'fulfilled' && r.value) {
      st.radar = r.value;
      st.rErr = '';
    } else if (r.status === 'rejected') {
      st.rErr = String(r.reason?.message || r.reason);
    }
    Promise.resolve(store?.refreshOverview?.()).catch(() => {});
  }

  async function runApply() {
    if (ro()) return toast(RO, 'warn');
    if (st.busy) return;
    if (isCurrentlyPending()) return toast('MLO 正在后台切换中，请勿重复提交', 'warn');
    if (st.err || !st.audit) return toast('请先完成配置检测', 'warn');
    const f = st.f;
    const bad = checkForm(f);
    if (bad) {
      st.step = bad[0];
      toast(bad[1], 'warn');
      shake();
      return;
    }
    const mlo = resolveSetupMlo(st.audit?.current || {});
    const effWifiMlo =
      f.wifi_optimize &&
      (mlo.pending || mlo.thirdParty || (!mlo.managed && mlo.requiredConfirmations.length > 0)
        ? mlo.managed
        : f.wifi_mlo
          ? mlo.managed || mlo.canEnable
          : mlo.managed && !mlo.canDisable);
    const togglingMlo = Boolean(f.wifi_optimize && effWifiMlo !== Boolean(mlo.managed));
    const b = {
      ...f,
      down_mbps: clp(f.down_mbps, 10, 10000, 1000),
      up_mbps: clp(f.up_mbps, 5, 10000, 50),
      wifi_mlo: effWifiMlo,
      pppoe_user: f.wan_action === 'pppoe' ? String(f.pppoe_user || '').trim() : '',
      pppoe_pass: f.wan_action === 'pppoe' ? String(f.pppoe_pass || '') : '',
      eth_wan_port: f.wan_action === 'eth_router' ? String(f.eth_wan_port || 'lan1').trim().toLowerCase() : '',
      disable_pon: f.wan_action === 'eth_router' ? Boolean(f.disable_pon) : undefined,
      wifi_ssid: f.wifi_optimize && !togglingMlo ? String(f.wifi_ssid || '').trim() : '',
      wifi_password: f.wifi_optimize && !togglingMlo ? String(f.wifi_password || '') : '',
    };
    for (const k of ['pppoe_user', 'pppoe_pass', 'eth_wan_port', 'wifi_ssid', 'wifi_password']) if (!b[k]) delete b[k];
    if (b.disable_pon === undefined) delete b.disable_pon;

    st.step = 3;
    st.busy = true;
    st.res = null;
    st.resPending = false;
    st.pendingOpId = '';
    st.resResolved = false;
    st.pre = st.audit?.score ?? null;
    st.wait = 0;
    const nextAdminPw = resolvedAdminPassword(f);
    const willChangeWifi = Boolean(b.wifi_ssid || b.wifi_password);
    const nextWifiSsid = b.wifi_ssid || st.audit?.current?.wifi_ssid || 'FerroOS';
    paint(true);
    try {
      if (nextAdminPw && typeof api?.setPassword === 'function') {
        await api.setPassword(nextAdminPw, '');
        store?.setState?.((cur) => ({ auth: { ...cur.auth, passwordEmpty: false } }));
        st.f.admin_password = '';
        st.aPw = false;
        toast('后台管理员密码已同步设置', 'ok');
      }
      const r = await api.post(`${API}optimize`, b, { timeoutMs: 35000 });
      if (typeof r?.ok !== 'boolean') throw new Error('未收到有效响应');
      st.res = r;
      st.wifiChangedOnApply = willChangeWifi && r.applied_live !== false;
      st.appliedWifiSsid = nextWifiSsid;
      st.f.pppoe_pass = '';
      st.f.wifi_password = '';
      st.f.admin_password = '';
      st.wPw = false;
      st.fPw = false;
      st.aPw = false;
      const aN = +(r.applied_count ?? 0);
      const fN = +(r.failed_count ?? 0);
      const w = r.ok === false || fN > 0;
      const pend = isResPending(r);
      const opId = String(r.operation_id || r.mlo_operation_id || r.wifi7_live?.mlo?.operation_id || '').trim();
      st.resPending = pend;
      st.pendingOpId = pend ? opId : '';
      st.resResolved = false;
      if (r.applied_live !== false && !pend && (!w || r.setup_completed)) {
        st.done = true;
        markDone();
      }
      toast(
        r.applied_live === false ? '已完成预演检查（未写入硬件）' : pend ? 'MLO 正在后台切换中，请稍候查看结果' : w ? `已应用 ${aN} 项，失败 ${fN} 项` : `配置已生效 (${aN} 项)`,
        r.applied_live === false || pend ? 'info' : w ? 'warn' : 'ok'
      );
      const eta = r.reload_pending ? Math.min(12, Math.max(3, +(r.reload_eta_sec || 6))) : 0;
      if (eta > 0 && r.applied_live !== false) {
        st.wait = eta;
        st.busy = false;
        paint(true);
        if (rTm) clearInterval(rTm);
        rTm = setInterval(async () => {
          if (disposed || !wrap.isConnected) {
            clearInterval(rTm);
            rTm = null;
            return;
          }
          st.wait -= 1;
          if (st.wait <= 0) {
            clearInterval(rTm);
            rTm = null;
            st.wait = 0;
            await postRefresh();
            if (!disposed) paint(true);
          } else {
            paint(false);
          }
        }, 1000);
        return;
      }
      await postRefresh();
    } catch (e) {
      if (!disposed) toast(`应用失败：${e?.message || e}`, 'danger');
    } finally {
      st.busy = false;
      if (!disposed) paint(true);
    }
  }

  function confirmApply() {
    if (ro()) return toast(RO, 'warn');
    if (st.busy) return;
    if (isCurrentlyPending()) return toast('MLO 正在后台切换中，请勿重复提交', 'warn');
    if (st.err || !st.audit) return toast('请先完成配置检测', 'warn');
    const bad = checkForm(st.f);
    if (bad) {
      st.step = bad[0];
      toast(bad[1], 'warn');
      shake();
      return;
    }
    const f = st.f;
    const nextAdminPw = resolvedAdminPassword(f);
    const sum = [
      f.wan_action === 'eth_router'
        ? `电口纯路由模式（${String(f.eth_wan_port || 'lan1').toUpperCase()} 设为 DHCP 外网口${f.disable_pon ? '并关闭光口省电' : ''}）`
        : f.wan_action === 'pppoe'
          ? `PPPoE 宽带拨号（账号 ${String(f.pppoe_user || '').trim() || '沿用现有'}）`
          : `${pName(f.profile)} (${f.down_mbps}M / ${f.up_mbps}M)`,
      f.wifi_optimize
        ? `Wi-Fi 7 满血信道${f.wifi_mlo ? ' + MLO 双频合一' : ''}${f.wifi_ssid ? ` · 名称「${f.wifi_ssid.trim()}」` : ''}${f.wifi_password ? ' · 更新密码' : ''}`
        : '无线参数保持不变',
      nextAdminPw ? '同步设置路由器后台管理员密码' : null,
      f.hw_offload_optimize ? '开启有线与无线全链路硬件转发加速' : '硬件转发保持不变',
      f.dns_optimize ? `DNS：${DNS.find((d) => d[0] === f.dns_preset)?.[1] || f.dns_preset}` : 'DNS 保持不变',
    ].filter(Boolean).join('；');
    const go = () => {
      store?.closeModal?.();
      runApply();
    };
    if (typeof store?.openModal !== 'function') return go();
    store.openModal(
      '确认应用推荐配置',
      A('info', '仅更新所选优化项，保留分流规则与子热点', sum),
      dv(
        'row',
        bt('btn', '取消', () => store.closeModal()),
        bt('btn btn-primary', [renderUiIconSvg('bolt'), '确认应用'], go, { disabled: ro(), 'data-mutates-hw': 'true' })
      )
    );
  }

  async function dismiss(goOverview = false) {
    if (ro()) return toast(RO, 'warn');
    st.busy = true;
    paint(true);
    try {
      const r = await api.post(`${API}optimize`, { action: 'dismiss' }, { timeoutMs: 15000 });
      if (r?.ok === true) {
        st.done = true;
        if (st.audit) st.audit.setup_completed = true;
        markDone();
        toast('已跳过新手引导，日后可随时在「系统设置」重新打开', 'ok');
        if (goOverview) store?.navigate?.('overview');
      }
    } catch (e) {
      toast(`${e?.message || e}`, 'danger');
    }
    st.busy = false;
    paint(true);
  }

  function step1() {
    const c = st.audit?.current || {};
    const f = st.f;
    const rx = numF(c.pon_rx_dbm, 2);
    const dis = ro();
    const pon = optical(c);
    const low = Boolean(c.sqm_enabled && +c.down_mbps > 0 && +c.down_mbps < 300);
    const pills = [];
    const sync = () =>
      pills.forEach(([b, d, u]) => {
        b.className = `scenario-pill${+f.down_mbps === d && +f.up_mbps === u ? ' active' : ''}`;
      });
    const rate = (k, l, ic, mn, mx) =>
      field(k, l, ic, (v) => v !== '' && +v >= mn && +v <= mx, {
        type: 'number',
        min: mn,
        max: mx,
        class: 'mono',
        onVal: (v) => {
          set(k, v === '' ? '' : Math.round(+v));
          sync();
        },
      });
    const dn = rate('down_mbps', '签约下行带宽 (Mbps)', 'down', 10, 10000);
    const up = rate('up_mbps', '签约上行带宽 (Mbps)', 'up', 5, 10000);
    const isFirstRun = !(st.done || st.audit?.setup_completed === true);
    const offlineFirstRun = isFirstRun && !c.wan_ipv4 && !pon.on;
    return dv(
      'stack forge-stagger',
      offlineFirstRun
        ? A('info', '欢迎使用 FerroOS · 先选您的上网方式', '如果家里已有光猫负责拨号，选「当作路由器使用」并用网线把上级光猫接到本机 LAN1 即可上网；若光纤直接插本机，选「宽带账号拨号上网」。')
        : null,
      dv(
        'grid-3 forge-stagger forge-d1',
        isEth(c)
          ? S('上联接入模式', wanL(c), c.wan_ipv4 ? '已获取外网地址' : '等待获取地址', c.wan_ipv4 ? 'ok' : 'neutral')
          : S('光纤链路状态', c.pon_o_state || NA, [pon.l, rx ? `${rx} dBm` : ''].filter(Boolean).join(' · ') || NA, c.pon_o_state ? (pon.on ? 'ok' : 'warn') : 'neutral'),
        S('外网 IPv4 地址', c.wan_ipv4 || NA, c.wan_proto ? String(c.wan_proto).toUpperCase() : NA, c.wan_ipv4 ? 'info' : 'neutral'),
        S(
          '当前流控带宽',
          c.down_mbps != null || c.up_mbps != null ? `${c.down_mbps ?? '--'}M / ${c.up_mbps ?? '--'}M` : NA,
          low ? '低于 300M，请核对宽带套餐' : c.sqm_enabled == null ? NA : c.sqm_enabled ? '智能流控已启用' : '流控未开启',
          low ? 'warn' : c.sqm_enabled ? 'ok' : 'neutral'
        )
      ),
      dv(
        'grid-2 forge-stagger forge-d2',
        ...WANS.map(([id, t, s]) =>
          h(
            'button',
            {
              type: 'button',
              class: `forge-opt${f.wan_action === id ? ' is-on' : ''}`,
              dataset: { wanAction: id },
              disabled: dis,
              onClick: () => set('wan_action', id, true),
            },
            h('strong', null, t),
            sub(s)
          )
        )
      ),
      f.wan_action === 'eth_router'
        ? dv(
            'forge-fold stack',
            A('info', '电口纯路由接线提示', `将自动把 ${String(f.eth_wan_port || 'lan1').toUpperCase()} 移出局域网桥作为 DHCP 外网口（接上级已拨号光猫）；其余网口与 Wi-Fi 保持管理可达，原有 PON 参数无损保留。`),
            dv(
              'form-grid',
              dv(
                'field',
                h('label', { for: 'setup-eth-wan-port' }, '外网接入电口 (WAN)'),
                h(
                  'select',
                  {
                    id: 'setup-eth-wan-port',
                    class: 'select',
                    disabled: dis,
                    value: f.eth_wan_port || 'lan1',
                    onChange: (e) => set('eth_wan_port', e.target.value, true),
                  },
                  ...[
                    ['lan1', 'LAN1（2.5G 口 · 推荐）'],
                    ['lan2', 'LAN2（千兆口）'],
                    ['lan3', 'LAN3（千兆口）'],
                    ['lan4', 'LAN4（千兆口）'],
                  ].map(([v, l]) => h('option', { value: v, selected: (f.eth_wan_port || 'lan1') === v }, l))
                )
              ),
              swRow('关闭内置光口服务（省电降温）', '纯路由模式无需光口注册，日后可在外网设置一键恢复光猫模式', chk('disable_pon', true, dis))
            )
          )
        : null,
      f.wan_action === 'pppoe'
        ? dv(
            'forge-fold',
            dv(
              'form-grid',
              field('pppoe_user', '宽带拨号账号', 'user', (v) => v.trim() && !BAD.test(v), { placeholder: '运营商提供的宽带账号', autocomplete: 'username' }).el,
              field('pppoe_pass', '宽带拨号密码', 'lock', (v) => !v || !BAD.test(v), { placeholder: '留空则保持原密码不变' }, 'wPw').el
            )
          )
        : null,
      dv(
        'stack forge-stagger forge-d3',
        dv('spread', h('strong', null, '宽带套餐速率'), sub('选择与实际宽带匹配的速率以确保流控精准生效')),
        dv(
          'scenario-pills',
          ...BW.map(([d, u, l]) => {
            const b = bt(
              `scenario-pill${+f.down_mbps === d && +f.up_mbps === u ? ' active' : ''}`,
              l,
              () => {
                f.down_mbps = d;
                f.up_mbps = u;
                st.dirty = true;
                dn.input.value = String(d);
                up.input.value = String(u);
                dn.sync();
                up.sync();
                sync();
              },
              { dataset: { bwDown: d, bwUp: u }, disabled: dis }
            );
            pills.push([b, d, u]);
            return b;
          })
        ),
        dv('form-grid', dn.el, up.el)
      )
    );
  }

  function step2() {
    const c = st.audit?.current || {};
    const f = st.f;
    const dis = ro();
    const mlo = resolveSetupMlo(c);
    const mloDis = dis || !f.wifi_optimize || mlo.pending || mlo.thirdParty || (mlo.managed ? !mlo.canDisable : !mlo.canEnable || mlo.requiredConfirmations.length > 0);
    const mloDesc = mlo.pending
      ? 'MLO 正在后台切换中，请稍候'
      : mlo.thirdParty
        ? '检测到自定义 MLO 配置，向导不会覆盖'
        : mlo.managed && !mlo.canDisable
          ? mlo.reason || '当前状态下暂不可关闭 MLO'
          : !mlo.managed && mlo.requiredConfirmations.length > 0
            ? '请前往「无线设置」完成 MLO 开启确认'
            : !mlo.managed && !mlo.canEnable
              ? mlo.reason || '当前射频状态暂不满足 MLO 开启条件'
              : mlo.reason || '2.4G + 5G 双频并发聚合，兼顾高速率与穿墙稳定性';
    const c5 = c.wifi_5g_configured_channel || c.wifi_5g_channel || '';
    const c2 = c.wifi_2g_channel || '';
    const effMlo =
      mlo.pending || mlo.thirdParty || (!mlo.managed && mlo.requiredConfirmations.length > 0)
        ? mlo.managed
        : f.wifi_mlo
          ? mlo.managed || mlo.canEnable
          : mlo.managed && !mlo.canDisable;
    const togglingMlo = Boolean(f.wifi_optimize && effMlo !== Boolean(mlo.managed));
    const needAdminPw = isAdminPwEmpty();
    return dv(
      'stack forge-stagger',
      dv(
        'stack forge-stagger forge-d1',
        dv(
          'forge-fold stack',
          dv(
            'spread',
            h('strong', null, '设置主 Wi-Fi 名称与密码'),
            B(togglingMlo ? 'warn' : 'info', togglingMlo ? '切换 MLO 期间暂不改名改密' : `当前名称：${c.wifi_ssid || 'FerroOS'}`)
          ),
          dv(
            'form-grid',
            field('wifi_ssid', '主 Wi-Fi 名称 (SSID)', 'wifi', okSsid, {
              maxlength: 32,
              autocomplete: 'off',
              disabled: dis || !f.wifi_optimize || togglingMlo,
              placeholder: togglingMlo ? '完成 MLO 切换后可单独修改' : `留空保持「${c.wifi_ssid || 'FerroOS'}」`,
            }).el,
            field(
              'wifi_password',
              '主 Wi-Fi 密码（推荐设置 8 位以上）',
              'lock',
              okKey,
              {
                disabled: dis || !f.wifi_optimize || togglingMlo,
                placeholder: togglingMlo ? '完成 MLO 切换后可单独修改' : '8 ~ 63 位字符，留空保持原密码',
              },
              'fPw'
            ).el
          )
        ),
        needAdminPw
          ? dv(
              'forge-fold stack',
              dv('spread', h('strong', null, '设置路由器后台管理密码'), B('warn', '当前尚未设置密码')),
              swRow(
                '后台管理密码与 Wi-Fi 密码相同（推荐）',
                '勾选后将直接使用上方填写的 Wi-Fi 密码作为后台登录密码，省去多记一套密码',
                chk('admin_same_as_wifi', true, dis)
              ),
              !f.admin_same_as_wifi
                ? dv(
                    'form-grid',
                    field(
                      'admin_password',
                      '独立后台管理密码（至少 4 位）',
                      'lock',
                      okAdminPw,
                      {
                        disabled: dis,
                        placeholder: '输入 4 ~ 128 位后台登录密码（留空则稍后设置）',
                      },
                      'aPw'
                    ).el
                  )
                : sub(f.wifi_password ? '应用配置时将同步把此 Wi-Fi 密码设为后台管理员密码。' : '如暂不修改 Wi-Fi 密码，可取消上方勾选以单独设置后台密码。')
            )
          : null,
        isAuto(c5) || isAuto(c2)
          ? A('warn', '建议锁定黄金固定无线信道', '使用自动信道在环境干扰波动时可能触发重新扫描导致 5G 短暂断流。应用后将自动锁定低干扰黄金信道（2.4G 信道 6 · 5G 信道 36）。')
          : A('info', '黄金固定无线信道已就绪', `当前无线信道已固定（2.4G 信道 ${c2 || '6'} · 5G 信道 ${c5 || '36'}），可稳定发挥 160MHz 大频宽与双频聚合性能。`),
        mlo.pending ? A('info', 'Wi-Fi 7 MLO 正在后台切换中…', mlo.reason || '正在重配双频射频链路，请等待切换完成。') : null,
        mlo.warning ? A('warn', 'MLO 状态提示', mlo.warning) : null,
        mlo.lastError ? A('danger', 'MLO 上次切换未成功', mlo.lastError) : null,
        swRow('启用 5G 160MHz 大频宽与固定信道', `当前频宽 ${c.wifi_5g_htmode || NA} · 区域 ${c.wifi_country || NA}`, chk('wifi_optimize', true, dis)),
        swRow('启用 Wi-Fi 7 MLO 双频聚合', mloDesc, chk('wifi_mlo', true, mloDis))
      ),
      dv(
        'stack forge-stagger forge-d2',
        dv(
          'spread',
          h('strong', null, '网络调度场景'),
          st.dirty
            ? bt(
                'btn btn-sm btn-ghost',
                '恢复默认推荐',
                () => {
                  st.f = {
                    ...DEF,
                    down_mbps: st.f.down_mbps,
                    up_mbps: st.f.up_mbps,
                    wifi_mlo: mlo.managed || (mlo.canEnable && !mlo.pending && mlo.requiredConfirmations.length === 0),
                  };
                  st.dirty = false;
                  toast('已恢复默认推荐参数');
                  paint(true);
                },
                { disabled: dis }
              )
            : null
        ),
        dv(
          'grid-3',
          ...MODES.map(([id, t, tag, tone, d]) => {
            const on = f.profile === id;
            return h(
              'button',
              { type: 'button', class: `forge-opt${on ? ' is-on' : ''}`, disabled: dis, dataset: { profile: id }, onClick: () => set('profile', id, true) },
              dv('spread', B(on ? 'info' : tone, tag), on ? B('info', '当前已选') : null),
              h('strong', null, t),
              sub(d)
            );
          })
        ),
        swRow(
          '有线与无线全链路硬件转发加速',
          `双核中断均衡调度 · 处理器最高频率 ${c.cpu_max_mhz ? `${c.cpu_max_mhz} MHz` : NA}`,
          chk('hw_offload_optimize', false, dis)
        )
      ),
      dv(
        'stack forge-stagger forge-d3',
        dv(
          'spread',
          h('strong', null, '域名解析加速 (DNS)'),
          h('span', { class: 'mono section-sub' }, `${Array.isArray(c.dns_servers) && c.dns_servers.length ? c.dns_servers.join(', ') : '自动获取'} · 缓存容量 ${c.dns_cachesize ?? '--'}`)
        ),
        c.ipsec_gw_dns_active === true ? A('ok', '加密分流 DNS 保护生效中', '将完整保留现有分流解析上游，仅优化本地缓存容量。') : null,
        dv(
          'scenario-pills',
          ...DNS.map(([id, l]) =>
            bt(
              `scenario-pill${f.dns_preset === id ? ' active' : ''}`,
              l,
              () => {
                f.dns_preset = id;
                f.dns_optimize = id !== 'keep';
                st.dirty = true;
                paint();
              },
              { dataset: { dnsPreset: id }, disabled: dis }
            )
          )
        )
      )
    );
  }

  function receipt() {
    const r = st.res;
    if (!r) return null;
    const pre = r.before_score ?? st.pre;
    const aft = r.after_score ?? st.audit?.score ?? null;
    const diff = okN(pre) && okN(aft) ? +aft - +pre : null;
    const prev = r.applied_live === false;
    const pend = !st.resResolved && (st.resPending || isResPending(r));
    const ok = r.ok && !r.failed_count && !pend;
    const tg = Array.isArray(st.radar?.targets) ? st.radar.targets : [];
    return dv(
      'forge-fold forge-stagger',
      st.wifiChangedOnApply && ok
        ? A('warn', `请重新连接新 Wi-Fi「${st.appliedWifiSsid || 'FerroOS'}」`, '您已修改主无线名称或密码，无线设备将在几秒内自动断开，请使用新密码重新连接后继续访问管理后台。')
        : null,
      pend ? A('info', 'MLO 正在后台切换中…', '请勿重复提交，待双频射频链路就绪后自动完成确认。') : null,
      st.wait > 0 ? A('info', `无线与网络服务正在平滑重载（剩余约 ${st.wait} 秒）`, '重载完成后将自动复检配置评分与出口延迟。') : null,
      dv(
        `spread alert alert-${prev || pend ? 'info' : ok ? 'ok' : 'warn'}`,
        dv(
          null,
          dv(
            'row',
            prev ? B('info', '预演') : B(pend ? 'info' : ok ? 'ok' : 'warn', pend ? '切换中…' : st.wait > 0 ? '已提交待复检' : ok ? '已应用' : '部分失败'),
            h('strong', null, pName(r.profile || st.f.profile))
          ),
          dv('alert-body', `生效 ${+(r.applied_count ?? 0)} · 保持 ${+(r.skipped_count ?? 0)} · 失败 ${+(r.failed_count ?? 0)}${r.note ? ` · ${r.note}` : ''}`)
        ),
        dv(
          'row',
          h('span', { class: 'mono' }, `${pre ?? '--'} →`),
          h('strong', { class: 'mono receipt-score', style: { color: scInfo(aft)[0] } }, `${aft ?? '--'} 分`),
          diff > 0 ? B('ok', `+${diff}`) : null
        )
      ),
      T(
        [
          { label: '优化项目', render: (x) => h('strong', null, x.title || x.id || '--') },
          { label: '执行状态', render: (x) => (prev && x.status === 'applied' ? B('info', '预演') : bdg(x.status)) },
          { key: 'detail', label: '结果说明' },
        ],
        Array.isArray(r.steps) ? r.steps : [],
        '无执行明细'
      ),
      dv('spread', h('strong', null, '外网多节点延迟实测'), bt('btn btn-sm', st.rLoad ? '探测中…' : '执行延迟探测', fetchRadar, { disabled: st.rLoad || st.wait > 0 })),
      st.rErr ? A('warn', '延迟探测暂未完成', st.rErr) : tg.length ? renderRadarGrid(tg) : dv('empty-box', st.rLoad ? '正在探测延迟…' : st.wait > 0 ? '等待网络重载完成后自动探测…' : NA)
    );
  }

  function step3() {
    const checks = Array.isArray(st.audit?.checks) ? st.audit.checks : [];
    const priority = (r) => ({ critical: 0, warn: 1, optimal: 3 }[r.status] ?? 2);
    const issues = checks.filter((r) => r.status !== 'optimal');
    if (!issues.length) issuesOnly = false;
    const ls = [...(issuesOnly ? issues : checks)].sort((a, b) => priority(a) - priority(b));
    const pend = isCurrentlyPending();
    const dis = ro() || st.busy || st.load || Boolean(st.err) || !st.audit || pend;
    const f = st.f;
    const c = st.audit?.current || {};
    const wanDesc =
      f.wan_action === 'eth_router'
        ? `电口纯路由 (${String(f.eth_wan_port || 'lan1').toUpperCase()} 外网口${f.disable_pon ? ' · 关闭光口' : ''})`
        : f.wan_action === 'pppoe'
          ? `PPPoE 拨号 (${String(f.pppoe_user || '').trim() || '沿用原账号'})`
          : f.wan_action === 'dhcp'
            ? 'DHCP 自动获取 IP'
            : '保持当前联网方式';
    const wifiDesc = f.wifi_optimize
      ? `${String(f.wifi_ssid || '').trim() || c.wifi_ssid || 'FerroOS'}${f.wifi_password ? ' · 更新密码' : ''}${f.wifi_mlo ? ' · MLO 双频合一' : ''}`
      : '保持当前无线不变';
    const adminDesc = isAdminPwEmpty()
      ? (resolvedAdminPassword(f) ? '本次同步设置' : '暂不设置（稍后可在顶栏设置）')
      : '已设置';
    return dv(
      'stack forge-stagger',
      dv(
        'grid-3 forge-stagger forge-d1',
        S('上网方式', wanDesc, `${f.down_mbps}M / ${f.up_mbps}M`, f.wan_action === 'keep' ? 'neutral' : 'info'),
        S('主 Wi-Fi 网络', wifiDesc, f.wifi_optimize ? '5G 160MHz 黄金信道' : '未改动', 'info'),
        S('后台管理密码', adminDesc, f.hw_offload_optimize ? '硬件加速 + 高速 DNS 已开启' : '按当前选择生效', isAdminPwEmpty() && !resolvedAdminPassword(f) ? 'warn' : 'ok')
      ),
      checks.length ? dv('spread sys-review',
        dv('row', h('strong', null, '应用前核对'), B(issues.length ? 'warn' : 'ok', `${issues.length} / ${checks.length} 项待核对`)),
        issues.length ? bt('btn btn-sm', issuesOnly ? '查看全部' : '只看待核对项', () => { issuesOnly = !issuesOnly; paint(); }, { disabled: st.busy }) : null) : null,
      ls.length
        ? dv(
            'forge-audit forge-stagger forge-d1',
            ...ls.map((r) => {
              const opt = r.status === 'optimal';
              return dv(
                `forge-chk-card${r.status === 'critical' ? ' is-crit' : r.status === 'warn' ? ' is-warn' : ''}`,
                renderForgeCheckSvg(opt),
                dv(
                  'stack',
                  dv('spread', h('strong', null, r.title || r.id || '--'), dv('row', bdg(r.status), !opt && r.auto_fixable ? B('info', '可自动调优') : null)),
                  h('div', { class: 'mono section-sub' }, `${r.current ?? NA} → ${r.recommended ?? '--'}`),
                  r.impact ? sub(r.impact) : null
                )
              );
            })
          )
        : dv('empty-box', st.load ? '正在检测当前配置…' : '暂无检测项目'),
      dv(
        'spread forge-stagger forge-d2',
        sub(ro() ? RO : pend ? 'MLO 正在后台切换中，请等待完成后再应用' : '仅平滑重载实际变更项，不影响访客网络与智能家居子热点'),
        h(
          'button',
          { type: 'button', class: 'btn btn-primary', disabled: dis, 'data-mutates-hw': 'true', onClick: confirmApply },
          st.busy ? h('span', { class: 'forge-spin', 'aria-hidden': 'true' }) : renderUiIconSvg('bolt', 16),
          st.busy ? '应用中…' : pend ? 'MLO 切换中…' : st.dirty ? '应用当前配置' : '应用推荐配置'
        )
      ),
      receipt()
    );
  }

  function paintHero() {
    const a = st.audit;
    const sc = a?.score ?? null;
    const iss = okN(a?.issue_count) ? +a.issue_count : null;
    const isFirstRun = !(st.done || a?.setup_completed === true);
    const ttl = st.err
      ? '配置检测未完成'
      : !a
        ? '正在检测网络配置…'
        : isFirstRun
          ? '新机初始化新手引导'
          : iss > 0
            ? `发现 ${iss} 项可调优配置`
            : !okN(sc)
              ? '等待检测'
              : sc >= 95
                ? '当前网络配置状态优良'
                : '网络配置检测摘要';
    patchChildren(hero, [
      dv(
        'wizard-hero',
        ringSvg(sc),
        dv('stack', h('h2', { class: 'section-title' }, ttl), sub(st.err || (a ? (isFirstRun ? `3 步完成上网、Wi-Fi 与安全密码配置 · 状态优良 ${a.optimal_count ?? '--'} 项 · 可调优 ${iss ?? '--'} 项` : `状态优良 ${a.optimal_count ?? '--'} 项 · 可调优 ${iss ?? '--'} 项`) : '正在读取设备状态…')), dv('row', ...heroBdgs(a?.current)))
      ),
      dv(
        'row',
        bt('btn', st.load ? '检测中…' : '重新体检', () => fetchAudit(true), { disabled: st.load || st.busy }),
        isFirstRun
          ? bt('btn btn-ghost btn-sm', '跳过引导，进后台', () => dismiss(true), { disabled: ro() || st.busy || st.load, 'data-mutates-hw': 'true' })
          : null
      ),
    ]);
  }

  function paint(rH = false) {
    if (disposed) return;
    if (rH) paintHero();
    const ap = st.res?.ok && !st.res.failed_count && st.res.applied_live !== false && !isCurrentlyPending() && (st.resResolved || !isResPending(st.res));
    const inv = checkForm(st.f)?.[0];
    bar.style.width = `${ap ? 100 : Math.round((st.step / 3) * 100)}%`;
    card.className = `forge-card${st.shake ? ' is-shake' : ''}`;
    for (const { id, tab, tick } of tabs) {
      const on = id === st.step;
      tab.className = `forge-step-btn${on ? ' is-on' : ''}`;
      tab.setAttribute('aria-selected', String(on));
      tab.disabled = st.busy;
      tick.setAttribute('class', `forge-check${ap || (st.step > id && inv !== id) ? ' is-valid' : ''}`);
    }
    for (const el of panels) if (el) card.removeChild(el);
    panels = [
      ro() ? A('warn', RO, '请先退出历史回放模式以修改系统设置。') : null,
      st.err ? A('danger', '配置检测失败', st.err) : null,
      st.step === 1 ? step1() : st.step === 2 ? step2() : step3(),
      dv(
        'spread forge-foot',
        bt(
          'btn',
          '上一步',
          () => {
            st.step -= 1;
            paint();
          },
          { disabled: st.step <= 1 || st.busy }
        ),
        h('div', { class: 'section-sub forge-step-note' }, `步骤 ${st.step} / 3 · ${STEPS[st.step - 1][1]}`),
        st.step < 3
          ? bt(
              'btn btn-primary',
              '下一步',
              () => {
                st.step += 1;
                paint();
              },
              { disabled: st.busy }
            )
          : bt(ap ? 'btn btn-primary' : 'btn', ap ? '完成并进入运行总览' : '返回网络总览', () => store.navigate('overview'))
      ),
    ];
    for (const el of panels) if (el) card.appendChild(el);
  }

  await fetchAudit(false);
  return wrap;
}

export const renderView = renderSetupWizardView;
