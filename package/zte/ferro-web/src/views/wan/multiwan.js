// SPDX-License-Identifier: GPL-2.0-only
// FerroOS 6.2.0 Unified WAN Mode Switcher, Broadband Dial, Multi-WAN Load Balancing & Policy Routing

import { createCircuitPanel } from '../../lib/workbench.js';
import {
  h,
  createAutoRefresh,
  isUserBusyIn,
  preserveUiState,
  renderBadge,
} from '../../lib/ui-kit.js';
import {
  WAN_WRITE_TIMEOUT_MS,
  clearEl,
  isDialWanLine,
  openDialLogModal,
} from './common.js';
import { renderUplinkWizardCard } from './pon-oem-extras.js';
import {
  checkConv,
  dialLines,
  isOnline,
  lineIp,
  lineStatus,
  renderDialSection,
} from './multiwan-dial.js';
import {
  patchBalanceLive,
  renderBalanceSection,
  renderRoutesSection,
} from './multiwan-policy.js';

export { openDialLogModal };

export async function renderMultiwanTab(ctx, subRoute = '') {
  const dis = ctx.api.isReplayMode();
  const circuits = ['multiwan', 'routes', 'balance', 'uplink'].includes(subRoute) ? createCircuitPanel(ctx, 'multiwan') : null;
  const section = (key, title) => h('section', { class: `stack mw-${key}`, 'aria-label': title });
  const uplinkHost = section('uplink', '单/双上行模式一键向导');
  const dial = section('dial', '上网模式与拨号');
  const balance = section('balance', '多线负载与分流');
  const routes = section('routes', '自定义策略路由');
  const wrap = h('div', { class: 'stack mw-workbench' },
    circuits?.el, dis ? renderBadge('info', '只读回放') : null,
    uplinkHost,
    h('div', { class: 'mw-workspace' }, dial, balance, routes));
  let frame, disposed = false;
  let readSeq = 0, lineSeq = 0, policySeq = 0, revision = 0, saving = false;
  let lastPolicy = '', lastRoutes = '';
  const draftBadge = h('span', { class: 'badge badge-warn mw-draft', hidden: true }, '未保存');
  const markDirty = () => { policyDirty = true; revision++; draftBadge.hidden = false; };
  balance.addEventListener('input', markDirty);
  balance.addEventListener('change', markDirty);
  const redialing = new Set(), switching = new Set(), timers = new Map();
  let multi = null, multiErr = null, pol = null, polErr = null, wm = null;
  let policyDirty = false, logLine = '';
  wrap._sseBusy = () => policyDirty || saving || redialing.size > 0 || switching.size > 0;

  const wanListOf = () => {
    const live = new Map(dialLines(multi).map((l) => [l.logical_wan_id, l]));
    const allowed = Array.isArray(pol?.available_wans) ? pol.available_wans.filter(isDialWanLine) : [];
    const byId = new Map(allowed.map((w) => [w.iface || w.logical_wan_id || w.name, w]));
    if (!byId.size) for (const id of live.keys()) byId.set(id, {});
    return Array.from(byId, ([iface, w]) => {
      const line = live.get(iface);
      if (!line) return { ...w, iface };
      const state = lineStatus(line, redialing.has(iface));
      return {
        iface, ip: lineIp(line), metric: line.metric ?? w.metric ?? 10, weight: w.weight ?? line.weight ?? 1,
        up: state.pending || state.unknown ? null : state.online,
      };
    });
  };

  function pollRedial(id, prev, tick) {
    clearTimeout(timers.get(id)); timers.delete(id);
    timers.set(id, setTimeout(async () => {
      timers.delete(id);
      if (!redialing.has(id) || wrap.isConnected === false) { redialing.delete(id); return; }
      let fresh;
      try { fresh = await ctx.api.get('/api/wan/multiwan'); } catch {
        if (tick < 6) pollRedial(id, prev, tick + 1); else { redialing.delete(id); draw(); }
        return;
      }
      multi = fresh;
      const c = checkConv(dialLines(fresh).find((l) => l.logical_wan_id === id), prev);
      if (c.done || tick >= 6) {
        redialing.delete(id); draw();
        if (c.done && c.ok) ctx.store.toast(`线路 ${id.toUpperCase()} 重拨成功${c.ip ? `（${c.ip}）` : ''}`, 'ok');
        else if (c.done) ctx.store.toast(`线路 ${id.toUpperCase()} 拨号失败：${c.error}`, 'danger');
        else ctx.store.toast(`线路 ${id.toUpperCase()} ${c.online ? '已在线' : '仍在拨号，可查看日志'}`, c.online ? 'ok' : 'info');
        return;
      }
      draw(); pollRedial(id, prev, tick + 1);
    }, 1500));
  }

  async function redial(line, btn) {
    if (dis) return;
    const id = line?.logical_wan_id || 'wan';
    if (redialing.has(id) || switching.has(id)) return;
    const prev = { online: isOnline(line), ip: lineIp(line), uptime: line?.uptime != null ? Number(line.uptime) : null };
    redialing.add(id);
    if (btn) { btn.disabled = true; btn.textContent = '重拨中…'; }
    try {
      const payload = { logical_wan: id, logical_wan_id: id, name: id };
      if (line?.pppoe_session_id > 0) payload.pppoe_sid = line.pppoe_session_id;
      const r = await ctx.api.post('/api/wan/multiwan/redial', payload, { timeoutMs: WAN_WRITE_TIMEOUT_MS });
      if (r && (r.ok === false || r.redial_ok === false || r.error)) {
        redialing.delete(id); ctx.store.toast(`重拨异常：${r.error || r.message || '失败'}`, 'danger'); await loadAll(); return;
      }
      ctx.store.toast(`已触发 ${id.toUpperCase()} 重拨，正在监测连接…`, 'info');
      multi = await ctx.api.get('/api/wan/multiwan');
      const c = checkConv(dialLines(multi).find((l) => l.logical_wan_id === id), prev);
      if (c.done) {
        redialing.delete(id); draw();
        ctx.store.toast(c.ok ? `线路 ${id.toUpperCase()} 重拨成功${c.ip ? `（${c.ip}）` : ''}` : `拨号失败：${c.error}`, c.ok ? 'ok' : 'danger');
      } else { draw(); pollRedial(id, prev, 1); }
    } catch (e) { redialing.delete(id); ctx.store.toast(`重拨失败：${e?.message || e}`, 'danger'); draw(); }
  }

  let uplinkLoaded = false;
  async function loadUplinkWizard() {
    try {
      const card = await renderUplinkWizardCard(ctx);
      if (disposed || !card) return;
      uplinkLoaded = true;
      clearEl(uplinkHost);
      uplinkHost.appendChild(card);
    } catch (_) {
      // Optional wizard fails gracefully if endpoint unsupported in mock/replay.
    }
  }
  const reloadWithWizard = () => Promise.all([loadAll(), uplinkLoaded ? Promise.resolve() : loadUplinkWizard()]);

  // Only the owning section may replace an editor. Independent refreshes retain
  // its original DOM, event handlers, uncommitted number text and focus.
  function draw(refreshLines = true) {
    if (disposed) return;
    if (multi) circuits?.update({ multiwan: multi });
    if (refreshLines) {
      preserveUiState(dial, () => {
        renderDialSection({
          ctx, host: dial, subRoute, dis, multi, multiErr, pol, wm,
          redialing, switching,
          getLogLine: () => logLine,
          setLogLine: (v) => { logLine = v; },
          redial, loadAll, reloadWithWizard,
        });
      });
    }
    const wans = wanListOf();
    const routesKey = JSON.stringify([polErr?.message, !!polErr, pol?.enabled, pol?.nft_active,
      pol?.custom_routes, wans.map((w) => [w.iface, w.up])]);
    if (routesKey !== lastRoutes) {
      preserveUiState(routes, () => {
        renderRoutesSection({ ctx, host: routes, dis, pol, polErr, wanListOf, loadAll });
      });
      lastRoutes = routesKey;
    }
    const balanceKey = JSON.stringify([polErr?.message, !!polErr, pol?.enabled, pol?.mode,
      pol?.hash_policy, pol?.sticky_hash, pol?.weights, pol?.nft_active, pol?.isp_routes, pol?.isps,
      wans.map((w) => [w.iface, w.ip, w.up, w.metric, w.weight])]);
    if (!policyDirty && !saving && balanceKey !== lastPolicy &&
        !(typeof document !== 'undefined' && balance.contains?.(document.activeElement))) {
      clearEl(balance);
      renderBalanceSection({
        ctx, host: balance, dis, wanListOf, draftBadge, markDirty,
        getPol: () => pol,
        getPolErr: () => polErr,
        getMultiErr: () => multiErr,
        getRevision: () => revision,
        isSaving: () => saving,
        setSaving: (v) => { saving = v; },
        isDisposed: () => disposed,
        isPolicyDirty: () => policyDirty,
        clearPolicyDirty: () => { policyDirty = false; draftBadge.hidden = true; lastPolicy = ''; },
        getLastPolicy: () => lastPolicy,
        loadAll, reloadWithWizard, draw,
      });
      lastPolicy = balanceKey;
    } else if (policyDirty || saving) {
      patchBalanceLive(balance, wans);
    }
  }

  async function loadAll() {
    const token = ++readSeq, line = ++lineSeq, policy = ++policySeq;
    const [mR, pR, wR] = await Promise.allSettled([ctx.api.get('/api/wan/multiwan'), ctx.api.get('/api/wan/mwan-policy'), ctx.api.get('/api/wan/mode')]);
    if (disposed || token !== readSeq) return;
    if (line === lineSeq) {
      multi = mR.status === 'fulfilled' ? mR.value : null;
      multiErr = mR.status === 'rejected' ? mR.reason : null;
    }
    if (policy === policySeq) {
      pol = pR.status === 'fulfilled' ? pR.value : null;
      polErr = pR.status === 'rejected' ? pR.reason : null;
    }
    wm = wR.status === 'fulfilled' && wR.value?.mode ? wR.value : null;
    draw();
  }

  // The line SSE topic does not carry policy/route edits made in other sessions.
  async function readPolicy() {
    const token = ++policySeq, wasEnabled = pol?.enabled;
    try {
      const value = await ctx.api.get('/api/wan/mwan-policy');
      if (disposed || token !== policySeq) return;
      pol = value;
      polErr = null;
    } catch (error) {
      if (disposed || token !== policySeq) return;
      polErr = error;
    }
    draw(wasEnabled !== pol?.enabled);
  }

  const onTxReverted = () => {
    if (wrap.isConnected === false) { wrap._cleanup?.(); return; }
    if (isUserBusyIn(wrap, ctx)) return;
    loadUplinkWizard();
    loadAll();
  };
  if (typeof window !== 'undefined' && typeof window.addEventListener === 'function') {
    window.addEventListener('ferro:tx-reverted', onTxReverted);
  }
  wrap._cleanup = () => {
    if (frame != null) cancelAnimationFrame(frame);
    circuits?.stop();
    disposed = true;
    lineRefresh.stop();
    policyRefresh?.stop();
    redialing.clear();
    for (const id of timers.values()) clearTimeout(id);
    timers.clear();
    switching.clear();
    if (typeof window !== 'undefined' && typeof window.removeEventListener === 'function') {
      window.removeEventListener('ferro:tx-reverted', onTxReverted);
    }
  };
  const lineRefresh = createAutoRefresh({
    root: dial,
    ctx,
    event: 'multiwan.delta',
    onData: (d) => {
      if (disposed || !Array.isArray(d?.lines)) return;
      lineSeq++;
      multi = d;
      multiErr = null;
      draw();
    },
    intervalMs: 8000,
    onTick: loadAll,
  });
  wrap._handlesSse = Boolean(dial._handlesSse);
  const policyRefresh = dial._handlesSse ? createAutoRefresh({
    root: routes, ctx, intervalMs: 8000, onTick: readPolicy,
    shouldPause: () => saving || !(ctx.sse?.isConnected?.() || ctx.store.getState()?.sseStatus === 'connected'),
  }) : null;

  await reloadWithWizard();
  if (circuits && typeof requestAnimationFrame === 'function') frame = requestAnimationFrame(() => {
    if (wrap.isConnected) circuits.start();
  });
  return wrap;
}
