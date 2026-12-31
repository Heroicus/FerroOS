// SPDX-License-Identifier: GPL-2.0-only
// FerroOS 5.0 Unified Sub-ONT Full Control Console — Orchestrator (FTTR OMCI + EasyMesh 1905.1 + ZTE OEM 0x0B)

import {
  h,
  clearEl,
  renderBadge as bdg,
  renderTabs,
} from '../../lib/ui-kit.js';
import { FTTR_OEM_API } from './fttr-batch.js';
import {
  FTTR_API,
  FTTR_ONU_API,
  MAC_RE,
  MESH_API,
  assertApiOk,
  backhaulBadge,
  btn,
  cls,
  confirmAction,
  dot,
  extractFttrOnus,
  fmtOltRxText,
  isOltRxUnsupported,
  macOf,
  matchNodeForOnu,
  matchOnuForNode,
  nMac,
  nSn,
  omciStateMeta,
  onuIdOf,
  protoBadge,
  row,
  runBusy,
} from './subont-helpers.js';
import { renderOverviewTab } from './subont-overview.js';
import { renderRfTab, renderLanTab } from './subont-rf-lan.js';
import { renderClientsTab, renderDiagTab } from './subont-clients-mib.js';

export {
  isOltRxUnsupported,
  fmtOltRxText,
  matchOnuForNode,
  matchNodeForOnu,
};

export function openSubOntConsole(ctx, opts = {}) {
  const ro = Boolean(
    opts.isReplay ?? (ctx.api?.isReplayMode?.() || ctx.store?.getState?.()?.viewMode === 'replay')
  );
  const reloadParent = typeof opts.reload === 'function' ? opts.reload : null;
  const fromSource = opts.from || (opts.node ? 'mesh' : 'fttr');

  const state = {
    tab: opts.initialTab || 'overview',
    node: opts.node || null,
    onu: opts.onu || null,
    allNodes: Array.isArray(opts.allNodes) ? opts.allNodes : (Array.isArray(opts.meshData?.nodes) ? opts.meshData.nodes : []),
    meshData: opts.meshData || null,
    fttrData: opts.fttrData || null,
    oemData: opts.oemData || null,
    clients: Array.isArray(opts.clients) ? opts.clients : null,
    globalClients: null,
    hydrating: false,
    disposed: false,
    chanPrefResults: {},
    clientSearch: '',
    mibRaw: null,
    mibEntries: null,
    mibLoading: false,
    mibFilter: 'all',
    mibSearch: '',
    mibShowAll: false,
    frames: null,
    framesLoading: false,
    frameFilter: 'all',
  };

  const root = cls('stack subont-console air-node');
  root.style.gap = '14px';
  const heroSlot = cls('stack');
  heroSlot.style.gap = '10px';
  const tabsSlot = cls('subont-tabs-slot');
  const paneSlot = cls('stack');
  paneSlot.style.gap = '14px';
  root.appendChild(heroSlot);
  root.appendChild(tabsSlot);
  root.appendChild(paneSlot);

  const curAlMac = () => {
    const m = macOf(state.node) || macOf(state.onu);
    return MAC_RE.test(m) ? m : '';
  };
  const curOnuId = () => onuIdOf(state.onu, state.node);
  const curTitle = () => {
    const n = state.node, o = state.onu;
    const room = String(n?.room || o?.room || '').trim();
    const base = n?.name || o?.alias || n?.fttr_alias || n?.model || o?.model || (curOnuId() != null ? `从光猫 #${curOnuId()}` : curAlMac() || '从光猫全控台');
    return room && !base.includes(room) ? `${room} · ${base}` : base;
  };

  async function postMesh(body, okMsg, { refresh = true, closeOnDone = false } = {}) {
    const res = assertApiOk(await ctx.api.post(MESH_API, body, { timeoutMs: 60000 }), 'Mesh 控制指令执行失败');
    if (okMsg) ctx.store.toast(typeof okMsg === 'function' ? okMsg(res) : okMsg, 'ok');
    if (Array.isArray(res?.warnings) && res.warnings.length) {
      ctx.store.toast(res.warnings.join('；'), 'warn', 6000);
    }
    if (closeOnDone) {
      ctx.store.closeDrawer();
      if (reloadParent) await reloadParent();
      return res;
    }
    if (refresh) {
      await refreshLiveData();
      if (reloadParent) reloadParent().catch(() => {});
    }
    return res;
  }

  async function postFttrOnu(body, okMsg, { refresh = true } = {}) {
    const res = assertApiOk(await ctx.api.post(FTTR_ONU_API, { confirm: true, ...body }, { timeoutMs: 60000 }), 'FTTR 从猫控制指令执行失败');
    if (okMsg) ctx.store.toast(typeof okMsg === 'function' ? okMsg(res) : okMsg, 'ok');
    if (refresh) {
      await refreshLiveData();
      if (reloadParent) reloadParent().catch(() => {});
    }
    return res;
  }

  async function saveRoomLabel(alMac, room) {
    return postMesh(
      { action: 'set_node_room', al_mac: alMac, mac: alMac, room },
      room ? `房间标签已设为「${room}」` : '已清除房间标签'
    );
  }

  function resolveEffectiveClients() {
    const rawList = Array.isArray(state.clients) && state.clients.length
      ? state.clients
      : Array.isArray(state.node?.clients)
        ? state.node.clients
        : [];
    const gMap = new Map((state.globalClients || []).map((c) => [nMac(c?.mac), c]).filter(([m]) => m));
    const seen = new Set();
    const out = [];
    for (const rc of rawList) {
      const m = nMac(rc?.mac);
      if (m && seen.has(m)) continue;
      if (m) seen.add(m);
      const g = m ? gMap.get(m) : null;
      const merged = g ? { ...g, ...rc } : { ...rc };
      if (g) {
        if (!merged.hostname || merged.hostname === '*') merged.hostname = g.hostname || '';
        if (!merged.nickname) merged.nickname = g.nickname || g.note || g.alias || '';
        if (!merged.ip) merged.ip = g.ip || '';
      }
      out.push(merged);
    }
    return out;
  }

  async function refreshLiveData({ silent = false } = {}) {
    if (state.disposed) return;
    state.hydrating = true;
    const needFttr = Boolean(
      state.onu
      || state.node?.fttr_matched
      || curOnuId() != null
      || String(state.node?.backhaul_type || state.node?.backhaul || '').toLowerCase() === 'fttr'
      || String(state.node?.proto_id || state.node?.protocol || '').toLowerCase() === 'zte_oem'
      || String(state.node?.backhaul_port || '').toLowerCase().startsWith('fttr')
      || fromSource === 'fttr'
    );
    const needClients = !state.clients || state.clients.length === 0;

    const initOid = curOnuId();
    const [mRes, fRes, cRes, oemRes] = await Promise.allSettled([
      ctx.api.get(MESH_API),
      needFttr ? ctx.api.get(FTTR_API) : Promise.resolve(null),
      needClients ? ctx.api.get('/api/clients/list') : Promise.resolve(null),
      initOid != null ? ctx.api.get(`${FTTR_OEM_API}?onu_id=${encodeURIComponent(initOid)}`) : Promise.resolve(null),
    ]);
    state.hydrating = false;
    if (state.disposed) return;

    if (oemRes.status === 'fulfilled' && oemRes.value && typeof oemRes.value === 'object') {
      state.oemData = oemRes.value;
    }

    if (cRes.status === 'fulfilled' && Array.isArray(cRes.value?.clients)) {
      state.globalClients = cRes.value.clients;
    }

    if (mRes.status === 'fulfilled' && mRes.value && typeof mRes.value === 'object') {
      state.meshData = mRes.value;
      const allNodes = [
        ...(Array.isArray(mRes.value.nodes) ? mRes.value.nodes : []),
        ...(Array.isArray(mRes.value.discovered) ? mRes.value.discovered : []),
      ];
      if (allNodes.length) state.allNodes = allNodes;
      const prevMac = nMac(macOf(state.node));
      if (prevMac) {
        const updated = allNodes.find((n) => nMac(macOf(n)) === prevMac);
        if (updated) {
          state.node = updated;
          if (Array.isArray(updated.clients)) state.clients = updated.clients;
        }
      } else if (state.onu) {
        const matched = matchNodeForOnu(state.onu, allNodes);
        if (matched) {
          state.node = matched;
          if (Array.isArray(matched.clients)) state.clients = matched.clients;
        }
      }
    }

    if (fRes.status === 'fulfilled' && fRes.value && typeof fRes.value === 'object') {
      state.fttrData = fRes.value;
      const onus = extractFttrOnus(fRes.value);
      const prevOid = curOnuId();
      const prevSn = nSn(state.onu?.sn || state.onu?.['序列号']);
      let matchedOnu = null;
      if (prevOid != null) matchedOnu = onus.find((o) => onuIdOf(o, null) === prevOid) || null;
      if (!matchedOnu && prevSn) matchedOnu = onus.find((o) => nSn(o.sn || o['序列号']) === prevSn) || null;
      if (!matchedOnu && state.node) matchedOnu = matchOnuForNode(state.node, onus);
      if (matchedOnu) state.onu = matchedOnu;
      if (!state.node && state.onu && state.allNodes.length) {
        const matched = matchNodeForOnu(state.onu, state.allNodes);
        if (matched) {
          state.node = matched;
          if (Array.isArray(matched.clients)) state.clients = matched.clients;
        }
      }
    }

    if (!silent) renderAll();
  }

  function renderHero() {
    clearEl(heroSlot);
    const n = state.node, o = state.onu;
    const alMac = curAlMac(), onuId = curOnuId();
    const blocked = Boolean(o?.blocked ?? n?.fttr_blocked);
    const online = !blocked && (n ? n.online !== false : Boolean(o?.online));
    const room = String(n?.room || o?.room || '').trim();
    const model = n?.model || o?.model || '';
    const bh = backhaulBadge(n, o);
    const proto = protoBadge(n, o);
    const omci = omciStateMeta(o, n);
    const sn = o?.sn || o?.['序列号'] || n?.gpon_sn || n?.serial_number || '';
    const ip = n?.ip || o?.ip || '';

    const badges = row(6,
      bdg(blocked ? 'danger' : online ? 'ok' : 'muted', h('span', { class: 'row', style: { gap: '5px' } }, dot(blocked ? 'danger' : online ? 'ok' : ''), blocked ? '已隔离' : online ? '在线' : '离线')),
      model ? bdg('info', model) : null,
      room ? bdg('ok', room) : null,
      bdg(bh.tone, bh.label),
      bdg('muted', proto),
      omci ? bdg(omci.tone, omci.label) : null
    );

    const metaItems = [
      onuId != null ? h('span', { class: 'mono' }, `ONU #${onuId}`) : null,
      sn ? h('span', { class: 'mono' }, `SN ${sn}`) : null,
      alMac ? h('span', { class: 'mono' }, `AL ${alMac}`) : null,
      ip ? h('span', { class: 'mono' }, `IP ${ip}`) : null,
    ].filter(Boolean);

    const refreshB = btn('刷新', 'btn-sm btn-ghost', false, async () => {
      await runBusy(refreshB, '刷新中…', false, async () => {
        await refreshLiveData();
        ctx.store.toast('已同步最新子节点状态', 'info', 2000);
      });
    });

    const normalBtns = [];
    const dangerBtns = [];

    if (alMac) {
      const syncB = btn('立即同步 Wi-Fi', 'btn-sm btn-primary', ro, async () => {
        await runBusy(syncB, '同步中…', ro, async () => {
          try {
            await postMesh({ action: 'node_action', al_mac: alMac, node_action: 'wireless_sync' }, '已下发 Wi-Fi 配置同步');
          } catch (e) {
            ctx.store.toast(`同步失败：${e?.message || e}`, 'danger');
          }
        });
      });
      normalBtns.push(syncB);
    }

    if (onuId != null || alMac) {
      const rebootB = btn(onuId != null ? 'OMCI 软重启' : '重启节点', 'btn-sm', ro, async () => {
        const ok = await confirmAction(ctx, {
          title: onuId != null ? 'OMCI 软重启从猫' : '重启子节点',
          warnTitle: `确认重启「${curTitle()}」？`,
          message: onuId != null
            ? '将通过 OMCI ME 256 下发软重启指令，从光猫将在 20–60 秒内重启并自动重连，期间下挂终端会短暂漫游。'
            : '重启期间连接到该节点的终端将短暂漫游至主路由或其他子节点。',
          confirmLabel: '确认重启',
          danger: true,
        });
        if (!ok) return;
        await runBusy(rebootB, '重启中…', ro, async () => {
          try {
            if (onuId != null) {
              await postFttrOnu({ onu_id: onuId, action: 'omci_reboot' }, '已发送 OMCI 软重启指令');
            } else {
              await postMesh({ action: 'node_action', al_mac: alMac, node_action: 'reboot' }, '已发送子节点重启指令');
            }
          } catch (e) {
            ctx.store.toast(`重启失败：${e?.message || e}`, 'danger');
          }
        });
      });
      normalBtns.push(rebootB);
    }

    if (onuId != null) {
      const reregB = btn('重注册测距', 'btn-sm', ro, async () => {
        const ok = await confirmAction(ctx, {
          title: '重新注册与光纤测距',
          warnTitle: `确认对 ONU #${onuId} 执行重注册测距？`,
          message: '将通过 PLOAM 强制从光猫退回 O2/O3 状态重新发现、测距并下发 OMCI 业务通道，业务将中断约 10–30 秒。',
          confirmLabel: '确认重注册',
          danger: true,
        });
        if (!ok) return;
        await runBusy(reregB, '重注册中…', ro, async () => {
          try {
            await postFttrOnu({ onu_id: onuId, action: 'reboot_onu' }, `已触发 ONU #${onuId} 重新测距注册`);
          } catch (e) {
            ctx.store.toast(`重注册失败：${e?.message || e}`, 'danger');
          }
        });
      });
      normalBtns.push(reregB);

      const mibResetB = btn('MIB 复位重下发', 'btn-sm', ro, async () => {
        const ok = await confirmAction(ctx, {
          title: 'OMCI MIB 复位并重新下发业务',
          warnTitle: `确认对 ONU #${onuId} 执行 MIB Reset？`,
          message: '将清空从光猫内存中的 OMCI 桥接/VLAN/限速配置，并由主光猫重新下发完整业务模板，业务将短暂闪断约 5–15 秒。',
          confirmLabel: '确认复位重下发',
          danger: true,
        });
        if (!ok) return;
        await runBusy(mibResetB, '复位中…', ro, async () => {
          try {
            await postFttrOnu({ onu_id: onuId, action: 'mib_reset' }, `已发送 MIB Reset 并触发重下发 (ONU #${onuId})`);
          } catch (e) {
            ctx.store.toast(`MIB 复位失败：${e?.message || e}`, 'danger');
          }
        });
      });
      normalBtns.push(mibResetB);

      if (blocked) {
        const unisoB = btn('恢复从猫', 'btn-sm btn-primary', ro, async () => {
          await runBusy(unisoB, '恢复中…', ro, async () => {
            try {
              await postFttrOnu({ onu_id: onuId, action: 'unisolate_onu' }, `已解除 ONU #${onuId} 隔离并允许重新注册`);
            } catch (e) {
              ctx.store.toast(`恢复失败：${e?.message || e}`, 'danger');
            }
          });
        });
        normalBtns.push(unisoB);
      } else {
        const isoB = btn('禁用从猫', 'btn-sm btn-danger', ro, async () => {
          const ok = await confirmAction(ctx, {
            title: '禁用并隔离从光猫',
            warnTitle: `确定禁用「${curTitle()}」(ONU #${onuId})？`,
            message: '将立即通过 PLOAM 静默该从光猫上行激光并阻断入网，下挂所有有线及无线终端将断网，直到手动点击「恢复从猫」。',
            confirmLabel: '确认禁用',
            tone: 'danger',
            danger: true,
          });
          if (!ok) return;
          await runBusy(isoB, '禁用中…', ro, async () => {
            try {
              await postFttrOnu({ onu_id: onuId, action: 'isolate_onu' }, `已禁用并隔离 ONU #${onuId}`);
            } catch (e) {
              ctx.store.toast(`禁用失败：${e?.message || e}`, 'danger');
            }
          });
        });
        dangerBtns.push(isoB);
      }
    }

    if (alMac && (fromSource === 'mesh' || state.node?.managed !== false)) {
      const unpairB = btn('解绑移除', 'btn-sm btn-danger', ro, async () => {
        const ok = await confirmAction(ctx, {
          title: '解绑 Mesh 子节点',
          warnTitle: `确定解绑移除「${curTitle()}」？`,
          message: `将移除 ${alMac} 并停止向该节点同步主路由 Wi-Fi 凭据。`,
          confirmLabel: '确认解绑',
          tone: 'danger',
          danger: true,
        });
        if (!ok) return;
        await runBusy(unpairB, '解绑中…', ro, async () => {
          try {
            await postMesh({ action: 'unpair', al_mac: alMac }, `已解绑子节点「${curTitle()}」`, { closeOnDone: true });
          } catch (e) {
            ctx.store.toast(`解绑失败：${e?.message || e}`, 'danger');
          }
        });
      });
      dangerBtns.push(unpairB);
    }

    const hasActs = normalBtns.length > 0 || dangerBtns.length > 0;
    heroSlot.appendChild(
      h('div', { class: 'subont-hero' },
        h('div', { class: 'subont-hero-head' }, badges, refreshB),
        metaItems.length ? h('div', { class: 'subont-hero-meta' }, ...metaItems) : null,
        hasActs
          ? h('div', { class: 'subont-actions-bar' },
              h('div', { class: 'subont-quick-actions' }, ...normalBtns),
              dangerBtns.length ? h('div', { class: 'subont-quick-actions air-critical', role: 'group', 'aria-label': '节点维护操作' }, ...dangerBtns) : null
            )
          : null
      )
    );
  }

  function renderTabBar() {
    clearEl(tabsSlot);
    const cliCnt = resolveEffectiveClients().length;
    const portCnt = (Array.isArray(state.onu?.unis) && state.onu.unis.length)
      || (Array.isArray(state.node?.ports) && state.node.ports.length) || 0;
    const items = [
      { id: 'overview', label: '概览与光路' },
      { id: 'rf', label: '射频与无线' },
      { id: 'lan', label: portCnt ? `LAN 网口 (${portCnt})` : 'LAN 网口' },
      { id: 'clients', label: cliCnt ? `终端与漫游 (${cliCnt})` : '终端与漫游' },
      { id: 'diag', label: '协议与 MIB' },
    ];
    tabsSlot.appendChild(renderTabs(items, state.tab, (next) => {
      if (state.tab !== next) {
        state.tab = next;
        renderTabBar();
        renderPane();
      }
    }));
  }

  const sc = {
    ctx,
    opts,
    state,
    ro,
    reloadParent,
    curAlMac,
    curOnuId,
    curTitle,
    postMesh,
    postFttrOnu,
    saveRoomLabel,
    resolveEffectiveClients,
    refreshLiveData,
  };

  function renderPane() {
    clearEl(paneSlot);
    if (state.tab === 'rf') paneSlot.appendChild(renderRfTab(sc));
    else if (state.tab === 'lan') paneSlot.appendChild(renderLanTab(sc));
    else if (state.tab === 'clients') paneSlot.appendChild(renderClientsTab(sc));
    else if (state.tab === 'diag') paneSlot.appendChild(renderDiagTab(sc));
    else paneSlot.appendChild(renderOverviewTab(sc));
  }

  function renderAll() {
    renderHero();
    renderTabBar();
    renderPane();
  }

  renderAll();

  const subtitleParts = [
    state.node?.room || state.onu?.room || '从光猫统一控制中心',
    state.node?.ip || state.onu?.sn || state.onu?.['序列号'] || curAlMac(),
  ].filter(Boolean);

  ctx.store.openDrawer(curTitle(), root, {
    subtitle: subtitleParts.join(' · '),
    variant: 'modal',
    wide: true,
    onClose: () => { state.disposed = true; },
  });

  const shouldHydrate = (!state.onu && (
    Boolean(state.node?.fttr_matched)
    || curOnuId() != null
    || String(state.node?.backhaul_type || state.node?.backhaul || '').toLowerCase() === 'fttr'
    || String(state.node?.proto_id || state.node?.protocol || '').toLowerCase() === 'zte_oem'
    || String(state.node?.backhaul_port || '').toLowerCase().startsWith('fttr')
  )) || (!state.node && Boolean(state.onu)) || (curOnuId() != null && !state.oemData) || !state.allNodes.length;

  if (shouldHydrate) {
    refreshLiveData().catch(() => {});
  }
}
