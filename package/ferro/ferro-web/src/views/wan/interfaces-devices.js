// SPDX-License-Identifier: GPL-2.0-only
// FerroOS 6.5.0 WAN Interfaces — SFP/LAN1 Combo Card, Bridge/Virtual Devices Table, IPv6 Access & Globals

import {
  h, fmtBytes, renderAlert, renderBadge, renderButton, renderCard, renderDataTable, renderField, renderStatTile,
} from '../../lib/ui-kit.js';
import { isTxPending, normalizeTxPayload } from '../../lib/api.js';
import {
  ALL_SFP_MODES, SFP_CORE_MODES, SFP_EXPERT_MODES, WAN_WRITE_TIMEOUT_MS,
  clearEl, inRange, mkHead, openConfirmModal, renderErrorBox,
} from './common.js';
import {
  DEV_TYPE_SET, V6_LBL, devMeta, genUla, mkBindIn, mkSel, portStrip,
} from './interfaces-helpers.js';
import { openDeleteDeviceModal, openDeviceModal } from './interfaces-device-modal.js';

export { openDeviceModal, openDeleteDeviceModal };

const liveOf = (el) => el?.__ferroLive || el;

export function renderSfpCard(ctx, sfp, wm, onReload, opts = {}) {
  if (!sfp?.supported) return null;
  const dis = ctx.api.isReplayMode();
  const readCurrentMode = () => {
    const latest = typeof opts?.getSfp === 'function' ? (opts.getSfp() || sfp) : sfp;
    return String(latest?.mode || latest?.saved_mode || 'eth');
  };
  const cur = readCurrentMode();
  const activeRaw = String(sfp.active ?? '').trim().toLowerCase();
  const on = Boolean(sfp.sfp_active) && (!activeRaw || activeRaw === 'sfp');
  const spd = Number(sfp.speed_mbps || 0);
  let liveSel = null;
  let liveCard = null;
  const sel = h('select', {
    class: 'select sfp-select',
    disabled: dis,
    ref: (el) => { liveSel = el; },
    onChange: (ev) => {
      const target = ev?.target || liveOf(liveSel) || liveOf(sel);
      if (target) opts?.onDraftChange?.(String(target.value ?? ''));
    },
  },
    h('optgroup', { label: '常用工作模式' }, ...SFP_CORE_MODES.map(([v, l]) => h('option', { value: v, selected: cur === v }, l))),
    h('optgroup', { label: '速率与协议强制模式' }, ...SFP_EXPERT_MODES.map(([v, l]) => h('option', { value: v, selected: cur === v }, l))),
    !ALL_SFP_MODES.some(([v]) => v === cur) ? h('option', { value: cur, selected: true }, `${cur}（当前）`) : null);
  sel.value = cur;
  const isBrLan1 = wm?.mode === 'bridge' && wm?.bridge_port === 'lan1';
  const readLiveSelectValue = (ev) => {
    const btn = ev?.currentTarget || liveOf(go);
    const fromHost = opts?.host?.querySelector?.('.sfp-select')
      || liveOf(liveCard)?.querySelector?.('.sfp-select')
      || btn?.closest?.('.sfp-combo-card')?.querySelector?.('.sfp-select');
    const el = fromHost || liveOf(liveSel) || liveOf(sel);
    return String(el?.value ?? readCurrentMode());
  };
  const go = renderButton('应用介质切换', 'btn-primary sfp-apply', (ev) => {
    const liveBtn = ev?.currentTarget || liveOf(go);
    const curMode = readCurrentMode();
    const next = readLiveSelectValue(ev);
    if (next === curMode) { ctx.store.toast('物理口模式未变更', 'info'); return; }
    openConfirmModal(ctx, {
      title: '切换 2.5G SFP / LAN1 光电复用介质',
      summary: `即将切换为「${ALL_SFP_MODES.find(([v]) => v === next)?.[1] || next}」`,
      detail: `LAN1 电口与 SFP 笼子共用同一 2.5G 高速通道，切换将立即重连该端口。${isBrLan1 ? ' 注意：当前宽带桥接出口正绑定在 LAN1！' : ''}`,
      confirmLabel: '确认立即切换',
      danger: true,
      onConfirm: async () => {
        const btn = liveOf(liveBtn);
        if (btn) {
          btn.disabled = true;
          btn.textContent = '切换中…';
        }
        try {
          const r = await ctx.api.post('/api/wan/interfaces', { action: 'set_sfp_combo', mode: next }, { timeoutMs: WAN_WRITE_TIMEOUT_MS });
          if (r?.ok === false || r?.error) throw new Error(r.message || r.error || '失败');
          const tx = normalizeTxPayload(r);
          const pendingConfirm = Boolean(
            isTxPending(tx)
            || r?.confirm_required === true
            || r?.confirmation_required === true
            || String(r?.phase || '').toLowerCase() === 'pending_confirm'
          );
          opts?.onApplied?.(next, r);
          if (pendingConfirm) {
            const rem = tx?.deadline_remaining_s ?? r?.rollback_timeout_s ?? 90;
            ctx.store.toast(`介质切换已下发，请在确认弹窗点击保留（${rem} 秒内未确认将自动回滚）`, 'warn', 6000);
          } else {
            ctx.store.toast(`SFP / LAN1 已切换为 ${next} 并持久化保存`, 'ok');
          }
          if (btn) {
            btn.disabled = dis;
            btn.textContent = '应用介质切换';
          }
          await onReload();
          // Hardware mux switch completes asynchronously (~0.1-1s after POST returns);
          // schedule one follow-up refresh so active/sfp_active/link settle cleanly.
          if (typeof setTimeout === 'function') {
            setTimeout(() => {
              const cardNow = liveOf(liveCard);
              if (cardNow?.isConnected === false) return;
              Promise.resolve(onReload()).catch(() => {});
            }, 1200);
          }
        } catch (e) {
          ctx.store.toast(`切换失败：${e?.message || e}`, 'danger');
          const btnNow = liveOf(liveBtn);
          if (btnNow) {
            btnNow.disabled = dis;
            btnNow.textContent = '应用介质切换';
          }
        }
      },
    });
  }, { disabled: dis });

  const slotCopy = sfp.present
    ? `已插入（当前工作在${on ? '光口' : '电口'}）`
    : '未插入';
  const card = renderCard(
    mkHead('2.5G SFP / LAN1 光电复用口', renderBadge(on ? (sfp.link ? 'ok' : 'info') : 'muted', on ? (sfp.link && spd > 0 ? `SFP · ${spd}M` : 'SFP 光口') : 'RJ45 2.5G 电口', true), go),
    h('div', { class: 'sfp-combo-row' },
      h('div', { class: 'stack wan-tight-stack' },
        h('span', { class: 'mono t-caption' }, `当前通道：${on ? 'SFP 光口' : 'LAN1 2.5G 电口'} · 光模块槽位：${slotCopy}${on ? ` · 链路：${sfp.link ? (spd > 0 ? `${spd} Mbps` : '已连通') : '待协商'}` : ''}`),
        isBrLan1 ? renderBadge('warn', '当前作为光猫桥接输出口') : null),
      sel),
    null,
    'sfp-combo-card'
  );
  card.__ferroRef = (el) => { liveCard = el; };
  liveCard = card;
  return card;
}

export function renderDevicesTab(ctx, data, devs, wm, onReload, { includeSfp = true } = {}) {
  const dis = ctx.api.isReplayMode();
  const devMap = new Map(devs.map((d) => [d.name, d]));
  const ifaceBound = new Set((data?.interfaces || []).flatMap((i) => [i?.config_device, i?.device]).filter(Boolean));
  const box = h('div', { class: 'stack' });
  if (includeSfp) {
    const sfp = renderSfpCard(ctx, data?.sfp_combo, wm, onReload);
    if (sfp) box.appendChild(sfp);
  }
  box.appendChild(renderCard(
    mkHead('网络设备、网桥与虚拟 VLAN', renderBadge('info', `${devs.length} 个设备`),
      renderButton('+ 添加设备配置', 'btn-primary', () => openDeviceModal(ctx, { mode: 'create', allDevs: devs, onReload }), { disabled: dis })),
    renderDataTable([
      {
        key: 'name',
        label: '设备名称',
        render: (d) => {
          const br = d.type === 'bridge';
          const dispPorts = d.runtime_ports?.length ? d.runtime_ports : d.ports;
          const subTxt = (d.type === '8021q' || d.type === '8021ad') && (d.ifname || d.vid != null)
            ? `${d.ifname || '--'} · VID ${d.vid ?? '--'}`
            : d.type === 'macvlan' && (d.ifname || d.mode)
              ? `${d.ifname || '--'} · ${d.mode || 'bridge'}`
              : '';
          return h('div', { class: 'stack', style: { gap: '4px' } },
            h('div', { class: 'row', style: { gap: '6px', flexWrap: 'wrap' } },
              h('strong', { class: 'mono' }, d.name),
              br && d.stp ? renderBadge('info', 'STP') : null,
              br && d.igmp_snooping ? renderBadge('info', 'IGMP') : null,
              br && d.vlan_filtering ? renderBadge('warn', 'VLAN 过滤') : null,
              d.can_edit === false || (d.can_edit == null && d.managed) ? renderBadge('muted', '受托管') : d.protected ? renderBadge('muted', '受保护') : null),
            subTxt ? h('span', { class: 'mono hint' }, subTxt) : null,
            br && dispPorts.length ? portStrip(dispPorts, devMap) : null);
        },
      },
      { key: 'type', label: '类型', render: (d) => { const [t, l] = devMeta(d.type, d.name); return renderBadge(t, l); } },
      { key: 'mac', label: 'MAC 地址', mono: true, render: (d) => (d.mac ? d.mac.toUpperCase() : '--') },
      { key: 'mtu', label: 'MTU', mono: true, render: (d) => (d.mtu != null ? String(d.mtu) : '--') },
      {
        key: 'st',
        label: '链路状态',
        render: (d) => {
          const u = d.carrier === true || String(d.operstate || '').toLowerCase() === 'up';
          const isVirtual = DEV_TYPE_SET.has(d.type);
          const isBound = ifaceBound.has(d.name) || d.references.some((r) => String(r).startsWith('network.'));
          if (!u && isVirtual && !isBound) return renderBadge('info', '已配置，待绑定');
          return h('div', { class: 'row', style: { gap: '6px' } }, renderBadge(u ? 'ok' : 'muted', u ? '已连接' : '未连接'), d.speed ? h('span', { class: 'mono hint' }, d.speed) : null);
        },
      },
      { key: 'rx', label: '收发流量', mono: true, render: (d) => (d.rx_bytes == null && d.tx_bytes == null ? '--' : `↓${fmtBytes(d.rx_bytes)} / ↑${fmtBytes(d.tx_bytes)}`) },
      {
        key: 'ops',
        label: '操作',
        align: 'right',
        render: (d) => {
          const reason = d.blocked_reason || (d.references.length ? `引用：${d.references.join(', ')}` : '');
          const readOnly = d.can_edit === false || (d.can_edit == null && d.managed === true);
          if (readOnly) {
            return h('div', { class: 'stack', style: { alignItems: 'flex-end', gap: '4px' } },
              h('span', { class: 'badge badge-muted', title: reason || '受系统业务托管，无需手动修改' }, '受托管'),
              reason ? h('span', { class: 'hint t-micro', style: { maxWidth: '240px', textAlign: 'right' } }, reason) : null);
          }
          return h('div', { class: 'row', style: { justifyContent: 'flex-end', gap: '6px', flexWrap: 'wrap' } },
            renderButton('编辑', 'btn-sm', () => openDeviceModal(ctx, { mode: 'edit', dev: d, allDevs: devs, onReload }), { disabled: dis }),
            d.can_delete
              ? renderButton('删除', 'btn-sm btn-danger', () => openDeleteDeviceModal(ctx, d, onReload), { disabled: dis })
              : (d.protected || reason ? h('span', { class: 'badge badge-muted', title: reason || '系统保护设备，不可删除' }, d.protected ? '保护' : '禁删') : null));
        },
      },
    ], devs, '未检测到网络设备')));
  return box;
}

export function renderIpv6Access(ctx, ifaces, v6, error, reload) {
  const pd = ifaces.some((i) => i.v6Status.pd);
  const address = ifaces.some((i) => i.v6Status.address.length);
  const prefix = ifaces.some((i) => i.v6Status.prefixes.length);
  const status = pd ? '已获得 PD' : address ? '有 IPv6 地址 · PD 未确认' : prefix ? '有前缀记录 · PD 未确认' : 'IPv6 状态未确认';
  const summaryText = pd
    ? 'IPv6 公网已连通 · 局域网终端已自动分配 IPv6 地址'
    : address
      ? '已获得广域网 IPv6 地址 · 内网前缀委派待运营商下发'
      : '当前尚未获取到公网 IPv6 地址（如开启 IPv6 将在此汇总状态）';
  const mode = (key) => V6_LBL[v6?.[key]] || v6?.[key] || '—';
  const active = (key) => (v6?.[key] && v6[key] !== 'disabled' ? 'info' : 'neutral');
  return renderCard(
    mkHead('IPv6 接入与内网服务', renderBadge(pd ? 'ok' : 'muted', status),
      renderButton('内网 DHCPv6 服务 →', 'btn-sm', () => ctx.store.navigate('services/dhcp'))),
    error ? renderErrorBox('无法读取 IPv6 服务状态', error, reload)
      : h('div', { class: 'stack' },
        h('div', { class: 'hint' }, summaryText),
        h('div', { class: 'iface-v6-grid' },
          renderStatTile('路由通告 (RA)', mode('ra_mode'), '内网无状态 SLAAC 地址下发', active('ra_mode')),
          renderStatTile('DHCPv6 地址服务', mode('dhcpv6_mode'), '有状态 IPv6 地址与 DNS 分发', active('dhcpv6_mode')),
          renderStatTile('NDP 邻居发现代理', mode('ndp_mode'), '跨网段邻居发现代理', active('ndp_mode')))),
    null, 'wan-v6-access');
}

export function renderNetworkGlobals(ctx, data, onReload) {
  const dis = ctx.api.isReplayMode(), box = h('div', { class: 'stack wan-globals' });
  let revision = 0, saved = 0, saving = false;
  const changed = () => { revision++; };
  box.addEventListener('input', changed);
  box.addEventListener('change', changed);
  box.hasDraft = () => saving || revision !== saved;
  const g = data.globals || {};
  const d = {
    ula_prefix: g.ula_prefix || '',
    packet_steering: String(g.packet_steering === true ? '1' : g.packet_steering === false ? '0' : (g.packet_steering ?? '0')),
    steering_flows: g.steering_flows != null ? String(g.steering_flows) : '',
    dhcp_default_duid: g.dhcp_default_duid || '',
  };
  const errHost = h('div', null);
  const ulaIn = mkBindIn(d.ula_prefix, 'fd00:1234:5678::/48', dis, (v) => { d.ula_prefix = v.trim(); });
  const saveB = renderButton('保存并应用', 'btn-primary', async (ev) => {
    const errEl = liveOf(errHost);
    const btnEl = ev?.currentTarget || liveOf(saveB);
    clearEl(errEl);
    if (d.ula_prefix && !d.ula_prefix.includes(':')) { errEl.appendChild(renderAlert('warn', 'ULA 前缀无效', '请输入合法的 IPv6 内网前缀')); return; }
    if (d.steering_flows !== '' && !inRange(d.steering_flows, 0, 65536)) { errEl.appendChild(renderAlert('warn', '流表参数无效', '须为 0–65536 整数')); return; }
    const submitted = revision;
    saving = true;
    btnEl.disabled = true;
    btnEl.textContent = '保存中…';
    try {
      const result = await ctx.api.post('/api/wan/interfaces', {
        action: 'save_globals', ula_prefix: d.ula_prefix, packet_steering: d.packet_steering,
        steering_flows: d.steering_flows === '' ? '' : Number(d.steering_flows), dhcp_default_duid: d.dhcp_default_duid,
      }, { timeoutMs: WAN_WRITE_TIMEOUT_MS });
      if (result?.ok === false || result?.error) throw new Error(result.message || result.error || '保存失败');
      saved = submitted;
      saving = false;
      ctx.store.toast('全局网络参数已保存', 'ok');
      await onReload();
    } catch (e) {
      errEl.appendChild(renderErrorBox('保存失败', e));
    } finally {
      saving = false;
      btnEl.disabled = dis;
      btnEl.textContent = '保存并应用';
    }
  }, { disabled: dis });

  box.appendChild(renderCard(
    mkHead('全局内核网络参数', renderBadge('muted', '高级调优')),
    h('details', { class: 'adv-disclosure' },
      h('summary', null, '展开高级内核网络与多核调度（ULA / Packet Steering / DUID）'),
      h('div', { class: 'stack', style: { gap: '14px', marginTop: '12px' } }, errHost,
        h('div', { class: 'form-grid' },
          renderField('IPv6 ULA 局域网固定前缀', h('div', { class: 'input-action-row' }, ulaIn, renderButton('随机生成', 'btn-sm', () => { d.ula_prefix = genUla(); liveOf(ulaIn).value = d.ula_prefix; changed(); }, { disabled: dis }))),
          renderField('多核数据包软件引导', mkSel([['0', '关闭（硬件加速直通推荐）'], ['1', '双核均衡引导'], ['2', '全核心并发引导']], d.packet_steering, dis, (v) => { d.packet_steering = v; })),
          renderField('软件引导流表槽位数', mkBindIn(d.steering_flows, '留空采用系统默认', dis, (v) => { d.steering_flows = v.trim(); }, { type: 'number', min: 0, max: 65536 })),
          renderField('DHCPv6 客户端默认 DUID', mkBindIn(d.dhcp_default_duid, '留空按网卡 MAC 自动派生', dis, (v) => { d.dhcp_default_duid = v.trim(); }))),
        h('div', { class: 'row-end' }, saveB)))));
  return box;
}
