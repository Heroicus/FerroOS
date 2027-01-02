// SPDX-License-Identifier: GPL-2.0-only
import { h, patchChildren, renderCard, createAutoRefresh } from '../../lib/ui-kit.js';
import { isTxPending } from '../../lib/api.js';
import { createRing, offloadPercent } from '../../lib/ring.js';
import { renderBespokeSvg } from '../../lib/bespoke-svgs.js';
import { renderUiIconSvg } from '../../lib/icons.js';
import { hasNpu, isZxNpu, offloadKind, cryptoKind, hasHwCrypto } from '../../lib/caps.js';

const endpoint = '/api/traffic/npu';
const count = n => Number.isSafeInteger(n) && n >= 0 ? n.toLocaleString('en-US') : '—';
const nonNegInt = n => (Number.isSafeInteger(n) && n >= 0 ? n : null);

export function createNpuPanel(ctx, initial, readOnly) {
  const initCaps = {
    ...(ctx?.board?.capabilities || ctx?.store?.getState?.()?.capabilities || {}),
    ...(initial?.npu_backend ? { npu_backend: initial.npu_backend } : {}),
    ...(initial?.crypto_backend ? { crypto_backend: initial.crypto_backend } : {}),
  };
  const ring = createRing(hasNpu(initCaps) ? '硬件转发率' : '流表快转率', ['mint']);
  const flows = h('span'), bttl = h('strong'), errors = h('span'), capacity = h('strong');
  const flowLbl = h('b'), secLbl = h('b');
  const titleIconSlot = h('span', { class: 'row-xs' });
  const titleText = h('span');
  const capability = h('span', { class: 'badge', title: '流表规则控制状态' });
  const status = h('span', { class: 'npu-mode', 'aria-live': 'polite' });
  const switchTitle = h('b');
  const switchSub = h('span');
  const toggle = h('input', { class: 'apple-switch', type: 'checkbox', role: 'switch',
    'aria-label': isZxNpu(initCaps) ? 'NPU 隧道加速' : '隧道流表加速', 'data-mutates-hw': 'true', disabled: true });
  const item = (lblNode, value, extra) => h('div', { class: 'npu-counter' }, lblNode, value, extra);
  const body = h('div', { class: 'npu-instruments' },
    ring.el, item(flowLbl, capacity, flows), item(secLbl, bttl, errors),
    h('label', { class: 'npu-switch' },
      h('span', null, switchTitle, switchSub, status), toggle));
  const panel = renderCard(
    h('div', { class: 'spread' },
      h('h3', { class: 'row-sm' }, titleIconSlot, titleText),
      capability),
    body, null, 'npu-panel');
  let data = initial, saving = false, revision = 0, lastRefreshAt = 0;
  const replay = () => readOnly || ctx.api.isReplayMode?.() || ctx.store.getState().viewMode === 'replay';
  function paint() {
    const d = data || {};
    const baseCaps = ctx?.board?.capabilities || ctx?.store?.getState?.()?.capabilities || {};
    const effCaps = {
      ...baseCaps,
      ...(d.npu_backend ? { npu_backend: d.npu_backend } : {}),
      ...(d.crypto_backend ? { crypto_backend: d.crypto_backend } : {}),
    };
    const npuBackend = offloadKind(effCaps);
    const cryptoBackend = cryptoKind(effCaps);
    const zxNpu = isZxNpu(effCaps);
    const npuOn = hasNpu(effCaps);
    patchChildren(titleIconSlot, [
      zxNpu
        ? renderBespokeSvg('npu-zx279133', { width: 18, style: { '--fo-accent': 'var(--accent)' } })
        : renderUiIconSvg('bolt', 18),
    ]);
    titleText.textContent = npuOn ? '硬件转发与隧道加速' : '流表快转与加解密状态';
    switchTitle.textContent = zxNpu ? 'NPU 隧道加速' : npuOn ? '硬件隧道加速' : '隧道流表加速';
    switchSub.textContent = npuOn ? 'IPsec · XFRM 隧道流表' : 'IPsec · XFRM 快速转发';
    toggle.setAttribute('aria-label', zxNpu ? 'NPU 隧道加速' : '隧道流表加速');
    flowLbl.textContent = npuBackend === 'mtk_wed' ? 'MTK PPE / WED'
      : npuBackend === 'rtl9617c_pe' ? 'RTL9617C PE 流表'
      : npuBackend === 'software_flowtable' ? 'Linux 流表卸载'
      : npuBackend === 'none' ? '内核路由转发'
      : 'ZCAM 硬件流表';
    secLbl.textContent = cryptoBackend === 'aes_ni' ? 'AES-NI 硬解'
      : cryptoBackend === 'armv8_ce' ? 'ARMv8-CE 硬解'
      : cryptoBackend === 'rtl9617c_pe_ipsec' ? 'PE IPsec 硬解'
      : cryptoBackend === 'software' ? '软件加密'
      : 'BTTL SEC';
    const configured = typeof d.flow_offloading_xfrm === 'boolean' && d.configuration_available !== false;
    const on = configured && d.flow_offloading_xfrm;
    const blocked = !on && (!d.flow_offloading || d.flow_offloading_tunnels === false);
    const pending = ctx.store.confirmationPending();
    toggle.checked = on;
    toggle.disabled = saving || replay() || pending || !configured || blocked;
    status.textContent = saving ? '正在保存' : replay() ? '回放只读' : !configured ? '配置不可用'
      : pending ? '等待确认' : on ? '已开启' : !d.flow_offloading ? '请先开启软件流量卸载'
      : blocked ? '隧道流表已停用' : '已关闭';
    const ready = d.flowtable_present !== false && !d.flowtable_warming && d.flowtable_total > 0;
    const pct = ready ? offloadPercent(npuBackend === 'software_flowtable' || npuBackend === 'none' ? (d.flowtable_sw ?? d.flowtable_hw) : d.flowtable_hw, d.flowtable_total) : null;
    ring.update(pct);
    if (npuBackend === 'mtk_wed') {
      if (d.mtk_wed) {
        capacity.textContent = `${count(d.mtk_wed.ppe_bind_entries)} 条`;
        flows.textContent = d.mtk_wed.wed_enabled ? 'WED 无线卸载已启用' : 'PPE 硬件流表在线';
      } else {
        capacity.textContent = d.flowtable_total ? `${count(d.flowtable_hw ?? 0)} / ${count(d.flowtable_total)}` : '—';
        flows.textContent = pct == null ? 'PPE 硬件流表就绪' : `硬件转发 ${d.flowtable_hw} / ${d.flowtable_total}`;
      }
    } else if (npuBackend === 'software_flowtable' || npuBackend === 'none') {
      capacity.textContent = d.flowtable_total ? `${count(d.flowtable_sw ?? d.flowtable_hw ?? 0)} / ${count(d.flowtable_total)}` : '—';
      flows.textContent = npuBackend === 'none' ? '标准内核转发' : pct != null ? 'nf_flowtable 快速转发生效' : 'nf_flowtable 软件卸载';
    } else {
      capacity.textContent = d.zcam_used == null || !d.zcam_capacity ? '—' : d.zcam_used + ' / ' + d.zcam_capacity;
      flows.textContent = d.zcam_ready === false ? '硬件未就绪' : pct == null ? '等待转发样本'
        : '硬件转发 ' + d.flowtable_hw + ' / ' + d.flowtable_total;
    }
    const secUdp = d.sec_udp && typeof d.sec_udp === 'object' ? d.sec_udp : null;
    const directPkts = nonNegInt(d.crypto_hw_packets ?? d.bttl_hw_packets);
    const directErrs = nonNegInt(d.crypto_hw_errors ?? d.bttl_hw_errors);
    const secActive = d.crypto_active ?? d.bttl_active;
    const secPresent = d.crypto_hw_present ?? d.crypto_present ?? d.bttl_present;
    const secUdpTx = secUdp ? nonNegInt(secUdp.tx_pkts) : null;
    const secUdpRx = secUdp ? nonNegInt(secUdp.rx_pkts) : null;
    const secUdpPkts = secUdpTx != null || secUdpRx != null ? (secUdpTx ?? 0) + (secUdpRx ?? 0) : null;
    const secUdpIcv = secUdp ? nonNegInt(secUdp.icv_err) : null;
    const useSecUdpCounters =
      cryptoBackend === 'bttl_sec' &&
      !secActive &&
      (directPkts == null || directPkts === 0) &&
      Boolean(secUdp && (secUdp.enabled === true || secUdpPkts != null));

    const secPkts = useSecUdpCounters ? secUdpPkts : directPkts;
    const secErrs = directErrs != null ? directErrs : (useSecUdpCounters ? secUdpIcv : null);
    const hwCapReady = cryptoBackend !== 'bttl_sec' && (secPresent === true || (secPresent !== false && hasHwCrypto(effCaps)));
    const secStateText = useSecUdpCounters
      ? (secUdp.enabled ? (secUdp.direct_avail ? '直通在线' : '软件回退') : '按需待机')
      : cryptoBackend !== 'bttl_sec'
        ? (secActive ? '硬解在线'
          : secPresent === false ? '未启用'
          : hwCapReady ? '硬件就绪' : '软件加密')
        : (secActive ? '硬解在线' : secPresent ? '待命' : secPresent === false ? '未启用' : '待采集');

    bttl.textContent = secPkts == null ? (hwCapReady ? '指令集就绪' : '—') : `${count(secPkts)} 包`;
    errors.textContent = [
      secStateText,
      secErrs != null ? `${count(secErrs)} 错` : (hwCapReady && secPkts == null ? '内核加解密可用' : ''),
    ].filter(Boolean).join(' · ');
    errors.className = (secErrs ?? 0) > 0 ? 't-danger' : '';

    const available = d.flow_op_available;
    const showCap = zxNpu || available != null || d.flowtable_warming === true;
    capability.hidden = !showCap;
    if (showCap) {
      if (npuBackend === 'software_flowtable' || npuBackend === 'none') {
        capability.className = 'badge badge-' + (available === true ? 'ok' : 'info');
        capability.textContent = available === true ? '流表快转已激活' : d.flowtable_warming ? '流表同步中' : '软件流表就绪';
        capability.title = 'Linux nf_flowtable 软件快速转发';
      } else {
        capability.className = 'badge badge-' + (available === true ? 'ok' : 'muted');
        capability.textContent = available === true
          ? '硬件流表规则可用'
          : available === false
            ? '流表规则暂不支持'
            : d.flowtable_warming ? '流表规则同步中' : '规则状态待确认';
        capability.title = '0x0f 硬件流表控制接口 (FLOW_OP)';
      }
    }
  }
  async function refresh() {
    if (replay() || saving) return;
    lastRefreshAt = Date.now();
    const id = ++revision;
    const fresh = await ctx.api.get(endpoint).catch(() => null);
    if (id === revision && !saving) { data = fresh; paint(); }
  }
  toggle.addEventListener('change', async () => {
    if (saving) return;
    if (toggle.disabled || replay() || ctx.store.confirmationPending()) { paint(); return; }
    const target = toggle.checked;
    ++revision;
    saving = true;
    toggle.disabled = true;
    status.textContent = '正在保存';
    try {
      const result = await ctx.api.post(endpoint, { flow_offloading_xfrm: target }, { timeoutMs: 25000 });
      if (result?.saved !== true || result.flow_offloading_xfrm !== target) throw new Error('设备未确认设置');
      data = { ...data, flow_offloading_xfrm: target };
      ctx.store.toast(isTxPending(result) ? '隧道设置已提交，请确认连接' : '隧道设置已保存', 'ok');
    } catch (e) {
      ctx.store.toast(e.message || '隧道设置保存失败', 'danger');
    } finally { saving = false; paint(); }
  });
  paint();
  panel._sseBusy = () => saving;
  const unsubscribe = ctx.store.onConfirmationChange(pending => {
    if (saving) return;
    if (pending) paint();
    else refresh();
  });
  panel._cleanup = () => { ++revision; unsubscribe?.(); };
  // qos.delta does not carry ZCAM/BTTL counters, so Piggyback throttled sync on qos.delta
  // while SSE is active and fall back to a low-frequency 15s poll only when SSE is disconnected.
  if (!readOnly) {
    createAutoRefresh({
      root: panel,
      ctx,
      event: 'qos.delta',
      onData: () => {
        if (!panel.isConnected || Date.now() - lastRefreshAt < 12000) return;
        refresh();
      },
      onTick: refresh,
      intervalMs: 15000,
    });
  }
  return panel;
}
