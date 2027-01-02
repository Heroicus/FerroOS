// SPDX-License-Identifier: GPL-2.0-only
// FerroOS Unified Performance & Power Management Facade (Deduplicated 6+6 Unified Panel)

import {
  h,
  clearEl,
  renderAlert,
  renderButton,
  renderCard,
} from '../../lib/ui-kit.js';
import { WRITE_TIMEOUT, isReplay, createCpuControlSection } from './power-cpu.js';
import { createEeeWifiControls } from './power-eee-wifi.js';

export function renderUnifiedPowerPanel(ctx, { general = {}, genErr = '', powerData = null, powerErr = '', onReload = null } = {}) {
  const locked = isReplay(ctx);
  let curPower = powerData && typeof powerData === 'object' ? powerData : null;
  const hasPower = Boolean(curPower);
  const cfg0 = curPower?.config && typeof curPower.config === 'object' ? curPower.config : {};
  const live0 = curPower?.live && typeof curPower.live === 'object' ? curPower.live : {};
  const caps0 = curPower?.capabilities && typeof curPower.capabilities === 'object' ? curPower.capabilities : {};
  const cpufreqSupported = caps0.cpufreq_supported !== false;

  let dirty = false;
  let busy = false;
  const markDirty = () => { dirty = true; };

  const boardCaps = ctx?.board?.capabilities || ctx?.store?.getState?.()?.capabilities || {};
  const cpu = createCpuControlSection({ general, genErr, cfg0, live0, locked, hasPower, cpufreqSupported, onDirty: markDirty });
  const net = createEeeWifiControls({ cfg: cfg0, caps: caps0, boardCaps, locked, hasPower, includeLowPower: false, onDirty: markDirty });
  if (hasPower) net.renderMeta(curPower, { showCpuCap: false });

  const errHost = h('div', { class: 'stack' });
  const receiptsHost = h('div', { class: 'stack' });

  const saveBtn = renderButton(
    '保存性能与能效设置',
    'btn-sm btn-primary',
    async () => {
      if (locked || busy) return;
      clearEl(errHost);
      const cpuErr = cpu.validate();
      if (cpuErr) {
        errHost.appendChild(renderAlert('warn', '频率范围无效', cpuErr));
        return;
      }
      const netErr = net.validate();
      if (netErr) {
        errHost.appendChild(renderAlert('warn', '休眠时段或格式无效', netErr));
        return;
      }

      busy = true;
      saveBtn.disabled = true;
      saveBtn.textContent = '应用中…';
      cpu.syncUi(true);
      net.syncUi(true);
      let powerSaved = false;
      let savedWarnings = [];
      try {
        const willSetCpufreq = !genErr && cpufreqSupported;
        if (hasPower) {
          const pPayload = net.getPayload(cpu.isEco());
          if (willSetCpufreq) pPayload.skip_cpu_governor = true;
          const pRes = await ctx.api.post('/api/system/power-save', pPayload, WRITE_TIMEOUT);
          powerSaved = true;
          if (pRes && typeof pRes === 'object') {
            if (pRes.config || pRes.live) curPower = { ...curPower, ...pRes };
            savedWarnings = Array.isArray(pRes.warnings) ? pRes.warnings : [];
          }
        }
        if (willSetCpufreq) {
          const payload = cpu.getPayload();
          const gRes = await ctx.api.post('/api/system/general', payload, WRITE_TIMEOUT);
          if (gRes?.cpufreq) cpu.patchLive(gRes);
          else {
            const isFixed = payload.governor === 'userspace'
              || (Number(payload.min_freq_khz) > 0 && Number(payload.min_freq_khz) === Number(payload.max_freq_khz));
            cpu.patchLive({ cpufreq: { governor: payload.governor, cur_freq_khz: isFixed ? payload.max_freq_khz : cpu.getLastKhz() } });
          }
        }
        if (hasPower) {
          try {
            const latestP = await ctx.api.get('/api/system/power-save', WRITE_TIMEOUT);
            if (latestP && typeof latestP === 'object') curPower = latestP;
          } catch (_) {}
          net.renderMeta(curPower, { showCpuCap: false });
        }
        clearEl(receiptsHost);
        if (savedWarnings.length) {
          for (const w of savedWarnings) receiptsHost.appendChild(renderAlert('warn', '保存时的硬件提示', w));
          receiptsHost.appendChild(renderButton('关闭提示', 'btn-sm', () => clearEl(receiptsHost)));
        }
        dirty = false;
        ctx.store?.toast?.(
          savedWarnings.length ? `性能与能效设置已保存（${savedWarnings.length} 项硬件提示）` : '性能与能效设置已保存',
          savedWarnings.length ? 'warn' : 'ok'
        );
      } catch (e) {
        if (hasPower && powerSaved) {
          try {
            const latestP = await ctx.api.get('/api/system/power-save', WRITE_TIMEOUT);
            if (latestP && typeof latestP === 'object') curPower = latestP;
          } catch (_) {}
          net.renderMeta(curPower, { showCpuCap: false });
        }
        errHost.appendChild(renderAlert('danger', '保存性能与能效设置失败', String(e?.message || e)));
        ctx.store?.toast?.(`保存失败：${String(e?.message || e)}`, 'danger');
      } finally {
        busy = false;
        if (saveBtn.isConnected !== false) {
          saveBtn.disabled = locked || (Boolean(genErr) && !hasPower);
          saveBtn.textContent = '保存性能与能效设置';
        }
        cpu.syncUi(false);
        net.syncUi(false);
      }
    },
    { disabled: locked || (Boolean(genErr) && !hasPower) }
  );

  const card = renderCard(
    h(
      'div',
      { class: 'spread w-full' },
      h('div', { class: 'row' }, h('h3', null, '处理器性能与硬件能效'), cpu.liveBdg),
      saveBtn
    ),
    h(
      'div',
      { class: 'stack-lg' },
      errHost,
      powerErr
        ? renderAlert(
            'warn',
            '部分节能扩展信息未加载',
            h('div', { class: 'stack-sm' }, h('span', null, powerErr), onReload ? renderButton('重试读取', 'btn-sm', onReload) : null)
          )
        : null,
      receiptsHost,
      hasPower ? net.capBadgesHost : null,
      h(
        'div',
        { class: hasPower ? 'dual-panel-grid grid-2' : 'stack' },
        cpu.el,
        hasPower ? net.switchesGrid : null
      ),
      hasPower ? net.portsHost : null
    )
  );

  const host = h('div', { class: 'stack', 'data-oem-card': 'power-save' }, card);
  host._patchLive = cpu.patchLive;
  host._sseBusy = () => busy || dirty;
  return { el: host, patchLive: cpu.patchLive, isBusy: () => busy || dirty };
}
