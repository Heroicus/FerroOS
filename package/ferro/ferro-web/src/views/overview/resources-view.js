// SPDX-License-Identifier: GPL-2.0-only
// System resources view (#overview/resources): CPU/Memory/NPU dials, thermal progress bars, storage, and identity.
// Preserves BUTTON.gauge-cpu (.cpu-cores inside) and BUTTON.gauge-memory summaries without leaking Slab/CPU0/pools onto main face.

import { clearEl, fmtDuration, renderCard } from '../../lib/ui-kit.js';
import { hasPon, hasWifi, hasNpu, isZxNpu } from '../../lib/caps.js';
import {
  THERM_SPEC, el, mb, txt, ghostNav, cardHead, makeBar, thermalMeta, extractSys,
} from './helpers.js';
import { createSiliconCtrl } from './hardware.js';

export function createResources(ctx, getOv) {
  const summary = createSiliconCtrl(ctx, getOv, true);

  const thermLine = el('div', 'temperature-line');
  let lastThermKey = '', thermSlots = [];
  const syncThermals = (ov, m, caps) => {
    const rawSensors = [ov?.home?.thermal_sensors, ov?.thermal_sensors, ov?.home?.thermal, ov?.thermal]
      .find((arr) => Array.isArray(arr) && arr.length) || null;
    let items;
    if (rawSensors) {
      items = rawSensors.map((s) => ({
        label: String(s.label || s.name || '传感器'),
        raw: s.temp_c ?? s.value,
        prec: Number.isInteger(+s.precision) ? +s.precision : 1,
      }));
    } else {
      const wOn = hasWifi(caps), pOn = hasPon(caps), npuOn = hasNpu(caps);
      items = [{ label: npuOn ? THERM_SPEC[0][0] : 'CPU 温度', raw: m.therms[0], prec: THERM_SPEC[0][1] }];
      if (wOn || m.therms[1] != null) items.push({ label: THERM_SPEC[1][0], raw: m.therms[1], prec: THERM_SPEC[1][1] });
      if (wOn || m.therms[2] != null) items.push({ label: THERM_SPEC[2][0], raw: m.therms[2], prec: THERM_SPEC[2][1] });
      if (pOn || m.therms[3] != null) items.push({ label: THERM_SPEC[3][0], raw: m.therms[3], prec: THERM_SPEC[3][1] });
    }
    const key = items.map((it) => `${it.label}|${it.prec}`).join(',');
    if (key !== lastThermKey) {
      lastThermKey = key;
      clearEl(thermLine);
      thermSlots = items.map((it) => {
        const value = el('strong', 'mono', '—');
        const status = el('span', 't-micro t-muted', '未采集');
        const bar = makeBar(0, 'blue');
        const node = el('div', 'temperature-reading',
          el('div', 'spread', el('span', 'temp-lbl', it.label), el('span', 'row', status, value)),
          bar.el);
        thermLine.appendChild(node);
        return { value, status, bar, prec: it.prec };
      });
    }
    thermSlots.forEach((slot, i) => {
      const tm = thermalMeta(items[i]?.raw);
      slot.value.style.color = tm.n == null || tm.n >= 60 ? tm.color : '';
      txt(slot.value, tm.n == null ? '—' : `${tm.n.toFixed(slot.prec)}°C`);
      txt(slot.status, tm.label);
      const pct = tm.n == null ? 0 : Math.max(8, Math.min(100, Math.round(((tm.n - 20) / 70) * 100)));
      slot.bar.update(pct, tm.bar);
    });
  };

  const thermal = renderCard(
    cardHead('硬件温度', null, el('span', 'temp-unit mono', '60° 温升 · 75° 告警')),
    thermLine
  );

  const space = (title) => {
    const value = el('b', 'mono', '未采集');
    const name = el('span', null, title);
    const bar = makeBar();
    const node = el('div', 'space-meter', el('div', 'spread', name, value), bar.el);
    return {
      el: node,
      name,
      update(used, total, nextTitle) {
        if (nextTitle && name.textContent !== nextTitle) txt(name, nextTitle);
        const valid = total > 0 && used != null && used >= 0 && used <= total;
        txt(value, valid ? `${mb(used)} / ${mb(total)} MB` : '未采集');
        bar.update(valid ? (used * 100) / total : 0, 'auto');
      },
    };
  };
  const overlay = space('闪存 (Overlay)');
  const zram = space('zRAM 压缩内存');
  const disk = renderCard('存储占用', el('div', 'storage-line', overlay.el, zram.el));

  const identity = ['设备型号', '固件版本', '内核版本', '连续运行'].map((title) => {
    const value = el('strong', 'mono', '—');
    return { value, el: el('div', 'resource-fact', el('span', null, title), value) };
  });
  const initCaps = ctx?.board?.capabilities || {};
  const deviceActions = isZxNpu(initCaps)
    ? el('div', 'row', ghostNav(ctx, 'lab/hwdiag', '硬件引擎 →'), ghostNav(ctx, 'system/general', '系统设置 →'))
    : el('div', 'row', ghostNav(ctx, 'overview/connections', '活跃连接 →'), ghostNav(ctx, 'system/general', '系统设置 →'));
  const device = renderCard(
    cardHead('系统信息', null, deviceActions),
    el('div', 'resource-identity', ...identity.map((x) => x.el))
  );

  const body = el('div', 'stack resource-page',
    summary.el,
    el('div', 'resource-pair', thermal, disk),
    device);

  function update(ov) {
    summary.update(ov);
    const caps = ctx?.board?.capabilities || ov?.capabilities || {};
    const m = extractSys(ov), dev = m.home.device || {};
    syncThermals(ov, m, caps);
    const rootTotal = dev.overlay_total_kb;
    overlay.update(
      dev.overlay_free_kb == null ? null : rootTotal - dev.overlay_free_kb,
      rootTotal,
      Number(rootTotal || 0) > 2 * 1024 * 1024 ? '系统存储 (RootFS)' : '闪存 (Overlay)'
    );
    zram.update(m.mem.zram_used_kb ?? ov.memory?.zram_used_kb, m.mem.zram_total_kb ?? ov.memory?.zram_total_kb);
    const version = m.ferro6.version || dev.fw_version;
    [
      dev.model || ctx.board?.model,
      version && `FerroOS ${String(version).replace(/^FerroOS\s*/i, '')}`,
      dev.kernel,
      dev.uptime_sec == null ? null : fmtDuration(dev.uptime_sec),
    ].forEach((v, i) => txt(identity[i].value, v || '—'));
  }

  return { el: body, update };
}
