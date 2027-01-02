// SPDX-License-Identifier: GPL-2.0-only
// CPU, memory, thermal, and NPU/WOE/BTTL SEC hardware gauge rings and engine chips.

import { clearEl, patchChildren, renderBadge, renderCard } from '../../lib/ui-kit.js';
import { createRing, offloadPercent } from '../../lib/ring.js';
import { renderBespokeSvg } from '../../lib/bespoke-svgs.js';
import {
  hasPon, hasWifi, hasMlo, offloadKind, hasNpu, isZxNpu, hasBttlSec, hasHwCrypto, cryptoKind,
} from '../../lib/caps.js';
import {
  GOV_MAP, THERM_SPEC,
  el, btn, mb, fmtCount, txt, cls, kvDl, ghostNav, cardHead, modalFooter,
  thermalMeta, deriveWifiStatus, extractSys, hasHardwareOffloadEngine,
} from './helpers.js';

// The same controllers stay mounted on both pages. SSE patches the numbers
// and SVG arcs, never the focused button or an open dialog.
export function createSiliconCtrl(ctx, getOv, expanded = false) {
  const pools = {
    bmu: 'BMU', se_hash: 'SE Hash', idm: 'IDM', ipsec: 'IPsec',
    woe_ddr: 'WOE DDR', tcf: 'TCF', secmon: '安全监控', other: '其他硬件',
  };
  const capacity = kb => kb == null ? '—' : kb < 1024 ? kb + ' KiB' : mb(kb) + ' MB';
  const zcam = m => m.zcC && m.zcU != null ? m.zcU + ' / ' + m.zcC : '未采集';
  const setTxt = (n, v) => { if (n && n.textContent !== v) txt(n, v); };
  const fmtGhzNum = (mhz) => (mhz % 100 === 0 ? (mhz / 1000).toFixed(1) : (mhz / 1000).toFixed(2).replace(/0$/, ''));
  const fmtFreq = (mhz) => {
    if (mhz == null || !(mhz > 0)) return '';
    return mhz >= 1000 ? fmtGhzNum(mhz) + 'GHz' : mhz + 'MHz';
  };
  const fmtCore = (c, maxMhz) => {
    const load = c.pct == null ? '—' : `${c.pct}%`;
    const freq = c.mhz ? fmtFreq(c.mhz) : '';
    const base = [load, freq].filter(Boolean).join(' · ');
    const scaled = Boolean(maxMhz > 0 && c.mhz > 0 && c.mhz < maxMhz * 0.96 && c.rawPct != null && c.rawPct !== c.pct);
    return scaled ? `${base}（现频 ${c.rawPct}%）` : base;
  };

  function details(key, m) {
    if (key === 'cpu') {
      const maxMhz = m.maxKhz > 0 ? Math.round(m.maxKhz / 1000) : 0;
      const minMhz = m.minKhz > 0 ? Math.round(m.minKhz / 1000) : 0;
      const avgMhz = m.avgKhz > 0 ? Math.round(m.avgKhz / 1000) : 0;
      const govBase = GOV_MAP[m.gov]?.[0] || m.gov || '—';
      const govRange = minMhz > 0 && maxMhz > 0 ? `（${fmtFreq(minMhz)}–${fmtFreq(maxMhz)}）` : maxMhz > 0 ? `（最高 ${fmtFreq(maxMhz)}）` : '';
      return [
        ...(m.cTot != null ? [['满频等效占用', maxMhz > 0 ? `${m.cTot}%（按 ${fmtFreq(maxMhz)} 满频折算）` : `${m.cTot}%`]] : []),
        ...(m.isFreqScaled && m.cRaw != null ? [['当前主频占比', `${m.cRaw}%（现频 ${fmtFreq(avgMhz)} 下）`]] : []),
        ...m.cores.map((c) => [`CPU ${c.id}`, fmtCore(c, maxMhz)]),
        ['调频策略', govBase === '—' ? '—' : `${govBase}${govRange}`],
        ['负载 · 1 / 5 / 15 分钟', [m.cpu.load1 ?? m.npu.system?.load1, m.cpu.load5, m.cpu.load15].map(n => n ?? '—').join(' / ')],
        ['软中断', m.sirq == null ? '—' : m.sirq + '%'], ['硬中断', m.irq == null ? '—' : m.irq + '%'],
        ['处理器温度', m.therms[0] == null ? '—' : m.therms[0] + ' °C'],
      ];
    }
    if (key === 'memory') return [
      ['可用 / 系统可见', m.mReading],
      ...(m.mLayout ? [['内存分配', m.mLayout]] : []),
      ...(m.mFixed ? [['系统固定占用', m.mFixed]] : []),
      ['活跃', capacity(m.mTot ? m.mAct : null)], ['缓存和缓冲区', capacity(m.mTot ? m.mBuf : null)],
      ['Slab', capacity(m.mTot ? m.mSlab : null)],
      ...Object.entries(pools).filter(([id]) => m.shares?.layout && m.pools?.[id] > 0)
        .map(([id, title]) => [title, capacity(m.pools[id])]),
    ];
    if (key === 'npu') {
      const caps = ctx?.board?.capabilities || getOv()?.capabilities || {};
      const _hasNpu = hasNpu(caps);
      const _isZx = isZxNpu(caps);
      const _kind = offloadKind(caps);
      const _cKind = cryptoKind(caps);
      const cryptoName = _cKind === 'bttl_sec' ? 'BTTL SEC'
        : _cKind === 'aes_ni' ? 'AES-NI 硬件加密'
        : _cKind === 'armv8_ce' ? 'ARMv8 CE 硬件加密'
        : _cKind === 'rtl9617c_pe_ipsec' ? 'PE 硬件 IPsec'
        : '软件加解密';
      if (!_hasNpu && !hasHardwareOffloadEngine(getOv(), m, caps)) {
        return [
          ['转发引擎', _kind === 'software_flowtable' ? 'Linux 软件流表快转' : '标准内核路由转发'],
          ...(m.ftTot > 0 ? [['流表快转', `${m.ftPct}% (${m.ftHw}/${m.ftTot})`]] : []),
          ['活跃连接', m.ctTot],
          ['NAT 模式', m.fullconeState == null ? '—' : m.fullconeOn ? 'FullCone' : '标准 NAT'],
          ['拥塞控制', m.off.tcp_cc?.toUpperCase() || '—'],
          ['加密加速', cryptoName],
        ];
      }
      if (!_isZx) {
        return [
          ['硬件转发引擎', _kind === 'mtk_wed' ? 'MTK PPE / WED 硬件卸载' : _kind === 'rtl9617c_pe' ? 'Realtek PE 硬件卸载' : '硬件流表卸载'],
          ['卸载占比', m.hasFt ? `${m.ftPct}% (${m.ftHw}/${m.ftTot})` : m.hwR.text],
          ['硬件流表', m.ddrF],
          ['活跃连接', m.ctTot],
          ['NAT', m.fullconeState == null ? '—' : m.fullconeOn ? 'FullCone' : '标准 NAT'],
          ['拥塞控制', m.off.tcp_cc?.toUpperCase() || '—'],
          ['加密引擎', hasHwCrypto(caps) ? `${cryptoName} · ${m.sec.active ? fmtCount(m.sec.hwPackets) + ' 包' : '就绪'}` : cryptoName],
        ];
      }
    }
    return [
      ['硬件转发', m.l2Rejected ? 'L2 桥降级' : m.hasFt ? '转发硬解 ' + m.ftPct + '% (' + m.ftHw + '/' + m.ftTot + ')' : m.l2Active ? 'L2 硬件桥' : m.hwR.text],
      ['ZCAM', zcam(m)], ['硬件流', m.ddrF], ['活跃连接', m.ctTot],
      ['NAT', m.fullconeState == null ? '—' : m.fullconeOn ? 'FullCone' : '标准 NAT'],
      ['拥塞控制', m.off.tcp_cc?.toUpperCase() || '—'],
      ['BTTL SEC', m.sec.present ? fmtCount(m.sec.hwPackets) + ' 包 · ' + m.sec.hwErrors + ' 错' : '未启用'],
    ];
  }

  const loadTone = (pct) => (pct == null ? '' : pct >= 85 ? 'danger' : pct >= 65 ? 'warn' : '');

  function createCpuCoresStrip() {
    const box = el('span', 'cpu-cores');
    box.hidden = true;
    let slotKey = '';
    let slots = [];
    let specBars = [];
    let specMeta = null;

    const ensureSlots = (layout, count) => {
      const nextKey = layout + ':' + count;
      if (slotKey === nextKey) return;
      slotKey = nextKey;
      box.dataset.layout = layout;
      clearEl(box);
      if (layout === 'spectrum') {
        slots = [];
        const barsWrap = el('span', 'cpu-spectrum-bars');
        specBars = Array.from({ length: count }, () => {
          const fill = el('i');
          const bar = el('span', 'cpu-spectrum-bar', fill);
          barsWrap.appendChild(bar);
          return { bar, fill };
        });
        const id = el('span', 'cpu-core-id');
        const freq = el('span', 'cpu-core-freq');
        const pct = el('span', 'cpu-core-pct');
        specMeta = { id, freq, pct };
        box.appendChild(barsWrap);
        box.appendChild(el('span', 'cpu-spectrum-meta', id, freq, pct));
        return;
      }
      specBars = [];
      specMeta = null;
      slots = Array.from({ length: count }, () => {
        const id = el('span', 'cpu-core-id');
        const freq = el('span', 'cpu-core-freq');
        const pct = el('span', 'cpu-core-pct');
        const meterFill = el('i');
        const meter = el('span', 'cpu-core-meter', meterFill);
        const item = el('span', 'cpu-core-item', id, freq, pct, meter);
        box.appendChild(item);
        return { item, id, freq, pct, meterFill };
      });
    };

    const patchSlot = (s, idText, freqText, pctText, rawPct, tone = '') => {
      setTxt(s.id, idText);
      setTxt(s.freq, freqText);
      setTxt(s.pct, pctText);
      const hasFreq = freqText ? '1' : '0';
      const hasPct = pctText ? '1' : '0';
      if (s.item.dataset.hasFreq !== hasFreq) s.item.dataset.hasFreq = hasFreq;
      if (s.item.dataset.hasPct !== hasPct) s.item.dataset.hasPct = hasPct;
      if ((s.item.dataset.tone || '') !== tone) s.item.dataset.tone = tone;
      const w = rawPct == null ? 0 : Math.max(0, Math.min(100, Math.round(rawPct)));
      s.meterFill.style.width = `${w}%`;
    };

    function update(cores) {
      const list = Array.isArray(cores) ? cores : [];
      const hasData = list.some((c) => (c.mhz != null && c.mhz > 0) || c.pct != null);
      if (!hasData) {
        box.hidden = true;
        for (const s of slots) patchSlot(s, '', '', '', null, '');
        return;
      }
      box.hidden = false;
      const n = list.length;
      if (n <= 4) {
        const layout = n <= 2 ? 'dual' : 'quad';
        ensureSlots(layout, n);
        for (let i = 0; i < n; i++) {
          const c = list[i];
          patchSlot(slots[i], 'C' + c.id, fmtFreq(c.mhz), c.pct != null ? c.pct + '%' : '', c.pct, loadTone(c.pct));
        }
        return;
      }
      ensureSlots('spectrum', n);
      for (let i = 0; i < n; i++) {
        const c = list[i];
        const barSlot = specBars[i];
        const tone = loadTone(c.pct);
        if ((barSlot.bar.dataset.tone || '') !== tone) barSlot.bar.dataset.tone = tone;
        const hPct = c.pct == null ? 14 : Math.max(14, Math.min(100, Math.round(c.pct)));
        barSlot.fill.style.height = `${hPct}%`;
        barSlot.bar.title = `C${c.id} · ${fmtFreq(c.mhz) || '--'} · ${c.pct != null ? `${c.pct}%` : '—'}`;
      }
      const mhzVals = list.map((c) => c.mhz).filter((v) => v != null && v > 0);
      const avgMhz = mhzVals.length ? Math.round(mhzVals.reduce((a, b) => a + b, 0) / mhzVals.length) : null;
      const validPcts = list.map((c) => c.pct).filter((v) => v != null);
      const maxPct = validPcts.length ? Math.max(...validPcts) : null;
      if (specMeta) {
        setTxt(specMeta.id, `${n} 核`);
        setTxt(specMeta.freq, avgMhz ? `均频 ${fmtFreq(avgMhz)}` : '');
        setTxt(specMeta.pct, maxPct != null ? `峰 ${maxPct}%` : '');
      }
    }

    return { el: box, update };
  }

  const cpuCores = createCpuCoresStrip();
  const tile = (key, title, colors, route, link, extraEl = null) => {
    const ring = createRing(title, colors);
    const note = el('span', 'gauge-note');
    const name = el('b', 'gauge-title', title);
    const node = btn('gauge-button gauge-' + key, [name, ring.el, note, extraEl], () => {
      const rows = details(key, extractSys(getOv()));
      ctx.store.openModal(title + '详情', kvDl(rows), modalFooter(ctx, [route, link, true]));
    }, { 'aria-haspopup': 'dialog' });
    return { el: node, update(m, percent, legend, segments) {
      ring.update(percent, segments);
      if (key === 'memory' && m.shares?.layout && expanded) {
        const [used, available, reserved] = m.shares.segments;
        const signature = [used, available, reserved].map(mb).join('/');
        if (note.dataset.allocation !== signature) {
          note.dataset.allocation = signature;
          patchChildren(note, [['used', '已用 ' + mb(used) + 'M'], ['available', '可用 ' + mb(available) + 'M'], ['reserved', '独占 ' + mb(reserved) + 'M']].map(([tone, text]) => el('span', 'allocation-' + tone, text)));
        }
      } else {
        note.dataset.allocation = '';
        if (note.textContent !== legend) txt(note, legend);
      }
      node.setAttribute('title', details(key, m).map(([k, v]) => k + '：' + v).join('\n'));
    } };
  };

  const cpu = tile('cpu', 'CPU', ['blue'], 'system/general', '系统设置', cpuCores.el);
  const mem = tile('memory', '可用内存', ['blue', 'mint', 'ice'], 'system/logs', '日志与进程');
  const npu = tile('npu', '硬件转发', ['mint'], 'traffic/qos', '流控与加速');

  const chip = (title, route, iconKey, accentVar) => {
    const led = el('i'), value = el('span');
    const ic = iconKey ? renderBespokeSvg(iconKey, { width: 15, className: 'engine-chip-ic', style: { '--fo-accent': accentVar } }) : null;
    const head = expanded ? [led, ic, el('b', null, title), value] : [el('div', 'engine-chip-head', led, ic, el('b', null, title)), value];
    const node = btn('engine-chip', head, () => ctx.store.navigate(route));
    return { el: node, update(tone, label) {
      cls(led, 'status-dot is-' + tone); txt(value, label); node.dataset.tone = tone;
    } };
  };

  const thermalStrip = !expanded ? el('div', 'ov-thermal-strip') : null;
  let lastThermKey = '';
  const updateThermalStrip = (ov, m, caps) => {
    if (!thermalStrip) return;
    const custom = [ov?.home?.thermal, ov?.thermal, ov?.home?.thermal_sensors, ov?.thermal_sensors]
      .find((arr) => Array.isArray(arr) && arr.length) || null;
    let items;
    if (custom && custom.length) {
      items = custom.map((s) => ({
        name: String(s.label || s.name || s.kind || '传感器'),
        raw: s.temp_c ?? s.value,
        prec: Number.isInteger(+s.precision) ? +s.precision : 1,
      }));
    } else {
      const _hasWifi = hasWifi(caps);
      const _hasPon = hasPon(caps);
      items = [{ name: hasNpu(caps) ? 'SoC' : 'CPU', raw: m.therms[0], prec: THERM_SPEC[0][1] }];
      if (_hasWifi || m.therms[1] != null) items.push({ name: '5G', raw: m.therms[1], prec: THERM_SPEC[1][1] });
      if (_hasWifi || m.therms[2] != null) items.push({ name: '2.4G', raw: m.therms[2], prec: THERM_SPEC[2][1] });
      if (_hasPon || m.therms[3] != null) items.push({ name: '光模块', raw: m.therms[3], prec: THERM_SPEC[3][1] });
    }
    thermalStrip.dataset.count = String(items.length);
    const key = items.map((it) => `${it.name}|${it.prec}`).join(',');
    if (key !== lastThermKey) {
      lastThermKey = key;
      clearEl(thermalStrip);
      thermalStrip._slots = items.map((it) => {
        const val = el('span', 'ov-therm-val mono', '—');
        const fill = el('i');
        const node = el('div', 'ov-therm-tile',
          el('div', 'ov-therm-top', el('span', 'ov-therm-lbl', it.name), val),
          el('div', 'ov-therm-bar', fill));
        thermalStrip.appendChild(node);
        return { val, fill, prec: it.prec };
      });
    }
    thermalStrip._slots.forEach((slot, i) => {
      const tm = thermalMeta(items[i]?.raw);
      txt(slot.val, tm.n == null ? '—' : tm.n.toFixed(slot.prec) + '°C');
      slot.val.style.color = tm.n == null || tm.n >= 60 ? tm.color : '';
      const pct = tm.n == null ? 0 : Math.max(10, Math.min(100, Math.round(((tm.n - 25) / 60) * 100)));
      slot.fill.style.width = `${pct}%`;
      slot.fill.style.background = tm.tone === 'danger' ? 'var(--danger)' : tm.tone === 'warn' ? 'var(--warn)' : tm.tone === 'ok' ? 'var(--ok)' : 'var(--ink-4)';
    });
  };

  const buildEngineChips = (ov, m, wf, caps, percent) => {
    const rawList = [ov?.home?.engines, ov?.engines, ov?.home?.engines_list, ov?.engines_list, ov?.home?.engines?.items]
      .find((arr) => Array.isArray(arr) && arr.length) || null;
    if (rawList && rawList.length) {
      return rawList.map((it) => ({
        id: String(it.id || it.label || it.kind || ''),
        title: String(it.label || it.name || '引擎'),
        route: String(it.route || (it.kind === 'sec' || it.id === 'sec' ? 'security/proxy' : 'traffic/qos')),
        icon: it.icon || (it.kind === 'woe' || it.kind === 'mtk_wed' ? 'wifi7-mlo' : it.kind === 'sec' || it.kind === 'bttl_sec' ? 'bttl-sec-shield' : null),
        accent: it.accent || 'var(--accent)',
        tone: String(it.tone || (it.active ? 'ok' : 'muted')),
        label: String(it.value ?? it.metric_value ?? it.badge ?? it.status ?? (it.active ? '在线' : '待命')),
        tip: String(it.title || it.status || it.metric_label || it.label || ''),
      }));
    }
    const list = [];
    const _kind = offloadKind(caps);
    const _cKind = cryptoKind(caps);
    const _hasNpu = hasNpu(caps);
    const _isZx = isZxNpu(caps);
    const _hasWifi = hasWifi(caps);
    const _hasMlo = hasMlo(caps);
    const _wifiOff = String(caps?.wifi_offload || '').trim().toLowerCase();
    const _hasWoe = _hasWifi && (_wifiOff === 'zte_woe' || (!_wifiOff && _isZx));
    const _hasWed = _hasWifi && _wifiOff === 'mtk_wed';
    const _hasBttl = hasBttlSec(caps);
    const _hasHwCrypto = hasHwCrypto(caps);

    if (expanded) {
      if (_hasWoe) list.push({ id: 'woe', title: _hasMlo ? 'WOE Wi-Fi 7' : 'WOE 无线加速', route: 'lab/hwdiag', icon: 'wifi7-mlo', accent: 'var(--accent)', tone: m.woe.errors ? 'warn' : m.woe.active ? 'ok' : 'muted', label: (m.woe.active ? m.woe.stas + ' 台' : '待命') + (m.woe.errors ? ' · ' + m.woe.errors + ' 错' : ''), tip: '' });
      else if (_hasWed) list.push({ id: 'wed', title: _hasMlo ? 'WED Wi-Fi 7' : 'WED 无线加速', route: 'wireless/radios', icon: 'wifi7-mlo', accent: 'var(--accent)', tone: wf.wifi7.active || wf.tone === 'ok' ? 'ok' : 'muted', label: wf.wifi7.active ? 'MLO 在线' : wf.tone === 'ok' ? '加速就绪' : '待命', tip: 'MTK WED 无线硬件卸载' });
      if (_hasBttl) list.push({ id: 'sec', title: 'BTTL 硬加密', route: 'lab/hwdiag', icon: 'bttl-sec-shield', accent: 'var(--ok)', tone: m.sec.hwErrors ? 'danger' : m.sec.active ? 'ok' : 'muted', label: (m.sec.active ? '硬解在线' : m.sec.present ? '就绪待命' : '未启用') + (m.sec.hwErrors ? ' · ' + m.sec.hwErrors + ' 错' : ''), tip: m.sec.present ? '硬解 ' + m.sec.hwPackets + ' 包' : 'BTTL SEC 未启用' });
      else if (_hasHwCrypto) list.push({ id: 'crypto', title: _cKind === 'aes_ni' ? 'AES-NI 加密' : _cKind === 'armv8_ce' ? 'ARMv8 加密' : '硬件加密', route: 'security/proxy', icon: 'bttl-sec-shield', accent: 'var(--ok)', tone: m.sec.active ? 'ok' : 'info', label: m.sec.active ? '硬解在线' : '指令集就绪', tip: '处理器硬件密码指令集' });
      if (!list.length) list.push({ id: 'fwd', title: _kind === 'software_flowtable' ? '软件流表快转' : '内核路由转发', route: 'overview/connections', icon: null, accent: 'var(--accent)', tone: m.ctTot > 0 ? 'ok' : 'muted', label: m.ctTot > 0 ? `${m.ctTot} 活跃流` : '就绪', tip: '系统内核连接跟踪与转发' });
      return list;
    }

    if (_hasNpu) {
      const nTone = m.l2Rejected ? 'warn' : (percent > 0 || m.l2Active || m.ddrF > 0) ? 'ok' : 'muted';
      const nLbl = m.hasFt ? `${m.ftHw}/${m.ftTot}` : (_isZx && m.zcU != null) ? `ZCAM ${m.zcU}` : m.l2Active ? 'L2 直通' : m.ddrF > 0 ? `${m.ddrF} 流` : '待命';
      list.push({
        id: 'npu',
        title: _isZx ? 'NPU 流表' : _kind === 'mtk_wed' ? 'PPE 硬件流表' : '硬件流表',
        route: _isZx ? 'lab/hwdiag' : 'overview/connections',
        icon: null, accent: 'var(--ok)', tone: nTone, label: nLbl, tip: '硬件转发流表状态',
      });
    } else {
      list.push({
        id: 'fwd',
        title: _kind === 'software_flowtable' ? '软件流表' : '路由转发',
        route: 'overview/connections',
        icon: null, accent: 'var(--accent)', tone: m.ctTot > 0 ? 'ok' : 'muted',
        label: m.hasFt ? `${m.ftHw}/${m.ftTot} 流` : m.ctTot > 0 ? `${m.ctTot} 连接` : '内核转发',
        tip: '系统内核路由数据面',
      });
    }
    if (_hasWoe) list.push({ id: 'woe', title: _hasMlo ? 'WOE Wi-Fi 7' : 'WOE 无线加速', route: 'lab/hwdiag', icon: 'wifi7-mlo', accent: 'var(--accent)', tone: m.woe.errors ? 'warn' : m.woe.active ? 'ok' : 'muted', label: (m.woe.active ? m.woe.stas + ' 台' : '待命') + (m.woe.errors ? ' · ' + m.woe.errors + ' 错' : ''), tip: '' });
    else if (_hasWed) list.push({ id: 'wed', title: _hasMlo ? 'WED Wi-Fi 7' : 'WED 无线加速', route: 'wireless/radios', icon: 'wifi7-mlo', accent: 'var(--accent)', tone: wf.wifi7.active || wf.tone === 'ok' ? 'ok' : 'muted', label: wf.wifi7.active ? 'MLO 在线' : wf.tone === 'ok' ? '加速就绪' : '待命', tip: 'MTK WED 无线硬件卸载' });
    if (_hasBttl) list.push({ id: 'sec', title: 'BTTL 硬加密', route: 'lab/hwdiag', icon: 'bttl-sec-shield', accent: 'var(--ok)', tone: m.sec.hwErrors ? 'danger' : m.sec.active ? 'ok' : 'muted', label: (m.sec.active ? '硬解在线' : m.sec.present ? '就绪待命' : '未启用') + (m.sec.hwErrors ? ' · ' + m.sec.hwErrors + ' 错' : ''), tip: m.sec.present ? '硬解 ' + m.sec.hwPackets + ' 包' : 'BTTL SEC 未启用' });
    else if (_hasHwCrypto) list.push({ id: 'crypto', title: _cKind === 'aes_ni' ? 'AES-NI 加密' : _cKind === 'armv8_ce' ? 'ARMv8 加密' : '硬件加密', route: 'security/proxy', icon: 'bttl-sec-shield', accent: 'var(--ok)', tone: m.sec.active ? 'ok' : 'info', label: m.sec.active ? '硬解在线' : '指令集就绪', tip: '处理器硬件密码指令集' });
    if (_isZx && _hasWifi && (m.woe.active || wf.wifi7.configured)) {
      list.push({ id: 'doze', title: '微休眠守护', route: 'lab/hwdiag', icon: null, accent: 'var(--accent)', tone: m.woe.errors ? 'warn' : (wf.wifi7.active || m.woe.active) ? 'ok' : 'muted', label: wf.wifi7.active ? 'MLO 已就绪' : m.woe.active ? '有界守护中' : '待机', tip: '' });
    } else if (!_isZx && _hasWifi && _hasMlo) {
      list.push({ id: 'mlo', title: 'Wi-Fi 7 MLO', route: 'wireless/radios', icon: 'wifi7-mlo', accent: 'var(--accent)', tone: wf.wifi7.degraded ? 'warn' : wf.wifi7.active ? 'ok' : 'muted', label: wf.wifi7.active ? '双频并发' : wf.wifi7.configured ? '异常' : '双频独立', tip: 'Multi-Link 多链路聚合状态' });
    }
    if (ov?.sqm_live?.config?.enabled) {
      list.push({ id: 'cake', title: 'CAKE SQM', route: 'traffic/qos', icon: null, accent: 'var(--ok)', tone: 'ok', label: '队列已开启', tip: '低延迟流控整形' });
    }
    return list.slice(0, 4);
  };

  const engineRow = el('div', expanded ? 'engine-row' : 'engine-row is-4');
  let engineSig = '', chipMap = new Map();
  const syncEngines = (specs) => {
    const key = specs.map((s) => `${s.id}:${s.title}:${s.route}:${s.icon || ''}`).join('|');
    if (key !== engineSig) {
      engineSig = key;
      chipMap = new Map();
      clearEl(engineRow);
      cls(engineRow, expanded ? 'engine-row' : `engine-row is-${Math.max(1, Math.min(4, specs.length))}`);
      for (const s of specs) {
        const c = chip(s.title, s.route, s.icon, s.accent);
        chipMap.set(s.id, c);
        engineRow.appendChild(c.el);
      }
    }
    for (const s of specs) {
      const c = chipMap.get(s.id);
      if (!c) continue;
      c.update(s.tone, s.label);
      if (s.tip) c.el.title = s.tip;
    }
  };

  const mobHwSum = el('span', 'ov-mob-hw-sum', '核心指标采集中');
  const mobHwCaret = el('span', 'ov-mob-hw-caret', '详情 ▾');
  let card = null;
  const mobHwToggle = !expanded ? btn('ov-mob-hw-toggle', [mobHwSum, mobHwCaret], () => {
    if (!card) return;
    const open = card.dataset.mobHwOpen === '1' ? '0' : '1';
    card.dataset.mobHwOpen = open;
    txt(mobHwCaret, open === '1' ? '收起 ▴' : '详情 ▾');
  }, { title: '展开或收起温控、多核与引擎详情' }) : null;

  const hardware = el('div', 'gauge-panel' + (expanded ? ' is-expanded' : ''),
    el('div', 'ring-grid', cpu.el, mem.el, npu.el),
    mobHwToggle,
    thermalStrip,
    engineRow);
  const installed = renderBadge('info', '');
  const headEl = cardHead(expanded ? '资源使用情况' : '系统与铁核引擎', expanded ? installed : null,
    expanded ? ghostNav(ctx, 'lab/hwdiag', '硬件诊断 →') : ghostNav(ctx, 'overview/resources', '系统资源 →'));
  const headTitleEl = headEl.querySelector?.('h3') || headEl.children?.[0]?.children?.[0] || null;
  card = renderCard(headEl, hardware, null, expanded ? 'resource-summary' : 'ov-span-12 ov-hardware');
  if (!expanded) card.dataset.mobHwOpen = '0';

  function update(ov) {
    const caps = ctx?.board?.capabilities || ov?.capabilities || {};
    const m = extractSys(ov);
    const _hasNpu = hasNpu(caps);
    const _isZx = isZxNpu(caps);
    const _kind = offloadKind(caps);
    const hasHw = hasHardwareOffloadEngine(ov, m, caps);
    if (!expanded && headTitleEl) {
      const nextTitle = _isZx ? '系统与铁核引擎' : _hasNpu ? '系统与硬件加速' : '系统与转发引擎';
      if (headTitleEl.textContent !== nextTitle) txt(headTitleEl, nextTitle);
    }
    const npuTitleEl = npu.el.querySelector?.('.gauge-title') || npu.el.children?.[0] || null;
    const nextNpuTitle = _hasNpu ? '硬件转发' : _kind === 'software_flowtable' ? '流表快转' : '内核转发';
    if (npuTitleEl && npuTitleEl.textContent !== nextNpuTitle) txt(npuTitleEl, nextNpuTitle);
    const wf = deriveWifiStatus(ov);
    const temp = thermalMeta(m.therms[0]);
    cpu.update(m, m.cTot, expanded && m.cpu.load1 != null ? '平均负载 ' + m.cpu.load1
      : temp.n == null ? '' : temp.n.toFixed(1) + ' °C');
    cpuCores.update(m.cores);
    const shares = m.shares;
    installed.hidden = !shares?.layout;
    if (shares?.layout) txt(installed, '物理内存 ' + mb(shares.total) + ' MB');
    const memoryLabel = !shares ? '未采集' : !shares.layout ? '可用 ' + mb(m.mAv) + 'M' :
      '可用 ' + mb(m.mAv) + 'M · 独占 ' + mb(shares.segments[2]) + 'M';
    mem.update(m, shares?.percent ?? null, memoryLabel, shares?.segments);
    const swOffF = +(m.off.flowtable_offloaded ?? m.homeNpu.flowtable_offloaded ?? m.npuTop.flowtable_offloaded ?? 0);
    const percent = _hasNpu
      ? (m.ftTot > 0 ? offloadPercent(m.ftHw, m.ftTot) : m.ctTot > 0 || m.hwF > 0 ? offloadPercent(m.hwF, m.ctTot) : null)
      : _kind === 'software_flowtable'
        ? (m.ftTot > 0 && m.ftHw > 0 ? offloadPercent(m.ftHw, m.ftTot) : m.ctTot > 0 && swOffF > 0 ? offloadPercent(swOffF, m.ctTot) : null)
        : null;
    const state = !_hasNpu
      ? (percent != null ? (m.ftTot > 0 ? `${m.ftHw}/${m.ftTot} 流` : `${swOffF} 快转`) : (m.ctTot > 0 ? `${m.ctTot} 活跃流` : _kind === 'software_flowtable' ? '流表就绪' : '内核转发'))
      : m.l2Rejected ? 'L2 桥降级' : m.l2Active && !m.hasFt && !m.hwF ? 'L2 硬件桥'
      : percent === 0 ? '未命中' : (_isZx && m.zcC && m.zcU != null) ? 'ZCAM ' + zcam(m)
      : m.ddrF > 0 && percent == null ? `${m.ddrF} 流` : percent == null ? '待采集' : '';
    npu.update(m, (_hasNpu && m.l2Rejected) ? null : percent, state);
    npu.el.dataset.warning = String(_hasNpu && (m.l2Rejected || percent === 0));
    updateThermalStrip(ov, m, caps);
    const engSpecs = buildEngineChips(ov, m, wf, caps, percent);
    syncEngines(engSpecs);
    if (mobHwSum) {
      const mhzVals = m.cores.map((c) => c.mhz).filter((v) => v != null && v > 0);
      const avgMhz = mhzVals.length ? Math.round(mhzVals.reduce((a, b) => a + b, 0) / mhzVals.length) : null;
      const parts = [
        temp.n != null ? `${caps.has_npu === false ? 'CPU' : 'SoC'} ${temp.n.toFixed(1)}°C` : '',
        `${m.coreCount}核${avgMhz ? ` ${fmtFreq(avgMhz)}` : ''}`,
        engSpecs.length ? `${engSpecs.filter((s) => s.tone === 'ok').length}/${engSpecs.length} 引擎就绪` : '',
      ].filter(Boolean);
      txt(mobHwSum, parts.join(' · ') || '查看硬件详情');
    }
  }

  return { el: card, update };
}
