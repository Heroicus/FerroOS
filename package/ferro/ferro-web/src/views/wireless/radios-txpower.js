// SPDX-License-Identifier: GPL-2.0-only
// FerroOS 7.1.0 Wi-Fi 7 Radios — Per-Band TX Power Presets, 5GHz Thermal-Balanced Policy & Non-Silent Clamp Notice

import { h } from '../../lib/ui-kit.js';
import {
  POWER_PRESETS,
  presetForTxpower,
  validateDbmValue,
  formatDbmLabel,
} from './wifi-smart.js';

export const BALANCED_5G_TXPOWER_DBM = 24;
export const FULL_5G_TXPOWER_DBM = 28;

export const POWER_PRESETS_5G = Object.freeze([
  {
    id: 'thermal_balanced',
    label: '24 dBm（均衡温控 · 推荐）',
    shortLabel: '24 dBm（均衡温控 · 推荐）',
    txpower: '24',
    dbm: 24,
    desc: '24 dBm (≈250 mW) 温控与覆盖平衡推荐档位，兼顾室内覆盖并显著降低被动散热光猫 5G 芯片温升。',
  },
  {
    id: 'wall_max',
    label: '28 dBm（穿墙满功率 · 温升较高）',
    shortLabel: '28 dBm（穿墙满功率 · 温升较高）',
    txpower: '28',
    dbm: 28,
    desc: '28 dBm (≈630 mW) 穿墙满功率档位，适合多墙阻隔大户型；芯片温升较高（+5~12°C），请留意通风散热。',
  },
  {
    id: 'auto',
    label: '自动（按地区法规上限）',
    shortLabel: '自动（按地区法规上限）',
    txpower: 'auto',
    dbm: null,
    desc: '交由驱动按当前国家码与信道法规上限自动运行（UNII-3 149–165 信道将自动顶格跑 28 dBm，温升较高）。',
  },
  {
    id: 'standard',
    label: '20 dBm 标准',
    shortLabel: '20 dBm 标准',
    txpower: '20',
    dbm: 20,
    desc: '20 dBm 标准功率，机身清凉、兼顾覆盖强度与抗邻频干扰表现。',
  },
  {
    id: 'balanced',
    label: '17 dBm 中功率',
    shortLabel: '17 dBm 中功率',
    txpower: '17',
    dbm: 17,
    desc: '17 dBm 中功率，降低邻频串扰，提升近距吞吐稳定性。',
  },
  {
    id: 'eco',
    label: '14 dBm 节能',
    shortLabel: '14 dBm 节能',
    txpower: '14',
    dbm: 14,
    desc: '14 dBm 节能功率，适合卧室近距覆盖并减少弱信号粘滞。',
  },
  {
    id: 'custom',
    label: '自定义 dBm',
    shortLabel: '自定义',
    txpower: null,
    dbm: null,
    desc: '按当前地区、频段与信道的真实可用上限微调发射功率。',
  },
]);

function is5gBand(band) {
  return String(band || '').trim().toLowerCase().includes('5');
}

export function powerPresetsForBand(band) {
  return is5gBand(band) ? POWER_PRESETS_5G : POWER_PRESETS;
}

export function presetForBandTxpower(raw, band) {
  if (!is5gBand(band)) return presetForTxpower(raw);
  const t = String(raw ?? '').trim().toLowerCase();
  if (!t || t === 'auto') return 'auto';
  const n = Number(t);
  if (!Number.isInteger(n)) return 'custom';
  if (n === BALANCED_5G_TXPOWER_DBM) return 'thermal_balanced';
  if (n === FULL_5G_TXPOWER_DBM) return 'wall_max';
  if (n === 20) return 'standard';
  if (n === 17) return 'balanced';
  if (n === 14) return 'eco';
  return 'custom';
}

export function formatBandTxpowerBadge(band, txpower, liveDbm = null, maxDbm = null) {
  if (!is5gBand(band)) return formatDbmLabel(txpower, liveDbm, maxDbm);
  const t = String(txpower ?? '').trim().toLowerCase();
  const hasLive = liveDbm !== null && liveDbm !== undefined && Number.isFinite(Number(liveDbm));
  const hasMax = maxDbm !== null && maxDbm !== undefined && Number.isFinite(Number(maxDbm));
  const liveRounded = hasLive ? Math.round(Number(liveDbm)) : null;
  const maxRounded = hasMax ? Math.round(Number(maxDbm)) : null;
  if (!t || t === 'auto') {
    if (hasLive && hasMax) return `自动（实测 ${liveRounded} / 上限 ${maxRounded} dBm）`;
    if (hasLive) return `自动（实测 ${liveRounded} dBm）`;
    return hasMax ? `自动（法规上限 ${maxRounded} dBm）` : '自动（按地区法规上限）';
  }
  const n = Number(t);
  if (n === BALANCED_5G_TXPOWER_DBM) {
    const base = '24 dBm（均衡温控 · 推荐）';
    return hasLive && liveRounded !== n ? `${base} · 实测 ${liveRounded} dBm` : base;
  }
  if (n === FULL_5G_TXPOWER_DBM) {
    const base = '28 dBm（穿墙满功率 · 温升较高）';
    return hasLive && liveRounded !== n ? `${base} · 实测 ${liveRounded} dBm` : base;
  }
  return formatDbmLabel(txpower, liveDbm, maxDbm);
}

export function formatThermalPowerHint(band, txpower, maxDbm, recommendedDbm = null) {
  if (!is5gBand(band)) return { text: '', tone: 'muted' };
  const cap = Number.isFinite(Number(maxDbm)) ? Math.max(1, Math.min(28, Math.round(Number(maxDbm)))) : 28;
  const rec = Number.isFinite(Number(recommendedDbm)) && Number(recommendedDbm) > 0
    ? Math.round(Number(recommendedDbm))
    : BALANCED_5G_TXPOWER_DBM;
  const t = String(txpower ?? 'auto').trim().toLowerCase() || 'auto';
  const n = t === 'auto' ? cap : Math.round(Number(t));

  if (cap <= BALANCED_5G_TXPOWER_DBM) {
    return {
      text: `当前地区与信道法规上限为 ${cap} dBm（未达 24/28 dBm 高功温升区间）；切换至 149 信道 (80MHz) 可解锁 24 dBm 均衡温控与 28 dBm 穿墙满功率。`,
      tone: 'muted',
    };
  }
  if (t !== 'auto' && n === rec) {
    return {
      text: `均衡温控（${rec} dBm ≈ 250 mW · 推荐）：兼顾全屋覆盖与被动散热稳定；需强穿墙可一键切换 28 dBm 满功率。`,
      tone: 'ok',
    };
  }
  if (t !== 'auto' && Number.isFinite(n) && n >= FULL_5G_TXPOWER_DBM) {
    return {
      text: '穿墙满功率（28 dBm ≈ 630 mW）：覆盖最强，被动散热光猫芯片温升约 +5~12°C，请留意通风散热。',
      tone: 'warn',
    };
  }
  if (t === 'auto') {
    return {
      text: `自动模式将按当前地区法规上限 ${cap} dBm 运行（高功温升较高）；日常建议选 24 dBm（均衡温控 · 推荐）。`,
      tone: 'warn',
    };
  }
  if (Number.isFinite(n) && n > BALANCED_5G_TXPOWER_DBM) {
    return {
      text: `当前 ${n} dBm 处于高功率区间，温升偏高；日常推荐 24 dBm 均衡温控，强穿墙可选 28 dBm。`,
      tone: 'warn',
    };
  }
  return {
    text: `低发热模式（${Number.isFinite(n) ? `${n} dBm` : t}）：机身清凉、干扰更低；如需更广覆盖可切至 24 dBm 均衡温控或 28 dBm 穿墙。`,
    tone: 'muted',
  };
}

function thermalToneColor(tone) {
  if (tone === 'warn') return 'var(--warn-text)';
  if (tone === 'ok') return 'var(--ok-text, var(--accent))';
  return 'var(--ink-3)';
}

export function buildTxPower(raw, dis, {
  band = '',
  liveDbm = null,
  recommendedDbm = null,
  getMaxDbm = null,
  onChanged = null,
  onClamped = null,
} = {}) {
  const is5g = is5gBand(band);
  const presets = powerPresetsForBand(band);
  const readCap = () => {
    const c = typeof getMaxDbm === 'function' ? Number(getMaxDbm()) : (band === '2g' ? 26 : 28);
    return Number.isFinite(c) ? Math.max(1, Math.min(28, Math.round(c))) : (band === '2g' ? 26 : 28);
  };
  let curMax = readCap();
  const clean = String(raw ?? 'auto').trim().toLowerCase() || 'auto';
  let curPreset = presetForBandTxpower(clean, band);
  let curVal = clean;
  let clampNotice = '';
  if (curVal !== 'auto' && Number.isFinite(Number(curVal)) && Number(curVal) > curMax) {
    const prev = Math.round(Number(curVal));
    curVal = String(curMax);
    curPreset = presetForBandTxpower(curVal, band);
    clampNotice = `原发射功率 ${prev} dBm 超出当前地区与信道上限，已自动限制为 ${curMax} dBm。`;
  }
  const initNum = curVal === 'auto' ? curMax : Math.min(curMax, Math.max(1, Math.round(Number(curVal) || curMax)));
  const r = {};

  const formatCapNote = (cap) => (
    is5g && cap > BALANCED_5G_TXPOWER_DBM
      ? `当前地区与信道合法上限：${cap} dBm · 推荐 24 dBm 均衡温控`
      : `当前地区与信道合法上限：${cap} dBm`
  );

  const badgeEl = h('span', {
    ref: (el) => { r.badge = el; },
    class: 'badge badge-muted mono',
  }, formatBandTxpowerBadge(band, curVal, liveDbm, curMax));

  const capNote = h('div', {
    ref: (el) => { r.capNote = el; },
    class: 'rf-power-cap mono',
  }, formatCapNote(curMax));

  const initThermal = formatThermalPowerHint(band, curVal, curMax, recommendedDbm);
  const thermalEl = h('div', {
    ref: (el) => { r.thermalEl = el; },
    class: 'hint',
    'data-role': 'txpower-thermal-note',
    style: { color: thermalToneColor(initThermal.tone), display: initThermal.text ? 'block' : 'none' },
  }, initThermal.text);

  const clampEl = h('div', {
    ref: (el) => { r.clampEl = el; },
    class: 'hint',
    style: { color: 'var(--warn-text)', display: clampNotice ? 'block' : 'none' },
  }, clampNotice);

  const customInLbl = h('label', { ref: (el) => { r.customInLbl = el; } }, `精确功率 (1–${curMax} dBm)`);
  const customRngLbl = h('label', { ref: (el) => { r.customRngLbl = el; } }, `滑动微调 (1 ← → ${curMax})`);

  const customIn = h('input', {
    ref: (el) => { r.customIn = el; },
    class: 'input mono',
    type: 'number',
    min: 1,
    max: curMax,
    step: 1,
    disabled: dis,
    placeholder: `1–${curMax} dBm`,
    value: String(initNum),
    'aria-label': `${band ? `${band.toUpperCase()} ` : ''}自定义发射功率 (dBm)`,
    onInput: () => {
      const inp = r.customIn || customIn;
      const rng = r.customRange || customRange;
      curMax = readCap();
      curPreset = 'custom';
      curVal = String(inp.value).trim();
      clampNotice = '';
      const n = Number(curVal);
      if (Number.isFinite(n) && n >= 1 && n <= curMax) rng.value = String(Math.round(n));
      sync();
      onChanged?.();
    },
  });

  const customRange = h('input', {
    ref: (el) => { r.customRange = el; },
    type: 'range',
    min: 1,
    max: curMax,
    step: 1,
    disabled: dis,
    value: String(initNum),
    style: { width: '100%', accentColor: 'var(--accent)' },
    onInput: () => {
      const inp = r.customIn || customIn;
      const rng = r.customRange || customRange;
      curMax = readCap();
      curPreset = 'custom';
      curVal = String(rng.value);
      clampNotice = '';
      inp.value = curVal;
      sync();
      onChanged?.();
    },
  });

  const customWrap = h('div', {
    ref: (el) => { r.customWrap = el; },
    class: 'grid-2',
    style: { display: curPreset === 'custom' ? 'grid' : 'none', alignItems: 'end', marginTop: '6px' },
  },
  h('div', { class: 'field' }, customInLbl, customIn),
  h('div', { class: 'field' }, customRngLbl, customRange));

  const pillRefs = [];
  const sync = () => {
    curMax = readCap();
    const bEl = r.badge || badgeEl;
    const cw = r.customWrap || customWrap;
    const inp = r.customIn || customIn;
    const rng = r.customRange || customRange;
    const inLbl = r.customInLbl || customInLbl;
    const rngLbl = r.customRngLbl || customRngLbl;
    const cn = r.capNote || capNote;
    const tn = r.thermalEl || thermalEl;
    const cl = r.clampEl || clampEl;
    inp.max = String(curMax);
    inp.placeholder = `1–${curMax} dBm`;
    rng.max = String(curMax);
    inLbl.textContent = `精确功率 (1–${curMax} dBm)`;
    rngLbl.textContent = `滑动微调 (1 ← → ${curMax})`;
    cn.textContent = formatCapNote(curMax);
    const th = formatThermalPowerHint(band, curVal, curMax, recommendedDbm);
    tn.textContent = th.text;
    tn.style.color = thermalToneColor(th.tone);
    tn.style.display = th.text ? 'block' : 'none';
    cl.textContent = clampNotice;
    cl.style.display = clampNotice ? 'block' : 'none';
    bEl.textContent = formatBandTxpowerBadge(band, curVal, liveDbm, curMax);
    cw.style.display = curPreset === 'custom' ? 'grid' : 'none';
    for (const item of pillRefs) {
      const btn = item.live || item.btn;
      const hit = item.id === curPreset;
      const overCap = item.dbm != null && item.dbm > curMax;
      btn.disabled = dis || overCap;
      btn.title = overCap ? `当前地区与信道法规上限为 ${curMax} dBm` : item.desc;
      btn.className = `scenario-pill${hit ? ' active' : ''}`;
      btn.setAttribute('aria-pressed', String(hit));
    }
  };

  const pillsBar = h('div', { class: 'scenario-pills', role: 'group', 'aria-label': '发射功率档位' },
    ...presets.map((p) => {
      const overCap = p.dbm != null && p.dbm > curMax;
      const entry = { id: p.id, dbm: p.dbm, desc: p.desc, btn: null, live: null };
      const btn = h('button', {
        ref: (el) => { entry.live = el; },
        type: 'button',
        class: `scenario-pill${curPreset === p.id ? ' active' : ''}`,
        disabled: dis || overCap,
        'data-band-preset': band ? `${band}:${p.id}` : p.id,
        'aria-pressed': String(curPreset === p.id),
        title: overCap ? `当前地区与信道法规上限为 ${curMax} dBm` : p.desc,
        onClick: () => {
          curMax = readCap();
          if (dis || (p.dbm != null && p.dbm > curMax)) return;
          curPreset = p.id;
          clampNotice = '';
          if (p.id === 'custom') {
            const inp = r.customIn || customIn;
            const n = Math.min(curMax, Math.max(1, Math.round(Number(inp.value) || curMax)));
            inp.value = String(n);
            (r.customRange || customRange).value = String(n);
            curVal = String(n);
          } else {
            curVal = p.txpower;
            if (p.dbm != null) {
              (r.customIn || customIn).value = String(p.dbm);
              (r.customRange || customRange).value = String(p.dbm);
            }
          }
          sync();
          onChanged?.();
        },
      }, p.shortLabel);
      entry.btn = btn;
      pillRefs.push(entry);
      return btn;
    }));

  const el = h('div', { class: 'field' },
    h('div', { class: 'rf-power-head' }, h('label', null, '发射功率'), badgeEl),
    pillsBar,
    capNote,
    thermalEl,
    clampEl,
    customWrap);

  return {
    el,
    syncLimit() {
      const nextMax = readCap();
      curMax = nextMax;
      const inp = r.customIn || customIn;
      const rng = r.customRange || customRange;
      if (curVal !== 'auto' && Number.isFinite(Number(curVal)) && Number(curVal) > nextMax) {
        const prev = Math.round(Number(curVal));
        curVal = String(nextMax);
        curPreset = presetForBandTxpower(curVal, band);
        inp.value = curVal;
        rng.value = curVal;
        clampNotice = `切换地区或频宽后，原发射功率 ${prev} dBm 超出法规上限，已自动调整为 ${nextMax} dBm。`;
        onClamped?.(prev, nextMax);
      } else if (Number.isFinite(Number(inp.value)) && Number(inp.value) > nextMax) {
        inp.value = String(nextMax);
        rng.value = String(nextMax);
      }
      sync();
    },
    read() {
      const cap = readCap();
      if (curPreset !== 'custom') {
        if (!curVal || curVal === 'auto') return { ok: true, value: 'auto' };
        const n = Number(curVal);
        return { ok: true, value: String(Number.isFinite(n) ? Math.min(cap, Math.max(1, Math.round(n))) : cap) };
      }
      return validateDbmValue((r.customIn || customIn).value, cap);
    },
  };
}
