// SPDX-License-Identifier: GPL-2.0-only
// FerroOS 6.2.0 Shared Wi-Fi Power Preset & Smart-Tuning Helpers
// (Bolted-on dual cards dissolved: power presets live in radios.js; tuning & MLO 5G-prefer live in roaming.js)

export const SMART_TUNING_API = '/api/wireless/smart-tuning';

export const POWER_PRESETS = [
  {
    id: 'wall',
    label: '穿墙 200%',
    shortLabel: '穿墙 200%',
    txpower: 'auto',
    dbm: null,
    percent: 200,
    desc: '释放合规最大发射功率，适合大户型或多墙阻隔环境。',
  },
  {
    id: 'standard',
    label: '标准 100%',
    shortLabel: '标准 100%',
    txpower: '20',
    dbm: 20,
    percent: 100,
    desc: '20 dBm 标准功率，兼顾全屋覆盖强度与抗干扰表现。',
  },
  {
    id: 'balanced',
    label: '均衡 80%',
    shortLabel: '均衡 80%',
    txpower: '17',
    dbm: 17,
    percent: 80,
    desc: '17 dBm 均衡功率，降低邻频串扰，提升近距吞吐稳定性。',
  },
  {
    id: 'eco',
    label: '节能 60%',
    shortLabel: '节能 60%',
    txpower: '14',
    dbm: 14,
    percent: 60,
    desc: '14 dBm 节能功率，适合卧室近距覆盖并减少弱信号粘滞。',
  },
  {
    id: 'custom',
    label: '自定义 dBm',
    shortLabel: '自定义',
    txpower: null,
    dbm: null,
    percent: null,
    desc: '按当前地区、频段与信道的真实可用上限微调发射功率。',
  },
];

// Real hardware + regulatory.db maximum effective TX power (dBm), mirrored from ferro-apid.
export function maxTxpowerDbm(band = '5g', country = 'CN', channel = null, htmode = '') {
  const is2g = String(band || '').trim().toLowerCase().includes('2');
  const hwCap = is2g ? 26 : 28;
  const cc = String(country || 'CN').trim().toUpperCase();
  const is160 = String(htmode || '').trim().toUpperCase().endsWith('160');

  if (is2g) {
    const reg2g = { CN: 20, JP: 20, DE: 20, GB: 20, BO: 20, SG: 23, US: 30, TW: 30, HK: 36, AU: 36, PA: 36 }[cc] ?? hwCap;
    return Math.min(hwCap, reg2g);
  }

  const ch = Number(channel) || (is160 ? 36 : 149);
  const subCap = (c) => {
    switch (cc) {
      case 'CN': return c <= 48 ? 23 : c <= 64 ? 20 : c >= 149 ? 33 : 20;
      case 'HK': return c <= 64 ? 23 : c <= 144 ? 27 : 36;
      case 'US': return c <= 48 ? 23 : c <= 144 ? 24 : 30;
      case 'JP': return c <= 64 ? 20 : 23;
      case 'DE': return c <= 48 ? 23 : c <= 64 ? 20 : c <= 140 ? 27 : 14;
      case 'GB': return c <= 48 ? 23 : c <= 64 ? 20 : c <= 144 ? 27 : 23;
      case 'SG': return c <= 48 ? 23 : c <= 64 ? 20 : c <= 144 ? 27 : 30;
      case 'TW': return c <= 144 ? 23 : 30;
      case 'AU': return c <= 48 ? 23 : c <= 64 ? 20 : c <= 144 ? 27 : 36;
      case 'PA': return (c <= 48 || c >= 149) ? 36 : 30;
      case 'BO': return 30;
      default: return hwCap;
    }
  };
  const reg5g = is160 && ch >= 36 && ch <= 64 ? Math.min(subCap(36), subCap(52)) : subCap(ch);
  return Math.min(hwCap, reg5g);
}

export const BOOSTER_LEVELS = [
  {
    id: 'off',
    label: '关闭',
    shortLabel: '关闭',
    desc: '保持标准兼容无线参数；如老旧智能家居设备偶发不兼容或速率下降，建议选择此项。',
    features: ['标准兼容基准参数'],
  },
  {
    id: 'level1',
    label: '均衡加速',
    shortLabel: '均衡加速',
    desc: '开启空间抗干扰着色、低延迟突发传输与节能快速唤醒，兼顾吞吐提升与日常稳定。',
    features: ['空间抗干扰着色', '突发传输加速', '低延迟节能唤醒'],
  },
  {
    id: 'level2',
    label: '极限吞吐',
    shortLabel: '极限吞吐',
    desc: '在均衡加速基础上进一步启用多天线波束成形与大帧聚合，充分释放 Wi-Fi 7 高速终端速率（全程兼容 MLO）。',
    features: ['空间抗干扰着色', '突发传输加速', '低延迟节能唤醒', '多天线波束成形', '大帧聚合优化'],
  },
];

export function presetForTxpower(raw) {
  const t = String(raw ?? '').trim().toLowerCase();
  if (!t || t === 'auto') return 'wall';
  const n = Number(t);
  if (!Number.isInteger(n)) return 'custom';
  if (n === 20) return 'standard';
  if (n === 17) return 'balanced';
  if (n === 14) return 'eco';
  return 'custom';
}

export function txpowerForPreset(presetId) {
  const hit = POWER_PRESETS.find((p) => p.id === presetId);
  return hit ? hit.txpower : null;
}

export function validateDbmValue(raw, maxDbm = 28) {
  const cap = Number.isFinite(Number(maxDbm)) ? Math.max(1, Math.min(28, Math.round(Number(maxDbm)))) : 28;
  const t = String(raw ?? '').trim().toLowerCase();
  if (!t || t === 'auto') return { ok: true, value: 'auto' };
  if (!/^\d+$/.test(t)) return { ok: false, error: `发射功率 "${raw}" 无效，请输入 1–${cap} 整数 dBm 或选择穿墙满功` };
  const n = Number(t);
  if (n < 1 || n > cap) return { ok: false, error: `当前地区与信道下发射功率仅支持 1–${cap} dBm（当前输入 ${n} dBm）` };
  return { ok: true, value: String(n) };
}

export function formatDbmLabel(txpower, liveDbm = null, maxDbm = null) {
  const t = String(txpower ?? '').trim().toLowerCase();
  const hasLive = liveDbm !== null && liveDbm !== undefined && Number.isFinite(Number(liveDbm));
  const hasMax = maxDbm !== null && maxDbm !== undefined && Number.isFinite(Number(maxDbm));
  if (!t || t === 'auto') {
    if (hasLive) return `自动满功 (实测 ${Math.round(Number(liveDbm))} dBm)`;
    return hasMax ? `自动满功 (上限 ${Math.round(Number(maxDbm))} dBm)` : '最大合规功率 (200%)';
  }
  const n = Number(t);
  if (hasLive && Math.round(Number(liveDbm)) !== n) {
    return `${t} dBm (实测 ${Math.round(Number(liveDbm))} dBm)`;
  }
  return hasMax ? `${t} / ${Math.round(Number(maxDbm))} dBm` : `${t} dBm`;
}

export function resolveWirelessRouteTab(ctx, validTabs, fallback, explicitTab = '') {
  const stRoute = ctx?.store?.getState?.()?.route;
  const candidates = [];
  if (explicitTab) candidates.push(explicitTab);
  if (stRoute?.initialTab) candidates.push(stRoute.initialTab);
  if (stRoute?.tab) candidates.push(stRoute.tab);
  const hashStr = String(stRoute?.hash || (typeof window !== 'undefined' ? window.location?.hash : '') || '');
  const qIdx = hashStr.indexOf('?');
  if (qIdx >= 0) {
    try {
      const t = new URLSearchParams(hashStr.slice(qIdx + 1)).get('tab');
      if (t) candidates.push(t);
    } catch (_) {}
  }
  for (const c of candidates) {
    const norm = String(c || '').trim().toLowerCase();
    if (validTabs.includes(norm)) return norm;
  }
  return fallback;
}
