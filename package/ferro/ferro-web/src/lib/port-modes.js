// SPDX-License-Identifier: GPL-2.0-only
// Shared 2.5G SFP/RJ45 Combo Port Mode Constants (zero view dependencies).

export const SFP_CORE_MODES = [
  ['eth', 'RJ45 2.5G 电口（默认）'],
  ['auto', '自动识别 SFP 光口（推荐）'],
  ['sfp', '强制 SFP 2.5G · 2500BASE-X'],
];

export const SFP_EXPERT_MODES = [
  ['hsgmii', 'SFP 2.5G · HSGMII'],
  ['hsgmii_an', 'SFP 2.5G · HSGMII 自协商'],
  ['2500x_an', 'SFP 2.5G · 2500BASE-X 自协商'],
  ['sfp1g', 'SFP 1G · 1000BASE-X'],
  ['1000x_an', 'SFP 1G · 1000BASE-X 自协商'],
  ['sgmii1g', 'SFP 1G · SGMII 电口模块'],
  ['sgmii1g_an', 'SFP 1G · SGMII 自协商'],
  ['usxgmii', 'USXGMII 自协商'],
  ['usxgmii_noan', 'USXGMII 无自协商'],
];

export const ALL_SFP_MODES = [...SFP_CORE_MODES, ...SFP_EXPERT_MODES];

const SFP_MODE_MAP = new Map(ALL_SFP_MODES);

export function sfpModeLabel(mode) {
  const key = String(mode || '').trim().toLowerCase();
  return SFP_MODE_MAP.get(key) || (key ? key.toUpperCase() : '--');
}
