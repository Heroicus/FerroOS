// SPDX-License-Identifier: GPL-2.0-only
// Shared 5 GHz channel recommendation policy for FerroOS Wi-Fi settings and the setup wizard.

// Regulatory domains where the UNII-3 80 MHz block (primary 149) is available without DFS/CAC.
const UNII3_80_COUNTRIES = Object.freeze(['CN', 'HK', 'US', 'TW', 'AU', 'SG']);

export const AWDL_5G_CHANNEL_HINT =
  '5G 80MHz 首选信道 149：对齐苹果 AWDL 社会信道，避免苹果设备每约 524ms 跨频跳切造成 80ms+ 延迟尖峰；160MHz 仍保持 36/44。';

export function isUnii3Open80(country) {
  return UNII3_80_COUNTRIES.includes(String(country || '').trim().toUpperCase());
}

function is5g160Htmode(htmode) {
  return String(htmode || '').trim().toUpperCase().endsWith('160');
}

export function recommended5gProfile(country, htmode) {
  if (is5g160Htmode(htmode)) return { htmode: 'EHT160', width: 160, channel: '36', preferUnii3: false };
  if (isUnii3Open80(country)) return { htmode: 'EHT80', width: 80, channel: '149', preferUnii3: true };
  return { htmode: 'EHT160', width: 160, channel: '36', preferUnii3: false };
}
