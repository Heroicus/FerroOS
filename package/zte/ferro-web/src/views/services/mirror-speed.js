// SPDX-License-Identifier: GPL-2.0-only
// FerroOS 6.5.0 Mirror & Speedtest Thin Facade (preserves all 6 legacy exports + lazy panel builders)

import { API_MIRROR, API_SPEED, el } from './mirror-speed-model.js';
import { createPortMirrorPanel } from './port-mirror.js';
import { createSpeedtestPanel } from './speedtest.js';

export {
  formatMbps,
  formatIfaceOption,
  validateMirrorSelection,
  validateSpeedtestInput,
} from './mirror-speed-model.js';
export { createPortMirrorPanel } from './port-mirror.js';
export { createSpeedtestPanel } from './speedtest.js';

export async function createMirrorSpeedPanels(c, rel) {
  const [mRes, sRes] = await Promise.allSettled([
    c.api.get(API_MIRROR),
    c.api.get(API_SPEED),
  ]);
  const mirrorData = mRes.status === 'fulfilled' && mRes.value ? mRes.value : null;
  const speedData = sRes.status === 'fulfilled' && sRes.value ? sRes.value : null;
  const [mirror, speed] = await Promise.all([
    createPortMirrorPanel(c, rel, mirrorData),
    createSpeedtestPanel(c, rel, speedData),
  ]);
  return {
    speedEl: speed.el,
    mirrorEl: mirror.el,
    _sseBusy: () => Boolean(mirror._sseBusy() || speed._sseBusy()),
    _cleanup: () => { mirror._cleanup(); speed._cleanup(); },
  };
}

export async function createMirrorSpeedSection(c, rel) {
  const { speedEl, mirrorEl, _sseBusy, _cleanup } = await createMirrorSpeedPanels(c, rel);
  const wrap = el('div', 'dual-panel-grid grid-2', speedEl, mirrorEl);
  wrap._sseBusy = _sseBusy;
  wrap._cleanup = _cleanup;
  return wrap;
}
