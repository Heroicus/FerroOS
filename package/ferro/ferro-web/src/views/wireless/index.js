// SPDX-License-Identifier: GPL-2.0-only
// FerroOS 6.5.0 Wireless & Unified Whole-Home Optical Mesh Hub — Route Dispatcher

import { renderRadiosTab } from './radios.js';
import { renderRoamingTab } from './roaming.js';
import { renderNetworkHub } from './network-hub.js';

const VALID_SUBS = new Set(['radios', 'roaming', 'mesh', 'fttr']);

export async function renderView(ctx, subRoute) {
  const isSpectrum = subRoute === 'spectrum';
  const isSsids = subRoute === 'ssids';
  const isTuningAlias = subRoute === 'smart' || subRoute === 'wifi-smart';
  const norm =
    subRoute === 'wifi7' || isSsids || isSpectrum
      ? 'radios'
      : subRoute === 'roam' || isTuningAlias
        ? 'roaming'
        : subRoute;
  const active = VALID_SUBS.has(norm) ? norm : 'radios';

  if (active === 'radios') {
    const initialTab = isSpectrum ? 'spectrum' : isSsids ? 'ssids' : '';
    return renderRadiosTab(ctx, { initialTab, openSpectrum: isSpectrum });
  }
  if (active === 'roaming') return renderRoamingTab(ctx, isTuningAlias ? { initialTab: 'tuning' } : {});
  if (active === 'fttr') return renderNetworkHub(ctx, { initialTab: 'fttr' });
  return renderNetworkHub(ctx, {});
}
