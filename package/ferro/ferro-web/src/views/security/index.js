// SPDX-License-Identifier: GPL-2.0-only
// FerroOS 6.5.0 Security Domain Router & Thin Coordinator

import { renderGlobalProxyView } from './gateway.js';
import { renderPortalTab, renderPppoeServerTab } from './portal-pppoe.js';
import { renderAccessView } from './access.js';
import { renderVpnView } from './wireguard.js';
import { renderFirewallView } from './firewall.js';
import { renderNatView } from './nat.js';

export async function renderView(ctx, subRoute) {
  const raw = String(subRoute || 'proxy');
  const s = raw.split('?')[0].toLowerCase();
  if (s === 'portal') return renderPortalTab(ctx);
  if (s === 'pppoe') return renderPppoeServerTab(ctx);
  if (s === 'vpn' || s === 'ipsec' || s === 'wireguard') return renderVpnView(ctx);
  if (s === 'firewall' || s === 'rules' || s === 'lan-guard') return renderFirewallView(ctx, raw);
  if (s === 'nat') return renderNatView(ctx, raw);
  if (s === 'access' || s === 'ssh' || s === 'ddnsto' || s === 'web-port') {
    return renderAccessView(ctx, s === 'ddnsto' ? 'ddnsto' : (s === 'ssh' || s === 'web-port') ? 'ssh' : 'account', raw);
  }
  if (s === 'ipsec-gw') return renderGlobalProxyView(ctx, 'ipsec');
  if (s === 'npu-proxy') return renderGlobalProxyView(ctx, 'npu');
  return renderGlobalProxyView(ctx);
}
