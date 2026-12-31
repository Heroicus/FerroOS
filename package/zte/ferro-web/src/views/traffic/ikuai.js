// SPDX-License-Identifier: GPL-2.0-only
// FerroOS 6.5.0 Traffic Domain — Compat Barrel for App Policy & Protocol Library

import { h } from '../../lib/ui-kit.js';
import { renderIkuaiPoliciesTab, renderIkuaiCustomTab } from './ikuai-tabs.js';

export { renderIkuaiPoliciesTab, renderIkuaiCustomTab } from './ikuai-tabs.js';
export { openClientPolicy, setAppPolicyEnabled, deleteAppPolicy } from '../../lib/app-policy-api.js';

export async function renderIkuaiAppsSection(ctx, _reload, readOnly = false) {
  const wrap = h('div', { class: 'stack' });
  wrap.appendChild(await renderIkuaiPoliciesTab(ctx, readOnly));
  wrap.appendChild(await renderIkuaiCustomTab(ctx, readOnly));
  wrap._cleanup = () => { for (const ch of wrap.children || []) ch?._cleanup?.(); };
  return wrap;
}
