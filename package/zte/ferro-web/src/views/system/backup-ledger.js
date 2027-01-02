// SPDX-License-Identifier: GPL-2.0-only
// System Backup & Transaction Ledger Thin Coordinator (Exact 2-Tab Contract & Scoped SSE)

import { h, clearEl as clr, renderEmptyState } from '../../lib/ui-kit.js';
import { stk, mkTabs, syncTabQuery } from './common.js';
import { backupPanel } from './backup-panel.js';
import { ledgerPanel } from './ledger-panel.js';

export async function backupTab(ctx, stateRef, initTab = 'backup') {
  let tab = initTab === 'ledger' ? 'ledger' : 'backup';
  stateRef.backupTab = tab;
  const root = stk(16);
  const body = stk(16);
  let loadingOps = 0;
  let gen = 0;
  root._sseBusy = () => loadingOps > 0 || Boolean(body.firstChild?._sseBusy?.());
  root._cleanup = () => {
    ++gen;
    for (const ch of body.children || []) ch?._cleanup?.();
  };

  // Exact 2-tab labels ['备份与维护', '事务账本'] required by test_ferro_web.mjs
  const tabs = mkTabs(
    [
      ['backup', '备份与维护'],
      ['ledger', '事务账本'],
    ],
    tab,
    '备份与账本',
    (id) => paint(id)
  );

  async function paint(t) {
    const cur = ++gen;
    tab = t === 'ledger' ? 'ledger' : 'backup';
    stateRef.backupTab = tab;
    tabs.sync(tab);
    syncTabQuery(tab, ctx);
    ctx.sse?.setTopics?.(tab === 'ledger' ? [] : ['sys_backup']);
    loadingOps += 1;
    try {
      for (const ch of body.children || []) ch?._cleanup?.();
      clr(body);
      body.appendChild(renderEmptyState('正在读取数据…', '正在同步备份信息与配置账本', null, { icon: 'clock' }));
      const node = tab === 'ledger' ? await ledgerPanel(ctx, () => paint('ledger')) : await backupPanel(ctx, () => paint('backup'));
      if (cur === gen) {
        clr(body);
        body.appendChild(node);
      } else {
        node?._cleanup?.();
      }
    } finally {
      loadingOps = Math.max(0, loadingOps - 1);
    }
  }

  root.appendChild(tabs.el);
  root.appendChild(body);
  await paint(tab);
  return root;
}
