// SPDX-License-Identifier: GPL-2.0-only
// System Backup & Transaction Ledger Thin Coordinator (Exact 2-Tab Contract & Scoped SSE)

import { h, clearEl as clr, morphNode, preserveUiState, isSubtreeEqual, renderEmptyState } from '../../lib/ui-kit.js';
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

  async function paint(t, { silent = false } = {}) {
    const cur = ++gen;
    tab = t === 'ledger' ? 'ledger' : 'backup';
    stateRef.backupTab = tab;
    if (silent && tab === 'ledger') return;
    tabs.sync(tab);
    syncTabQuery(tab, ctx);
    ctx.sse?.setTopics?.(tab === 'ledger' ? [] : ['sys_backup']);
    loadingOps += 1;
    try {
      if (!silent) {
        for (const ch of body.children || []) ch?._cleanup?.();
        clr(body);
        body.appendChild(renderEmptyState('正在读取数据…', '正在同步备份信息与配置账本', null, { icon: 'clock' }));
      }
      const node = tab === 'ledger' ? await ledgerPanel(ctx, () => paint('ledger')) : await backupPanel(ctx, () => paint('backup'));
      if (cur !== gen) {
        node?._cleanup?.();
        return;
      }
      if (silent && body.firstChild) {
        if (isSubtreeEqual(body.firstChild, node)) {
          node?._cleanup?.();
          return;
        }
        preserveUiState(body, () => {
          const cur = body.firstChild;
          const ck = cur.childNodes ? Array.from(cur.childNodes) : (cur.children || []);
          const nk = node.childNodes ? Array.from(node.childNodes) : (node.children || []);
          // Preserve interactive upload/reset cards (native drop/file listeners) while morphing read-only UCI summary in place.
          if (ck.length === 2 && nk.length === 2 && isSubtreeEqual(ck[0], nk[0])) {
            morphNode(ck[1], nk[1]);
            node?._cleanup?.();
            return;
          }
          for (const ch of body.children || []) ch?._cleanup?.();
          clr(body);
          body.appendChild(node);
        });
      } else {
        clr(body);
        body.appendChild(node);
      }
    } finally {
      loadingOps = Math.max(0, loadingOps - 1);
    }
  }

  root._silentRefresh = () => {
    if (tab !== 'backup' || loadingOps > 0 || body.firstChild?._sseBusy?.()) return;
    return paint('backup', { silent: true });
  };

  root.appendChild(tabs.el);
  root.appendChild(body);
  await paint(tab);
  return root;
}
