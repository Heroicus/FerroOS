// SPDX-License-Identifier: GPL-2.0-only
// System Domain: Config Archive Backup/Restore, Reboot/Reset Maintenance, UCI Summary & Change Ledger

import {
  h,
  copyText,
  clearEl as clr,
  renderButton as mkB,
  renderSelect as mkSel,
  exportStamp as nowStamp,
  downloadBlob,
  renderModalActions as mFoot,
  fmtBytes,
  renderAlert as A,
  renderBadge as B,
  renderCard as C,
  renderStatTile as S,
} from '../../lib/ui-kit.js';
import { normalizeTxPayload, formatTxDomains } from '../../lib/api.js';
import {
  T15, MN, MN_B, isRo, fld, hint, stk, row, hd, dot, kv, errRetry, mkTabs,
  errS, saveTxt, on401, fetchTimed, uploadBin, readBootId, mountProbe,
} from './common.js';

function maintCard(ctx, nandRo) {
  const locked = isRo(ctx);
  const host = stk(10);
  let card = null;
  let busyOps = 0;
  let probing = false;
  let stopProbe = null;

  const openRb = () => {
    if (locked) return;
    const go = mkB('确认立即重启', 'btn-danger', async () => {
      busyOps += 1;
      go.disabled = true;
      go.textContent = '下发中…';
      try {
        const prevBootId = await readBootId();
        await ctx.api.post('/api/system/reboot', { confirm: true }, T15);
        probing = true;
        ctx.store.closeModal();
        ctx.store.toast('设备正在安全重启…', 'warn');
        if (stopProbe) stopProbe();
        stopProbe = mountProbe(ctx, host, () => card, {
          waitSec: 60,
          prevBootId,
          title: '正在重启路由器，请勿断电',
          detail: '已保存的全部配置不会丢失，约 60 秒后自动恢复连接。',
        });
      } catch (e) {
        ctx.store.toast(`重启失败：${errS(e)}`, 'danger');
        if (go.isConnected !== false) {
          go.disabled = false;
          go.textContent = '确认立即重启';
        }
      } finally {
        busyOps = Math.max(0, busyOps - 1);
      }
    });
    ctx.store.openModal('确认重启路由器', A('warn', '网络连接将短暂中断', '重启过程约需 60 秒，所有已保存配置保持不变。'), mFoot(ctx, go));
  };

  const openReset = () => {
    if (locked || nandRo) return;
    const eH = h('div', null);
    const ph = h('input', { class: 'input mono', type: 'text', placeholder: '输入大写 RESET 确认', autocomplete: 'off' });
    ph.value = '';
    const go = mkB(
      '确认恢复出厂',
      'btn-danger',
      async () => {
        clr(eH);
        if (ph.value.trim() !== 'RESET') {
          eH.appendChild(A('warn', '确认词不匹配', '请输入大写英文字母 RESET。'));
          return;
        }
        busyOps += 1;
        go.disabled = true;
        go.textContent = '重置中…';
        try {
          const prevBootId = await readBootId();
          await ctx.api.post('/api/system/factory-reset', { confirm_phrase: 'FACTORY-RESET' }, T15);
          probing = true;
          ctx.store.closeModal();
          ctx.store.toast('已受理恢复出厂设置，设备即将重启…', 'warn');
          if (stopProbe) stopProbe();
          stopProbe = mountProbe(ctx, host, () => card, {
            waitSec: 75,
            prevBootId,
            title: '正在恢复出厂设置并重启，请勿断电',
            detail: '全部自定义配置将被清空，并恢复至初始默认管理地址与无线名称。',
          });
        } catch (e) {
          eH.appendChild(A('danger', '恢复出厂失败', errS(e)));
          if (go.isConnected !== false) {
            go.disabled = false;
            go.textContent = '确认恢复出厂';
          }
        } finally {
          busyOps = Math.max(0, busyOps - 1);
        }
      },
      { disabled: true }
    );
    ph.addEventListener('input', () => {
      clr(eH);
      go.disabled = ph.value.trim() !== 'RESET';
    });
    ctx.store.openModal(
      '恢复出厂设置',
      stk(14, A('danger', '高风险不可逆操作', '将清空宽带拨号、无线密码、静态绑定、防火墙与已装插件配置并重启设备。'), eH, fld('请输入大写 RESET 解锁确认按钮', ph)),
      mFoot(ctx, go)
    );
  };

  host.appendChild(
    h(
      'div',
      { class: 'switch-row' },
      h('div', null, h('div', { class: 'switch-title' }, '安全重启路由器'), hint(locked ? '回放只读模式已锁定重启操作' : '重新引导系统并自动检测恢复，不丢失任何已存设置')),
      mkB('重启路由器', 'btn-sm', openRb, { disabled: locked })
    )
  );
  host.appendChild(
    h(
      'div',
      { class: 'switch-row' },
      h('div', null, h('div', { class: 'switch-title', style: { color: 'var(--danger-text)' } }, '恢复出厂默认设置'), hint(nandRo ? '闪存只读保护已禁止恢复出厂' : locked ? '回放只读模式已锁定' : '清除所有个人配置恢复初始出厂状态（需输入 RESET 二次确认）')),
      mkB('恢复出厂设置', 'btn-sm btn-danger', openReset, { disabled: locked || nandRo })
    )
  );
  card = C(hd(h('h3', null, '设备电源与恢复出厂维护'), B('muted', '系统维护')), host);
  card._busy = () => busyOps > 0 || probing;
  card._cleanup = () => {
    if (stopProbe) {
      stopProbe();
      stopProbe = null;
    }
  };
  return card;
}

function archiveCard(ctx, nandRo, archiveUrl = '/api/system/backup/archive', restoreUrl = '/api/system/backup/restore') {
  const locked = isRo(ctx);
  const bdg = B('ok', '完整加密归档');
  const setB = (t, s) => {
    bdg.className = `badge badge-${t}`;
    bdg.textContent = s;
  };
  const host = stk(12);
  const eHost = h('div', null);
  const fIn = h('input', { type: 'file', accept: '.tar.gz,.tgz,application/gzip,application/x-gzip', style: { display: 'none' } });
  let card = null;
  let busyOps = 0;
  let probing = false;
  let stopProbe = null;

  const dlBtn = mkB('下载配置备份 (.tar.gz)', 'btn-primary', async () => {
    clr(eHost);
    if (typeof fetch !== 'function' || typeof URL?.createObjectURL !== 'function') {
      h('a', { href: archiveUrl, download: `ferroos-backup-${nowStamp()}.tar.gz` }).click();
      return;
    }
    busyOps += 1;
    dlBtn.disabled = true;
    dlBtn.textContent = '正在打包…';
    try {
      const res = await fetchTimed(archiveUrl, { method: 'GET' }, 60000);
      if (!res.ok) {
        on401(ctx, res);
        const txt = await res.text().catch(() => '');
        let j = null;
        try {
          j = JSON.parse(txt);
        } catch (_) {}
        throw new Error(j?.message || j?.error || `下载失败 (HTTP ${res.status})`);
      }
      const fn = `ferroos-backup-${nowStamp()}.tar.gz`;
      downloadBlob(await res.blob(), fn);
      ctx.store.toast(`已导出配置备份 ${fn}`, 'ok');
    } catch (e) {
      const m = errS(e);
      eHost.appendChild(A('danger', '导出配置备份失败', m));
      ctx.store.toast(`导出失败：${m}`, 'danger');
    } finally {
      busyOps = Math.max(0, busyOps - 1);
      if (dlBtn.isConnected !== false) {
        dlBtn.disabled = false;
        dlBtn.textContent = '下载配置备份 (.tar.gz)';
      }
    }
  });

  function confirmRestore(file) {
    clr(eHost);
    const name = String(file.name || '').trim();
    if (!/\.(tar\.gz|tgz)$/i.test(name)) {
      eHost.appendChild(A('warn', '备份包格式不支持', '请选择此前导出的 .tar.gz 或 .tgz 格式备份文件。'));
      return;
    }
    const sz = Number(file.size || 0);
    if (sz <= 0 || sz > 8388608) {
      eHost.appendChild(A('warn', '备份包体积异常', sz <= 0 ? '备份文件为空。' : `备份包超过 8 MiB 安全上限 (${fmtBytes(sz)})。`));
      return;
    }
    const mE = h('div', null);
    const go = mkB('确认恢复并重启', 'btn-danger', async () => {
      clr(mE);
      busyOps += 1;
      go.disabled = true;
      go.textContent = '正在恢复…';
      try {
        const prevBootId = await readBootId();
        await uploadBin(ctx, restoreUrl, file, { ct: 'application/gzip' });
        probing = true;
        ctx.store.closeModal();
        ctx.store.toast('配置备份已导入，路由器正在重启生效…', 'warn');
        if (stopProbe) stopProbe();
        stopProbe = mountProbe(ctx, host, () => card, {
          waitSec: 60,
          prevBootId,
          title: '正在还原系统配置并重启，请勿断电！',
          detail: `已写入备份包 ${name} (${fmtBytes(sz)})，预计约 60 秒恢复在线。`,
          onBadge: setB,
        });
      } catch (e) {
        mE.appendChild(A('danger', '恢复配置失败', errS(e)));
        if (go.isConnected !== false) {
          go.disabled = false;
          go.textContent = '确认恢复并重启';
        }
      } finally {
        busyOps = Math.max(0, busyOps - 1);
      }
    });
    ctx.store.openModal(
      '确认从备份恢复系统配置',
      stk(
        12,
        A('warn', '将覆盖现有配置并自动重启', '恢复内容包含宽带拨号、无线网络、静态绑定、防火墙规则、SSH 密钥与插件设置。'),
        mE,
        kv([
          ['备份文件名', name, MN_B],
          ['文件大小', fmtBytes(sz), MN],
        ])
      ),
      mFoot(ctx, go)
    );
  }

  fIn.addEventListener('change', () => {
    const f = fIn.files?.[0];
    fIn.value = '';
    if (f && !locked && !nandRo) confirmRestore(f);
  });

  const rDis = locked || nandRo;
  const upBtn = mkB(
    '上传备份文件恢复',
    '',
    () => {
      if (!rDis) fIn.click();
    },
    { disabled: rDis }
  );

  const dz = h(
    'div',
    { class: 'apk-dropzone soft-panel spread' },
    stk(
      2,
      h('strong', { class: 't-sub' }, '导出或拖拽还原完整路由器系统配置 (.tar.gz)'),
      hint(
        nandRo
          ? '当前闪存只读保护已开启，仅支持下载备份'
          : locked
            ? '回放只读模式已锁定恢复操作'
            : '包含宽带账号、Wi-Fi 密码、静态 DHCP 绑定、防火墙策略与插件配置，支持拖拽 .tar.gz 至此还原'
      )
    ),
    row(8, upBtn, dlBtn)
  );

  if (!rDis) {
    const hl = (on) => {
      dz.style.borderColor = on ? 'var(--accent)' : '';
      dz.style.background = on ? 'var(--accent-soft)' : '';
    };
    dz.addEventListener('dragover', (e) => {
      e.preventDefault();
      hl(true);
    });
    dz.addEventListener('dragleave', () => hl(false));
    dz.addEventListener('drop', (e) => {
      e.preventDefault();
      hl(false);
      const f = e.dataTransfer?.files?.[0];
      if (f) confirmRestore(f);
    });
  }

  host.appendChild(eHost);
  if (nandRo) host.appendChild(A('warn', '闪存只读保护生效中', '当前仅允许导出备份，已锁定配置覆盖写入。'));
  host.appendChild(dz);

  card = C(hd(h('h3', null, '配置备份与恢复'), bdg), stk(12, fIn, host));
  card._busy = () => busyOps > 0 || probing;
  card._cleanup = () => {
    if (stopProbe) {
      stopProbe();
      stopProbe = null;
    }
  };
  return card;
}

function uciSummaryCard(ctx, bk, bE, reload) {
  if (bE) {
    return C(hd(row(8, h('h3', null, '当前系统配置清单与脱敏快照'), B('warn', '读取异常')), null), errRetry('读取系统配置摘要失败', bE, reload));
  }
  const pkgs = Array.isArray(bk?.packages) ? bk.packages : [];
  const pkgCount = bk?.package_count != null && Number.isFinite(+bk.package_count) ? +bk.package_count : pkgs.length;
  const failedPkgs = Array.isArray(bk?.failed_packages) ? bk.failed_packages : [];
  const uciSha = String(bk?.uci_sha256 || '').trim();
  const uciText = String(bk?.uci_snapshot || '');
  const redacted = bk?.secrets_redacted !== false;
  const lines = uciText ? uciText.split(/\r?\n/).length : 0;
  const totalPkgBytes = pkgs.reduce((acc, p) => acc + Math.max(0, Number(p?.size_bytes || 0)), 0);
  const snapBytes = typeof TextEncoder !== 'undefined' ? new TextEncoder().encode(uciText).length : uciText.length;

  return C(
    hd(
      row(8, h('h3', null, '当前系统配置清单与脱敏快照'), B(redacted ? 'ok' : 'info', redacted ? '密码已自动脱敏' : '只读快照')),
      row(
        8,
        mkB('复制脱敏配置', 'btn-sm', () => copyText(ctx, uciText, '已复制脱敏配置文本')),
        mkB('导出配置文本 (.txt)', 'btn-sm', () => {
          if (!uciText.trim()) {
            ctx.store.toast('当前暂无可导出的配置文本', 'warn');
            return;
          }
          const fn = `ferroos-config-summary-${nowStamp()}.txt`;
          const ok = saveTxt(fn, uciText);
          ctx.store.toast(ok ? `已导出 ${fn}` : '浏览器不支持下载', ok ? 'ok' : 'warn');
        })
      )
    ),
    stk(
      12,
      failedPkgs.length
        ? A(
            'warn',
            `部分配置文件读取受限 (${failedPkgs.length})`,
            failedPkgs.map((x) => (typeof x === 'string' ? x : x?.name || String(x))).join('、')
          )
        : null,
      h(
        'div',
        { class: 'stat-grid' },
        S('受管配置模块', `${pkgCount} 个`, totalPkgBytes > 0 ? `/etc/config/* · 共 ${fmtBytes(totalPkgBytes)}` : '网络、无线、防火墙与服务配置', pkgCount > 0 ? 'ok' : 'neutral'),
        S('配置校验指纹', uciSha ? `${uciSha.slice(0, 12)}…` : '--', uciSha ? '用于核对当前生效配置一致性' : '待生成校验摘要', uciSha ? 'info' : 'neutral'),
        S('脱敏快照行数', `${lines} 行`, `${fmtBytes(snapBytes)} · 宽带与无线密码已隐藏保护`, 'ok')
      ),
      pkgs.length
        ? h(
            'div',
            { class: 'row', style: { gap: '6px', flexWrap: 'wrap' } },
            ...pkgs.map((p) => B('muted', `${p?.name || '--'} · ${fmtBytes(Number(p?.size_bytes || 0))}`))
          )
        : null,
      uciText
        ? h(
            'details',
            { class: 'adv-disclosure' },
            h('summary', null, `查看脱敏配置快照（${lines} 行 · ${fmtBytes(snapBytes)}）`),
            h('pre', { class: 'code-block', style: { maxHeight: '260px', marginTop: '10px' } }, uciText)
          )
        : null
    )
  );
}

function netTxLedgerCard(ctx, led, lE, reload) {
  const locked = isRo(ctx);
  const rawPend = led?.pending_tx && typeof led.pending_tx === 'object' ? led.pending_tx : null;
  const pend = rawPend ? normalizeTxPayload(rawPend) || rawPend : null;
  const phase = String(led?.current_phase || (pend ? pend.phase || 'pending_confirm' : 'idle'));
  const sha = String(led?.live_config_sha256 || '').trim();
  const pkgs = +(led?.package_count || 0);
  const txId = String(pend?.tx_id || rawPend?.tx_id || rawPend?.id || '').trim();
  const txKind = String(pend?.tx_kind || rawPend?.tx_kind || rawPend?.kind || led?.tx_kind || '').trim();
  const txPayload = { tx_id: txId, ...(txKind ? { tx_kind: txKind } : {}) };
  const scopeLabel = formatTxDomains(pend || led) || '系统配置';
  const scopeChips = scopeLabel.split('、').filter(Boolean);
  const remSec = pend ? pend.deadline_remaining_s ?? +(rawPend?.remaining_sec || 0) : 0;
  const totSec = Math.max(1, Number(rawPend?.rollback_timeout_s || pend?.rollback_timeout_s || remSec || 90));
  const remPct = Math.max(0, Math.min(100, Math.round((Math.max(0, remSec) / totSec) * 100)));
  const entries = Array.isArray(led?.entries) ? led.entries : Array.isArray(led?.history) ? led.history : [];
  const phaseMeta = (p) => {
    const k = String(p || '').toLowerCase();
    if (k === 'confirmed') return ['ok', '已确认生效'];
    if (k === 'rolled_back' || k === 'reverted' || k === 'expired') return ['warn', '已自动回滚'];
    if (k === 'rollback_failed' || k === 'reload_failed') return ['danger', '应用异常'];
    if (k === 'pending_confirm' || k === 'applied' || k === 'pending') return ['warn', '等待确认'];
    return ['muted', '空闲'];
  };

  let busyOps = 0;
  const acts = [];
  const inBanner = txId && ctx.hasTxBanner?.(txId);
  if (pend && !locked && !inBanner) {
    let cfBtn;
    let rbBtn;
    const setActionBusy = (busy) => {
      if (cfBtn && cfBtn.isConnected !== false) cfBtn.disabled = busy;
      if (rbBtn && rbBtn.isConnected !== false) rbBtn.disabled = busy;
    };
    cfBtn = mkB('确认保留改动', 'btn-sm btn-primary', async () => {
      if (busyOps > 0) return;
      busyOps += 1;
      setActionBusy(true);
      try {
        await ctx.api.post('/api/tx/confirm', txPayload, T15);
        ctx.store.toast(`${scopeLabel}改动已确认持久化`, 'ok');
        try {
          await ctx.store.refreshTxStatus();
        } catch (_) {}
        await reload();
      } catch (e) {
        ctx.store.toast(`确认失败：${errS(e)}`, 'danger');
        setActionBusy(false);
      } finally {
        busyOps = Math.max(0, busyOps - 1);
      }
    });
    rbBtn = mkB('立即回滚', 'btn-sm btn-danger', async () => {
      if (busyOps > 0) return;
      busyOps += 1;
      setActionBusy(true);
      try {
        await ctx.api.post('/api/tx/rollback', txPayload, T15);
        ctx.store.toast(`已恢复修改前的${scopeLabel}`, 'warn');
        try {
          await ctx.store.refreshTxStatus();
        } catch (_) {}
        await reload();
      } catch (e) {
        ctx.store.toast(`回滚失败：${errS(e)}`, 'danger');
        setActionBusy(false);
      } finally {
        busyOps = Math.max(0, busyOps - 1);
      }
    });
    acts.push(cfBtn, rbBtn);
  }

  const isErrPhase = phase === 'rollback_failed' || phase === 'reload_failed';
  const shaChip = sha
    ? h(
        'button',
        {
          type: 'button',
          class: 'sha-chip mono',
          title: `点击复制完整配置校验指纹：${sha}`,
          onClick: () => copyText(ctx, sha, `已复制配置指纹 ${sha.slice(0, 12)}`),
        },
        `指纹 #${sha.slice(0, 12)}`
      )
    : h('span', { class: 'badge badge-muted mono' }, '指纹 #--');

  const commitBar = h(
    'div',
    { class: 'ledger-commit-bar' },
    row(
      8,
      B(pend ? 'warn' : isErrPhase ? 'danger' : 'ok', pend ? '90 秒防断联自动回退保护中' : isErrPhase ? '回滚状态异常' : '当前配置已稳定生效', true),
      shaChip,
      pkgs > 0 ? B('info', `守护 ${pkgs} 组配置模块`) : null
    ),
    h('span', { class: 't-caption t-muted mono' }, pend ? `变更单号 ${txId || '--'}` : '无待确认变更')
  );

  const pendingCard = pend
    ? h(
        'div',
        { class: 'ledger-pending' },
        h(
          'div',
          { class: 'spread' },
          row(
            6,
            dot('warn'),
            h('strong', { class: 't-sub' }, `待确认的${scopeLabel}变更`),
            ...scopeChips.map((lbl) => B('warn', lbl)),
            txId ? h('span', { class: 'tx-id-chip mono' }, txId) : null
          ),
          h('span', { class: 'tx-timer-pill mono' }, `剩余 ${remSec} 秒`)
        ),
        h('div', { class: 'pbar' }, h('div', { style: { width: `${remPct}%`, background: remSec <= 15 ? 'var(--danger)' : 'var(--warn)' } })),
        h(
          'div',
          { class: 'spread' },
          hint(pend.detail ? `${pend.detail} · 若超时未确认将自动恢复修改前配置以防断网失联` : '如当前网络连接正常请点击「确认保留改动」，倒计时结束未确认将自动还原旧配置'),
          acts.length ? h('div', { class: 'row ledger-fallback-actions' }, ...acts) : null
        )
      )
    : null;

  const timelineRows = entries.length
    ? entries.map((e) => {
        const [tone, label] = phaseMeta(e?.phase);
        const eDomains = formatTxDomains(e);
        const eChips = eDomains ? eDomains.split('、').filter(Boolean) : [];
        return h(
          'div',
          { class: 'ledger-entry' },
          h(
            'div',
            { class: 'ledger-entry-main' },
            row(6, B(tone, label, true), e?.tx_id ? h('span', { class: 'tx-id-chip mono' }, String(e.tx_id).slice(0, 12)) : null, ...eChips.map((d) => B('muted', d))),
            h('span', { class: 't-caption t-muted' }, e?.detail || `${eDomains || '系统配置'}变更记录`)
          ),
          e?.mono_ms != null ? h('span', { class: 't-micro t-sub-ink mono' }, `运行第 ${Math.round(+e.mono_ms / 1000)} 秒`) : null
        );
      })
    : [
        h(
          'div',
          { class: 'ledger-entry' },
          h(
            'div',
            { class: 'ledger-entry-main' },
            row(6, B('muted', '暂无历史', true), h('span', { class: 't-body' }, lE ? '未获取账本数据' : '当前无历史变更记录')),
            h('span', { class: 't-caption t-muted' }, '修改关键网络、无线或防火墙设置时，系统将自动开启 90 秒防失联确认保护，误配断网可自动恢复。')
          ),
          sha ? h('span', { class: 't-micro t-sub-ink mono' }, sha.slice(0, 12)) : null
        ),
      ];

  const emptyFilterHint = h('div', { class: 'empty-box', hidden: true, style: { display: 'none' } }, '当前筛选条件下无匹配变更记录');
  const ledgerCount = h('span', { class: 't-micro t-muted mono' }, `共 ${entries.length} 条记录`);
  const ledgerFilter = mkSel([['all', '全部记录'], ['issues', '回滚与异常'], ['confirmed', '已确认']], 'all', {
    'aria-label': '配置变更筛选',
    onChange: () => {
      let shown = 0;
      entries.forEach((entry, i) => {
        const ep = String(entry?.phase || '').toLowerCase();
        const hit = ledgerFilter.value === 'all' || (ledgerFilter.value === 'confirmed'
          ? ep === 'confirmed'
          : ['rolled_back', 'reverted', 'expired', 'rollback_failed', 'reload_failed'].includes(ep));
        timelineRows[i].hidden = !hit;
        timelineRows[i].style.display = hit ? '' : 'none';
        if (hit) shown += 1;
      });
      ledgerCount.textContent = `${shown} / ${entries.length} 条记录`;
      const noMatch = entries.length > 0 && shown === 0;
      emptyFilterHint.hidden = !noMatch;
      emptyFilterHint.style.display = noMatch ? '' : 'none';
    },
  });

  const body = stk(
    12,
    lE ? A('warn', '读取配置变更记录失败', lE) : null,
    commitBar,
    pendingCard,
    stk(
      8,
      h('div', { class: 'spread' }, h('span', { class: 'sub-head' }, '历史配置变更与回滚记录'), h('div', { class: 'sys-tools' }, ledgerCount, entries.length ? ledgerFilter : null)),
      h('div', { class: 'ledger-timeline' }, ...timelineRows, emptyFilterHint)
    )
  );
  const card = C(
    hd(row(8, h('h3', null, '配置变更与自动回滚记录'), B(lE ? 'muted' : pend ? 'warn' : isErrPhase ? 'danger' : 'ok', lE ? '未获取状态' : pend ? '等待确认' : isErrPhase ? '状态异常' : '运行稳定', true)), null),
    body
  );
  card._busy = () => busyOps > 0;
  return card;
}

async function backupPanel(ctx, reload) {
  const [bS, gS] = await Promise.allSettled([ctx.api.get('/api/system/backup', T15), ctx.api.get('/api/system/general', T15)]);
  const bk = bS.status === 'fulfilled' ? bS.value : null;
  const bE = bS.status === 'rejected' ? errS(bS.reason) : '';
  const nandRo = Boolean((gS.status === 'fulfilled' ? gS.value : null)?.heyang_nand_read_only_guard);
  const archiveUrl = typeof bk?.archive_endpoint === 'string' && bk.archive_endpoint.startsWith('/api/') ? bk.archive_endpoint : '/api/system/backup/archive';
  const restoreUrl = typeof bk?.restore_endpoint === 'string' && bk.restore_endpoint.startsWith('/api/') ? bk.restore_endpoint : '/api/system/backup/restore';
  const archive = archiveCard(ctx, nandRo, archiveUrl, restoreUrl);
  const maint = maintCard(ctx, nandRo);
  const summary = uciSummaryCard(ctx, bk, bE, reload);
  const wrap = stk(16, h('div', { class: 'dual-panel-grid grid-2' }, archive, maint), summary);
  wrap._sseBusy = () => Boolean(archive._busy?.() || maint._busy?.());
  wrap._cleanup = () => {
    archive._cleanup?.();
    maint._cleanup?.();
  };
  return wrap;
}

async function ledgerPanel(ctx, reload) {
  const [lS] = await Promise.allSettled([ctx.api.get('/api/tx/ledger', T15)]);
  const led = lS.status === 'fulfilled' ? lS.value : null;
  const lE = lS.status === 'rejected' ? errS(lS.reason) : '';
  const card = netTxLedgerCard(ctx, led, lE, reload);
  const wrap = stk(16, card);
  wrap._sseBusy = () => Boolean(card._busy?.());
  return wrap;
}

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
    ctx.sse?.setTopics?.(tab === 'ledger' ? [] : ['sys_backup']);
    loadingOps += 1;
    try {
      for (const ch of body.children || []) ch?._cleanup?.();
      clr(body);
      body.appendChild(h('div', { class: 'empty-box' }, '正在读取数据…'));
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
