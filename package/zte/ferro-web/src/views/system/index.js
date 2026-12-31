// SPDX-License-Identifier: GPL-2.0-only
// FerroOS 6.2.0 System Domain Orchestrator: Services, Scheduled Reboot/Cron & Sub-View Router

import {
  h,
  clearEl as clr,
  patchChildren,
  renderButton as mkB,
  renderSelect as mkSel,
  renderSwitchRow as swRow,
  renderAlert as A,
  renderBadge as B,
  renderCard as C,
  renderDataTable as T,
} from '../../lib/ui-kit.js';
import { renderSetupWizardView } from './setup.js';
import { renderAppStoreTab } from './app-store.js';
import { renderScheduledRebootCard } from './ops-quick.js';
import { otaTab } from './ota-flash.js';
import { logsTab } from './logs.js';
import { backupTab } from './backup-ledger.js';
import {
  T15, T30, isRo, getRouteTab, fld, hint, stk, row, hd, dot, errRetry, mkTabs,
  errS, mkPills,
} from './common.js';

const PLUGS = [
  ['ddnsto', 'DDNSTO 远程访问'],
  ['swanctl', 'IPsec 加密网关'],
  ['ksmbd', '局域网文件共享 (SMB)'],
  ['miniupnpd', 'UPnP 自动端口映射'],
  ['ddns', '动态域名解析'],
  ['usteer', '无线无缝漫游引导'],
  ['zte-fttrd', 'FTTR 全光组网服务'],
  ['zmeshd', 'ZMesh 组网控制器'],
  ['prplmesh', 'EasyMesh 异品牌组网'],
  ['sqm-npu', '硬件智能流控队列'],
  ['g100s-lowlat', '游戏低延迟调度'],
];

const RB_MARKS = new Set(['# ferro-auto-reboot', '# ferro-scheduled-reboot', '# FerroOS 定时重启']);
const RB_CMD = 'sleep 70 && touch /etc/banner && /sbin/reboot';
const isRbCmd = (c) => c === RB_CMD || /^(?:\/sbin\/)?reboot(?: -f)?$/.test(c);

function parseCron(raw) {
  const out = [];
  let mg = false;
  for (const ln of String(raw || '').split(/\r?\n/)) {
    const t = ln.trim();
    if (!t) { mg = false; continue; }
    if (RB_MARKS.has(t)) {
      mg = true;
      continue;
    }
    if (t.startsWith('#')) {
      mg = false;
      continue;
    }
    const hasInlineMark = /\s+#\s*ferro-(?:auto|scheduled)-reboot$/i.test(t);
    const clean = hasInlineMark ? t.replace(/\s+#\s*ferro-(?:auto|scheduled)-reboot\b.*$/i, '').trim() : t;
    const p = clean.split(/\s+/);
    if (p.length < 6) {
      mg = false;
      continue;
    }
    const command = p.slice(5).join(' ');
    const isReboot = (mg || hasInlineMark) && isRbCmd(command);
    mg = false;
    out.push({ raw: t, min: p[0], hour: p[1], dom: p[2], mon: p[3], dow: p[4], schedule: p.slice(0, 5).join(' '), command, isReboot });
  }
  return out;
}

function checkCron(raw) {
  const ls = String(raw || '').split(/\r?\n/);
  for (let i = 0; i < ls.length; i += 1) {
    const t = ls[i].trim();
    if (t && !t.startsWith('#') && t.split(/\s+/).length < 6) return `第 ${i + 1} 行格式无效（需 5 个时间字段加执行命令）`;
  }
  return '';
}

// ---------------------------------------------------------------------------
// Services & Scheduled Reboot / Cron (`system/services` | `system/cron`)
// ---------------------------------------------------------------------------

async function svcPanel(ctx, reload, stateRef) {
  let data;
  try {
    data = await ctx.api.get('/api/system/services', T15);
  } catch (e) {
    return C('系统服务', errRetry('读取系统服务列表失败', errS(e), reload));
  }

  const list = Array.isArray(data?.services) ? data.services : [];
  const coreN = list.filter((s) => s.protected_core).length;
  const hasRun = list.some((s) => s.running !== undefined && s.running !== null);
  const runN = list.filter((s) => s.running === true).length;
  const stopped = list.filter((s) => s.running === false).length;
  const locked = isRo(ctx);
  let kw = stateRef.serviceKeyword || '';
  let scope = stateRef.serviceScope || 'all';
  if ((scope === 'running' || scope === 'stopped') && !hasRun) scope = 'all';
  const cBdg = B(hasRun && runN > 0 ? 'ok' : 'info', hasRun ? `运行中 ${runN} / ${list.length}` : `共 ${list.length} 项`);
  const tHost = h('div', null);
  const byN = new Map(list.map((s) => [s.name, s]));
  const plugs = PLUGS.filter(([id]) => byN.has(id));
  const fMb = (kb) => (+kb > 0 ? `${(+kb / 1024).toFixed(1)} MB` : '0 MB');
  let pOn = 0;
  let pRss = 0;
  let busyOps = 0;

  async function togglePlug(id, lbl, want, chk) {
    busyOps += 1;
    chk.disabled = true;
    try {
      const r = await ctx.api.post(`/api/system/services/${encodeURIComponent(id)}/${want ? 'on' : 'off'}`, {}, T30);
      if (r && ((r.exit_code != null && +r.exit_code !== 0) || r.ok === false || r.accepted === false)) {
        chk.checked = !want;
        ctx.store.toast(`${lbl} 切换失败：${r.output || r.stderr || r.message || `退出码 ${r.exit_code}`}`, 'danger');
      } else {
        ctx.store.toast(`${lbl} 已${want ? '开启' : '关闭'}`, want ? 'ok' : 'warn');
        await reload();
      }
    } catch (e) {
      chk.checked = !want;
      ctx.store.toast(`${lbl} 操作失败：${errS(e)}`, 'danger');
    } finally {
      busyOps = Math.max(0, busyOps - 1);
      if (chk.isConnected !== false) chk.disabled = locked;
    }
  }

  const pRows = plugs.map(([id, lbl]) => {
    const s = byN.get(id);
    const on = s.running != null ? Boolean(s.running) : Boolean(s.enabled);
    if (on) pOn += 1;
    pRss += +(s.rss_kb || 0);
    const st = s.running === true ? '运行中' : s.running === false ? (s.enabled ? '开机自启 · 当前停止' : '已关闭') : s.enabled ? '开机自启' : '已关闭';
    const runBdg = s.running !== undefined && s.running !== null ? B(s.running ? 'ok' : 'muted', s.running ? '运行中' : '已停止') : null;
    const chk = h('input', {
      type: 'checkbox',
      class: 'apple-switch',
      role: 'switch',
      checked: on,
      disabled: locked,
      'data-mutates-hw': 'true',
      onChange: () => {
        const w = chk.checked;
        const cf =
          w && id === 'zmeshd' && (byN.get('prplmesh')?.running || byN.get('prplmesh')?.enabled)
            ? 'EasyMesh 异品牌组网'
            : w && id === 'prplmesh' && (byN.get('zmeshd')?.running || byN.get('zmeshd')?.enabled)
              ? 'ZMesh 组网控制器'
              : '';
        if (cf) {
          // Revert immediately so backdrop/Esc dismissal never leaves the switch falsely checked.
          chk.checked = false;
          ctx.store.openModal(
            '无线组网服务切换确认',
            A('warn', `开启「${lbl}」将自动停用「${cf}」`, '两套多路由组网控制器不可同时运行，切换期间副路由将短暂重连。'),
            row(
              8,
              mkB('取消', '', () => {
                ctx.store.closeModal();
              }),
              mkB('确认切换', 'btn-primary', () => {
                ctx.store.closeModal();
                chk.checked = true;
                togglePlug(id, lbl, true, chk);
              })
            )
          );
          return;
        }
        togglePlug(id, lbl, w, chk);
      },
    });
    chk.checked = on;
    return swRow(
      row(6, h('span', null, lbl), h('span', { class: 'mono hint' }, id)),
      row(6, runBdg, h('span', null, `${runBdg ? (s.enabled ? '开机自启' : '手动启动') : st} · ${fMb(s.rss_kb)}`)),
      chk
    );
  });

  async function act(b, name, op, lbl, tone = 'ok') {
    const orig = b.textContent;
    busyOps += 1;
    b.disabled = true;
    b.textContent = '执行中…';
    try {
      const r = await ctx.api.post(`/api/system/services/${encodeURIComponent(name)}/${op}`, {}, T30);
      if (r && ((r.exit_code != null && +r.exit_code !== 0) || r.ok === false || r.accepted === false)) {
        ctx.store.toast(`${name} 操作异常：${r.output || r.stderr || r.message || `退出码 ${r.exit_code}`}`, 'danger');
      } else {
        ctx.store.toast(`${lbl} ${name}`, tone);
        await reload();
      }
    } catch (e) {
      ctx.store.toast(`失败：${errS(e)}`, 'danger');
    } finally {
      busyOps = Math.max(0, busyOps - 1);
      if (b.isConnected !== false) {
        b.disabled = locked;
        b.textContent = orig;
      }
    }
  }

  let sTm = null;
  function paintTbl() {
    const q = kw.trim().toLowerCase();
    const rows = list.filter(
      (s) =>
        (scope === 'core' ? s.protected_core : scope === 'normal' ? !s.protected_core : scope === 'running' ? s.running === true : scope === 'stopped' ? s.running === false : true) &&
        (!q || String(s.name || '').toLowerCase().includes(q))
    );
    if (stateRef.serviceSort === 'rss') rows.sort((a, b) => Number(b.rss_kb ?? -1) - Number(a.rss_kb ?? -1));
    if (stateRef.serviceSort === 'name') rows.sort((a, b) => String(a.name).localeCompare(String(b.name)));
    cBdg.textContent = rows.length === list.length ? (hasRun ? `运行中 ${runN} / ${list.length}` : `共 ${list.length} 项`) : `${rows.length} / ${list.length}`;
    patchChildren(tHost, [
      T(
        [
          { key: 'name', label: '服务名称', render: (r) => row(8, h('strong', { class: 'mono' }, r.name), r.protected_core ? B('info', '系统核心') : null) },
          {
            key: 'enabled',
            label: '运行与自启状态',
            render: (r) =>
              row(
                6,
                r.running !== undefined && r.running !== null
                  ? B(r.running ? 'ok' : 'muted', row(5, dot(r.running ? 'ok' : ''), h('span', null, r.running ? '运行中' : '已停止')))
                  : null,
                B(r.enabled ? 'info' : 'muted', r.enabled ? '开机自启' : '未设自启'),
                +r.rss_kb > 0 ? h('span', { class: 'mono hint' }, fMb(r.rss_kb)) : null
              ),
          },
          {
            key: 'act',
            label: '操作',
            align: 'right',
            render: (r) => {
              if (r.name === 'ttyd') return h('span', { class: 'hint' }, '由网络工具箱管理');
              const xs = [];
              if (r.running === false) {
                const b = mkB('启动', 'btn-sm btn-primary', () => act(b, r.name, 'start', '已启动'), { disabled: locked, 'data-mutates-hw': 'true' });
                xs.push(b);
              } else {
                const b = mkB('重启', 'btn-sm', () => act(b, r.name, 'restart', '已重启'), { disabled: locked, 'data-mutates-hw': 'true' });
                xs.push(b);
                if (!r.protected_core) {
                  const s = mkB('停止', 'btn-sm btn-danger', () => act(s, r.name, 'stop', '已停止', 'warn'), { disabled: locked, 'data-mutates-hw': 'true' });
                  xs.push(s);
                }
              }
              return h('div', { class: 'row', style: { justifyContent: 'flex-end', gap: '6px' } }, ...xs);
            },
          },
        ],
        rows,
        q ? `未找到匹配「${kw}」的服务` : '暂无系统服务',
        { rowKey: (r) => String(r.name || '') }
      ),
    ]);
  }

  const sIn = h('input', {
    class: 'input filter-input',
    type: 'search',
    placeholder: '筛选守护服务名称…',
    value: kw,
    onInput: (e) => {
      kw = e.target.value;
      stateRef.serviceKeyword = kw;
      clearTimeout(sTm);
      sTm = setTimeout(paintTbl, 120);
    },
  });
  sIn.value = kw;
  paintTbl();

  const serviceSort = mkSel([['default', '默认顺序'], ['rss', '按内存降序'], ['name', '按名称排序']], stateRef.serviceSort || 'default', {
    'aria-label': '服务排序',
    onChange: () => { stateRef.serviceSort = serviceSort.value; paintTbl(); },
  });
  const node = stk(
    16,
    C(
      hd(row(8, h('h3', null, '系统守护服务列表 (init.d)'), cBdg), h('div', { class: 'sys-tools' }, sIn, serviceSort)),
      stk(
        12,
        mkPills(
          [
            ['all', `全部 (${list.length})`],
            ...(hasRun ? [['running', `运行中 (${runN})`], ['stopped', `未运行 (${stopped})`]] : []),
            ['core', `系统核心 (${coreN})`],
            ['normal', `可选扩展 (${list.length - coreN})`],
          ],
          scope,
          (id) => {
            scope = id;
            stateRef.serviceScope = id;
            paintTbl();
          }
        ),
        tHost
      )
    ),
    plugs.length
      ? C(
          hd(h('h3', null, '常用可选功能开关'), B(pOn ? 'ok' : 'muted', `已启用 ${pOn} / ${plugs.length} · 内存占用 ${fMb(pRss)}`)),
          stk(10, hint('按需一键启停可选服务并同步更新开机自启，关闭闲置服务可释放物理内存。'), h('div', { class: 'sec-switch-grid' }, ...pRows))
        )
      : null
  );
  node._cleanup = () => clearTimeout(sTm);
  node._sseBusy = () => busyOps > 0;
  return node;
}

async function cronPanel(ctx, reload) {
  const locked = isRo(ctx);
  let raw = '';
  try {
    raw = String((await ctx.api.get('/api/system/cron', T15))?.content || '');
  } catch (e) {
    return C('计划任务与定时重启', errRetry('读取计划任务失败（已禁用保存防止覆盖原有规则）', errS(e), reload));
  }

  let rows = parseCron(raw);
  const rb = rows.find((e) => e.isReboot) || null;
  const fallbackReboot = {
    enabled: Boolean(rb),
    cycle: rb && !(rb.dom === '*' && rb.mon === '*' && rb.dow === '*') ? 'weekly' : 'daily',
    weekday: rb && /^[0-7]$/.test(rb.dow) ? (rb.dow === '7' ? 0 : Number(rb.dow)) : 0,
    hour: rb && /^\d+$/.test(rb.hour) ? Math.max(0, Math.min(23, +rb.hour)) : 4,
    minute: rb && /^\d+$/.test(rb.min) ? Math.max(0, Math.min(59, +rb.min)) : 0,
    other_jobs_count: rows.filter((r) => !r.isReboot).length,
  };

  const ta = h('textarea', { class: 'textarea mono', rows: 6, disabled: locked, placeholder: '# 分 时 日 月 周 执行命令\n30 4 * * * /usr/bin/logger daily-check' });
  ta.value = raw;
  let initialDraft = ta.value;
  const rE = h('div', null);
  let rawBusy = false;

  const jobsBadge = B('info', `${rows.length} 条生效中`);
  const jobsHost = h('div', null);
  const paintJobs = () => {
    jobsBadge.textContent = `${rows.length} 条生效中`;
    patchChildren(jobsHost, [
      T(
        [
          { key: 'schedule', label: '时间表达式', mono: true },
          { key: 'command', label: '执行命令', mono: true },
          { key: 'isReboot', label: '任务类型', align: 'right', render: (r) => B(r.isReboot ? 'info' : 'muted', r.isReboot ? '定时重启' : '自定义任务') },
        ],
        rows,
        '当前暂无已启用的计划任务'
      ),
    ]);
  };
  paintJobs();

  const rebootCard = await renderScheduledRebootCard(ctx, {
    readOnly: locked,
    fallbackData: fallbackReboot,
    beforeSave: () => (ta.value !== initialDraft ? '请先保存下方的自定义计划任务草稿，再修改定时重启设置。' : ''),
    onSaved: reload,
  });

  const svRaw = mkB(
    '保存自定义任务',
    'btn-sm btn-primary',
    async () => {
      if (locked || rawBusy) return;
      clr(rE);
      if (rebootCard?._busy?.()) {
        rE.appendChild(A('warn', '定时重启设置尚未保存', '请先保存上方的定时重启快捷设置，再保存自定义计划任务，以免冲突覆盖。'));
        return;
      }
      const ce = checkCron(ta.value);
      if (ce) {
        rE.appendChild(A('warn', '计划任务格式有误', ce));
        return;
      }
      rawBusy = true;
      svRaw.disabled = ta.disabled = true;
      svRaw.textContent = '保存中…';
      try {
        const latest = await ctx.api.get('/api/system/cron', { ...T15, noCache: true });
        if (latest?.content !== raw) throw new Error('计划任务已在其他位置更新，请复制草稿并重新打开本页核对后再保存。');
        const nextContent = ta.value;
        await ctx.api.post('/api/system/cron', { content: nextContent }, T15);
        raw = nextContent;
        initialDraft = nextContent;
        rows = parseCron(raw);
        paintJobs();
        rebootCard?._setOtherJobsCount?.(rows.filter((r) => !r.isReboot).length);
        ctx.store.toast('自定义计划任务已保存', 'ok');
      } catch (e) {
        rE.appendChild(A('danger', '保存失败', errS(e)));
      } finally {
        rawBusy = false;
        if (svRaw.isConnected !== false) {
          svRaw.disabled = ta.disabled = locked;
          svRaw.textContent = '保存自定义任务';
        }
      }
    },
    { disabled: locked }
  );

  const panel = stk(
    16,
    rebootCard,
    C(hd(row(8, h('h3', null, '当前生效计划列表'), jobsBadge), null), jobsHost),
    C(
      hd(row(8, h('h3', null, '自定义计划任务 (Crontab)'), B('muted', '高级语法')), svRaw),
      stk(10, rE, fld('标准 5 字段时间表达式 + 执行命令（每行一条）', ta))
    )
  );
  panel._sseBusy = () => rawBusy || ta.value !== initialDraft || Boolean(rebootCard?._busy?.());
  return panel;
}

async function svcCronTab(ctx, stateRef, initTab = 'services') {
  let tab = initTab === 'cron' ? 'cron' : 'services';
  stateRef.svcTab = tab;
  const root = stk(16);
  const body = stk(16);
  let loadingOps = 0;
  root._sseBusy = () => tab === 'cron' || loadingOps > 0 || Boolean(body.firstChild?._sseBusy?.());
  const tabs = mkTabs(
    [
      ['services', '系统守护服务'],
      ['cron', '计划任务与定时重启'],
    ],
    tab,
    '服务与计划',
    (id) => paint(id)
  );

  let generation = 0;
  let cronDraft = null;
  root._cleanup = () => {
    ++generation;
    body.firstChild?._cleanup?.();
  };
  async function paint(t, reset = false) {
    const current = ++generation;
    if (reset) cronDraft = null;
    body.firstChild?._cleanup?.();
    tab = t;
    stateRef.svcTab = t;
    tabs.sync(tab);
    ctx.sse?.setTopics?.(tab === 'cron' ? [] : ['sys_services']);
    loadingOps += 1;
    try {
      clr(body);
      body.appendChild(h('div', { class: 'empty-box' }, '正在读取配置…'));
      const node = t === 'cron' ? (cronDraft || await cronPanel(ctx, () => paint('cron', true))) : await svcPanel(ctx, () => paint('services'), stateRef);
      if (current !== generation) { node?._cleanup?.(); return; }
      if (t === 'cron') cronDraft = node;
      clr(body);
      body.appendChild(node);
    } finally {
      loadingOps = Math.max(0, loadingOps - 1);
    }
  }

  root.appendChild(tabs.el);
  root.appendChild(body);
  await paint(tab);
  return root;
}

// ---------------------------------------------------------------------------
// View Entrypoint
// ---------------------------------------------------------------------------

export async function renderView(ctx, subRoute) {
  const host = stk(16);
  host.className = 'stack system-bench';
  const initBackupTab = subRoute === 'ledger' || subRoute === 'transactions' ? 'ledger' : 'backup';
  const defSt = {
    otaTab: subRoute === 'power' ? 'power' : 'overview',
    svcTab: subRoute === 'cron' || subRoute === 'ops-quick' ? 'cron' : 'services',
    backupTab: initBackupTab,
    serviceKeyword: '',
    serviceScope: 'all',
    pkgKeyword: '',
    pkgScope: 'all',
    pkgCat: 'all',
    storeKeyword: '',
    storeViewTab: 'featured',
  };
  const st = ctx.viewState ? (ctx.viewState.sys ||= defSt) : defSt;
  const act =
    subRoute === 'setup'
      ? 'setup'
      : subRoute === 'extensions' || subRoute === 'packages'
        ? 'extensions'
        : subRoute === 'services' || subRoute === 'cron' || subRoute === 'ops-quick'
          ? 'services'
          : subRoute === 'logs' || subRoute === 'processes'
            ? 'logs'
            : subRoute === 'backup' || subRoute === 'artifacts' || subRoute === 'maintenance' || subRoute === 'transactions' || subRoute === 'ledger'
              ? 'backup'
              : 'ota';
  const routeKey = `${subRoute}|${String(ctx?.store?.getState?.()?.route?.hash || (typeof location !== 'undefined' ? location.hash : '') || '')}`;
  const qTab = getRouteTab(ctx);
  if (st._routeKey !== routeKey) {
    st._routeKey = routeKey;
    if (act === 'ota') {
      if (qTab === 'power' || subRoute === 'power') st.otaTab = 'power';
      else if (qTab === 'overview') st.otaTab = 'overview';
      else st.otaTab = 'overview';
    } else if (act === 'services') {
      if (qTab === 'cron' || subRoute === 'cron' || subRoute === 'ops-quick') st.svcTab = 'cron';
      else if (qTab === 'services') st.svcTab = 'services';
      else st.svcTab = 'services';
    } else if (act === 'backup') {
      if (qTab === 'ledger' || subRoute === 'ledger' || subRoute === 'transactions') st.backupTab = 'ledger';
      else if (qTab === 'backup') st.backupTab = 'backup';
      else st.backupTab = initBackupTab;
    }
  } else if (!st.backupTab) {
    st.backupTab = initBackupTab;
  }
  if (act === 'logs') host._handlesSse = true;
  host._sseBusy = () => Boolean(host.firstChild?._sseBusy?.());

  async function paint() {
    for (const ch of host.children || []) ch?._cleanup?.();
    clr(host);
    try {
      if (act === 'setup') host.appendChild(await renderSetupWizardView(ctx));
      else if (act === 'ota') host.appendChild(await otaTab(ctx, paint, st));
      else if (act === 'services') host.appendChild(await svcCronTab(ctx, st, st.svcTab));
      else if (act === 'logs') host.appendChild(await logsTab(ctx, subRoute === 'processes' ? 'processes' : 'syslog'));
      else if (act === 'extensions') host.appendChild(await renderAppStoreTab(ctx, paint, st, { isReplay: isRo, mkPills, row, stk, headRow: hd }));
      else host.appendChild(await backupTab(ctx, st, st.backupTab));
      if (host.firstChild?._handlesSse === true) host._handlesSse = true;
    } catch (e) {
      host.appendChild(A('danger', '系统设置页面加载失败', errS(e)));
    }
  }
  host._cleanup = () => {
    for (const ch of host.children || []) ch?._cleanup?.();
  };

  await paint();
  return host;
}
