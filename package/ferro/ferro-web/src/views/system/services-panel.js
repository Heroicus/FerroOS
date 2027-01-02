// SPDX-License-Identifier: GPL-2.0-only
// System Background Services Panel: Quick Feature Toggles on Top & Full Services Table

import {
  h,
  patchChildren,
  renderButton as mkB,
  renderSelect as mkSel,
  renderSwitchRow as swRow,
  renderAlert as A,
  renderBadge as B,
  renderCard as C,
  renderDataTable as T,
} from '../../lib/ui-kit.js';
import { T15, T30, isRo, hint, stk, row, hd, dot, errRetry, errS, mkPills } from './common.js';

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

const SVC_LABELS = new Map([
  ...PLUGS,
  ['network', '网络接口核心服务'],
  ['firewall', '防火墙与转发规则'],
  ['dnsmasq', 'DNS 解析与 DHCP 服务'],
  ['dropbear', 'SSH 安全远程登录'],
  ['uhttpd', 'Web 管理网关服务'],
  ['ferro-apid', 'FerroOS 核心控制服务'],
  ['cron', '定时计划任务调度'],
  ['log', '系统日志采集服务'],
  ['sysntpd', '网络时间同步服务'],
  ['rpcd', '本地管理兼容接口'],
  ['ttyd', 'Web 浏览器终端'],
]);

export async function svcPanel(ctx, reload, stateRef) {
  let data;
  try {
    data = await ctx.api.get('/api/system/services', T15);
  } catch (e) {
    return C('系统后台服务', errRetry('读取系统后台服务列表失败', errS(e), reload));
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
  const tHost = h('div', { 'data-key': 'sys-svc-tbl-host' });
  const liveOf = (el) => el?.__ferroLive || el;
  const byN = new Map(list.map((s) => [s.name, s]));
  const plugs = PLUGS.filter(([id]) => byN.has(id));
  const plugIds = new Set(plugs.map(([id]) => id));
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
    const isOneShot = s.oneshot === true;
    const on = isOneShot || s.running == null ? Boolean(s.enabled) : Boolean(s.running);
    if (on) pOn += 1;
    pRss += +(s.rss_kb || 0);
    const st = isOneShot
      ? (s.enabled ? '一次性任务 · 开机自启' : '一次性任务 · 未设自启')
      : s.running === true ? '运行中' : s.running === false ? (s.enabled ? '开机自启 · 当前停止' : '已关闭') : s.enabled ? '开机自启' : '已关闭';
    const runBdg = isOneShot
      ? B('muted', '一次性任务')
      : s.running !== undefined && s.running !== null ? B(s.running ? 'ok' : 'muted', s.running ? '运行中' : '已停止') : null;
    const chk = h('input', {
      type: 'checkbox',
      class: 'apple-switch',
      role: 'switch',
      checked: on,
      disabled: locked,
      'data-mutates-hw': 'true',
      onChange: (ev) => {
        const liveChk = ev?.currentTarget || chk.__ferroLive || chk;
        const w = liveChk.checked;
        const cf =
          w && id === 'zmeshd' && (byN.get('prplmesh')?.running || byN.get('prplmesh')?.enabled)
            ? 'EasyMesh 异品牌组网'
            : w && id === 'prplmesh' && (byN.get('zmeshd')?.running || byN.get('zmeshd')?.enabled)
              ? 'ZMesh 组网控制器'
              : '';
        if (cf) {
          liveChk.checked = false;
          ctx.store.openModal(
            '无线组网服务切换确认',
            A('warn', `开启「${lbl}」将自动停用「${cf}」`, '两套多路由组网控制器不可同时运行，切换期间副路由将短暂重连。'),
            row(
              8,
              mkB('取消', '', () => ctx.store.closeModal()),
              mkB('确认切换', 'btn-primary', () => {
                ctx.store.closeModal();
                liveChk.checked = true;
                togglePlug(id, lbl, true, liveChk);
              })
            )
          );
          return;
        }
        togglePlug(id, lbl, w, liveChk);
      },
    });
    chk.checked = on;
    return swRow(
      row(6, h('span', null, lbl), h('span', { class: 'mono hint' }, id)),
      row(6, runBdg, h('span', null, `${runBdg ? (s.enabled ? '开机自启' : '手动启动') : st} · ${fMb(s.rss_kb)}`)),
      chk
    );
  });

  let sTm = null;
  let apidPollTimer = null;
  let disposed = false;

  const scheduleApidReconnect = () => {
    clearTimeout(apidPollTimer);
    let attempts = 0;
    const step = async () => {
      if (disposed) return;
      attempts += 1;
      try {
        await ctx.api.get('/api/system/services', T15);
        if (disposed) return;
        ctx.store.toast('FerroOS 核心控制服务已重新连接', 'ok');
        await reload();
        return;
      } catch (_) {}
      if (!disposed && attempts < 20) {
        apidPollTimer = setTimeout(step, 600);
      } else if (!disposed) {
        ctx.store.toast('FerroOS 核心控制服务重连超时，请稍后手动刷新', 'warn');
      }
    };
    apidPollTimer = setTimeout(step, 1200);
  };

  async function act(b, name, op, lbl, tone = 'ok') {
    const orig = b.textContent;
    busyOps += 1;
    b.disabled = true;
    b.textContent = '执行中…';
    const isSelfRestart = name === 'ferro-apid' && (op === 'restart' || op === 'reload');
    try {
      const r = await ctx.api.post(`/api/system/services/${encodeURIComponent(name)}/${op}`, {}, T30);
      if (r && ((r.exit_code != null && +r.exit_code !== 0) || r.ok === false || r.accepted === false)) {
        ctx.store.toast(`${name} 操作异常：${r.output || r.stderr || r.message || `退出码 ${r.exit_code}`}`, 'danger');
      } else if (isSelfRestart) {
        ctx.store.toast('正在重启 FerroOS 核心控制服务，正在等待重新连接…', 'info', 4500);
        scheduleApidReconnect();
      } else {
        ctx.store.toast(`${lbl} ${name}`, tone);
        await reload();
      }
    } catch (e) {
      if (isSelfRestart) {
        ctx.store.toast('正在重启 FerroOS 核心控制服务，正在等待重新连接…', 'info', 4500);
        scheduleApidReconnect();
      } else {
        ctx.store.toast(`失败：${errS(e)}`, 'danger');
      }
    } finally {
      busyOps = Math.max(0, busyOps - 1);
      if (b.isConnected !== false) { b.disabled = locked; b.textContent = orig; }
    }
  }
  function paintTbl() {
    const q = kw.trim().toLowerCase();
    const baseList = plugs.length ? list.filter((s) => !plugIds.has(s.name)) : list;
    const rows = baseList.filter((s) => {
      const zh = SVC_LABELS.get(s.name) || '';
      const inScope =
        scope === 'core'
          ? s.protected_core
          : scope === 'normal'
            ? !s.protected_core
            : scope === 'running'
              ? s.running === true
              : scope === 'stopped'
                ? s.running === false
                : true;
      return inScope && (!q || `${s.name || ''} ${zh}`.toLowerCase().includes(q));
    });
    if (stateRef.serviceSort === 'rss') rows.sort((a, b) => Number(b.rss_kb ?? -1) - Number(a.rss_kb ?? -1));
    if (stateRef.serviceSort === 'name') rows.sort((a, b) => String(a.name).localeCompare(String(b.name)));
    liveOf(cBdg).textContent = rows.length === baseList.length ? (hasRun ? `运行中 ${runN} / ${list.length}` : `共 ${list.length} 项`) : `${rows.length} / ${baseList.length}`;
    patchChildren(liveOf(tHost), [
      T(
        [
          {
            key: 'name',
            label: '服务名称',
            render: (r) => {
              const zh = SVC_LABELS.get(r.name);
              return row(
                8,
                zh ? h('strong', null, zh) : h('strong', { class: 'mono' }, r.name),
                zh ? h('span', { class: 'mono hint' }, r.name) : null,
                r.protected_core ? B('info', '系统核心') : null
              );
            },
          },
          {
            key: 'enabled',
            label: '运行与自启状态',
            render: (r) =>
              row(
                6,
                r.oneshot === true
                  ? B('muted', '一次性任务')
                  : r.running !== undefined && r.running !== null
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
              if (r.oneshot === true) {
                const execB = mkB('立即执行', 'btn-sm', (ev) => act(ev?.currentTarget || execB.__ferroLive || execB, r.name, 'start', '已执行'), { disabled: locked, 'data-mutates-hw': 'true' });
                const toggleAuto = r.enabled
                  ? mkB('取消自启', 'btn-sm', (ev) => act(ev?.currentTarget || toggleAuto.__ferroLive || toggleAuto, r.name, 'disable', '已取消自启', 'warn'), { disabled: locked, 'data-mutates-hw': 'true' })
                  : mkB('设为自启', 'btn-sm btn-primary', (ev) => act(ev?.currentTarget || toggleAuto.__ferroLive || toggleAuto, r.name, 'enable', '已设为自启'), { disabled: locked, 'data-mutates-hw': 'true' });
                xs.push(execB, toggleAuto);
              } else if (r.running === false) {
                const b = mkB('启动', 'btn-sm btn-primary', (ev) => act(ev?.currentTarget || b.__ferroLive || b, r.name, 'start', '已启动'), { disabled: locked, 'data-mutates-hw': 'true' });
                xs.push(b);
              } else {
                const b = mkB('重启', 'btn-sm', (ev) => act(ev?.currentTarget || b.__ferroLive || b, r.name, 'restart', '已重启'), { disabled: locked, 'data-mutates-hw': 'true' });
                xs.push(b);
                if (!r.protected_core) {
                  const s = mkB('停止', 'btn-sm btn-danger', (ev) => act(ev?.currentTarget || s.__ferroLive || s, r.name, 'stop', '已停止', 'warn'), { disabled: locked, 'data-mutates-hw': 'true' });
                  xs.push(s);
                }
              }
              return h('div', { class: 'row-end row-sm' }, ...xs);
            },
          },
        ],
        rows,
        q ? `未找到匹配「${kw}」的系统服务` : '暂无其他系统后台服务',
        { rowKey: (r) => String(r.name || '') }
      ),
    ]);
  }

  const sIn = h('input', {
    class: 'input filter-input',
    type: 'search',
    placeholder: '筛选后台服务名称…',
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
    onChange: (ev) => { stateRef.serviceSort = (ev?.currentTarget || serviceSort.__ferroLive || serviceSort).value; paintTbl(); },
  });

  const quickCard = plugs.length
    ? C(
        hd(h('h3', null, '常用功能快捷开关'), B(pOn ? 'ok' : 'muted', `已启用 ${pOn} / ${plugs.length} · 内存占用 ${fMb(pRss)}`)),
        stk(10, hint('按需一键启停常用功能并同步开机自启，关闭闲置服务可释放物理内存。'), h('div', { class: 'grid-2' }, ...pRows))
      )
    : null;
  if (quickCard) quickCard.setAttribute('data-key', 'sys-svc-quick');

  const svcTableCard = C(
    hd(row(8, h('h3', null, '系统后台服务'), cBdg), h('div', { class: 'sys-tools' }, sIn, serviceSort)),
    stk(
      12,
      mkPills(
        [
          ['all', `全部 (${list.length - plugs.length})`],
          ...(hasRun ? [['running', `运行中 (${runN})`], ['stopped', `未运行 (${stopped})`]] : []),
          ['core', `系统核心 (${coreN})`],
          ['normal', `可选扩展 (${Math.max(0, list.length - coreN - plugs.length)})`],
        ],
        scope,
        (id) => { scope = id; stateRef.serviceScope = id; paintTbl(); }
      ),
      tHost
    )
  );
  svcTableCard.setAttribute('data-key', 'sys-svc-table');

  const node = stk(14, quickCard, svcTableCard);
  node._cleanup = () => {
    disposed = true;
    clearTimeout(sTm);
    clearTimeout(apidPollTimer);
  };
  node._sseBusy = () => busyOps > 0;
  return node;
}
