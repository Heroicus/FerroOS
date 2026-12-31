// SPDX-License-Identifier: GPL-2.0-only
// System Domain: Graded System Logs, Kernel dmesg, Remote Syslog Config & Live Processes

import {
  h,
  copyText,
  createAutoRefresh,
  preserveUiState,
  clearEl as clr,
  patchChildren,
  renderButton as mkB,
  exportStamp as nowStamp,
  fmtBytes,
  renderAlert as A,
  renderBadge as B,
  renderCard as C,
  renderDataTable as T,
  renderStatTile as S,
} from '../../lib/ui-kit.js';
import {
  T15, ST_WRAP, isRo, fld, hint, stk, row, hd, errRetry, mkTabs, sel, errS,
  clock, fProc, logLvl, saveTxt,
} from './common.js';

function syslogConfigDisclosure(ctx, g, genErr) {
  const dis = isRo(ctx) || Boolean(genErr);
  const initSize = String(g?.log_size_kb || 512);
  const initIp = String(g?.log_ip || '');
  const initPort = String(g?.log_port || 514);
  const initProto = String(g?.log_proto || 'udp').toLowerCase() === 'tcp' ? 'tcp' : 'udp';

  const sizes = [
    ['128', '128 KB（轻量设备）'],
    ['256', '256 KB（标准缓冲）'],
    ['512', '512 KB（推荐容量）'],
    ['1024', '1024 KB（长周期排障）'],
  ];
  if (!sizes.some(([size]) => size === initSize)) sizes.push([initSize, `${initSize} KB（当前容量）`]);
  const sizeSel = sel(sizes, initSize, 'select', { disabled: dis });
  const status = B('muted', '读取异常');
  function showLogConfig(ip, port, size) {
    status.className = `badge badge-${ip ? 'info' : 'muted'}`;
    status.textContent = ip ? `转发目标 ${ip.includes(':') ? '[' + ip + ']' : ip}:${port}` : `本机缓冲 ${size} KB`;
  }
  if (!genErr) showLogConfig(initIp, initPort, initSize);
  const ipIn = h('input', { class: 'input mono', type: 'text', value: initIp, disabled: dis, placeholder: '留空仅保存在本机内存，如 192.168.10.10' });
  ipIn.value = initIp;
  const portIn = h('input', { class: 'input mono', type: 'number', min: '1', max: '65535', value: initPort, disabled: dis });
  portIn.value = initPort;
  const protoSel = sel(
    [
      ['udp', 'UDP（标准低开销）'],
      ['tcp', 'TCP（可靠顺序传输）'],
    ],
    initProto,
    'select',
    { disabled: dis }
  );

  const errBox = h('div', null);
  const saveB = mkB(
    '保存日志设置',
    'btn-sm btn-primary',
    async () => {
      if (dis) return;
      clr(errBox);
      const remoteIp = ipIn.value.trim();
      const remotePort = +(portIn.value || 514);
      if (remoteIp && /\s/.test(remoteIp)) {
        errBox.appendChild(A('warn', '远程服务器地址无效', '请输入有效的 IPv4 / IPv6 地址或主机域名。'));
        return;
      }
      if (!Number.isInteger(remotePort) || remotePort < 1 || remotePort > 65535) {
        errBox.appendChild(A('warn', '端口无效', '远程 Syslog 端口须在 1–65535 之间。'));
        return;
      }
      saveB.disabled = true;
      saveB.textContent = '保存中…';
      const size = +sizeSel.value;
      try {
        await ctx.api.post('/api/system/general', { log_size_kb: size, log_ip: remoteIp, log_port: remotePort, log_proto: protoSel.value }, T15);
        showLogConfig(remoteIp, remotePort, size);
        ctx.store.toast('系统日志缓冲与远程转发设置已保存', 'ok');
      } catch (e) {
        errBox.appendChild(A('danger', '保存失败', errS(e)));
      } finally {
        if (saveB.isConnected !== false) {
          saveB.disabled = dis;
          saveB.textContent = '保存日志设置';
        }
      }
    },
    { disabled: dis }
  );

  return h(
    'details',
    { class: 'adv-disclosure' },
    h('summary', null, '日志缓冲与远程 Syslog 配置'),
    stk(
      12,
      hd(row(8, h('strong', { class: 'sub-head' }, '日志缓冲区与远程 Syslog 转发'), status), saveB),
      errBox,
      h(
        'div',
        { class: 'grid-2' },
        fld('内存日志缓冲区大小', sizeSel, hint('环形内存自动轮转，零闪存写入磨损')),
        fld('远程 Syslog 接收服务器', ipIn, hint('可实时同步至 NAS 或日志服务器'))
      ),
      h('div', { class: 'grid-2' }, fld('远程接收端口', portIn), fld('传输协议', protoSel))
    )
  );
}

export async function logsTab(ctx, initMode = 'syslog') {
  let mode = ['syslog', 'dmesg', 'processes'].includes(initMode) ? initMode : 'syslog';
  let lvl = 'all';
  let pSt = 'all';
  let pSort = 'rss';
  let kw = '';
  const cache = { syslog: null, dmesg: null, processes: null };
  const stamp = { syslog: '', dmesg: '', processes: '' };
  const root = stk(16);
  const titleEl = h('h3', null, '系统日志');
  const cBdg = B('info', '0 条');
  const metaEl = hint('');
  const summaryHost = h('div', { class: 'sys-telemetry' });
  const syslogHost = h('div', null);
  const fHost = h('div', { class: 'scenario-pills' });
  const bHost = stk(8);
  let sTm = null;
  const sIn = h('input', {
    class: 'input filter-input',
    type: 'search',
    placeholder: '搜索日志关键字或模块名…',
    onInput: (e) => {
      kw = e.target.value;
      clearTimeout(sTm);
      sTm = setTimeout(paint, 140);
    },
  });

  const fLines = (ls) => {
    const q = kw.trim().toLowerCase();
    const out = [];
    for (let i = 0; i < ls.length; i += 1) {
      const text = String(ls[i] ?? '');
      if (!text.trim() && ls.length > 1) continue;
      const l = logLvl(text);
      if ((lvl === 'all' || l === lvl || (lvl === 'issues' && (l === 'warn' || l === 'error'))) && (!q || text.toLowerCase().includes(q))) {
        out.push({ idx: i + 1, text, l });
      }
    }
    return out;
  };
  const fProcs = (ps) => {
    const q = kw.trim().toLowerCase();
    return ps
      .filter((p) => {
        const c = String(p.state || '').trim().charAt(0).toUpperCase();
        if (pSt === 'running' && c !== 'R') return false;
        if (pSt === 'sleeping' && c !== 'S' && c !== 'I') return false;
        return !q || `${p.pid} ${p.name || ''} ${p.state || ''}`.toLowerCase().includes(q);
      })
      .sort((a, b) => (pSort === 'pid' ? +(a.pid || 0) - +(b.pid || 0) : +(b.rss_kib || 0) - +(a.rss_kib || 0) || +(a.pid || 0) - +(b.pid || 0)));
  };
  const expTxt = () =>
    mode === 'processes'
      ? ['PID\tNAME\tSTATE\tRSS_KIB', ...fProcs(cache.processes || []).map((p) => `${p.pid}\t${p.name}\t${p.state}\t${p.rss_kib || 0}`)].join('\n')
      : fLines(mode === 'dmesg' ? cache.dmesg || [] : cache.syslog || [])
          .map((r) => r.text)
          .join('\n');

  function paint() {
    const ts = stamp[mode] ? ` · 实时同步于 ${stamp[mode]}` : '';

    if (mode === 'processes') {
      const all = cache.processes || [];
      const rN = all.filter((p) => String(p.state || '').trim().charAt(0).toUpperCase() === 'R').length;
      const sN = all.filter((p) => ['S', 'I'].includes(String(p.state || '').trim().charAt(0).toUpperCase())).length;
      const rss = all.reduce((a, p) => a + +(p.rss_kib || 0), 0);

      patchChildren(summaryHost, [
        h(
          'div',
          { class: 'flat-metrics-4 grid-4' },
          S('采集进程总数', `${all.length} 个`, all.length >= 256 ? '已达单次采样上限 256' : '系统全部活跃进程与内核线程', 'info'),
          S('活跃运行中', `${rN} 个`, '正在占用处理器时间片', rN > 8 ? 'warn' : 'ok'),
          S('休眠待命', `${sN} 个`, '零处理器开销后台等待', 'neutral'),
          S('物理内存占用合计', fmtBytes(rss * 1024), '用户态进程驻留内存总和', 'ok')
        ),
      ]);

      const fNodes = [
        ['all', `全部 (${all.length})`],
        ['running', `活跃运行 (${rN})`],
        ['sleeping', `休眠待命 (${sN})`],
      ].map(([id, l]) =>
        h(
          'button',
          {
            type: 'button',
            'data-key': id,
            class: `scenario-pill${pSt === id ? ' active' : ''}`,
            onClick: () => {
              pSt = id;
              paint();
            },
          },
          l
        )
      );
      fNodes.push(
        mkB(pSort === 'rss' ? '当前：按内存降序' : '当前：按 PID 排序', 'btn-sm', () => {
          pSort = pSort === 'rss' ? 'pid' : 'rss';
          paint();
        })
      );
      patchChildren(fHost, fNodes);
      titleEl.textContent = '系统运行进程';
      sIn.setAttribute('placeholder', '搜索进程名称或 PID…');
      const rows = fProcs(all);
      cBdg.textContent = rows.length === all.length ? `${all.length} 个` : `${rows.length} / ${all.length}`;
      metaEl.textContent = `实时自动同步${ts}`;
      patchChildren(bHost, [
        T(
          [
            { key: 'pid', label: 'PID', mono: true },
            { key: 'name', label: '进程名称', render: (r) => h('strong', { class: 'mono' }, r.name || '--') },
            {
              key: 'state',
              label: '运行状态',
              render: (r) => {
                const [t, l] = fProc(r.state);
                return B(t, l);
              },
            },
            {
              key: 'rss_kib',
              label: '驻留内存',
              align: 'right',
              render: (r) => h('span', { class: 'mono' }, +(r.rss_kib || 0) > 0 ? fmtBytes(+r.rss_kib * 1024) : '内核线程'),
            },
          ],
          rows,
          kw ? `未找到匹配「${kw}」的进程` : '暂无进程数据',
          { rowKey: (r) => String(r.pid ?? r.name ?? '') }
        ),
      ]);
      return;
    }

    const raw = (mode === 'dmesg' ? cache.dmesg || [] : cache.syslog || []).filter((ln, idx, a) => String(ln ?? '').trim() || a.length === 1);
    let eN = 0;
    let wN = 0;
    let iN = 0;
    for (const ln of raw) {
      if (!String(ln ?? '').trim()) continue;
      const c = logLvl(ln);
      if (c === 'error') eN += 1;
      else if (c === 'warn') wN += 1;
      else iN += 1;
    }
    const totalValid = eN + wN + iN;

    patchChildren(summaryHost, [
      h(
        'div',
        { class: 'flat-metrics-4 grid-4' },
        S('最近日志总计', `${totalValid} 条`, mode === 'dmesg' ? '内核环形缓冲最新记录' : '系统环形缓冲最新记录', 'info'),
        S('错误级别', `${eN} 条`, eN === 0 ? '无异常错误事件' : '建议优先排查的故障记录', eN > 0 ? 'danger' : 'ok'),
        S('警告级别', `${wN} 条`, wN === 0 ? '无告警或超时重试' : '超时重试或状态变更提醒', wN > 0 ? 'warn' : 'ok'),
        S('常规信息', `${iN} 条`, '拨号、无线关联与服务常规记录', 'neutral')
      ),
    ]);

    patchChildren(
      fHost,
      [
        ['all', `全部 (${totalValid})`],
        ['issues', `错误与警告 (${wN + eN})`],
        ['error', `仅错误 (${eN})`],
        ['warn', `仅警告 (${wN})`],
        ['info', `信息 (${iN})`],
      ].map(([id, l]) =>
        h(
          'button',
          {
            type: 'button',
            'data-key': id,
            class: `scenario-pill${lvl === id ? ' active' : ''}`,
            onClick: () => {
              lvl = id;
              paint();
            },
          },
          l
        )
      )
    );

    titleEl.textContent = mode === 'dmesg' ? '内核日志 (dmesg)' : '系统运行日志';
    sIn.setAttribute('placeholder', '搜索日志关键字、MAC 或模块名…');
    const hits = fLines(raw);
    cBdg.textContent = hits.length === totalValid ? `${totalValid} 条` : `${hits.length} / ${totalValid} 条`;
    metaEl.textContent = `密码与令牌已自动脱敏${ts}`;

    if (!hits.length) {
      patchChildren(bHost, [h('div', { class: 'empty-box' }, totalValid ? '当前分级或搜索条件下无匹配日志' : '当前暂无系统日志记录')]);
      return;
    }

    const lvlMeta = {
      error: ['danger', '错误'],
      warn: ['warn', '警告'],
      info: ['ok', '信息'],
    };
    patchChildren(bHost, [
      h(
        'div',
        { class: 'stack sys-log-scroll', 'data-key': 'log-scroll' },
        ...hits.map((it) => {
          const [tone, badgeTxt] = lvlMeta[it.l] || lvlMeta.info;
          const rowCls = `sys-log-row${it.l === 'error' ? ' is-error' : it.l === 'warn' ? ' is-warn' : ''}`;
          return h(
            'div',
            { class: rowCls, 'data-key': String(it.idx) },
            row(
              10,
              h('span', { class: 'mono t-micro t-muted', style: { minWidth: '28px', textAlign: 'right' } }, `#${it.idx}`),
              h('span', { class: 'mono t-caption sys-brk', style: { flex: '1 1 0' } }, it.text)
            ),
            B(tone, badgeTxt)
          );
        })
      ),
    ]);
  }

  const tabs = mkTabs(
    [
      ['syslog', '系统日志'],
      ['dmesg', '内核日志 (dmesg)'],
      ['processes', '运行进程'],
    ],
    mode,
    '日志与进程',
    (id) => load(id, false)
  );

  const searches = new Map();
  const versions = { syslog: 0, dmesg: 0, processes: 0 };
  root._cleanup = () => {
    ++versions[mode];
    clearTimeout(sTm);
  };
  function cacheSnapshot(t, path, payload) {
    cache[t] = t === 'processes'
      ? (Array.isArray(payload?.processes) ? payload.processes : [])
      : Array.isArray(payload?.lines)
        ? payload.lines
        : payload?.[path]
          ? String(payload[path]).split(/\r?\n/)
          : [];
    stamp[t] = clock();
  }
  async function load(t, force, silent = false) {
    if (mode !== t) {
      ++versions[mode];
      searches.set(mode, kw);
      kw = searches.get(t) || '';
      sIn.value = kw;
      clearTimeout(sTm);
    }
    mode = t;
    tabs.sync(mode);
    syslogHost.hidden = mode === 'processes';
    syslogHost.style.display = mode === 'processes' ? 'none' : '';
    ctx.sse?.setTopics?.([mode === 'syslog' ? 'logs' : mode]);
    if (force || cache[mode] === null) {
      const seq = ++versions[t];
      if (!silent) {
        clr(bHost);
        bHost.appendChild(h('div', { class: 'empty-box' }, '正在读取日志数据…'));
      }
      try {
        const path = t === 'syslog' ? 'logs' : t;
        const r = await ctx.api.get('/api/system/' + path, T15);
        if (mode !== t || seq !== versions[t]) return;
        cacheSnapshot(t, path, r);
      } catch (e) {
        if (mode !== t || seq !== versions[t]) return;
        if (!silent) {
          clr(bHost);
          bHost.appendChild(errRetry('读取日志失败', errS(e), () => load(mode, true)));
        }
        return;
      }
    }
    if (silent) preserveUiState(bHost, paint);
    else paint();
  }

  createAutoRefresh({
    root,
    ctx,
    event: ['logs.delta', 'dmesg.delta', 'processes.delta'],
    onData: (payload, ev) => {
      if (!payload || typeof payload !== 'object') return;
      const path = mode === 'syslog' ? 'logs' : mode;
      if (ev !== path + '.delta') return;
      ++versions[mode];
      cacheSnapshot(mode, path, payload);
      preserveUiState(bHost, paint);
    },
    intervalMs: 5000,
    onTick: () => load(mode, true, true),
  });

  root.appendChild(
    h(
      'div',
      { class: 'spread', style: ST_WRAP },
      tabs.el,
      row(
        8,
        mkB('复制当前视图', 'btn-sm', () => copyText(ctx, expTxt(), '已复制当前日志内容')),
        mkB('导出日志', 'btn-sm btn-primary', () => {
          const t = expTxt();
          if (!t.trim()) {
            ctx.store.toast('当前没有可导出的内容', 'warn');
            return;
          }
          const fn = `ferroos-${mode}-${nowStamp()}.${mode === 'processes' ? 'txt' : 'log'}`;
          const ok = saveTxt(fn, t);
          ctx.store.toast(ok ? `已导出 ${fn}` : '当前浏览器不支持文件下载', ok ? 'ok' : 'warn');
        })
      )
    )
  );
  root.appendChild(syslogHost);
  root.appendChild(summaryHost);
  root.appendChild(C(hd(row(8, titleEl, cBdg), sIn), stk(12, h('div', { class: 'spread', style: ST_WRAP }, fHost, metaEl), bHost)));
  const [genRes] = await Promise.allSettled([ctx.api.get('/api/system/general', T15), load(mode, true)]);
  const genData = genRes.status === 'fulfilled' && genRes.value && typeof genRes.value === 'object' ? genRes.value : {};
  const genErr = genRes.status === 'rejected' ? errS(genRes.reason) : '';
  syslogHost.appendChild(syslogConfigDisclosure(ctx, genData, genErr));
  syslogHost.hidden = mode === 'processes';
  syslogHost.style.display = mode === 'processes' ? 'none' : '';
  return root;
}
