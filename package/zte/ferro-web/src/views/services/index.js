// SPDX-License-Identifier: GPL-2.0-only
// FerroOS 6.2.0 Intranet Services — Modular Domain Orchestrator (DHCP, DNS, Access, DDNS/Socat, Storage & Tools)

import {
  h, copyText, clearEl, patchChildren,
  renderField as fi, renderSelect as so, renderModalActions as mf,
  renderSwitchRow as sw, renderAlert as al, renderBadge as bg, renderCard as cd,
} from '../../lib/ui-kit.js';
import { renderPortalTab, renderPppoeServerTab } from '../security/gateway.js';
import { createMirrorSpeedPanels } from './mirror-speed.js';
import {
  API, DNS_PRE, LTO, PRI, DNG, arr, tr, lo, up, el, st, rw, re, gr, mn, mt, dot,
  symTabs, epChip, inp, num, chk, bt, on, loc, kv, head, card, modal, onBg, tbl,
  pills, asB, isRep, msg, eTxt, gW, getAll, aBtn, actBtn, errC, post, mSave,
  delB, busy, findRecords, subHeaderBar, isV4, isV6, isMac, isDom, isDns, getMacs,
} from './common.js';
import { openClientBinding, renderDhcp } from './dhcp-lan.js';
import { renderDdns } from './ddns-socat.js';
import { renderStorage } from './storage.js';

export { openClientBinding };

const SUBS = new Set(['dhcp', 'dns', 'access', 'ddns', 'storage', 'tools']);

const getRouteTab = (c) => {
  const route = c?.store?.getState?.()?.route;
  const hash = String(route?.hash || loc().hash || '');
  const qIdx = hash.indexOf('?');
  if (qIdx >= 0) {
    try {
      const t = new URLSearchParams(hash.slice(qIdx + 1)).get('tab');
      if (t) return lo(t);
    } catch (_) {}
  }
  return route?.initialTab ? lo(route.initialTab) : '';
};

// ============================================================================
// 1. DNS 上游解析策略与本地 Hosts 域名映射
// ============================================================================
async function renderDns(c, rel, vs) {
  const d = await c.api.get(API.dns);
  let hosts = [...arr(d.hosts || d.custom_hosts || d.domains)], srvs = [...arr(d.servers)], dnsDirty = false;
  const initialSize = d.cachesize ?? 150;
  const csI = num(initialSize, d.dnssec ? 150 : 0, 50000), nrC = chk(asB(d.noresolv)), rbC = chk(d.rebind_protection !== false);
  const newI = inp('', '输入上游 DNS 地址，按回车添加'), sH = rw();
  const supportsStale = typeof d.optimistic_cache === 'boolean' && d.stale_window_sec === 60;
  const fast = chk(d.optimistic_cache === true, {
    class: 'apple-switch',
    role: 'switch',
    'aria-label': 'DNS 极速缓存',
    disabled: !supportsStale || isRep(c),
  });
  let suggested = false;
  on(csI, 'input', () => { suggested = false; });
  on(fast, 'change', () => {
    if (fast.disabled) return;
    if (fast.checked && csI.value === '0') { csI.value = '2000'; suggested = true; }
    else if (!fast.checked && suggested) { csI.value = '0'; suggested = false; }
    dnsDirty = true;
  });

  const upstream = el('span', 'mono t-caption');
  function paintS() {
    upstream.textContent = nrC.checked
      ? (!srvs.some((s) => !s.startsWith('/')) ? '缺少全局上游' : `仅自定义 · ${srvs.length} 项`)
      : srvs.length ? `运营商 + 自定义 ${srvs.length} 项` : '运营商自动';
    if (!srvs.length) {
      patchChildren(sH, [mt(nrC.checked ? '已停用运营商默认 DNS，请在下方至少添加一个上游服务器。' : '当前自动使用宽带拨号下发的运营商 DNS 服务器。')]);
      return;
    }
    patchChildren(sH, srvs.map((s) => h('span', { class: 'svc-chip mono', 'data-key': s }, s, bt('×', () => {
      if (!gW(c)) return;
      srvs = srvs.filter((x) => x !== s);
      dnsDirty = true;
      if (!srvs.length && nrC.checked) { nrC.checked = false; msg(c, '已恢复使用运营商默认 DNS'); }
      paintS();
    }, 'svc-chip-x', { disabled: isRep(c), 'data-mutates-hw': 'true', 'aria-label': `移除 ${s}` }))));
  }
  on(nrC, 'change', paintS); paintS();

  function addS(v) {
    if (!gW(c)) return false;
    const x = tr(v); if (!x) return false;
    if (!isDns(x)) { msg(c, `上游 DNS「${x}」格式无效`, 'warn'); return false; }
    if (srvs.includes(x)) { newI.value = ''; return false; }
    srvs = [...srvs, x]; dnsDirty = true; newI.value = ''; paintS(); return true;
  }
  on(newI, 'keydown', (e) => { if (e.key === 'Enter') { e.preventDefault(); addS(newI.value); } });

  const ovrC = d.managed_by ? chk(false) : null;
  const svB = aBtn(c, '保存 DNS 策略', null, { type: 'submit', cls: 'btn btn-primary' });
  const form = h('form', {
    class: 'stack',
    onSubmit: async (ev) => {
      ev.preventDefault(); if (!gW(c)) return;
      const p = tr(newI.value); if (p && !addS(p) && !srvs.includes(p)) return;
      if (svB.disabled) return;
      const cs = Number(csI.value);
      if (!/^\d+$/.test(csI.value) || !Number.isInteger(cs) || cs > 50000) return msg(c, '缓存容量须为 0 至 50000 的整数', 'warn');
      if (d.dnssec && cs < 150) return msg(c, 'DNSSEC 至少需要 150 条缓存', 'warn');
      if (fast.checked && cs === 0) return msg(c, '开启极速缓存需要非零容量', 'warn');

      // Only send changed settings. A cache-only edit must never replace a
      // tunnel-managed upstream, or require opting into an unrelated override.
      const update = { action: 'update_dns' };
      if (cs !== Number(initialSize)) update.cachesize = String(cs);
      if (supportsStale && fast.checked !== d.optimistic_cache) update.optimistic_cache = fast.checked;
      if (rbC.checked !== (d.rebind_protection !== false)) update.rebind_protection = rbC.checked;
      if (nrC.checked !== asB(d.noresolv) || JSON.stringify(srvs) !== JSON.stringify(arr(d.servers))) {
        if (srvs.some((s) => !isDns(s))) return msg(c, '请检查上游 DNS 地址', 'warn');
        if (nrC.checked && !srvs.some((s) => !s.startsWith('/'))) return msg(c, '请添加全局上游 DNS', 'warn');
        if (d.managed_by && !ovrC?.checked) return msg(c, '请先确认覆盖受管的上游 DNS', 'warn');
        Object.assign(update, { noresolv: nrC.checked, servers: srvs });
        if (d.managed_by) update.force_override = true;
      }
      if (Object.keys(update).length === 1) {
        dnsDirty = false;
        return msg(c, '设置未变化');
      }
      svB.disabled = true;
      try {
        await post(c, API.dns, update, { ok: 'DNS 策略已保存', rel });
        dnsDirty = false;
      } catch (e) { msg(c, eTxt(e), 'danger'); } finally { if (svB.isConnected !== false) svB.disabled = isRep(c); }
    },
  },
  el('div', 'dns-cache-panel',
    sw('DNS 极速缓存', supportsStale ? '过期 60 秒内的记录先应答，再后台更新' : '当前设备暂不支持', fast),
    fi('缓存容量 · 条', csI)),
  d.managed_by ? al('info', '上游由 ' + d.managed_by + ' 管理', '调整缓存不会更改上游。') : null,
  el('div', 'grid-2',
    sw('停用运营商默认 DNS', '仅使用自定义上游', nrC),
    sw('防 DNS 重绑定保护', '拦截外部域名指向内网地址', rbC)
  ),
  sH,
  el('div', 'svc-inline-bar', newI, actBtn(c, '+ 添加服务器', () => addS(newI.value))),
  pills(DNS_PRE.map(([l, ip]) => ['+ ' + l, ip]), addS, { disabled: isRep(c), 'data-mutates-hw': 'true' }),
  ovrC ? sw(`确认覆盖 ${d.managed_by} 上游策略`, '强制应用当前自定义 DNS 上游列表', ovrC) : null,
  re(svB));

  const hB = bg('muted', `${hosts.length} 条`), hH = h('div');
  const relH = async () => { const l = await c.api.get(API.dns); hosts = [...arr(l.hosts || l.custom_hosts || l.domains)]; paintH(); };
  function openH(ex = null) {
    if (!gW(c)) return;
    const ed = Boolean(ex), dI = inp(ex?.domain || ex?.name || '', 'nas.lan'), iI = inp(ex?.ip || '', '192.168.10.10 或 fd00::10');
    const sv = mSave(c, ed ? '保存解析' : '添加解析', () => {
      const domain = lo(dI.value), ip = tr(iI.value);
      if (!isDom(domain) || (!isV4(ip) && !isV6(ip))) { msg(c, '请输入合法的域名与 IPv4/IPv6 地址', 'warn'); return null; }
      const dup = hosts.find((r) => lo(r.domain || r.name) === domain && lo(r.ip) === lo(ip));
      if (dup && (!ed || dup !== ex)) { msg(c, '该本地域名解析记录已存在', 'warn'); return null; }
      return { u: API.dns, ok: `${domain} → ${ip} 已保存`, rel: relH, b: ed ? { action: 'edit_host', id: ex.id || '', old_domain: ex.domain || ex.name || '', old_ip: ex.ip || '', domain, ip } : { action: 'add_host', domain, ip } };
    }, relH);
    modal(c, ed ? `编辑本地解析 — ${ex.domain || ex.name}` : '新增本地域名解析 (A / AAAA)', gr(fi('内网或自定义域名', dI), fi('目标 IPv4 / IPv6 地址', iI)), mf(c, sv));
  }
  function paintH() {
    hB.textContent = `${hosts.length} 条`;
    patchChildren(hH, [findRecords(tbl([
      ['domain', '域名', 1, (r) => mn(r.domain || r.name || '--', 1)],
      ['ip', '解析目标 IP', 1],
      ['_t', '记录类型', (r) => { const v = tr(r.ip).includes(':'); return bg(v ? 'info' : 'muted', v ? 'AAAA (IPv6)' : 'A (IPv4)'); }],
      ['_ops', '操作', 2, (r) => re(actBtn(c, '编辑', () => openH(r)), delB(c, r.domain || r.name, API.dns, { action: 'delete_host', id: r.id || '', domain: r.domain || r.name, ip: r.ip }, relH))],
    ], hosts, '暂无自定义本地域名解析记录（如 nas.lan → 192.168.10.10）'), '搜索域名、地址或 A / AAAA', vs, 'hostQ')]);
  }
  paintH();

  const node = st(
    card('DNS 设置', upstream, null, form),
    card('本地域名解析 (Hosts)', hB, actBtn(c, '+ 添加域名解析', () => openH(null), { cls: PRI }), hH)
  );
  on(form, 'input', () => { dnsDirty = true; });
  on(form, 'change', () => { dnsDirty = true; });
  node._sseBusy = () => dnsDirty;
  return node;
}

// ============================================================================
// 2. 接入认证 — 访客网页认证 Portal 与内网 PPPoE 拨号服务
// ============================================================================
async function renderAccess(c, vs) {
  if (!['portal', 'pppoe'].includes(vs.aTab)) vs.aTab = 'portal';
  const tH = h('div'), bH = st(), drafts = new Map(); let gen = 0;
  const edited = new WeakSet();
  const dirty = (panel) => panel?.firstChild && edited.has(panel.firstChild);
  async function paint() {
    const cur = ++gen;
    c.sse?.setTopics?.([vs.aTab === 'pppoe' ? 'pppoe' : 'portal']);
    patchChildren(tH, [subHeaderBar(
      '内网接入认证服务',
      '提供访客免密/密码/授权码网页认证与局域网 PPPoE 专线拨号接入',
      symTabs([
        { id: 'portal', label: '访客认证 Portal' },
        { id: 'pppoe', label: 'PPPoE 拨号服务器' },
      ], vs.aTab, (id) => { if (vs.aTab !== id) { vs.aTab = id; paint(); } })
    )]);
    const ppp = vs.aTab === 'pppoe', key = vs.aTab;
    try {
      const n = drafts.get(key) || (ppp ? await renderPppoeServerTab(c, paint) : await renderPortalTab(c, paint));
      if (cur !== gen) return;
      if (!drafts.has(key)) {
        const remember = () => { if (n.firstChild) edited.add(n.firstChild); };
        on(n, 'input', remember); on(n, 'change', remember);
        drafts.set(key, n);
      }
      for (const [k, panel] of drafts) if (k !== key && !dirty(panel)) drafts.delete(k);
      clearEl(bH); bH.appendChild(n);
    } catch (e) { if (cur === gen) { clearEl(bH); bH.appendChild(errC(vs.aTab === 'pppoe' ? 'PPPoE 拨号服务器' : '访客认证 Portal', e, paint)); } }
  }
  await paint();
  const node = st(tH, bH);
  node._sseBusy = () => Boolean(bH.firstChild?._sseBusy?.()) || [...drafts.values()].some(dirty);
  node._cleanup = () => {
    ++gen;
    for (const panel of drafts.values()) panel?._cleanup?.();
  };
  return node;
}

// ============================================================================
// 3. 网络工具箱 — 连通性诊断 | 局域网测速 (iPerf3) | Web 终端与端口镜像
// ============================================================================
async function renderTools(c, rel, vs) {
  if (!['diag', 'speed', 'terminal'].includes(vs.tTab)) vs.tTab = 'diag';
  const [[tOk, info], [iOk, ifV], [dOk, dV]] = await getAll(c, API.tl, API.ifs, API.dhcp);
  if (!tOk) return errC('网络工具箱', info, rel);
  const ifs = iOk ? arr(ifV.interfaces) : [];
  const wanGw = ifs.find((i) => i && /^wan/i.test(i.name) && isV4(i.gateway))?.gateway || '';
  const lanIp = ifs.find((i) => i?.name === 'lan' && isV4(i.ipaddr))?.ipaddr || (dOk && isV4(dV.lan_ip) ? dV.lan_ip : '');
  const wolD = [], seen = new Set();
  if (dOk) {
    for (const s of arr(dV.static_leases)) { const m = getMacs(s)[0]; if (m && !seen.has(m)) { seen.add(m); wolD.push([`${s.name || s.ip} (${m})`, m]); } }
    for (const l of arr(dV.leases)) { const m = up(l.mac); if (isMac(m) && !seen.has(m)) { seen.add(m); wolD.push([`${l.hostname || l.ip} (${m})`, m]); } }
  }
  const netT = [...(wanGw ? [[`宽带网关 (${wanGw})`, wanGw]] : []), ...(lanIp ? [[`局域网网关 (${lanIp})`, lanIp]] : []), ...DNS_PRE.slice(0, 2), DNS_PRE[3]];

  const tS = so([['ping', 'Ping 连通性探测'], ['nslookup', 'DNS 域名解析测试'], ['traceroute', '路由路径追踪'], ['wol', '局域网远程唤醒 (WOL)']], 'ping');
  const tgI = inp(wanGw || '223.5.5.5', '输入目标 IP 或域名'), tgL = h('label', null, '探测目标地址'), qH = h('div', { class: 'svc-target-pills' });
  const runB = aBtn(c, '开始测试', null, { type: 'submit', cls: 'btn btn-primary' }), outT = mn('', 1), outS = h('span'), outP = h('pre', { class: 'svc-console-pre' });
  const outW = h('div', { class: 'console-well', style: { display: 'none' } }, el('div', 'svc-console-bar', rw(dot('info'), outT, outS), rw(bt('复制结果', () => copyText(c, outP.textContent, '已复制')), bt('清空', () => { outP.textContent = ''; outW.style.display = 'none'; }))), outP);
  let disposed = false, runBsy = false, seq = 0, rec = [...arr(info.recent_tasks)]; const recH = h('div');
  const tBg = (s) => { const x = lo(s); return /^(completed|done|ok)$/.test(x) ? bg('ok', '已完成') : /^(failed|error)$/.test(x) ? bg('danger', '异常') : /^timed?_?out$/.test(x) ? bg('warn', '超时') : /^(queued|running)$/.test(x) ? bg('info', '执行中') : bg('muted', x === 'cancelled' ? '已取消' : (s || '未知')); };

  function paintQ() { const p = pills(tS.value === 'wol' ? wolD.slice(0, 8) : netT, (v) => { tgI.value = v; run(tS.value, v); }, { disabled: isRep(c) || runBsy, 'data-mutates-hw': 'true' }); patchChildren(qH, p ? [p] : []); }
  function syncUi() {
    const w = tS.value === 'wol'; tgL.textContent = w ? '唤醒设备 MAC 地址' : '探测目标地址';
    if (w && !isMac(tgI.value)) tgI.value = wolD[0]?.[1] || '';
    else if (!w && (!tr(tgI.value) || isMac(tgI.value))) tgI.value = wanGw || '223.5.5.5';
    paintQ();
  }
  on(tS, 'change', syncUi);
  function paintR() {
    if (!rec.length) { patchChildren(recH, []); return; }
    patchChildren(recH, [card('最近诊断与唤醒记录', bg('muted', `${rec.length} 条`), null, tbl([
      ['tool', '诊断工具', 1],
      ['target', '目标地址 / MAC', 1],
      ['status', '执行结果', (r) => tBg(r.status)],
      ['_ops', '操作', 2, (r) => re(actBtn(c, '再次执行', () => { tS.value = ['ping', 'nslookup', 'traceroute', 'wol'].includes(r.tool) ? r.tool : 'ping'; syncUi(); tgI.value = r.target || ''; run(tS.value, tgI.value); }, { dis: runBsy }))],
    ], rec.slice(0, 10)))]);
  }

  async function run(tool, target) {
    if (!gW(c) || runBsy || disposed) return;
    let cl = tr(target);
    if (!cl) return msg(c, '请输入目标地址或 MAC', 'warn');
    if (tool === 'wol') { cl = up(cl).replace(/-/g, ':'); if (!isMac(cl)) return msg(c, 'MAC 地址格式无效', 'warn'); tgI.value = cl; }
    else if (/[\s'"`$;|&\\<>\/]/.test(cl)) return msg(c, '目标地址含非法字符', 'warn');
    const id = ++seq; runBsy = true; runB.disabled = true; runB.textContent = '执行中…'; paintQ(); paintR();
    outW.style.display = 'block'; outT.textContent = `$ ${tool} ${cl}`; patchChildren(outS, [bg('info', '执行中')]); outP.textContent = `正在执行 ${tool} ${cl}…`;
    try {
      const r = await c.api.post(`${API.tl}/run`, { tool, target: cl }, LTO); if (id !== seq || disposed) return;
      const out = r?.output || r?.stdout || r?.stderr || '', isTo = /timed?\s*out/i.test(tr(r?.status)) || /timed out/i.test(out);
      const isF = r?.ok === false || r?.status === 'failed' || (r?.exit_code != null && Number(r.exit_code) !== 0), s = isTo ? 'timeout' : isF ? 'failed' : (r?.status || 'completed');
      patchChildren(outS, [tBg(s)]); outP.textContent = out || (r?.task_id ? `已记录 (${s})` : tool === 'wol' ? `已发送魔术包唤醒 ${cl}` : '执行完成');
      try { const l = await c.api.get(API.tl); if (id === seq && !disposed && Array.isArray(l?.recent_tasks)) rec = l.recent_tasks; } catch (_) {}
    } catch (e) { if (id === seq && !disposed) { patchChildren(outS, [bg('danger', '请求失败')]); outP.textContent = eTxt(e); } }
    finally { if (id === seq && !disposed) { runBsy = false; runB.disabled = isRep(c); runB.textContent = '开始测试'; paintQ(); paintR(); } }
  }
  paintQ(); paintR();

  const ty = info.ttyd || {}, tCfg = ty.configured !== false, tP = String(ty.port || '7681'), tRun = ty.running === true, L = loc();
  const isHttps = L.protocol === 'https:', tPr = isHttps && ty.ssl ? 'https:' : 'http:', host = L.hostname || lanIp || '192.168.10.1', tUrl = `${tPr}//${host}:${tP}/`;
  const ctlT = (a, lb) => busy(c, () => post(c, `/api/system/services/ttyd/${a}`, {}, { ok: `命令行终端已${lb}`, to: LTO, rel }));
  const openWin = (u, opt) => typeof window !== 'undefined' && typeof window.open === 'function' ? window.open(u, '_blank', opt) : null;

  let tBsy = false;
  async function openT(ev) {
    if (!tCfg) return msg(c, '系统未安装 ttyd 服务', 'warn');
    if (tRun) { openWin(tUrl, 'noopener,noreferrer'); return; }
    if (!gW(c) || tBsy) return;
    tBsy = true;
    const b = ev?.currentTarget; if (b) { b.disabled = true; b.textContent = '启动中…'; }
    let pop = null; try { pop = openWin('about:blank'); } catch (_) {}
    let u = tUrl;
    try {
      await post(c, '/api/system/services/ttyd/start', {}, { err: '启动失败', to: LTO });
      let rdy = false; const dl = Date.now() + 4500;
      for (let i = 0; i < 9 && !disposed; i++) {
        let l = null; try { l = await c.api.get(API.tl); } catch (_) {}
        if (disposed) break;
        if (l?.ttyd?.port) u = `${tPr}//${host}:${String(l.ttyd.port)}/`;
        if (l?.ttyd?.running === true) { rdy = true; break; }
        const rem = dl - Date.now(); if (rem <= 0) break;
        await new Promise((r) => setTimeout(r, Math.min(500, rem)));
      }
      if (disposed) { if (pop) { try { pop.close(); } catch (_) {} } return; }
      if (!rdy) throw new Error('Web 终端服务启动超时');
      if (pop) { try { pop.opener = null; } catch (_) {} pop.location.href = u; } else openWin(u, 'noopener,noreferrer');
      msg(c, '浏览器命令行终端已就绪', 'ok');
      await rel();
    } catch (e) {
      if (pop) { try { pop.close(); } catch (_) {} }
      if (!disposed) msg(c, eTxt(e), 'danger');
    } finally {
      tBsy = false;
      if (!disposed && b && b.isConnected !== false) { b.disabled = isRep(c); b.textContent = '启动并打开终端 ↗'; }
    }
  }

  const openB = bt(tRun ? '打开命令行终端 ↗' : '启动并打开终端 ↗', openT, PRI, { disabled: !tCfg || (isRep(c) && !tRun), ...(tRun ? {} : { 'data-mutates-hw': 'true' }) });
  const diagCard = card('网络连通性诊断与远程唤醒', bg('info', 'Ping / DNS / 路由 / WOL'), null,
    h('form', { class: 'stack', onSubmit: (e) => { e.preventDefault(); run(tS.value, tgI.value); } },
      el('div', 'grid-2', fi('诊断工具', tS), el('div', 'field', tgL, tgI)),
      el('div', 'spread', mt('选择快捷目标会立即执行'), runB),
      qH,
      outW));
  const ttydCard = cd(head('浏览器命令行终端 (ttyd)', !tCfg ? bg('warn', '未安装') : onBg(tRun, '运行中', '按需待机'), null, !tCfg ? 'warn' : tRun ? 'ok' : ''), st(
    !tCfg ? al('warn', '未检测到 ttyd 组件', '可前往软件商店安装 ttyd 或使用 SSH 客户端连接。') : null,
    isHttps && !ty.ssl ? al('info', '协议访问提示', `当前终端监听明文端口 :${tP}，远程访问受限时建议使用 SSH。`) : null,
    mt(tRun ? '终端服务运行中，维护完毕后可点击「停止服务」关闭端口监听。' : '平时保持按需待机状态，点击下方按钮将自动拉起并在新标签页打开终端。'),
    kv(['监听端口', tP, 1], ['绑定范围', ty.interface || '局域网', 1], ['访问地址', epChip(c, tUrl, tUrl), 0]),
    tRun ? rw(openB, actBtn(c, '重启终端', ctlT('restart', '重启')), actBtn(c, '停止服务', ctlT('stop', '停止'), { cls: DNG })) : rw(openB)
  ));

  const { speedEl, mirrorEl, _sseBusy: msBusy, _cleanup: msCleanup } = await createMirrorSpeedPanels(c, rel);
  const diagPane = st(diagCard, recH);
  const speedPane = st(speedEl);
  const termPane = el('div', 'dual-panel-grid grid-2', ttydCard, mirrorEl);
  const panes = { diag: diagPane, speed: speedPane, terminal: termPane };
  const navHost = h('div');

  function syncTab() {
    patchChildren(navHost, [subHeaderBar(
      '网络工具箱',
      '分区提供连通性诊断、宽带与 iPerf3 测速、浏览器终端与工程师抓包镜像',
      symTabs([
        { id: 'diag', label: '连通性诊断' },
        { id: 'speed', label: '局域网测速 (iPerf3)' },
        { id: 'terminal', label: 'Web 终端与端口镜像' },
      ], vs.tTab, (id) => { vs.tTab = id; syncTab(); })
    )]);
    for (const [id, pane] of Object.entries(panes)) {
      const active = vs.tTab === id;
      pane.hidden = !active;
      pane.style.display = active ? '' : 'none';
    }
  }
  syncTab();

  const node = st(navHost, diagPane, speedPane, termPane);
  node._sseBusy = () => runBsy || tBsy || outW.style.display !== 'none' || Boolean(msBusy?.());
  node._cleanup = () => {
    disposed = true;
    ++seq;
    msCleanup?.();
  };
  return node;
}

// ============================================================================
// Main View Export
// ============================================================================
export async function renderView(c, sub) {
  let act = sub, acc = 'portal';
  if (sub === 'access-pppoe' || sub === 'pppoe') { act = 'access'; acc = 'pppoe'; }
  else if (sub === 'portal') act = 'access';
  else if (sub === 'lan' || sub === 'routes' || sub === 'devices') act = 'dhcp';
  else if (sub === 'upnp' || sub === 'apps' || sub === 'socat') act = 'ddns';
  else if (sub === 'terminal' || sub === 'speedtest') act = 'tools';
  if (!SUBS.has(act)) act = 'dhcp';

  const defVs = {
    dhcpTab: 'leases', dTab: 'leases', dQ: '', nFam: 'all', rFam: 'ipv4',
    aTab: acc, ddTab: sub === 'socat' ? 'socat' : 'ddns', sTab: 'local', tTab: 'diag',
  };
  const vs = c?.viewState ? (c.viewState.svc ||= defVs) : defVs;
  const routeKey = `${sub}|${String(c?.store?.getState?.()?.route?.hash || loc().hash || '')}`;
  const qTab = getRouteTab(c);
  if (vs._routeKey !== routeKey) {
    vs._routeKey = routeKey;
    if (act === 'dhcp') {
      if (['leases', 'lan', 'routes'].includes(qTab)) vs.dhcpTab = qTab;
      else if (sub === 'lan' || sub === 'devices') vs.dhcpTab = 'lan';
      else if (sub === 'routes') vs.dhcpTab = 'routes';
      else vs.dhcpTab = 'leases';
    } else if (act === 'tools') {
      if (['diag', 'speed', 'terminal'].includes(qTab)) vs.tTab = qTab;
      else if (sub === 'speedtest') vs.tTab = 'speed';
      else if (sub === 'terminal') vs.tTab = 'terminal';
      else vs.tTab = 'diag';
    } else if (act === 'ddns') {
      if (sub === 'socat' || qTab === 'socat') vs.ddTab = 'socat';
      else if (sub === 'upnp' || qTab === 'ddns') vs.ddTab = 'ddns';
    } else if (act === 'access') {
      if (sub === 'access-pppoe' || sub === 'pppoe' || qTab === 'pppoe') vs.aTab = 'pppoe';
      else if (sub === 'portal' || qTab === 'portal') vs.aTab = 'portal';
    }
  }
  const host = st(), root = el('div', 'stack svc-desk', host);
  root._sseBusy = () => Boolean(host.firstChild?._sseBusy?.());
  let pG = 0;
  async function paint() {
    const g = ++pG;
    try {
      const n = act === 'dhcp' ? await renderDhcp(c, paint, vs) : act === 'dns' ? await renderDns(c, paint, vs)
        : act === 'access' ? await renderAccess(c, vs) : act === 'ddns' ? await renderDdns(c, paint, vs)
          : act === 'storage' ? await renderStorage(c, paint, vs) : await renderTools(c, paint, vs);
      if (g === pG) {
        host.firstChild?._cleanup?.();
        clearEl(host);
        host.appendChild(n);
      } else {
        n?._cleanup?.();
      }
    } catch (e) { if (g === pG) { clearEl(host); host.appendChild(errC('页面加载', e, paint)); } }
  }
  root._cleanup = () => {
    ++pG;
    host.firstChild?._cleanup?.();
  };
  await paint();
  return root;
}
