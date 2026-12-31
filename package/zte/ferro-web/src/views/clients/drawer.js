// SPDX-License-Identifier: GPL-2.0-only
// Client Detail Inspector Drawer: Identity, Rate/Conn Limits, Active Connections, App & Schedule Control

import {
  h,
  clearEl,
  patchChildren,
  copyText,
  fmtBytes,
  fmtDuration,
  fmtTimestamp,
  renderAlert as alrt,
  renderBadge as bdg,
  renderButton as btn,
  renderDataTable as tbl,
  renderField as fld,
  renderSignalBars,
  renderTabs as tabs,
} from '../../lib/ui-kit.js';
import {
  clientBand,
  clientStandard,
  hasSignal,
  isWifi,
  isWired,
  resolveBandMeta,
} from '../../lib/client-access.js';
import { openClientPolicy, setAppPolicyEnabled, deleteAppPolicy } from '../traffic/ikuai.js';
import {
  arr,
  nMac,
  lMac,
  okMac,
  errTxt,
  isRep,
  el,
  B,
  mkIn,
  rOps,
  dot,
  two,
  col,
  setAlrt,
  isMeshNode,
  isFttrNode,
  isLim,
  accLbl,
  cliAct,
  postGrp,
  cliIco,
  cliDot,
  isVip,
  mkAppIcon,
  fmtPair,
  fmtLive,
  accessHint,
  limBdg,
  schedWin,
  schedAct,
  appPolAct,
  confirmBtn,
  isHwCleared,
  clearLimit,
  runAct,
  swCol,
} from './helpers.js';
import {
  renderClientBar24,
  renderClientSparkline,
  renderMloLinkCard,
  renderOffloadBar,
} from './charts.js';
import {
  openLimitModal,
  openConnLimitModal,
  removeConnLimit,
  openScheduleModal,
  openScheduleMatrixModal,
} from './modals.js';

export function openClientDrawer(ctx, s, mac, initTab, onRef, onClose) {
  const tMac = nMac(mac);
  // Local to this drawer only. Live updates redraw telemetry, never the editors.
  const draft = {};
  const edit = (key, initial, ...opts) => {
    const input = mkIn(draft[key] ?? initial, ...opts);
    input.addEventListener('input', () => { draft[key] = input.value; });
    return input;
  };
  const afterSave = key => async () => { delete draft[key]; await refAll(); };
  let tab = initTab || 'info', closed = false, cf = 'all';
  let conns = { loading: false, loaded: false, error: null, complete: true, rows: [] };
  let hist = { loading: false, loaded: false, error: null, client: null, series: [], totalAll: 0 };
  const getC = () => s.clients.find((c) => c.mac === tMac) || s.lastByMac.get(tMac) || null;
  const repFn = () => isRep(ctx);
  const charts = el('div', 'cli-inspector-charts');
  const histHost = el('div');
  const hHost = el('div'), tHost = el('div'), mHost = el('div'), bHost = el('div', 'stack');
  const note = (tone, t, m) => setAlrt(mHost, tone, t, m);
  const refAll = async () => { await onRef(); if (!closed) { paintH(); paintP(); } };
  const dAct = (fn, okT, errT, elBtn, tone = 'ok', subT = '', key) => runAct(ctx, fn, okT, async () => { note(tone, okT, subT); await afterSave(key)(); }, elBtn, (e) => note('danger', errT, errTxt(e)));
  const cp = (v) => btn(v, 'btn-ghost btn-sm mono', () => copyText(ctx, v, `已复制 ${v}`));

  function paintHist() {
    if (closed) return;
    const headRow = el('div', 'spread',
      el('div', 'row', el('strong', 't-sub', '流量趋势（24 小时）'), bdg('muted', hist.series.length ? '分时统计' : '累计口径')),
      B('全网统计 →', 'btn-sm btn-ghost', () => { ctx.store.closeDrawer(); ctx.store.navigate('traffic/history'); })
    );
    if (hist.loading && !hist.loaded) {
      patchChildren(histHost, [el('div', 'soft-panel stack', headRow, el('div', 'hint', '正在读取 24 小时流量统计…'))]);
      return;
    }
    if (hist.error) {
      patchChildren(histHost, [el('div', 'soft-panel stack', headRow, alrt('warn', '读取流量趋势失败', hist.error), rOps(B('重试', 'btn-sm', loadHist)))]);
      return;
    }
    if (hist.series.length && hist.series.some((b) => (+b?.rx_bytes || 0) > 0 || (+b?.tx_bytes || 0) > 0)) {
      const rxSum = hist.series.reduce((acc, b) => acc + Math.max(0, +b?.rx_bytes || 0), 0);
      const txSum = hist.series.reduce((acc, b) => acc + Math.max(0, +b?.tx_bytes || 0), 0);
      patchChildren(histHost, [el('div', 'soft-panel stack',
        headRow,
        el('div', 'ferro-hbar-legend',
          h('span', { class: 'ferro-hbar-leg-item' }, h('i', { class: 'ferro-hbar-dot is-rx' }), '下行'),
          h('span', { class: 'ferro-hbar-leg-item' }, h('i', { class: 'ferro-hbar-dot is-tx' }), '上行')
        ),
        renderClientBar24(hist.series, `24 小时合计 ${fmtBytes(rxSum + txSum)} · ↓ ${fmtBytes(rxSum)} · ↑ ${fmtBytes(txSum)}`)
      )]);
      return;
    }
    const cli = hist.client;
    const rx = Math.max(0, +(cli?.rx_bytes || 0));
    const tx = Math.max(0, +(cli?.tx_bytes || 0));
    const tot = rx + tx;
    if (cli && tot > 0) {
      const txPct = Math.min(100, (tx / tot) * 100);
      const rxPct = Math.max(0, 100 - txPct);
      const share = hist.totalAll > 0 ? ` · 占全网 ${((tot / hist.totalAll) * 100).toFixed(1)}%` : '';
      patchChildren(histHost, [el('div', 'soft-panel stack',
        headRow,
        el('div', 'grid-3',
          el('div', 'metric-cell', el('span', 't-caption t-muted', '累计下载'), el('strong', 'mono t-body', fmtBytes(rx))),
          el('div', 'metric-cell', el('span', 't-caption t-muted', '累计上传'), el('strong', 'mono t-body', fmtBytes(tx))),
          el('div', 'metric-cell', el('span', 't-caption t-muted', '累计合计'), el('strong', 'mono t-body', fmtBytes(tot)))
        ),
        h('div', { class: 'ferro-hbar-track', title: `下载 ${fmtBytes(rx)} / 上传 ${fmtBytes(tx)}${share}` },
          rxPct > 0 ? h('span', { class: 'ferro-hbar-rx', style: { width: `${rxPct.toFixed(1)}%` } }) : null,
          txPct > 0 ? h('span', { class: 'ferro-hbar-tx', style: { width: `${txPct.toFixed(1)}%` } }) : null
        ),
        el('div', 'hint', `暂无分时统计数据${share}${cli.last_seen ? ` · 最近活跃 ${fmtTimestamp(cli.last_seen)}` : ''}`)
      )]);
      return;
    }
    patchChildren(histHost, [el('div', 'soft-panel stack', headRow, el('div', 'empty-box', '暂无分时统计数据'))]);
  }

  async function loadHist() {
    if (closed || hist.loading) return;
    hist = { ...hist, loading: true, error: null };
    paintHist();
    try {
      const res = await ctx.api.get('/api/traffic/history?range=24h');
      if (closed) return;
      const c = getC();
      const cIp = String(c?.ip || '').trim();
      const list = arr(res?.clients);
      const totalAll = list.reduce((acc, x) => acc + Math.max(0, +x?.rx_bytes || 0) + Math.max(0, +x?.tx_bytes || 0), 0);
      const matched = list.find((x) => nMac(x?.mac) === tMac)
        || (cIp ? list.find((x) => String(x?.ip || '').trim() === cIp) : null)
        || null;
      const rawSeries = arr(
        matched?.series
        || matched?.hourly
        || matched?.buckets
        || res?.client_series?.[tMac]
        || res?.client_series?.[lMac(tMac)]
      );
      hist = { loading: false, loaded: true, error: null, client: matched, series: rawSeries, totalAll };
    } catch (err) {
      if (closed) return;
      hist = { loading: false, loaded: true, error: errTxt(err), client: null, series: [], totalAll: 0 };
    }
    paintHist();
  }

  function paintH() {
    const c = getC();
    if (!c) { patchChildren(hHost, []); patchChildren(charts, []); return; }
    const ov = ctx.store?.getState?.()?.overview || {};
    const bm = resolveBandMeta(c, ov);
    const hint = [bm.band && bm.protocol, accessHint(c, ov)].filter(Boolean).join(' · ');
    patchChildren(hHost, [el('div', 'stack cli-inspector-summary',
      el('div', 'spread',
        el('div', 'row',
          cliIco(c),
          el('div', 0, el('div', 'row', cliDot(c), el('strong', 0, c.display_name), isVip(c) ? bdg('warn', 'VIP') : null, c.static_bound ? bdg('info', '静态') : null), el('div', 'row', c.ip ? cp(c.ip) : el('span', 'mono hint', '--'), cp(c.mac)))
        ),
        el('div', 'row', c.blocked ? bdg('danger', '已拉黑') : bdg(c.online === false ? 'muted' : 'ok', c.online === false ? '离线' : '在线'), limBdg(c))
      ),
      el('div', 'cli-drw-kpis',
        el('div', 'metric-cell', el('span', 't-micro t-muted', '接入频段'), el('strong', 't-sub', c.online === false ? accLbl(c) : bm.pillText), hint ? el('div', 'mono t-micro t-muted', hint) : null),
        el('div', 'metric-cell', el('span', 't-micro t-muted', '实时流量'), el('strong', 'mono t-sub', fmtLive(c)), hasSignal(c) ? el('div', 'row', renderSignalBars(c.signal_dbm)) : null),
        el('div', 'metric-cell', el('span', 't-micro t-muted', '连接 / 加速'), el('strong', 'mono t-sub', `${c.active_conns || 0} / ${c.hw_offload_conns || 0}`), c.conn_limit_rule ? el('div', 'mono t-micro t-muted', `上限 ${c.conn_limit_rule.max_conns}`) : null)
      )
    )]);
    patchChildren(charts, [el('div', 'stack',
      renderMloLinkCard(ctx, c),
      renderClientSparkline(s.rateHist?.get(c.mac), c),
      renderOffloadBar(c)
    )]);
  }

  const paintT = () => {
    patchChildren(tHost, [tabs([['info', '概览与备注'], ['limit', '限速与连接'], ['conns', '活跃连接'], ['control', '应用与时段管控']].map(([id, label]) => ({ id, label })), tab, (id) => { tab = id; note(); paintT(); paintP(); })]);
  };

  const setConns = (p) => { conns = { ...conns, ...p }; if (!closed && tab === 'conns') paintP(); };
  async function loadConns() {
    const ip = String(getC()?.ip || '').trim();
    setConns({ loading: true, error: null });
    if (!ip) return setConns({ loading: false, loaded: true, complete: true, rows: [] });
    try {
      const r = await ctx.api.get(`/api/overview/connections?limit=512&ip=${encodeURIComponent(ip)}`);
      setConns({ loading: false, loaded: true, complete: r?.complete !== false, rows: arr(r?.connections).filter((x) => x.src === ip || x.dst === ip || x.reply_src === ip || x.reply_dst === ip) });
    } catch (err) { setConns({ loading: false, loaded: true, error: errTxt(err), rows: [] }); }
  }

  function paintP() {
    clearEl(bHost);
    const c = getC(), rep = repFn();
    if (!c) return bHost.appendChild(alrt('warn', '未找到终端记录'));
    if (rep) bHost.appendChild(alrt('warn', '只读回放模式', '修改已锁定'));

    if (tab === 'info') {
      const nIn = edit('nickname', c.nickname || '', rep, '支持中文，留空恢复主机名', { class: 'input' });
      const sNick = B('保存昵称', 'btn-primary', () => { const v = nIn.value.trim(); dAct(() => postGrp(ctx, { action: 'set_note', mac: lMac(c.mac), name: v, note: v }), v ? '备注已保存' : '已恢复主机名', '保存失败', sNick, 'ok', '不影响 DHCP/DNS', 'nickname'); }, rep);
      const bindLabel = c.static_bound ? '更新静态 IP' : '绑定静态 IP';
      const bind = B(bindLabel, '', async () => {
        if (bind.disabled || repFn()) return;
        const active = () => !closed && tab === 'info' && bind.isConnected !== false && !ctx.store.getState().modal?.open;
        bind.disabled = true;
        bind.textContent = '读取绑定…';
        try {
          const { openClientBinding } = await import('../services/index.js');
          await openClientBinding(ctx, c, { draft, onDone: afterSave('lease'), active });
        } catch (e) {
          if (active()) note('danger', '读取 DHCP 绑定失败', errTxt(e));
        } finally {
          bind.disabled = repFn();
          bind.textContent = bindLabel;
        }
      }, rep || !okMac(c.mac));

      const grpEl = s.groups.length
        ? el('div', 'row', ...s.groups.map((g) => {
            const has = g.members.includes(c.mac);
            const p = h('button', { type: 'button', class: `scenario-pill${has ? ' active' : ''}`, disabled: rep, onClick: () => dAct(() => postGrp(ctx, { action: 'save', id: g.id, name: g.name, note: g.note || '', members: has ? g.members.filter((m) => m !== c.mac) : [...new Set([...g.members, c.mac])] }), `${has ? '已移出' : '已加入'}「${g.name}」`, '更新失败', p) }, has ? `${g.name} (已加入)` : `+ ${g.name}`);
            return p;
          }))
        : el('div', 'spread', el('span', 'hint', '暂无分组'), B('创建分组 →', 'btn-sm btn-ghost', () => { ctx.store.closeDrawer(); ctx.store.navigate('clients/policy'); }));

      const srcLbl = { custom: '自定义备注', mdns: 'mDNS / Bonjour', ssdp: 'UPnP / SSDP', dhcp: 'DHCP 主机名', netbios: 'NetBIOS', dhcp_fp: 'DHCP 指纹', oui: '厂商识别' }[c.name_source] || c.name_source || '';
      const cleanPort = c.online !== false && c.port_label && String(c.port_label).toLowerCase() !== 'br-lan' ? c.port_label : '';
      const cleanIface = c.online === false ? '暂无连接' : (c.interface && String(c.interface).toLowerCase() !== 'br-lan' ? c.interface : '--');
      const kvs = [
        ['DHCP 主机名', c.dhcp_hostname || c.raw_hostname || '--', 1],
        ['接入接口', cleanIface, 1],
        ...(c.vendor || c.device_model ? [['厂商 / 型号', [c.vendor, c.device_model].filter(Boolean).join(' · '), 0]] : []),
        ...(c.os_hint ? [['系统类型', c.os_hint, 0]] : []),
        ...(srcLbl ? [['识别来源', `${srcLbl}${c.randomized_mac ? ' · 随机 MAC' : ''}`, 0]] : (c.randomized_mac ? [['MAC 类型', '随机隐私 MAC', 0]] : [])),
        ...(isMeshNode(c) ? [['节点类型', isFttrNode(c) ? 'FTTR 从光猫' : 'Mesh 子节点', 0]] : []),
        ...(cleanPort ? [['端口 / 链路', cleanPort, 1]] : []),
        ...(clientBand(c) ? [[c.online === false ? '上次频段' : '频段', clientBand(c), 1]] : []),
        ...(clientStandard(c) ? [[c.online === false ? '上次无线协议' : '无线协议', clientStandard(c), 1]] : []),
        ...(c.via_mesh && c.mesh_node ? [['所属 Mesh 节点', c.mesh_node, 1]] : []),
        ['无线信号', c.online === false ? '已离线' : hasSignal(c) ? `${c.signal_dbm} dBm${c.noise_dbm != null ? ` · 底噪 ${c.noise_dbm} dBm` : ''}${c.snr != null ? ` · SNR ${c.snr} dB` : ''}` : isWifi(c) ? '已关联' : isWired(c) ? '有线直连' : '--', 0],
        ['限速槽位', c.hw_slot_index != null ? `#${c.hw_slot_index}` : isLim(c) ? '待同步' : '未占用', 1],
        ['租约剩余', c.lease_expiry > 0 ? fmtDuration(Math.max(0, c.lease_expiry - Math.floor(Date.now() / 1000))) : '--', 1],
      ];
      bHost.appendChild(el('div', 'stack',
        fld('设备备注昵称', el('div', 'input-action-row', nIn, sNick)),
        fld('DHCP 静态 IP 绑定', el('div', 'spread',
          el('span', 'mono', c.static_bound ? c.static_ip || '已固定' : c.static_bound === false ? '未固定' : '待确认'), bind)),
        fld('所属终端分组', grpEl),
        el('div', 'stack soft-panel',
          el('strong', 't-sub', '链路与网络信息'),
          el('dl', 'kv-list', ...kvs.flatMap(([k, v, m]) => [el('dt', 0, k), el('dd', m ? 'mono' : 0, v)])))
      ));
      return;
    }

    if (tab === 'limit') {
      const lim = isLim(c);
      const apBtn = B(lim ? '编辑限速' : '设置限速', 'btn-primary',
        () => openLimitModal(ctx, s.clients, c, afterSave('rate'), { draft }), rep);
      const clrBtn = lim ? B('解除限速', 'btn-danger', () => runAct(ctx, () => clearLimit(ctx, c.mac), null, async (r) => {
        const hw = isHwCleared(r), msg = hw ? '已解除限速' : '限速已移除（硬件待同步）';
        ctx.store.toast(msg, hw ? 'ok' : 'warn');
        note(hw ? 'ok' : 'warn', msg);
        await afterSave('rate')();
      }, clrBtn, (e) => note('danger', '解除失败', errTxt(e))), rep) : null;
      const cl = c.conn_limit_rule || s.connLimits.find(r => r.enabled === false &&
        (r.mac ? nMac(r.mac) === c.mac : c.ip && r.ip === c.ip));
      const connBadge = !cl ? bdg('muted', '未限制') : cl.enabled === false
        ? bdg('muted', `已停用 · ${cl.max_conns}`) : bdg(s.kmodReady ? 'ok' : 'warn', `上限 ${cl.max_conns}`);
      const sCl = B(cl ? '编辑上限' : '设置上限', '',
        () => openConnLimitModal(ctx, s.clients, cl, afterSave('conn'), c, draft), rep);
      const dCl = cl ? B('取消限制', 'btn-danger btn-sm',
        () => removeConnLimit(ctx, cl.id, afterSave('conn'), dCl), rep) : null;
      const slots = s.hasLimits ? `已用 ${s.limitsUsed}/${s.limitsMax} 槽位` : '槽位待确认';
      const rate = c.limit_error ? `限速异常 (${c.limit_error})` : lim
        ? `${c.hw_slot_index != null ? '槽位 #' + c.hw_slot_index : '已限速'} · ${fmtPair(c.upload_bit_s, c.download_bit_s)}`
        : `未限速 · ${slots}`;
      bHost.appendChild(el('div', 'stack',
        el('div', 'stack soft-panel',
          el('div', 'spread', el('strong', 0, '单机硬件限速'),
            bdg(c.limit_error ? 'danger' : lim && c.limit_programmed === false ? 'warn' : 'info', rate)),
          rOps(clrBtn, apBtn)),
        el('div', 'stack soft-panel',
          el('div', 'spread', el('strong', 0, '单机最大连接数限制'), connBadge),
          rOps(dCl, sCl))
      ));
      return;
    }

    if (tab === 'conns') {
      if (!conns.loaded && !conns.loading) loadConns();
      if (conns.loading) return bHost.appendChild(el('div', 'empty-box', '加载中…'));
      if (conns.error) return bHost.appendChild(el('div', 'stack', alrt('danger', '加载失败', conns.error), rOps(B('重试', 'btn-sm', loadConns))));
      const hw = conns.rows.filter((r) => r.hw_offload).length;
      const list = conns.rows.filter((r) => (cf === 'hw' ? r.hw_offload : cf === 'sw' ? !r.hw_offload : true)), shown = list.slice(0, 80);
      bHost.appendChild(el('div', 'stack',
        el('div', 'spread', tabs([{ id: 'all', label: `全部 (${conns.rows.length})` }, { id: 'hw', label: `硬件加速 (${hw})` }, { id: 'sw', label: `常规 (${conns.rows.length - hw})` }], cf, (id) => { cf = id; paintP(); }), null),
        !conns.complete || list.length > 80 ? alrt('info', `展示前 ${shown.length} 条${list.length > 80 ? ` / ${list.length}` : ''}`) : null,
        tbl([
          col('proto', '协议', (r) => el('div', 'row', dot(r.hw_offload ? 'ok' : r.sw_offload ? 'info' : ''), el('span', 'mono', String(r.proto || '--').toUpperCase()))),
          col('dst', '对端服务', (r) => { const out = r.src === c.ip, ip = out ? r.dst : r.src, rp = out ? r.dport : r.sport, lp = out ? r.sport : r.dport; return two(`${ip || '--'}${rp ? `:${rp}` : ''}`, lp ? `本地端口 :${lp}` : ''); }),
          col('bytes', '流量', (r) => fmtBytes(r.bytes), { mono: true, align: 'right' }),
        ], shown, c.ip ? `暂无 ${c.ip} 活跃连接` : '暂无 IP')
      ));
      return;
    }

    const blk = Boolean(c.blocked);
    const appNameMap = new Map([...s.builtinApps, ...s.customApps].map(a => [String(a.id), a.name]));
    const devApps = arr(c.app_policies);
    const globApps = arr(c.global_app_policies);
    const blkBtn = confirmBtn(blk ? '解除拉黑' : '拉黑该设备', blk ? '确认恢复?' : '确认断网?', () => dAct(() => cliAct(ctx, c.mac, { action: blk ? 'unblock' : 'block' }), blk ? '已解除拉黑' : '已加入黑名单', '操作失败', null, blk ? 'ok' : 'warn'), repFn, `btn ${blk ? 'btn-primary' : 'btn-danger'}`);
    bHost.appendChild(el('div', 'stack',
      el('div', 'stack',
        el('div', 'spread', el('strong', 0, `应用管控 (${devApps.length})`), B('+ 多选添加应用', 'btn-sm btn-primary', () => openClientPolicy(ctx, s, c, rep, refAll), rep)),
        tbl([
          col('app', '应用', (r) => {
            const nm = r.app_name || appNameMap.get(String(r.app_id)) || String(r.app_id || '--');
            return el('div', 'row app-tbl-cell', mkAppIcon(nm, 0, 22), two(nm, String(r.app_id || '')));
          }),
          col('act', '动作', appPolAct),
          col('en', '启用', (r) => {
            const nm = r.app_name || appNameMap.get(String(r.app_id)) || String(r.app_id || '');
            return swCol(r.enabled !== false, rep, chk => setAppPolicyEnabled(ctx, { ...r, app_name: nm, target_mac: lMac(c.mac) }, chk, refAll), null);
          }),
          col('ops', '操作', (r) => B('删除', 'btn-sm btn-danger', () => deleteAppPolicy(ctx, r.id, refAll), rep), { align: 'right' }),
        ], devApps, '暂无专属应用规则，点击「+ 多选添加应用」批量管控'),
        globApps.length
          ? el('div', 'spread soft-panel',
            el('span', 't-caption t-muted', `另有 ${globApps.length} 条全网应用策略同时作用于本终端`),
            B('应用策略 →', 'btn-sm btn-ghost', () => { ctx.store.closeDrawer(); ctx.store.navigate('traffic/apps'); }))
          : null
      ),
      alrt(blk ? 'danger' : 'ok', blk ? '当前已拉黑（禁止上网）' : '当前正常上网', blk ? '点击解除拉黑恢复上网' : '二次确认，勿拉黑本机'),
      rOps(blkBtn),
      el('div', 'stack',
        el('div', 'spread', el('strong', 0, `关联时段规则 (${c.schedules.length})`), B('+ 定时管控', 'btn-sm', () => openScheduleModal(ctx, s.clients, s.groups, null, refAll, c), rep)),
        tbl([
          col('name', '规则', (r) => el('strong', 0, r.name || '--')),
          col('win', '时段', schedWin),
          col('act', '动作', schedAct),
          col('ops', '预览', (r) => B('7×24 矩阵', 'btn-sm', () => openScheduleMatrixModal(ctx, r, c.display_name || c.mac)), { align: 'right' }),
        ], c.schedules, '暂无时段规则')
      )
    ));
  }

  paintH(); paintT(); paintP(); loadHist();
  const c0 = getC();
  ctx.store.openDrawer(c0?.display_name || tMac, el('div', 'stack cli-inspector', hHost, tHost, mHost, bHost, charts, histHost), { subtitle: `${c0?.ip || '--'} · ${tMac}`, wide: true, onClose: () => { closed = true; onClose?.(); } });
  return { refreshH: () => { if (!closed) paintH(); }, refreshMode: () => { if (!closed) { paintH(); paintP(); } } };
}
