// SPDX-License-Identifier: GPL-2.0-only
// Interactive optical/network topology card, node diagnostic modals, and health audit modal.

import {
  clearEl, patchChildren, ponInfo, copyText, fmtBytes, fmtBitRate, fmtDuration,
  renderAlert, renderBadge, renderCard,
} from '../../lib/ui-kit.js';
import { isWifi, isWired } from '../../lib/client-access.js';
import { createCircuitPanel } from '../../lib/workbench.js';
import { svgEl as sEl } from '../../lib/dom.js';
import { renderBrandLogoSvg, renderTopoNodeSvg, renderTopoBadgeSvg } from '../../lib/icons.js';
import { renderBespokeSvg } from '../../lib/bespoke-svgs.js';
import { overviewLink, PON_STAGE_META, wanRates } from './link.js';
import { fanout } from './gateway.js';
import {
  overviewCache,
  pickPrimaryWanSnapshot,
  el, btn, clamp, probeRtt, fmtDbm, fmtCompactAddr, fmtCount,
  txt, cls, vis, kvDl, modalFooter, modalHero,
  deriveWifiStatus, diagnosePonStage, extractSys,
} from './helpers.js';

export function openHealthAuditModal(ctx, ov, clients, verdict) {
  const m = extractSys(ov), home = m.home, pon = home.pon || {}, wan = home.wan || {}, wf = deriveWifiStatus(ov);
  const pi = ponInfo(pon), diag = diagnosePonStage(pon, pi), link = overviewLink(home, verdict);
  const { up: netUp, iface: wIf, wired: isPhys } = link;
  const rx = pon.rx_dbm != null && !Number.isNaN(+pon.rx_dbm) ? +pon.rx_dbm : null;
  const rtt = probeRtt(wan.rtt_ms);
  const on = Array.isArray(clients) ? clients.filter((c) => c && c.online !== false) : [];
  const wc = on.length ? on.filter(isWifi).length : +(home.clients?.wireless ?? m.npu.wifi?.stas ?? 0);

  const items = [];
  const push = (title, score, max, tone, status, detail, route) => items.push({ title, score, max, tone, status, detail, route });

  if (diag.online) {
    if (rx != null && rx >= -24 && rx <= -8) push('光路光衰余量', 15, 15, 'ok', '充沛', `${pi.short} ${pi.stateTag} · RX ${fmtDbm(rx)}`, 'wan/pon');
    else if (rx != null && rx >= -27 && rx <= -6) push('光路光衰余量', 9, 15, 'warn', '临界', `${pi.short} ${pi.stateTag} · RX ${fmtDbm(rx)}`, 'wan/pon');
    else if (rx == null) push('光路光衰余量', 12, 15, 'info', '在线', `${pi.short} ${pi.stateTag} · 光功率未采集`, 'wan/pon');
    else push('光路光衰余量', 4, 15, 'danger', '告警', `RX ${fmtDbm(rx)} 超出建议区间 (-24 ~ -8 dBm)`, 'wan/pon');
  } else if (isPhys && netUp) {
    push('上联物理链路', 15, 15, 'ok', '在线', `以太网 WAN (${wIf.toUpperCase()}) 正常上联`, 'wan/interfaces');
  } else if (diag.tone === 'muted') {
    push('光路注册', 0, 15, 'muted', diag.title, diag.reason, 'wan/pon');
  } else {
    push('光路光衰余量', 0, 15, diag.tone, '未注册', `${pi.short} ${pon.state || '等待注册'}`, 'wan/pon');
  }

  if (m.hasFt) {
    const sc = Math.round((m.ftPct / 100) * 20);
    push('NPU 转发硬解率', sc, 20, m.ftPct >= 80 ? 'ok' : m.ftPct >= 40 ? 'warn' : 'danger', `${m.ftPct}%`, `转发硬解 ${m.ftHw}/${m.ftTot} · 硬件流 ${m.ddrF} · ZCAM ${m.zcC && m.zcU != null ? m.zcU + '/' + m.zcC : '--'}`, 'lab/hwdiag');
  } else if (m.l2Active) {
    push('NPU 转发硬解率', 20, 20, 'ok', 'L2 直通', `L2 硬件桥已激活 (${m.l2brPonBridges})`, 'lab/hwdiag');
  } else if (m.hwF > 0) {
    const pct = m.hwR.pct ?? 0;
    push('NPU 转发硬解率', Math.round((pct / 100) * 20), 20, pct >= 70 ? 'ok' : 'warn', `${pct}%`, `硬解 ${m.hwR.text} · 硬件流 ${m.ddrF}`, 'lab/hwdiag');
  } else if (m.ctTot === 0) {
    push('NPU 转发硬解率', 16, 20, 'info', '空闲', '当前无活跃转发连接，NPU 待命', 'lab/hwdiag');
  } else {
    push('NPU 转发硬解率', 0, 20, 'danger', '未命中', `${m.hwR.text} · 活跃连接 ${m.ctTot} 条`, 'lab/hwdiag');
  }

  if (m.woe.active) {
    push('WOE Wi-Fi 7 引擎', m.woe.errors === 0 ? 15 : 7, 15, m.woe.errors === 0 ? 'ok' : 'warn', m.woe.errors === 0 ? '零错误' : `${m.woe.errors} 错`, `${m.woe.stas} STA 硬件无线加速`, 'lab/hwdiag');
  } else {
    push('WOE Wi-Fi 7 引擎', 11, 15, 'muted', '待激活', '当前无线经 CPU 或无无线流量', 'lab/hwdiag');
  }

  if (m.sec.present && m.sec.hwErrors > 0) {
    push('BTTL SEC 硬解加密', 3, 10, 'danger', `${m.sec.hwErrors} 错`, `硬件加解密累计错误 ${m.sec.hwErrors}`, 'security/vpn');
  } else if (m.sec.present && m.sec.active) {
    push('BTTL SEC 硬解加密', 10, 10, 'ok', '加速中', `已硬解 ${fmtCount(m.sec.hwPackets)} 包 · 0 错`, 'security/vpn');
  } else if (m.sec.present) {
    push('BTTL SEC 硬解加密', 10, 10, 'info', '待命', 'BTTL SEC 密码引擎就绪待命', 'security/vpn');
  } else {
    push('BTTL SEC 硬解加密', 8, 10, 'muted', '未启用', '未检测到 SEC 隧道负载', 'security/proxy');
  }

  if (wf.degraded) {
    push('Wi-Fi 7 MLO 与无线', 5, 15, 'warn', wf.badge, wf.reason || wf.detail, 'wireless/radios');
  } else if (wf.wifi7.active) {
    push('Wi-Fi 7 MLO 与无线', 15, 15, 'ok', 'MLO 在线', `${wf.detail} · 无线终端 ${wc} 台`, 'wireless/radios');
  } else if (wf.tone === 'ok') {
    push('Wi-Fi 7 MLO 与无线', 13, 15, 'ok', wf.badge, `${wf.detail} · 无线终端 ${wc} 台`, 'wireless/radios');
  } else {
    push('Wi-Fi 7 MLO 与无线', 10, 15, 'muted', wf.badge, wf.detail, 'wireless/radios');
  }

  if (netUp && link.tone === 'warn') {
    push('外网连通与延迟', Math.round(15 * verdict.online / verdict.total), 15, link.tone, link.label, link.detail, 'wan/multiwan');
  } else if (!netUp || link.bridge) {
    push('外网连通与延迟', netUp ? 15 : 0, 15, link.tone, link.label, link.detail, 'wan/multiwan');
  } else if (rtt != null && rtt < 30) {
    push('外网连通与延迟', 15, 15, 'ok', `${rtt.toFixed(1)} ms`, `已联网 · ${wIf || 'WAN'} 延迟极佳`, 'wan/multiwan');
  } else if (rtt != null && rtt < 80) {
    push('外网连通与延迟', 12, 15, 'ok', `${rtt.toFixed(1)} ms`, `已联网 · ${wIf || 'WAN'} 延迟良好`, 'wan/multiwan');
  } else if (rtt != null) {
    push('外网连通与延迟', 8, 15, 'warn', `${rtt.toFixed(1)} ms`, '已联网 · 延迟偏高', 'wan/multiwan');
  } else {
    push('外网连通与延迟', 13, 15, 'ok', '已联网', `${wIf || 'WAN'} 连通正常`, 'wan/multiwan');
  }

  const f6 = m.ferro6 || {};
  const fPure = f6.pure_rust_tx !== false;
  push('配置安全回滚保护', fPure ? 10 : 8, 10, 'ok', '已开启', '网络变更未确认时自动恢复', 'system/ledger');

  const total = items.reduce((acc, it) => acc + it.score, 0);
  const [grade, gTone, ringCol] = verdict?.total > 1 && link.tone !== 'ok' ? [link.label, link.tone, 'var(--amber)'] : total >= 90 ? ['全链路极佳', 'ok', 'var(--green-dot)']
    : total >= 75 ? ['运行良好', 'info', 'var(--blue)']
    : total >= 55 ? ['建议关注', 'warn', 'var(--amber-dot)']
    : ['存在异常', 'danger', 'var(--red-dot)'];

  const ring = sEl('svg', { class: 'score-ring', viewBox: '0 0 100 100', 'aria-hidden': 'true' },
    sEl('circle', { cx: 50, cy: 50, r: 42, fill: 'none', stroke: 'var(--line)', 'stroke-width': 7 }),
    sEl('circle', {
      cx: 50, cy: 50, r: 42, fill: 'none', stroke: ringCol, 'stroke-width': 7, 'stroke-linecap': 'round',
      pathLength: 100, 'stroke-dasharray': `${total} 100`, transform: 'rotate(-90 50 50)', class: 'score-arc',
    }),
    (() => { const t = sEl('text', { x: 50, y: 54, fill: 'var(--ink)' }); t.textContent = String(total); return t; })(),
    (() => { const t = sEl('text', { x: 50, y: 70, fill: 'var(--muted)' }); t.textContent = '/ 100'; return t; })()
  );

  const body = el('div', 'stack',
    el('div', 'health-audit-hero',
      ring,
      el('div', 'stack',
        el('div', 'row', el('strong', 't-title', grade), renderBadge(gTone, `${total} 分`)),
        el('div', 'hint', '综合当前光路收光、硬件转发引擎、无线加速、硬件加密、Wi-Fi 7 MLO 与外网延迟实时评估。')
      )
    ),
    el('div', 'health-audit-list', ...items.map((it) => el('div', 'health-audit-row',
      el('div', 'ha-main',
        el('div', 'row', el('span', `status-dot is-${it.tone}`), el('b', null, it.title), renderBadge(it.tone, it.status)),
        el('div', 'hint mono', it.detail)
      ),
      el('div', 'ha-right',
        el('span', 'mono ha-pts', `${it.score}/${it.max}`),
        btn('btn btn-sm btn-ghost', '前往 →', () => { ctx.store.closeModal(); ctx.store.navigate(it.route); })
      )
    )))
  );

  ctx.store.openModal('全链路健康体检', body, modalFooter(ctx, ['lab/hwdiag', '硬件引擎诊断 →', false], ['system/ledger', '配置记录 →', true]));
}

export function openNodeModal(ctx, kind, ov, verdict, wanIfaces = overviewCache.wanIfaces) {
  const m = extractSys(ov), home = m.home, pon = home.pon || {}, wan = home.wan || {}, wf = deriveWifiStatus(ov);
  const pi = ponInfo(pon), diag = diagnosePonStage(pon, pi);
  const link = overviewLink(home, verdict);
  let title, body, links;
  if (kind === 'internet') {
    const rates = wanRates(ov);
    const wanSnap = pickPrimaryWanSnapshot(wanIfaces, ov);
    const wanIp = wanSnap.ipv4 || wan.ipv4 || wan.ip || home.internet?.ip || '';
    const wanIp6 = wanSnap.ipv6Addr || '';
    const wanIp6Pd = wanSnap.ipv6Prefix || '';
    const protoTxt = link.type;
    const probeMs = probeRtt(wan.rtt_ms);
    title = '互联网与宽带拨号诊断';
    links = [['wan/interfaces', '拨号与接口设置 →', true], ['wan/multiwan', '多线设置 →', false], ['traffic/history', '流量统计 →', false]];
    body = el('div', 'stack',
      renderAlert(link.tone === 'muted' ? 'info' : link.tone, link.label, link.detail),
      kvDl([
        ['连接状态', link.label + ' · ' + protoTxt, 1],
        ['承载接口', link.iface || '--', 1],
        ['出口 IPv4', wanIp || (home.internet?.bridge_mode ? '桥接透传（由下级路由拨号）' : '--'), 1],
        ...(wanIp6 ? [['出口 IPv6', wanIp6, 1]] : []),
        ...(wanIp6Pd ? [['IPv6 PD 前缀', wanIp6Pd, 1]] : []),
        ['实时吞吐', '↓ ' + fmtBitRate(rates.down) + ' / ↑ ' + fmtBitRate(rates.up), 1],
        ['累计流量', `${fmtBytes(wan.rx_bytes)} / ${fmtBytes(wan.tx_bytes)}`, 1],
        ['外网探测', probeMs != null ? `${probeMs.toFixed(1)} ms` : '—', 1],
        ['默认路由', wan.default_route === true ? '已就绪' : wan.default_route === false ? '无' : '--'],
      ]));
  } else if (kind === 'pon') {
    title = pi.label + ' 光路与注册状态';
    links = [['wan/pon', '光模块与认证设置 →', true], ['wan/interfaces', '管理接口 →', false]];
    const stepper = el('div', 'pon-stage-stepper', ...PON_STAGE_META.slice(0, 5).map((st) => {
      const done = diag.online || (diag.stageNum > st.num && diag.stageNum <= 5);
      const isCur = !diag.online && diag.stageNum === st.num;
      const clsName = done ? 'pon-stage-step is-done'
        : isCur ? `pon-stage-step ${diag.tone === 'danger' ? 'is-fault' : 'is-warn'}`
        : 'pon-stage-step';
      return el('div', clsName, el('strong', 'mono', st.code), el('span', null, st.label));
    }));
    body = el('div', 'stack',
      renderAlert(diag.tone, `${pi.label} · ${diag.title}`, diag.reason),
      pi.isEpon ? null : stepper,
      kvDl([
        ['当前注册阶段', `${diag.title}${pon.state ? ` (${pon.state})` : ''}`, 1],
        ['收光功率 RX', `${fmtDbm(pon.rx_dbm)} · ${diag.rxHealth.label}（正常参考 -8 ~ -24 dBm）`, 1],
        ['发光功率 TX', fmtDbm(pon.tx_dbm), 1],
        ['偏流 / 温度', `${pon.bias_ma != null ? `${(+pon.bias_ma).toFixed(2)} mA` : '--'} · ${pon.temp_c != null ? `${(+pon.temp_c).toFixed(1)} °C` : '--'}`, 1],
        ['局端 OLT / ONU', `${pon.olt_vendor || '--'} / ${pon.onu_id || '--'}`, 1],
      ]));
  } else if (kind === 'wifi') {
    const rf = (v) => (v === true ? '运行中' : v === false ? '未开启' : '未采集');
    title = '无线与 Wi-Fi 7 MLO 诊断'; links = [['wireless/radios', '无线设置 →', true], ['clients/list', '在线终端 →', false]];
    body = el('div', 'stack', wf.degraded ? renderAlert('warn', wf.badge, wf.reason) : null, kvDl([
      ['运行状态', `${wf.badge} · ${wf.detail}`],
      ['Wi-Fi 7 MLO', wf.wifi7.configured ? (wf.wifi7.active ? `在线 (${wf.wifi7.ssid || '已开启'})` : `异常 (${wf.wifi7.links ?? 0}/2)`) : '双频独立模式'],
      ['2.4G / 5G 射频', `${rf(wf.up24)} / ${rf(wf.up5)}`],
      ['信道与频宽', wf.info.join(' · ') || '未采集', 1],
    ]));
  } else {
    const model = home.device?.model || ov?.board_id || '光猫';
    const fVer = m.ferro6?.version || '';
    title = `${model} 硬件加速概览`; links = [['lab/hwdiag', '硬件诊断 →', true], ['traffic/qos', '流控加速 →', false]];
    body = el('div', 'stack',
      modalHero(renderBrandLogoSvg({ size: 42, variant: 'core', state: 'ok' }), `FerroOS ${fVer} · ${model}`, `${home.device?.kernel || 'Linux 7.3'} · 已运行 ${home.device?.uptime_sec != null ? fmtDuration(home.device.uptime_sec) : '--'}`),
      kvDl([
        [m.coreCount === 2 ? '双核处理器' : `${m.coreCount} 核处理器`, `${m.cores.map((c) => `CPU${c.id} ${c.pct ?? '--'}%`).join(' · ')}${m.mhz0 ? ` (${m.mhz0} MHz)` : ''}`, 1],
        ['系统可用 / 系统可见', [m.mReading, m.mLayout, m.mFixed].filter(Boolean).join(' · '), 1],
        ['NPU 硬件转发', m.l2Rejected ? 'L2 桥降级' : m.hasFt ? `转发硬解 ${m.ftPct}% (${m.ftHw}/${m.ftTot}) · ZCAM ${m.zcC && m.zcU != null ? m.zcU + '/' + m.zcC : '--'}` : m.hwF > 0 ? `硬解 ${m.hwR.text} · ZCAM ${m.zcC && m.zcU != null ? m.zcU + '/' + m.zcC : '--'}` : m.l2Active ? `L2 硬件桥 (${m.l2brPonBridges})` : m.hwR.text, 1],
        ['无线 / 加密引擎', `${m.woe.active ? `WOE ${m.woe.stas} STA` : 'WOE 待命'} · ${m.sec.active ? `SEC ${fmtCount(m.sec.hwPackets)} 包` : m.sec.present ? 'SEC 待命' : 'SEC 未启用'}`, 1],
        ['NAT 模式', m.fullconeOn ? 'FullCone 硬件加速' : m.fullconeState === false ? '标准对称 NAT' : '未采集'],
      ]));
  }
  ctx.store.openModal(title, body, modalFooter(ctx, ...links));
}

export function createTopologyCtrl(ctx, getOv, getClients, getRadar, getWanIfaces) {
  const circuits = createCircuitPanel(ctx, 'overview');
  const getVerdict = () => circuits.verdict();
  const dot = el('i', 'status-dot'), lbl = el('span', null, '待采集');
  const bdg = btn('badge ov-doctor-badge', [dot, lbl, el('span', 'ov-doctor-cta', '健康体检')],
    () => openHealthAuditModal(ctx, getOv(), getClients(), getVerdict()),
    { title: '点击运行 Ferro 全链路健康体检', 'aria-label': '全链路健康体检', 'aria-haspopup': 'dialog' });
  let alertKey = '', lastWanSig = '', lastPonSig = '';
  const alertH = el('div', 'ov-hero-alert');
  vis(alertH, false);

  const mkHealthPill = (titleText) => {
    const d = el('i', 'status-dot is-muted');
    const v = el('strong', 'hp-val mono', '--');
    const node = el('span', 'health-pill', el('span', 'hp-top', d, titleText), v);
    return { dot: d, val: v, el: node };
  };
  const hpCnLabel = el('span', null, '探测时延');
  const hpCn = mkHealthPill(hpCnLabel);
  const hpOpt = mkHealthPill('光路收光');
  const hpDns = mkHealthPill('DNS 解析');
  const healthStrip = el('div', 'health-inline-strip', hpCn.el, hpOpt.el, hpDns.el);

  const makeNode = (kind, route, title, hint, extraMeta = null) => {
    const icon = el('span', 'ov-topo-badge-slot');
    const step = el('span', 'ov-topo-step');
    const name = el('b', 'ov-topo-node-title', title);
    const node = btn('ov-topo-node ' + kind, [icon, el('div', 'ov-topo-node-meta', name, step, extraMeta)],
      () => openNodeModal(ctx, route, getOv(), getVerdict(), getWanIfaces?.()), { title: hint });
    return { node, icon, step, name };
  };
  const ponOptFill = el('i');
  const ponOptText = el('span', 'mono', '--');
  const ponOptBar = el('span', 'ov-pon-opt-bar', ponOptFill);
  const ponOptChip = el('span', 'ov-pon-opt-chip', ponOptBar, ponOptText);
  const internet = makeNode('is-wan', 'internet', '互联网', '查看宽带连接与地址');
  const line = makeNode('is-pon', 'pon', '光路', '查看光路注册阶段和光功率', ponOptChip);
  const beams = () => el('div', 'ov-beams', el('i', 'is-dn'), el('i', 'is-up'));
  const shortLink = beams(), opticalLink = beams();
  const down = el('span', 'mono is-dn'), up = el('span', 'mono is-up');
  const rateLink = el('div', 'ov-rate-link', down, opticalLink, up);
  const coreTitle = el('b', 'ov-topo-node-title');
  const coreNode = btn('ov-topo-node is-core', [
    el('span', 'ov-topo-core-badge', renderBespokeSvg('g100s-router', { width: 36, style: { '--fo-link': 'var(--ok)' } })),
    coreTitle,
  ], () => openNodeModal(ctx, 'gateway', getOv()), { title: '光猫与硬件加速详情' });
  const fork = fanout();

  const mkBranch = (clsName, iconNode, titleText, onClick) => {
    const t = el('b', null, titleText);
    const valNum = el('b', null, '0');
    const valUnit = el('span', null, ' 台');
    const node = btn(`ov-topo-branch ${clsName}`, [
      el('span', 'topo-br-ic', iconNode),
      el('span', 'topo-br-lbl', t),
      el('span', 'topo-br-val mono', valNum, valUnit),
    ], onClick);
    return { el: node, title: t, valNum, valUnit };
  };
  const brWifi = mkBranch('is-wifi', renderBespokeSvg('wifi7-mlo', { width: 15, style: { '--fo-accent': 'var(--accent)' } }), 'Wi-Fi 7', () => openNodeModal(ctx, 'wifi', getOv()));
  const brWired = mkBranch('is-wired', renderTopoNodeSvg('wired', 15), '有线 LAN', () => ctx.store.navigate('clients/list'));
  const brSec = mkBranch('is-sec', renderBespokeSvg('bttl-sec-shield', { width: 15, style: { '--fo-accent': 'var(--ok)' } }), 'IPsec', () => ctx.store.navigate('security/proxy'));
  const branchesWrap = el('div', 'ov-topo-branches', brWifi.el, brWired.el, brSec.el);

  let curCopyV4 = '', curCopyV6 = '';
  const mkWanCell = (title, copyFn = null) => {
    const lblEl = el('span', 'ov-wan-lbl', title);
    const valEl = el('span', 'ov-wan-val mono', '--');
    const copyBtn = copyFn ? btn('ov-copy-mini', '复制', copyFn, { title: `复制${title}` }) : null;
    if (copyBtn) vis(copyBtn, false);
    return { lbl: lblEl, val: valEl, copy: copyBtn, el: el('div', 'ov-wan-item', lblEl, el('div', 'ov-wan-val-row', valEl, copyBtn)) };
  };
  const wV4 = mkWanCell('公网 IPv4', () => curCopyV4 && copyText(ctx, curCopyV4, `已复制 IPv4：${curCopyV4}`));
  const wV6 = mkWanCell('IPv6 / 前缀', () => curCopyV6 && copyText(ctx, curCopyV6, `已复制 IPv6：${curCopyV6}`));
  const wNat = mkWanCell('NAT 类型');
  const wRtt = mkWanCell('外网探测 / DNS');
  const wUp = mkWanCell('拨号在线时长');
  const wanLiveBar = el('div', 'ov-wan-live-bar', wV4.el, wV6.el, wNat.el, wRtt.el, wUp.el);

  const clientSummary = btn('btn btn-sm btn-ghost ov-client-summary', '在线终端 →', () => ctx.store.navigate('clients/list'));
  const stageWrap = el('div', 'ov-topo-stage-wrap',
    internet.node, shortLink, line.node, rateLink, coreNode, fork.svg, branchesWrap);
  const body = el('div', 'ov-topo-body', alertH, stageWrap, wanLiveBar, circuits.el);
  const topoTitle = el('h3', null, '光路拓扑');
  const card = renderCard(
    el('div', 'spread ov-topo-head',
      el('div', 'row ov-hd-left', topoTitle, clientSummary),
      el('div', 'ov-topo-head-ops', healthStrip, bdg)),
    body,
    null,
    'ov-span-12 ov-topo-card'
  );

  function update(ov, clients, radarSt = getRadar?.(), wanIfaces = getWanIfaces?.()) {
    circuits.update({ overview: ov, ...(wanIfaces ? { interfaces: wanIfaces } : {}) });
    const caps = ctx?.board?.capabilities || ov?.capabilities || {};
    const hasPon = caps.has_pon !== false;
    const hasWifi = caps.has_wifi !== false;
    stageWrap.dataset.noPon = hasPon ? '0' : '1';
    stageWrap.dataset.noWifi = hasWifi ? '0' : '1';
    txt(topoTitle, hasPon ? '光路拓扑' : '网络拓扑');
    vis(line.node, hasPon);
    vis(shortLink, hasPon);
    vis(hpOpt.el, hasPon);
    vis(brWifi.el, hasWifi);
    const verdict = getVerdict();
    const m = extractSys(ov), home = m.home, pon = home.pon || {}, wan = home.wan || {}, wf = deriveWifiStatus(ov);
    const pi = ponInfo(pon), diag = diagnosePonStage(pon, pi), link = overviewLink(home, verdict);
    const netUp = link.up;
    const fault = tone => tone === 'danger' || tone === 'warn';
    const onEthernet = !hasPon || (link.wired && netUp && !diag.online);
    const opticalFault = hasPon && !onEthernet && fault(diag.tone);
    const alarm = hasPon && !onEthernet && diag.online && fault(diag.rxHealth.tone);
    const alertInfo = opticalFault ? [diag.tone, '光路 · ' + diag.title, diag.reason]
      : fault(link.tone) ? [link.tone, link.label, link.detail]
      : alarm ? [diag.rxHealth.tone, diag.rxHealth.label, '收光 ' + fmtDbm(pon.rx_dbm)]
      : (hasWifi && wf.degraded) ? ['warn', wf.badge, wf.reason] : null;
    const [topTone, topLabel] = alertInfo || (!netUp ? [link.tone, link.label]
      : !hasPon ? ['ok', '外网在线']
      : onEthernet ? ['ok', '以太网上联'] : !diag.online ? ['info', '光路待确认']
      : link.bridge ? ['ok', '桥接已启用'] : ['ok', '全链路在线']);
    cls(bdg, 'badge ov-doctor-badge badge-' + topTone);
    cls(dot, 'status-dot is-' + topTone);
    txt(lbl, topLabel);
    const nk = alertInfo ? alertInfo.join('|') : '';
    if (nk !== alertKey) {
      alertKey = nk;
      patchChildren(alertH, alertInfo ? [renderAlert(alertInfo[0], alertInfo[1], alertInfo[2])] : []);
      vis(alertH, Boolean(alertInfo));
    }

    const targets = Array.isArray(radarSt?.targets) ? radarSt.targets : [];
    const findMs = (re) => {
      const hit = targets.find(x => x?.ok === true && typeof x.label === 'string' && re.test(x.label) && probeRtt(x.rtt_ms) != null);
      return hit ? +hit.rtt_ms : null;
    };
    const gwMs = radarSt?.error ? null : findMs(/^宽带网关$/);
    const delayMs = gwMs ?? probeRtt(wan.rtt_ms);
    const delayLabel = gwMs != null ? '网关时延' : delayMs != null ? '外网探测' : '探测时延';
    const delayText = delayMs == null ? '—' : delayMs.toFixed(1) + ' ms';
    const dnsMs = findMs(/DNS/i);
    const tunTarget = targets.find((x) => /隧道|IPsec/i.test(String(x?.label || '')));
    const tunMs = tunTarget?.ok && tunTarget.rtt_ms != null && Number.isFinite(+tunTarget.rtt_ms) ? +tunTarget.rtt_ms : null;
    const msTone = (ms) => (ms == null ? 'muted' : ms < 35 ? 'ok' : ms < 90 ? 'info' : 'warn');

    cls(hpCn.dot, 'status-dot is-' + msTone(delayMs));
    if (hpCnLabel.textContent !== delayLabel) txt(hpCnLabel, delayLabel);
    if (hpCn.val.textContent !== delayText) txt(hpCn.val, delayText);

    const tunActive = Boolean(m.sec.active || tunMs != null);
    const tunTone = m.sec.hwErrors > 0 ? 'danger' : tunActive ? 'info' : m.sec.present ? 'ok' : 'muted';
    const rxVal = pon.rx_dbm != null && !Number.isNaN(+pon.rx_dbm) ? +pon.rx_dbm : null;
    const optTone = alarm ? diag.rxHealth.tone : diag.tone;
    cls(hpOpt.dot, 'status-dot is-' + (rxVal == null ? 'muted' : diag.rxHealth.tone));
    txt(hpOpt.val, fmtDbm(rxVal));

    const rxTone = rxVal == null ? 'muted' : diag.rxHealth.tone;
    const rxPct = rxVal == null ? 0 : Math.max(8, Math.min(100, Math.round(((rxVal + 30) / 24) * 100)));
    ponOptChip.dataset.tone = rxTone;
    ponOptFill.style.width = `${rxPct}%`;
    txt(ponOptText, rxVal == null ? '光功率待采集' : `${rxVal.toFixed(1)} dBm`);
    ponOptChip.title = diag.rxHealth.detail;

    const dnsTests = targets.filter(x => /DNS/i.test(String(x?.label || '')));
    const dnsFail = dnsTests.length > 0 && dnsTests.every(x => x.ok === false);
    cls(hpDns.dot, 'status-dot is-' + (dnsFail ? 'warn' : msTone(dnsMs)));
    txt(hpDns.val, dnsFail ? '未响应' : dnsMs != null ? dnsMs.toFixed(1) + ' ms' : '--');

    const wanSnap = pickPrimaryWanSnapshot(wanIfaces, ov);
    curCopyV4 = wanSnap.ipv4;
    curCopyV6 = wanSnap.ipv6;
    txt(wV4.val, wanSnap.ipv4 || (link.bridge ? '桥接透传' : netUp ? '已联网' : '未获取'));
    wV4.val.title = wanSnap.ipv4 || link.label;
    vis(wV4.copy, Boolean(wanSnap.ipv4));
    txt(wV6.lbl, wanSnap.ipv6IsPrefix ? 'IPv6 前缀' : 'IPv6 地址');
    txt(wV6.val, wanSnap.ipv6 ? fmtCompactAddr(wanSnap.ipv6) : '未分配');
    wV6.val.title = wanSnap.ipv6 || '未分配 IPv6 地址或前缀';
    vis(wV6.copy, Boolean(wanSnap.ipv6));
    txt(wNat.val, m.fullconeOn ? 'FullCone 全锥形' : m.fullconeState === false ? '标准 NAT' : '待采集');
    const rttPart = delayMs != null ? `${delayMs.toFixed(1)} ms` : '待测';
    const dnsPart = dnsFail ? 'DNS 未响应' : dnsMs != null ? `DNS ${dnsMs.toFixed(1)}ms` : '';
    txt(wRtt.val, dnsPart ? `${rttPart} · ${dnsPart}` : rttPart);
    if (wanSnap.uptime != null) {
      txt(wUp.lbl, '拨号在线时长');
      txt(wUp.val, fmtDuration(wanSnap.uptime));
    } else if (home.device?.uptime_sec != null) {
      txt(wUp.lbl, '设备运行时长');
      txt(wUp.val, fmtDuration(home.device.uptime_sec));
    } else {
      txt(wUp.lbl, '拨号在线时长');
      txt(wUp.val, '--');
    }

    if (lastWanSig !== link.tone) {
      lastWanSig = link.tone;
      clearEl(internet.icon);
      internet.icon.appendChild(renderTopoBadgeSvg('globe', { size: 34, state: link.tone }));
    }
    internet.node.dataset.tone = link.tone;
    txt(internet.step, link.label);
    internet.node.title = [link.type, link.iface, link.label].filter(Boolean).join(' · ');
    const ponPowerPct = rxVal == null ? 0 : clamp((rxVal + 30) * 100 / 22);
    const ponSig = optTone;
    if (lastPonSig !== ponSig) {
      lastPonSig = ponSig;
      clearEl(line.icon);
      line.icon.appendChild(renderTopoBadgeSvg('fiber', { size: 34, state: optTone, powerPct: ponPowerPct }));
    }
    line.node.dataset.tone = optTone;
    txt(line.name, pi.short);
    txt(line.step, diag.title);
    line.node.title = 'RX ' + fmtDbm(rxVal) + ' · TX ' + fmtDbm(pon.tx_dbm);
    const rates = wanRates(ov);
    const flowing = hasPon ? (netUp && diag.online && !link.wired) : netUp;
    const speed = rate => !flowing || !rate ? 'off' : rate < 1e6 ? 'low' : rate < 50e6 ? 'med' : 'high';
    for (const rail of [shortLink, opticalLink]) {
      rail.dataset.down = speed(rates.down);
      rail.dataset.up = speed(rates.up);
    }
    txt(down, '↓ ' + fmtBitRate(rates.down).padStart(11));
    txt(up, '↑ ' + fmtBitRate(rates.up).padStart(11));
    rateLink.title = link.iface ? '采样接口：' + link.iface : '当前宽带接口速率';
    const model = home.device?.model || ov?.board_id || '光猫';
    txt(coreTitle, String(model).replace(/^(?:ZTE\s+)?ZXEN\s+/i, ''));

    let count = home.clients?.online, wc = home.clients?.wireless, lc = home.clients?.wired;
    if (Array.isArray(clients)) {
      const seen = new Set();
      wc = lc = count = 0;
      for (const c of clients) {
        if (!c || c.online === false || c.connection === 'offline') continue;
        const mac = c.mac?.toLowerCase();
        if (mac && seen.has(mac)) continue;
        if (mac) seen.add(mac);
        count++;
        if (isWifi(c)) wc++;
        else if (isWired(c)) lc++;
      }
    }
    txt(clientSummary, count == null ? '在线终端 →' : '在线 ' + count + ' 台 →');
    const rawPorts = Array.isArray(home.ports) ? home.ports : [];
    const lanUpCnt = rawPorts.filter((p) => /^lan\d+$/i.test(String(p?.name || '')) && p?.up).length;

    const branchLive = [wf.tone === 'ok' || wf.up24 || wf.up5, lanUpCnt > 0 || lc > 0, tunActive];
    fork.paths.forEach((path, i) => path.setAttribute('opacity', branchLive[i] ? '.82' : '.22'));
    cls(brWifi.el, `ov-topo-branch is-wifi${wf.degraded ? ' is-warn' : wf.tone === 'ok' ? ' is-ok' : ''}`);
    txt(brWifi.title, wf.degraded ? wf.badge : wf.wifi7.active ? 'Wi-Fi 7' : wf.tone === 'muted' ? wf.badge : 'Wi-Fi');
    brWifi.el.title = wf.info.length ? wf.info.join(' / ') : wf.detail;
    txt(brWifi.valNum, String(wc ?? '—'));
    txt(brWifi.valUnit, ' 台');

    cls(brWired.el, `ov-topo-branch is-wired${lc > 0 || lanUpCnt > 0 ? ' is-ok' : ''}`);
    brWired.el.title = lanUpCnt + ' 个网口已连接';
    txt(brWired.valNum, String(lc ?? '—'));
    txt(brWired.valUnit, ' 台');

    cls(brSec.el, `ov-topo-branch is-sec${tunTone === 'danger' ? ' is-danger' : tunTone === 'info' ? ' is-info' : tunTone === 'ok' ? ' is-ok' : ''}`);
    brSec.el.title = m.sec.active ? '硬件加速运行中' : 'IPsec';
    if (tunMs != null) {
      txt(brSec.valNum, tunMs.toFixed(0));
      txt(brSec.valUnit, ' ms');
    } else if (m.sec.active) {
      txt(brSec.valNum, fmtCount(m.sec.hwPackets));
      txt(brSec.valUnit, ' 包');
    } else {
      txt(brSec.valNum, m.sec.present ? '待命' : '未启用');
      txt(brSec.valUnit, '');
    }
  }

  return { el: card, update, getVerdict, onChange: circuits.onChange, start: () => circuits.start(), stop: () => circuits.stop() };
}
