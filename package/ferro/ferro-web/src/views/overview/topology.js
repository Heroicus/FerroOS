// SPDX-License-Identifier: GPL-2.0-only
// Interactive optical/network topology card & node diagnostic modals.

import {
  patchChildren, ponInfo, copyText, fmtBytes, fmtBitRate, fmtDuration,
  renderAlert, renderCard,
} from '../../lib/ui-kit.js';
import { isWifi, isWired } from '../../lib/client-access.js';
import { createCircuitPanel } from '../../lib/workbench.js';
import { renderBrandLogoSvg, renderTopoNodeSvg, renderUiIconSvg } from '../../lib/icons.js';
import { svgEl } from '../../lib/dom.js';
import { overviewLink, PON_STAGE_META, wanRates } from '../../lib/link-state.js';
import {
  hasPon as capHasPon, hasWifi as capHasWifi, hasMlo as capHasMlo,
  hasNpu, isZxNpu, offloadKind, hasBttlSec, hasHwCrypto, cryptoKind,
} from '../../lib/caps.js';
import {
  overviewCache, pickPrimaryWanSnapshot, pickAllWanSnapshots, aggregateMultiWanTraffic,
  el, btn, probeRtt, fmtDbm, fmtCompactAddr, fmtCount,
  txt as writeText, cls, vis, kvDl, modalFooter, modalHero,
  deriveWifiStatus, diagnosePonStage, extractSys,
  resolveOverviewDeviceName, hasHardwareOffloadEngine,
} from './helpers.js';
import { openHealthAuditModal } from './health-audit.js';
import { openWifiQrModal, resolveWifiQrSnapshot } from './wifi-deck.js';

export { openHealthAuditModal };

export function openNodeModal(ctx, kind, ov, verdict, wanIfaces = overviewCache.wanIfaces) {
  const m = extractSys(ov), home = m.home, pon = home.pon || {}, wan = home.wan || {}, wf = deriveWifiStatus(ov);
  const pi = ponInfo(pon), diag = diagnosePonStage(pon, pi);
  const link = overviewLink(home, verdict);
  let title, body, links;
  if (kind === 'internet') {
    const agg = aggregateMultiWanTraffic(ov, wanIfaces);
    const rates = agg ? { down: agg.rx_bps, up: agg.tx_bps } : wanRates(ov);
    const allWans = pickAllWanSnapshots(wanIfaces, ov);
    const wanSnap = allWans[0] || pickPrimaryWanSnapshot(wanIfaces, ov);
    const extraWans = allWans.slice(1);
    const wanIp = wanSnap.ipv4 || wan.ipv4 || wan.ip || home.internet?.ip || '';
    const wanIp6 = wanSnap.ipv6Addr || '';
    const wanIp6Pd = wanSnap.ipv6Prefix || '';
    const probeMs = probeRtt(wan.rtt_ms);
    title = '互联网与宽带拨号诊断';
    links = [['wan/interfaces', '拨号与接口设置 →', true], ['wan/multiwan', '多线设置 →', false], ['traffic/history', '流量统计 →', false]];
    body = el('div', 'stack',
      renderAlert(link.tone === 'muted' ? 'info' : link.tone, link.label, link.detail),
      kvDl([
        ['连接状态', `${link.label} · ${link.type}`, 1],
        ['承载接口', agg ? `多线汇总 (${agg.ports.join(' + ')})` : (link.iface || '--'), 1],
        ['出口 IPv4', wanIp || (home.internet?.bridge_mode ? '桥接透传（由下级路由拨号）' : '--'), 1],
        ...(wanIp6 ? [['出口 IPv6', wanIp6, 1]] : []),
        ...(wanIp6Pd ? [['IPv6 PD 前缀', wanIp6Pd, 1]] : []),
        ...extraWans.map((w) => [
          `副线 · ${String(w.name || 'WAN').toUpperCase()}`,
          `${w.up ? '在线' : '断开'}${w.ipv4 ? ` · ${w.ipv4}` : ''}${w.ipv6 ? ` · ${fmtCompactAddr(w.ipv6)}` : ''}`,
          1,
        ]),
        ['实时吞吐', `↓ ${fmtBitRate(rates.down)} / ↑ ${fmtBitRate(rates.up)}`, 1],
        ['累计流量', `${fmtBytes(agg && agg.rx_bytes > 0 ? agg.rx_bytes : wan.rx_bytes)} / ${fmtBytes(agg && agg.tx_bytes > 0 ? agg.tx_bytes : wan.tx_bytes)}`, 1],
        ['外网探测', probeMs != null ? `${probeMs.toFixed(1)} ms` : '—', 1],
        ['默认路由', wan.default_route === true ? '已就绪' : wan.default_route === false ? '无' : '--'],
      ]));
  } else if (kind === 'pon') {
    title = `${pi.label} 光路与注册状态`;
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
    const caps = ctx?.board?.capabilities || ov?.capabilities || {};
    const mloCap = capHasMlo(caps);
    const rf = (v) => (v === true ? '运行中' : v === false ? '未开启' : '未采集');
    title = mloCap ? '无线与 Wi-Fi 7 MLO 诊断' : '无线射频与连接诊断';
    links = [['wireless/radios', '无线设置 →', true], ['clients/list', '在线终端 →', false]];
    body = el('div', 'stack', wf.degraded ? renderAlert('warn', wf.badge, wf.reason) : null, kvDl([
      ['运行状态', `${wf.badge} · ${wf.detail}`],
      ...(mloCap ? [['Wi-Fi 7 MLO', wf.wifi7.configured ? (wf.wifi7.active ? `在线 (${wf.wifi7.ssid || '已开启'})` : `异常 (${wf.wifi7.links ?? 0}/2)`) : '双频独立模式']] : []),
      ['2.4G / 5G 射频', `${rf(wf.up24)} / ${rf(wf.up5)}`],
      ['信道与频宽', wf.info.join(' · ') || '未采集', 1],
    ]));
  } else {
    const caps = ctx?.board?.capabilities || ov?.capabilities || {};
    const hasWifi = capHasWifi(caps);
    const _hasNpu = hasNpu(caps);
    const _isZx = isZxNpu(caps);
    const _kind = offloadKind(caps);
    const _cKind = cryptoKind(caps);
    const model = resolveOverviewDeviceName(ov, caps);
    const hasHw = hasHardwareOffloadEngine(ov, m, caps);
    const fVer = m.ferro6?.version || '';
    title = _isZx ? `${model} 硬件加速概览` : hasHw ? `${model} 硬件与路由概览` : `${model} 系统与路由概览`;
    links = _isZx ? [['lab/hwdiag', '硬件诊断 →', true], ['traffic/qos', '流控加速 →', false]]
      : [['overview/resources', '系统资源 →', true], ['traffic/qos', '流控设置 →', false]];
    const rows = [
      [m.coreCount === 2 ? '双核处理器' : `${m.coreCount} 核处理器`, `${m.cores.map((c) => `CPU${c.id} ${c.pct ?? '--'}%`).join(' · ')}${m.mhz0 ? ` (${m.mhz0} MHz)` : ''}`, 1],
      ['系统可用 / 系统可见', [m.mReading, m.mLayout, m.mFixed].filter(Boolean).join(' · '), 1],
    ];
    if (_hasNpu || hasHw) {
      const hwDetail = _isZx
        ? (m.l2Rejected ? 'L2 桥降级' : m.hasFt ? `转发硬解 ${m.ftPct}% (${m.ftHw}/${m.ftTot}) · ZCAM ${m.zcC && m.zcU != null ? `${m.zcU}/${m.zcC}` : '--'}` : m.hwF > 0 ? `硬解 ${m.hwR.text} · ZCAM ${m.zcC && m.zcU != null ? `${m.zcU}/${m.zcC}` : '--'}` : m.l2Active ? `L2 硬件桥 (${m.l2brPonBridges})` : m.hwR.text)
        : (m.hasFt ? `${_kind === 'mtk_wed' ? 'MTK PPE' : '硬件卸载'} ${m.ftPct}% (${m.ftHw}/${m.ftTot})` : m.hwR.text);
      rows.push(['硬件转发引擎', hwDetail, 1]);
      if (_isZx && (hasWifi || m.sec.present)) {
        rows.push(['无线 / 加密引擎', `${hasWifi ? (m.woe.active ? `WOE ${m.woe.stas} STA` : 'WOE 待命') : '无无线'}${m.sec.present ? ` · SEC ${m.sec.active ? `${fmtCount(m.sec.hwPackets)} 包` : '待命'}` : ''}`, 1]);
      } else {
        const cryptoLabel = _cKind === 'aes_ni' ? 'AES-NI 硬件加速' : _cKind === 'armv8_ce' ? 'ARMv8 CE 硬件加速' : hasBttlSec(caps) ? 'BTTL SEC' : hasHwCrypto(caps) ? '硬件加密' : '软件加解密';
        rows.push(['加密加速', cryptoLabel, 1]);
      }
    } else {
      const fwdTxt = _kind === 'software_flowtable'
        ? (m.hasFt ? `软件流表快转 ${m.ftPct}% (${m.ftHw}/${m.ftTot})` : m.ctTot > 0 ? `软件流表 · 活跃连接 ${m.ctTot}` : 'Linux 软件流表就绪')
        : (m.ctTot > 0 ? `内核路由转发 · 活跃连接 ${m.ctTot}` : '内核路由转发');
      rows.push(['数据转发', fwdTxt, 1]);
      if (hasHwCrypto(caps)) {
        rows.push(['加密加速', _cKind === 'aes_ni' ? 'AES-NI 指令集加速' : _cKind === 'armv8_ce' ? 'ARMv8 CE 指令集加速' : '硬件加密就绪', 1]);
      }
    }
    rows.push(['NAT 模式', m.fullconeOn ? 'FullCone 加速' : m.fullconeState === false ? '标准对称 NAT' : '未采集']);
    body = el('div', 'stack',
      modalHero(renderBrandLogoSvg({ size: 42, variant: 'core', state: 'ok' }), `FerroOS ${fVer} · ${model}`, `${home.device?.kernel || 'Linux'} · 已运行 ${home.device?.uptime_sec != null ? fmtDuration(home.device.uptime_sec) : '--'}`),
      kvDl(rows));
  }
  ctx.store.openModal(title, body, modalFooter(ctx, ...links));
}

export function computeTopologySnapshot(ctx, ov, clients, radarSt, wanIfaces, verdict) {
  const caps = ctx?.board?.capabilities || ov?.capabilities || {};
  const hasPon = capHasPon(caps);
  const hasWifi = capHasWifi(caps);
  const hasMlo = capHasMlo(caps);
  const m = extractSys(ov), home = m.home, pon = home.pon || {}, wan = home.wan || {}, wf = deriveWifiStatus(ov);
  const pi = ponInfo(pon), diag = diagnosePonStage(pon, pi), link = overviewLink(home, verdict);
  const netUp = link.up;
  const fault = (t) => t === 'danger' || t === 'warn';
  const onEthernet = !hasPon || (link.wired && netUp && !diag.online);
  const opticalFault = hasPon && !onEthernet && fault(diag.tone);
  const alarm = hasPon && !onEthernet && diag.online && fault(diag.rxHealth.tone);
  const alertInfo = opticalFault ? [diag.tone, `光路 · ${diag.title}`, diag.reason]
    : fault(link.tone) ? [link.tone, link.label, link.detail]
    : alarm ? [diag.rxHealth.tone, diag.rxHealth.label, `收光 ${fmtDbm(pon.rx_dbm)}`]
    : (hasWifi && wf.degraded) ? ['warn', wf.badge, wf.reason] : null;
  const [topTone, topLabel] = alertInfo || (!netUp ? [link.tone, link.label]
    : !hasPon ? ['ok', '外网在线']
    : onEthernet ? ['ok', '以太网上联']
    : !diag.online ? ['info', '光路待确认']
    : link.bridge ? ['ok', '桥接已启用'] : ['ok', '全链路在线']);

  const targets = Array.isArray(radarSt?.targets) ? radarSt.targets : [];
  const findMs = (re) => {
    const hit = targets.find((x) => x?.ok === true && typeof x.label === 'string' && re.test(x.label) && probeRtt(x.rtt_ms) != null);
    return hit ? +hit.rtt_ms : null;
  };
  const gwMs = radarSt?.error ? null : findMs(/^宽带网关$/);
  const delayMs = gwMs ?? probeRtt(wan.rtt_ms);
  const delayLabel = gwMs != null ? '网关时延' : delayMs != null ? '外网探测' : '探测时延';
  const delayText = delayMs == null ? '—' : `${delayMs.toFixed(1)} ms`;
  const dnsMs = findMs(/DNS/i);
  const tunTarget = targets.find((x) => /隧道|IPsec/i.test(String(x?.label || '')));
  const tunMs = tunTarget?.ok && tunTarget.rtt_ms != null && Number.isFinite(+tunTarget.rtt_ms) ? +tunTarget.rtt_ms : null;
  const tunActive = Boolean(m.sec.active || tunMs != null);
  const tunTone = m.sec.hwErrors > 0 ? 'danger' : tunActive ? 'info' : m.sec.present ? 'ok' : 'muted';
  const rxVal = pon.rx_dbm != null && !Number.isNaN(+pon.rx_dbm) ? +pon.rx_dbm : null;
  const optTone = alarm ? diag.rxHealth.tone : diag.tone;
  const dnsTests = targets.filter((x) => /DNS/i.test(String(x?.label || '')));
  const dnsFail = dnsTests.length > 0 && dnsTests.every((x) => x.ok === false);

  const allWans = pickAllWanSnapshots(wanIfaces, ov);
  const wanSnap = allWans[0] || pickPrimaryWanSnapshot(wanIfaces, ov);
  const extraWans = allWans.slice(1);
  const natText = m.fullconeOn ? 'FullCone 全锥形' : m.fullconeState === false ? '标准 NAT' : '待采集';
  const rttPart = delayMs != null ? `${delayMs.toFixed(1)} ms` : '待测';
  const dnsPart = dnsFail ? 'DNS 未响应' : dnsMs != null ? `DNS ${dnsMs.toFixed(1)}ms` : '';
  const rttText = dnsPart ? `${rttPart} · ${dnsPart}` : rttPart;
  const findGwRtt = (gw) => {
    if (!gw || radarSt?.error) return null;
    const hit = targets.find((x) => x?.ok === true && String(x.host || '').trim() === gw && probeRtt(x.rtt_ms) != null);
    return hit ? +hit.rtt_ms : null;
  };
  const describeExtraWan = (w) => {
    const lineMs = w.rttMs ?? findGwRtt(w.gateway);
    const lineDns = Array.isArray(w.dns) && w.dns.length ? w.dns[0] : '';
    const probeLbl = !w.up ? '线路探针' : lineMs != null ? '网关探测 / DNS' : w.gateway ? '网关 / DNS' : '线路探测';
    const probeVal = !w.up
      ? '已断开'
      : lineMs != null
        ? `${lineMs.toFixed(1)} ms${lineDns ? ` · ${lineDns}` : ''}`
        : w.gateway
          ? `${w.gateway}${lineDns ? ` · ${lineDns}` : ''}`
          : (lineDns ? `DNS ${lineDns}` : '未单独探测');
    return { w, probeLbl, probeVal };
  };

  const agg = aggregateMultiWanTraffic(ov, wanIfaces);
  const rates = agg ? { down: agg.rx_bps, up: agg.tx_bps } : wanRates(ov);
  const flowing = hasPon ? (netUp && diag.online && !link.wired) : netUp;
  const modelName = resolveOverviewDeviceName(ov, caps);
  const hasHwEngine = hasHardwareOffloadEngine(ov, m, caps);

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
  const lanUpCnt = (Array.isArray(home.ports) ? home.ports : []).filter((p) => p && p.up
    && !/^(?:wan|pon|mini_olt|conduit)$/i.test(String(p.role || ''))
    && !/^(?:pon|fttr|wan)/i.test(String(p.kind || p.name || ''))).length;
  const qrSnap = hasWifi ? resolveWifiQrSnapshot(ov, overviewCache.radios)?.snap : null;

  return {
    caps, hasPon, hasWifi, hasMlo, m, home, pon, wan, wf, pi, diag, link, netUp, onEthernet,
    alertInfo, topTone, topLabel, delayMs, delayLabel, delayText, dnsMs, dnsFail,
    tunMs, tunActive, tunTone, rxVal, optTone, allWans, wanSnap, extraWans,
    natText, rttText, describeExtraWan, agg, rates, flowing,
    modelName, hasHwEngine, count, wc, lc, lanUpCnt, qrSnap,
  };
}

// Don't dirty text or animation selectors on unchanged telemetry frames.
const txt = (node, value) => { if (node.textContent !== value) writeText(node, value); };
const tag = (node, key, value) => { if (node.dataset[key] !== value) node.dataset[key] = value; };

// The fan-out packet follows the exact same Bézier as the engraved trace.
const trace = (d, className) => svgEl('path', {
  d, class: className, pathLength: 100, 'vector-effect': 'non-scaling-stroke',
});
const loom = (viewBox, ...parts) => svgEl('svg', {
  viewBox, width: '100%', height: '100%', preserveAspectRatio: 'none',
  fill: 'none', 'stroke-linecap': 'round', 'aria-hidden': 'true', focusable: 'false',
}, ...parts);

function branchFork(hasWifi) {
  const kinds = hasWifi ? ['wifi', 'wired', 'sec'] : ['wired', 'sec'];
  // Each branch row owns one 40-unit track; continuous Bézier curves emerge cleanly from gateway center.
  const height = 40 * kinds.length, mid = height / 2;
  const lanes = {};
  const pair = (cls, d) => svgEl('g', { class: cls }, trace(d, 'ov-fork-track'), trace(d, 'ov-fork-packet'));
  const glyph = loom(`0 0 100 ${height}`,
    ...kinds.map((kind, i) => {
      const y = 20 + i * 40;
      const dAcross = Math.abs(y - mid) < 0.5 ? `M0 ${mid} H100` : `M0 ${mid} C44 ${mid} 50 ${y} 100 ${y}`;
      const dBelow = `M50 0 V${Math.max(4, y - 16)} C50 ${y - 4} 68 ${y} 88 ${y} H100`;
      const group = svgEl('g', { class: `ov-fork-lane is-${kind}` },
        pair('ov-fork-across', dAcross),
        pair('ov-fork-below', dBelow));
      lanes[kind] = group;
      return group;
    }));
  return { hasWifi, glyph, lanes };
}

export function createTopologyCtrl(ctx, getOv, getClients, getRadar, getWanIfaces) {
  const circuits = createCircuitPanel(ctx, 'overview');
  const getVerdict = () => circuits.verdict();
  const dot = el('i', 'status-dot'), lbl = el('span', null, '待采集');
  const bdg = btn('badge ov-doctor-badge', [dot, lbl, el('span', 'ov-doctor-cta', '健康体检')],
    () => openHealthAuditModal(ctx, getOv(), getClients(), getVerdict()),
    { title: '点击运行 Ferro 全链路健康体检', 'aria-label': '全链路健康体检', 'aria-haspopup': 'dialog' });
  let alertKey = '', lastFedWanIfaces = null;
  const alertH = el('div', 'ov-hero-alert');
  vis(alertH, false);

  const mkHealthPill = (titleText) => {
    const d = el('i', 'status-dot is-muted');
    const v = el('strong', 'hp-val mono', '--');
    return { dot: d, val: v, el: el('span', 'health-pill', el('span', 'hp-top', d, titleText), v) };
  };
  const hpCnLabel = el('span', null, '探测时延');
  const hpCn = mkHealthPill(hpCnLabel);
  const hpOpt = mkHealthPill('光路收光');
  const hpDns = mkHealthPill('DNS 解析');
  const healthStrip = el('div', 'health-inline-strip', hpCn.el, hpOpt.el, hpDns.el);

  const makeNode = (kind, route, title, hint, badgeKind, glyph) => {
    const icon = el('span', `ov-topo-squircle is-${badgeKind}`, glyph);
    const step = el('span', 'ov-topo-step');
    const name = el('b', 'ov-topo-node-title', title);
    const node = btn(`ov-topo-node ${kind}`, [icon, el('div', 'ov-topo-node-meta', name, step)],
      () => openNodeModal(ctx, route, getOv(), getVerdict(), getWanIfaces?.()), { title: hint });
    return { node, icon, step, name };
  };
  const makeLinkRail = () => {
    const pulse = el('i', 'ov-rail-pulse');
    const rail = el('div', 'ov-link-rail',
      el('div', 'ov-rail-line', pulse),
      el('i', 'ov-rail-dot'));
    return rail;
  };
  const internet = makeNode('is-wan', 'internet', '互联网', '查看宽带连接与地址', 'globe', renderUiIconSvg('globe', 25));
  const line = makeNode('is-pon', 'pon', '光路', '查看光路注册阶段和光功率', 'fiber', renderTopoNodeSvg('fiber', 25));
  const shortLbl = el('span', 'ov-link-label');
  const shortBeam = makeLinkRail();
  const shortLink = el('div', 'ov-link-col is-pon-link', shortLbl, shortBeam);
  const opticalLink = makeLinkRail();
  const down = el('span', 'mono is-dn'), up = el('span', 'mono is-up');
  const rateLink = el('div', 'ov-rate-link', el('div', 'ov-rate-readout', down, el('span', 'ov-rate-sep', '·'), up), opticalLink);
  const coreTitle = el('b', 'ov-topo-node-title');
  const coreBadge = el('span', 'ov-topo-core-badge', renderTopoNodeSvg('router', 26));
  const coreNode = btn('ov-topo-node is-core', [
    coreBadge,
    el('div', 'ov-topo-node-meta', coreTitle),
  ], () => openNodeModal(ctx, 'gateway', getOv()), { title: '核心网关与路由详情' });

  let latestQrSnap = null;
  const openQrFromBranch = (ev) => {
    ev?.stopPropagation?.();
    ev?.preventDefault?.();
    openWifiQrModal(ctx, latestQrSnap || {});
  };
  const qrBtn = el('span', 'ov-br-qr-btn', renderUiIconSvg('qr', 14));
  qrBtn.setAttribute('role', 'button');
  qrBtn.setAttribute('tabindex', '0');
  qrBtn.setAttribute('title', 'Wi-Fi 扫码连网');
  qrBtn.setAttribute('aria-label', 'Wi-Fi 扫码连网');
  qrBtn.addEventListener('click', openQrFromBranch);
  qrBtn.addEventListener('keydown', (ev) => {
    if (ev.key === 'Enter' || ev.key === ' ') openQrFromBranch(ev);
  });

  const mkBranch = (clsName, iconNode, titleText, onClick, extraNode = null) => {
    const t = el('b', null, titleText), valNum = el('b', null, '0'), valUnit = el('span', null, ' 台');
    const node = btn(`ov-topo-branch ${clsName}`, [
      el('span', 'topo-br-ic', iconNode),
      el('span', 'topo-br-lbl', t),
      extraNode,
      el('span', 'topo-br-val mono', valNum, valUnit),
    ], onClick);
    return { el: node, title: t, valNum, valUnit };
  };
  const brWifi = mkBranch('is-wifi', renderUiIconSvg('wifi', 17), 'Wi-Fi 7', () => openNodeModal(ctx, 'wifi', getOv()), qrBtn);
  const brWired = mkBranch('is-wired', renderTopoNodeSvg('wired', 17), '有线 LAN', () => ctx.store.navigate('clients/list'));
  const brSec = mkBranch('is-sec', renderUiIconSvg('shield', 17), 'IPsec', () => ctx.store.navigate('security/proxy'));
  let fork = branchFork(ctx?.board?.capabilities?.has_wifi !== false);
  const forkSlot = el('span', 'ov-topo-fork', fork.glyph);
  const branchesWrap = el('div', 'ov-topo-branches', forkSlot, brWifi.el, brWired.el, brSec.el);

  let curCopyV4 = '', curCopyV6 = '';
  const mkWanCell = (title, copyFn = null) => {
    const lblEl = el('span', 'ov-wan-lbl', title), valEl = el('span', 'ov-wan-val mono', '--');
    const copyBtn = copyFn ? btn('ov-copy-mini', renderUiIconSvg('copy', 12), copyFn, { title: `复制${title}`, 'aria-label': `复制${title}` }) : null;
    if (copyBtn) vis(copyBtn, false);
    return { lbl: lblEl, val: valEl, copy: copyBtn, el: el('div', 'ov-wan-item', lblEl, el('div', 'ov-wan-val-row', valEl, copyBtn)) };
  };
  const wV4 = mkWanCell('公网 IPv4', () => curCopyV4 && copyText(ctx, curCopyV4, `已复制 IPv4：${curCopyV4}`));
  const wV6 = mkWanCell('IPv6 / 前缀', () => curCopyV6 && copyText(ctx, curCopyV6, `已复制 IPv6：${curCopyV6}`));
  const wNat = mkWanCell('NAT 类型');
  const wRtt = mkWanCell('外网探测 / DNS');
  const wUp = mkWanCell('拨号在线时长');
  const wanLiveBar = el('div', 'ov-wan-live-bar', wV4.el, wV6.el, wNat.el, wRtt.el, wUp.el);
  const extraWanHost = el('div', 'ov-wan-extra-list');
  vis(extraWanHost, false);
  let lastExtraWanSig = '';

  const clientSummary = btn('btn btn-sm btn-ghost ov-client-summary', '在线终端 →', () => ctx.store.navigate('clients/list'));
  const fullTopoBtn = btn('btn btn-sm ov-topo-full-btn', '全屏拓扑画布', () => ctx.store.navigate('overview/topology'), {
    title: '打开硬件数据面与 Web 网关交互式全屏拓扑画布',
  });
  const telemetryFoot = el('div', 'ov-topo-telemetry-foot', wanLiveBar, extraWanHost, circuits.el);
  const stageWrap = el('div', 'ov-topo-stage-wrap ov-topo-stage', internet.node, shortLink, line.node, rateLink, coreNode, branchesWrap);
  const body = el('div', 'ov-topo-body', alertH, healthStrip, stageWrap, telemetryFoot);
  const topoTitle = el('h3', null, '光路拓扑');
  const card = renderCard(
    el('div', 'spread ov-topo-head',
      el('div', 'row ov-hd-left', topoTitle, clientSummary, fullTopoBtn),
      el('div', 'ov-topo-head-ops', bdg)),
    body, null, 'ov-span-12 ov-topo-card'
  );

  function update(ov, clients, radarSt = getRadar?.(), wanIfaces = getWanIfaces?.()) {
    // P1 Fix: only feed interfaces when wanIfaces reference actually updates so SSE redraws never postpone circuit polling.
    if (wanIfaces && wanIfaces !== lastFedWanIfaces) {
      lastFedWanIfaces = wanIfaces;
      circuits.update({ overview: ov, interfaces: wanIfaces });
    } else {
      circuits.update({ overview: ov });
    }

    const snap = computeTopologySnapshot(ctx, ov, clients, radarSt, wanIfaces, getVerdict());
    const {
      hasPon, hasWifi, m, home, pon, wf, pi, diag, link, netUp,
      alertInfo, topTone, topLabel, delayMs, delayLabel, delayText, dnsMs, dnsFail,
      tunMs, tunActive, tunTone, rxVal, optTone, allWans, wanSnap, extraWans,
      natText, rttText, describeExtraWan, agg, rates, flowing,
      modelName, count, wc, lc, lanUpCnt, qrSnap,
    } = snap;
    latestQrSnap = qrSnap;

    tag(stageWrap, 'noPon', hasPon ? '0' : '1');
    tag(stageWrap, 'noWifi', hasWifi ? '0' : '1');
    txt(topoTitle, hasPon ? '光路拓扑' : '网络拓扑');
    vis(line.node, hasPon);
    vis(shortLink, hasPon);
    vis(hpOpt.el, hasPon);
    vis(brWifi.el, hasWifi);
    vis(qrBtn, hasWifi);
    if (fork.hasWifi !== hasWifi) {
      forkSlot.removeChild(fork.glyph);
      fork = branchFork(hasWifi);
      forkSlot.appendChild(fork.glyph);
    }

    const fault = (t) => t === 'danger' || t === 'warn';
    cls(bdg, `badge ov-doctor-badge badge-${topTone}`);
    cls(dot, `status-dot is-${topTone}`);
    txt(lbl, topLabel);
    const nk = alertInfo ? alertInfo.join('|') : '';
    if (nk !== alertKey) {
      alertKey = nk;
      patchChildren(alertH, alertInfo ? [renderAlert(alertInfo[0], alertInfo[1], alertInfo[2])] : []);
      vis(alertH, Boolean(alertInfo));
    }

    const msTone = (ms) => (ms == null ? 'muted' : ms < 35 ? 'ok' : ms < 90 ? 'info' : 'warn');
    cls(hpCn.dot, `status-dot is-${msTone(delayMs)}`);
    if (hpCnLabel.textContent !== delayLabel) txt(hpCnLabel, delayLabel);
    if (hpCn.val.textContent !== delayText) txt(hpCn.val, delayText);

    cls(hpOpt.dot, `status-dot is-${rxVal == null ? 'muted' : diag.rxHealth.tone}`);
    txt(hpOpt.val, fmtDbm(rxVal));

    cls(hpDns.dot, `status-dot is-${dnsFail ? 'warn' : msTone(dnsMs)}`);
    txt(hpDns.val, dnsFail ? '未响应' : dnsMs != null ? `${dnsMs.toFixed(1)} ms` : '--');

    curCopyV4 = wanSnap.ipv4;
    curCopyV6 = wanSnap.ipv6;
    txt(wV4.lbl, extraWans.length > 0 ? `公网 IPv4 · ${String(wanSnap.name || 'WAN').toUpperCase()}` : '公网 IPv4');
    txt(wV4.val, wanSnap.ipv4 || (link.bridge ? '桥接透传' : netUp ? '已联网' : '未获取'));
    wV4.val.title = wanSnap.ipv4 || link.label;
    vis(wV4.copy, Boolean(wanSnap.ipv4));
    txt(wV6.lbl, wanSnap.ipv6IsPrefix ? 'IPv6 前缀' : 'IPv6 地址');
    txt(wV6.val, wanSnap.ipv6 ? fmtCompactAddr(wanSnap.ipv6) : '未分配');
    wV6.val.title = wanSnap.ipv6 || '未分配 IPv6 地址或前缀';
    vis(wV6.copy, Boolean(wanSnap.ipv6));
    txt(wNat.val, natText);
    txt(wRtt.val, rttText);
    if (wanSnap.uptime != null) { txt(wUp.lbl, '拨号在线时长'); txt(wUp.val, fmtDuration(wanSnap.uptime)); }
    else if (home.device?.uptime_sec != null) { txt(wUp.lbl, '设备运行时长'); txt(wUp.val, fmtDuration(home.device.uptime_sec)); }
    else { txt(wUp.lbl, '拨号在线时长'); txt(wUp.val, '--'); }

    const extraDescriptors = extraWans.map(describeExtraWan);
    const extraSig = extraDescriptors.map(({ w, probeVal }) => `${w.name}|${w.proto}|${w.device}|${w.up ? 1 : 0}|${w.ipv4}|${w.ipv6}|${natText}|${probeVal}|${Math.round((w.rxBps || 0) / 1000)}|${Math.round((w.txBps || 0) / 1000)}|${w.uptime != null ? Math.floor(w.uptime / 60) : ''}`).join(';');
    vis(circuits.el, extraDescriptors.length === 0);
    if (extraSig !== lastExtraWanSig) {
      lastExtraWanSig = extraSig;
      if (extraDescriptors.length > 0) {
        const rows = extraDescriptors.map(({ w, probeLbl, probeVal }) => {
          const wanTag = String(w.name || 'WAN').toUpperCase();
          const protoTag = w.proto ? (w.proto === 'pppoe' ? 'PPPoE' : w.proto.toUpperCase()) : 'WAN';
          const copySumV4 = w.ipv4
            ? btn('ov-copy-mini', renderUiIconSvg('copy', 12), (ev) => {
                ev.stopPropagation();
                ev.preventDefault();
                copyText(ctx, w.ipv4, `已复制 ${wanTag} IPv4：${w.ipv4}`);
              }, { title: `复制 ${wanTag} IPv4`, 'aria-label': `复制 ${wanTag} IPv4` })
            : null;
          const rateTxt = (w.rxBps > 0 || w.txBps > 0)
            ? `↓ ${fmtBitRate(w.rxBps)} · ↑ ${fmtBitRate(w.txBps)}`
            : (w.up ? '已连接' : '已断开');
          const sum = el('summary', 'ov-wan-extra-sum',
            el('i', `status-dot ${w.up ? 'is-ok' : 'is-warn'}`),
            el('span', 'ov-wan-extra-name mono', `${wanTag} · ${protoTag}`),
            el('span', 'ov-wan-extra-ip mono', w.ipv4 || (w.up ? '已联网' : '未获取')),
            copySumV4,
            el('span', 'ov-wan-extra-rate mono', rateTxt),
            el('span', 'ov-wan-extra-st', w.up ? '在线 ▾' : '断开 ▾'));

          const cV6 = mkWanCell(w.ipv6IsPrefix ? 'IPv6 前缀' : 'IPv6 地址', () => w.ipv6 && copyText(ctx, w.ipv6, `已复制 ${wanTag} IPv6：${w.ipv6}`));
          txt(cV6.val, w.ipv6 ? fmtCompactAddr(w.ipv6) : '未分配');
          cV6.val.title = w.ipv6 || '未分配 IPv6 地址或前缀';
          vis(cV6.copy, Boolean(w.ipv6));
          const cNat = mkWanCell('NAT 类型');
          txt(cNat.val, natText);
          const cRtt = mkWanCell(probeLbl);
          txt(cRtt.val, probeVal);
          cRtt.val.title = probeVal;
          const cUp = mkWanCell('拨号在线时长');
          txt(cUp.val, w.uptime != null ? fmtDuration(w.uptime) : '--');
          return el('details', 'ov-wan-extra-row', sum, el('div', 'ov-wan-live-bar', cV6.el, cNat.el, cRtt.el, cUp.el));
        });
        patchChildren(extraWanHost, rows);
        vis(extraWanHost, true);
      } else {
        patchChildren(extraWanHost, []);
        vis(extraWanHost, false);
      }
    }

    tag(internet.node, 'tone', link.tone);
    txt(internet.step, link.label);
    internet.node.title = [link.type, link.iface, link.label].filter(Boolean).join(' · ');

    tag(line.node, 'tone', optTone);
    txt(line.name, pi.short);
    const ponSub = rxVal != null
      ? (diag.online && !fault(optTone) ? `收光 ${rxVal.toFixed(1)} dBm` : `${diag.title} · ${rxVal.toFixed(1)} dBm`)
      : diag.title;
    txt(line.step, ponSub);
    line.node.title = `${diag.title} · RX ${fmtDbm(rxVal)} · TX ${fmtDbm(pon.tx_dbm)}`;
    txt(shortLbl, diag.online ? (link.type && link.type !== 'WAN' ? link.type : diag.title) : diag.title);

    tag(stageWrap, 'path', flowing ? 'ready' : !netUp ? link.tone : link.wired ? 'bypass' : diag.tone);
    tag(stageWrap, 'online', netUp ? '1' : '0');
    const hasCarrier = flowing || (netUp && link.wired);
    tag(stageWrap, 'traffic', hasCarrier && (rates.down > 0 || rates.up > 0) ? '1' : '0');
    tag(shortBeam, 'live', flowing ? '1' : '0');
    tag(opticalLink, 'live', hasCarrier && (rates.down > 0 || rates.up > 0) ? '1' : '0');
    txt(down, `↓ ${fmtBitRate(rates.down)}`);
    txt(up, `↑ ${fmtBitRate(rates.up)}`);
    rateLink.title = agg ? `采样接口：多线汇总 (${agg.ports.join(' + ')})` : (link.iface ? `采样接口：${link.iface}` : '当前宽带接口速率');
    const coreTone = topTone === 'danger' || topTone === 'warn' ? topTone : 'ok';
    tag(coreNode, 'tone', coreTone);
    tag(coreNode, 'pon', !hasPon ? 'muted' : optTone);
    const radioOn = hasWifi && Boolean(wf.up24 || wf.up5 || wf.wifi7.active && wf.up24 !== false && wf.up5 !== false);
    tag(coreNode, 'radio', radioOn ? 'on' : 'off');
    txt(coreTitle, modelName);

    txt(clientSummary, count == null ? '在线终端 →' : `在线 ${count} 台 →`);

    cls(brWifi.el, `ov-topo-branch is-wifi${wf.degraded ? ' is-warn' : wf.tone === 'ok' ? ' is-ok' : ''}`);
    txt(brWifi.title, wf.degraded ? wf.badge : wf.wifi7.active ? 'Wi-Fi 7' : wf.tone === 'muted' ? wf.badge : 'Wi-Fi');
    brWifi.el.title = wf.info.length ? wf.info.join(' / ') : wf.detail;
    txt(brWifi.valNum, String(wc ?? '—'));
    txt(brWifi.valUnit, ' 台');

    cls(brWired.el, `ov-topo-branch is-wired${lc > 0 || lanUpCnt > 0 ? ' is-ok' : ''}`);
    brWired.el.title = `${lanUpCnt} 个网口已连接`;
    txt(brWired.valNum, String(lc ?? '—'));
    txt(brWired.valUnit, ' 台');

    cls(brSec.el, `ov-topo-branch is-sec${tunTone === 'danger' ? ' is-danger' : tunTone === 'info' ? ' is-info' : tunTone === 'ok' ? ' is-ok' : ''}`);
    brSec.el.title = m.sec.active ? '硬件加速运行中' : 'IPsec';
    if (tunMs != null) { txt(brSec.valNum, tunMs.toFixed(0)); txt(brSec.valUnit, ' ms'); }
    else if (m.sec.active) { txt(brSec.valNum, fmtCount(m.sec.hwPackets)); txt(brSec.valUnit, ' 包'); }
    else { txt(brSec.valNum, m.sec.present ? '待命' : '未启用'); txt(brSec.valUnit, ''); }
    if (fork.lanes.wifi) tag(fork.lanes.wifi, 'live', radioOn && wc > 0 && !wf.degraded ? '1' : '0');
    tag(fork.lanes.wired, 'live', lc > 0 || lanUpCnt > 0 ? '1' : '0');
    tag(fork.lanes.sec, 'live', tunActive && !m.sec.hwErrors ? '1' : '0');
  }

  return { el: card, update, getVerdict, onChange: circuits.onChange, start: () => circuits.start(), stop: () => circuits.stop() };
}
