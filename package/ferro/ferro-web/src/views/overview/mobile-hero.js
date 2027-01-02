// SPDX-License-Identifier: GPL-2.0-only
// Native iOS App-grade compact mobile hero cockpit (<section class="card ov-mob-hero">),
// hidden cleanly on desktop via CSS and reusing computeTopologySnapshot with zero duplication.

import {
  patchChildren, copyText, fmtDuration, fmtSpeedPair, renderAlert,
} from '../../lib/ui-kit.js';
import { renderTopoNodeSvg, renderUiIconSvg } from '../../lib/icons.js';
import { el, btn, txt, cls, vis, fmtCompactAddr, fmtCount } from './helpers.js';
import { computeTopologySnapshot, openHealthAuditModal, openNodeModal } from './topology.js';

export function createMobileHeroCtrl(ctx, getOv, getClients, getRadar, getWanIfaces, getVerdict) {
  const statusDot = el('i', 'status-dot is-muted');
  const statusText = el('span', 'ov-mob-st-lbl', '待采集');
  const modelEl = el('span', 'ov-mob-model', '核心网关');
  const auditBtn = btn('ov-mob-audit-btn', '体检 ›',
    () => openHealthAuditModal(ctx, getOv(), getClients(), getVerdict()),
    { title: '点击运行全链路健康体检', 'aria-haspopup': 'dialog' });
  const topBar = el('div', 'ov-mob-top',
    el('div', 'ov-mob-status', statusDot, statusText, modelEl),
    auditBtn);

  const alertBox = el('div', 'ov-mob-alert');
  vis(alertBox, false);

  const mkRate = (kind, label) => {
    const num = el('b', null, '0');
    const unit = el('span', null, 'bps');
    const box = el('div', `ov-mob-rate-col ${kind}`,
      el('span', 'ov-mob-rate-lbl', label),
      el('div', 'ov-mob-rate-val mono', num, unit));
    return { num, unit, el: box };
  };
  const dnRate = mkRate('is-dn', '↓ 实时下行');
  const upRate = mkRate('is-up', '↑ 实时上行');
  const ratesBar = el('div', 'ov-mob-rates', dnRate.el, upRate.el);

  const mkKpi = (lblText) => {
    const lbl = el('span', null, lblText);
    const val = el('strong', 'mono', '—');
    return { lbl, val, el: el('div', 'ov-mob-kpi', lbl, val) };
  };
  const kDelay = mkKpi('延迟');
  const kOptical = mkKpi('光衰');
  const kClients = mkKpi('在线');
  const kCpu = mkKpi('CPU');
  const kpisBar = el('div', 'ov-mob-kpis', kDelay.el, kOptical.el, kClients.el, kCpu.el);

  const mcWanLbl = el('span', null, '互联网');
  const mcWan = el('span', 'ov-mc-node is-wan', el('span', 'ov-mc-ic', renderUiIconSvg('globe', 13)), mcWanLbl);
  const mcPonLbl = el('span', null, '光路');
  const mcPon = el('span', 'ov-mc-node is-pon', el('span', 'ov-mc-ic', renderTopoNodeSvg('fiber', 13)), mcPonLbl);
  const mcPonLine = el('i', 'ov-mc-line is-pon-line');
  const mcCoreLbl = el('span', null, '核心网关');
  const mcCore = el('span', 'ov-mc-node is-core', el('span', 'ov-mc-ic', renderTopoNodeSvg('router', 13)), mcCoreLbl);
  const mcTail = el('span', 'ov-mc-tail mono', '--台 ›');
  const chainBtn = btn('ov-mob-chain', [
    mcWan, el('i', 'ov-mc-line'),
    mcPon, mcPonLine,
    mcCore, el('i', 'ov-mc-line'),
    mcTail,
  ], () => ctx.store.navigate('overview/topology'), { title: '查看交互式全屏拓扑画布' });

  const mkPill = (clsName, icNode, titleText, onClick) => {
    const title = el('span', 'ov-mp-lbl', titleText);
    const val = el('strong', 'ov-mp-val mono', '--');
    const node = btn(`ov-mob-pill ${clsName}`, [
      el('span', 'ov-mp-ic', icNode),
      title,
      val,
    ], onClick);
    return { el: node, title, val };
  };
  const pWifi = mkPill('is-wifi', renderUiIconSvg('wifi', 14), 'Wi-Fi', () => openNodeModal(ctx, 'wifi', getOv()));
  const pWired = mkPill('is-wired', renderTopoNodeSvg('wired', 14), '有线', () => ctx.store.navigate('clients/list'));
  const pSec = mkPill('is-sec', renderUiIconSvg('shield', 14), 'IPsec', () => ctx.store.navigate('security/proxy'));
  const pillsBar = el('div', 'ov-mob-pills', pWifi.el, pWired.el, pSec.el);

  const wansBox = el('div', 'ov-mob-wans');
  let lastAlertKey = '', lastWanSig = '';

  const buildWanRow = (line, index) => {
    const wanTag = String(line.name || (index === 0 ? 'WAN' : `WAN${index + 1}`)).toUpperCase();
    const dotCls = line.up ? 'is-ok' : 'is-warn';
    const ipTxt = line.ipv4 || (line.up ? '已联网' : '未获取');
    const stTxt = line.up ? '在线' : '断开';
    const copyV4Btn = line.ipv4
      ? btn('ov-copy-mini', renderUiIconSvg('copy', 12), (ev) => {
          ev.stopPropagation();
          copyText(ctx, line.ipv4, `已复制 ${wanTag} IPv4：${line.ipv4}`);
        }, { title: `复制 ${wanTag} IPv4`, 'aria-label': `复制 ${wanTag} IPv4` })
      : null;
    const copyV6Btn = line.ipv6
      ? btn('ov-copy-mini', renderUiIconSvg('copy', 12), (ev) => {
          ev.stopPropagation();
          copyText(ctx, line.ipv6, `已复制 ${wanTag} IPv6：${line.ipv6}`);
        }, { title: `复制 ${wanTag} IPv6`, 'aria-label': `复制 ${wanTag} IPv6` })
      : null;

    const sum = el('summary', 'ov-mob-wan-sum',
      el('i', `status-dot ${dotCls}`),
      el('span', 'ov-mw-name mono', wanTag),
      el('span', 'ov-mw-ip mono', ipTxt),
      el('span', `ov-mw-st${line.up ? ' is-up' : ''}`, stTxt));
    const detail = el('div', 'ov-mob-wan-detail',
      el('div', 'ov-mw-d-row', el('span', 'ov-wan-lbl', 'IPv4'), el('div', 'ov-wan-val-row', el('span', 'ov-wan-val mono', ipTxt), copyV4Btn)),
      el('div', 'ov-mw-d-row', el('span', 'ov-wan-lbl', line.ipv6IsPrefix ? 'IPv6 前缀' : 'IPv6'), el('div', 'ov-wan-val-row', el('span', 'ov-wan-val mono', line.ipv6 ? fmtCompactAddr(line.ipv6) : '未分配'), copyV6Btn)),
      el('div', 'ov-mw-d-row', el('span', 'ov-wan-lbl', line.probeLbl), el('span', 'ov-wan-val mono', line.probeVal)),
      el('div', 'ov-mw-d-row', el('span', 'ov-wan-lbl', 'NAT / 时长'), el('span', 'ov-wan-val mono', `${line.natText} · ${line.uptimeText}`)));
    return el('details', 'ov-mob-wan-row', sum, detail);
  };

  const section = el('section', 'card ov-mob-hero',
    topBar, alertBox, ratesBar, kpisBar, chainBtn, pillsBar, wansBox);

  function update(ov, clients, radarSt = getRadar?.(), wanIfaces = getWanIfaces?.()) {
    const snap = computeTopologySnapshot(ctx, ov, clients, radarSt, wanIfaces, getVerdict());
    const {
      hasPon, hasWifi, m, home, wf, pi, link, netUp,
      alertInfo, topTone, topLabel, delayMs, rxVal,
      allWans, wanSnap, natText, rttText, describeExtraWan, rates,
      modelName, count, wc, lc, lanUpCnt, tunMs,
    } = snap;

    cls(statusDot, `status-dot is-${topTone}`);
    txt(statusText, topLabel);
    txt(modelEl, modelName);

    const showAlert = alertInfo
      ? (alertInfo[1] === topLabel ? (alertInfo[2] ? [alertInfo[0], alertInfo[2], ''] : null) : alertInfo)
      : null;
    const ak = showAlert ? showAlert.join('|') : '';
    if (ak !== lastAlertKey) {
      lastAlertKey = ak;
      patchChildren(alertBox, showAlert ? [renderAlert(showAlert[0], showAlert[1], showAlert[2])] : []);
      vis(alertBox, Boolean(showAlert));
    }

    const dn = rates.down == null ? { val: '--', unit: '' } : fmtSpeedPair(rates.down);
    const up = rates.up == null ? { val: '--', unit: '' } : fmtSpeedPair(rates.up);
    txt(dnRate.num, dn.val);
    txt(dnRate.unit, dn.unit);
    txt(upRate.num, up.val);
    txt(upRate.unit, up.unit);

    txt(kDelay.val, delayMs != null ? `${delayMs.toFixed(1)}ms` : '—');
    if (hasPon) {
      txt(kOptical.lbl, '光衰');
      txt(kOptical.val, rxVal != null ? `${rxVal.toFixed(1)}dBm` : '—');
    } else {
      txt(kOptical.lbl, '外网');
      txt(kOptical.val, netUp ? '在线' : '断开');
    }
    txt(kClients.val, count != null ? `${count}台` : '—');
    txt(kCpu.val, m.cTot != null ? `${m.cTot}%` : '—');

    vis(mcPon, hasPon);
    vis(mcPonLine, hasPon);
    txt(mcPonLbl, pi.short);
    txt(mcCoreLbl, modelName);
    txt(mcTail, `${count ?? '--'}台 ›`);

    vis(pWifi.el, hasWifi);
    pillsBar.dataset.cols = hasWifi ? '3' : '2';
    txt(pWifi.title, wf.wifi7.active ? 'Wi-Fi 7' : 'Wi-Fi');
    txt(pWifi.val, `${wc ?? '—'}台`);
    txt(pWired.val, lc != null ? `${lc}台` : `${lanUpCnt}口`);
    if (tunMs != null) txt(pSec.val, `${tunMs.toFixed(0)}ms`);
    else if (m.sec.active) txt(pSec.val, fmtCount(m.sec.hwPackets));
    else txt(pSec.val, m.sec.present ? '待命' : '关闭');

    const lineList = allWans.map((w, i) => {
      if (i === 0) {
        return {
          name: w.name || 'WAN',
          up: Boolean(netUp && w.up !== false),
          ipv4: w.ipv4 || (link.bridge ? '桥接透传' : netUp ? '已联网' : '未获取'),
          ipv6: w.ipv6 || '',
          ipv6IsPrefix: Boolean(w.ipv6IsPrefix),
          probeLbl: '探测 / DNS',
          probeVal: rttText,
          natText,
          uptimeText: wanSnap.uptime != null ? fmtDuration(wanSnap.uptime) : (home.device?.uptime_sec != null ? fmtDuration(home.device.uptime_sec) : '--'),
        };
      }
      const ex = describeExtraWan(w);
      return {
        name: w.name || `WAN${i + 1}`,
        up: Boolean(w.up),
        ipv4: w.ipv4 || (w.up ? '已联网' : '未获取'),
        ipv6: w.ipv6 || '',
        ipv6IsPrefix: Boolean(w.ipv6IsPrefix),
        probeLbl: ex.probeLbl,
        probeVal: ex.probeVal,
        natText,
        uptimeText: w.uptime != null ? fmtDuration(w.uptime) : '--',
      };
    });
    const wanSig = lineList.map((l) => `${l.name}|${l.up ? 1 : 0}|${l.ipv4}|${l.ipv6}|${l.probeVal}|${l.natText}`).join(';');
    if (wanSig !== lastWanSig) {
      lastWanSig = wanSig;
      patchChildren(wansBox, lineList.map(buildWanRow));
    }
  }

  return { el: section, update };
}
