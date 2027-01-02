// SPDX-License-Identifier: GPL-2.0-only
// Full-link health audit modal (decoupled from topology.js so wifi-deck & index share cleanly).

import { ponInfo, renderBadge } from '../../lib/ui-kit.js';
import { isWifi } from '../../lib/client-access.js';
import { svgEl as sEl } from '../../lib/dom.js';
import { overviewLink } from '../../lib/link-state.js';
import {
  hasPon, hasWifi, hasMlo, offloadKind, hasNpu, isZxNpu, hasBttlSec, hasHwCrypto, cryptoKind,
} from '../../lib/caps.js';
import {
  el, btn, probeRtt, fmtDbm, fmtCount, modalFooter,
  deriveWifiStatus, diagnosePonStage, extractSys,
} from './helpers.js';

export function openHealthAuditModal(ctx, ov, clients, verdict) {
  const caps = ctx?.board?.capabilities || ov?.capabilities || {};
  const _hasPon = hasPon(caps), _hasWifi = hasWifi(caps), _hasMlo = hasMlo(caps);
  const _kind = offloadKind(caps), _hasNpu = hasNpu(caps), _isZx = isZxNpu(caps);
  const _hasBttl = hasBttlSec(caps), _hasHwCrypto = hasHwCrypto(caps), _cKind = cryptoKind(caps);
  const _wifiOff = String(caps?.wifi_offload || '').trim().toLowerCase();
  const m = extractSys(ov), home = m.home, pon = home.pon || {}, wan = home.wan || {}, wf = deriveWifiStatus(ov);
  const pi = ponInfo(pon), diag = diagnosePonStage(pon, pi), link = overviewLink(home, verdict);
  const { up: netUp, iface: wIf, wired: isPhys } = link;
  const rx = pon.rx_dbm != null && !Number.isNaN(+pon.rx_dbm) ? +pon.rx_dbm : null;
  const rtt = probeRtt(wan.rtt_ms);
  const on = Array.isArray(clients) ? clients.filter((c) => c && c.online !== false) : [];
  const wc = on.length ? on.filter(isWifi).length : +(home.clients?.wireless ?? m.npu.wifi?.stas ?? 0);

  const items = [];
  const push = (title, score, max, tone, status, detail, route) => items.push({ title, score, max, tone, status, detail, route });

  if (_hasPon && diag.online) {
    if (rx != null && rx >= -24 && rx <= -8) push('光路光衰余量', 15, 15, 'ok', '充沛', `${pi.short} ${pi.stateTag} · RX ${fmtDbm(rx)}`, 'wan/pon');
    else if (rx != null && rx >= -27 && rx <= -6) push('光路光衰余量', 9, 15, 'warn', '临界', `${pi.short} ${pi.stateTag} · RX ${fmtDbm(rx)}`, 'wan/pon');
    else if (rx == null) push('光路光衰余量', 12, 15, 'info', '在线', `${pi.short} ${pi.stateTag} · 光功率未采集`, 'wan/pon');
    else push('光路光衰余量', 4, 15, 'danger', '告警', `RX ${fmtDbm(rx)} 超出建议区间 (-24 ~ -8 dBm)`, 'wan/pon');
  } else if ((!_hasPon || isPhys) && netUp) {
    push('上联物理链路', 15, 15, 'ok', '在线', `以太网 WAN (${(wIf || 'wan').toUpperCase()}) 正常上联`, 'wan/interfaces');
  } else if (!_hasPon) {
    push('上联物理链路', 0, 15, link.tone === 'muted' ? 'muted' : 'danger', '未连通', link.detail || '请检查 WAN 网口与拨号配置', 'wan/interfaces');
  } else if (diag.tone === 'muted') {
    push('光路注册', 0, 15, 'muted', diag.title, diag.reason, 'wan/pon');
  } else {
    push('光路光衰余量', 0, 15, diag.tone, '未注册', `${pi.short} ${pon.state || '等待注册'}`, 'wan/pon');
  }

  if (_hasNpu) {
    const fwdTitle = _isZx ? 'NPU 转发硬解率' : _kind === 'mtk_wed' ? 'PPE 硬件卸载率' : '硬件转发卸载率';
    const route = _isZx ? 'lab/hwdiag' : 'overview/connections';
    if (m.hasFt) {
      const sc = Math.round((m.ftPct / 100) * 20);
      const zcamSub = _isZx ? ` · ZCAM ${m.zcC && m.zcU != null ? `${m.zcU}/${m.zcC}` : '--'}` : '';
      push(fwdTitle, sc, 20, m.ftPct >= 80 ? 'ok' : m.ftPct >= 40 ? 'warn' : 'danger', `${m.ftPct}%`,
        `转发硬解 ${m.ftHw}/${m.ftTot} · 硬件流 ${m.ddrF}${zcamSub}`, route);
    } else if (_isZx && m.l2Active) {
      push(fwdTitle, 20, 20, 'ok', 'L2 直通', `L2 硬件桥已激活 (${m.l2brPonBridges})`, route);
    } else if (m.hwF > 0) {
      const pct = m.hwR.pct ?? 0;
      push(fwdTitle, Math.round((pct / 100) * 20), 20, pct >= 70 ? 'ok' : 'warn', `${pct}%`, `硬解 ${m.hwR.text} · 硬件流 ${m.ddrF}`, route);
    } else if (m.ctTot === 0) {
      push(fwdTitle, 16, 20, 'info', '空闲', '当前无活跃转发连接，硬件引擎待命', route);
    } else {
      push(fwdTitle, 0, 20, 'danger', '未命中', `${m.hwR.text} · 活跃连接 ${m.ctTot} 条`, route);
    }
  } else if (_kind === 'software_flowtable') {
    const swOff = +(m.off.flowtable_offloaded ?? m.homeNpu.flowtable_offloaded ?? m.npuTop.flowtable_offloaded ?? 0);
    const ftDone = m.hasFt ? `${m.ftPct}% (${m.ftHw}/${m.ftTot})` : swOff > 0 ? `${swOff} 条快转` : '已就绪';
    push('软件流表快转', 20, 20, 'ok', m.hasFt ? `${m.ftPct}%` : '已就绪',
      `Linux 软件流表数据面 (${ftDone}) · 活跃连接 ${m.ctTot} 条`, 'overview/connections');
  } else {
    push('内核路由转发', 18, 20, 'ok', '正常运行', `标准内核路由转发 · 活跃连接 ${m.ctTot} 条`, 'overview/connections');
  }

  const _hasWoe = _hasWifi && (_wifiOff === 'zte_woe' || (!_wifiOff && _isZx));
  const _hasWed = _hasWifi && _wifiOff === 'mtk_wed';
  const woeTitle = _hasMlo ? 'WOE Wi-Fi 7 引擎' : 'WOE 无线加速';
  if (_hasWoe) {
    if (m.woe.active) {
      push(woeTitle, m.woe.errors === 0 ? 15 : 7, 15, m.woe.errors === 0 ? 'ok' : 'warn',
        m.woe.errors === 0 ? '零错误' : `${m.woe.errors} 错`, `${m.woe.stas} STA 硬件无线加速`, 'lab/hwdiag');
    } else {
      push(woeTitle, 11, 15, 'muted', '待激活', '当前无线经 CPU 或无无线流量', 'lab/hwdiag');
    }
  } else if (_hasWed) {
    push('MTK WED 无线加速', wf.tone === 'warn' ? 10 : 15, 15, wf.tone === 'warn' ? 'warn' : 'ok',
      wf.wifi7.active ? '加速中' : '就绪', `无线硬件卸载 · 终端 ${wc} 台`, 'wireless/radios');
  }

  if (_hasBttl) {
    if (m.sec.present && m.sec.hwErrors > 0) {
      push('BTTL SEC 硬解加密', 3, 10, 'danger', `${m.sec.hwErrors} 错`, `硬件加解密累计错误 ${m.sec.hwErrors}`, 'security/vpn');
    } else if (m.sec.present && m.sec.active) {
      push('BTTL SEC 硬解加密', 10, 10, 'ok', '加速中', `已硬解 ${fmtCount(m.sec.hwPackets)} 包 · 0 错`, 'security/vpn');
    } else if (m.sec.present) {
      push('BTTL SEC 硬解加密', 10, 10, 'info', '待命', 'BTTL SEC 密码引擎就绪待命', 'security/vpn');
    } else {
      push('BTTL SEC 硬解加密', 8, 10, 'muted', '未启用', '未检测到 SEC 隧道负载', 'security/proxy');
    }
  } else if (_hasHwCrypto) {
    const cTitle = _cKind === 'aes_ni' ? 'AES-NI 硬件加密' : _cKind === 'armv8_ce' ? 'ARMv8 CE 硬件加密' : '硬件密码加速';
    push(cTitle, 10, 10, m.sec.active ? 'ok' : 'info', m.sec.active ? '加速中' : '就绪',
      m.sec.active ? `已硬件加解密 ${fmtCount(m.sec.hwPackets)} 包` : '处理器硬件密码指令集已启用', 'security/proxy');
  }

  if (_hasWifi) {
    const wTitle = _hasMlo ? 'Wi-Fi 7 MLO 与无线' : '无线射频与连接';
    if (wf.degraded) {
      push(wTitle, 5, 15, 'warn', wf.badge, wf.reason || wf.detail, 'wireless/radios');
    } else if (_hasMlo && wf.wifi7.active) {
      push(wTitle, 15, 15, 'ok', 'MLO 在线', `${wf.detail} · 无线终端 ${wc} 台`, 'wireless/radios');
    } else if (wf.tone === 'ok') {
      push(wTitle, 13, 15, 'ok', wf.badge, `${wf.detail} · 无线终端 ${wc} 台`, 'wireless/radios');
    } else {
      push(wTitle, 10, 15, 'muted', wf.badge, wf.detail, 'wireless/radios');
    }
  }

  if (netUp && link.tone === 'warn') {
    push('外网连通与延迟', Math.round((15 * verdict.online) / verdict.total), 15, link.tone, link.label, link.detail, 'wan/multiwan');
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
  push('配置安全回滚保护', f6.pure_rust_tx !== false ? 10 : 8, 10, 'ok', '已开启', '网络变更未确认时自动恢复', 'system/ledger');

  const rawScore = items.reduce((acc, it) => acc + it.score, 0);
  const rawMax = Math.max(1, items.reduce((acc, it) => acc + it.max, 0));
  const total = Math.round((rawScore * 100) / rawMax);
  const [grade, gTone, ringCol] = verdict?.total > 1 && link.tone !== 'ok' ? [link.label, link.tone, 'var(--warn)']
    : total >= 90 ? ['全链路极佳', 'ok', 'var(--ok)']
    : total >= 75 ? ['运行良好', 'info', 'var(--accent)']
    : total >= 55 ? ['建议关注', 'warn', 'var(--warn)']
    : ['存在异常', 'danger', 'var(--danger)'];

  const hintParts = [
    _hasPon ? '光路收光' : '上联链路',
    _hasNpu ? '硬件转发引擎' : _kind === 'software_flowtable' ? '软件流表' : '路由转发',
    ...(_hasWoe || _hasWed ? ['无线加速'] : []),
    ...(_hasBttl || _hasHwCrypto ? ['硬件加密'] : []),
    ...(_hasWifi ? [_hasMlo ? 'Wi-Fi 7 MLO' : '无线网络'] : []),
    '外网延迟',
  ];

  const ring = sEl('svg', { class: 'score-ring', viewBox: '0 0 100 100', 'aria-hidden': 'true' },
    sEl('circle', { cx: 50, cy: 50, r: 42, fill: 'none', stroke: 'var(--el-1-border)', 'stroke-width': 7 }),
    sEl('circle', {
      cx: 50, cy: 50, r: 42, fill: 'none', stroke: ringCol, 'stroke-width': 7, 'stroke-linecap': 'round',
      pathLength: 100, 'stroke-dasharray': `${total} 100`, transform: 'rotate(-90 50 50)', class: 'score-arc',
    }),
    (() => { const t = sEl('text', { x: 50, y: 54, 'text-anchor': 'middle', fill: 'var(--ink-1)', 'font-size': 24, 'font-weight': 700 }); t.textContent = String(total); return t; })(),
    (() => { const t = sEl('text', { x: 50, y: 71, 'text-anchor': 'middle', fill: 'var(--ink-3)', 'font-size': 12 }); t.textContent = '/ 100'; return t; })()
  );

  const body = el('div', 'stack',
    el('div', 'health-audit-hero',
      ring,
      el('div', 'stack',
        el('div', 'row', el('strong', 't-title', grade), renderBadge(gTone, `${total} 分`)),
        el('div', 'hint', `综合当前${hintParts.join('、')}实时评估。`)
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

  const secondaryNav = _isZx ? ['lab/hwdiag', '硬件引擎诊断 →', false] : ['overview/connections', '活跃连接与转发 →', false];
  const footerLinks = total < 95
    ? [secondaryNav, ['system/ledger', '配置记录 →', false], ['system/setup', '一键满速调优 →', true]]
    : [secondaryNav, ['system/ledger', '配置记录 →', true]];
  ctx.store.openModal('全链路健康体检', body, modalFooter(ctx, ...footerLinks));
}
