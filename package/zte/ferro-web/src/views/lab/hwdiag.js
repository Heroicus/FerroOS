// SPDX-License-Identifier: GPL-2.0-only
// Lab Domain: Precision Hardware Engine Diagnostics & Multi-Target Latency Probe

import {
  h,
  patchChildren,
  fmtBytes,
  fmtHwOffloadRatio,
  ponInfo,
  preserveUiState,
  renderAlert,
  renderBadge as rb,
  renderCard,
  renderDataTable,
  renderRadarGrid,
  renderSectionHeader,
} from '../../lib/ui-kit.js';
import {
  NO_ZX, GOV_LABEL, arr, cat, chipOf, num, pos, nowS, fi, fp, fPct, fTmp,
  fclk, errMsg, tTone, toast, go, optMeta, D, S, dot, B, navB, cHead,
  actAlert, pbar, metricTile, pill, subRoute,
} from './common.js';

const isWifiCli = (c) =>
  Boolean(
    c &&
      c.online !== false &&
      (/^(wifi|wireless)$/.test(c.access_type || '') || c.kind === 'wireless' || c.mld_sta === true || c.access === 'MLO' || c.wifi_standard || c.signal_dbm != null)
  );

function parseSec(raw) {
  const s = String(raw || '').trim();
  const o = { has: Boolean(s), kat: null, gcm: false, sha: false, sm4: false, irqs: 0, pkts: 0, bytes: 0, err: 0, trng: 0, algs: [], fbk: 0 };
  if (!s) return o;
  const rx = (k) => new RegExp(`(?:^|\\n)\\s*${k}\\s*:\\s*([^\\n]+)`).exec(s)?.[1] || '';
  const kN = (line, k) => +(new RegExp(`(?:^|\\s)${k}=(\\d+)`).exec(line)?.[1] || 0);
  o.kat = (rx('kat_selftest').split(/\s+/)[0] || '').toUpperCase() || null;
  o.gcm = /^ENABLED/i.test(rx('aes_gcm_hw'));
  o.sm4 = rx('sm4_hw_opcodes').includes('cbc=0x');
  const l1 = rx('pd1_hw_fifo');
  const lcd = rx('cdev_crypto');
  o.irqs = kN(rx('pd0_hw_fifo'), 'irqs') + kN(rx('pd1_completion'), 'sec_irqs');
  o.trng = +rx('trng_bytes_out').split(/\s+/)[0] || 0;
  let aE = 0;
  let aC = 0;
  let aB = 0;
  let aEr = 0;
  const algIdx = s.search(/Algorithm\s+Enqueued/i);
  if (algIdx >= 0) {
    for (const m of s.slice(algIdx).matchAll(/(?:^|\n)\s*(\S+)\s+(\d+)\s+(\d+)\s+(\d+)\s+(\d+)\s+(\d+)/g)) {
      o.algs.push({ name: m[1], completed: +m[3], bytes: +m[4], errors: +m[5], fallbacks: +m[6] });
      aE += +m[2];
      aC += +m[3];
      aB += +m[4];
      aEr += +m[5];
      o.fbk += +m[6];
      if (/sha256/i.test(m[1])) o.sha = true;
    }
  }
  o.pkts = (aC || kN(l1, 'cmp') || aE || kN(l1, 'enq')) + kN(lcd, 'ops');
  o.bytes = (aB || kN(l1, 'bytes')) + kN(lcd, 'bytes');
  o.err = (+rx('err_irqs').split(/\s+/)[0] || 0) + aEr + kN(lcd, 'err');
  return o;
}

function bandInfo(b, r, mlo, mloOn) {
  const dis = r?.disabled === true;
  const ap = String(b?.ap_state || '').toUpperCase();
  const rs = String(r?.ready_state || '').toUpperCase();
  const st = dis ? 'disabled' : r?.ap_enabled === false || rs === 'DEGRADED_NOT_ENABLED' || ap === 'DISABLED' ? 'degraded' : r?.ap_enabled === true || ap === 'ENABLED' ? 'healthy' : 'unknown';
  const ch = pos(b?.channel, /^\d+$/.test(String(r?.active_channel ?? '')) ? r.active_channel : null);
  const cCh = String(r?.channel ?? '').trim();
  const chT = ch ? `信道 ${ch}` : st === 'degraded' ? (/^auto$/i.test(cCh) ? '自动信道待就绪' : '暂未广播') : cCh ? (/^auto$/i.test(cCh) ? '自动信道' : `信道 ${cCh}`) : '--';
  const bw = pos(b?.width_mhz, r?.active_width_mhz);
  const mBw = /(\d{2,3})$/.exec(String(r?.htmode || '').trim());
  const mld = dis
    ? '已停用'
    : (b?.mld || mlo?.active) && st === 'healthy'
      ? 'MLO 聚合生效'
      : (mloOn || mlo?.configured) && st === 'degraded'
        ? 'MLO 链路中断'
        : (mloOn || mlo?.configured) && mlo?.active === false
          ? 'MLO 待就绪'
          : '';
  return {
    st,
    accel: b?.en === true ? true : b?.en === false ? false : dis ? false : null,
    pkts: num(b?.hw_free, r?.woe_hw_free),
    batches: num(b?.batches, r?.woe_batches),
    summary: cat(chT, bw ? `${bw} MHz` : mBw ? `${mBw[1]} MHz` : r?.htmode, mld),
  };
}

function buildProbeCard(ctx, pr, onRun) {
  const ls = arr(pr.targets);
  const ok = ls.filter((t) => t?.ok && t.rtt_ms != null && Number.isFinite(+t.rtt_ms)).length;
  const bd = pr.loading ? rb('info', '探测中…') : pr.error ? rb('danger', '探测失败') : ls.length ? rb(ok === ls.length ? 'ok' : ok ? 'warn' : 'danger', `${ok}/${ls.length} 节点可达`) : rb('muted', '按需探测');
  const body = pr.error
    ? D('stack', renderAlert('danger', '链路探测失败', pr.error), ls.length ? renderRadarGrid(ls) : null)
    : pr.loading && !ls.length
      ? D('empty-box', '正在向公网基准节点发起延迟探测…')
      : !ls.length
        ? D('soft-panel spread', S('hint', '并发测试多路国内门户、公共 DNS 与国际节点往返延迟，评估当前出口网络质量。'), navB(ctx, 'services/tools', '网络工具箱'))
        : D('stack', renderRadarGrid(ls), D('spread', S('hint mono', pr.upd ? `最近探测 ${fclk(pr.upd)}` : ''), navB(ctx, 'services/tools', '网络工具箱')));
  return renderCard(cHead('多目标链路延迟探针', bd, B(pr.loading ? '探测中…' : '执行链路探针', onRun, 'btn-primary', { disabled: pr.loading })), body);
}

function buildSecCard(ctx, sec, err, diagPre) {
  const raw = typeof sec?.sec_stats_raw === 'string' ? sec.sec_stats_raw : '';
  const p = parseSec(raw);
  const pre = sec?.sec_debugfs_present ?? diagPre ?? null;
  const tuns = arr(sec?.tunnels);
  const sa = tuns.filter((t) => t && t.enabled !== false).length;
  const [bt, bl] =
    err && !sec ? ['danger', '暂不可用'] : p.kat === 'FAILED' ? ['danger', '自检异常'] : p.kat === 'PASSED' ? ['ok', '硬件自检通过'] : pre ? ['info', '引擎已就绪'] : pre === false ? ['muted', '按需待机'] : ['muted', '待采集'];

  const nodes = [];
  if (err && !sec) {
    nodes.push(renderAlert('warn', '硬件加密状态暂不可用', err));
  } else {
    const caps = [p.gcm && 'AES-GCM', p.sha && 'SHA-256', p.sm4 && 'SM4 国密', sec?.sec_crypto_offload === 'Supported' && 'IPsec 隧道硬解'].filter(Boolean);
    const drv = p.kat === 'PASSED' ? '在线 · 自检通过' : p.kat === 'FAILED' ? '自检异常' : pre ? '引擎在线' : pre === false ? '待机中' : '--';
    nodes.push(
      D(
        'grid-2',
        metricTile('加密引擎状态', drv, caps.length ? caps.join(' · ') : '芯片级加解密协处理器', p.kat === 'FAILED' ? 'danger' : p.kat === 'PASSED' || pre ? 'ok' : 'muted'),
        metricTile('活跃加密隧道', sec ? `${sa} / ${tuns.length} 条` : '--', sec?.forwarding_path === 'cpu_kernel_xfrm' ? '硬件协处理与内核协同' : '支持点对点加密组网', sa > 0 ? 'ok' : 'muted'),
        metricTile('硬件加解密吞吐', p.has ? fp(p.pkts) : '--', p.has ? `累计流量 ${fmtBytes(p.bytes)}` : '隧道连接后自动统计', p.pkts > 0 ? 'info' : 'muted'),
        metricTile('校验错误与回退', p.has ? `${fi(p.err)} / ${fi(p.fbk)}` : '— / —', p.has ? `硬件真随机熵 ${fmtBytes(p.trng)}` : '零校验错误', p.err > 0 ? 'danger' : 'ok')
      )
    );
    if (p.algs.length) {
      nodes.push(
        renderDataTable(
          [
            { key: 'name', label: '硬件算法', mono: true },
            { key: 'completed', label: '完成帧数', mono: true, render: (r) => fi(r.completed) },
            { key: 'bytes', label: '处理流量', mono: true, render: (r) => fmtBytes(r.bytes) },
            { key: 'errors', label: '错误 / 回退', mono: true, align: 'right', render: (r) => `${fi(r.errors)} / ${fi(r.fallbacks)}` },
          ],
          p.algs
        )
      );
    }
  }
  return renderCard(cHead('硬件加密协处理引擎', rb(bt, bl), navB(ctx, 'security/vpn', 'VPN 设置')), D('stack', ...nodes));
}

function buildHwDiag(ctx, st, act) {
  const { diag, ov, rad, cli, sec, errs, upd, prb } = st;
  const hasCore = Boolean(diag || ov);
  const root = D('stack');
  const hm = ov?.home || {};
  const nl = ov?.npu_live || {};
  const ofl = nl.offload || {};
  const sl = nl.system || {};
  const wl = nl.wifi || {};
  const hc = hm.cpu || {};
  const hMem = hm.memory || {};
  const ht = hm.thermal || {};
  const hn = hm.npu || {};
  const hw = hm.wifi || {};
  const hp = hm.pon || {};
  const bid = String(diag?.board_id || ov?.board_id || ctx.board?.board_id || '').toLowerCase();
  const model = hm.device?.model || ctx.board?.model || (bid ? bid.toUpperCase() : 'FerroOS');
  const wChip = diag?.wifi_chipset || chipOf(bid);
  const hasZx = !NO_ZX.has(bid);
  const pi = ponInfo(hp);

  const ageD = pos(ofl.age_depth);
  const np = ov?.npu || {};
  const ovC = np.conntrack_complete;
  const dgC = diag?.conntrack_complete;
  const [ctOk, ctTot, ctHw, ctSw] =
    ovC === true && num(np.ct_total) !== null
      ? [true, num(np.ct_total), num(np.ct_hw_offload), num(np.ct_sw_offload)]
      : num(ofl.conntrack_total) !== null
        ? [ovC !== false, num(ofl.conntrack_total), num(ofl.conntrack_hw), ofl.conntrack_offload != null && num(ofl.conntrack_hw) != null ? Math.max(0, +ofl.conntrack_offload - num(ofl.conntrack_hw)) : num(diag?.conntrack_sw_offload)]
        : diag && dgC !== false && num(diag.conntrack_total) !== null
          ? [dgC ?? true, num(diag.conntrack_total), num(diag.conntrack_hw_offload), num(diag.conntrack_sw_offload)]
          : [ovC === false || dgC === false ? false : null, null, null, null];

  const hwFlows = num(ofl.hw_flows, ctHw);
  const ddrPct = hwFlows !== null && ageD ? Math.min(100, (hwFlows / ageD) * 100) : null;
  const hwR = ctOk === false ? { text: '统计同步中', tone: 'warn' } : ctTot === null || ctHw === null ? { text: '--', tone: 'muted' } : fmtHwOffloadRatio(ctHw, ctTot);
  const zUsed = num(ofl.zcam_used, diag?.zcam_used, np.zcam_used, hn.zcam_used);
  const zCap = pos(ofl.zcam_capacity, diag?.zcam_capacity, np.zcam_capacity, hn.zcam_capacity);
  const zPct = zUsed !== null && zCap ? Math.min(100, (zUsed / zCap) * 100) : null;
  const zRdy = diag?.zcam_ready ?? np.zcam_ready ?? ofl.ready ?? null;
  const npuErr = num(ofl.error);
  const npuPend = num(ofl.pending);
  const { esp_rss: er, esp_ipv6: e6, qos_enabled: qe, l2br_armed: l2, fullcone_active: fca, fullcone: fc0, tcp_cc: tcc } = ofl;
  const l2Obj = diag?.l2br || null;
  const l2Armed = np.l2br_ppu_armed ?? (l2Obj?.present ? l2Obj.ppu_armed : l2);
  const l2Unmapped = +(np.l2br_unmapped_rejects ?? l2Obj?.unmapped_rejects ?? 0);
  const l2RejDev = l2Unmapped > 0 ? l2Obj?.reject_dev || '' : '';
  const l2PonBr = +(np.l2br_pon_bridges ?? l2Obj?.pon_bridges ?? 0);
  const l2FdbHw = +(np.l2br_fdb_hw ?? l2Obj?.fdb_hw ?? 0);
  const l2Healthy = l2Unmapped === 0 && l2PonBr > 0 && l2Armed === true;
  const hwZero = !l2Healthy && ((ctOk === true && ctTot > 0 && ctHw === 0) || (diag?.hw_offload_zero_warning === true && (ctHw === null || ctHw === 0)));
  const fHw = ofl.flow_offloading_hw ?? hn.hw_offload_enabled ?? null;
  const fSw = ofl.flow_offloading ?? hn.offload_enabled ?? null;

  const khzM = (...vs) => {
    const k = pos(...vs);
    return k ? Math.round(k / 1000) : null;
  };
  const c0M = khzM(hc.cpu0_khz, sl.cpu_cur_khz);
  const cTot = num(hc.total_pct);
  const rawGov = String(hc.governor || sl.cpu_gov || '').trim().toLowerCase();
  const govText = GOV_LABEL[rawGov] || rawGov || '自动调频';
  const memT = pos(hMem.total_kb, sl.mem_total_kb, ov?.memory?.total_kb);
  const memA = num(hMem.avail_kb, sl.mem_avail_kb, diag?.mem_available_kib, ov?.memory?.available_kb);
  const tSoc = num(ht.soc_c, sl.temp_cpu_c, diag?.soc_temp_millic != null ? +diag.soc_temp_millic / 1000 : null);
  const tW5 = num(ht.wifi5_c, sl.temp_wifi5_c);
  const tW24 = num(ht.wifi24_c, sl.temp_wifi24_c);
  const tOpt = num(ht.optical_c, hp.temp_c);
  const ponOpt = optMeta(hp.rx_dbm);
  const hasPon = (ctx.board?.capabilities?.has_pon ?? ov?.capabilities?.has_pon) !== false;

  const bands = arr(wl.bands);
  const radios = arr(rad?.radios);
  const mlo = ov?.wifi7_live?.mlo || rad?.wifi7_live?.mlo || {};
  const mloOn = Boolean(rad?.mlo_enabled || mlo?.configured);
  const b24 = bandInfo(bands[0] || {}, radios.find((r) => /2/.test(r?.band || '') || r?.name === 'radio0'), mlo, mloOn);
  const b5 = bandInfo(bands[1] || {}, radios.find((r) => /5/.test(r?.band || '') || r?.name === 'radio1'), mlo, mloOn);
  const woeOn = wl.woe_enabled ?? hw.woe_enabled ?? null;
  const woeTot = b24.pkts !== null || b5.pkts !== null ? (b24.pkts || 0) + (b5.pkts || 0) : null;
  const woeSta = num(wl.stas, hw.stas);
  const wifiCnt = Array.isArray(cli?.clients) ? cli.clients.filter(isWifiCli).length : num(hm.clients?.wireless, woeSta);
  const deg = [b24.st === 'degraded' && '2.4 GHz', b5.st === 'degraded' && '5 GHz'].filter(Boolean);
  const mloWarn = (mloOn || mlo?.configured) && (deg.length > 0 || (mlo?.active === false && Boolean(mlo?.reason || mlo?.last_error)));

  const hasEv = ofl.ready != null || zRdy != null || ctTot != null || hwFlows != null || zUsed != null;
  const [tt, tl] = !hasCore
    ? ['danger', '遥测暂不可用']
    : npuErr > 0
      ? ['danger', `转发错误 ${fi(npuErr)}`]
      : deg.length
        ? ['warn', `${deg.join(' / ')} 未广播`]
        : l2Unmapped > 0
          ? ['warn', '二层桥走软转发']
          : ofl.ready === false || zRdy === false
            ? ['warn', '加速引擎待就绪']
            : hwZero
              ? ['warn', '硬件流表待命中']
              : fHw === false
                ? ['warn', '硬件加速已关闭']
                : errs.length
                  ? ['warn', '部分数据同步中']
                  : hasEv
                    ? ['ok', '已检测到硬件加速活动']
                    : ['muted', '实时采集中'];

  root.appendChild(renderSectionHeader('硬件引擎', `${model} · ${wChip}${upd ? ` · 实时更新 ${fclk(upd)}` : ''}`, rb(tt, tl)));

  if (!hasCore) {
    root.appendChild(
      D(
        'stack',
        renderAlert('danger', '暂未获取到硬件引擎遥测数据', errs.map((e) => `${e.label}：${e.message}`).join('；') || '设备诊断服务无响应'),
        D('row', B('重新检测', act.onRetry, 'btn-primary'))
      )
    );
    return root;
  }
  if (errs.length) root.appendChild(actAlert('warn', `部分状态接口暂未响应（${errs.length} 项）`, errs.map((e) => `${e.label} (${e.message})`).join(' · '), '重试连接', act.onRetry));
  if (l2Unmapped > 0) root.appendChild(actAlert('warn', '光口桥接当前使用软件转发', `${l2RejDev || '桥接接口'} 尚未启用硬件直通映射，可在流控与桥接设置中核查。`, '前往流控', go(ctx, 'traffic/qos')));
  if (hwZero) root.appendChild(actAlert('warn', '当前活跃连接尚未命中硬件转发流表', `活跃连接 ${fi(ctTot)} 条，硬件流表 0 条（软件快转 ${fi(ctSw)} 条）。`, '流控设置', go(ctx, 'traffic/qos')));
  if (mloWarn || deg.length) root.appendChild(actAlert('danger', deg.length ? `${deg.join(' / ')} 无线射频未广播` : 'Wi-Fi 7 MLO 双频聚合待就绪', cat(num(mlo?.links) !== null && `活跃链路 ${mlo.links}/2`, mlo?.reason || mlo?.last_error || '请检查无线信道与频宽配置'), '无线设置', go(ctx, 'wireless/radios')));

  const maxTemp = [tSoc, tW5, tW24, tOpt].filter((x) => x !== null).reduce((m, x) => Math.max(m, x), -Infinity);
  const thermTone = Number.isFinite(maxTemp) ? tTone(maxTemp) : 'muted';
  const chipHealthBar = renderCard(
    null,
    D(
      'lab-chip-bar',
      D(
        'lab-chip-pills',
        pill('处理器', cTot !== null ? `${Math.round(cTot)}%${c0M ? ` · ${c0M}MHz` : ''}` : (c0M ? `${c0M} MHz` : '--'), cTot >= 85 ? 'danger' : cTot !== null ? 'ok' : 'muted'),
        pill('调频策略', govText, 'info'),
        pill('可用内存', memA !== null ? `${Math.round(memA / 1024)} MB${memT ? ` / ${Math.round(memT / 1024)}M` : ''}` : '--', memA !== null && memA < 98304 ? 'warn' : memA !== null ? 'ok' : 'muted'),
        pill('整机峰值温度', Number.isFinite(maxTemp) ? fTmp(maxTemp) : '--', thermTone),
        hasPon ? pill(`${pi.short} 收光`, ponOpt.text, ponOpt.tone) : null
      ),
      navB(ctx, 'overview/resources', '系统资源详情 →')
    )
  );

  const tCol = (t, title, tag, val, cap, pct, pTxt, col, cells) =>
    D(
      'rf-band-col soft-panel stack',
      D('spread', D('row', dot(t), h('strong', null, title)), S('hint mono', tag)),
      D('spread', D('mono stat-value lab-stat-zero', val, cap ? S('hint', ` ${cap}`) : null), h('strong', { class: 'mono', style: { color: col } }, pTxt)),
      pbar(pct ?? 0, col),
      D('lab-sub-metrics', ...cells.map(([l, v]) => pill(l, v)))
    );

  const npuT = npuErr > 0 ? 'danger' : hwZero || ofl.ready === false || zRdy === false ? 'warn' : hwR.tone;
  const npuL = npuErr > 0 ? `错误 ${fi(npuErr)}` : hwR.text !== '--' ? `硬件加速 ${hwR.text}` : ofl.ready ? '硬件转发就绪' : '--';
  const ddrMb = pos(ofl.ddr_mb);
  const zxR = ofl.zx279201_ready ?? hn.zx279201_ready ?? null;
  const zx10 = ofl.zx279201_10g_link ?? null;
  const zxP = ofl.zx279201_phy_link ?? null;
  const zxSp = pos(ofl.zx279201_speed_mbps, hn.zx279201_speed_mbps);
  const sfp = Boolean(hn.sfp_combo && hn.sfp_active);
  const sfpSp = pos(hn.sfp_speed, zxSp);
  const phyT = sfp
    ? `SFP 光口激活${sfpSp ? ` · ${sfpSp}M` : ''}`
    : zxP === true
      ? `2.5G 电口在用${zxSp ? ` · ${zxSp}M` : ''}`
      : zx10
        ? '10G 内部总线已锁定'
        : zxR
          ? '高速交换芯片在线'
          : '交换链路待确认';
  const fcK = fca != null || fc0 != null || hn.fullcone != null;
  const fc = fca === true || +fc0 > 0 || +hn.fullcone > 0;
  const cc = tcc ? String(tcc).toUpperCase() : '--';
  const mc = ofl.mcast_offload ?? hn.mcast_offload ?? null;
  const sw = (v, a, b) => (v === true ? a : v === false ? b : '--');
  const l2Val = l2Unmapped > 0 ? '软件桥接回退' : l2Healthy ? `硬件桥接 (${l2PonBr} 路 · ${l2FdbHw} 表项)` : l2Armed ? '硬件桥就绪' : '路由转发模式';

  const forwarding = renderCard(
    cHead('硬件转发引擎与流表容量', rb(npuT, npuL), navB(ctx, 'overview/connections', '活跃连接')),
    D(
      'stack',
      D(
        'dual-panel-grid grid-2',
        tCol(
          hwZero ? 'warn' : hwFlows > 0 ? 'ok' : 'muted',
          '主硬件转发流表',
          ddrMb ? `${ddrMb} MiB 专用表区` : '主转发流表',
          fi(hwFlows),
          ageD ? `/ ${fi(ageD)}` : '',
          ddrPct,
          ddrPct !== null ? `${ddrPct > 0 && ddrPct < 0.01 ? '<0.01' : ddrPct.toFixed(2)}%` : '--',
          hwZero ? 'var(--amber-dot)' : 'var(--blue)',
          [
            ['硬转发比例', hwR.text],
            ['软件快转流', fi(ctSw)],
            ['活跃总连接', ctOk === false ? '同步中' : fi(ctTot)],
          ]
        ),
        tCol(
          zRdy === false ? 'warn' : zUsed !== null ? 'ok' : 'muted',
          '片上高速流分类表',
          zCap ? `${fi(zCap)} 硬件槽` : '高速匹配表',
          fi(zUsed),
          zCap ? `/ ${fi(zCap)}` : '',
          zPct,
          fPct(zPct),
          zPct >= 85 ? 'var(--amber-dot)' : 'var(--green-dot)',
          [
            ['无线直通槽', wl.zcam != null ? fi(wl.zcam) : '--'],
            ['硬件限速槽', num(diag?.hw_rate_slots_used) !== null ? `${fi(diag.hw_rate_slots_used)} / ${fi(pos(diag?.hw_rate_slots_max) ?? 32)}` : '--'],
            ['异常 / 待同步', npuErr !== null || npuPend !== null ? `${fi(npuErr)} / ${fi(npuPend)}` : '— / —'],
          ]
        )
      ),
      D(
        'flat-metrics-4 grid-4',
        metricTile(hasZx ? '高速交换与 2.5G 链路' : '物理交换通道', phyT, hasZx && zx10 ? '10G 背板通道正常' : '物理端口状态', sfp || zxP || zx10 ? 'ok' : 'info'),
        metricTile(
          '加速开关与 NAT 类型',
          fHw === null && fSw === null ? '--' : `${sw(fHw, '硬件开', '硬件关')} / ${sw(fSw, '快转开', '快转关')}`,
          !fcK ? 'NAT 类型未上报' : fc ? 'FullCone 全锥形' : 'FullCone 未开启',
          fHw ? 'ok' : 'muted'
        ),
        metricTile(
          'TCP 拥塞与加密分流',
          cc,
          er == null && e6 == null ? '分流状态未上报' : `多核队列 ${sw(er, '已启用', '关闭')} · IPv6 隧道 ${sw(e6, '已启用', '关闭')}`,
          /^BBR$/i.test(cc) ? 'ok' : 'info'
        ),
        metricTile(
          '流控队列与二层桥接',
          qe != null ? `硬件队列 ${qe ? '已开启' : '未开启'}` : l2Val,
          `${l2Val}${mc === true ? ` · 组播硬转发 (${fi(num(ofl.mcast_active_groups, hn.mcast_active_groups) ?? 0)} 组)` : ''}`,
          l2Unmapped > 0 ? 'warn' : qe || l2Healthy ? 'ok' : 'muted'
        )
      )
    )
  );

  const bRow = (l, b, col) =>
    D(
      'soft-panel stack',
      D(
        'spread',
        D('row', dot(b.st === 'degraded' ? 'danger' : b.st === 'healthy' ? 'ok' : 'muted'), h('strong', null, l)),
        rb(
          b.st === 'degraded' ? 'danger' : b.accel === true || b.st === 'healthy' ? 'ok' : 'muted',
          b.st === 'degraded' ? '未广播' : b.st === 'disabled' ? '已停用' : b.accel === true ? '无线硬加速已启用' : b.st === 'healthy' ? '正常运行' : '待机'
        )
      ),
      D(
        'spread',
        S('mono hint', b.summary),
        D('lab-band-right', h('strong', { class: 'mono lab-band-val', style: { color: col } }, fp(b.pkts)), D('hint mono', b.batches !== null ? `批处理 ${fi(b.batches)} 次` : '零丢包直通'))
      )
    );

  const tcfPoolMib = pos(diag?.tcf_pool_mib, ctx.board?.capabilities?.tcf_pool_mib);
  const woeEng = hm.engines?.woe || ov?.engines?.woe || null;
  const woeErrCnt = num(woeEng?.errors);
  const woeCard = renderCard(
    cHead('无线硬件直通加速 (WOE / 微休眠)', rb(deg.length ? 'danger' : woeOn ? 'ok' : 'muted', deg.length ? '射频待检查' : woeOn ? '硬件直通已激活' : woeOn === false ? '已关闭' : '--'), navB(ctx, 'wireless/radios', '无线设置')),
    D(
      'stack',
      bRow('5 GHz 高速频段', b5, 'var(--green)'),
      bRow('2.4 GHz 广覆盖频段', b24, 'var(--blue)'),
      D(
        'spread soft-panel',
        S('hint', `当前在线无线终端 ${fi(wifiCnt)} 台${woeSta !== null && woeSta !== wifiCnt ? ` · 硬件直通关联 ${fi(woeSta)} 台` : ''}`),
        h('strong', { class: 'mono' }, `累计直通 ${fp(woeTot)}`)
      ),
      D(
        'lab-sub-metrics',
        pill('有界微休眠守护', mlo?.active ? 'MLO 已就绪' : woeOn ? 'WOE 直通中' : '待机', mlo?.active || woeOn ? 'ok' : 'muted'),
        pill('TCF 硬件缓冲池', tcfPoolMib ? `${tcfPoolMib} MiB` : '--', tcfPoolMib ? 'info' : 'muted'),
        pill('WOE / 省电错误', woeErrCnt !== null ? `${fi(woeErrCnt)} 次` : '--', woeErrCnt > 0 ? 'warn' : woeErrCnt === 0 ? 'ok' : 'muted')
      ),
      wl.peers
        ? D('hint mono', `MLO 双频终端 ${fp(wl.peers.mlo?.hw_free ?? 0)} · 单链终端 ${fp(wl.peers.mld_single?.hw_free ?? 0)} · 传统终端 ${fp(wl.peers.ordinary?.hw_free ?? 0)}`)
        : null
    )
  );
  const wireless = D('dual-panel-grid grid-2', woeCard, buildSecCard(ctx, sec, errs.find((e) => e.key === 'sec')?.message || '', diag?.sec_debugfs_present));
  const probes = buildProbeCard(ctx, prb, act.onRunProbe);
  for (const panel of [forwarding, wireless, probes, chipHealthBar]) root.appendChild(panel);
  return root;
}

export async function renderHwDiagTab(ctx) {
  const box = D('stack');
  let lSeq = 0;
  let pSeq = 0;
  const st = { diag: null, ov: null, rad: null, cli: null, sec: null, errs: [], upd: 0, prb: { loading: false, targets: [], error: '', upd: 0 } };
  const paint = () => {
    patchChildren(box, [buildHwDiag(ctx, st, { onRetry: () => load(true), onRunProbe: runProbe })]);
  };

  async function runProbe() {
    const seq = ++pSeq;
    st.prb = { ...st.prb, loading: true, error: '' };
    paint();
    try {
      const res = await ctx.api.get('/api/overview/radar', { timeoutMs: 60000 });
      if (seq !== pSeq) return;
      const targets = arr(res?.targets);
      st.prb = { loading: false, targets, error: targets.length ? '' : '未返回探测目标', upd: nowS() };
      toast(ctx, targets.length ? '链路延迟探测完成' : '未获取到探测结果', targets.length ? 'ok' : 'warn', 2400);
    } catch (e) {
      if (seq !== pSeq) return;
      st.prb = { ...st.prb, loading: false, error: errMsg(e) };
      toast(ctx, `探测失败：${errMsg(e)}`, 'danger');
    }
    paint();
  }

  async function load(notify = false) {
    const seq = ++lSeq;
    const specs = [
      ['diag', '硬件诊断', '/api/lab/hwdiag'],
      ['ov', '运行总览', '/api/overview'],
      ['rad', '无线射频', '/api/wireless/radios'],
      ['cli', '终端列表', '/api/clients/list'],
      ['sec', '加密引擎', '/api/security/ipsec'],
    ];
    const res = await Promise.allSettled(specs.map(([, , u]) => ctx.api.get(u)));
    if (seq !== lSeq) return;
    const errs = [];
    let coreOk = 0;
    res.forEach((r, i) => {
      const [f, lbl] = specs[i];
      if (r.status === 'fulfilled' && r.value && typeof r.value === 'object') {
        st[f] = r.value;
        if (f === 'diag' || f === 'ov') coreOk += 1;
      } else {
        errs.push({ key: f, label: lbl, message: r.status === 'rejected' ? errMsg(r.reason) : '空响应' });
      }
    });
    if (st.ov && ctx.store?.setState) {
      const pS = num(ctx.store.getState?.()?.overview?.sample_seq);
      const nS = num(st.ov?.sample_seq);
      if (pS === null || nS === null || nS >= pS) ctx.store.setState({ overview: st.ov });
    }
    st.errs = errs;
    if (coreOk) st.upd = nowS();
    paint();
    if (notify) toast(ctx, !coreOk ? `连接失败：${errs[0]?.message || '无响应'}` : errs.length ? `已重连（${errs.length} 项暂缺）` : '硬件遥测已同步', !coreOk ? 'danger' : errs.length ? 'warn' : 'ok', 2200);
  }

  await load(false);
  let left = false;
  let seen = box.isConnected === true;
  let unsubDiag = null;
  const stopSse = () => {
    left = true;
    ++lSeq;
    ++pSeq;
    if (unsubDiag) {
      const f = unsubDiag;
      unsubDiag = null;
      f();
    }
  };
  const unsubRoute = subRoute(
    ctx,
    box,
    'hwdiag',
    (s, ch) => {
      if (ch.includes('overview') && s.overview && s.overview !== st.ov) {
        st.ov = s.overview;
        if (st.errs.length) st.errs = st.errs.filter((e) => e.key !== 'ov');
        st.upd = nowS();
        preserveUiState(box, paint);
      }
    },
    stopSse
  );
  unsubDiag =
    ctx.sse?.onTopic?.('hwdiag.delta', (payload) => {
      if (left) return;
      if (box.isConnected === true) seen = true;
      const cur = ctx.store?.getState?.();
      const loggedOut = Boolean(cur?.auth?.checked && cur?.auth?.authenticated === false);
      if ((seen && box.isConnected === false) || loggedOut) {
        unsubRoute();
        stopSse();
        return;
      }
      if (cur?.viewMode === 'replay' || ctx.api?.isReplayMode?.() || cur?.livePaused) return;
      if (payload && typeof payload === 'object') {
        st.diag = payload;
        if (st.errs.length) st.errs = st.errs.filter((e) => e.key !== 'diag');
        st.upd = nowS();
        preserveUiState(box, paint);
      }
    }) || null;
  box._cleanup = () => {
    unsubRoute();
    stopSse();
  };
  return box;
}
