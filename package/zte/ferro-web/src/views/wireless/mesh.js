// SPDX-License-Identifier: GPL-2.0-only
// FerroOS 4.2 Mesh Networking View — Tab Orchestrator, Band Controls, Engine & ZTE OEM Sync

import {
  h, patchChildren, onEvent, createAutoRefresh, preserveUiState, isUserBusyIn, renderAlert as alrt, renderBadge as bdg,
  renderCard as crd, renderStatTile as tile, renderSwitchRow as swRow,
} from '../../lib/ui-kit.js';
import {
  API,
  ARCH,
  BH,
  ENC,
  MAC_RE,
  P_MAP,
  ROLE,
  adoptDlg,
  bhOf,
  btn,
  chk,
  cliOf,
  cls,
  dot,
  fld,
  inp,
  isLocalCtrl,
  isOn,
  liveEl,
  mPost,
  nMac,
  nodeTbl,
  pairDlg,
  pwIn,
  row,
  sel,
  spr,
  summarizeRadio,
  utf8Len,
} from './mesh-nodes.js';
import {
  buildTopo,
  cliLink,
  isLocalClientAssoc,
  svgTopo,
} from './mesh-topo.js';

export { summarizeRadio, cliLink, isLocalClientAssoc };

export async function renderMeshTab(ctx) {
  const wrap = cls('stack'), host = cls('stack air-desk');
  wrap.appendChild(host);
  const mobileDefault = typeof window !== 'undefined' && window.innerWidth > 0 && window.innerWidth <= 768;
  let pairTick = null, pollTick = null, topoView = mobileDefault ? 'list' : 'graph', formDirty = false, loadSeq = 0;
  const expCli = new Set();
  const expanded = new Map();
  const section = (key, initial) => ({
    class: 'details-card', open: (expanded.get(key) ?? initial) || undefined,
    onToggle: (ev) => { if (ev.currentTarget.isConnected) expanded.set(key, ev.currentTarget.open); },
  });
  const clearTimers = () => { if (pairTick) clearInterval(pairTick); if (pollTick) clearTimeout(pollTick); pairTick = pollTick = null; };
  let disposed = false, revision = 0;
  wrap._cleanup = () => { disposed = true; ++loadSeq; clearTimers(); };
  createAutoRefresh({
    root: wrap,
    ctx,
    event: ['mesh.delta', 'clients.delta'],
    onData: (payload, ev) => {
      if (payload && typeof payload === 'object') {
        if (ev === 'mesh.delta') ctx.api?.primeCache?.(API, payload, 5000);
        else if (ev === 'clients.delta') ctx.api?.primeCache?.('/api/clients/list', payload, 5000);
      }
      preserveUiState(wrap, () => load(true, { silentReuse: true }));
    },
    intervalMs: 8000,
    shouldPause: () => Boolean(pollTick) || formDirty,
    onTick: () => load(true),
  });
  const changed = () => { formDirty = true; ++revision; };
  host.addEventListener('input', changed);
  host.addEventListener('change', changed);

  const paused = () => formDirty || ctx.store?.getState?.()?.livePaused || isUserBusyIn(wrap, ctx);
  async function load(background = false, opts) {
    if (disposed || (background === true && paused())) return;
    const seq = ++loadSeq, rev = revision;
    const [mRes, cRes] = await Promise.allSettled([ctx.api.get(API, opts), ctx.api.get('/api/clients/list', opts)]);
    if (seq !== loadSeq || rev !== revision || (background === true && paused())) return;
    formDirty = false;
    clearTimers();
    if (mRes.status === 'rejected') {
      patchChildren(host, [alrt('danger', '读取 Mesh 组网状态失败', spr(10, h('span', null, String(mRes.reason?.message || mRes.reason)), btn('重试', 'btn-sm', false, load)))]);
      return;
    }
    const hostNodes = [];
    const d = mRes.value || {};
    const clients = cRes.status === 'fulfilled' && Array.isArray(cRes.value?.clients) ? cRes.value.clients : [];
    const cliErr = cRes.status === 'rejected' ? String(cRes.reason?.message || cRes.reason || '请求失败') : '';
    const ro = !!(ctx.api?.isReplayMode?.() || ctx.store?.getState?.()?.viewMode === 'replay');
    const nodes = Array.isArray(d.nodes) ? d.nodes : [], disc = Array.isArray(d.discovered) ? d.discovered : [], protos = Array.isArray(d.protocols) ? d.protocols : [];
    const run = !!(d.running || d.zmeshd_running || d.prplmesh_running);
    const arch = d.arch_mode || (d.engine === 'prplmesh' ? 'prplmesh' : 'zmesh_hybrid'), isPrpl = arch === 'prplmesh';
    const eng = isPrpl ? 'prplMesh EasyMesh' : 'ZMesh 混合模式';
    let rem = +(d.pair_remaining || 0);
    const ctrlNode = nodes.find((n) => isLocalCtrl(n, d)) || null, managed = nodes.filter((n) => n !== ctrlNode);
    const onN = d.nodes_online ?? nodes.filter(isOn).length, totN = d.nodes_total ?? nodes.length;
    const aCfg = { u: d.ubus_user || 'root', hasP: !!d.has_ubus_pass };
    const localIsAgent = String(d.role || '').toLowerCase() === 'agent';

    if (disc.length) {
      const adoptAllB = !localIsAgent ? btn('一键全部纳管', 'btn-sm btn-primary', ro || isPrpl, (ev) =>
        mPost(ctx, { action: 'adopt_all_discovered' }, (r) => {
          const rpc = r?.rpc_result || r || {}, okC = rpc.adopted ?? disc.length, fC = rpc.failed ?? 0;
          return fC > 0 ? `已纳管 ${okC} 台，${fC} 台失败（请点击节点单独配置凭据）` : `已一键纳管全部 ${okC} 台子节点`;
        }, load, ev?.currentTarget || liveEl(adoptAllB), '正在批量纳管…', ro || isPrpl)) : null;
      const discAlert = alrt('info', `发现 ${disc.length} 台在线子节点尚未纳管`, spr(10, h('span', null, localIsAgent ? '当前本机处于 Agent 模式，仅主路由可执行纳管操作。' : isPrpl ? 'prplMesh 引擎请通过配对窗或节点详情查看入网状态。' : '点击右侧一键纳管并同步主路由 Wi-Fi；也可点击拓扑节点单独配置房间标签与凭据。'), !isPrpl && !localIsAgent ? adoptAllB : null));
      discAlert.setAttribute('data-key', 'mesh-disc-banner');
      hostNodes.push(discAlert);
    }

    const topo = buildTopo(ctx, ctrlNode, managed, disc, d, clients);
    const fttrCnt = managed.filter((n) => bhOf(n, false).k === 'fttr').length;
    const wiredCnt = managed.filter((n) => bhOf(n, false).k === 'wired').length;
    const wlCnt = managed.filter((n) => bhOf(n, false).k === 'wireless').length;
    const bhSummary = [fttrCnt ? `光纤 ${fttrCnt}` : '', wiredCnt ? `有线 ${wiredCnt}` : '', wlCnt ? `无线 ${wlCnt}` : ''].filter(Boolean).join(' · ') || (managed.length ? '回程类型未知' : '单机运行');
    const totalCli = [topo.root, ...topo.kids].reduce((acc, e) => acc + Math.max(e.clis.length, cliOf(e.node) ?? 0), 0);
    hostNodes.push(h('div', { class: 'stat-grid', 'data-key': 'mesh-stats' },
      tile('Mesh 节点', `${onN}/${totN}`, disc.length ? `待纳管 ${disc.length} 台` : localIsAgent ? '本机 Agent' : '主控运行中', run ? 'ok' : 'neutral'),
      tile('回程构成', String(managed.length), bhSummary, fttrCnt || wiredCnt ? 'info' : wlCnt ? 'warn' : 'neutral'),
      tile('拓扑终端', cliErr ? '—' : String(totalCli), cliErr ? '终端采集异常' : '全网实时关联', 'info'),
      tile('组网引擎', isPrpl ? 'prplMesh' : 'ZMesh', run ? '守护进程运行中' : d.enabled ? '待启动' : '已待机', run ? 'ok' : d.enabled ? 'warn' : 'neutral')
    ));
    const topoSlot = cls('stack air-topology');
    const openPair = () => pairDlg(ctx, { running: run, pairRem: rem, arch }, ro, load);
    const pairBtnLabel = (s) => (s > 0 ? `配对扫描中 (${s}s)` : '开启配对 / 扫描');
    const pairBtn = btn(pairBtnLabel(rem), 'btn-sm btn-primary', ro, openPair);
    const tabs = [['graph', '拓扑图'], ['list', '节点列表']].map(([id, l]) => [id, h('button', { type: 'button', 'data-key': id, class: `scenario-chip${topoView === id ? ' active' : ''}`, onClick: () => { if (topoView !== id) { topoView = id; paintTopo(); } } }, l)]);
    const paintTopo = () => {
      tabs.forEach(([id, b]) => { const lb = liveEl(b); lb.setAttribute('aria-pressed', String(topoView === id)); lb.className = `scenario-chip${topoView === id ? ' active' : ''}`; });
      patchChildren(liveEl(topoSlot), [topoView === 'graph'
        ? svgTopo(ctx, topo, expCli, (k) => { expCli.has(k) ? expCli.delete(k) : expCli.add(k); paintTopo(); }, d, arch, aCfg, ro, load, cliErr, openPair)
        : nodeTbl(ctx, topo, arch, aCfg, ro, load, localIsAgent, d.controller_ip || '', d)]);
    };
    paintTopo();

    if (rem > 0) {
      pairTick = setInterval(() => { if (!wrap.isConnected) return clearTimers(); rem = Math.max(0, rem - 1); liveEl(pairBtn).textContent = pairBtnLabel(rem); if (rem <= 0) clearInterval(pairTick); }, 1000);
      pollTick = setTimeout(() => {
        pollTick = null;
        if (wrap.isConnected) load(true);
      }, 6000);
    }

    const topoHead = spr(10,
      row(8, h('h3', null, 'Mesh 组网拓扑'), bdg(run ? 'ok' : d.enabled ? 'warn' : 'muted', h('span', { class: 'row', style: { gap: '6px' } }, dot(run ? 'ok' : d.enabled ? 'warn' : ''), run ? `${eng} · ${onN}/${totN} 在线` : d.enabled ? `${eng} · 待运行` : '未启用'))),
      row(8, h('div', { class: 'scenario-inline', role: 'group', 'aria-label': '拓扑显示方式' }, ...tabs.map(([, b]) => b)), pairBtn)
    );
    const syncDis = ro || localIsAgent;
    const syncB = !isPrpl ? btn('同步主路由 Wi-Fi 到节点', 'btn-sm', syncDis, (ev) => mPost(ctx, { action: 'sync_all' }, (r) => `已下发全网同步${r?.dispatched != null ? `（${r.dispatched} 台节点）` : ''}`, load, ev?.currentTarget || liveEl(syncB), '同步中…', syncDis)) : null;
    if (syncB && localIsAgent) syncB.title = '当前本机处于子节点 (Agent) 模式，不可发起主路由 Wi-Fi 同步';

    const bhPolicy = String(d.backhaul_policy || d.backhaul_mode || d.backhaul || 'wired').toLowerCase();
    const hasWirelessBhPolicy = bhPolicy === 'auto' || bhPolicy === 'wireless';
    const wirelessSatCount = managed.filter((n) => bhOf(n, false).k === 'wireless').length;
    const mkBandSwitch = (band, label, isDisabled) => {
      const cb = chk(!isDisabled, ro);
      cb.className = 'apple-switch';
      cb.dataset.meshBand = band;
      cb.setAttribute('aria-label', label);
      onEvent(cb, 'change', async (ev) => {
        ev?.stopPropagation?.();
        const curCb = ev?.currentTarget || liveEl(cb);
        const nextDisabled = !curCb.checked;
        if (!nextDisabled) {
          curCb.disabled = true;
          const res = await mPost(ctx, { action: 'switch_bands', band, disabled: false }, `已开启${label}频段`, load, null, '', ro);
          if (!res) { curCb.checked = false; curCb.disabled = ro; }
          return;
        }
        curCb.checked = true;
        const riskLines = [`关闭${label}将同时停用主路由及支持远程射频控制的有线子节点的对应频段（90 秒内未确认将自动回滚）。`];
        if (hasWirelessBhPolicy || wirelessSatCount > 0) {
          const policyTxt = bhPolicy === 'wireless' ? '无线回程' : '自动/无线回程';
          riskLines.push(
            band === '5g' && hasWirelessBhPolicy
              ? `回程风险警告：当前回程策略为「${policyTxt}」${wirelessSatCount > 0 ? `且存在 ${wirelessSatCount} 台无线回程子节点` : ''}，关闭 5G 可能导致无线子节点失联或被主控拒绝。`
              : `回程风险提示：${wirelessSatCount > 0 ? `检测到 ${wirelessSatCount} 台无线回程子节点（关闭时将自动跳过非有线节点以免失联）` : `当前回程策略为「${policyTxt}」`}，请确认回程链路不受影响。`
          );
        }
        const cancelB = btn('取消', '', false, () => { curCb.checked = true; ctx.store.closeModal(); });
        const confirmB = btn(`确认关闭${label}`, 'btn-danger', ro, () =>
          mPost(ctx, { action: 'switch_bands', band, disabled: true }, `已关闭${label}频段`, load, confirmB, '应用中…', ro, true)
        );
        ctx.store.openModal(
          `关闭${label}频段`,
          cls('stack', alrt(hasWirelessBhPolicy || wirelessSatCount > 0 ? 'warn' : 'info', `确定关闭${label}？`, riskLines.join(' '))),
          cls('row', cancelB, confirmB)
        );
      });
      return h('label', { class: 'mesh-band-toggle' }, cb, h('span', null, label));
    };
    const bandBar = !isPrpl && !localIsAgent
      ? h('div', { class: 'mesh-band-bar' },
          mkBandSwitch('2g', '全网 2.4G', !!d.band_2g_disabled),
          mkBandSwitch('5g', '全网 5G', !!d.band_5g_disabled)
        )
      : null;

    const topoCard = crd(topoHead, cls('stack',
      h('div', { class: 'spread air-toolbar' },
        bandBar || h('span', { class: 'hint' }, localIsAgent ? '当前本机为子节点 (Agent)，上游主控为只读视图。' : '点击节点可设置房间标签、查看回程速率/终端或执行定位与解绑。'),
        row(8, syncB, !isPrpl && !localIsAgent ? btn('+ 手动纳管', 'btn-sm', ro, () => adoptDlg(ctx, null, aCfg, ro, load)) : null)
      ), topoSlot
    ));
    topoCard.setAttribute('data-key', 'mesh-topo');
    hostNodes.push(topoCard);

    const noPrpl = d.prplmesh_installed === false;
    const enC = chk(d.enabled, ro);
    enC.className = 'apple-switch';
    const scC = chk(d.smart_connect !== false, ro);
    scC.className = 'apple-switch';
    const archS = sel(ARCH.map(([v, l]) => [v, v === 'prplmesh' && noPrpl ? `${l}（未安装）` : l, v === 'prplmesh' && noPrpl]), arch, ro);
    const roleS = sel(ROLE, d.role === 'agent' ? 'agent' : 'controller', ro);
    const bhS = sel(BH, d.backhaul_policy || d.backhaul_mode || (d.backhaul === 'ethernet' ? 'wired' : d.backhaul) || 'wired', ro);
    const encS = sel(ENC, d.encryption || 'sae-mixed', ro);
    const rawSsid = String(d.ssid || '');
    const ssidI = inp({ disabled: ro, maxlength: 32, placeholder: '留空沿用主路由 SSID', value: rawSsid === 'ZMesh' && !d.enabled ? '' : rawSsid });
    const keepHint = '留空保持原密码不变，不改开放网络';
    const passI = pwIn(d.has_passphrase ? '已保存，留空不改' : keepHint, ro);
    const enc5S = sel(ENC, d.encryption_5g || d.encryption || 'sae-mixed', ro);
    const ssid5I = inp({ disabled: ro, maxlength: 32, placeholder: '留空沿用主路由 5G SSID', value: String(d.ssid_5g || '') });
    const pass5I = pwIn(d.has_passphrase_5g ? '已保存，留空不改' : keepHint, ro);
    const blC = chk(d.blind_plug_wan, ro), oemC = chk(d.oem_direct_pair, ro), wpsC = chk(d.wps_gate_1905, ro);
    const ftAutoC = chk(d.fttr_auto_enroll !== false, ro), ftCascC = chk(d.fttr_cascade, ro);
    const uUsrI = inp({ disabled: ro, placeholder: 'root', value: d.ubus_user || 'root' });
    const uPasI = pwIn(d.has_ubus_pass ? '已存，留空不改' : 'OpenWrt / QWRT 纳管密码', ro);
    const clrU = chk(false, ro || !d.has_ubus_pass);

    const b2Title = h('strong', { class: 'sub-head' });
    const b2Bdg = bdg('info', '双频合一');
    const bandBox = (t, b, sEl, eEl, pEl) => h('div', { class: 'rf-band-col' },
      h('div', { class: 'rf-band-head' }, t, b),
      fld('Wi-Fi 名称 (SSID)', sEl),
      fld('加密方式', eEl),
      fld('Wi-Fi 密码', pEl, keepHint)
    );
    const box2g = bandBox(b2Title, b2Bdg, ssidI, encS, passI);
    const box5g = bandBox(h('strong', { class: 'sub-head' }, '5 GHz 同步网络'), bdg('info', '5 GHz'), ssid5I, enc5S, pass5I);
    const wifiGrid = cls('rf-dual-grid', box2g, box5g);
    const syncSc = () => {
      const on = liveEl(scC).checked;
      liveEl(b2Title).textContent = on ? '统一同步网络 (2.4G + 5G)' : '2.4 GHz 同步网络';
      liveEl(b2Bdg).textContent = on ? '双频合一' : '2.4 GHz';
      liveEl(b2Bdg).className = `badge ${on ? 'badge-info' : 'badge-ok'}`;
      liveEl(box5g).style.display = on ? 'none' : '';
      liveEl(wifiGrid).className = on ? 'stack' : 'rf-dual-grid';
    };
    syncSc();
    onEvent(scC, 'change', syncSc);

    const r5 = d.roam_rssi_5g ?? d.roam_rssi_threshold, r2 = d.roam_rssi_2g;
    const rProtos = [d.roam_11k !== false ? '11k' : '', d.roam_11v !== false ? '11v' : '', d.roam_11r ? '11r' : ''].filter(Boolean);
    const rssiTxt = [r5 != null ? `5G ${r5} dBm` : '', r2 != null ? `2.4G ${r2} dBm` : '', rProtos.join('/')].filter(Boolean).join(' · ');
    const roamRow = rssiTxt
      ? h('div', { class: 'switch-row' },
          h('div', null, h('div', { class: 'switch-title' }, '漫游协同阈值'), h('div', { class: 'hint mono' }, rssiTxt)),
          ctx.store?.navigate ? btn('漫游设置', 'btn-sm', false, () => ctx.store.navigate('wireless/roaming')) : null)
      : null;

    const zOnly = cls('stack',
      cls('grid-3', swRow('盲插 WAN 纳管', '直连自动转有线 AP', blC), swRow('原厂直连配对', 'FTTR / 中兴直连', oemC), swRow('1905 WPS 门控', '仅配对窗放行入网', wpsC)),
      cls('grid-2', swRow('FTTR 自动纳管', '从光猫上线自动入网', ftAutoC), swRow('FTTR 级联扩展', '允许从光猫下挂子节点', ftCascC)),
      cls('grid-2', fld('OpenWrt / QWRT 纳管账号', uUsrI), fld('OpenWrt / QWRT 纳管密码', cls('stack', uPasI, d.has_ubus_pass ? h('label', { class: 'row hint' }, clrU, '清空已存纳管密码') : null))),
      protos.length ? row(6, h('span', { class: 'hint' }, '已加载协议：'), ...protos.map((p) => bdg(p.loaded !== false && p.enabled !== false ? 'info' : 'muted', `${p.label || p.name || P_MAP[p.id] || p.id}${p.rx_matched > 0 ? ` · ${p.rx_matched}` : ''}`))) : cls('hint', '协议模块在 Mesh 引擎运行后按需加载。')
    );
    const syncArch = () => { liveEl(zOnly).style.display = liveEl(archS).value === 'prplmesh' ? 'none' : ''; };
    syncArch();
    onEvent(archS, 'change', syncArch);

    const instB = noPrpl ? btn('一键安装 prplMesh 插件', 'btn-sm btn-primary', ro, async (ev) => {
      const bEl = ev?.currentTarget || liveEl(instB);
      const idle = bEl.textContent;
      bEl.disabled = true; bEl.textContent = '正在下载安装…';
      try {
        const r = await ctx.api.post('/api/system/packages', { action: 'install', package: 'prplmesh-helper', name: 'prplmesh-helper' }, { timeoutMs: 60000 });
        if (r?.ok === false || (r?.exit_code != null && +r.exit_code !== 0)) throw new Error(r?.message || r?.error || r?.output || `退出码 ${r?.exit_code}`);
        ctx.store.toast('prplMesh 插件已安装就绪，可切换至 EasyMesh 引擎', 'ok');
        await load();
      } catch (e) {
        ctx.store.toast(`安装失败：${e?.message || e}`, 'danger');
        bEl.disabled = ro; bEl.textContent = idle;
      }
    }) : null;

    const saveB = h('button', { type: 'submit', class: 'btn btn-primary btn-sm', disabled: ro }, '保存并应用');
    const cfgForm = h('form', {
      class: 'stack',
      onSubmit: (ev) => {
        ev.preventDefault();
        const en = liveEl(enC).checked, archVal = liveEl(archS).value, scOn = liveEl(scC).checked;
        if (noPrpl && en && archVal === 'prplmesh') return ctx.store.toast('请先安装 prplMesh 插件', 'warn');
        const s2 = liveEl(ssidI).value.trim(), s5 = liveEl(ssid5I).value.trim(), badPw = (p) => p && (utf8Len(p) < 8 || utf8Len(p) > 63);
        const p2 = liveEl(passI).value, p5 = liveEl(pass5I).value;
        const enc2 = liveEl(encS).value, enc5 = liveEl(enc5S).value;
        if ((s2 && utf8Len(s2) > 32) || (!scOn && s5 && utf8Len(s5) > 32)) return ctx.store.toast('Wi-Fi 名称不能超过 32 字节', 'warn');
        if (badPw(p2) || (!scOn && badPw(p5))) return ctx.store.toast('Wi-Fi 密码需为 8–63 字节（留空保持不变）', 'warn');
        const body = { action: 'save', enabled: en, arch_mode: archVal, role: liveEl(roleS).value, backhaul_policy: liveEl(bhS).value, backhaul_mode: liveEl(bhS).value, smart_connect: scOn, ssid: s2, encryption: enc2 };
        if (p2) body.passphrase = p2;
        if (!scOn) {
          let effS5 = s5;
          if (!effS5) {
            const prev5 = String(d.ssid_5g || '').trim();
            const base = s2 || String(d.ssid || '').trim();
            const suf = String(d.ssid_5g_suffix || '-5G');
            if (prev5 && !/^(zmesh|zwrt)$/i.test(prev5)) effS5 = prev5;
            else if (base && !/^(zmesh|zwrt)$/i.test(base)) {
              const cand = `${base}${suf}`;
              if (utf8Len(cand) <= 32) effS5 = cand;
              else if (enc5 !== enc2) return ctx.store.toast(`请填写 5 GHz Wi-Fi 名称（自动拼接 ${suf} 超过 32 字节）`, 'warn');
            }
          }
          body.ssid_5g = effS5;
          body.encryption_5g = enc5;
          if (p5) body.passphrase_5g = p5;
        }
        if (archVal !== 'prplmesh') {
          Object.assign(body, { blind_plug_wan: liveEl(blC).checked, oem_direct_pair: liveEl(oemC).checked, wps_gate_1905: liveEl(wpsC).checked, fttr_auto_enroll: liveEl(ftAutoC).checked, fttr_cascade: liveEl(ftCascC).checked, ubus_user: liveEl(uUsrI).value.trim() || 'root' });
          if (liveEl(uPasI).value) body.ubus_pass = liveEl(uPasI).value;
          else if (liveEl(clrU).checked) body.clear_ubus_pass = true;
        }
        mPost(ctx, body, en ? 'Mesh 引擎配置已保存并应用' : 'Mesh 引擎已停用', load, liveEl(saveB), '应用中…', ro);
      },
    },
      instB ? h('div', { class: 'ota-box ota-box-hi spread', style: { gap: '12px' } }, h('div', { class: 'stack', style: { gap: '3px' } }, h('strong', { style: { color: 'var(--accent)' } }, 'prplMesh EasyMesh 插件未安装（按需下载）'), h('span', { class: 'hint' }, '内置 ZMesh 可直接启用；需 EasyMesh 异品牌组网可一键安装。')), instB) : null,
      swRow('启用多协议 Mesh 组网', '按需启动所选组网引擎，自动同步子节点无线配置', enC),
      cls('grid-3', fld('组网引擎', archS), fld('节点角色', roleS), fld('回程策略', bhS)),
      swRow('双频合一 (Smart Connect)', '关闭后可独立配置 2.4G / 5G 同步网络', scC),
      wifiGrid,
      roamRow,
      zOnly,
      cls('spread', h('span', { class: 'hint mono' }, d.al_mac ? `本机 AL ${d.al_mac}` : eng), saveB)
    );

    hostNodes.push(h('details', { ...section('engine', !d.enabled), 'data-key': 'mesh-engine' },
      h('summary', null, h('span', { class: 'row', style: { gap: '8px' } }, h('span', null, 'Mesh 引擎与同步配置'), bdg(d.enabled ? 'info' : 'muted', eng))),
      cls('details-body', cfgForm)
    ));

    if (!isPrpl) {
      const acdC = chk(d.zte_acd, ro);
      acdC.className = 'apple-switch';
      const guestEnC = chk(d.guest_enabled, ro);
      guestEnC.className = 'apple-switch';
      const guestSsidI = inp({ disabled: ro, maxlength: 32, placeholder: '如 ZMesh-Guest', value: String(d.guest_ssid || '') });
      const guestKeyI = pwIn(d.has_guest_key ? '已保存，留空不改' : '8–63 位密码（留空为开放网络）', ro);
      const iotEnC = chk(d.iot_enabled, ro);
      iotEnC.className = 'apple-switch';
      const iotSsidI = inp({ disabled: ro, maxlength: 32, placeholder: '如 ZMesh-IoT（仅 2.4G）', value: String(d.iot_ssid || '') });
      const iotKeyI = pwIn(d.has_iot_key ? '已保存，留空不改' : '8–63 位密码（留空为开放网络）', ro);
      const hiddenC = chk(d.hidden, ro);
      hiddenC.className = 'apple-switch';
      const aclModeS = sel([
        ['disabled', '关闭 MAC 访问控制'],
        ['allow', '白名单（仅允许列表内 MAC 接入）'],
        ['deny', '黑名单（拒绝列表内 MAC 接入）'],
      ], d.acl_mode || 'disabled', ro);
      const initMacs = Array.isArray(d.acl_macs) ? d.acl_macs : [];
      const aclMacsTa = h('textarea', {
        class: 'textarea mono',
        disabled: ro,
        placeholder: '每行一个 MAC 地址（如 aa:bb:cc:dd:ee:ff），支持逗号或空格分隔',
        rows: 3,
      });
      aclMacsTa.value = initMacs.join('\n');
      const beaconI = inp({ type: 'number', min: 20, max: 1000, disabled: ro, value: String(d.beacon_interval ?? 100) });
      const maxHopI = inp({ type: 'number', min: 1, max: 8, disabled: ro, value: String(d.max_hop ?? 4) });
      const txp2gI = inp({ type: 'number', min: 0, max: 100, disabled: ro, value: String(d.txpower_2g ?? 0) });
      const txp5gI = inp({ type: 'number', min: 0, max: 100, disabled: ro, value: String(d.txpower_5g ?? 0) });

      const guestFields = cls('grid-2', fld('访客 Wi-Fi 名称 (SSID)', guestSsidI), fld('访客 Wi-Fi 密码', guestKeyI, '留空保持原密码不变'));
      const iotFields = cls('grid-2', fld('IoT Wi-Fi 名称 (SSID)', iotSsidI), fld('IoT Wi-Fi 密码', iotKeyI, '留空保持原密码不变'));
      const aclListBox = fld('MAC 访问控制列表', aclMacsTa, '中兴原厂从猫单频段最多应用前 32 条（双频合计 64 条）');
      const syncAcdVis = () => {
        liveEl(guestFields).style.display = liveEl(guestEnC).checked ? '' : 'none';
        liveEl(iotFields).style.display = liveEl(iotEnC).checked ? '' : 'none';
        liveEl(aclListBox).style.display = liveEl(aclModeS).value === 'disabled' ? 'none' : '';
      };
      syncAcdVis();
      onEvent(guestEnC, 'change', syncAcdVis);
      onEvent(iotEnC, 'change', syncAcdVis);
      onEvent(aclModeS, 'change', syncAcdVis);

      const acdSaveB = btn('保存并同步到节点', 'btn-primary btn-sm', ro || localIsAgent, async (ev) => {
        const gSsid = liveEl(guestSsidI).value.trim(), iSsid = liveEl(iotSsidI).value.trim();
        const gKey = liveEl(guestKeyI).value, iKey = liveEl(iotKeyI).value;
        const badPw = (p) => p && (utf8Len(p) < 8 || utf8Len(p) > 63);
        if (gSsid && utf8Len(gSsid) > 32) return ctx.store.toast('访客 SSID 不能超过 32 字节', 'warn');
        if (iSsid && utf8Len(iSsid) > 32) return ctx.store.toast('IoT SSID 不能超过 32 字节', 'warn');
        if (badPw(gKey)) return ctx.store.toast('访客 Wi-Fi 密码需为 8–63 字节（留空不改）', 'warn');
        if (badPw(iKey)) return ctx.store.toast('IoT Wi-Fi 密码需为 8–63 字节（留空不改）', 'warn');

        const rawTokens = liveEl(aclMacsTa).value.split(/[\s,;]+/).map((s) => s.trim()).filter(Boolean);
        const aclMacs = [];
        for (const tok of rawTokens) {
          const norm = nMac(tok);
          if (!MAC_RE.test(norm) || norm === '00:00:00:00:00:00' || norm === 'ff:ff:ff:ff:ff:ff') {
            return ctx.store.toast(`MAC 列表包含无效地址：${tok}`, 'warn');
          }
          if (!aclMacs.includes(norm)) aclMacs.push(norm);
        }
        if (aclMacs.length > 128) return ctx.store.toast('MAC 列表最多支持 128 条', 'warn');

        const bInt = Math.round(Number(liveEl(beaconI).value));
        if (!Number.isFinite(bInt) || bInt < 20 || bInt > 1000) return ctx.store.toast('Beacon 间隔需在 20–1000 ms 之间', 'warn');
        const mHop = Math.round(Number(liveEl(maxHopI).value));
        if (!Number.isFinite(mHop) || mHop < 1 || mHop > 8) return ctx.store.toast('最大跳数需在 1–8 之间', 'warn');
        const p2 = Math.round(Number(liveEl(txp2gI).value));
        const p5 = Math.round(Number(liveEl(txp5gI).value));
        if (!Number.isFinite(p2) || p2 < 0 || p2 > 100 || !Number.isFinite(p5) || p5 < 0 || p5 > 100) {
          return ctx.store.toast('发射功率百分比需在 0–100 之间（0=跟随从猫默认）', 'warn');
        }

        const payload = {
          action: 'save',
          zte_acd: liveEl(acdC).checked,
          guest_enabled: liveEl(guestEnC).checked,
          guest_ssid: gSsid,
          iot_enabled: liveEl(iotEnC).checked,
          iot_ssid: iSsid,
          hidden: liveEl(hiddenC).checked,
          acl_mode: liveEl(aclModeS).value,
          acl_macs: aclMacs,
          beacon_interval: bInt,
          max_hop: mHop,
          txpower_2g: p2,
          txpower_5g: p5,
        };
        if (gKey) payload.guest_key = gKey;
        if (iKey) payload.iot_key = iKey;
        await mPost(ctx, payload, 'ZTE OEM 高级同步配置已保存并触发下发', load, ev?.currentTarget || liveEl(acdSaveB), '保存并同步中…', ro || localIsAgent);
      });

      const acdBody = cls('stack',
        swRow('开启 ZTE OEM 高级同步 (zte_acd)', '开启后向中兴原厂从猫同步多 BSS（访客/IoT）、隐藏 SSID、MAC ACL、Beacon 间隔与发射功率百分比', acdC),
        h('div', { class: 'rf-band-col' },
          swRow('访客 Wi-Fi (2.4G + 5G)', '为来访设备提供独立访客网络同步下发至从猫', guestEnC),
          guestFields
        ),
        h('div', { class: 'rf-band-col' },
          swRow('IoT 物联网专网 (2.4G)', '为智能家居设备下发独立 2.4G IoT SSID', iotEnC),
          iotFields
        ),
        swRow('隐藏主 Wi-Fi 广播 (Hidden SSID)', '主网络不广播 SSID，仅已知设备连接', hiddenC),
        h('div', { class: 'rf-band-col' },
          fld('MAC 访问控制模式', aclModeS),
          aclListBox
        ),
        cls('grid-2',
          fld('Beacon 广播间隔 (ms)', beaconI, '范围 20–1000 ms，默认 100 ms'),
          fld('Mesh 最大级联跳数', maxHopI, '范围 1–8 跳，默认 4'),
          fld('2.4G 发射功率百分比 (%)', txp2gI, '0 = 跟随从猫默认，1–100%'),
          fld('5G 发射功率百分比 (%)', txp5gI, '0 = 跟随从猫默认，1–100%')
        ),
        spr(8, h('span', { class: 'hint' }, localIsAgent ? '当前本机为 Agent 模式，仅主路由可修改高级同步策略。' : '保存后将重载 zmeshd 并通过 1905.1 / ZTE 0x0B 自动推送至在线从猫。'), acdSaveB)
      );

      hostNodes.push(h('details', { ...section('sync', !!d.zte_acd), 'data-key': 'mesh-acd' },
        h('summary', null, h('span', { class: 'row', style: { gap: '8px' } }, h('span', null, 'ZTE OEM 高级同步 (zte_acd)'), bdg(d.zte_acd ? 'ok' : 'muted', d.zte_acd ? '已开启' : '未开启'))),
        cls('details-body', acdBody)
      ));
    }
    patchChildren(host, hostNodes);
  }

  await load();
  return wrap;
}
