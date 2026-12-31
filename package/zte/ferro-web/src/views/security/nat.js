// SPDX-License-Identifier: GPL-2.0-only
// Port Forwarding Rules, Quick Service Presets & DMZ Host View

import {
  h, renderButton as mkBtn, renderModalActions as mkFoot,
  renderBadge, renderCard,
} from '../../lib/ui-kit.js';
import {
  LONG_OPTS, SEC_API, isReplay, errMsg, muted,
  stk, fgrid, spread, warn, sBtn, subBtn, headB, telGrid, mIn,
  validIpv4, validPortSpec, validSafeName, mkField, mkHead, mkInput,
  mkSelect, mkSwitch, confirmModal, renderLoadError, createRevMount,
  postAct, editDel, mkBusy, clean, devLbl, passTrack, normProto,
  protoLbl, trackedCfmBtn, toggleCell, tableFinder, securityDesk,
} from './common.js';

const NAT_PROTO = [{ value: 'tcp', label: 'TCP' }, { value: 'udp', label: 'UDP' }, { value: 'tcp udp', label: 'TCP + UDP' }];
const NAT_PRESETS = [
  { label: '+ NAS 文件服务', name: 'NAS-Service', proto: 'tcp', src_dport: '5001', dest_port: '5001', desc: '远程访问 NAS 管理与文件同步' },
  { label: '+ SSH 安全维护', name: 'SSH-Remote', proto: 'tcp', src_dport: '2222', dest_port: '22', desc: '外网高位端口映射至内网 SSH 22' },
  { label: '+ 游戏主机联机', name: 'Game-Console', proto: 'tcp udp', src_dport: '3074', dest_port: '3074', desc: '主机联机与开放型 NAT 加速端口' },
  { label: '+ 远程桌面 RDP', name: 'Remote-RDP', proto: 'tcp udp', src_dport: '13389', dest_port: '3389', desc: '外网端口映射至电脑 3389 远程桌面' },
  { label: '+ Web / HTTPS', name: 'Web-HTTPS', proto: 'tcp', src_dport: '8443', dest_port: '443', desc: '自建 Web 服务与 HTTPS 反向代理' },
];

function openNatModal(ctx, ex, clients, cliErr, reload, track = passTrack) {
  const edit = Boolean(ex);
  const old = ex ? (ex.name || ex.id || '') : '';
  const nameIn = mkInput({ class: 'input', placeholder: '如 NAS-HTTPS', value: old });
  const proS = mkSelect(NAT_PROTO, ex?.proto ? normProto(ex.proto) : 'tcp');
  const srcIn = mIn(ex?.src_dport || '', '8443 或 8000-8010', false);
  const dpIn = mIn(ex?.dest_port || '', '留空同外网端口', false);
  const ipIn = mIn(ex?.dest_ip || '', '192.168.10.50', false);
  const enSw = mkSwitch('启用端口转发', '关闭后规则保留但暂不生效', ex ? ex.enabled !== false : true);

  const on = (clients || []).filter((c) => c && validIpv4(c.ip) && c.online !== false);
  const off = (clients || []).filter((c) => c && validIpv4(c.ip) && c.online === false);
  const pills = [];
  const pillHost = h('div', { class: 'scenario-pills' });
  const syncP = () => { const ip = ipIn.value.trim(); for (const p of pills) p.b.className = `scenario-pill ${p.ip === ip ? 'active' : ''}`.trim(); };
  for (const c of on.slice(0, 10)) {
    const b = h('button', { type: 'button', class: `scenario-pill ${c.ip === ipIn.value.trim() ? 'active' : ''}`.trim(), onClick: () => { ipIn.value = c.ip; syncP(); } }, `${devLbl(c)} · ${c.ip}`);
    pills.push({ ip: c.ip, b });
    pillHost.appendChild(b);
  }
  ipIn.addEventListener('input', syncP);

  let extraS = null;
  if (on.length > 10 || off.length) {
    extraS = mkSelect([
      { value: '', label: `更多设备（在线 ${on.length} · 离线 ${off.length}）…` },
      ...on.map((c) => ({ value: c.ip, label: `${devLbl(c)} (${c.ip})` })),
      ...off.map((c) => ({ value: c.ip, label: `[离线] ${devLbl(c, '设备')} (${c.ip})` })),
    ], '');
    extraS.addEventListener('change', () => { if (extraS.value) { ipIn.value = extraS.value; syncP(); } });
  }

  const saveB = mkBtn(edit ? '保存修改' : '创建转发', 'btn-primary', async () => {
    const name = clean(nameIn.value); const sp = clean(srcIn.value); const ip = clean(ipIn.value); const dp = clean(dpIn.value) || sp;
    if (!validSafeName(name)) return warn(ctx, '请输入有效规则名称', nameIn);
    if (!validPortSpec(sp, false)) return warn(ctx, '外网端口须为单端口或端口段', srcIn);
    if (!validIpv4(ip)) return warn(ctx, '内网目标 IPv4 无效', ipIn);
    if (!validPortSpec(dp, false)) return warn(ctx, '内网端口格式无效', dpIn);
    await track(() => postAct(ctx, `${SEC_API}nat`, { action: edit ? 'edit' : 'add', id: edit ? (ex.id || old) : name, old_name: edit ? old : '', name, src: ex?.src || 'wan', dest: ex?.dest || 'lan', proto: proS.value, src_dport: sp, dest_ip: ip, dest_port: dp, enabled: enSw.chk.checked }, `端口转发「${name}」已${edit ? '更新' : '创建'}`, async () => { ctx.store.closeModal(); await reload(); }, saveB));
  });

  ctx.store.openModal(edit ? `编辑端口转发 · ${old}` : '新建端口转发规则', stk(
    fgrid(mkField('规则名称', nameIn), mkField('转发协议', proS), mkField('外网端口', srcIn), mkField('内网端口', dpIn)),
    mkField('内网目标主机 IPv4', ipIn),
    h('div', { class: 'stack sec-panel', style: { gap: '8px' } }, h('strong', { class: 't-caption' }, `点选在线终端 (${on.length})`), cliErr ? muted('终端列表暂不可用，请手动输入 IPv4') : (on.length ? pillHost : muted('当前无在线终端')), extraS),
    enSw.row
  ), mkFoot(ctx, saveB));
}

export async function renderNatView(ctx) {
  let localDirty = false;
  let createExpanded = false;
  const { busy, track } = mkBusy();
  const { host, refresh } = createRevMount(async (reload) => {
    const rp = isReplay(ctx);
    const [nRes, cRes] = await Promise.allSettled([ctx.api.get(`${SEC_API}nat`), ctx.api.get('/api/clients/list')]);
    if (nRes.status === 'rejected') return renderLoadError('端口转发加载失败', nRes.reason, reload);
    localDirty = false;
    const nat = nRes.value || {};
    const rows = nat.redirects || [];
    const cliErr = cRes.status === 'rejected';
    const clients = cRes.status === 'fulfilled' ? (cRes.value?.clients || []) : [];
    const ipHost = new Map();
    for (const c of clients) if (c?.ip && c.hostname && c.hostname !== '*') ipHost.set(c.ip, c.hostname);
    const on = clients.filter((c) => c && validIpv4(c.ip) && c.online !== false);
    const enCnt = rows.filter((r) => r.enabled !== false).length;
    const dmz = nat.dmz || {};
    const dmzEn = Boolean(dmz.enabled);
    const dmzIp = String(dmz.dest_ip || '').trim();
    const dmzZ = String(dmz.src_zone || 'wan');

    const kpiRow = telGrid([
      ['端口映射规则', `${enCnt} / ${rows.length} 条生效`, rows.length ? 'WAN 外网入站精准转发至局域网服务' : '点击下方快捷预设即可一键填充规则', enCnt ? 'ok' : 'info'],
      cliErr ? ['在线目标主机', '—', '终端读取异常', 'warn'] : ['在线目标主机', `${on.length} 台在线可选`, on[0] ? `推荐主机：${devLbl(on[0])} (${on[0].ip})` : '支持绑定局域网任意固定 IPv4 主机', on.length ? 'info' : 'neutral'],
      ['DMZ 全端口暴露', dmzEn ? `已指向 ${dmzIp || '--'}` : '已关闭（安全推荐）', dmzEn ? `${dmzZ.toUpperCase()} 未匹配入站流量全量转发` : '仅开放明确配置的端口转发规则', dmzEn ? 'warn' : 'ok'],
    ], 3);

    let panelOpen = createExpanded || rows.length === 0;
    const qNameIn = mkInput({ class: 'input', placeholder: '如 NAS 文件服务', disabled: rp });
    const qProtoSel = mkSelect(NAT_PROTO, 'tcp', { disabled: rp });
    const qExtIn = mIn('', '外网端口，如 5001', rp);
    const qIpIn = mIn(on[0]?.ip || '', '内网主机 IPv4，如 192.168.10.10', rp);
    const qIntIn = mIn('', '内网端口（留空同外网）', rp);
    const qHint = h('span', { class: 't-caption t-muted' }, '选择上方服务模板或直接填写端口与目标主机，保存后即时写入硬件 NAT 转发表。');
    const qDevPills = [];
    const qDevStrip = on.length ? h('div', { class: 'row', style: { gap: '6px', flexWrap: 'wrap' } },
      h('span', { class: 't-caption t-muted' }, '一键选设备：'),
      ...on.slice(0, 6).map((c) => {
        const b = h('button', {
          type: 'button',
          class: `scenario-pill${c.ip === qIpIn.value.trim() ? ' active' : ''}`,
          disabled: rp,
          onClick: () => {
            qIpIn.value = c.ip;
            localDirty = true;
            for (const item of qDevPills) item.b.className = `scenario-pill${item.ip === c.ip ? ' active' : ''}`;
          },
        }, `${devLbl(c)} · ${c.ip}`);
        qDevPills.push({ ip: c.ip, b });
        return b;
      })) : null;
    qIpIn.addEventListener('input', () => {
      const cur = qIpIn.value.trim();
      for (const item of qDevPills) item.b.className = `scenario-pill${item.ip === cur ? ' active' : ''}`;
    });

    const qCreateBtn = subBtn('立即创建转发规则', rp);
    const qCollapseBtn = mkBtn('收起表单', 'btn-sm btn-ghost', () => {
      panelOpen = createExpanded = false;
      localDirty = false;
      syncPanelVis();
    });
    const inlineFormWrap = h('form', {
      class: 'soft-panel stack',
      onInput: () => { localDirty = true; },
      onChange: () => { localDirty = true; },
      onSubmit: async (ev) => {
        ev.preventDefault();
        if (rp) return;
        const name = clean(qNameIn.value); const sp = clean(qExtIn.value); const ip = clean(qIpIn.value); const dp = clean(qIntIn.value) || sp;
        if (!validSafeName(name)) return warn(ctx, '请填写有效的规则名称', qNameIn);
        if (!validPortSpec(sp, false)) return warn(ctx, '外网端口须为 1–65535 单端口或端口段', qExtIn);
        if (!validIpv4(ip)) return warn(ctx, '请填写有效的局域网目标 IPv4 地址', qIpIn);
        if (!validPortSpec(dp, false)) return warn(ctx, '内网端口须为 1–65535 单端口或端口段', qIntIn);
        await track(() => postAct(ctx, `${SEC_API}nat`, {
          action: 'add', id: name, old_name: '', name, src: 'wan', dest: 'lan',
          proto: qProtoSel.value, src_dport: sp, dest_ip: ip, dest_port: dp, enabled: true,
        }, `端口转发「${name}」已创建`, async () => { createExpanded = false; await reload(); }, qCreateBtn));
      },
    },
    spread(h('strong', { class: 'sub-head' }, '快速创建端口转发'), rows.length > 0 ? qCollapseBtn : renderBadge('info', '快捷向导')),
    fgrid(
      mkField('规则名称', qNameIn),
      mkField('转发协议', qProtoSel),
      mkField('外网访问端口', qExtIn),
      mkField('内网目标主机 IPv4', qIpIn),
      mkField('内网服务端口', qIntIn)
    ),
    qDevStrip,
    spread(qHint, qCreateBtn));

    const presetBtns = [];
    const applyPreset = (pr, btnEl) => {
      panelOpen = createExpanded = true;
      localDirty = true;
      syncPanelVis();
      const existingNames = new Set(rows.map((r) => String(r.name || r.id || '').toLowerCase()));
      let cand = pr.name;
      let seq = 2;
      while (existingNames.has(cand.toLowerCase())) { cand = `${pr.name}-${seq++}`; }
      qNameIn.value = cand;
      qProtoSel.value = pr.proto;
      qExtIn.value = pr.src_dport;
      qIntIn.value = pr.dest_port;
      if (!qIpIn.value.trim() && on[0]?.ip) {
        qIpIn.value = on[0].ip;
        for (const item of qDevPills) item.b.className = `scenario-pill${item.ip === on[0].ip ? ' active' : ''}`;
      }
      qHint.textContent = `已预填模板「${pr.label.replace(/^\+\s*/, '')}」：${pr.desc}，确认内网目标主机 IP 后点击右侧创建即可。`;
      for (const b of presetBtns) b.className = `scenario-pill${b === btnEl ? ' active' : ''}`;
      (qIpIn.value.trim() ? qCreateBtn : qIpIn).focus?.();
    };

    const presetBar = h('div', { class: 'preset-pills-bar row', style: { gap: '8px', flexWrap: 'wrap' } },
      h('span', { class: 't-caption t-muted', style: { fontWeight: '600' } }, '常用端口模板：'),
      ...NAT_PRESETS.map((pr) => {
        const b = h('button', {
          type: 'button',
          class: 'scenario-pill',
          disabled: rp,
          title: `${pr.desc} (${pr.proto.toUpperCase()} ${pr.src_dport} -> ${pr.dest_port})`,
          onClick: () => applyPreset(pr, b),
        }, pr.label);
        presetBtns.push(b);
        return b;
      })
    );

    const syncPanelVis = () => {
      inlineFormWrap.style.display = panelOpen ? 'flex' : 'none';
    };
    syncPanelVis();

    const rulesCard = renderCard(
      mkHead(
        headB('端口转发规则', enCnt ? 'ok' : 'muted', `${enCnt}/${rows.length} 启用`),
        sBtn('+ 新建转发', 'btn-sm btn-primary', () => {
          if (!panelOpen) {
            panelOpen = createExpanded = true;
            syncPanelVis();
            qNameIn.focus?.();
          } else {
            openNatModal(ctx, null, clients, cliErr, reload, track);
          }
        }, rp)
      ),
      stk(
        presetBar,
        inlineFormWrap,
        tableFinder(ctx.viewState || {}, 'natFilter', '按规则、端口或内网目标查找', [
          { label: '规则名称', render: (r) => h('div', null, h('strong', null, r.name || r.id || '--'), muted(`${String(r.src || 'wan').toUpperCase()} → ${String(r.dest || 'lan').toUpperCase()}`, true)) },
          { label: '协议', render: (r) => renderBadge('info', protoLbl(r.proto)) },
          { label: '外网端口', mono: true, render: (r) => r.src_dport || '全部' },
          { label: '内网目标地址', render: (r) => h('div', null, h('div', { class: 'mono' }, `${r.dest_ip || '--'} : ${r.dest_port || r.src_dport || '--'}`), ipHost.get(r.dest_ip) ? muted(ipHost.get(r.dest_ip)) : null) },
          toggleCell(ctx, `${SEC_API}nat`, (r, next) => ({ action: 'edit', id: r.id || r.name, old_name: r.name || r.id, name: r.name || r.id, src: r.src || 'wan', dest: r.dest || 'lan', proto: r.proto || 'tcp', src_dport: r.src_dport, dest_ip: r.dest_ip, dest_port: r.dest_port || r.src_dport, enabled: next }), (r) => `「${r.name || r.id}」`, reload, rp, track),
          { label: '操作', align: 'right', render: (r) => editDel(() => openNatModal(ctx, r, clients, cliErr, reload, track), trackedCfmBtn(track, ctx, '删除', '删除转发规则', `确定删除「${r.name || r.id}」吗？`, `${SEC_API}nat`, { action: 'delete', id: r.id || r.name, name: r.name || r.id }, `已删除 ${r.name || r.id}`, reload, rp), rp) },
        ], rows, '暂无已保存的端口转发规则，点选上方常用模板可一键创建')
      )
    );

    const dmzSw = mkSwitch('启用 DMZ 宿主机（全端口映射）', '将外网未匹配其他规则的全部入站连接转发至指定内网主机', dmzEn, null, rp);
    const dmzIn = mIn(dmzIp, '如 192.168.10.50', rp);
    const pick = mkSelect([{ value: '', label: '从在线终端快速填入…' }, ...on.map((c) => ({ value: c.ip, label: `${devLbl(c)} (${c.ip})` }))], '', { disabled: rp });
    pick.addEventListener('change', () => { if (pick.value) { dmzIn.value = pick.value; localDirty = true; } });
    const dmzB = subBtn('保存 DMZ 设置', rp);
    const saveDmz = (enabled, ip) => track(async () => { await ctx.api.post(`${SEC_API}nat`, { action: 'set_dmz', enabled, dest_ip: ip, src_zone: dmzZ }, LONG_OPTS); ctx.store.toast(enabled ? `DMZ 已指向 ${ip}` : 'DMZ 已关闭', 'ok'); await reload(); });

    const dmzCard = renderCard(
      mkHead(headB('DMZ 宿主机设置', dmzEn ? 'warn' : 'muted', dmzEn ? `已暴露 · ${dmzIp || '--'}` : '已关闭', dmzEn)),
      h('form', {
        class: 'stack',
        onInput: () => { localDirty = true; },
        onChange: () => { localDirty = true; },
        onSubmit: async (ev) => {
          ev.preventDefault();
          if (rp) return;
          const ip = dmzIn.value.trim(); const en = dmzSw.chk.checked;
          if (en && !validIpv4(ip)) return warn(ctx, '开启 DMZ 须填写有效局域网 IPv4', dmzIn);
          if (ip && !validIpv4(ip)) return warn(ctx, 'IPv4 地址格式无效', dmzIn);
          if (en && (!dmzEn || ip !== dmzIp)) return confirmModal(ctx, { title: '确认开启 DMZ 全端口暴露', message: `${dmzZ.toUpperCase()} 全部未匹配入站端口将直接暴露至 ${ip}，确认继续吗？`, confirmLabel: '确认开启', onConfirm: () => saveDmz(true, ip) });
          dmzB.disabled = true;
          try { await saveDmz(en, ip); }
          catch (e) { ctx.store.toast(`保存失败：${errMsg(e)}`, 'danger'); }
          finally { if (dmzB.isConnected !== false) dmzB.disabled = rp; }
        },
      },
      dmzSw.row,
      h('div', { class: 'grid-2' }, mkField('DMZ 内网主机 IPv4', dmzIn), mkField('快速选择在线终端', pick)),
      spread(muted('日常服务建议优先使用上方精确端口转发；若开启 DMZ 请确保目标主机自身防火墙已开启。'), dmzB))
    );

    return securityDesk(kpiRow, rulesCard, dmzCard);
  });
  host._sseBusy = () => localDirty || busy();
  await refresh();
  return host;
}
