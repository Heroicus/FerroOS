// SPDX-License-Identifier: GPL-2.0-only
// WireGuard VPN Interfaces/Peers & Site-to-Site IPsec VPN View

import {
  h, copyText, clearEl, renderButton as mkBtn, renderModalActions as mkFoot,
  fmtBytes, fmtDuration, renderBadge, renderCard, renderDataTable, renderSubHead,
} from '../../lib/ui-kit.js';
import {
  LONG_OPTS, SEC_API, isReplay, errMsg, muted, statusDot,
  stk, fgrid, rowBox, warn, intRange, sBtn, headB, mIn, nIn,
  validCidrList, mkField, mkHead, mkInput, mkSelect, mkSwitch,
  mkSecret, createInlineRiskGate, renderLoadError, createRevMount,
  installBanner, postAct, editDel, mkBusy, clean, sleep, passTrack,
  trackedCfmBtn, tableFinder, securityDesk,
} from './common.js';

const WG_KEY_RE = /^[A-Za-z0-9+/]{42,43}=$/;
const shortKey = (k) => { const s = String(k || ''); return !s ? '--' : s.length <= 16 ? s : `${s.slice(0, 10)}…${s.slice(-6)}`; };

function parseSec(raw) {
  let kat = ''; let aesGcm = false;
  for (const rl of String(raw || '').split(/\r?\n/)) {
    const i = rl.indexOf(':');
    if (i < 0) continue;
    const k = rl.slice(0, i).trim(); const v = rl.slice(i + 1).trim().toUpperCase();
    if (k === 'kat_selftest') kat = v.split(/\s+/)[0] || '';
    else if (k === 'aes_gcm_hw') aesGcm = v.startsWith('ENABLED');
  }
  return { kat, aesGcm };
}

function fmtHs(ts) {
  const n = Number(ts || 0);
  if (!n) return { text: '未握手', fresh: false };
  const ago = Math.max(0, Math.floor(Date.now() / 1000) - n);
  return { text: ago < 180 ? `${ago}s 前` : `${fmtDuration(ago)}前`, fresh: ago < 180 };
}

function openWgIfaceModal(ctx, ex, list, reload, track = passTrack) {
  const edit = Boolean(ex);
  const used = new Set((list || []).map((i) => i.name).filter(Boolean));
  let sug = 'wg0';
  if (!edit) { let n = 0; while (used.has(`wg${n}`)) n += 1; sug = `wg${n}`; }
  const nameIn = mIn(ex?.name || sug, sug, edit);
  const portIn = nIn(ex?.listen_port || '51820', 1, 65535, '51820', false);
  const addrIn = mIn(Array.isArray(ex?.addresses) ? ex.addresses.join(', ') : (ex?.addresses || ex?.ipaddr || ''), '如 10.8.0.1/24', false);
  const mtuIn = nIn(ex?.mtu || '', 576, 9000, '1420', false);
  const enSw = mkSwitch('启用接口', '随网络启动自动拉起', ex ? !ex.disabled : true);
  const privBox = mkSecret({ label: '接口私钥', placeholder: ex?.has_private_key ? '已保存（留空不变）' : '输入或生成密钥对', hasSaved: Boolean(ex?.has_private_key), savedText: '已配置' });

  let genPub = String(ex?.public_key || '');
  const pubHost = h('div', { class: 'spread sec-panel', style: { display: genPub ? 'flex' : 'none' } });
  const paintPub = () => {
    clearEl(pubHost);
    pubHost.style.display = genPub ? 'flex' : 'none';
    if (!genPub) return;
    pubHost.appendChild(h('div', { class: 'sec-break' }, muted('接口公钥'), h('div', { class: 'mono t-caption' }, genPub)));
    pubHost.appendChild(mkBtn('复制公钥', 'btn-sm', () => copyText(ctx, genPub, '已复制公钥')));
  };
  paintPub();

  const genB = mkBtn('生成密钥对', 'btn-sm', async () => {
    genB.disabled = true;
    try {
      const r = await ctx.api.post(`${SEC_API}wireguard`, { action: 'genkey' }, LONG_OPTS);
      if (r?.private_key) privBox.input.value = r.private_key;
      if (r?.public_key) { genPub = r.public_key; paintPub(); }
      ctx.store.toast('已生成新密钥对（点击保存生效）', 'ok');
    } catch (e) { ctx.store.toast(`生成失败：${errMsg(e)}`, 'danger'); } finally { if (genB.isConnected !== false) genB.disabled = false; }
  });

  const saveB = mkBtn(edit ? '保存接口' : '创建接口', 'btn-primary', async () => {
    const name = nameIn.value.trim(); const addrs = addrIn.value.trim(); const mtu = mtuIn.value.trim(); const priv = privBox.input.value.trim();
    if (!/^[a-zA-Z][a-zA-Z0-9_]{0,14}$/.test(name)) return warn(ctx, '接口名须字母开头 1–15 位', nameIn);
    if (!edit && used.has(name)) return warn(ctx, `接口「${name}」已存在`, nameIn);
    if (!intRange(portIn.value, 1, 65535)) return warn(ctx, '端口须 1–65535', portIn);
    if (addrs && !validCidrList(addrs)) return warn(ctx, '地址须为有效 CIDR', addrIn);
    if (mtu && !intRange(mtu, 576, 9000)) return warn(ctx, 'MTU 须 576–9000', mtuIn);
    if (!edit && !priv) return warn(ctx, '须填写或生成私钥');
    if (priv && !WG_KEY_RE.test(priv)) return warn(ctx, '私钥须 44 位 Base64', privBox.input);
    const p = { action: 'save_interface', name, listen_port: +portIn.value, addresses: addrs, mtu: mtu ? +mtu : 0, disabled: !enSw.chk.checked };
    if (priv) p.private_key = priv;
    await track(() => postAct(ctx, `${SEC_API}wireguard`, p, `接口 ${name} 已${edit ? '更新' : '创建'}`, async () => { ctx.store.closeModal(); await sleep(350); await reload(); }, saveB));
  });

  ctx.store.openModal(edit ? `编辑接口 · ${ex.name}` : '新建 WireGuard 接口', stk(
    fgrid(mkField('接口名称', nameIn), mkField('监听端口', portIn), mkField('隧道地址 (CIDR)', addrIn), mkField('MTU', mtuIn)),
    privBox.wrap, rowBox(10, genB, muted('已有私钥不回显，新生成私钥仅本次填入表单')), pubHost, enSw.row
  ), mkFoot(ctx, saveB));
}

function openWgPeerModal(ctx, ex, ifaces, reload, track = passTrack) {
  const edit = Boolean(ex);
  const names = Array.from(new Set([...(ifaces || []).map((i) => i.name).filter(Boolean), ex?.interface].filter(Boolean)));
  if (!names.length) return warn(ctx, '请先创建 WireGuard 接口');
  const ifSel = mkSelect(names.map((n) => ({ value: n, label: n })), ex?.interface || names[0], { disabled: edit });
  const descIn = mkInput({ class: 'input', placeholder: '对端节点备注', value: ex?.description || '' });
  const pubIn = mIn(ex?.public_key || '', '44 位 Base64 公钥', false);
  const aipsIn = mIn(Array.isArray(ex?.allowed_ips) ? ex.allowed_ips.join(', ') : (ex?.allowed_ips || ''), '如 10.8.0.2/32', false);
  const epIn = mIn(ex?.endpoint_host || '', '远端域名或公网 IP', false);
  const eppIn = nIn(ex?.endpoint_port || '', 1, 65535, '51820', false);
  const kaIn = nIn(ex?.persistent_keepalive != null ? ex.persistent_keepalive : 25, 0, 65535, '25', false);
  const rtSw = mkSwitch('自动下发允许网段路由', '为对端允许网段自动创建本地路由表项', ex ? Boolean(ex.route_allowed_ips) : true);
  const pskBox = mkSecret({ label: '预共享密钥 (PSK)', placeholder: ex?.has_preshared_key ? '已配置（留空不变）' : '选填', hasSaved: Boolean(ex?.has_preshared_key), savedText: '已配置', clearText: '清空 PSK' });

  const doSave = () => track(async () => {
    const p = { action: 'save_peer', id: ex?.id || '', interface: ifSel.value, description: clean(descIn.value), public_key: pubIn.value.trim(), allowed_ips: aipsIn.value.trim(), endpoint_host: epIn.value.trim(), endpoint_port: eppIn.value.trim() ? +eppIn.value : 0, persistent_keepalive: kaIn.value.trim() ? +kaIn.value : 0, route_allowed_ips: rtSw.chk.checked };
    if (pskBox.clearChk.checked) p.clear_preshared_key = true; else if (pskBox.input.value.trim()) p.preshared_key = pskBox.input.value.trim();
    await ctx.api.post(`${SEC_API}wireguard`, p, LONG_OPTS);
    ctx.store.closeModal(); ctx.store.toast(`对端已${edit ? '更新' : '添加'}`, 'ok'); await sleep(300); await reload();
  });

  const normalLabel = edit ? '保存对端' : '添加对端';
  const saveB = mkBtn(normalLabel, 'btn-primary', async () => {
    const pk = pubIn.value.trim(); const aips = aipsIn.value.trim(); const psk = pskBox.input.value.trim();
    if (!WG_KEY_RE.test(pk)) return warn(ctx, '对端公钥须 44 位 Base64', pubIn);
    if (aips && !validCidrList(aips)) return warn(ctx, '允许网段格式无效', aipsIn);
    if (eppIn.value.trim() && !intRange(eppIn.value, 1, 65535)) return warn(ctx, '端口须 1–65535', eppIn);
    if (kaIn.value.trim() && !intRange(kaIn.value, 0, 65535)) return warn(ctx, '保活须 0–65535', kaIn);
    if (psk && !WG_KEY_RE.test(psk)) return warn(ctx, 'PSK 须 44 位 Base64', pskBox.input);
    const isDefaultRoute = rtSw.chk.checked && aips.split(/[\s,]+/).some((x) => x === '0.0.0.0/0' || x === '::/0');
    if (isDefaultRoute && !riskGate.isArmed()) {
      riskGate.arm('确认下发默认路由', '0.0.0.0/0 或 ::/0 叠加自动路由将接管全网出站流量，再次点击「确认保存」继续，或修改网段后重试。');
      return;
    }
    saveB.disabled = true;
    try { await doSave(); }
    catch (e) { ctx.store.toast(`保存失败：${errMsg(e)}`, 'danger'); }
    finally { if (saveB.isConnected !== false) saveB.disabled = false; }
  });
  const riskGate = createInlineRiskGate(saveB, { normalLabel, confirmLabel: '确认保存' });
  riskGate.bindInputs(ifSel, descIn, pubIn, aipsIn, epIn, eppIn, kaIn, rtSw.chk, pskBox.input, pskBox.clearChk);

  ctx.store.openModal(edit ? `编辑对端 · ${ex.description || ex.interface}` : '添加 WireGuard 对端', stk(
    riskGate.host,
    fgrid(mkField('所属接口', ifSel), mkField('节点备注', descIn)), mkField('对端公钥', pubIn),
    fgrid(mkField('允许网段', aipsIn), mkField('对端地址', epIn), mkField('对端端口', eppIn), mkField('保活间隔 (秒)', kaIn)),
    pskBox.wrap, rtSw.row
  ), mkFoot(ctx, saveB));
}

function renderWgSection(ctx, wg, reload, track = passTrack) {
  const rp = isReplay(ctx);
  const inst = wg.installed !== false;
  const ifaces = wg.interfaces || [];
  const peers = wg.peers || [];
  const banner = !inst ? installBanner(ctx, '未检测到 WireGuard 组件', '请先安装 wireguard-tools 后即可创建异地组网隧道。', 'wireguard-tools', '一键安装 WireGuard', reload, rp, 'btn-sm btn-primary', track) : null;

  const ifTable = renderDataTable([
    { label: '接口', render: (r) => h('div', { class: 'nowrap' }, h('strong', { class: 'mono' }, r.name || '—'), (+r.rx_bytes || 0) + (+r.tx_bytes || 0) > 0 ? muted(`↓${fmtBytes(r.rx_bytes || 0)} ↑${fmtBytes(r.tx_bytes || 0)}`, true) : null) },
    { label: '端口', mono: true, render: (r) => h('span', { class: 'mono nowrap' }, String(r.listen_port || '—')) },
    { label: '隧道地址', mono: true, render: (r) => h('span', { class: 'mono nowrap' }, Array.isArray(r.addresses) ? (r.addresses.join(', ') || '--') : (r.addresses || r.ipaddr || '--')) },
    { label: '公钥', render: (r) => rowBox(6, r.public_key ? mkBtn(shortKey(r.public_key), 'btn-sm btn-ghost mono nowrap', () => copyText(ctx, r.public_key, '已复制公钥')) : muted('拉起后生成'), !r.has_private_key ? renderBadge('warn', '缺少私钥') : null) },
    { label: '状态', render: (r) => h('span', { class: 'nowrap' }, renderBadge(!r.disabled ? 'ok' : 'muted', !r.disabled ? '已启用' : '停用', false)) },
    { label: '操作', align: 'right', render: (r) => editDel(() => openWgIfaceModal(ctx, r, ifaces, reload, track), trackedCfmBtn(track, ctx, '删除', '删除接口', `确定删除「${r.name}」吗？`, `${SEC_API}wireguard`, { action: 'delete_interface', name: r.name }, `已删除 ${r.name}`, reload, rp), rp || !inst) },
  ], ifaces, '暂无 WireGuard 接口');

  const peerTable = tableFinder(ctx.viewState || {}, 'wgPeerFilter', '查找对端、网段或接口', [
    { label: '对端节点 / 接口', render: (r) => h('div', null, h('strong', null, r.description || '未命名节点'), muted(r.interface || '—', true)) },
    { label: '对端公钥', render: (r) => r.public_key ? mkBtn(shortKey(r.public_key), 'btn-sm btn-ghost mono', () => copyText(ctx, r.public_key, '已复制公钥')) : muted('--') },
    { label: '允许网段', mono: true, render: (r) => Array.isArray(r.allowed_ips) ? (r.allowed_ips.join(', ') || '--') : (r.allowed_ips || '--') },
    { label: '远端端点', mono: true, render: (r) => r.endpoint_host ? `${r.endpoint_host}${r.endpoint_port ? `:${r.endpoint_port}` : ''}` : '--' },
    { label: '最近握手 / 流量', render: (r) => { const hs = fmtHs(r.latest_handshake); return h('div', { class: 'stack', style: { gap: '3px' } }, renderBadge(hs.fresh ? 'ok' : 'muted', hs.text, true), (r.rx_bytes != null || r.tx_bytes != null) ? muted(`↓${fmtBytes(r.rx_bytes || 0)} ↑${fmtBytes(r.tx_bytes || 0)}`, true) : null); } },
    { label: '操作', align: 'right', render: (r) => editDel(() => openWgPeerModal(ctx, r, ifaces, reload, track), trackedCfmBtn(track, ctx, '删除', '删除对端', `确定删除「${r.description || shortKey(r.public_key)}」吗？`, `${SEC_API}wireguard`, { action: 'delete_peer', id: r.id || '', interface: r.interface || '', public_key: r.public_key || '' }, '已删除对端', reload, rp), rp || !inst) },
  ], peers, ifaces.length ? '暂无对端节点' : '请先创建本地接口');

  return renderCard(
    mkHead(headB('WireGuard 异地组网', ifaces.length ? 'info' : 'muted', `${ifaces.length} 接口 · ${peers.length} 对端`), sBtn('+ 新建接口', 'btn-sm btn-primary', () => openWgIfaceModal(ctx, null, ifaces, reload, track), rp || !inst)),
    stk(
      banner,
      h('div', { class: 'stack', style: { gap: '8px' } }, renderSubHead('本地隧道接口'), ifTable),
      h('div', { class: 'stack', style: { gap: '8px' } }, renderSubHead('对端节点列表', sBtn('+ 添加对端', 'btn-sm', () => openWgPeerModal(ctx, null, ifaces, reload, track), rp || !inst || !ifaces.length)), peerTable)
    )
  );
}

export async function renderVpnView(ctx) {
  const { busy, track } = mkBusy();
  const { host, refresh } = createRevMount(async (reload) => {
    const [wgRes, vpnRes] = await Promise.allSettled([ctx.api.get(`${SEC_API}wireguard`), ctx.api.get(`${SEC_API}vpn`)]);
    if (wgRes.status === 'rejected' && vpnRes.status === 'rejected') return renderLoadError('VPN 组网加载失败', wgRes.reason, reload);

    const parts = [];
    if (vpnRes.status === 'fulfilled') {
      const vpn = vpnRes.value || {};
      const sec = parseSec(vpn.sec_stats_raw);
      const tone = sec.kat === 'FAILED' ? 'danger' : vpn.sec_debugfs_present ? 'ok' : 'muted';
      parts.push(h('div', { class: 'spread sec-panel' },
        rowBox(8,
          statusDot(tone),
          h('strong', { class: 'sub-head' }, '硬件安全加解密引擎'),
          renderBadge(tone, sec.kat === 'FAILED' ? '自检异常' : vpn.sec_debugfs_present ? (sec.aesGcm ? 'AES-GCM 硬件加速已就绪' : '硬件引擎已加载') : '内核软件加密'),
          sec.kat && sec.kat !== 'FAILED' ? renderBadge('ok', '算法自检通过') : null
        ),
        mkBtn('硬件引擎详情 →', 'btn-sm btn-ghost', () => ctx.store.navigate?.('lab/hwdiag'))
      ));
    }
    parts.push(wgRes.status === 'fulfilled' ? renderWgSection(ctx, wgRes.value || {}, reload, track) : renderLoadError('WireGuard 加载失败', wgRes.reason, reload));

    if (vpnRes.status === 'fulfilled') {
      const vpn = vpnRes.value || {};
      const tunnels = (vpn.tunnels || []).map((t) => ({ name: t.name || '--', endpoint: t.gateway || '--', cipher: t.cipher || '—', path: vpn.sec_debugfs_present ? '硬件加密 + XFRM' : '内核 XFRM', enabled: t.enabled !== false }));
      parts.push(renderCard(
        mkHead(headB('站点到站点 IPsec 隧道', tunnels.length ? 'info' : 'muted', `${tunnels.length} 条`)),
        tunnels.length
          ? renderDataTable([{ key: 'name', label: '隧道名称' }, { key: 'endpoint', label: '对端网关', mono: true }, { key: 'cipher', label: '加密套件', mono: true }, { key: 'path', label: '转发路径', mono: true }, { label: '状态', align: 'right', render: (r) => renderBadge(r.enabled ? 'ok' : 'muted', r.enabled ? '已启用' : '已停用', r.enabled) }], tunnels)
          : h('div', { class: 'spread sec-panel' }, muted('暂无传统站点间 IPsec 隧道；如需分流专线或订阅代理，请前往「全局代理」。'), mkBtn('前往全局代理 →', 'btn-sm btn-ghost', () => ctx.store.navigate?.('security/proxy')))
      ));
    } else parts.push(renderLoadError('IPsec 加载失败', vpnRes.reason, reload));
    return securityDesk(...parts);
  });
  host._sseBusy = busy;
  await refresh();
  return host;
}
