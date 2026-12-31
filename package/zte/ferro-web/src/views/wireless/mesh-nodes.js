// SPDX-License-Identifier: GPL-2.0-only
// FerroOS Mesh Networking — Node Helpers, Radio Pills, Pairing/Adopt Modals, Node Drawer & Table

import {
  h, clearEl, renderAlert as alrt, renderBadge as bdg, renderDataTable as tbl,
} from '../../lib/ui-kit.js';
import { openSubOntConsole } from './subont-drawer.js';

export const API = '/api/wireless/mesh';
export const ARCH = [['zmesh_hybrid', 'ZMesh 混合模式'], ['prplmesh', 'prplMesh EasyMesh']];
export const ROLE = [['controller', '主路由 (Controller)'], ['agent', '子节点 (Agent)']];
export const BH = [['auto', '有线优先 / 无线回程'], ['wired', '仅有线回程'], ['wireless', '无线回程']];
export const ENC = [
  ['sae-mixed', 'WPA2 / WPA3 混合'],
  ['sae-compat', 'WPA2 / WPA3 兼容模式（RSN Override）'],
  ['sae', 'WPA3-SAE'],
  ['psk2', 'WPA2-PSK'],
];
export const PROTOS = [
  ['zte_oem', 'ZTE FTTR'], ['easymesh', 'EasyMesh'], ['owrt_ubus', 'QWRT / OpenWrt'],
  ['aimesh', 'ASUS AiMesh'], ['tplink_tpds', 'TP-Link TPDS'], ['zml2', 'ZMesh L2'], ['zmesh_ext', 'ZMesh 扩展'],
];
export const P_MAP = Object.fromEntries(PROTOS);
export const ROOMS = ['客厅', '主卧', '次卧', '书房', '餐厅', '阳台', '走廊'];
export const MAC_RE = /^([0-9a-f]{2}:){5}[0-9a-f]{2}$/i;
export const CLI_MAX = 5;

export const cls = (c, ...ch) => h('div', { class: c }, ...ch);
export const liveEl = (el) => el?.__ferroLive || el;
export const row = (g, ...ch) => h('div', { class: 'row', style: { gap: `${g}px` } }, ...ch);
export const spr = (g, ...ch) => h('div', { class: 'spread', style: { gap: `${g}px` } }, ...ch);
export const fld = (l, el, hint) => h('div', { class: 'field' }, h('label', null, l), el, hint ? h('small', { class: 'hint' }, hint) : null);
export const btn = (t, c, dis, onClick) => h('button', { type: 'button', class: c ? `btn ${c}` : 'btn', disabled: !!dis, onClick }, t);
export const chk = (on, dis) => h('input', { type: 'checkbox', class: 'apple-switch', checked: !!on, disabled: !!dis });
export const inp = (o) => h('input', { class: 'input', ...o });
export const pwIn = (placeholder, disabled) => inp({ type: 'password', autocomplete: 'new-password', disabled: !!disabled, placeholder });
export const sel = (opts, val, dis) => {
  const s = h('select', { class: 'select', disabled: !!dis }, ...opts.map(([v, l, d]) => h('option', { value: v, selected: val === v, disabled: !!d }, l)));
  s.value = opts.some(([v]) => v === val) ? val : opts[0][0];
  return s;
};
export const dot = (t) => h('span', { class: `status-dot${t ? ` is-${t}` : ''}` });

export const isCtrl = (n) => /^(controller|master)$/i.test(n?.role || '') || String(n?.backhaul_type || n?.backhaul || '').toLowerCase() === 'root';
export const isOn = (n) => (typeof n?.online === 'boolean' ? n.online : String(n?.backhaul_type || n?.backhaul || '').toLowerCase() === 'root');
export const nMac = (m) => String(m || '').trim().replace(/-/g, ':').toLowerCase();
export const macOf = (n) => String(n?.al_mac || n?.mac || n?.br_mac || '').trim();
export const utf8Len = (s) => (typeof TextEncoder !== 'undefined' ? new TextEncoder().encode(String(s)).length : String(s).length);
export const isLocalCtrl = (n, d) => {
  if (!n || !d) return false;
  const lm = nMac(d.al_mac), nm = nMac(macOf(n));
  if (lm) {
    if (nm && nm !== lm) return false;
    if (nm === lm) return true;
  }
  const lid = String(d.local_node_id || '').trim();
  return Boolean(lid && String(n.node_id || '').trim() === lid);
};
export const cliOf = (n) => (n?.client_count != null && !Number.isNaN(+n.client_count) ? +n.client_count : Array.isArray(n?.clients) ? n.clients.length : null);
export const pLbl = (n) => { const id = String(n?.proto_id || n?.protocol || ''); return n?.protocol_label || P_MAP[id] || id || '--'; };
export const fmtSpd = (v) => { const n = +v || 0; return n >= 9500 ? '10G' : n >= 4500 ? '5G' : n >= 2300 ? '2.5G' : n >= 950 && n <= 1050 ? '1G' : n > 0 ? `${Math.round(n)}M` : ''; };
export const cliNm = (c) => c?.nickname || c?.note || c?.alias || (c?.hostname && c.hostname !== '*' ? c.hostname : '') || c?.ip || c?.mac || '在线终端';
export const finNum = (v) => (v !== null && v !== undefined && v !== '' && Number.isFinite(Number(v)) ? Number(v) : null);

export function summarizeRadio(r) {
  if (!r || typeof r !== 'object') return null;
  const rawB = String(r.subband || r.band || '').trim().toLowerCase();
  const band = rawB === '5gh' ? '5GH'
    : /6g|6\s*ghz|radio2|phy2/.test(rawB) ? '6G'
    : /5g|5\s*ghz|radio1|phy1/.test(rawB) ? '5G'
    : '2.4G';
  const ch = finNum(r.channel);
  const bwRaw = finNum(r.bw_mhz);
  const htBw = bwRaw != null && bwRaw > 0 ? Math.round(bwRaw)
    : (typeof r.htmode === 'string' && r.htmode ? finNum(r.htmode.match(/(\d{2,3})$/)?.[1]) : null);
  const isOff = Boolean(r.disabled || r.mesh_off);
  const cfgState = String(r.cfg_state || '').trim().toLowerCase();
  const cfgTag = cfgState === 'pending' ? '待生效' : cfgState === 'rejected' ? '被拒绝' : '';
  const cfgErr = String(r.cfg_error || '').trim();

  let detail = '';
  if (isOff) {
    detail = '已关';
  } else {
    const parts = [];
    if (ch != null && ch > 0) parts.push(`ch${Math.round(ch)}`);
    if (htBw != null && htBw > 0) parts.push(`${Math.round(htBw)}M`);
    detail = parts.join(' · ');
  }
  const text = detail
    ? (cfgTag ? `${band} ${detail} · ${cfgTag}` : `${band} ${detail}`)
    : (cfgTag ? `${band} ${cfgTag}` : `${band} --`);
  const tone = cfgState === 'rejected' ? 'danger'
    : cfgState === 'pending' ? 'warn'
    : isOff ? 'muted'
    : (r.live === false || (ch == null && htBw == null)) ? 'muted'
    : r.up === false ? 'warn'
    : 'ok';
  const title = [
    band,
    r.mesh_off ? '全网频段已关' : r.disabled ? '射频已关' : (r.live === false ? '离线/未上报' : '运行中'),
    ch != null && ch > 0 ? `CH ${Math.round(ch)}` : '',
    typeof r.htmode === 'string' && r.htmode ? r.htmode : (htBw != null ? `${Math.round(htBw)} MHz` : ''),
    finNum(r.txpower) != null && finNum(r.txpower) > 0 ? `${Math.round(finNum(r.txpower))} dBm` : '',
    cfgTag ? `${cfgTag}${cfgErr ? ` (${cfgErr})` : ''}` : '',
  ].filter(Boolean).join(' · ');
  return { band, text, tone, title };
}

export function renderRadioPills(node) {
  const list = (Array.isArray(node?.radios) ? node.radios : []).map(summarizeRadio).filter(Boolean);
  if (!list.length) return h('span', { class: 'hint' }, '--');
  return h('div', { class: 'mesh-radio-pills' }, ...list.map((it) => {
    const el = bdg(it.tone, it.text);
    if (it.title) el.title = it.title;
    return el;
  }));
}

export function bhOf(n, isRoot = false) {
  const raw = String(n?.backhaul_type || n?.backhaul || '').toLowerCase();
  if (isRoot || raw === 'root') return { k: 'root', tone: 'info', label: '主路由', color: 'var(--blue)', dash: null };
  const spd = fmtSpd(n?.link_tx_mbps || n?.tx_mbps || n?.link_rx_mbps || n?.rx_mbps);
  if (raw === 'fttr' || raw.includes('光')) {
    const rx = n?.onu_rx_dbm, ok = rx != null && Number.isFinite(+rx) && +rx > -39.5;
    return { k: 'fttr', tone: 'ok', label: `FTTR 光纤${spd ? ` · ${spd}` : ''}${ok ? ` · ${(+rx).toFixed(1)}dBm` : ''}`, color: 'var(--green-dot)', dash: null };
  }
  // Check wireless BEFORE wired so "wireless" never matches /wire/.
  if (/wireless|wifi|wlan|4addr|wds|11s|无线/.test(raw)) {
    const r = n?.link_rssi_dbm ?? n?.rssi, ok = r != null && Number.isFinite(+r) && +r !== 0;
    return { k: 'wireless', tone: ok && +r < -75 ? 'warn' : 'info', label: `无线回程${ok ? ` · ${Math.round(+r)} dBm` : spd ? ` · ${spd}` : ''}`, color: 'var(--amber-dot)', dash: '6,4' };
  }
  if (/eth|wired|ethernet|lan|有线/.test(raw)) {
    const bp = n?.backhaul_port ? `${String(n.backhaul_port).toUpperCase()} ` : '';
    return { k: 'wired', tone: 'ok', label: `${bp}有线${spd ? ` · ${spd}` : '回程'}`, color: 'var(--green-dot)', dash: null };
  }
  return { k: 'unknown', tone: 'muted', label: (raw && raw !== 'unknown') ? raw : '回程未知', color: 'var(--muted)', dash: '4,4' };
}

export async function mPost(ctx, body, okMsg, reload, b, busy, ro, closeModal = false) {
  const idle = b ? b.textContent : '';
  if (b) { b.disabled = true; b.textContent = busy; }
  try {
    const res = await ctx.api.post(API, body, { timeoutMs: 60000 });
    if (res?.ok === false) throw new Error(res.message || res.error || '操作被主控拒绝');
    if (res?.rpc_result?.ok === false) throw new Error(res.rpc_result.error || res.rpc_result.message || 'Mesh 守护进程返回执行失败');
    if (closeModal) ctx.store.closeModal();
    if (okMsg) ctx.store.toast(typeof okMsg === 'function' ? okMsg(res) : okMsg, 'ok');
    if (Array.isArray(res?.warnings) && res.warnings.length) {
      ctx.store.toast(res.warnings.join('；'), 'warn', 6000);
    }
    if (reload) await reload();
    return res;
  } catch (e) {
    ctx.store.toast(`操作失败：${e?.message || e}`, 'danger');
    if (b) { b.disabled = ro; b.textContent = idle; }
    return null;
  }
}

export function pairDlg(ctx, st, ro, reload) {
  let mode = 'wired';
  const box = cls('stack'), list = cls('stack');
  const paint = () => {
    clearEl(list);
    for (const [n, t, d] of mode === 'wired'
      ? [['1', '网线直连', '子节点 WAN/LAN 直连主路由 LAN 口。'], ['2', '开启 120s 发现窗', '按需拉起引擎并扫描周边子节点。'], ['3', '一键纳管入网', '已配对自动上拓扑，待纳管可一键纳管。']]
      : [['1', '近距通电', '子节点置于主路由 2 米内通电。'], ['2', '开启配对窗口', '开放 120s 配对窗并按子节点配对键。'], ['3', '移位回连', '同步无线凭据后移至目标房间回连。']]
    ) list.appendChild(cls('switch-row', cls('row', bdg('info', n), h('div', null, h('strong', null, t), cls('hint', d)))));
  };
  const setM = (m) => { mode = m; wB.className = `scenario-pill${m === 'wired' ? ' active' : ''}`; aB.className = `scenario-pill${m === 'wireless' ? ' active' : ''}`; paint(); };
  const wB = btn('有线连接', 'scenario-pill active', false, () => setM('wired'));
  const aB = btn('无线配网', 'scenario-pill', false, () => setM('wireless'));
  paint();
  if (!st.running) box.appendChild(alrt('info', 'Mesh 引擎当前待机', '开启配对窗口将按当前所选引擎按需拉起服务。'));

  const go = async (act, b, busy) => {
    const idle = b.textContent, r = await mPost(ctx, { action: act, arch_mode: st.arch }, null, null, b, busy, ro);
    if (!r) return;
    clearEl(box);
    const on = act === 'open_pair_window', rem = r.pair_remaining != null ? +r.pair_remaining : on ? 120 : 0;
    box.appendChild(alrt(on && rem > 0 ? 'ok' : 'info', on ? (rem > 0 ? `配对窗已开启（剩余 ${rem}s）` : '已发送配对触发指令') : '配对窗已关闭', on ? '10–30 秒内将自动发现周边节点并更新拓扑。' : '已恢复常规态。'));
    if (st.arch !== 'prplmesh') stopB.style.display = on && rem > 0 ? '' : 'none';
    ctx.store.toast(on ? (rem > 0 ? `配对窗已开启（${rem}s）` : '已触发配对扫描') : '已关闭配对窗', 'ok');
    b.disabled = ro; b.textContent = idle;
    await reload();
  };
  const pairB = btn('开启 120s 配对窗', 'btn-primary', ro, () => go('open_pair_window', pairB, '开启中…'));
  const stopB = btn('关闭窗口', 'btn-danger', ro, () => go('stop_pair', stopB, '关闭中…'));
  stopB.style.display = st.arch !== 'prplmesh' && st.pairRem > 0 ? '' : 'none';
  ctx.store.openModal('添加节点 / 开启配对', cls('stack', cls('spread', h('strong', null, '组网方式'), cls('scenario-pills', wB, aB)), list, box), cls('row', btn('关闭', '', false, () => ctx.store.closeModal()), stopB, pairB));
}

export function adoptDlg(ctx, item, cfg, ro, reload) {
  const hostIn = inp({ class: 'input mono', placeholder: '192.168.10.2', value: item?.ip || '' });
  const pSel = sel([['owrt_ubus', 'QWRT / OpenWrt (ubus)'], ...PROTOS.filter(([v]) => v !== 'owrt_ubus')], item?.proto_id || item?.protocol || 'owrt_ubus');
  const macIn = inp({ class: 'input mono', placeholder: '可选 AL MAC (xx:xx:xx:xx:xx:xx)', value: MAC_RE.test(macOf(item)) ? macOf(item) : '' });
  const portIn = inp({ class: 'input mono', type: 'number', min: 1, max: 65535, value: '80' });
  const uIn = inp({ placeholder: '留空使用全局账号', value: cfg.u || 'root' });
  const pIn = pwIn(cfg.hasP ? '留空沿用全局纳管密码' : '设备管理密码（可选）', false);
  const goB = btn('确认纳管', 'btn-primary', ro, () => {
    const host = hostIn.value.trim(), mac = macIn.value.trim(), pt = +portIn.value;
    if (!host && !mac) return ctx.store.toast('请填写设备 IP 或 AL MAC', 'warn');
    const body = { action: 'adopt', proto: pSel.value };
    if (host) body.host = host;
    if (mac) body.al_mac = mac;
    if (uIn.value.trim()) body.username = uIn.value.trim();
    if (pIn.value) body.password = pIn.value;
    if (pt > 0 && pt <= 65535) body.port = Math.round(pt);
    mPost(ctx, body, `已下发纳管（${host || mac}）`, reload, goB, '纳管中…', ro, true);
  });
  ctx.store.openModal(
    item ? `纳管子节点 · ${item.name || item.model || item.ip || macOf(item)}` : '手动纳管设备',
    cls('stack', alrt('info', '本机受控直连通道', '凭据经本机 Socket 直接提交，不落命令行、不回显明文。'), cls('grid-2', fld('设备 IP / 主机', hostIn), fld('纳管协议', pSel), fld('AL MAC', macIn), fld('端口', portIn), fld('管理账号', uIn), fld('管理密码', pIn))),
    cls('row', btn('取消', '', false, () => ctx.store.closeModal()), goB)
  );
}

export function nodeDrw(ctx, node, disc, clis, arch, aCfg, ro, reload, isRoot = false, localIsAgent = false, ctrlIp = '', meshData = null, allNodes = null) {
  const mac = macOf(node), vMac = MAC_RE.test(mac), ctrl = Boolean(isRoot && !localIsAgent), bh = bhOf(node, ctrl);
  const isUpCtrl = Boolean(localIsAgent && !isRoot && (isCtrl(node) || (ctrlIp && node?.ip && String(node.ip).trim() === String(ctrlIp).trim())));

  // Managed sub-nodes open the unified 5-tab Sub-ONT Full Control Console
  if (!isRoot && !disc && !isUpCtrl) {
    return openSubOntConsole(ctx, {
      node,
      allNodes: Array.isArray(allNodes) ? allNodes : (Array.isArray(meshData?.nodes) ? meshData.nodes : []),
      meshData,
      clients: clis,
      isReplay: ro,
      reload,
      from: 'mesh',
    });
  }

  const roNode = ro || isUpCtrl;
  const name = node.name || node.model || node.ip || mac || 'Mesh 节点', curRm = String(node.room || '').trim();
  const cTotal = Math.max(Array.isArray(clis) ? clis.length : 0, cliOf(node) ?? 0);
  const closeR = async () => { ctx.store.closeDrawer(); await reload(); };

  const roomIn = inp({ placeholder: '如 客厅 / 主卧（留空清除）', maxlength: 64, disabled: roNode || !vMac, value: curRm });
  const saveRmB = btn('保存房间标签', 'btn-sm btn-primary', roNode || !vMac, () => {
    const rm = roomIn.value.trim();
    return mPost(ctx, { action: 'set_node_room', al_mac: mac, mac, room: rm }, rm ? `已将「${name}」房间标签设为「${rm}」` : `已清除「${name}」房间标签`, closeR, saveRmB, '保存中…', roNode || !vMac);
  });

  const protoId = String(node.proto_id || node.protocol || '').toLowerCase();
  const isL2DirectAdopt = protoId === 'easymesh' || protoId === 'zte_oem';
  const acts = [];
  if (disc) {
    if (!localIsAgent && !isUpCtrl) {
      if (isL2DirectAdopt && vMac) {
        const directB = btn('一键纳管此节点', 'btn-primary', ro || arch === 'prplmesh', () =>
          mPost(ctx, { action: 'adopt', proto: protoId, al_mac: mac }, `已下发二层 WSC 纳管并同步 Wi-Fi（${name}）`, closeR, directB, '纳管中…', ro || arch === 'prplmesh'));
        acts.push(directB);
      } else {
        acts.push(btn('一键纳管此节点', 'btn-primary', ro || arch === 'prplmesh', () => { ctx.store.closeDrawer(); adoptDlg(ctx, node, aCfg, ro, reload); }));
      }
    }
  } else if (!isRoot && !isUpCtrl && vMac && arch !== 'prplmesh') {
    const addA = (l, body, ok, busy, cb = reload, dis = ro) => {
      const b = btn(l, '', dis, () => mPost(ctx, body, ok, cb, b, busy, dis));
      acts.push(b);
    };
    const addC = (l, c, t, w, okL, busy, body, ok, dis = ro) => {
      const b = btn(l, c, dis, () => {
        const okB = btn(okL, 'btn-danger', dis, () => mPost(ctx, body, ok, closeR, okB, busy, dis, true));
        ctx.store.openModal(t, alrt('warn', `确定${t.slice(0, 2)}「${name}」？`, w), cls('row', btn('取消', '', false, () => ctx.store.closeModal()), okB));
      });
      acts.push(b);
    };
    addA('同步 Wi-Fi 配置', { action: 'node_action', al_mac: mac, node_action: 'wireless_sync' }, `已向「${name}」下发 Wi-Fi 同步`, '同步中…', reload, ro);
    if (node.capabilities?.locate) addA('指示灯定位', { action: 'node_action', al_mac: mac, node_action: 'locate' }, `已触发「${name}」闪烁定位`, '触发中…', null);
    addC('重启子节点', '', '重启子节点', '重启期间连接到该节点的终端将短暂漫游至其他节点。', '确认重启', '重启中…', { action: 'node_action', al_mac: mac, node_action: 'reboot' }, `已向「${name}」发送重启指令`, ro);
    addC('解绑移除', 'btn-danger', '解绑子节点', `将移除 ${mac} 并停止 Wi-Fi 同步。`, '确认解绑', '解绑中…', { action: 'unpair', al_mac: mac }, `已解绑「${name}」`);
  }

  const ports = Array.isArray(node.ports) ? node.ports : [];
  const pCount = node.port_count > 0 ? +node.port_count : ports.length;
  const pUpCnt = node.ports_up != null ? +node.ports_up : ports.filter((p) => Boolean(p?.up ?? p?.link)).length;
  const portSummary = pCount > 0 ? `${pUpCnt} / ${pCount} 口在线` : '--';
  const portPills = ports.length > 0
    ? h('div', { class: 'row', style: { gap: '6px', flexWrap: 'wrap', marginTop: '6px' } }, ...ports.map((p, idx) => {
        const up = Boolean(p?.up ?? p?.link);
        const nm = p?.name ? String(p.name).toUpperCase() : `LAN${p?.port ?? p?.slot ?? (idx + 1)}`;
        const spd = +(p?.speed_mbps ?? p?.speed ?? 0);
        const st = up ? (spd > 0 ? `${Math.round(spd)}M` : '已连接') : '未连接';
        const pill = bdg(up ? 'ok' : 'muted', `${nm} ${st}`);
        const maxSpd = +(p?.max_speed_mbps || 0);
        pill.title = [nm, up ? (spd > 0 ? `${Math.round(spd)} Mbps` : '已连接') : '未连接', maxSpd > 0 ? `最高 ${Math.round(maxSpd)} Mbps` : '', p?.vlan_id > 0 ? `VLAN ${p.vlan_id}` : ''].filter(Boolean).join(' · ');
        return pill;
      }))
    : null;
  const portVal = portPills ? h('div', null, h('div', { class: 'mono' }, portSummary), portPills) : portSummary;

  const kvs = [
    ['角色', isRoot ? (localIsAgent ? '本机节点 (Agent)' : '主路由 (Controller)') : disc ? '待纳管子节点' : isCtrl(node) ? (localIsAgent ? '主路由 (Controller)' : '远端节点 (对端主控)') : '已纳管子节点 (Agent)'],
    ['厂商 / 型号', [node.vendor, node.model].filter(Boolean).join(' · ') || '--'],
    ['管理 IP', node.ip || '--', 1], ['AL MAC', mac || '--', 1],
    ['网口状态', portVal, portPills ? 0 : 1],
    ...(Array.isArray(node.radios) && node.radios.length ? [['射频状态', renderRadioPills(node), 0]] : []),
    ['关联终端数', cTotal > 0 || cliOf(node) != null ? `${cTotal} 台` : '--', 1],
    ...(node.fw_ver ? [['固件版本', node.fw_ver, 1]] : []),
  ];
  ctx.store.openDrawer(name, cls(
    'stack',
    cls('row', bdg(ctrl || isOn(node) ? 'ok' : 'muted', ctrl || isOn(node) ? '在线' : '离线'), bdg(bh.tone, bh.label), bdg('info', pLbl(node)), disc ? bdg('warn', '待纳管') : null),
    vMac && !isUpCtrl ? h('div', { class: 'rf-band-col' }, spr(8, h('strong', { class: 'sub-head' }, '房间标签'), h('span', { class: 'hint' }, '节点分组标签')), row(6, ...ROOMS.map((rm) => h('button', { type: 'button', class: `scenario-pill${curRm === rm ? ' active' : ''}`, disabled: roNode || !vMac, onClick: () => { roomIn.value = rm; } }, rm))), row(8, roomIn, saveRmB)) : null,
    isUpCtrl ? alrt('info', '上游主控只读', '当前本机处于子节点 (Agent) 模式，无法对上游 Controller 执行纳管、同步或解绑操作。') : null,
    h('dl', { class: 'kv-list' }, ...kvs.flatMap(([k, v, m]) => [h('dt', null, k), h('dd', m ? { class: 'mono' } : null, v)])),
    acts.length ? h('div', { class: 'row', style: { gap: '8px', paddingTop: '8px', borderTop: '1px solid var(--line)' } }, ...acts) : null
  ), { subtitle: [curRm || '未设房间标签', node.ip || mac].filter(Boolean).join(' · '), wide: true });
}

export function nodeTbl(ctx, topo, arch, aCfg, ro, reload, localIsAgent = false, ctrlIp = '', meshData = null) {
  const allNodes = [topo.root.node, ...topo.kids.filter((k) => !k.disc).map((k) => k.node)];
  return tbl([
    { label: '节点 / 房间标签', render: (e) => {
      const n = e.node, isR = e === topo.root, isNodeCtrl = isR ? !localIsAgent : (localIsAgent && isCtrl(n));
      return row(7, dot(e.disc ? 'warn' : isNodeCtrl ? 'info' : isOn(n) ? 'ok' : ''), h('div', null, h('strong', null, `${isNodeCtrl ? '[主路由] ' : isR ? '[本机节点] ' : ''}${n.name || n.model || n.ip || macOf(n) || '节点'}`), h('div', { class: 'hint' }, [n.room || (isNodeCtrl ? 'Controller' : isR ? 'Agent' : '未设房间标签'), n.model].filter(Boolean).join(' · '))));
    } },
    { label: '状态', render: (e) => bdg(e.disc ? 'warn' : e === topo.root || isOn(e.node) ? 'ok' : 'muted', e.disc ? '待纳管' : e === topo.root || isOn(e.node) ? '在线' : '离线') },
    { label: '回程 / 协议', render: (e) => row(6, bdg(e.bh.tone, e.bh.label), bdg('muted', pLbl(e.node))) },
    { label: '射频状态', render: (e) => renderRadioPills(e.node) },
    { label: 'IP / MAC', mono: true, render: (e) => h('div', null, h('div', null, e.node.ip || '--'), h('div', { class: 'hint' }, macOf(e.node) || '--')) },
    { label: '终端', mono: true, align: 'right', render: (e) => `${Math.max(e.clis.length, cliOf(e.node) ?? 0)} 台` },
    { label: '操作', align: 'right', render: (e) => {
      const isR = e === topo.root;
      const isUpCtrl = localIsAgent && !isR && (isCtrl(e.node) || Boolean(ctrlIp && e.node?.ip && String(e.node.ip).trim() === String(ctrlIp).trim()));
      const isSub = !isR && !e.disc && !isUpCtrl;
      const lbl = localIsAgent && (e.disc || isUpCtrl) ? '查看' : (e.disc ? '纳管' : isSub ? '全控台' : '管理');
      return btn(lbl, isSub ? 'btn-sm btn-primary' : 'btn-sm', false, () => nodeDrw(ctx, e.node, e.disc, e.clis, arch, aCfg, ro, reload, isR, localIsAgent, ctrlIp, meshData, allNodes));
    } },
  ], [topo.root, ...topo.kids], '暂无 Mesh 节点');
}
