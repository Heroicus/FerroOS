// SPDX-License-Identifier: GPL-2.0-only
// FerroOS WAN Interfaces — Physical Devices / Bridge / VLAN Subtab, Device CRUD Modals, IPv6 Access & Globals

import {
  h, fmtBytes, renderAlert, renderBadge, renderButton, renderCard, renderDataTable, renderField, renderStatTile,
} from '../../lib/ui-kit.js';
import {
  ALL_SFP_MODES, SFP_CORE_MODES, SFP_EXPERT_MODES, WAN_WRITE_TIMEOUT_MS,
  clearEl, inRange, mkActionFoot, mkHead, normMac, openConfirmModal, parseList, renderErrorBox, validUnicastMac,
} from './common.js';
import {
  DEV_TYPES, DEV_TYPE_SET, DYNAMIC_WIFI_RE, MACVLAN_MODES, V6_LBL,
  asStrArr, candidatePhysicalPorts, devMeta, genUla, mkBindIn, mkSel, mkSw,
  notifyDeviceTxResult, parentDeviceCandidates, portStrip, utf8Len, validateDeviceName,
} from './interfaces-helpers.js';

export function openDeviceModal(ctx, { mode = 'edit', dev = null, allDevs = [], onReload }) {
  const isCreate = mode === 'create';
  const dis = ctx.api.isReplayMode();
  const baseType = isCreate ? 'bridge' : dev.type;
  const isMgmtBridge = !isCreate && (dev.name === 'br-lan' || (dev.protected && dev.type === 'bridge'));
  const lockVlanFilter = isMgmtBridge && !dev.vlan_filtering;
  const initCfgPorts = isCreate ? [] : (Array.isArray(dev.configured_ports) ? dev.configured_ports : []).filter((p) => !DYNAMIC_WIFI_RE.test(p));
  const selP = new Set(initCfgPorts);
  const otherBridges = new Map();
  for (const bridge of allDevs) {
    if (bridge.type !== 'bridge' || bridge.name === dev?.name) continue;
    for (const port of bridge.explicitBridgePorts || []) {
      if (!otherBridges.has(port)) otherBridges.set(port, []);
      otherBridges.get(port).push(bridge.name);
    }
  }
  const getParentCands = (t = d.type) => parentDeviceCandidates(allDevs, isCreate ? '' : dev.name, t);
  const initParent = isCreate ? (getParentCands(baseType)[0] || '') : (dev.ifname || '');
  const initMtu = !isCreate && dev.mtu != null ? String(dev.mtu) : '';
  const initMtu6 = !isCreate && dev.mtu6 != null ? String(dev.mtu6) : '';
  const initTxq = !isCreate && dev.txqueuelen != null ? String(dev.txqueuelen) : '';
  const initMac = isCreate ? '' : normMac(dev.macaddr || '');
  const initVid = !isCreate && dev.vid != null ? String(dev.vid) : '';
  const initMode = isCreate ? 'vepa' : (dev.mode || 'vepa');
  const d = {
    name: isCreate ? '' : dev.name,
    type: baseType,
    ifname: initParent,
    vid: initVid,
    mode: initMode,
    stp: !isCreate && Boolean(dev.stp),
    igmp_snooping: !isCreate && Boolean(dev.igmp_snooping),
    multicast_querier: !isCreate && Boolean(dev.multicast_querier),
    bridge_empty: !isCreate && Boolean(dev.bridge_empty),
    vlan_filtering: !isCreate && Boolean(dev.vlan_filtering),
    mtu: initMtu,
    mtu6: initMtu6,
    txqueuelen: initTxq,
    macaddr: initMac,
    ipv6: isCreate ? true : dev.ipv6 !== false,
    extra: '',
  };
  let nameTouched = !isCreate;
  let lastAutoName = '';

  const errHost = h('div', null);
  const warnHost = h('div', null);
  const dynHost = h('div', { class: 'stack', style: { gap: '12px' } });
  const root = h('div', { class: 'stack', style: { gap: '14px' } }, errHost, warnHost);
  const nameIn = mkBindIn(d.name, 'br-iot / lan4.100 / mv0', dis || !isCreate, (v) => {
    d.name = v.trim();
    nameTouched = true;
  }, { maxlength: 15 });

  const maybeSuggestVlanName = () => {
    if (!isCreate || nameTouched || (d.type !== '8021q' && d.type !== '8021ad')) return;
    const cand = d.ifname && inRange(d.vid, 1, 4094) ? `${d.ifname}.${Number(d.vid)}` : '';
    if (cand && utf8Len(cand) <= 15 && (!d.name || d.name === lastAutoName)) {
      d.name = cand;
      lastAutoName = cand;
      nameIn.value = cand;
    }
  };

  const checkSafe = () => {
    clearEl(warnHost);
    if (d.type === 'bridge') {
      const selected = [...new Set([...selP, ...parseList(d.extra)])];
      const conflicts = selected.filter((port) => otherBridges.has(port));
      if (conflicts.length) warnHost.appendChild(renderAlert('warn', '端口已有网桥归属',
        conflicts.map((port) => `${port} → ${otherBridges.get(port).join('、')}`).join('；') + '。同一端口不能同时加入两个网桥。'));
    }
    if (isMgmtBridge) {
      const m = [...new Set([...selP, ...parseList(d.extra)])];
      if (!m.length) warnHost.appendChild(renderAlert('danger', `禁止清空 ${dev.name}`, '至少须保留 1 个有效端口以防管理后台失联。'));
      else if (!m.some((p) => /^lan[1-5]$/i.test(p))) warnHost.appendChild(renderAlert('warn', '未保留有线 LAN 口', '保存后仅能通过 Wi-Fi 访问后台。'));
      if (lockVlanFilter) {
        warnHost.appendChild(renderAlert('info', '管理桥 VLAN 过滤保持关闭', '在完成管理 VLAN 校验前已锁定关闭，防止管理口失联。'));
      }
    }
  };

  const drawTypeFields = () => {
    clearEl(dynHost);
    const t = d.type;
    if (t === 'bridge') {
      const cands = candidatePhysicalPorts(allDevs, selP);
      dynHost.appendChild(renderField(
        isCreate ? '网桥成员端口' : '网桥成员端口（仅编辑静态有线网口，无线热点自动挂载）',
        cands.length
          ? h('div', { class: 'wan-port-check-grid' },
            ...cands.map((p) => {
              const cb = h('input', { type: 'checkbox', class: 'apple-switch', checked: selP.has(p), disabled: dis, onChange: () => { if (cb.checked) selP.add(p); else selP.delete(p); checkSafe(); } });
              return h('label', { class: 'soft-panel row wan-port-check' }, cb, h('span', { class: 'mono t-body' }, p));
            }))
          : h('div', { class: 'empty-box' }, '未检测到可用物理网卡，可在下方手动补充或启用空网桥。')
      ));
      const owners = cands.filter((p) => otherBridges.has(p));
      if (owners.length) dynHost.appendChild(h('div', { class: 'hint wan-bridge-owners' },
        '已配置的网桥成员：' + owners.map((p) => `${p} → ${otherBridges.get(p).join('、')}`).join('；')));
      dynHost.appendChild(renderField('附加成员端口', mkBindIn(d.extra, '可选，空格分隔如 eth1.10', dis, (v) => { d.extra = v; checkSafe(); })));
      dynHost.appendChild(mkSw('启用生成树防环路 (STP)', '防止多交换机互联二层环路风暴', d.stp, (v) => { d.stp = v; }, dis));
      dynHost.appendChild(mkSw('IGMP 组播侦听', '优化局域网组播流媒体转发', d.igmp_snooping, (v) => { d.igmp_snooping = v; }, dis));
      dynHost.appendChild(mkSw('IGMP 组播查询器', '在当前网桥主动维护组播订阅表', d.multicast_querier, (v) => { d.multicast_querier = v; }, dis));
      dynHost.appendChild(mkSw('网桥 VLAN 过滤', lockVlanFilter ? '管理网桥已锁定防失联' : '802.1Q 网桥 VLAN 过滤', d.vlan_filtering, (v) => { d.vlan_filtering = v; }, dis || lockVlanFilter));
      dynHost.appendChild(mkSw('允许无成员空网桥启动', '无物理口连接时仍保持网桥在线', d.bridge_empty, (v) => { d.bridge_empty = v; }, dis));
    } else if (t === '8021q' || t === '8021ad') {
      const pOpts = getParentCands(t).map((n) => [n, n]);
      if (d.ifname && !pOpts.some(([v]) => v === d.ifname)) pOpts.unshift([d.ifname, `${d.ifname}（当前）`]);
      dynHost.appendChild(h('div', { class: 'form-grid' },
        renderField('父设备 (ifname)', mkSel(pOpts.length ? pOpts : [['', '无可用父设备']], d.ifname, dis || !pOpts.length, (v) => { d.ifname = v; maybeSuggestVlanName(); })),
        renderField('VLAN ID (1–4094)', mkBindIn(d.vid, '如 100', dis, (v) => { d.vid = v.trim(); maybeSuggestVlanName(); }, { type: 'number', min: 1, max: 4094 }))));
    } else if (t === 'macvlan') {
      const pOpts = getParentCands(t).map((n) => [n, n]);
      if (d.ifname && !pOpts.some(([v]) => v === d.ifname)) pOpts.unshift([d.ifname, `${d.ifname}（当前）`]);
      dynHost.appendChild(h('div', { class: 'form-grid' },
        renderField('父设备 (ifname)', mkSel(pOpts.length ? pOpts : [['', '无可用父设备']], d.ifname, dis || !pOpts.length, (v) => { d.ifname = v; })),
        renderField('MAC VLAN 模式', mkSel(MACVLAN_MODES, d.mode, dis, (v) => { d.mode = v; }))));
    }
    checkSafe();
  };

  if (isCreate) {
    root.appendChild(h('div', { class: 'form-grid' },
      renderField('设备类型', mkSel(DEV_TYPES, d.type, dis, (v) => {
        d.type = v;
        if (v === 'macvlan') d.mode = 'vepa';
        const nextCands = getParentCands(v);
        if (!d.ifname || !nextCands.includes(d.ifname)) d.ifname = nextCands[0] || '';
        maybeSuggestVlanName();
        drawTypeFields();
      })),
      renderField('设备名称', nameIn, '最长 15 字节；VLAN 可自动生成 父设备.VID')));
  } else {
    const [, typeLbl] = devMeta(dev.type, dev.name);
    root.appendChild(h('div', { class: 'soft-panel spread', style: { padding: '10px 12px', gap: '10px', flexWrap: 'wrap' } },
      h('span', { class: 'hint' }, '设备名称与类型已固定，保存时仅提交修改过的参数'),
      h('div', { class: 'row', style: { gap: '6px' } }, h('strong', { class: 'mono' }, dev.name), renderBadge('info', typeLbl))));
  }

  root.appendChild(dynHost);
  root.appendChild(h('div', { class: 'form-grid' },
    renderField('MTU', mkBindIn(d.mtu, '默认 1500', dis, (v) => { d.mtu = v.trim(); }, { type: 'number', min: 576, max: 9000 })),
    renderField('IPv6 MTU (mtu6)', mkBindIn(d.mtu6, '留空默认', dis, (v) => { d.mtu6 = v.trim(); }, { type: 'number', min: 1280, max: 9000 })),
    renderField('发送队列长度 (txqueuelen)', mkBindIn(d.txqueuelen, '留空默认', dis, (v) => { d.txqueuelen = v.trim(); }, { type: 'number', min: 0, max: 65536 })),
    renderField('自定义 MAC', mkBindIn(d.macaddr, isCreate ? '留空自动分配' : (dev.mac || '出厂 MAC'), dis, (v) => { d.macaddr = v.trim().toUpperCase(); }))));
  root.appendChild(mkSw('启用 IPv6 协议栈', '', d.ipv6, (v) => { d.ipv6 = v; }, dis));
  drawTypeFields();

  const sameList = (a, b) => a.length === b.length && a.every((x, i) => x === b[i]);
  ctx.store.openModal(isCreate ? '添加设备配置' : `编辑设备 · ${dev.name}`, root, mkActionFoot(ctx, {
    label: isCreate ? '创建设备' : '保存配置',
    busyLabel: isCreate ? '创建中…' : '保存中…',
    dis,
    errHost,
    errTitle: isCreate ? '创建设备失败' : '保存设备失败',
    run: async () => {
      if (isCreate) {
        const ne = validateDeviceName(d.name, allDevs.map((x) => x.name));
        if (ne) { errHost.appendChild(renderAlert('warn', '设备名无效', ne)); return false; }
      }
      const mac = normMac(d.macaddr);
      const mtuChanged = isCreate || d.mtu !== initMtu;
      const mtu6Changed = isCreate || d.mtu6 !== initMtu6;
      const txqChanged = isCreate || d.txqueuelen !== initTxq;
      const macChanged = isCreate || mac !== initMac;
      if (mtuChanged && d.mtu !== '' && !inRange(d.mtu, 576, 9000)) { errHost.appendChild(renderAlert('warn', 'MTU 无效', '须为 576–9000 整数')); return false; }
      if (mtu6Changed && d.mtu6 !== '' && !inRange(d.mtu6, 1280, 9000)) { errHost.appendChild(renderAlert('warn', 'MTU6 无效', '须为 1280–9000 整数')); return false; }
      if (txqChanged && d.txqueuelen !== '' && !inRange(d.txqueuelen, 0, 65536)) { errHost.appendChild(renderAlert('warn', '队列长度无效', 'txqueuelen 须为 0–65536 整数')); return false; }
      if (macChanged && mac && !validUnicastMac(mac)) { errHost.appendChild(renderAlert('warn', 'MAC 无效', '须为非零单播 MAC')); return false; }

      const ports = d.type === 'bridge' ? [...new Set([...selP, ...parseList(d.extra)])].filter((p) => !DYNAMIC_WIFI_RE.test(p)) : null;
      const sortedNewPorts = ports ? [...ports].sort() : [];
      const sortedOldPorts = [...initCfgPorts].sort();
      const portsChanged = isCreate || (d.type === 'bridge' && (!sameList(sortedNewPorts, sortedOldPorts) || Boolean(d.bridge_empty) !== Boolean(dev.bridge_empty)));
      const ifnameChanged = isCreate || d.ifname !== initParent;
      const vidChanged = isCreate || d.vid !== initVid;
      const modeChanged = isCreate || d.mode !== initMode;
      if (d.type === 'bridge' && portsChanged) {
        if (isMgmtBridge && (!ports || !ports.length)) { errHost.appendChild(renderAlert('danger', '防失联拦截', `${dev.name} 至少须保留 1 个端口。`)); return false; }
        if (!d.bridge_empty && (!ports || !ports.length)) { errHost.appendChild(renderAlert('warn', '网桥成员为空', '请选择至少 1 个成员端口，或开启「允许无成员空网桥启动」。')); return false; }
      } else if (d.type === '8021q' || d.type === '8021ad') {
        if (ifnameChanged && !d.ifname) { errHost.appendChild(renderAlert('warn', '缺少父设备', '请选择 VLAN 父设备 (ifname)。')); return false; }
        if (vidChanged && !inRange(d.vid, 1, 4094)) { errHost.appendChild(renderAlert('warn', 'VLAN ID 无效', 'VID 须为 1–4094 整数。')); return false; }
      } else if (d.type === 'macvlan') {
        if (ifnameChanged && !d.ifname) { errHost.appendChild(renderAlert('warn', '缺少父设备', '请选择 MAC VLAN 父设备 (ifname)。')); return false; }
        if (modeChanged && !MACVLAN_MODES.some(([v]) => v === d.mode)) { errHost.appendChild(renderAlert('warn', '模式无效', '请选择合法的 MAC VLAN 模式。')); return false; }
      }

      let payload;
      if (isCreate) {
        payload = { action: 'create_device', name: d.name, type: d.type, ipv6: Boolean(d.ipv6) };
        if (d.type === 'bridge') Object.assign(payload, { ports, stp: Boolean(d.stp), igmp_snooping: Boolean(d.igmp_snooping), multicast_querier: Boolean(d.multicast_querier), bridge_empty: Boolean(d.bridge_empty), vlan_filtering: Boolean(d.vlan_filtering) });
        else if (d.type === '8021q' || d.type === '8021ad') Object.assign(payload, { ifname: d.ifname, vid: Number(d.vid) });
        else if (d.type === 'macvlan') Object.assign(payload, { ifname: d.ifname, mode: d.mode });
        if (d.mtu !== '') payload.mtu = Number(d.mtu);
        if (d.mtu6 !== '') payload.mtu6 = Number(d.mtu6);
        if (d.txqueuelen !== '') payload.txqueuelen = Number(d.txqueuelen);
        if (mac) payload.macaddr = mac;
      } else {
        payload = { action: 'save_device', name: dev.name };
        if (dev.section) payload.section = dev.section;
        if (DEV_TYPE_SET.has(dev.type)) payload.type = dev.type;
        let changed = 0;
        const setCh = (cond, k, v) => { if (cond) { payload[k] = v; changed += 1; } };
        setCh(mtuChanged, 'mtu', d.mtu === '' ? '' : Number(d.mtu));
        setCh(mtu6Changed, 'mtu6', d.mtu6 === '' ? '' : Number(d.mtu6));
        setCh(txqChanged, 'txqueuelen', d.txqueuelen === '' ? '' : Number(d.txqueuelen));
        setCh(macChanged, 'macaddr', mac);
        setCh(Boolean(d.ipv6) !== (dev.ipv6 !== false), 'ipv6', Boolean(d.ipv6));
        if (d.type === 'bridge') {
          setCh(!sameList(sortedNewPorts, sortedOldPorts), 'ports', ports);
          setCh(Boolean(d.stp) !== Boolean(dev.stp), 'stp', Boolean(d.stp));
          setCh(Boolean(d.igmp_snooping) !== Boolean(dev.igmp_snooping), 'igmp_snooping', Boolean(d.igmp_snooping));
          setCh(Boolean(d.multicast_querier) !== Boolean(dev.multicast_querier), 'multicast_querier', Boolean(d.multicast_querier));
          setCh(Boolean(d.bridge_empty) !== Boolean(dev.bridge_empty), 'bridge_empty', Boolean(d.bridge_empty));
          if (!lockVlanFilter) setCh(Boolean(d.vlan_filtering) !== Boolean(dev.vlan_filtering), 'vlan_filtering', Boolean(d.vlan_filtering));
        } else if (d.type === '8021q' || d.type === '8021ad') {
          setCh(ifnameChanged, 'ifname', d.ifname);
          setCh(vidChanged, 'vid', Number(d.vid));
        } else if (d.type === 'macvlan') {
          setCh(ifnameChanged, 'ifname', d.ifname);
          setCh(modeChanged, 'mode', d.mode);
        }
        if (!changed) {
          ctx.store.closeModal();
          ctx.store.toast('设备配置未变更', 'info');
          return true;
        }
      }

      const res = await ctx.api.post('/api/wan/interfaces', payload, { timeoutMs: WAN_WRITE_TIMEOUT_MS });
      if (res?.ok === false || res?.error) throw new Error(res.message || res.error || '操作失败');
      ctx.store.closeModal();
      notifyDeviceTxResult(ctx, res, isCreate ? `已创建设备 ${d.name}` : `设备 ${dev.name} 已保存`);
      await onReload();
    },
  }));
}

export function openDeleteDeviceModal(ctx, dev, onReload) {
  const errHost = h('div', null);
  const refsBox = h('div', null);
  const body = h('div', { class: 'stack', style: { gap: '12px' } },
    renderAlert('danger', `确认删除设备配置「${dev.name}」？`, '仅删除自定义设备配置并重载网络；若仍被逻辑接口或防火墙引用将自动拦截。'),
    errHost,
    refsBox);
  ctx.store.openModal(`删除设备 · ${dev.name}`, body, mkActionFoot(ctx, {
    label: '确认删除',
    busyLabel: '删除中…',
    cls: 'btn btn-danger',
    dis: ctx.api.isReplayMode(),
    errHost,
    errTitle: '删除设备失败',
    run: async () => {
      clearEl(refsBox);
      try {
        const p = { action: 'delete_device', name: dev.name };
        if (dev.section) p.section = dev.section;
        const res = await ctx.api.post('/api/wan/interfaces', p, { timeoutMs: WAN_WRITE_TIMEOUT_MS });
        if (res?.ok === false || res?.error) throw new Error(res.message || res.error || '删除失败');
        ctx.store.closeModal();
        notifyDeviceTxResult(ctx, res, `已删除设备 ${dev.name}`);
        await onReload();
      } catch (err) {
        const refs = asStrArr(err?.details?.references);
        if (err?.code === 'DEVICE_IN_USE' || refs.length) {
          refsBox.appendChild(renderAlert('warn', '以下对象仍在使用该设备，请先解除绑定后再删除：', refs.length ? h('div', { class: 'stack wan-tight-stack' }, ...refs.map((r) => h('code', { class: 'mono t-caption' }, r))) : (err?.message || '请检查引用关系。')));
        }
        throw err;
      }
    },
  }));
}

export function renderSfpCard(ctx, sfp, wm, onReload) {
  if (!sfp?.supported) return null;
  const dis = ctx.api.isReplayMode(), cur = String(sfp.mode || sfp.saved_mode || 'eth'), on = Boolean(sfp.sfp_active), spd = Number(sfp.speed_mbps || 0);
  const sel = h('select', { class: 'select sfp-select', disabled: dis },
    h('optgroup', { label: '常用工作模式' }, ...SFP_CORE_MODES.map(([v, l]) => h('option', { value: v, selected: cur === v }, l))),
    h('optgroup', { label: '速率与协议强制模式' }, ...SFP_EXPERT_MODES.map(([v, l]) => h('option', { value: v, selected: cur === v }, l))),
    !ALL_SFP_MODES.some(([v]) => v === cur) ? h('option', { value: cur, selected: true }, `${cur}（当前）`) : null);
  sel.value = cur;
  const isBrLan1 = wm?.mode === 'bridge' && wm?.bridge_port === 'lan1';
  const go = renderButton('应用介质切换', 'btn-primary', () => {
    const next = sel.value;
    if (next === cur) { ctx.store.toast('物理口模式未变更', 'info'); return; }
    openConfirmModal(ctx, {
      title: '切换 2.5G SFP / LAN1 光电复用介质',
      summary: `即将切换为「${ALL_SFP_MODES.find(([v]) => v === next)?.[1] || next}」`,
      detail: `LAN1 电口与 SFP 笼子共用同一 2.5G 高速通道，切换将立即重连该端口。${isBrLan1 ? ' 注意：当前宽带桥接出口正绑定在 LAN1！' : ''}`,
      confirmLabel: '确认立即切换', danger: true,
      onConfirm: async () => {
        go.disabled = true; go.textContent = '切换中…';
        try {
          const r = await ctx.api.post('/api/wan/interfaces', { action: 'set_sfp_combo', mode: next }, { timeoutMs: WAN_WRITE_TIMEOUT_MS });
          if (r?.ok === false || r?.error) throw new Error(r.message || r.error || '失败');
          ctx.store.toast(`SFP / LAN1 已切换为 ${next} 并持久化保存`, 'ok'); await onReload();
        } catch (e) { ctx.store.toast(`切换失败：${e?.message || e}`, 'danger'); go.disabled = dis; go.textContent = '应用介质切换'; }
      },
    });
  }, { disabled: dis });

  return renderCard(
    mkHead('2.5G SFP / LAN1 光电复用口', renderBadge(on ? (sfp.link ? 'ok' : 'info') : 'muted', on ? (sfp.link && spd > 0 ? `SFP · ${spd}M` : 'SFP 光口') : 'RJ45 2.5G 电口', true), go),
    h('div', { class: 'spread sfp-combo-row' },
      h('div', { class: 'stack wan-tight-stack' },
        h('span', { class: 'mono t-caption' }, `当前通道：${on ? 'SFP 光模块笼' : 'LAN1 2.5G 电口'} · 光模块：${sfp.present ? '已插入' : '未插入'}${on ? ` · 链路：${sfp.link ? (spd > 0 ? `${spd} Mbps` : '已连通') : '待协商'}` : ''}`),
        isBrLan1 ? renderBadge('warn', '当前作为光猫桥接输出口') : null),
      sel));
}

export function renderDevicesTab(ctx, data, devs, wm, onReload) {
  const dis = ctx.api.isReplayMode(), devMap = new Map(devs.map((d) => [d.name, d]));
  const ifaceBound = new Set((data?.interfaces || []).flatMap((i) => [i?.config_device, i?.device]).filter(Boolean));
  const box = h('div', { class: 'stack' }), sfp = renderSfpCard(ctx, data?.sfp_combo, wm, onReload);
  if (sfp) box.appendChild(sfp);
  box.appendChild(renderCard(
    mkHead('网络设备、网桥与虚拟 VLAN', renderBadge('info', `${devs.length} 个设备`),
      renderButton('+ 添加设备配置', 'btn-primary', () => openDeviceModal(ctx, { mode: 'create', allDevs: devs, onReload }), { disabled: dis })),
    renderDataTable([
      {
        key: 'name',
        label: '设备名称',
        render: (d) => {
          const br = d.type === 'bridge';
          const dispPorts = d.runtime_ports?.length ? d.runtime_ports : d.ports;
          const subTxt = (d.type === '8021q' || d.type === '8021ad') && (d.ifname || d.vid != null)
            ? `${d.ifname || '--'} · VID ${d.vid ?? '--'}`
            : d.type === 'macvlan' && (d.ifname || d.mode)
              ? `${d.ifname || '--'} · ${d.mode || 'bridge'}`
              : '';
          return h('div', { class: 'stack', style: { gap: '4px' } },
            h('div', { class: 'row', style: { gap: '6px', flexWrap: 'wrap' } },
              h('strong', { class: 'mono' }, d.name),
              br && d.stp ? renderBadge('info', 'STP') : null,
              br && d.igmp_snooping ? renderBadge('info', 'IGMP') : null,
              br && d.vlan_filtering ? renderBadge('warn', 'VLAN 过滤') : null,
              d.can_edit === false || (d.can_edit == null && d.managed) ? renderBadge('muted', '受托管') : d.protected ? renderBadge('muted', '受保护') : null),
            subTxt ? h('span', { class: 'mono hint' }, subTxt) : null,
            br && dispPorts.length ? portStrip(dispPorts, devMap) : null);
        },
      },
      { key: 'type', label: '类型', render: (d) => { const [t, l] = devMeta(d.type, d.name); return renderBadge(t, l); } },
      { key: 'mac', label: 'MAC 地址', mono: true, render: (d) => (d.mac ? d.mac.toUpperCase() : '--') },
      { key: 'mtu', label: 'MTU', mono: true, render: (d) => (d.mtu != null ? String(d.mtu) : '--') },
      {
        key: 'st',
        label: '链路状态',
        render: (d) => {
          const u = d.carrier === true || String(d.operstate || '').toLowerCase() === 'up';
          const isVirtual = DEV_TYPE_SET.has(d.type);
          const isBound = ifaceBound.has(d.name) || d.references.some((r) => String(r).startsWith('network.'));
          if (!u && isVirtual && !isBound) return renderBadge('info', '已配置，待绑定');
          return h('div', { class: 'row', style: { gap: '6px' } }, renderBadge(u ? 'ok' : 'muted', u ? '已连接' : '未连接'), d.speed ? h('span', { class: 'mono hint' }, d.speed) : null);
        },
      },
      { key: 'rx', label: '收发流量', mono: true, render: (d) => (d.rx_bytes == null && d.tx_bytes == null ? '--' : `↓${fmtBytes(d.rx_bytes)} / ↑${fmtBytes(d.tx_bytes)}`) },
      {
        key: 'ops',
        label: '操作',
        align: 'right',
        render: (d) => {
          const reason = d.blocked_reason || (d.references.length ? `引用：${d.references.join(', ')}` : '');
          const readOnly = d.can_edit === false || (d.can_edit == null && d.managed === true);
          if (readOnly) {
            return h('span', { class: 'badge badge-muted', title: reason || '受系统业务托管，无需手动修改' }, '受托管');
          }
          return h('div', { class: 'row', style: { justifyContent: 'flex-end', gap: '6px', flexWrap: 'wrap' } },
            renderButton('编辑', 'btn-sm btn-primary', () => openDeviceModal(ctx, { mode: 'edit', dev: d, allDevs: devs, onReload }), { disabled: dis }),
            d.can_delete
              ? renderButton('删除', 'btn-sm btn-danger', () => openDeleteDeviceModal(ctx, d, onReload), { disabled: dis })
              : (d.protected || reason ? h('span', { class: 'badge badge-muted', title: reason || '系统保护设备，不可删除' }, d.protected ? '保护' : '禁删') : null));
        },
      },
    ], devs, '未检测到网络设备')));
  return box;
}

export function renderIpv6Access(ctx, ifaces, v6, error, reload) {
  const pd = ifaces.some((i) => i.v6Status.pd);
  const address = ifaces.some((i) => i.v6Status.address.length);
  const prefix = ifaces.some((i) => i.v6Status.prefixes.length);
  const status = pd ? '已获得 PD' : address ? '有 IPv6 地址 · PD 未确认' : prefix ? '有前缀记录 · PD 未确认' : 'IPv6 状态未确认';
  const mode = (key) => V6_LBL[v6?.[key]] || v6?.[key] || '—';
  const active = (key) => (v6?.[key] && v6[key] !== 'disabled' ? 'info' : 'neutral');
  return renderCard(
    mkHead('IPv6 接入与内网服务', renderBadge(pd ? 'ok' : 'muted', status),
      renderButton('内网 DHCPv6 服务 →', '', () => ctx.store.navigate('services/dhcp'))),
    error ? renderErrorBox('无法读取 IPv6 服务状态', error, reload)
      : h('div', { class: 'flat-metrics-3 grid-3' },
        renderStatTile('路由通告 (RA)', mode('ra_mode'), '内网无状态 SLAAC 地址下发', active('ra_mode')),
        renderStatTile('DHCPv6 地址服务', mode('dhcpv6_mode'), '有状态 IPv6 地址与 DNS 分发', active('dhcpv6_mode')),
        renderStatTile('NDP 邻居发现代理', mode('ndp_mode'), '跨网段邻居发现代理', active('ndp_mode'))),
    null, 'wan-v6-access');
}

export function renderNetworkGlobals(ctx, data, onReload) {
  const dis = ctx.api.isReplayMode(), box = h('div', { class: 'stack wan-globals' });
  let revision = 0, saved = 0, saving = false;
  const changed = () => { revision++; };
  box.addEventListener('input', changed);
  box.addEventListener('change', changed);
  box.hasDraft = () => saving || revision !== saved;
  const g = data.globals || {};
  const d = { ula_prefix: g.ula_prefix || '', packet_steering: String(g.packet_steering === true ? '1' : g.packet_steering === false ? '0' : (g.packet_steering ?? '0')), steering_flows: g.steering_flows != null ? String(g.steering_flows) : '', dhcp_default_duid: g.dhcp_default_duid || '' };
  const errHost = h('div', null), ulaIn = mkBindIn(d.ula_prefix, 'fd00:1234:5678::/48', dis, (v) => { d.ula_prefix = v.trim(); });
  const saveB = renderButton('保存并应用', 'btn-primary', async () => {
    clearEl(errHost);
    if (d.ula_prefix && !d.ula_prefix.includes(':')) { errHost.appendChild(renderAlert('warn', 'ULA 前缀无效', '请输入合法的 IPv6 内网前缀')); return; }
    if (d.steering_flows !== '' && !inRange(d.steering_flows, 0, 65536)) { errHost.appendChild(renderAlert('warn', '流表参数无效', '须为 0–65536 整数')); return; }
    const submitted = revision;
    saving = true;
    saveB.disabled = true; saveB.textContent = '保存中…';
    try {
      const result = await ctx.api.post('/api/wan/interfaces', { action: 'save_globals', ula_prefix: d.ula_prefix, packet_steering: d.packet_steering, steering_flows: d.steering_flows === '' ? '' : Number(d.steering_flows), dhcp_default_duid: d.dhcp_default_duid }, { timeoutMs: WAN_WRITE_TIMEOUT_MS });
      if (result?.ok === false || result?.error) throw new Error(result.message || result.error || '保存失败');
      saved = submitted;
      saving = false;
      ctx.store.toast('全局网络参数已保存', 'ok');
      await onReload();
    } catch (e) { errHost.appendChild(renderErrorBox('保存失败', e)); }
    finally { saving = false; saveB.disabled = dis; saveB.textContent = '保存并应用'; }
  }, { disabled: dis });

  box.appendChild(renderCard(
    mkHead('全局网络参数与多核包调度', renderBadge('muted', '全栈生效'), saveB),
    h('div', { class: 'stack', style: { gap: '14px' } }, errHost,
      h('div', { class: 'form-grid' },
        renderField('IPv6 ULA 局域网固定前缀', h('div', { class: 'input-action-row' }, ulaIn, renderButton('随机生成', 'btn-sm', () => { d.ula_prefix = genUla(); ulaIn.value = d.ula_prefix; changed(); }, { disabled: dis }))),
        renderField('多核数据包软件引导', mkSel([['0', '关闭（硬件加速直通推荐）'], ['1', '双核均衡引导'], ['2', '全核心并发引导']], d.packet_steering, dis, (v) => { d.packet_steering = v; })),
        renderField('软件引导流表槽位数', mkBindIn(d.steering_flows, '留空采用系统默认', dis, (v) => { d.steering_flows = v.trim(); }, { type: 'number', min: 0, max: 65536 })),
        renderField('DHCPv6 客户端默认 DUID', mkBindIn(d.dhcp_default_duid, '留空按网卡 MAC 自动派生', dis, (v) => { d.dhcp_default_duid = v.trim(); }))))));
  return box;
}
