// SPDX-License-Identifier: GPL-2.0-only
// FerroOS Sub-ONT Console — Tab 4 (Clients & Roaming Steering) & Tab 5 (OMCI MIB + 1905.1 Frames)

import {
  h,
  clearEl,
  copyText,
  fmtDuration,
  renderBadge as bdg,
  renderSignalBars,
} from '../../lib/ui-kit.js';
import {
  FTTR_MIB_API,
  MAC_RE,
  OMCI_ME_NAMES,
  assertApiOk,
  bandLabel,
  btn,
  cls,
  fmtHexId,
  inp,
  macOf,
  nMac,
  row,
  runBusy,
  sel,
  spr,
} from './subont-helpers.js';

const ASSOC_DUR_OPTS = [
  ['60', '60 秒'],
  ['180', '180 秒 (3分)'],
  ['300', '300 秒 (5分)'],
];

const FRAME_TYPE_NAMES = {
  '0x000B': 'ZTE OEM 0x0B',
  '0x0B': 'ZTE OEM 0x0B',
  '0x0000': 'Topology Discovery',
  '0x0002': 'Topology Query',
  '0x0003': 'Topology Response',
  '0x8002': 'AP Capability Report',
  '0x8003': 'MAP Policy Config',
  '0x8004': 'Channel Pref Query',
  '0x8005': 'Channel Pref Report',
  '0x8006': 'Channel Selection Req',
  '0x8007': 'Channel Selection Resp',
  '0x8008': 'Operating Channel Report',
  '0x800B': 'AP Metrics Query',
  '0x800C': 'AP Metrics Response',
  '0x800D': 'Associated STA Link Query',
  '0x800E': 'Associated STA Link Resp',
  '0x8014': 'Client Steering Request',
  '0x8015': 'Client Steering BTM Report',
  '0x8016': 'Client Assoc Control',
};

function normalizeMibEntries(res) {
  const list = Array.isArray(res) ? res
    : Array.isArray(res?.entries) ? res.entries
    : Array.isArray(res?.mib) ? res.mib
    : Array.isArray(res?.mibs) ? res.mibs
    : Array.isArray(res?.items) ? res.items
    : Array.isArray(res?.me_list) ? res.me_list
    : [];
  return list.map((it) => {
    const meClass = Number(it.me_class ?? it.class_id ?? it.class ?? 0);
    const inst = it.me_inst ?? it.instance ?? it.entity_id ?? it.inst ?? 0;
    const mask = it.attr_mask ?? it.mask ?? null;
    const hex = String(it.payload_hex ?? it.data_hex ?? it.attrs_hex ?? it.hex ?? it.payload ?? '').trim();
    const name = String(it.me_name || it.name || OMCI_ME_NAMES[meClass] || (meClass >= 65280 ? 'ZTE 私有 ME' : `ME ${meClass}`));
    const vendor = Boolean(it.vendor ?? (meClass >= 65280));
    return { me_class: meClass, name, instance: inst, attr_mask: mask, payload_hex: hex, vendor, raw: it };
  });
}

function normalizeFrames(res) {
  const rawList = Array.isArray(res?.frames) ? res.frames
    : Array.isArray(res?.rpc_result?.frames) ? res.rpc_result.frames
    : Array.isArray(res?.items) ? res.items
    : Array.isArray(res) ? res
    : [];
  return rawList.map((f, idx) => {
    const rawType = f.msg_type ?? f.type ?? f.opcode ?? '';
    let typeHex = '';
    if (typeof rawType === 'number') {
      typeHex = `0x${rawType.toString(16).toUpperCase().padStart(rawType > 0xff ? 4 : 2, '0')}`;
    } else if (typeof rawType === 'string' && rawType.trim()) {
      const t = rawType.trim();
      typeHex = /^0x/i.test(t) ? `0x${t.slice(2).toUpperCase()}` : t;
    } else {
      typeHex = '--';
    }
    const shortType = typeHex === '0x000B' ? '0x0B' : typeHex;
    const dir = String(f.dir || f.direction || 'RX').toUpperCase();
    const peer = f.peer_mac || f.src_mac || f.dst_mac || f.al_mac || '';
    const mid = f.mid ?? f.message_id ?? null;
    const len = f.len ?? f.length ?? (f.hex ? Math.floor(String(f.hex).replace(/\s+/g, '').length / 2) : null);
    const hex = String(f.hex || f.payload_hex || f.raw_hex || '').trim();
    const summary = String(f.summary || f.desc || f.detail || FRAME_TYPE_NAMES[shortType] || FRAME_TYPE_NAMES[typeHex] || '');
    const ts = f.ts || f.timestamp || (f.age_ms != null ? `${Math.round(Number(f.age_ms) / 1000)}s 前` : f.time || '');
    return { idx, dir, typeHex: shortType, fullType: typeHex, peer, mid, len, hex, summary, ts, raw: f };
  });
}

function buildSteerTargets(allNodes, curNode, curBssid) {
  const out = [];
  const seen = new Set();
  const curMac = nMac(macOf(curNode));
  const curB = nMac(curBssid);
  for (const n of Array.isArray(allNodes) ? allNodes : []) {
    if (!n) continue;
    const nm = n.room ? `[${n.room}] ${n.name || n.model || ''}`.trim()
      : /^(controller|master)$/i.test(String(n.role || '')) ? `[主路由] ${n.name || n.model || ''}`.trim()
      : (n.name || n.model || n.ip || macOf(n) || '节点');
    const isSameNode = curMac && nMac(macOf(n)) === curMac;
    const radios = Array.isArray(n.radios) ? n.radios : [];
    for (const r of radios) {
      const bssid = String(r?.bssid || '').trim();
      const bNorm = nMac(bssid);
      if (!MAC_RE.test(bssid) || bNorm === curB || seen.has(bNorm)) continue;
      seen.add(bNorm);
      const bLbl = bandLabel(r.band);
      const ch = r.channel > 0 ? ` CH${r.channel}` : '';
      out.push({
        bssid,
        label: `${isSameNode ? '[本节点切频] ' : ''}${nm} · ${bLbl}${ch} (${bssid})`,
      });
    }
  }
  return out;
}

export function renderClientsTab({ ctx, state, ro, curAlMac, resolveEffectiveClients, postMesh }) {
  const alMac = curAlMac();
  const list = resolveEffectiveClients();
  const out = cls('stack');
  out.style.gap = '12px';

  const searchIn = inp({
    class: 'input filter-input',
    placeholder: '搜索终端名 / IP / MAC…',
    value: state.clientSearch,
    onInput: () => {
      state.clientSearch = searchIn.value;
      paintList();
    },
  });

  out.appendChild(spr(8,
    row(6,
      bdg('info', `共 ${list.length} 台关联终端`),
      alMac ? bdg('muted', '1905.1 漫游 / 拒连可用') : bdg('muted', '未关联 Mesh 节点')
    ),
    list.length > 2 ? searchIn : null
  ));

  const listHost = cls('stack');
  listHost.style.gap = '10px';
  out.appendChild(listHost);

  function paintList() {
    clearEl(listHost);
    const qCur = state.clientSearch.trim().toLowerCase();
    const rows = qCur
      ? list.filter((c) => [c.nickname, c.hostname, c.vendor, c.device_model, c.os_hint, c.ip, c.mac, c.band].some((v) => String(v || '').toLowerCase().includes(qCur)))
      : list;

    if (!rows.length) {
      listHost.appendChild(h('div', { class: 'empty-box' }, list.length ? '没有匹配筛选条件的终端。' : '当前从光猫暂无在线关联终端。'));
      return;
    }

    for (const c of rows) {
      const name = c.nickname || c.alias || (c.hostname && c.hostname !== '*' ? c.hostname : '') || c.ip || c.mac || '在线终端';
      const staMac = String(c.mac || '').trim();
      const isWired = /^(wired|lan|eth)/i.test(String(c.conn_type || c.access_type || '')) || String(c.connection || '').toLowerCase() === 'mesh_eth';
      const rssi = c.signal_dbm ?? c.rssi ?? c.signal;
      const okRssi = !isWired && rssi != null && Number.isFinite(Number(rssi)) && Number(rssi) < 0;
      const bText = isWired ? (c.port_label || 'LAN') : (c.band ? String(c.band).toUpperCase() : 'Wi-Fi');
      const rateTxt = [c.tx_mbps > 0 ? `TX ${Math.round(c.tx_mbps)}M` : '', c.rx_mbps > 0 ? `RX ${Math.round(c.rx_mbps)}M` : ''].filter(Boolean).join(' / ');
      const durTxt = c.online_sec > 0 ? fmtDuration(c.online_sec) : '';
      const srcBssid = String(c.bssid || '').trim();

      const targets = buildSteerTargets(state.allNodes, state.node, srcBssid);
      const tgtOpts = [
        ...targets.map((t) => [t.bssid, t.label]),
        ['__custom__', '手动输入目标 BSSID…'],
      ];
      const tgtSel = sel(tgtOpts, tgtOpts[0]?.[0] || '__custom__', ro || !alMac);
      tgtSel.className = 'select subont-tgt-sel';
      const customBssidIn = inp({ class: 'input mono', placeholder: '目标 BSSID (xx:xx:xx:xx:xx:xx)', disabled: ro || !alMac });
      customBssidIn.style.display = tgtSel.value === '__custom__' ? '' : 'none';
      tgtSel.addEventListener('change', () => {
        customBssidIn.style.display = tgtSel.value === '__custom__' ? '' : 'none';
      });

      const hardChk = h('input', { type: 'checkbox', class: 'apple-switch', disabled: ro || !alMac });
      const steerB = btn('引导漫游 (0x8014)', 'btn-sm btn-primary', ro || !alMac || !MAC_RE.test(staMac), async () => {
        const dstBssid = (tgtSel.value === '__custom__' ? customBssidIn.value : tgtSel.value).trim();
        if (!MAC_RE.test(dstBssid)) {
          return ctx.store.toast('请选择或输入有效的目标 BSSID', 'warn');
        }
        await runBusy(steerB, '引导中…', ro || !alMac, async () => {
          try {
            const payload = {
              action: 'node_action',
              al_mac: alMac,
              node_action: 'steer',
              sta_mac: staMac,
              dst_bssid: dstBssid,
              target_bssid: dstBssid,
              disassoc_imminent: hardChk.checked,
              disassoc_timer: hardChk.checked ? 100 : 0,
            };
            if (MAC_RE.test(srcBssid)) payload.src_bssid = srcBssid;
            await postMesh(payload, `已向「${name}」发送漫游引导 (${hardChk.checked ? '强切' : '软引导'})`);
          } catch (e) {
            ctx.store.toast(`漫游引导失败：${e?.message || e}`, 'danger');
          }
        });
      });

      const durSel = sel(ASSOC_DUR_OPTS, '180', ro || !alMac);
      durSel.className = 'select subont-dur-sel';

      const blockB = btn('临时拒连 (0x8016)', 'btn-sm btn-danger', ro || !alMac || !MAC_RE.test(staMac), async () => {
        const sec = Number(durSel.value || 180);
        await runBusy(blockB, '拒连中…', ro || !alMac, async () => {
          try {
            const payload = {
              action: 'node_action',
              al_mac: alMac,
              node_action: 'assoc_ctrl',
              sta_mac: staMac,
              block: true,
              validity_sec: sec,
            };
            if (MAC_RE.test(srcBssid)) payload.bssid = srcBssid;
            await postMesh(payload, `已对「${name}」下发 ${sec}s 临时拒连，促使终端切换至更优节点`);
          } catch (e) {
            ctx.store.toast(`临时拒连失败：${e?.message || e}`, 'danger');
          }
        });
      });

      const unblockB = btn('解除拒连', 'btn-sm', ro || !alMac || !MAC_RE.test(staMac), async () => {
        await runBusy(unblockB, '解除中…', ro || !alMac, async () => {
          try {
            const payload = {
              action: 'node_action',
              al_mac: alMac,
              node_action: 'assoc_ctrl',
              sta_mac: staMac,
              block: false,
              validity_sec: 0,
            };
            if (MAC_RE.test(srcBssid)) payload.bssid = srcBssid;
            await postMesh(payload, `已解除「${name}」的关联拒连限制`);
          } catch (e) {
            ctx.store.toast(`解除拒连失败：${e?.message || e}`, 'danger');
          }
        });
      });

      const ctrlPanel = alMac && !isWired && MAC_RE.test(staMac)
        ? h('div', { class: 'stack', style: { gap: '8px', paddingTop: '8px', borderTop: '1px solid var(--line)' } },
            row(8, tgtSel, customBssidIn),
            spr(8,
              h('label', { class: 'row hint', style: { gap: '6px', cursor: ro ? 'not-allowed' : 'pointer' } }, hardChk, '强切 (Disassoc Imminent)'),
              steerB
            ),
            spr(8,
              row(8, h('span', { class: 'hint' }, '粘滞终端临时拒连：'), durSel),
              row(6, unblockB, blockB)
            )
          )
        : null;

      const idBadgeText = [c.device_model || c.vendor || '', c.os_hint || ''].find((v) => v && !name.toLowerCase().includes(String(v).toLowerCase())) || '';
      listHost.appendChild(h('div', { class: 'subont-radio-card', style: { gap: '8px' } },
        spr(8,
          row(8,
            h('strong', { class: 'sub-head' }, name),
            bdg(isWired ? 'ok' : 'info', bText),
            idBadgeText ? bdg('muted', idBadgeText) : null,
            c.blocked ? bdg('danger', '已禁网') : null
          ),
          okRssi ? renderSignalBars(Math.round(Number(rssi))) : bdg('muted', isWired ? '有线接入' : '信号未知')
        ),
        h('div', { class: 't-caption mono t-muted' },
          [c.ip || '--', staMac || '--', rateTxt, durTxt ? `在线 ${durTxt}` : ''].filter(Boolean).join(' · ')
        ),
        ctrlPanel
      ));
    }
  }

  paintList();
  return out;
}

export function renderDiagTab({ ctx, state, ro, curOnuId, curAlMac, postFttrOnu, postMesh }) {
  const onuId = curOnuId(), alMac = curAlMac();
  const o = state.onu, n = state.node;
  const out = cls('stack');
  out.style.gap = '14px';

  const mibHost = cls('stack');
  mibHost.style.gap = '10px';
  const knownMeCnt = Number(o?.mib_me_count ?? n?.mib_me_count ?? 0);
  const knownVendorCnt = Number(o?.mib_vendor_me_count ?? n?.mib_vendor_me_count ?? 0);
  const mibCountBdg = bdg(
    state.mibEntries ? 'info' : 'muted',
    state.mibEntries
      ? `${state.mibEntries.length} 条 ME`
      : knownMeCnt > 0
        ? `缓存 ${knownMeCnt} 条${knownVendorCnt > 0 ? ` (私有 ${knownVendorCnt})` : ''}`
        : '未加载'
  );

  const loadMib = async () => {
    if (onuId == null) return;
    state.mibLoading = true;
    paintMib();
    try {
      const res = await ctx.api.get(`${FTTR_MIB_API}?onu_id=${encodeURIComponent(onuId)}`, { timeoutMs: 30000 });
      assertApiOk(res, '加载 OMCI MIB 失败');
      state.mibRaw = res;
      state.mibEntries = normalizeMibEntries(res);
      ctx.store.toast(`已加载 ${state.mibEntries.length} 条 OMCI MIB 记录`, 'ok', 2200);
    } catch (e) {
      ctx.store.toast(`加载 MIB 失败：${e?.message || e}`, 'danger');
    } finally {
      state.mibLoading = false;
      if (!state.disposed) paintMib();
    }
  };

  const loadMibB = btn('加载全量 MIB', 'btn-sm btn-primary', onuId == null, () => runBusy(loadMibB, '加载中…', onuId == null, loadMib));
  const reuploadB = btn('只读重新拉取 MIB', 'btn-sm', ro || onuId == null, async () => {
    await runBusy(reuploadB, '触发拉取中…', ro || onuId == null, async () => {
      try {
        await postFttrOnu({ onu_id: onuId, action: 'mib_upload_ro' }, '已触发只读 MIB Upload，正在刷新表项…', { refresh: false });
        await new Promise((r) => setTimeout(r, 1800));
        if (!state.disposed) await loadMib();
      } catch (e) {
        ctx.store.toast(`重新拉取 MIB 失败：${e?.message || e}`, 'danger');
      }
    });
  });
  const copyMibB = btn('复制 JSON', 'btn-sm', !state.mibRaw, () => {
    copyText(ctx, JSON.stringify(state.mibRaw || state.mibEntries || [], null, 2), '已复制 OMCI MIB JSON');
  });

  const mibSearchIn = inp({
    class: 'input filter-input',
    placeholder: '搜索 ME Class / 名称 / Instance / Hex…',
    value: state.mibSearch,
    onInput: () => {
      state.mibSearch = mibSearchIn.value;
      paintMib();
    },
  });
  const fAllB = h('button', { type: 'button', class: `scenario-chip${state.mibFilter === 'all' ? ' active' : ''}`, onClick: () => { state.mibFilter = 'all'; paintMib(); } }, '全部');
  const fZteB = h('button', { type: 'button', class: `scenario-chip${state.mibFilter === 'zte' ? ' active' : ''}`, onClick: () => { state.mibFilter = 'zte'; paintMib(); } }, '仅中兴私有 ME (65280+)');

  function paintMib() {
    fAllB.className = `scenario-chip${state.mibFilter === 'all' ? ' active' : ''}`;
    fZteB.className = `scenario-chip${state.mibFilter === 'zte' ? ' active' : ''}`;
    copyMibB.disabled = !state.mibRaw && !state.mibEntries;
    clearEl(mibHost);

    if (onuId == null) {
      mibHost.appendChild(h('div', { class: 'empty-box' }, '当前子节点未关联 FTTR ONU，OMCI MIB 浏览器仅适用于光纤从光猫。'));
      return;
    }
    if (state.mibLoading) {
      mibHost.appendChild(h('div', { class: 'empty-box' }, '正在读取 OMCI MIB 全量快照…'));
      return;
    }
    if (!state.mibEntries) {
      mibHost.appendChild(h('div', { class: 'empty-box' }, '点击上方「加载全量快照」即可检视从光猫完整管理对象与扩展参数。'));
      return;
    }

    const q = state.mibSearch.trim().toLowerCase();
    const matched = state.mibEntries.filter((it) => {
      if (state.mibFilter === 'zte' && !(it.vendor || it.me_class >= 65280)) return false;
      if (!q) return true;
      return String(it.me_class).includes(q)
        || fmtHexId(it.me_class).toLowerCase().includes(q)
        || it.name.toLowerCase().includes(q)
        || fmtHexId(it.instance).toLowerCase().includes(q)
        || it.payload_hex.toLowerCase().includes(q);
    });
    mibCountBdg.className = 'badge badge-info';
    mibCountBdg.textContent = `${matched.length} / ${state.mibEntries.length} 条 ME`;

    if (!matched.length) {
      mibHost.appendChild(h('div', { class: 'empty-box' }, '当前筛选条件下无匹配 ME 实体。'));
      return;
    }

    const limit = state.mibShowAll ? matched.length : 120;
    const visible = matched.slice(0, limit);
    const table = h('div', { class: 'subont-mib-table' },
      h('table', { class: 'is-scroll-table' },
        h('thead', null, h('tr', null,
          h('th', null, 'ME Class'),
          h('th', null, '名称'),
          h('th', null, 'Instance'),
          h('th', null, 'Attr Mask'),
          h('th', null, 'Payload Hex')
        )),
        h('tbody', null, ...visible.map((it) => {
          const hexShort = it.payload_hex.length > 44 ? `${it.payload_hex.slice(0, 44)}…` : (it.payload_hex || '--');
          const hexEl = it.payload_hex
            ? h('span', {
                class: 'subont-hex',
                title: `${it.payload_hex}（点击复制）`,
                style: { cursor: 'pointer' },
                onClick: () => copyText(ctx, it.payload_hex, `已复制 ME ${it.me_class} Payload Hex`),
              }, hexShort)
            : '--';
          return h('tr', null,
            h('td', { class: 'subont-me-cell' },
              it.vendor || it.me_class >= 65280
                ? bdg('info', `${it.me_class}`)
                : `${it.me_class}`
            ),
            h('td', { class: 'subont-me-name' }, it.name),
            h('td', null, fmtHexId(it.instance)),
            h('td', null, it.attr_mask != null ? fmtHexId(it.attr_mask) : '--'),
            h('td', null, hexEl)
          );
        }))
      )
    );
    mibHost.appendChild(table);
    if (matched.length > limit) {
      mibHost.appendChild(btn(`展开剩余 ${matched.length - limit} 条 ME`, 'btn-sm', false, () => {
        state.mibShowAll = true;
        paintMib();
      }));
    }
  }
  paintMib();

  out.appendChild(h('div', { class: 'subont-radio-card' },
    h('div', { class: 'subont-radio-head' },
      row(8, h('strong', { class: 'sub-head' }, 'OMCI MIB 浏览器'), mibCountBdg),
      row(6, loadMibB, reuploadB, copyMibB)
    ),
    spr(8, h('div', { class: 'scenario-inline' }, fAllB, fZteB), mibSearchIn),
    mibHost
  ));

  // Section B: 1905.1 / ZTE 0x0B Live Frames Dump
  const framesHost = cls('stack');
  framesHost.style.gap = '8px';
  const frameCntBdg = bdg('muted', state.frames ? `${state.frames.length} 帧` : '未拉取');

  const dumpB = btn('拉取最近 1905.1 帧', 'btn-sm btn-primary', !alMac, async () => {
    await runBusy(dumpB, '拉取中…', !alMac, async () => {
      state.framesLoading = true;
      paintFrames();
      try {
        const res = await postMesh({ action: 'frames_dump', al_mac: alMac }, null, { refresh: false });
        state.frames = normalizeFrames(res);
        ctx.store.toast(`已拉取最近 ${state.frames.length} 条 1905.1 报文`, 'ok', 2200);
      } catch (e) {
        ctx.store.toast(`拉取报文失败：${e?.message || e}`, 'danger');
      } finally {
        state.framesLoading = false;
        if (!state.disposed) paintFrames();
      }
    });
  });

  const copyFramesB = btn('复制 JSON', 'btn-sm', !state.frames?.length, () => {
    copyText(ctx, JSON.stringify((state.frames || []).map((f) => f.raw), null, 2), '已复制 1905.1 报文 JSON');
  });

  const frameFilters = [
    ['all', '全部'],
    ['0x0B', '0x0B ZTE'],
    ['0x8002', '0x8002'],
    ['0x800E', '0x800E'],
    ['0x8005', '0x8005'],
  ];
  const frameFilterBtns = frameFilters.map(([id, lbl]) =>
    h('button', {
      type: 'button',
      class: `scenario-chip${state.frameFilter === id ? ' active' : ''}`,
      onClick: () => { state.frameFilter = id; paintFrames(); },
    }, lbl)
  );

  function paintFrames() {
    frameFilterBtns.forEach((b, idx) => {
      b.className = `scenario-chip${state.frameFilter === frameFilters[idx][0] ? ' active' : ''}`;
    });
    copyFramesB.disabled = !state.frames?.length;
    clearEl(framesHost);

    if (!alMac) {
      framesHost.appendChild(h('div', { class: 'empty-box' }, '需关联 Mesh 1905.1 节点后方可抓取二层帧记录。'));
      return;
    }
    if (state.framesLoading) {
      framesHost.appendChild(h('div', { class: 'empty-box' }, '正在从 zmeshd 环形缓冲区读取最近 1905.1 帧…'));
      return;
    }
    if (!state.frames) {
      frameCntBdg.textContent = '未拉取';
      framesHost.appendChild(h('div', { class: 'empty-box' }, '点击「拉取最近 1905.1 帧」查看与该节点交互的 ZTE 0x0B、0x8002、0x800E、0x8005 报文及原始 Hex。'));
      return;
    }

    const list = state.frameFilter === 'all'
      ? state.frames
      : state.frames.filter((f) => f.typeHex.toUpperCase() === state.frameFilter.toUpperCase() || f.fullType.toUpperCase() === state.frameFilter.toUpperCase());
    frameCntBdg.className = 'badge badge-info';
    frameCntBdg.textContent = `${list.length} / ${state.frames.length} 帧`;

    if (!list.length) {
      framesHost.appendChild(h('div', { class: 'empty-box' }, '缓冲区中暂无符合当前过滤条件的 1905.1 报文。'));
      return;
    }

    for (const f of list.slice(0, 60)) {
      const meta = [
        f.mid != null ? `MID ${f.mid}` : '',
        f.len != null ? `${f.len} B` : '',
        f.peer || '',
        f.ts ? String(f.ts) : '',
      ].filter(Boolean).join(' · ');
      const formattedHex = f.hex
        ? f.hex.replace(/\s+/g, '').replace(/(.{2})/g, '$1 ').trim().replace(/((?:[0-9a-fA-F]{2} ){16})/g, '$1\n')
        : '';
      framesHost.appendChild(
        h('details', { class: 'details-card' },
          h('summary', { class: 'subont-frame-sum' },
            row(6,
              bdg(f.dir === 'TX' ? 'info' : 'ok', f.dir),
              bdg(f.typeHex === '0x0B' ? 'warn' : 'muted', f.typeHex),
              h('span', { class: 'subont-frame-title' }, f.summary || f.typeHex),
              meta ? h('span', { class: 't-micro mono t-muted' }, meta) : null
            )
          ),
          h('div', { class: 'details-body', style: { padding: '10px 12px', gap: '8px' } },
            formattedHex
              ? h('div', { class: 'subont-mib-table' }, h('pre', { class: 'subont-hex' }, formattedHex))
              : h('span', { class: 'hint' }, '无原始 Hex 载荷'),
            f.hex ? row(6, btn('复制报文 Hex', 'btn-sm', false, () => copyText(ctx, f.hex, '已复制帧 Hex'))) : null
          )
        )
      );
    }
  }
  paintFrames();

  out.appendChild(h('div', { class: 'subont-radio-card' },
    h('div', { class: 'subont-radio-head' },
      row(8, h('strong', { class: 'sub-head' }, '1905.1 / ZTE 0x0B 实时报文诊断'), frameCntBdg),
      row(6, dumpB, copyFramesB)
    ),
    h('div', { class: 'scenario-inline' }, ...frameFilterBtns),
    framesHost
  ));

  return out;
}
