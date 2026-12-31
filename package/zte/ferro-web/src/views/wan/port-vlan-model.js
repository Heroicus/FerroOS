// SPDX-License-Identifier: GPL-2.0-only
// FerroOS 6.5.0 Physical Port VLAN Matrix — Pure Domain Model (Zero DOM / Zero View Dependencies)

export const MIN_VLAN_ID = 1;
export const MAX_VLAN_ID = 4094;
export const MAX_VLANS_PER_PORT = 16;
export const DEFAULT_MGMT_VLAN = 1;
export const DEFAULT_IPTV_VLAN = 43;

export const PORT_VLAN_MODES = [
  ['transparent', '透传'],
  ['access', 'Access'],
  ['trunk', 'Trunk'],
  ['hybrid', 'Hybrid'],
];

export const MODE_SET = new Set(['transparent', 'access', 'trunk', 'hybrid']);

export const isValidVid = (n) => Number.isInteger(n) && n >= MIN_VLAN_ID && n <= MAX_VLAN_ID;

export function parseTaggedVlansInput(raw) {
  const items = Array.isArray(raw)
    ? raw.map((x) => String(x ?? '').trim()).filter(Boolean)
    : String(raw ?? '').split(/[\s,，;；]+/).map((s) => s.trim()).filter(Boolean);
  const seen = new Set();
  const invalid = [];
  for (const tok of items) {
    if (!/^\d+$/.test(tok)) {
      invalid.push(tok);
      continue;
    }
    const n = Number(tok);
    if (!isValidVid(n)) {
      invalid.push(tok);
      continue;
    }
    seen.add(n);
  }
  return {
    vlans: [...seen].sort((a, b) => a - b),
    invalid,
  };
}

export function buildSingleCableIptvPreset(ports, opts = {}) {
  const mgmtVlan = Number(opts.mgmtVlan ?? DEFAULT_MGMT_VLAN);
  const iptvVlan = Number(opts.iptvVlan ?? DEFAULT_IPTV_VLAN);
  const list = Array.isArray(ports) ? ports : [];
  const chosenTrunk = (opts.trunkPort && list.some((p) => p.port === opts.trunkPort))
    ? opts.trunkPort
    : (list.length ? list[list.length - 1].port : '');
  const iptvAccess = (opts.iptvAccessPort && opts.iptvAccessPort !== chosenTrunk && list.some((p) => p.port === opts.iptvAccessPort))
    ? opts.iptvAccessPort
    : '';
  return {
    vlan_filtering: true,
    mgmt_vlan: isValidVid(mgmtVlan) ? mgmtVlan : DEFAULT_MGMT_VLAN,
    ports: list.map((p) => {
      if (p.port === chosenTrunk) {
        return { ...p, mode: 'hybrid', pvid: mgmtVlan, tagged_vlans: [iptvVlan], taggedText: String(iptvVlan) };
      }
      if (iptvAccess && p.port === iptvAccess) {
        return { ...p, mode: 'access', pvid: iptvVlan, tagged_vlans: [], taggedText: '' };
      }
      return { ...p, mode: 'access', pvid: mgmtVlan, tagged_vlans: [], taggedText: '' };
    }),
  };
}

export function buildResetTransparentPreset(ports) {
  const list = Array.isArray(ports) ? ports : [];
  return {
    vlan_filtering: false,
    mgmt_vlan: DEFAULT_MGMT_VLAN,
    ports: list.map((p) => ({
      ...p,
      mode: 'transparent',
      pvid: DEFAULT_MGMT_VLAN,
      tagged_vlans: [],
      taggedText: '',
    })),
  };
}

export function validatePortVlanDraft(draft) {
  const reserved = new Set((draft?.reserved_vlans || []).map(Number));
  const mgmtVlan = Number(draft?.mgmt_vlan);
  if (!isValidVid(mgmtVlan)) {
    return { ok: false, error: `管理 VLAN ID 必须为 ${MIN_VLAN_ID}–${MAX_VLAN_ID} 整数`, lockoutRisk: false, untaggedMgmtCount: 0 };
  }
  if (reserved.has(mgmtVlan)) {
    return { ok: false, error: `管理 VLAN ${mgmtVlan} 为系统保留 VLAN，禁止使用`, lockoutRisk: false, untaggedMgmtCount: 0 };
  }

  const ports = Array.isArray(draft?.ports) ? draft.ports : [];
  if (!ports.length) {
    return { ok: false, error: '未检测到可配置的物理网口', lockoutRisk: false, untaggedMgmtCount: 0 };
  }

  const vf = Boolean(draft?.vlan_filtering);
  let untaggedMgmtCount = 0;

  for (const p of ports) {
    const mode = String(p.mode || 'transparent').toLowerCase();
    if (!MODE_SET.has(mode)) {
      return { ok: false, error: `端口 ${p.port} 的模式无效：${mode}`, lockoutRisk: false, untaggedMgmtCount };
    }
    if (!vf) continue;
    const pvid = Number(p.pvid);
    if ((mode === 'access' || mode === 'hybrid') && !isValidVid(pvid)) {
      return { ok: false, error: `端口 ${p.port} 的 PVID 必须为 ${MIN_VLAN_ID}–${MAX_VLAN_ID} 整数`, lockoutRisk: false, untaggedMgmtCount };
    }
    if (reserved.has(pvid) && (mode === 'access' || mode === 'hybrid')) {
      return { ok: false, error: `端口 ${p.port} 的 PVID ${pvid} 为系统保留 VLAN`, lockoutRisk: false, untaggedMgmtCount };
    }
    const parsed = p.taggedText !== undefined ? parseTaggedVlansInput(p.taggedText) : parseTaggedVlansInput(p.tagged_vlans);
    if ((mode === 'trunk' || mode === 'hybrid') && parsed.invalid.length > 0) {
      return { ok: false, error: `端口 ${p.port} 含无效 Tagged VLAN：${parsed.invalid.join(', ')}`, lockoutRisk: false, untaggedMgmtCount };
    }
    const tagged = (mode === 'trunk' || mode === 'hybrid') ? parsed.vlans : [];
    for (const vid of tagged) {
      if (reserved.has(vid)) {
        return { ok: false, error: `端口 ${p.port} 的 Tagged VLAN ${vid} 为系统保留 VLAN`, lockoutRisk: false, untaggedMgmtCount };
      }
    }

    if (mode === 'trunk') {
      if (!tagged.length) {
        return { ok: false, error: `端口 ${p.port} 为 Trunk 模式，请至少填写 1 个 Tagged VLAN`, lockoutRisk: false, untaggedMgmtCount };
      }
      if (tagged.length > MAX_VLANS_PER_PORT) {
        return { ok: false, error: `端口 ${p.port} Tagged VLAN 数量超出上限 (${MAX_VLANS_PER_PORT})`, lockoutRisk: false, untaggedMgmtCount };
      }
    } else if (mode === 'hybrid') {
      if (!tagged.length) {
        return { ok: false, error: `端口 ${p.port} 为 Hybrid 模式，请至少填写 1 个 Tagged VLAN`, lockoutRisk: false, untaggedMgmtCount };
      }
      if (tagged.includes(pvid)) {
        return { ok: false, error: `端口 ${p.port} 为 Hybrid 模式，Tagged VLAN 不能与 PVID (${pvid}) 重复`, lockoutRisk: false, untaggedMgmtCount };
      }
      if (1 + tagged.length > MAX_VLANS_PER_PORT) {
        return { ok: false, error: `端口 ${p.port} 总 VLAN 数量超出上限 (${MAX_VLANS_PER_PORT})`, lockoutRisk: false, untaggedMgmtCount };
      }
    }

    if (mode === 'transparent' || ((mode === 'access' || mode === 'hybrid') && pvid === mgmtVlan)) {
      untaggedMgmtCount += 1;
    }
  }

  const lockoutRisk = vf && untaggedMgmtCount === 0;
  return { ok: true, error: null, lockoutRisk, untaggedMgmtCount };
}

export function buildPortVlanPayload(draft, confirmRisky = false) {
  const vf = Boolean(draft?.vlan_filtering);
  const mgmtVlan = Number(draft?.mgmt_vlan || DEFAULT_MGMT_VLAN);
  const ports = (draft?.ports || []).map((p) => {
    const mode = vf ? String(p.mode || 'transparent').toLowerCase() : 'transparent';
    const parsed = p.taggedText !== undefined ? parseTaggedVlansInput(p.taggedText) : parseTaggedVlansInput(p.tagged_vlans);
    const tagged = vf && (mode === 'trunk' || mode === 'hybrid') ? parsed.vlans : [];
    const pvid = vf ? Number(p.pvid || mgmtVlan) : DEFAULT_MGMT_VLAN;
    return {
      port: p.port,
      mode,
      pvid,
      tagged_vlans: tagged,
    };
  });
  return {
    vlan_filtering: vf,
    mgmt_vlan: mgmtVlan,
    confirm_risky: Boolean(confirmRisky),
    ports,
  };
}

export function summarizePortEffect(p, vf, mgmtVlan) {
  if (!vf || p.mode === 'transparent') {
    return vf ? `VLAN ${mgmtVlan} (u*)` : '全帧透传';
  }
  if (p.mode === 'access') {
    return `VLAN ${p.pvid} (u*)`;
  }
  const tags = (p.tagged_vlans || []).map((v) => `${v}(t)`).join(' · ');
  if (p.mode === 'trunk') {
    return tags ? `Tagged: ${tags}` : '待填 VLAN';
  }
  return `PVID ${p.pvid}(u*)${tags ? ` + ${tags}` : ''}`;
}

export function cloneMatrixToDraft(data) {
  const mgmtVlan = Number(data?.mgmt_vlan || DEFAULT_MGMT_VLAN);
  return {
    bridge: data?.bridge || 'br-lan',
    vlan_filtering: Boolean(data?.vlan_filtering),
    mgmt_vlan: mgmtVlan,
    lan_device: data?.lan_device || 'br-lan',
    reserved_vlans: Array.isArray(data?.reserved_vlans) ? data.reserved_vlans.map(Number) : [],
    vlans: Array.isArray(data?.vlans) ? data.vlans : [],
    ports: (data?.ports || []).map((p) => {
      const tagged = Array.isArray(p.tagged_vlans) ? p.tagged_vlans.map(Number).filter(isValidVid) : [];
      return {
        port: p.port,
        label: p.label || String(p.port || '').toUpperCase(),
        speed_label: p.speed_label || '',
        max_mbps: Number(p.max_mbps || 0),
        carrier: p.carrier ?? null,
        operstate: p.operstate || 'unknown',
        speed_mbps: p.speed_mbps ?? null,
        mode: MODE_SET.has(p.mode) ? p.mode : 'transparent',
        pvid: Number(p.pvid || mgmtVlan),
        tagged_vlans: tagged,
        taggedText: tagged.join(', '),
      };
    }),
  };
}

export function computeSnapshotKey(data) {
  if (!data || !Array.isArray(data.ports)) return '';
  return JSON.stringify({
    bridge: data.bridge || 'br-lan',
    vlan_filtering: Boolean(data.vlan_filtering),
    mgmt_vlan: Number(data.mgmt_vlan || DEFAULT_MGMT_VLAN),
    lan_device: data.lan_device || 'br-lan',
    reserved_vlans: data.reserved_vlans || [],
    ports: data.ports.map((p) => [
      p.port, p.label, p.speed_label, p.carrier ?? null, p.operstate || '', p.mode, p.pvid, p.tagged_vlans || [],
    ]),
    vlans: data.vlans || [],
    pending_tx: data.pending_tx ? data.pending_tx.tx_id || '' : '',
  });
}
