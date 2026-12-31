// SPDX-License-Identifier: GPL-2.0-only
// FerroOS 6.5.0 Wireless Shared Leaf — Device Identity Confidence & OEM Capability Tri-State
// Layer 0 (zero view dependencies).
// Safety invariant:
// - normalizeOnuId strictly rejects null/undefined/''/NaN while allowing valid 0..63.
// - Heuristic matching returns 'candidate' confidence so cross-protocol destructive writes stay locked.
// - normalizeOemCapabilities keeps boolean `supported` (CI compatibility) AND adds tri-state `status`.

export const MAC_RE = /^([0-9a-f]{2}:){5}[0-9a-f]{2}$/i;

export const nMac = (m) => String(m || '').trim().replace(/-/g, ':').toLowerCase();
export const nSn = (s) => String(s || '').trim().toUpperCase();
export const macOf = (n) => String(n?.al_mac || n?.mac || n?.br_mac || '').trim();

export function parseStrictOnuId(raw) {
  if (raw === null || raw === undefined || typeof raw === 'boolean') return null;
  if (typeof raw === 'string' && raw.trim() === '') return null;
  const n = Number(raw);
  return Number.isInteger(n) && n >= 0 && n <= 63 ? n : null;
}

export function normalizeOnuId(onu) {
  if (onu === null || onu === undefined) return null;
  if (typeof onu === 'number' || typeof onu === 'string') return parseStrictOnuId(onu);
  if (typeof onu !== 'object') return null;
  return parseStrictOnuId(onu.onu_id ?? onu['编号']);
}

export function onuIdOf(onu, node = null) {
  const fromOnu = normalizeOnuId(onu);
  if (fromOnu !== null) return fromOnu;
  return normalizeOnuId(node);
}

function normModelKey(s) {
  return String(s || '').toLowerCase().replace(/[^a-z0-9]/g, '');
}

function isFttrNode(node) {
  if (!node || typeof node !== 'object') return false;
  const bh = String(node.backhaul_type || node.backhaul || '').toLowerCase();
  const proto = String(node.proto_id || node.protocol || '').toLowerCase();
  const bp = String(node.backhaul_port || '').toLowerCase();
  return bh === 'fttr' || bh.includes('光') || proto === 'zte_oem' || bp.startsWith('fttr') || node.fttr_matched === true;
}

export function matchOnuWithConfidence(node, onus) {
  if (!node || !Array.isArray(onus) || !onus.length) {
    return { match: null, confidence: 'none', reason: '' };
  }
  const nOnuId = normalizeOnuId(node);
  if (nOnuId !== null) {
    const byId = onus.find((o) => normalizeOnuId(o) === nOnuId);
    if (byId) return { match: byId, confidence: 'verified', reason: 'onu_id' };
  }
  const nodeSns = [nSn(node.gpon_sn), nSn(node.serial_number), nSn(node.sn)].filter(Boolean);
  if (nodeSns.length) {
    const byExactSn = onus.find((o) => {
      const osn = nSn(o.sn || o['序列号'] || o.serial);
      return Boolean(osn && nodeSns.includes(osn));
    });
    if (byExactSn) return { match: byExactSn, confidence: 'verified', reason: 'sn' };
  }
  const al = nMac(macOf(node));
  if (al && MAC_RE.test(al)) {
    const byMac = onus.find((o) => {
      const om = nMac(o.al_mac || o.mac);
      return Boolean(om && om === al);
    });
    if (byMac) return { match: byMac, confidence: 'verified', reason: 'mac' };
  }
  if (!isFttrNode(node)) {
    return { match: null, confidence: 'none', reason: '' };
  }
  if (nodeSns.length) {
    const byPartialSn = onus.find((o) => {
      const osn = nSn(o.sn || o['序列号'] || o.serial);
      return Boolean(osn && nodeSns.some((s) => s.length >= 8 && osn.length >= 8 && (s.endsWith(osn) || osn.endsWith(s))));
    });
    if (byPartialSn) return { match: byPartialSn, confidence: 'candidate', reason: 'partial_sn' };
  }
  const mk = normModelKey(node.model);
  if (mk) {
    const sameMdl = onus.filter((o) => normModelKey(o.model) === mk);
    if (sameMdl.length === 1) return { match: sameMdl[0], confidence: 'candidate', reason: 'model' };
  }
  const onlineOnus = onus.filter((o) => o?.online === true && !o?.blocked);
  if (onlineOnus.length === 1 && node.online === true) {
    return { match: onlineOnus[0], confidence: 'candidate', reason: 'single_online' };
  }
  if (onus.length === 1) {
    return { match: onus[0], confidence: 'candidate', reason: 'single_onu' };
  }
  return { match: null, confidence: 'none', reason: '' };
}

export function matchNodeWithConfidence(onu, nodes) {
  if (!onu || !Array.isArray(nodes) || !nodes.length) {
    return { match: null, confidence: 'none', reason: '' };
  }
  const oid = normalizeOnuId(onu);
  const osn = nSn(onu.sn || onu['序列号'] || onu.serial);
  const omac = nMac(onu.al_mac || onu.mac);
  const subs = nodes.filter(
    (n) => !/^(controller|master)$/i.test(String(n?.role || ''))
      && String(n?.backhaul_type || n?.backhaul || '').toLowerCase() !== 'root'
  );

  if (oid !== null) {
    const byId = subs.find((n) => normalizeOnuId(n) === oid);
    if (byId) return { match: byId, confidence: 'verified', reason: 'onu_id' };
  }
  if (osn) {
    const byExactSn = subs.find((n) => {
      const sns = [nSn(n.gpon_sn), nSn(n.serial_number), nSn(n.sn)].filter(Boolean);
      return sns.includes(osn);
    });
    if (byExactSn) return { match: byExactSn, confidence: 'verified', reason: 'sn' };
  }
  if (omac && MAC_RE.test(omac)) {
    const byMac = subs.find((n) => nMac(macOf(n)) === omac);
    if (byMac) return { match: byMac, confidence: 'verified', reason: 'mac' };
  }

  const fttrSubs = subs.filter(isFttrNode);
  if (osn && osn.length >= 8) {
    const byPartialSn = fttrSubs.find((n) => {
      const sns = [nSn(n.gpon_sn), nSn(n.serial_number), nSn(n.sn)].filter((s) => s.length >= 8);
      return sns.some((s) => s.endsWith(osn) || osn.endsWith(s));
    });
    if (byPartialSn) return { match: byPartialSn, confidence: 'candidate', reason: 'partial_sn' };
  }
  const mk = normModelKey(onu.model);
  if (mk) {
    const byMdl = fttrSubs.filter((n) => normModelKey(n.model) === mk);
    if (byMdl.length === 1) return { match: byMdl[0], confidence: 'candidate', reason: 'model' };
  }
  if (fttrSubs.length === 1) return { match: fttrSubs[0], confidence: 'candidate', reason: 'single_node' };
  return { match: null, confidence: 'none', reason: '' };
}

export function matchOnuForNode(node, onus) {
  return matchOnuWithConfidence(node, onus).match;
}

export function matchNodeForOnu(onu, nodes) {
  return matchNodeWithConfidence(onu, nodes).match;
}

export function normalizeOemCapabilities(oemData, onu, node) {
  const hasOem = Boolean(oemData && typeof oemData === 'object');
  const rawLed = oemData?.led && typeof oemData.led === 'object' ? oemData.led : null;
  const rawPoe = oemData?.poe && typeof oemData.poe === 'object' ? oemData.poe : null;
  const rawIptv = oemData?.iptv && typeof oemData.iptv === 'object' ? oemData.iptv : null;

  const nodeLedCap = typeof node?.capabilities?.led === 'boolean' ? node.capabilities.led : null;
  const ledStatus = rawLed && typeof rawLed.supported === 'boolean'
    ? (rawLed.supported ? 'supported' : 'unsupported')
    : nodeLedCap === true
      ? 'supported'
      : nodeLedCap === false
        ? 'unsupported'
        : 'unknown';
  const ledSupported = ledStatus === 'supported';
  const ledTransport = rawLed?.transport || (nodeLedCap === true ? 'easymesh_1905' : 'none');
  const ledEnabled = typeof rawLed?.enabled === 'boolean'
    ? rawLed.enabled
    : (typeof node?.led_on === 'boolean' ? node.led_on : null);
  const ledReason = String(
    rawLed?.reason
    || (ledStatus === 'unknown'
      ? '暂未采集到该从光猫的指示灯远程控制能力，系统将自动同步'
      : !ledSupported
        ? '该从光猫未关联支持指示灯远程控制的组网节点，暂不支持面板灯开关'
        : '')
  );

  const poePorts = Array.isArray(rawPoe?.ports)
    ? rawPoe.ports
    : (Array.isArray(onu?.poe_ports) ? onu.poe_ports : []);
  const poeStatus = rawPoe && typeof rawPoe.supported === 'boolean'
    ? (rawPoe.supported && poePorts.length > 0 ? 'supported' : 'unsupported')
    : poePorts.length > 0
      ? 'supported'
      : 'unknown';
  const poeSupported = poeStatus === 'supported';
  const poeReason = String(
    rawPoe?.reason
    || (poeStatus === 'unknown'
      ? '当前从光猫为非 PoE 型号或暂未上报供电能力，不支持网口对外供电控制'
      : !poeSupported
        ? '当前从光猫为非 PoE 型号，不支持网口对外供电控制'
        : '')
  );
  const totalPowerMw = rawPoe?.total_power_mw != null && Number.isFinite(Number(rawPoe.total_power_mw))
    ? Number(rawPoe.total_power_mw)
    : poePorts.reduce((acc, p) => acc + (Number.isFinite(Number(p?.current_power_mw)) ? Number(p.current_power_mw) : 0), 0);

  const fallbackBindings = Array.isArray(onu?.unis)
    ? onu.unis
        .filter((u) => Number(u?.vlan_id) > 0)
        .map((u, idx) => ({
          port: Number(u.port ?? idx + 1),
          enabled: true,
          vlan_id: Number(u.vlan_id),
          multicast_vlan: null,
        }))
    : [];
  const iptvBindings = Array.isArray(rawIptv?.bindings) ? rawIptv.bindings : fallbackBindings;
  const iptvStatus = rawIptv && typeof rawIptv.supported === 'boolean'
    ? (rawIptv.supported ? 'supported' : 'unsupported')
    : (Array.isArray(onu?.unis) && onu.unis.length > 0) || iptvBindings.length > 0
      ? 'supported'
      : 'unknown';

  return {
    loaded: hasOem,
    led: {
      supported: ledSupported,
      status: ledStatus,
      transport: String(ledTransport || 'none'),
      enabled: ledEnabled,
      al_mac: String(rawLed?.al_mac || node?.al_mac || node?.mac || ''),
      reason: ledReason,
    },
    poe: {
      supported: poeSupported,
      status: poeStatus,
      me_class: Number(rawPoe?.me_class || 349),
      reason: poeReason,
      total_power_mw: poeSupported ? totalPowerMw : null,
      ports: poePorts,
    },
    iptv: {
      supported: iptvStatus !== 'unsupported',
      status: iptvStatus,
      bindings: iptvBindings,
    },
  };
}
