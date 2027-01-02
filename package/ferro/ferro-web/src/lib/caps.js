// SPDX-License-Identifier: GPL-2.0-only
// Vendor-neutral hardware capability selectors (zero view imports, backward-compatible defaults).

const normStr = (v) => String(v ?? '').trim().toLowerCase();

export function hasPon(caps) {
  return caps?.has_pon !== false;
}

export function hasFttr(caps) {
  return caps?.has_fttr !== false && caps?.fttr !== false;
}

export function hasWifi(caps) {
  return caps?.has_wifi !== false;
}

export function hasMlo(caps) {
  if (!hasWifi(caps)) return false;
  if (typeof caps?.wifi_mlo_supported === 'boolean') return caps.wifi_mlo_supported;
  return true;
}

export function offloadKind(caps) {
  const raw = normStr(caps?.npu_backend);
  if (raw) return raw;
  if (caps?.has_npu === false) return 'software_flowtable';
  const soc = normStr(caps?.soc_family);
  if (soc && !/^zx279/i.test(soc)) return 'software_flowtable';
  return 'zx279133';
}

export function hasNpu(caps) {
  if (typeof caps?.has_npu === 'boolean') return caps.has_npu;
  const kind = offloadKind(caps);
  return kind !== 'none' && kind !== 'software_flowtable';
}

export function isZxNpu(caps) {
  return hasNpu(caps) && offloadKind(caps) === 'zx279133';
}

export function hasHwOffload(caps) {
  if (typeof caps?.has_hw_offload === 'boolean') return caps.has_hw_offload;
  return hasNpu(caps);
}

export function hasFlowOffload(caps) {
  if (typeof caps?.has_flow_offload === 'boolean') return caps.has_flow_offload;
  return offloadKind(caps) !== 'none';
}

export function cryptoKind(caps) {
  const raw = normStr(caps?.crypto_backend);
  if (raw) return raw;
  if (caps?.has_bttl_sec === false) return 'software';
  return isZxNpu(caps) ? 'bttl_sec' : 'software';
}

export function hasBttlSec(caps) {
  if (typeof caps?.has_bttl_sec === 'boolean') return caps.has_bttl_sec;
  return cryptoKind(caps) === 'bttl_sec';
}

export function hasHwCrypto(caps) {
  if (typeof caps?.has_hw_crypto === 'boolean') return caps.has_hw_crypto;
  return cryptoKind(caps) !== 'software';
}

export function hasHwRateSlots(caps) {
  if (typeof caps?.has_hw_rate_limit === 'boolean') return caps.has_hw_rate_limit;
  if (typeof caps?.hw_rate_slots_max === 'number') return caps.hw_rate_slots_max > 0;
  return isZxNpu(caps);
}

export function resolveDomainTitle(domain, caps) {
  if (!domain) return '';
  if (domain.key === 'wan' && caps?.has_pon === false) return '宽带与上联';
  return domain.title || '';
}
