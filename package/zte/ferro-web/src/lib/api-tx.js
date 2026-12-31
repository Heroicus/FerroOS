// SPDX-License-Identifier: GPL-2.0-only
// Multi-domain transaction payload normalizer, redirect sanitizer & ApiError model.

const DEFAULT_TX_TIMEOUT_S = 90;
const TX_PENDING_PHASES = new Set(['pending', 'pending_confirm', 'applied']);
export const TX_FAILED_PHASES = new Set(['reload_failed', 'rollback_failed']);
export const TX_EXPLICIT_TERMINAL_PHASES = new Set([
  'confirmed',
  'rolled_back',
  'reverted',
  'rollback_failed',
  'reload_failed',
]);
export const TX_TERMINAL_PHASES = new Set([
  ...TX_EXPLICIT_TERMINAL_PHASES,
  'idle',
  'expired',
]);
const SAFE_HTTP_PREFIX = ['http', '://'].join('');
const SAFE_HTTPS_PREFIX = ['https', '://'].join('');

export const TX_DOMAIN_LABELS = Object.freeze({
  network_core: '网络配置',
  network: '网络配置',
  wireless_core: '无线配置',
  wireless: '无线配置',
  firewall_core: '防火墙配置',
  firewall: '防火墙配置',
  dhcp_dns_core: 'DHCP/DNS 配置',
  dhcp_dns: 'DHCP/DNS 配置',
  pon_uplink: '光口配置',
  pon: '光口配置',
  multiwan_routing: '多线路由配置',
  multiwan: '多线路由配置',
  proxy: '透明代理配置',
  ipsec_gw: 'IPsec 网关配置',
  system_access: '管理访问配置',
  vpn: 'VPN 配置',
  portal: '认证门户配置',
});

function parseFiniteSec(val) {
  if (val === null || val === undefined || val === '') return null;
  const n = Number(val);
  return Number.isFinite(n) ? Math.max(0, Math.round(n)) : null;
}

function isValidIpv4Literal(host) {
  const parts = String(host || '').split('.');
  if (parts.length !== 4) return false;
  for (const part of parts) {
    if (!/^(?:0|[1-9]\d{0,2})$/.test(part)) return false;
    const n = Number(part);
    if (n < 0 || n > 255) return false;
  }
  return true;
}

function isAllowedRedirectHost(hostname) {
  const host = String(hostname || '').trim().toLowerCase();
  if (!host || host.startsWith('.')) return false;
  const curHost = String(globalThis.location?.hostname || '').trim().toLowerCase();
  if (curHost && host === curHost) return true;
  if (isValidIpv4Literal(host)) return true;
  if (host.startsWith('[') && host.endsWith(']') && host.length > 2) return true;
  if (
    host === 'localhost'
    || (host.endsWith('.lan') && host.length > 4)
    || (host.endsWith('.local') && host.length > 6)
  ) {
    return true;
  }
  return false;
}

export function sanitizeRedirectUrl(raw) {
  if (raw === null || raw === undefined) return null;
  const s = String(raw).trim();
  if (!s || /[\s\\\x00-\x1f\x7f]/.test(s)) return null;
  if (s.startsWith('#') || (s.startsWith('/') && !s.startsWith('//') && !s.startsWith('/\\'))) {
    return s;
  }
  const lo = s.toLowerCase();
  if (!lo.startsWith(SAFE_HTTP_PREFIX) && !lo.startsWith(SAFE_HTTPS_PREFIX)) {
    return null;
  }
  let u;
  try {
    u = new URL(s);
  } catch (_) {
    return null;
  }
  if ((u.protocol !== 'http:' && u.protocol !== 'https:') || u.username || u.password) {
    return null;
  }
  if (!isAllowedRedirectHost(u.hostname)) {
    return null;
  }
  return u.href;
}

function collectTxDomains(nested, raw) {
  const out = [];
  const seen = new Set();
  const push = (val) => {
    if (Array.isArray(val)) {
      for (const item of val) push(item);
      return;
    }
    const s = String(val || '').trim().toLowerCase();
    if (!s || seen.has(s)) return;
    seen.add(s);
    out.push(s);
  };
  push(nested?.domains);
  push(nested?.domain);
  push(nested?.affected_domains);
  push(raw?.domains);
  push(raw?.domain);
  push(raw?.affected_domains);
  return out;
}

export function formatTxDomains(tx) {
  if (!tx || typeof tx !== 'object') return '';
  const domains = collectTxDomains(tx.tx && typeof tx.tx === 'object' ? tx.tx : null, tx);
  if (!domains.length) return '';
  const labels = [];
  const seen = new Set();
  for (const d of domains) {
    const lbl = Object.hasOwn(TX_DOMAIN_LABELS, d) ? TX_DOMAIN_LABELS[d] : d;
    if (lbl && !seen.has(lbl)) {
      seen.add(lbl);
      labels.push(lbl);
    }
  }
  return labels.join('、');
}

export function normalizeTxPayload(raw) {
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) return null;
  const nested = raw.tx && typeof raw.tx === 'object' && !Array.isArray(raw.tx) ? raw.tx : null;

  const firstStr = (...vals) => {
    for (const v of vals) {
      const s = String(v ?? '').trim();
      if (s) return s;
    }
    return '';
  };

  const txId = firstStr(nested?.tx_id, nested?.id, nested?.net_tx_id, raw.tx_id, raw.net_tx_id);
  const txKind = firstStr(nested?.tx_kind, nested?.kind, raw.tx_kind);
  const rawPhase = firstStr(nested?.phase, raw.phase).toLowerCase();
  const rawState = firstStr(nested?.state, raw.state).toLowerCase();
  const rawStatus = firstStr(nested?.status, raw.status).toLowerCase();
  const confirmReq = Boolean(
    nested?.confirm_required === true
    || nested?.confirmation_required === true
    || raw.confirm_required === true
    || raw.confirmation_required === true
  );
  const confirmDisabled = nested?.confirm_required === false || raw.confirm_required === false;
  const confirmedFlag = nested?.confirmed === true || raw.confirmed === true;
  const rolledBackFlag = nested?.rolled_back === true || raw.rolled_back === true;
  const pendingFlag = nested ? nested.pending === true : raw.pending === true;

  const hasNonTxOpOnly = !nested && !txId && !txKind && !confirmReq
    && (Boolean(raw.operation_id) || Object.hasOwn(raw, 'pending_count'));

  const failedPhase = TX_FAILED_PHASES.has(rawPhase)
    ? rawPhase
    : TX_FAILED_PHASES.has(rawState)
      ? rawState
      : TX_FAILED_PHASES.has(rawStatus)
        ? rawStatus
        : '';

  const terminalPhase = !failedPhase
    ? (TX_TERMINAL_PHASES.has(rawPhase)
      ? rawPhase
      : TX_TERMINAL_PHASES.has(rawState)
        ? rawState
        : TX_TERMINAL_PHASES.has(rawStatus)
          ? rawStatus
          : rolledBackFlag
            ? 'rolled_back'
            : confirmedFlag
              ? 'confirmed'
              : '')
    : '';

  const pending = Boolean(
    !failedPhase
    && !terminalPhase
    && !hasNonTxOpOnly
    && (
      confirmReq
      || TX_PENDING_PHASES.has(rawPhase)
      || TX_PENDING_PHASES.has(rawState)
      || TX_PENDING_PHASES.has(rawStatus)
      || pendingFlag
      || (
        Boolean(txId)
        && !confirmDisabled
        && !confirmedFlag
        && !rolledBackFlag
        && !rawPhase
        && !rawState
        && !rawStatus
        && nested?.pending !== false
        && raw.pending !== false
      )
    )
  );

  if (!failedPhase && !terminalPhase && !pending) return null;

  const remCandidates = [
    nested?.deadline_remaining_s,
    nested?.remaining_secs,
    nested?.remaining_sec,
    nested?.confirm_timeout_s,
    nested?.rollback_timeout_s,
    nested?.timeout_s,
    raw.deadline_remaining_s,
    raw.remaining_secs,
    raw.remaining_sec,
    raw.confirm_timeout_s,
    raw.rollback_timeout_s,
    raw.timeout_s,
  ];
  let rem = null;
  for (const c of remCandidates) {
    const parsedSec = parseFiniteSec(c);
    if (parsedSec !== null) {
      rem = parsedSec;
      break;
    }
  }
  const deadlineSec = parseFiniteSec(nested?.deadline_sec ?? raw.deadline_sec) ?? 0;
  if (rem === null && pending && deadlineSec > 1_000_000_000) {
    rem = Math.max(0, Math.round(deadlineSec - Date.now() / 1000));
  }
  const finalRem = pending ? (rem !== null ? rem : DEFAULT_TX_TIMEOUT_S) : 0;

  const domains = collectTxDomains(nested, raw);
  const rawRedirect = nested && Object.hasOwn(nested, 'redirect_url')
    ? nested.redirect_url
    : raw.redirect_url;
  const redirectUrl = sanitizeRedirectUrl(rawRedirect);
  const detail = firstStr(
    nested?.detail,
    raw.detail,
    nested?.message,
    nested?.error,
    failedPhase ? raw.message : '',
    failedPhase ? raw.error : ''
  );

  const base = nested ? { ...nested } : { ...raw };
  if (nested) {
    for (const metaKey of ['head_gen', 'pending_gen', 'generation', 'head_generation', 'drift_detected', 'head_valid', 'txguard_state']) {
      if (base[metaKey] === undefined && raw[metaKey] !== undefined) base[metaKey] = raw[metaKey];
    }
  }

  const finalPhase = failedPhase
    || terminalPhase
    || (TX_PENDING_PHASES.has(rawPhase) ? rawPhase : 'pending_confirm');

  return {
    ...base,
    tx_id: txId,
    tx_kind: txKind,
    domains,
    domain: domains[0] || '',
    phase: finalPhase,
    state: failedPhase || terminalPhase || firstStr(nested?.state, raw.state) || 'applied',
    status: failedPhase || terminalPhase || 'pending',
    pending,
    confirm_required: pending,
    deadline_remaining_s: finalRem,
    remaining_secs: finalRem,
    deadline_sec: deadlineSec,
    redirect_url: redirectUrl,
    detail,
  };
}

export function isTxFailed(tx) {
  const n = normalizeTxPayload(tx);
  return Boolean(n && TX_FAILED_PHASES.has(n.phase));
}

export function isTxPending(tx) {
  const n = normalizeTxPayload(tx);
  return Boolean(n && n.pending === true);
}

export function isTxTerminal(tx) {
  const n = normalizeTxPayload(tx);
  return Boolean(n && !n.pending && TX_TERMINAL_PHASES.has(n.phase));
}

export function isTxEndpointPath(url) {
  const pathOnly = String(url || '').split('?')[0];
  return /^\/api\/(?:v2\/|network\/)?tx(?:\/|$)/.test(pathOnly);
}

export class ApiError extends Error {
  constructor(status, code, message, requestId = '', details = null) {
    super(message || code || `HTTP ${status}`);
    this.name = 'ApiError';
    this.status = Number(status || 0);
    this.code = String(code || 'INTERNAL_ERROR');
    this.message = String(message || code || `HTTP ${status}`);
    this.request_id = String(requestId || '');
    this.details = details && typeof details === 'object' ? details : null;
  }

  isSlotExhausted() {
    return this.status === 409 && this.code === 'HARDWARE_SLOTS_EXHAUSTED';
  }

  isReplayReadOnly() {
    return this.status === 409 && this.code === 'REPLAY_READ_ONLY';
  }

  isUnauthorized() {
    return this.status === 401 || this.code === 'UNAUTHORIZED';
  }
}

export function hasForbiddenQueryToken(url) {
  const idx = String(url || '').indexOf('?');
  if (idx < 0) return false;
  const query = url.slice(idx + 1);
  for (const pair of query.split('&')) {
    const key = pair.split('=')[0].toLowerCase();
    if (key === 'token' || key === 'access_token' || key === 'auth' || key === 'session') {
      return true;
    }
  }
  return false;
}
