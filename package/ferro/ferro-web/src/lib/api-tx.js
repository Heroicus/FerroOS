// SPDX-License-Identifier: GPL-2.0-only
// Multi-domain transaction payload normalizer, redirect sanitizer & ApiError model.

const DEFAULT_TX_TIMEOUT_S = 90;
const TX_PENDING_PHASES = new Set(['pending', 'pending_confirm', 'applied']);
const TX_FAILED_PHASES = new Set(['reload_failed', 'rollback_failed']);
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
  if (pending && !nested && Object.hasOwn(base, 'message') && raw.message !== undefined && base.message === raw.message) {
    delete base.message;
  }
  if (nested) {
    for (const metaKey of [
      'head_gen', 'pending_gen', 'generation', 'head_generation', 'drift_detected', 'head_valid', 'txguard_state',
      'summary', 'reason', 'label', 'action', 'files', 'changed_keys', 'changes', 'message',
    ]) {
      if (pending && metaKey === 'message') continue;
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

const TX_ACTION_LABELS = Object.freeze({
  save_mlo_unified: '修改 Wi-Fi 7 MLO 统一无线配置',
  save_band: '修改无线射频与主热点参数',
  set_mlo: '切换 Wi-Fi 7 MLO 双频融合模式',
  set_mru: '切换 5 GHz 宽频抗干扰 (MRU)',
  switch_bands: '切换无线频段开关',
  edit_lan: '修改局域网网关配置',
  save_settings: '修改系统管理访问策略',
  apply_vlan: '修改物理网口 VLAN 矩阵',
  save: '保存配置更改',
});

const TX_FILE_LABELS = Object.freeze({
  wireless: '无线配置 (wireless)',
  network: '网络接口配置 (network)',
  firewall: '防火墙配置 (firewall)',
  dhcp: 'DHCP/DNS 配置 (dhcp)',
  uhttpd: 'Web 管理服务 (uhttpd)',
  dropbear: 'SSH 访问服务 (dropbear)',
  mwan3: '多线路由配置 (mwan3)',
  system: '系统基础配置 (system)',
  ipsec: 'IPsec 网关配置 (ipsec)',
  ipsec_gw: 'IPsec 网关配置 (ipsec_gw)',
  'sqm-npu': 'NPU 流控配置 (sqm-npu)',
  zmesh: 'ZMesh 组网配置 (zmesh)',
});

const TX_SENSITIVE_KEY_RE = /(?:pass|pwd|secret|token|psk|auth|cookie|csrf|private|key$|密码|密钥|口令|令牌|私钥)/i;

export function extractTxChangedKeys(body) {
  if (!body || typeof body !== 'object' || Array.isArray(body)) return [];
  const keys = [];
  const seen = new Set();
  const pushKey = (rawKey) => {
    const k = safeText(rawKey, 48);
    if (!k) return;
    if (k.toLowerCase() === 'action' || TX_SENSITIVE_KEY_RE.test(k)) return;
    if (!seen.has(k)) {
      seen.add(k);
      keys.push(k);
    }
  };
  for (const [k, v] of Object.entries(body)) {
    if (v === undefined || v === null || v === '') continue;
    if (k === 'ssid_patch' && v && typeof v === 'object' && !Array.isArray(v)) {
      for (const sk of Object.keys(v)) pushKey(sk);
      continue;
    }
    pushKey(k);
  }
  return keys;
}

function safeText(v, maxLen = 96) {
  const s = String(v ?? '').trim();
  if (!s) return '';
  return s.length > maxLen ? `${s.slice(0, maxLen)}…` : s;
}

function formatConfigFileLabel(rawFile) {
  const s = String(rawFile || '').trim();
  if (!s) return '';
  const base = s.split('/').filter(Boolean).pop() || s;
  const key = base.toLowerCase();
  return Object.hasOwn(TX_FILE_LABELS, key) ? TX_FILE_LABELS[key] : base;
}

export function describeTxMutation(pathOnly, body) {
  const p = String(pathOnly || '').split('?')[0].toLowerCase();
  const b = body && typeof body === 'object' && !Array.isArray(body) ? body : {};
  const act = String(b.action || '').trim().toLowerCase();

  if (p === '/api/wireless/radios') {
    if (act === 'save_mlo_unified') {
      const ssid = safeText(b.ssid, 32);
      return ssid ? `修改 Wi-Fi 7 MLO 统一无线配置（SSID：${ssid}）` : '修改 Wi-Fi 7 MLO 统一无线配置';
    }
    if (act === 'save_band') {
      const bandLabel = String(b.band || '').toLowerCase() === '5g' || b.name === 'radio1' ? '5 GHz' : '2.4 GHz';
      const parts = [
        b.channel ? `信道 ${safeText(b.channel, 12)}` : '',
        b.htmode ? safeText(b.htmode, 16) : '',
        b.ssid ? `SSID：${safeText(b.ssid, 32)}` : '',
      ].filter(Boolean);
      return parts.length ? `修改 ${bandLabel} 射频配置（${parts.join(' · ')}）` : `修改 ${bandLabel} 射频与无线配置`;
    }
    if (act === 'set_mlo') return `${b.enabled || b.mlo ? '开启' : '关闭'} Wi-Fi 7 MLO 双频融合`;
    return '修改无线射频与热点配置';
  }
  if (p === '/api/wireless/mesh') {
    if (act === 'switch_bands') return '调整全屋 Mesh 无线频段开关';
    return '修改无线组网配置';
  }
  if (p === '/api/security/access') {
    const parts = [];
    if (typeof b.redirect_https === 'boolean') parts.push(b.redirect_https ? '启用强制 HTTPS' : '关闭强制 HTTPS');
    if (b.port) parts.push(`SSH 端口 ${safeText(b.port, 8)}`);
    return parts.length ? `修改管理访问策略（${parts.join(' · ')}）` : '修改 SSH 与 Web 管理访问策略';
  }
  if (p === '/api/security/firewall') return '修改防火墙区域与安全规则';
  if (p === '/api/security/ipsec-gw') return '修改 IPsec 网关隧道配置';
  if (p === '/api/wan/interfaces') {
    const target = safeText(b.name || b.interface, 24);
    const ip = safeText(b.ipaddr, 40);
    if (target && ip) return `修改网络接口 ${target}（IP：${ip}）`;
    if (target) return `修改网络接口 ${target} 配置`;
    return '修改网络接口配置';
  }
  if (p === '/api/wan/mode') {
    const mode = String(b.mode || '').toLowerCase();
    return mode === 'bridge' ? '切换网关为桥接模式' : mode === 'router' ? '切换网关为路由拨号模式' : '切换网关工作模式';
  }
  if (p === '/api/wan/multiwan') return '修改多线路由与宽带负载均衡策略';
  if (p === '/api/wan/port-vlan') return '修改物理网口 VLAN 划分矩阵';
  if (p === '/api/services/routes' || act === 'edit_lan') {
    const ip = safeText(b.ipaddr, 40);
    return ip ? `修改局域网网关地址为 ${ip}` : '修改局域网网关与路由配置';
  }
  if (p === '/api/services/dhcp') return '修改 DHCP 地址池或静态绑定配置';
  if (p === '/api/system/web-port') {
    const ports = [
      b.http_port ? `HTTP ${safeText(b.http_port, 8)}` : '',
      b.https_port ? `HTTPS ${safeText(b.https_port, 8)}` : '',
    ].filter(Boolean);
    return ports.length ? `修改 Web 管理端口（${ports.join(' / ')}）` : '修改 Web 管理端口配置';
  }
  if (act && Object.hasOwn(TX_ACTION_LABELS, act)) return TX_ACTION_LABELS[act];
  return '';
}

export function formatTxChangeDetails(tx, scopeLabel = '系统配置') {
  const t = tx && typeof tx === 'object' ? tx : {};
  const actionKey = String(t.action || '').trim().toLowerCase();
  const actionText = actionKey && Object.hasOwn(TX_ACTION_LABELS, actionKey)
    ? TX_ACTION_LABELS[actionKey]
    : safeText(t.action, 48);

  const primaryCandidates = [t.summary, t.detail, t.reason, t.label, t.message];
  let summary = '';
  for (const c of primaryCandidates) {
    const s = safeText(c, 180);
    if (s) {
      summary = s;
      break;
    }
  }
  if (!summary && actionText) summary = actionText;
  if (!summary) summary = `已修改「${scopeLabel || '系统配置'}」相关参数，请核对当前网络与管理访问是否正常。`;

  const items = [];
  const pushItem = (line) => {
    const s = safeText(line, 160);
    if (s && s !== summary && !items.includes(s)) items.push(s);
  };

  if (actionText && actionText !== summary && !summary.includes(actionText)) {
    pushItem(`操作类型：${actionText}`);
  }

  if (Array.isArray(t.changes)) {
    for (const ch of t.changes.slice(0, 6)) {
      if (typeof ch === 'string') {
        pushItem(ch);
      } else if (ch && typeof ch === 'object') {
        const k = safeText(ch.label || ch.field || ch.key || ch.name, 40);
        const sensitive = TX_SENSITIVE_KEY_RE.test(k);
        const fromVal = ch.from ?? ch.old ?? ch.before;
        const toVal = ch.to ?? ch.new ?? ch.after ?? ch.value;
        if (k && sensitive) {
          pushItem(`${k}：已更新`);
        } else if (k && fromVal !== undefined && toVal !== undefined && String(fromVal) !== '') {
          pushItem(`${k}：${safeText(fromVal, 40)} → ${safeText(toVal, 40)}`);
        } else if (k && toVal !== undefined && String(toVal) !== '') {
          pushItem(`${k}：${safeText(toVal, 48)}`);
        } else if (ch.summary || ch.detail || ch.message) {
          pushItem(ch.summary || ch.detail || ch.message);
        } else if (k) {
          pushItem(k);
        }
      }
    }
    if (t.changes.length > 6) pushItem(`其余 ${t.changes.length - 6} 项变更已一并应用`);
  } else if (t.changes && typeof t.changes === 'object') {
    const entries = Object.entries(t.changes);
    for (const [k, v] of entries.slice(0, 6)) {
      const label = safeText(k, 40);
      if (!label) continue;
      if (TX_SENSITIVE_KEY_RE.test(label)) pushItem(`${label}：已更新`);
      else if (v && typeof v === 'object' && ('from' in v || 'old' in v || 'to' in v || 'new' in v)) {
        const fromV = v.from ?? v.old;
        const toV = v.to ?? v.new ?? v.value;
        pushItem(fromV !== undefined ? `${label}：${safeText(fromV, 36)} → ${safeText(toV, 36)}` : `${label}：${safeText(toV, 44)}`);
      } else {
        pushItem(`${label}：${safeText(v, 48)}`);
      }
    }
    if (entries.length > 6) pushItem(`其余 ${entries.length - 6} 项变更已一并应用`);
  }

  if (Array.isArray(t.changed_keys) && t.changed_keys.length) {
    const keys = t.changed_keys.map((k) => safeText(k, 48)).filter(Boolean);
    if (keys.length) {
      const head = keys.slice(0, 5).join('、');
      pushItem(`变更项：${head}${keys.length > 5 ? ` 等 ${keys.length} 项` : ''}`);
    }
  }

  if (Array.isArray(t.files) && t.files.length) {
    const files = [...new Set(t.files.map(formatConfigFileLabel).filter(Boolean))];
    if (files.length) {
      const head = files.slice(0, 4).join('、');
      pushItem(`涉及配置：${head}${files.length > 4 ? ` 等 ${files.length} 个文件` : ''}`);
    }
  }

  if (t.redirect_url) {
    pushItem(`新管理地址：${safeText(t.redirect_url, 120)}`);
  }

  return { summary, items };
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
