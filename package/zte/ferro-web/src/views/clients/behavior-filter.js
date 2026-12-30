// SPDX-License-Identifier: GPL-2.0-only
// FerroOS OEM Parity Track 8 — Behavior Control Panel
// URL/Domain Filter + MAC Access Control + IP 5-Tuple Filter + Max Client Limit

import {
  h,
  clearEl,
  renderAlert,
  renderBadge,
  renderButton,
  renderCard,
  renderDataTable,
  renderField,
  renderSelect,
  renderSwitchRow,
  renderTabs,
} from '../../lib/ui-kit.js';

const MAX_DOMAINS = 128;
const MAX_MACS = 128;
const MAX_TUPLE_RULES = 64;
const LIMIT_PRESETS = [16, 32, 64, 100, 150];
const MAC_COLON_RE = /^([0-9A-F]{2}:){5}[0-9A-F]{2}$/;
const MAC_DASH_RE = /^([0-9A-F]{2}-){5}[0-9A-F]{2}$/;
const IPV4_RE = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/;

const arr = (v) => (Array.isArray(v) ? v : []);
const isReplay = (ctx) => Boolean(ctx?.api?.isReplayMode?.() || ctx?.store?.getState?.()?.viewMode === 'replay');
const errMsg = (e) => (!e ? '未知错误' : `${e.message || e.code || String(e)}${e.request_id ? ` [${e.request_id}]` : ''}`);
const el = (tag, cls, ...ch) => h(tag, cls ? { class: cls } : null, ...ch);
const mkInput = (val, dis, placeholder = '', extra = {}) => {
  const node = h('input', { class: 'input mono', placeholder, disabled: dis, ...extra, value: String(val ?? '') });
  node.value = String(val ?? '');
  return node;
};
const mkSwitch = (checked, dis, onChange) => h('input', {
  type: 'checkbox',
  class: 'apple-switch',
  role: 'switch',
  checked: Boolean(checked),
  disabled: Boolean(dis),
  ...(onChange ? { onChange } : {}),
});
const head = (title, badge, right) => el('div', 'spread', el('div', 'row', el('h3', 0, title), badge), right || null);
const setNotice = (box, tone, title, body) => {
  clearEl(box);
  if (title || body) box.appendChild(renderAlert(tone, title, body));
};

export function sanitizeDomainInput(raw) {
  const s = String(raw ?? '').trim();
  if (!s) return { error: '域名不能为空' };
  if (/[\x00-\x1f\x7f\s;|`$'"\\<>\{\}@\[\]]/.test(s) || s.includes('..')) {
    return { error: `域名包含非法字符：${s}` };
  }
  let rest = s;
  const schemeIdx = rest.indexOf('://');
  if (schemeIdx >= 0) {
    const scheme = rest.slice(0, schemeIdx).toLowerCase();
    if (scheme !== 'http' && scheme !== 'https') {
      return { error: `仅支持 http/https 或纯域名：${s}` };
    }
    rest = rest.slice(schemeIdx + 3);
  }
  const authority = rest.split(/[/?#]/)[0] || '';
  if (!authority) return { error: `无效域名：${s}` };
  let host = authority;
  const colonIdx = authority.indexOf(':');
  if (colonIdx >= 0) {
    const portStr = authority.slice(colonIdx + 1);
    if (!/^\d+$/.test(portStr) || +portStr < 1 || +portStr > 65535) {
      return { error: `端口无效：${s}` };
    }
    host = authority.slice(0, colonIdx);
  }
  host = host.replace(/^\*\./, '').replace(/\.$/, '').toLowerCase();
  if (host.length < 3 || host.length > 253 || !host.includes('.') || host.startsWith('.') || host.endsWith('.')) {
    return { error: `域名格式无效：${s}` };
  }
  if (IPV4_RE.test(host)) return { error: `不接受纯 IP 地址：${s}` };
  const labels = host.split('.');
  for (const label of labels) {
    if (!label || label.length > 63 || !/^[a-z0-9](?:[a-z0-9-]*[a-z0-9])?$/.test(label)) {
      return { error: `域名标签无效：${s}` };
    }
  }
  const tld = labels[labels.length - 1];
  if (tld.length < 2 || !/[a-z]/.test(tld)) return { error: `无效顶级域名：${s}` };
  return { domain: host };
}

export function normalizeMacInput(raw) {
  const s = String(raw ?? '').trim().toUpperCase();
  if (!MAC_COLON_RE.test(s) && !MAC_DASH_RE.test(s)) {
    return { error: `无效 MAC 地址：${raw}` };
  }
  const norm = s.replace(/-/g, ':');
  if (norm === '00:00:00:00:00:00' || norm === 'FF:FF:FF:FF:FF:FF') {
    return { error: `不允许全零或广播 MAC：${norm}` };
  }
  const firstOctet = parseInt(norm.slice(0, 2), 16);
  if ((firstOctet & 1) !== 0) {
    return { error: `不允许组播 MAC：${norm}` };
  }
  return { mac: norm };
}

function validateIpOrCidr(raw, label) {
  const s = String(raw ?? '').trim();
  if (!s) return { value: '', family: null };
  const parts = s.split('/');
  if (parts.length > 2) return { error: `${label} 格式无效` };
  const ip = parts[0];
  const pfx = parts.length === 2 ? parts[1] : null;
  const m4 = ip.match(IPV4_RE);
  if (m4 && m4.slice(1).every((x) => +x <= 255)) {
    if (pfx !== null && (!/^\d+$/.test(pfx) || +pfx > 32)) {
      return { error: `${label} IPv4 掩码须在 0-32` };
    }
    return { value: s, family: 'v4' };
  }
  if (ip.includes(':') && /^[0-9a-fA-F:]+$/.test(ip) && !ip.includes(':::') && !/::.*::/.test(ip)) {
    if (pfx !== null && (!/^\d+$/.test(pfx) || +pfx > 128)) {
      return { error: `${label} IPv6 掩码须在 0-128` };
    }
    return { value: s, family: 'v6' };
  }
  return { error: `${label} 地址无效` };
}

export function validateTupleRuleInput(rule) {
  const name = String(rule?.name ?? '').trim();
  if (name.length > 64) return { error: '规则名称不能超过 64 字符' };
  const src = validateIpOrCidr(rule?.src_ip, '源 IP');
  if (src.error) return src;
  const dst = validateIpOrCidr(rule?.dst_ip, '目的 IP');
  if (dst.error) return dst;
  if (src.family && dst.family && src.family !== dst.family) {
    return { error: '源 IP 与目的 IP 不能混用 IPv4 和 IPv6' };
  }
  const proto = String(rule?.proto ?? 'any').trim().toLowerCase();
  if (!['any', 'tcp', 'udp', 'icmp'].includes(proto)) return { error: '无效协议类型' };
  const port = String(rule?.dst_port ?? '').trim();
  if (port) {
    if (proto === 'icmp') return { error: 'ICMP 协议不支持指定目的端口' };
    if (port.includes('-')) {
      const [loS, hiS, extra] = port.split('-');
      if (extra !== undefined || !/^\d+$/.test(loS) || !/^\d+$/.test(hiS)) {
        return { error: '端口范围格式无效（示例：8000-8080）' };
      }
      const lo = +loS, hi = +hiS;
      if (!(lo >= 1 && hi <= 65535 && lo < hi)) {
        return { error: '端口范围须满足 1 <= 起始 < 结束 <= 65535' };
      }
    } else if (!/^\d+$/.test(port) || +port < 1 || +port > 65535) {
      return { error: '端口须为 1-65535 整数或范围' };
    }
  }
  const action = String(rule?.action ?? 'drop').trim().toLowerCase();
  if (action !== 'drop' && action !== 'accept') return { error: '动作仅支持 drop 或 accept' };
  if (!src.value && !dst.value && proto === 'any' && !port) {
    return { error: '至少需指定源 IP、目的 IP、协议或目的端口之一' };
  }
  return {
    rule: {
      ...(rule?.id ? { id: String(rule.id) } : {}),
      name,
      enabled: rule?.enabled !== false,
      src_ip: src.value,
      dst_ip: dst.value,
      proto,
      dst_port: port,
      action,
    },
  };
}

function defaultState() {
  return {
    url_filter: { enabled: false, mode: 'blacklist', domains: [], max_domains: MAX_DOMAINS, exempt_domains: [] },
    mac_filter: { enabled: false, mode: 'blacklist', macs: [], max_macs: MAX_MACS },
    tuple_rules: [],
    max_tuple_rules: MAX_TUPLE_RULES,
    client_limit: {
      enabled: false,
      max_clients: 150,
      effective_limit: 150,
      dhcp_start: 100,
      dhcp_limit: 150,
      max_available: 154,
      clamped: false,
    },
    runtime: {
      nft_active: false,
      dnsmasq_active: false,
      anti_lockout_forward_only: true,
    },
  };
}

function clientsSignature(clients) {
  return arr(clients)
    .map((c) => `${String(c?.mac || '').toUpperCase()}:${c?.online !== false ? 1 : 0}:${c?.ip || ''}:${c?.display_name || c?.hostname || ''}`)
    .join('|');
}

export function createBehaviorFilterPanel(ctx, initialClients = [], opts = {}) {
  const layoutMode = opts?.mode || 'tabs'; // 'tabs' | 'access' | 'web'
  const root = el('div', 'stack beh-filter-panel');
  const statusHost = el('div');
  const tabHost = el('div');
  const bodyHost = el('div', 'stack');
  root.appendChild(statusHost);
  if (layoutMode === 'tabs') root.appendChild(tabHost);
  root.appendChild(bodyHost);

  let activeTab = opts?.initialTab || (layoutMode === 'access' ? 'mac' : 'url');
  let loaded = false;
  let loading = false;
  let loadErr = '';
  let saving = false;
  let clients = arr(initialClients);
  let lastClientsSig = clientsSignature(clients);
  let lastReplay = isReplay(ctx);
  let data = defaultState();

  // Local editable drafts (synced from server on initial load & after successful saves)
  let urlDraft = { enabled: false, mode: 'blacklist', domains: [] };
  let macDraft = { enabled: false, mode: 'blacklist', macs: [] };
  let limitDraft = { enabled: false, max_clients: 150 };
  let editingRuleId = null;
  let ruleForm = { name: '', src_ip: '', dst_ip: '', proto: 'tcp', dst_port: '', action: 'drop' };
  let urlInputVal = '';
  let macInputVal = '';
  let macInPlaceRefresh = null;
  let tupleDisclosureOpen = false;

  const applyServerSnapshot = (res) => {
    if (!res || typeof res !== 'object') return;
    const def = defaultState();
    data = {
      url_filter: { ...def.url_filter, ...(res.url_filter || {}), domains: arr(res.url_filter?.domains), exempt_domains: arr(res.url_filter?.exempt_domains) },
      mac_filter: { ...def.mac_filter, ...(res.mac_filter || {}), macs: arr(res.mac_filter?.macs) },
      tuple_rules: arr(res.tuple_rules),
      max_tuple_rules: +(res.max_tuple_rules || MAX_TUPLE_RULES),
      client_limit: { ...def.client_limit, ...(res.client_limit || {}) },
      runtime: { ...def.runtime, ...(res.runtime || {}) },
    };
    urlDraft = {
      enabled: Boolean(data.url_filter.enabled),
      mode: data.url_filter.mode || 'blacklist',
      domains: [...data.url_filter.domains],
    };
    macDraft = {
      enabled: Boolean(data.mac_filter.enabled),
      mode: data.mac_filter.mode || 'blacklist',
      macs: [...data.mac_filter.macs],
    };
    limitDraft = {
      enabled: Boolean(data.client_limit.enabled),
      max_clients: Number(data.client_limit.max_clients || 150),
    };
  };

  async function savePatch(patch, okText, errBox, btnEl = null) {
    if (isReplay(ctx) || saving) return false;
    saving = true;
    if (btnEl) btnEl.disabled = true;
    if (errBox) clearEl(errBox);
    try {
      const res = await ctx.api.post('/api/clients/behavior-filter', patch);
      if (res?.ok === false || res?.error) {
        throw new Error(res.message || res.error || '保存失败');
      }
      applyServerSnapshot(res);
      loaded = true;
      loadErr = '';
      ctx.store?.toast?.(okText || res?.message || '已保存并生效', 'ok');
      paint();
      return true;
    } catch (err) {
      const msg = errMsg(err);
      if (errBox) setNotice(errBox, 'danger', '保存失败', msg);
      ctx.store?.toast?.(`保存失败：${msg}`, 'danger');
      return false;
    } finally {
      saving = false;
      if (btnEl) btnEl.disabled = isReplay(ctx);
    }
  }

  async function load() {
    if (loading) return;
    loading = true;
    loadErr = '';
    try {
      const res = await ctx.api.get('/api/clients/behavior-filter');
      applyServerSnapshot(res);
      loaded = true;
    } catch (err) {
      loadErr = errMsg(err);
    } finally {
      loading = false;
      paint();
    }
  }

  function renderUrlPanel(rep) {
    const errBox = el('div');
    const enSw = mkSwitch(urlDraft.enabled, rep, (ev) => { urlDraft.enabled = Boolean(ev.target.checked); });
    const modeSel = renderSelect(
      [
        ['blacklist', '黑名单模式（拦截列表中域名）'],
        ['whitelist', '白名单模式（仅放行列表中域名）'],
      ],
      urlDraft.mode,
      {
        disabled: rep,
        onChange: (ev) => {
          urlDraft.mode = ev.target.value;
          paint();
        },
      }
    );
    const domIn = mkInput(urlInputVal, rep, '输入域名或 URL（如 https://ads.example.com，支持逗号/空格批量输入）');
    domIn.addEventListener('input', (ev) => { urlInputVal = ev.target.value; });

    const addDomains = () => {
      clearEl(errBox);
      const tokens = String(domIn.value || '').split(/[\s,;]+/).map((x) => x.trim()).filter(Boolean);
      if (!tokens.length) return setNotice(errBox, 'warn', '请输入至少一个域名或 URL');
      const next = [...urlDraft.domains];
      for (const tok of tokens) {
        const res = sanitizeDomainInput(tok);
        if (res.error) return setNotice(errBox, 'warn', '域名校验失败', res.error);
        if (!next.includes(res.domain)) {
          if (next.length >= (data.url_filter.max_domains || MAX_DOMAINS)) {
            return setNotice(errBox, 'warn', `最多支持 ${data.url_filter.max_domains || MAX_DOMAINS} 条域名`);
          }
          next.push(res.domain);
        }
      }
      urlDraft.domains = next;
      urlInputVal = '';
      paint();
    };

    const saveBtn = renderButton('保存并应用', 'btn-primary btn-sm', () => savePatch(
      { url_filter: { enabled: urlDraft.enabled, mode: urlDraft.mode, domains: urlDraft.domains } },
      '域名过滤规则已应用',
      errBox,
      saveBtn
    ), { disabled: rep });
    const clearBtn = renderButton('清空列表', 'btn-sm btn-ghost', () => {
      urlDraft.domains = [];
      paint();
    }, { disabled: rep || !urlDraft.domains.length });

    return renderCard(
      head(
        '域名与网址过滤',
        renderBadge(
          data.url_filter.enabled ? 'ok' : 'muted',
          data.url_filter.enabled
            ? `域名拦截引擎已启用 · ${data.url_filter.mode === 'whitelist' ? '白名单' : '黑名单'} ${data.url_filter.domains.length}/${data.url_filter.max_domains || MAX_DOMAINS}`
            : '未启用',
          Boolean(data.url_filter.enabled)
        ),
        saveBtn
      ),
      el('div', 'stack',
        errBox,
        renderSwitchRow('启用域名 / 网址过滤', '在域名解析层精确拦截或放行指定网站，开机自动生效', enSw),
        renderField('过滤模式', modeSel),
        urlDraft.mode === 'whitelist'
          ? renderAlert(
            'info',
            '白名单安全豁免已自动生效',
            `路由器本地管理地址与系统对时/更新域名（${(data.url_filter.exempt_domains || []).slice(0, 6).join('、') || '本地管理、系统对时'} 等）始终豁免，不会阻断对时与管理。`
          )
          : null,
        renderField(
          '添加域名 / 网址',
          el('div', 'input-action-row',
            domIn,
            renderButton('+ 添加', 'btn-sm', addDomains, { disabled: rep }),
            clearBtn
          ),
          '自动剥离 http(s)://、端口与路径并按标准域名规范校验，最多 128 条。'
        ),
        el('div', 'table-scroll-x', renderDataTable(
          [
            { key: 'domain', label: '生效域名', render: (r) => el('span', 'mono', r.domain) },
            {
              key: 'rule',
              label: '过滤策略',
              render: (r) => renderBadge(
                urlDraft.mode === 'whitelist' ? 'ok' : 'danger',
                urlDraft.mode === 'whitelist' ? `放行 ${r.domain}` : '拦截访问'
              ),
            },
            {
              key: 'ops',
              label: '操作',
              align: 'right',
              render: (r) => renderButton('删除', 'btn-sm btn-danger', () => {
                urlDraft.domains = urlDraft.domains.filter((d) => d !== r.domain);
                paint();
              }, { disabled: rep }),
            },
          ],
          urlDraft.domains.map((domain) => ({ domain })),
          '暂无域名条目，添加后点击「保存并应用」生效'
        ))
      )
    );
  }

  function renderMacPanel(rep) {
    const errBox = el('div');
    const wlWarnBox = el('div');
    const pillsHost = el('div', 'beh-mac-pills-host');
    const tableHost = el('div', 'beh-mac-table-host table-scroll-x');

    const buildClientMap = () => {
      const m = new Map();
      for (const c of clients) {
        const key = String(c?.mac || '').trim().replace(/-/g, ':').toUpperCase();
        if (key) m.set(key, c);
      }
      return m;
    };

    const paintMacModeWarn = () => {
      clearEl(wlWarnBox);
      if (macDraft.mode === 'whitelist') {
        wlWarnBox.appendChild(renderAlert(
          'warn',
          '白名单模式高风险提醒',
          '仅列表中的终端允许访问外网，其余未收录的局域网终端（含新接入设备）将无法上网；路由器管理页面始终不受影响。保存前请确认常用设备均已加入列表。'
        ));
      }
    };

    const enSw = mkSwitch(macDraft.enabled, rep, (ev) => { macDraft.enabled = Boolean(ev.target.checked); });
    const modeSel = renderSelect(
      [
        ['blacklist', '黑名单模式（禁止列表中 MAC 访问外网）'],
        ['whitelist', '白名单模式（仅允许列表中 MAC 访问外网）'],
      ],
      macDraft.mode,
      {
        disabled: rep,
        onChange: (ev) => {
          macDraft.mode = ev.target.value;
          paintMacModeWarn();
        },
      }
    );
    paintMacModeWarn();

    const toggleClientMac = (mac) => {
      clearEl(errBox);
      const norm = normalizeMacInput(mac);
      if (norm.error) return setNotice(errBox, 'warn', 'MAC 校验失败', norm.error);
      if (macDraft.macs.includes(norm.mac)) {
        macDraft.macs = macDraft.macs.filter((m) => m !== norm.mac);
      } else {
        if (macDraft.macs.length >= (data.mac_filter.max_macs || MAX_MACS)) {
          return setNotice(errBox, 'warn', `最多支持 ${data.mac_filter.max_macs || MAX_MACS} 条 MAC`);
        }
        macDraft.macs = [...macDraft.macs, norm.mac];
      }
      paintMacDynamic();
    };

    const paintMacPills = () => {
      clearEl(pillsHost);
      const onlineClients = clients.filter((c) => c?.mac && c.online !== false);
      const pickerClients = onlineClients.length ? onlineClients : clients.filter((c) => c?.mac);
      if (!pickerClients.length) {
        pillsHost.appendChild(el('div', 'hint', '当前暂无在线终端可点选，可手动输入 MAC 地址'));
        return;
      }
      pillsHost.appendChild(el('div', 'row', ...pickerClients.map((c) => {
        const m = String(c.mac).trim().replace(/-/g, ':').toUpperCase();
        const active = macDraft.macs.includes(m);
        const label = `${c.display_name || c.hostname || '未命名'} (${c.ip || m})`;
        return h('button', {
          type: 'button',
          class: `scenario-pill${active ? ' active' : ''}`,
          disabled: rep,
          'data-mac': m,
          onClick: () => toggleClientMac(m),
        }, active ? `✓ ${label}` : `+ ${label}`);
      })));
    };

    const paintMacTable = () => {
      clearEl(tableHost);
      const cMap = buildClientMap();
      tableHost.appendChild(renderDataTable(
        [
          {
            key: 'mac',
            label: 'MAC 地址',
            render: (r) => el('span', 'mono', r.mac),
          },
          {
            key: 'client',
            label: '关联终端',
            render: (r) => {
              const c = cMap.get(r.mac);
              return c ? `${c.display_name || c.hostname || '未命名'} (${c.ip || '--'})` : el('span', 'hint', '未在线 / 手动添加');
            },
          },
          {
            key: 'ops',
            label: '操作',
            align: 'right',
            render: (r) => renderButton('移除', 'btn-sm btn-danger', () => {
              macDraft.macs = macDraft.macs.filter((m) => m !== r.mac);
              paintMacDynamic();
            }, { disabled: rep }),
          },
        ],
        macDraft.macs.map((mac) => ({ mac })),
        '暂无 MAC 条目，可点选上方在线终端或手动输入后保存'
      ));
    };

    const paintMacDynamic = () => {
      paintMacPills();
      paintMacTable();
    };
    macInPlaceRefresh = paintMacDynamic;
    paintMacDynamic();

    const macIn = mkInput(macInputVal, rep, '手动输入 MAC（如 AA:BB:CC:DD:EE:FF，支持逗号分隔）');
    macIn.addEventListener('input', (ev) => { macInputVal = ev.target.value; });

    const addManualMac = () => {
      clearEl(errBox);
      const tokens = String(macIn.value || '').split(/[\s,;]+/).map((x) => x.trim()).filter(Boolean);
      if (!tokens.length) return setNotice(errBox, 'warn', '请输入至少一个 MAC 地址');
      const next = [...macDraft.macs];
      for (const tok of tokens) {
        const res = normalizeMacInput(tok);
        if (res.error) return setNotice(errBox, 'warn', 'MAC 校验失败', res.error);
        if (!next.includes(res.mac)) {
          if (next.length >= (data.mac_filter.max_macs || MAX_MACS)) {
            return setNotice(errBox, 'warn', `最多支持 ${data.mac_filter.max_macs || MAX_MACS} 条 MAC`);
          }
          next.push(res.mac);
        }
      }
      macDraft.macs = next;
      macInputVal = '';
      macIn.value = '';
      paintMacDynamic();
    };

    const saveBtn = renderButton('保存并应用', 'btn-primary btn-sm', () => savePatch(
      { mac_filter: { enabled: macDraft.enabled, mode: macDraft.mode, macs: macDraft.macs } },
      'MAC 访问控制规则已应用',
      errBox,
      saveBtn
    ), { disabled: rep });

    return renderCard(
      head(
        'MAC 访问控制',
        renderBadge(
          data.mac_filter.enabled ? 'ok' : 'muted',
          data.mac_filter.enabled
            ? `${data.mac_filter.mode === 'whitelist' ? '白名单' : '黑名单'} · ${data.mac_filter.macs.length}/${data.mac_filter.max_macs || MAX_MACS}`
            : '未启用',
          Boolean(data.mac_filter.enabled)
        ),
        saveBtn
      ),
      el('div', 'stack',
        errBox,
        renderAlert(
          'info',
          '防自锁保护（不影响路由器管理）',
          '规则仅限制局域网终端的外网访问流量，绝不拦截路由器管理界面与基础网络服务，管理员永不自锁。'
        ),
        renderSwitchRow('启用 MAC 访问控制', '按设备硬件地址实时控制外网接入，应用前自动校验规则完整性', enSw),
        renderField('控制模式', modeSel),
        wlWarnBox,
        renderField('一键点选当前在线终端', pillsHost),
        renderField(
          '手动添加 MAC 地址',
          el('div', 'input-action-row', macIn, renderButton('+ 添加 MAC', 'btn-sm', addManualMac, { disabled: rep }))
        ),
        tableHost
      )
    );
  }

  function renderTuplePanel(rep) {
    const errBox = el('div');
    const nameIn = mkInput(ruleForm.name, rep, '如：阻断 Telnet 端口', { class: 'input' });
    const srcIn = mkInput(ruleForm.src_ip, rep, '源 IP / CIDR，留空不限');
    const dstIn = mkInput(ruleForm.dst_ip, rep, '目的 IP / CIDR，留空不限');
    const portIn = mkInput(ruleForm.proto === 'icmp' ? '' : ruleForm.dst_port, rep || ruleForm.proto === 'icmp', '如 23 或 8000-8080');
    const protoSel = renderSelect(
      [['any', '全部协议 (Any)'], ['tcp', 'TCP'], ['udp', 'UDP'], ['icmp', 'ICMP / ICMPv6']],
      ruleForm.proto,
      {
        disabled: rep,
        onChange: (ev) => {
          ruleForm.proto = ev.target.value;
          if (ruleForm.proto === 'icmp') {
            ruleForm.dst_port = '';
            portIn.value = '';
            portIn.disabled = true;
          } else {
            portIn.disabled = rep;
          }
        },
      }
    );
    const actSel = renderSelect(
      [['drop', '阻断丢弃 (Drop)'], ['accept', '优先放行 (Accept)']],
      ruleForm.action,
      { disabled: rep, onChange: (ev) => { ruleForm.action = ev.target.value; } }
    );

    nameIn.addEventListener('input', (ev) => { ruleForm.name = ev.target.value; });
    srcIn.addEventListener('input', (ev) => { ruleForm.src_ip = ev.target.value; });
    dstIn.addEventListener('input', (ev) => { ruleForm.dst_ip = ev.target.value; });
    portIn.addEventListener('input', (ev) => { ruleForm.dst_port = ev.target.value; });

    const resetForm = () => {
      editingRuleId = null;
      ruleForm = { name: '', src_ip: '', dst_ip: '', proto: 'tcp', dst_port: '', action: 'drop' };
    };

    const submitRule = async () => {
      clearEl(errBox);
      const checked = validateTupleRuleInput({
        ...(editingRuleId ? { id: editingRuleId } : {}),
        name: nameIn.value,
        src_ip: srcIn.value,
        dst_ip: dstIn.value,
        proto: protoSel.value,
        dst_port: protoSel.value === 'icmp' ? '' : portIn.value,
        action: actSel.value,
        enabled: true,
      });
      if (checked.error) return setNotice(errBox, 'warn', '规则校验失败', checked.error);

      const nextRules = [...data.tuple_rules];
      if (editingRuleId) {
        const idx = nextRules.findIndex((r) => r.id === editingRuleId);
        if (idx >= 0) nextRules[idx] = { ...checked.rule, enabled: nextRules[idx].enabled !== false };
        else nextRules.push(checked.rule);
      } else {
        if (nextRules.length >= (data.max_tuple_rules || MAX_TUPLE_RULES)) {
          return setNotice(errBox, 'warn', `IP 五元组规则最多支持 ${data.max_tuple_rules || MAX_TUPLE_RULES} 条`);
        }
        nextRules.push(checked.rule);
      }
      if (await savePatch({ tuple_rules: nextRules }, editingRuleId ? '五元组规则已更新' : '五元组规则已添加', errBox)) {
        resetForm();
        paint();
      }
    };

    const formBox = el('div', 'stack soft-panel',
      el('div', 'spread',
        el('strong', 0, editingRuleId ? '编辑五元组规则' : '新增 IP 五元组过滤规则'),
        editingRuleId ? renderButton('取消编辑', 'btn-sm btn-ghost', () => { resetForm(); paint(); }) : null
      ),
      el('div', 'form-grid',
        renderField('规则名称', nameIn),
        renderField('执行动作', actSel),
        renderField('源 IP / CIDR', srcIn),
        renderField('目的 IP / CIDR', dstIn),
        renderField('传输协议', protoSel),
        renderField('目的端口 / 范围', portIn)
      ),
      el('div', 'row',
        renderButton(editingRuleId ? '保存修改' : '+ 添加并应用规则', 'btn-sm btn-primary', submitRule, { disabled: rep })
      )
    );

    return renderCard(
      head(
        'IP 五元组访问过滤',
        renderBadge(
          data.tuple_rules.some((r) => r.enabled) ? 'ok' : 'muted',
          `${data.tuple_rules.filter((r) => r.enabled).length}/${data.tuple_rules.length} 条启用（上限 ${data.max_tuple_rules || MAX_TUPLE_RULES}）`
        ),
        renderBadge(data.runtime?.nft_active ? 'ok' : 'muted', data.runtime?.nft_active ? '转发引擎已启用' : '待机')
      ),
      el('div', 'stack',
        errBox,
        formBox,
        el('div', 'table-scroll-x', renderDataTable(
          [
            { key: 'name', label: '规则', render: (r) => el('strong', 0, r.name || r.id || '--') },
            {
              key: 'ips',
              label: '源 → 目的地址',
              render: (r) => el('span', 'mono nowrap', `${r.src_ip || '任意'} → ${r.dst_ip || '任意'}`),
            },
            {
              key: 'l4',
              label: '协议 / 端口',
              render: (r) => el('span', 'mono nowrap', `${String(r.proto || 'any').toUpperCase()}${r.dst_port ? ` :${r.dst_port}` : ''}`),
            },
            {
              key: 'action',
              label: '动作',
              render: (r) => renderBadge(r.action === 'accept' ? 'ok' : 'danger', r.action === 'accept' ? '放行' : '阻断'),
            },
            {
              key: 'enabled',
              label: '启用',
              render: (r) => mkSwitch(r.enabled !== false, rep, async (ev) => {
                const nextEnabled = Boolean(ev.target.checked);
                const nextRules = data.tuple_rules.map((x) => (x.id === r.id ? { ...x, enabled: nextEnabled } : x));
                const ok = await savePatch({ tuple_rules: nextRules }, nextEnabled ? '规则已启用' : '规则已停用', errBox);
                if (!ok) ev.target.checked = !nextEnabled;
              }),
            },
            {
              key: 'ops',
              label: '操作',
              align: 'right',
              render: (r) => el('div', 'row cli-ops-row',
                renderButton('编辑', 'btn-sm', () => {
                  editingRuleId = r.id;
                  ruleForm = {
                    name: r.name || '',
                    src_ip: r.src_ip || '',
                    dst_ip: r.dst_ip || '',
                    proto: r.proto || 'any',
                    dst_port: r.dst_port || '',
                    action: r.action || 'drop',
                  };
                  paint();
                }, { disabled: rep }),
                renderButton('删除', 'btn-sm btn-danger', async () => {
                  const nextRules = data.tuple_rules.filter((x) => x.id !== r.id);
                  if (editingRuleId === r.id) resetForm();
                  await savePatch({ tuple_rules: nextRules }, '五元组规则已删除', errBox);
                }, { disabled: rep })
              ),
            },
          ],
          data.tuple_rules,
          '暂无 IP 五元组过滤规则'
        ))
      )
    );
  }

  function renderLimitPanel(rep) {
    const errBox = el('div');
    const cl = data.client_limit || defaultState().client_limit;
    const maxAvail = Number(cl.max_available || Math.max(1, 254 - Number(cl.dhcp_start || 100)));

    const enSw = mkSwitch(limitDraft.enabled, rep, (ev) => { limitDraft.enabled = Boolean(ev.target.checked); });
    const numIn = mkInput(limitDraft.max_clients, rep, '1-254', { type: 'number', min: 1, max: 254 });
    numIn.addEventListener('input', (ev) => { limitDraft.max_clients = ev.target.value; });

    const saveBtn = renderButton('保存并应用', 'btn-primary btn-sm', async () => {
      clearEl(errBox);
      const rawN = Number(String(numIn.value ?? '').trim());
      if (!Number.isInteger(rawN) || rawN < 1 || rawN > 254) {
        return setNotice(errBox, 'warn', '终端数量无效', '最大接入终端数须为 1–254 之间的整数');
      }
      await savePatch(
        { client_limit: { enabled: limitDraft.enabled, max_clients: rawN } },
        limitDraft.enabled ? `最大接入终端数已限制为 ${Math.min(rawN, maxAvail)} 台` : '已恢复默认地址池容量',
        errBox,
        saveBtn
      );
    }, { disabled: rep });

    return renderCard(
      head(
        '局域网最大接入终端数',
        renderBadge(
          cl.enabled ? 'ok' : 'muted',
          cl.enabled ? `已限制 ≤ ${cl.effective_limit} 台` : `默认容量 ${cl.dhcp_limit} 台`
        ),
        saveBtn
      ),
      el('div', 'stack',
        errBox,
        renderSwitchRow(
          '启用最大在线终端数限制',
          '动态调整局域网自动分配地址上限并即时生效；关闭后自动恢复默认地址池容量',
          enSw
        ),
        renderField(
          '最大接入终端数（1–254）',
          el('div', 'stack',
            numIn,
            el('div', 'row', ...LIMIT_PRESETS.map((n) => renderButton(`${n} 台`, 'btn-sm', () => {
              limitDraft.max_clients = n;
              numIn.value = String(n);
            }, { disabled: rep })))
          ),
          `当前子网地址池可分配上限为 ${maxAvail} 台（超出时自动按子网容量安全钳位）。`
        ),
        cl.enabled && cl.clamped
          ? renderAlert('warn', '已按子网边界自动钳位', `设定值 ${cl.max_clients} 超过当前地址池可用空间，已安全限制为 ${cl.effective_limit} 台。`)
          : null
      )
    );
  }

  function paint() {
    const rep = isReplay(ctx);
    lastReplay = rep;
    clearEl(statusHost);
    if (rep) statusHost.appendChild(renderAlert('warn', '只读回放模式', '行为控制配置已锁定，不可修改'));
    if (loadErr) {
      statusHost.appendChild(el('div', 'alert alert-warn spread',
        el('div', 0, el('strong', 'alert-title', '行为控制状态读取失败'), el('div', 'alert-body', loadErr)),
        renderButton('重试', 'btn-sm', load)
      ));
    }

    if (layoutMode === 'tabs') {
      clearEl(tabHost);
      const bar = renderTabs([
        { id: 'url', label: `域名过滤 (${data.url_filter.domains.length})` },
        { id: 'mac', label: `MAC 访问控制 (${data.mac_filter.macs.length})` },
        { id: 'tuple', label: `IP 五元组 (${data.tuple_rules.length})` },
        { id: 'limit', label: `最大接入数 (${data.client_limit.enabled ? data.client_limit.effective_limit : '不限'})` },
      ], activeTab, (id) => {
        activeTab = id;
        paint();
      });
      bar.className = 'subtabs sym-subtabs';
      tabHost.appendChild(bar);
    }

    clearEl(bodyHost);
    macInPlaceRefresh = null;
    if (!loaded && loading) {
      bodyHost.appendChild(el('div', 'empty-box', '正在读取接入与过滤策略…'));
      return;
    }
    if (layoutMode === 'web') {
      bodyHost.appendChild(renderUrlPanel(rep));
      return;
    }
    if (layoutMode === 'access') {
      bodyHost.appendChild(renderMacPanel(rep));
      bodyHost.appendChild(renderLimitPanel(rep));
      const det = h('details', {
        class: 'adv-disclosure',
        open: tupleDisclosureOpen || Boolean(editingRuleId),
        onToggle: (ev) => { tupleDisclosureOpen = Boolean(ev.target?.open); },
      },
      h('summary', null, `高级设置：IP 五元组访问过滤（${data.tuple_rules.length} 条）`),
      el('div', 'stack', renderTuplePanel(rep)));
      bodyHost.appendChild(det);
      return;
    }
    if (activeTab === 'url') bodyHost.appendChild(renderUrlPanel(rep));
    else if (activeTab === 'mac') bodyHost.appendChild(renderMacPanel(rep));
    else if (activeTab === 'tuple') bodyHost.appendChild(renderTuplePanel(rep));
    else bodyHost.appendChild(renderLimitPanel(rep));
  }

  paint();
  const ready = load();

  return {
    root,
    ready,
    reload: load,
    isBusy: () => saving,
    getState: () => data,
    setTab(id) {
      activeTab = id;
      paint();
    },
    sync(nextClients) {
      const sig = clientsSignature(nextClients);
      const repNow = isReplay(ctx);
      clients = arr(nextClients);
      if (repNow !== lastReplay) {
        lastClientsSig = sig;
        paint();
        return;
      }
      if (sig !== lastClientsSig) {
        lastClientsSig = sig;
        // Update ONLY the online client pills & table in-place, never rebuilding macIn/modeSel!
        if ((layoutMode === 'access' || activeTab === 'mac') && macInPlaceRefresh) macInPlaceRefresh();
      }
    },
  };
}

const MOUNTED_PANELS = new WeakMap();

export function mountBehaviorFilterPanel(host, ctx, clients = [], opts = {}) {
  if (!host) return null;
  let ctrl = MOUNTED_PANELS.get(host);
  if (!ctrl) {
    ctrl = createBehaviorFilterPanel(ctx, clients, opts);
    MOUNTED_PANELS.set(host, ctrl);
  } else {
    ctrl.sync(clients);
  }
  if (host.firstChild !== ctrl.root || host.childElementCount !== 1) {
    clearEl(host);
    host.appendChild(ctrl.root);
  }
  return ctrl;
}
