// SPDX-License-Identifier: GPL-2.0-only
// Services Domain: DDNS Dynamic DNS, UPnP Automatic Port Mapping & Dual-Stack Socat Forwarding

import {
  h, copyText, patchChildren, renderField as fi, renderSelect as so,
  renderModalActions as mf, renderSwitchRow as sw, renderAlert as al,
  renderBadge as bg, renderCard as cd,
} from '../../lib/ui-kit.js';
import {
  API, SM, PRI, GHO, arr, tr, lo, up, el, st, rw, re, gr, mn, mt, dot, symTabs,
  epChip, inp, num, chk, bt, on, pwdR, head, card, modal, goHash, onBg, tbl,
  asB, isRep, msg, eTxt, gW, getAll, actBtn, errC, post, mSave, delB, busy,
  findRecords, subHeaderBar, isV4, isV6, isUci, isDom, fmtRem,
} from './common.js';

const DDNS_BUILT_IN = new Set([
  'duckdns.org', 'dynv6.com', '3322.org', 'oray.com',
  'alidns.com', 'aliyun.com', 'dnspod.cn', 'dnspod.cn-v3', 'cloudflare.com-v4', 'no-ip.com',
]);
const DDNS_SVCS = [
  ['alidns.com', '阿里云 DNS (alidns.com)'],
  ['dnspod.cn', '腾讯云 DNSPod (dnspod.cn)'],
  ['dnspod.cn-v3', '腾讯云 DNSPod v3'],
  ['cloudflare.com-v4', 'Cloudflare DNS v4'],
  ['duckdns.org', 'DuckDNS (duckdns.org)'],
  ['dynv6.com', 'dynv6 (dynv6.com)'],
  ['no-ip.com', 'No-IP (no-ip.com)'],
  ['3322.org', '公云 3322 (3322.org)'],
  ['oray.com', '花生壳 (oray.com)'],
];
const SOCAT_PROTOS = [
  ['tcp6', 'TCP6 (IPv6 入站监听)'],
  ['tcp', 'TCP (IPv4/IPv6 双栈)'],
  ['tcp4', 'TCP4 (IPv4 入站监听)'],
  ['udp6', 'UDP6 (IPv6 入站监听)'],
  ['udp', 'UDP (IPv4/IPv6 双栈)'],
  ['udp4', 'UDP4 (IPv4 入站监听)'],
];
const fmtEp = (addr, port, fb) => {
  const a = tr(addr) || fb;
  return a.includes(':') ? `[${a}]:${port}` : `${a}:${port}`;
};

export async function renderDdns(c, rel, vs) {
  if (!['ddns', 'socat'].includes(vs.ddTab)) vs.ddTab = 'ddns';
  const [[dOk, dd], [uOk, upnp], [sOk, sc]] = await getAll(c, API.ddns, API.upnp, API.sc);
  const list = dOk ? arr(dd.services || dd.entries) : [], ls = uOk ? arr(upnp.leases) : [], uOn = uOk && Boolean(upnp.enabled);

  function openDdns(ex = null) {
    if (!gW(c)) return;
    const ed = Boolean(ex), cur = tr(ex?.service_name || (ed ? '' : DDNS_SVCS[0][0]));
    const inList = cur && DDNS_SVCS.some(([v]) => v === cur);
    const selVal = !cur ? '__none__' : inList ? cur : '__custom__';
    const nI = inp(ex?.name || '', 'home_ddns', { disabled: ed });
    const sS = so([...DDNS_SVCS, ['__custom__', '其他服务商…'], ['__none__', '无服务商（自定义 URL 或脚本）']], selVal);
    const scI = inp(inList ? '' : cur, '例如 afraid.org');
    const scBox = fi('自定义服务商名称', scI);
    scBox.style.display = sS.value === '__custom__' ? '' : 'none';
    on(sS, 'change', () => { scBox.style.display = sS.value === '__custom__' ? '' : 'none'; });
    const dI = inp(ex?.domain || '', 'home.example.org');
    const lhI = inp(ex?.lookup_host || ex?.domain || '', '留空默认与动态域名一致');
    const ipSrcS = so([['network', '直接读取接口地址'], ['web', '外部公网探测']], ex?.ip_source || 'network');
    const ifOps = [['wan', 'wan (IPv4 外网)'], ['wan6', 'wan6 (IPv6 外网)'], ['wan_6', 'wan_6 (IPv6 自动口)']];
    const curIf = ex?.interface || 'wan';
    const ifS = so(ifOps, curIf, null, (v) => v);
    const ifBox = fi('绑定外网接口', ifS);
    ifBox.style.display = ipSrcS.value === 'web' ? 'none' : '';
    const v6C = chk(asB(ex?.use_ipv6, curIf === 'wan6' || curIf === 'wan_6')), httpsC = chk(asB(ex?.use_https, false)), hint = mt('');
    const sync = () => {
      ifBox.style.display = ipSrcS.value === 'web' ? 'none' : '';
      hint.textContent = v6C.checked ? '当前更新 IPv6 (AAAA) 记录。' : '当前更新 IPv4 (A) 记录；如需同步公网 IPv6 请选择 wan6 或 wan_6。';
    };
    on(ipSrcS, 'change', sync);
    on(ifS, 'change', () => { v6C.checked = ifS.value === 'wan6' || ifS.value === 'wan_6'; sync(); });
    on(v6C, 'change', sync); sync();
    const uI = inp(ex?.username || '', '账号 / AccessKey ID', 'input'), pI = inp('', ed && ex?.has_password ? '留空保持不变' : '密钥 / Token', { type: 'password' }, 'input');
    const clrC = ed && ex?.has_password ? chk(false) : null, enC = chk(ex ? Boolean(ex.enabled) : true);
    const zI = inp(ex?.zone || '', '选填，如 example.org'), lnI = inp(ex?.line || '', '选填，如 default');
    const ttlI = inp(ex?.ttl ? String(ex.ttl) : '', '选填，如 600', { type: 'number', min: '1', max: '86400' });
    const poI = inp(ex?.param_opt || '', '选填附加参数'), uuI = inp(ex?.update_url || '', '选填 https://.../[IP]', 'input mono');
    const usI = inp(ex?.update_script || '', '选填 /usr/lib/ddns/update.sh', 'input mono');
    const hasAdv = Boolean(
      tr(ex?.zone) || tr(ex?.line) || tr(ex?.ttl)
      || tr(ex?.param_opt) || tr(ex?.update_url) || tr(ex?.update_script)
    );
    const advDisclosure = h('details', { class: 'adv-disclosure', ...(hasAdv ? { open: true } : {}) },
      h('summary', null, '可选扩展参数（主域 / 线路 / TTL / 自定义 URL）'),
      h('div', { class: 'stack', style: { paddingTop: '10px' } },
        gr(fi('主域名 (Zone)', zI), fi('解析线路', lnI), fi('TTL (秒)', ttlI), fi('附加参数', poI), fi('自定义更新 URL', uuI), fi('自定义脚本路径', usI))));

    const sv = mSave(c, ed ? '保存修改' : '添加 DDNS', () => {
      const name = tr(nI.value), domain = tr(dI.value), lookup_host = tr(lhI.value) || domain;
      const service_name = sS.value === '__none__' ? '' : sS.value === '__custom__' ? tr(scI.value) : sS.value;
      const zone = tr(zI.value), line = tr(lnI.value), ttl = tr(ttlI.value), param_opt = tr(poI.value);
      const update_url = tr(uuI.value), update_script = tr(usI.value);
      if ((!ed && !isUci(name)) || !domain || /\s/.test(domain) || (service_name && /\s/.test(service_name)) || (!service_name && !update_url && !update_script)) {
        msg(c, '配置名（仅限字母数字下划线）、域名无效，或未选择服务商 / 自定义 URL', 'warn'); return null;
      }
      const b = {
        action: ed ? 'edit' : 'add', name, service_name, domain, lookup_host,
        ip_source: ipSrcS.value, interface: ipSrcS.value === 'web' ? '' : ifS.value,
        use_ipv6: v6C.checked, use_https: httpsC.checked, username: tr(uI.value), enabled: enC.checked,
        zone, line, ttl, param_opt, update_url, update_script,
      };
      if (pI.value) b.password = pI.value; else if (clrC?.checked) b.clear_password = true;
      return { u: API.ddns, b, ok: `DDNS ${name} 已保存` };
    }, rel);
    modal(c, ed ? `编辑 DDNS — ${ex.name}` : '新增动态域名 DDNS', st(
      gr(fi('配置标识（字母数字_）', nI), fi('DNS 服务商', sS), scBox, fi('动态域名', dI), fi('查询校验域名', lhI), fi('公网 IP 获取方式', ipSrcS), ifBox, fi('账号 / Key ID', uI), fi('密钥 / Token', pwdR(pI))),
      advDisclosure,
      sw('IPv6 (AAAA) 记录模式', '选择 wan6 / wan_6 接口时自动开启', v6C),
      sw('启用 HTTPS 加密更新', '使用系统根证书安全请求服务商接口', httpsC),
      hint,
      clrC ? sw('清空已保存密钥', '清除已存储的认证密钥', clrC) : null,
      sw('启用自动同步更新', '外网地址变化时自动刷新解析记录', enC)
    ), mf(c, sv));
  }

  function openSocat(ex = null) {
    if (!gW(c)) return;
    const ed = Boolean(ex);
    const nI = inp(ex?.name || '', '如 NAS-IPv6-Web', 'input');
    const prS = so(SOCAT_PROTOS, ex?.proto || 'tcp6');
    const laI = inp(ex?.listen_addr || '', '留空自动（:: 或 0.0.0.0）');
    const lpI = num(ex?.listen_port ?? '', 1, 65535);
    const daI = inp(ex?.dest_addr || '', '192.168.10.50 / fd00::10 / nas.lan');
    const dpI = num(ex?.dest_port ?? '', 1, 65535);
    const owC = chk(asB(ex?.open_wan, false));
    const enC = chk(ex ? asB(ex.enabled, true) : true);

    const sv = mSave(c, ed ? '保存规则' : '添加转发规则', () => {
      const name = tr(nI.value), proto = prS.value, la = tr(laI.value), da = tr(daI.value);
      const lp = Number(lpI.value), dp = Number(dpI.value);
      const nBytes = typeof TextEncoder !== 'undefined' ? new TextEncoder().encode(name).length : name.length;
      if (name && (nBytes > 64 || /[\x00-\x1f\x7f'"\\`$;|&<>]/.test(name))) { msg(c, '规则名称含非法字符或超过 64 字节', 'warn'); return null; }
      if (!Number.isInteger(lp) || lp < 1 || lp > 65535 || !Number.isInteger(dp) || dp < 1 || dp > 65535) { msg(c, '监听与目标端口须为 1–65535 的整数', 'warn'); return null; }
      if (la) {
        const v4 = isV4(la), v6 = isV6(la);
        if (!v4 && !v6) { msg(c, '监听地址须留空或填有效 IPv4 / IPv6', 'warn'); return null; }
        if (v4 && (proto === 'tcp6' || proto === 'udp6')) { msg(c, 'IPv4 监听地址与 tcp6/udp6 不兼容', 'warn'); return null; }
        if (v6 && (proto === 'tcp4' || proto === 'udp4')) { msg(c, 'IPv6 监听地址与 tcp4/udp4 不兼容', 'warn'); return null; }
      }
      if (!da || /[\x00-\x1f\x7f,/;`$'\"=\s]/.test(da) || (!isV4(da) && !isV6(da) && !isDom(da))) {
        msg(c, '目标地址须为有效 IPv4、IPv6 或域名（禁止含逗号、斜杠等特殊字符）', 'warn'); return null;
      }
      const b = {
        action: ed ? 'edit' : 'add',
        ...(ed && ex?.id ? { id: ex.id } : {}),
        ...(name ? { name } : {}),
        proto, listen_addr: la, listen_port: lp, dest_addr: da, dest_port: dp,
        enabled: enC.checked, open_wan: owC.checked,
      };
      return { u: API.sc, b, ok: (r) => r?.message || `转发规则「${name || lp}」已保存` };
    }, rel);
    modal(c, ed ? `编辑端口转发 — ${ex.name || ex.id}` : '新增 IPv4/IPv6 端口转发', st(
      gr(fi('规则名称', nI), fi('监听协议', prS), fi('监听地址（可选）', laI), fi('监听端口', lpI), fi('目标地址', daI), fi('目标端口', dpI)),
      sw('自动放行 WAN 外网入站防火墙', '自动同步维护该监听端口的入站放行规则', owC),
      sw('启用此转发规则', '保存后立即同步双栈转发服务', enC)
    ), mf(c, sv));
  }

  let uBusy = false;
  const togU = busy(c, async () => {
    if (uBusy) return;
    uBusy = true;
    try { await post(c, API.upnp, { enabled: !uOn }, { ok: uOn ? 'UPnP 已停用' : 'UPnP 已启用', rel }); }
    finally { uBusy = false; }
  }, () => upnp.installed === false);

  function ddnsLivePill(r, inst) {
    if (!inst) return bg('warn', '未安装', true);
    if (!r.enabled) return bg('muted', '已停用');
    const log = tr(r.last_log);
    if (/(?:error|fail|err\b|timeout|denied|refused|invalid|异常|失败)/i.test(log)) {
      return bg('danger', '更新异常', true);
    }
    if (/(?:update|register|changed|no change|ok\b|success|成功|一致|完成)/i.test(log)) {
      return bg('ok', '同步正常', true);
    }
    return bg('info', '运行中', true);
  }

  function buildDdnsUpnp() {
    return st(
      dOk ? card('DDNS 动态域名解析', bg('muted', `${list.length} 项`), actBtn(c, '+ 新增 DDNS', () => openDdns(null), { cls: PRI }),
        dd.installed === false ? al('warn', '未安装动态域名组件', '请先前往软件商店安装 ddns-scripts。') : null,
        findRecords(tbl([
          ['name', '配置名', (r) => mn(r.name || '--', 1)],
          ['service_name', '服务商', (r) => {
            const sn = tr(r.service_name);
            if (!sn) return bg('info', r.update_script ? '自定义脚本' : r.update_url ? '自定义 URL' : '自定义');
            return rw(mn(sn), bg(DDNS_BUILT_IN.has(sn) ? 'ok' : 'info', DDNS_BUILT_IN.has(sn) ? '官方支持' : '自定义'));
          }],
          ['domain', '绑定域名', (r) => {
            const v = asB(r.use_ipv6, r.interface === 'wan6' || r.interface === 'wan_6');
            const hostStr = tr(r.domain);
            const copyBtn = hostStr ? bt('复制', () => copyText(c, hostStr, `已复制 ${hostStr}`), GHO, {
              style: { minHeight: '30px', padding: '0 10px', fontSize: '12px' },
              title: `点击复制 ${hostStr}`,
              'aria-label': `复制域名 ${hostStr}`,
            }) : null;
            return st(
              rw(mn(hostStr || '--', 1), copyBtn, bg(v ? 'info' : 'muted', v ? 'IPv6' : 'IPv4')),
              r.last_log ? h('div', {
                class: 'hint',
                title: r.last_log,
                style: {
                  display: '-webkit-box',
                  WebkitLineClamp: '2',
                  WebkitBoxOrient: 'vertical',
                  overflow: 'hidden',
                  textAlign: 'left',
                },
              }, r.last_log) : null
            );
          }],
          ['has_password', '凭据状态', (r) => bg(r.has_password ? 'info' : 'muted', r.has_password ? '已配置' : '未配置')],
          ['enabled', '实时状态', (r) => ddnsLivePill(r, dd.installed !== false)],
          ['_ops', '操作', 2, (r) => re(actBtn(c, '立即更新', busy(c, () => post(c, API.ddns, { action: 'force_update', name: r.name }, { ok: `已触发 ${r.name} 更新`, rel }))), actBtn(c, '编辑', () => openDdns(r)), delB(c, r.name, API.ddns, { action: 'delete', name: r.name }, rel))],
        ], list, '暂无动态域名配置，支持阿里云、腾讯云 DNSPod、Cloudflare 等主流服务商'), '搜索域名、配置名或服务商', vs, 'ddnsQ')
      ) : errC('DDNS 动态域名', dd, rel),
      uOk ? card('UPnP 自动端口映射', onBg(uOn, `已开启 · ${ls.length} 条活跃`, '已停用'), actBtn(c, uOn ? '停用 UPnP' : '启用 UPnP', togU, { cls: uOn ? SM : PRI, dis: upnp.installed === false }),
        upnp.installed === false ? al('warn', '未安装 UPnP 服务组件', '请先前往软件商店安装 miniupnpd。') : null,
        findRecords(tbl([
          ['proto', '协议', 1],
          ['ext_port', '外网端口', 1],
          ['int_ip', '内网目标主机', 1, (r) => `${r.int_ip || '--'}:${r.int_port || '--'}`],
          ['description', '申请应用说明', (r) => r.description || '--'],
          ...(ls.some((l) => l.expiry) ? [['expiry', '剩余有效期', 2, (r) => mn(fmtRem(r.expiry))]] : []),
        ], ls, uOn ? '当前暂无终端通过 UPnP 申请自动端口映射' : 'UPnP 自动映射已关闭，开启后可供游戏主机与下载软件自动协商端口'), '搜索端口、目标主机或应用', vs, 'upnpQ')
      ) : errC('UPnP 自动端口映射', upnp, rel)
    );
  }

  function buildSocat() {
    if (!sOk) return errC('IPv4/IPv6 端口转发 (socat)', sc, rel);
    const scMeta = sc.socat || {};
    const inst = sc.installed !== false && scMeta.installed !== false;
    const gEn = asB(sc.enabled ?? scMeta.enabled, true);
    const gRun = asB(sc.running ?? scMeta.running, false);
    const rules = arr(sc.rules);
    const enCount = rules.filter((r) => r.enabled !== false).length;
    const actN = Number(sc.active_instances ?? scMeta.active_instances ?? 0);
    const rep = isRep(c);
    const stBdg = !inst
      ? bg('warn', '未安装 socat')
      : !gEn
        ? bg('muted', '已停用')
        : gRun
          ? bg('ok', `运行中 · ${actN || enCount} 条规则`)
          : bg('info', `已启用 · ${enCount} 条规则`);

    const gSw = chk(gEn, { class: 'apple-switch', disabled: rep, 'data-mutates-hw': 'true' });
    on(gSw, 'change', async () => {
      if (!gW(c)) { gSw.checked = !gSw.checked; return; }
      gSw.disabled = true;
      try {
        await post(c, API.sc, { action: 'set_global', enabled: gSw.checked }, { ok: (r) => r?.message || (gSw.checked ? '双栈端口转发已启用' : '双栈端口转发已停用'), rel });
      } catch (e) {
        gSw.checked = !gSw.checked;
        msg(c, eTxt(e), 'danger');
      } finally {
        if (gSw.isConnected !== false) gSw.disabled = isRep(c);
      }
    });

    const jumpStore = () => {
      if (typeof c.store?.navigate === 'function') c.store.navigate('system/extensions');
      else goHash('#system/extensions')();
    };

    const scBody = rules.length ? el('div', 'svc-matrix', ...rules.map((r) => {
      const en = r.enabled !== false;
      const lEp = fmtEp(r.listen_addr, r.listen_port, lo(r.proto).includes('6') ? '::' : '0.0.0.0');
      const dEp = fmtEp(r.dest_addr, r.dest_port, '--');
      const tSw = chk(en, { class: 'apple-switch', disabled: rep, 'data-mutates-hw': 'true' });
      on(tSw, 'change', async () => {
        if (!gW(c)) { tSw.checked = !tSw.checked; return; }
        tSw.disabled = true;
        try {
          await post(c, API.sc, { action: 'toggle', id: r.id, enabled: tSw.checked }, { ok: (res) => res?.message || (tSw.checked ? '规则已启用' : '规则已停用'), rel });
        } catch (e) {
          tSw.checked = !tSw.checked;
          msg(c, eTxt(e), 'danger');
        } finally {
          if (tSw.isConnected !== false) tSw.disabled = isRep(c);
        }
      });
      return el('article', 'svc-card',
        el('div', 'svc-card-head',
          el('div', 'svc-card-title', dot(en && gEn && gRun ? 'ok' : en ? 'info' : ''), mn(r.name || r.id || '--', 1), bg(lo(r.proto).includes('6') ? 'info' : 'muted', up(r.proto || 'tcp6'))),
          tSw),
        epChip(c, [h('span', null, lEp), h('span', { class: 'ep-arrow' }, '→'), h('span', null, dEp)], `${lEp} -> ${dEp}`),
        el('div', 'svc-card-foot',
          rw(onBg(en), bg(asB(r.open_wan) ? 'warn' : 'muted', asB(r.open_wan) ? '外网已放行' : '仅局域网')),
          el('div', 'svc-card-ops',
            actBtn(c, '编辑', () => openSocat(r)),
            delB(c, r.name || r.id, API.sc, { action: 'delete', id: r.id }, rel))));
    })) : h('div', { class: 'empty-box' }, '暂无双栈端口转发规则，支持将公网 IPv6 端口转发至内网仅支持 IPv4 的服务');

    return cd(
      head('IPv4/IPv6 双栈端口转发 (socat)', stBdg, rw(
        inst ? actBtn(c, '重启服务', busy(c, () => post(c, API.sc, { action: 'restart' }, { ok: (r) => r?.message || '双栈转发服务已重启', rel }))) : null,
        actBtn(c, '+ 新增规则', () => openSocat(null), { cls: PRI })
      ), !inst ? 'warn' : gRun ? 'ok' : gEn ? 'info' : ''),
      st(
        !inst ? el('div', 'soft-panel svc-banner-row',
          al('warn', '未安装 socat 组件', '可先保存转发规则，前往软件商店一键安装 socat 后即自动生效。'),
          bt('前往软件商店安装 ↗', jumpStore, PRI)
        ) : null,
        sw('启用 IPv4/IPv6 跨协议栈端口转发', '支持公网 IPv6 入站流量无缝桥接至局域网 IPv4 / IPv6 设备', gSw),
        findRecords(scBody, '搜索规则名、协议或端点', vs, 'socatQ')
      )
    );
  }

  const tH = h('div'), pH = st();
  function paint() {
    patchChildren(tH, [subHeaderBar(
      '动态域名与双栈端口映射',
      '统一管理公网 DDNS 域名同步、UPnP 自动协商与 IPv6/IPv4 跨栈转发',
      symTabs([
        { id: 'ddns', label: 'DDNS 与 UPnP' },
        { id: 'socat', label: 'IPv4/IPv6 端口转发 (socat)' },
      ], vs.ddTab, (id) => { vs.ddTab = id; paint(); })
    )]);
    patchChildren(pH, [vs.ddTab === 'socat' ? buildSocat() : buildDdnsUpnp()]);
  }
  paint();
  return st(tH, pH);
}
