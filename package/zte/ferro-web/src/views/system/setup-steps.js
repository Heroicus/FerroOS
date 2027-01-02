// SPDX-License-Identifier: GPL-2.0-only
// System Setup Wizard: Step 1 (WAN & Bandwidth) & Step 2 (Wi-Fi/Admin Password + Collapsed Smart Defaults)

import {
  h,
  renderSwitchRow as swRow,
  renderAlert as A,
  renderBadge as B,
  renderStatTile as S,
} from '../../lib/ui-kit.js';
import { AWDL_5G_CHANNEL_HINT, isUnii3Open80, recommended5gProfile } from '../../lib/wifi-policy.js';
import { hasPon, hasWifi, hasNpu } from '../../lib/caps.js';
import {
  BAD, NA, BW, MODES, DNS, DEF, wanChoices,
  numF, dv, sub, bt, pName, isAuto, optical, isEth, wanL,
  okSsid, okKey, okAdminPw, resolveSetupMlo,
} from './setup-model.js';

export function renderStep1(st, { ro, set, field, chk, isAdminPwEmpty }) {
  const c = st.audit?.current || {};
  const caps = st.caps || {};
  const ponOn = hasPon(caps);
  const wifiOn = hasWifi(caps);
  const f = st.f;
  const rx = numF(c.pon_rx_dbm, 2);
  const dis = ro();
  const pon = ponOn ? optical(c) : { l: '', on: false };
  const ponReg = String(c.pon_o_state || '').toUpperCase() === 'O5' || pon.on === true;
  const ponTitle = !c.pon_o_state
    ? NA
    : c.pon_o_state === 'O5'
      ? '光纤已连通'
      : c.pon_o_state === 'DISABLED'
        ? '光口已关闭'
        : /^O[1-4]/i.test(c.pon_o_state)
          ? '待注册上线'
          : c.pon_o_state;
  const low = Boolean(c.sqm_enabled && +c.down_mbps > 0 && +c.down_mbps < 300);
  const pills = [];
  const sync = () =>
    pills.forEach(([b, d, u]) => {
      b.className = `scenario-pill${+f.down_mbps === d && +f.up_mbps === u ? ' active' : ''}`;
    });
  const rate = (k, l, ic, mn, mx) =>
    field(k, l, ic, (v) => v !== '' && +v >= mn && +v <= mx, {
      type: 'number',
      min: mn,
      max: mx,
      class: 'mono',
      onVal: (v) => {
        set(k, v === '' ? '' : Math.round(+v));
        sync();
      },
    });
  const dn = rate('down_mbps', '签约下行带宽 (Mbps)', 'down', 10, 10000);
  const up = rate('up_mbps', '签约上行带宽 (Mbps)', 'up', 5, 10000);
  const isFirstRun = !(st.done || st.audit?.setup_completed === true);
  const offlineFirstRun = isFirstRun && !c.wan_ipv4 && !pon.on;

  const rawPorts = Array.isArray(caps.ports) && caps.ports.length
    ? caps.ports
    : Array.isArray(c.candidate_ports) && c.candidate_ports.length
      ? c.candidate_ports
      : null;
  const portOpts = rawPorts
    ? rawPorts
        .filter((p) => {
          const id = String(typeof p === 'string' ? p : p?.id || p?.name || '').toLowerCase();
          const med = String(p?.medium || '').toLowerCase();
          return id && id !== 'pon' && med !== 'pon';
        })
        .map((p) => {
          const id = String(typeof p === 'string' ? p : p.id || p.name).toLowerCase();
          const lbl = typeof p === 'object' && p.label ? p.label : id.toUpperCase();
          const spd = typeof p === 'object' && Number(p.max_mbps) >= 2500 && !lbl.includes('2.5G') ? '（2.5G 口）' : '';
          return [id, `${lbl}${spd}`];
        })
    : ponOn
      ? [['lan1', 'LAN1（2.5G 口 · 推荐）'], ['lan2', 'LAN2（千兆口）'], ['lan3', 'LAN3（千兆口）'], ['lan4', 'LAN4（千兆口）']]
      : [['eth0', 'ETH0 (WAN)'], ['eth1', 'ETH1 (LAN1)'], ['wan', 'WAN']];
  const selPort = portOpts.some(([v]) => v === f.eth_wan_port) ? f.eth_wan_port : (portOpts[0]?.[0] || (ponOn ? 'lan1' : 'eth0'));
  const needHeadlessAdminPw = !wifiOn && typeof isAdminPwEmpty === 'function' && isAdminPwEmpty();

  return dv(
    'stack forge-stagger',
    offlineFirstRun
      ? A(
          'info',
          '欢迎使用 FerroOS · 先选您的上网方式',
          ponOn
            ? '如果家里已有光猫负责拨号，选「当作路由器使用」并将上级光猫接到本机 LAN1 即可上网；若光纤直插本机，选「宽带账号拨号上网」。'
            : '如果上级光猫或主路由已拨号，选「当作二级路由使用」接好网线即可上网；由本机直接拨号请选「宽带账号拨号上网」。'
        )
      : null,
    dv(
      'grid-3 forge-stagger forge-d1',
      !ponOn || isEth(c)
        ? S('上联接入模式', wanL(c, ponOn), c.wan_ipv4 ? '已获取外网地址' : '等待获取地址', c.wan_ipv4 ? 'ok' : 'neutral')
        : S('光纤链路状态', ponTitle, [c.pon_o_state ? `${pon.l || '光口'} (${c.pon_o_state})` : pon.l, rx ? `${rx} dBm` : ''].filter(Boolean).join(' · ') || NA, c.pon_o_state ? (pon.on ? 'ok' : 'warn') : 'neutral'),
      S('外网 IPv4 地址', c.wan_ipv4 || NA, c.wan_proto ? String(c.wan_proto).toUpperCase() : NA, c.wan_ipv4 ? 'info' : 'neutral'),
      S(
        '当前流控带宽',
        c.down_mbps != null || c.up_mbps != null ? `${c.down_mbps ?? '--'}M / ${c.up_mbps ?? '--'}M` : NA,
        low ? '低于 300M，请核对宽带套餐' : c.sqm_enabled == null ? NA : c.sqm_enabled ? '智能流控已启用' : '流控未开启',
        low ? 'warn' : c.sqm_enabled ? 'ok' : 'neutral'
      )
    ),
    dv(
      'grid-2 forge-stagger forge-d2',
      ...wanChoices(ponOn).map(([id, t, s]) =>
        h(
          'button',
          {
            type: 'button',
            class: `forge-opt${f.wan_action === id ? ' is-on' : ''}`,
            dataset: { wanAction: id },
            disabled: dis,
            onClick: () => set('wan_action', id, true),
          },
          h('strong', null, t),
          sub(s)
        )
      )
    ),
    f.wan_action === 'eth_router'
      ? dv(
          'forge-fold stack',
          A(
            'info',
            ponOn ? '电口纯路由接线提示' : '有线 WAN 上联接线提示',
            ponOn
              ? `将自动把 ${String(selPort).toUpperCase()} 移出局域网桥作为 DHCP 外网口（接上级已拨号光猫）；其余网口${wifiOn ? '与 Wi-Fi ' : ''}保持管理可达，原有 PON 参数无损保留。`
              : `将自动把 ${String(selPort).toUpperCase()} 设为 DHCP 外网接入端口（接上级主路由或桥接光猫），其余局域网端口保持内网交换可达。`
          ),
          dv(
            'form-grid',
            dv(
              'field',
              h('label', { for: 'setup-eth-wan-port' }, '外网接入电口 (WAN)'),
              h(
                'select',
                {
                  id: 'setup-eth-wan-port',
                  class: 'select',
                  disabled: dis,
                  value: selPort,
                  onChange: (e) => set('eth_wan_port', e.target.value, true),
                },
                ...portOpts.map(([v, l]) => h('option', { value: v, selected: selPort === v }, l))
              )
            ),
            ponOn ? swRow('关闭内置光口服务（省电降温）', '纯路由模式无需光口注册，日后可在宽带设置一键恢复光猫模式', chk('disable_pon', true, dis)) : null
          )
        )
      : null,
    f.wan_action === 'pppoe'
      ? dv(
          'forge-fold stack',
          dv(
            'form-grid',
            field('pppoe_user', '宽带拨号账号', 'user', (v) => v.trim() && !BAD.test(v), { placeholder: '运营商提供的宽带账号', autocomplete: 'username' }).el,
            field('pppoe_pass', '宽带拨号密码', 'lock', (v) => !v || !BAD.test(v), { placeholder: '留空则保持原密码不变' }, 'wPw').el
          ),
          ponOn
            ? (ponReg
                ? h(
                    'details',
                    { class: 'adv-disclosure' },
                    h('summary', null, '光纤已注册上线（如需更换宽带识别码 LOID 点击展开）'),
                    dv(
                      'form-grid',
                      field('pon_loid', '宽带识别码 (LOID · 选填)', 'key', (v) => !v || !BAD.test(v), { placeholder: c.pon_loid || '电信/联通逻辑标识，留空保持现有' }).el,
                      field('pon_loid_password', 'LOID 认证密码（选填）', 'lock', (v) => !v || !BAD.test(v), { placeholder: '无密码要求留空' }, 'lPw').el
                    )
                  )
                : dv(
                    'stack-sm',
                    A('info', '光路尚未注册上线 · 如需认证请填写宽带识别码 (LOID)', '新装光纤或更换设备后通常需填写运营商装机单上的 LOID 完成光路注册，随后即可正常拨号。'),
                    dv(
                      'form-grid',
                      field('pon_loid', '宽带识别码 (LOID · 电信/联通)', 'key', (v) => !v || !BAD.test(v), { placeholder: c.pon_loid || '输入装机单提供的 LOID，移动用户可留空' }).el,
                      field('pon_loid_password', 'LOID 认证密码（选填）', 'lock', (v) => !v || !BAD.test(v), { placeholder: '无密码要求请留空' }, 'lPw').el
                    )
                  ))
            : null
        )
      : null,
    needHeadlessAdminPw
      ? dv(
          'forge-fold stack',
          dv('spread', h('strong', null, '设置路由器后台管理密码'), B('warn', '当前尚未设置密码')),
          dv(
            'form-grid',
            field(
              'admin_password',
              '后台管理密码（推荐至少 6 位）',
              'lock',
              okAdminPw,
              { disabled: dis, placeholder: '输入 4 ~ 128 位后台登录密码（留空则稍后设置）' },
              'aPw'
            ).el
          )
        )
      : null,
    dv(
      'stack forge-stagger forge-d3',
      dv('spread', h('strong', null, '宽带套餐速率'), sub('选择与实际宽带匹配的速率以确保流控精准生效')),
      dv(
        'scenario-pills',
        ...BW.map(([d, u, l]) => {
          const b = bt(
            `scenario-pill${+f.down_mbps === d && +f.up_mbps === u ? ' active' : ''}`,
            l,
            () => {
              f.down_mbps = d;
              f.up_mbps = u;
              st.dirty = true;
              dn.input.value = String(d);
              up.input.value = String(u);
              dn.sync();
              up.sync();
              sync();
            },
            { dataset: { bwDown: d, bwUp: u }, disabled: dis }
          );
          pills.push([b, d, u]);
          return b;
        })
      ),
      dv('form-grid', dn.el, up.el)
    )
  );
}

export function renderStep2(st, { ro, set, field, chk, isAdminPwEmpty, paint, toast }) {
  const c = st.audit?.current || {};
  const caps = st.caps || {};
  const npuOn = hasNpu(caps);
  const f = st.f;
  const dis = ro();
  const mlo = resolveSetupMlo(c);
  const mloLock = Boolean(mlo.pending);
  const mloDis = dis || !f.wifi_optimize || mloLock || mlo.thirdParty || (mlo.managed ? !mlo.canDisable : !mlo.canEnable || mlo.requiredConfirmations.length > 0);
  const mloDesc = mlo.pending
    ? 'MLO 正在后台切换中，请稍候'
    : mlo.thirdParty
      ? '检测到自定义 MLO 配置，向导不会覆盖'
      : mlo.managed && !mlo.canDisable
        ? mlo.reason || '当前状态下暂不可关闭 MLO'
        : !mlo.managed && mlo.requiredConfirmations.length > 0
          ? '请前往「无线设置」完成 MLO 开启确认'
          : !mlo.managed && !mlo.canEnable
            ? mlo.reason || '当前射频状态暂不满足 MLO 开启条件'
            : mlo.reason || '2.4G + 5G 双频并发聚合，兼顾高速率与穿墙稳定性';
  const c5 = c.wifi_5g_configured_channel || c.wifi_5g_channel || '';
  const c2 = c.wifi_2g_channel || '';
  const effMlo =
    mlo.pending || mlo.thirdParty || (!mlo.managed && mlo.requiredConfirmations.length > 0)
      ? mlo.managed
      : f.wifi_mlo
        ? mlo.managed || mlo.canEnable
        : mlo.managed && !mlo.canDisable;
  const needAdminPw = isAdminPwEmpty();
  const mloAlertActive = Boolean(mlo.pending || mlo.warning || mlo.lastError);
  // The optimizer keeps an existing 160MHz selection at 36/44; otherwise it selects
  // the AWDL-aligned EHT80 / channel-149 profile for UNII-3 countries (CN/HK/US/TW/AU/SG).
  const optimizerCountry = isUnii3Open80(c.wifi_country) ? c.wifi_country : 'CN';
  const wifi5Plan = recommended5gProfile(optimizerCountry, c.wifi_5g_htmode || '');
  const wifi5PlanText = wifi5Plan.width === 80 ? '5G 80MHz · 首选信道 149' : '5G 160MHz · 信道 36/44';
  const smartSummary = `${pName(f.profile)} · ${f.wifi_optimize ? (effMlo ? `${wifi5PlanText} + MLO` : wifi5PlanText) : '无线不变'} · ${f.hw_offload_optimize ? '加速开' : '加速不变'}`;

  return dv(
    'stack forge-stagger',
    dv(
      'forge-fold stack forge-d1',
      dv(
        'spread',
        h('strong', null, '主 Wi-Fi 名称与密码'),
        B(mloLock ? 'warn' : 'info', mloLock ? 'MLO 后台切换期间暂不可改名改密' : `当前名称：${c.wifi_ssid || 'FerroOS'}`)
      ),
      dv(
        'form-grid',
        field('wifi_ssid', '主 Wi-Fi 名称 (SSID)', 'wifi', okSsid, {
          maxlength: 32,
          autocomplete: 'off',
          disabled: dis || !f.wifi_optimize || mloLock,
          placeholder: mloLock ? '完成 MLO 切换后可单独修改' : `留空保持「${c.wifi_ssid || 'FerroOS'}」`,
        }).el,
        field(
          'wifi_password',
          '主 Wi-Fi 密码（推荐设置 8 位以上）',
          'lock',
          okKey,
          {
            disabled: dis || !f.wifi_optimize || mloLock,
            placeholder: mloLock ? '完成 MLO 切换后可单独修改' : '8 ~ 63 位字符，留空保持原密码',
          },
          'fPw'
        ).el
      )
    ),
    needAdminPw
      ? dv(
          'forge-fold stack forge-d1',
          dv('spread', h('strong', null, '设置路由器后台管理密码'), B('warn', '当前尚未设置密码')),
          swRow(
            '后台管理密码与 Wi-Fi 密码相同（推荐）',
            '勾选后将直接使用上方填写的 Wi-Fi 密码作为后台登录密码，省去多记一套密码',
            chk('admin_same_as_wifi', true, dis)
          ),
          !f.admin_same_as_wifi
            ? dv(
                'form-grid',
                field(
                  'admin_password',
                  '独立后台管理密码（至少 4 位）',
                  'lock',
                  okAdminPw,
                  { disabled: dis, placeholder: '输入 4 ~ 128 位后台登录密码（留空则稍后设置）' },
                  'aPw'
                ).el
              )
            : sub(f.wifi_password ? '应用配置时将同步把此 Wi-Fi 密码设为后台管理员密码。' : '如暂不修改 Wi-Fi 密码，可取消上方勾选以单独设置后台密码。')
        )
      : null,
    mlo.pending ? A('info', 'Wi-Fi 7 MLO 正在后台切换中…', mlo.reason || '正在重配双频射频链路，请等待切换完成。') : null,
    mlo.warning ? A('warn', 'MLO 状态提示', mlo.warning) : null,
    mlo.lastError ? A('danger', 'MLO 上次切换未成功', mlo.lastError) : null,
    h(
      'details',
      { class: 'adv-disclosure', ...(mloAlertActive || st.advStep2Open ? { open: true } : {}), onToggle: (e) => { st.advStep2Open = Boolean(e.currentTarget?.open); } },
      h('summary', null, dv('spread', h('strong', null, '智能满速推荐策略（射频信道 / MLO / 场景 / DNS）'), B('info', smartSummary))),
      dv(
        'stack',
        isAuto(c5) || isAuto(c2)
          ? A('warn', '建议锁定首选固定无线信道', `自动信道在干扰波动时可能重新扫描导致 5G 短暂断流。应用后将锁定 2.4G 信道 6 与 ${wifi5PlanText}。`)
          : A('info', '首选固定无线信道已就绪', `当前无线信道已固定（2.4G 信道 ${c2 || '6'} · ${wifi5PlanText}）。`),
        A('info', '苹果设备低延迟信道建议', AWDL_5G_CHANNEL_HINT),
        swRow('启用推荐 5G 高速配置与固定信道', `当前频宽 ${c.wifi_5g_htmode || NA} · 区域 ${c.wifi_country || NA} · 推荐 ${wifi5PlanText}`, chk('wifi_optimize', true, dis)),
        swRow('启用 Wi-Fi 7 MLO 双频聚合', mloDesc, chk('wifi_mlo', true, mloDis)),
        dv(
          'spread',
          h('strong', null, '网络调度场景'),
          st.dirty
            ? bt(
                'btn btn-sm btn-ghost',
                '恢复默认推荐',
                () => {
                  st.f = {
                    ...DEF,
                    down_mbps: st.f.down_mbps,
                    up_mbps: st.f.up_mbps,
                    wifi_mlo: mlo.managed || (mlo.canEnable && !mlo.pending && mlo.requiredConfirmations.length === 0),
                  };
                  st.dirty = false;
                  toast('已恢复默认推荐参数');
                  paint(true);
                },
                { disabled: dis }
              )
            : null
        ),
        dv(
          'grid-3',
          ...MODES.map(([id, t, tag, tone, d]) => {
            const on = f.profile === id;
            return h(
              'button',
              { type: 'button', class: `forge-opt${on ? ' is-on' : ''}`, disabled: dis, dataset: { profile: id }, onClick: () => set('profile', id, true) },
              dv('spread', B(on ? 'info' : tone, tag), on ? B('info', '当前已选') : null),
              h('strong', null, t),
              sub(d)
            );
          })
        ),
        swRow(npuOn ? '有线与无线全链路硬件转发加速' : '系统与多核网络加速', `多核中断均衡调度 · 处理器最高频率 ${c.cpu_max_mhz ? `${c.cpu_max_mhz} MHz` : NA}`, chk('hw_offload_optimize', false, dis)),
        dv(
          'spread',
          h('strong', null, '域名解析加速 (DNS)'),
          h('span', { class: 'mono section-sub' }, `${Array.isArray(c.dns_servers) && c.dns_servers.length ? c.dns_servers.join(', ') : '自动获取'} · 缓存 ${c.dns_cachesize ?? '--'}`)
        ),
        c.ipsec_gw_dns_active === true ? A('ok', '加密分流 DNS 保护生效中', '将完整保留现有分流解析上游，仅优化本地缓存容量。') : null,
        dv(
          'scenario-pills',
          ...DNS.map(([id, l]) =>
            bt(
              `scenario-pill${f.dns_preset === id ? ' active' : ''}`,
              l,
              () => {
                f.dns_preset = id;
                f.dns_optimize = id !== 'keep';
                st.dirty = true;
                paint();
              },
              { dataset: { dnsPreset: id }, disabled: dis }
            )
          )
        )
      )
    )
  );
}
