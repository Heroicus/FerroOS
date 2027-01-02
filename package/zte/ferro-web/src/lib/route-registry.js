// SPDX-License-Identifier: GPL-2.0-only
// FerroOS 6.5.0 Locked 10-Domain Menu Registry, 33 Submenus, 47 Canonical Routes & Deep-Link Aliases.

export const NAV_GROUPS = [
  { id: 'main', label: '核心管理' },
  { id: 'net', label: '网络配置' },
  { id: 'sys', label: '系统与扩展' },
];

export const NAV_DOMAINS = [
  {
    id: 'F1', menuId: 'M1', key: 'overview', title: '运行总览', icon: 'grid', group: 'main', defaultSub: 'overview', standalone: true,
    routes: [
      { id: 'overview', route: 'overview', title: '运行总览' },
      { id: 'timemachine', route: 'overview/timemachine', title: '运行回放' },
      { id: 'resources', route: 'overview/resources', title: '系统资源' },
      { id: 'connections', route: 'overview/connections', title: '连接列表' },
      { id: 'topology', route: 'overview/topology', title: '实时拓扑画布' },
    ],
  },
  {
    id: 'F3', menuId: 'M3', key: 'clients', title: '终端管理', icon: 'clients', group: 'main', defaultSub: 'list',
    routes: [
      { id: 'list', route: 'clients/list', title: '在线终端' },
      { id: 'policy', route: 'clients/policy', title: '终端管控' },
    ],
  },
  {
    id: 'F4', menuId: 'M4', key: 'traffic', title: '流控与加速', icon: 'sliders', group: 'main', defaultSub: 'qos',
    routes: [
      { id: 'routing', route: 'traffic/routing', title: '策略分流' },
      { id: 'qos', route: 'traffic/qos', title: '智能 QoS' },
      { id: 'lowlat', route: 'traffic/lowlat', title: '低延迟加速' },
      { id: 'apps', route: 'traffic/apps', title: '应用识别' },
    ],
    subAliases: { limits: 'limits', history: 'history' },
  },
  {
    id: 'F2', menuId: 'M2', key: 'wan', title: '宽带与光纤', icon: 'globe', group: 'net', defaultSub: 'multiwan',
    routes: [
      { id: 'pon', route: 'wan/pon', title: '光模块与 PON' },
      { id: 'multiwan', route: 'wan/multiwan', title: '宽带与多线' },
      { id: 'ipv6', route: 'wan/ipv6', title: 'IPv6 设置' },
      { id: 'iptv', route: 'wan/iptv', title: 'IPTV 专网' },
      { id: 'interfaces', route: 'wan/interfaces', title: '接口与端口' },
    ],
    subAliases: { usb: 'usb' },
  },
  {
    id: 'F5', menuId: 'M5', key: 'wireless', title: '无线与组网', icon: 'wifi', group: 'net', defaultSub: 'radios',
    routes: [
      { id: 'wifi7', route: 'wireless/wifi7', title: 'Wi-Fi 7 与射频' },
      { id: 'fttr', route: 'wireless/fttr', title: 'FTTR 从光猫' },
      { id: 'roam', route: 'wireless/roam', title: 'Mesh 与漫游' },
      { id: 'spectrum', route: 'wireless/spectrum', title: '信道分析' },
    ],
    subAliases: { radios: 'radios', ssids: 'ssids', mesh: 'mesh', roaming: 'roaming' },
  },
  {
    id: 'F6', menuId: 'M6', key: 'security', title: '安全与代理', icon: 'shield', group: 'net', defaultSub: 'firewall',
    routes: [
      { id: 'firewall', route: 'security/firewall', title: '防火墙' },
      { id: 'nat', route: 'security/nat', title: '端口转发与 NAT' },
      { id: 'vpn', route: 'security/vpn', title: 'VPN 组网' },
      { id: 'access', route: 'security/access', title: '管理与远程访问' },
    ],
    subAliases: { rules: 'rules', ipsec: 'ipsec', 'ipsec-gw': 'ipsec-gw', 'npu-proxy': 'npu-proxy', wireguard: 'wireguard', proxy: 'proxy', portal: 'portal', pppoe: 'pppoe' },
  },
  {
    id: 'F7', menuId: 'M7', key: 'services', title: '网络服务', icon: 'layers', group: 'net', defaultSub: 'dhcp',
    routes: [
      { id: 'lan', route: 'services/lan', title: '局域网设置' },
      { id: 'devices', route: 'services/devices', title: '网口与设备' },
      { id: 'dhcp', route: 'services/dhcp', title: 'DHCP 与局域网' },
      { id: 'dns', route: 'services/dns', title: 'DNS 策略' },
      { id: 'apps', route: 'services/apps', title: '动态域名' },
      { id: 'gate', route: 'services/gate', title: 'FerroGate 网关' },
      { id: 'storage', route: 'services/storage', title: '存储与共享' },
      { id: 'tools', route: 'services/tools', title: '网络工具箱' },
      { id: 'terminal', route: 'services/terminal', title: '终端与文件' },
    ],
    subAliases: { routes: 'routes', ddns: 'ddns', upnp: 'upnp', socat: 'socat', access: 'access', 'access-pppoe': 'access-pppoe' },
  },
  {
    id: 'F10', menuId: 'M10', key: 'store', title: '软件商店', icon: 'store', group: 'sys', defaultSub: 'extensions', defaultRoute: 'system/extensions', standalone: true,
    routes: [],
  },
  {
    id: 'F8', menuId: 'M8', key: 'lab', title: '诊断中心', icon: 'flask', group: 'sys', defaultSub: 'tools', defaultRoute: 'services/tools',
    routes: [
      { id: 'experiments', route: 'lab/experiments', title: '性能对比' },
      { id: 'probe', route: 'lab/probe', title: '链路探针' },
      { id: 'verdicts', route: 'lab/verdicts', title: '测试记录' },
    ],
    subAliases: { blackbox: 'blackbox', ab: 'ab', hwdiag: 'hwdiag' },
  },
  {
    id: 'F9', menuId: 'M9', key: 'system', title: '系统设置', icon: 'settings', group: 'sys', defaultSub: 'general',
    routes: [
      { id: 'setup', route: 'system/setup', title: '一键满速向导' },
      { id: 'general', route: 'system/general', title: '常规设置' },
      { id: 'ledger', route: 'system/ledger', title: '配置记录' },
      { id: 'artifacts', route: 'system/artifacts', title: '备份与恢复' },
      { id: 'ota', route: 'system/ota', title: '固件更新' },
      { id: 'extensions', route: 'system/extensions', title: '软件商店' },
      { id: 'services', route: 'system/services', title: '服务与计划' },
      { id: 'cron', route: 'system/cron', title: '计划任务' },
      { id: 'processes', route: 'system/processes', title: '运行进程' },
      { id: 'logs', route: 'system/logs', title: '日志与进程' },
      { id: 'maintenance', route: 'system/maintenance', title: '重启与维护' },
    ],
    subAliases: { packages: 'packages', transactions: 'transactions', backup: 'backup' },
  },
];

// Preserves 1:1 ordering with docs/ferroos/route-registry.yaml (47 canonical routes).
const CANONICAL_MENU_ORDER = ['M1', 'M3', 'M4', 'M2', 'M5', 'M6', 'M7', 'M9', 'M8'];

export const SIDEBAR_SUBMENUS = {
  overview: [],
  clients: [
    { route: 'clients/list', title: '在线终端' },
    { route: 'clients/policy', title: '分组与管控' },
  ],
  traffic: [
    { route: 'traffic/qos', title: '智能流控' },
    { route: 'traffic/apps', title: '应用管控' },
    { route: 'traffic/history', title: '流量统计' },
    { route: 'overview/connections', title: '活跃连接' },
  ],
  wan: [
    { route: 'wan/multiwan', title: '宽带与多线' },
    { route: 'wan/pon', title: '光模块与 PON' },
    { route: 'wan/interfaces', title: '接口与端口' },
    { route: 'wan/iptv', title: 'IPTV 专网' },
  ],
  wireless: [
    { route: 'wireless/radios', title: 'Wi-Fi 设置' },
    { route: 'wireless/mesh', title: '全屋组网' },
    { route: 'wireless/roaming', title: '无缝漫游' },
  ],
  security: [
    { route: 'security/firewall', title: '防火墙' },
    { route: 'security/nat', title: '端口转发与 NAT' },
    { route: 'security/proxy', title: '代理服务' },
    { route: 'security/vpn', title: 'VPN 组网' },
    { route: 'security/access', title: '管理与远程访问' },
  ],
  services: [
    { route: 'services/dhcp', title: 'DHCP 与局域网' },
    { route: 'services/dns', title: 'DNS 策略' },
    { route: 'services/access', title: '接入认证' },
    { route: 'services/ddns', title: '动态域名' },
    { route: 'services/gate', title: 'FerroGate 网关' },
    { route: 'services/storage', title: '存储与共享' },
  ],
  store: [],
  lab: [
    { route: 'services/tools', title: '网络工具箱' },
    { route: 'overview/resources', title: '系统资源' },
    { route: 'lab/hwdiag', title: '硬件引擎' },
    { route: 'lab/blackbox', title: '故障回放' },
  ],
  system: [
    { route: 'system/general', title: '常规设置' },
    { route: 'system/setup', title: '快速配置向导' },
    { route: 'system/ota', title: '固件更新' },
    { route: 'system/services', title: '服务与计划' },
    { route: 'system/logs', title: '日志与进程' },
    { route: 'system/backup', title: '备份与恢复' },
  ],
};

export const STANDALONE_ROUTE_DOMAIN = {
  overview: 'overview',
  'system/extensions': 'store',
};

export const ROUTE_ALIASES = {
  'overview/timemachine': { domain: 'lab', subRoute: 'blackbox', hash: '#lab/blackbox' },
  'traffic/connections': { domain: 'overview', subRoute: 'connections', hash: '#overview/connections' },
  'traffic/limits': { domain: 'clients', subRoute: 'list', hash: '#clients/list' },
  'traffic/routing': { domain: 'wan', subRoute: 'multiwan', hash: '#wan/multiwan', tab: 'routes' },
  'traffic/lowlat': { domain: 'traffic', subRoute: 'qos', hash: '#traffic/qos', tab: 'lowlat' },
  'traffic/iface-limits': { domain: 'traffic', subRoute: 'qos', hash: '#traffic/qos', tab: 'iface' },
  'wan/uplink': { domain: 'wan', subRoute: 'multiwan', hash: '#wan/multiwan' },
  'wan/pon-alarms': { domain: 'wan', subRoute: 'pon', hash: '#wan/pon', tab: 'status' },
  'wan/port-vlan': { domain: 'wan', subRoute: 'interfaces', hash: '#wan/interfaces', tab: 'devices' },
  'wireless/fttr': { domain: 'wireless', subRoute: 'mesh', hash: '#wireless/mesh', tab: 'fttr' },
  'wireless/smart': { domain: 'wireless', subRoute: 'roaming', hash: '#wireless/roaming', tab: 'tuning' },
  'wireless/wifi-smart': { domain: 'wireless', subRoute: 'roaming', hash: '#wireless/roaming', tab: 'tuning' },
  'clients/behavior': { domain: 'clients', subRoute: 'policy', hash: '#clients/policy', tab: 'web' },
  'security/portal': { domain: 'services', subRoute: 'access', hash: '#services/access' },
  'security/pppoe': { domain: 'services', subRoute: 'access-pppoe', hash: '#services/access-pppoe' },
  'security/lan-guard': { domain: 'security', subRoute: 'firewall', hash: '#security/firewall', tab: 'languard' },
  'security/web-port': { domain: 'security', subRoute: 'access', hash: '#security/access', tab: 'ssh' },
  'services/lan': { domain: 'services', subRoute: 'dhcp', hash: '#services/dhcp', tab: 'lan' },
  'services/routes': { domain: 'services', subRoute: 'dhcp', hash: '#services/dhcp', tab: 'routes' },
  'services/devices': { domain: 'wan', subRoute: 'interfaces', hash: '#wan/interfaces', tab: 'devices' },
  'services/socat': { domain: 'security', subRoute: 'nat', hash: '#security/nat', tab: 'ipv6' },
  'services/upnp': { domain: 'security', subRoute: 'nat', hash: '#security/nat', tab: 'upnp' },
  'services/speedtest': { domain: 'services', subRoute: 'tools', hash: '#services/tools', tab: 'speed' },
  'system/resources': { domain: 'overview', subRoute: 'resources', hash: '#overview/resources' },
  'system/power': { domain: 'system', subRoute: 'general', hash: '#system/general', tab: 'power' },
  'system/packages': { domain: 'system', subRoute: 'extensions', hash: '#system/extensions' },
  'system/ops-quick': { domain: 'system', subRoute: 'services', hash: '#system/services', tab: 'cron' },
  store: { domain: 'system', subRoute: 'extensions', hash: '#system/extensions' },
  'store/extensions': { domain: 'system', subRoute: 'extensions', hash: '#system/extensions' },
};

export const SIDEBAR_SUB_ALIASES = {
  'overview/overview': 'overview',
  'clients/behavior': 'clients/policy',
  'traffic/connections': 'overview/connections',
  'traffic/lowlat': 'traffic/qos',
  'traffic/iface-limits': 'traffic/qos',
  'wan/ipv6': 'wan/interfaces',
  'wan/usb': 'wan/multiwan',
  'wan/uplink': 'wan/multiwan',
  'wan/pon-alarms': 'wan/pon',
  'wan/port-vlan': 'wan/interfaces',
  'wireless/fttr': 'wireless/mesh',
  'wireless/ssids': 'wireless/radios',
  'wireless/wifi7': 'wireless/radios',
  'wireless/spectrum': 'wireless/radios',
  'wireless/roam': 'wireless/roaming',
  'wireless/smart': 'wireless/roaming',
  'wireless/wifi-smart': 'wireless/roaming',
  'security/rules': 'security/firewall',
  'security/lan-guard': 'security/firewall',
  'security/ipsec': 'security/vpn',
  'security/ipsec-gw': 'security/proxy',
  'security/npu-proxy': 'security/proxy',
  'security/wireguard': 'security/vpn',
  'security/ddnsto': 'security/access',
  'security/web-port': 'security/access',
  'services/lan': 'services/dhcp',
  'services/routes': 'services/dhcp',
  'services/devices': 'wan/interfaces',
  'services/access-pppoe': 'services/access',
  'services/apps': 'services/ddns',
  'services/upnp': 'security/nat',
  'services/socat': 'security/nat',
  'services/terminal': 'services/tools',
  'services/speedtest': 'services/tools',
  'system/resources': 'overview/resources',
  'system/power': 'system/general',
  'system/ops-quick': 'system/services',
  'system/artifacts': 'system/backup',
  'system/maintenance': 'system/backup',
  'system/transactions': 'system/backup',
  'system/processes': 'system/logs',
  'system/cron': 'system/services',
  'system/ledger': 'system/backup',
  'system/packages': 'system/extensions',
  'store/extensions': 'system/extensions',
  'lab/experiments': 'lab/hwdiag',
  'lab/probe': 'lab/hwdiag',
  'lab/verdicts': 'lab/hwdiag',
  'lab/ab': 'lab/hwdiag',
};

export const ROUTE_PAGE_TITLES = {
  'system/setup': '一键满速向导',
  'overview/topology': '实时拓扑画布',
};

export const EXTRA_SEARCH_ENTRIES = [
  { domain: 'overview', domainTitle: '运行总览', route: 'overview', title: '运行总览', keywords: '首页 总览 仪表盘 光路 拓扑 流量 端口 概览' },
  { domain: 'overview', domainTitle: '运行总览', route: 'overview/topology', title: '实时网络与网关拓扑画布', keywords: '拓扑 画布 硬件 数据面 网关 反代 隧道 实时 qps 流量' },
  { domain: 'system', domainTitle: '系统设置', route: 'system/setup', title: '一键满速配置向导', keywords: '新手 向导 一键 优化 满速 提速 跑不满 千兆 2.5g 初始化' },
  { domain: 'clients', domainTitle: '终端管理', route: 'clients/list', title: '在线终端与硬件限速', keywords: '设备 终端 限速 速率 上行 下行 配额 黑名单 mac' },
  { domain: 'clients', domainTitle: '终端管理', route: 'clients/policy', title: '终端分组、接入控制与网址管控', keywords: '分组 管控 策略 连接数 connlimit 分时段 定时 断网 黑名单 网址' },
  { domain: 'traffic', domainTitle: '流控与加速', route: 'traffic/qos', title: '智能流控与低延迟加速', keywords: 'qos sqm 延迟 游戏 满速 流控 队列 接口限速' },
  { domain: 'traffic', domainTitle: '流控与加速', route: 'traffic/apps', title: '应用识别与多选应用策略', keywords: '应用 识别 拦截 限速 自定义 协议 特征库 微信 抖音 游戏' },
  { domain: 'traffic', domainTitle: '流控与加速', route: 'traffic/history', title: '流量统计与排行榜 (24h/7d/30d)', keywords: '流量 报表 统计 排行 导出 csv 历史' },
  { domain: 'traffic', domainTitle: '流控与加速', route: 'overview/connections', title: '活跃连接与会话追踪', keywords: '活跃 连接 会话 conntrack 流量 五元组 加速' },
  { domain: 'wan', domainTitle: '宽带与光纤', route: 'wan/multiwan', title: '宽带线路、多线负载与策略路由', keywords: '宽带 拨号 pppoe 多拨 重拨 电信 联通 移动 教育网 权重 均衡 分流' },
  { domain: 'wan', domainTitle: '宽带与光纤', route: 'wan/pon', title: '光模块、PON 注册与光衰', keywords: '光猫 pon gpon xgpon epon loid sn 光功率 光衰' },
  { domain: 'wan', domainTitle: '宽带与光纤', route: 'wan/interfaces', title: '接口与端口 (IPv6 / SFP / VLAN)', keywords: '接口 设备 网桥 lan wan wan6 ipv6 pd sfp 2.5g vlan' },
  { domain: 'wireless', domainTitle: '无线与组网', route: 'wireless/radios', title: 'Wi-Fi 7 MLO 与射频信道设置', keywords: 'wifi ssid 密码 名称 信道 频宽 功率 mlo mru 射频 2.4g 5g 访客 频谱' },
  { domain: 'wireless', domainTitle: '无线与组网', route: 'wireless/mesh', title: '全屋组网（Mesh 拓扑与 FTTR 光衰）', keywords: 'mesh 组网 全屋 子路由 回程 配对 纳管 prplmesh fttr 从光猫' },
  { domain: 'wireless', domainTitle: '无线与组网', route: 'wireless/fttr', title: 'FTTR 光口、激光安全与光衰诊断', keywords: 'fttr 从光猫 光口 激光 光衰 omci 分光器 光功率' },
  { domain: 'security', domainTitle: '安全与代理', route: 'security/firewall', title: '防火墙、局域网防护与入侵防护', keywords: '防火墙 规则 端口 放行 拦截 alg 防私接' },
  { domain: 'security', domainTitle: '安全与代理', route: 'security/firewall?tab=ips', title: '入侵防护与端口敲门', keywords: '入侵 防护 ips 黑名单 封禁 端口敲门 knock 隐身 爆破' },
  { domain: 'security', domainTitle: '安全与代理', route: 'security/nat', title: '端口转发、UPnP 与 DMZ', keywords: '端口转发 端口映射 nat dmz upnp' },
  { domain: 'security', domainTitle: '安全与代理', route: 'security/nat?tab=ipv6', title: 'IPv4/IPv6 端口转发 (socat)', keywords: 'socat ipv6 ipv4 端口转发 转发 映射 穿透 services/socat' },
  { domain: 'security', domainTitle: '安全与代理', route: 'security/proxy', title: '代理服务 (NPU 硬件隧道 / IPsec / 订阅代理)', keywords: '全局 代理 梯子 ipsec 分流 sing-box xray mihomo tproxy' },
  { domain: 'security', domainTitle: '安全与代理', route: 'security/vpn', title: 'VPN 组网 (WireGuard / IPsec)', keywords: 'vpn wireguard ipsec 隧道 异地组网' },
  { domain: 'security', domainTitle: '安全与代理', route: 'security/access', title: '管理与远程访问 (SSH / HTTPS / DDNSTO)', keywords: '访问 密码 会话 ssh https ddnsto 远程控制 内网穿透' },
  { domain: 'services', domainTitle: '网络服务', route: 'services/dhcp', title: 'DHCP、局域网与静态路由', keywords: 'dhcp 静态绑定 租约 arp 邻居 lan 局域网 静态路由 网关 路由表' },
  { domain: 'services', domainTitle: '网络服务', route: 'services/dns', title: 'DNS 策略与上游解析', keywords: 'dns 解析 缓存 上游 doh hosts' },
  { domain: 'services', domainTitle: '网络服务', route: 'services/dhcp?tab=routes', title: '静态路由与局域网网段', keywords: 'lan 局域网 静态路由 网关 路由表' },
  { domain: 'services', domainTitle: '网络服务', route: 'services/access', title: '接入认证 (访客 Portal / PPPoE 服务器)', keywords: 'portal 访客 认证 门户 授权码 pppoe 拨号 服务器 账号' },
  { domain: 'services', domainTitle: '网络服务', route: 'services/ddns', title: '动态域名 (DDNS)', keywords: 'ddns 动态域名 解析' },
  { domain: 'services', domainTitle: '网络服务', route: 'services/gate', title: 'FerroGate 反向代理、自动 SSL 与 STUN 穿透', keywords: 'ferrogate 网关 反向代理 协议分流 sni ssl acme 证书 stun nat1 穿透 waf' },
  { domain: 'services', domainTitle: '网络服务', route: 'services/storage', title: '存储与共享 (USB / SMB / 远程 CIFS)', keywords: '存储 共享 usb 磁盘 挂载 smb ksmbd samba cifs 文件' },
  { domain: 'store', domainTitle: '软件商店', route: 'system/extensions', title: '软件商店与扩展插件管理', keywords: '软件商店 软件包 插件 apk 安装 卸载 升级 tailscale zerotier frpc aria2' },
  { domain: 'lab', domainTitle: '诊断中心', route: 'services/tools', title: '网络工具箱 (连通性 / 测速 / 终端)', keywords: 'ping traceroute nslookup 诊断 测速 iperf3 终端 端口镜像' },
  { domain: 'lab', domainTitle: '诊断中心', route: 'overview/resources', title: '系统资源与芯片温控', keywords: '资源 cpu 内存 温度 npu 硬件 负载' },
  { domain: 'lab', domainTitle: '诊断中心', route: 'lab/hwdiag', title: '硬件引擎与加密硬解诊断', keywords: 'npu 硬件加速 zcam sec 加密 引擎 诊断 链路' },
  { domain: 'lab', domainTitle: '诊断中心', route: 'lab/blackbox', title: '故障回放与 17 分钟运行黑匣子', keywords: '黑匣子 回放 时间轴 冻结 故障 导出' },
  { domain: 'system', domainTitle: '系统设置', route: 'system/general', title: '常规设置与性能能效管理', keywords: '常规 主机名 时区 led ntp 能效 节能 休眠' },
  { domain: 'system', domainTitle: '系统设置', route: 'system/ota', title: '固件在线升级与本地刷写 (OTA)', keywords: '固件 升级 ota 刷机 分区 槽位' },
  { domain: 'system', domainTitle: '系统设置', route: 'system/services', title: '系统服务与计划任务 (Cron)', keywords: '服务 启动项 计划任务 cron 定时重启' },
  { domain: 'system', domainTitle: '系统设置', route: 'system/logs', title: '系统日志与运行进程', keywords: '日志 内核 进程 内存 排查' },
  { domain: 'system', domainTitle: '系统设置', route: 'system/backup', title: '备份恢复与重启维护', keywords: '备份 恢复 重启 恢复出厂 维护' },
  { domain: 'system', domainTitle: '系统设置', route: 'system/ledger', title: '事务账本与配置回滚', keywords: '事务 账本 回滚 保护 8域 tx ledger rollback' },
];

export function getAllCanonicalRoutes() {
  const byMenu = new Map(NAV_DOMAINS.map((d) => [d.menuId, d]));
  const out = [];
  for (const menuId of CANONICAL_MENU_ORDER) {
    const d = byMenu.get(menuId);
    if (!d) continue;
    for (const r of d.routes) {
      out.push({ domain: d.key, menuId: d.menuId, domainTitle: d.title, ...r });
    }
  }
  return out;
}
