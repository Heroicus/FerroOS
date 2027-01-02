// SPDX-License-Identifier: GPL-2.0-only
// Apple CN App Store brand artwork registry + Complete Brand & Semantic Vector SVG Registry (zero grey monograms).
// Keep exact aliases: QQ Music is not QQ; WeCom is not WeChat; Bilibili Live has its own live badge.

import { svgEl } from './dom.js';
import { normalizeAppKey, resolveAppIconSpec, renderAppVectorSvg } from './app-icons-svg.js';

const icons = new Map();
const RASTER_BY_ID = new Map();

for (const [file, oafIds, ...aliases] of [
  ['quarkdrive.4761b23a.jpg', ['5604'], '夸克网盘', 'Quark Drive', 'Quark Cloud Drive', 'Quark Pan', 'com.quark.clouddrive', '夸克网盘-Live图无损，极速无广'],
  ['deepseek.ad987184.jpg', ['5413'], 'DeepSeek', 'DeepSeek AI', '深度求索', 'DeepSeek（深度求索）', 'com.deepseek.chat', 'DeepSeek - AI 智能助手'],
  ['doubao.87a47a6e.jpg', ['5414'], '豆包', 'doubao'],
  ['wechat.9a89741d.jpg', ['5101'], '微信', 'wechat', 'weixin'],
  ['douyin.dd351a91.jpg', ['5201'], '抖音', '抖音短视频', 'douyin', 'tiktok'],
  ['tencentdocs.c66e1359.jpg', ['5415'], '腾讯文档', 'tencent docs'],
  ['qq.a74dff5d.jpg', ['5102'], 'qq', '腾讯qq', '手机qq'],
  ['xhs.9cff8b97.jpg', ['5103'], '小红书', 'xiaohongshu', 'rednote'],
  ['bilibili.deb6468f.jpg', ['5203'], '哔哩哔哩', '哔哩哔哩动画', 'b站', 'bilibili'],
  ['alipay.16c88fcf.jpg', ['5506'], '支付宝', 'alipay'],
  ['taobao.36456c5c.jpg', ['5501'], '淘宝', '手机淘宝', '淘宝天猫', '天猫', 'taobao', 'tmall'],
  ['kuaishou.0e947d22.jpg', ['5202'], '快手', 'kuaishou', 'kwai'],
  ['tencentvideo.f6497d8c.jpg', ['5204'], '腾讯视频', 'tencent video', 'wetv'],
]) {
  const src = new URL(`../views/overview/brands/${file}`, import.meta.url).href;
  for (const id of oafIds) RASTER_BY_ID.set(id, src);
  for (const alias of aliases) icons.set(normalizeAppKey(alias), src);
}

// Virgin-style soft pastel vector glyphs for router packages & extensions (App Store & system packages).
const PKG_GLYPHS = {
  proxy: 'M12 3a9 9 0 1 0 0 18 9 9 0 0 0 0-18ZM3 12h18M12 3c-4.5 5-4.5 13 0 18 4.5-5 4.5-13 0-18Z',
  vpn: 'M12 2.8 19.5 6v5.2q0 6.8-7.5 10.2Q4.5 18 4.5 11.2V6ZM9 12l2 2 4-4',
  dns: 'M4 7h16M4 12h16M4 17h10M18 15l2 2-2 2',
  tunnel: 'M7 17L17 7M9 7h8v8M5 12a7 7 0 0 1 7-7',
  storage: 'M4 7.5A1.8 1.8 0 0 1 5.8 5.7h4l1.6 1.8h6.8A1.8 1.8 0 0 1 20 9.3v8.2a1.8 1.8 0 0 1-1.8 1.8H5.8A1.8 1.8 0 0 1 4 17.5V7.5Z',
  download: 'M12 4v12m-4.5-4.5L12 16l4.5-4.5M5 20h14',
  container: 'M12 3.5l8.5 4.5-8.5 4.5L3.5 8ZM3.5 12l8.5 4.5 8.5-4.5M3.5 16l8.5 4.5 8.5-4.5',
  terminal: 'M5 8l4.5 4L5 16m6.5 0H19',
  mesh: 'M3.5 9.5a13.5 13.5 0 0 1 17 0M6.8 13.2a8.8 8.8 0 0 1 10.4 0M10.2 16.8a2.6 2.6 0 0 1 3.6 0M12 19.2h.01',
  bolt: 'M13 2 4 14h7l-1 8 10-12h-8Z',
};

const PKG_RULES = [
  [/mihomo|clash|sing-?box|xray|v2ray|shadowsocks|trojan|hysteria|nikki|passwall|ssr|ipsec-gw/i, 'proxy', 'is-accent'],
  [/tailscale|zerotier|wireguard|ipsec|openvpn|easytier|n2n|tinc|strongswan|rp-pppoe/i, 'vpn', 'is-ok'],
  [/adguard|smartdns|mosdns|pihole|dnsmasq|unbound|coredns|chinadns/i, 'dns', 'is-ok'],
  [/lucky|frp[cs]?|ddns|ddnsto|caddy|nginx|haproxy|socat|cloudflared|ngrok|nps|zeronews|natpierce|miniupnp/i, 'tunnel', 'is-cyan'],
  [/aria2|transmission|qbittorrent|syncthing|rclone|baidupcs/i, 'download', 'is-warn'],
  [/openlist|alist|samba|ksmbd|cifs|nfs|webdav|minidlna|hd-?idle|usbutils|kmod-fs|ntfs|exfat|xfs|btrfs|fdisk|lsblk/i, 'storage', 'is-warn'],
  [/docker|podman|containerd|kmod-|kernel|ferro-base|opkg|apk|luci-/i, 'container', 'is-accent'],
  [/ttyd|openssh|dropbear|iperf|tcpdump|ethtool|htop|mtr|vnstat|nano|curl|wget|jq|tmux|screen|lsof|bandwhich|iftop/i, 'terminal', 'is-slate'],
  [/prplmesh|easymesh|zmesh|hostapd|wpad|wifi|mesh/i, 'mesh', 'is-accent'],
  [/sqm|cake|qos|wol|wakeonlan|etherwake|upnp|mwan3|pppoe|portal|watchdog/i, 'bolt', 'is-cyan'],
];

const CAT_RULES = [
  [/proxy_sec|proxy_security/i, 'proxy', 'is-accent'],
  [/mesh_remote/i, 'vpn', 'is-ok'],
  [/dns_ad/i, 'dns', 'is-ok'],
  [/ddns_nat/i, 'tunnel', 'is-cyan'],
  [/storage_dl/i, 'storage', 'is-warn'],
  [/net_tools|containers_tools|drivers_fs|system_core/i, 'container', 'is-accent'],
  [/user_ext/i, 'terminal', 'is-slate'],
];

function matchPkgGlyph(label, catId) {
  for (const [re, glyph, tone] of PKG_RULES) {
    if (re.test(label)) return { glyph, tone };
  }
  const cat = String(catId || '').trim();
  if (cat) {
    for (const [re, glyph, tone] of CAT_RULES) {
      if (re.test(cat)) return { glyph, tone };
    }
  }
  return null;
}

function makePkgGlyphNode(glyph, tone, size) {
  const box = document.createElement('span');
  box.className = `ov-brand-glyph ${tone}`;
  box.style.width = box.style.height = `${size}px`;
  box.setAttribute('aria-hidden', 'true');
  const gSize = Math.max(15, Math.round(size * 0.54));
  box.appendChild(svgEl('svg', {
    width: gSize, height: gSize, viewBox: '0 0 24 24',
    fill: 'none', stroke: 'currentColor', 'stroke-width': 1.85,
    'stroke-linecap': 'round', 'stroke-linejoin': 'round', 'aria-hidden': 'true',
  }, svgEl('path', { d: PKG_GLYPHS[glyph] || PKG_GLYPHS.container })));
  return box;
}

function lookupRasterSrc(label) {
  if (!label) return '';
  const idMatch = label.match(/^(?:oaf:|#)?(\d{1,5})$/i);
  if (idMatch && RASTER_BY_ID.has(idMatch[1])) return RASTER_BY_ID.get(idMatch[1]);
  return icons.get(normalizeAppKey(label)) || '';
}

export function renderStoreCategoryIcon(name, category, size = 40) {
  const label = String(name || '').trim();
  const pkg = matchPkgGlyph(label, category) || { glyph: 'container', tone: 'is-accent' };
  return makePkgGlyphNode(pkg.glyph, pkg.tone, size);
}

export function resolveAppIconMeta(name, catId = 0) {
  const label = String(name || '').trim();
  const src = lookupRasterSrc(label);
  if (src) return { kind: 'raster', id: normalizeAppKey(label), src };
  const vec = resolveAppIconSpec(label, catId);
  if (vec.kind === 'brand-svg') return { kind: 'brand-svg', id: vec.id, spec: vec.spec };
  const pkg = matchPkgGlyph(label, catId);
  if (pkg) return { kind: 'pkg-svg', id: pkg.glyph, pkg };
  return { kind: 'category-svg', id: vec.id, spec: vec.spec };
}

export function renderOverviewAppIcon(name, catId, size = 30) {
  const label = String(name || '').trim();
  const src = lookupRasterSrc(label);
  const renderVectorFallback = () => {
    const vec = resolveAppIconSpec(label, catId);
    if (vec.kind === 'brand-svg') return renderAppVectorSvg(vec.id, vec.spec, size);
    const pkg = matchPkgGlyph(label, catId);
    if (pkg) return makePkgGlyphNode(pkg.glyph, pkg.tone, size);
    return renderAppVectorSvg(vec.id, vec.spec, size);
  };
  if (!src) return renderVectorFallback();
  const img = document.createElement('img');
  img.className = 'ov-brand-image';
  img.alt = '';
  img.style.borderRadius = '22%';
  img.width = img.height = size;
  img.addEventListener('error', () => img.replaceWith(renderVectorFallback()), { once: true });
  img.src = src;
  return img;
}
