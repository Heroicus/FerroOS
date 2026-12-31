// SPDX-License-Identifier: GPL-2.0-only
// Global Services & FerroOS App Store Vector Icon Recipes + Monogram Map (viewBox="0 0 24 24").

export const APP_GLYPHS = {
  wechat: 'M9.5 6.5c-3 0-5.5 2-5.5 4.4 0 1.3.8 2.5 2 3.3l-.5 1.8 1.9-.9c.7.2 1.4.3 2.1.3m5-4.4c-2.6 0-4.7 1.6-4.7 3.7s2.1 3.7 4.7 3.7c.6 0 1.2-.1 1.7-.3l1.6.8-.4-1.5c1-.7 1.6-1.7 1.6-2.7 0-2.1-2.1-3.7-4.5-3.7Z',
  github: 'M7 6a2 2 0 1 0 0 4 2 2 0 0 0 0-4Zm10 1a2 2 0 1 0 0 4 2 2 0 0 0 0-4ZM7 14a2 2 0 1 0 0 4 2 2 0 0 0 0-4ZM7 10v4m10-3c0 3-3 3-10 3',
  telegram: 'M20 5 3.5 11.5l5.5 2.2L17 8l-6 7v4l2.8-2.6 3.7 2.1Z',
  youtube: 'M3.5 8.5Q3.5 6 6 6h12q2.5 0 2.5 2.5v7Q20.5 18 18 18H6q-2.5 0-2.5-2.5ZM10 9.5l5.5 2.5-5.5 2.5Z',
  discord: 'M8.5 7.5a12 12 0 0 1 7 0L17 6.5c1.8 1.6 3 4.5 3 8.5-1.5 1.3-3.2 2-4.5 2l-1-1.6m-5 0-1 1.6c-1.3 0-3-.7-4.5-2 0-4 1.2-6.9 3-8.5Zm1 5.5h.01m5 0h.01',
  steam: 'M15.5 8.5a3 3 0 1 0 0 6 3 3 0 0 0 0-6ZM9 15a2.2 2.2 0 1 0 0 4.4A2.2 2.2 0 0 0 9 15Zm-5-1.5 3.5 1.7m3.2.8 3.2-2.8',
  apple: 'M12 7c1.6-1.4 3.5-1.4 4.8-.2 1.6 1.5 1.7 4.4.4 7.4-.9 2-2 3.3-3.2 3.3-.8 0-1.3-.4-2-.4s-1.2.4-2 .4c-1.2 0-2.3-1.3-3.2-3.3C5.5 11.2 5.6 8.3 7.2 6.8 8.5 5.6 10.4 5.6 12 7Zm0-3c.6 1.2 1.8 1.6 2.6 1.5',
};

export const GLOBAL_BRAND_ICON_SPECS = {
  game: {
    bg: '#0284C7',
    shapes: [
      ['path', { d: 'M7.4 8.8h9.2c1.8 0 2.7 1.3 3 3.1l.6 3.5c.2 1.5-1 2.4-2.1 1.6l-1.9-1.6H7.8l-1.9 1.6c-1.1.8-2.3-.1-2.1-1.6l.6-3.5c.3-1.8 1.2-3.1 3-3.1Z', fill: '#FFFFFF' }],
      ['path', { d: 'M8.8 11.2v2.4M7.6 12.4h2.4', stroke: '#0284C7', 'stroke-width': 1.45, 'stroke-linecap': 'round' }],
      ['circle', { cx: 15.2, cy: 11.8, r: 0.85, fill: '#0284C7' }],
      ['circle', { cx: 16.8, cy: 13.1, r: 0.85, fill: '#0284C7' }],
    ],
  },
  appletv: {
    bg: '#1E293B',
    sheen: 0.14,
    shapes: [['path', { d: 'M8.5 7.6v8.8l7.4-4.4-7.4-4.4Z', fill: '#F8FAFC' }]],
  },
  apple: {
    bg: '#1E293B',
    sheen: 0.14,
    shapes: [
      ['path', { d: 'M12 8.4c1.3-1.1 2.8-1.1 3.9-.1 1.3 1.2 1.4 3.6.3 6.1-.7 1.6-1.6 2.7-2.6 2.7-.6 0-1.1-.3-1.6-.3s-1 .3-1.6.3c-1 0-1.9-1.1-2.6-2.7-1.1-2.5-1-4.9.3-6.1 1.1-1 2.6-1 3.9.1Z', fill: '#FFFFFF' }],
      ['path', { d: 'M12.2 5.4c.5 1 1.5 1.4 2.2 1.3-.1-.9-.8-1.7-2.2-1.3Z', fill: '#FFFFFF' }],
    ],
  },
  steam: {
    bg: '#171A21',
    sheen: 0.12,
    shapes: [
      ['circle', { cx: 15, cy: 9.2, r: 3.4, stroke: '#66C0F4', 'stroke-width': 1.9 }],
      ['circle', { cx: 15, cy: 9.2, r: 1.3, fill: '#66C0F4' }],
      ['path', { d: 'M4 16.5l5.4 2.2a2.4 2.4 0 1 0 1.8-4.4L14 11.8', stroke: '#C7D5E0', 'stroke-width': 2, 'stroke-linecap': 'round' }],
    ],
  },
  github: {
    bg: '#1E293B',
    sheen: 0.14,
    shapes: [
      ['circle', { cx: 8.2, cy: 7.5, r: 1.7, stroke: '#FFFFFF', 'stroke-width': 1.6 }],
      ['circle', { cx: 15.8, cy: 8.8, r: 1.7, stroke: '#FFFFFF', 'stroke-width': 1.6 }],
      ['circle', { cx: 8.2, cy: 16.5, r: 1.7, stroke: '#FFFFFF', 'stroke-width': 1.6 }],
      ['path', { d: 'M8.2 9.2v5.6M15.8 10.5c0 2.5-2.2 3.2-7.6 3.2', stroke: '#FFFFFF', 'stroke-width': 1.65, 'stroke-linecap': 'round' }],
    ],
  },
  youtube: {
    bg: '#FF0033',
    shapes: [
      ['rect', { x: 4.8, y: 7, width: 14.4, height: 10, rx: 3, fill: '#FFFFFF' }],
      ['path', { d: 'M10.4 9.6v4.8l4.4-2.4-4.4-2.4Z', fill: '#FF0033' }],
    ],
  },
  telegram: {
    bg: '#24A1DE',
    shapes: [['path', { d: 'M18.4 6.4 5.2 11.6l4.3 1.6 6.4-4.6-4.8 5.4v3.1l2.2-2 3 1.7 2.1-10.4Z', fill: '#FFFFFF' }]],
  },
  discord: {
    bg: '#5865F2',
    shapes: [
      ['path', { d: 'M8.2 7.8a10.5 10.5 0 0 1 7.6 0l1 .8c1.4 1.5 2.2 4 2.2 7.1-1.2 1.1-2.6 1.7-3.8 1.7l-.8-1.3h-4.8l-.8 1.3c-1.2 0-2.6-.6-3.8-1.7 0-3.1.8-5.6 2.2-7.1l1-.8Z', fill: '#FFFFFF' }],
      ['circle', { cx: 9.8, cy: 12.6, r: 1.05, fill: '#5865F2' }],
      ['circle', { cx: 14.2, cy: 12.6, r: 1.05, fill: '#5865F2' }],
    ],
  },
  spotify: {
    bg: '#1DB954',
    shapes: [
      ['path', { d: 'M6.8 9.4c3.4-1 7.2-.8 10.4.7M7.6 12.4c2.8-.8 5.8-.6 8.6.6M8.5 15.2c2.1-.6 4.4-.4 6.5.5', stroke: '#0F172A', 'stroke-width': 1.85, 'stroke-linecap': 'round' }],
    ],
  },
  netflix: {
    bg: '#141414',
    sheen: 0.12,
    shapes: [
      ['path', { d: 'M8.2 6.2v11.6M15.8 6.2v11.6', stroke: '#B91C1C', 'stroke-width': 2.3, 'stroke-linecap': 'round' }],
      ['path', { d: 'M8.2 6.2 15.8 17.8', stroke: '#EF4444', 'stroke-width': 2.5, 'stroke-linecap': 'round' }],
    ],
  },
  doc: {
    bg: '#2563EB',
    shapes: [
      ['rect', { x: 6.2, y: 5.5, width: 11.6, height: 13, rx: 2, fill: '#FFFFFF' }],
      ['path', { d: 'M8.8 9.5h6.4M8.8 12.2h6.4M8.8 14.9h4.2', stroke: '#2563EB', 'stroke-width': 1.5, 'stroke-linecap': 'round' }],
    ],
  },
  meeting: {
    bg: '#006EFF',
    shapes: [
      ['rect', { x: 5.2, y: 7.6, width: 9.8, height: 8.8, rx: 2.2, fill: '#FFFFFF' }],
      ['path', { d: 'M15 10.6l3.8-2.2v7.2L15 13.4v-2.8Z', fill: '#93C5FD' }],
    ],
  },
  capcut: {
    bg: '#1E293B',
    sheen: 0.14,
    shapes: [
      ['path', { d: 'M7 8.2 17 15.8M17 8.2 7 15.8', stroke: '#FFFFFF', 'stroke-width': 2.1, 'stroke-linecap': 'round' }],
      ['circle', { cx: 7, cy: 8.2, r: 1.5, fill: '#38BDF8' }],
      ['circle', { cx: 7, cy: 15.8, r: 1.5, fill: '#38BDF8' }],
    ],
  },
  news: {
    bg: '#EF4444',
    shapes: [
      ['rect', { x: 5.6, y: 6.4, width: 12.8, height: 11.2, rx: 2.2, fill: '#FFFFFF' }],
      ['rect', { x: 7.6, y: 8.5, width: 4, height: 3.6, rx: 0.8, fill: '#EF4444' }],
      ['path', { d: 'M13.2 9h3.2M13.2 11.5h3.2M7.6 14.5h8.8', stroke: '#EF4444', 'stroke-width': 1.4, 'stroke-linecap': 'round' }],
    ],
  },
  live: {
    bg: '#F59E0B',
    shapes: [
      ['circle', { cx: 12, cy: 12, r: 2.2, fill: '#FFFFFF' }],
      ['path', { d: 'M8.5 8.5a5 5 0 0 0 0 7M15.5 8.5a5 5 0 0 1 0 7M6.2 6.2a8.2 8.2 0 0 0 0 11.6M17.8 6.2a8.2 8.2 0 0 1 0 11.6', stroke: '#FFFFFF', 'stroke-width': 1.6, 'stroke-linecap': 'round' }],
    ],
  },
  coolapk: {
    bg: '#11AB60',
    shapes: [
      ['circle', { cx: 9.5, cy: 12, r: 3.2, stroke: '#FFFFFF', 'stroke-width': 2 }],
      ['path', { d: 'M13.5 8.8 17.5 12l-4 3.2', stroke: '#FFFFFF', 'stroke-width': 2, 'stroke-linecap': 'round', 'stroke-linejoin': 'round' }],
    ],
  },
  spark: {
    bg: '#10A37F',
    shapes: [
      ['circle', { cx: 12, cy: 12, r: 5.8, stroke: '#FFFFFF', 'stroke-width': 1.8 }],
      ['path', { d: 'M12 6.2v11.6M6.2 12h11.6M8 8l8 8M16 8l-8 8', stroke: '#FFFFFF', 'stroke-width': 1.3, 'stroke-linecap': 'round' }],
    ],
  },
  sunburst: {
    bg: '#D97757',
    shapes: [['path', { d: 'M12 5.5v13M5.5 12h13M7.4 7.4l9.2 9.2M16.6 7.4l-9.2 9.2', stroke: '#FFFFFF', 'stroke-width': 2, 'stroke-linecap': 'round' }]],
  },
  google: {
    bg: '#FFFFFF',
    sheen: 0,
    shapes: [
      ['rect', { x: 0.5, y: 0.5, width: 23, height: 23, rx: 5.5, stroke: '#CBD5E1', 'stroke-width': 1 }],
      ['path', { d: 'M16.8 12.2H12v2.4h2.8a3 3 0 1 1-.9-3.5l1.8-1.8A5.6 5.6 0 1 0 17.5 12c0-.4 0-.7-.1-1h-.6Z', fill: '#2563EB' }],
    ],
  },
  instagram: {
    bg: '#E1306C',
    shapes: [
      ['rect', { x: 5.8, y: 5.8, width: 12.4, height: 12.4, rx: 3.6, stroke: '#FFFFFF', 'stroke-width': 1.8 }],
      ['circle', { cx: 12, cy: 12, r: 2.9, stroke: '#FFFFFF', 'stroke-width': 1.8 }],
      ['circle', { cx: 15.5, cy: 8.5, r: 0.85, fill: '#FFFFFF' }],
    ],
  },
  whatsapp: {
    bg: '#25D366',
    shapes: [
      ['path', { d: 'M12 5.5a6.3 6.3 0 0 0-5.4 9.5L5.8 18.2l3.3-.8A6.3 6.3 0 1 0 12 5.5Z', fill: '#FFFFFF' }],
      ['path', { d: 'M9.8 10.1c.3 1.8 1.9 3.4 3.8 3.8', stroke: '#25D366', 'stroke-width': 1.8, 'stroke-linecap': 'round' }],
    ],
  },
  xwing: {
    bg: '#0F172A',
    sheen: 0.12,
    shapes: [['path', { d: 'M7.2 6.8 16.8 17.2M16.8 6.8 7.2 17.2', stroke: '#FFFFFF', 'stroke-width': 2.1, 'stroke-linecap': 'round' }]],
  },
  mihomo: {
    bg: '#2563EB',
    shapes: [
      ['path', { d: 'M5.2 16.8V9.2l3.8-3 3 2.4 3-2.4 3.8 3v7.6a1.8 1.8 0 0 1-1.8 1.8H7a1.8 1.8 0 0 1-1.8-1.8Z', fill: '#FFFFFF' }],
      ['circle', { cx: 9.6, cy: 13, r: 1.2, fill: '#1D4ED8' }],
      ['circle', { cx: 14.4, cy: 13, r: 1.2, fill: '#1D4ED8' }],
    ],
  },
  tailscale: {
    bg: '#1E293B',
    sheen: 0.14,
    shapes: [
      ['circle', { cx: 7.2, cy: 7.2, r: 1.55, fill: '#94A3B8', 'fill-opacity': 0.45 }],
      ['circle', { cx: 12, cy: 7.2, r: 1.65, fill: '#FFFFFF' }],
      ['circle', { cx: 16.8, cy: 7.2, r: 1.55, fill: '#94A3B8', 'fill-opacity': 0.45 }],
      ['circle', { cx: 7.2, cy: 12, r: 1.65, fill: '#FFFFFF' }],
      ['circle', { cx: 12, cy: 12, r: 1.65, fill: '#FFFFFF' }],
      ['circle', { cx: 16.8, cy: 12, r: 1.65, fill: '#FFFFFF' }],
      ['circle', { cx: 7.2, cy: 16.8, r: 1.55, fill: '#94A3B8', 'fill-opacity': 0.45 }],
      ['circle', { cx: 12, cy: 16.8, r: 1.65, fill: '#FFFFFF' }],
      ['circle', { cx: 16.8, cy: 16.8, r: 1.55, fill: '#94A3B8', 'fill-opacity': 0.45 }],
    ],
  },
  zerotier: {
    bg: '#D97706',
    shapes: [
      ['path', { d: 'M7 6.8h10M12 6.8v10.8', stroke: '#FFFFFF', 'stroke-width': 2.1, 'stroke-linecap': 'round' }],
      ['circle', { cx: 12, cy: 12.4, r: 4.1, stroke: '#FEF3C7', 'stroke-width': 1.85 }],
    ],
  },
  adguard: {
    bg: '#10B981',
    shapes: [
      ['path', { d: 'M12 4.2 5.6 7v4.8c0 4.3 2.7 8.1 6.4 9.5 3.7-1.4 6.4-5.2 6.4-9.5V7L12 4.2Z', fill: '#FFFFFF', 'fill-opacity': 0.24, stroke: '#FFFFFF', 'stroke-width': 1.75 }],
      ['path', { d: 'M9 12.2l2 2 4.2-4.3', stroke: '#FFFFFF', 'stroke-width': 2, 'stroke-linecap': 'round', 'stroke-linejoin': 'round' }],
    ],
  },
  lucky: {
    bg: '#0284C7',
    shapes: [
      ['circle', { cx: 9.6, cy: 9.6, r: 3.1, fill: '#FFFFFF', 'fill-opacity': 0.92 }],
      ['circle', { cx: 14.4, cy: 9.6, r: 3.1, fill: '#FFFFFF', 'fill-opacity': 0.72 }],
      ['circle', { cx: 9.6, cy: 14.4, r: 3.1, fill: '#FFFFFF', 'fill-opacity': 0.72 }],
      ['circle', { cx: 14.4, cy: 14.4, r: 3.1, fill: '#FFFFFF', 'fill-opacity': 0.92 }],
    ],
  },
  openlist: {
    bg: '#F59E0B',
    shapes: [
      ['path', { d: 'M4.8 7.8A1.8 1.8 0 0 1 6.6 6h3.6l1.6 1.8h5.6A1.8 1.8 0 0 1 19.2 9.6v7A1.8 1.8 0 0 1 17.4 18.4H6.6a1.8 1.8 0 0 1-1.8-1.8V7.8Z', fill: '#FFFFFF' }],
      ['path', { d: 'M8.8 13.2h6.4', stroke: '#D97706', 'stroke-width': 1.65, 'stroke-linecap': 'round' }],
    ],
  },
  aria2: {
    bg: '#4F46E5',
    shapes: [['path', { d: 'M12 5.4v9m0 0-3.6-3.6m3.6 3.6 3.6-3.6M6.4 18.2h11.2', stroke: '#FFFFFF', 'stroke-width': 2.05, 'stroke-linecap': 'round', 'stroke-linejoin': 'round' }]],
  },
  docker: {
    bg: '#0EA5E9',
    shapes: [
      ['rect', { x: 5.2, y: 10, width: 3.1, height: 2.8, rx: 0.6, fill: '#FFFFFF' }],
      ['rect', { x: 9.1, y: 10, width: 3.1, height: 2.8, rx: 0.6, fill: '#FFFFFF' }],
      ['rect', { x: 13, y: 10, width: 3.1, height: 2.8, rx: 0.6, fill: '#FFFFFF' }],
      ['rect', { x: 9.1, y: 6.4, width: 3.1, height: 2.8, rx: 0.6, fill: '#FFFFFF', 'fill-opacity': 0.85 }],
      ['path', { d: 'M4.4 14h14c1.1 0 2-.5 2.4-1.3-.8 3.4-3.5 5.4-8.4 5.4-4.6 0-7.2-1.7-8-4.1Z', fill: '#FFFFFF' }],
    ],
  },
  smartdns: {
    bg: '#0D9488',
    shapes: [
      ['circle', { cx: 12, cy: 12, r: 6.8, stroke: '#FFFFFF', 'stroke-width': 1.75 }],
      ['path', { d: 'M5.4 12h13.2M12 5.4c2.2 2 2.2 11.2 0 13.2M12 5.4c-2.2 2-2.2 11.2 0 13.2', stroke: '#FFFFFF', 'stroke-width': 1.35 }],
    ],
  },
  frpc: {
    bg: '#2563EB',
    shapes: [['path', { d: 'M7.4 8.4 3.8 12l3.6 3.6M16.6 8.4l3.6 3.6-3.6 3.6M13.8 5.8l-3.6 12.4', stroke: '#FFFFFF', 'stroke-width': 1.95, 'stroke-linecap': 'round', 'stroke-linejoin': 'round' }]],
  },
  wireguard: {
    bg: '#DC2626',
    shapes: [
      ['circle', { cx: 12, cy: 12, r: 6.2, stroke: '#FFFFFF', 'stroke-width': 1.85 }],
      ['circle', { cx: 12, cy: 12, r: 2.4, fill: '#FFFFFF' }],
      ['path', { d: 'M12 5.8v3.8M17.4 15.2l-3.2-1.9M6.6 15.2l3.2-1.9', stroke: '#FFFFFF', 'stroke-width': 1.7, 'stroke-linecap': 'round' }],
    ],
  },
  samba: {
    bg: '#0F766E',
    shapes: [
      ['rect', { x: 5.4, y: 6.2, width: 13.2, height: 5, rx: 1.5, fill: '#FFFFFF' }],
      ['rect', { x: 5.4, y: 12.8, width: 13.2, height: 5, rx: 1.5, fill: '#99F6E4' }],
      ['circle', { cx: 8.2, cy: 8.7, r: 0.85, fill: '#0F766E' }],
      ['circle', { cx: 8.2, cy: 15.3, r: 0.85, fill: '#0F766E' }],
    ],
  },
  singbox: {
    bg: '#3B82F6',
    shapes: [
      ['path', { d: 'M12 5.2 18.2 8.6v6.8L12 18.8 5.8 15.4V8.6L12 5.2Z', fill: '#FFFFFF', 'fill-opacity': 0.22, stroke: '#FFFFFF', 'stroke-width': 1.75, 'stroke-linejoin': 'round' }],
      ['path', { d: 'M5.8 8.6 12 12l6.2-3.4M12 12v6.8', stroke: '#FFFFFF', 'stroke-width': 1.65, 'stroke-linejoin': 'round' }],
    ],
  },
  xray: {
    bg: '#0369A1',
    shapes: [
      ['path', { d: 'M6.8 6.8 17.2 17.2M17.2 6.8 6.8 17.2', stroke: '#FFFFFF', 'stroke-width': 2.15, 'stroke-linecap': 'round' }],
      ['circle', { cx: 12, cy: 12, r: 2.3, fill: '#38BDF8', stroke: '#FFFFFF', 'stroke-width': 1.2 }],
    ],
  },
  ddnsto: {
    bg: '#0D9488',
    shapes: [['path', { d: 'M8.8 14.8H7.6a3 3 0 0 1 0-6h2.2M15.2 9.2h1.2a3 3 0 0 1 0 6h-2.2M9.2 12h5.6', stroke: '#FFFFFF', 'stroke-width': 1.95, 'stroke-linecap': 'round' }]],
  },
  ipsec: {
    bg: '#0F766E',
    shapes: [
      ['path', { d: 'M12 4.2 5.8 6.9v4.8c0 4.4 2.7 8.4 6.2 9.6 3.5-1.2 6.2-5.2 6.2-9.6V6.9L12 4.2Z', fill: '#FFFFFF', 'fill-opacity': 0.22, stroke: '#FFFFFF', 'stroke-width': 1.7 }],
      ['rect', { x: 9.4, y: 11.2, width: 5.2, height: 4.2, rx: 1, fill: '#FFFFFF' }],
      ['path', { d: 'M10.4 11.2V9.8a1.6 1.6 0 1 1 3.2 0v1.4', stroke: '#FFFFFF', 'stroke-width': 1.5, 'stroke-linecap': 'round' }],
    ],
  },
  pppoe: {
    bg: '#0891B2',
    shapes: [
      ['rect', { x: 6.2, y: 7, width: 11.6, height: 8, rx: 1.8, fill: '#FFFFFF' }],
      ['path', { d: 'M9.5 15v3M14.5 15v3M9 9.6v2.2M12 9.6v2.2M15 9.6v2.2', stroke: '#0891B2', 'stroke-width': 1.55, 'stroke-linecap': 'round' }],
    ],
  },
  prplmesh: {
    bg: '#2563EB',
    shapes: [
      ['path', { d: 'M12 7.2 7.4 15.2h9.2L12 7.2Z', stroke: '#93C5FD', 'stroke-width': 1.6, 'stroke-linejoin': 'round' }],
      ['circle', { cx: 12, cy: 7.2, r: 2.1, fill: '#FFFFFF' }],
      ['circle', { cx: 7.4, cy: 15.2, r: 2.1, fill: '#FFFFFF' }],
      ['circle', { cx: 16.6, cy: 15.2, r: 2.1, fill: '#FFFFFF' }],
    ],
  },
  terminal: {
    bg: '#334155',
    sheen: 0.14,
    shapes: [['path', { d: 'M6.8 9.2 10.2 12l-3.4 2.8M11.8 15.2h5.2', stroke: '#38BDF8', 'stroke-width': 2, 'stroke-linecap': 'round', 'stroke-linejoin': 'round' }]],
  },
};

export const MONOGRAM_SPEC_MAP = {
  TS: 'tailscale', ZT: 'zerotier', FRP: 'frpc', A2: 'aria2', SB: 'singbox',
  XR: 'xray', MH: 'mihomo', OC: 'mihomo', LK: 'lucky', DD: 'ddnsto',
  PM: 'prplmesh', IP: 'ipsec', PP: 'pppoe', AG: 'adguard', DK: 'docker',
  OL: 'openlist', AL: 'openlist', SD: 'smartdns', WG: 'wireguard', SM: 'samba',
  微: 'wechat', 抖: 'douyin', 红: 'xiaohongshu', B: 'bilibili', 拼: 'pinduoduo',
  淘: 'taobao', 京: 'jd', 支: 'alipay', 美: 'meituan', 快: 'kuaishou',
  QQ: 'qq', 云: 'cloudmusic', 飞: 'feishu', 钉: 'dingtalk', 盘: 'baidunetdisk',
  视: 'tencentvideo', 奇: 'iqiyi', MI: 'mijia', DS: 'deepseek', 豆: 'doubao',
  王: 'honorofkings', AP: 'apple', ST: 'steam', GH: 'github', YT: 'youtube',
  TG: 'telegram', DC: 'discord',
};
