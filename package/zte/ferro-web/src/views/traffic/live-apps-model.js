// SPDX-License-Identifier: GPL-2.0-only
// FerroOS 6.5.0 Traffic Domain — Live App Distribution Data Models & Full Device Search Index

export const CAT_NAMES = [
  '其他流量', '游戏对战', '实时通话', '直播互动', '影音流媒', '社交通讯',
  '网页资讯', '办公协作', '云盘同步', '高速下载', '加密隧道', 'P2P 传输', '系统控制',
];

export const FEATURED_BRAND_APPS = [
  { shortName: '微信', category: '社交通讯', catId: 5, queue: 2, appId: 0, hint: '语音通话与消息优先' },
  { shortName: '抖音', category: '影音流媒', catId: 4, queue: 5, appId: 0, hint: '短视频突发带宽整形' },
  { shortName: '小红书', category: '社交通讯', catId: 5, queue: 2, appId: 0, hint: '图文与高清视频流' },
  { shortName: '哔哩哔哩', category: '影音流媒', catId: 4, queue: 5, appId: 0, hint: '4K 弹幕视频平滑缓冲' },
  { shortName: '拼多多', category: '网页资讯', catId: 6, queue: 4, appId: 0, hint: '电商浏览与后台限制' },
  { shortName: '淘宝', category: '网页资讯', catId: 6, queue: 4, appId: 0, hint: '商品图片与直播流' },
  { shortName: 'Apple TV+', category: '影音流媒', catId: 4, queue: 3, appId: 0, hint: '高码率杜比视界媒体流' },
  { shortName: 'Steam', category: '游戏对战', catId: 1, queue: 1, appId: 0, hint: '联机对战与下载分级' },
];

export const LIMIT_PRESETS = [0, 10, 50, 100, 200];
export const SEG_COLORS = ['var(--blue)', 'var(--chart-up)', '#0284c7', '#f59e0b', '#64748b'];

export const clean = (v) => String(v ?? '').replace(/[\t\r\n]+/g, ' ').trim();

export function fmtCount(val) {
  const n = Math.max(0, Math.round(Number(val || 0)));
  if (n >= 1e8) return `${(n / 1e8).toFixed(2)} 亿`;
  if (n >= 1e4) return `${(n / 1e4).toFixed(1)} 万`;
  return n.toLocaleString('en-US');
}

export function parseAppLabel(rawName, catId, explicitName) {
  const txt = clean(rawName);
  const exp = clean(explicitName);
  const fb = CAT_NAMES[Number(catId || 0)] || '其他流量';
  if (!txt) return { category: fb, shortName: exp || fb };
  const sep = txt.includes(' · ') ? ' · ' : (txt.includes('·') ? '·' : '');
  if (sep) {
    const i = txt.indexOf(sep);
    return {
      category: txt.slice(0, i).trim() || fb,
      shortName: exp || txt.slice(i + sep.length).trim() || txt,
    };
  }
  return { category: fb, shortName: exp || txt };
}

export function aggregateLiveApps(sqmLive, fallbackApps = []) {
  const active = Array.isArray(sqmLive?.active_apps) ? sqmLive.active_apps : [];
  const hitsArr = Array.isArray(sqmLive?.app_hits) ? sqmLive.app_hits : [];
  const map = new Map();

  const ingest = (it, rich) => {
    const cid = Number(it?.cat_id || 0);
    const { category, shortName } = parseAppLabel(it?.name, cid, it?.app_name);
    if (!shortName) return;
    const appId = Number(it?.app_id || 0) || 0;
    const key = appId > 0 ? `id:${appId}` : `n:${shortName.toLowerCase()}`;
    const q = Math.max(0, Math.min(7, Number(it?.queue ?? 4)));
    const hits = Math.max(0, Number(it?.hits || 0));
    const bytes = Math.max(0, Number(it?.bytes || 0));
    const liveBps = Math.max(0, Number(it?.live_bps || 0));
    const devs = Array.isArray(it?.devices)
      ? it.devices.filter((d) => d && clean(d.name || d.hostname || d.ip || d.mac)).map((d) => ({
        name: clean(d.name || d.hostname || d.ip || d.mac),
        ip: clean(d.ip),
        mac: clean(d.mac).toUpperCase(),
        bytes: Math.max(0, Number(d.bytes || 0)),
        hits: Math.max(0, Number(d.hits || 0)),
        liveBps: Math.max(0, Number(d.live_bps || 0)),
      }))
      : [];

    if (!map.has(key)) {
      map.set(key, {
        key, shortName, fullName: clean(it?.name) || shortName, category, catId: cid, appId,
        hits: 0, bytes: 0, liveBps: 0, queue: q, qScore: new Array(8).fill(0),
        devices: [], deviceCount: 0, primaryDevice: '',
      });
    }
    const e = map.get(key);
    e.hits += hits;
    e.bytes += bytes;
    e.liveBps += liveBps;
    e.qScore[q] += Math.max(1, bytes || hits);
    if (!e.catId && cid) e.catId = cid;
    if (!e.appId && appId) e.appId = appId;
    if (rich && devs.length > e.devices.length) {
      e.devices = devs;
      e.deviceCount = it?.device_count != null ? Math.max(0, Number(it.device_count)) : devs.length;
      e.primaryDevice = clean(it?.primary_device || devs[0]?.name);
    }
  };

  for (const it of active) ingest(it, true);
  if (!map.size) for (const it of hitsArr) ingest(it, false);
  if (!map.size && Array.isArray(fallbackApps)) {
    for (const a of fallbackApps) {
      const m = String(a?.queue || 'Q4').match(/[0-7]/);
      ingest({
        app_id: Number(a?.app_id || 0) || 0,
        name: a?.name || a?.app_id,
        category: a?.category,
        queue: m ? Number(m[0]) : 4,
        hits: a?.flows || a?.hits,
        bytes: a?.bytes,
      }, false);
    }
  }
  for (const e of map.values()) {
    let bestQ = e.queue;
    let best = -1;
    for (let i = 0; i < 8; i++) {
      if (e.qScore[i] > best) { best = e.qScore[i]; bestQ = i; }
    }
    e.queue = bestQ;
  }
  return Array.from(map.values()).sort((a, b) =>
    (b.bytes - a.bytes) || (b.liveBps - a.liveBps) || (b.hits - a.hits) || a.shortName.localeCompare(b.shortName, 'zh-CN'));
}

export function parseReason(reason) {
  const t = clean(reason);
  const m = t.match(/queue:(Q[0-7])(?:\s*\|\s*(.*))?$/i) || t.match(/队列:(Q[0-7])(?:\s*·\s*(.*))?$/);
  if (m) return { queue: m[1].toUpperCase(), note: (m[2] || '').trim() };
  return { queue: '', note: (t === 'operator_false_positive_override' || t === 'uci_app_limit') ? '' : t };
}

export function resolveOvQueue(ov) {
  const q = clean(ov?.queue).toUpperCase();
  return /^Q[0-7]$/.test(q) ? q : parseReason(ov?.reason).queue;
}

export function fmtReason(action, q, note) {
  const n = clean(note);
  if (action === 'rate_limit' && q) return n ? `队列:${q} · ${n}` : `队列:${q}`;
  return n || (action === 'block' ? '手动阻断应用流量' : '手动纠偏放行');
}

// Indexes app metadata AND every device (name, IP, MAC) in a.devices[].
export function matchesLiveAppQuery(app, query) {
  const q = String(query || '').trim().toLowerCase();
  if (!q) return true;
  const head = `${app.shortName} ${app.fullName || ''} ${app.category} q${app.queue} ${app.appId || ''} ${app.primaryDevice || ''}`.toLowerCase();
  if (head.includes(q)) return true;
  return Array.isArray(app.devices) && app.devices.some((d) =>
    `${d.name || ''} ${d.ip || ''} ${d.mac || ''}`.toLowerCase().includes(q));
}
