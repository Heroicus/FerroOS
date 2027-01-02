// SPDX-License-Identifier: GPL-2.0-only
// FerroOS 7.1.0 Automated 100% App Icon Coverage & Light Airy Glass Token Verification
// Dynamically parses backend OAF/DPI sources and asserts zero single-character grey monogram fallbacks.

import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

import {
  renderOverviewAppIcon,
  resolveAppIconMeta,
  renderStoreCategoryIcon,
} from '../../package/ferro/ferro-web/src/lib/brand-icons.js';
import { renderAppIconSvg } from '../../package/ferro/ferro-web/src/lib/icons.js';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = path.resolve(__dirname, '../..');

function installMiniDom() {
  const prevDoc = globalThis.document;
  function makeNode(tag) {
    return {
      nodeType: 1,
      tagName: String(tag).toUpperCase(),
      attrs: Object.create(null),
      style: Object.create(null),
      dataset: Object.create(null),
      children: [],
      listeners: Object.create(null),
      className: '',
      textContent: '',
      src: '',
      parent: null,
      setAttribute(k, v) { this.attrs[k] = String(v); },
      getAttribute(k) { return this.attrs[k]; },
      appendChild(c) { c.parent = this; this.children.push(c); return c; },
      addEventListener(ev, fn) { (this.listeners[ev] ||= []).push(fn); },
      replaceWith(next) { this._replacedBy = next; },
      dispatch(ev) { for (const fn of this.listeners[ev] || []) fn({ target: this }); },
    };
  }
  globalThis.document = {
    createElement: (tag) => makeNode(tag),
    createElementNS: (_ns, tag) => makeNode(tag),
    createTextNode: (txt) => ({ nodeType: 3, textContent: String(txt) }),
  };
  return {
    restore() { globalThis.document = prevDoc; },
  };
}

function hasRealSvgGraph(node) {
  if (!node || typeof node !== 'object') return false;
  const stack = [node];
  let foundSvg = false;
  let foundDrawPrim = false;
  while (stack.length) {
    const cur = stack.pop();
    if (cur.tagName === 'SVG') foundSvg = true;
    if (['PATH', 'CIRCLE', 'RECT', 'LINE', 'POLYGON'].includes(cur.tagName)) foundDrawPrim = true;
    if (Array.isArray(cur.children)) stack.push(...cur.children);
  }
  return foundSvg && foundDrawPrim;
}

function assertRealIconNode(node, label) {
  assert.ok(node, `${label}: rendered node must exist`);
  assert.ok(!String(node.className || '').includes('ov-brand-text'), `${label}: must NOT fall back to grey monogram .ov-brand-text`);
  if (node.tagName === 'IMG') {
    assert.ok(node.src && /\.(?:jpg|png|webp|svg)$/i.test(node.src), `${label}: IMG must have valid artwork src`);
    return 'raster';
  }
  assert.equal(node.tagName, 'SPAN', `${label}: vector icon wrapper must be SPAN`);
  assert.equal(String(node.textContent || '').trim(), '', `${label}: vector icon must NOT contain fallback monogram text`);
  assert.ok(hasRealSvgGraph(node), `${label}: vector icon must contain real <svg> drawing primitives`);
  return 'svg';
}

function parseSignaturesSrc() {
  const raw = fs.readFileSync(path.join(REPO_ROOT, 'package/zte/sqm-npu-policy/src/signatures.src'), 'utf8');
  const entries = [];
  let curCat = '';
  for (const rawLine of raw.split(/\r?\n/)) {
    const line = rawLine.trim();
    if (!line) continue;
    if (/^#(?:class|category)\s+/i.test(line)) {
      curCat = line.replace(/^#(?:class|category)\s+/i, '').split(/\s+/)[0].trim();
      continue;
    }
    if (line.startsWith('#')) continue;
    let body = line;
    let inline = '';
    const cIdx = line.indexOf(' #');
    if (cIdx >= 0) {
      body = line.slice(0, cIdx).trim();
      inline = line.slice(cIdx + 2).trim();
    }
    const m = body.match(/^(?:(\d+)\s+)?([^:[\]]+?):\s*(\[.+\])(?:\s+(@?\S+))?$/);
    if (m) {
      entries.push({ id: m[1] || '', name: m[2].trim(), category: curCat });
      continue;
    }
    const parts = body.split(/\s+/);
    if (parts[0] === 'domain') {
      const name = parts.length > 3 ? parts.slice(3).join(' ').trim() : inline;
      if (name) entries.push({ id: '', name, category: curCat });
    } else if (parts[0] === 'sig') {
      const name = inline || parts[1];
      if (name) entries.push({ id: '', name, category: curCat });
    }
  }
  return entries;
}

function parseBuiltinHwAppsAndCats() {
  const raw = fs.readFileSync(path.join(REPO_ROOT, 'package/ferro/ferro-rs/crates/ferro-common/src/oaf_db.rs'), 'utf8');
  const hwApps = [];
  for (const m of raw.matchAll(/BuiltinHwApp\s*\{\s*app_id:\s*(\d+),\s*cat_id:\s*(\d+),\s*name:\s*"([^"]+)"\s*\}/g)) {
    hwApps.push({ id: m[1], catId: Number(m[2]), name: m[3] });
  }
  const catBlock = raw.match(/pub const CAT_NAMES:\s*\[&str;\s*13\]\s*=\s*\[([\s\S]*?)\];/);
  const catNames = [];
  if (catBlock) {
    for (const m of catBlock[1].matchAll(/"([^"]+)"/g)) catNames.push(m[1]);
  }
  return { hwApps, catNames };
}

function parseResolveLabelFallbacks() {
  const raw = fs.readFileSync(path.join(REPO_ROOT, 'package/ferro/ferro-rs/crates/zte-sqm-engine/src/oaf_db/custom.rs'), 'utf8');
  const fnSlice = raw.slice(raw.indexOf('pub fn resolve_label('), raw.indexOf('pub fn load_tmpfs('));
  const labels = [];
  for (const m of fnSlice.matchAll(/"([^"]{3,})"/g)) {
    if (!m[1].includes('hw_') && !m[1].includes('{}')) labels.push(m[1]);
  }
  return [...new Set(labels)];
}

test('Backend signatures.src + BUILTIN_HW_APPS + resolve_label achieve 100% real icon coverage (0 single-char fallbacks)', () => {
  const dom = installMiniDom();
  try {
    const sigEntries = parseSignaturesSrc();
    const { hwApps, catNames } = parseBuiltinHwAppsAndCats();
    const fallbackLabels = parseResolveLabelFallbacks();

    assert.ok(sigEntries.length >= 100, `expected >=100 signatures.src entries, got ${sigEntries.length}`);
    assert.equal(hwApps.length, 31, 'expected all 31 BUILTIN_HW_APPS from oaf_db.rs');
    assert.equal(catNames.length, 13, 'expected all 13 CAT_NAMES from oaf_db.rs');
    assert.ok(fallbackLabels.length >= 10, `expected >=10 resolve_label fallbacks, got ${fallbackLabels.length}`);

    // 1. Every entry in signatures.src (by name, prefixed "<cat> · <name>", and explicit ID)
    for (const item of sigEntries) {
      const meta = resolveAppIconMeta(item.name, item.category);
      assert.ok(
        meta.kind === 'raster' || meta.kind === 'brand-svg' || meta.kind === 'category-svg',
        `signatures.src "${item.name}" must resolve cleanly, got ${meta.kind}`
      );
      // Every explicit 5xxx app must hit a specific raster or brand-svg icon (not generic cat_web)
      if (item.id) {
        assert.ok(
          meta.kind === 'raster' || meta.kind === 'brand-svg' || meta.id === 'cat_game',
          `signatures.src #${item.id} "${item.name}" must hit dedicated brand icon, got ${meta.kind}:${meta.id}`
        );
        const byIdNode = renderOverviewAppIcon(`oaf:${item.id}`, 0, 24);
        assertRealIconNode(byIdNode, `oaf:${item.id} (${item.name})`);
        const byNumNode = renderOverviewAppIcon(item.id, 0, 24);
        assertRealIconNode(byNumNode, `#${item.id} (${item.name})`);
      }
      const node = renderOverviewAppIcon(item.name, 0, 28);
      assertRealIconNode(node, `signatures.src "${item.name}"`);

      // Also verify "<category> · <name>" full_label format from zte-sqm-ctl
      const prefixed = renderOverviewAppIcon(`${item.category} · ${item.name}`, 0, 24);
      assertRealIconNode(prefixed, `prefixed "${item.category} · ${item.name}"`);
    }

    // 2. Every built-in kernel NPU HW app (1..=31)
    for (const hw of hwApps) {
      const node = renderOverviewAppIcon(hw.name, hw.catId, 24);
      assertRealIconNode(node, `BUILTIN_HW_APPS #${hw.id} "${hw.name}"`);
      const byId = renderOverviewAppIcon(`oaf:${hw.id}`, hw.catId, 24);
      assertRealIconNode(byId, `BUILTIN_HW_APPS oaf:${hw.id}`);
    }

    // 3. All 13 category labels & resolve_label fallback names
    for (let cid = 0; cid < catNames.length; cid += 1) {
      assertRealIconNode(renderOverviewAppIcon(catNames[cid], cid, 24), `CAT_NAMES[${cid}] "${catNames[cid]}"`);
    }
    for (const lbl of fallbackLabels) {
      assertRealIconNode(renderOverviewAppIcon(lbl, 0, 24), `resolve_label fallback "${lbl}"`);
    }
  } finally {
    dom.restore();
  }
});

test('User-reported problem apps, aliases, semantic fallbacks & raster error downgrade never render single-char blocks', () => {
  const dom = installMiniDom();
  try {
    // User-reported exact problem apps ("G", "C", "实", "B", "A" / Apple服务) + common aliases
    const mustBrandIcons = [
      ['Apple服务', 'apple'],
      ['Apple', 'apple'],
      ['iCloud云同步', 'icloud'],
      ['iCloud', 'icloud'],
      ['App Store下载', 'appstore'],
      ['Apple Music', 'applemusic'],
      ['Apple TV+', 'appletv'],
      ['Apple通话', 'facetime'],
      ['Google / Gemini', 'google'],
      ['Google', 'google'],
      ['Gemini', 'google'],
      ['GitHub', 'github'],
      ['Cloudflare', 'cloudflare'],
      ['Cloudflare DNS', 'cloudflare'],
      ['ChatGPT', 'chatgpt'],
      ['OpenAI', 'chatgpt'],
      ['Claude', 'claude'],
      ['Kimi', 'kimi'],
      ['通义千问', 'qwen'],
      ['腾讯元宝', 'yuanbao'],
      ['实时音视频通话', 'rtc'],
      ['即时音视频通话', 'rtc'],
      ['WebRTC实时音视频', 'rtc'],
      ['实时音视频', 'rtc'],
      ['百度', 'baidu'],
      ['百度网盘', 'baidunetdisk'],
      ['百度地图', 'baidumap'],
      ['BOSS直聘', 'boss'],
      ['BitTorrent下载', 'bt'],
      ['Steam', 'steam'],
      ['Steam游戏', 'steam'],
      ['Steam下载', 'steam'],
      ['YouTube', 'youtube'],
      ['Netflix', 'netflix'],
      ['Spotify', 'spotify'],
      ['Telegram', 'telegram'],
      ['Discord', 'discord'],
      ['X/Twitter', 'x'],
    ];

    for (const [label, expectedId] of mustBrandIcons) {
      const meta = resolveAppIconMeta(label, 0);
      assert.equal(meta.kind, 'brand-svg', `"${label}" should hit brand-svg`);
      assert.equal(meta.id, expectedId, `"${label}" should map to "${expectedId}", got "${meta.id}"`);
      assertRealIconNode(renderAppIconSvg(label, 0, 24), label);
    }

    // Strict non-collision rules (exact brand separation)
    assert.equal(resolveAppIconMeta('QQ音乐', 4).id, 'qqmusic', 'QQ音乐 must NOT collide with QQ');
    assert.equal(resolveAppIconMeta('企业微信', 7).id, 'wecom', '企业微信 must NOT collide with 微信');
    assert.equal(resolveAppIconMeta('哔哩哔哩直播', 3).id, 'bililive', '哔哩哔哩直播 must use dedicated live icon');
    assert.equal(resolveAppIconMeta('闲鱼', 6).id, 'xianyu', '闲鱼 must NOT collide with 淘宝');
    assert.equal(resolveAppIconMeta('淘宝天猫', 6).kind, 'raster', '淘宝天猫 must hit Taobao raster artwork');

    // Raster load failure must degrade cleanly to vector SVG, never grey monogram
    const wx = renderOverviewAppIcon('微信', 5, 28);
    assert.equal(wx.tagName, 'IMG');
    wx.dispatch('error');
    assertRealIconNode(wx._replacedBy, '微信 raster error fallback');

    // Future / custom / unknown long-tail apps hit semantic category SVGs (never single-char grey block)
    const customCases = [
      ['自建帕鲁服务器', 1],
      ['家庭NAS影院', 4],
      ['PT私有Tracker', 11],
      ['内部AI推理接口', 0],
      ['公司私有语音会议', 0],
      ['家庭私有云备份', 0],
      ['自定义固件OTA更新', 0],
      ['未知私有服务XYZ-99', 0],
      ['', 0],
    ];
    for (const [label, cat] of customCases) {
      assertRealIconNode(renderOverviewAppIcon(label, cat, 24), `custom "${label}"`);
    }

    // App store package icon helper remains intact
    assertRealIconNode(renderStoreCategoryIcon('mihomo', 'proxy_sec', 40), 'store mihomo');
  } finally {
    dom.restore();
  }
});

test('Light mode glacial airy blue glass tokens avoid harsh white canvas washout', () => {
  const tokensCss = fs.readFileSync(path.join(REPO_ROOT, 'package/ferro/ferro-web/src/styles/tokens.css'), 'utf8');
  assert.match(tokensCss, /--el-0-solid:\s*#(?:D[89A-F]|E[0-5])[0-9A-F]{4}/i, 'light canvas --el-0-solid should be a soft glacial blue');
  assert.match(tokensCss, /--el-1-card-glass:\s*rgba\(\s*255,\s*255,\s*255,\s*0\.8[0-9]\s*\)/i, 'light cards should use translucent frosted white glass');
  assert.match(tokensCss, /--el-2-glass:\s*rgba\(\s*24\d,\s*25\d,\s*255,\s*0\.8[0-9]\s*\)/i, 'light chrome should use airy tinted glass');
});
