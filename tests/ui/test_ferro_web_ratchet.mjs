// SPDX-License-Identifier: GPL-2.0-only
// FerroOS 6.2.0 Permanent Frontend Static Ratchet (< 1s)
// Guards the 6 iron quality gates established during the 9-domain UI overhaul:
//  (a) dist/build-manifest.json synced with dist/index.html.gz (?v=<build_hash> + byte length)
//  (b) src/styles/**/*.css has 0 font-size declarations below 12px (eye-care typography floor)
//  (c) non-lab src/views/**/*.js has 0 internal path/command/jargon/competitor leaks
//  (d) all src/views/**/*.js has 0 raw <input type="checkbox"> without .apple-switch
//  (e) src/views/lab/*.js has 0 D(..., { style / object-literal-as-child bugs
//  (f) src/views/wan/*.js has 0 fmtTimestamp(... * 1000) double-multiplication bugs

import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import zlib from 'node:zlib';
import { fileURLToPath } from 'node:url';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = path.resolve(__dirname, '../..');
const WEB_ROOT = path.join(REPO_ROOT, 'package/ferro/ferro-web');
const STYLES_ROOT = path.join(WEB_ROOT, 'src/styles');
const VIEWS_ROOT = path.join(WEB_ROOT, 'src/views');

function walkByExt(dir, ext) {
  const out = [];
  for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
    const full = path.join(dir, entry.name);
    if (entry.isDirectory()) out.push(...walkByExt(full, ext));
    else if (entry.name.endsWith(ext)) out.push(full);
  }
  out.sort();
  return out;
}

function walkJs(dir) {
  return walkByExt(dir, '.js');
}

function walkCss(dir) {
  return walkByExt(dir, '.css');
}

function relWeb(filePath) {
  return path.relative(WEB_ROOT, filePath).replace(/\\/g, '/');
}

function lineNumberAt(text, index) {
  let line = 1;
  for (let i = 0; i < index; i += 1) {
    if (text.charCodeAt(i) === 10) line += 1;
  }
  return line;
}

function findEnclosingBraceBlock(src, pos) {
  let depth = 0;
  let start = -1;
  for (let i = pos; i >= 0; i -= 1) {
    const ch = src[i];
    if (ch === '}') depth += 1;
    else if (ch === '{') {
      if (depth === 0) {
        start = i;
        break;
      }
      depth -= 1;
    }
  }
  if (start < 0) return null;
  depth = 0;
  let inStr = '';
  let escaped = false;
  for (let i = start; i < src.length; i += 1) {
    const ch = src[i];
    if (inStr) {
      if (escaped) escaped = false;
      else if (ch === '\\') escaped = true;
      else if (ch === inStr) inStr = '';
      continue;
    }
    if (ch === '\'' || ch === '"' || ch === '`') {
      inStr = ch;
    } else if (ch === '{') {
      depth += 1;
    } else if (ch === '}') {
      depth -= 1;
      if (depth === 0) return src.slice(start, i + 1);
    }
  }
  return null;
}

test('Gate (a): dist/build-manifest.json is synced with dist/index.html.gz', () => {
  const manifestPath = path.join(WEB_ROOT, 'dist/build-manifest.json');
  const indexGzPath = path.join(WEB_ROOT, 'dist/index.html.gz');

  assert.equal(fs.existsSync(manifestPath), true, 'dist/build-manifest.json must exist');
  assert.equal(fs.existsSync(indexGzPath), true, 'dist/index.html.gz must exist');

  const manifest = JSON.parse(fs.readFileSync(manifestPath, 'utf8'));
  assert.match(String(manifest.build_hash || ''), /^[a-f0-9]{8,}$/, 'build_hash must be a valid hex hash');
  assert.ok(Array.isArray(manifest.files) && manifest.files.length > 0, 'manifest.files must be non-empty');

  const indexEntry = manifest.files.find((f) => f.path === 'index.html');
  assert.ok(indexEntry, 'manifest.files must list index.html');

  const gzBuf = fs.readFileSync(indexGzPath);
  const indexHtml = zlib.gunzipSync(gzBuf).toString('utf8');
  assert.equal(
    Buffer.byteLength(indexHtml, 'utf8'),
    indexEntry.raw_bytes,
    'gunzipped dist/index.html.gz byte length must match build-manifest.json index.html raw_bytes'
  );

  const versionTokens = indexHtml.match(/\?v=[A-Za-z0-9._-]+/g) || [];
  assert.ok(
    versionTokens.length >= 2,
    `dist/index.html.gz must stamp ?v=<build_hash> on CSS and JS assets, found: ${JSON.stringify(versionTokens)}`
  );
  for (const tok of versionTokens) {
    assert.equal(
      tok,
      `?v=${manifest.build_hash}`,
      `dist/index.html.gz asset query ${tok} is out of sync with manifest build_hash ${manifest.build_hash}`
    );
  }
});

test('Gate (b): src/styles/**/*.css enforces >= 12px typography floor (0 declarations < 12px)', () => {
  const cssFiles = walkCss(STYLES_ROOT);
  assert.ok(cssFiles.length > 0, 'expected at least one stylesheet under src/styles/');

  const violations = [];
  const fontSizeRe = /\bfont-size\s*:\s*([^;{}]+)/gi;
  for (const cssPath of cssFiles) {
    const rel = relWeb(cssPath);
    const rawCss = fs.readFileSync(cssPath, 'utf8');
    // Preserve line breaks while stripping CSS comments so violation line numbers stay exact.
    const cssNoComments = rawCss.replace(/\/\*[\s\S]*?\*\//g, (m) => m.replace(/[^\n]/g, ' '));

    for (const match of cssNoComments.matchAll(fontSizeRe)) {
      const declVal = match[1];
      const line = lineNumberAt(cssNoComments, match.index);
      for (const unitMatch of declVal.matchAll(/([0-9]+(?:\.[0-9]+)?)\s*(px|rem|pt)\b/gi)) {
        const value = Number.parseFloat(unitMatch[1]);
        const unit = unitMatch[2].toLowerCase();
        const px = unit === 'px' ? value : unit === 'rem' ? value * 16 : (value * 96) / 72;
        if (px < 12) {
          violations.push(`${rel}:${line} -> font-size: ${declVal.trim()} (${unitMatch[0]} = ${px.toFixed(2)}px < 12px)`);
        }
      }
    }
  }

  assert.deepEqual(violations, [], `Found < 12px font-size declarations in src/styles/**/*.css:\n${violations.join('\n')}`);
});

test('Gate (c): non-lab views have 0 internal path, CLI command, protocol jargon, or vendor leaks', () => {
  const FORBIDDEN_TOKENS = [
    'tools/ferro-vps/',
    '/etc/config/wireless',
    '/etc/config/usteer',
    '/sbin/wifi down',
    '# ferro-scheduled-reboot',
    'tc clsact',
    'ITU-T G.988',
    '/proc/kallsyms',
    'he_bss_color_enabled=1',
    '华为',
  ];

  // Backend crontab marker parser constant in system/index.js (never rendered to UI).
  const isExemptCrontabParserLine = (rel, tok, lineText) =>
    rel === 'src/views/system/index.js' &&
    tok === '# ferro-scheduled-reboot' &&
    /^\s*const\s+RB_MARKS\s*=\s*new\s+Set\(/.test(lineText);

  const violations = [];
  for (const filePath of walkJs(VIEWS_ROOT)) {
    const rel = relWeb(filePath);
    if (rel.startsWith('src/views/lab/')) continue;

    const lines = fs.readFileSync(filePath, 'utf8').split('\n');
    for (let i = 0; i < lines.length; i += 1) {
      const lineText = lines[i];
      for (const tok of FORBIDDEN_TOKENS) {
        if (!lineText.includes(tok)) continue;
        if (isExemptCrontabParserLine(rel, tok, lineText)) continue;
        violations.push(`${rel}:${i + 1} leaks "${tok}" -> ${lineText.trim()}`);
      }
    }
  }

  assert.deepEqual(violations, [], `Found forbidden leaks in non-lab views:\n${violations.join('\n')}`);
});

test('Gate (d): all src/views/**/*.js have 0 raw <input type="checkbox"> (must use .apple-switch)', () => {
  const violations = [];

  for (const filePath of walkJs(VIEWS_ROOT)) {
    const rel = relWeb(filePath);
    const src = fs.readFileSync(filePath, 'utf8');

    // 1. Hyperscript props objects: type: 'checkbox'
    for (const m of src.matchAll(/\btype\s*:\s*['"]checkbox['"]/gi)) {
      const block = findEnclosingBraceBlock(src, m.index);
      if (!block || !/\bapple-switch\b/.test(block)) {
        const line = lineNumberAt(src, m.index);
        violations.push(`${rel}:${line} raw checkbox without .apple-switch`);
      }
    }

    // 2. Inline HTML / template literals: <input ... type="checkbox" ...>
    for (const m of src.matchAll(/<input\b[^>]*\btype\s*=\s*['"]checkbox['"][^>]*>/gi)) {
      if (!/\bapple-switch\b/.test(m[0])) {
        const line = lineNumberAt(src, m.index);
        violations.push(`${rel}:${line} raw HTML checkbox without .apple-switch -> ${m[0]}`);
      }
    }
  }

  assert.deepEqual(violations, [], `Found raw checkboxes in src/views:\n${violations.join('\n')}`);
});

test('Gate (e): src/views/lab/*.js has 0 D(..., { style / object-literal-as-child bugs', () => {
  const labFiles = walkJs(path.join(VIEWS_ROOT, 'lab'));
  assert.ok(labFiles.length >= 1, 'Expected at least 1 JS file under src/views/lab');
  const violations = [];

  // D(cls, ...children) only accepts DOM nodes / strings; passing a plain `{ ... }` object
  // (such as `{ style: ... }`) as a direct argument renders literal "[object Object]".
  for (const labPath of labFiles) {
    const rel = path.relative(WEB_ROOT, labPath).split(path.sep).join('/');
    const src = fs.readFileSync(labPath, 'utf8');
    for (const m of src.matchAll(/\bD\s*\(/g)) {
      const openParen = m.index + m[0].length - 1;
      let parenDepth = 1;
      let braceDepth = 0;
      let bracketDepth = 0;
      let inStr = '';
      let escaped = false;
      let argIndex = 0;
      let argStart = openParen + 1;

      for (let i = openParen + 1; i < src.length && parenDepth > 0; i += 1) {
        const ch = src[i];
        if (inStr) {
          if (escaped) escaped = false;
          else if (ch === '\\') escaped = true;
          else if (ch === inStr) inStr = '';
          continue;
        }
        if (ch === '\'' || ch === '"' || ch === '`') {
          inStr = ch;
          continue;
        }
        if (ch === '(') {
          parenDepth += 1;
        } else if (ch === ')') {
          parenDepth -= 1;
          if (parenDepth === 0) {
            const arg = src.slice(argStart, i).trim();
            if (argIndex >= 1 && arg.startsWith('{')) {
              violations.push(`${rel}:${lineNumberAt(src, argStart)} -> D(..., ${arg.slice(0, 60)})`);
            }
          }
        } else if (ch === '{') {
          if (parenDepth === 1 && braceDepth === 0 && bracketDepth === 0 && argIndex >= 1 && src.slice(argStart, i).trim() === '') {
            violations.push(`${rel}:${lineNumberAt(src, i)} -> D(..., ${src.slice(i, i + 60).replace(/\s+/g, ' ')})`);
            break;
          }
          braceDepth += 1;
        } else if (ch === '}') {
          braceDepth = Math.max(0, braceDepth - 1);
        } else if (ch === '[') {
          bracketDepth += 1;
        } else if (ch === ']') {
          bracketDepth = Math.max(0, bracketDepth - 1);
        } else if (ch === ',' && parenDepth === 1 && braceDepth === 0 && bracketDepth === 0) {
          argIndex += 1;
          argStart = i + 1;
        }
      }
    }
  }

  assert.deepEqual(violations, [], `Found invalid D(..., { ... }) calls in src/views/lab/*.js:\n${violations.join('\n')}`);
});

test('Gate (f): src/views/wan/*.js has 0 fmtTimestamp(... * 1000) double-multiplication bugs', () => {
  const wanFiles = walkJs(path.join(VIEWS_ROOT, 'wan'));
  const violations = [];

  for (const file of wanFiles) {
    const src = fs.readFileSync(file, 'utf8');
    const rel = path.relative(WEB_ROOT, file);
    for (const m of src.matchAll(/\bfmtTimestamp\s*\(([^)\n]*)\)/g)) {
      const arg = m[1];
      if (/(?:\*\s*1000\b|\b1000\s*\*)/.test(arg)) {
        violations.push(`${rel}:${lineNumberAt(src, m.index)} -> ${m[0]}`);
      }
    }
  }

  assert.deepEqual(violations, [], `Found fmtTimestamp(* 1000) double-multiplication bugs:\n${violations.join('\n')}`);
});
