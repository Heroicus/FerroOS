// SPDX-License-Identifier: GPL-2.0-only
// Zero-dependency DOM factory and surgical in-place DOM morphing engine.
// Compatible with both real browser DOM and headless test shims (installMiniDom).

function append(el, children) {
  for (const item of children) {
    if (item == null || item === false) continue;
    if (Array.isArray(item)) append(el, item);
    else el.appendChild(item.nodeType ? item : document.createTextNode(String(item)));
  }
}

export function onEvent(el, evt, fn, opts) {
  if (!el || !evt) return;
  const name = String(evt).toLowerCase();
  const map = (el.__ferroEvt ||= Object.create(null));
  const proxies = (el.__ferroEvtProxy ||= Object.create(null));
  const optMap = (el.__ferroEvtOpts ||= Object.create(null));
  map[name] = typeof fn === 'function' ? fn : null;
  if (opts !== undefined) optMap[name] = opts;
  if (typeof fn === 'function' && !proxies[name]) {
    const proxy = (e) => el.__ferroEvt?.[name]?.(e);
    proxies[name] = proxy;
    if (opts !== undefined) el.addEventListener(name, proxy, opts);
    else el.addEventListener(name, proxy);
  }
}

export function h(tag, attrs, ...children) {
  const el = document.createElement(tag);
  let refFn = null;
  if (attrs && typeof attrs === 'object') {
    for (const [k, v] of Object.entries(attrs)) {
      if (v === null || v === undefined || v === false) continue;
      if (k === 'ref' && typeof v === 'function') {
        refFn = v;
        el.__ferroRef = v;
      } else if (k === 'class' || k === 'className') {
        el.className = String(v);
      } else if (k === 'style' && typeof v === 'object') {
        const stMap = (el.__ferroStyle ||= Object.create(null));
        for (const [sk, sv] of Object.entries(v)) {
          if (sv === null || sv === undefined) continue;
          stMap[sk] = sv;
          if (sk.startsWith('--') && typeof el.style.setProperty === 'function') el.style.setProperty(sk, String(sv));
          else el.style[sk] = sv;
        }
      } else if (k.startsWith('on') && typeof v === 'function') {
        onEvent(el, k.slice(2).toLowerCase(), v);
      } else if (k === 'dataset' && typeof v === 'object') {
        for (const [dk, dv] of Object.entries(v)) {
          if (dv === null || dv === undefined) continue;
          el.dataset[dk] = String(dv);
        }
      } else if (k === 'checked' || k === 'disabled' || k === 'selected' || k === 'hidden') {
        el[k] = Boolean(v);
      } else if (k === 'open') {
        el.setAttribute('open', '');
        el.open = true;
      } else if (v === true) {
        el.setAttribute(k, '');
      } else {
        el.setAttribute(k, String(v));
      }
    }
  }
  append(el, children);
  if (refFn) refFn(el);
  return el;
}

export function clearEl(el) {
  while (el?.firstChild) el.removeChild(el.firstChild);
}

export function svgEl(tag, attrs = {}, ...children) {
  const el = document.createElementNS('http://www.w3.org/2000/svg', tag);
  for (const [k, v] of Object.entries(attrs)) {
    if (v == null || v === false) continue;
    if (k === 'style' && typeof v === 'object') {
      const stMap = (el.__ferroStyle ||= Object.create(null));
      for (const [sk, sv] of Object.entries(v)) {
        if (sv === null || sv === undefined) continue;
        stMap[sk] = sv;
        if (sk.startsWith('--') && typeof el.style?.setProperty === 'function') el.style.setProperty(sk, String(sv));
        else if (el.style) el.style[sk] = sv;
      }
    } else if (k.startsWith('on') && typeof v === 'function') onEvent(el, k.slice(2).toLowerCase(), v);
    else if (k === 'ref' && typeof v === 'function') el.__ferroRef = v;
    else el.setAttribute(k, String(v));
  }
  append(el, children);
  if (typeof el.__ferroRef === 'function') el.__ferroRef(el);
  return el;
}

function getChildNodes(el) {
  if (!el) return [];
  if (el.childNodes && typeof el.childNodes.length === 'number') return Array.from(el.childNodes);
  if (Array.isArray(el.children)) return el.children.slice();
  return [];
}

function readText(n) {
  return n.nodeValue != null ? String(n.nodeValue) : String(n.textContent ?? '');
}

function writeText(n, txt) {
  if ('nodeValue' in n && n.nodeValue !== undefined) {
    if (n.nodeValue !== txt) n.nodeValue = txt;
  } else if (n.textContent !== txt) {
    n.textContent = txt;
  }
}

function sameNodeType(a, b) {
  if (!a || !b || a.nodeType !== b.nodeType) return false;
  if (a.nodeType === 3) return true;
  if (a.nodeType !== 1) return false;
  return a.tagName === b.tagName && (a.namespaceURI || '') === (b.namespaceURI || '');
}

function nodeKey(n) {
  if (!n || n.nodeType !== 1) return null;
  const dk = (typeof n.getAttribute === 'function' && n.getAttribute('data-key'))
    || n.dataset?.key
    || (typeof n.getAttribute === 'function' && n.getAttribute('id'))
    || n.id
    || '';
  return dk ? String(dk) : null;
}

function getAttrEntries(el) {
  if (el.attributes && typeof el.attributes.length === 'number') {
    const out = [];
    for (let i = 0; i < el.attributes.length; i += 1) {
      const a = el.attributes[i];
      out.push([a.name, a.value]);
    }
    return out;
  }
  if (el.attrs && typeof el.attrs === 'object') {
    return Object.entries(el.attrs);
  }
  return [];
}

function isFocusedControl(el, tag) {
  if (tag !== 'INPUT' && tag !== 'TEXTAREA' && tag !== 'SELECT') return false;
  if (tag === 'INPUT') {
    const t = String(el.type || el.getAttribute?.('type') || '').toLowerCase();
    if (t === 'checkbox' || t === 'radio') return false;
  }
  return typeof document !== 'undefined' && document.activeElement === el;
}

function syncStyles(existing, next) {
  const oldMap = existing.__ferroStyle;
  const newMap = next.__ferroStyle;
  const isMini = !existing.attributes;
  if (oldMap || newMap) {
    if (oldMap) {
      for (const sk of Object.keys(oldMap)) {
        if (!newMap || !(sk in newMap)) {
          if (sk.startsWith('--') && typeof existing.style.removeProperty === 'function') {
            existing.style.removeProperty(sk);
          } else if (isMini) {
            delete existing.style[sk];
          } else {
            existing.style[sk] = '';
          }
        }
      }
    }
    if (newMap) {
      for (const [sk, sv] of Object.entries(newMap)) {
        if (!oldMap || oldMap[sk] !== sv) {
          if (sk.startsWith('--') && typeof existing.style.setProperty === 'function') {
            existing.style.setProperty(sk, String(sv));
          } else {
            existing.style[sk] = sv;
          }
        }
      }
      existing.__ferroStyle = { ...newMap };
    } else {
      existing.__ferroStyle = null;
    }
    return true;
  }
  if (isMini && existing.style && next.style) {
    for (const sk of Object.keys(existing.style)) {
      if (!(sk in next.style)) delete existing.style[sk];
    }
    for (const [sk, sv] of Object.entries(next.style)) {
      if (existing.style[sk] !== sv) existing.style[sk] = sv;
    }
    return true;
  }
  return false;
}

function syncEvents(existing, next) {
  const oldMap = existing.__ferroEvt;
  const newMap = next.__ferroEvt;
  if (oldMap) {
    for (const evt of Object.keys(oldMap)) {
      if (!newMap || !newMap[evt]) oldMap[evt] = null;
    }
  }
  if (newMap) {
    for (const [evt, fn] of Object.entries(newMap)) {
      if (typeof fn === 'function') onEvent(existing, evt, fn, next.__ferroEvtOpts?.[evt]);
    }
  }
}

function insertBeforeNode(parent, node, refNode) {
  if (!refNode) {
    parent.appendChild(node);
    return;
  }
  if (typeof parent.insertBefore === 'function') {
    parent.insertBefore(node, refNode);
    return;
  }
  const list = parent.children;
  if (!Array.isArray(list)) {
    parent.appendChild(node);
    return;
  }
  const curIdx = list.indexOf(node);
  if (curIdx >= 0) list.splice(curIdx, 1);
  const refIdx = list.indexOf(refNode);
  if (refIdx >= 0) list.splice(refIdx, 0, node);
  else list.push(node);
}

function flattenNodes(input, out) {
  if (input == null || input === false) return;
  if (Array.isArray(input)) {
    for (const item of input) flattenNodes(item, out);
    return;
  }
  if (input.nodeType) out.push(input);
  else out.push(document.createTextNode(String(input)));
}

export function isSubtreeEqual(a, b) {
  if (a === b) return true;
  if (!a || !b || !sameNodeType(a, b)) return false;
  if (a.nodeType === 3) return readText(a) === readText(b);
  const tag = String(a.tagName || '').toUpperCase();
  if (typeof a.className === 'string' && typeof b.className === 'string' && a.className !== b.className) return false;
  if (!a.attributes && a.textContent !== b.textContent) return false;
  if (Boolean(a.disabled) !== Boolean(b.disabled)) return false;
  if (Boolean(a.hidden) !== Boolean(b.hidden)) return false;
  if (tag === 'INPUT' && (Boolean(a.checked) !== Boolean(b.checked) || String(a.value ?? '') !== String(b.value ?? ''))) return false;
  if ((tag === 'TEXTAREA' || tag === 'SELECT') && String(a.value ?? '') !== String(b.value ?? '')) return false;
  if (tag === 'OPTION' && (Boolean(a.selected) !== Boolean(b.selected) || String(a.value ?? '') !== String(b.value ?? ''))) return false;

  const isHtmlClass = typeof a.className === 'string' && typeof b.className === 'string';
  const aAttrs = getAttrEntries(a).filter(([k]) => !(k === 'open' && tag === 'DETAILS') && !(k === 'class' && isHtmlClass));
  const bAttrs = getAttrEntries(b).filter(([k]) => !(k === 'open' && tag === 'DETAILS') && !(k === 'class' && isHtmlClass));
  if (aAttrs.length !== bAttrs.length) return false;
  const bMap = new Map(bAttrs);
  for (const [k, v] of aAttrs) {
    if (!bMap.has(k) || bMap.get(k) !== v) return false;
  }

  // Compare inline styles when managed via __ferroStyle or shim style object
  const aStyle = a.__ferroStyle || (!a.attributes && a.style ? a.style : null);
  const bStyle = b.__ferroStyle || (!b.attributes && b.style ? b.style : null);
  if (aStyle || bStyle) {
    const ak = aStyle ? Object.keys(aStyle) : [];
    const bk = bStyle ? Object.keys(bStyle) : [];
    if (ak.length !== bk.length) return false;
    for (const k of ak) {
      if (String(aStyle[k] ?? '') !== String(bStyle[k] ?? '')) return false;
    }
  }

  const ac = getChildNodes(a);
  const bc = getChildNodes(b);
  if (ac.length !== bc.length) return false;
  for (let i = 0; i < ac.length; i += 1) {
    if (!isSubtreeEqual(ac[i], bc[i])) return false;
  }
  return true;
}

export function morphNode(existing, next, inFocusedSelect = false) {
  if (!existing || !next) return next || existing;
  if (existing === next) return existing;
  if (!sameNodeType(existing, next)) {
    if (existing.parentNode && typeof existing.parentNode.replaceChild === 'function') {
      existing.parentNode.replaceChild(next, existing);
    }
    return next;
  }

  if (existing.nodeType === 3) {
    writeText(existing, readText(next));
    next.__ferroLive = existing;
    return existing;
  }

  const tag = String(existing.tagName || '').toUpperCase();
  const isHtmlClass = typeof existing.className === 'string' && typeof next.className === 'string';
  const isFocused = isFocusedControl(existing, tag);

  if (isHtmlClass && existing.className !== next.className) {
    existing.className = next.className;
  }

  const handledStyle = syncStyles(existing, next);

  // Sync attributes (excluding open on <details>, value on focused controls, and already-handled class/style)
  const nextAttrs = new Map(getAttrEntries(next));
  const oldAttrs = getAttrEntries(existing);
  for (const [k] of oldAttrs) {
    if (k === 'open' && tag === 'DETAILS') continue;
    if (k === 'class' && isHtmlClass) continue;
    if (k === 'style' && handledStyle) continue;
    if (k === 'value' && isFocused) continue;
    if (!nextAttrs.has(k)) existing.removeAttribute(k);
  }
  for (const [k, v] of nextAttrs) {
    if (k === 'open' && tag === 'DETAILS') continue;
    if (k === 'class' && isHtmlClass) continue;
    if (k === 'style' && handledStyle) continue;
    if (k === 'value' && isFocused) continue;
    if (existing.getAttribute(k) !== v) existing.setAttribute(k, v);
  }

  // Sync dataset and direct textContent on shims where dataset/textContent are plain properties
  if (!existing.attributes) {
    if (existing.dataset && next.dataset) {
      for (const dk of Object.keys(existing.dataset)) {
        if (!(dk in next.dataset)) delete existing.dataset[dk];
      }
      for (const [dk, dv] of Object.entries(next.dataset)) {
        if (existing.dataset[dk] !== dv) existing.dataset[dk] = dv;
      }
    }
    if (existing.textContent !== next.textContent) {
      existing.textContent = next.textContent;
    }
  }

  // Sync interactive form/visibility properties without clobbering focused inputs or <details open>
  if (Boolean(existing.disabled) !== Boolean(next.disabled)) existing.disabled = Boolean(next.disabled);
  if (Boolean(existing.hidden) !== Boolean(next.hidden)) existing.hidden = Boolean(next.hidden);
  if (!isFocused) {
    if (tag === 'INPUT') {
      if (Boolean(existing.checked) !== Boolean(next.checked)) existing.checked = Boolean(next.checked);
      if (existing.value !== next.value) existing.value = next.value;
    } else if (tag === 'TEXTAREA') {
      if (existing.value !== next.value) existing.value = next.value;
    } else if (tag === 'OPTION' && !inFocusedSelect) {
      if (Boolean(existing.selected) !== Boolean(next.selected)) existing.selected = Boolean(next.selected);
      if (existing.value !== next.value) existing.value = next.value;
    }
  }

  syncEvents(existing, next);

  patchChildren(existing, getChildNodes(next), tag === 'SELECT' && isFocused);

  if (tag === 'SELECT' && !isFocused) {
    const wantVal = next.value || (Array.isArray(next.options) ? (next.options.find((o) => o.selected)?.value ?? '') : '');
    if (existing.value !== wantVal) existing.value = wantVal;
  }

  next.__ferroLive = existing;
  if (typeof next.__ferroRef === 'function') {
    existing.__ferroRef = next.__ferroRef;
    next.__ferroRef(existing);
  }
  return existing;
}

export function patchChildren(parent, nextNodes, inFocusedSelect = false) {
  if (!parent) return;
  const nextList = [];
  flattenNodes(nextNodes, nextList);

  const oldList = getChildNodes(parent);
  if (!nextList.length) {
    for (const old of oldList) parent.removeChild(old);
    return;
  }
  if (!oldList.length) {
    for (const n of nextList) parent.appendChild(n);
    return;
  }

  const keyedOld = new Map();
  for (const old of oldList) {
    const k = nodeKey(old);
    if (k && !keyedOld.has(k)) keyedOld.set(k, old);
  }

  const used = new Set();
  const matched = new Array(nextList.length).fill(null);

  // Pass 1: Keyed matching (data-key or id)
  for (let i = 0; i < nextList.length; i += 1) {
    const n = nextList[i];
    const k = nodeKey(n);
    if (!k) continue;
    const cand = keyedOld.get(k);
    if (cand && !used.has(cand) && sameNodeType(cand, n)) {
      matched[i] = cand;
      used.add(cand);
    }
  }

  // Pass 2: Positional matching for unkeyed nodes (with 1-slot shift lookahead for optional banners)
  for (let i = 0; i < nextList.length; i += 1) {
    if (matched[i]) continue;
    const n = nextList[i];
    if (nodeKey(n)) continue;
    const cand = oldList[i];
    if (cand && !used.has(cand) && !nodeKey(cand) && sameNodeType(cand, n)) {
      matched[i] = cand;
      used.add(cand);
      continue;
    }
    const nextCand = oldList[i + 1];
    if (
      nextCand
      && !used.has(nextCand)
      && !nodeKey(nextCand)
      && sameNodeType(nextCand, n)
      && (!nextList[i + 1] || !sameNodeType(nextCand, nextList[i + 1]))
    ) {
      matched[i] = nextCand;
      used.add(nextCand);
    }
  }

  // Remove unused old nodes first so surviving nodes shift cleanly with zero redundant moves
  for (const old of oldList) {
    if (!used.has(old)) parent.removeChild(old);
  }

  // Morph matched nodes in-place and position any new/reordered nodes
  const resolved = new Array(nextList.length);
  for (let i = 0; i < nextList.length; i += 1) {
    resolved[i] = matched[i] ? morphNode(matched[i], nextList[i], inFocusedSelect) : nextList[i];
  }

  let curNodes = getChildNodes(parent);
  for (let i = 0; i < resolved.length; i += 1) {
    const want = resolved[i];
    const atPos = curNodes[i] || null;
    if (atPos !== want) {
      insertBeforeNode(parent, want, atPos);
      curNodes = getChildNodes(parent);
    }
  }
}
