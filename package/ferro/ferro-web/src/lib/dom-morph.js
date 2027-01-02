// SPDX-License-Identifier: GPL-2.0-only
// Surgical in-place DOM morphing engine & delegated event binder.
// morphNode, patchChildren, and isSubtreeEqual stay co-located to avoid recursion cycles.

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

function containsActiveElement(node) {
  if (!node || node.nodeType !== 1 || typeof document === 'undefined') return false;
  const active = document.activeElement;
  if (!active || active === document.body || active === document.documentElement) return false;
  if (active === node) return true;
  if (typeof node.contains === 'function') return node.contains(active);
  return false;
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

  if (!existing.attributes) {
    if (existing.dataset && next.dataset) {
      for (const dk of Object.keys(existing.dataset)) {
        if (!(dk in next.dataset)) delete existing.dataset[dk];
      }
      for (const [dk, dv] of Object.entries(next.dataset)) {
        if (existing.dataset[dk] !== dv) existing.dataset[dk] = dv;
      }
    }
    const tcDesc = Object.getOwnPropertyDescriptor(existing, 'textContent');
    const isPlainTextProp = !tcDesc || ('value' in tcDesc);
    if ((isPlainTextProp || (!getChildNodes(existing).length && !getChildNodes(next).length)) && existing.textContent !== next.textContent) {
      existing.textContent = next.textContent;
    }
  }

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
  const focusedSelect = tag === 'SELECT' && isFocused;
  // Never mutate/re-insert <option> children while user has an open/focused <select> menu.
  if (!focusedSelect) {
    patchChildren(existing, getChildNodes(next), false);
  }

  if (tag === 'SELECT' && !isFocused) {
    const opts = next.options ? Array.from(next.options) : [];
    const selOpt = opts.find((o) => o.selected);
    const wantVal = selOpt ? selOpt.value : (next.value ?? '');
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

  let oldCursor = 0;
  for (let i = 0; i < nextList.length; i += 1) {
    if (matched[i]) continue;
    const n = nextList[i];
    if (nodeKey(n)) continue;
    while (oldCursor < oldList.length && (used.has(oldList[oldCursor]) || nodeKey(oldList[oldCursor]))) {
      oldCursor += 1;
    }
    const curCand = oldList[oldCursor];
    if (curCand && !used.has(curCand) && !nodeKey(curCand) && sameNodeType(curCand, n)) {
      matched[i] = curCand;
      used.add(curCand);
      oldCursor += 1;
      continue;
    }
    const idxCand = oldList[i];
    if (idxCand && !used.has(idxCand) && !nodeKey(idxCand) && sameNodeType(idxCand, n)) {
      matched[i] = idxCand;
      used.add(idxCand);
      continue;
    }
    const lookAhead = oldList[oldCursor + 1];
    if (
      lookAhead
      && !used.has(lookAhead)
      && !nodeKey(lookAhead)
      && sameNodeType(lookAhead, n)
      && (!nextList[i + 1] || !sameNodeType(curCand, nextList[i + 1]))
    ) {
      matched[i] = lookAhead;
      used.add(lookAhead);
      oldCursor += 2;
    }
  }

  for (const old of oldList) {
    if (!used.has(old)) parent.removeChild(old);
  }

  const resolved = new Array(nextList.length);
  for (let i = 0; i < nextList.length; i += 1) {
    resolved[i] = matched[i] ? morphNode(matched[i], nextList[i], inFocusedSelect) : nextList[i];
  }

  let curNodes = getChildNodes(parent);
  for (let i = 0; i < resolved.length; i += 1) {
    const want = resolved[i];
    const atPos = curNodes[i] || null;
    if (atPos !== want) {
      // Avoid detaching/reattaching a node that currently holds document.activeElement
      // (which blurs inputs, closes open <select> menus, and replays CSS animations).
      if (atPos && containsActiveElement(want) && !containsActiveElement(atPos)) {
        const afterWant = want.nextSibling || null;
        if (afterWant !== atPos) {
          insertBeforeNode(parent, atPos, afterWant);
          curNodes = getChildNodes(parent);
          if (curNodes[i] === want) continue;
        }
      }
      insertBeforeNode(parent, want, atPos);
      curNodes = getChildNodes(parent);
    }
  }
}

const INTERACTIVE_TAGS = new Set(['FORM', 'INPUT', 'SELECT', 'TEXTAREA', 'BUTTON', 'A', 'DETAILS', 'SUMMARY']);

function isInteractiveSelf(node) {
  if (!node || node.nodeType !== 1) return false;
  const tag = String(node.tagName || '').toUpperCase();
  if (INTERACTIVE_TAGS.has(tag)) return true;
  return Boolean(node.__ferroEvt && Object.values(node.__ferroEvt).some((fn) => typeof fn === 'function'));
}

export function hasInteractiveControl(node) {
  if (!node || node.nodeType !== 1) return false;
  if (isInteractiveSelf(node)) return true;
  for (const k of getChildNodes(node)) {
    if (hasInteractiveControl(k)) return true;
  }
  return false;
}

function sameOwnProps(a, b) {
  if (!sameNodeType(a, b)) return false;
  const tag = String(a.tagName || '').toUpperCase();
  if (typeof a.className === 'string' && typeof b.className === 'string' && a.className !== b.className) return false;
  if (Boolean(a.disabled) !== Boolean(b.disabled)) return false;
  if (Boolean(a.hidden) !== Boolean(b.hidden)) return false;
  const isHtmlClass = typeof a.className === 'string' && typeof b.className === 'string';
  const aAttrs = getAttrEntries(a).filter(([k]) => !(k === 'open' && tag === 'DETAILS') && !(k === 'class' && isHtmlClass));
  const bAttrs = getAttrEntries(b).filter(([k]) => !(k === 'open' && tag === 'DETAILS') && !(k === 'class' && isHtmlClass));
  if (aAttrs.length !== bAttrs.length) return false;
  const bMap = new Map(bAttrs);
  for (const [k, v] of aAttrs) {
    if (!bMap.has(k) || bMap.get(k) !== v) return false;
  }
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
  return true;
}

// Strictly morph only pure read-only display subtrees when every interactive element/subtree
// (forms, inputs, selects, buttons, links, event-bound controls) is strictly unchanged.
// Returns false on any interactive change so callers atomically replace the whole component
// without ever stitching cross-generation interactive closures.
export function patchDisplaySubtrees(cur, next) {
  if (!cur || !next || cur.nodeType !== 1 || !sameNodeType(cur, next)) return false;
  if (isSubtreeEqual(cur, next)) return true;
  if (isInteractiveSelf(cur) || isInteractiveSelf(next)) return false;
  if (!hasInteractiveControl(cur) && !hasInteractiveControl(next)) {
    morphNode(cur, next);
    return true;
  }
  if (!sameOwnProps(cur, next)) return false;
  const curKids = getChildNodes(cur);
  const nextKids = getChildNodes(next);
  if (!curKids.length || curKids.length !== nextKids.length) return false;

  const canPatch = (a, b) => {
    if (a === b) return true;
    if (!a || !b || !sameNodeType(a, b)) return false;
    if (a.nodeType === 3) return true;
    if (isSubtreeEqual(a, b)) return true;
    if (isInteractiveSelf(a) || isInteractiveSelf(b)) return false;
    if (!hasInteractiveControl(a) && !hasInteractiveControl(b)) return true;
    if (!sameOwnProps(a, b)) return false;
    const ak = getChildNodes(a);
    const bk = getChildNodes(b);
    if (!ak.length || ak.length !== bk.length) return false;
    return ak.every((child, idx) => canPatch(child, bk[idx]));
  };
  if (!curKids.every((ck, idx) => canPatch(ck, nextKids[idx]))) return false;

  const apply = (a, b) => {
    if (a === b || isSubtreeEqual(a, b)) return;
    if (a.nodeType === 3 || (!hasInteractiveControl(a) && !hasInteractiveControl(b))) {
      morphNode(a, b);
      return;
    }
    const ak = getChildNodes(a);
    const bk = getChildNodes(b);
    for (let i = 0; i < ak.length; i += 1) apply(ak[i], bk[i]);
  };
  for (let i = 0; i < curKids.length; i += 1) apply(curKids[i], nextKids[i]);
  return true;
}
