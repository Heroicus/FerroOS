// SPDX-License-Identifier: GPL-2.0-only
// Pure Left-to-Right Layered DAG Topology Layout Engine (zero DOM dependencies).

export const NODE_W = 216;
export const NODE_H = 74;
export const COL_GAP = 92;
export const ROW_GAP = 22;
export const PAD_X = 44;
export const PAD_Y = 38;

export const TONE_HEX = {
  ok: 'var(--ok)',
  info: 'var(--accent)',
  warn: 'var(--warn)',
  danger: 'var(--danger)',
  muted: 'var(--ink-4)',
};

export function clipText(str, maxChars = 24) {
  const s = String(str ?? '').trim();
  return s.length <= maxChars ? s : `${s.slice(0, Math.max(1, maxChars - 1))}…`;
}

export function computeTopoLayout(graph, collapsedIds = new Set()) {
  const rawNodes = Array.isArray(graph?.nodes) ? graph.nodes : [];
  const rawEdges = Array.isArray(graph?.edges) ? graph.edges : [];

  const childrenByParent = new Map();
  const parentsByChild = new Map();
  for (const e of rawEdges) {
    if (!e?.from || !e?.to) continue;
    if (!childrenByParent.has(e.from)) childrenByParent.set(e.from, []);
    childrenByParent.get(e.from).push(e.to);
    if (!parentsByChild.has(e.to)) parentsByChild.set(e.to, []);
    parentsByChild.get(e.to).push(e.from);
  }

  const hidden = new Set();
  const queue = [];
  for (const cid of collapsedIds) {
    for (const ch of childrenByParent.get(cid) || []) queue.push(ch);
  }
  while (queue.length) {
    const id = queue.shift();
    if (hidden.has(id)) continue;
    const ps = parentsByChild.get(id) || [];
    if (ps.length > 0 && ps.every((p) => collapsedIds.has(p) || hidden.has(p))) {
      hidden.add(id);
      for (const ch of childrenByParent.get(id) || []) queue.push(ch);
    }
  }

  const nodes = rawNodes.filter((n) => n && n.id && !hidden.has(n.id));
  const visibleSet = new Set(nodes.map((n) => n.id));
  const edges = rawEdges.filter((e) => visibleSet.has(e.from) && visibleSet.has(e.to));

  const cols = new Map();
  for (const n of nodes) {
    const c = Math.max(0, Number(n.col || 0));
    if (!cols.has(c)) cols.set(c, []);
    cols.get(c).push(n);
  }
  const sortedCols = [...cols.keys()].sort((a, b) => a - b);
  const colIndexMap = new Map(sortedCols.map((c, idx) => [c, idx]));

  const maxRows = Math.max(1, ...sortedCols.map((c) => cols.get(c).length));
  const innerH = maxRows * NODE_H + Math.max(0, maxRows - 1) * ROW_GAP;
  const totalH = Math.max(320, innerH + PAD_Y * 2);
  const totalW = Math.max(640, PAD_X * 2 + sortedCols.length * NODE_W + Math.max(0, sortedCols.length - 1) * COL_GAP);

  const posMap = new Map();
  const positionedNodes = [];
  for (const c of sortedCols) {
    const list = cols.get(c);
    const colH = list.length * NODE_H + Math.max(0, list.length - 1) * ROW_GAP;
    const startY = PAD_Y + (innerH - colH) / 2;
    const x = PAD_X + colIndexMap.get(c) * (NODE_W + COL_GAP);
    list.forEach((n, idx) => {
      const childCount = (childrenByParent.get(n.id) || []).length;
      const item = {
        ...n,
        x,
        y: startY + idx * (NODE_H + ROW_GAP),
        w: NODE_W,
        h: NODE_H,
        childCount,
        collapsed: collapsedIds.has(n.id) && childCount > 0,
      };
      posMap.set(n.id, item);
      positionedNodes.push(item);
    });
  }

  const positionedEdges = [];
  for (const e of edges) {
    const a = posMap.get(e.from);
    const b = posMap.get(e.to);
    if (!a || !b) continue;
    const x1 = a.x + a.w;
    const y1 = a.y + a.h / 2;
    const x2 = b.x;
    const y2 = b.y + b.h / 2;
    const dx = Math.max(40, Math.abs(x2 - x1) * 0.48);
    positionedEdges.push({
      ...e,
      x1, y1, x2, y2,
      mx: (x1 + x2) / 2,
      my: (y1 + y2) / 2,
      path: `M ${x1} ${y1} C ${x1 + dx} ${y1}, ${x2 - dx} ${y2}, ${x2} ${y2}`,
    });
  }

  return { width: totalW, height: totalH, nodes: positionedNodes, edges: positionedEdges, childrenByParent, parentsByChild };
}
