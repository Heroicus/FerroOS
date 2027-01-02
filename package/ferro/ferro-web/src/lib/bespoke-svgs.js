// SPDX-License-Identifier: GPL-2.0-only
// FerroOS 6.2.0 Bespoke 16-Piece Precision Hardware & Network SVG Pack (Pure DOM, Zero innerHTML)
// Pixel-aligned 1.5px strokes, light/dark semantic CSS vars (--fo-accent/--fo-link/--fo-metal/--fo-alert),
// and automatic unique gradient IDs for repeated inline marks.

import { svgEl } from './dom.js';

let gradSeq = 0;

function mkSvg(w, h, vb, cls, width, extraStyle, children) {
  const scaledW = width != null ? Number(width) : w;
  const scaledH = width != null ? Math.round((scaledW * h / w) * 100) / 100 : h;
  const attrs = {
    width: scaledW,
    height: scaledH,
    viewBox: vb,
    fill: 'none',
    stroke: 'currentColor',
    'stroke-width': 1.5,
    'stroke-linecap': 'round',
    'stroke-linejoin': 'round',
    'aria-hidden': 'true',
    class: cls ? `bespoke-svg ${cls}` : 'bespoke-svg',
  };
  if (extraStyle && Object.keys(extraStyle).length) attrs.style = extraStyle;
  return svgEl('svg', attrs, ...children);
}

// A finish belongs to one drawing, not to the document. This also lets the
// overview and a diagnostic panel mount the same piece side by side.
function finish(name, stops, radial = false, axis = {}) {
  const id = `fo-${name}-${++gradSeq}`;
  const coords = radial ? {} : { x1: '0%', y1: '0%', x2: '0%', y2: '100%' };
  return {
    paint: `url(#${id})`,
    node: svgEl(radial ? 'radialGradient' : 'linearGradient', { id, ...coords, ...axis },
      ...stops.map(([offset, color, opacity]) => svgEl('stop', {
        offset, 'stop-color': color, 'stop-opacity': opacity,
      }))),
  };
}

const plate = () => finish('alloy', [
  [0, 'var(--ov-metal-light,#f8fafc)'], [.45, 'var(--ov-metal-mid,#d5dfe9)'],
  [1, 'var(--ov-metal-edge,#98a8ba)'],
], false, { x2: '42%' });
const contactShadow = () => finish('contact', [[0, '#121d29', .31], [.6, '#121d29', .13], [1, '#121d29', 0]], true);

function gatewayDrawing() {
  const deck = plate(), shadow = contactShadow();
  const aerial = finish('aerial', [[0, '#536274'], [.27, '#dbe4ed'], [.54, '#95a5b7'], [1, '#475566']],
    false, { x2: '100%', y2: '0%' });
  const glass = finish('fascia', [[0, '#566574'], [.26, '#334251'], [.7, '#172431'], [1, '#30404f']]);
  const antenna = ([x, tilt, height]) => svgEl('g', { transform: `translate(${x} 65) rotate(${tilt})` },
    svgEl('rect', { x: -1.2, y: -10, width: 2.4, height: 12, rx: 1, fill: '#465464' }),
    svgEl('path', { d: `M-2 -8 L-2.65 ${3-height} Q-2.7 ${-height} 0 ${-height} Q2.7 ${-height} 2.65 ${3-height} L2 -8 Q0 -6 -2 -8Z`,
      fill: aerial.paint, stroke: '#526173', 'stroke-width': .8 }),
    svgEl('path', { d: 'M-1.8 -12h3.6m-3.6 2h3.6', stroke: '#394957', 'stroke-width': .8 }));
  const vents = [0, 1].map((bank) => Array.from({ length: 12 }, (_, i) =>
    `M${35 + bank * 57 + i * 2.55} 66.5l-2.5 5.5`).join(' ')).join(' ');
  const led = (x, color, cls) => svgEl('g', { class: cls, fill: color },
    svgEl('rect', { x: x - 2, y: 83.6, width: 7.2, height: 4.8, rx: 2.4, opacity: .16 }),
    svgEl('rect', { x, y: 85, width: 3.2, height: 1.8, rx: .9 }));
  return [
    svgEl('defs', {}, deck.node, glass.node, aerial.node, shadow.node),
    svgEl('g', { stroke: 'none' },
      svgEl('ellipse', { cx: 80, cy: 96.5, rx: 73, ry: 7.5, fill: shadow.paint }),
      ...[[31,-13,46],[55,-6,52],[80,0,56],[105,6,52],[129,13,46]].map(antenna),
      svgEl('path', { d: 'M27 89h17v5H27zm89 0h17v5h-17z', fill: '#374553' }),
      svgEl('path', { d: 'M14 78.5Q14 76.5 17 75l12-12q1.6-1.8 5-1.8h92q3.5 0 5 1.8l12 12q3 1.5 3 3.5v8.8q0 4.8-5 4.8H19q-5 0-5-4.8Z',
        fill: deck.paint, stroke: 'var(--ov-case-seam,#8190a2)', 'stroke-width': 1 }),
      svgEl('path', { d: 'M16 77.5q2 1.6 6 1.6h116q4 0 6-1.6v8.8q0 3.1-3.8 3.1H19.8q-3.8 0-3.8-3.1Z', fill: glass.paint }),
      svgEl('path', { d: 'M20 78h120M33 63h94', stroke: '#fff', 'stroke-width': 1, opacity: .75 }),
      svgEl('path', { d: vents, stroke: '#6c7c8c', 'stroke-width': 1.18 }),
      svgEl('path', { d: 'm74 68 3.5-3h9l-3 2.6h-5L76 70zm2.5 2.7 3-2.5h4.4l-2.8 2.5h-2l-2.6 2.1z', fill: '#66778a' }),
      svgEl('path', { d: 'M24 85h13m3 0h3', stroke: '#93a4b3', 'stroke-width': 1 }),
      led(110, '#e1edf4', 'ov-led-power'), led(119, 'var(--ov-pon-led,var(--fo-link,#58dbac))', 'ov-led-pon'),
      led(128, 'var(--ov-radio-led,#68baff)', 'ov-led-radio')),
  ];
}

function globeDrawing() {
  const signal = 'var(--ov-signal,var(--fo-accent,#1674bd))';
  const orbit = { transform: 'rotate(-25 36 33)', stroke: signal };
  const sphere = finish('sphere', [[0, 'var(--ov-metal-light,#fff)'], [.58, 'var(--ov-metal-mid,#dbe5ee)'],
    [1, 'var(--ov-metal-edge,#95a9bf)']], true, { cx: '.33', cy: '.25', r: '.83' });
  return [
    svgEl('defs', {}, sphere.node),
    svgEl('circle', { class: 'ov-orbit-ring', cx: 36, cy: 33, r: 29, stroke: signal, 'stroke-width': .8, opacity: .27 }),
    svgEl('path', { ...orbit, d: 'M3.5 33a32.5 10.5 0 0 1 65 0', opacity: .34 }),
    svgEl('g', { transform: 'rotate(13 36 33)', stroke: 'var(--ov-engrave,#54697f)', 'stroke-width': 1 },
      svgEl('circle', { cx: 36, cy: 33, r: 20.5, fill: sphere.paint, 'stroke-width': 1.25 }),
      svgEl('ellipse', { cx: 36, cy: 33, rx: 10.2, ry: 20.5 }),
      svgEl('path', { d: 'M36 12.5v41M15.5 33q20.5 6.4 41 0M18.5 22.5q17.5 6.1 35 0M18.5 43.5q17.5 5.7 35 0' })),
    svgEl('g', orbit,
      svgEl('path', { d: 'M3.5 33a32.5 10.5 0 0 0 65 0', 'stroke-width': 1.7 }),
      svgEl('circle', { cx: 63.3, cy: 38.7, r: 2.8, fill: signal, stroke: 'var(--el-1-card,#fff)', 'stroke-width': 1.1 })),
  ];
}

function opticalDrawing() {
  const shell = plate(), shadow = contactShadow();
  const signal = 'var(--ov-signal,var(--fo-link,#22b684))';
  return [
    svgEl('defs', {}, shell.node, shadow.node),
    svgEl('ellipse', { cx: 37, cy: 51, rx: 29, ry: 4.8, fill: shadow.paint, stroke: 'none' }),
    svgEl('g', { stroke: 'var(--ov-case-seam,#728396)', 'stroke-width': 1.05 },
      // Stamped cage, contacts, side seam and release window.
      svgEl('path', { d: 'm55 14 5.5-2.6 8 4.3-5.2 2.8Z', fill: '#cda871' }),
      svgEl('path', { d: 'm58.2 14.1 4 2.1m-1.7-3.2 4 2.1', stroke: '#88714d', 'stroke-width': .75 }),
      svgEl('path', { d: 'm28 25.2 26.4-12.6q1.1-.5 2.2.1l10.1 5.6v12.1L39.4 43.6 28 37Z', fill: shell.paint }),
      svgEl('path', { d: 'm28.5 25.4 11.1 6.1 26.8-12.9M39.6 31.5v11.7' }),
      svgEl('path', { d: 'm33 25.1 18.5-8.9 6.3 3.4-18.5 9Z', fill: 'var(--ov-metal-light,#f8fafc)', 'stroke-width': .65 }),
      svgEl('path', { d: 'm43.3 34.4 7.2-3.4m5.6-2.6 5-2.4', stroke: 'var(--ov-engrave,#53667b)', 'stroke-width': 1.7 }),
      svgEl('path', { d: 'm29.8 28.3 7.9 4.4v8l-7.9-4.6Z', fill: '#283b46' })),
    // Keyed SC/APC plug: three different faces, thumb ribs and strain relief.
    svgEl('g', { 'stroke-width': .9, stroke: '#267667' },
      svgEl('path', { d: 'm15.2 31.7 16.3-7.8 10.2 5.7-16.4 8Z', fill: '#9edcca' }),
      svgEl('path', { d: 'm25.3 37.6 16.4-8v9l-16.4 8Z', fill: '#3e9e86' }),
      svgEl('path', { d: 'm15.2 31.7 10.1 5.9v9l-10.1-5.9Z', fill: '#69bb9f' }),
      svgEl('path', { d: 'm19.2 31.6 6.2 3.6m-2.7-5.4 6.2 3.6m-2.6-5.4 6.2 3.6M29 37v4m3-5.4v4m3-5.5v4' })),
    svgEl('path', { d: 'M19.6 38.8 10 43.6q-3 1.4-7 2.3', stroke: '#526c72', 'stroke-width': 4.4 }),
    svgEl('path', { d: 'M19 38.3 10 42.6q-3 1.5-7 2.3', stroke: '#adc7c5', 'stroke-width': 1.2 }),
    svgEl('ellipse', { cx: 60.9, cy: 25.2, rx: 3, ry: 2.7, fill: signal, opacity: .20, stroke: 'none' }),
    svgEl('circle', { class: 'ov-laser', cx: 60.9, cy: 25.2, r: 1.65, fill: signal, stroke: 'var(--el-1-card,#fff)', 'stroke-width': .55 }),
  ];
}

const SPECS = {
  'ferroos-mark': {
    w: 32, h: 32, vb: '0 0 32 32',
    build: ({ badge = true } = {}) => {
      const gid = `fo611-blue-${++gradSeq}`;
      return [
        svgEl('defs', {},
          svgEl('linearGradient', { id: gid, x1: '.15', y1: '0', x2: '.75', y2: '1' },
            svgEl('stop', { 'stop-color': '#4088fa' }),
            svgEl('stop', { offset: '1', 'stop-color': '#1852c6' }),
          ),
        ),
        badge
          ? svgEl('g', { stroke: 'none' },
              svgEl('rect', { x: 1, y: 1, width: 30, height: 30, rx: 8, fill: `url(#${gid})` }),
              svgEl('path', { fill: '#fff', d: 'M8.5 11l4-4h13l-4 4Zm0 2.5h13l-4 4H13v4l-4.5 4.5Z' }),
            )
          : svgEl('g', { stroke: 'none' },
              svgEl('path', { fill: 'currentColor', d: 'M6 9l5-5h17l-5 5H6Zm0 3h17l-5 5h-6v5l-6 6Z' }),
            ),
      ];
    },
  },
  'g100s-router': {
    w: 40, h: 28, vb: '0 0 160 112', build: gatewayDrawing,
  },
  'npu-zx279133': {
    w: 24, h: 24, vb: '0 0 24 24',
    build: () => [
      svgEl('rect', { x: 5, y: 5, width: 14, height: 14, rx: 2.5, fill: 'currentColor', 'fill-opacity': '.04' }),
      svgEl('path', { d: 'M8 2v3m4-3v3m4-3v3M8 19v3m4-3v3m4-3v3M2 8h3m-3 4h3m-3 4h3M19 8h3m-3 4h3m-3 4h3' }),
      svgEl('path', { stroke: 'var(--fo-accent,currentColor)', d: 'M8 12h8m-3.25-3.25L16 12l-3.25 3.25' }),
    ],
  },
  'port-pon-sc': {
    w: 28, h: 22, vb: '0 0 28 22',
    build: () => [
      svgEl('rect', { x: 5, y: 2.5, width: 18, height: 17, rx: 1.75, stroke: 'var(--fo-link,currentColor)', fill: 'var(--fo-link,currentColor)', 'fill-opacity': '.065' }),
      svgEl('path', { d: 'M5 6.5H2v9h3m18-9h3v9h-3', stroke: 'var(--fo-link,currentColor)' }),
      svgEl('path', { d: 'M11 6H8.5v10h11V6H17M14 5v2' }),
      svgEl('circle', { cx: 14, cy: 11.75, r: 2.25, stroke: 'var(--fo-link,currentColor)' }),
    ],
  },
  'port-fttr-sc': {
    w: 28, h: 22, vb: '0 0 28 22',
    build: () => [
      svgEl('rect', { x: 1.75, y: 2.5, width: 16.5, height: 17, rx: 1.75, stroke: 'var(--fo-accent,currentColor)', fill: 'var(--fo-accent,currentColor)', 'fill-opacity': '.065' }),
      svgEl('path', { d: 'M7 6H5v10h10V6h-2m-3-1v2' }),
      svgEl('circle', { cx: 10, cy: 11.75, r: 2.25, stroke: 'var(--fo-accent,currentColor)' }),
      svgEl('path', { d: 'M18.25 11H21l4-4m-4 4 4 4', stroke: 'var(--fo-accent,currentColor)' }),
      svgEl('g', { fill: 'var(--fo-accent,currentColor)', stroke: 'none' },
        svgEl('circle', { cx: 25, cy: 7, r: 1.25 }),
        svgEl('circle', { cx: 25, cy: 15, r: 1.25 }),
      ),
    ],
  },
  'port-sfp-cage': {
    w: 28, h: 22, vb: '0 0 28 22',
    build: () => [
      svgEl('path', { fill: 'currentColor', 'fill-opacity': '.05', d: 'M2 6.5 4.5 4h19L26 6.5v9.75H2Z' }),
      svgEl('path', { d: 'M6 4v3.25h2.5l1.5 2h8l1.5-2H22V4M6 16.25v2.25h16v-2.25' }),
      svgEl('path', { stroke: 'var(--fo-metal,currentColor)', d: 'M7.75 12.5v.75m2.5-.75v.75m2.5-.75v.75m2.5-.75v.75m2.5-.75v.75m2.5-.75v.75' }),
    ],
  },
  'port-rj45-25g': {
    w: 28, h: 22, vb: '0 0 28 22',
    build: () => [
      svgEl('path', { d: 'M3.5 2.75h21a1.5 1.5 0 0 1 1.5 1.5v8.5a1.5 1.5 0 0 1-1.5 1.5H21v2.25h-2.5l-1 2.75h-7l-1-2.75H7v-2.25H3.5a1.5 1.5 0 0 1-1.5-1.5v-8.5a1.5 1.5 0 0 1 1.5-1.5Z' }),
      svgEl('path', { stroke: 'var(--fo-metal,currentColor)', d: 'M5.25 6v2.5M7.75 6v2.5M10.25 6v2.5M12.75 6v2.5M15.25 6v2.5M17.75 6v2.5M20.25 6v2.5M22.75 6v2.5' }),
      svgEl('g', { stroke: 'none', fill: 'var(--fo-accent,currentColor)' },
        svgEl('circle', { cx: 3.5, cy: 18.25, r: 1.25 }),
        svgEl('circle', { cx: 24.5, cy: 18.25, r: 1.25 }),
      ),
    ],
  },
  'port-rj45-1g': {
    w: 28, h: 22, vb: '0 0 28 22',
    build: () => [
      svgEl('path', { d: 'M3.5 2.75h21a1.5 1.5 0 0 1 1.5 1.5v8.5a1.5 1.5 0 0 1-1.5 1.5H21v2.25h-2.5l-1 2.75h-7l-1-2.75H7v-2.25H3.5a1.5 1.5 0 0 1-1.5-1.5v-8.5a1.5 1.5 0 0 1 1.5-1.5Z' }),
      svgEl('path', { stroke: 'var(--fo-metal,currentColor)', d: 'M5.25 6v2.5M7.75 6v2.5M10.25 6v2.5M12.75 6v2.5M15.25 6v2.5M17.75 6v2.5M20.25 6v2.5M22.75 6v2.5' }),
      svgEl('g', { stroke: 'none', fill: 'var(--fo-link,currentColor)' },
        svgEl('circle', { cx: 24.5, cy: 18.25, r: 1.25 }),
      ),
    ],
  },
  'port-usb3': {
    w: 28, h: 22, vb: '0 0 28 22',
    build: () => [
      svgEl('rect', { x: 2, y: 4.25, width: 24, height: 13.5, rx: 2.25 }),
      svgEl('rect', { x: 5, y: 7.25, width: 18, height: 4, rx: '.75', fill: 'var(--fo-accent,currentColor)', stroke: 'none' }),
      svgEl('path', { d: 'M8 13.75v-2.5m4 2.5v-2.5m4 2.5v-2.5m4 2.5v-2.5' }),
    ],
  },
  'topo-wan-globe': {
    w: 24, h: 24, vb: '0 0 72 66', build: globeDrawing,
  },
  'topo-fiber-o5': {
    w: 24, h: 24, vb: '0 0 72 66', build: opticalDrawing,
  },
  'wifi7-mlo': {
    w: 24, h: 24, vb: '0 0 24 24',
    build: () => [
      svgEl('path', { d: 'M2 7.5a15.25 15.25 0 0 1 20 0M5.25 11a10.5 10.5 0 0 1 13.5 0' }),
      svgEl('path', { d: 'M12 16.75c-2-2.1-3-3.25-4.5-3.25a3.25 3.25 0 1 0 0 6.5c3 0 6-6.5 9-6.5a3.25 3.25 0 1 1 0 6.5c-1.5 0-2.5-1.15-4.5-3.25Z', stroke: 'var(--fo-accent,currentColor)' }),
    ],
  },
  'bttl-sec-shield': {
    w: 24, h: 24, vb: '0 0 24 24',
    build: () => [
      svgEl('path', { d: 'M12 2a22 22 0 0 0 8 3.25V12c0 4.5-3.5 7.75-8 10-4.5-2.25-8-5.5-8-10V5.25A22 22 0 0 0 12 2Z' }),
      svgEl('path', { d: 'M10 10.5V9a2 2 0 0 1 4 0v1.5M7 13h1.75m6.5 0H17' }),
      svgEl('rect', { x: 8.75, y: 10.5, width: 6.5, height: 5.25, rx: 1.25, stroke: 'var(--fo-accent,currentColor)' }),
    ],
  },
  'ipsec-udp4500': {
    w: 24, h: 24, vb: '0 0 24 24',
    build: () => [
      svgEl('path', { d: 'M17.75 5H6.25C3.9 5 2 8.13 2 12s1.9 7 4.25 7h11.5' }),
      svgEl('ellipse', { cx: 17.75, cy: 12, rx: 4.25, ry: 7, fill: 'currentColor', 'fill-opacity': '.04' }),
      svgEl('path', { d: 'M7 11V9.75a1.75 1.75 0 0 1 3.5 0V11' }),
      svgEl('rect', { x: 5.75, y: 11, width: 6, height: 4.75, rx: 1, stroke: 'none', fill: 'var(--fo-accent,currentColor)' }),
    ],
  },
  'alert-blackhole': {
    w: 24, h: 24, vb: '0 0 24 24',
    build: () => [
      svgEl('path', { d: 'M2 5.5h6M5.25 2.75 8 5.5 5.25 8.25M22 5.5h-6m2.75-2.75L16 5.5l2.75 2.75' }),
      svgEl('path', { d: 'M10.7 8.75a1.5 1.5 0 0 1 2.6 0l5.9 10.1a1.5 1.5 0 0 1-1.3 2.25H6.1a1.5 1.5 0 0 1-1.3-2.25ZM12 12.5v3m0 2.75h.01', stroke: 'var(--fo-alert,currentColor)' }),
    ],
  },
  'led-panel-toggle': {
    w: 24, h: 24, vb: '0 0 24 24',
    build: () => [
      svgEl('g', { fill: 'var(--fo-link,currentColor)', stroke: 'none' },
        ...[3, 6, 9, 12, 15, 18, 21].map((cx) => svgEl('circle', { cx, cy: 4, r: '.95' })),
        ...[4.5, 7.5, 10.5, 13.5, 16.5, 19.5].map((cx) => svgEl('circle', { cx, cy: 8, r: '.95' })),
      ),
      svgEl('rect', { x: 4, y: 12.25, width: 16, height: 8.5, rx: 4.25 }),
      svgEl('path', { d: 'M18 16.5a2.25 2.25 0 1 1-4.5 0 2.25 2.25 0 1 1 4.5 0', fill: 'currentColor', stroke: 'none' }),
    ],
  },
};

export const BESPOKE_SVG_KEYS = Object.freeze(Object.keys(SPECS));

export function renderBespokeSvg(name, { width, className = '', badge = true, style = null } = {}) {
  const spec = Object.hasOwn(SPECS, name) ? SPECS[name] : SPECS['npu-zx279133'];
  return mkSvg(spec.w, spec.h, spec.vb, className, width, style, spec.build({ badge }));
}
