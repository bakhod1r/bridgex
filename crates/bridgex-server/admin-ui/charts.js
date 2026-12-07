// Inline SVG charts built from plain data. Each chart has an accessible title and description,
// native <title> tooltips per point, and a "Show data" table as the keyboard/screen-reader path.
import { h, table, nextId } from './ui.js';
import { shortTime } from './format.js';

const S = (tag, attrs, ...kids) => h('svg:' + tag, attrs, ...kids);

function niceMax(v) {
  if (!(v > 0)) return 1;
  const p = 10 ** Math.floor(Math.log10(v));
  for (const m of [1, 2, 2.5, 5, 10]) if (v <= m * p) return m * p;
  return 10 * p;
}

/** Re-render `build(width)` into `host` whenever the host width changes. Returns a stop function. */
export function responsive(host, build) {
  let last = 0;
  const draw = () => {
    const w = Math.max(280, Math.floor(host.clientWidth || 640));
    if (w === last) return;
    last = w;
    host.replaceChildren(build(w));
  };
  draw();
  if (typeof ResizeObserver === 'undefined') return () => {};
  const ro = new ResizeObserver(() => requestAnimationFrame(draw));
  ro.observe(host);
  return () => ro.disconnect();
}

/**
 * lineChart({title, desc, ts, series:[{label, cls, values, area}], fmt, width, longTime})
 * `cls` is a CSS class (stroke/dash come from app.css, so colour is not the only cue: dashes differ).
 */
export function lineChart({ title, desc, ts, series, fmt, width, longTime }) {
  const H = 220;
  const m = { l: 52, r: 12, t: 10, b: 26 };
  const pw = width - m.l - m.r;
  const ph = H - m.t - m.b;
  const all = series.flatMap((s) => s.values).filter((v) => v != null);
  const max = niceMax(Math.max(0, ...all));
  const n = ts.length;
  const x = (i) => m.l + (n <= 1 ? pw / 2 : (i * pw) / (n - 1));
  const y = (v) => m.t + ph - (v / max) * ph;
  const tid = nextId('ct');
  const did = nextId('cd');
  const svg = S('svg', { class: 'chart', viewBox: `0 0 ${width} ${H}`, width, height: H, role: 'img', 'aria-labelledby': `${tid} ${did}` },
    S('title', { id: tid }, title), S('desc', { id: did }, desc));
  for (let k = 0; k <= 4; k++) {
    const v = (max * k) / 4;
    svg.append(S('line', { class: 'grid-l', x1: m.l, x2: width - m.r, y1: y(v), y2: y(v) }),
      S('text', { x: m.l - 6, y: y(v) + 4, 'text-anchor': 'end' }, fmt(v)));
  }
  const labels = Math.min(5, n);
  for (let k = 0; k < labels; k++) {
    const i = labels === 1 ? 0 : Math.round((k * (n - 1)) / (labels - 1));
    svg.append(S('text', { x: x(i), y: H - 6, 'text-anchor': k === 0 ? 'start' : k === labels - 1 ? 'end' : 'middle' }, shortTime(ts[i], longTime)));
  }
  for (const s of series) {
    let d = '';
    let run = [];
    const flush = () => {
      if (run.length) {
        d += run.map((p, j) => `${j ? 'L' : 'M'}${p[0].toFixed(1)} ${p[1].toFixed(1)}`).join('');
        if (s.area) d += `L${run[run.length - 1][0].toFixed(1)} ${y(0)}L${run[0][0].toFixed(1)} ${y(0)}Z`;
      }
      run = [];
    };
    s.values.forEach((v, i) => { if (v == null) flush(); else run.push([x(i), y(v)]); });
    flush();
    svg.append(S('path', { class: s.cls, d }));
  }
  const bw = Math.max(2, pw / Math.max(n, 1));
  ts.forEach((t, i) => {
    const tip = `${shortTime(t, true)}: ` + series.map((s) => `${s.label} ${s.values[i] == null ? 'n/a' : fmt(s.values[i])}`).join(', ');
    svg.append(S('rect', { class: 'hit', x: x(i) - bw / 2, y: m.t, width: bw, height: ph }, S('title', {}, tip)));
  });
  return svg;
}

export function legend(items) {
  return h('ul', { class: 'legend', 'aria-label': 'Legend' },
    items.map(([cls, label, dash]) => h('li', {}, h('i', { class: dash || '', 'data-s': cls }), label)));
}

/** Horizontal bars; each row is name, a track, and a numeric label (the number is the real value). */
export function hbars(items, fmt) {
  const max = Math.max(1, ...items.map((i) => i.value));
  return h('div', {}, items.map((i) => h('div', { class: 'hrow' },
    h('span', { class: 'nm', title: i.name }, i.name),
    S('svg', { viewBox: '0 0 100 8', preserveAspectRatio: 'none', 'aria-hidden': 'true' },
      S('rect', { class: 'tr', x: 0, y: 0, width: 100, height: 8, rx: 4 }),
      S('rect', { class: 'fl', x: 0, y: 0, width: (i.value / max) * 100, height: 8, rx: 4 })),
    h('span', { class: 'num' }, fmt(i.value)))));
}

/** One stacked bar for status classes with a text list as the non-colour alternative. */
export function statusBar(counts, fmt) {
  const total = counts.reduce((a, c) => a + c.value, 0);
  const svg = S('svg', { class: 'sbar', width: '100%', height: 14, viewBox: '0 0 100 14', preserveAspectRatio: 'none', role: 'img', 'aria-label': 'Share of responses by status class' });
  let at = 0;
  for (const c of counts) {
    const w = total ? (c.value / total) * 100 : 0;
    if (w > 0) svg.append(S('rect', { class: c.cls, x: at, y: 0, width: Math.max(w - 0.4, 0.2), height: 14 }));
    at += w;
  }
  if (!total) svg.append(S('rect', { class: 'tr', x: 0, y: 0, width: 100, height: 14 }));
  return h('div', {}, svg,
    h('ul', { class: 'stl' }, counts.map((c) => h('li', {},
      h('span', {}, h('span', { class: 'sw ' + c.cls }), c.label),
      h('span', { class: 'mono' }, `${fmt(c.value)} (${total ? ((c.value / total) * 100).toFixed(1) : '0.0'}%)`)))));
}

export function sparkline(values, label) {
  const w = 120;
  const hh = 30;
  const max = Math.max(1, ...values);
  const d = values.map((v, i) => `${i ? 'L' : 'M'}${((i * w) / Math.max(values.length - 1, 1)).toFixed(1)} ${(hh - 2 - (v / max) * (hh - 4)).toFixed(1)}`).join('');
  return S('svg', { class: 'spark', viewBox: `0 0 ${w} ${hh}`, preserveAspectRatio: 'none', role: 'img', 'aria-label': label },
    S('path', { class: 's-req', d, fill: 'none' }));
}

/** Collapsible table with the numbers behind a chart. */
export function dataToggle(caption, cols, rows) {
  return h('details', { class: 'data' }, h('summary', {}, 'Show data'), table({ caption, cols, rows }));
}
