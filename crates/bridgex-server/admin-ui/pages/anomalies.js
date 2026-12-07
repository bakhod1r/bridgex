// Anomaly findings panel (GET /anomalies). Findings are text only; severity is spelled out.
import { h, icon, load } from '../ui.js';
import { get } from '../api.js';

export function anomalyPanel(ctx) {
  const box = h('div', { 'aria-live': 'polite' });
  const run = () => load(box, () => get('/anomalies', { signal: ctx.signal }), (d) => {
    if (!d.items.length) return h('p', { class: 'note' }, 'No anomalies detected.');
    return h('div', {}, d.items.map((a) => h('div', { class: 'alert ' + (a.severity === 'critical' ? 'critical' : '') },
      icon('alert'), h('div', {}, h('b', {}, `${a.severity === 'critical' ? 'Critical' : 'Warning'}: ${String(a.kind).replace(/_/g, ' ')}`), h('div', {}, a.message)))));
  });
  run();
  const off = ctx.stream.on('anomaly', run);
  ctx.onCleanup(off);
  return h('section', { class: 'card', 'aria-label': 'Anomalies' }, h('h2', {}, 'Anomalies'), box);
}
