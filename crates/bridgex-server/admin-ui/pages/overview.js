// Overview: KPI tiles, traffic / status / latency charts, top users and tunnels, anomalies.
import { h, pageHeader, card, chips, load, table } from '../ui.js';
import { get, qs } from '../api.js';
import { replaceQuery } from '../router.js';
import { lineChart, legend, hbars, statusBar, sparkline, dataToggle, responsive } from '../charts.js';
import { num, compact, bytes, ms, pct, dateTime } from '../format.js';
import { anomalyPanel } from './anomalies.js';

const RANGES = [['1h', '1 hour'], ['24h', '24 hours'], ['7d', '7 days'], ['30d', '30 days']];

function delta(cur, prev, invert) {
  if (!prev) return h('span', { class: 'delta' }, 'no earlier data');
  const d = (cur - prev) / prev;
  const good = invert ? d <= 0 : d >= 0;
  return h('span', { class: 'delta ' + (good ? 'up' : 'down') }, `${d >= 0 ? 'up' : 'down'} ${Math.abs(d * 100).toFixed(1)}% vs previous period`);
}

const tile = (label, value, sub, cls = '', spark) => h('div', { class: 'card kpi ' + cls },
  h('div', { class: 'label' }, label), h('div', { class: 'val' }, value), sub, spark || null);

export async function mount(main, ctx) {
  let range = RANGES.some(([v]) => v === ctx.query.range) ? ctx.query.range : '24h';
  const body = h('div');
  const live = h('span', { class: 'live' });
  const rangeChips = chips('Time range', RANGES, range, (v) => { range = v; replaceQuery({ range }); run(); });
  main.replaceChildren(pageHeader('Overview', 'Monitor', live, rangeChips.el), anomalyPanel(ctx), body);
  let stops = [];

  const render = (d) => {
    stops.forEach((f) => f());
    stops = [];
    const t = d.totals;
    const p = d.previous;
    const ts = d.series.map((s) => s.t);
    const long = range === '7d' || range === '30d' || range === '24h';
    const traffic = h('div');
    const latency = h('div');
    stops.push(responsive(traffic, (w) => lineChart({
      title: `Requests over the last ${range}`,
      desc: `${num(t.requests)} requests in total, ${num(t.s5xx)} server errors. Peak ${num(Math.max(0, ...d.series.map((s) => s.requests)))} per bucket.`,
      ts, width: w, longTime: long, fmt: compact,
      series: [{ label: 'Requests', cls: 's-req', area: true, values: d.series.map((s) => s.requests) },
        { label: '5xx', cls: 's-err', values: d.series.map((s) => s.s5xx) }],
    })));
    stops.push(responsive(latency, (w) => lineChart({
      title: `Latency percentiles over the last ${range}`,
      desc: `p50 ${ms(d.latency_ms.p50)}, p95 ${ms(d.latency_ms.p95)}, p99 ${ms(d.latency_ms.p99)} for the whole period.`,
      ts, width: w, longTime: long, fmt: (v) => ms(v),
      series: ['p50', 'p95', 'p99'].map((k) => ({ label: k, cls: 'l-' + k, values: d.series.map((s) => (s.latency_ms ? s.latency_ms[k] : null)) })),
    })));
    const tableCols = [
      { label: 'Time', render: (r) => dateTime(r.t) }, { label: 'Requests', num: true, render: (r) => num(r.requests) },
      { label: '2xx', num: true, render: (r) => num(r.s2xx) }, { label: '3xx', num: true, render: (r) => num(r.s3xx) },
      { label: '4xx', num: true, render: (r) => num(r.s4xx) }, { label: '5xx', num: true, render: (r) => num(r.s5xx) },
      { label: 'p50', num: true, render: (r) => ms(r.latency_ms && r.latency_ms.p50) }, { label: 'p95', num: true, render: (r) => ms(r.latency_ms && r.latency_ms.p95) },
      { label: 'p99', num: true, render: (r) => ms(r.latency_ms && r.latency_ms.p99) },
    ];
    const lv = d.live || {};
    const nameCols = (k, label) => [{ label, render: (r) => r[k] }, { label: 'Requests', num: true, render: (r) => num(r.requests) },
      { label: 'Traffic', num: true, render: (r) => bytes(r.bytes_in + r.bytes_out) }, { label: '5xx', num: true, render: (r) => num(r.s5xx) }];
    const top = (items, key, label) => (items.length
      ? h('div', {}, hbars(items.map((i) => ({ name: i[key], value: i.requests })), num), dataToggle(`Top ${label}`, nameCols(key, label), items))
      : h('p', { class: 'note' }, 'No traffic in this period.'));
    return h('div', {},
      h('div', { class: 'grid kpis' },
        tile('Requests', num(t.requests), delta(t.requests, p.requests), '', sparkline(d.series.map((s) => s.requests), 'Request trend')),
        tile('Traffic', bytes(t.bytes_in + t.bytes_out), delta(t.bytes_in + t.bytes_out, p.bytes_in + p.bytes_out), 'k-acc'),
        tile('Error rate (5xx)', pct(t.error_rate), delta(t.error_rate || 0, p.error_rate || 0, true), t.error_rate > 0.05 ? 'k-bad' : 'k-ok'),
        tile('p95 latency', ms(d.latency_ms.p95), h('span', { class: 'delta' }, `p50 ${ms(d.latency_ms.p50)}, p99 ${ms(d.latency_ms.p99)}`), 'k-warn'),
        tile('Live tunnels', num(lv.tunnels), h('span', { class: 'delta' }, `${num(lv.paused)} paused, ${num(lv.users)} users online; ${num(d.active_users)} active in period`), 'k-ok')),
      h('div', { class: 'grid two' },
        card(h('div', { class: 'chart-head' }, h('h2', {}, 'Traffic'), legend([['req', 'Requests'], ['err', '5xx errors', 'd1']])), traffic,
          dataToggle('Traffic by time bucket', tableCols, d.series)),
        card(h('h2', {}, 'Status classes'), statusBar([
          { label: '2xx success', cls: 'c2', value: t.s2xx }, { label: '3xx redirect', cls: 'c3', value: t.s3xx },
          { label: '4xx client error', cls: 'c4', value: t.s4xx }, { label: '5xx server error', cls: 'c5', value: t.s5xx }], num),
        t.s_none ? h('p', { class: 'note' }, `${num(t.s_none)} requests had no response status.`) : null)),
      h('div', { class: 'grid halves' },
        card(h('div', { class: 'chart-head' }, h('h2', {}, 'Latency'), legend([['p50', 'p50'], ['p95', 'p95', 'd1'], ['p99', 'p99', 'd2']])), latency),
        card(h('h2', {}, 'Top paths'), d.top_paths && d.top_paths.length
          ? table({ caption: 'Top paths', rows: d.top_paths, cols: [{ label: 'Host', render: (r) => r.host }, { label: 'Path', cls: 'wrapc', render: (r) => r.path },
            { label: 'Requests', num: true, render: (r) => num(r.requests) }, { label: '5xx', num: true, render: (r) => num(r.s5xx) }] })
          : h('p', { class: 'note' }, 'Path statistics are available for 1 hour and 24 hours when request logging with paths is on.'))),
      h('div', { class: 'grid halves' },
        card(h('h2', {}, 'Top users'), top(d.top_users, 'user', 'user')),
        card(h('h2', {}, 'Top tunnels'), top(d.top_tunnels, 'host', 'tunnel'))));
  };

  const run = (quiet) => load(body, () => get('/stats/overview' + qs({ range }), { signal: ctx.signal }), render, { quiet: quiet === true });
  run();
  const timer = setInterval(() => { if (!document.hidden) run(true); }, 60000);
  ctx.onCleanup(() => { clearInterval(timer); stops.forEach((f) => f()); });
  ctx.onCleanup(ctx.stream.on('resync', () => run(true)));
  ctx.onCleanup(ctx.stream.on('stats', (s) => {
    live.replaceChildren(h('span', { class: 'dot' }), `Live: ${num(s.tunnels)} tunnels, ${num(s.conns)} connections`);
  }));
}
