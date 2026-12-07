// Statistics: the full view of GET /stats/overview with a range selector, one chart per metric
// (traffic, status classes, latency, bytes) and complete tables. Overview keeps the summary.
import { h, pageHeader, card, chips, load, table, empty } from '../ui.js';
import { get, qs } from '../api.js';
import { replaceQuery } from '../router.js';
import { lineChart, legend, statusBar, dataToggle, responsive } from '../charts.js';
import { num, compact, bytes, ms, pct, dateTime } from '../format.js';
import { anomalyPanel } from './anomalies.js';

const RANGES = [['1h', '1 hour'], ['24h', '24 hours'], ['7d', '7 days'], ['30d', '30 days']];

const tile = (label, value, sub, cls = '') => h('div', { class: 'card kpi ' + cls },
  h('div', { class: 'label' }, label), h('div', { class: 'val' }, value), h('span', { class: 'delta' }, sub));

export async function mount(main, ctx) {
  let range = RANGES.some(([v]) => v === ctx.query.range) ? ctx.query.range : '24h';
  const body = h('div');
  const rangeChips = chips('Time range', RANGES, range, (v) => { range = v; replaceQuery({ range }); run(); });
  main.replaceChildren(pageHeader('Statistics', 'Monitor', rangeChips.el), anomalyPanel(ctx), body);
  let stops = [];

  const chart = (opts) => {
    const host = h('div');
    stops.push(responsive(host, (w) => lineChart({ ...opts, width: w })));
    return host;
  };

  const render = (d) => {
    stops.forEach((f) => f());
    stops = [];
    const t = d.totals;
    if (!t.requests) {
      return empty('No traffic in this period', 'Requests appear here after a tunnel serves traffic. Pick a longer range or check the Tunnels page.');
    }
    const ts = d.series.map((s) => s.t);
    const longTime = range !== '1h';
    const col = (label, key) => ({ label, num: true, render: (r) => num(r[key]) });
    const bucketCols = [{ label: 'Time', render: (r) => dateTime(r.t) }, col('Requests', 'requests'), col('2xx', 's2xx'), col('3xx', 's3xx'),
      col('4xx', 's4xx'), col('5xx', 's5xx'), { label: 'Traffic', num: true, render: (r) => bytes((r.bytes_in || 0) + (r.bytes_out || 0)) },
      { label: 'p95', num: true, render: (r) => ms(r.latency_ms && r.latency_ms.p95) }];
    const hasBytes = d.series.some((s) => s.bytes_in != null || s.bytes_out != null);
    const topCols = (key, label) => [{ label, render: (r) => r[key] }, col('Requests', 'requests'),
      { label: 'Traffic', num: true, render: (r) => bytes((r.bytes_in || 0) + (r.bytes_out || 0)) }, col('5xx', 's5xx'),
      { label: 'Error rate', num: true, render: (r) => pct(r.requests ? r.s5xx / r.requests : null) }];
    const topTable = (items, key, label) => (items && items.length
      ? table({ caption: `Top ${label}s`, rows: items, cols: topCols(key, label) })
      : h('p', { class: 'note' }, 'No traffic in this period.'));
    return h('div', {},
      h('div', { class: 'grid kpis' },
        tile('Requests', num(t.requests), `${num(d.active_users)} active users`),
        tile('Traffic', bytes(t.bytes_in + t.bytes_out), `${bytes(t.bytes_in)} in, ${bytes(t.bytes_out)} out`, 'k-acc'),
        tile('Error rate (5xx)', pct(t.error_rate), `${num(t.s5xx)} server errors`, t.error_rate > 0.05 ? 'k-bad' : 'k-ok'),
        tile('p50 latency', ms(d.latency_ms.p50), 'median response time'),
        tile('p99 latency', ms(d.latency_ms.p99), `p95 ${ms(d.latency_ms.p95)}`, 'k-warn')),
      h('div', { class: 'grid halves' },
        card(h('div', { class: 'chart-head' }, h('h2', {}, 'Traffic over time'), legend([['req', 'Requests'], ['err', '5xx errors', 'd1']])),
          chart({
            title: `Requests over the last ${range}`, desc: `${num(t.requests)} requests, ${num(t.s5xx)} server errors.`, ts, longTime, fmt: compact,
            series: [{ label: 'Requests', cls: 's-req', area: true, values: d.series.map((s) => s.requests) },
              { label: '5xx', cls: 's-err', values: d.series.map((s) => s.s5xx) }],
          }),
          dataToggle('Statistics by time bucket', bucketCols, d.series)),
        card(h('div', { class: 'chart-head' }, h('h2', {}, 'Latency'), legend([['p50', 'p50'], ['p95', 'p95', 'd1'], ['p99', 'p99', 'd2']])),
          chart({
            title: `Latency percentiles over the last ${range}`, desc: `p50 ${ms(d.latency_ms.p50)}, p95 ${ms(d.latency_ms.p95)}, p99 ${ms(d.latency_ms.p99)}.`,
            ts, longTime, fmt: (v) => ms(v),
            series: ['p50', 'p95', 'p99'].map((k) => ({ label: k, cls: 'l-' + k, values: d.series.map((s) => (s.latency_ms ? s.latency_ms[k] : null)) })),
          }))),
      h('div', { class: 'grid halves' },
        card(h('h2', {}, 'Status classes'), statusBar([
          { label: '2xx success', cls: 'c2', value: t.s2xx }, { label: '3xx redirect', cls: 'c3', value: t.s3xx },
          { label: '4xx client error', cls: 'c4', value: t.s4xx }, { label: '5xx server error', cls: 'c5', value: t.s5xx }], num),
        t.s_none ? h('p', { class: 'note' }, `${num(t.s_none)} requests had no response status.`) : null),
        hasBytes ? card(h('div', { class: 'chart-head' }, h('h2', {}, 'Bytes over time'), legend([['req', 'Bytes in'], ['err', 'Bytes out', 'd1']])),
          chart({
            title: `Bytes over the last ${range}`, desc: `${bytes(t.bytes_in)} in and ${bytes(t.bytes_out)} out.`, ts, longTime, fmt: (v) => bytes(v),
            series: [{ label: 'Bytes in', cls: 's-req', area: true, values: d.series.map((s) => s.bytes_in || 0) },
              { label: 'Bytes out', cls: 's-err', values: d.series.map((s) => s.bytes_out || 0) }],
          })) : card(h('h2', {}, 'Traffic volume'), h('p', { class: 'note' }, `${bytes(t.bytes_in)} in, ${bytes(t.bytes_out)} out in this period.`))),
      h('div', { class: 'grid halves' },
        card(h('h2', {}, 'Top users'), topTable(d.top_users, 'user', 'user')),
        card(h('h2', {}, 'Top tunnels'), topTable(d.top_tunnels, 'host', 'tunnel'))),
      card(h('h2', {}, 'Top paths'), d.top_paths && d.top_paths.length
        ? table({ caption: 'Top paths', rows: d.top_paths, cols: [{ label: 'Host', render: (r) => r.host }, { label: 'Path', cls: 'wrapc', render: (r) => r.path },
          col('Requests', 'requests'), col('5xx', 's5xx')] })
        : h('p', { class: 'note' }, 'Path statistics are available for 1 hour and 24 hours when request logging with paths is on.')));
  };

  const run = (quiet) => load(body, () => get('/stats/overview' + qs({ range }), { signal: ctx.signal }), render, { quiet: quiet === true });
  run();
  const timer = setInterval(() => { if (!document.hidden) run(true); }, 60000);
  ctx.onCleanup(() => { clearInterval(timer); stops.forEach((f) => f()); });
  ctx.onCleanup(ctx.stream.on('resync', () => run(true)));
}
