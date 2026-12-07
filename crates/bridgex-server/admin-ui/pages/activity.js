// Request activity: filtered table with keyset "load more", plus live rows from SSE `request`.
import { h, pageHeader, card, load, table, select, toast, errText } from '../ui.js';
import { get, qs } from '../api.js';
import { replaceQuery } from '../router.js';
import { num, bytes, ms, dateTime, time } from '../format.js';

const STATUS = [['', 'Any status'], ['2xx', '2xx'], ['3xx', '3xx'], ['4xx', '4xx'], ['5xx', '5xx']];
const SINCE = [['', 'Any time'], ['900000', 'Last 15 min'], ['3600000', 'Last hour'], ['86400000', 'Last 24 hours'], ['604800000', 'Last 7 days']];
const MAX_ROWS = 500;

const stClass = (s) => (s == null ? '' : 'st' + String(s)[0]);

export async function mount(main, ctx) {
  const q = ctx.query;
  const host = h('input', { type: 'search', class: 'search', 'aria-label': 'Host', placeholder: 'Host', value: q.host || '' });
  const user = h('input', { type: 'search', class: 'search', 'aria-label': 'User', placeholder: 'User', value: q.user || '' });
  const status = select(STATUS, q.status || '', { 'aria-label': 'Status' });
  const since = select(SINCE, q.since || '', { 'aria-label': 'Time window' });
  const liveBtn = h('button', { class: 'btn sm', type: 'button', 'aria-pressed': 'true' }, 'Live: on');
  const note = h('p', { class: 'note', role: 'status', 'aria-live': 'polite' });
  const box = h('div');
  const more = h('div', { class: 'pager' });
  const apply = h('button', { class: 'btn sm primary', type: 'submit' }, 'Apply');
  const form = h('form', { class: 'toolbar', role: 'search', 'aria-label': 'Activity filters' }, host, user, status, since, apply, liveBtn);
  main.replaceChildren(pageHeader('Activity', 'Monitor'), card(form, note, box, more));

  let rows = [];
  let cursor = null;
  let live = true;
  let folded = 0;
  const filters = () => ({ host: host.value.trim().toLowerCase(), user: user.value.trim(), status: status.value, since: since.value });
  const query = () => { const f = filters(); return { host: f.host, user: f.user, status: f.status, since: f.since ? Date.now() - Number(f.since) : '' }; };

  const draw = () => h('div', {}, table({
    caption: 'Requests, newest first',
    rows,
    empty: h('div', { class: 'empty' }, h('b', {}, 'No requests match'), 'Adjust the filters or wait for traffic. Request logging must be enabled on the server.'),
    cols: [
      { label: 'Time', render: (r) => (r.live ? time(r.ts) : dateTime(r.ts)) },
      { label: 'User', render: (r) => r.user },
      { label: 'Host', render: (r) => r.host },
      { label: 'Method', render: (r) => h('span', { class: 'm' }, r.method) },
      { label: 'Path', cls: 'wrapc', render: (r) => (r.path ? r.path.slice(0, 120) : '') },
      { label: 'Status', render: (r) => h('span', { class: 'mono ' + stClass(r.status) }, r.status == null ? r.outcome || '-' : r.status) },
      { label: 'Client', render: (r) => r.client_ip },
      { label: 'Bytes', num: true, render: (r) => (r.live ? '-' : bytes((r.bytes_in || 0) + (r.bytes_out || 0))) },
      { label: 'Time taken', num: true, render: (r) => ms(r.duration_ms) },
      { label: 'User agent', cls: 'wrapc', render: (r) => h('span', { title: r.user_agent || '' }, (r.user_agent || '').slice(0, 40)) },
    ],
  }));

  const drawMore = () => {
    more.replaceChildren(h('span', {}, `${num(rows.length)} rows loaded`),
      cursor ? h('button', { class: 'btn sm', type: 'button', onclick: loadMore }, 'Load more') : h('span', {}, rows.length ? 'End of results' : ''));
  };

  async function first() {
    replaceQuery({ host: filters().host, user: filters().user, status: filters().status, since: filters().since });
    folded = 0; note.textContent = '';
    await load(box, async () => { const d = await get('/activity' + qs({ ...query(), limit: 50 }), { signal: ctx.signal }); rows = d.items; cursor = d.next_cursor; return null; }, draw);
    drawMore();
  }

  async function loadMore() {
    try {
      const d = await get('/activity' + qs({ ...query(), limit: 50, cursor }), { signal: ctx.signal });
      const live = rows.filter((r) => r.live);
      rows = rows.filter((r) => !r.live).concat(d.items);
      rows = live.length ? live.concat(rows) : rows;
      cursor = d.next_cursor;
      box.replaceChildren(draw()); drawMore();
    } catch (e) { toast(errText(e), 'bad'); }
  }

  let pending = 0;
  const schedule = () => { if (!pending) pending = setTimeout(() => { pending = 0; box.replaceChildren(draw()); drawMore(); }, 300); };

  const matches = (r) => {
    const f = filters();
    if (f.host && r.host !== f.host) return false;
    if (f.user && r.user !== f.user) return false;
    if (f.status && String(r.status)[0] !== f.status[0]) return false;
    return true;
  };

  ctx.onCleanup(ctx.stream.on('request', (r) => {
    if (!live) return;
    if (r.dropped) { folded += r.dropped; note.textContent = `${num(folded)} live events were not shown (rate limit). Reload for the full list.`; return; }
    if (!matches(r)) return;
    rows.unshift({ ...r, live: true, client_ip: '-' });
    if (rows.length > MAX_ROWS) rows.length = MAX_ROWS;
    schedule();
  }));
  ctx.onCleanup(() => clearTimeout(pending));
  ctx.onCleanup(ctx.stream.on('resync', first));

  liveBtn.addEventListener('click', () => {
    live = !live;
    liveBtn.setAttribute('aria-pressed', String(live));
    liveBtn.textContent = live ? 'Live: on' : 'Live: paused';
    note.textContent = live ? 'Live updates resumed.' : 'Live updates paused.';
  });
  form.addEventListener('submit', (ev) => { ev.preventDefault(); first(); });
  first();
}
