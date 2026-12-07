// Live tunnels: list, filter, kick and pause (with durations) / resume. SSE `tunnel` events refetch.
import { h, pageHeader, card, load, table, pill, modal, field, toast, errText, debounce } from '../ui.js';
import { get, post, can } from '../api.js';
import { replaceQuery } from '../router.js';
import { num, bytes, ago, dateTime } from '../format.js';

const DURATIONS = [['5 minutes', 300], ['15 minutes', 900], ['1 hour', 3600], ['6 hours', 21600], ['24 hours', 86400], ['7 days', 604800]];

function kickDialog(t, done) {
  const reason = h('textarea', { maxlength: 200, rows: 3 });
  modal({
    title: 'Kick tunnel',
    body: h('div', {}, h('p', {}, 'Close ', h('b', {}, t.host), ' now? The client is told the reason and may reconnect.'),
      field('Reason shown to the client (optional)', reason)),
    actions: [{ label: 'Cancel' }, {
      label: 'Kick tunnel', kind: 'solid-danger',
      onClick: async () => { await post(`/tunnels/${encodeURIComponent(t.id)}/kick`, reason.value.trim() ? { reason: reason.value.trim() } : {}); toast(`Kicked ${t.host}`, 'ok'); done(); },
    }],
  });
}

function pauseDialog(t, done) {
  let secs = 900;
  const custom = h('input', { type: 'number', min: 1, max: 10080, step: 1, inputmode: 'numeric' });
  const btns = DURATIONS.map(([label, s]) => {
    const b = h('button', { class: 'dur', type: 'button', 'aria-pressed': String(s === secs) }, label);
    b.addEventListener('click', () => { secs = s; custom.value = ''; btns.forEach((x) => x.setAttribute('aria-pressed', String(x === b))); });
    return b;
  });
  custom.addEventListener('input', () => { if (custom.value) { secs = Number(custom.value) * 60; btns.forEach((x) => x.setAttribute('aria-pressed', 'false')); } });
  modal({
    title: 'Pause tunnel',
    body: h('div', {}, h('p', {}, 'New public requests to ', h('b', {}, t.host), ' get 503 until the pause ends. Existing connections finish.'),
      h('div', { class: 'durs', role: 'group', 'aria-label': 'Duration' }, btns),
      field('Or custom duration in minutes (max 10080)', custom)),
    actions: [{ label: 'Cancel' }, {
      label: 'Pause tunnel', kind: 'solid-warn',
      onClick: async () => {
        if (!Number.isFinite(secs) || secs < 60 || secs > 604800) throw new Error('Choose a duration from 1 minute to 7 days.');
        await post(`/tunnels/${encodeURIComponent(t.id)}/pause`, { duration_secs: Math.round(secs) });
        toast(`Paused ${t.host}`, 'ok'); done();
      },
    }],
  });
}

export async function mount(main, ctx) {
  const box = h('div');
  let rows = [];
  const filter = h('input', { type: 'search', class: 'search', 'aria-label': 'Filter tunnels by host or owner', placeholder: 'Filter host or owner', value: ctx.query.q || '' });
  main.replaceChildren(pageHeader('Tunnels', 'Monitor', filter), card(box));

  const draw = () => {
    const q = filter.value.trim().toLowerCase();
    const list = rows.filter((t) => !q || t.host.toLowerCase().includes(q) || t.owner.toLowerCase().includes(q));
    return h('div', {}, h('div', { 'aria-live': 'polite' }, h('p', { class: 'note' }, `${list.length} of ${rows.length} tunnels`)), table({
      caption: 'Live tunnels',
      rows: list,
      empty: h('div', { class: 'empty' }, h('b', {}, rows.length ? 'No tunnel matches the filter' : 'No live tunnels'), rows.length ? '' : 'Tunnels appear here when a client connects.'),
      cols: [
        { label: 'Host', render: (t) => h('span', {}, t.host, t.protocol === 'tcp' ? h('div', { class: 'subq' }, `tcp port ${t.public_port}`) : null) },
        { label: 'Owner', render: (t) => t.owner },
        { label: 'Status', render: (t) => (t.paused ? pill('paused until ' + dateTime(t.paused_until).slice(11), 'warn') : pill('live', 'ok')) },
        { label: 'Protocol', render: (t) => t.protocol },
        { label: 'Up for', render: (t) => ago(t.since).replace(' ago', '') },
        { label: 'Conns', num: true, render: (t) => num(t.conns) },
        { label: 'In', num: true, render: (t) => bytes(t.bytes_in) },
        { label: 'Out', num: true, render: (t) => bytes(t.bytes_out) },
        { label: 'Actions', render: (t) => h('span', { class: 'toolbar' },
          can('kick') ? h('button', { class: 'btn sm danger', type: 'button', 'aria-label': `Kick ${t.host}`, onclick: () => kickDialog(t, reload) }, 'Kick') : null,
          can('pause') && !t.paused ? h('button', { class: 'btn sm', type: 'button', 'aria-label': `Pause ${t.host}`, onclick: () => pauseDialog(t, reload) }, 'Pause') : null,
          can('pause') && t.paused ? h('button', { class: 'btn sm', type: 'button', 'aria-label': `Resume ${t.host}`, onclick: () => resume(t) }, 'Resume') : null) },
      ],
    }));
  };

  async function resume(t) {
    try { await post(`/tunnels/${encodeURIComponent(t.id)}/resume`); toast(`Resumed ${t.host}`, 'ok'); reload(true); } catch (e) { toast(errText(e), 'bad'); }
  }

  const reload = (quiet) => load(box, () => get('/tunnels', { signal: ctx.signal }).then((d) => { rows = d.items; return null; }), draw, { quiet: quiet === true });
  const soft = debounce(() => reload(true), 400);
  filter.addEventListener('input', debounce(() => { replaceQuery({ q: filter.value.trim() }); box.replaceChildren(draw()); }, 150));
  reload();
  ctx.onCleanup(ctx.stream.on('tunnel', soft));
  ctx.onCleanup(ctx.stream.on('resync', soft));
  const t = setInterval(() => { if (!document.hidden) reload(true); }, 15000);
  ctx.onCleanup(() => clearInterval(t));
}
