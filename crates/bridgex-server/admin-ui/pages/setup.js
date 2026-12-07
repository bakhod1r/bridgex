// Setup: IP blocks, reserved names, read-only rules, system health.
import { h, pageHeader, card, load, table, pill, field, textInput, select, toast, errText, confirmDialog } from '../ui.js';
import { get, post, del } from '../api.js';
import { num, bytes, dateTime, span } from '../format.js';

const EXPIRY = [['', 'Never'], ['3600000', '1 hour'], ['86400000', '1 day'], ['604800000', '7 days']];

function section(title, note) {
  const box = h('div');
  return { box, el: card(h('h2', {}, title), note ? h('p', { class: 'note' }, note) : null, box) };
}

function ipBlocks(ctx) {
  const s = section('IP blocks', 'Blocked networks cannot reach the selected listeners.');
  const cidr = textInput({ placeholder: '203.0.113.0/24', maxlength: 64, required: true });
  const scope = select([['all', 'All'], ['public', 'Public'], ['control', 'Control']], 'all');
  const reason = textInput({ maxlength: 200 });
  const exp = select(EXPIRY, '');
  const form = h('form', { class: 'toolbar', 'aria-label': 'Add IP block' }, field('CIDR or address', cidr), field('Scope', scope), field('Reason', reason), field('Expires', exp), h('button', { class: 'btn primary sm', type: 'submit' }, 'Block'));
  const run = () => load(s.box, () => get('/ipblocks', { signal: ctx.signal }), (d) => table({
    caption: 'IP blocks', rows: d.items, empty: h('p', { class: 'note' }, 'No blocks.'),
    cols: [{ label: 'CIDR', render: (b) => b.cidr }, { label: 'Scope', render: (b) => b.scope }, { label: 'Reason', cls: 'wrapc', render: (b) => b.reason },
      { label: 'Expires', render: (b) => (b.expires_at ? dateTime(b.expires_at) : 'never') }, { label: 'By', render: (b) => b.created_by },
      { label: 'Action', render: (b) => h('button', { class: 'btn sm danger', type: 'button', 'aria-label': `Remove block ${b.cidr}`, onclick: () => confirmDialog({
        title: 'Remove block', text: `Remove the block on ${b.cidr}?`, label: 'Remove', onConfirm: async () => { await del('/ipblocks/' + b.id); toast('Block removed', 'ok'); run(); } }) }, 'Remove') }],
  }));
  form.addEventListener('submit', async (ev) => {
    ev.preventDefault();
    const body = { cidr: cidr.value.trim(), scope: scope.value };
    if (reason.value.trim()) body.reason = reason.value.trim();
    if (exp.value) body.expires_at = Date.now() + Number(exp.value);
    try { await post('/ipblocks', body); toast('Blocked', 'ok'); cidr.value = ''; reason.value = ''; run(); } catch (e) { toast(errText(e), 'bad'); }
  });
  s.el.insertBefore(form, s.box);
  run();
  return s.el;
}

function reserved(ctx) {
  const s = section('Reserved names', 'A reserved subdomain can only be used by its owner.');
  const name = textInput({ placeholder: 'myapp', maxlength: 63, required: true });
  const uid = h('input', { type: 'number', min: 1, step: 1, required: true });
  const form = h('form', { class: 'toolbar', 'aria-label': 'Reserve a name' }, field('Name', name), field('Owner user id', uid), h('button', { class: 'btn primary sm', type: 'submit' }, 'Reserve'));
  const run = () => load(s.box, () => get('/reserved-names', { signal: ctx.signal }), (d) => table({
    caption: 'Reserved names', rows: d.items, empty: h('p', { class: 'note' }, 'No reserved names.'),
    cols: [{ label: 'Name', render: (r) => r.name }, { label: 'Owner', render: (r) => r.user_key }, { label: 'Created', render: (r) => dateTime(r.created_at) },
      { label: 'Action', render: (r) => h('button', { class: 'btn sm danger', type: 'button', 'aria-label': `Release ${r.name}`, onclick: () => confirmDialog({
        title: 'Release name', text: `Release ${r.name}?`, label: 'Release', onConfirm: async () => { await del('/reserved-names/' + encodeURIComponent(r.name)); toast('Released', 'ok'); run(); } }) }, 'Release') }],
  }));
  form.addEventListener('submit', async (ev) => {
    ev.preventDefault();
    try { await post('/reserved-names', { name: name.value.trim(), user_id: Number(uid.value) }); toast('Reserved', 'ok'); name.value = ''; run(); } catch (e) { toast(errText(e), 'bad'); }
  });
  s.el.insertBefore(form, s.box);
  run();
  return s.el;
}

const kv = (pairs) => h('dl', { class: 'kv' }, pairs.map(([k, v]) => [h('dt', {}, k), h('dd', {}, v == null || v === '' ? '-' : String(v))]));

function rules(ctx) {
  const s = section('Rules (read-only)', 'Registration, limits and per-user quotas as configured. Change them in the server config.');
  load(s.box, () => get('/rules', { signal: ctx.signal }), (d) => h('div', {},
    kv([['Registration mode', d.registration.mode], ['Default max tunnels', d.registration.default_max_tunnels],
      ...Object.entries(d.limits).map(([k, v]) => [k.replace(/_/g, ' '), v]), ['Abuse engine', d.abuse_engine.replace(/_/g, ' ')]]),
    h('div', { class: 'sect' }, 'Per-user quota overrides'),
    table({ caption: 'Per-user quotas', rows: d.user_quotas, empty: h('p', { class: 'note' }, 'No overrides.'),
      cols: [{ label: 'User', render: (q) => q.user }, { label: 'Status', render: (q) => q.status }, { label: 'Tunnels', num: true, render: (q) => q.max_tunnels },
        { label: 'Conns/tunnel', num: true, render: (q) => q.max_conns_per_tunnel }, { label: 'Req/min', num: true, render: (q) => q.requests_per_min },
        { label: 'Bytes/day', num: true, render: (q) => (q.bytes_per_day == null ? null : bytes(q.bytes_per_day)) }, { label: 'Reserved only', render: (q) => (q.reserved_only ? 'yes' : 'no') }] }),
    h('p', { class: 'note' }, d.quota_notes.bytes_per_day)));
  return s.el;
}

function system(ctx) {
  const s = section('System health');
  load(s.box, () => get('/system', { signal: ctx.signal }), (d) => h('div', {},
    kv([['Version', d.version], ['Uptime', span(d.uptime_secs * 1000)], ['Database size', bytes(d.db.size_bytes)], ['WAL size', bytes(d.db.wal_bytes)], ['Users', num(d.db.users)],
      ['Live tunnels', num(d.live.tunnels)], ['Stream clients', `${d.live.stream_clients} of ${d.live.stream_clients_max}`],
      ['Event queue', d.events ? `${num(d.events.queue_depth)} of ${num(d.events.queue_capacity)}` : 'n/a'],
      ['Dropped events', d.events ? num(d.events.dropped_total) : 'n/a'],
      ['Last rollup', d.last_rollup_at ? dateTime(d.last_rollup_at) : 'never'], ['Last retention run', d.last_retention_at ? dateTime(d.last_retention_at) : 'never'],
      ['Audit rows', num(d.audit.rows)], ['Request log retention (days)', d.retention.request_log_days]]),
    d.events && d.events.dropped_total > 0 ? h('p', { class: 'note' }, pill('events were dropped under load', 'warn')) : null));
  return s.el;
}

export async function mount(main, ctx) {
  main.replaceChildren(pageHeader('Setup', 'Manage'), h('div', { class: 'grid' }, ipBlocks(ctx), reserved(ctx), rules(ctx), system(ctx)));
}
