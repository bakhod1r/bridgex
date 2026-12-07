// Setup: IP blocks, reserved names, abuse rules, read-only limits and quotas, system health.
import { h, pageHeader, card, load, table, pill, field, textInput, select, toast, errText, confirmDialog, modal } from '../ui.js';
import { get, post, patch, del } from '../api.js';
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

const METRICS = [
  ['requests_per_min', 'Requests per minute (per user, window average)'],
  ['error_5xx_ratio', '5xx share of requests (per user, 0 to 1)'],
  ['bytes_per_hour', 'Bytes per hour (per user, both directions)'],
  ['distinct_ips_per_min', 'Distinct client addresses in one minute (per user)'],
  ['auth_failures_per_ip_10m', 'Failed console sign-ins (per address prefix)'],
];
const ACTION_LABEL = { flag: 'Flag (audit and live event only)', suspend_user: 'Suspend user and kick tunnels', block_ip: 'Block the address prefix (public)' };
const ipMetric = (m) => m === 'auth_failures_per_ip_10m';
const actionsFor = (m) => (ipMetric(m) ? ['flag', 'block_ip'] : ['flag', 'suspend_user']);
const numOrNull = (v) => (String(v).trim() === '' ? null : Number(v));

/** Create or edit one rule in a dialog; `rule` is null for a new one. */
function ruleDialog(rule, done) {
  const r = rule || { name: '', metric: 'requests_per_min', threshold: 600, window_secs: 300, min_volume: 0, action: 'flag', action_secs: null, enabled: false };
  const name = textInput({ maxlength: 48, value: r.name, required: true, 'aria-describedby': 'rule-name-hint' });
  const metric = select(METRICS, r.metric);
  const threshold = h('input', { type: 'number', min: 0, step: 'any', value: r.threshold, required: true });
  const win = h('input', { type: 'number', min: 60, max: 86400, step: 1, value: r.window_secs, required: true });
  const vol = h('input', { type: 'number', min: 0, step: 1, value: r.min_volume });
  const action = select([], r.action);
  const secs = h('input', { type: 'number', min: 60, step: 1, value: r.action_secs == null ? '' : r.action_secs, placeholder: 'until lifted by hand' });
  const enabled = h('input', { type: 'checkbox', id: 'rule-enabled', checked: !!r.enabled });
  const fill = () => {
    const keep = action.value;
    action.replaceChildren(...actionsFor(metric.value).map((a) => h('option', { value: a }, ACTION_LABEL[a])));
    action.value = actionsFor(metric.value).includes(keep) ? keep : 'flag';
    secs.disabled = action.value === 'flag';
    if (secs.disabled) secs.value = '';
  };
  fill();
  metric.addEventListener('change', fill);
  action.addEventListener('change', fill);
  const body = h('div', { class: 'form' },
    field('Name', name, 'a-z 0-9 - _ . (shown as the actor system:rule:<name>)'),
    field('Metric', metric), field('Threshold', threshold), field('Window (seconds)', win),
    field('Minimum requests in the window', vol, 'Ignores low-traffic noise. 0 = no floor.'),
    field('Action', action), field('Action duration (seconds)', secs, 'Suspension or block length. Empty = until an admin lifts it.'),
    h('div', { class: 'fld' }, h('label', { for: 'rule-enabled' }, enabled, ' Enabled')));
  modal({
    title: rule ? `Edit rule ${rule.name}` : 'New abuse rule', body, wide: true,
    actions: [{ label: 'Cancel', autofocus: true }, { label: rule ? 'Save rule' : 'Create rule', kind: 'primary', onClick: async () => {
      const payload = { name: name.value.trim(), metric: metric.value, threshold: Number(threshold.value), window_secs: Number(win.value),
        min_volume: Number(vol.value || 0), action: action.value, action_secs: numOrNull(secs.value), enabled: enabled.checked };
      if (rule) await patch('/rules/' + rule.id, payload); else await post('/rules', payload);
      toast(rule ? 'Rule saved' : 'Rule created', 'ok');
      done();
    } }],
  });
}

function abuseRules(ctx) {
  const s = section('Abuse rules', 'Checked every minute against recent traffic. A rule that fires flags the subject, suspends the user (and ends their tunnels) or blocks the address prefix, and writes an audit row. Shipped rules start disabled.');
  const run = (quiet) => load(s.box, () => get('/rules', { signal: ctx.signal }), (d) => h('div', {},
    table({
      caption: 'Abuse rules', rows: d.abuse_rules, empty: h('p', { class: 'note' }, 'No rules.'),
      cols: [{ label: 'Name', render: (r) => r.name },
        { label: 'Condition', cls: 'wrapc', render: (r) => `${r.metric.replace(/_/g, ' ')} >= ${r.threshold} over ${r.window_secs}s${r.min_volume ? `, min ${r.min_volume} requests` : ''}` },
        { label: 'Action', render: (r) => r.action.replace(/_/g, ' ') + (r.action_secs ? ` (${r.action_secs}s)` : '') },
        { label: 'State', render: (r) => h('button', { class: 'btn sm', type: 'button', 'aria-pressed': String(r.enabled), 'aria-label': `${r.enabled ? 'Disable' : 'Enable'} rule ${r.name}`,
          onclick: async () => { try { await patch('/rules/' + r.id, { enabled: !r.enabled }); toast(r.enabled ? 'Rule disabled' : 'Rule enabled', 'ok'); run(); } catch (e) { toast(errText(e), 'bad'); } } }, r.enabled ? 'Enabled' : 'Disabled') },
        { label: 'Actions', render: (r) => h('span', {},
          h('button', { class: 'btn sm', type: 'button', 'aria-label': `Edit rule ${r.name}`, onclick: () => ruleDialog(r, run) }, 'Edit'), ' ',
          h('button', { class: 'btn sm danger', type: 'button', 'aria-label': `Delete rule ${r.name}`, onclick: () => confirmDialog({
            title: 'Delete rule', text: `Delete the rule ${r.name}?`, label: 'Delete', onConfirm: async () => { await del('/rules/' + r.id); toast('Rule deleted', 'ok'); run(); } }) }, 'Delete')) }],
    }),
    h('div', { class: 'sect' }, 'Recent rule hits'),
    table({
      caption: 'Recent rule hits', rows: d.abuse_recent_hits, empty: h('p', { class: 'note' }, 'No rule has fired.'),
      cols: [{ label: 'Time', render: (x) => dateTime(x.ts) }, { label: 'Rule', render: (x) => x.rule },
        { label: 'Outcome', render: (x) => ({ 'rule.flag': 'flagged', 'user.suspend': 'suspended', 'ip.block': 'blocked' }[x.action] || x.action) },
        { label: 'Subject', render: (x) => x.target }],
    })), { quiet: quiet === true });
  const add = h('button', { class: 'btn primary sm', type: 'button', onclick: () => ruleDialog(null, run) }, 'New rule');
  s.el.insertBefore(h('div', { class: 'toolbar' }, add), s.box);
  ctx.onCleanup(ctx.stream.on('rule', () => run(true)));
  run();
  return s.el;
}

const kv = (pairs) => h('dl', { class: 'kv' }, pairs.map(([k, v]) => [h('dt', {}, k), h('dd', {}, v == null || v === '' ? '-' : String(v))]));

function rules(ctx) {
  const s = section('Limits and quotas (read-only)', 'Registration, limits and per-user quotas as configured. Change them in the server config.');
  load(s.box, () => get('/rules', { signal: ctx.signal }), (d) => h('div', {},
    kv([['Registration mode', d.registration.mode], ['Default max tunnels', d.registration.default_max_tunnels],
      ...Object.entries(d.limits).map(([k, v]) => [k.replace(/_/g, ' '), v]), ]),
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
  main.replaceChildren(pageHeader('Setup', 'Manage'), h('div', { class: 'grid' }, ipBlocks(ctx), reserved(ctx), abuseRules(ctx), rules(ctx), system(ctx)));
}
