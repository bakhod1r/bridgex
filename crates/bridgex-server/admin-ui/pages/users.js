// Users: filter, search, keyset paging, detail dialog, local user creation.
import { h, pageHeader, card, load, table, pill, chips, modal, field, textInput, select, toast, debounce } from '../ui.js';
import { get, post, qs } from '../api.js';
import { replaceQuery } from '../router.js';
import { ago } from '../format.js';
import { openUser, statusKind, roleKind, passwordField } from './user-detail.js';

const STATUSES = [['', 'All'], ['pending', 'Pending'], ['active', 'Active'], ['blocked', 'Blocked'], ['suspended', 'Suspended'], ['rejected', 'Rejected']];

function newLocalDialog(changed) {
  const name = textInput({ maxlength: 32, autocapitalize: 'none' });
  const pw = passwordField();
  const role = select([['viewer', 'viewer'], ['member', 'member'], ['admin', 'admin']], 'viewer');
  modal({
    title: 'New local user',
    body: h('div', {}, field('Username', name, 'Lowercase letters, digits, dots, dashes, underscores.'), pw.el, pw.gen, field('Role', role)),
    actions: [{ label: 'Cancel' }, {
      label: 'Create user', kind: 'primary',
      onClick: async () => {
        if (!name.value.trim()) throw new Error('Enter a username.');
        if (pw.input.value.length < 12) throw new Error('Password must be at least 12 characters.');
        await post('/users', { username: name.value.trim(), password: pw.input.value, role: role.value });
        toast('User created', 'ok'); changed();
      },
    }],
  });
}

export async function mount(main, ctx) {
  let status = STATUSES.some(([v]) => v === ctx.query.status) ? ctx.query.status || '' : '';
  const search = h('input', { type: 'search', class: 'search', 'aria-label': 'Search users by key, name or email', placeholder: 'Search users', value: ctx.query.q || '', maxlength: 64 });
  const sc = chips('Filter by status', STATUSES, status, (v) => { status = v; first(); });
  const box = h('div');
  const pager = h('div', { class: 'pager' });
  let rows = [];
  let cursor = null;
  main.replaceChildren(pageHeader('Users', 'Manage', search, sc.el,
    h('button', { class: 'btn primary sm', type: 'button', onclick: () => newLocalDialog(() => { first(); ctx.refreshBadge(); }) }, 'New local user')), card(box, pager));

  const changed = () => { first(true); ctx.refreshBadge(); };
  const draw = () => table({
    caption: 'Users',
    rows,
    empty: h('div', { class: 'empty' }, h('b', {}, 'No users match'), 'Try another status or search.'),
    cols: [
      { label: 'User', render: (u) => h('span', {}, u.display_name || u.user_key, h('div', { class: 'subq' }, u.user_key + (u.email ? ' · ' + u.email : ''))) },
      { label: 'Provider', render: (u) => u.provider },
      { label: 'Status', render: (u) => pill(u.status, statusKind(u.status)) },
      { label: 'Role', render: (u) => pill(u.role, roleKind(u.role)) },
      { label: 'Last seen', render: (u) => (u.last_seen_at ? ago(u.last_seen_at) : 'never') },
      { label: 'Action', render: (u) => h('button', { class: 'btn sm', type: 'button', 'aria-label': `Manage ${u.user_key}`, onclick: () => openUser(u.id, changed) }, 'Manage') },
    ],
  });
  const drawPager = () => pager.replaceChildren(h('span', {}, `${rows.length} loaded`),
    cursor ? h('button', { class: 'btn sm', type: 'button', onclick: more }, 'Load more') : h('span', {}, rows.length ? 'End of list' : ''));
  const query = () => ({ status, q: search.value.trim(), limit: 50 });

  async function first(quiet) {
    replaceQuery({ status, q: search.value.trim() });
    await load(box, async () => { const d = await get('/users' + qs(query()), { signal: ctx.signal }); rows = d.items; cursor = d.next_cursor; return null; }, draw, { quiet: quiet === true });
    drawPager();
  }
  async function more() {
    try {
      const d = await get('/users' + qs({ ...query(), cursor }), { signal: ctx.signal });
      rows = rows.concat(d.items); cursor = d.next_cursor; box.replaceChildren(draw()); drawPager();
    } catch (e) { toast(e.message, 'bad'); }
  }
  search.addEventListener('input', debounce(() => first(), 300));
  first();
  const id = ctx.params[0];
  if (id && /^\d+$/.test(id)) openUser(Number(id), changed);
}
