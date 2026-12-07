// Roles: permission matrix from GET /roles. Administrators can edit the member and viewer rows
// (PUT /roles/{role}); the admin row is fixed and `pause` stays administrator only.
import { h, pageHeader, card, load, pill, toast, errText } from '../ui.js';
import { get, put, state } from '../api.js';
import { num } from '../format.js';

const LABELS = {
  view_dashboard: 'View dashboard and statistics', view_tunnels: 'View tunnels', view_activity: 'View request activity',
  pause: 'Pause and resume tunnels', kick: 'Kick tunnels', manage_users: 'Manage users and roles',
  view_audit: 'View audit log', manage_setup: 'Manage setup (blocks, reserved names, rules)',
};

const mark = (on) => h('span', {}, h('span', { 'aria-hidden': 'true' }, on ? '✓' : '–'), h('span', { class: 'sr' }, on ? 'Allowed' : 'Not allowed'));

export async function mount(main, ctx) {
  const box = h('div');
  main.replaceChildren(pageHeader('Roles', 'Manage'), card(box));
  const canEdit = !!state.session && state.session.role === 'admin';
  const run = (quiet) => load(box, () => get('/roles', { signal: ctx.signal }), (d) => {
    const boxes = new Map(); // role -> Map(permission -> checkbox)
    const cell = (r, p) => {
      if (!canEdit || !r.editable || d.admin_only.includes(p)) return h('td', {}, mark(r.permissions.includes(p)));
      const cb = h('input', { type: 'checkbox', checked: r.permissions.includes(p), 'aria-label': `${r.role} can ${LABELS[p] || p}` });
      if (!boxes.has(r.role)) boxes.set(r.role, new Map());
      boxes.get(r.role).set(p, cb);
      return h('td', {}, cb);
    };
    const save = async (r) => {
      const perms = [...boxes.get(r.role)].filter(([, cb]) => cb.checked).map(([p]) => p);
      try { await put('/roles/' + r.role, { permissions: perms }); toast(`Saved ${r.role} permissions`, 'ok'); run(true); } catch (e) { toast(errText(e), 'bad'); }
    };
    return h('div', {},
      h('p', { class: 'note' }, canEdit
        ? 'Tick what each role may do and save the role. Changes apply to the next request of every signed-in user of that role. The administrator row is fixed, and only administrators can pause and resume tunnels.'
        : 'Roles are read-only for your account. The server enforces these permissions on every request. Only administrators can pause and resume tunnels.'),
      h('div', { class: 'wrap-x', tabindex: '0', role: 'region', 'aria-label': 'Permission matrix' },
        h('table', { class: 'matrix' },
          h('caption', { class: 'sr' }, 'Permissions by role'),
          h('thead', {}, h('tr', {}, h('th', { scope: 'col' }, 'Permission'), d.roles.map((r) => h('th', { scope: 'col' }, r.role, h('div', { class: 'subq' }, `${num(r.identities)} signed-in identities`))))),
          h('tbody', {}, d.permissions.map((p) => h('tr', {},
            h('th', { scope: 'row' }, LABELS[p] || p, d.admin_only.includes(p) ? [' ', pill('admin only', 'vio')] : null),
            d.roles.map((r) => cell(r, p))))))),
      canEdit ? h('div', { class: 'toolbar' }, d.roles.filter((r) => r.editable).map((r) => h('button', { class: 'btn primary sm', type: 'button', onclick: () => save(r) }, `Save ${r.role}`))) : null);
  }, { quiet: quiet === true });
  run();
}
