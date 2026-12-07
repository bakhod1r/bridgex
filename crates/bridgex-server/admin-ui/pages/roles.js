// Roles: read-only permission matrix from GET /roles.
import { h, pageHeader, card, load, pill } from '../ui.js';
import { get } from '../api.js';
import { num } from '../format.js';

const LABELS = {
  view_dashboard: 'View dashboard and statistics', view_tunnels: 'View tunnels', view_activity: 'View request activity',
  pause: 'Pause and resume tunnels', kick: 'Kick tunnels', manage_users: 'Manage users and roles',
  view_audit: 'View audit log', manage_setup: 'Manage setup (blocks, reserved names, rules)',
};

export async function mount(main, ctx) {
  const box = h('div');
  main.replaceChildren(pageHeader('Roles', 'Manage'), card(box));
  load(box, () => get('/roles', { signal: ctx.signal }), (d) => {
    const yes = (on) => h('td', {}, on ? h('span', {}, h('span', { 'aria-hidden': 'true' }, '✓'), h('span', { class: 'sr' }, 'Allowed')) : h('span', {}, h('span', { 'aria-hidden': 'true' }, '–'), h('span', { class: 'sr' }, 'Not allowed')));
    return h('div', {},
      h('p', { class: 'note' }, 'Roles are read-only here. The server enforces these permissions on every request. Only administrators can pause and resume tunnels.'),
      h('div', { class: 'wrap-x', tabindex: '0', role: 'region', 'aria-label': 'Permission matrix' },
        h('table', { class: 'matrix' },
          h('caption', { class: 'sr' }, 'Permissions by role'),
          h('thead', {}, h('tr', {}, h('th', { scope: 'col' }, 'Permission'), d.roles.map((r) => h('th', { scope: 'col' }, r.role, h('div', { class: 'subq' }, `${num(r.identities)} signed-in identities`))))),
          h('tbody', {}, d.permissions.map((p) => h('tr', {},
            h('th', { scope: 'row' }, LABELS[p] || p, d.admin_only.includes(p) ? [' ', pill('admin only', 'vio')] : null),
            d.roles.map((r) => yes(r.permissions.includes(p)))))))));
  });
}
