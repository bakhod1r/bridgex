// User detail dialog and the small dialogs it opens (reason, token reveal, password reset).
import { h, modal, field, textInput, select, pill, table, toast, errText, copyText, errorBox, skeleton } from '../ui.js';
import { get, post, patch, del, state } from '../api.js';
import { dateTime, ago, num, bytes } from '../format.js';

export const statusKind = (s) => ({ active: 'ok', pending: 'warn', blocked: 'bad', suspended: 'bad', rejected: 'mut' }[s] || 'mut');
export const roleKind = (r) => ({ admin: 'vio', member: 'info', viewer: 'mut' }[r] || 'mut');

export function reasonDialog({ title, text, label, run }) {
  const reason = h('textarea', { maxlength: 200, rows: 3 });
  modal({
    title,
    body: h('div', {}, h('p', {}, text), field('Reason (optional, max 200 characters)', reason)),
    actions: [{ label: 'Cancel' }, { label, kind: 'solid-danger', onClick: () => run(reason.value.trim()) }],
  });
}

export function tokenReveal(t) {
  modal({
    title: 'Token created',
    body: h('div', {}, h('p', {}, 'Copy this token now. It is shown once and cannot be retrieved later.'),
      h('div', { class: 'tok' }, h('code', { id: 'new-token' }, t.token),
        h('button', { class: 'btn sm', type: 'button', onclick: () => copyText(t.token) }, 'Copy'))),
    actions: [{ label: 'I saved it', kind: 'primary', autofocus: true }],
  });
}

export function randomPassword() {
  const alphabet = 'ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789';
  const b = new Uint8Array(20);
  crypto.getRandomValues(b);
  return Array.from(b, (x) => alphabet[x % alphabet.length]).join('');
}

export function passwordField(label = 'Password') {
  const input = h('input', { type: 'password', autocomplete: 'new-password', minlength: 12, maxlength: 128 });
  const gen = h('button', { class: 'btn sm', type: 'button', onclick: () => { input.value = randomPassword(); input.type = 'text'; input.focus(); } }, 'Generate');
  return { input, el: field(label, input, 'At least 12 characters. The user must change it at first sign-in.'), gen };
}

function resetDialog(u, changed) {
  const pw = passwordField('Temporary password');
  modal({
    title: 'Reset password',
    body: h('div', {}, h('p', {}, 'Set a temporary password for ', h('b', {}, u.user_key), '. Their sessions end and they must change it at next sign-in.'),
      pw.el, pw.gen),
    actions: [{ label: 'Cancel' }, {
      label: 'Reset password', kind: 'primary',
      onClick: async () => {
        if (pw.input.value.length < 12) throw new Error('Use at least 12 characters.');
        await post(`/users/${u.id}/reset-password`, { password: pw.input.value });
        toast('Password reset. Share the temporary password securely.', 'ok'); changed();
      },
    }],
  });
}

const limitFields = [
  ['max_tunnels', 'Max tunnels', 'Blank = server default'],
  ['max_conns_per_tunnel', 'Connections per tunnel', 'Blank = server default'],
  ['requests_per_min', 'Requests per minute', '0 = unlimited'],
  ['bytes_per_day', 'Bytes per day', '0 = unlimited'],
];

export function openUser(id, changed) {
  const body = h('div', {}, skeleton());
  modal({ title: 'User', body, wide: true, actions: [{ label: 'Close' }] });

  async function refresh() {
    try { body.replaceChildren(render(await get('/users/' + id))); } catch (e) { body.replaceChildren(errorBox(e, refresh)); }
  }
  const done = async () => { changed(); await refresh(); };
  const act = (op, payload, msg) => async () => {
    try { await post(`/users/${id}/${op}`, payload || {}); toast(msg, 'ok'); await done(); } catch (e) { toast(errText(e), 'bad'); }
  };

  function render(u) {
    const self = state.session && state.session.identity === u.user_key;
    const acts = h('div', { class: 'ud-acts' });
    const btn = (label, fn, kind = '') => acts.append(h('button', { class: 'btn sm ' + kind, type: 'button', disabled: self, onclick: fn }, label));
    if (u.status === 'pending') {
      btn('Approve', act('approve', {}, 'Approved'), 'primary');
      btn('Reject', () => reasonDialog({ title: 'Reject user', text: `Reject ${u.user_key}?`, label: 'Reject', run: async (r) => { await post(`/users/${id}/reject`, r ? { reason: r } : {}); toast('Rejected', 'ok'); await done(); } }), 'danger');
    }
    if (u.status === 'active') btn('Block', () => reasonDialog({ title: 'Block user', text: `Block ${u.user_key}? Their live tunnels are closed.`, label: 'Block', run: async (r) => { await post(`/users/${id}/block`, r ? { reason: r } : {}); toast('Blocked', 'ok'); await done(); } }), 'danger');
    if (u.status === 'blocked' || u.status === 'suspended') btn('Unblock', act('unblock', {}, 'Unblocked'), 'primary');
    if (u.status === 'rejected') btn('Reconsider', act('reconsider', {}, 'Moved back to pending'));
    if (u.local) {
      btn(u.local.disabled ? 'Enable sign-in' : 'Disable sign-in', act(u.local.disabled ? 'enable' : 'disable', {}, u.local.disabled ? 'Sign-in enabled' : 'Sign-in disabled'));
      btn('Reset password', () => resetDialog(u, done));
    }

    const role = select([['viewer', 'viewer'], ['member', 'member'], ['admin', 'admin']], u.role, { id: 'ud-role', disabled: self });
    const roleBtn = h('button', { class: 'btn sm', type: 'button', disabled: self, onclick: async () => {
      try { await patch('/users/' + id, { role: role.value }); toast('Role updated', 'ok'); await done(); } catch (e) { toast(errText(e), 'bad'); }
    } }, 'Save role');

    const inputs = limitFields.map(([k]) => h('input', { type: 'number', min: 0, step: 1, id: 'lim-' + k, value: u.limits[k] == null ? '' : String(u.limits[k]) }));
    const reservedOnly = h('input', { type: 'checkbox', id: 'lim-ro', checked: u.limits.reserved_only });
    const limitsSave = h('button', { class: 'btn sm primary', type: 'button', onclick: async () => {
      const limits = { reserved_only: reservedOnly.checked };
      limitFields.forEach(([k], i) => { limits[k] = inputs[i].value === '' ? null : Number(inputs[i].value); });
      try { await patch('/users/' + id, { limits }); toast('Limits saved', 'ok'); await done(); } catch (e) { toast(errText(e), 'bad'); }
    } }, 'Save limits');

    const label = textInput({ maxlength: 100, id: 'tok-label', placeholder: 'e.g. laptop' });
    const mk = h('form', { class: 'toolbar' }, h('label', { class: 'sr', for: 'tok-label' }, 'Token label'), label, h('button', { class: 'btn sm primary', type: 'submit' }, 'Create token'));
    mk.addEventListener('submit', async (ev) => {
      ev.preventDefault();
      if (!label.value.trim()) { toast('Give the token a label.', 'warn'); return; }
      try { const t = await post(`/users/${id}/tokens`, { label: label.value.trim() }); tokenReveal(t); await done(); } catch (e) { toast(errText(e), 'bad'); }
    });

    return h('div', {},
      h('div', { class: 'ud-h' }, h('span', { class: 'av', 'aria-hidden': 'true' }, u.user_key.replace(/^[a-z]+:/, '').slice(0, 1)),
        h('div', {}, h('h3', {}, u.display_name || u.user_key), h('div', {}, pill(u.status, statusKind(u.status)), ' ', pill(u.role, roleKind(u.role))))),
      self ? h('p', { class: 'note' }, 'This is your own account; account actions are disabled for it.') : null,
      h('dl', { class: 'ud' },
        h('dt', {}, 'Key'), h('dd', {}, u.user_key), h('dt', {}, 'Provider'), h('dd', {}, u.provider),
        h('dt', {}, 'Email'), h('dd', {}, u.email || '-'), h('dt', {}, 'Created'), h('dd', {}, dateTime(u.created_at)),
        h('dt', {}, 'Last seen'), h('dd', {}, u.last_seen_at ? ago(u.last_seen_at) : 'never'),
        h('dt', {}, 'Approved'), h('dd', {}, u.approved_at ? `${dateTime(u.approved_at)} by ${u.approved_by || '-'}` : '-'),
        u.status_reason ? [h('dt', {}, 'Reason'), h('dd', {}, u.status_reason)] : null),
      acts,
      h('div', { class: 'sect' }, 'Role'), h('div', { class: 'toolbar' }, h('label', { class: 'sr', for: 'ud-role' }, 'Role'), role, roleBtn),
      h('div', { class: 'sect' }, 'Limits'),
      h('div', { class: 'lim' }, limitFields.map(([k, l, hint], i) => h('div', { class: 'row' },
        h('label', { for: 'lim-' + k }, l, h('small', {}, hint)), inputs[i]))),
      h('label', { class: 'chk2', for: 'lim-ro' }, reservedOnly, 'Only reserved subdomains'), limitsSave,
      h('div', { class: 'sect' }, 'API tokens'), mk,
      table({
        caption: 'API tokens', rows: u.tokens,
        empty: h('p', { class: 'note' }, 'No tokens yet.'),
        cols: [{ label: 'Label', render: (t) => t.label }, { label: 'Prefix', render: (t) => t.prefix },
          { label: 'Created', render: (t) => dateTime(t.created_at) }, { label: 'Last used', render: (t) => (t.last_used_at ? ago(t.last_used_at) : 'never') },
          { label: 'State', render: (t) => (t.revoked_at ? pill('revoked', 'mut') : pill('active', 'ok')) },
          { label: 'Action', render: (t) => (t.revoked_at ? '' : h('button', { class: 'btn sm danger', type: 'button', 'aria-label': `Revoke token ${t.label}`, onclick: async () => {
            try { await del(`/users/${id}/tokens/${t.id}`); toast('Token revoked', 'ok'); await done(); } catch (e) { toast(errText(e), 'bad'); }
          } }, 'Revoke')) }],
      }),
      h('div', { class: 'sect' }, 'Live tunnels'),
      table({ caption: 'Live tunnels', rows: u.tunnels, empty: h('p', { class: 'note' }, 'No live tunnels.'),
        cols: [{ label: 'Host', render: (t) => t.host }, { label: 'Conns', num: true, render: (t) => num(t.conns) }, { label: 'Traffic', num: true, render: (t) => bytes(t.bytes_in + t.bytes_out) }] }),
      h('div', { class: 'sect' }, 'Reserved names'),
      u.reserved_names.length ? h('p', {}, u.reserved_names.map((r) => r.name).join(', ')) : h('p', { class: 'note' }, 'None.'));
  }
  refresh();
}
