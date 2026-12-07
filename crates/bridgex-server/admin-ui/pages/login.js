// Sign-in and forced password-change screens (no session yet, or must_change).
import { h, icon, field, textInput, errText } from '../ui.js';
import { methods, localLogin, changePassword, logout } from '../api.js';

const brand = () => h('div', { class: 'auth-brand' },
  h('span', { class: 'logo' }, h('svg:svg', { viewBox: '0 0 32 32', 'aria-hidden': 'true' },
    h('svg:path', { d: 'M6 21h20M9 21v-6a7 7 0 0 1 14 0v6', fill: 'none', stroke: 'currentColor', 'stroke-width': '2.5', 'stroke-linecap': 'round' }),
    h('svg:circle', { cx: 16, cy: 15, r: 2.5, fill: 'currentColor' })), 'bridgex'),
  h('div', {}, h('h1', {}, 'Run your tunnels with confidence.'),
    h('p', {}, 'Live tunnels, request activity, users and audit trail for your bridgex server.')),
  h('span', { class: 'fine' }, 'Console access is logged.'));

function screen(...form) {
  return h('div', { class: 'auth' }, brand(), h('main', { class: 'auth-form', id: 'main' }, ...form));
}

export async function renderLogin(root, { message, onDone }) {
  let m = { github: false, google: false, local: false };
  let loadErr = null;
  try { m = await methods(); } catch (e) { loadErr = e; }
  const err = h('p', { class: 'ferr', role: 'alert' }, message || '');
  const box = h('div', { class: 'signin' },
    h('h1', { class: 'sr' }, 'Sign in'),
    h('h2', {}, 'Sign in'), h('p', { class: 'sub' }, 'Use an account that was granted console access.'));
  if (m.github) box.append(h('a', { class: 'prov', href: '/admin/auth/github/start' }, icon('github'), 'Continue with GitHub'));
  if (m.google) box.append(h('a', { class: 'prov', href: '/admin/auth/google/start' }, icon('globe'), 'Continue with Google'));
  if (m.local) {
    if (m.github || m.google) box.append(h('div', { class: 'sep', 'aria-hidden': 'true' }, 'or'));
    const u = textInput({ name: 'username', autocomplete: 'username', required: true, maxlength: 64, autocapitalize: 'none' });
    const p = h('input', { type: 'password', name: 'password', autocomplete: 'current-password', required: true, maxlength: 1024 });
    const btn = h('button', { class: 'btn primary wide', type: 'submit' }, 'Sign in');
    const form = h('form', { novalidate: true }, field('Username', u), field('Password', p), err, btn);
    form.addEventListener('submit', async (ev) => {
      ev.preventDefault();
      err.textContent = '';
      if (!u.value || !p.value) { err.textContent = 'Enter your username and password.'; return; }
      btn.disabled = true;
      try { await localLogin(u.value, p.value); p.value = ''; await onDone(); } catch (e) { err.textContent = errText(e); p.value = ''; p.focus(); } finally { btn.disabled = false; }
    });
    box.append(form);
  } else {
    box.append(err);
  }
  if (loadErr) box.append(h('p', { class: 'ferr', role: 'alert' }, 'Could not load sign-in options: ' + errText(loadErr)));
  else if (!m.github && !m.google && !m.local) box.append(h('p', { class: 'sub' }, 'No sign-in method is enabled on this server.'));
  box.append(h('p', { class: 'fine' }, 'Sessions expire after inactivity. Your access is limited to what your role allows.'));
  root.replaceChildren(screen(box));
  const first = box.querySelector('input, a');
  if (first) first.focus();
}

export function renderPasswordChange(root, { onDone, onLogout }) {
  const err = h('p', { class: 'ferr', role: 'alert' });
  const cur = h('input', { type: 'password', autocomplete: 'current-password', required: true, maxlength: 1024 });
  const nw = h('input', { type: 'password', autocomplete: 'new-password', required: true, minlength: 12, maxlength: 1024 });
  const nw2 = h('input', { type: 'password', autocomplete: 'new-password', required: true, maxlength: 1024 });
  const btn = h('button', { class: 'btn primary wide', type: 'submit' }, 'Change password');
  const form = h('form', { novalidate: true }, field('Current (temporary) password', cur),
    field('New password', nw, 'At least 12 characters, different from the current one.'), field('Repeat new password', nw2), err, btn);
  form.addEventListener('submit', async (ev) => {
    ev.preventDefault();
    err.textContent = '';
    if (nw.value.length < 12) { err.textContent = 'The new password must be at least 12 characters.'; return; }
    if (nw.value !== nw2.value) { err.textContent = 'The two new passwords do not match.'; return; }
    if (nw.value === cur.value) { err.textContent = 'The new password must differ from the current one.'; return; }
    btn.disabled = true;
    try { await changePassword(cur.value, nw.value); await onDone(); } catch (e) { err.textContent = errText(e); } finally { btn.disabled = false; }
  });
  root.replaceChildren(screen(h('div', { class: 'signin' },
    h('h1', { class: 'sr' }, 'Change password'),
    h('h2', {}, 'Choose a new password'),
    h('p', { class: 'sub' }, 'Your password was set by an administrator. Change it to continue.'),
    form,
    h('p', { class: 'fine' }, h('button', { class: 'linkbtn', type: 'button', onclick: async () => { try { await logout(); } catch (e) { /* already gone */ } onLogout(); } }, 'Sign out instead')))));
  cur.focus();
}
