// Boot, session handling, shell (sidebar + topbar), page lifecycle and the shared SSE stream.
import { h, icon, announce, empty, errorBox } from './ui.js';
import { state, loadSession, onUnauthorized, can, logout, get } from './api.js';
import { startRouter, stopRouter, href, navigate } from './router.js';
import { createStream } from './sse.js';
import { renderLogin, renderPasswordChange } from './pages/login.js';


const root = document.getElementById('root');

const PAGES = [
  { name: 'overview', label: 'Overview', icon: 'grid', perm: 'view_dashboard', group: 'Monitor', load: () => import('./pages/overview.js') },
  { name: 'stats', label: 'Statistics', icon: 'pulse', perm: 'view_dashboard', group: 'Monitor', load: () => import('./pages/stats.js') },
  { name: 'tunnels', label: 'Tunnels', icon: 'link', perm: 'view_tunnels', group: 'Monitor', load: () => import('./pages/tunnels.js') },
  { name: 'activity', label: 'Activity', icon: 'pulse', perm: 'view_activity', group: 'Monitor', load: () => import('./pages/activity.js') },
  { name: 'users', label: 'Users', icon: 'users', perm: 'manage_users', group: 'Manage', load: () => import('./pages/users.js') },
  { name: 'roles', label: 'Roles', icon: 'lock', perm: 'manage_users', group: 'Manage', load: () => import('./pages/roles.js') },
  { name: 'setup', label: 'Setup', icon: 'globe', perm: 'manage_setup', group: 'Manage', load: () => import('./pages/setup.js') },
  { name: 'audit', label: 'Audit log', icon: 'shield', perm: 'view_audit', group: 'Manage', load: () => import('./pages/audit.js') },
];

let stream = null;
let cleanup = [];
let abort = null;
let pageSeq = 0;

// ------------------------------------------------------------------ theme

function currentTheme() {
  const t = document.documentElement.getAttribute('data-theme');
  if (t) return t;
  return matchMedia('(prefers-color-scheme: light)').matches ? 'light' : 'dark';
}

function themeButton() {
  const b = h('button', { class: 'iconbtn', type: 'button' });
  const paint = () => {
    const light = currentTheme() === 'light';
    b.replaceChildren(icon(light ? 'moon' : 'sun'));
    b.setAttribute('aria-label', light ? 'Switch to dark theme' : 'Switch to light theme');
  };
  b.addEventListener('click', () => {
    const next = currentTheme() === 'light' ? 'dark' : 'light';
    document.documentElement.setAttribute('data-theme', next);
    try { localStorage.setItem('bx-theme', next); } catch (e) { /* private mode */ }
    paint();
  });
  paint();
  return b;
}

// ------------------------------------------------------------------ session / screens

function stopEverything() {
  pageSeq++;
  stopRouter();
  if (abort) abort.abort();
  cleanup.forEach((f) => { try { f(); } catch (e) { /* ignore */ } });
  cleanup = [];
  if (stream) stream.stop();
  stream = null;
}

async function showLogin(message) {
  stopEverything();
  state.session = null;
  document.title = 'Sign in - bridgex console';
  await renderLogin(root, { message, onDone: boot });
}

export async function boot() {
  let s;
  try { s = await loadSession(); } catch (e) {
    root.replaceChildren(h('main', { id: 'main', class: 'auth-form' }, errorBox(e, boot)));
    return;
  }
  if (!s) return showLogin();
  if (s.must_change) {
    stopEverything();
    document.title = 'Change password - bridgex console';
    return renderPasswordChange(root, { onDone: boot, onLogout: () => showLogin() });
  }
  startShell();
}

onUnauthorized(() => { showLogin('Your session ended. Sign in again.'); });

// ------------------------------------------------------------------ shell

const allowed = () => PAGES.filter((p) => can(p.perm));

function startShell() {
  stopEverything();
  const pages = allowed();
  const s = state.session;
  const nav = h('nav', { 'aria-label': 'Console' });
  for (const group of ['Monitor', 'Manage']) {
    const items = pages.filter((p) => p.group === group);
    if (!items.length) continue;
    nav.append(h('div', { class: 'navlabel' }, group), h('ul', {}, items.map((p) => h('li', {},
      h('a', { href: href(p.name), 'data-r': p.name }, icon(p.icon), h('span', {}, p.label),
        p.name === 'users' ? h('span', { class: 'badge', id: 'pending-badge', hidden: true }) : null)))));
  }
  const menu = h('button', { class: 'iconbtn menu-btn', type: 'button', 'aria-label': 'Menu', 'aria-expanded': 'false', 'aria-controls': 'sidebar' }, icon('menu'));
  const aside = h('aside', { id: 'sidebar', 'data-open': 'false' },
    h('div', { class: 'brand' }, h('span', { class: 'logo' }, 'bridgex'), h('small', {}, 'console'), h('span', { class: 'grow' }), menu),
    nav,
    h('div', { class: 'side-foot' }, h('div', { class: 'health' }, h('span', { class: 'dot off', id: 'live-dot' }),
      h('div', {}, h('b', {}, 'bridgex-server ' + s.server.version), h('span', { id: 'live-text' }, 'connecting')))));
  menu.addEventListener('click', () => {
    const open = aside.getAttribute('data-open') !== 'true';
    aside.setAttribute('data-open', String(open));
    menu.setAttribute('aria-expanded', String(open));
  });
  const main = h('main', { id: 'main', tabindex: '-1' });
  const who = s.identity.replace(/^[a-z]+:/, '');
  const top = h('div', { class: 'topbar' }, h('span', { class: 'grow' }), themeButton(),
    h('div', { class: 'me' }, h('span', { class: 'av', 'aria-hidden': 'true' }, who.slice(0, 1)),
      h('div', { class: 'who' }, h('span', { class: 'nm' }, who), h('small', {}, s.role))),
    h('button', { class: 'iconbtn', type: 'button', 'aria-label': 'Sign out', onclick: signOut }, icon('out')));
  root.replaceChildren(h('div', { class: 'app' }, aside, h('div', { class: 'shell' }, top, main)));
  openStream();
  startRouter((r) => route(r, main, pages));
  badgeLoop();
}

async function signOut() {
  try { await logout(); } catch (e) { /* session may already be gone */ }
  showLogin();
}

function openStream() {
  const topics = [['view_dashboard', 'stats'], ['view_tunnels', 'tunnels'], ['view_activity', 'activity']]
    .filter(([p]) => can(p)).map(([, t]) => t);
  const dot = () => document.getElementById('live-dot');
  const text = () => document.getElementById('live-text');
  stream = createStream(topics, (st) => {
    const label = { live: 'live', connecting: 'connecting', reconnecting: 'reconnecting', closed: 'stream closed', session: 'session ended' }[st];
    if (dot()) dot().className = 'dot ' + (st === 'live' ? '' : st === 'reconnecting' ? 'warn' : 'off');
    if (text()) text().textContent = label;
    if (st === 'reconnecting') announce('Live updates disconnected, retrying');
    if (st === 'live') announce('Live updates connected');
    if (st === 'session') showLogin('Your session ended. Sign in again.');
  });
}

async function badgeLoop() {
  if (!can('manage_users')) return;
  const seq = pageSeq;
  const refresh = async () => {
    if (seq !== pageSeq) return;
    try {
      const r = await get('/users?status=pending&limit=200', { noTouch: true });
      const b = document.getElementById('pending-badge');
      if (b) { b.hidden = r.items.length === 0; b.textContent = String(r.items.length); b.setAttribute('aria-label', `${r.items.length} pending approvals`); }
    } catch (e) { /* the badge is a convenience */ }
    if (seq === pageSeq) setTimeout(refresh, 60000);
  };
  refresh();
}

let routeSeq = 0;
async function route(r, main, pages) {
  const seq = ++routeSeq;
  if (abort) abort.abort();
  cleanup.forEach((f) => { try { f(); } catch (e) { /* ignore */ } });
  cleanup = [];
  abort = new AbortController();
  const page = pages.find((p) => p.name === r.name);
  if (!page) {
    if (pages.length && (r.name === '' || !PAGES.some((p) => p.name === r.name))) { navigate(pages[0].name); return; }
    main.replaceChildren(empty('No access', 'Your role cannot open this page.'));
    document.title = 'No access - bridgex console';
    return;
  }
  document.querySelectorAll('nav a').forEach((a) => {
    if (a.dataset.r === page.name) a.setAttribute('aria-current', 'page'); else a.removeAttribute('aria-current');
  });
  const aside = document.getElementById('sidebar');
  if (aside) aside.setAttribute('data-open', 'false');
  document.title = `${page.label} - bridgex console`;
  main.replaceChildren();
  try {
    const mod = await page.load();
    if (seq !== routeSeq) return;
    const ctx = {
      params: r.params, query: r.query, signal: abort.signal, stream: stream || { on: () => () => {} },
      onCleanup: (f) => cleanup.push(f), refreshBadge: badgeLoop,
    };
    await mod.mount(main, ctx);
  } catch (e) {
    if (e && e.name === 'AbortError') return;
    main.replaceChildren(errorBox(e, () => route(r, main, pages)));
  }
  if (seq === routeSeq) {
    const hd = main.querySelector('h1');
    if (hd) hd.focus({ preventScroll: true });
    announce(page.label);
  }
}

window.addEventListener('unhandledrejection', (ev) => {
  if (ev.reason && ev.reason.name === 'AbortError') ev.preventDefault();
});

boot();

