// Shared fixtures. Every test fails on: console errors, uncaught page errors, failed or 4xx/5xx
// responses and CSP violations, unless the test explicitly allows a URL pattern.
const base = require('@playwright/test');
const { superAdmin, createUser } = require('./api');

const PAGES = [
  { hash: 'overview', title: 'Overview', nav: 'Overview' },
  { hash: 'stats', title: 'Statistics', nav: 'Statistics' },
  { hash: 'tunnels', title: 'Tunnels', nav: 'Tunnels' },
  { hash: 'activity', title: 'Activity', nav: 'Activity' },
  { hash: 'users', title: 'Users', nav: 'Users' },
  { hash: 'roles', title: 'Roles', nav: 'Roles' },
  { hash: 'setup', title: 'Setup', nav: 'Setup' },
  { hash: 'audit', title: 'Audit log', nav: 'Audit log' },
];

const test = base.test.extend({
  baseURL: async ({}, use) => { await use(process.env.DEMO_BASE); },

  // `problems.allow(/regex/)` whitelists a URL (status errors and the matching console line).
  problems: [async ({ page }, use) => {
    const list = [];
    // 401 from the session endpoint is the normal answer while signed out.
    const allowed = [/\/admin\/api\/session(\?|$)/];
    const ok = (s) => allowed.some((re) => re.test(s));
    page.on('console', (m) => {
      if (m.type() !== 'error') return;
      const loc = m.location().url || '';
      if (ok(loc) || ok(m.text())) return;
      list.push(`console.error: ${m.text()} (${loc})`);
    });
    page.on('pageerror', (e) => list.push(`pageerror: ${e.message}`));
    page.on('requestfailed', (r) => {
      const f = r.failure();
      if (f && /ABORTED/.test(f.errorText)) return; // navigation cancelled an in-flight request
      if (ok(r.url())) return;
      list.push(`requestfailed: ${r.url()} ${f && f.errorText}`);
    });
    page.on('response', (r) => {
      if (r.status() >= 400 && !ok(r.url())) list.push(`HTTP ${r.status()}: ${r.url()}`);
    });
    await page.exposeFunction('__cspViolation', (d) => { list.push(`CSP violation: ${d}`); });
    await page.addInitScript(() => {
      document.addEventListener('securitypolicyviolation', (e) => {
        window.__cspViolation(`${e.violatedDirective} blocked ${e.blockedURI}`);
      });
    });
    await use({ allow: (re) => allowed.push(re), list });
    base.expect(list, 'browser problems').toEqual([]);
  }, { auto: true }],
});

const { expect } = base;

async function signIn(page, user, password) {
  await page.goto('/admin/');
  await page.getByLabel('Username').fill(user);
  await page.getByLabel('Password').fill(password);
  await page.getByRole('button', { name: 'Sign in' }).click();
}

async function signInReady(page, user, password) {
  await signIn(page, user, password);
  // On a phone the sidebar is collapsed, so only require that the shell exists.
  await expect(page.locator('nav[aria-label="Console"]')).toBeAttached();
  await expect(page.locator('#live-text')).toHaveText('live');
}

/** A fresh local user that has already changed its password; returns { username, password }. */
async function readyUser(role) {
  const u = await createUser(role);
  const password = `pw-${u.temp.slice(5)}-x`;
  const { Admin } = require('./api');
  const a = new Admin(process.env.DEMO_BASE);
  await a.login(u.username, u.temp);
  const r = await a.raw('POST', '/admin/auth/password', { current: u.temp, new: password });
  if (r.status !== 200) throw new Error('password change failed: ' + r.status);
  return { username: u.username, password, id: u.id };
}

module.exports = { test, expect, PAGES, signIn, signInReady, readyUser, superAdmin, createUser };
