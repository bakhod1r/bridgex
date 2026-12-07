const { test, expect, signIn, signInReady, readyUser, createUser, superAdmin, PAGES } = require('../support/test');

const SESSION = /\/admin\/api\/session/; // 401 before sign-in is the normal "not signed in" answer

test('local sign-in, forced password change, then the dashboard', async ({ page, problems }) => {
  problems.allow(SESSION);
  const u = await createUser('member');
  await signIn(page, u.username, u.temp);
  await expect(page.getByRole('heading', { name: 'Choose a new password' })).toBeVisible();

  const next = `new-${u.temp.slice(5)}-pw`;
  await page.getByLabel('Current (temporary) password').fill(u.temp);
  await page.getByLabel('New password', { exact: true }).fill('short');
  await page.getByLabel('Repeat new password').fill('short');
  await page.getByRole('button', { name: 'Change password' }).click();
  await expect(page.getByRole('alert').filter({ hasText: 'at least 12' })).toBeVisible();

  await page.getByLabel('New password', { exact: true }).fill(next);
  await page.getByLabel('Repeat new password').fill(next);
  await page.getByRole('button', { name: 'Change password' }).click();
  // The change keeps the user signed in and lands on the dashboard.
  await expect(page.getByRole('heading', { name: 'Overview', level: 1 })).toBeVisible();
  await expect(page.locator('#live-text')).toHaveText('live');
});

test('wrong password shows an error and stays on the login screen', async ({ page, problems }) => {
  problems.allow(SESSION);
  problems.allow(/\/admin\/auth\/local/);
  await signIn(page, 'super', 'definitely-wrong-password');
  await expect(page.getByRole('alert').filter({ hasText: /./ })).toBeVisible();
  await expect(page.getByRole('heading', { name: 'Sign in', level: 2 })).toBeVisible();
});

test('deep link and reload keep the page; logout returns to sign-in', async ({ page, problems }) => {
  problems.allow(SESSION);
  const u = await readyUser('admin');
  await signInReady(page, u.username, u.password);
  await page.goto('/admin/tunnels');
  await expect(page.getByRole('heading', { name: 'Tunnels', level: 1 })).toBeVisible();
  await page.reload();
  await expect(page).toHaveURL(/#\/tunnels/);
  await expect(page.getByRole('heading', { name: 'Tunnels', level: 1 })).toBeVisible();
  await page.goto('/admin/#/users?status=pending');
  await expect(page.getByRole('heading', { name: 'Users', level: 1 })).toBeVisible();
  await page.reload();
  await expect(page).toHaveURL(/#\/users\?status=pending/);
  await expect(page.getByRole('button', { name: 'Pending', exact: true })).toHaveAttribute('aria-pressed', 'true');

  await page.getByRole('button', { name: 'Sign out' }).click();
  await expect(page.getByRole('heading', { name: 'Sign in', level: 2 })).toBeVisible();
  // The session is really gone server side.
  await page.goto('/admin/#/users');
  await expect(page.getByRole('heading', { name: 'Sign in', level: 2 })).toBeVisible();
});

test('an expired session drops back to the sign-in screen', async ({ page, problems }) => {
  problems.allow(SESSION);
  const u = await readyUser('admin');
  await signInReady(page, u.username, u.password);
  // Ending the session server side (a password reset does) must send the open console to sign-in.
  const admin = await superAdmin();
  await admin.api('POST', `/users/${u.id}/reset-password`, { password: 'another-temporary-pw-1' });
  // The live stream re-checks the session every tick.
  await expect(page.getByRole('heading', { name: 'Sign in', level: 2 })).toBeVisible();
  await expect(page.getByText('Your session ended')).toBeVisible();
});

test('provider buttons navigate to the configured identity provider with no CSP block', async ({ page, problems }) => {
  problems.allow(SESSION);
  await page.goto('/admin/');
  await expect(page.getByRole('link', { name: 'Continue with GitHub' })).toBeVisible();
  const idp = process.env.DEMO_IDP_BASE;
  await page.getByRole('link', { name: 'Continue with GitHub' }).click();
  await expect(page).toHaveURL(new RegExp('^' + idp.replace(/[.]/g, '\\.') + '/login/oauth/authorize\\?'));
  await page.goto('/admin/');
  await page.getByRole('link', { name: 'Continue with Google' }).click();
  await expect(page).toHaveURL(new RegExp('^' + idp.replace(/[.]/g, '\\.') + '/o/oauth2/v2/auth\\?'));
});

test('the CSP listener catches a real violation (sanity for every other test)', async ({ page, problems }) => {
  problems.allow(SESSION);
  await page.goto('/admin/');
  await expect(page.getByRole('heading', { name: 'Sign in', level: 2 })).toBeVisible();
  const seen = await page.evaluate(() => new Promise((resolve) => {
    document.addEventListener('securitypolicyviolation', (e) => resolve(e.violatedDirective), { once: true });
    fetch('http://127.0.0.1:9/blocked').catch(() => {});
  }));
  expect(seen).toBe('connect-src');
  problems.list.length = 0; // expected here; reported by the fixture otherwise
});

test.describe('role matrix', () => {
  test('a viewer sees read-only pages and no mutating controls', async ({ page, problems }) => {
    problems.allow(SESSION);
    const u = await readyUser('viewer');
    await signInReady(page, u.username, u.password);
    const nav = page.getByRole('navigation', { name: 'Console' });
    await expect(nav.getByRole('link')).toHaveText(['Overview', 'Statistics', 'Tunnels']);
    await page.goto('/admin/#/tunnels');
    await expect(page.getByRole('heading', { name: 'Tunnels', level: 1 })).toBeVisible();
    await expect(page.getByRole('row').nth(1)).toBeVisible();
    await expect(page.getByRole('button', { name: /^(Kick|Pause|Resume)/ })).toHaveCount(0);
    await page.goto('/admin/#/users');
    await expect(page.getByText('Your role cannot open this page.')).toBeVisible();
    await expect(page.getByRole('button', { name: 'New local user' })).toHaveCount(0);
  });

  test('a member sees monitoring pages but cannot pause, kick or manage users', async ({ page, problems }) => {
    problems.allow(SESSION);
    const u = await readyUser('member');
    await signInReady(page, u.username, u.password);
    await page.goto('/admin/#/tunnels');
    await expect(page.getByRole('heading', { name: 'Tunnels', level: 1 })).toBeVisible();
    await expect(page.getByRole('row').nth(1)).toBeVisible();
    await expect(page.getByRole('button', { name: /^(Kick|Pause|Resume)/ })).toHaveCount(0);
    await expect(page.getByRole('navigation', { name: 'Console' }).getByRole('link')).toHaveText(['Overview', 'Statistics', 'Tunnels', 'Activity']);
  });

  test('an admin sees every page', async ({ page, problems }) => {
    problems.allow(SESSION);
    const u = await readyUser('admin');
    await signInReady(page, u.username, u.password);
    await expect(page.getByRole('navigation', { name: 'Console' }).getByRole('link')).toHaveText(PAGES.map((p) => new RegExp(`^${p.nav}\\d*$`)));
  });
});
