const { test, expect, signInReady } = require('../support/test');

test.beforeEach(async ({ page }) => {
  await signInReady(page, 'super', process.env.DEMO_SUPER_PASSWORD);
});

test('statistics page has a nav entry, charts, status classes and top tables', async ({ page }) => {
  await expect.poll(async () => (await (await page.request.get('/admin/api/stats/overview?range=24h')).json()).totals.requests, { timeout: 30_000 }).toBeGreaterThan(20);
  await page.goto('/admin/#/overview');
  await page.getByRole('navigation', { name: 'Console' }).getByRole('link', { name: 'Statistics' }).click();
  await expect(page).toHaveURL(/#\/stats/);
  await expect(page.getByRole('heading', { name: 'Statistics', level: 1 })).toBeVisible();
  await expect(page).toHaveTitle('Statistics - bridgex console');
  await expect(page.locator('.skel')).toHaveCount(0);
  await expect(page.locator('.errbox')).toHaveCount(0);
  await expect(page.locator('.kpi')).toHaveCount(5);
  await expect(page.getByRole('heading', { name: 'Traffic over time' })).toBeVisible();
  await expect(page.getByRole('heading', { name: 'Latency' })).toBeVisible();
  await expect(page.getByRole('heading', { name: 'Status classes' })).toBeVisible();
  await expect(page.getByText('5xx server error')).toBeVisible();
  await expect(page.getByRole('heading', { name: 'Top users' })).toBeVisible();
  await expect(page.getByRole('heading', { name: 'Top tunnels' })).toBeVisible();
  const d = await page.locator('.card svg path').evaluateAll((ps) => ps.map((p) => p.getAttribute('d') || '').filter((x) => x.length > 20));
  expect(d.length).toBeGreaterThan(1);
});

test('statistics range selector refetches and keeps the range in the URL', async ({ page }) => {
  await page.goto('/admin/#/stats');
  await expect(page.getByRole('heading', { name: 'Statistics', level: 1 })).toBeVisible();
  await expect(page.getByRole('button', { name: '24 hours' })).toHaveAttribute('aria-pressed', 'true');
  for (const [label, range] of [['1 hour', '1h'], ['7 days', '7d'], ['30 days', '30d']]) {
    const resp = page.waitForResponse((r) => r.url().includes('/admin/api/stats/overview') && r.url().includes(`range=${range}`));
    await page.getByRole('button', { name: label }).click();
    expect((await resp).status()).toBe(200);
    await expect(page.getByRole('button', { name: label })).toHaveAttribute('aria-pressed', 'true');
    await expect(page).toHaveURL(new RegExp(`range=${range}`));
    await expect(page.locator('.errbox')).toHaveCount(0);
  }
});

test('statistics shows an empty state when the period has no traffic and an error state on failure', async ({ page, problems }) => {
  problems.allow(/stats\/overview/);
  await page.route('**/admin/api/stats/overview*', (route) => route.fulfill({
    status: 200, contentType: 'application/json',
    body: JSON.stringify({
      totals: { requests: 0, bytes_in: 0, bytes_out: 0, s2xx: 0, s3xx: 0, s4xx: 0, s5xx: 0, s_none: 0, error_rate: null },
      previous: { requests: 0, bytes_in: 0, bytes_out: 0, error_rate: null }, active_users: 0,
      latency_ms: { p50: null, p95: null, p99: null }, series: [], top_users: [], top_tunnels: [], top_paths: null, live: { tunnels: 0, paused: 0, users: 0 },
    }),
  }));
  await page.goto('/admin/#/stats');
  await expect(page.getByText('No traffic in this period')).toBeVisible();
  await page.unroute('**/admin/api/stats/overview*');
  await page.route('**/admin/api/stats/overview*', (route) => route.fulfill({ status: 500, contentType: 'application/json', body: '{"error":{"code":"internal","message":"boom"}}' }));
  await page.reload();
  await expect(page.locator('.errbox')).toBeVisible();
});
