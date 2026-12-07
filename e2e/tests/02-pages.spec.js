const { test, expect, PAGES, signInReady } = require('../support/test');

test.beforeEach(async ({ page }) => {
  await signInReady(page, 'super', process.env.DEMO_SUPER_PASSWORD);
});

for (const p of PAGES) {
  test(`${p.title} loads with no console errors, failed requests or CSP violations`, async ({ page }) => {
    await page.goto(`/admin/#/${p.hash}`);
    await expect(page.getByRole('heading', { name: p.title, level: 1 })).toBeVisible();
    await expect(page.locator('.skel')).toHaveCount(0);
    await expect(page.locator('.errbox')).toHaveCount(0);
    await expect(page).toHaveTitle(`${p.title} - bridgex console`);
  });
}

test('overview renders KPI tiles, charts with data and the status bar', async ({ page }) => {
  // Rollups reach the database every few seconds; wait until the server reports traffic.
  await expect.poll(async () => (await (await page.request.get('/admin/api/stats/overview?range=24h')).json()).totals.requests, { timeout: 30_000 }).toBeGreaterThan(20);
  await page.goto('/admin/#/overview');
  const kpis = page.locator('.kpi');
  await expect(kpis).toHaveCount(5);
  await expect(kpis.filter({ hasText: 'Requests' }).first().locator('.val')).not.toHaveText(/^0$/);
  const traffic = page.locator('figure svg, .card svg').filter({ has: page.locator('path') }).first();
  await expect(traffic).toBeVisible();
  // Chart paths have real geometry, not an empty "M" only.
  const d = await page.locator('.card svg path').evaluateAll((ps) => ps.map((p) => p.getAttribute('d') || '').filter((x) => x.length > 20));
  expect(d.length).toBeGreaterThan(1);
  await expect(page.getByRole('heading', { name: 'Status classes' })).toBeVisible();
  await expect(page.getByText('4xx client error')).toBeVisible();
  await expect(page.getByText('5xx server error')).toBeVisible();
  await expect(page.getByRole('heading', { name: 'Top users' })).toBeVisible();
  // Range chips refetch without errors.
  await page.getByRole('button', { name: '1 hour' }).click();
  await expect(page.getByRole('button', { name: '1 hour' })).toHaveAttribute('aria-pressed', 'true');
  await expect(page).toHaveURL(/range=1h/);
  await expect(page.locator('.errbox')).toHaveCount(0);
});

test('live indicator turns on and a new request appears on the activity page', async ({ page, request }) => {
  await expect(page.locator('#live-text')).toHaveText('live');
  await page.goto('/admin/#/activity');
  await expect(page.getByRole('heading', { name: 'Activity', level: 1 })).toBeVisible();
  const marker = `/ok/e2e-${Date.now()}`;
  await expect.poll(async () => {
    await request.get(process.env.DEMO_TUNNEL_BASE + marker);
    return page.getByRole('row').filter({ hasText: marker }).count();
  }, { timeout: 20_000 }).toBeGreaterThan(0);
});

test('activity filters narrow the table', async ({ page }) => {
  await page.goto('/admin/#/activity');
  await page.getByLabel('Status', { exact: true }).selectOption('5xx');
  await page.getByRole('button', { name: 'Apply' }).click();
  await expect(page.getByRole('row').filter({ hasText: '/boom' }).first()).toBeVisible();
  await expect(page.getByRole('row').filter({ hasText: '/missing' })).toHaveCount(0);
});

test('setup, roles and audit render their data', async ({ page }) => {
  await page.goto('/admin/#/roles');
  await expect(page.getByRole('table').first()).toBeVisible();
  await page.goto('/admin/#/setup');
  await expect(page.getByRole('heading', { name: 'Setup', level: 1 })).toBeVisible();
  await page.goto('/admin/#/audit');
  await expect(page.getByRole('row').filter({ hasText: 'user.' }).first()).toBeVisible();
  await page.getByRole('button', { name: 'Verify chain' }).click();
  await expect(page.getByText(/Chain intact \(\d+ rows\)/)).toBeVisible();
});
