const { test, expect, PAGES, signInReady } = require('../support/test');

test.use({ viewport: { width: 360, height: 740 } });

for (const p of PAGES) {
  test(`${p.title} has no horizontal page scroll at 360px`, async ({ page }) => {
    await signInReady(page, 'super', process.env.DEMO_SUPER_PASSWORD);
    await page.goto(`/admin/#/${p.hash}`);
    await expect(page.getByRole('heading', { name: p.title, level: 1 })).toBeVisible();
    await expect(page.locator('.skel')).toHaveCount(0);
    await expect(page.locator('main table, main .kpi, main .empty').first()).toBeVisible();
    const w = await page.evaluate(() => ({ sw: document.documentElement.scrollWidth, cw: document.documentElement.clientWidth }));
    expect(w.sw).toBeLessThanOrEqual(w.cw);
  });
}

test('login screen has no horizontal scroll at 360px', async ({ page, problems }) => {
  problems.allow(/\/admin\/api\/session/);
  await page.goto('/admin/');
  await expect(page.getByRole('heading', { name: 'Sign in', level: 2 })).toBeVisible();
  const w = await page.evaluate(() => ({ sw: document.documentElement.scrollWidth, cw: document.documentElement.clientWidth }));
  expect(w.sw).toBeLessThanOrEqual(w.cw);
});
