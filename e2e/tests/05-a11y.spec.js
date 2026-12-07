const AxeBuilder = require('@axe-core/playwright').default;
const { test, expect, PAGES, signInReady } = require('../support/test');

const THEMES = ['dark', 'light'];

async function audit(page, label) {
  const res = await new AxeBuilder({ page }).withTags(['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa', 'best-practice']).analyze();
  const bad = res.violations.filter((v) => v.impact === 'serious' || v.impact === 'critical');
  const summary = bad.map((v) => `${v.id} (${v.impact}): ${v.nodes.slice(0, 4).map((n) => n.target.join(' ') + ' :: ' + (n.any[0] ? n.any[0].message : n.failureSummary)).join(' | ')}`);
  expect(summary, `axe on ${label}`).toEqual([]);
}

const setTheme = (page, theme) => page.evaluate((t) => document.documentElement.setAttribute('data-theme', t), theme);

for (const theme of THEMES) {
  test(`login and password-change screens pass axe (${theme})`, async ({ browser, problems }) => {
    problems.allow(/\/admin\/api\/session/);
    const ctx = await browser.newContext({ baseURL: process.env.DEMO_BASE, colorScheme: theme });
    const page = await ctx.newPage();
    await page.goto('/admin/');
    await expect(page.getByRole('heading', { name: 'Sign in', level: 2 })).toBeVisible();
    await setTheme(page, theme);
    await audit(page, `login ${theme}`);
    await ctx.close();
  });

  for (const p of PAGES) {
    test(`${p.title} passes axe with zero serious or critical violations (${theme})`, async ({ page }) => {
      await signInReady(page, 'super', process.env.DEMO_SUPER_PASSWORD);
      await page.goto(`/admin/#/${p.hash}`);
      await expect(page.getByRole('heading', { name: p.title, level: 1 })).toBeVisible();
      await expect(page.locator('.skel')).toHaveCount(0);
      await setTheme(page, theme);
      await audit(page, `${p.title} ${theme}`);
    });
  }

  test(`dialogs pass axe (${theme})`, async ({ page }) => {
    await signInReady(page, 'super', process.env.DEMO_SUPER_PASSWORD);
    await page.goto('/admin/#/tunnels');
    await setTheme(page, theme);
    await page.getByRole('button', { name: 'Kick demo.localhost' }).click();
    await expect(page.getByRole('dialog', { name: 'Kick tunnel' })).toBeVisible();
    await audit(page, `kick dialog ${theme}`);
    await page.keyboard.press('Escape');
    await page.getByRole('button', { name: 'Pause demo.localhost' }).click();
    await expect(page.getByRole('dialog', { name: 'Pause tunnel' })).toBeVisible();
    await audit(page, `pause dialog ${theme}`);
    await page.keyboard.press('Escape');
    await page.goto('/admin/#/users');
    await page.getByRole('button', { name: 'Manage local:mara' }).click();
    await expect(page.getByRole('dialog').getByRole('heading', { level: 3 }).first()).toBeVisible();
    await audit(page, `user dialog ${theme}`);
  });
}
